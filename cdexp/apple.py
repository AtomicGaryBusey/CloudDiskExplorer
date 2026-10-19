"""Apple file systems: HFS+ (libfshfs) and APFS (dissect.apfs), as found inside DMGs and Mac disks.

HFS+ (and HFS) is read with libfshfs by Joachim Metz (LGPL-3.0, "experimental"); there is no dissect module
for it. APFS is read with dissect.apfs by Fox-IT (AGPL-3.0). An APFS container usually holds several volumes
(a Mac's system disk: Macintosh HD, Data, Preboot, Recovery, VM); each is listed as its own volume.

Both are optional (`pip install "CloudDiskExplorer[apple]"`). Not yet: HFS+ resource forks and extended
attributes in the index, encrypted APFS volumes (listed with a reason), APFS snapshots.
"""

from __future__ import annotations

import io
import stat
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .names import escape_component, escape_lone_surrogates
from . import seeking


class AppleError(Exception):
    pass


class ApfsLocked(AppleError):
    """An encrypted APFS volume opened without a password."""


class ApfsWrongPassword(AppleError):
    """An encrypted APFS volume's password (or recovery key) unwraps none of its keys."""


# The key-derivation work an APFS volume keybag may ask for: its unlock records' iteration counts come from the
# evidence. macOS writes about 100,000 to 1,000,000 per record.
MAX_KEK_ITERATIONS = 10_000_000
MAX_KEK_ITERATIONS_TOTAL = 20_000_000
MAX_KEKS = 64   # unlock records per volume: macOS writes a few (users, the recovery key)
MAX_KEYBAG_BLOCKS = 16   # a keybag's extent, read whole and decrypted by dissect: macOS writes one block


def _check_keybags(volume) -> bool:
    """Whether an encrypted APFS volume's container keybag, and its own, are small extents inside the container, checked
    before dissect.apfs reads them whole (their sizes come from the evidence). False when the container has none.
    AppleError when one is out of bounds or cannot be parsed."""
    from dissect.apfs.c_apfs import c_apfs

    try:
        sb = volume.container.sb.object
        blocks = sb.nx_block_count

        def check(prange, what):
            if not 0 < prange.pr_block_count <= MAX_KEYBAG_BLOCKS or prange.pr_start_paddr + prange.pr_block_count > blocks:
                raise AppleError(f"an APFS {what} keybag of {prange.pr_block_count} blocks at block "
                                 f"{prange.pr_start_paddr}: damaged")
        if sb.nx_keylocker.pr_start_paddr == 0:
            return False
        check(sb.nx_keylocker, "container")
        bag = volume.container.keybag
        entry = bag.entries.get((volume.object.apfs_vol_uuid, c_apfs.KB_TAG.VOLUME_UNLOCK_RECORDS.value)) if bag else None
        if entry is None:
            return False
        check(c_apfs.prange(entry.ke_keydata), "volume")
    except AppleError:
        raise
    except Exception as exc:   # dissect's parsing of a damaged keybag
        raise AppleError(f"a damaged APFS keybag: {exc}") from None
    return True


# Extended attributes are listed as named streams under the names macOS's `xattr` shows, the resource fork included
# (com.apple.ResourceFork, as macOS lists it on HFS+ and APFS alike). macOS hides a compressed file's decmpfs header and
# the resource fork that holds its compressed data, and APFS's own (com.apple.fs.symlink: a symlink's target); so are
# they here, as the file's data already reads through them.
RESOURCE_FORK = "com.apple.ResourceFork"
DECMPFS = "com.apple.decmpfs"
MAX_XATTRS = 4096   # extended attributes listed on one file; a damaged attributes tree is not walked further
MAX_LINK = 4096     # bytes of an APFS symlink's target read (PATH_MAX is 1024)


def _xattr_name(name: str) -> str:
    """An attribute's name as listed: escaped as file names are ('/' as \\x2f), so that exporting it as NAME[STREAM] never
    makes a directory of it, and '\\' as \\x5c first, so that two names never escape to the same text ("a/b" and a
    literal "a\\x2fb" are both allowed)."""
    return escape_component(escape_lone_surrogates(name).replace("\\", "\\x5c"))


UF_COMPRESSED = 0x20   # a BSD owner flag: the file's data is in its decmpfs attribute (or its resource fork)
MAX_CATALOG_NODES = 1 << 24


def hfs_compressed_ids(fh) -> set[int]:
    """The catalog IDs of the files an HFS+ volume marks compressed (UF_COMPRESSED in the catalog record's BSD owner
    flags). libfshfs decompresses any file with a decmpfs attribute and does not say whether the flag is set; macOS
    goes by the flag. AppleError if the catalog cannot be walked."""
    return _hfs_catalog(fh)[0]


def hfs_data_forks(fh, ids: set[int]) -> dict[int, tuple[tuple, tuple]]:
    """{catalog ID: (data fork, resource fork)} of these files, each (logical size, [(byte offset, byte length)] of its
    first eight extents), from their catalog records: for a file libfshfs refuses (a decmpfs attribute, not marked
    compressed, with data in its data fork), which macOS reads as plain data."""
    return _hfs_catalog(fh, ids)[1]


def _hfs_catalog(fh, forks_of: set[int] | None = None):
    """(IDs marked UF_COMPRESSED, {ID: data fork} for `forks_of`), from the catalog's leaf nodes in their chain."""
    fh.seek(1024)
    header = fh.read(512)
    if len(header) < 512 or header[:2] not in (b"H+", b"HX"):
        raise AppleError("no HFS+ volume header")
    block, = struct.unpack_from(">I", header, 0x28)
    logical, = struct.unpack_from(">Q", header, 0x110)
    extents = [struct.unpack_from(">II", header, 0x120 + 8 * n) for n in range(8)]
    if not block or sum(count for _, count in extents) * block < logical:
        raise AppleError("the catalog continues in the extents overflow file")

    def read(offset: int, length: int) -> bytes:   # from the catalog file's own extents
        out, position = b"", 0
        for start, count in extents:
            size = count * block
            if offset < position + size and offset + length > position:
                lo = max(offset, position)
                hi = min(offset + length, position + size)
                fh.seek(start * block + lo - position)
                out += fh.read(hi - lo)
            position += size
        if len(out) != length:
            raise AppleError(f"the catalog ends at {offset + len(out)}")
        return out

    head = read(0, 512)
    first_leaf, = struct.unpack_from(">I", head, 14 + 10)
    node_size, = struct.unpack_from(">H", head, 14 + 18)
    if node_size < 512 or node_size & (node_size - 1):
        raise AppleError(f"catalog node size {node_size}")
    nodes = logical // node_size
    found, forks, seen, node = set(), {}, set(), first_leaf
    while node and len(seen) < min(nodes, MAX_CATALOG_NODES):
        if node in seen or node >= nodes:
            raise AppleError(f"catalog leaf chain loops or leaves the catalog at node {node}")
        seen.add(node)
        data = read(node * node_size, node_size)
        next_node, = struct.unpack_from(">I", data, 0)
        kind, count = struct.unpack_from(">bxH", data, 8)
        if kind != -1:
            raise AppleError(f"catalog node {node} in the leaf chain is not a leaf")
        for i in range(min(count, node_size // 2)):
            at, = struct.unpack_from(">H", data, node_size - 2 * (i + 1))
            if at + 2 > node_size:
                continue
            key_length, = struct.unpack_from(">H", data, at)
            record = at + 2 + key_length
            if record + 42 <= node_size and struct.unpack_from(">h", data, record)[0] == 2:   # a file record
                file_id, = struct.unpack_from(">I", data, record + 8)
                if data[record + 41] & UF_COMPRESSED:
                    found.add(file_id)
                if forks_of and file_id in forks_of and record + 248 <= node_size:   # HFSPlusForkData at 88, 168

                    def fork(at):
                        size, = struct.unpack_from(">Q", data, record + at)
                        return size, [(start * block, count * block) for start, count in
                                      (struct.unpack_from(">II", data, record + at + 16 + 8 * n) for n in range(8))
                                      if count]
                    forks[file_id] = (fork(88), fork(168))
        node = next_node
    return found, forks


@dataclass
class XattrStream:
    name: str
    size: int
    deleted: bool = False
    slot: int | None = None   # HFS+: the attribute's position in libfshfs's list (None: the resource fork)


@dataclass
class Entry:
    path: str
    name: str
    kind: str
    size: int
    ref: int
    runs: list = field(default_factory=list)
    btime: int | None = None
    mtime: int | None = None
    ctime: int | None = None
    atime: int | None = None
    link: str | None = None
    attributes: int | None = None   # POSIX mode
    deleted: bool = False
    embedded: bytes | None = None
    streams: list = field(default_factory=list)   # XattrStream: extended attributes and the resource fork


def _ns(value) -> int | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)  # HFS+ catalog dates are UTC; libfshfs returns naive
        return int(value.timestamp() * 1_000_000_000)
    if isinstance(value, int):
        return value
    return None


def _kind(mode: int | None) -> str:
    if mode is None:
        return "file"
    if stat.S_ISDIR(mode):
        return "dir"
    if stat.S_ISLNK(mode):
        return "symlink"
    return "file" if stat.S_ISREG(mode) or not mode else "other"


def _join(path: str, name: str) -> str:
    return f"/{name}" if path == "/" else f"{path}/{name}"


def _note(problems: list, text: str) -> None:
    """Keep the first problems found in a walk (index.py logs them), and a count of the rest."""
    if len(problems) < MAX_PROBLEMS:
        problems.append(text)
    elif len(problems) == MAX_PROBLEMS:
        problems.append("more problems not listed")


MAX_PROBLEMS = 50


def is_hfs(fh) -> bool:
    fh.seek(1024)
    return fh.read(2) in (b"H+", b"HX", b"BD")


def is_apfs_container(fh) -> bool:
    fh.seek(32)
    return fh.read(4) == b"NXSB"


# -- HFS+ ---------------------------------------------------------------------------------------------

class _LibyalFile(io.RawIOBase):
    def __init__(self, entry, size: int):
        self.entry, self.size, self.pos = entry, size, 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.size, offset, whence)
        return self.pos

    def readinto(self, buffer):
        n = min(len(buffer), max(0, self.size - self.pos))
        data = self.entry.read_buffer_at_offset(n, self.pos) if n else b""
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)


class HfsFS:
    fs_type = "hfs"

    def __init__(self, fh):
        try:
            import pyfshfs
        except ImportError:
            raise AppleError('HFS+ needs libfshfs (pip install "CloudDiskExplorer[apple]")') from None
        self.fh = fh
        self.volume = pyfshfs.volume()
        try:   # the catalog and its companions in one parallel batch, before libfshfs walks them (planners.py)
            from .planners import hfs_metadata

            hfs_metadata(fh)
        except Exception:
            pass
        fh.seek(0)
        try:
            self.volume.open_file_object(fh)
        except Exception as exc:
            raise AppleError(f"not a readable HFS+ volume: {exc}") from None
        self.label = escape_lone_surrogates(self.volume.name or "")
        self._entries: list[Entry] | None = None
        self._by_ref: dict[int, Entry] = {}
        self.problems: list[str] = []
        self.root_entry = Entry("/", "", "dir", 0, 2)   # the root directory's own attributes (catalog ID 2)
        self._forks: dict[int, tuple | None] = {}       # files libfshfs refuses, read from their catalog records
        self._resource_forks: dict[int, tuple] = {}     # and their resource forks
        try:
            self.compressed: set[int] | None = hfs_compressed_ids(fh)
        except (AppleError, OSError, struct.error) as exc:
            self.compressed = None   # every attribute is then listed, as `xattr -l` would show a file not compressed
            _note(self.problems, f"which files are compressed is unknown ({exc}): their decmpfs attribute and resource "
                                 f"fork are listed")

    def _xattrs(self, fe, path: str, entry: Entry | None = None, forks: bool = True) -> list[XattrStream]:
        """The extended attributes macOS lists for a catalog entry, and its resource fork. A file with a decmpfs
        attribute that the catalog does not mark compressed is not compressed to macOS: both are listed, and its data
        is its data fork (empty: libfshfs refuses the file otherwise), not what libfshfs decompresses."""
        out = []
        try:
            count = min(fe.number_of_extended_attributes, MAX_XATTRS)
            names = []
            for i in range(count):
                attribute = fe.get_extended_attribute(i)
                names.append((attribute.name or "", attribute.size or 0, i))
            compressed = self.compressed is not None and fe.identifier in self.compressed
            if not compressed and entry is not None and any(name == DECMPFS for name, _, _ in names):
                entry.size, entry.embedded = 0, b""
            out = [XattrStream(_xattr_name(name), size, slot=i) for name, size, i in names
                   if not (compressed and name == DECMPFS)]
            if forks and not compressed and fe.has_resource_fork():
                fork = fe.get_resource_fork()
                if fork.size:
                    out.append(XattrStream(RESOURCE_FORK, fork.size))
        except Exception as exc:
            _note(self.problems, f"unreadable extended attributes of {path}: {exc}")
        return out

    def describe(self) -> str:
        return "HFS+" + (f", label {self.label!r}" if self.label else "")

    def entries(self) -> list[Entry]:
        # One unreadable catalog record (or directory) is counted and skipped, never the end of the walk.
        if self._entries is None:
            out: list[Entry] = []
            root = self.volume.get_root_directory()
            self.root_entry.streams = self._xattrs(root, "/")
            stack = [("/", root)]
            seen = set()
            while stack:
                path, directory = stack.pop()
                try:
                    count = directory.number_of_sub_file_entries
                except Exception as exc:
                    _note(self.problems, f"unreadable directory {path}: {exc}")
                    continue
                for i in range(count):
                    try:
                        fe = directory.get_sub_file_entry(i)
                        name = escape_component(escape_lone_surrogates(fe.name or ""))
                        mode = fe.file_mode
                        kind = _kind(mode)
                        child = _join(path, name)
                        entry = Entry(child, name, kind, 0, fe.identifier,
                                      btime=_ns(fe.creation_time), mtime=_ns(fe.modification_time),
                                      ctime=_ns(fe.entry_modification_time), atime=_ns(fe.access_time),
                                      attributes=mode)
                        refused = False
                        if kind != "dir":
                            try:
                                entry.size = fe.size or 0
                            except Exception:
                                # libfshfs refuses a file with a decmpfs attribute and data in its data fork; one the
                                # catalog does not mark compressed is plain data to macOS: read from the catalog below
                                if kind != "file" or self.compressed is None or fe.identifier in self.compressed:
                                    raise
                                refused = True
                        if kind == "symlink":
                            entry.link = fe.symbolic_link_target
                        elif kind == "file" and not refused:
                            try:
                                entry.runs = [fe.get_extent(e)[:2] for e in range(fe.number_of_extents)]
                            except Exception:   # a compressed file (decmpfs) has no data extents: read through
                                entry.runs = []  # libfshfs, which decompresses it, with no prefetch ranges
                    except Exception as exc:
                        _note(self.problems, f"unreadable entry {i} of {path}: {exc}")
                        continue
                    if refused:
                        self._forks[entry.ref] = None   # filled in from the catalog after the walk
                    entry.streams = self._xattrs(fe, child, None if refused else entry, forks=not refused)
                    out.append(entry)
                    self._by_ref.setdefault(entry.ref, entry)
                    if kind == "dir" and fe.identifier not in seen:
                        seen.add(fe.identifier)
                        stack.append((child, fe))
            if self._forks:
                self._read_forks(out)
            self._entries = out
        return self._entries

    def _read_forks(self, entries: list[Entry]) -> None:
        """Size and runs of the files libfshfs refused, from their catalog records' data forks."""
        try:
            forks = hfs_data_forks(self.fh, set(self._forks))
        except (AppleError, OSError, struct.error) as exc:
            forks = {}
            _note(self.problems, f"catalog unreadable for {len(self._forks)} files libfshfs refuses: {exc}")
        for entry in entries:
            if entry.ref not in self._forks:
                continue
            both = forks.get(entry.ref)
            if both is None:
                _note(self.problems, f"{entry.path}: no data fork in the catalog; its data is not read")
                continue
            (size, runs), resource = both
            if resource[0]:   # libfshfs refuses the resource fork too; listed as on any file
                entry.streams.append(XattrStream(RESOURCE_FORK, resource[0]))
                if sum(length for _, length in resource[1]) >= resource[0]:
                    self._resource_forks[entry.ref] = resource
            entry.size = size
            if sum(length for _, length in runs) < size:
                _note(self.problems, f"{entry.path}: data fork continues in the extents overflow file; not read")
                continue
            entry.runs, self._forks[entry.ref] = runs, (size, runs)

    def entry(self, ref: int) -> Entry:
        self.entries()
        found = self._by_ref.get(ref)
        if found is None:
            raise AppleError(f"no catalog entry {ref}")
        return found

    def open(self, entry: Entry):
        if entry.embedded is not None:   # a decmpfs attribute on a file not marked compressed: its empty data fork
            return io.BytesIO(entry.embedded)
        if entry.ref in self._forks:      # one libfshfs refuses: its data fork, read from the catalog's extents
            fork = self._forks[entry.ref]
            if fork is None:
                raise AppleError(f"{entry.path}: data fork not readable (see the volume's problems)")
            from .optical import RunStream

            return RunStream(self.fh, fork[1], fork[0])
        fe = self.volume.get_file_entry_by_identifier(entry.ref)
        return _LibyalFile(fe, entry.size)

    def open_stream(self, entry: Entry, name: str):
        """An extended attribute's value, or the resource fork (com.apple.ResourceFork), read like a file's data: the
        one listed, by its position, and only while it still has the size listed."""
        found = next((s for s in entry.streams if s.name == name), None)
        if found is None:
            raise AppleError(f"no extended attribute named {name!r}")
        if found.slot is None and entry.ref in self._resource_forks:   # a refused file's, from the catalog
            from .optical import RunStream

            size, runs = self._resource_forks[entry.ref]
            return RunStream(self.fh, runs, size)
        try:
            fe = (self.volume.get_root_directory() if entry is self.root_entry
                  else self.volume.get_file_entry_by_identifier(entry.ref))
            if found.slot is None:
                stream = fe.get_resource_fork() if fe.has_resource_fork() else None
            else:
                stream = fe.get_extended_attribute(found.slot)
                if _xattr_name(stream.name or "") != name:
                    stream = None
        except Exception as exc:
            raise AppleError(f"extended attribute {name!r} unreadable: {exc}") from None
        if stream is None or (stream.size or 0) != found.size:
            raise AppleError(f"extended attribute {name!r} is not the one listed")
        return _LibyalFile(stream, found.size)


# -- APFS ---------------------------------------------------------------------------------------------

def apfs_volumes(fh) -> list[tuple[int, str, str | None, bool, str | None]]:
    """(index, name, why it cannot be read or None, encrypted, password hint) of each volume in an APFS container."""
    try:
        from dissect.apfs import APFS
    except ImportError:
        return [(0, "", 'APFS needs dissect.apfs (pip install "CloudDiskExplorer[apple]")', False, None)]
    fh.seek(0)
    container = APFS(fh)
    out = []
    for i, volume in enumerate(container.volumes):
        name = escape_lone_surrogates(volume.name or "")
        hint = None
        if volume.is_encrypted:
            try:
                hint = volume.password_hint if _check_keybags(volume) else None
            except Exception:   # a damaged keybag: no hint, and the unlock says why
                hint = None
        out.append((i, name, None, bool(volume.is_encrypted), escape_lone_surrogates(hint) if hint else None))
    return out


def unlock_apfs(volume, password: str) -> None:
    """Unlock an encrypted APFS volume (dissect.apfs) with its password or recovery key, after checking the key
    derivation its keybag asks for: each record and all of them together bounded, as the evidence sets them."""
    no_key = AppleError("an encrypted APFS volume whose container keybag holds no key for it (one kept by a Mac's own "
                        "hardware is not in the image)")
    if not _check_keybags(volume):
        raise no_key
    try:
        keybag = volume.keybag
        if keybag is None or volume.container.keybag.vek(volume.object.apfs_vol_uuid) is None:
            raise no_key
        keks = list(keybag.keks())
        counts = [int(kek["blob"]["iterations"].native) for kek in keks[:MAX_KEKS + 1]]
    except AppleError:
        raise
    except Exception as exc:   # dissect's parsing of a damaged keybag or unlock record
        raise AppleError(f"a damaged APFS keybag: {exc}") from None
    if len(keks) > MAX_KEKS:
        raise AppleError(f"an APFS keybag with {len(keks)} unlock records: more than macOS writes")
    total = 0
    for iterations in counts:
        if iterations < 1:   # a negative count would also lower the total below what the others cost
            raise AppleError(f"an APFS unlock record asking for {iterations} PBKDF2 iterations")
        if iterations > MAX_KEK_ITERATIONS:
            raise AppleError(f"an APFS unlock record asking for {iterations} PBKDF2 iterations: more than macOS writes")
        total += iterations
    if total > MAX_KEK_ITERATIONS_TOTAL:
        raise AppleError(f"APFS unlock records asking for {total} PBKDF2 iterations in all: more than macOS writes")
    from . import fastcrypto

    fastcrypto.patch()   # native AES-XTS for dissect's cipher: about 190 MiB/s here, against 10 without
    try:
        volume.unlock(password)
    except Exception:   # dissect's own text could hold nothing secret, but the cause is always this one
        raise ApfsWrongPassword("the password does not unlock this APFS volume") from None


class ApfsFS:
    fs_type = "apfs"

    def __init__(self, fh, index: int, password: str | None = None):
        try:
            from dissect.apfs import APFS
        except ImportError:
            raise AppleError('APFS needs dissect.apfs (pip install "CloudDiskExplorer[apple]")') from None
        fh.seek(0)
        try:
            self.container = APFS(fh)
            self.volume = list(self.container.volumes)[index]
        except Exception as exc:
            raise AppleError(f"not a readable APFS volume: {exc}") from None
        self.encrypted = bool(self.volume.is_encrypted)
        if self.encrypted:
            if password is None:
                raise ApfsLocked("an encrypted APFS volume (FileVault): locked")
            unlock_apfs(self.volume, password)
        self.fh, self.index = fh, index
        self.label = escape_lone_surrogates(self.volume.name or "")
        self._entries: list[Entry] | None = None
        self._by_ref: dict[int, Entry] = {}
        self.problems: list[str] = []
        self.root_entry = Entry("/", "", "dir", 0, 2)   # the root directory's own attributes (inode 2)

    def _records(self, node) -> list:
        """An inode's extended attributes (dissect XAttr), at most MAX_XATTRS records read: dissect's own node.xattr
        reads them all first, and its node.size does too."""
        import itertools

        from dissect.apfs.c_apfs import c_apfs
        from dissect.apfs.objects.fs import XAttr

        records = itertools.islice(self.volume._records(node.oid, c_apfs.APFS_TYPE.XATTR), MAX_XATTRS)
        return [XAttr(node, key, value) for _, key, value in records]

    def _listed_xattrs(self, node, records: list | None = None) -> dict:
        """{name: dissect XAttr} of what macOS lists for an inode. A compressed file's decmpfs and resource fork are
        hidden only when its UF_COMPRESSED flag says so, as macOS does."""
        from dissect.apfs.c_apfs import c_apfs

        compressed = bool(getattr(node, "bsd_flags", 0) & UF_COMPRESSED)
        return {_xattr_name(x.name): x for x in (self._records(node) if records is None else records)
                if not (compressed and x.name in (DECMPFS, RESOURCE_FORK))
                and c_apfs.XATTR.FILE_SYSTEM_OWNED not in x.flags}

    @staticmethod
    def _size(node, records: list) -> int:
        """A file's size as macOS gives it: dissect's node.size takes it from any decmpfs attribute, compressed or not
        (a file not marked compressed reads as its data stream)."""
        from dissect.apfs.c_apfs import c_apfs

        if c_apfs.INODE.HAS_UNCOMPRESSED_SIZE in node.internal_flags:
            return node.inode.uncompressed_size
        if node.bsd_flags & UF_COMPRESSED:
            decmpfs = next((x for x in records if x.name == DECMPFS), None)
            return c_apfs.decmpfs_header(decmpfs.open()).uncompressed_size if decmpfs is not None else 0
        dstream = node.xfields.get(c_apfs.INO_EXT_TYPE.DSTREAM)
        return dstream[1].size if dstream else 0

    def _xattrs(self, node, path: str, records: list | None = None) -> list[XattrStream]:
        from dissect.apfs.c_apfs import c_apfs

        out = []
        try:
            for name, x in self._listed_xattrs(node, records).items():
                if c_apfs.XATTR.DATA_STREAM in x.flags:
                    size = c_apfs.j_xattr_dstream(x.value.xdata).dstream.size
                else:
                    size = x.value.xdata_len
                out.append(XattrStream(name, size))
        except Exception as exc:
            _note(self.problems, f"unreadable extended attributes of {path}: {exc}")
        return out

    def describe(self) -> str:
        role = getattr(self.volume, "role", None)
        return (f"APFS volume {self.label!r}" + (f" (role {role})" if role else "")
                + (", encrypted (FileVault), unlocked" if self.encrypted else ""))

    def entries(self) -> list[Entry]:
        # A directory record whose inode is missing (or any unreadable record) is counted and skipped.
        if self._entries is None:
            try:   # the object map and file system tree, a level per batch, before the walk (planners.py)
                from .planners import apfs_metadata

                apfs_metadata(self.fh, self.container, self.volume)
            except Exception:
                pass
            out: list[Entry] = []
            root = self.volume.get("/")
            self.root_entry.streams = self._xattrs(root, "/")
            stack = [("/", root)]
            seen = set()
            while stack:
                path, directory = stack.pop()
                try:
                    records = list(directory.iterdir())
                except Exception as exc:
                    _note(self.problems, f"unreadable directory {path}: {exc}")
                    continue
                for de in records:
                    try:
                        name = escape_component(escape_lone_surrogates(de.name))
                        node = self.volume.inode(de.file_id)
                        mode = getattr(node, "mode", None)
                        kind = _kind(mode)
                        child = _join(path, name)
                        xattrs = self._records(node)
                        entry = Entry(child, name, kind, 0 if kind == "dir" else self._size(node, xattrs), de.file_id,
                                      btime=_ns(node.btime), mtime=_ns(node.mtime), ctime=_ns(node.ctime),
                                      atime=_ns(node.atime), attributes=mode)
                    except Exception as exc:
                        _note(self.problems, f"unreadable entry in {path}: {exc}")
                        continue
                    if kind == "symlink":
                        try:   # the target is APFS's own attribute (dissect's readlink reads them all)
                            target = next(x for x in xattrs if x.name == "com.apple.fs.symlink")
                            entry.link = target.open().read(MAX_LINK).decode("utf-8", "surrogateescape").rstrip("\x00")
                        except Exception:
                            pass
                    entry.streams = self._xattrs(node, child, xattrs)
                    out.append(entry)
                    self._by_ref.setdefault(entry.ref, entry)
                    if kind == "dir" and de.file_id not in seen:
                        seen.add(de.file_id)
                        stack.append((child, node))
            self._entries = out
        return self._entries

    def entry(self, ref: int) -> Entry:
        self.entries()
        found = self._by_ref.get(ref)
        if found is None:
            raise AppleError(f"no inode {ref}")
        return found

    def open(self, entry: Entry):
        return self.volume.inode(entry.ref).open()

    def open_stream(self, entry: Entry, name: str):
        """An extended attribute's value (com.apple.ResourceFork: the resource fork), read like a file's data."""
        found = next((s for s in entry.streams if s.name == name), None)
        if found is None:
            raise AppleError(f"no extended attribute named {name!r}")
        try:
            x = self._listed_xattrs(self.volume.inode(entry.ref)).get(name)
            if x is not None:
                return x.open()
        except Exception as exc:
            raise AppleError(f"extended attribute {name!r} unreadable: {exc}") from None
        raise AppleError(f"no extended attribute named {name!r}")
