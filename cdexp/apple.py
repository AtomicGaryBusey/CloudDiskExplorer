"""Apple file systems: HFS+ (libfshfs) and APFS (dissect.apfs), as found inside DMGs and Mac disks.

HFS+ (and HFS) is read with libfshfs by Joachim Metz (LGPL-3.0, "experimental"); there is no dissect module
for it. APFS is read with dissect.apfs by Fox-IT (AGPL-3.0). An APFS container usually holds several volumes
(a Mac's system disk: Macintosh HD, Data, Preboot, Recovery, VM); each is listed as its own volume.

Both are optional (`pip install -e ".[apple]"` in the checkout). Not yet: APFS snapshots.
"""

from __future__ import annotations

import contextlib
import io
import stat
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .names import escape_component, escape_lone_surrogates
from . import account, seeking
from .unread import IN_PART, NOT_HERE as FOLDER_NOT_HERE, answered, damage, reason, unanswered, words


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
MAX_KEYBAG_BLOCKS = 16   # a keybag's extent, read whole and decrypted by dissect: one block in the images seen


def _check_keybags(volume) -> bool:
    """Whether an encrypted APFS volume's container keybag, and its own, are small extents inside the container, checked
    before dissect.apfs reads them whole (their sizes come from the evidence). False when the container has none.
    AppleError when one is out of bounds or cannot be parsed."""
    from dissect.apfs.c_apfs import c_apfs

    try:
        sb = volume.container.sb.object
        blocks = sb.nx_block_count

        def check(prange, what):
            # pr_start_paddr is signed: a negative start passed the end check (the review of dissect.apfs#11's fix)
            if (not 0 < prange.pr_block_count <= MAX_KEYBAG_BLOCKS or prange.pr_start_paddr <= 0
                    or prange.pr_start_paddr + prange.pr_block_count > blocks):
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
MAX_EXTENTS = 1 << 20   # file extents of one APFS file walked; a damaged tree is not followed further


def apfs_extents(fh) -> tuple[list[tuple[int | None, int]], int] | None:
    """Where an opened APFS file's data lies: (runs, unit), runs as (first block, blocks) in the container's blocks,
    from the start of the container, a hole as (None, blocks); for a compressed file, its resource fork's. None when
    it has no extents to give: data kept inside an attribute (a small compressed file, an inline attribute), a reader
    that is not dissect's, or a file extent tree that could not be walked to the end. Read from the same file extent
    records dissect reads the data by (FileStream._lookup), so the places are those the bytes are read from. On an
    encrypted volume they are the places of its encrypted bytes."""
    from dissect.apfs import stream as apfs_stream

    if isinstance(fh, apfs_stream.DecmpfsStream):
        fh = getattr(fh, "_fork", None)     # None: the compressed data is inside the decmpfs attribute
    if not isinstance(fh, apfs_stream.FileStream):
        return None
    unit = fh.volume.container.block_size
    runs, offset = [], 0
    try:
        while offset < fh.size:
            if len(runs) >= MAX_EXTENTS:
                return None
            logical, physical, length, _ = fh._lookup(offset)
            if length <= 0 or logical > offset or logical + length <= offset:
                return None
            blocks = -(-length // unit)
            runs.append((physical or None, blocks))     # physical block 0: a hole of a sparse file (apfsfix)
            offset = logical + length
    except Exception:
        return None
    return runs, unit
FIRMLINK = "com.apple.fs.firmlink"   # on a system volume's folder: the path, from the Data volume's root, it shows


def _xattr_name(name: str) -> str:
    """An attribute's name as listed: escaped as file names are ('/' as \\x2f), so that exporting it as NAME[STREAM] never
    makes a directory of it, and '\\' as \\x5c first, so that two names never escape to the same text ("a/b" and a
    literal "a\\x2fb" are both allowed)."""
    # the backslash before the surrogates: escaped after them, a byte that is not UTF-8 (\uDCFF) and a name with
    # that text in it gave the same listed name, and one attribute hid the other (the commit security review of
    # bab394d6, which made such names readable)
    return escape_component(escape_lone_surrogates(name.replace("\\", "\\x5c")))


UF_COMPRESSED = 0x20   # a BSD owner flag: the file's data is in its decmpfs attribute (or its resource fork)
# The flags `chflags` sets, as lstat gives them (st_flags), and those macOS sets itself: APFS keeps them in the inode as they are.
UF_HIDDEN = 0x8000
SF_DATALESS = 0x40000000
FLAGS = [(UF_HIDDEN, "hidden"), (0x2, "locked (uchg)"), (0x4, "append-only (uappnd)"), (0x1, "nodump"), (0x8, "opaque"),
         (UF_COMPRESSED, "compressed"), (0x40, "tracked"), (0x80, "data vault"), (0x10000, "archived"),
         (0x20000, "locked by the system (schg)"), (0x40000, "append-only by the system (sappnd)"),
         (0x80000, "restricted (System Integrity Protection)"), (0x100000, "not removable (sunlnk)"),
         (0x800000, "firmlink"), (SF_DATALESS, "dataless (its contents are not on this disk)")]
MAX_CATALOG_NODES = 1 << 24


NOT_HERE = ("its contents are not on this disk: macOS marks it dataless (it kept the name of a file that iCloud or another cloud "
            "service has), and no block of the disk is recorded for it")


def _open_data(node):
    """An APFS file's data. AppleError for a file marked dataless with no block recorded: it read as zeros up to its size, or as
    empty, and was hashed as that. The mark alone refuses nothing, as whoever can write to the disk can set it."""
    from dissect.apfs import stream as apfs_stream

    fh = node.open()
    if node.bsd_flags & SF_DATALESS and not isinstance(fh, apfs_stream.DecmpfsStream):
        found = apfs_extents(fh) if isinstance(fh, apfs_stream.FileStream) else ([], 0)
        if found is not None and all(first is None for first, _ in found[0]):
            raise AppleError(NOT_HERE)
    return fh


def flag_names(value: int) -> list[str]:
    """A file's flags (Entry.flags) as words, one that has none as its number."""
    left = value & ~sum(bit for bit, _ in FLAGS)
    return [name for bit, name in FLAGS if value & bit] + ([f"{left:#x}"] if left else [])


def hfs_compressed_ids(fh) -> set[int]:
    """The catalog IDs of the files an HFS+ volume marks compressed (UF_COMPRESSED in the catalog record's BSD owner
    flags). libfshfs decompresses any file with a decmpfs attribute and does not say whether the flag is set; macOS
    goes by the flag. AppleError if the catalog cannot be walked."""
    return _hfs_catalog(fh)[0]


def hfs_catalog_facts(fh, damaged: list | None = None, links: HfsLinks | None = None, flags: dict | None = None
                      ) -> tuple[set[int], set[int], dict[int, tuple[bytes, int | None]]]:
    """(IDs marked compressed, IDs whose resource fork continues in the extents overflow file, {ID: (Finder information,
    when its name was put in its folder)} where there is either), in one catalog walk. `flags` is filled with the flags of
    those that have any, by ID.
    libfshfs (20260922) reads such a resource fork past its eighth extent from the data fork's overflow records: those
    forks are read here instead (hfs_data_forks)."""
    finder: dict = {}
    found, _, overflowing = _hfs_catalog(fh, facts=True, finder=finder, damaged=damaged, links=links, flags=flags)
    return found, overflowing, finder


class HfsLinks:
    """A volume's hard links, from its catalog. A second name of a file is a file record of its own with the type "hlnk",
    and a number: the file itself is `iNode` and that number, in a private folder of the root. macOS from 10.5 on takes
    the file's own catalog ID for the number and marks the record so; earlier ones and Linux take any number, and
    libfshfs takes those records for empty files. A second name of a folder (Time Machine makes them) is an alias's
    record, and the folder is `dir_` and the number, in a private folder of its own. The type is only Finder information,
    which any program can set: a record with data of its own is no link, whatever its type (`own`), nor one with
    attributes (`more`), where a compressed file has its data: a link's are the file's."""

    FOLDERS = {"\0\0\0\0HFS+ Private Data": "iNode", ".HFS+ Private Directory Data\r": "dir_"}
    TYPES = {b"hlnkhfs+": "iNode", b"fdrpMACS": "dir_"}
    HAS_CHAIN = 0x20            # a catalog record's flags (kHFSHasLinkChainMask)
    HAS_ATTRIBUTES = 0x04       # (kHFSHasAttributesMask)

    def __init__(self):
        self.names: dict[int, tuple[str, int]] = {}         # the record's own ID -> what it is a name of
        self.own: dict[int, tuple[int, int]] = {}           # of those with data: its size, and the first block of it
        self.more: set[int] = set()                         # of those marked as having attributes, or as compressed
        self._created: dict[int, bytes] = {}
        self._dates: set[bytes] = set()                     # the root's and the private folders' creation dates
        self.kept: dict[tuple[str, int], int] = {}          # that -> its catalog ID
        self._folders: dict[int, str] = {}                  # the private folders' IDs

    def look(self, data: bytes, key: int, record: int) -> None:
        kind, flags = struct.unpack_from(">HH", data, record)
        own, = struct.unpack_from(">I", data, record + 8)
        parent, length = struct.unpack_from(">IH", data, key)
        if own == 2 and kind == 1:
            self._dates.add(data[record + 12:record + 16])
        if parent == 2 or parent in self._folders:
            name = data[key + 6:key + 6 + 2 * length].decode("utf-16-be", "replace")
            if parent == 2 and kind == 1 and name in self.FOLDERS:
                self._folders[own] = self.FOLDERS[name]
                self._dates.add(data[record + 12:record + 16])
            start = self._folders.get(parent)
            number = name[len(start):] if start and name.startswith(start) else ""
            if number.isascii() and number.isdigit() and number == str(int(number[:10])):
                self.kept.setdefault((start, int(number)), own)
        start = self.TYPES.get(data[record + 48:record + 56]) if kind == 2 else None
        if start == "iNode" or start and flags & self.HAS_CHAIN:
            self.names[own] = start, struct.unpack_from(">I", data, record + 44)[0]
            self._created[own] = data[record + 12:record + 16]
            if flags & self.HAS_ATTRIBUTES or data[record + 41] & UF_COMPRESSED:
                self.more.add(own)
            for at in (88, 168) if start == "iNode" else (88,):         # an alias has a resource fork
                size, extents = _hfs_fork(data, record + at) if record + at + 80 <= len(data) else (0, [])
                if size or extents:
                    self.own.setdefault(own, (size, extents[0][0] if extents else 0))

    def look_for_attributes(self, fh) -> None:
        """The links that the attributes file has attributes for: the mark in the catalog can be cleared, and where
        libfshfs has followed a link it gives the other file's. Every node is looked at, not only those that the
        leaves' chain leads to: it can be cut short too. An ID is not used twice, so a freed node says nothing wrong."""
        if not self.names:
            return
        fh.seek(1024)
        header = fh.read(512)
        block, = struct.unpack_from(">I", header, 0x28)
        fork = _hfs_fork(header, 0x160)
        if not fork[0]:
            return                      # a volume with none
        extents = _hfs_complete(fork, None, block)
        if extents is None:
            extents = _hfs_complete(fork, _hfs_overflow(fh, block, header, {(0, 8)}).get((0, 8)), block)
        if extents is None:
            raise AppleError("the attributes file's extents are not all in the extents overflow file")
        read = _hfs_read(fh, block, extents, fork[0], "attributes file")
        records, _, _, size = struct.unpack_from(">IIIH", read(0, 512), 14 + 6)
        # no larger than the volume: extents of a crafted one can name the same blocks again and again
        if size < 512 or size & (size - 1) or fork[0] // size > MAX_CATALOG_NODES or fork[0] > fh.seek(0, io.SEEK_END):
            raise BTreeDamaged(f"attributes file of {fork[0]:,} bytes, node size {size}")
        damaged = 0
        for node in range(1, fork[0] // size):
            data = read(node * size, size)
            kind, count = struct.unpack_from(">bxH", data, 8)
            before = 13
            for i in range(min(count, size // 2) if kind == -1 else 0):
                at, = struct.unpack_from(">H", data, size - 2 * (i + 1))
                if at <= before or at + 8 > size:
                    damaged += 1
                    continue
                before = at
                own, = struct.unpack_from(">I", data, at + 4)
                if own in self.names:
                    self.more.add(own)
        found = sum(1 for _ in _hfs_leaf_records(read, fork[0], "attributes file"))    # not those of freed nodes
        if damaged or found != records:
            raise BTreeDamaged(f"the attributes file has {records:,} records by its header, and {found:,} in its "
                               f"leaves, {damaged:,} of them out of place")

    def dated(self, own: int) -> bool:
        """Whether a link has the creation date without which macOS and Linux take it for a file of its own."""
        return self._created[own] in self._dates


MAX_LINK_STREAMS = 1 << 20      # attributes listed again under the other names of files, in all
FINDER_INFO = "com.apple.FinderInfo"
HAS_DATE_ADDED = 0x0080       # a catalog record's flag (kHFSHasDateAddedMask)


def _beside(name: str, taken: set[str]) -> str:
    """A name to list an attribute under where its own is another stream's. No attribute's listed name holds a
    backslash followed by "attributes-file" (_xattr_name escapes each backslash), so it is never a third one's."""
    listed, n = f"{name}\\attributes-file", 1
    while listed in taken:
        n += 1
        listed = f"{name}\\attributes-file-{n}"
    return listed


def _finder_facts(record: bytes) -> tuple[bytes, int | None] | None:
    """The Finder information of a catalog file or folder record (type and creator codes, the invisible flag, the label
    colour) as macOS gives it in com.apple.FinderInfo, b"" when nothing is set, with the time its name was put in its
    folder, in ns since 1970, or None. macOS keeps three numbers of its own in it (a document's number, that time and a
    count of writes) and leaves them out of the attribute, as it does a symlink's type and creator."""
    info = bytearray(record[48:80])
    flags, = struct.unpack_from(">H", record, 2)
    added, = struct.unpack_from(">I", info, 20)
    mode, = struct.unpack_from(">H", record, 42)
    if record[:2] == b"\0\2" and stat.S_ISLNK(mode) and info[:8] == b"slnkrhap":
        info[:8] = bytes(8)     # a symlink's own, on each one; on any other record these bytes were put there, and stay
    info[16:24], info[28:32] = bytes(8), bytes(4)
    kept = bytes(info) if any(info) else b""
    when = added * 1_000_000_000 if flags & HAS_DATE_ADDED and added else None
    return (kept, when) if kept or when else None


def hfs_data_forks(fh, ids: set[int]) -> dict[int, tuple]:
    """{catalog ID: (data fork, resource fork)} of these files, each (logical size, [(byte offset, byte length)]) with
    the extents the extents overflow file holds for it, or None when they cannot all be found: for a file libfshfs
    refuses (a decmpfs attribute, not marked compressed, with data in its data fork), which macOS reads as plain data."""
    return _hfs_catalog(fh, ids)[1]


MAX_FORK_EXTENTS = 1 << 16   # extents of one fork followed through the extents overflow file


def _hfs_read(fh, block: int, extents: list[tuple[int, int]], logical: int, what: str):
    """read(offset, length) of a special file (the catalog, the extents overflow file) through its extents. The extents
    can number MAX_FORK_EXTENTS, from the evidence: each read finds its first one by bisection, not a scan."""
    import bisect

    starts, position = [], 0   # each extent's offset in the file
    for _, count in extents:
        starts.append(position)
        position += count * block

    def read(offset: int, length: int) -> bytes:
        pieces, want, end = [], offset, offset + length
        i = max(bisect.bisect_right(starts, offset) - 1, 0)
        while want < end and i < len(extents):
            start, count = extents[i]
            lo, hi = max(want, starts[i]), min(end, starts[i] + count * block)
            if lo < hi:
                fh.seek(start * block + lo - starts[i])
                piece = fh.read(hi - lo)
                pieces.append(piece)
                want = lo + len(piece)
                if len(piece) != hi - lo:
                    break
            i += 1
        out = b"".join(pieces)
        if len(out) != length:
            raise AppleError(f"the {what} ends at {offset + len(out)}")
        return out
    return read


class BTreeDamaged(AppleError):
    """A B-tree whose leaves cannot all be gone through."""


def _catalog_record_sound(data: bytes, at: int, before: int) -> bool:
    """Whether a catalog leaf's record at `at`, after the one at `before`, is one that HFS+ writes: after it, its key as
    long as its name says, and a file, a folder or the thread of one."""
    if at <= before or at + 10 > len(data):
        return False
    key_length, = struct.unpack_from(">H", data, at)
    named, = struct.unpack_from(">H", data, at + 6)
    return key_length == 6 + 2 * named and data[at + 2 + key_length:at + 4 + key_length] in (
        b"\0\1", b"\0\2", b"\0\3", b"\0\4")


def _hfs_leaf_records(read, logical: int, what: str, damaged: list | None = None):
    """(node bytes, key offset, key length, record offset) of each record in a B-tree's leaf nodes, following the leaf
    chain from the header's first leaf (freed nodes keep stale records, so the nodes are not scanned in order). For the
    catalog, `damaged[0]` counts the records that are none (_catalog_record_sound)."""
    head = read(0, 512)
    first_leaf, = struct.unpack_from(">I", head, 14 + 10)
    node_size, = struct.unpack_from(">H", head, 14 + 18)
    if node_size < 512 or node_size & (node_size - 1):
        raise BTreeDamaged(f"{what} node size {node_size}")
    nodes = logical // node_size
    seen, node = set(), first_leaf
    while node and len(seen) < min(nodes, MAX_CATALOG_NODES):
        if node in seen or node >= nodes:
            raise BTreeDamaged(f"{what} leaf chain loops or leaves the file at node {node}")
        seen.add(node)
        data = read(node * node_size, node_size)
        next_node, = struct.unpack_from(">I", data, 0)
        kind, count = struct.unpack_from(">bxH", data, 8)
        if kind != -1:
            raise BTreeDamaged(f"{what} node {node} in the leaf chain is not a leaf")
        before = 13                                 # a node's records start after its descriptor's 14 bytes
        for i in range(min(count, node_size // 2)):
            at, = struct.unpack_from(">H", data, node_size - 2 * (i + 1))
            if damaged is not None:
                if _catalog_record_sound(data, at, before):
                    before = at
                else:
                    damaged[0] += 1
            if at + 2 > node_size:
                continue
            key_length, = struct.unpack_from(">H", data, at)
            yield data, at + 2, key_length, at + 2 + key_length
        node = next_node


def _hfs_fork(data: bytes, at: int) -> tuple[int, list[tuple[int, int]]]:
    """An HFSPlusForkData: (logical size, [(start block, block count)] of its eight extents)."""
    size, = struct.unpack_from(">Q", data, at)
    return size, [extent for extent in (struct.unpack_from(">II", data, at + 16 + 8 * n) for n in range(8)) if extent[1]]


def _hfs_overflow(fh, block: int, header: bytes, wanted: set[tuple[int, int]]) -> dict:
    """{(fork type, file ID): [(start block in the fork, [(start block, block count)] * 8)]} from the extents overflow
    file's leaf records (HFSPlusExtentKey: fork type 0 data / 0xFF resource, file ID, start block in the fork)."""
    logical, extents = _hfs_fork(header, 0xC0)
    read = _hfs_read(fh, block, extents, logical, "extents overflow file")
    found: dict = {}
    for data, key, key_length, record in _hfs_leaf_records(read, logical, "extents overflow file"):
        if key_length < 10 or record + 64 > len(data):
            continue
        fork_type, file_id, first = struct.unpack_from(">BxII", data, key)
        if (fork_type, file_id) in wanted:
            found.setdefault((fork_type, file_id), []).append(
                (first, [e for e in (struct.unpack_from(">II", data, record + 8 * n) for n in range(8)) if e[1]]))
    return found


def _hfs_complete(fork, overflow_records, block: int) -> list[tuple[int, int]] | None:
    """A fork's extents, those in the extents overflow file after its own eight: each record must start where the
    extents before it end. None if they do not reach the fork's size."""
    size, extents = fork
    extents = list(extents)
    covered = sum(count for _, count in extents)
    for first, more in sorted(overflow_records or []):
        if covered * block >= size:
            break
        if first != covered or len(extents) + len(more) > MAX_FORK_EXTENTS:
            return None
        extents += more
        covered += sum(count for _, count in more)
    return extents if covered * block >= size else None


def _hfs_catalog(fh, forks_of: set[int] | None = None, facts: bool = False,
                 finder: dict | None = None, damaged: list | None = None, links: HfsLinks | None = None,
                 flags: dict | None = None):
    """(IDs marked UF_COMPRESSED, {ID: (data fork, resource fork)} for `forks_of`, each (size, [(byte offset, byte
    length)]) or None when its extents cannot all be found), from the catalog's leaf records; the catalog's own extents,
    and the forks', continued from the extents overflow file where they do not fit their eight. `finder` is filled with
    each record's _finder_facts, by ID, and `links` with the hard links."""
    fh.seek(1024)
    header = fh.read(512)
    if len(header) < 512 or header[:2] not in (b"H+", b"HX"):
        raise AppleError("no HFS+ volume header")
    block, = struct.unpack_from(">I", header, 0x28)
    if not block:
        raise AppleError("no allocation block size")
    catalog = _hfs_fork(header, 0x110)
    extents = _hfs_complete(catalog, None, block)
    if extents is None:   # the catalog (file ID 4) continues in the extents overflow file
        extents = _hfs_complete(catalog, _hfs_overflow(fh, block, header, {(0, 4)}).get((0, 4)), block)
        if extents is None:
            raise AppleError("the catalog's extents are not all in the extents overflow file")
    read = _hfs_read(fh, block, extents, catalog[0], "catalog")
    found, raw, overflowing = set(), {}, set()
    for data, key, _, record in _hfs_leaf_records(read, catalog[0], "catalog", damaged):
        if links is not None and record + 80 <= len(data) and data[record:record + 2] in (b"\0\1", b"\0\2"):
            links.look(data, key, record)
        if finder is not None and record + 80 <= len(data) and data[record:record + 2] in (b"\0\1", b"\0\2"):
            told = _finder_facts(data[record:record + 80])
            if told:
                finder[struct.unpack_from(">I", data, record + 8)[0]] = told
        if flags is not None and record + 80 <= len(data) and data[record:record + 2] in (b"\0\1", b"\0\2"):
            # the system's flags and the owner's, a byte each; "hidden" is the Finder's invisible flag here
            set_ = data[record + 40] << 16 | data[record + 41] | (UF_HIDDEN if data[record + 56] & 0x40 else 0)
            if set_:
                flags[struct.unpack_from(">I", data, record + 8)[0]] = set_
        if record + 42 <= len(data) and struct.unpack_from(">h", data, record)[0] == 2:   # a file record
            file_id, = struct.unpack_from(">I", data, record + 8)
            if data[record + 41] & UF_COMPRESSED:
                found.add(file_id)
            if facts and record + 248 <= len(data) and _hfs_complete(_hfs_fork(data, record + 168), None, block) is None:
                overflowing.add(file_id)
            if forks_of and file_id in forks_of and record + 248 <= len(data):   # HFSPlusForkData at 88 and 168
                raw[file_id] = (_hfs_fork(data, record + 88), _hfs_fork(data, record + 168))
    wanted = {(kind, file_id) for file_id, both in raw.items() for kind, fork in zip((0, 0xFF), both)
              if _hfs_complete(fork, None, block) is None}
    overflow = _hfs_overflow(fh, block, header, wanted) if wanted else {}
    forks = {}
    for file_id, both in raw.items():
        out = []
        for kind, fork in zip((0, 0xFF), both):
            complete = _hfs_complete(fork, overflow.get((kind, file_id)), block)
            out.append(None if complete is None else
                       (fork[0], [(start * block, count * block) for start, count in complete]))
        forks[file_id] = tuple(out)
    return (found, forks, overflowing) if facts else (found, forks)


@dataclass
class XattrStream:
    name: str
    size: int
    deleted: bool = False
    slot: int | None = None   # HFS+: its position in libfshfs's list (None: the resource fork, or Finder information)
    stored: str | None = None   # HFS+: the attribute's name where it is listed under another (_beside)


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
    note: str | None = None         # what is odd in it: HFS+'s other names of folders, or of files not found
    embedded: bytes | None = None
    streams: list = field(default_factory=list)   # XattrStream: extended attributes and the resource fork
    flags: int = 0                  # as lstat's st_flags (flag_names)
    uid: int | None = None
    gid: int | None = None


HFS_NOT_SET = datetime(1904, 1, 1, tzinfo=timezone.utc)     # a date of 0


HFS_NOT_SET = datetime(1904, 1, 1, tzinfo=timezone.utc)     # a date of 0


def _ns(value) -> int | None:
    """An HFS+ catalog date in nanoseconds; None for 0, with which macOS says that there is none (it shows such a date as
    1970, and writes 0 for that very second)."""
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)  # HFS+ catalog dates are UTC; libfshfs returns naive
        if value == HFS_NOT_SET:
            return None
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


def _unread(reader, path: str, exc: Exception) -> None:
    """A directory the reader could not list: a problem to log, and a gap the index keeps (reader.unreadable)."""
    _note(reader.problems, f"unreadable directory {path}: {words(exc)}")
    reader.unreadable[path] = reason(exc, f"{type(exc).__name__}: {words(exc)}"[:500])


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


def apfs_declared_size(fh) -> int:
    """An APFS container's size in bytes by its superblock (nx_block_size times nx_block_count, not yet checked)."""
    copy = getattr(fh, "cdexp_nx", None)
    if copy is not None:
        block_size, block_count = struct.unpack_from("<IQ", copy[1], 36)
        return block_size * block_count
    fh.seek(36)
    block_size, block_count = struct.unpack("<IQ", fh.read(12))
    return block_size * block_count


NX_LOOK_IN = 64 << 10       # bytes from an APFS container's start in which a checkpoint's superblock is looked for


def apfs_superblock_copy(fh) -> tuple[int, bytes] | None:
    """(where, the block) of the newest superblock of a container among its first checkpoints, for one whose block 0, which
    is a copy of the newest of all, is damaged. Its checksum holds, and it is where its own numbers have it, the last block
    of its checkpoint: one of a partition further on is not taken for this volume's."""
    from dissect.apfs.util import fletcher64

    def read(at: int, size: int) -> bytes | None:
        try:
            fh.seek(at)
            return fh.read(size)
        except OSError as exc:
            if damage(exc) is None:
                raise
            return None

    window = read(4096, NX_LOOK_IN)
    if window is None:                                  # a bad sector among them: the other blocks, one by one
        window = b"".join((read(at, 4096) or b"").ljust(4096, b"\0") for at in range(4096, 4096 + NX_LOOK_IN, 4096))
    best = None
    for at in range(0, len(window) - 4096 + 1, 4096):
        if window[at + 32:at + 36] != b"NXSB":
            continue
        size, = struct.unpack_from("<I", window, at + 36)
        blocks, first = struct.unpack_from("<I4xq", window, at + 104)
        index, length = struct.unpack_from("<II", window, at + 136)         # its checkpoint, in the ring of `blocks`
        place = at + 4096
        block = window[at:at + size]
        if size not in (4096, 8192, 16384, 32768, 65536) or len(block) < size or place % size or \
                not 0 < blocks < 1 << 31 or not length or place // size != first + (index + length - 1) % blocks or \
                fletcher64(block[8:]) != int.from_bytes(block[:8], "little"):
            continue
        xid, = struct.unpack_from("<Q", block, 16)
        if best is None or xid > best[0]:
            best = xid, place, block
    return best and best[1:]


def open_container(fh):
    """dissect.apfs's APFS of a container: with a checkpoint's superblock in block 0's place where the volume's listing
    found that one damaged (`cdexp_nx`: disk._apfs_volumes)."""
    from dissect.apfs import APFS

    copy = getattr(fh, "cdexp_nx", None)
    if copy is None:
        fh.seek(0)
        return APFS(fh)
    from .mftmirror import Patched

    container = APFS(Patched(fh, [(0, copy[1])]))
    container.fh = fh                                   # nothing asks for block 0 again
    return container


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
        with answered():        # libfshfs makes an error of its own of the source's
            data = self.entry.read_buffer_at_offset(n, self.pos) if n else b""
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)


# Of a file whose extended attributes cannot be read, as where the attributes file is damaged
ATTRIBUTES_ONLY = "its extended attributes could not be read, and are not listed: its size and contents are its catalog record's"
NO_ATTRIBUTES = "its extended attributes could not be read, nor its size and contents from its catalog record: they are not known"
NO_DECMPFS = ("marked as compressed, but the attribute that says how was not found or could not be read: its size and contents "
              "are not known")
FORK_READ = ("marked as compressed, but the attribute that says how was not found or could not be read: its size and contents "
             "are its data fork's")


class HfsFS:
    fs_type = "hfs"

    tells_no_answer = True      # `unreadable` has an unread.NoAnswer for a folder the source did not answer for

    def __init__(self, fh):
        try:
            import pyfshfs
        except ImportError:
            raise AppleError('HFS+ needs libfshfs (pip install -e ".[apple]" in the checkout)') from None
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
        self.unreadable: dict[str, str] = {}   # path -> why, of directories that could not be listed
        self.root_entry = Entry("/", "", "dir", 0, 2)   # the root directory's own attributes (catalog ID 2)
        self._gap: OSError | None = None        # why the walk is short: the disk's source did not answer
        self._forks: dict[int, tuple | None] = {}       # files libfshfs refuses, read from their catalog records
        self._resource_forks: dict[int, tuple | None] = {}   # theirs, and those libfshfs would read wrongly
        self._no_attributes: dict[int, str] = {}        # those whose attributes are lost: NO_DECMPFS or NO_ATTRIBUTES
        self._from_fork: set[int] = set()               # those of them read from their catalog records
        self._cut: set[int] = set()                     # those with more than MAX_XATTRS attributes
        self._slots: dict[int, tuple[int, int]] = {}    # catalog ID -> (its folder's, its position there) (_file_entry)
        self._overflowing: set[int] = set()   # resource forks past their eighth extent: read here, not by libfshfs
        self._finder: dict[int, tuple[bytes, int | None]] = {}      # catalog ID -> its Finder information, date added
        self._flags: dict[int, int] = {}        # catalog ID -> its flags, of those with any
        self._links, self._linked = HfsLinks(), []
        damaged = [0]
        try:
            self.compressed, self._overflowing, self._finder = hfs_catalog_facts(fh, damaged, self._links, self._flags)
        except (AppleError, OSError, struct.error) as exc:
            if isinstance(exc, BTreeDamaged):
                self._names_missing(f"the catalog, which lists the volume's files, is damaged ({exc})")
            self.compressed = None   # every attribute is then listed, as `xattr -l` would show a file not compressed
            _note(self.problems, f"which files are compressed is unknown ({exc}): their decmpfs attribute and resource "
                                 f"fork are listed")

        try:
            self._links.look_for_attributes(fh)
        except (AppleError, OSError, struct.error) as exc:
            _note(self.problems, f"whether hard links have attributes of their own is unknown ({exc}): only those of the "
                                 f"files they are names of are listed")

        if damaged[0]:
            self._names_missing(f"{damaged[0]} records of the catalog, which lists the volume's files, are damaged")

    def _names_missing(self, why: str) -> None:
        """libfshfs passes damaged records by without a word: which folders they were of is not known."""
        said = f"{why}: names can be missing from any folder"
        self.unreadable["/"] = IN_PART + said
        _note(self.problems, said)

    def _xattrs(self, fe, path: str, entry: Entry | None = None, forks: bool = True) -> list[XattrStream]:
        """The extended attributes macOS lists for a catalog entry, and its resource fork. A file with a decmpfs
        attribute that the catalog does not mark compressed is not compressed to macOS: both are listed, and its data
        is its data fork (empty: libfshfs refuses the file otherwise), not what libfshfs decompresses."""
        out = []
        finder, _ = self._finder.get(fe.identifier, (b"", None))
        if finder:                  # in the catalog record, not among the attributes: listed as macOS lists it
            out.append(XattrStream(FINDER_INFO, len(finder)))
        try:
            count = min(fe.number_of_extended_attributes, MAX_XATTRS)
            names = []
            for i in range(count):
                attribute = fe.get_extended_attribute(i)
                names.append((attribute.name or "", attribute.size or 0, i))
            compressed = self.compressed is not None and fe.identifier in self.compressed
            if not compressed and entry is not None and any(name == DECMPFS for name, _, _ in names):
                entry.size, entry.embedded = 0, b""
            cut = fe.number_of_extended_attributes > MAX_XATTRS
            if cut and entry is not None:
                self._cut.add(entry.ref)
            unfound = compressed and not any(name == DECMPFS for name, _, _ in names)
            if unfound and entry is not None and not (cut and entry.size):      # (libfshfs found it past those listed)
                self._no_attributes[entry.ref] = NO_DECMPFS
            # The names of the catalog's own two are never written to the attributes file by macOS: an attribute there
            # under one would hide it, or be hidden, so it is listed beside it (as a second one of any name is)
            taken, hidden = {FINDER_INFO, RESOURCE_FORK}, False
            for name, size, i in names:
                if compressed and name == DECMPFS and not hidden:
                    hidden = True
                    continue
                listed, stored = _xattr_name(name), None
                if listed in taken:
                    listed, stored = _beside(listed, taken), listed
                    _note(self.problems, f"{path}: the attributes file holds an attribute named {stored}, which "
                                         f"macOS keeps elsewhere, or a second one of that name: listed as {listed}")
                taken.add(listed)
                out.append(XattrStream(listed, size, slot=i, stored=stored))
            if forks and (not compressed or cut and unfound) and fe.has_resource_fork():
                fork = fe.get_resource_fork()
                if fork.size:
                    out.append(XattrStream(RESOURCE_FORK, fork.size))
        except Exception as exc:
            _note(self.problems, f"unreadable extended attributes of {path}: {words(exc)}")
            if entry is not None and entry.kind != "dir":
                marked = self.compressed is not None and entry.ref in self.compressed
                self._no_attributes[entry.ref] = NO_DECMPFS if marked else NO_ATTRIBUTES
        return out

    def describe(self) -> str:
        return "HFS+" + (f", label {self.label!r}" if self.label else "")

    def entries(self) -> list[Entry]:
        # One unreadable catalog record (or directory) is counted and skipped, never the end of the walk. One that the
        # disk's source did not give (after more tries) leaves its directory listed in part, and said so.
        if self._entries is None:
            out: list[Entry] = []
            root = self.volume.get_root_directory()
            for kept in (self._no_attributes, self._from_fork, self._cut, self._forks, self._by_ref, self._slots):
                kept.clear()                        # of a walk before this one, which the source did not answer
            stack = [("/", root)]
            seen = set()
            from .index import Retried

            tried = Retried()
            try:
                self.root_entry.streams = tried(lambda: self._xattrs(root, "/"))
            except OSError as exc:
                self.root_entry.streams = []
                _unread(self, "/", exc)
                self._gap = unanswered(exc)
            while stack:
                path, directory = stack.pop()
                try:
                    count = tried(lambda: directory.number_of_sub_file_entries)
                except Exception as exc:
                    _unread(self, path, exc)
                    self._gap = self._gap or unanswered(exc)
                    continue
                for i in range(count):
                    try:
                        entry, fe, refused = tried(lambda: self._entry_at(directory, i, path))
                    except Exception as exc:
                        if unanswered(exc) and path not in self.unreadable:
                            _unread(self, path, exc)
                            self._gap = self._gap or unanswered(exc)
                        _note(self.problems, f"unreadable entry {i} of {path}: {exc}")
                        continue
                    if refused:
                        self._forks[entry.ref] = None   # filled in from the catalog after the walk
                    out.append(entry)
                    own = fe.get_link_identifier() or entry.ref
                    if own in self._links.names:
                        self._linked.append((entry, own))
                    if self._by_ref.setdefault(entry.ref, entry) is entry:
                        self._slots[entry.ref] = (directory.identifier, i)
                    if entry.kind == "dir" and entry.ref not in seen:
                        seen.add(entry.ref)
                        stack.append((entry.path, fe))
            if self._forks or self._overflowing:
                self._read_forks(out)
            self._read_links()
            for entry in out if self._cut else ():
                if entry.ref in self._cut:
                    entry.note = "; ".join(filter(None, [entry.note, f"more than {MAX_XATTRS:,} extended attributes: the rest "
                                                                     f"are not listed"]))
            for entry in out if self._no_attributes else ():
                if entry.ref in self._no_attributes and entry.kind != "dir":
                    entry.note = "; ".join(filter(None, [entry.note, self._lost_said(entry.ref)]))
            self._entries = out
        return self._entries

    def _read_links(self) -> None:
        """What each name of a file or folder with several is a name of, where libfshfs did not find it."""
        left = MAX_LINK_STREAMS
        for entry, own in self._linked:
            start, number = self._links.names[own]
            ref = self._links.kept.get((start, number))
            if own in self._links.own:
                size, block = self._links.own[own]
                entry.note = (f"marked as another name (a hard link) of {start}{number} in the volume's private folder, but "
                              f"its own record holds {size:,} bytes, from the volume's block {block}: "
                              + ("those are what is given here" if entry.ref == own else "what is given here is "
                                 f"{start}{number}'s, not those"))
                continue
            # what the entry itself holds too: two records of a crafted catalog can have one ID
            mine = entry.ref == own and (entry.kind != "file" or entry.size or entry.runs or entry.embedded or any(
                s.name != FINDER_INFO and (start, s.name) != ("dir_", RESOURCE_FORK) for s in entry.streams))
            if mine or own in self._links.more:
                entry.note = (f"marked as another name (a hard link) of {start}{number} in the volume's private folder, but "
                              f"it has data or attributes of its own, or is marked compressed, as no link is: "
                              + ("what is given here is its own" if entry.ref == own else f"what is given here is "
                                 f"{start}{number}'s, not what they hold"))
                continue
            if not self._links.dated(own):
                entry.note = ("a hard link, but not dated as macOS and Linux date one: they show an empty file of its own "
                              "here")
            if ref == entry.ref:        # as macOS marks them: libfshfs went by the number
                continue
            target = self._by_ref.get(ref)
            odd = f"{entry.note}; " if entry.note else ""
            if target is not None and target.kind == "dir" and start == "dir_":
                entry.kind, entry.link = "symlink", target.path         # not walked again: Time Machine's are many
                entry.note = (f"{odd}another name (a hard link, as Time Machine makes) of the folder that the volume keeps at "
                              f"{target.path}: what it holds is listed there")
                continue
            if target is None or target.kind == "dir" or start == "dir_":
                if ref is None and entry.ref == number:
                    continue            # libfshfs found a file of that ID, which is not in the private folder
                what = "folder" if start == "dir_" else "file"
                entry.note = (f"{odd}another name (a hard link) of the {what} that the volume keeps as {start}{number} in its "
                              f"private folder, which is not found there: what it holds is not known")
                continue
            for name in ("kind", "size", "ref", "runs", "btime", "mtime", "ctime", "atime", "link", "attributes",
                         "embedded", "streams", "added", "flags", "uid", "gid"):
                setattr(entry, name, getattr(target, name))
            left -= len(entry.streams)
            if left < 0:
                entry.streams = []
                _note(self.problems, f"over {MAX_LINK_STREAMS:,} attributes of files with several names: those of "
                                     f"{entry.path} are listed under their name in the private folder only")
        self._linked = []

    def _entry_at(self, directory, i: int, path: str):
        """(entry, libfshfs's file entry, whether libfshfs refuses its data) of the `i`th in a directory."""
        fe = directory.get_sub_file_entry(i)
        name = escape_component(escape_lone_surrogates(fe.name or ""))
        mode = fe.file_mode
        kind = _kind(mode)
        entry = Entry(_join(path, name), name, kind, 0, fe.identifier,
                      btime=_ns(fe.creation_time), mtime=_ns(fe.modification_time),
                      ctime=_ns(fe.entry_modification_time), atime=_ns(fe.access_time), attributes=mode)
        entry.added = self._finder.get(entry.ref, (b"", None))[1]
        entry.flags = self._flags.get(entry.ref, 0)
        entry.uid, entry.gid = fe.owner_identifier, fe.group_identifier
        if entry.ref not in self._by_ref:               # (two records of a crafted catalog can have one ID)
            self._no_attributes.pop(entry.ref, None)    # of a try that the source did not answer
        refused = False
        if kind != "dir":
            try:
                entry.size = fe.size or 0
            except Exception:
                # libfshfs refuses a file with a decmpfs attribute and data in its data fork; one the
                # catalog does not mark compressed is plain data to macOS: read from the catalog after the walk
                if kind != "file" or self.compressed is None or fe.identifier in self.compressed:
                    raise
                refused = True
        if kind == "symlink":
            entry.streams = self._xattrs(fe, entry.path, entry)
            if entry.ref in self._no_attributes:        # libfshfs has no target for it then: read with the forks
                return entry, fe, True
            entry.link = fe.symbolic_link_target
            return entry, fe, False
        elif kind == "file" and not refused:
            try:
                entry.runs = [fe.get_extent(e)[:2] for e in range(fe.number_of_extents)]
            except Exception:   # a compressed file (decmpfs) has no data extents: read through
                entry.runs = []  # libfshfs, which decompresses it, with no prefetch ranges
        entry.streams = self._xattrs(fe, entry.path, None if refused else entry, forks=not refused)
        # libfshfs gives a file whose attributes it could not read 0 bytes, with no word: its catalog record has its size
        # nor does it tell of the resource fork of one with a decmpfs attribute that is not marked compressed (`embedded`)
        return entry, fe, refused or entry.ref in self._no_attributes or entry.embedded is not None

    def _read_forks(self, entries: list[Entry]) -> None:
        """Size and runs of the files libfshfs refused, from their catalog records' data forks, and of the resource
        forks that continue in the extents overflow file (which libfshfs reads wrongly)."""
        wanted = set(self._forks) | self._overflowing
        try:
            forks = hfs_data_forks(self.fh, wanted)
        except (AppleError, OSError, struct.error) as exc:
            forks = {}
            _note(self.problems, f"catalog unreadable for {len(wanted)} files: {exc}")
        for entry in entries:
            if entry.ref in self._overflowing and entry.ref not in self._forks:
                resource = (forks.get(entry.ref) or (None, None))[1]
                if resource is not None:
                    self._resource_forks[entry.ref] = resource
                elif any(s.name == RESOURCE_FORK for s in entry.streams):
                    self._resource_forks[entry.ref] = None   # not read wrongly through libfshfs either
                    _note(self.problems, f"{entry.path}: resource fork extents not all found; not read")
                continue
            if entry.ref not in self._forks:
                continue
            entry.embedded = None       # its data fork is read from the catalog too, or is said not to be
            listed = next((s for s in entry.streams if s.name == RESOURCE_FORK), None)
            if listed is not None:      # never read through libfshfs, which reads some wrongly: from here on, or not at all
                self._resource_forks[entry.ref] = None
            both = forks.get(entry.ref)
            if both is None:
                _note(self.problems, f"{entry.path}: no data fork in the catalog; its data is not read")
                continue
            data_fork, resource = both
            if resource is None:
                _note(self.problems, f"{entry.path}: resource fork extents not all found; not read")
            elif resource[0]:   # libfshfs refuses the resource fork too; listed as on any file
                if listed is None:
                    entry.streams.append(XattrStream(RESOURCE_FORK, resource[0]))
                else:
                    listed.size = resource[0]
                self._resource_forks[entry.ref] = resource
            if data_fork is None:
                _note(self.problems, f"{entry.path}: data fork extents not all found; its data is not read")
                continue
            lost = self._no_attributes.get(entry.ref)
            if lost == NO_DECMPFS and not data_fork[0]:         # as every compressed file's: not that it is empty
                continue
            entry.size = data_fork[0]
            entry.runs, self._forks[entry.ref] = data_fork[1], data_fork
            if lost:
                self._from_fork.add(entry.ref)
                if entry.kind == "symlink":
                    self._find_target(entry)

    def _find_target(self, entry: Entry) -> None:
        """Where a symlink leads, from its data fork. One that cannot be read costs no other entry."""
        from .index import Retried
        from .optical import RunStream

        size, runs = self._forks[entry.ref]
        try:
            raw = Retried()(lambda: RunStream(self.fh, runs, size).read(min(size, 1024)))       # (macOS's PATH_MAX)
        except Exception as exc:
            _note(self.problems, f"{entry.path}: where it leads could not be read: {words(exc)}")
            if unanswered(exc) is not None:
                _unread(self, entry.path.rpartition("/")[0] or "/", exc)
                self._gap = self._gap or unanswered(exc)
            return
        entry.link = escape_lone_surrogates(raw.rstrip(b"\0").decode("utf-8", "surrogateescape")) or None

    def _lost_said(self, ref: int) -> str:
        """What is said of a file whose attributes are lost."""
        lost = self._no_attributes[ref]
        if ref not in self._from_fork:
            return lost
        return FORK_READ if lost == NO_DECMPFS else ATTRIBUTES_ONLY

    @account.made_again()       # what the walk did not get elsewhere on the volume is no loss to an entry that is found
    def entry(self, ref: int) -> Entry:
        self.entries()
        found = self._by_ref.get(ref)
        if found is None:
            gap, self._gap = self._gap, None
            if gap is not None:         # it may be in what the source did not give: walked again when next asked for
                self._entries = None
                self.unreadable.clear()
                raise gap
            raise AppleError(f"no catalog entry {ref}")
        return found

    def _file_entry(self, ref: int):
        """libfshfs's file entry of a catalog ID. Its own search by ID (20260922) misses the root folder's
        entries in the catalog node before one that starts with the hard links' private folder (macOS names it with four
        NULs first, which HFS+ sorts last), so files listed could not be read. Found then as the walk found it: each
        folder's entry by its position, from the root down."""
        try:
            return self.volume.get_file_entry_by_identifier(ref)
        except Exception:
            self.entries()
            way, at = [], ref
            while at in self._slots and len(way) <= len(self._slots):
                at, position = self._slots[at]
                way.append(position)
            root = self.volume.get_root_directory()
            if at != root.identifier or not way:
                raise
            found = root
            for position in reversed(way):
                found = found.get_sub_file_entry(position)
            if found.identifier != ref:
                raise
            return found

    @answered()
    def open(self, entry: Entry):
        if entry.embedded is not None:   # a decmpfs attribute on a file not marked compressed: its empty data fork
            return io.BytesIO(entry.embedded)
        if entry.ref in self._forks:      # one libfshfs refuses: its data fork, read from the catalog's extents
            fork = self._forks[entry.ref]
            if fork is None:
                raise AppleError(f"{entry.path}: {self._lost_said(entry.ref)}" if entry.ref in self._no_attributes else
                                 f"{entry.path}: data fork not readable (see the volume's problems)")
            from .optical import RunStream

            return RunStream(self.fh, fork[1], fork[0])
        fe = self._file_entry(entry.ref)
        return _LibyalFile(fe, entry.size)

    @answered()
    def open_stream(self, entry: Entry, name: str):
        """An extended attribute's value, or the resource fork (com.apple.ResourceFork), read like a file's data: the
        one listed, by its position, and only while it still has the size listed."""
        found = next((s for s in entry.streams if s.name == name), None)
        if found is None and entry.path in self.unreadable and self._gap is not None:
            raise self._gap         # the attributes of the root, which the source did not give
        if found is None:
            raise AppleError(f"no extended attribute named {name!r}")
        if found.slot is None and name == FINDER_INFO:
            return io.BytesIO(self._finder[entry.ref][0])
        if found.slot is None and entry.ref in self._resource_forks:   # from the catalog (see _read_forks)
            from .optical import RunStream

            if self._resource_forks[entry.ref] is None:
                raise AppleError(f"{entry.path}: resource fork not readable (see the volume's problems)")
            size, runs = self._resource_forks[entry.ref]
            if size != found.size:
                raise AppleError(f"{entry.path}: resource fork is not the one listed")
            return RunStream(self.fh, runs, size)
        try:
            fe = (self.volume.get_root_directory() if entry is self.root_entry
                  else self._file_entry(entry.ref))
            if found.slot is None:
                stream = fe.get_resource_fork() if fe.has_resource_fork() else None
            else:
                stream = fe.get_extended_attribute(found.slot)
                if _xattr_name(stream.name or "") != (found.stored or name):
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
        import dissect.apfs  # noqa: F401
    except ImportError:
        return [(0, "", 'APFS needs dissect.apfs (pip install -e ".[apple]" in the checkout)', False, None)]
    fh.seek(0)
    container = open_container(fh)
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


MAX_SNAPSHOTS = 1 << 12   # snapshots listed of one volume (macOS keeps at most a few hundred)


def _snapshots(volume) -> list:
    """dissect's Snapshots of an APFS volume, oldest (lowest transaction) first, at most MAX_SNAPSHOTS."""
    import itertools

    from dissect.apfs.c_apfs import c_apfs
    from dissect.apfs.cursor import Cursor
    from dissect.apfs.objects.fs import Snapshot
    from dissect.apfs.util import parse_fs_object_key

    if not volume.object.apfs_snap_meta_tree_oid:
        return []
    found = []
    for key, value in itertools.islice(Cursor(volume.snap_meta_tree).walk(), 4 * MAX_SNAPSHOTS):
        xid, kind = parse_fs_object_key(key)
        if kind == c_apfs.APFS_TYPE.SNAP_METADATA:
            found.append(Snapshot(volume, xid, value))
            if len(found) == MAX_SNAPSHOTS:
                break
    return sorted(found, key=lambda s: s.xid)


def apfs_snapshots(fh, index: int) -> list[tuple[int, str, int | None, int]]:
    """(number from 1, oldest first; name; creation time in ns since 1970 or None; transaction) of each snapshot of
    volume `index` of an APFS container. The list is not encrypted, so a locked volume's snapshots are listed too."""
    volume = list(open_container(fh).volumes)[index]
    out = []
    for n, snap in enumerate(_snapshots(volume), 1):
        try:
            name = escape_lone_surrogates(snap.name)
        except UnicodeDecodeError:
            name = escape_lone_surrogates(snap.value.name.rstrip(b"\0").decode("utf-8", "surrogateescape"))
        out.append((n, name, snap.value.create_time or None, snap.xid))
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
    try:
        verified = any(kek.verify() for kek in keks)
    except Exception as exc:
        raise AppleError(f"a damaged APFS keybag: {exc}") from None
    if keks and not verified:
        # A record wrapped in software carries an HMAC its own salt checks (macOS's diskutil and hdiutil write these).
        # FileVault on a Mac with Apple silicon or a T2 chip, a virtual Mac's included, wraps them with a key of its
        # Secure Enclave: none checks, and neither the password nor the recovery key unwraps one from the disk alone.
        raise AppleError("an encrypted APFS volume whose keys are tied to the Mac that encrypted it (its Secure "
                         "Enclave): neither its password nor its recovery key unlocks it from the disk alone")
    from . import fastcrypto

    fastcrypto.patch()   # native AES-XTS for dissect's cipher: about 190 MiB/s here, against 10 without
    try:
        volume.unlock(password)
    except Exception:   # dissect's own text could hold nothing secret, but the cause is always this one
        raise ApfsWrongPassword("the password does not unlock this APFS volume") from None


def _apfs_ns(value: int) -> int:
    """An APFS time as macOS reads it: Apple's specification calls it unsigned, but macOS writes a time before 1970 as
    a negative number (read as unsigned, 1969 was shown as 2554)."""
    return value - (1 << 64) if value >> 63 else value


class ApfsFS:
    fs_type = "apfs"

    def __init__(self, fh, index: int, password: str | None = None, snapshot: int | None = None):
        """Volume `index` of the container, or its snapshot number `snapshot` (from 1, oldest first): the volume as it
        was then, read through its object map at the snapshot's transaction."""
        try:
            import dissect.apfs  # noqa: F401
        except ImportError:
            raise AppleError('APFS needs dissect.apfs (pip install -e ".[apple]" in the checkout)') from None
        from . import apfsfix

        apfsfix.patch()   # dissect.apfs 1.1 misreads a read that crosses from one extent into the next
        from . import applecompress

        applecompress.patch()   # LZVN and LZFSE through Apple's library (60x dissect.util's), where installed
        from . import lzbitmapfix

        lzbitmapfix.patch()   # dissect.util's LZBITMAP decoder: a bare StopIteration, and output past a chunk's end
        from . import apfsfast

        apfsfast.patch()   # B-tree lookups: cached nodes, struct instead of cstruct (a walk 4x faster)
        fh.seek(0)
        try:
            self.container = open_container(fh)
            self.volume = list(self.container.volumes)[index]
        except Exception as exc:
            raise AppleError(f"not a readable APFS volume: {exc}") from None
        self.encrypted = bool(self.volume.is_encrypted)
        if self.encrypted:
            if password is None:
                raise ApfsLocked("an encrypted APFS volume (FileVault): locked")
            unlock_apfs(self.volume, password)
        if snapshot is not None:
            try:
                snaps = _snapshots(self.volume)
                if not 1 <= snapshot <= len(snaps):
                    raise AppleError(f"no snapshot {snapshot} (it has {len(snaps)})")
                live, self.volume = self.volume, snaps[snapshot - 1].open()
            except AppleError:
                raise
            except Exception as exc:
                raise AppleError(f"snapshot {snapshot} not readable: {exc}") from None
            self.volume._cipher = live._cipher     # the snapshot's data is encrypted with the volume's key
        self._live_omap = live.object.apfs_omap_oid if snapshot is not None else None
        self.snapshot = snapshot
        self.fh, self.index = fh, index
        self.label = escape_lone_surrogates(self.volume.name or "")
        self._entries: list[Entry] | None = None
        self._by_ref: dict[int, Entry] = {}
        self.problems: list[str] = []
        self.unreadable: dict[str, str] = {}   # path -> why, of directories that could not be listed
        self.root_entry = Entry("/", "", "dir", 0, 2)   # the root directory's own attributes (inode 2)

    def _records(self, node) -> list:
        """An inode's extended attributes (dissect XAttr), at most MAX_XATTRS records read: dissect's own node.xattr
        reads them all first, and its node.size does too."""
        import itertools

        from dissect.apfs.c_apfs import c_apfs
        from dissect.apfs.objects.fs import XAttr

        records = itertools.islice(self.volume._records(node.oid, c_apfs.APFS_TYPE.XATTR), MAX_XATTRS)
        out = []
        for _, key, value in records:
            attr = XAttr(node, key, value)
            # dissect's name decodes strictly: an attribute name that is not UTF-8 raised from every lookup by name,
            # the firmlink's outside any try, and ended the folder's listing (the engineering review's D-507). Its
            # bytes are kept as surrogates, listed escaped as names are
            attr.__dict__["name"] = bytes(attr.key.name).decode("utf-8", "surrogateescape").rstrip("\x00")
            out.append(attr)
        return out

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
            _note(self.problems, f"unreadable extended attributes of {path}: {words(exc)}")
        return out

    def describe(self) -> str:
        role = getattr(self.volume, "role", None)
        return (f"APFS volume {self.label!r}" + (f" (role {role})" if role else "")
                + (f", snapshot {self.snapshot}" if self.snapshot is not None else "")
                + (", encrypted (FileVault), unlocked" if self.encrypted else ""))

    def entries(self) -> list[Entry]:
        # A directory record whose inode is missing (or any unreadable record) is counted and skipped.
        if self._entries is None:
            # the object map and file system tree, a level per batch, before the walk, which asks for what this does not get
            with account.made_again(), contextlib.suppress(Exception):
                from .planners import apfs_metadata

                apfs_metadata(self.fh, self.container, self.volume, self._live_omap)
            out: list[Entry] = []
            root = self.volume.get("/")
            self.root_entry.streams = self._xattrs(root, "/")
            stack = [("/", root)]
            seen = set()
            elsewhere: list[str] = []       # folders whose files are not all on this disk
            from .index import Retried

            tried = Retried()
            while stack:
                path, directory = stack.pop()
                if getattr(directory, "bsd_flags", 0) & SF_DATALESS:
                    elsewhere.append(path)
                try:
                    records = tried(lambda: list(directory.iterdir()))
                except Exception as exc:
                    _unread(self, path, exc)
                    continue
                for de in records:
                    try:
                        entry, node = tried(lambda: self._entry_of(de, path))
                    except Exception as exc:
                        if unanswered(exc) and path not in self.unreadable:
                            _unread(self, path, exc)
                        _note(self.problems, f"unreadable entry in {path}: {exc}")
                        continue
                    out.append(entry)
                    self._by_ref.setdefault(entry.ref, entry)
                    if entry.kind == "dir" and de.file_id not in seen:
                        seen.add(de.file_id)
                        stack.append((entry.path, node))
            for path in elsewhere:          # after those that are damaged: the index keeps the names of the first ones
                if path not in self.unreadable:
                    self.unreadable[path] = IN_PART + FOLDER_NOT_HERE
            if elsewhere:
                _note(self.problems, f"{len(elsewhere)} folder{'s' if len(elsewhere) > 1 else ''} (the first: {elsewhere[0]}) "
                                     f"can have files that are not on this disk and not listed: {FOLDER_NOT_HERE}")
            self._entries = out
        return self._entries

    def _entry_of(self, de, path: str) -> tuple:
        """(entry, dissect's inode) of a directory record."""
        name = escape_component(escape_lone_surrogates(de.name))
        node = self.volume.inode(de.file_id)
        mode = getattr(node, "mode", None)
        kind = _kind(mode)
        child = _join(path, name)
        xattrs = self._records(node)
        # The inode's own nanoseconds (dissect's datetimes keep microseconds, and a float lost more)
        times = node.inode
        entry = Entry(child, name, kind, 0 if kind == "dir" else self._size(node, xattrs), de.file_id,
                      btime=_apfs_ns(times.create_time), mtime=_apfs_ns(times.mod_time),
                      ctime=_apfs_ns(times.change_time), atime=_apfs_ns(times.access_time),
                      attributes=mode)
        # When the name was put in this folder (the directory record's date_added): created, copied
        # or moved here. No API sets it, so it keeps the real time when the four above are forged.
        entry.added = _apfs_ns(de.value.date_added) or None
        entry.flags = getattr(node, "bsd_flags", 0)
        entry.uid, entry.gid = times.owner, times.group
        if kind == "symlink":
            try:   # the target is APFS's own attribute (dissect's readlink reads them all)
                target = next(x for x in xattrs if x.name == "com.apple.fs.symlink")
                raw = target.open().read(MAX_LINK).rstrip(b"\0")
                entry.link, entry.size = raw.decode("utf-8", "surrogateescape"), len(raw)       # the size as macOS gives it
            except Exception:
                pass
        if kind == "dir":   # a firmlink (macOS 10.15+): this folder of the system volume is one of Data's
            target = next((x for x in xattrs if x.name == FIRMLINK), None)
            if target is not None:
                try:
                    entry.firmlink = target.open().read(MAX_LINK).decode("utf-8", "surrogateescape").rstrip("\x00")
                except Exception as exc:
                    _note(self.problems, f"unreadable firmlink of {child}: {exc}")
        entry.streams = self._xattrs(node, child, xattrs)
        return entry, node

    def entry(self, ref: int) -> Entry:
        self.entries()
        found = self._by_ref.get(ref)
        if found is None:
            raise AppleError(f"no inode {ref}")
        return found

    def open(self, entry: Entry):
        return _open_data(self.volume.inode(entry.ref))

    def open_ref(self, ref: int):
        """A file's data by the inode number the index recorded for it, as open() reads it, without first walking
        the whole volume as entry() does (30 s for each volume of a macOS 27 VM)."""
        if not 0 < ref < OID_LIMIT:
            raise AppleError(f"no inode {ref}")
        try:
            return _open_data(self.volume.inode(ref))
        except AppleError:
            raise
        except Exception as exc:
            raise AppleError(f"inode {ref} not readable: {str(exc)[:200]}") from None

    def open_stream(self, entry: Entry, name: str):
        """An extended attribute's value (com.apple.ResourceFork: the resource fork), read like a file's data."""
        found = next((s for s in entry.streams if s.name == name), None)
        if found is None:
            raise AppleError(f"no extended attribute named {name!r}")
        return self.open_stream_ref(entry.ref, name)

    def open_stream_ref(self, ref: int, name: str):
        """An extended attribute by its inode number and its name as listed, as open_stream() reads it, without first
        walking the whole volume (`quarantine` on a macOS 27 VM: 31 s, nearly all of it that walk)."""
        if not 0 < ref < OID_LIMIT:
            raise AppleError(f"no inode {ref}")
        try:
            x = self._listed_xattrs(self.volume.inode(ref)).get(name)
            if x is not None:
                return x.open()
        except Exception as exc:
            raise AppleError(f"extended attribute {name!r} unreadable: {exc}") from None
        raise AppleError(f"no extended attribute named {name!r}")


# -- the Mac as it boots: the system volume with the Data volume at its firmlinks --------------------------------

DATA_TAG = 1 << 62    # merged view: a Data volume entry shown at a firmlink, its inode number with this bit
MOUNT_TAG = 1 << 61   # merged view: a Data volume entry shown under /System/Volumes/Data
DATA_MOUNT = "/System/Volumes/Data"
OID_LIMIT = 1 << 60   # APFS object IDs, inode numbers among them, are 60 bits (OBJ_ID_MASK): below both tags


def apfs_groups(fh) -> list[tuple[int, int]]:
    """(system volume, Data volume) indexes of each macOS install in an APFS container: a System-role and a
    Data-role volume sharing a volume group ID (macOS 10.15 and later)."""
    systems, datas = {}, {}
    for i, volume in enumerate(open_container(fh).volumes):
        o = volume.object
        group = bytes(o.apfs_volume_group_id)
        if group == bytes(16):
            continue
        if o.apfs_role == 0x1:     # APFS_VOL_ROLE_SYSTEM
            systems.setdefault(group, i)
        elif o.apfs_role == 0x40:  # APFS_VOL_ROLE_DATA
            datas.setdefault(group, i)
    return sorted((systems[g], datas[g]) for g in systems if g in datas)


class MergedMacFS:
    """What macOS shows at / once booted: the system volume as it boots (its newest com.apple.os.update snapshot, the
    live volume if it has none), each folder of it that is a firmlink replaced by the Data volume's folder it names,
    and the whole Data volume under /System/Volumes/Data. Files read through the volume that holds them; a Data entry's
    inode number carries DATA_TAG (at a firmlink) or MOUNT_TAG (under /System/Volumes/Data), so every entry has its
    own reference."""

    def __init__(self, fh, system: int, data: int, password: str | None = None):
        boot = None
        try:
            boot = max((n for n, name, _, _ in apfs_snapshots(fh, system) if name.startswith("com.apple.os.update-")),
                       default=None)
        except Exception:
            pass
        self.system = ApfsFS(fh, system, snapshot=boot)
        self.data = ApfsFS(fh, data, password=password)
        self.boot_snapshot = boot
        self.label = self.system.label
        self.encrypted = self.data.encrypted
        self.problems: list[str] = []
        self.unreadable: dict[str, str] = {}   # path -> why, of directories that could not be listed
        self._entries: list[Entry] | None = None
        self._by_ref: dict[int, tuple] = {}   # merged ref -> (reader, the entry as it knows it, the merged entry)
        self.firmlinks: dict[str, str] = {}   # system path -> Data path
        self.root_entry = self.system.root_entry

    def describe(self) -> str:
        boot = f" (snapshot {self.boot_snapshot})" if self.boot_snapshot else ""
        return (f"macOS as it boots: APFS volume {self.system.label!r}{boot} with {self.data.label!r} at its "
                f"{len(self.firmlinks) or 'firmlinked'} folders and at {DATA_MOUNT}")

    def entries(self) -> list[Entry]:
        if self._entries is not None:
            return self._entries
        import copy

        system, data = self.system.entries(), self.data.entries()
        self.problems = [f"system volume: {p}" for p in self.system.problems] + \
            [f"Data volume: {p}" for p in self.data.problems]
        by_path = {e.path: e for e in data}
        for e in system:
            target = getattr(e, "firmlink", None)
            if target is not None:
                target = "/" + target.strip("/")
                if target in by_path and by_path[target].kind == "dir":
                    self.firmlinks[e.path] = target
                else:
                    _note(self.problems, f"firmlink {e.path} names {target}, which the Data volume does not have")

        def under(path: str, folder: str) -> bool:
            return path == folder or path.startswith(folder + "/")

        def moved(e, path: str, tag: int):
            m = copy.copy(e)
            m.path, m.name, m.ref = path, path.rsplit("/", 1)[1], e.ref | tag
            self._by_ref[m.ref] = (self.data, e, m)
            return m

        for folder in self.firmlinks:   # empty on every system volume seen: anything there is hidden, as by macOS
            hidden = sum(1 for e in system if e.path.startswith(folder + "/"))
            if hidden:
                _note(self.problems, f"the firmlinked folder {folder} holds {hidden} entries on the system volume, "
                                     f"which macOS does not show (it shows the Data volume's); read them on the "
                                     f"system volume itself")
        out = []
        for e in system:   # the system volume, but what its firmlinks cover
            if any(under(e.path, f) for f in self.firmlinks) or under(e.path, DATA_MOUNT) and e.path != DATA_MOUNT:
                continue
            out.append(e)
            self._by_ref[e.ref] = (self.system, e, e)
        for folder, target in sorted(self.firmlinks.items()):
            for e in data:
                if under(e.path, target):
                    out.append(moved(e, folder + e.path[len(target):], DATA_TAG))
        # The directories either volume could not list, where the merged view shows them: the system volume's as
        # they are (but under a firmlink, which shows the Data volume's), the Data volume's under DATA_MOUNT and at
        # each firmlinked folder that shows them
        def of(volume: str, why: str) -> str:
            part = IN_PART if why.startswith(IN_PART) else ""       # it stays first: what tells a folder read in part
            return type(why)(f"{part}{volume}: {why[len(part):]}")

        self.unreadable = {p: of("system volume", why) for p, why in getattr(self.system, "unreadable", {}).items()
                           if not any(under(p, f) for f in self.firmlinks)}
        for p, why in getattr(self.data, "unreadable", {}).items():
            self.unreadable[DATA_MOUNT + ("" if p == "/" else p)] = of("Data volume", why)
            for folder, target in self.firmlinks.items():
                if under(p, target):
                    self.unreadable[folder + p[len(target):]] = of("Data volume", why)
        if not any(e.path == DATA_MOUNT for e in out):
            _note(self.problems, f"the system volume has no {DATA_MOUNT} folder; the Data volume is shown there anyway")
        for e in data:
            out.append(moved(e, DATA_MOUNT + e.path, MOUNT_TAG))
        self._entries = out
        return out

    def entry(self, ref: int) -> Entry:
        self.entries()
        found = self._by_ref.get(ref)
        if found is None:
            raise AppleError(f"no inode {ref}")
        return found[2]

    def origin(self, ref: int) -> tuple[str, int] | None:
        """(the volume, its own inode number) behind a merged entry, for `stat`."""
        self.entries()
        found = self._by_ref.get(ref)
        if found is None:
            return None
        reader, own, _ = found
        return (f"system volume {self.system.label!r}" if reader is self.system else f"Data volume {self.data.label!r}"), own.ref

    def owner(self, entry: Entry):
        """The reader that holds `entry`, and the entry as that reader knows it."""
        if entry.path == "/":
            return self.system, self.system.root_entry
        self.entries()
        reader, own, _ = self._by_ref[entry.ref]
        return reader, own

    def open(self, entry: Entry):
        reader, own = self.owner(entry)
        return reader.open(own)

    def open_ref(self, ref: int):
        """A file's data by its merged reference, as open() reads it. Before the merged listing is built, the reference
        names its volume itself (a tag: Data; none: the system volume) and the inode number below the tags, so the
        file is opened without walking both volumes first. A reference no real volume gives (an inode number of 60
        bits or more, or both tags) is looked up in the listing, as open() does."""
        direct = self._direct(ref)
        if direct is not None:
            return direct[0].open_ref(direct[1])
        reader, found = self.owner(self.entry(ref))
        return reader.open(found)

    def open_stream_ref(self, ref: int, name: str):
        """An extended attribute by its merged reference, as open_stream() reads it; the reference read as open_ref()
        reads it."""
        direct = self._direct(ref)
        if direct is not None:
            return direct[0].open_stream_ref(direct[1], name)
        reader, found = self.owner(self.entry(ref))
        return reader.open_stream(found, name)

    def _direct(self, ref: int):
        """(the volume, its own inode number) a merged reference names, before the merged listing is built; None for
        a reference no real volume gives, which is looked up in the listing."""
        own = ref & ~(DATA_TAG | MOUNT_TAG)
        if self._entries is None and 0 < own < OID_LIMIT and ref & (DATA_TAG | MOUNT_TAG) != DATA_TAG | MOUNT_TAG:
            return (self.system if own == ref else self.data), own
        return None

    def open_stream(self, entry: Entry, name: str):
        reader, own = self.owner(entry)
        return reader.open_stream(own, name)
