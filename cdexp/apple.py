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

    def describe(self) -> str:
        return "HFS+" + (f", label {self.label!r}" if self.label else "")

    def entries(self) -> list[Entry]:
        # One unreadable catalog record (or directory) is counted and skipped, never the end of the walk.
        if self._entries is None:
            out: list[Entry] = []
            stack = [("/", self.volume.get_root_directory())]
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
                        entry = Entry(child, name, kind, 0 if kind == "dir" else fe.size or 0, fe.identifier,
                                      btime=_ns(fe.creation_time), mtime=_ns(fe.modification_time),
                                      ctime=_ns(fe.entry_modification_time), atime=_ns(fe.access_time),
                                      attributes=mode)
                        if kind == "symlink":
                            entry.link = fe.symbolic_link_target
                        elif kind == "file":
                            entry.runs = [(fe.get_extent(e)[0], fe.get_extent(e)[1]) for e in range(fe.number_of_extents)]
                    except Exception as exc:
                        _note(self.problems, f"unreadable entry {i} of {path}: {exc}")
                        continue
                    out.append(entry)
                    self._by_ref.setdefault(entry.ref, entry)
                    if kind == "dir" and fe.identifier not in seen:
                        seen.add(fe.identifier)
                        stack.append((child, fe))
            self._entries = out
        return self._entries

    def entry(self, ref: int) -> Entry:
        self.entries()
        found = self._by_ref.get(ref)
        if found is None:
            raise AppleError(f"no catalog entry {ref}")
        return found

    def open(self, entry: Entry):
        fe = self.volume.get_file_entry_by_identifier(entry.ref)
        return _LibyalFile(fe, entry.size)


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
            stack = [("/", self.volume.get("/"))]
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
                        entry = Entry(child, name, kind, 0 if kind == "dir" else (node.size or 0), de.file_id,
                                      btime=_ns(node.btime), mtime=_ns(node.mtime), ctime=_ns(node.ctime),
                                      atime=_ns(node.atime), attributes=mode)
                    except Exception as exc:
                        _note(self.problems, f"unreadable entry in {path}: {exc}")
                        continue
                    if kind == "symlink":
                        try:
                            entry.link = node.readlink()
                        except Exception:
                            pass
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
