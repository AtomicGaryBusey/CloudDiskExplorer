"""UFS/FFS (the Unix File System / Berkeley Fast File System: FreeBSD's traditional root, pfSense and TrueNAS CORE
boot volumes, Solaris, and older Unix disks), UFS1 and UFS2, read through ``dissect.ffs``: the files and folders,
their times (including the birth time UFS2 keeps), mode and contents.

cdexp adapts dissect.ffs to the reader interface ``index._build_optical`` and ``files.open_entry`` share with the
other directory-walk file systems (``entries()``, ``entry(ref)``, ``open(entry)``). ``ref`` is the inode number,
which in UFS maps to a fixed on-disk inode location, so it is unique per inode and a read never returns another
inode's bytes; the walked inodes are kept for the read.
"""

from __future__ import annotations

import io
import lzma
import struct
import zlib
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from dissect.ffs.exceptions import Error as _DissectFfsError
from dissect.ffs.ffs import FFS, SBLOCKSEARCH
from dissect.util.stream import RunlistStream

from .names import escape_component
from .unread import EMPTY_INODE, IN_PART, NO_DOT, damage, reason, unanswered

if TYPE_CHECKING:
    from typing import BinaryIO

    from dissect.ffs.ffs import INode

MAX_ENTRIES = 10_000_000
MAX_DEPTH = 256
MAX_LINK = 4096
DIRBLK = 512                    # no directory entry crosses such a block (DIRBLKSIZ), or on Apple's UFS one of 1,024 bytes
MAX_FOLDER = 256 << 20          # bytes of one folder read: a crafted size is not
DELETED_REF = 1 << 40           # deleted names' refs start here: an inode number is 32 bits

_READ_ERRORS = (_DissectFfsError, NotImplementedError, OSError, ValueError, struct.error, EOFError, IndexError,
                KeyError, zlib.error, lzma.LZMAError)


GONE = "deleted: its directory entry names no inode any more, so nothing but the name is known"
TWICE = "another entry of this folder has the same name"


class UfsError(Exception):
    pass


@dataclass
class Entry:
    path: str
    name: str
    kind: str                     # file | dir | symlink | other
    size: int
    ref: int = 0                  # the inode number (a fixed on-disk inode location in UFS)
    runs: list = field(default_factory=list)
    btime: int | None = None
    mtime: int | None = None
    ctime: int | None = None
    atime: int | None = None
    link: str | None = None
    attributes: int | None = None  # the POSIX mode
    uid: int | None = None
    gid: int | None = None
    deleted: bool = False
    note: str | None = None


def is_ffs(fh: BinaryIO) -> bool:
    """True if a UFS1 or UFS2 superblock is at one of the standard locations (dissect.ffs's own check)."""
    for offset in SBLOCKSEARCH:
        try:
            if FFS.read_sb(fh, offset) is not None:
                return True
        except (OSError, ValueError, struct.error, EOFError):
            continue
    return False


def _time(node, name: str) -> int | None:
    """dissect.ffs's exact `<name>_ns`; its datetime goes through a float (dissect.util's from_unix_ns),
    which drops the nanoseconds and can lose a microsecond: 2024-05-06T07:08:09.123456789 came out .123457024."""
    value = getattr(node, f"{name}_ns")
    return (value or None) if name == "btime" else value     # UFS1 has no birth time: 0, as dissect has it


def _odd_inode(node) -> str:
    """What is wrong with the inode that a live name gives, "" for nothing: one of zeros was listed as an empty file."""
    named, held = getattr(node, "_type", None), (node.mode or 0) & 0o170000
    if not node.mode:
        return EMPTY_INODE
    return "its inode is damaged, or another file's: it is not of the type that its name says" if named and named != held else ""


class UfsFS:
    tells_no_answer = True      # `unreadable` has an unread.NoAnswer for what the source did not answer for

    def __init__(self, fh: BinaryIO):
        self.problems: list[str] = []
        self.unreadable: dict[str, str] = {}
        try:
            fh.seek(0)
            self.fs = FFS(fh)
            try:   # the inodes in use and the directories' blocks in parallel batches, before the walk (planners.py)
                from .planners import ufs_metadata

                ufs_metadata(self.fs)
            except Exception:
                pass
            self.run_unit = self.fs.fragment_size   # files.open_entry: runs in fragments from the volume's start
            root = self.fs.root
            self.root_entry = Entry("/", "", "dir", 0, root.inum, btime=_time(root, "btime"),
                                    mtime=_time(root, "mtime"),
                                    ctime=_time(root, "ctime"), atime=_time(root, "atime"), attributes=root.mode,
                                    uid=self._owner(root)[0], gid=self._owner(root)[1])
        except _READ_ERRORS as exc:
            raise UfsError(str(exc)) from exc
        self._root_inode = root
        self._by_ref: dict[int, Entry] = {root.inum: self.root_entry}
        self._inodes: dict[int, INode] = {root.inum: root}
        self._entries: list[Entry] | None = None

    def describe(self) -> str:
        return f"UFS{self.fs.version} file system"

    @staticmethod
    def _kind(inode: INode) -> str:
        if inode.is_dir():
            return "dir"
        if inode.is_symlink():
            return "symlink"
        if inode.is_file():
            return "file"
        return "other"

    @staticmethod
    def _owner(inode: INode) -> tuple[int | None, int | None]:
        dinode = getattr(inode, "inode", None)
        return getattr(dinode, "di_uid", None), getattr(dinode, "di_gid", None)

    def _link(self, inode: INode, path: str) -> str | None:
        """A symlink's target, read only if within MAX_LINK (so a crafted huge target is not read into memory)."""
        if (inode.size or 0) > MAX_LINK:
            self.problems.append(f"{path}: symlink target is {inode.size} bytes (over {MAX_LINK}); not read")
            return None
        return inode.link

    def _listing(self, node: INode) -> tuple[list, list[str], str | None]:
        """([(name, inode)], names of deleted files, what is damaged) of a folder. dissect.ffs ended at the first damaged
        entry, with a line in its log only, and kept one of two files of one name; here the entries go on in the next
        block, as none crosses one. The first entry of a block keeps its name when its file is deleted."""
        size, stream = node.size or 0, node.open()
        found, gone, bad, at = [], [], 0, 0
        end = min(size, MAX_FOLDER)
        while at < end:
            block = at - at % (2 * DIRBLK)
            try:
                stream.seek(block)
                data = stream.read(min(2 * DIRBLK, end - block))
            except OSError as exc:
                if damage(exc) is None:
                    raise
                data = b""
            off = at - block
            while off < min(2 * DIRBLK, end - block):
                ino, length, kind, named = struct.unpack_from("<IHBB", data, off) if off + 8 <= len(data) else (0,) * 4
                last = off + length - 1
                if ino and kind and not named:              # as before 4.4BSD and on Solaris: the length in 16 bits, no type
                    kind, named = 0, kind
                if length % 4 or ino and not named or length < 8 + named or last >= 2 * DIRBLK or (
                        off // DIRBLK != last // DIRBLK and last != 2 * DIRBLK - 1):
                    bad += 1
                    off += DIRBLK - off % DIRBLK
                    continue
                name = data[off + 8:off + 8 + named].split(b"\0")[0].decode(errors="surrogateescape")
                if ino:
                    found.append((name, self.fs.inode(ino, name, kind << 12, parent=node)))
                elif name:
                    gone.append(name)
                off += length
            at = block + 2 * DIRBLK
        said = [f"{bad} of its {DIRBLK}-byte blocks hold what no entry does: names in them are missing"] if bad else []
        if not any(name == "." and child.inum == node.inum for name, child in found):
            said.append(NO_DOT)
        if size > end:
            said.append(f"only its first {MAX_FOLDER >> 20} MiB are read")
        return found, gone, "; ".join(said) or None

    def entries(self) -> list[Entry]:
        if self._entries is not None:
            return self._entries
        out: list[Entry] = []
        walked: set[int] = {self._root_inode.inum}
        stack: list[tuple[str, INode, int]] = [("", self._root_inode, 0)]
        count = 0
        while stack:
            parent_path, node, depth = stack.pop()
            try:
                listing, gone, broken = self._listing(node)
            except _READ_ERRORS as exc:
                self.unreadable[parent_path or "/"] = reason(exc)
                self.problems.append(f"{parent_path or '/'}: not listed ({exc})")
                continue
            if broken:
                self.unreadable[parent_path or "/"] = IN_PART + broken
                self.problems.append(f"{parent_path or '/'}: {broken}")
            for name in gone[:MAX_ENTRIES - len(out)]:
                text = escape_component(name)
                entry = Entry(f"{parent_path}/{text}", text, "other", 0, DELETED_REF + len(out), deleted=True, note=GONE)
                self._by_ref[entry.ref] = entry
                out.append(entry)
            names: set[str] = set()
            for name, child in listing:
                if name in (".", ".."):
                    continue
                text = escape_component(name)
                path = f"{parent_path}/{text}"
                twice = name in names
                if twice:
                    self.problems.append(f"{path}: {TWICE}")
                names.add(name)
                try:
                    kind = self._kind(child)
                    ref = child.inum
                    entry = Entry(path, text, kind, 0 if kind == "dir" else (child.size or 0), ref,
                                  btime=_time(child, "btime"), mtime=_time(child, "mtime"),
                                  ctime=_time(child, "ctime"), atime=_time(child, "atime"),
                                  link=self._link(child, path) if kind == "symlink" else None,
                                  attributes=child.mode, uid=self._owner(child)[0], gid=self._owner(child)[1],
                                  note="; ".join(filter(None, [TWICE if twice else "", _odd_inode(child)])) or None)
                except _READ_ERRORS as exc:
                    self.problems.append(f"{path}: not read ({exc})")
                    if unanswered(exc) is not None:         # it may be a folder
                        self.unreadable[path] = reason(exc)
                    out.append(Entry(path, text, "other", 0, -(len(out) + 1)))
                    continue
                if _odd_inode(child):
                    self.problems.append(f"{path}: {_odd_inode(child)}")
                out.append(entry)
                self._by_ref.setdefault(entry.ref, entry)
                self._inodes.setdefault(entry.ref, child)
                count += 1
                if count > MAX_ENTRIES:
                    self.problems.append(f"more than {MAX_ENTRIES} entries: the rest are not listed")
                    self._entries = out
                    return out
                if kind == "dir":
                    if ref in walked:
                        self.problems.append(f"{path}: a directory (inode {ref}) already walked; listed but not "
                                             f"descended (a cycle in the image)")
                    elif depth >= MAX_DEPTH:
                        self.problems.append(f"{path}: directories nested deeper than {MAX_DEPTH}; not descended")
                    else:
                        walked.add(ref)
                        stack.append((path, child, depth + 1))
        self._entries = out
        return out

    def entry(self, ref: int) -> Entry:
        if self._entries is None:
            self.entries()
        found = self._by_ref.get(ref)
        if found is None:
            raise UfsError(f"no inode {ref} in the UFS tree")
        return found

    def open(self, entry: Entry):
        if entry.kind == "dir":
            return io.BytesIO(b"")
        if entry.kind == "symlink":
            return io.BytesIO((entry.link or "").encode("utf-8", "surrogateescape"))
        if self._entries is None:
            self.entries()
        inode = self._inodes.get(entry.ref)
        if inode is None:
            raise UfsError(f"no inode {entry.ref} in the UFS tree")
        try:
            stream = inode.open()
            if isinstance(stream, RunlistStream):
                placed = self._placed(inode)
                entry.runs = [(None if start is None else start * self.fs.fragment_size,
                               count * self.fs.fragment_size) for start, count in placed]
                # dissect.ffs gives a hole at the file's end as fragment 0 (its run list keeps a hole as None only
                # when data follows it), so an inode whose size runs past its last block (crafted or damaged: the
                # BSD kernels never write one) read the volume's first block there: read with holes as holes
                stream = RunlistStream(self.fs.fh, placed, inode.size, self.fs.fragment_size)
            return _Reader(stream)
        except _READ_ERRORS as exc:
            raise UfsError(str(exc)) from exc

    def _placed(self, inode) -> list:
        """The file's runs in fragments, as dissect.ffs gives them, with fragment 0 (the boot area, never a file's) a
        hole, and cut to the fragments the file's size needs: a run counts whole blocks, and a small file's last block
        is only the fragments it uses (none on UFS before 2026-11-20: allocated, owner and nonzero-map --live)."""
        frag = self.fs.fragment_size
        left = -(-(inode.size or 0) // frag)
        out = []
        for start, count in inode.dataruns():
            if left <= 0:
                break
            count = min(count, left)
            left -= count
            out.append((None if not start else start, count))
        return out


class _Reader(io.RawIOBase):
    """Wraps dissect.ffs's file stream so a read error on a damaged inode surfaces as UfsError (the reader family's
    contract), caught by callers as ContentsUnavailable, not a raw error."""

    def __init__(self, inner):
        self._inner = inner

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._inner.tell()

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        try:
            return self._inner.seek(offset, whence)
        except _READ_ERRORS as exc:
            raise UfsError(str(exc)) from exc

    def read(self, size: int = -1) -> bytes:
        try:
            return self._inner.read(size)
        except _READ_ERRORS as exc:
            raise UfsError(str(exc)) from exc

    def readinto(self, buffer) -> int:
        try:
            data = self._inner.read(len(buffer))
        except _READ_ERRORS as exc:
            raise UfsError(str(exc)) from exc
        buffer[: len(data)] = data
        return len(data)
