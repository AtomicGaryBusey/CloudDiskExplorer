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
from .unread import reason, unanswered

if TYPE_CHECKING:
    from typing import BinaryIO

    from dissect.ffs.ffs import INode

MAX_ENTRIES = 10_000_000
MAX_DEPTH = 256
MAX_LINK = 4096

_READ_ERRORS = (_DissectFfsError, NotImplementedError, OSError, ValueError, struct.error, EOFError, IndexError,
                KeyError, zlib.error, lzma.LZMAError)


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
                listing = node.listdir()
            except _READ_ERRORS as exc:
                self.unreadable[parent_path or "/"] = reason(exc)
                self.problems.append(f"{parent_path or '/'}: not listed ({exc})")
                continue
            for name, child in listing.items():
                if name in (".", ".."):
                    continue
                text = escape_component(name)
                path = f"{parent_path}/{text}"
                try:
                    kind = self._kind(child)
                    ref = child.inum
                    entry = Entry(path, text, kind, 0 if kind == "dir" else (child.size or 0), ref,
                                  btime=_time(child, "btime"), mtime=_time(child, "mtime"),
                                  ctime=_time(child, "ctime"), atime=_time(child, "atime"),
                                  link=self._link(child, path) if kind == "symlink" else None,
                                  attributes=child.mode, uid=self._owner(child)[0], gid=self._owner(child)[1])
                except _READ_ERRORS as exc:
                    self.problems.append(f"{path}: not read ({exc})")
                    if unanswered(exc) is not None:         # it may be a folder
                        self.unreadable[path] = reason(exc)
                    out.append(Entry(path, text, "other", 0, -(len(out) + 1)))
                    continue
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
