"""Btrfs (the copy-on-write Linux file system: the default root on Fedora, openSUSE/SUSE and a growing share of
Linux cloud VMs), read through ``dissect.btrfs``: the files and folders of its default subvolume, their times
(including the birth time Btrfs keeps), owner, mode and contents, with zlib, LZO and (where dissect.btrfs's backend
is present) Zstandard extent compression decoded by dissect.btrfs.

Scope, v1: the **default subvolume** (FS_TREE) only. dissect.btrfs's ``subvolumes`` yields just that tree, so other
subvolumes and snapshots — which hold prior states and deleted data, and are forensically valuable — are not yet
enumerated as their own volumes; that needs walking the Btrfs ROOT_TREE and is a follow-up (see TODO.md). Deleted
files are not recovered either (a copy-on-write filesystem leaves old trees behind; a separate effort).

cdexp adapts dissect.btrfs to the reader interface ``index._build_optical`` and ``files.open_entry`` share with the
other read-only walks (``entries()``, ``entry(ref)``, ``open(entry)``). ``ref`` is a reference the reader assigns as
it walks (not the Btrfs inode number, which the image chooses and could repeat), so it cannot collide and a read
never returns another inode's bytes; the walked inodes are kept for the read.
"""

from __future__ import annotations

import datetime
import io
import lzma
import struct
import zlib
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from dissect.btrfs import Btrfs
from dissect.btrfs.exceptions import Error as _DissectBtrfsError

from .names import escape_component

if TYPE_CHECKING:
    from typing import BinaryIO

    from dissect.btrfs.btrfs import INode

SB_OFFSET = 0x10000
MAGIC = b"_BHRfS_M"           # at offset 0x40 of the superblock (0x10040 on the volume)
MAX_ENTRIES = 10_000_000
MAX_DEPTH = 256
MAX_LINK = 4096               # a symlink target longer than this (a crafted image) is not read into memory

# A damaged image can fail inside dissect.btrfs beyond its own Error, including a decompressor's error (extents and
# some metadata are compressed) and NotImplementedError for a feature it does not support; a partial failure lists
# what it can rather than crashing.
_READ_ERRORS = (_DissectBtrfsError, NotImplementedError, OSError, ValueError, struct.error, EOFError, IndexError,
                KeyError, zlib.error, lzma.LZMAError)


class BtrfsError(Exception):
    pass


@dataclass
class Entry:
    path: str
    name: str
    kind: str                     # file | dir | symlink | other
    size: int
    ref: int = 0                  # a reference the reader assigns while walking (see the module docstring)
    runs: list = field(default_factory=list)
    btime: int | None = None
    mtime: int | None = None
    ctime: int | None = None
    atime: int | None = None
    link: str | None = None
    attributes: int | None = None  # the POSIX mode
    uid: int | None = None
    gid: int | None = None


def is_btrfs(fh: BinaryIO) -> bool:
    """True if the Btrfs magic is at offset 0x40 of the superblock (0x10040 on the volume)."""
    try:
        fh.seek(SB_OFFSET + 0x40)
        return fh.read(len(MAGIC)) == MAGIC
    except (OSError, ValueError):
        return False


def _ns(when) -> int | None:
    """dissect.btrfs gives UTC ``datetime`` objects; store nanoseconds since the epoch, as the other readers do."""
    if isinstance(when, datetime.datetime):
        return int(when.timestamp() * 1_000_000_000)
    if isinstance(when, (int, float)):
        return int(when) * 1_000_000_000
    return None


class BtrfsFS:
    def __init__(self, fh: BinaryIO):
        self.problems: list[str] = []
        self.unreadable: dict[str, str] = {}
        try:
            fh.seek(0)
            self.fs = Btrfs(fh)
            root = self.fs.root
            self.root_entry = Entry("/", "", "dir", 0, 0, btime=_ns(root.otime), mtime=_ns(root.mtime),
                                    ctime=_ns(root.ctime), atime=_ns(root.atime), attributes=root.mode,
                                    uid=root.uid, gid=root.gid)
        except _READ_ERRORS as exc:
            raise BtrfsError(str(exc)) from exc
        self._root_inode = root
        self._by_ref: dict[int, Entry] = {0: self.root_entry}
        self._inodes: dict[int, INode] = {0: root}
        self._entries: list[Entry] | None = None

    def describe(self) -> str:
        return f"Btrfs file system (default subvolume {self.fs.default_subvolume.objectid})"

    @staticmethod
    def _kind(inode: INode) -> str:
        if inode.is_dir():
            return "dir"
        if inode.is_symlink():
            return "symlink"
        if inode.is_file():
            return "file"
        return "other"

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
        walked: set[int] = {self._root_inode.inum}   # directory inode numbers entered, so a cycle is not re-followed
        stack: list[tuple[str, INode, int]] = [("", self._root_inode, 0)]
        ref = 0
        while stack:
            parent_path, node, depth = stack.pop()
            try:
                children = list(node.iterdir())
            except _READ_ERRORS as exc:
                self.unreadable[parent_path or "/"] = str(exc)
                self.problems.append(f"{parent_path or '/'}: not listed ({exc})")
                continue
            for name, child in children:
                if name in (".", ".."):
                    continue
                text = escape_component(name)
                path = f"{parent_path}/{text}"
                kind = self._kind(child)
                ref += 1
                try:
                    entry = Entry(path, text, kind, 0 if kind == "dir" else (child.size or 0), ref,
                                  btime=_ns(child.otime), mtime=_ns(child.mtime), ctime=_ns(child.ctime),
                                  atime=_ns(child.atime), link=self._link(child, path) if kind == "symlink" else None,
                                  attributes=child.mode, uid=child.uid, gid=child.gid)
                except _READ_ERRORS as exc:
                    self.problems.append(f"{path}: not read ({exc})")
                    entry = Entry(path, text, "other", 0, ref)
                out.append(entry)
                self._by_ref[ref] = entry
                self._inodes[ref] = child
                if ref > MAX_ENTRIES:
                    self.problems.append(f"more than {MAX_ENTRIES} entries: the rest are not listed")
                    self._entries = out
                    return out
                if kind == "dir":
                    inum = getattr(child, "inum", None)
                    if inum in walked:
                        self.problems.append(f"{path}: a directory (inode {inum}) already walked; listed but not "
                                             f"descended (a cycle in the image)")
                    elif depth >= MAX_DEPTH:
                        self.problems.append(f"{path}: directories nested deeper than {MAX_DEPTH}; not descended")
                    else:
                        walked.add(inum)
                        stack.append((path, child, depth + 1))
        self._entries = out
        return out

    def entry(self, ref: int) -> Entry:
        if self._entries is None:
            self.entries()
        found = self._by_ref.get(ref)
        if found is None:
            raise BtrfsError(f"no entry {ref} in the Btrfs tree")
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
            raise BtrfsError(f"no entry {entry.ref} in the Btrfs tree")
        try:
            return _Reader(inode.open())
        except _READ_ERRORS as exc:
            raise BtrfsError(str(exc)) from exc


class _Reader(io.RawIOBase):
    """Wraps dissect.btrfs's file stream so a decompression error on a damaged or unsupported-codec extent surfaces
    as BtrfsError (the reader family's contract), caught by callers as ContentsUnavailable, not a raw error."""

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
            raise BtrfsError(str(exc)) from exc

    def read(self, size: int = -1) -> bytes:
        try:
            return self._inner.read(size)
        except _READ_ERRORS as exc:
            raise BtrfsError(str(exc)) from exc

    def readinto(self, buffer) -> int:
        try:
            data = self._inner.read(len(buffer))
        except _READ_ERRORS as exc:
            raise BtrfsError(str(exc)) from exc
        buffer[: len(data)] = data
        return len(data)
