"""QNX4 and QNX6 (Power-Safe), the file systems of the QNX real-time OS: car head units and instrument clusters (Audi
MMI 3G and others), industrial controllers, medical and network devices. The files and folders, their times, owner,
mode and contents, read with ``dissect.qnxfs``'s on-disk structures and inode fields.

cdexp walks the parts a damaged or crafted volume can make endless itself, with limits, where dissect.qnxfs 1.2 does
not (found 2026-11-20, reading its source):

- QNX4: a file of more than one extent was not read: the extent block's signature is read as ``xblk.signature``,
  which the structure names ``xblk_signature`` (AttributeError), and past that the chain counts its extents down
  only for the first, so it would walk the extent blocks with no end. Here the count is kept, and a chain that
  loops or ends before its count is said.
- QNX6: the block tree (a file's, the inode table's, the long-name file's) is walked without sharing what is left of
  the size between indirect blocks, and to any depth the inode gives: here at most QNX6_PTR_MAX_LEVELS levels, and
  only the blocks the size needs.
- QNX6 directories: dissect.qnxfs stops a listing at the first entry whose inode or name length is 0; Linux's qnx6
  driver (fs/qnx6/dir.c) skips such an entry and reads on, so the live names after a cleared one are listed here.
- Directory slots and symbolic-link targets are read only within the entry's size.

cdexp adapts the volume to the reader interface ``index._build_optical`` and ``files.open_entry`` share with the
other directory-walk file systems (``entries()``, ``entry(ref)``, ``open(entry)``). ``ref`` is the inode number:
QNX4's is the place of the file's directory entry (a block and slot), QNX6's its index in the inode table; each is
unique per inode, so a read never returns another inode's bytes. Deleted files are not recovered.
"""

from __future__ import annotations

import datetime
import io
import struct
from dataclasses import dataclass, field
from functools import lru_cache
from typing import TYPE_CHECKING
from uuid import UUID

from dissect.qnxfs.c_qnx4 import c_qnx4
from dissect.qnxfs.c_qnx6 import c_qnx6
from dissect.qnxfs.exceptions import Error as _DissectQnxError
from dissect.qnxfs.qnx4 import QNX4, INode4, _is_qnx4
from dissect.qnxfs.qnx6 import QNX6, INode6, _find_sb
from dissect.util.stream import RunlistStream

from .names import escape_component

if TYPE_CHECKING:
    from typing import BinaryIO

MAX_ENTRIES = 10_000_000
MAX_DEPTH = 256
MAX_LINK = 4096                 # a symlink target longer than this (a crafted image) is not read into memory
MAX_RUNS = 1_000_000            # runs of one file; past it the file is not read
MAX_DIR_BYTES = 64 << 20        # bytes of one directory read for its entries
NO_BLOCK = 0xFFFFFFFF           # an unused QNX6 block pointer

_READ_ERRORS = (_DissectQnxError, NotImplementedError, OSError, ValueError, struct.error, EOFError, IndexError,
                KeyError, UnicodeError)


class QnxError(Exception):
    pass


@dataclass
class Entry:
    path: str
    name: str
    kind: str                     # file | dir | symlink | other
    size: int
    ref: int = 0                  # the inode number
    runs: list = field(default_factory=list)
    btime: int | None = None
    mtime: int | None = None
    ctime: int | None = None
    atime: int | None = None
    link: str | None = None
    attributes: int | None = None  # the POSIX mode
    uid: int | None = None
    gid: int | None = None


def is_qnxfs(fh: BinaryIO) -> bool:
    """True when the volume holds a QNX4 root directory entry at 512 bytes, or a QNX6 superblock at 0 or 8 KiB."""
    try:
        if _is_qnx4(fh):
            return True
        _find_sb(fh)
        return True
    except (*_READ_ERRORS, Exception):
        return False


def _ns(when) -> int | None:
    if isinstance(when, datetime.datetime):
        return int(when.timestamp() * 1_000_000_000)
    return None


def _merge(runs: list, start: int, count: int) -> None:
    if runs and runs[-1][0] + runs[-1][1] == start:
        runs[-1] = (runs[-1][0], runs[-1][1] + count)
    else:
        runs.append((start, count))
        if len(runs) > MAX_RUNS:
            raise QnxError(f"more than {MAX_RUNS} runs")


def _volume_size(fh) -> int | None:
    try:
        return fh.seek(0, io.SEEK_END)
    except (OSError, ValueError):
        return None


# -- QNX6 --------------------------------------------------------------------------------------------------------

def _qnx6_runs(fs: QNX6, size: int, pointers, levels: int) -> list[tuple[int, int]]:
    """A QNX6 block tree's runs, in blocks from the volume's start: only the blocks `size` needs, at most
    QNX6_PTR_MAX_LEVELS levels, each pointer inside the file system's blocks and the volume. The first unused pointer
    ends the tree; no indirect block is read twice, nor more of them than `size` could need (the commit security
    review of 6b8ee84: a tree whose leaves were all unused pointers read indirect blocks with no end)."""
    if levels > c_qnx6.QNX6_PTR_MAX_LEVELS:
        raise QnxError(f"a block tree of {levels} levels (QNX6 has at most {c_qnx6.QNX6_PTR_MAX_LEVELS})")
    bs = fs.block_size
    blocks = -(-max(size, 0) // bs)
    left = [blocks]
    runs: list = []
    per_block = bs // 4
    budget = [16 + levels * (blocks // per_block + 1)]      # indirect blocks a tree of `blocks` leaves needs, and more
    seen: set[int] = set()
    done = [False]
    limit = getattr(fs, "_volume_blocks", None)

    def place(ptr: int) -> int:
        if ptr >= fs.num_blocks or (limit is not None and fs._blocks_offset + ptr >= limit):
            raise QnxError(f"block pointer {ptr} past the file system's blocks or the volume")
        return fs._blocks_offset + ptr

    def walk(ptrs, level: int) -> None:
        for ptr in ptrs:
            if done[0] or left[0] <= 0:
                return
            if ptr == NO_BLOCK:
                done[0] = True              # the tree's end: no block after an unused pointer
                return
            if level == 0:
                _merge(runs, place(ptr), 1)
                left[0] -= 1
                continue
            if ptr in seen:
                raise QnxError(f"indirect block {ptr} is named twice in one block tree")
            seen.add(ptr)
            budget[0] -= 1
            if budget[0] < 0:
                raise QnxError(f"more indirect blocks than {blocks} blocks of data need")
            fs.fh.seek(place(ptr) * bs)
            raw = fs.fh.read(bs)
            if len(raw) < bs:
                raise QnxError(f"indirect block {ptr} is cut short")
            walk(struct.unpack(f"{fs._c_qnx.endian}{per_block}I", raw), level - 1)

    walk(pointers, levels)
    return runs


def _open_qnx6(fh) -> QNX6:
    """dissect.qnxfs's QNX6, set up as its __init__ does but with the inode table and long-name file read through
    _qnx6_runs (its own walk of them is unbounded on a crafted superblock)."""
    fs = QNX6.__new__(QNX6)
    fs.fh = fh
    sb_offset, fs.sb1, fs._c_qnx = _find_sb(fh)
    bs = fs.sb1.sb_blocksize
    if bs not in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
        raise QnxError(f"block size {bs} is not one QNX6 uses")
    fh.seek(fs.sb1.sb_num_blocks * bs + sb_offset + c_qnx6.QNX6_SUPERBLOCK_AREA)
    fs.sb2 = fs._c_qnx.qnx6_super_block(fh)
    if fs.sb2.sb_magic == c_qnx6.QNX6_SUPER_MAGIC and fs.sb2.sb_blocksize == bs:
        fs.sb = fs.sb1 if fs.sb1.sb_serial >= fs.sb2.sb_serial else fs.sb2
    else:
        fs.sb, fs.sb2 = fs.sb1, None        # the second copy is not there: the first is read (said in describe)
    fs.ctime = datetime.datetime.fromtimestamp(fs.sb.sb_ctime, datetime.timezone.utc)
    fs.atime = datetime.datetime.fromtimestamp(fs.sb.sb_atime, datetime.timezone.utc)
    fs.volume_id = UUID(bytes_le=fs.sb.sb_volumeid)
    fs.block_size = bs
    size = _volume_size(fh)
    fs._volume_blocks = size // bs if size else None    # pointers past the volume are refused (_qnx6_runs)
    fs.num_inodes = fs.sb.sb_num_inodes
    fs.num_blocks = fs.sb.sb_num_blocks
    fs._blocks_offset = (sb_offset + c_qnx6.QNX6_SUPERBLOCK_AREA) // bs
    fs._inodes = RunlistStream(fh, _qnx6_runs(fs, fs.sb.Inode.size, fs.sb.Inode.ptr, fs.sb.Inode.levels),
                               fs.sb.Inode.size, bs)
    fs._long_file = RunlistStream(fh, _qnx6_runs(fs, fs.sb.Longfile.size, fs.sb.Longfile.ptr,
                                                 fs.sb.Longfile.levels), fs.sb.Longfile.size, bs)
    fs.inode = lru_cache(1024)(fs.inode)
    fs.root = fs.inode(c_qnx6.QNX6_ROOT_INO)
    return fs


# -- QNX4 --------------------------------------------------------------------------------------------------------

def _qnx4_runs(fs: QNX4, node: INode4, volume_blocks: int | None) -> list[tuple[int, int]]:
    """A QNX4 file's extents, in 512-byte blocks from the volume's start: its first extent, then its extent blocks'
    (xblk) extents until its extent count is reached, each extent inside the volume; a chain that loops, or ends
    before the count, raises."""
    inode = node.inode
    wanted = inode.di_num_xtnts
    runs: list = []

    def add(blk: int, count: int) -> None:
        if blk < 1 or (volume_blocks is not None and blk - 1 + count > volume_blocks):
            raise QnxError(f"extent at block {blk} of {count} blocks is outside the volume")
        if count:
            _merge(runs, blk - 1, count)

    if not wanted:
        return runs
    add(inode.di_first_xtnt.xtnt_blk, inode.di_first_xtnt.xtnt_size)
    wanted -= 1
    xblk, seen = inode.di_xblk, set()
    while wanted > 0:
        if not xblk or xblk in seen:
            raise QnxError("its extent chain " + ("loops" if xblk else "ends before its extent count"))
        seen.add(xblk)
        fs.fh.seek((xblk - 1) * fs.block_size)
        block = c_qnx4.qnx4_xblk(fs.fh)
        if bytes(block.xblk_signature)[:7] != b"IamXblk":        # as Linux's qnx4 compares it
            raise QnxError(f"extent block {xblk} has no IamXblk signature")
        count = min(block.xblk_num_xtnts, c_qnx4.QNX4_MAX_XTNTS_PER_XBLK, wanted)
        for i in range(count):
            add(block.xblk_xtnts[i].xtnt_blk, block.xblk_xtnts[i].xtnt_size)
        wanted -= count
        if count == 0:
            raise QnxError(f"extent block {xblk} holds no extents")
        xblk = block.xblk_next_xblk
    return runs


# -- the reader --------------------------------------------------------------------------------------------------

def _cut(runs: list, size: int, unit: int) -> list:
    """The runs the size needs: no further than its last block."""
    left, out = -(-max(size, 0) // unit), []
    for start, count in runs:
        if left <= 0:
            break
        out.append((start, min(count, left)))
        left -= min(count, left)
    return out


class QnxFS:
    def __init__(self, fh: BinaryIO):
        self.problems: list[str] = []
        self.unreadable: dict[str, str] = {}
        self._volume_blocks = None
        try:
            fh.seek(0)
            if _is_qnx4(fh):
                self.version = 4
                self.fs = QNX4(fh)
                size = _volume_size(fh)
                self._volume_blocks = size // c_qnx4.QNX4_BLOCK_SIZE if size else None
            else:
                self.version = 6
                self.fs = _open_qnx6(fh)
            self.run_unit = self.fs.block_size      # files.open_entry: runs in blocks from the volume's start
            root = self.fs.root
            self.root_entry = Entry("/", "", "dir", 0, root.inum, btime=_ns(root.ftime), mtime=_ns(root.mtime),
                                    ctime=_ns(root.ctime), atime=_ns(root.atime), attributes=root.mode,
                                    uid=root.uid, gid=root.gid)
        except QnxError:
            raise
        except _READ_ERRORS as exc:
            raise QnxError(str(exc)) from exc
        self._root_inode = root
        self._by_ref: dict[int, Entry] = {root.inum: self.root_entry}
        self._inodes: dict[int, object] = {root.inum: root}
        self._entries: list[Entry] | None = None

    def describe(self) -> str:
        if self.version == 4:
            return "QNX4 file system"
        order = "big-endian" if self.fs._c_qnx.endian == ">" else "little-endian"
        text = f"QNX6 (Power-Safe) file system, {order}, {self.fs.block_size}-byte blocks"
        return text + ("" if self.fs.sb2 is not None else "; its second superblock was not found, the first is read")

    # -- runs and streams --

    def _runs(self, node, limit: int | None = None) -> list:
        """The node's runs, for its size, or for `limit` bytes of it (a directory's MAX_DIR_BYTES)."""
        if self.version == 4:
            size = node.size if limit is None else min(node.size, limit)
            return _cut(_qnx4_runs(self.fs, node, self._volume_blocks), size, self.fs.block_size)
        inode = node.inode
        return _qnx6_runs(self.fs, node.size if limit is None else min(node.size, limit), inode.di_block_ptr,
                          inode.di_filelevels)

    def _stream(self, node, limit: int | None = None):
        size = node.size if limit is None else min(node.size, limit)
        return RunlistStream(self.fs.fh, self._runs(node, limit), size, self.fs.block_size)

    # -- directories --

    def _listdir(self, node) -> list[tuple[str, object]]:
        """A directory's (name, inode) pairs, "." and ".." among them, read within its size."""
        if not node.is_dir():
            raise QnxError(f"inode {node.inum} is not a directory")
        out = []
        if self.version == 4:
            remaining = min(node.size, MAX_DIR_BYTES) // c_qnx4.QNX4_DIR_ENTRY_SIZE
            fh = self.fs.fh
            for block, count in self._runs(node, MAX_DIR_BYTES):
                for i in range(count * c_qnx4.QNX4_INODES_PER_BLOCK):
                    if remaining <= 0:
                        return out
                    remaining -= 1
                    fh.seek(block * self.fs.block_size + i * c_qnx4.QNX4_DIR_ENTRY_SIZE)
                    raw = fh.read(c_qnx4.QNX4_DIR_ENTRY_SIZE)
                    if len(raw) != c_qnx4.QNX4_DIR_ENTRY_SIZE:
                        raise QnxError("a directory entry is cut short")
                    status = raw[-1]
                    if not raw[0] or not status & (c_qnx4.QNX4_FILE_USED | c_qnx4.QNX4_FILE_LINK):
                        continue
                    if status & c_qnx4.QNX4_FILE_LINK:
                        info = c_qnx4.qnx4_link_info(raw)
                        if not info.dl_inode_blk or info.dl_inode_ndx >= c_qnx4.QNX4_INODES_PER_BLOCK:
                            continue
                        inum = (info.dl_inode_blk - 1) * c_qnx4.QNX4_INODES_PER_BLOCK + info.dl_inode_ndx
                        if info.dl_lfn_blk:
                            fh.seek((info.dl_lfn_blk - 1) * self.fs.block_size)
                            name = c_qnx4.qnx4_longfilename_entry(fh).lfn_name
                        else:
                            name = raw[:c_qnx4.QNX4_NAME_MAX]
                    else:
                        inum = block * c_qnx4.QNX4_INODES_PER_BLOCK + i
                        name = raw[:c_qnx4.QNX4_SHORT_NAME_MAX]
                    out.append((name.split(b"\x00")[0].decode(errors="surrogateescape"), self.fs.inode(inum)))
            return out
        c = self.fs._c_qnx
        stream = self._stream(node, MAX_DIR_BYTES)
        long_blocks = -(-self.fs.sb.Longfile.size // self.fs.block_size)
        for _ in range(stream.size // c_qnx6.QNX6_DIR_ENTRY_SIZE):
            raw = stream.read(c_qnx6.QNX6_DIR_ENTRY_SIZE)
            if len(raw) < c_qnx6.QNX6_DIR_ENTRY_SIZE:
                break
            entry = c.qnx6_dir_entry(raw)
            if not entry.de_inode or not entry.de_size:
                continue            # a cleared slot: Linux reads on past it (dissect.qnxfs stopped the listing)
            if entry.de_inode > self.fs.num_inodes:
                self.problems.append(f"a directory entry names inode {entry.de_inode}, past the "
                                     f"{self.fs.num_inodes} inodes; left out")
                continue
            if entry.de_size > c_qnx6.QNX6_SHORT_NAME_MAX:
                long = c.qnx6_long_dir_entry(raw)
                if long.de_long_inode >= long_blocks:
                    self.problems.append(f"a long name at block {long.de_long_inode} of the long-name file, past "
                                         f"its {long_blocks} blocks; left out")
                    continue
                self.fs._long_file.seek(long.de_long_inode * self.fs.block_size)
                found = c.qnx6_long_filename(self.fs._long_file)
                name = found.lf_fname[:min(found.lf_size, c_qnx6.QNX6_LONG_NAME_MAX)]
            else:
                name = entry.de_fname[:entry.de_size]
            out.append((name.decode(errors="surrogateescape"), self.fs.inode(entry.de_inode)))
        return out

    @staticmethod
    def _kind(node) -> str:
        if node.is_dir():
            return "dir"
        if node.is_symlink():
            return "symlink"
        if node.is_file():
            return "file"
        return "other"

    def _link(self, node, path: str) -> str | None:
        """A symlink's target, read only if within MAX_LINK (so a crafted huge target is not read into memory)."""
        if (node.size or 0) > MAX_LINK:
            self.problems.append(f"{path}: symlink target is {node.size} bytes (over {MAX_LINK}); not read")
            return None
        return self._stream(node).read().decode(errors="surrogateescape")

    def entries(self) -> list[Entry]:
        if self._entries is not None:
            return self._entries
        out: list[Entry] = []
        walked: set[int] = {self._root_inode.inum}
        stack: list[tuple[str, object, int]] = [("", self._root_inode, 0)]
        count = 0
        while stack:
            parent_path, node, depth = stack.pop()
            try:
                listing = self._listdir(node)
            except (QnxError, *_READ_ERRORS) as exc:
                self.unreadable[parent_path or "/"] = str(exc)
                self.problems.append(f"{parent_path or '/'}: not listed ({exc})")
                continue
            seen_names: set[str] = set()
            for name, child in listing:
                if name in (".", "..") or name in seen_names:
                    continue
                seen_names.add(name)
                text = escape_component(name)
                path = f"{parent_path}/{text}"
                try:
                    kind = self._kind(child)
                    ref = child.inum
                    entry = Entry(path, text, kind, 0 if kind == "dir" else (child.size or 0), ref,
                                  btime=_ns(child.ftime), mtime=_ns(child.mtime), ctime=_ns(child.ctime),
                                  atime=_ns(child.atime), link=self._link(child, path) if kind == "symlink" else None,
                                  attributes=child.mode, uid=child.uid, gid=child.gid)
                except (QnxError, *_READ_ERRORS) as exc:
                    self.problems.append(f"{path}: not read ({exc})")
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
            raise QnxError(f"no inode {ref} in the QNX tree")
        return found

    def open(self, entry: Entry):
        if entry.kind == "dir":
            return io.BytesIO(b"")
        if entry.kind == "symlink":
            return io.BytesIO((entry.link or "").encode("utf-8", "surrogateescape"))
        if self._entries is None:
            self.entries()
        node = self._inodes.get(entry.ref)
        if node is None:
            raise QnxError(f"no inode {entry.ref} in the QNX tree")
        try:
            runs = self._runs(node)
            entry.runs = [(start * self.fs.block_size, count * self.fs.block_size) for start, count in runs]
            return _Reader(RunlistStream(self.fs.fh, runs, node.size, self.fs.block_size))
        except QnxError:
            raise
        except _READ_ERRORS as exc:
            raise QnxError(str(exc)) from exc


class _Reader(io.RawIOBase):
    """Wraps the file's stream so a read error on a damaged volume surfaces as QnxError (the reader family's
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
            raise QnxError(str(exc)) from exc

    def read(self, size: int = -1) -> bytes:
        try:
            return self._inner.read(size)
        except _READ_ERRORS as exc:
            raise QnxError(str(exc)) from exc

    def readinto(self, buffer) -> int:
        try:
            data = self._inner.read(len(buffer))
        except _READ_ERRORS as exc:
            raise QnxError(str(exc)) from exc
        buffer[: len(data)] = data
        return len(data)
