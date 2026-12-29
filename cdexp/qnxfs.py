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
- An entry whose inode number is past the inode table, or whose long name cannot be read, is listed with a note, by what
  is known of it: the file of a lost long name as "(inode N)", with its contents. A long name is compared with the
  checksum its entry keeps of it.
- Directory slots and symbolic-link targets are read only within the entry's size.

cdexp adapts the volume to the reader interface ``index._build_optical`` and ``files.open_entry`` share with the
other directory-walk file systems (``entries()``, ``entry(ref)``, ``open(entry)``). ``ref`` is the inode number:
QNX4's is the place of the file's directory entry (a block and slot), QNX6's its index in the inode table; each is
unique per inode, so a read never returns another inode's bytes. Deleted entries have refs from DELETED_REF.

Deleted files (2026-11-21):

- QNX6: Power-Safe writes each change beside the live tree and then switches to the other superblock, so the
  superblock not in use names the tree one snapshot back. When its checksum holds (crc32_be, as fs/qnx6 checks it)
  and its serial is lower, that tree is read too, and what it holds that the current one does not is listed as
  deleted (or renamed: the note names where the inode is now), with how many of its blocks the current snapshot's
  bitmap uses again. Seen on the test images: their earlier snapshot is the volume as formatted (only .boot). An
  inode whose status is QNX6_FILE_DELETED and that no name reaches is listed at the root as "(inode N)"; none of the
  test images holds one, so whether QNX leaves such inodes is not known. A directory slot cleared (inode number 0,
  or name length 0) that still holds a name is listed as that name alone (_left_name): no inode, size or contents
  are claimed for it.
- QNX4: a slot not in use (none of QNX4_FILE_USED, QNX4_FILE_LINK and QNX4_FILE_BUSY: the test image's /lost+found,
  which QNX's dinit made, is BUSY with no mode, a reserved entry) that still holds a name is listed as deleted,
  with the size, times and extents it holds, and its folder's names under it. Linux's old QNX4 write support cleared
  the name, mode and status on unlink; what QNX itself leaves was not seen on a volume it wrote. Its blocks are
  looked up in /.bitmap (_qnx4_bitmap).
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

from . import bounded
from .names import entry_name, escape_component
from .unread import EMPTY_INODE, IN_PART, NO_DOT, NO_MODE, damage, unanswered

if TYPE_CHECKING:
    from typing import BinaryIO

MAX_ENTRIES = 10_000_000
MAX_DEPTH = 256
MAX_LINK = 4096                 # a symlink target longer than this (a crafted image) is not read into memory
MAX_RUNS = 1_000_000            # runs of one file; past it the file is not read
MAX_DIR_BYTES = 64 << 20        # bytes of one directory read for its entries
MAX_MAPPED_BLOCKS = 1 << 26     # deleted files' blocks checked against the bitmap, in all (then the check is left out)
TABLE_PIECE = 1 << 20           # bytes of the inode table scanned at a time for deleted inodes
NO_BLOCK = 0xFFFFFFFF           # an unused QNX6 block pointer
LONG_NAME = 0xFF                # the name length of a QNX6 directory entry whose name is in the long-name file
NO_INODE = "the entry is damaged, and what it was of (its kind, size, times and contents) is not known"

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
    deleted: bool = False
    note: str | None = None


DELETED_REF = 1 << 40           # deleted entries' refs start here: an inode number is 32 bits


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


def crc32_be(data: bytes, crc: int = 0) -> int:
    """Linux's crc32_be (MSB first, polynomial 0x04C11DB7, no inversion), with which fs/qnx6 checks a superblock."""
    for byte in data:
        crc ^= byte << 24
        for _ in range(8):
            crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF if crc & 0x80000000 else (crc << 1) & 0xFFFFFFFF
    return crc


def _superblock_ok(fh, offset: int, endian: str) -> bool:
    """The superblock at `offset` has QNX6's magic and its checksum (crc32_be of the 504 bytes from sb_serial, as
    fs/qnx6/inode.c checks it) holds: written whole."""
    fh.seek(offset)
    raw = fh.read(512)
    if len(raw) < 512:
        return False
    magic, stored = struct.unpack_from(endian + "II", raw)
    return magic == c_qnx6.QNX6_SUPER_MAGIC and crc32_be(raw[8:512]) == stored


def long_name_sums(name: bytes) -> set[int]:
    """The checksum a QNX6 directory entry keeps of its long name (fs/qnx6/dir.c: qnx6_lfile_checksum): two for a name
    with bytes over 0x7F, which that function takes as signed or not by how it was compiled."""
    sums = set()
    for signed in (0, 0x100):
        crc = 0
        for byte in name:
            crc = ((crc >> 1) + byte - (signed if byte > 0x7F else 0) ^ (0x80000000 if crc & 1 else 0)) & 0xFFFFFFFF
        sums.add(crc)
    return sums


EARLIER = "which can be of an earlier state of the volume, without the files written last"


def _open_qnx6(fh) -> QNX6:
    """dissect.qnxfs's QNX6, set up as its __init__ does but with the inode table and long-name file read through
    _qnx6_runs (its own walk of them is unbounded on a crafted superblock). The other superblock, when its checksum
    holds and its serial is lower, is kept as `older` (the snapshot before the current one: _qnx6_view)."""
    fs = QNX6.__new__(QNX6)
    fs.fh = fh
    sb_offset, fs.sb1, fs._c_qnx = _find_sb(fh)
    bs = fs.sb1.sb_blocksize
    if bs not in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
        raise QnxError(f"block size {bs} is not one QNX6 uses")
    sb2_offset = fs.sb1.sb_num_blocks * bs + sb_offset + c_qnx6.QNX6_SUPERBLOCK_AREA
    fh.seek(sb2_offset)
    second = fh.read(len(fs._c_qnx.qnx6_super_block))       # nothing, or a part of it, where the image was cut short
    fs.sb2 = fs._c_qnx.qnx6_super_block(second) if len(second) == len(fs._c_qnx.qnx6_super_block) else None
    fs.older, fs.size = None, sb2_offset + 512
    endian = fs._c_qnx.endian
    sound = _superblock_ok(fh, sb_offset, endian), _superblock_ok(fh, sb2_offset, endian)
    fs.damage = ""
    if fs.sb2 is not None and fs.sb2.sb_magic == c_qnx6.QNX6_SUPER_MAGIC and fs.sb2.sb_blocksize == bs:
        newer_first = sound[0] if sound[0] != sound[1] else fs.sb1.sb_serial >= fs.sb2.sb_serial
        if sound[0] != sound[1]:
            fs.damage = f"its {'second' if sound[0] else 'first'} superblock fails its checksum: the other one is read, {EARLIER}"
        elif not sound[0]:
            fs.damage = "both its superblocks fail their checksums: what is listed can be wrong"
        fs.sb = fs.sb1 if newer_first else fs.sb2
        other, other_at = (fs.sb2, sb2_offset) if newer_first else (fs.sb1, sb_offset)
        if (other.sb_serial < fs.sb.sb_serial and other.sb_num_blocks == fs.sb.sb_num_blocks
                and _superblock_ok(fh, other_at, fs._c_qnx.endian)):
            fs.older = other
    else:
        fs.sb, fs.sb2 = fs.sb1, None        # the second copy is not there: the first is read (said in describe)
        fs.damage = f"its second superblock was not found: the first is read, {EARLIER}" + (
            "" if sound[0] else ", and it fails its checksum")
    fs.block_size = bs
    size = _volume_size(fh)
    fs._volume_blocks = size // bs if size else None    # pointers past the volume are refused (_qnx6_runs)
    fs._blocks_offset = (sb_offset + c_qnx6.QNX6_SUPERBLOCK_AREA) // bs
    _qnx6_view(fs, fs.sb)
    return fs


def _left_name(raw: bytes) -> tuple[bytes, bool] | None:
    """The name a cleared QNX6 directory slot (32 bytes: inode number, length, 27 of name) still holds, and whether
    its length was cleared too (the name is then read to its first zero byte). None when it holds none: a slot of a
    long name has only a pointer into the long-name file, whose block may be another name's since."""
    length, held = raw[4], raw[5:32]
    if length > c_qnx6.QNX6_SHORT_NAME_MAX:
        return None
    name = held[:length] if length else held.split(b"\0", 1)[0]
    if not name or b"\0" in name:
        return None
    return name, not length


def _qnx6_view(fs: QNX6, sb) -> QNX6:
    """Set `fs` to read the tree superblock `sb` names: its inode table, long-name file and root."""
    fs.sb = sb
    fs.ctime = bounded.utc(sb.sb_ctime)
    fs.atime = bounded.utc(sb.sb_atime)
    fs.volume_id = UUID(bytes_le=sb.sb_volumeid)
    fs.num_inodes = sb.sb_num_inodes
    fs.num_blocks = sb.sb_num_blocks
    bs = fs.block_size
    fs._inodes = RunlistStream(fs.fh, _qnx6_runs(fs, sb.Inode.size, sb.Inode.ptr, sb.Inode.levels), sb.Inode.size, bs)
    fs._long_file = RunlistStream(fs.fh, _qnx6_runs(fs, sb.Longfile.size, sb.Longfile.ptr, sb.Longfile.levels),
                                  sb.Longfile.size, bs)
    fs.inode = lru_cache(1024)(QNX6.inode.__get__(fs))
    fs.root = fs.inode(c_qnx6.QNX6_ROOT_INO)
    return fs


def _qnx6_older(fs: QNX6) -> QNX6 | None:
    """A second QNX6 reading the earlier snapshot's tree (fs.older), or None when there is none."""
    if getattr(fs, "older", None) is None:
        return None
    view = QNX6.__new__(QNX6)
    view.__dict__.update({k: v for k, v in fs.__dict__.items() if k != "inode"})
    return _qnx6_view(view, fs.older)


def _qnx6_bitmap(fs: QNX6) -> bytes:
    """The current snapshot's block bitmap: bit b (least significant first in each byte, in both byte orders) is
    block b of the file system, set while in use. Checked on the test images: the zero bits are sb_free_blocks, and
    every live file's blocks are set."""
    sb = fs.sb
    # only the bytes the file system's blocks need, whatever size the superblock gives (the commit security review
    # of 47250202: a crafted size was read whole)
    size = min(sb.Bitmap.size, -(-fs.num_blocks // 8))
    return RunlistStream(fs.fh, _qnx6_runs(fs, size, sb.Bitmap.ptr, sb.Bitmap.levels), size, fs.block_size).read()


def _covered(runs: list, base: int, size: int, block_size: int, bitmap: bytes) -> bool:
    """Whether the bitmap tells about every block of a file of `size` bytes: runs that hold all of it, each block
    with its bit. Without that, its blocks are not said to be free."""
    total = sum(count for _start, count in runs)
    return 0 < total and total >= -(-size // block_size) and all(
        start >= base and start - base + count <= len(bitmap) * 8 for start, count in runs)


def _bits_set(bitmap: bytes, start: int, count: int) -> int:
    """How many of bits start .. start + count - 1 are set (least significant bit first); bits past the end are 0."""
    end = min(start + count, len(bitmap) * 8)
    if start >= end:
        return 0
    first, last = start >> 3, (end - 1) >> 3
    value = int.from_bytes(bitmap[first:last + 1], "little") >> (start - first * 8)
    return (value & ((1 << (end - start)) - 1)).bit_count()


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
        self.problems: list[str] = bounded.Notes()
        self.unreadable: dict[str, str] = {}
        self._blocks, self._paths = bounded.Blocks(), bounded.Paths()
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
                if self.fs.damage:
                    self.problems.append(self.fs.damage)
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
        self._slots: dict[int, list] = {}        # QNX4: a folder's slots that hold a name but are not in use
        self._deleted_from: dict[int, tuple] = {}  # a deleted entry's ref: (the reader to read it with, its inode)
        self._left: list[tuple[str, bytes, bool]] = []   # QNX6: names cleared slots still hold, with their folders
        self._name_only: set[int] = set()        # the refs of the entries listed for those
        self._bitmap: bytes | None = None        # QNX6: the current snapshot's, once in_use_again has read it.
                                                 # QNX4: /.bitmap's, once entries() has found something deleted
        self._view = False                       # a reader of the earlier QNX6 snapshot (no deleted pass of its own)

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

    def _take(self, block: int, path: str) -> bool:
        """Whether a folder's block is read: one that many folders name is read only so many times (bounded.Blocks)."""
        if self._blocks.take(block, path):
            return True
        if self._blocks.spent:
            raise QnxError("it is made of blocks named over a million times: not gone through")
        return False

    def _listdir(self, node, path: str) -> tuple[list, str]:
        """The entries of the directory at `path`, "." and ".." among them, read within its size, each (name, inode, what
        is wrong with it or ""), the inode None where the entry names none there can be; and what of the directory could
        not be read, or ""."""
        if not node.is_dir():
            raise QnxError(f"inode {node.inum} is not a directory")
        out, lost, bad = [], 0, set()

        def broken() -> str:
            return "; ".join(filter(None, [
                f"only its first {MAX_DIR_BYTES} bytes were read" if node.size > MAX_DIR_BYTES else "",
                f"{len(bad)} of its blocks could not be read: names are missing" if bad else "",
                f"{lost} of its entries hold neither a name nor an inode that can be read" if lost else ""]))

        if self.version == 4:
            remaining = min(node.size, MAX_DIR_BYTES) // c_qnx4.QNX4_DIR_ENTRY_SIZE
            fh = self.fs.fh
            for block, i in ((start + n, i) for start, count in self._runs(node, MAX_DIR_BYTES) for n in range(count)
                             if self._take(start + n, path) for i in range(c_qnx4.QNX4_INODES_PER_BLOCK)):
                if remaining <= 0:
                    return out, broken()
                remaining -= 1
                fh.seek(block * self.fs.block_size + i * c_qnx4.QNX4_DIR_ENTRY_SIZE)
                try:
                    raw = fh.read(c_qnx4.QNX4_DIR_ENTRY_SIZE)
                except OSError as exc:
                    if damage(exc) is None:
                        raise
                    bad.add(block)
                    continue
                if len(raw) != c_qnx4.QNX4_DIR_ENTRY_SIZE:
                    raise QnxError("a directory entry is cut short")
                status = raw[-1]
                if raw[0] and not status & (c_qnx4.QNX4_FILE_USED | c_qnx4.QNX4_FILE_LINK | c_qnx4.QNX4_FILE_BUSY):
                    # a name left in a slot that is not in use: a deleted file's entry (_deleted_slots). Not a
                    # BUSY one: QNX's dinit leaves /lost+found BUSY (0x04) with no mode, as the test image shows
                    self._slots.setdefault(node.inum, []).append(
                        (raw[:c_qnx4.QNX4_SHORT_NAME_MAX].split(b"\x00")[0].decode(errors="surrogateescape"),
                         block * c_qnx4.QNX4_INODES_PER_BLOCK + i, status))
                    continue
                if not raw[0] or not status & (c_qnx4.QNX4_FILE_USED | c_qnx4.QNX4_FILE_LINK):
                    continue
                why = ""
                if status & c_qnx4.QNX4_FILE_LINK:
                    info = c_qnx4.qnx4_link_info(raw)
                    inum = (info.dl_inode_blk - 1) * c_qnx4.QNX4_INODES_PER_BLOCK + info.dl_inode_ndx
                    name = raw[:c_qnx4.QNX4_NAME_MAX]
                    if info.dl_lfn_blk:
                        try:
                            fh.seek((info.dl_lfn_blk - 1) * self.fs.block_size)
                            name = c_qnx4.qnx4_longfilename_entry(fh).lfn_name
                        except _READ_ERRORS as exc:
                            if unanswered(exc) is not None:
                                raise
                            why = f"its long name, in block {info.dl_lfn_blk}, cannot be read: this is the name in its entry"
                    if not info.dl_inode_blk or info.dl_inode_ndx >= c_qnx4.QNX4_INODES_PER_BLOCK or (
                            self._volume_blocks is not None and info.dl_inode_blk > self._volume_blocks):
                        out.append((name.split(b"\x00")[0].decode(errors="surrogateescape"), None, "; ".join(filter(None, [
                            f"it names slot {info.dl_inode_ndx} of block {info.dl_inode_blk} as its inode, which there "
                            f"cannot be: {NO_INODE}", why]))))
                        continue
                else:
                    inum = block * c_qnx4.QNX4_INODES_PER_BLOCK + i
                    name = raw[:c_qnx4.QNX4_SHORT_NAME_MAX]
                out.append((name.split(b"\x00")[0].decode(errors="surrogateescape"), self.fs.inode(inum), why))
            return out, broken()
        c = self.fs._c_qnx
        for raw in self._qnx6_slots(node, path, bad):
            entry = c.qnx6_dir_entry(raw)
            if not entry.de_inode or not entry.de_size:
                left = _left_name(raw)
                if left and len(self._slots.get(node.inum, ())) < MAX_ENTRIES:
                    self._slots.setdefault(node.inum, []).append(left)
                continue            # a cleared slot: Linux reads on past it (dissect.qnxfs stopped the listing)
            if entry.de_size == LONG_NAME:
                name, why = self._qnx6_long_name(raw)
            elif entry.de_size > c_qnx6.QNX6_SHORT_NAME_MAX:
                name = entry.de_fname.split(b"\0", 1)[0]
                why = f"its entry gives its name {entry.de_size} bytes, which none has: this is what is there of a name"
            else:
                name, why = entry.de_fname[:entry.de_size], ""
            inode = self.fs.inode(entry.de_inode) if entry.de_inode <= self.fs.num_inodes else None
            if inode is None and not name:
                lost += 1
                continue
            if inode is None:
                why = "; ".join(filter(None, [f"it names inode {entry.de_inode}, past the {self.fs.num_inodes} there "
                                              f"are: {NO_INODE}", why]))
            text = name.decode(errors="surrogateescape")
            out.append((text or why and f"(inode {entry.de_inode})", inode, why))
        return out, broken()

    def _qnx6_long_name(self, raw: bytes) -> tuple[bytes, str]:
        """The long name a QNX6 directory entry (32 bytes) names, b"" where it cannot be read, and what is wrong with it
        or ""."""
        long, block_size = self.fs._c_qnx.qnx6_long_dir_entry(raw), self.fs.block_size
        blocks, unknown = -(-self.fs.sb.Longfile.size // block_size), "its name is not known"
        if long.de_long_inode >= blocks:
            return b"", f"{unknown}: it is to be block {long.de_long_inode} of the long-name file, which has {blocks}"
        try:
            self.fs._long_file.seek(long.de_long_inode * block_size)
            found = self.fs._c_qnx.qnx6_long_filename(self.fs._long_file)
        except _READ_ERRORS as exc:
            if unanswered(exc) is not None:
                raise
            return b"", f"{unknown}: block {long.de_long_inode} of the long-name file cannot be read"
        name = found.lf_fname[:min(found.lf_size, c_qnx6.QNX6_LONG_NAME_MAX)]
        if not name:
            return b"", f"{unknown}: block {long.de_long_inode} of the long-name file holds none"
        if found.lf_size > c_qnx6.QNX6_LONG_NAME_MAX:
            return name.split(b"\0", 1)[0], f"its name is to be {found.lf_size} bytes long, which none is: it is damaged"
        # a volume of Audi's MMI 3G, whose superblock is at its start, keeps no such checksum (fs/qnx6/dir.c)
        if self.fs._blocks_offset * block_size > c_qnx6.QNX6_SUPERBLOCK_AREA and (
                long.de_checksum not in long_name_sums(name)):
            return name, "its name does not fit the checksum its entry keeps of it: the name can be wrong, or another file's"
        return name, ""

    def _qnx6_slots(self, node, path: str, bad: set):
        """The 32 bytes of each slot of a QNX6 directory that holds anything: one of zeros never held a name. The
        blocks that cannot be read are put in `bad`."""
        step, left = c_qnx6.QNX6_DIR_ENTRY_SIZE, min(node.size, MAX_DIR_BYTES)
        for start, count in self._runs(node, MAX_DIR_BYTES):
            for block in range(start, start + count):
                size = min(left, self.fs.block_size)
                left -= size
                if not self._take(block, path):
                    continue
                try:
                    self.fs.fh.seek(block * self.fs.block_size)
                    data = self.fs.fh.read(size)
                except OSError as exc:
                    if damage(exc) is None:
                        raise
                    bad.add(block)
                    continue
                if not any(data):
                    continue
                for at in range(0, len(data) - step + 1, step):
                    raw = data[at:at + step]
                    if any(raw):
                        yield raw

    def _own(self, name: str, child, node, above) -> bool:
        """Whether an entry named "." or ".." is the folder's own: "." names the folder `node`, ".." the one `above`
        it. (Every entry of those names was passed by, so a file given one of them was not listed.)"""
        if child is None or name not in (".", ".."):
            return False
        named = node if name == "." else above
        try:
            # QNX4: another entry of the same folder too, which is one of the same size and all the same blocks (one
            # that only starts with the folder's block may hold more names)
            return child.inum == named.inum or self.version == 4 and child.is_dir() and child.size == named.size and (
                self._runs(child) == self._runs(named))
        except (QnxError, *_READ_ERRORS):
            return False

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
        walked: set[int] = set()
        # (path, inode, the inode of the folder it is in, depth, whether it is deleted)
        stack: list[tuple[str, object, object, int, bool]] = [("", self._root_inode, self._root_inode, 0, False)]
        gone_folders: list[tuple[str, object, object, int, bool]] = []     # deleted ones: after every live one, as a
        #                      folder is walked once, and what a live one names too must not be listed as deleted
        count = 0
        self._next_ref = DELETED_REF
        self._mapped, self._said_full = 0, False
        while stack or gone_folders:
            parent_path, node, above, depth, gone = (stack or gone_folders).pop()
            if node.inum in walked:
                self.problems.append(f"{parent_path}: a directory (inode {node.inum}) already walked; listed but not "
                                     f"descended (a cycle in the image)")
                continue
            walked.add(node.inum)
            try:
                listing, broken = self._listdir(node, parent_path or "/")
            except (QnxError, *_READ_ERRORS) as exc:
                self.unreadable[parent_path or "/"] = str(exc)
                self.problems.append(f"{parent_path or '/'}: not listed ({exc})")
                continue
            if self.version == 4:
                listing = [(n, c, False, w) for n, c, w in listing] + self._deleted_slots(node, parent_path)
            else:
                listing = [(n, c, False, w) for n, c, w in listing]
                for name, cut in self._slots.pop(node.inum, []):
                    self._left += [(parent_path, name, cut)][:MAX_ENTRIES - len(self._left)]
            if not gone and not any(n == "." and self._own(n, c, node, above) for n, c, _, _ in listing):
                broken = "; ".join(filter(None, [broken, NO_DOT]))          # a block of zeros, as damage leaves, too
            if broken:
                self.unreadable[parent_path or "/"] = IN_PART + broken
                self.problems.append(f"{parent_path or '/'}: {broken}")
            seen_names: set[str] = set()
            for name, child, slot_deleted, why in listing:
                if self._own(name, child, node, above):
                    continue
                text, odd = entry_name(name)
                odd = "; ".join(filter(None, [why, odd]))
                if (name, slot_deleted) in seen_names:
                    odd = "; ".join(filter(None, [odd, "another entry of this folder has the same name"]))
                seen_names.add((name, slot_deleted))
                deleted = gone or slot_deleted
                path = f"{parent_path}/{text}"
                if not self._paths.take(path):
                    continue
                count += 1                      # each one, also those that are not read
                if count > MAX_ENTRIES:
                    self.problems.append(f"more than {MAX_ENTRIES} entries: the rest are not listed")
                    self._qnx4_deleted_notes(out)
                    self._said_at_the_end()
                    self._entries = out
                    return out                  # no deleted pass: the limit is reached
                if odd:
                    self.problems.append(f"{path}: {odd}")
                if child is None:
                    out.append(Entry(path, text, "other", 0, -(len(out) + 1), note=odd))
                    continue
                try:
                    kind = self._kind(child)
                    ref = child.inum
                    if not child.mode and not deleted:
                        nothing = NO_MODE if child.size else EMPTY_INODE
                        odd = "; ".join(filter(None, [odd, nothing]))
                        self.problems.append(f"{path}: {nothing}")
                    entry = Entry(path, text, kind, 0 if kind == "dir" else (child.size or 0), ref,
                                  btime=_ns(child.ftime), mtime=_ns(child.mtime), ctime=_ns(child.ctime),
                                  atime=_ns(child.atime), link=self._link(child, path) if kind == "symlink" else None,
                                  attributes=child.mode, uid=child.uid, gid=child.gid, note=odd)
                except (QnxError, *_READ_ERRORS) as exc:
                    self.problems.append(f"{path}: not read ({exc})")
                    out.append(Entry(path, text, "other", 0, -(len(out) + 1), note=odd))
                    continue
                if deleted:
                    entry.deleted = True
                    entry.note = ("deleted: its QNX4 directory entry is not in use (status "
                                  f"{child.inode.di_status:#04x}) but still holds its name and extents"
                                  + ("" if slot_deleted else ", in a deleted folder")
                                  + "; how QNX itself clears an entry was not seen on a volume it wrote"
                                  + (f"; {odd}" if odd else ""))
                    self._deleted_from[self._next_ref] = (self, child)
                    entry.ref = self._next_ref
                    self._next_ref += 1
                    self._by_ref[entry.ref] = entry
                else:
                    self._by_ref.setdefault(entry.ref, entry)
                    self._inodes.setdefault(entry.ref, child)
                out.append(entry)
                if kind == "dir":
                    if depth >= MAX_DEPTH:
                        self.unreadable[path] = f"directories nested deeper than {MAX_DEPTH}; not descended"
                        self.problems.append(f"{path}: {self.unreadable[path]}")
                    else:
                        # one named "." or "..", or a second of its name, last: a folder is listed at its own place first
                        folders = gone_folders if deleted else stack
                        folders.insert(0 if odd else len(folders), (path, child, node, depth + 1, deleted))
        self._count, self._said_full = count, False
        if self.version == 6 and not self._view:
            self._qnx6_deleted(out)
        self._qnx4_deleted_notes(out)
        self._said_at_the_end()
        self._entries = out
        return out

    def _said_at_the_end(self) -> None:
        for said in self._blocks.notes() + self._paths.notes():
            self.problems.always(said)

    def _qnx4_deleted_notes(self, out: list[Entry]) -> None:
        """QNX4: each deleted file's note says how many of its blocks /.bitmap has in use."""
        if self.version != 4 or not any(e.deleted for e in out):
            return
        self._bitmap = self._qnx4_bitmap(out)
        for e in out:
            if e.deleted:
                reader, node = self._deleted_from[e.ref]
                e.note += self._blocks_note(reader, node, e, self._bitmap)

    def _qnx4_bitmap(self, out: list[Entry]) -> bytes:
        """QNX4's block bitmap, the file /.bitmap (Linux's fs/qnx4 takes the root folder's file of that name, and
        counts its zero bits as the free blocks): bit b, least significant first in each byte, is the volume's block
        b from 0 (an extent's block number less 1), set while in use. That order was seen on the one QNX4 image QNX
        made (tests/fixtures/qnx-SOURCE.txt): its highest set bit is its highest live block. b"" (nothing is known)
        when there is no such file, it cannot be read, or it has its own blocks or the root folder's as free."""
        found = next((e for e in out if e.path == "/.bitmap" and e.kind == "file" and not e.deleted), None)
        if found is None:
            self.problems.append("no /.bitmap: whether deleted files' blocks are in use again is not known")
            return b""
        # only the bytes the volume's blocks need, whatever size its entry gives
        need = -(-(self._volume_blocks or MAX_MAPPED_BLOCKS) // 8)
        try:
            node = self._inodes[found.ref]
            runs = self._runs(node, need)
            size = min(node.size, need, sum(count for _start, count in runs) * self.fs.block_size)
            bitmap = RunlistStream(self.fs.fh, runs, size, self.fs.block_size).read()
            own = runs + self._runs(self._root_inode, MAX_DIR_BYTES)
        except (QnxError, *_READ_ERRORS) as exc:
            self.problems.append(f"/.bitmap was not read ({exc}): whether deleted files' blocks are in use again is "
                                 "not known")
            return b""
        if any(_bits_set(bitmap, start, count) != count for start, count in own):
            self.problems.append("/.bitmap has its own blocks or the root folder's as free, so it is not trusted: "
                                 "whether deleted files' blocks are in use again is not known")
            return b""
        return bitmap

    def _deleted_slots(self, node, parent_path: str) -> list:
        """QNX4: the slots of this folder that hold a name but are not in use, as (name, inode, True, "")."""
        found = []
        for name, inum, _status in self._slots.pop(node.inum, []):
            try:
                found.append((name, self.fs.inode(inum), True, ""))
            except _READ_ERRORS as exc:
                self.problems.append(f"{parent_path or '/'}/{escape_component(name)}: a deleted entry not read ({exc})")
        return found

    def _qnx6_deleted(self, out: list[Entry]) -> None:
        """QNX6: what the earlier snapshot holds that the current one does not, then inodes the table marks deleted
        that no name reaches. Power-Safe writes each change beside the tree, then switches superblocks: the other
        superblock (its checksum holding, its serial lower) names the tree as it was one snapshot before."""
        live = {(e.path, e.ref) for e in out}         # not by path alone: two entries can have one name
        live_ref = {}
        for e in out:
            live_ref.setdefault(e.ref, e.path)
        try:
            bitmap = _qnx6_bitmap(self.fs)
        except (QnxError, *_READ_ERRORS) as exc:
            bitmap = None
            self.problems.append(f"the block bitmap was not read ({exc}): deleted files' blocks not checked")
        shown: set[int] = set()
        try:
            older = _qnx6_older(self.fs)
        except (QnxError, *_READ_ERRORS) as exc:
            older = None
            self.problems.append(f"the earlier snapshot was not read ({exc})")
        if older is not None:
            view = QnxFS.__new__(QnxFS)
            view.__dict__.update(self.__dict__)
            view.fs, view._root_inode, view._view = older, older.root, True
            view._entries, view.problems, view.unreadable = None, bounded.Notes(), {}
            view._blocks, view._paths = bounded.Blocks(), bounded.Paths()     # it shares the live tree's blocks
            view._by_ref, view._inodes, view._slots, view._deleted_from = {}, {}, {}, {}
            view._left, view._name_only = [], set()
            then, now = older.sb.sb_serial, self.fs.sb.sb_serial
            for e in view.entries():
                if self._full():
                    break
                if (e.path, e.ref) in live or e.ref < 0:
                    continue                    # the same inode at the same path: not deleted
                node = view._inodes.get(e.ref)
                if node is None:
                    continue
                where = live_ref.get(e.ref)
                how = (f"inode {e.ref} is at {where} now (moved, renamed, or its number given again)" if where
                       else "deleted, or renamed and deleted, since")
                odd = f"; {e.note}" if e.note else ""
                e.note = (f"in the earlier snapshot (superblock serial {then}), not in the current one ({now}): "
                          f"{how}; read from the earlier snapshot's tree"
                          + self._blocks_note(view, node, e, bitmap) + odd)
                shown.add(e.ref)                # the inode number (before _add_deleted gives the entry its ref)
                self._add_deleted(out, e, view, node)
            for problem in view.problems:
                self.problems.append(f"the earlier snapshot: {problem}")
        self._marked_deleted(out, set(live_ref) | shown, bitmap)
        self._names_only(out, self._left, "a cleared slot of this folder")
        if older is not None:
            self._names_only(out, view._left, f"a cleared slot of this folder in the earlier snapshot (superblock "
                                              f"serial {older.sb.sb_serial})")

    def _names_only(self, out: list[Entry], left: list, where: str) -> None:
        """QNX6: the names cleared slots still hold, each as a deleted entry of kind "other" with no size, times or
        contents. A name already listed as deleted (with what it held) is not listed again."""
        listed, live = set(), set()
        for e in out:
            (listed if e.deleted else live).add(e.path)
        for parent_path, name, cut in left:
            text, odd = entry_name(name.decode(errors="surrogateescape"))
            path = f"{parent_path}/{text}"
            if path in listed:
                continue
            if self._full():
                return
            if not self._paths.take(path):
                continue
            listed.add(path)
            note = (f"the name only: {where} still holds it"
                    + (", its length cleared (read to its first zero byte)" if cut else "")
                    + ". The entry was removed or renamed; which inode it named, its kind, size, times and contents "
                      "are not known (the size shown is not its size). How QNX itself clears a slot was not seen on "
                      "a volume it wrote")
            if odd:
                note += f"; {odd}"
            if path in live:
                note += f"; a live entry of this folder has this name too: the path {path} opens that one, not this"
            entry = Entry(path, text, "other", 0, self._next_ref, deleted=True, note=note)
            self._next_ref += 1
            self._count += 1
            self._by_ref[entry.ref] = entry
            self._name_only.add(entry.ref)
            out.append(entry)

    def _marked_deleted(self, out: list[Entry], named: set[int], bitmap) -> None:
        """QNX6 inodes whose status is QNX6_FILE_DELETED (2, as Linux's qnx6_fs.h names it) and that no name reaches,
        at the root as "(inode N)". None of the test images holds one: whether QNX keeps them is not known."""
        per = c_qnx6.QNX6_INODE_SIZE if hasattr(c_qnx6, "QNX6_INODE_SIZE") else 128
        size = min(self.fs.sb.Inode.size, self.fs.num_inodes * per) // per * per
        status_at = 8 + 6 * 4 + 2 * 2 + 16 * 4 + 1   # di_status: after di_filelevels (offset 100)
        marked = []
        # read in pieces (the commit security review of 47250202: the table was read whole)
        for piece_at in range(0, size, TABLE_PIECE):
            try:
                self.fs._inodes.seek(piece_at)
                piece = self.fs._inodes.read(min(TABLE_PIECE, size - piece_at))
            except _READ_ERRORS as exc:
                self.problems.append(f"the inode table was not read for deleted inodes ({exc})")
                break
            for k in range(len(piece) // per):
                if piece[k * per + status_at] == c_qnx6.QNX6_FILE_DELETED:
                    inum = (piece_at // per) + k + 1
                    if inum not in named and len(marked) < MAX_ENTRIES:
                        marked.append(inum)
        for inum in marked:
            if self._full():
                return
            try:
                node = self.fs.inode(inum)
                kind = self._kind(node)
                e = Entry(f"/(inode {inum})", f"(inode {inum})", kind, 0 if kind == "dir" else (node.size or 0), inum,
                          btime=_ns(node.ftime), mtime=_ns(node.mtime), ctime=_ns(node.ctime), atime=_ns(node.atime),
                          attributes=node.mode, uid=node.uid, gid=node.gid)
            except (QnxError, *_READ_ERRORS) as exc:
                self.problems.append(f"inode {inum}, marked deleted, not read ({exc})")
                continue
            e.note = (f"inode {inum}'s status is deleted (QNX6_FILE_DELETED) and no name reaches it (its name and "
                      "folder are unknown; listed at the root)" + self._blocks_note(self, node, e, bitmap))
            self._add_deleted(out, e, self, node)

    def _blocks_note(self, reader, node, entry: Entry, bitmap) -> str:
        """How many of the file's blocks the current snapshot uses again (they may hold another file's data)."""
        if entry.kind == "dir" or not entry.size or bitmap is None:
            return ""
        try:
            runs = reader._runs(node)
        except (QnxError, *_READ_ERRORS) as exc:
            return f"; its blocks were not mapped ({exc})"
        base = self.fs._blocks_offset if self.version == 6 else 0
        where = "in the current snapshot" if self.version == 6 else "by /.bitmap"
        total = sum(count for _start, count in runs)
        self._mapped += total
        if self._mapped > MAX_MAPPED_BLOCKS:   # a total budget across all deleted files (security review of 47250202)
            if self._mapped - total <= MAX_MAPPED_BLOCKS:
                self.problems.append(f"deleted files' blocks past {MAX_MAPPED_BLOCKS} in all not checked against the "
                                     "bitmap")
            return "; its blocks were not checked against the bitmap (the limit for all deleted files was reached)"
        if not _covered(runs, base, node.size, self.fs.block_size, bitmap):
            return "; whether its blocks are in use again is not known (the block bitmap does not cover them)"
        used = sum(_bits_set(bitmap, start - base, count) for start, count in runs)
        if not used:
            return f"; its {total} block(s) are free {where}"
        return f"; {used} of its {total} block(s) are in use {where}: they may hold other data now"

    def _full(self) -> bool:
        """MAX_ENTRIES reached, live and deleted together (said once)."""
        if self._count < MAX_ENTRIES:
            return False
        if not self._said_full:
            self._said_full = True
            self.problems.append(f"more than {MAX_ENTRIES} entries: the rest are not listed")
        return True

    def _add_deleted(self, out: list[Entry], entry: Entry, reader, node) -> None:
        if not self._paths.take(entry.path):        # the earlier snapshot's paths too: one room for all that is listed
            return
        self._count += 1
        entry.deleted = True
        entry.ref = self._next_ref
        self._next_ref += 1
        self._deleted_from[entry.ref] = (reader, node)
        self._by_ref[entry.ref] = entry
        out.append(entry)

    def entry(self, ref: int) -> Entry:
        if self._entries is None:
            self.entries()
        found = self._by_ref.get(ref)
        if found is None:
            raise QnxError(f"no inode {ref} in the QNX tree")
        return found

    def in_use_again(self, entry: Entry) -> tuple[int, int] | str:
        """files.deleted_clusters for a deleted file: (its blocks, how many the bitmap has in use: QNX6's current
        snapshot's, QNX4's /.bitmap), or "unknown" (no bitmap read, or one that does not cover the blocks)."""
        from .files import MAX_CLUSTERS_CHECKED

        reader, node = self._deleted_from.get(entry.ref) or (None, None)
        if reader is None:
            return "unknown"
        runs, base = reader._runs(node), 0
        total = sum(count for _start, count in runs)
        if self.version == 6:
            base = self.fs._blocks_offset
            if self._bitmap is None:
                self._bitmap = _qnx6_bitmap(self.fs)
        bitmap = self._bitmap or b""
        if total > MAX_CLUSTERS_CHECKED or not _covered(runs, base, node.size, self.fs.block_size, bitmap):
            return "unknown"
        return total, sum(_bits_set(bitmap, start - base, count) for start, count in runs)

    def open(self, entry: Entry):
        if entry.kind == "dir":
            return io.BytesIO(b"")
        if entry.kind == "symlink":
            return io.BytesIO((entry.link or "").encode("utf-8", "surrogateescape"))
        if self._entries is None:
            self.entries()
        if entry.ref in self._name_only:
            raise QnxError("only its name was found, in a cleared directory slot: no contents are known for it")
        reader, node = self._deleted_from.get(entry.ref) or (self, self._inodes.get(entry.ref))
        if node is None:
            raise QnxError(f"no inode {entry.ref} in the QNX tree")
        try:
            runs = reader._runs(node)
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
