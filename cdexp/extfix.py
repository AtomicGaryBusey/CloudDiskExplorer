"""Hardening for dissect.extfs: block maps are walked with no depth, fan-out or loop checks.

ext4 extent trees: `_parse_extents` recurses into every index entry without checking that the
child's depth is one less, that the entry count fits the node, or that a block was not visited
before. A few index blocks that all point to the same child (a DAG) fan out geometrically: three
crafted blocks give 4 * 340^3 = 157 M extents, which `INode.dataruns` collects into one list.

ext2/3 block maps: `_parse_indirect` returns one list item per block of the declared file size,
including `[0] * n` for holes, so a sparse file (or a crafted size) of a few TiB builds a list of
hundreds of millions of block numbers. Indirect blocks are not checked for reuse either.

`patch()` replaces `_parse_extents` with a checked walk (depth <= 5 and strictly decreasing,
entries <= eh_max <= what the node holds, no block visited twice) and replaces the block-map half
of `INode.dataruns` with a walk that builds merged runs directly: a hole at any level is one
sparse run, and an indirect block seen twice is an error. Work and memory are then bounded by the
number of distinct blocks the tree really uses. Violations raise dissect.extfs `Error`, which the
directory walker counts as an unreadable directory and `cat`/`cp` report as an error.

Directories (`iterdir`), which it replaces too: dissect.extfs left out, with nothing said, a last entry of 12 bytes
that ends the directory (a name of up to 4 characters in a full block: ext2 and ext3, and ext4 without metadata
checksums) and an entry naming the volume's last inode; at a damaged entry it ended the whole directory, not that
block; and it knew no directory kept in its own inode (ext4's inline_data: every small folder was listed empty).
Data kept inline is read whole (`open`): only its first 60 bytes, those of i_block, were.
"""

from __future__ import annotations

import io
import stat
import struct

_patched = False

MAX_DAMAGED_BLOCKS = 64   # of one directory: after so many its other blocks are not read (a crafted one names any)
PIECE_BLOCKS = 64         # directory blocks read at a time

MAX_EXTENT_DEPTH = 5  # EXT4_MAX_EXTENT_DEPTH in the Linux kernel


INCOMPAT_META_BG = 0x10
RO_COMPAT_SPARSE_SUPER, COMPAT_SPARSE_SUPER2 = 0x1, 0x200


def _has_super(fs, group: int) -> bool:
    """Whether a block group holds a superblock backup (and so its first block is the superblock's)."""
    sb = fs.sb
    if group == 0:
        return True
    if sb.s_feature_compat & COMPAT_SPARSE_SUPER2:
        return group in tuple(getattr(sb, "s_backup_bgs", ()) or ())
    if not sb.s_feature_ro_compat & RO_COMPAT_SPARSE_SUPER:
        return True
    if group == 1:
        return True
    for base in (3, 5, 7):
        n = base
        while n < group:
            n *= base
        if n == group:
            return True
    return False


def group_desc_offset(fs, group: int) -> int:
    """Where block group `group`'s descriptor is, in bytes. Without meta_bg, in the table after the superblock. With
    meta_bg, from metadata group s_first_meta_bg on, each metadata group (as many block groups as one block holds
    descriptors) keeps its descriptors in its own first block group: in its first block, or the one after the
    superblock backup there (resize2fs turns a volume grown past its reserved descriptor blocks into meta_bg).
    dissect.extfs reads them all from the table after the superblock, so every group past the first metadata group
    got another group's descriptor, and its files were read wrong."""
    size, bs, sb = fs._group_desc_size, fs.block_size, fs.sb
    if not sb.s_feature_incompat & INCOMPAT_META_BG:
        return fs.groups_offset + group * size
    per = max(1, bs // size)
    meta = group // per
    if meta < sb.s_first_meta_bg:
        return fs.groups_offset + group * size
    first = meta * per
    block = sb.s_first_data_block + first * sb.s_blocks_per_group + (1 if _has_super(fs, first) else 0)
    return block * bs + (group % per) * size


def inline_bytes(node) -> bytes:
    """What an inode keeps in itself (inline_data): the 60 bytes of i_block, then the system.data attribute in the rest
    of the inode, read raw: dissect.extfs's structure ends at 256 bytes whatever the inode's size."""
    from . import extdeleted

    fs = node.extfs
    group, index = divmod(node.inum - 1, fs.sb.s_inodes_per_group)
    desc = fs._read_group_desc(group)
    table = desc.bg_inode_table_lo | (getattr(desc, "bg_inode_table_hi", 0) << 32)
    size = fs.sb.s_inode_size
    fs.fh.seek(table * fs.block_size + index * size)
    inode = extdeleted.decode_inode(fs.fh.read(size), size)
    return (extdeleted.inline_data(inode) or b"") if inode else b""


def directory_block(block: bytes, inodes: int, filetype: bool):
    """(inode number, name, file type or None) of a directory block's live entries. Raises ValueError, after the
    entries before it, at one that cannot be right: where the next would begin is then not known."""
    at, end, strange = 0, len(block), 0
    while at < end:
        if at + 8 > end:
            raise ValueError(f"an entry at {at:#x} has no room")
        inode, length, name_length, kind = struct.unpack_from("<IHBB", block, at)
        if not filetype:
            name_length, kind = name_length | kind << 8, 0
        if end == 1 << 16 and length in (0, 0xFFFF):        # how 65,536 is written
            length = end
        if length < 8 or length % 4 or at + length > end:
            raise ValueError(f"an entry at {at:#x} is {length} bytes long")
        if 0 < inode <= inodes:
            yield inode, block[at + 8:at + 8 + name_length], kind or None
        elif inode:
            strange += 1
        at += length
    if strange:
        raise ValueError(f"{strange} entries name inodes the volume does not have")


def patch() -> None:
    global _patched
    if _patched:
        return
    from dissect.extfs import extfs
    from dissect.extfs.c_ext import FILETYPES, c_ext
    from dissect.extfs.exceptions import Error, NotADirectoryError

    def _read_group_desc(self, group_num: int):
        """dissect.extfs's, with the descriptor found where meta_bg puts it (group_desc_offset)."""
        if group_num >= self.groups_count:
            raise Error("Group number exceeds amount of groups")
        self.fh.seek(group_desc_offset(self, group_num))
        group_desc = self._group_desc_struct(self.fh)
        if self._group_desc_struct == c_ext.ext4_group_desc:
            block_bitmap = (group_desc.bg_block_bitmap_hi << 32) | group_desc.bg_block_bitmap_lo
            inode_bitmap = (group_desc.bg_inode_bitmap_hi << 32) | group_desc.bg_inode_bitmap_lo
            table_block = (group_desc.bg_inode_table_hi << 32) | group_desc.bg_inode_table_lo
        else:
            block_bitmap = group_desc.bg_block_bitmap_lo
            inode_bitmap = group_desc.bg_inode_bitmap_lo
            table_block = group_desc.bg_inode_table_lo
        if block_bitmap > self.last_block or inode_bitmap > self.last_block or table_block > self.last_block:
            raise Error("Group descriptor block locations exceed last block")
        return group_desc

    extfs.ExtFS._read_group_desc = _read_group_desc

    original_dataruns = extfs.INode.dataruns

    def _parse_extents(inode, buf, _depth=None, _seen=None):
        header = c_ext.ext4_extent_header(buf)
        if header.eh_magic != 0xF30A:
            raise Error("Invalid extent_header magic")
        block_size = inode.extfs.block_size
        if _seen is None:  # the root, in the inode's 60-byte i_block
            _seen = set()
            capacity = 4
            if header.eh_depth > MAX_EXTENT_DEPTH:
                raise Error(f"Extent tree depth {header.eh_depth} exceeds {MAX_EXTENT_DEPTH}")
        else:
            capacity = (block_size - 12) // 12
            if header.eh_depth != _depth:
                raise Error(f"Extent tree node has depth {header.eh_depth}, expected {_depth}")
        if header.eh_entries > header.eh_max or header.eh_max > capacity:
            raise Error(
                f"Extent tree node claims {header.eh_entries} of {header.eh_max} entries; it holds {capacity}"
            )
        if header.eh_depth == 0:
            for _ in range(header.eh_entries):
                yield c_ext.ext4_extent(buf)
            return
        children = []
        for _ in range(header.eh_entries):
            idx = c_ext.ext4_extent_idx(buf)
            children.append((idx.ei_leaf_hi << 32) | idx.ei_leaf_lo)
        for child in children:
            if child in _seen:
                raise Error(f"Extent tree visits block {child} twice")
            _seen.add(child)
            fh = inode.extfs.fh
            fh.seek(child * block_size)
            yield from _parse_extents(inode, io.BytesIO(fh.read(block_size)), header.eh_depth - 1, _seen)

    def _block_map_runs(inode) -> list[tuple[int | None, int]]:
        block_size = inode.extfs.block_size
        per_block = block_size // 4
        i_blocks = c_ext.uint32[15](inode.inode.i_block)
        runs: list[list] = []
        seen: set[int] = set()

        def add(block: int | None, count: int) -> None:
            if runs:
                last = runs[-1]
                if block is None and last[0] is None:
                    last[1] += count
                    return
                if block is not None and last[0] is not None and last[0] + last[1] == block:
                    last[1] += count
                    return
            runs.append([block, count])

        def walk(pointer: int, level: int, wanted: int) -> int:
            span = min(wanted, per_block**level)
            if pointer == 0:  # a hole: one sparse run, whatever its level
                add(None, span)
                return span
            if level == 0:
                add(pointer, 1)
                return 1
            if pointer in seen:
                raise Error(f"Indirect block {pointer} is used twice in {inode!r}")
            seen.add(pointer)
            child_span = per_block ** (level - 1)
            fh = inode.extfs.fh
            fh.seek(pointer * block_size)
            pointers = c_ext.uint32[min(per_block, (span + child_span - 1) // child_span)](fh)
            done = 0
            for child in pointers:
                done += walk(child, level - 1, span - done)
                if done >= span:
                    break
            return done

        remaining = (inode.size + block_size - 1) // block_size
        for block in i_blocks[: min(remaining, 12)]:
            add(block or None, 1)
        remaining -= min(remaining, 12)
        for level in (1, 2, 3):
            if remaining <= 0:
                break
            remaining -= walk(i_blocks[11 + level], level, remaining)
        return [(block, count) for block, count in runs]

    def _in_inode(node) -> bool:
        """Whether an inode's contents are in the inode itself: its i_block then holds no block numbers."""
        flags = node.inode.i_flags
        return bool(flags & c_ext.EXT4_INLINE_DATA_FL) or (stat.S_ISLNK(node.inode.i_mode) and node.size < 60
                                                           and not flags & c_ext.EXT4_EXTENTS_FL)

    def _directory_blocks(node):
        """Each block of a directory that is on the disk, or, for one kept in its inode, its one or two parts."""
        fs, fh, bs = node.extfs, node.extfs.fh, node.extfs.block_size
        if node.inode.i_flags & c_ext.EXT4_INLINE_DATA_FL:
            data = inline_bytes(node)
            yield data[4:60]            # after the parent's inode number ("." and ".." have no entries)
            if len(data) > 60:
                yield data[60:]
            return
        left = -(-node.size // bs)
        for start, count in node.dataruns():
            count = min(count, left)
            left -= count
            for first in range(0, count if start is not None else 0, PIECE_BLOCKS):
                many = min(PIECE_BLOCKS, count - first)
                fh.seek((start + first) * bs)
                data = fh.read(many * bs)
                for n in range(many):
                    yield data[n * bs:(n + 1) * bs]
            if left <= 0:
                return

    def iterdir(self):
        """The entries of every block of the directory. What could not be read is said in `listing_problem`, once the
        last entry is given (index._walk records it)."""
        if not stat.S_ISDIR(self.inode.i_mode):     # (not `filetype`, which is what the entry naming it says)
            raise NotADirectoryError(f"{self!r} is not a directory")
        fs = self.extfs
        filetype = bool(fs.sb.s_feature_incompat & c_ext.EXT2_FEATURE_INCOMPAT_FILETYPE)
        self.listing_problem, damaged, why = None, 0, ""
        for block in _directory_blocks(self):
            try:
                if not block:
                    raise ValueError("a block is past the end of the volume")
                for inum, name, kind in directory_block(block, fs.sb.s_inodes_count, filetype):
                    yield fs.get_inode(inum, name.decode(errors="surrogateescape"), FILETYPES.get(kind))
            except ValueError as exc:
                damaged, why = damaged + 1, why or str(exc)
                if damaged >= MAX_DAMAGED_BLOCKS:
                    why += "; its blocks after these were not read"
                    break
        if damaged:
            self.listing_problem = f"{damaged} of its blocks are damaged ({why}): the entries that could be read are listed"

    original_open = extfs.INode.open

    def open_(self):
        if self.inode.i_flags & c_ext.EXT4_INLINE_DATA_FL:
            buf = io.BytesIO(inline_bytes(self)[:self.size])
            buf.size = self.size
            return buf
        return original_open(self)

    extfs.INode.open = open_
    extfs.INode.iterdir = iterdir

    def dataruns(self):
        if _in_inode(self):
            return []       # its i_block was read as a block map: the text of a short link gave it blocks of others
        if not self._runlist and not self.inode.i_flags & c_ext.EXT4_EXTENTS_FL:
            self._runlist = _block_map_runs(self)
        return original_dataruns(self)

    extfs._parse_extents = _parse_extents
    extfs.INode.dataruns = dataruns
    _patched = True
