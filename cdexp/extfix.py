"""Hardening for dissect.extfs: block maps are walked with no depth, fan-out or loop checks.

ext4 extent trees: `_parse_extents` recurses into every index entry without checking that the
child's depth is one less, that the entry count fits the node, or that a block was not visited
before. A few index blocks that all point to the same child (a DAG) fan out geometrically: three
crafted blocks give 4 * 340^3 = 157 M extents, which `INode.dataruns` collects into one list.

ext2/3 block maps: `_parse_indirect` returns one list item per block of the declared file size,
including `[0] * n` for holes, so a sparse file (or a crafted size) of a few TiB builds a list of
hundreds of millions of block numbers. Indirect blocks are not checked for reuse either.

Times: dissect reads the seconds as unsigned, so one before 1970 or in an epoch the extra bits give came out 2^32
seconds late, and reads the extra fields without asking whether the inode has them (i_extra_isize). Compared with
Linux 6.8 (tests/linuxvm).

`patch()` replaces `_parse_extents` with a checked walk (depth <= 5 and strictly decreasing,
entries <= eh_max <= what the node holds, no block visited twice) and replaces the block-map half
of `INode.dataruns` with a walk that builds merged runs directly: a hole at any level is one
sparse run, and an indirect block seen twice is an error. Work and memory are then bounded by the
number of distinct blocks the tree really uses. Violations raise dissect.extfs `Error`, which the
directory walker counts as an unreadable directory and `cat`/`cp` report as an error.
"""

from __future__ import annotations

import functools
import io
import stat
import struct

from . import fscrypt
from .unread import EMPTY_INODE, NO_INODE_TABLE, unanswered

_patched = False

CASEFOLD_FL = 0x40000000       # an inode's: a folder that ignores case
MAX_EXTENT_DEPTH = 5  # EXT4_MAX_EXTENT_DEPTH in the Linux kernel
MAX_MISSED = 1 << 12  # lost group descriptors with no copy, after which none is looked for: a crafted volume can claim millions of groups


INCOMPAT_META_BG = 0x10
RO_COMPAT_SPARSE_SUPER, COMPAT_SPARSE_SUPER2 = 0x1, 0x200


BIGALLOC = 0x200                # s_feature_ro_compat


class _Alike:
    """A volume read with another superblock."""

    def __init__(self, fh, superblock: bytes):
        self.fh, self.superblock, self.at = fh, superblock, 0

    def seek(self, offset, whence=0):
        self.at = self.fh.seek(offset, whence)
        return self.at

    def tell(self):
        return self.at

    def read(self, size=-1):
        self.fh.seek(self.at)
        data = self.fh.read(size)
        first, end = max(self.at, 1024), min(self.at + len(data), 1024 + len(self.superblock))
        if first < end:
            data = data[:first - self.at] + self.superblock[first - 1024:end - 1024] + data[end - self.at:]
        self.at += len(data)
        return data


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


def group_desc_copies(fs, group: int):
    """Where the copies of a block group's descriptor are, in bytes: after the superblock's copies, in groups 1, 3 and others;
    of a metadata group (meta_bg) in its second and its last group."""
    size, bs, sb = fs._group_desc_size, fs.block_size, fs.sb
    per = max(1, bs // size)
    meta = group // per
    if sb.s_feature_incompat & INCOMPAT_META_BG and meta >= sb.s_first_meta_bg:
        holders, offset = [meta * per + 1, meta * per + per - 1], group % per * size
    else:
        backups = tuple(getattr(sb, "s_backup_bgs", ()) or ()) if sb.s_feature_compat & COMPAT_SPARSE_SUPER2 else (1, 3, 5, 7, 9)
        holders, offset = backups, group * size
    for holder in holders:
        if 0 < holder < fs.groups_count:
            block = sb.s_first_data_block + holder * sb.s_blocks_per_group
            yield (block + (1 if _has_super(fs, holder) else 0)) * bs + offset


KINDS = {stat.S_IFREG: "file", stat.S_IFDIR: "folder", stat.S_IFLNK: "symbolic link", stat.S_IFCHR: "character device",
         stat.S_IFBLK: "block device", stat.S_IFIFO: "pipe", stat.S_IFSOCK: "socket"}


def type_of(named: int | None, mode_of) -> int:
    """What a file is, as in Linux: what its inode's mode says (`mode_of` reads it), ext's or XFS's. dissect's is what the entry
    that names it says (`named`), which can be of another time (a journal not replayed, an inode used again): the target of
    a link was then not read, nor a folder's names. The entry's counts where the inode says nothing."""
    try:
        own = stat.S_IFMT(mode_of())
    except Exception:       # the walk reads the inode too, and says why it cannot
        if not named:
            raise
        return named
    return own if own in KINDS or not named else named


def named_otherwise(named: int | None, mode: int) -> str:
    """What an index says of an entry whose type is not its inode's, or ""."""
    own = stat.S_IFMT(mode)
    if not named or named == own or own not in KINDS:
        return ""
    return (f"its folder names it as a {KINDS.get(named, 'file of a type unknown')}, and its inode is a {KINDS[own]}'s: one "
            f"of the two is older, as where the journal was not replayed, or the inode was used again for another file")


def dir_entries(block: bytes, inodes: int, named: bool, damage: list, number: int = 0, after: bool = False):
    """(inode number, name, file type) of the entries of one directory block, checked as Linux checks them
    (ext4_check_dir_entry). What stops the reading is added to `damage`. `after`: also the 8 bytes past the name, where a folder
    that is encrypted and ignores case keeps its hash (ext4_dir_entry_hash)."""
    at, end = 0, len(block)
    if not end and number:
        return                              # an inline folder with no second part
    while at < end:
        if end - at < 8:
            damage.append(f"block {number}: {end - at} bytes left over at {at}")
            return
        inum, length, name_len, kind = struct.unpack_from("<IHBB", block, at)
        if not named:                       # no filetype feature: Linux leaves in this byte what the block held
            kind = 0
        if end >= 65536 and length in (0, 65535):
            length = 65536
        if length < 12 or length % 4 or at + length > end or 8 + name_len > length or inum > inodes:
            damage.append(f"block {number}: a damaged entry at {at} (inode {inum}, length {length}, name of "
                          f"{name_len} bytes)")
            return
        if inum and name_len:
            past = at + (8 + name_len + 3 & ~3)
            yield (inum, block[at + 8:at + 8 + name_len], kind, *((block[past:min(past + 8, at + length)],) if after else ()))
        at += length


def _blocks(node, damage: list):
    """(number, bytes) of a folder's blocks, holes left out. Never more of them than the volume has."""
    fs, number, left = node.extfs, 0, node.extfs.block_count
    total = (node.size + fs.block_size - 1) // fs.block_size
    for start, count in node.dataruns():
        count = min(count, total - number)
        if start is not None:
            for i in range(count):
                if left <= 0:
                    damage.append(f"block {number + i}: more blocks than the volume has")
                    return
                left -= 1
                fs.fh.seek((start + i) * fs.block_size)
                yield number + i, fs.fh.read(fs.block_size)
        number += count


def inline_parts(node) -> tuple[bytes, bytes]:
    """An inline file's or folder's data: what i_block holds, and the system.data attribute's value after it. Raises
    dissect.extfs's Error where the size says that there is a second part and the inode has none."""
    from dissect.extfs.exceptions import Error

    from .extdeleted import MAX_INLINE, _inode_xattr_at, decode_inode

    fs = node.extfs
    group, index = divmod(node.inum - 1, fs.sb.s_inodes_per_group)
    desc = fs._read_group_desc(group)
    table = desc.bg_inode_table_lo | getattr(desc, "bg_inode_table_hi", 0) << 32
    fs.fh.seek(table * fs.block_size + index * fs.sb.s_inode_size)
    inode = decode_inode(fs.fh.read(fs.sb.s_inode_size), fs.sb.s_inode_size)
    if inode is None:
        raise Error(f"{node!r}: cut off")
    at, length = _inode_xattr_at(inode["extra"], 7, b"data")
    if at == 0 and inode["size"] > 60:
        raise Error(f"{node!r}: inline data of {inode['size']} bytes, but the inode holds only the first 60")
    return inode["i_block"], inode["extra"][at:at + min(length, MAX_INLINE)] if at else b""


def patch() -> None:
    global _patched
    if _patched:
        return
    from dissect.extfs import extfs
    from dissect.extfs.c_ext import FILETYPES, c_ext
    from dissect.extfs.exceptions import Error, NotADirectoryError

    def _read_group_desc(self, group_num: int):
        """dissect.extfs's, with the descriptor found where meta_bg puts it (group_desc_offset). One that is lost is read from
        its copies: where the group's tables lie does not change, and the rest, which Linux keeps current only in the first,
        is left out, as if every inode of the group were in use."""
        if group_num >= self.groups_count:
            raise Error("Group number exceeds amount of groups")
        try:
            own = one_at(self, group_desc_offset(self, group_num))
            if own.bg_inode_table_lo or getattr(own, "bg_inode_table_hi", 0):
                return own
            failed = None
        except (Error, EOFError, OSError) as exc:
            if unanswered(exc) is not None:
                raise
            own, failed = None, exc
        missed = self.__dict__.setdefault("cdexp_desc_missed", [0])
        for at in group_desc_copies(self, group_num) if missed[0] < MAX_MISSED else ():
            try:
                copy = one_at(self, at)
            except (Error, EOFError, OSError) as exc:
                if unanswered(exc) is not None:
                    raise
                continue
            if copy.bg_inode_table_lo or getattr(copy, "bg_inode_table_hi", 0):
                for name in ("bg_flags", "bg_itable_unused_lo", "bg_itable_unused_hi"):
                    if hasattr(copy, name):
                        setattr(copy, name, 0)
                self.__dict__.setdefault("cdexp_desc_copied", set()).add(group_num)
                return copy
        missed[0] += 1
        if failed is not None:
            raise failed
        return own

    def one_at(self, at: int):
        self.fh.seek(at)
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

    original_init = extfs.ExtFS.__init__

    @functools.wraps(original_init)
    def __init__(self, fh):
        """dissect.extfs's refuses bigalloc, whose clusters are larger than its blocks, though only the block bitmaps
        count in clusters: every block number read here is a block's. It is shown the two sizes alike."""
        fh.seek(1024)
        head = fh.read(1024)
        blocks, clusters, per_group, clusters_per_group = \
            struct.unpack_from("<4I", head, 0x18) if len(head) == 1024 else (0, 0, 0, 0)
        if blocks == clusters or not struct.unpack_from("<I", head, 0x64)[0] & BIGALLOC or \
                not blocks <= clusters <= 20 or per_group != clusters_per_group << clusters - blocks:
            original_init(self, fh)     # which refuses it, as Linux does where the sizes do not agree
            return
        original_init(self, _Alike(fh, head[:0x1C] + head[0x18:0x1C] + head[0x20:]))
        self.fh = fh
        self.sb.s_log_cluster_size = clusters

    extfs.ExtFS.__init__ = __init__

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
        return bool(flags & c_ext.EXT4_INLINE_DATA_FL) or (node.size < 60 and not flags & c_ext.EXT4_EXTENTS_FL
                                                           and stat.S_ISLNK(node.inode.i_mode))

    def dataruns(self):
        if _in_inode(self):
            return []       # its i_block was read as a block map: the text of a short link gave it blocks of others
        if not self._runlist and not self.inode.i_flags & c_ext.EXT4_EXTENTS_FL:
            self._runlist = _block_map_runs(self)
        return original_dataruns(self)

    def _ns(inode, name: str, extra: str, extra_end: int) -> int:
        """An inode's time as Linux reads it (fs/ext4/ext4.h): signed seconds, and the extra field's epoch bits and
        nanoseconds only where i_extra_isize says that the inode has the field."""
        raw = inode.inode
        seconds = getattr(raw, name)
        seconds -= (seconds & 0x80000000) << 1
        fits = inode.extfs.sb.s_inode_size > 128 and 128 + raw.i_extra_isize >= extra_end
        more = getattr(raw, extra) if fits else 0
        return (seconds + ((more & 3) << 32)) * 1_000_000_000 + (more >> 2)

    def crtime_ns(self) -> int | None:
        if self.extfs.sb.s_inode_size <= 128 or 128 + self.inode.i_extra_isize < 0x94:
            return None                     # no birth time: Linux gives none
        return _ns(self, "i_crtime", "i_crtime_extra", 0x98)

    original_open = extfs.INode.open

    def open_(self):
        """dissect.extfs's, but an inline file whole: it reads only the 60 bytes in i_block, not what follows them in
        the inode's system.data attribute."""
        if not self.inode.i_flags & c_ext.EXT4_INLINE_DATA_FL:
            return original_open(self)
        data = b"".join(inline_parts(self))
        if len(data) < self.size <= self.extfs.block_size:      # made longer in place: Linux reads zeros after them
            data = data.ljust(self.size, b"\0")
        stream = io.BytesIO(data[: self.size])
        stream.size = self.size
        return stream

    def cdexp_lost(self) -> str:
        """Why an inode that a live name gives says nothing of the file, or "": it is all zeros, or the descriptor of its
        group is, and what was read as the inode is the volume's first bytes. Both were listed as files of no bytes."""
        fs = self.extfs
        group = fs._read_group_desc((self.inum - 1) // fs.sb.s_inodes_per_group)
        if not (group.bg_inode_table_lo or getattr(group, "bg_inode_table_hi", 0)):
            return NO_INODE_TABLE
        return "" if any(self.inode.dumps()[:128]) else EMPTY_INODE        # (past its own size dissect has the next one's)

    def cdexp_named(self) -> str:
        said = named_otherwise(self._filetype, self.inode.i_mode)
        return "" if said and self.cdexp_lost() else said

    def iterdir(self):
        """The folder's entries as Linux lists them. dissect.extfs's stopped before an entry in the last 12 bytes,
        left out the volume's last inode, and at an entry of length 0 dropped the rest of the folder. Here a damaged
        entry costs the rest of its own block, as in Linux, and `cdexp_damage` says so for the index."""
        if not stat.S_ISDIR(self.inode.i_mode):     # (not `filetype`, which is what the entry naming it says)
            raise NotADirectoryError(f"{self!r} is not a directory")
        fs, damage = self.extfs, []
        self.cdexp_damage = damage
        named = fs._dirtype is c_ext.ext2_dir_entry_2
        if self.inode.i_flags & c_ext.EXT4_INLINE_DATA_FL:
            first, rest = inline_parts(self)            # the parent's inode number, then entries
            blocks = enumerate((first[4:min(self.size, 60)], rest[:max(0, self.size - 60)]))
        else:
            blocks = _blocks(self, damage)
        sealed = self.inode.i_flags & c_ext.EXT4_ENCRYPT_FL
        hashed = None                       # the version of an encrypted folder's hash; -1: it has none
        for number, block in blocks:
            if sealed and hashed is None:
                hashed = _hash_version(self, block)
            for inum, name, kind, *after in dir_entries(block, fs.sb.s_inodes_count, named, damage, number, bool(sealed)):
                shown = name.decode(errors="surrogateescape") if not sealed or len(name) < fscrypt.SHORTEST else \
                    fscrypt.nokey_name(name, *_hash_of(self, name, hashed, *after))
                yield fs.get_inode(inum, shown, FILETYPES.get(kind))

    def _hash_version(folder, first: bytes) -> int:
        """How Linux hashes a folder's names as it lists them (is_dx_dir): as its index says, or the superblock for one of one block."""
        sb = folder.extfs.sb
        if not sb.s_feature_compat & 0x20:              # dir_index
            return -1
        indexed = folder.inode.i_flags & c_ext.EXT4_INDEX_FL
        if not indexed and folder.size > folder.extfs.block_size and not folder.inode.i_flags & c_ext.EXT4_INLINE_DATA_FL:
            return -1
        version = first[0x1C] if indexed and len(first) > 0x1C else sb.s_def_hash_version
        return version + 3 if version <= 2 and sb.s_flags & 2 else version         # unsigned characters

    def _hash_of(folder, name: bytes, version: int, after: bytes) -> tuple[int, int]:
        if folder.inode.i_flags & CASEFOLD_FL:
            return struct.unpack("<II", after) if len(after) == 8 else (0, 0)
        return version >= 0 and fscrypt.ext_hash(name, version, folder.extfs.sb.s_hash_seed) or (0, 0)         # 0 is a version: the oldest one

    plain_link = extfs.INode.link.func

    def link(self) -> str:
        if not self.inode.i_flags & c_ext.EXT4_ENCRYPT_FL or not stat.S_ISLNK(self.inode.i_mode):
            return plain_link(self)
        return fscrypt.nokey_target(self.open().read(4096))

    def cdexp_sealed(self) -> bool:
        return bool(self.inode.i_flags & c_ext.EXT4_ENCRYPT_FL)

    extfs.INode.iterdir = iterdir
    extfs.INode.cdexp_lost = cdexp_lost
    extfs.INode.cdexp_named = cdexp_named
    extfs.INode.cdexp_sealed = cdexp_sealed
    extfs.INode.link = functools.cached_property(link)
    extfs.INode.link.__set_name__(extfs.INode, "link")
    extfs.INode.filetype = property(lambda self: type_of(self._filetype, lambda: self.inode.i_mode))
    extfs.INode.open = open_
    extfs.INode.atime_ns = property(lambda self: _ns(self, "i_atime", "i_atime_extra", 0x90))
    extfs.INode.mtime_ns = property(lambda self: _ns(self, "i_mtime", "i_mtime_extra", 0x8C))
    extfs.INode.ctime_ns = property(lambda self: _ns(self, "i_ctime", "i_ctime_extra", 0x88))
    extfs.INode.crtime_ns = property(crtime_ns)
    extfs._parse_extents = _parse_extents
    extfs.INode.dataruns = dataruns
    _patched = True
