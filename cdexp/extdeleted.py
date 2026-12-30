"""ext2/3/4: deleted inodes, found by reading every block group's inode table, and the structures the jbd2 reader
(cdexp/jbd2.py) shares: an inode decoded from its raw bytes, its extent tree or block map, a directory block's
entries (with the ones left in rec_len slack), and the block and inode bitmaps.

dissect.extfs reads an inode by number but has no scan for deleted ones, and it reads the inode from the volume
only, so a copy of an inode held elsewhere (the journal) is decoded here from its bytes.

A deleted inode keeps its mode, owner and times, and gets a deletion time (i_dtime) with no links. ext4 zeroes
its extent tree and its size when it frees the blocks, so its data can usually not be found from the inode itself;
an earlier copy of the inode in the journal may still give them. ext3 zeroes the block pointers the same way.
Small files with inline data (EXT4_INLINE_DATA_FL) keep their data in the inode.

Read from the evidence; nothing here writes. Everything is bounded: groups, inodes, extents, entries.
"""

from __future__ import annotations

import stat as statmod
import re
import struct
import types

from .unread import unanswered

INODE_MIN = 128
EXTENTS_FL = 0x80000
INLINE_DATA_FL = 0x10000000
EXTENT_MAGIC = 0xF30A
XATTR_MAGIC = 0xEA020000
BG_INODE_UNINIT = 0x1
BG_BLOCK_UNINIT = 0x2
RO_GDT_CSUM, RO_METADATA_CSUM = 0x10, 0x400
INCOMPAT_FILETYPE, INCOMPAT_64BIT, INCOMPAT_META_BG = 0x2, 0x80, 0x10
INCOMPAT_EXTENTS = 0x40
RO_BIGALLOC = 0x200
MAX_GROUPS = 1 << 20
KEEP_DESC = 64                 # bytes of each group descriptor kept: every field read is in them
MAX_INODES_SCANNED = 1 << 27      # inode slots read, at most (32 GiB of 256-byte inodes)
MAX_DELETED = 1 << 20             # deleted inodes reported, at most
MAX_EXTENTS = 4096                # extents (or block runs) followed for one inode
MAX_TREE_DEPTH = 5
MAX_EXTENT_NODES = 1024           # index nodes of one inode's extent tree read, at most
MAX_MAPPED_BLOCKS = 1 << 22       # blocks a block-mapped (ext2/3) inode's indirect blocks are followed for
MAX_INLINE = 4096
READ_CHUNK = 1 << 20
FILE_TYPE_NAMES = {1: "file", 2: "directory", 3: "char device", 4: "block device", 5: "fifo", 6: "socket",
                   7: "symlink"}


# -- an inode, from its bytes ----------------------------------------------------------------------------------------

def _time(raw: bytes, at: int, extra_at: int | None, extra_ok: bool) -> int | None:
    """An inode time in nanoseconds since 1970 UTC: seconds (signed 32 bits), widened by the two epoch bits and
    given nanoseconds from the extra field where the inode has one. None when the time is unset (zero)."""
    seconds = struct.unpack_from("<i", raw, at)[0]
    extra = struct.unpack_from("<I", raw, extra_at)[0] if extra_ok and extra_at is not None else 0
    if seconds == 0 and extra == 0:
        return None
    return (seconds + ((extra & 3) << 32)) * 1_000_000_000 + (extra >> 2)


def decode_inode(raw: bytes, inode_size: int = 256) -> dict | None:
    """The fields of an ext inode from its raw bytes (little-endian, as on disk). None for fewer than 128 bytes."""
    if len(raw) < INODE_MIN:
        return None
    (mode, uid, size_lo, _, _, _, dtime, gid, links, _, flags) = struct.unpack_from("<HHIiiiIHHII", raw, 0)
    generation, acl_lo, size_hi = struct.unpack_from("<III", raw, 0x64)
    _, acl_hi, uid_hi, gid_hi = struct.unpack_from("<HHHH", raw, 0x74)
    extra_isize = struct.unpack_from("<H", raw, 0x80)[0] if inode_size > INODE_MIN and len(raw) >= 0x82 else 0
    room = INODE_MIN + extra_isize if INODE_MIN + extra_isize <= min(len(raw), inode_size) else INODE_MIN

    def has(field_end):
        return field_end <= room

    owner = linux_owner(mode, uid | uid_hi << 16, gid | gid_hi << 16, links, dtime)
    return {"mode": mode, "uid": uid | uid_hi << 16, "gid": gid | gid_hi << 16, "size": size_lo | size_hi << 32,
            "links": links, "flags": flags, "generation": generation, "dtime": dtime or None,
            "atime": _time(raw, 0x08, 0x8C, has(0x90)), "ctime": _time(raw, 0x0C, 0x84, has(0x88)),
            "mtime": _time(raw, 0x10, 0x88, has(0x8C)),
            "crtime": _time(raw, 0x90, 0x94, has(0x98)) if has(0x94) else None,
            "kind": owner["file_type"], "permissions": owner["permissions"], "mode_octal": owner["mode"],
            "i_block": bytes(raw[0x28:0x64]), "xattr_block": acl_lo | acl_hi << 32,
            "extra": bytes(raw[room:min(len(raw), inode_size)])}


def linux_owner(mode, uid, gid, links, dtime) -> dict:
    """uid, gid, mode, permissions and type as `ext-owner` gives them (linuxusers.ext_inode_owner)."""
    from .linuxusers import ext_inode_owner

    return ext_inode_owner(types.SimpleNamespace(i_mode=mode, i_uid=uid, i_gid=gid, i_uid_high=0, i_gid_high=0,
                                                 i_links_count=links, i_dtime=dtime))


def is_deleted(inode: dict | None) -> bool:
    """A slot that held a file: a mode set, and a deletion time or no links."""
    return bool(inode) and inode["mode"] != 0 and (inode["dtime"] is not None or inode["links"] == 0)


def files_of_number(copies, now: dict, inodes_count: int) -> tuple[list[list], int]:
    """An inode number is used again for new files, and the journal holds many copies of each. (files, own): the
    journal's copies of the number split into the files they are of, in journal order, and which of them `now` (the
    deleted inode on the volume) is; own's list is empty when the journal has no copy of it. `copies`: (transaction,
    inode) pairs; only intact copies of a used slot say which file they are of.

    One file keeps its generation, creation time and type, so another of any of these is another file. Generation 0
    (mke2fs -d, debugfs and some tools write it) says nothing, and ext3 records no creation time, so a copy that is
    alive after one that was deleted (no links and a deletion time) starts another file too."""
    files: list = []             # (identity, copies)
    dead = False
    for tx, inode in sorted((c for c in copies if c[0].intact and c[1].get("mode")), key=lambda c: c[0].order):
        identity = file_identity(inode)
        if not files or files[-1][0] != identity or (dead and inode["links"]):
            files.append((identity, []))
        files[-1][1].append((tx, inode))
        dtime = inode["dtime"]
        # at or under the inode count, i_dtime is the orphan list's link to the next orphan, not a deletion
        dead = not inode["links"] and bool(dtime) and dtime > inodes_count
    # the latest of the same identity: a journal not yet replayed can hold a newer file than the volume does
    identity = file_identity(now)
    own = next((i for i in range(len(files) - 1, -1, -1) if files[i][0] == identity), None)
    if own is None:
        files.append((identity, []))
        own = len(files) - 1
    return [group for _, group in files], own


def file_identity(inode: dict) -> tuple:
    """What a file keeps as long as it is that file: (generation, creation time or None, type)."""
    return inode["generation"], inode.get("crtime"), statmod.S_IFMT(inode["mode"])


def file_keys(number: int, generations: list[int], dated: bool) -> list[tuple[str, str | None]]:
    """(key, note) of each file files_of_number told apart, `generations` theirs in order: INODE-GENERATION, with -N
    (first, second ... in journal order) where that alone would name two files or the generation is 0. The note
    says what the key cannot."""
    total: dict = {}
    for generation in generations:
        total[generation] = total.get(generation, 0) + 1
    seen: dict = {}
    keys = []
    for generation in generations:
        seen[generation] = seen.get(generation, 0) + 1
        if generation and total[generation] == 1:
            keys.append((f"{number}-{generation}", None))
            continue
        if not generation:
            note = ("generation 0 does not tell one file of this number from another: told apart by creation time, "
                    "type and deletion" if dated else
                    "generation 0, and no creation time: files that had this number one after another can be taken "
                    "for one unless their type differs or the journal shows one deleted")
        else:
            note = (f"{total[generation]} different files of this number have generation {generation}: told apart by "
                    f"creation time, type or deletion")
        keys.append((f"{number}-{generation}-{seen[generation]}", note))
    return keys


def inline_data(inode: dict) -> bytes | None:
    """A file's data held in the inode itself: inline data (the 60 bytes of i_block, then the system.data extended
    attribute in the inode's extra space), or a fast symlink's target. None when it has none."""
    mode, size = inode["mode"], inode["size"]
    if statmod.S_ISLNK(mode) and not inode["flags"] & (EXTENTS_FL | INLINE_DATA_FL) and 0 < size < 60:
        target = inode["i_block"][:size]
        return target if b"\0" not in target else None       # Linux clears a deleted link's inode, and not its size
    if not inode["flags"] & INLINE_DATA_FL:
        return None
    data = inode["i_block"][:min(size, 60)]
    if size > 60:
        data += _inode_xattr(inode["extra"], 7, b"data")[:min(size - 60, MAX_INLINE)]
    return data


def inline_runs(inode: dict, inode_size: int) -> list[tuple[int, int]]:
    """Where inline_data's bytes are, as (offset in the inode, length): i_block, then the system.data value."""
    data = inline_data(inode)
    if not data:
        return []
    runs = [(0x28, min(len(data), 60))]
    if len(data) > 60:
        at, _ = _inode_xattr_at(inode["extra"], 7, b"data")
        runs.append((inode_size - len(inode["extra"]) + at, len(data) - 60))
    return runs


def _inode_xattr(extra: bytes, index: int, name: bytes) -> bytes:
    """An extended attribute's value from the inode's extra space (after i_extra_isize), or b""."""
    at, size = _inode_xattr_at(extra, index, name)
    return extra[at:at + size]


def _inode_xattr_at(extra: bytes, index: int, name: bytes) -> tuple[int, int]:
    """(offset in the extra space, length) of an extended attribute's value; (0, 0) where there is none."""
    if len(extra) < 4 or struct.unpack_from("<I", extra, 0)[0] != XATTR_MAGIC:
        return 0, 0
    base = at = 4
    for _ in range(64):
        if at + 16 > len(extra):
            break
        name_len, name_index, value_offs, value_inum, value_size = struct.unpack_from("<BBHII", extra, at)
        if (name_len, name_index, value_offs) == (0, 0, 0):
            break
        if name_index == index and extra[at + 16:at + 16 + name_len] == name and not value_inum:
            return base + value_offs, min(value_size, MAX_INLINE)
        at += (16 + name_len + 3) & ~3
    return 0, 0


# -- where the data is: extents and block maps -----------------------------------------------------------------------

def extents(inode: dict, read_block=None, notes: list | None = None) -> list[tuple[int, int, int, bool]]:
    """(logical block, physical block, length, uninitialized) for an inode's data, in logical order: its extent tree
    (child nodes read with read_block(n), at most MAX_TREE_DEPTH deep) or its ext2/3 block map (indirect blocks
    likewise). [] when the inode holds none (zeroed, inline, or a fast symlink)."""
    notes = notes if notes is not None else []
    mode = inode["mode"]
    if statmod.S_ISLNK(mode) and not inode["flags"] & EXTENTS_FL and inode["size"] < 60:
        return []                   # a fast symlink's: its target is no block map
    if inline_data(inode) is not None or not (statmod.S_ISREG(mode) or statmod.S_ISDIR(mode)
                                              or statmod.S_ISLNK(mode)):
        return []
    if inode["flags"] & EXTENTS_FL:
        found: list = []
        _extent_node(inode["i_block"], read_block, 0, found, notes, set())
        return sorted(found)[:MAX_EXTENTS]
    return _block_map(inode, read_block, notes)


def extent_header(buf: bytes) -> tuple[int, int] | None:
    """(entries, depth) of an extent node, or None when it does not start with the extent magic."""
    if len(buf) < 12:
        return None
    magic, entries, _, depth = struct.unpack_from("<HHHH", buf, 0)
    return (entries, depth) if magic == EXTENT_MAGIC else None


def _extent_node(buf, read_block, level, found, notes, seen):
    header = extent_header(buf)
    if header is None:
        return
    entries, depth = header
    entries = min(entries, (len(buf) - 12) // 12)
    for i in range(entries):
        if len(found) >= MAX_EXTENTS:
            notes.append(f"more than {MAX_EXTENTS} extents: the rest are not followed")
            return
        at = 12 + 12 * i
        if depth == 0:
            logical, length, start_hi, start_lo = struct.unpack_from("<IHHI", buf, at)
            uninit = length > 32768
            found.append((logical, start_hi << 32 | start_lo, length - 32768 if uninit else length, uninit))
        else:
            _, leaf_lo, leaf_hi = struct.unpack_from("<IIH", buf, at)
            child = leaf_hi << 32 | leaf_lo
            if read_block is None or level >= MAX_TREE_DEPTH or child in seen or len(seen) >= MAX_EXTENT_NODES:
                note = f"extent tree nodes not followed (unreadable here, deeper than {MAX_TREE_DEPTH} levels, " \
                       f"repeated, or past {MAX_EXTENT_NODES} nodes)"
                if note not in notes:
                    notes.append(note)
                continue
            seen.add(child)
            _extent_node(read_block(child) or b"", read_block, level + 1, found, notes, seen)


def listed_blocks(data: bytes, layout) -> list[tuple[int, int]]:
    """(first block, count) of the blocks a leaf of an extent tree gives its file, or an indirect block does on a
    volume without extents (one has no mark: every number in it must be a block of the volume); [] for any other."""
    header = extent_header(data)
    if header is not None:
        found: list = []
        if header[1] == 0:
            _extent_node(data, None, 0, found, [], set())
        return [(block, count) for _, block, count, _ in found]
    if layout.incompat & INCOMPAT_EXTENTS:
        return []
    runs: list = []
    for (n,) in struct.iter_unpack("<I", data[:len(data) - len(data) % 4]):
        if n >= layout.block_count:
            return []
        if n and runs and runs[-1][0] + runs[-1][1] == n:
            runs[-1][1] += 1
        elif n:
            runs.append([n, 1])
    return [(start, count) for start, count in runs]


def _block_map(inode, read_block, notes) -> list:
    pointers = struct.unpack_from("<15I", inode["i_block"], 0)
    # (logical block, physical block) of each mapped block. A zero pointer is a hole of all the blocks it would map
    # (an indirect one, per**level): the logical position moves past it. It was skipped, so every block after a hole
    # in a sparse file was placed that much too early (the engineering review's D-516)
    blocks: list[tuple[int, int]] = []
    budget = [MAX_MAPPED_BLOCKS]
    block_size = getattr(getattr(read_block, "__self__", None), "block_size", None)
    per = [block_size // 4 if block_size else None]
    at = [12]
    before = len(notes)

    def spent():
        """Whether nothing more is followed, which is said where nothing else was."""
        if budget[0] <= 0 and len(notes) == before:
            notes.append(f"more than {MAX_MAPPED_BLOCKS} blocks in its lists: the rest are not followed")
        return budget[0] <= 0

    def follow(block, level):
        if spent():
            return
        if not block:
            if per[0] is None:      # the block size is not known yet: nothing after this can be placed
                budget[0] = 0
                notes.append("a hole in the block map before any indirect block was read: the blocks after it "
                             "are not placed")
                return
            at[0] += per[0] ** level
            return
        if read_block is None:
            notes.append(f"indirect block {block} not followed")
            budget[0] = 0           # what follows it cannot be placed either
            return
        data = read_block(block) or b""
        if per[0] is None and data:
            per[0] = len(data) // 4
        if per[0] is None or len(data) // 4 != per[0]:
            notes.append(f"indirect block {block} not read whole: the blocks after it are not placed")
            budget[0] = 0
            return
        for (n,) in struct.iter_unpack("<I", data[:len(data) - len(data) % 4]):
            if spent():
                return
            if level == 1:
                if n:
                    blocks.append((at[0], n))
                at[0] += 1
                budget[0] -= 1
            else:
                follow(n, level - 1)
    blocks.extend((i, n) for i, n in enumerate(pointers[:12]) if n)
    if per[0] is None and read_block is not None and any(pointers[12:]):
        first = read_block(next(p for p in pointers[12:] if p)) or b""
        per[0] = len(first) // 4 or None
    for level, pointer in enumerate(pointers[12:], 1):
        if not any(pointers[11 + level:]):
            break                   # no more mapped blocks: the holes after the last one are not walked
        follow(pointer, level)
    if not blocks:
        return []
    runs: list = []
    for logical, block in blocks:
        if not block:
            continue
        if runs and runs[-1][1] + runs[-1][2] == block and runs[-1][0] + runs[-1][2] == logical:
            runs[-1] = (runs[-1][0], runs[-1][1], runs[-1][2] + 1, False)
        elif len(runs) < MAX_EXTENTS:
            runs.append((logical, block, 1, False))
        else:
            notes.append(f"more than {MAX_EXTENTS} extents: the rest are not followed")
            break
    return runs


def extents_text(found) -> str:
    """Extents as `LOGICAL:BLOCK+COUNT` (uninitialized ones marked `u`), separated by `;`."""
    return ";".join(f"{lg}:{pb}+{n}{'u' if un else ''}" for lg, pb, n, un in found)


# -- directory blocks ------------------------------------------------------------------------------------------------

def dir_entries(block: bytes, inodes_count: int, filetype: bool = True, max_entries: int = 4096) -> list[dict] | None:
    """The entries of a directory block: the live ones (the rec_len chain) and the ones left in the slack of an
    entry's rec_len (where a deleted name stays until the space is reused), each {"inode", "name" (bytes), "type",
    "offset", "state": "live" or "slack"}. A live entry with inode 0 (the first entry of a block, deleted) is
    reported as slack. None when the block is not a directory block (the chain does not end at the block end)."""
    size = len(block)
    if size < 12 or size % 4:
        return None
    out: list[dict] = []
    at = 0
    while at < size:
        if at + 8 > size:
            return None
        inode, rec_len, name_len, kind = struct.unpack_from("<IHBB", block, at)
        if not filetype:
            kind = 0            # not a high byte of the name's length: Linux leaves in it what the block held
        if rec_len < 8 or rec_len % 4 or at + rec_len > size or 8 + name_len > rec_len or inode > inodes_count:
            return None
        if kind == 0xDE and inode == 0 and rec_len == 12 and name_len == 0:   # metadata_csum tail
            break
        name = bytes(block[at + 8:at + 8 + name_len])
        if name_len and (inode or name.strip(b"\0")):
            out.append({"inode": inode, "name": name, "type": FILE_TYPE_NAMES.get(kind) if filetype else None,
                        "offset": at, "state": "live" if inode else "slack"})
        used = (8 + name_len + 3) & ~3 if name_len else 8
        _slack(block, at + used, at + rec_len, inodes_count, filetype, out)
        if len(out) >= max_entries:
            break
        at += rec_len
    return out[:max_entries]


def _slack(block, start, end, inodes_count, filetype, out):
    """Entries in [start, end): a deleted entry keeps its inode, rec_len, name length and name."""
    at = start
    while at + 12 <= end and len(out) < 1 << 16:
        inode, rec_len, name_len, kind = struct.unpack_from("<IHBB", block, at)
        if not filetype:
            kind = 0            # not a high byte of the name's length: Linux leaves in it what the block held
        name = bytes(block[at + 8:at + 8 + name_len])
        if (0 < inode <= inodes_count and rec_len >= 12 and rec_len % 4 == 0 and 0 < name_len
                and at + 8 + name_len <= end and (not filetype or 1 <= kind <= 7)
                and b"\0" not in name and b"/" not in name):
            out.append({"inode": inode, "name": name, "type": FILE_TYPE_NAMES.get(kind) if filetype else None,
                        "offset": at, "state": "slack"})
            at += (8 + name_len + 3) & ~3
        else:
            at += 4


def name_text(name: bytes) -> str:
    from .cli import _printable

    return _printable(name.decode("utf-8", "surrogateescape"))


# -- the volume's layout ---------------------------------------------------------------------------------------------

class Layout:
    """Where an ext volume keeps its metadata, from the superblock and the group descriptors (read raw: the 64-bit
    fields, the flags and the count of never-used inodes are read whether dissect's struct has them or not)."""

    def __init__(self, fs, notes: list | None = None):
        self.fs, self.fh, sb = fs, fs.fh, fs.sb
        self.notes = notes if notes is not None else []
        self.block_size = fs.block_size
        self.inode_size = sb.s_inode_size or INODE_MIN
        self.inodes_per_group = sb.s_inodes_per_group
        self.blocks_per_group = sb.s_blocks_per_group
        self.first_data_block = sb.s_first_data_block
        # the blocks one bit of a block bitmap stands for: a cluster's, with bigalloc
        self.per_bit = 1 << sb.s_log_cluster_size - sb.s_log_block_size if \
            sb.s_feature_ro_compat & RO_BIGALLOC and 0 <= sb.s_log_cluster_size - sb.s_log_block_size <= 20 else 1
        self.inodes_count = sb.s_inodes_count
        self.block_count = fs.block_count
        self.incompat, self.ro_compat = sb.s_feature_incompat, sb.s_feature_ro_compat
        self.filetype = bool(self.incompat & INCOMPAT_FILETYPE)
        desc_size = fs._group_desc_size
        wide = bool(self.incompat & INCOMPAT_64BIT) and desc_size >= 64
        groups = min(fs.groups_count, -(-self.inodes_count // self.inodes_per_group), MAX_GROUPS)
        if fs.groups_count > MAX_GROUPS:
            self.notes.append(f"{fs.groups_count} block groups: the first {MAX_GROUPS} are read")
        from .extfix import group_desc_offset

        # Only the first KEEP bytes of each descriptor are kept (all that is parsed), so a crafted descriptor size
        # cannot make the table large; and the size must be one ext4 allows (the commit security review)
        keep = min(desc_size, KEEP_DESC)
        pieces: list = []
        if desc_size < 32 or desc_size > min(1024, self.block_size) or desc_size & (desc_size - 1):
            self.notes.append(f"the group descriptor size {desc_size} is not one ext4 allows (a power of two from 32 "
                              f"to 1024, no larger than a block): the group descriptors are not read")
            groups = 0
        if self.incompat & INCOMPAT_META_BG:      # each metadata group keeps its own descriptors (extfix)
            # one read per descriptor block (the commit security review: += was quadratic)
            blocks: dict = {}
            for g in range(groups):
                at = group_desc_offset(fs, g)
                start = at - at % self.block_size
                if start not in blocks:
                    if len(blocks) >= 1024:          # cached blocks kept small: groups are in order
                        blocks.clear()
                    self.fh.seek(start)
                    blocks[start] = self.fh.read(self.block_size)
                piece = blocks[start][at - start:at - start + keep]
                if len(piece) < keep:
                    self.notes.append(f"the group descriptors end at group {g} of {groups} (past the volume's end): "
                                      f"the groups after it are not read")
                    break
                pieces.append(piece)
        else:                                     # one table after the superblock, read 1 MiB at a time
            self.fh.seek(fs.groups_offset)
            per_read = max(1, (1 << 20) // desc_size)
            for first in range(0, groups, per_read):
                chunk = self.fh.read(min(per_read, groups - first) * desc_size)
                pieces.extend(chunk[i:i + keep] for i in range(0, len(chunk) - desc_size + 1, desc_size))
                if len(chunk) < min(per_read, groups - first) * desc_size:
                    break
        table = b"".join(pieces)
        desc_size = keep
        self.groups = []
        tracked = bool(self.ro_compat & (RO_GDT_CSUM | RO_METADATA_CSUM))
        for g in range(len(table) // desc_size):
            d = table[g * desc_size:(g + 1) * desc_size]
            if len(d) < 32:
                break
            bb, ib, it = struct.unpack_from("<III", d, 0)
            flags, = struct.unpack_from("<H", d, 0x12)
            unused, = struct.unpack_from("<H", d, 0x1C)
            if wide and len(d) >= 0x34:
                bbh, ibh, ith = struct.unpack_from("<III", d, 0x20)
                bb, ib, it = bb | bbh << 32, ib | ibh << 32, it | ith << 32
                unused |= struct.unpack_from("<H", d, 0x32)[0] << 16
            if not it or it >= self.block_count:                    # lost: its copy has where the tables lie (extfix)
                try:
                    copy = fs._read_group_desc(g)
                except Exception as exc:
                    if unanswered(exc) is not None:
                        raise
                else:
                    bb, ib, it = (getattr(copy, f"bg_{name}_lo") | getattr(copy, f"bg_{name}_hi", 0) << 32
                                  for name in ("block_bitmap", "inode_bitmap", "inode_table"))
                    flags = unused = 0
            self.groups.append({"block_bitmap": bb, "inode_bitmap": ib, "inode_table": it,
                                "flags": flags if tracked else 0, "unused": min(unused, self.inodes_per_group)
                                if tracked else 0})
        self.table_blocks = -(-self.inodes_per_group * self.inode_size // self.block_size)
        self.per_block = max(1, self.block_size // self.inode_size)
        self._bitmaps: dict = {}
        self.sb_block = 1024 // self.block_size
        gdt_bytes = fs.groups_count * fs._group_desc_size      # the table on disk (desc_size is now the kept part)
        self.gdt = (fs.groups_offset // self.block_size, -(-gdt_bytes // self.block_size))
        self._tables = sorted((g["inode_table"], n) for n, g in enumerate(self.groups))
        self._special = {}
        for n, g in enumerate(self.groups):
            self._special.setdefault(g["block_bitmap"], ("block bitmap", n))
            self._special.setdefault(g["inode_bitmap"], ("inode bitmap", n))

    def read_block(self, block: int) -> bytes:
        if not 0 <= block < self.block_count:
            return b""
        self.fh.seek(block * self.block_size)
        return self.fh.read(self.block_size)

    def inode_offset(self, number: int) -> int | None:
        group, slot = divmod(number - 1, self.inodes_per_group)
        if number < 1 or group >= len(self.groups):
            return None
        return self.groups[group]["inode_table"] * self.block_size + slot * self.inode_size

    def read_inode(self, number: int) -> dict | None:
        at = self.inode_offset(number)
        if at is None:
            return None
        self.fh.seek(at)
        return decode_inode(self.fh.read(self.inode_size), self.inode_size)

    def classify(self, block: int) -> tuple[str, int | None, int | None]:
        """(what the block is, its group, the first inode it holds for an inode-table block) from the layout alone:
        superblock, group descriptors, block bitmap, inode bitmap, inode table, or "" (not metadata at a fixed
        place: a directory, extent or data block, told from its contents)."""
        if block == self.sb_block:
            return "superblock", 0, None
        if self.gdt[0] <= block < self.gdt[0] + self.gdt[1]:
            return "group descriptors", 0, None
        if block in self._special:
            kind, group = self._special[block]
            return kind, group, None
        import bisect

        i = bisect.bisect_right(self._tables, (block, 1 << 62)) - 1
        if i >= 0:
            start, group = self._tables[i]
            if start <= block < start + self.table_blocks:
                first = group * self.inodes_per_group + (block - start) * self.per_block + 1
                return "inode table", group, first
        return "", None, None

    def _bitmap(self, kind: str, group: int) -> bytes | None:
        key = (kind, group)
        if key not in self._bitmaps:
            if len(self._bitmaps) > 4096:
                self._bitmaps.clear()
            g = self.groups[group]
            flag = BG_BLOCK_UNINIT if kind == "block_bitmap" else BG_INODE_UNINIT
            self._bitmaps[key] = None if g["flags"] & flag else self.read_block(g[kind])
        return self._bitmaps[key]

    def block_in_use(self, block: int) -> bool | None:
        """Whether the block bitmap marks the block in use now (False for a group whose bitmap was never written);
        None when the block is outside the volume or its bitmap cannot be read."""
        if not self.first_data_block <= block < self.block_count:
            return None
        group, bit = divmod(block - self.first_data_block, self.blocks_per_group)
        if group >= len(self.groups):
            return None
        bit //= self.per_bit
        bitmap = self._bitmap("block_bitmap", group)
        if bitmap is None:
            return False
        if bit // 8 >= len(bitmap):
            return None
        return bool(bitmap[bit // 8] >> (bit % 8) & 1)

    def place_in_bitmap(self, block: int) -> tuple[int, int]:
        """(the group, the bit in its block bitmap) of a block."""
        group, bit = divmod(block - self.first_data_block, self.blocks_per_group)
        return group, bit // self.per_bit

    def inode_in_use(self, number: int) -> bool | None:
        group, bit = divmod(number - 1, self.inodes_per_group)
        if number < 1 or group >= len(self.groups):
            return None
        bitmap = self._bitmap("inode_bitmap", group)
        if bitmap is None:
            return False
        return bool(bitmap[bit // 8] >> (bit % 8) & 1) if bit // 8 < len(bitmap) else None


NOT_ZERO = re.compile(rb"[^\0]", re.S)


def used_again(copies) -> dict[int, tuple[int, int]]:
    """From a group's block bitmaps as the journal logged them, (transaction order, the bitmap, the bits of the blocks that the
    journal has as metadata from this copy until the next one), newest first: for each bit that was free in one and set in the
    next one, (the order of the last such one where it was free, that of the next one). A time in use is left out where the
    journal has the block as metadata in it: that says what it was used for.

    Linux gives a freed block to another file only after the transaction that freed it is on the disk, so a file's block that
    was free after the file had it, and in use after that, was given to another file. What was given and freed again within one
    transaction is in no copy."""
    out: dict[int, tuple[int, int]] = {}
    next_used = seen = 0            # bits set in the copy after this one; those that are in `out`
    named = 0                       # bits set in the copy after this one, and metadata before they were free again
    after = None                    # the order of the copy after this one
    for order, data, metadata in copies:
        bits = int.from_bytes(data, "little")
        new = next_used & ~bits & ~named & ~seen
        seen |= new
        if new:
            then = order, after     # one for all of them: there can be a bit for every block of a group
            for found in NOT_ZERO.finditer(new.to_bytes(new.bit_length() // 8 + 1, "little")):
                byte = found[0][0]
                while byte:
                    low = byte & -byte
                    out[found.start() * 8 + low.bit_length() - 1] = then
                    byte ^= low
        next_used = bits
        named = (named | metadata) & bits
        after = order
    return out


# -- the scan --------------------------------------------------------------------------------------------------------

def scan(layout: Layout, log=None, notes: list | None = None):
    """(inode number, decoded inode) for every deleted inode, group by group. Groups whose inodes were never used
    (INODE_UNINIT) are skipped, and so is the never-used tail of a group's table where the volume tracks it."""
    notes = notes if notes is not None else layout.notes
    isz, bs = layout.inode_size, layout.block_size
    read = found = 0
    for group, g in enumerate(layout.groups):
        if g["flags"] & BG_INODE_UNINIT:
            continue
        count = layout.inodes_per_group - g["unused"]
        first = group * layout.inodes_per_group + 1
        count = min(count, layout.inodes_count - first + 1)
        if count <= 0:
            continue
        if not 0 < g["inode_table"] < layout.block_count:
            notes.append(f"group {group}: its inode table is outside the volume (block {g['inode_table']})")
            continue
        if log and group and group % 64 == 0:
            log(f"{group} of {len(layout.groups)} groups read")
        step = max(1, READ_CHUNK // isz)
        for at in range(0, count, step):
            n = min(step, count - at)
            if read + n > MAX_INODES_SCANNED:
                notes.append(f"stopped after {MAX_INODES_SCANNED} inodes")
                return
            layout.fh.seek(g["inode_table"] * bs + at * isz)
            data = layout.fh.read(n * isz)
            read += n
            for i in range(len(data) // isz):
                raw = data[i * isz:(i + 1) * isz]
                if raw[0:2] == b"\0\0":
                    continue
                inode = decode_inode(raw, isz)
                if is_deleted(inode):
                    found += 1
                    if found > MAX_DELETED:
                        notes.append(f"more than {MAX_DELETED} deleted inodes: the rest are not listed")
                        return
                    yield first + at + i, inode
