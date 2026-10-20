"""Batched prefetch for the optical and Apple file systems, before their readers walk them.

pycdlib (ISO 9660, Joliet, Rock Ridge) reads every directory one after another when an image opens, and libfshfs
reads the HFS+ catalog node by node. Each read of a region not yet cached is a round trip, so on a remote image
the walk is mostly waiting: measured cold from a home connection (docs/benchmarks.md), the Debian 13 DVD ISO took
7.4 s to index (19 sequential requests) and 1.1 s with a warm cache; LibreOffice's DMG (HFS+ in LZFSE chunks)
16.3 s (55 requests) and 0.7 s warm. These planners find the metadata from the structures that list it and fetch
it in parallel batches first:

- ISO 9660 and Joliet: the path table of each volume descriptor lists every directory's first sector; a first
  batch fetches those sectors, a second the rest of the directories longer than one sector (a directory's length
  is in its own "." record).
- HFS+: the volume header gives the extents of the catalog, extents overflow and attributes files.
- APFS: the object map, then the volume's file system tree, one B-tree level per batch.

A planner only fetches; a failure in it costs nothing but the time saved.
"""

from __future__ import annotations

import struct

SECTOR = 2048


def _fetch(fh, ranges) -> None:
    """Prefetch (offset, length) ranges of `fh` (a window onto a disk) through the disk under it."""
    from .archive.stream import root_of

    if not ranges:
        return
    root, base = root_of(fh)
    prefetch = getattr(root, "prefetch_ranges", None)
    if prefetch is not None:
        prefetch([(base + offset, length) for offset, length in ranges])


def iso_directories(fh) -> int:
    """Prefetch every directory listed by the path tables of the primary and Joliet descriptors. Returns how many
    directories were found."""
    extents = set()
    for sector in range(16, 64):
        fh.seek(sector * SECTOR)
        vd = fh.read(SECTOR)
        if len(vd) < SECTOR or vd[1:6] != b"CD001" or vd[0] == 255:
            break
        if vd[0] not in (1, 2):
            continue
        block, = struct.unpack_from("<H", vd, 128)
        size, location = struct.unpack_from("<I", vd, 132)[0], struct.unpack_from("<I", vd, 140)[0]
        if not block or not size or size > 64 << 20:
            continue
        fh.seek(location * block)
        table = fh.read(size)
        at = 0
        while at + 8 <= len(table):
            name_length = table[at]
            if name_length == 0:
                break
            extents.add((struct.unpack_from("<I", table, at + 2)[0], block))
            at += 8 + name_length + (name_length & 1)
    if not extents:
        return 0
    _fetch(fh, sorted({(loc * block, block) for loc, block in extents}))
    longer = []
    for loc, block in extents:   # a directory's length is in its own "." record
        fh.seek(loc * block)
        record = fh.read(34)
        if len(record) == 34 and record[0] >= 34:
            length, = struct.unpack_from("<I", record, 10)
            if block < length <= 64 << 20:
                longer.append((loc * block + block, length - block))
    _fetch(fh, sorted(longer))
    return len(extents)


_BTREE_HEADER = 56            # obj_phys_t (32 bytes) and the B-tree node header
_BTREE_INFO = 40              # btree_info_t, at the end of a root node
_BTNODE_ROOT, _BTNODE_LEAF, _BTNODE_FIXED = 0x1, 0x2, 0x4
_OBJ_PHYSICAL = 0x40000000
_APFS_MAX_BYTES = 256 << 20   # of nodes fetched (65,536 of 4 KiB): past that, the walk reads the rest itself
_APFS_MAX_MAPPINGS = 1 << 20  # object map entries kept; a crafted map could name millions
_APFS_MAX_DEPTH = 16


def _btree_values(node: bytes):
    """(level, [(key, value), ...]) of an APFS B-tree node, or None if it cannot be one. A damaged node gives short
    or wrong records, which the caller skips (wrong child pointers cost a wasted fetch, nothing more)."""
    try:
        return _btree_records(node)
    except struct.error:
        return None


def _btree_records(node: bytes):
    if len(node) < _BTREE_HEADER:
        return None
    flags, level, count = struct.unpack_from("<HHI", node, 32)
    toc_off, toc_len = struct.unpack_from("<HH", node, 40)
    fixed = flags & _BTNODE_FIXED
    toc = _BTREE_HEADER + toc_off
    keys = _BTREE_HEADER + toc_off + toc_len
    values_end = len(node) - (_BTREE_INFO if flags & _BTNODE_ROOT else 0)
    records = []
    entry = 4 if fixed else 8
    for i in range(min(count, toc_len // entry, max(0, values_end - toc) // entry)):
        if fixed:   # fixed sizes (the object map): 16-byte keys, 16-byte leaf values, 8-byte child pointers
            k_off, v_off = struct.unpack_from("<HH", node, toc + 4 * i)
            k_len, v_len = 16, 8 if level else 16
        else:
            k_off, k_len, v_off, v_len = struct.unpack_from("<HHHH", node, toc + 8 * i)
        records.append((node[keys + k_off:keys + k_off + k_len], node[values_end - v_off:values_end - v_off + v_len]))
    return level, records


def apfs_metadata(fh, container, volume, omap_oid: int | None = None) -> int:
    """Prefetch an APFS volume's object map and file system tree, one B-tree level per batch: dissect.apfs walks
    the tree a node at a time as it lists each directory and looks up each inode. The object map is a physical
    tree (child pointers are block numbers); the file system tree's child pointers are virtual object IDs, mapped
    to blocks by the object map (the newest mapping not after the volume's transaction), unless the volume says
    the tree is physical. `omap_oid` is the object map to read instead of the volume's own: a snapshot's superblock
    copy names the object map as it was then, whose block may since have been reused; the live one maps the snapshot's
    transaction too. Returns the number of nodes fetched."""
    block = container.block_size
    if not 4096 <= block <= 65536:
        return 0
    budget, fetched = _APFS_MAX_BYTES // block, 0

    def read(address: int) -> bytes:
        fh.seek(address * block)
        return fh.read(block)

    def walk(roots, child_address, on_leaf) -> None:
        nonlocal fetched
        level, seen = sorted(set(roots)), set()
        for _ in range(_APFS_MAX_DEPTH):
            level = [a for a in level if a and a not in seen][:budget - fetched]
            if not level:
                return
            seen.update(level)
            _fetch(fh, [(a * block, block) for a in level])
            fetched += len(level)
            children: set[int] = set()   # never more than the next level may fetch
            for address in level:
                parsed = _btree_values(read(address))
                if parsed is None:
                    continue
                depth, records = parsed
                for key, value in records:
                    if depth:
                        child = child_address(value)
                        if child and child not in seen and len(children) < budget - fetched:
                            children.add(child)
                    else:
                        on_leaf(key, value)
            level = sorted(children)

    sb = volume.object
    omap_block = read(omap_oid or sb.apfs_omap_oid)
    if len(omap_block) < 56:
        return 0
    newest: dict[int, tuple[int, int]] = {}   # oid -> (xid, block)

    def omap_leaf(key: bytes, value: bytes) -> None:
        if len(key) == 16 and len(value) == 16:
            oid, xid = struct.unpack("<QQ", key)
            address, = struct.unpack_from("<Q", value, 8)
            if oid not in newest and len(newest) >= _APFS_MAX_MAPPINGS:
                return
            if xid <= volume.xid and xid >= newest.get(oid, (-1, 0))[0]:
                newest[oid] = (xid, address)

    def physical(value: bytes) -> int | None:
        return struct.unpack_from("<Q", value)[0] if len(value) >= 8 else None

    walk([struct.unpack_from("<Q", omap_block, 48)[0]], physical, omap_leaf)

    def virtual(value: bytes) -> int | None:
        return newest.get(struct.unpack_from("<Q", value)[0], (0, None))[1] if len(value) >= 8 else None

    tree_physical = bool(sb.apfs_root_tree_type & _OBJ_PHYSICAL)
    root = sb.apfs_root_tree_oid if tree_physical else virtual(struct.pack("<Q", sb.apfs_root_tree_oid))
    if root:
        walk([root], physical if tree_physical else virtual, lambda key, value: None)
    return fetched


def hfs_metadata(fh) -> int:
    """Prefetch the HFS+ catalog, extents overflow and attributes files from the volume header's extents, then the
    catalog's and attributes file's extents past the header's eight, from the extents overflow file just fetched (a
    full, fragmented volume grows its catalog a block at a time). Returns the bytes asked for."""
    from .apple import AppleError, _hfs_complete, _hfs_fork, _hfs_overflow

    fh.seek(1024)
    header = fh.read(512)
    if len(header) < 512 or header[:2] not in (b"H+", b"HX"):
        return 0
    block, = struct.unpack_from(">I", header, 0x28)
    if not block:
        return 0
    ranges = []
    for fork in (0xC0, 0x110, 0x160):   # extents overflow, catalog, attributes
        for n in range(8):
            start, count = struct.unpack_from(">II", header, fork + 16 + 8 * n)
            if count:
                ranges.append((start * block, count * block))
    _fetch(fh, ranges)
    spilled = {(0, file_id): _hfs_fork(header, at) for file_id, at in ((4, 0x110), (8, 0x160))}
    spilled = {key: fork for key, fork in spilled.items() if fork[0] and _hfs_complete(fork, None, block) is None}
    more = []
    if spilled:
        try:
            found = _hfs_overflow(fh, block, header, set(spilled))
        except (AppleError, OSError, struct.error):
            found = {}
        for key, fork in spilled.items():
            extents = _hfs_complete(fork, found.get(key), block)   # consistent, and no further than the file's size
            more += [(start * block, count * block) for start, count in (extents or [])[len(fork[1]):]]
    _fetch(fh, more)
    return sum(length for _, length in ranges + more)
