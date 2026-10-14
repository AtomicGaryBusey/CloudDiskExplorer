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


def hfs_metadata(fh) -> int:
    """Prefetch the HFS+ catalog, extents overflow and attributes files from the volume header's extents. Returns
    the bytes asked for."""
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
    return sum(length for _, length in ranges)
