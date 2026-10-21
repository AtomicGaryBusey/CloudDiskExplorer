"""A minimal VMDK sparse extent writer for tests: monolithicSparse and streamOptimized, from VMware's "Virtual Disk
Format 5.0". Its output was checked once with libvmdk (pyvmdk 20260714), which read every byte the same as cdexp."""

from __future__ import annotations

import struct
import zlib

SECTOR = 512


def _header(capacity, grain, desc_off, desc_size, gtes, rgd, gd, overhead, flags, compression) -> bytes:
    raw = struct.pack("<4sIIQQQQIQQQB4sH", b"KDMV", 3 if compression else 1, flags, capacity, grain, desc_off,
                      desc_size, gtes, rgd, gd, overhead, 0, b"\n \r\n", compression)
    return raw.ljust(SECTOR, b"\0")


def _descriptor(capacity: int, create_type: str, extent: str, parent_cid: str = "ffffffff") -> bytes:
    text = (f'# Disk DescriptorFile\nversion=1\nCID=12345678\nparentCID={parent_cid}\ncreateType="{create_type}"\n\n'
            f'# Extent description\nRW {capacity} SPARSE "{extent}"\n\n# The Disk Data Base\n#DDB\n'
            f'ddb.virtualHWVersion = "8"\n')
    return text.encode()


def monolithic_sparse(disk: bytes, grain: int = 128, gtes: int = 512, parent_cid: str = "ffffffff") -> bytes:
    """`disk` (a multiple of 512 bytes) as a monolithicSparse VMDK; grains of zeros are left unallocated."""
    capacity = len(disk) // SECTOR
    grains = -(-capacity // grain)
    tables = -(-grains // gtes)
    desc = _descriptor(capacity, "monolithicSparse", "disk.vmdk", parent_cid).ljust(20 * SECTOR, b"\0")
    desc_off, desc_size = 1, len(desc) // SECTOR
    gd_off = desc_off + desc_size
    gd_sectors = -(-tables * 4 // SECTOR)
    gt_off = gd_off + gd_sectors
    gt_sectors = tables * -(-gtes * 4 // SECTOR)
    overhead = -(-(gt_off + gt_sectors) // grain) * grain        # grains start on a grain boundary
    gd = [gt_off + i * -(-gtes * 4 // SECTOR) for i in range(tables)]
    gt = [0] * (tables * gtes)
    data, next_sector = bytearray(), overhead
    for g in range(grains):
        chunk = disk[g * grain * SECTOR:(g + 1) * grain * SECTOR].ljust(grain * SECTOR, b"\0")
        if any(chunk):
            gt[g] = next_sector
            data += chunk
            next_sector += grain
    out = bytearray(_header(capacity, grain, desc_off, desc_size, gtes, 0, gd_off, overhead, 1, 0))
    out += desc
    out += struct.pack(f"<{tables}I", *gd).ljust(gd_sectors * SECTOR, b"\0")
    table_bytes = -(-gtes * 4 // SECTOR) * SECTOR                # each grain table starts on a sector
    for t in range(tables):
        out += struct.pack(f"<{gtes}I", *gt[t * gtes:(t + 1) * gtes]).ljust(table_bytes, b"\0")
    out = out.ljust(overhead * SECTOR, b"\0")
    return bytes(out + data)


def _marker(value: int, size: int, kind: int) -> bytes:
    return struct.pack("<QII", value, size, kind).ljust(SECTOR, b"\0")


def stream_optimized(disk: bytes, grain: int = 128, gtes: int = 512) -> bytes:
    """`disk` as a streamOptimized VMDK: deflate-compressed grains behind markers, the grain tables and directory
    after the grains, and the real header in the footer (the first header says GD_AT_END)."""
    capacity = len(disk) // SECTOR
    grains = -(-capacity // grain)
    tables = -(-grains // gtes)
    desc = _descriptor(capacity, "streamOptimized", "disk.vmdk").ljust(SECTOR, b"\0")
    out = bytearray(_header(capacity, grain, 1, 1, gtes, 0, 0xFFFFFFFFFFFFFFFF, 128, 0x30001, 1))
    out += desc
    out = out.ljust(128 * SECTOR, b"\0")
    gt = [0] * (tables * gtes)
    for g in range(grains):
        chunk = disk[g * grain * SECTOR:(g + 1) * grain * SECTOR]
        if not any(chunk):
            continue
        packed = zlib.compress(chunk)
        gt[g] = len(out) // SECTOR
        body = struct.pack("<QI", g * grain, len(packed)) + packed
        out += body.ljust(-(-len(body) // SECTOR) * SECTOR, b"\0")
    gd = []
    for t in range(tables):
        out += _marker(-(-gtes * 4 // SECTOR), 0, 1)             # grain table marker
        gd.append(len(out) // SECTOR)
        out += struct.pack(f"<{gtes}I", *gt[t * gtes:(t + 1) * gtes]).ljust(-(-gtes * 4 // SECTOR) * SECTOR, b"\0")
    out += _marker(-(-tables * 4 // SECTOR), 0, 2)                # grain directory marker
    gd_off = len(out) // SECTOR
    out += struct.pack(f"<{tables}I", *gd).ljust(-(-tables * 4 // SECTOR) * SECTOR, b"\0")
    out += _marker(1, 0, 3)                                       # footer marker
    out += _header(capacity, grain, 1, 1, gtes, 0, gd_off, 128, 0x30001, 1)
    out += _marker(0, 0, 0)                                       # end of stream
    return bytes(out)
