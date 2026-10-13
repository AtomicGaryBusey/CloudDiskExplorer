"""Cluster allocation checks from one pass over $MFT (`cdexp check-volume`).

Places Cheong Kai Wee ("Analysis of hidden data in the NTFS file system", 2006) shows data being hidden by
editing the MFT, and what Cloud Disk Explorer checks:

- **Clusters marked used that no file owns.** $Bitmap says a cluster is in use, but no attribute of any
  in-use MFT record maps it. Compared over the whole volume; the bits past the last cluster are skipped
  (Windows sets them).
- **Whole clusters allocated beyond a stream's size.** A stream's allocated size more than one cluster
  past its size rounded up to a cluster: extra clusters a disk editor gave the file.
- **`$Boot` larger than 8 KiB** (16 sectors on every Windows volume): extra clusters given to the boot file.
- **RAM slack** (opt-in): the bytes between a file's end and the end of that sector, which Windows writes as
  zeros: on four Windows volumes, 0 of 165,000 files had any, and on a Server 2022 VM a file written at 8 KiB
  and truncated to 5,000 bytes (SetEndOfFile) had zeros there too. ntfs-3g keeps the old bytes after a
  truncation. Reads one sector per file (2-3 minutes on a Windows system volume over the network).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from .mftfast import apply_fixups

DATA = 0x80
END = 0xFFFFFFFF
COMPRESSED, ENCRYPTED, SPARSE = 0x0001, 0x4000, 0x8000
FILE_ATTRIBUTE_ENCRYPTED = 0x4000


def decode_runs(raw: bytes, offset: int, end: int):
    """Yield (lcn, count) from NTFS mapping pairs; lcn None for a sparse run."""
    lcn = 0
    while offset < end:
        header = raw[offset]
        if header == 0:
            return
        length_size, offset_size = header & 0x0F, header >> 4
        offset += 1
        if not length_size or offset + length_size + offset_size > end:
            return
        count = int.from_bytes(raw[offset:offset + length_size], "little")
        offset += length_size
        if offset_size:
            lcn += int.from_bytes(raw[offset:offset + offset_size], "little", signed=True)
            offset += offset_size
            yield lcn, count
        else:
            yield None, count


@dataclass
class Survey:
    cluster_size: int
    clusters: int
    owned: bytearray
    over: list = field(default_factory=list)       # (segment, stream, size, allocated)
    tails: list = field(default_factory=list)      # (segment, size, byte offset of the sector holding the end)
    boot_allocated: int | None = None
    records: int = 0


def survey(volume, want_tails: bool = False) -> Survey:
    fs = volume.fs
    cs = fs.cluster_size
    fh = volume.fh
    fh.seek(0)
    boot = fh.read(512)
    clusters = struct.unpack_from("<Q", boot, 0x28)[0] * struct.unpack_from("<H", boot, 0x0B)[0] // cs
    result = Survey(cs, clusters, bytearray((clusters + 7) // 8))
    owned = result.owned
    size = fs._record_size
    mft = fs.mft.get(0).open()
    segment = 0
    while True:
        chunk = mft.read(size * 4096)
        if not chunk:
            break
        for k in range(0, len(chunk) - size + 1, size):
            raw = bytearray(chunk[k:k + size])
            this = segment
            segment += 1
            if raw[:4] != b"FILE" or not apply_fixups(raw):
                continue
            flags = struct.unpack_from("<H", raw, 0x16)[0]
            if not flags & 1:
                continue
            result.records += 1
            used = min(struct.unpack_from("<I", raw, 0x18)[0], size)
            offset = struct.unpack_from("<H", raw, 0x14)[0]
            encrypted = False
            while offset + 16 <= used:
                kind, length = struct.unpack_from("<II", raw, offset)
                if kind == END or length < 16 or offset + length > used:
                    break
                nonresident, name_length = raw[offset + 8], raw[offset + 9]
                attribute_flags = struct.unpack_from("<H", raw, offset + 12)[0]
                if kind == 0x10 and not nonresident and length >= 0x18 + 0x24:
                    value = offset + struct.unpack_from("<H", raw, offset + 0x14)[0]
                    encrypted = bool(struct.unpack_from("<I", raw, value + 0x20)[0] & FILE_ATTRIBUTE_ENCRYPTED)
                if nonresident and length >= 0x40:
                    lowest_vcn = struct.unpack_from("<Q", raw, offset + 0x10)[0]
                    pairs = struct.unpack_from("<H", raw, offset + 0x20)[0]
                    runs = list(decode_runs(raw, offset + pairs, offset + length))
                    for lcn, count in runs:
                        if lcn is None or lcn < 0:
                            continue
                        for c in range(lcn, min(lcn + count, clusters)):
                            owned[c >> 3] |= 1 << (c & 7)
                    if kind == DATA and lowest_vcn == 0:
                        allocated, real, initialized = struct.unpack_from("<QQQ", raw, offset + 0x28)
                        stream = raw[offset + struct.unpack_from("<H", raw, offset + 10)[0]:][:2 * name_length] \
                            .decode("utf-16-le", "replace")
                        plain = not attribute_flags & (COMPRESSED | ENCRYPTED | SPARSE)
                        if this == 7 and not stream:
                            result.boot_allocated = allocated
                        if plain and this >= 24 and allocated - (real + cs - 1) // cs * cs >= cs:
                            result.over.append((this, stream, real, allocated))
                        if (want_tails and plain and not encrypted and not stream and this >= 24 and real % 512
                                and initialized >= real):
                            vcn = (real - 1) // cs
                            position = 0
                            for lcn, count in runs:
                                if position <= vcn < position + count:
                                    if lcn is not None:
                                        within = (real - 1) % cs // 512 * 512
                                        result.tails.append((this, real, (lcn + vcn - position) * cs + within))
                                    break
                                position += count
                offset += length
    return result


def unowned_runs(volume, s: Survey) -> list[tuple[int, int]]:
    """(first cluster, count) of clusters $Bitmap marks used that no attribute maps."""
    bitmap = volume.fs.mft.get("$Bitmap").open().read()
    runs, start = [], None
    for c in range(s.clusters):
        used = bitmap[c >> 3] >> (c & 7) & 1 if c >> 3 < len(bitmap) else 0
        mine = s.owned[c >> 3] >> (c & 7) & 1
        if used and not mine:
            if start is None:
                start = c
        elif start is not None:
            runs.append((start, c - start))
            start = None
    if start is not None:
        runs.append((start, s.clusters - start))
    return runs


def ram_slack(volume, disk, s: Survey, log) -> list[tuple[int, int, int]]:
    """(segment, size, non-zero bytes) of files whose last sector holds data after the end of the file."""
    if volume.is_contiguous and s.tails:
        log(f"prefetching the last sector of {len(s.tails)} files")
        disk.prefetch_ranges([(volume.offset + position, 512) for _, _, position in s.tails])
    found = []
    for segment, size, position in s.tails:
        volume.fh.seek(position)
        sector = volume.fh.read(512)
        tail = sector[size % 512:]
        nonzero = sum(1 for b in tail if b)
        if nonzero:
            found.append((segment, size, nonzero))
    return found


def default_cluster_size(volume_bytes: int) -> int:
    """Windows' default NTFS cluster: 4 KiB, or the smallest that keeps the volume under 2^32 - 1 clusters
    (https://learn.microsoft.com/windows-server/storage/file-server/ntfs-overview)."""
    size = 4096
    while volume_bytes > (2**32 - 1) * size and size < 2 << 20:
        size *= 2
    return size


def extract_clusters(volume, runs: list[tuple[int, int]], out_dir, prefix: str) -> list[dict]:
    import hashlib
    from pathlib import Path

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    cs = volume.fs.cluster_size
    written = []
    for lcn, count in runs:
        volume.fh.seek(lcn * cs)
        data = volume.fh.read(count * cs)
        path = out / f"{prefix}-{lcn}-{count}.bin"
        with open(path, "xb") as fh:
            fh.write(data)
        written.append({"kind": prefix, "lcn": lcn, "clusters": count, "file": str(path),
                        "md5": hashlib.md5(data).hexdigest(), "sha256": hashlib.sha256(data).hexdigest()})
    return written
