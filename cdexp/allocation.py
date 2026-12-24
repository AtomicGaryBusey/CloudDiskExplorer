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

import re
import struct
from dataclasses import dataclass, field

from . import bulkhash
from . import private
from .damaged import MAX_TABLE, Budget, around
from .mftfast import apply_fixups
from .mftmirror import boot_sector
from .unread import damage
from .winpath import io_path

DATA = 0x80
END = 0xFFFFFFFF
COMPRESSED, ENCRYPTED, SPARSE = 0x0001, 0x4000, 0x8000
FILE_ATTRIBUTE_ENCRYPTED = 0x4000
CHUNK = 4 << 20


def mark(bits: bytearray, start: int, end: int) -> None:
    """Set bits [start, end) of a bitmap: whole bytes by slice assignment, so a run that claims the whole
    volume costs one memset, not one Python step per cluster."""
    end = min(end, len(bits) * 8)
    if start >= end:
        return
    first, last = (start + 7) >> 3, end >> 3
    if first > last:  # inside one byte
        bits[start >> 3] |= ((1 << (end - start)) - 1) << (start & 7)
        return
    if start & 7:
        bits[start >> 3] |= (0xFF << (start & 7)) & 0xFF
    bits[first:last] = b"\xff" * (last - first)
    if end & 7:
        bits[last] |= (1 << (end & 7)) - 1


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
    unreadable: int = 0                            # in-use records whose attributes could not be decoded
    damaged: int = 0                               # records torn, or that cannot be read: what they owned is not known
    given_up: bool = False                         # some of them were not looked at, as too many reads of $MFT failed


def survey(volume, want_tails: bool = False) -> Survey:
    fs = volume.fs
    cs = fs.cluster_size
    boot = boot_sector(volume.fh)
    clusters = struct.unpack_from("<Q", boot, 0x28)[0] * struct.unpack_from("<H", boot, 0x0B)[0] // cs
    if getattr(volume, "size", None):
        # The boot sector's sector count is the image's word; the volume cannot hold more clusters than it has.
        clusters = min(clusters, volume.size // cs)
    result = Survey(cs, clusters, bytearray((clusters + 7) // 8))
    owned = result.owned
    size, budget = fs._record_size, Budget(MAX_TABLE)
    mft = fs.mft.get(0).open()
    segment = 0
    while True:
        bad = []
        try:
            chunk = mft.read(size * 4096)
        except OSError as exc:
            if damage(exc) is None:
                raise
            chunk, bad = around(mft, segment * size, size * 4096, budget)
            mft.seek(segment * size + len(chunk))
        if not chunk:
            break
        result.given_up = budget.spent
        lost = {n for start, end in bad for n in range(start // size, -(-end // size))}
        for k in range(0, len(chunk) - size + 1, size):
            raw = bytearray(chunk[k:k + size])
            this = segment
            segment += 1
            if this in lost or raw[:4] != b"FILE" or not apply_fixups(raw):
                result.damaged += this in lost or raw[:4] == b"FILE"
                continue
            flags = struct.unpack_from("<H", raw, 0x16)[0]
            if not flags & 1:
                continue
            result.records += 1
            try:
                _record(result, raw, this, size, want_tails)
            except (struct.error, IndexError, ValueError):
                result.unreadable += 1
    return result


def _record(result: Survey, raw: bytearray, this: int, size: int, want_tails: bool) -> None:
    """Mark the clusters one in-use record's attributes map, and note its $DATA findings."""
    cs, clusters, owned = result.cluster_size, result.clusters, result.owned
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
            if value + 0x24 <= offset + length:  # a value outside its attribute is not read
                encrypted = bool(struct.unpack_from("<I", raw, value + 0x20)[0] & FILE_ATTRIBUTE_ENCRYPTED)
        if nonresident and length >= 0x40:
            lowest_vcn = struct.unpack_from("<Q", raw, offset + 0x10)[0]
            pairs = struct.unpack_from("<H", raw, offset + 0x20)[0]
            runs = list(decode_runs(raw, offset + pairs, offset + length))
            for lcn, count in runs:
                if lcn is None or lcn < 0:
                    continue
                mark(owned, lcn, min(lcn + count, clusters))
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


def unowned_runs(volume, s: Survey) -> list[tuple[int, int]]:
    """(first cluster, count) of clusters $Bitmap marks used that no attribute maps. The two bitmaps are
    compared a chunk at a time as integers; only the bytes that differ are looked at bit by bit."""
    bitmap = volume.fs.mft.get("$Bitmap").open().read(len(s.owned))
    runs: list[list[int]] = []

    def add(lo: int, hi: int) -> None:
        hi = min(hi, s.clusters)
        if lo >= hi:
            return
        if runs and runs[-1][1] == lo:
            runs[-1][1] = hi
        else:
            runs.append([lo, hi])

    for base in range(0, len(s.owned), CHUNK):
        owned = s.owned[base:base + CHUNK]
        used = bitmap[base:base + CHUNK].ljust(len(owned), b"\0")
        n = len(owned)
        diff = int.from_bytes(used, "little") & ~int.from_bytes(owned, "little")
        if not diff:
            continue
        diff = diff.to_bytes(n, "little")
        for m in re.finditer(rb"\xff+|[^\x00\xff]", diff):
            first = (base + m.start()) * 8
            if diff[m.start()] == 0xFF:
                add(first, (base + m.end()) * 8)
            else:
                value = diff[m.start()]
                for bit in range(8):
                    if value >> bit & 1:
                        add(first + bit, first + bit + 1)
    return [(lo, hi - lo) for lo, hi in runs]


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
        nonzero = len(tail) - tail.count(0)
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
    from pathlib import Path

    out = Path(out_dir)
    private.make_dirs(out)      # a long path on Windows (D-301)
    cs = volume.fs.cluster_size
    written = []
    limit = volume.size // cs if getattr(volume, "size", None) else None
    for lcn, count in runs:
        if limit is not None:
            count = max(0, min(count, limit - lcn))  # a run is never read past the volume's end
        path = out / f"{prefix}-{lcn}-{count}.bin"
        md5, sha256 = bulkhash.md5(usedforsecurity=False), bulkhash.sha256()
        with private.create(path) as fh:     # Windows: private access list, long form (D-301)
            position, end = lcn * cs, (lcn + count) * cs
            while position < end:  # in chunks: a run of unowned clusters can be as large as the volume
                volume.fh.seek(position)
                data = volume.fh.read(min(CHUNK, end - position))
                if not data:
                    break
                fh.write(data)
                md5.update(data)
                sha256.update(data)
                position += len(data)
        written.append({"kind": prefix, "lcn": lcn, "clusters": count, "file": str(path),
                        "md5": md5.hexdigest(), "sha256": sha256.hexdigest()})
    return written
