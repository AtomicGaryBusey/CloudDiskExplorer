"""Structural checks of an NTFS volume (`cdexp check-volume`): $MFTMirr, the backup boot sector, $BadClus.

- **Boot sector.** NTFS keeps a copy of the boot sector (VBR) after the volume's last sector. On a
  Windows Server 2016 volume it was the partition's last sector (the boot sector's sector count leaves
  it out); on extended volumes (Server 2019 and 2022 OS disks resized in Azure) the count covers the
  whole partition and the copy is the sector just past it, outside the partition. On a BitLocker
  data volume (Server 2022) the copy was there too, but encrypted with the volume, so it is read
  through the volume key. All three places are checked. A copy that differs means the boot sector (or its copy) was changed, as bootkits and
  wipers do.
- **$BadClus.** Its $Bad stream spans the volume as a sparse stream; clusters NTFS marks bad are its
  allocated runs. Marking healthy clusters bad hides data from the file system, and a virtual disk
  has no real bad sectors, so any is worth a look. The clusters can be exported.
- **$MFTMirr.** See mftmirror.py.
"""

from __future__ import annotations

import struct
from pathlib import Path

from . import bulkhash
from . import private
from .mftmirror import boot_sector
from .winpath import io_path

CHUNK = 4 << 20
REGIONS = ((0x00, 0x03, "jump instruction"), (0x03, 0x0B, "OEM ID"), (0x0B, 0x54, "BIOS parameter block (sizes, "
           "$MFT and $MFTMirr locations, serial number)"), (0x54, 0x1FE, "boot code"), (0x1FE, 0x200, "signature"))


def check_boot(volume, disk) -> dict:
    fh = volume.fh
    if getattr(fh, "cdexp_boot", None) is not None:
        return {"status": "damaged: opened by its copy", "offset": fh.cdexp_boot[0], "said": fh.cdexp_note}
    boot = boot_sector(fh)
    if boot[3:11] != b"NTFS    ":
        return {"status": "not NTFS"}
    sector = struct.unpack_from("<H", boot, 0x0B)[0]
    total = struct.unpack_from("<Q", boot, 0x28)[0]
    if not sector or not total:
        # its backup is placed by these: with either 0, "the volume's last sector" was byte 0, the boot sector
        # itself, which matched (the engineering review's D-606). Windows writes neither as 0.
        return {"status": "no size", "sector": sector, "total": total}
    candidates = []
    if (total + 1) * sector <= volume.size:
        candidates.append(("the volume's last sector", fh, total * sector))
    if getattr(volume, "offset", None) is not None:
        candidates.append(("the sector after the partition", disk, volume.offset + total * sector))
    if hasattr(fh, "cipher") and hasattr(fh, "_fh"):
        candidates.append(("the sector after the partition, decrypted with the BitLocker key", None, total * sector))
    for where, source, offset in candidates:
        try:
            copy = _read_past_end(fh, offset) if source is None else _read(source, offset)
        except Exception:
            continue
        if copy == boot:
            return {"status": "match", "where": where, "offset": offset}
        if copy[3:11] == b"NTFS    " and copy[0x1FE:0x200] == b"\x55\xaa":
            differ = [name for start, end, name in REGIONS if copy[start:end] != boot[start:end]]
            return {"status": "differs", "where": where, "offset": offset, "regions": differ}
    return {"status": "not found"}


def _read(source, offset: int) -> bytes:
    source.seek(offset)
    return source.read(512)


def _read_past_end(stream, offset: int) -> bytes:
    """Decrypt one sector just past a BitLocker volume's end (dissect.fve stops reading at the partition's
    size), by widening the stream and its partition view for the read."""
    inner = stream._fh
    sizes = stream.size, inner.size
    try:
        stream.size, inner.size = max(stream.size, offset + 512), max(inner.size, offset + 512)
        return _read(stream, offset)
    finally:
        stream.size, inner.size = sizes


def bad_clusters(volume) -> list[tuple[int, int]]:
    """(LCN, count) of every cluster run $BadClus:$Bad allocates, i.e. clusters marked bad."""
    record = volume.fs.mft.get(8)
    return [(lcn, count) for lcn, count in record.dataruns("$Bad") if lcn is not None]


def extract_bad(volume, disk, runs: list[tuple[int, int]], out_dir: Path) -> list[dict]:
    """Write each bad-cluster run to OUT/badclus-LCN-COUNT.bin; returns its size and hashes."""
    private.make_dirs(out_dir)    # a long path on Windows (D-301)
    cluster = volume.fs.cluster_size
    written = []
    for lcn, count in runs:
        # The run lengths come from the image: a run is clipped to the volume and copied in chunks, and the copy
        # stops at the first short read.
        count = max(0, min(count, volume.size // cluster - lcn))
        path = out_dir / f"badclus-{lcn}-{count}.bin"
        md5, sha256 = bulkhash.md5(usedforsecurity=False), bulkhash.sha256()
        with private.create(path) as out:    # Windows: private access list, long form (D-301)
            for _, data in _chunks(volume.fh, lcn * cluster, (lcn + count) * cluster):
                out.write(data)
                md5.update(data)
                sha256.update(data)
        written.append({"lcn": lcn, "clusters": count, "file": str(path), "md5": md5.hexdigest(),
                        "sha256": sha256.hexdigest()})
    return written


def _chunks(fh, start: int, end: int):
    """(offset, bytes) of [start, end) in CHUNK-sized reads, ending early at a short read."""
    position = start
    while position < end:
        fh.seek(position)
        data = fh.read(min(CHUNK, end - position))
        if not data:
            return
        yield position, data
        if len(data) < min(CHUNK, end - position):
            return
        position += len(data)


def slack_regions(volume) -> list[dict]:
    """File system slack (after the last whole cluster) and volume slack (after the file system, to the end
    of the partition, less a backup boot sector there). Windows leaves both empty: on four Windows volumes,
    file system slack was all zeros and volume slack held only the backup boot sector."""
    fh = volume.fh
    boot = boot_sector(fh)
    sector = struct.unpack_from("<H", boot, 0x0B)[0]
    fs_end = struct.unpack_from("<Q", boot, 0x28)[0] * sector
    clusters_end = fs_end // volume.fs.cluster_size * volume.fs.cluster_size
    regions = []
    for kind, start, end in (("file system slack", clusters_end, fs_end), ("volume slack", fs_end, volume.size)):
        if end <= start:
            continue
        fh.seek(start)
        skip = 0
        if kind == "volume slack" and fh.read(11)[3:11] == b"NTFS    ":
            skip = 512  # the backup boot sector: the boot check compares it with the boot sector
        nonzero, head = 0, b""
        for _, data in _chunks(fh, start + skip, end):  # volume slack can be most of a partition
            nonzero += len(data) - data.count(0)
            head = head or data[:16]
        regions.append({"kind": kind, "offset": start + skip, "length": end - start - skip,
                        "nonzero": nonzero, "head": head.hex()})
    return regions


def extract_slack(volume, regions: list[dict], out_dir: Path) -> list[dict]:
    private.make_dirs(out_dir)    # a long path on Windows (D-301)
    written = []
    for r in regions:
        if not r["length"]:
            continue
        path = out_dir / f"{r['kind'].replace(' ', '-')}-{r['offset']}-{r['length']}.bin"
        md5, sha256 = bulkhash.md5(usedforsecurity=False), bulkhash.sha256()
        with private.create(path) as out:    # Windows: private access list, long form (D-301)
            for _, data in _chunks(volume.fh, r["offset"], r["offset"] + r["length"]):
                out.write(data)
                md5.update(data)
                sha256.update(data)
        written.append({"kind": r["kind"], "offset": r["offset"], "length": r["length"], "file": str(path),
                        "md5": md5.hexdigest(), "sha256": sha256.hexdigest()})
    return written
