"""Space outside every partition (`cdexp check-disk`): what was written there, and what explains it.

A disk's unpartitioned space is a hiding place no file-system tool looks at. Azure's Get Page Ranges says
which parts of a disk were ever written, so on a cloud disk the written regions outside the partitions can
be listed without reading the rest; for a local image the regions are scanned for non-zero bytes.

Known structures are accounted for, and everything else is reported:

- the MBR (sector 0); a GPT's header and entries (sectors 1-33) and their backup (the last 33 sectors);
- GRUB's core.img in the boot loader area before the first partition (BIOS Linux disks); anything
  else there is reported, since Windows leaves it empty;
- NTFS backup boot sectors just past a partition (where Windows puts them on extended volumes);
- the VHD footer, and stale VHD footers ("conectix") left at an earlier end of the disk when it was
  resized: on a Server 2016 Azure disk, one marked the 127 GiB end of the disk before Azure grew it by 2 MiB;
  with it, a stale backup GPT (header and the entries it declares) on GPT disks;
- structures that come with Azure marketplace images and that Microsoft does not document (see
  docs/findings/azure-undocumented-disk-structures.md): a 16-byte identifier at 64 KiB, one constant for a
  group of images; and "VhdePref" data: a boot prefetch list of disk extents ('ferP') that the Azure host uses at
  VM launch, a 'Pref' header with the image's build time, and a 'VhdePref' trailer. Azure copies the prefetch data
  to the new end when a disk is resized and leaves the old copy;
- the backup boot sector of a BitLocker volume, which is encrypted with the volume.

Anything else non-zero is reported, with its first bytes, and can be exported. A label is a reading of
the contents, so data disguised as one of these structures would be listed under that name: every region
is listed with its offset and size, and all of them can be exported, not only the unexplained ones.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from pathlib import Path

SECTOR = 512
SCAN = 1 << 20


@dataclass
class Region:
    start: int
    end: int
    kind: str           # what explains it, or "unexplained"
    nonzero: int = 0
    head: bytes = b""


def _partitions(disk) -> list[tuple[int, int, str]]:
    from .disk import volumes

    return sorted((v.offset, v.offset + v.size, v.label) for v in volumes(disk, detect=False)
                  if v.offset is not None and v.size)


def _outside(size: int, partitions: list[tuple[int, int, str]]) -> list[tuple[int, int]]:
    gaps, position = [], 0
    for start, end, _ in partitions:
        if start > position:
            gaps.append((position, start))
        position = max(position, end)
    if position < size:
        gaps.append((position, size))
    return gaps


def _written(disk, gaps: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """The parts of the gaps that hold data: Get Page Ranges when available, else non-zero 512-byte sectors."""
    if disk.allocated is not None:
        found = []
        for start, end in disk.allocated:
            for gap_start, gap_end in gaps:
                lo, hi = max(start, gap_start), min(end, gap_end)
                if lo < hi:
                    found.append((lo, hi))
        return sorted(found)
    found = []
    for gap_start, gap_end in gaps:
        position = gap_start
        while position < gap_end:
            disk.seek(position)
            data = disk.read(min(SCAN, gap_end - position))
            if not data:
                break
            for i in range(0, len(data), SECTOR):
                if any(data[i:i + SECTOR]):
                    lo = position + i
                    if found and found[-1][1] == lo:
                        found[-1] = (found[-1][0], lo + SECTOR)
                    else:
                        found.append((lo, lo + SECTOR))
            position += len(data)
    return found


def _read(disk, start: int, end: int) -> bytes:
    disk.seek(start)
    return disk.read(end - start)


def survey(disk) -> dict:
    """Classify everything written outside the partitions."""
    size = disk.size
    footer = 0
    disk.seek(size - SECTOR)
    if disk.read(8) == b"conectix":
        footer = SECTOR
    partitions = _partitions(disk)
    first = partitions[0][0] if partitions else size - footer
    gpt = _read(disk, SECTOR, 2 * SECTOR)[:8] == b"EFI PART"
    known: list[tuple[int, int, str]] = [(0, SECTOR, "MBR (protective MBR on a GPT disk)" if gpt else "MBR")]
    if footer:
        known.append((size - footer, size, "VHD footer"))
    if gpt:
        known.append((SECTOR, 34 * SECTOR, "GPT header and partition entries"))
        known.append((size - footer - 33 * SECTOR, size - footer, "backup GPT entries and header"))
    gap = (34 * SECTOR if gpt else SECTOR, first)  # the boot loader area: only GRUB is expected there
    for start, end, label in partitions:
        boot = _read(disk, start, start + SECTOR)
        if boot[3:11] == b"NTFS    ":
            total = struct.unpack_from("<Q", boot, 0x28)[0] * struct.unpack_from("<H", boot, 0x0B)[0]
            backup = start + total
            if backup >= end and _read(disk, backup, backup + SECTOR) == boot:
                known.append((backup, backup + SECTOR, f"NTFS backup boot sector of volume {label}"))

    after_partition = {end: label for _, end, label in partitions}
    bitlocker = {end: label for start, end, label in partitions if _read(disk, start, start + 11)[3:11] == b"-FVE-FS-"}
    regions: list[Region] = []
    for lo, hi in _written(disk, _outside(size, partitions)):
        position = lo
        while position < hi:
            cover = next(((s, e, k) for s, e, k in known if s <= position < e), None)
            if cover is not None:
                stop = min(hi, cover[1])
                regions.append(_region(disk, position, stop, cover[2]))
                position = stop
                continue
            stop = min([s for s, _, _ in known if s > position] + [hi])
            regions += _classify(disk, position, stop, gap, after_partition, bitlocker)
            position = stop
    regions = _merge(regions)
    unexplained = [r for r in regions if r.kind == "unexplained" and r.nonzero]
    return {"size": size, "partitions": [(s, e, label) for s, e, label in partitions], "gpt": gpt,
            "page_ranges": disk.allocated is not None, "regions": regions, "unexplained": unexplained,
            "unpartitioned": sum(e - s for s, e in _outside(size, partitions))}


GUID_AT_64K = 65536
VHDEPREF = ("VhdePref data (undocumented, from the Azure marketplace image; see "
            "docs/findings/azure-undocumented-disk-structures.md)")


GRUB = "GRUB boot loader (core.img) before the first partition"
PREF_AREA = 2 << 20  # the 2 MiB area a VhdePref block fills on Windows images: a record list never exceeds it


def _stale_entries(disk, start: int, end: int) -> list[tuple[int, int]]:
    """The partition entries each stale GPT header in a run declares (an earlier layout of the disk). A backup
    header follows its entries, so the run is scanned for headers before it is classified."""
    entries: list[tuple[int, int]] = []
    position = start
    while position < end:
        data = _read(disk, position, min(end, position + SCAN))
        if not data:
            break
        k = data.find(b"EFI PART")
        while k != -1:
            if k % SECTOR == 0 and k + 0x58 <= len(data):
                lba, count, size = struct.unpack_from("<QII", data, k + 0x48)
                if 0 < count <= 1024 and size in (128, 256, 512):
                    entries.append((lba * SECTOR, lba * SECTOR + count * size))
            k = data.find(b"EFI PART", k + 1)
        position += len(data)
    return entries


def _prefetch_list(disk, offset: int, end: int, count: int) -> tuple[int, int]:
    """(valid records, bytes) of a 'ferP' record list at offset: records are read up to the first one that is
    not an extent of this disk (start sector << 23 | length), and never past the 2 MiB VhdePref area, so the
    header's count alone cannot make a long run of other data count as part of the list."""
    limit = min(end, offset + PREF_AREA, offset + 0x50 + 8 * count)
    data = _read(disk, offset, limit)
    valid = 0
    for k in range(0x50, len(data) - 7, 8):
        value = struct.unpack_from("<Q", data, k)[0]
        if ((value >> 23) + (value & 0x7FFFFF)) * SECTOR > disk.size:
            break
        valid += 1
    return valid, (0x50 + 8 * valid + SECTOR - 1) // SECTOR * SECTOR


def _core_img(sector: bytes, offset: int, gap: tuple[int, int]) -> int:
    """The end of GRUB's core.img if this sector is its first one (diskboot.img), else 0. diskboot.img ends
    with a 12-byte block list: the next sector's LBA (8 bytes), the number of sectors that follow (2), and
    the load segment 0x820 (2); in the boot loader area the rest of core.img follows it directly."""
    if len(sector) < SECTOR or not gap[0] <= offset < gap[1]:
        return 0
    lba, count, segment = struct.unpack_from("<QHH", sector, SECTOR - 12)
    if segment != 0x820 or not count or lba != offset // SECTOR + 1:
        return 0
    return min(gap[1], offset + (1 + count) * SECTOR)


def _classify(disk, start: int, end: int, gap: tuple[int, int], after_partition: dict, bitlocker: dict) -> list[Region]:
    """Name what a written run outside the partitions holds, sector by sector; the rest is unexplained. The run
    is read in SCAN-sized windows (a run can be as large as the disk), and a marker names only the sectors of
    the structure it starts, never the rest of the run."""
    entries = _stale_entries(disk, start, end)
    out: list[Region] = []
    span_kind, span_end = None, start  # a structure that covers several sectors (a ferP list, a core.img)
    position = start
    while position < end:
        data = _read(disk, position, min(end, position + SCAN))
        if not data:
            break
        for i in range(0, len(data), SECTOR):
            offset = position + i
            sector = data[i:i + SECTOR]
            kind = None
            if offset < span_end:
                kind = span_kind
            elif not any(sector):
                kind = "written, all zeros"
            elif sector[:8] == b"conectix":
                kind = _stale_footer(sector, offset)
            elif sector[:8] == b"EFI PART":
                kind = "stale GPT header from an earlier size of the disk"
            elif offset in after_partition and sector[3:11] == b"NTFS    ":
                kind = f"NTFS backup boot sector of volume {after_partition[offset]}"
            elif offset in bitlocker:
                kind = (f"the sector after BitLocker volume {bitlocker[offset]}: its backup boot sector, encrypted "
                        f"with the volume (check-volume decrypts and compares it)")
            elif offset == GUID_AT_64K and any(sector[:16]) and not any(sector[16:]):
                kind = ("a 16-byte identifier at 64 KiB (from the Azure marketplace image, one value for a group of "
                        "images; undocumented)")
            elif any(lo <= offset < hi for lo, hi in entries):
                kind = "GPT partition entries of a stale GPT header (an earlier layout of the disk)"
            elif sector[:4] == b"Pref" and not any(sector[4:10]):
                kind = VHDEPREF
            elif sector[:4] == b"ferP" and len(sector) >= 0x1C and struct.unpack_from("<I", sector, 4)[0] in (1, 2) \
                    and struct.unpack_from("<Q", sector, 0x10)[0] == 0x50:
                # The record list: a 0x50-byte header, then one 8-byte extent (start sector << 23 | length) per
                # record; its own count and valid records bound it, so whatever follows is classified on its own.
                count = struct.unpack_from("<I", sector, 0x18)[0]
                valid, length = _prefetch_list(disk, offset, end, count)
                kind = VHDEPREF + f": a boot prefetch list of {count} disk extents"
                if valid < count:
                    kind += f" (only the first {valid} are extents of this disk)"
                span_kind, span_end = kind, offset + length
            elif sector[:8] == b"VhdePref":
                kind = VHDEPREF + ": its 'VhdePref' trailer"
            elif _core_img(sector, offset, gap):
                kind = GRUB
                span_kind, span_end = kind, _core_img(sector, offset, gap)
            elif gap[0] <= offset < gap[1] and b"GRUB" in sector:
                kind = GRUB
            _append(out, Region(offset, offset + len(sector), kind or "unexplained",
                                len(sector) - sector.count(0), sector[:32]))
        position += len(data)
    return out


def _stale_footer(raw: bytes, offset: int) -> str:
    current = struct.unpack_from(">Q", raw, 0x30)[0]
    creator = raw[0x1C:0x20].rstrip(b"\0").decode("ascii", "replace")
    where = "at the end of a disk of that size" if current == offset else f"(it gives a size of {current} bytes)"
    return (f"stale VHD footer for a {current / 2**30:.3f} GiB disk (creator {creator!r}) {where}: "
            f"the disk was resized after it was written")


def _region(disk, start: int, end: int, kind: str) -> Region:
    """A region of a known structure, its non-zero bytes counted window by window."""
    nonzero, head, position = 0, b"", start
    while position < end:
        data = _read(disk, position, min(end, position + SCAN))
        if not data:
            break
        nonzero += len(data) - data.count(0)
        head = head or data[:32]
        position += len(data)
    return Region(start, end, kind, nonzero, head)


def _append(out: list[Region], r: Region) -> None:
    if out and out[-1].kind == r.kind and out[-1].end == r.start:
        last = out[-1]
        out[-1] = Region(last.start, r.end, r.kind, last.nonzero + r.nonzero, last.head or r.head)
    else:
        out.append(r)


def _merge(regions: list[Region]) -> list[Region]:
    out: list[Region] = []
    for r in regions:
        _append(out, r)
    return out


def extract(disk, regions: list[Region], out_dir: Path) -> list[dict]:
    """Write each region to OUT/outside-OFFSET-LENGTH.bin with its MD5 and SHA-256."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for r in regions:
        path = out_dir / f"outside-{r.start}-{r.end - r.start}.bin"
        md5, sha256 = hashlib.md5(), hashlib.sha256()
        with open(path, "xb") as out:
            position = r.start
            while position < r.end:
                data = _read(disk, position, min(r.end, position + SCAN))
                if not data:
                    break
                out.write(data)
                md5.update(data)
                sha256.update(data)
                position += len(data)
        written.append({"offset": r.start, "length": r.end - r.start, "file": str(path), "md5": md5.hexdigest(),
                        "sha256": sha256.hexdigest()})
    return written
