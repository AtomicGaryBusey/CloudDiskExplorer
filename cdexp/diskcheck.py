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
- the backup boot sector of a BitLocker volume, which is encrypted with the volume;
- boot sectors of file systems the partition table does not list (FAT12/16/32, exFAT, NTFS: an earlier format of the
  disk, or a hidden volume), with what their own fields place: a FAT32's FSInfo and backup boot sectors, the FATs,
  exFAT's backup boot region, NTFS's backup boot sector at the end. Each names the `at:OFFSET:SIZE` volume label that
  opens it, and the partitions it overlaps. A backup whose main boot sector is gone is told by its hidden-sectors field
  (the volume's place on the disk) placing the main one elsewhere.

Anything else non-zero is reported, with its first bytes, and can be exported. A label is a reading of
the contents, so data disguised as one of these structures would be listed under that name: every region
is listed with its offset and size, and all of them can be exported, not only the unexplained ones.
"""

from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass
from pathlib import Path

from . import bulkhash
from . import bounded, gptcheck, private
from .unread import Lost, Soft, damage

SECTOR = 512
SCAN = 1 << 20


@dataclass
class Region:
    start: int
    end: int
    kind: str           # what explains it, or "unexplained"
    nonzero: int = 0
    head: bytes = b""
    fill: "FillTally | None" = None     # a fill region's sectors by their repeated unit


MAX_FILL_UNITS = 16     # units of a fill region counted apart; sectors of further ones are counted together
MAX_FILL_RUNS = 16      # runs of same-unit sectors listed; all are counted


class FillTally:
    """A fill region's sectors by the unit each repeats, and the runs of same-unit sectors in order: a region filled
    in turn (rm#2: cc 33 and c3) holds more patterns than its first sector shows. Bounded: a disk decides how many
    units and runs there are."""

    def __init__(self):
        self.units: dict = {}           # unit -> [sectors, first offset]
        self.kept = bounded.Distinct(MAX_FILL_UNITS)    # which units are counted apart
        self.other = 0                  # sectors of units past MAX_FILL_UNITS
        self.runs = bounded.Capped(MAX_FILL_RUNS)       # [offset, sectors, unit]
        self.total_runs = 0
        self.last = None                # the last run, listed or not: what the next sector may join

    def add(self, offset: int, sectors: int, unit: bytes) -> None:
        if self.kept.add(unit):
            self.units.setdefault(unit, [0, offset])[0] += sectors
        else:
            self.other += sectors
        last = self.last
        if last is not None and last[2] == unit and last[0] + last[1] * SECTOR == offset:
            last[1] += sectors
            return
        self.last = [offset, sectors, unit]
        self.total_runs += 1
        self.runs.add(self.last)

    def join(self, other: "FillTally") -> None:
        """Add the tally of the region that follows this one. Its runs past its cap are counted, not listed again."""
        for offset, sectors, unit in other.runs:
            self.add(offset, sectors, unit)
        listed = {unit: 0 for unit in other.units}
        for _offset, sectors, unit in other.runs:
            if unit in listed:
                listed[unit] += sectors
        for unit, (sectors, first) in other.units.items():
            rest = sectors - listed[unit]
            if rest and self.kept.add(unit):
                self.units.setdefault(unit, [0, first])[0] += rest
            else:
                self.other += rest
        self.other += other.other
        if other.total_runs > len(other.runs):
            self.total_runs += other.total_runs - len(other.runs)
            self.last = other.last

    def said(self) -> dict:
        return {"by_sector": [{"unit": unit.hex(" "), "sectors": n, "first_offset": first,
                               "same_bytes_as": _gutmann(unit)} for unit, (n, first) in self.units.items()],
                "other_units_sectors": self.other,
                "runs": [{"offset": offset, "sectors": n, "unit": unit.hex(" ")} for offset, n, unit in self.runs],
                "runs_total": self.total_runs}


def _partitions(disk) -> list[tuple[int, int, str]]:
    from .disk import volumes

    return sorted((v.offset, v.offset + v.size, v.label) for v in volumes(disk, detect=False)
                  if v.offset is not None and v.size and not v.aside)


def _outside(size: int, partitions: list[tuple[int, int, str]]) -> list[tuple[int, int]]:
    gaps, position = [], 0
    for start, end, _ in partitions:
        start = min(start, size)
        if start > position:
            gaps.append((position, start))
        position = max(position, end)
    if position < size:
        gaps.append((position, size))
    return gaps


def _allocation(disk) -> tuple[list[tuple[int, int]] | None, str]:
    """The disk's written ranges and where they come from: a cloud disk's own list, a disk image's allocation
    tables (VMDK, qcow2, VDI), or None: a scan for non-zero sectors."""
    if disk.allocated is not None:
        return disk.allocated, "Get Page Ranges"
    if hasattr(disk, "allocated_ranges"):
        try:
            found = disk.allocated_ranges()
        except OSError as exc:              # a damaged table: what it leaves out is not known to be empty
            return None, f"a scan for non-zero sectors (the image's allocation tables are not whole: {_why(exc)})"
        if found is not None:
            return found, "the image's allocation tables"
    why = getattr(disk, "no_allocation", None)      # a source that cannot say (Google Cloud), and why
    return None, "a scan for non-zero sectors" + (f" ({why}: unwritten regions are read)" if why else "")


def _written(disk, gaps: list[tuple[int, int]], allocated=None) -> list[tuple[int, int]]:
    """The parts of the gaps that hold data: written ranges when known, else non-zero 512-byte sectors."""
    if allocated is not None:
        found = []
        for start, end in allocated:
            for gap_start, gap_end in gaps:
                lo, hi = max(start, gap_start), min(end, gap_end)
                if lo < hi:
                    found.append((lo, hi))
        return sorted(found)
    found = []
    for gap_start, gap_end in gaps:
        for position, stop, data, why in _pieces(disk, gap_start, gap_end):
            if why:                     # not known to be empty: looked at, and said, with the written ones
                if found and found[-1][1] == position:
                    found[-1] = (found[-1][0], stop)
                else:
                    found.append((position, stop))
                continue
            for i in range(0, len(data), SECTOR):
                if any(data[i:i + SECTOR]):
                    lo = position + i
                    if found and found[-1][1] == lo:
                        found[-1] = (found[-1][0], lo + SECTOR)
                    else:
                        found.append((lo, lo + SECTOR))
    return found


UNREADABLE = "not readable: "


def unreadable_kind(kind: str) -> bool:
    """Whether a region is one that could not be read: what it holds is not known, not that it is empty."""
    return kind.startswith(UNREADABLE)


def _pieces(disk, start: int, end: int):
    """(start, end, bytes, "") of each readable part of the range in turn, at most SCAN bytes of it, and (start, end,
    b"", why) of each that cannot be read, by whole sectors. Inside a damaged MiB every sector is asked for; of each
    further MiB of the same damaged area only its first, middle and last, so an image with a large part missing is not
    asked for it sector by sector. A source that does not answer is raised."""
    position, why = start, ""               # why: of the damaged area `position` is in, "" outside one
    whole = False                           # whether the last window was unreadable from end to end
    while position < end:
        stop = min(end, position + SCAN)
        try:
            data = _read(disk, position, stop)
        except OSError as exc:
            reason = _why(exc)
        else:
            if not data:
                return
            yield position, position + len(data), data, ""
            position, why, whole = position + len(data), "", False
            continue
        if whole and all(_sector(disk, at, end)[1] for at in
                         (position, position + (stop - position) // 2 // SECTOR * SECTOR, (stop - 1) // SECTOR * SECTOR)):
            yield position, stop, b"", why
            position = stop
            continue
        first, run, good = position, position, bytearray()      # the run of sectors alike, from `run`
        for at in range(position, stop, SECTOR):
            data, reason = _sector(disk, at, stop)
            if reason:
                if good:
                    yield run, at, bytes(good), ""
                    run, good = at, bytearray()
                why = why or reason
            elif not data:                  # the disk ends inside the window
                stop = end = at
                break
            else:
                if not good and at > run:
                    yield run, at, b"", why
                    run = at
                why = ""
                good += data
        if run < stop:
            yield run, stop, bytes(good), why
        whole, position = run == first and not good, stop


def _why(exc: OSError) -> str:
    found = damage(exc)
    if found is None:
        raise exc
    return " ".join(str(found).split())[:200] or type(found).__name__


def _sector(disk, at: int, end: int) -> tuple[bytes, str]:
    try:
        return _read(disk, at, min(end, at + SECTOR)), ""
    except OSError as exc:
        return b"", _why(exc)


def _read(disk, start: int, end: int) -> bytes:
    if start >= disk.size:      # a table can put a partition at any 64-bit LBA, which no file can seek to
        return b""
    disk.seek(start)
    return disk.read(end - start)


MAX_TRIED, MAX_ALIKE = 32, 8        # boot sectors earlier_fats names that place no directory, and for one place, others like it


def earlier_fats(disk, places: list[tuple[int, int]], most: int, part: int) -> dict:
    """The boot sectors of FAT file systems outside the partitions, each tried on `places` as it is found: (the disk byte a
    directory lies at, the cluster its "." names). `fitting`: those that place some of them, as `survey` names file systems,
    with `directories` (how many), one for each cluster size and place of the data area: the one that places the most, with
    `alike` for the volumes of others there. Each directory a boot sector places is placed by one of these, whatever else
    was put there: there are at most as many as the directories have places, times the sizes a cluster can have. `others`: those
    that place none; `unread`: bytes that could not be read. Where there are more than `most` bytes to read, the first
    `part` of them are, and `not_looked` is how many were left, `from` this byte of the disk on. One pass, with a set of look-ups for each boot sector (the commit security reviews of 42e72ada,
    67e41593 and ec90a8b3)."""
    found = {"fitting": [], "others": bounded.Capped(MAX_TRIED), "unread": 0, "not_looked": 0, "from": None}
    best: dict = {}         # (cluster size, where the data area starts) -> the one kept
    partitions = _partitions(disk)
    outside, (allocated, _) = _outside(disk.size, partitions), _allocation(disk)
    ranges = outside if allocated is None else _written(disk, outside, allocated)
    size = sum(end - start for start, end in ranges)
    if size > most:         # a file system's boot sector is most often near the start (the MCP server's round r1229: 2.7 GiB
        left, some = part, []           # after the one partition, and the earlier format's at byte 16384)
        for start, end in ranges:
            if end - start > left:
                found["from"] = start + left
                end = start + left
            if end > start:
                some.append((start, end))
            left -= end - start
            if found["from"] is not None:
                break
        ranges, found["not_looked"] = some, size - part
    listed, place = {start for start, _, _ in partitions}, Boots(partitions)._main
    starts: dict = {}       # cluster size -> {where a data area would start: the clusters named there, in order}
    kept = set()
    for start, end in ranges:
        for position, stop, data, why in _pieces(disk, start, end):
            if why:
                found["unread"] += stop - position
                continue
            for i in range(0, len(data) - SECTOR + 1, SECTOR):
                if data[i + 510:i + 512] != b"\x55\xaa":
                    continue
                info = boot_sector(data[i:i + SECTOR])
                if info is None or not info["fs"].startswith("FAT"):
                    continue
                main, layout = place(position + i, info), info["layout"]
                cluster, first = layout["cluster_size"], main + layout["data"]
                key = main, first, cluster, layout["clusters"], info["size"], info["fs"]
                if key in kept:
                    continue
                if cluster not in starts:       # (at most one for each power of two that a cluster can be)
                    by_start: dict = {}
                    for at, named in places:
                        if named >= 2:
                            by_start.setdefault(at - (named - 2) * cluster, []).append(named)
                    starts[cluster] = {at: sorted(named) for at, named in by_start.items()}
                directories = bisect.bisect_left(starts[cluster].get(first, ()), layout["clusters"] + 2)
                if not directories and main in listed:
                    continue                    # a listed volume's own copy
                named = {"offset": main, "size": info["size"], "fs": info["fs"], "volume": f"at:{main}:{info['size']}",
                         "layout": layout, "directories": directories}
                if not directories:
                    if found["others"].add(named):
                        kept.add(key)
                    continue
                held = best.get((cluster, first))
                if held is not None and held["directories"] >= directories:
                    if held["volume"] != named["volume"] and named["volume"] not in held["alike"].items:
                        held["alike"].add(named["volume"])
                    continue
                named["alike"] = held["alike"] if held is not None else bounded.Capped(MAX_ALIKE)
                if held is not None and held["volume"] != named["volume"]:
                    named["alike"].add(held["volume"])
                best[cluster, first] = named
    found["fitting"] = sorted(best.values(), key=lambda f: (-f["directories"], f["offset"]))
    return found


def survey(disk) -> dict:
    """Classify everything written outside the partitions. What cannot be read there is a region too, never counted as
    empty; `inside`: what could not be read in the volumes, where a volume's first sector was asked for."""
    size = disk.size
    seen = Soft(disk, Lost())
    footer = 0
    if size >= SECTOR:          # a disk under one sector has no footer; seeking before its start raised (D-606)
        if _read(seen, size - SECTOR, size)[:8] == b"conectix":
            footer = SECTOR
    partitions = _partitions(disk)
    first = partitions[0][0] if partitions else size - footer
    copies = gptcheck.check(seen, usable=size - footer)
    gpt = (copies.primary or copies.backup) is not None and copies.sector0 != "mbr"
    known: list[tuple[int, int, str]] = [(0, SECTOR, "MBR (protective MBR on a GPT disk)" if gpt else "MBR")]
    if footer:
        known.append((size - footer, size, "VHD footer"))
    front = SECTOR
    if gpt:
        known += gptcheck.areas(seen, copies, size - footer)
        front += gptcheck.USUAL_ENTRIES + (copies.primary or copies.backup).sector
    gap = (front, first)  # the boot loader area: only GRUB is expected there
    for start, end, label in partitions:
        boot = _read(seen, start, start + SECTOR)
        if boot[3:11] == b"NTFS    ":
            total = struct.unpack_from("<Q", boot, 0x28)[0] * struct.unpack_from("<H", boot, 0x0B)[0]
            backup = start + total
            if backup >= end and _read(seen, backup, backup + SECTOR) == boot:
                known.append((backup, backup + SECTOR, f"NTFS backup boot sector of volume {label}"))

    boots = Boots(partitions, lambda lo, hi: _read(seen, lo, hi))
    after_partition = {end: label for _, end, label in partitions}
    bitlocker = {end: label for start, end, label in partitions if _read(seen, start, start + 11)[3:11] == b"-FVE-FS-"}
    regions: list[Region] = []
    allocated, written_from = _allocation(disk)
    for lo, hi in _written(disk, _outside(size, partitions), allocated):
        position = lo
        while position < hi:
            cover = next(((s, e, k) for s, e, k in known if s <= position < e), None)
            if cover is not None:
                stop = min(hi, cover[1])
                regions += _region(disk, position, stop, cover[2])
                position = stop
                continue
            stop = min([s for s, _, _ in known if s > position] + [hi])
            regions += _classify(disk, position, stop, gap, after_partition, bitlocker, boots)
            position = stop
    regions = _merge(regions)
    unexplained = [r for r in regions if unexplained_kind(r.kind) and r.nonzero]
    inside = Lost()
    for start, end, why in seen.lost.places:
        if any(lo < end and start < hi for lo, hi, _ in partitions):
            inside.add(start, end - start, OSError(why))
    return {"size": size, "partitions": [(s, e, label) for s, e, label in partitions], "gpt": gpt,
            "file_systems": boots.found,
            "page_ranges": allocated is not None, "written_from": written_from, "regions": regions,
            "unexplained": unexplained, "unreadable": [r for r in regions if unreadable_kind(r.kind)],
            "inside": inside.said(),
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
    for position, _stop, data, _why_not in _pieces(disk, start, end):
        k = data.find(b"EFI PART")
        while k != -1:
            if k % SECTOR == 0 and k + 0x58 <= len(data):
                lba, count, size = struct.unpack_from("<QII", data, k + 0x48)
                if 0 < count <= 1024 and size in (128, 256, 512):
                    entries.append((lba * SECTOR, lba * SECTOR + count * size))
            k = data.find(b"EFI PART", k + 1)
    return entries


def _prefetch_list(disk, offset: int, end: int, count: int) -> tuple[int, int]:
    """(valid records, bytes) of a 'ferP' record list at offset: records are read up to the first one that is
    not an extent of this disk (start sector << 23 | length), and never past the 2 MiB VhdePref area, so the
    header's count alone cannot make a long run of other data count as part of the list."""
    limit = min(end, offset + PREF_AREA, offset + 0x50 + 8 * count)
    data = _read(Soft(disk, Lost()), offset, limit)         # up to a damaged sector, which is a region of its own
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


MAX_BOOTS = 32      # file systems found outside the partitions whose parts are placed; more are named, not followed
PART_NAMES = {"boot": "boot region", "backup-exfat": "backup boot region", "fat": "FAT", "fats": "FATs",
              "fsinfo": "FSInfo sector", "code": "boot code (its third boot sector)",
              "backup-fat": "backup boot sectors", "root": "root directory", "backup-ntfs": "backup boot sector"}


def boot_sector(sector: bytes) -> dict | None:
    """A FAT12/16/32, exFAT or NTFS boot sector's fields, or None. FAT needs a plausible BIOS parameter block (sector
    and cluster sizes powers of two, reserved sectors, one or two FATs, a media byte, a size), so an MBR or boot code
    ending in 55 AA is not one. `parts`: (first sector, count, kind) of what its fields place, within the volume."""
    if len(sector) < SECTOR or sector[510:512] != b"\x55\xaa":
        return None
    if sector[3:11] == b"EXFAT   ":
        volume, fat_offset, fat_length, _heap, clusters = struct.unpack_from("<QIIII", sector, 72)
        shift = sector[108]
        if not 9 <= shift <= 12 or not volume or fat_offset < 24 or fat_offset + fat_length > volume:
            return None
        bps = 1 << shift
        layout = None
        if sector[109] <= 25 - shift:          # exFAT's clusters are at most 32 MiB
            layout = {"cluster_size": bps << sector[109], "fats": (fat_offset * bps, (fat_offset + fat_length) * bps),
                      "data": _heap * bps, "clusters": clusters}
        return {"fs": "exFAT", "bps": bps, "size": volume * bps, "hidden": struct.unpack_from("<Q", sector, 64)[0],
                "clusters": clusters, "backup": 12, "layout": layout,
                "parts": [(1, 11, "boot"), (12, 12, "backup-exfat"), (fat_offset, fat_length, "fat")]}
    bps, spc, reserved, fats, root, total16, media, fat16 = struct.unpack_from("<HBHBHHBH", sector, 11)
    if bps not in (512, 1024, 2048, 4096):
        return None
    hidden, = struct.unpack_from("<I", sector, 28)
    if sector[3:11] == b"NTFS    ":
        total, = struct.unpack_from("<Q", sector, 0x28)
        if not total:
            return None
        return {"fs": "NTFS", "bps": bps, "size": total * bps, "hidden": hidden, "backup": total,
                "parts": [(total, 1, "backup-ntfs")]}
    if not spc or spc & (spc - 1) or not reserved or fats not in (1, 2) or media not in (0xF0, *range(0xF8, 0x100)):
        return None
    total = total16 or struct.unpack_from("<I", sector, 32)[0]
    fat_size = fat16 or struct.unpack_from("<I", sector, 36)[0]
    root_sectors = (root * 32 + bps - 1) // bps
    if not total or not fat_size or total <= reserved + fats * fat_size + root_sectors:
        return None
    clusters = (total - reserved - fats * fat_size - root_sectors) // spc
    kind = "FAT12" if clusters < 4085 else "FAT16" if clusters < 65525 else "FAT32"
    parts = [(reserved, fats * fat_size, "fats")]
    backup = None
    if kind == "FAT32":
        info, backup = struct.unpack_from("<HH", sector, 48)
        if 0 < info < reserved:
            parts.append((info, 1, "fsinfo"))
            if info + 1 < reserved and info + 1 != backup:
                parts.append((info + 1, 1, "code"))
        if 0 < backup < reserved:
            parts.append((backup, min(3, reserved - backup), "backup-fat"))
        else:
            backup = None
    else:
        parts.append((reserved + fats * fat_size, root_sectors, "root"))
    label_at = 71 if kind == "FAT32" else 43
    fat_end = reserved + fats * fat_size
    layout = {"cluster_size": spc * bps, "fats": (reserved * bps, fat_end * bps),
              "data": (fat_end + root_sectors) * bps, "clusters": clusters}
    return {"fs": kind, "bps": bps, "size": total * bps, "hidden": hidden, "parts": parts, "backup": backup,
            "layout": layout, "clusters": clusters, "fat_size": fat_size * bps,
            "label": sector[label_at:label_at + 11].decode("latin-1").strip()}


def _fat_entries_valid(data: bytes, info: dict, index: int) -> bool:
    """Whether `data` (whole entries, the first numbered `index`) reads as a FAT: each entry free, a cluster of the
    volume, or an end, bad or reserved marker. Entries 0 and 1 (media byte, end and dirty flags) are not checked.
    FAT12's packed entries are not checked (its FATs are a few sectors)."""
    fs, top = info["fs"], info["clusters"] + 1
    if fs == "FAT12":
        return True
    width, mask, marker = {"FAT16": (2, 0xFFFF, 0xFFF7), "FAT32": (4, 0x0FFFFFFF, 0x0FFFFFF7),
                           "exFAT": (4, 0xFFFFFFFF, 0xFFFFFFF7)}[fs]
    for k in range(0, len(data) - width + 1, width):
        value = int.from_bytes(data[k:k + width], "little") & mask
        if index + k // width >= 2 and not (value == 0 or 2 <= value <= top or value >= marker):
            return False
    return True


def _holds(kind: str, info: dict, index: int, chunk: int, sector: bytes, fat_offset: int) -> bool:
    """Whether the 512 bytes at sector `index` of a part (`chunk`: which 512 of that sector) hold what that part
    holds, so a declared part names only data that reads as it: anything else in its range stays unexplained."""
    if kind in ("fat", "fats"):      # entries numbered from each FAT's start (FAT12/16/32 keep two copies)
        within = fat_offset % info["fat_size"] if info.get("fat_size") else fat_offset
        return _fat_entries_valid(sector, info, within // (2 if info["fs"] == "FAT16" else 4))
    if chunk:
        return False        # the rest of a larger sector, not zeros (zeros are named before this)
    fsinfo = sector[:4] == b"RRaA" and sector[484:488] == b"rrAa" and sector[510:512] == b"\x55\xaa"
    if kind == "fsinfo":
        return fsinfo
    if kind == "code":
        return sector[510:512] == b"\x55\xaa"
    if kind == "backup-fat":
        parsed = boot_sector(sector)
        return (index == 0 and parsed is not None and parsed["fs"] == info["fs"]) or (index == 1 and fsinfo) or \
            (index == 2 and sector[510:512] == b"\x55\xaa")
    if kind == "backup-ntfs":
        parsed = boot_sector(sector)
        return parsed is not None and parsed["fs"] == "NTFS"
    if kind == "root":
        return all(sector[k] == 0 or sector[k + 11] & 0xC0 == 0 for k in range(0, len(sector), 32))
    if kind in ("boot", "backup-exfat"):
        at = index if kind == "boot" else index - 1    # the boot region's sector numbers: 1-11 here, 0-11 there
        if kind == "backup-exfat" and index == 0:
            parsed = boot_sector(sector)
            return parsed is not None and parsed["fs"] == "exFAT"
        if 0 <= at < 8:                                 # extended boot sectors: signature AA550000 at their end
            return sector[508:512] == b"\x00\x00\x55\xaa"
        if at == 10:                                    # the checksum sector: one 32-bit value repeated
            return sector == sector[:4] * (len(sector) // 4)
    return False


class Boots:
    """Boot sectors found outside the partitions, and the structures their fields place there (read in order)."""

    def __init__(self, partitions, read=None):
        self.partitions = partitions
        self.read = read                # (start, end) -> bytes of the disk: to look at an overlapping partition
        self.placed: list[tuple[int, int, str, dict, int]] = []    # (start, end, kind, the boot's fields, main)
        self.found: list[dict] = []

    def name(self, offset: int, sector: bytes) -> str | None:
        """What this sector is: a boot sector (another file system's even inside the first one's FATs: an earlier
        format's structures overlap), or a part a boot sector found earlier placed here that holds what that part
        holds. None leaves it unexplained."""
        info = boot_sector(sector)
        if info is not None and self._main(offset, info) not in {f["offset"] for f in self.found}:
            return self.add(offset, info)
        for lo, hi, kind, fields, main in self.placed:
            if lo <= offset < hi:
                bps = fields["bps"]
                if _holds(kind, fields, (offset - lo) // bps, (offset - lo) % bps // SECTOR, sector, offset - lo):
                    return f"the {PART_NAMES[kind]} of the {fields['fs']} file system at {main} (see its boot sector)"
                return None
        return None

    @staticmethod
    def _main(offset: int, info: dict) -> int:
        """Where this boot sector's file system starts: its own place, or for a backup whose fields (the volume's
        place on the disk, hidden sectors) put the main boot sector elsewhere, there."""
        hidden, backup = info["hidden"] * SECTOR, info["backup"]
        if backup is not None and hidden != offset and hidden + backup * info["bps"] == offset:
            return hidden
        return offset

    def add(self, offset: int, info: dict) -> str:
        """Name the boot sector at `offset`, and place what its fields say is around it."""
        bps, main = info["bps"], self._main(offset, info)
        listed = next((label for lo, _, label in self.partitions if lo == main), None)
        if listed is not None:
            # a listed volume's backup outside it: the volume was larger when the file system was made (shrunk)
            return (f"backup boot sector of volume {listed}'s {info['fs']} file system, which gives {info['size']} "
                    f"bytes: larger than the partition now")
        what = f"{info['fs']} file system of {info['size']} bytes"
        if info.get("label") and info["label"] != "NO NAME":
            what += f" labelled {info['label']!r}"
        where = f"-v at:{main}:{info['size']}"
        over = [label for lo, hi, label in self.partitions if lo < main + info["size"] and main < hi]
        later = [self._later(main, info, lo, label) for lo, hi, label in self.partitions
                 if lo < main + info["size"] and main < hi]
        tail = (f"; it overlaps partition {', '.join(over)}; {later_text(later)}" if over else "")
        if main != offset:
            kind = (f"backup boot sector of a {what} whose boot sector at {main} is gone (the partition table does "
                    f"not list it); open it with {where}{tail}")
        else:
            kind = f"boot sector of a {what} the partition table does not list; open it with {where}{tail}"
        if len(self.found) >= MAX_BOOTS:
            return kind + f" (more than {MAX_BOOTS} found: its other structures are not looked for)"
        for first, count, part in info["parts"]:
            if count:      # the sector being named is named above; the rest of its part is checked when read
                self.placed.append((main + first * bps, main + (first + count) * bps, part, info, main))
        self.found.append({"offset": main, "size": info["size"], "fs": info["fs"],
                           "volume": f"at:{main}:{info['size']}", "overlaps": over, "later": later,
                           "boot_sector_found": "backup only" if main != offset else "yes",
                           "layout": info.get("layout")})
        return kind


    def _later(self, main: int, info: dict, start: int, label: str) -> dict:
        """Which of this file system and an overlapping listed partition was written later. Proof: the partition
        starts inside one of this file system's structures (its FATs, say) and its first sector is not what that
        structure holds there, so the partition's data was written over it. Otherwise only the partition table
        speaks for the partition, which an edit of the table can undo: "likely"."""
        bps = info["bps"]
        for first, count, kind in info["parts"]:
            lo, hi = main + first * bps, main + (first + count) * bps
            if count and lo <= start < hi and self.read is not None and kind not in ("backup-ntfs",):
                sector = self.read(start, start + SECTOR)
                if len(sector) == SECTOR and any(sector) and \
                        not _holds(kind, info, (start - lo) // bps, (start - lo) % bps // SECTOR, sector, start - lo):
                    return {"partition": label, "earlier": True,
                            "evidence": f"earlier than partition {label}: the partition starts at {start}, inside "
                                        f"this file system's {PART_NAMES[kind]}, and its first sector does not read "
                                        f"as them: the partition was written over them"}
        return {"partition": label, "earlier": None,
                "evidence": f"likely earlier than partition {label}, which the partition table lists"}


def later_text(later: list[dict]) -> str:
    """The `later` findings of an unlisted file system as one phrase: the proven ones each, the likely ones together."""
    proven = [item["evidence"] for item in later if item["earlier"]]
    likely = [item["partition"] for item in later if not item["earlier"]]
    if likely:
        proven.append(f"likely earlier than partition {', '.join(likely)}, which the partition table lists (their "
                      f"places alone do not show which was written last)")
    return "; ".join(proven)


def place(start: int, end: int, found: list[dict]) -> str | None:
    """Where the disk's bytes [start, end) lie in each FAT or exFAT file system found outside the partition table, by
    its boot sector's fields: which of its areas and clusters. None where none holds any of them."""
    said = []
    for fs in found:
        layout, base = fs.get("layout"), fs["offset"]
        lo, hi = max(start - base, 0), min(end - base, fs["size"])
        if not layout or lo >= hi:
            continue
        cluster = layout["cluster_size"]
        fat_start, fat_end = layout["fats"]
        data = layout["data"]
        data_end = data + layout["clusters"] * cluster
        areas = [name for name, a, b in (("its reserved sectors", 0, fat_start), ("its FATs", fat_start, fat_end),
                                         ("the space before its cluster heap" if fs["fs"] == "exFAT" else
                                          "its root directory", fat_end, data))
                 if lo < b and a < hi]
        if lo < data_end and data < hi:
            first, last = (max(lo, data) - data) // cluster + 2, (min(hi, data_end) - data - 1) // cluster + 2
            areas.append(f"its cluster {first}" if first == last else f"its clusters {first} to {last}")
        if hi > data_end:
            areas.append("the space past its last cluster")
        proven = any(item["earlier"] for item in fs.get("later") or ())
        past = (end - base) - hi
        said.append(f"{'the earlier' if proven else 'the unlisted'} {fs['fs']} file system at {base}, its bytes {lo} "
                    f"to {hi - 1} (-v {fs['volume']}): {', '.join(areas)}"
                    + (f"; the last {past} bytes of the region are past its end" if past > 0 else ""))
    return "; in ".join(said) or None


def unexplained_kind(kind: str) -> bool:
    """Whether a region is unexplained: nothing names it, or only its shape does (a fill)."""
    return kind == "unexplained" or kind.startswith("unexplained: ")


# Single bytes a known overwrite method writes as a whole pass: Gutmann's (1996) passes 5 and 6 (0x55, 0xAA) and
# 10 to 25 (0x00, 0x11, ... 0xFF). Only what the published method states; a pattern not here is said to match none.
GUTMANN_BYTES = {n * 0x11: f"pass {10 + n} (0x{n * 0x11:02X})" for n in range(16)}
GUTMANN_BYTES[0x55] = "pass 5 or 15 (0x55)"
GUTMANN_BYTES[0xAA] = "pass 6 or 20 (0xAA)"


def _gutmann(unit: bytes) -> str | None:
    return f"Gutmann's method, {GUTMANN_BYTES[unit[0]]}" if len(unit) == 1 and unit[0] in GUTMANN_BYTES else None


def _fill_unit(sector: bytes) -> bytes | None:
    """The shortest unit (1, 2, 4, 8 or 16 bytes) a whole sector repeats at least twice, or None. Twice as
    fill_pattern asks too: an image's last sector can be a byte long, which repeats nothing."""
    for period in (1, 2, 4, 8, 16):
        if len(sector) >= 2 * period and sector == sector[:period] * (len(sector) // period):
            return sector[:period]
    return None


def fill_pattern(head: bytes) -> dict | None:
    """The repeated unit of a fill region's first sector, from its first bytes (the MCP server's round r1221: "likely
    a wipe tool's", the pattern not named), and which known overwrite pass writes it, if any. Only the first sector's:
    a region of sectors filled in turn holds others (first_bytes and an extract show them)."""
    for period in (1, 2, 4, 8, 16):
        unit = head[:period]
        if len(head) >= 2 * period and head == (unit * (len(head) // period + 1))[:len(head)]:
            known = GUTMANN_BYTES.get(unit[0]) if period == 1 else None
            return {"unit": unit.hex(" "), "same_bytes_as": f"Gutmann's method, {known}" if known else None,
                    "note": ("the same bytes that pass writes; one byte repeated is a common fill, so this does not "
                             "say which tool wrote it") if known else
                    "matches no single-byte pass of Gutmann's method, the one list cdexp checks: not attributed"}
    return None


def _fill(sector: bytes) -> str | None:
    """A sector of one short pattern repeated (1 to 16 bytes): what a fill or wipe tool writes, said of the region.
    It stays unexplained (flagged, counted, extracted): a pattern of up to 16 bytes per sector can still carry data,
    so the name describes its shape and never clears it. Erased flash reads as FF."""
    if _fill_unit(sector) is None:
        return None
    if not sector.strip(b"\xff"):
        return "unexplained: FF bytes repeated (erased flash, or a wipe)"
    # One name for every pattern, so a run of sectors filled in turn (rm#2: cc 33 and c3) is one region
    return "unexplained: each sector one short byte pattern repeated (a fill or wipe tool's, likely)"


def _classify(disk, start: int, end: int, gap: tuple[int, int], after_partition: dict, bitlocker: dict,
              boots: Boots | None = None) -> list[Region]:
    """Name what a written run outside the partitions holds, sector by sector; the rest is unexplained. The run
    is read in SCAN-sized windows (a run can be as large as the disk), and a marker names only the sectors of
    the structure it starts, never the rest of the run."""
    entries = _stale_entries(disk, start, end)
    out: list[Region] = []
    span_kind, span_end = None, start  # a structure that covers several sectors (a ferP list, a core.img)
    for position, stop, data, why in _pieces(disk, start, end):
        if why:
            _append(out, Region(position, stop, UNREADABLE + why))
            continue
        for i in range(0, len(data), SECTOR):
            offset = position + i
            sector = data[i:i + SECTOR]
            kind, tally = None, None
            if offset < span_end:
                kind = span_kind
            elif not any(sector):
                kind = "written, all zeros"
            elif sector[:8] == b"conectix":
                kind = _stale_footer(sector, offset)
            elif sector[:8] == b"EFI PART":
                kind = "a GPT header outside every partition (most likely stale, from an earlier size or layout of the disk)"
            elif offset in after_partition and sector[3:11] == b"NTFS    ":
                kind = f"NTFS backup boot sector of volume {after_partition[offset]}"
            elif offset in bitlocker:
                kind = (f"the sector after BitLocker volume {bitlocker[offset]}: its backup boot sector, encrypted "
                        f"with the volume (check-volume decrypts and compares it)")
            elif offset == GUID_AT_64K and any(sector[:16]) and not any(sector[16:]):
                kind = ("a 16-byte identifier at 64 KiB (as Azure marketplace images have, one value for a group of "
                        "images; undocumented; only its shape is checked, so on a disk from elsewhere it may be other data)")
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
            elif boots is not None and (named := boots.name(offset, sector)):
                kind = named
            elif (fill := _fill(sector)) is not None:
                kind = fill
                tally = FillTally()
                tally.add(offset, 1, _fill_unit(sector))
            _append(out, Region(offset, offset + len(sector), kind or "unexplained",
                                len(sector) - sector.count(0), sector[:32], tally))
    return out


def _stale_footer(raw: bytes, offset: int) -> str:
    current = struct.unpack_from(">Q", raw, 0x30)[0]
    creator = raw[0x1C:0x20].rstrip(b"\0").decode("ascii", "replace")
    where = "at the end of a disk of that size" if current == offset else f"(it gives a size of {current} bytes)"
    return (f"stale VHD footer for a {current / 2**30:.3f} GiB disk (creator {creator!r}) {where}: "
            f"most likely, the disk was resized after it was written")


def _region(disk, start: int, end: int, kind: str) -> list[Region]:
    """The region of a known structure, its non-zero bytes counted window by window, less what cannot be read."""
    out: list[Region] = []
    for position, stop, data, why in _pieces(disk, start, end):
        _append(out, Region(position, stop, UNREADABLE + why) if why else
                Region(position, stop, kind, len(data) - data.count(0), data[:32]))
    return out


def _append(out: list[Region], r: Region) -> None:
    if out and out[-1].kind == r.kind and out[-1].end == r.start:
        last = out[-1]
        if last.fill is not None and r.fill is not None:
            last.fill.join(r.fill)
        out[-1] = Region(last.start, r.end, r.kind, last.nonzero + r.nonzero, last.head or r.head, last.fill or r.fill)
    else:
        out.append(r)


def _merge(regions: list[Region]) -> list[Region]:
    out: list[Region] = []
    for r in regions:
        _append(out, r)
    return out


def extract(disk, regions: list[Region], out_dir: Path) -> list[dict]:
    """Write each region to OUT/outside-OFFSET-LENGTH.bin with its MD5 and SHA-256."""
    private.make_dirs(out_dir)
    written = []
    for r in regions:
        path = out_dir / f"outside-{r.start}-{r.end - r.start}.bin"
        md5, sha256 = bulkhash.md5(usedforsecurity=False), bulkhash.sha256()
        with private.create(path) as out:          # the umask's 0600, on Windows too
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
