"""The rest of what a partition table says, for the volume list.

`disk.volumes` lists what dissect.volume makes of a table (or the MBR's own entries, where it gives up). Some of what
the table says is not in that: a table one entry of which cannot be followed, a second extended partition, an entry of
type 0 that still names a place, a BSD slice whose own partitions are listed. Anyone who can write the disk can write
such an entry, so none may hide data: `complete` gives everything the table names and the list does not, as volumes
after the others, and says in few words what is odd about each. What cannot be a volume (an extended partition past
the disk's end) is named, with the reason.

The volumes listed before keep their places in the list, as a volume's number is what its index and saved key hang on.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from types import SimpleNamespace

from . import parttable
from .bounded import Capped

SECTOR = 512
MAX_ADDED = 128             # volumes added to a list; what is past them is counted
MAX_NOTES = 8
PROTECTIVE = 0xEE


@dataclass
class Rest:
    """`parts`: the partitions as they were given, then the added ones, each with `offset`, `size`, `type`, `name`,
    `note` ("" or what is odd about it) and `aside` (True where the table does not give its bytes to a partition in
    use, so that check-disk still reports them); `notes`: about the table itself."""
    parts: list = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _part(offset: int, size: int, kind, name=None, note: str = "", aside: bool = False) -> SimpleNamespace:
    return SimpleNamespace(offset=offset, size=size, type=kind, name=name, notes=[note] if note else [], aside=aside,
                           inner=False)


def _given(partitions: list) -> list:
    """The partitions as they came, `inner` those dissect.volume read from a BSD disklabel."""
    from dissect.volume.disk.schemes.bsd import BSD

    parts = [_part(p.offset, p.size, p.type, p.name) for p in partitions]
    for given, part in zip(partitions, parts):
        part.inner = isinstance(getattr(given, "disk", None), BSD)
    return parts


def complete(disk, partitions: list, copies, sector: int, usable: int, first: int = 0) -> Rest:
    """Everything the table names: `partitions` (what is listed already) and the rest. `copies`: gptcheck.check's.
    `first`: the number the first added volume has, where `partitions` is empty."""
    parts = _given(partitions)
    notes = Capped(MAX_NOTES)
    try:
        added = _read(disk, parts, copies, sector, usable, notes)
    except Exception as exc:                    # the list as it was, and why there is no more to say
        parts = _given(partitions)
        return _done(parts, [f"the rest of the partition table was not looked at: {type(exc).__name__}"])
    if len(added) > MAX_ADDED:
        notes.add(f"{len(added) - MAX_ADDED} more partitions the table names are not listed")
    numbered = list(enumerate(parts)) + list(enumerate(added[:MAX_ADDED], len(parts) or first))
    return _done([p for _, p in numbered], notes.items + ([f"and {notes.dropped} more notes"] if notes.dropped else []))


def _done(parts: list, notes: list[str]) -> Rest:
    for part in parts:
        part.note = "; ".join(part.notes)
    return Rest(parts, notes)


def _read(disk, parts, copies, sector, usable, notes) -> list:
    """The partitions to add; what is odd about those in `parts` is noted on them."""
    if copies is None:
        return []
    disk.seek(0)
    head = disk.read(SECTOR)
    table = copies.backup or copies.primary
    if table is not None and copies.sector0 != "mbr" or head[510:512] != b"\x55\xaa" or _boot_sector(head):
        return []
    return _mbr(disk, head, parts, sector, usable, notes)


def _boot_sector(head: bytes) -> bool:
    """Whether sector 0 is a file system's, as disk.volumes takes it."""
    from .disk import _VBR_MARKS

    return any(mark in head[3:11] for mark in _VBR_MARKS) or head[18:38] == b"Hit Esc for .altboot" \
        or head[168:174] == b"\r\nQNX "


def _mbr(disk, head: bytes, parts: list, sector: int, usable: int, notes: Capped) -> list:
    """What of an MBR and its extended partitions is not in `parts`."""
    out: dict = {"scheme": None, "entries": [], "notes": []}
    parttable.walk(disk, head, usable, out, sector)
    entries = [(e, int(e["type"], 16)) for e in out["entries"] if not e["extended"]]
    if not parts and out["entries"] and not any(
            "boot_flag" not in e and 0 < e["start"] < usable and e["size"] for e in out["entries"] if e["in"] == "MBR"):
        if any(e["type"] != "0x00" for e in out["entries"]):
            places = Capped(4)
            for e in out["entries"]:
                places.add(e["start"])
            notes.add("sector 0 also reads as a partition table, but no entry of it makes sense (a boot flag neither "
                      "00 nor 80, no sectors, or a start past the disk's end): taken for boot code; they name bytes "
                      + places.said())
        return []
    for text in out["notes"]:
        notes.add(text)
    left = [p for p in parts if not p.inner]    # the volumes no entry has been found for yet
    wanted = []
    for entry, kind in entries:
        start, size = entry["start"], entry["size"]
        if kind == 0:
            continue
        if kind == PROTECTIVE:
            continue
        if not size:
            if start:
                notes.add(f"an entry of type {entry['type']} ({entry['in']}, slot {entry['slot']}) has no sectors: "
                          f"it starts at byte {start}")
            continue
        part = next((p for p in left if (p.offset, p.size) == (start, size)), None)
        if part is not None:
            left = [p for p in left if p is not part]
        else:
            part = _part(start, size, kind)
            if "boot_flag" in entry:
                part.notes.append(f"its boot flag is {entry['boot_flag']}, neither 00 nor 80")
            wanted.append(part)
        if entry.get("second_extended"):
            part.notes.append("in a second extended partition, which fdisk ignores")
    for part in left:                           # dissect.volume counts a second extended partition from the first
        part.notes.append("no entry of the table gives this place: read from what is not an extended boot record")
    return wanted


# (offset, bytes) of what marks a known file system or container
MARKS = ((0, b"XFSB"), (0, b"LUKS\xba\xbe"), (0, b"hsqs"), (3, b"NTFS    "), (3, b"EXFAT   "), (3, b"-FVE-FS-"),
         (3, b"ReFS\0"), (32, b"NXSB"), (0x36, b"FAT1"), (0x52, b"FAT32"), (512, b"LABELONE"), (1024, b"H+\0"),
         (1024, b"HX\0"), (1024, b"BD"), (1024, b"\x10\x20\xf5\xf2"), (1024, b"\xe2\xe1\xf5\xe0"), (1080, b"\x53\xef"),
         (4086, b"SWAPSPACE2"), (4096, b"\xfc\x4e\x2b\xa9"), (8192 + 1372, b"\x54\x19\x01\x00"),
         (16384, b"\x01\x01\0\0"), (65536 + 64, b"_BHRfS_M"), (65536 + 1372, b"\x19\x01\x54\x19"))


def known_at(disk, offset: int, usable: int) -> str | None:
    """Whether a file system or container cdexp knows by its mark starts at byte `offset`: its mark, or None."""
    for at, length in ((0, 4608), (8192 + 1372, 4), (16384, 4), (65536 + 64, 1312)):
        if not 0 <= offset + at < usable:
            break
        disk.seek(offset + at)
        data = disk.read(length)
        for place, mark in MARKS:
            if at <= place and data[place - at:place - at + len(mark)] == mark:
                return mark.decode("latin-1")
    return None
