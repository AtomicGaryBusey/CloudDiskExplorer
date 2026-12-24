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
from uuid import UUID

from . import bothways, disklabel, gptcheck, parttable
from .bounded import Capped, Distinct
from .unread import soft

SECTOR = 512
MAX_ADDED = 128             # volumes added to a list; what is past them is counted
MAX_NOTES = 8
MAX_SLICES = 64             # BSD slices whose disklabel is read
MAX_SEEK = (1 << 63) - 1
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
        added = _read(disk, partitions, parts, copies, sector, usable, notes)
    except Exception as exc:                    # the list as it was, and why there is no more to say
        parts = _given(partitions)
        return _done(parts, [f"the rest of the partition table was not looked at: {type(exc).__name__}"])
    if len(added) > MAX_ADDED:
        notes.add(f"{len(added) - MAX_ADDED} more partitions the table names are not listed")
    numbered = list(enumerate(parts)) + list(enumerate(added[:MAX_ADDED], len(parts) or first))
    if any(not isinstance(p.type, str) for _, p in numbered):       # an Apple map's types are words, and its
        _odd(numbered, usable)                                      # entries cover the map itself
    return _done([p for _, p in numbered], notes.items + ([f"and {notes.dropped} more notes"] if notes.dropped else []))


def _done(parts: list, notes: list[str]) -> Rest:
    for part in parts:
        part.note = "; ".join(part.notes)
    return Rest(parts, notes)


def _read(disk, partitions, parts, copies, sector, usable, notes) -> list:
    """The partitions to add; what is odd about those in `parts` is noted on them."""
    if copies is None:
        return []
    disk.seek(0)
    head = disk.read(SECTOR)
    table = copies.backup or copies.primary
    name = bothways.boot_sector_name(head) if head[510:512] == b"\x55\xaa" else None
    if table is not None and (copies.sector0 == "protective" or (copies.sector0 is None and parts)):
        wanted = _gpt(disk, table, parts)
        if name and not parts and wanted:
            notes.add(_both(name, _starts_the_disk(disk, head, usable), "a GPT's protective MBR"))
    elif name and not parts and copies.sector0 is not None:
        wanted = _behind_a_name(disk, head, name, copies, sector, usable, notes)
    elif head[510:512] == b"\x55\xaa" and not name:
        wanted = _mbr(disk, head, parts, sector, usable, notes)
    else:
        wanted = []
    return _slices(disk, partitions, parts, wanted, sector, usable)


def _both(name: str, there: bool | None, table: str) -> str:
    return (f"sector 0 reads both ways: as {name} boot sector"
            + ("" if there else ", whose file system is not where it says," if there is False else
               ", whose file system is where the disk could not be read,")
            + f" and as {table}, whose partitions are listed after this volume")


def _behind_a_name(disk, head: bytes, name: str, copies, sector: int, usable: int, notes: Capped) -> list:
    """The partitions of a sector 0 that carries a file system's name, where they are some (bothways.py)."""
    there, wanted = _starts_the_disk(disk, head, usable), []
    found = gptcheck.check(disk, (sector,), usable, ignore_sector0=True)
    table = found.backup or (found.primary if found.primary and not found.primary.problems else None)
    listed = _gpt(disk, table, []) if table is not None else []
    if listed and there is not False:           # no entry of sector 0 protects it: from before, or hidden so
        notes.add(f"a GPT at byte {table.offset} lists {len(listed)} partitions, "
                  + ("most likely from before this file system" if there else "and whether a file system starts the "
                     "disk could not be read") + f": at:OFFSET opens one, the first starts at byte {listed[0].offset}")
    elif listed:
        notes.add(f"sector 0 reads as {name} boot sector, whose file system is not where it says; the partitions of "
                  f"the GPT at byte {table.offset} are listed after this volume")
        wanted = listed

    def known(at: int) -> str | None:
        return known_at(disk, at, usable)

    verdict = bothways.entries_are_partitions(disk, head, usable, sector, known, there)
    if verdict:
        notes.add(_both(name, there, "a partition table"))
        places = {(p.offset, p.size) for p in wanted}
        return wanted + [p for p in _mbr(disk, head, [], sector, usable, notes, strict=True)
                         if (p.offset, p.size) not in places]
    entries = [e for e in parttable._mbr_entries(head) if bothways.sound(e, usable // sector)]
    if verdict is None:
        unread = any(getattr(disk, "missed", lambda *_: False)(e[2] * sector, MARKS_END) for e in entries)
        notes.add("sector 0 also reads as a partition table, but nothing known starts where its entries do"
                  + (" (not all of it could be read)" if unread else "") + ": "
                  + ", ".join(f"at:{first * sector}" for _, _, first, _ in entries))
        if sector == SECTOR and not getattr(disk, "logical_sector", None):
            try_at = [first * 4096 for _, _, first, _ in entries if known(first * 4096)]
            if try_at:
                notes.add("counted in 4096-byte sectors, a known file system does: try "
                          + ", ".join(f"at:{at}" for at in try_at))
    return wanted


def _gpt(disk, table, parts: list) -> list:
    """What of a GPT is not in `parts`: every partition, where the table was given up; a BSD slice; an entry that starts
    at LBA 0."""
    from .disk import _from_gpt

    wanted = [] if parts else [_part(p.offset, p.size, p.type, p.name) for p in _from_gpt(disk, table)]
    used = [p for p in reversed(parts or wanted) if isinstance(p.type, UUID)]       # the next one last
    for at in range(0, len(table.entries), table.entry_size or 1):
        raw = table.entries[at:at + 128]
        begin, last = struct.unpack_from("<QQ", raw, 32)
        if gptcheck.used(raw):
            offset, kind = begin * table.sector, UUID(bytes_le=raw[:16])
            if used and (used[-1].offset, used[-1].type) == (offset, kind):
                part = used.pop()
            else:                               # a BSD slice, whose own partitions are listed in its place
                part = _part(offset, max(0, last - begin + 1) * table.sector, kind, _name(raw))
                wanted.append(part)
            if last < begin:
                part.notes.append(f"it ends before it starts, at block {last} from {begin}, so its size is not known: "
                                  f"at:{begin * table.sector} opens what is there")
        elif last or any(raw[:16]):
            wanted.append(_part(0, (last + 1) * table.sector, UUID(bytes_le=raw[:16]), _name(raw), "its entry starts "
                                "at LBA 0, where the partition table itself is", aside=True))
    return wanted


def _name(raw: bytes) -> str:
    return raw[56:128].decode("utf-16-le", "ignore").split("\0")[0].strip("\uffff")


def _mbr(disk, head: bytes, parts: list, sector: int, usable: int, notes: Capped,
         strict: bool = False) -> list:
    """What of an MBR and its extended partitions is not in `parts`. `strict`: sector 0 may be code, so an entry of it
    that makes no sense is named, not listed."""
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
    typed = any(kind for _, kind in entries) or len(entries) < len(out["entries"])
    left = [p for p in parts if not p.inner]    # the volumes no entry has been found for yet
    wanted = []
    for entry, kind in entries:
        start, size = entry["start"], entry["size"]
        if kind == 0:
            if not size:
                continue
            same = any((p.offset, p.size) == (start, size) for p in parts)
            if start and start < usable and not same and "boot_flag" not in entry:
                wanted.append(_part(start, size, 0, None, "an entry of type 0, which marks it unused, still gives this "
                                    "place", aside=True))
            elif start and typed or parts:
                notes.add(f"an entry of type 0 ({entry['in']}, slot {entry['slot']}) gives {size} bytes at byte {start}"
                          + (", past the disk's end" if start >= usable else f": at:{start} opens them"))
            continue
        if kind == PROTECTIVE:
            continue
        if not size:
            if start:
                notes.add(f"an entry of type {entry['type']} ({entry['in']}, slot {entry['slot']}) has no sectors: "
                          f"it starts at byte {start}")
            continue
        if strict and entry["in"] == "MBR" and ("boot_flag" in entry or not 0 < start < usable):
            notes.add(f"an entry of type {entry['type']} (MBR, slot {entry['slot']}) makes no sense as a partition: "
                      f"{size} bytes at byte {start}, boot flag {entry.get('boot_flag', '0x00 or 0x80')}")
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
        if entry.get("no_signature"):
            part.notes.append("listed by an extended boot record with no 55 AA signature")
    for part in left:                           # dissect.volume counts a second extended partition from the first
        part.notes.append("no entry of the table gives this place: read from what is not an extended boot record")
    if sector == SECTOR and not getattr(disk, "logical_sector", None):
        try_at = _in_4096(disk, entries, [e["start"] for e in out["entries"] if e["in"] == "MBR" and e["extended"]],
                          usable)
        if try_at:
            notes.add("no known file system starts where this table puts a partition in 512-byte sectors; counted in "
                      "4096-byte sectors one does: try " + ", ".join(f"at:{at}" for at in try_at))
    return wanted


def _in_4096(disk, entries: list, extended: list[int], usable: int) -> list[int]:
    """Where the table's own partitions start counted in 4096-byte sectors, if known file systems are there and none
    is where they start in 512-byte ones: an image of a 4Kn disk, whose MBR says nothing of its sector size."""
    starts = [e["start"] for e, kind in entries if e["in"] == "MBR" and kind and e["start"] and e["size"]]
    here = {e["start"] for e, _ in entries}
    disk = soft(disk)
    if any(known_at(disk, start, usable) or disk.missed(start, 4608) for start in here) or \
            any(_record(disk, at, usable) for at in extended):
        return []
    found = [start * 8 for start in starts if start * 8 not in here and known_at(disk, start * 8, usable)]
    for at in extended:
        found += [at * 8 + first * 4096 for _, kind, first, count in _record(disk, at * 8, usable)
                  if kind and kind not in parttable.EXTENDED and count
                  and known_at(disk, at * 8 + first * 4096, usable)]
    return found[:MAX_NOTES]


def _record(disk, at: int, usable: int) -> list:
    """The entries of a signed extended boot record at byte `at`, or none."""
    if not 0 < at <= usable - SECTOR:
        return []
    disk.seek(at)
    raw = disk.read(SECTOR)
    return [e for e in parttable._mbr_entries(raw) if any(e)] if raw[510:512] == b"\x55\xaa" else []


def _slices(disk, partitions, parts, wanted, sector, usable) -> list:
    """`wanted` with each BSD slice's own partitions after it; those in `parts` already, where dissect.volume read the
    disklabel, are put where they are on the disk."""
    from dissect.volume.disk.schemes.bsd import BSD, FS_NAMES
    from dissect.volume.disk.partition import RangeStream

    def known(at: int) -> str | None:
        return known_at(disk, at, usable)

    def named(letter: str, kind: int, start: int) -> tuple[str, str]:
        return f"BSD {kind} ({FS_NAMES.get(kind, 'a type with no usual meaning here')})", \
            f"partition {letter} of the BSD slice at byte {start}"

    listed: dict[int, set] = {}                 # a slice's start: the numbers of its partitions listed already
    told: dict[int, tuple] = {}
    looked = Distinct(MAX_SLICES)

    def label_at(start: int, size: int) -> tuple:
        if not looked.add(start):
            return None, start, f"not looked into: one of more than {MAX_SLICES} BSD slices"
        if start not in told:
            label = disklabel.read_bsd(disk, start + sector, sector) if start <= MAX_SEEK - sector else None
            told[start] = (label, *disklabel.shift(label, start, size, known)) if label else \
                (None, start, "its second sector, where a BSD disklabel is, could not be read" if
                 soft(disk).missed(start + sector, sector) else "no BSD disklabel in its second sector")
        return told[start]

    for given, part in zip(partitions, parts):
        if part.inner:
            fh = given.disk.fh
            start, size = (fh.offset, fh.size) if isinstance(fh, RangeStream) else (0, usable)
            label, way, _ = label_at(start, size)
            raw = given.raw
            written = raw.p_offset * sector if hasattr(raw, "p_offset") else raw.p_boffset
            part.offset = way + written if label else start + given.offset
            letter = chr(96 + given.number) if given.number <= 26 else str(given.number)
            part.type, note = named(letter, given.type, start)
            part.notes.append(note)
            listed.setdefault(start, set()).add(given.number - 1)
    out = []
    for part, new in [(p, False) for p in parts if p.type in BSD.TYPES] + [(p, True) for p in wanted]:
        if new:
            out.append(part)
        if part.type not in BSD.TYPES or not part.size:
            continue
        label, way, how = label_at(part.offset, part.size)
        if label is None:
            part.notes.append(how)
            continue
        held, lost = [], []
        for p in label.parts:
            if p.number == disklabel.RAW or not p.size or p.number in listed.get(part.offset, ()):
                if p.number in listed.get(part.offset, ()):
                    held.append(p.letter)
                continue
            if not p.kind and p.number == disklabel.WHOLE and p.size >= part.size:
                continue                        # NetBSD's d: the whole disk, which is no partition
            if p.start + way < 0:
                lost.append(f"partition {p.letter} starts {-(p.start + way)} bytes before the disk does")
                continue
            kind, note = named(p.letter, p.kind, part.offset)
            out.append(_part(p.start + way, p.size, kind, None, note + ("" if p.kind else ", whose type marks it "
                                                                         "unused"), aside=not p.kind))
            held.append(p.letter)
        part.notes.append("; ".join([f"holds a BSD disklabel: partitions {', '.join(held)}, " + how if held else
                                     "holds a BSD disklabel that lists no partitions", *label.problems, *lost]))
        part.aside = bool(held)                 # what lies between its partitions is in none
    return out


def _odd(numbered: list, usable: int) -> None:
    """Note on each partition what its place says: past the disk's end, over another, or unused by its type."""
    for _, part in numbered:
        end = part.offset + part.size
        if part.offset >= usable:
            part.notes.append("starts past the end of the disk")
        elif end > usable:
            part.notes.append(f"runs past the end of the disk, which holds {usable - part.offset} of its {part.size} "
                              "bytes")
        if part.type == UUID(int=0):
            part.notes.append("its type is all zeros, which marks an entry unused")
            part.aside = True
    reach = None                                # the partition that goes furthest of those before
    for number, part in sorted(((n, p) for n, p in numbered if p.size > 0 and not p.aside),
                               key=lambda x: (x[1].offset, x[0])):
        if reach is not None and part.offset < reach[1].offset + reach[1].size:
            (low, one), (high, two) = sorted((reach, (number, part)), key=lambda x: x[0])
            hybrid = (one.offset, one.size) == (two.offset, two.size) and isinstance(one.type, UUID) != isinstance(
                two.type, UUID)                 # a hybrid MBR names the GPT's own partitions again
            if not hybrid:
                two.notes.append(f"overlaps volume {low}")
        if reach is None or part.offset + part.size > reach[1].offset + reach[1].size:
            reach = number, part


# (offset, bytes) of what marks a known file system or container
MARKS = ((0, b"XFSB"), (0, b"LUKS\xba\xbe"), (0, b"hsqs"), (3, b"NTFS    "), (3, b"EXFAT   "), (3, b"-FVE-FS-"),
         (3, b"ReFS\0"), (32, b"NXSB"), (0x36, b"FAT1"), (0x52, b"FAT32"), (512, b"LABELONE"), (1024, b"H+\0"),
         (1024, b"HX\0"), (1024, b"BD"), (1024, b"\x10\x20\xf5\xf2"), (1024, b"\xe2\xe1\xf5\xe0"), (1080, b"\x53\xef"),
         (4086, b"SWAPSPACE2"), (4096, b"\xfc\x4e\x2b\xa9"), (8192 + 1372, b"\x54\x19\x01\x00"),
         (16384, b"\x01\x01\0\0"), (65536 + 64, b"_BHRfS_M"), (65536 + 1372, b"\x19\x01\x54\x19"))
# Those that are not a name in a boot sector, which says nothing of what follows it
NOT_NAMES = tuple(m for m in MARKS if m[0] not in (3, 0x36, 0x52))
MARKS_END = 65536 + 1376


def known_at(disk, offset: int, usable: int, marks: tuple = MARKS) -> str | None:
    """Whether a file system or container cdexp knows by its mark starts at byte `offset`: its mark, or None."""
    for at, length in ((0, 4608), (8192 + 1372, 4), (16384, 4), (65536 + 64, 1312)):
        if not 0 <= offset + at < usable:
            break
        disk.seek(offset + at)
        data = disk.read(length)
        for place, mark in marks:
            if at <= place and data[place - at:place - at + len(mark)] == mark:
                return mark.decode("latin-1")
    return None


def holds_a_volume(disk, usable: int) -> bool:
    """Whether a file system starts the disk itself: by its mark, and where that is a boot sector's name, which anyone
    can write, by what the sector describes too."""
    disk.seek(0)
    head = disk.read(SECTOR)
    if bothways.boot_sector_name(head):
        return _starts_the_disk(disk, head, usable) is not False
    return known_at(disk, 0, usable) is not None


def _starts_the_disk(disk, head: bytes, usable: int) -> bool | None:
    """Whether a file system starts the disk whose sector 0 carries the name of one: the one it describes, or one with
    its mark elsewhere (SYSLINUX's boot code in front of an ext4). None where a place that would tell cannot be read."""
    there = bothways.described_is_there(disk, head, usable)
    if there or known_at(disk, 0, usable, NOT_NAMES) is not None:
        return True
    return None if there is None or getattr(disk, "missed", lambda *_: False)(0, MARKS_END) else False
