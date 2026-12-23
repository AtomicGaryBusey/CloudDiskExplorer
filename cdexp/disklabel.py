"""BSD and Sun disk labels, read for what they say.

A BSD slice (an MBR or GPT partition of a BSD type) holds a table of its own, the disklabel, in its second sector:
partitions a, b, d, ... whose first sectors are counted from the disk's start (NetBSD, OpenBSD, older FreeBSD) or from
the slice's (newer FreeBSD, and parted). Nothing in the label says which, so it is told by evidence: partition c is
the slice itself (FreeBSD, NetBSD) or the whole disk (OpenBSD), and d is the whole disk on NetBSD, so where they start
against where the slice does; then a known file system at the places each reading gives. dissect.volume subtracts c's
start and gives the places from the slice's start, which were taken for the disk's.

A label with no table around it, in sector 0 (a Sun disk's; a BSD one at byte 64, as on Alpha and as parted writes
it), is not read as partitions: what it lists is named, with the byte each starts at.

Every number is the disk's to write: at most MAX_PARTS partitions are read, and none is trusted to lie on the disk.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

SECTOR = 512
MAGIC, MAGIC64 = 0x82564557, 0xC4464C59
HEADER, HEADER64 = 148, 200
ENTRY, ENTRY64 = 16, 64
MAX_PARTS = 64                  # FreeBSD writes at most 20, DragonFly 16 (32 kept), OpenBSD and NetBSD 16
RAW, WHOLE = 2, 3               # c and d
MAX_PROBED = 8                  # partitions whose places are looked at for a file system
MAX_NAMED = 8


@dataclass
class Part:
    number: int                 # 0 is a
    start: int                  # bytes, as the label counts them
    size: int
    kind: int

    @property
    def letter(self) -> str:
        return chr(97 + self.number) if self.number < 26 else str(self.number + 1)


@dataclass
class Label:
    wide: bool                  # DragonFly's 64-bit label, whose places are always the slice's
    count: int
    parts: list[Part]
    problems: list[str] = field(default_factory=list)


def read_bsd(disk, at: int, sector: int = SECTOR) -> Label | None:
    """The BSD disklabel at byte `at`, or None."""
    disk.seek(at)
    raw = disk.read(HEADER64 + MAX_PARTS * ENTRY64)
    if len(raw) < HEADER64:
        return None
    magic, = struct.unpack_from("<I", raw)
    if magic == MAGIC and struct.unpack_from("<I", raw, 132)[0] == MAGIC:
        count, = struct.unpack_from("<H", raw, 138)
        label = Label(False, count, [])
        end = HEADER + count * ENTRY
        if count <= MAX_PARTS and end <= len(raw):
            total = 0
            for word, in struct.iter_unpack("<H", raw[:end]):
                total ^= word
            if total:
                label.problems.append("its checksum does not match")
        for n in range(min(count, MAX_PARTS, (len(raw) - HEADER) // ENTRY)):
            size, start, _, kind = struct.unpack_from("<IIIB", raw, HEADER + n * ENTRY)
            label.parts.append(Part(n, start * sector, size * sector, kind))
    elif magic == MAGIC64:
        count, = struct.unpack_from("<I", raw, 12)
        label = Label(True, count, [])
        for n in range(min(count, MAX_PARTS, (len(raw) - HEADER64) // ENTRY64)):
            start, size, kind = struct.unpack_from("<QQB", raw, HEADER64 + n * ENTRY64)
            label.parts.append(Part(n, start, size, kind))
    else:
        return None
    if count > MAX_PARTS:
        label.problems.append(f"it says it has {count} partitions: the first {MAX_PARTS} are read")
    return label


def shift(label: Label, start: int, size: int, known) -> tuple[int, str]:
    """(what to add to a partition's start as the label writes it to get its byte on the disk, why) for the label of
    the slice of `size` bytes at `start`. `known(offset)`: the known file system there, or None."""
    if label.wide:
        return start, "counted from the slice's start, as this kind of label always is"
    raw = label.parts[RAW] if len(label.parts) > RAW else None
    whole = label.parts[WHOLE] if len(label.parts) > WHOLE else None
    own = start - (raw.start if raw else 0)         # c marks the slice's start, whatever number it is given
    ways = {own: "the slice's start", 0: "the disk's start"}
    if own == 0:
        return 0, "counted from the disk's start: partition c starts where the slice does" if start else ""
    says = why = None
    if raw and raw.size and raw.start == 0:
        says, why = (0, "partition c is larger than the slice") if raw.size > size else \
            (own, "partition c starts at 0 and fits the slice")
    elif whole and whole.size and (whole.start == start or (whole.start == 0 and whole.size > size)):
        says, why = 0, "partition d starts where the slice does" if whole.start else \
            "partition d is larger than the slice"
    used = [p for p in label.parts if p.number != RAW and p.kind and p.size][:MAX_PROBED]
    found = {way: [p.start + way for p in used if p.start + way > 0 and known(p.start + way)] for way in ways}
    way = says if says is not None else 0 if found[0] and not found[own] else own
    other = own if way == 0 else 0
    if says is None:
        why = "only so does a known file system start where one is" if found[way] and not found[other] else \
            "nothing in the label or at these places confirms it"
    text = f"counted from {ways[way]}: {why}"
    if found[other]:
        text += (("; both ways of counting fit" if found[way] else "; a known file system is where the other way puts "
                  "one") + f": counted from {ways[other]}, "
                 + ", ".join(f"at:{at}" for at in found[other]))
    elif says is None and not found[way] and used:
        text += f" (from {ways[other]}: " + ", ".join(f"at:{p.start + other}" for p in used
                                                     if p.start + other >= 0) + ")"
    return way, text


def in_sector_0(disk, usable: int) -> str | None:
    """What a disk label in sector 0 that cdexp does not read as partitions lists, in words, or None."""
    disk.seek(0)
    raw = disk.read(SECTOR)
    if len(raw) < SECTOR:
        return None
    problems = []
    if raw[508:510] == b"\xda\xbe":
        what, total = "Sun disk label", 0
        for word, in struct.iter_unpack(">H", raw):
            total ^= word
        if total:
            problems.append("its checksum does not match")
        heads, sectors = struct.unpack_from(">HH", raw, 436)
        found = [(chr(97 + n), first * heads * sectors * SECTOR, count * SECTOR)
                 for n, (first, count) in enumerate(struct.iter_unpack(">II", raw[444:508])) if count]
    else:
        label = read_bsd(disk, 64)
        if label is None:
            return None
        what, problems = "BSD disk label at byte 64", label.problems
        found = [(p.letter, p.start, p.size) for p in label.parts if p.size]
    listed = ", ".join(f"{letter} at:{at} ({size} bytes{', past the end of the disk' if at >= usable else ''})"
                       for letter, at, size in found[:MAX_NAMED])
    more = f" and {len(found) - MAX_NAMED} more" if len(found) > MAX_NAMED else ""
    return (f"a {what}, which cdexp does not read as partitions, lists " + (listed + more if found else "none")
            + "".join(f"; {p}" for p in problems))
