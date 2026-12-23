"""A GUID partition table's own checks, and its second copy at the end of the disk.

UEFI 2.10, 5.3: a disk holds the GPT twice, the primary header at LBA 1 and a backup at the last LBA, each with a
CRC-32 of itself and one of the partition entries. dissect.volume reads the primary alone and checks neither CRC: with
the first sectors of a disk wiped it listed no partitions, and an entry with one flipped bit put its volume in the
wrong place, both without a word. Here the primary is checked, and when it fails, or is gone, a backup that passes all
of its own checks is given in its place, with the reason (compared with mmls, which reads the backup when the primary
is gone, on tables with each part damaged in turn: 2026-12-23).

A backup is trusted only whole: its signature, its CRC, the LBA it says it is at, and its entries' CRC. One left by an
earlier partitioning passes all of these too, so it is not used where sector 0 is an MBR with no protective entry;
`disk.volumes` also leaves it (and says so) where the whole disk holds a file system.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field

from .bounded import Capped
from .partfix import MAX_GPT_TABLE

SECTOR = 512
SIGNATURE = b"EFI PART"
PROTECTIVE = 0xEE


@dataclass
class Table:
    """One copy of a GPT: where its header is, what its checks found, and its entries' bytes."""
    offset: int
    sector: int
    alternate: int = 0                  # the LBA it gives for the other copy
    first_lba: int = 0                  # of the entries
    count: int = 0
    entry_size: int = 0
    problems: list[str] = field(default_factory=list)       # () when every check passes
    entries: bytes = b""


@dataclass
class Checked:
    """What the disk's two copies are: `primary` is None when no GPT header is at LBA 1; `backup` is one that passes
    every check, looked for only when the primary does not; `sector0`: "protective", "mbr" (a table with no
    protective entry) or None (no partition table there)."""
    sector0: str | None
    primary: Table | None
    backup: Table | None

    @property
    def reason(self) -> str:
        """Why the primary is not relied on."""
        if self.primary is None:
            return "no GPT header is at LBA 1"
        return "; ".join(self.primary.problems)


def _read(disk, offset: int, length: int) -> bytes:
    disk.seek(offset)
    return disk.read(length)


def _table(disk, offset: int, sector: int, size: int) -> Table | None:
    """The GPT copy whose header is at `offset`, checked; None when no header is there."""
    if offset < sector or offset + 92 > size:
        return None
    raw = _read(disk, offset, sector)
    if len(raw) < 92 or raw[:8] != SIGNATURE:
        return None
    length, crc = struct.unpack_from("<II", raw, 12)
    here, alternate = struct.unpack_from("<QQ", raw, 24)
    first, count, entry_size, entries_crc = struct.unpack_from("<QIII", raw, 72)
    table = Table(offset, sector, alternate, first, count, entry_size)
    if not 92 <= length <= len(raw):
        table.problems.append(f"its header gives itself {length} bytes")
    elif zlib.crc32(raw[:16] + bytes(4) + raw[20:length]) != crc:
        table.problems.append("its header fails its CRC-32")
    if here * sector != offset:
        table.problems.append(f"its header says it is at LBA {here}, not {offset // sector}")
    if entry_size < 128 or entry_size & (entry_size - 1) or not count or count * entry_size > MAX_GPT_TABLE \
            or first * sector + count * entry_size > size:
        table.problems.append(f"its {count} entries of {entry_size} bytes at LBA {first} are not an array this disk "
                              "can hold")
        return table
    table.entries = _read(disk, first * sector, count * entry_size)
    if zlib.crc32(table.entries) != entries_crc:
        table.problems.append("its entries fail their CRC-32")
    return table


def _sector0(disk) -> str | None:
    raw = _read(disk, 0, SECTOR)
    if len(raw) < SECTOR or raw[510:] != b"\x55\xaa":
        return None
    kinds = {raw[450 + 16 * i] for i in range(4)} - {0}
    return "protective" if PROTECTIVE in kinds else "mbr" if kinds else None


def check(disk, sizes=(SECTOR, 4096), usable: int | None = None) -> Checked:
    """Both copies of the disk's GPT, its LBAs of one of `sizes` bytes (the first at which a copy is found). `usable`:
    where the disk ends, before a fixed VHD's footer. The backup is read only when the primary does not pass."""
    size = disk.size if usable is None else usable
    sector0 = _sector0(disk)
    primary = next((t for t in (_table(disk, s, s, size) for s in sizes) if t is not None), None)
    if primary is not None and not primary.problems:
        return Checked(sector0, primary, None)
    if sector0 == "mbr" and primary is None:
        return Checked(sector0, None, None)
    for sector in sizes if primary is None else (primary.sector,):
        places = [(size // sector - 1) * sector]
        if primary is not None and primary.alternate < size // sector:      # a disk copied onto a larger one
            places.append(primary.alternate * sector)
        for place in dict.fromkeys(places):
            found = _table(disk, place, sector, size) if place > sector else None
            if found is not None and not found.problems:
                return Checked(sector0, primary, found)
    return Checked(sector0, primary, None)


def only_in_primary(checked: Checked) -> str:
    """What the damaged primary lists and the backup does not, in words ("" for nothing): an entry changed in the
    primary alone, by damage or by hand, is said, never dropped with the copy it is in."""
    kept = {(offset, size) for offset, size, _, _ in partitions(checked.backup)}
    other = Capped(8)
    for offset, size, _, _ in partitions(checked.primary) if checked.primary is not None else ():
        if (offset, size) not in kept:
            other.add(f"{offset}+{size}")
    return f"; the primary, as it is written, lists others, which are not in the backup: {other.said()}" \
        if other.items else ""


def partitions(table: Table) -> list[tuple[int, int, bytes, str]]:
    """(offset, size, type GUID's bytes, name) of each entry used, in the table's order: the entries dissect.volume
    lists (first LBA not 0), so a volume has the same number whichever copy it is read from."""
    out = []
    for at in range(0, len(table.entries), table.entry_size):
        raw = table.entries[at:at + 128]
        first, last = struct.unpack_from("<QQ", raw, 32)
        if not first or last < first:
            continue
        name = raw[56:128].decode("utf-16-le", "ignore").split("\0")[0].strip("\uffff")
        out.append((first * table.sector, (last - first + 1) * table.sector, raw[:16], name))
    return out
