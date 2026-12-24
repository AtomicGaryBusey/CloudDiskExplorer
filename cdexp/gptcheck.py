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
HEADER = 92                     # bytes of a header; the rest of its sector is zero
USUAL_ENTRIES = 128 * 128       # bytes of the entry array every partition tool writes
MAX_ODD = 64                    # places in one array holding what no GPT keeps there, before the whole array is said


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
    lost: str | None = None             # why there is no primary, where its place could not be read

    @property
    def reason(self) -> str:
        """Why the primary is not relied on."""
        if self.primary is None:
            return self.lost or "no GPT header is at LBA 1"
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
    if len(table.entries) < count * entry_size:         # what did not come is no entry, not half of one
        table.problems.append("its entries could not be read whole")
        table.entries = table.entries[:len(table.entries) // entry_size * entry_size]
    elif zlib.crc32(table.entries) != entries_crc:
        table.problems.append("its entries fail their CRC-32")
    return table


def _sector0(disk) -> str | None:
    raw = _read(disk, 0, SECTOR)
    if len(raw) < SECTOR or raw[510:] != b"\x55\xaa":
        return None
    from .bothways import boot_sector_name, described_is_there

    kinds = {raw[450 + 16 * i] for i in range(4)} - {0}
    protects = any(raw[at] in (0, 0x80) and raw[at + 4] == PROTECTIVE and struct.unpack_from("<I", raw, at + 8)[0] <= 1
                   for at in range(446, 510, 16))
    if PROTECTIVE in kinds and not protects and boot_sector_name(raw) and described_is_there(disk, raw, disk.size):
        return "mbr"                    # a file system's boot code with that byte in it protects nothing
    return "protective" if PROTECTIVE in kinds else "mbr" if kinds else None


def check(disk, sizes=(SECTOR, 4096), usable: int | None = None, ignore_sector0: bool = False) -> Checked:
    """Both copies of the disk's GPT, its LBAs of one of `sizes` bytes (the first at which a copy is found). `usable`:
    where the disk ends, before a fixed VHD's footer. `ignore_sector0`: look for the backup whatever sector 0 says.
    The backup is read only when the primary does not pass."""
    from .unread import soft

    disk = soft(disk)
    size = disk.size if usable is None else usable
    sector0 = None if ignore_sector0 else _sector0(disk)
    primary = next((t for t in (_table(disk, s, s, size) for s in sizes) if t is not None), None)
    if primary is not None and not primary.problems:
        return Checked(sector0, primary, None)
    lost = "LBA 1 could not be read" if primary is None and any(disk.missed(s, HEADER) for s in sizes) else None
    if sector0 == "mbr" and primary is None:
        return Checked(sector0, None, None)
    for sector in sizes if primary is None else (primary.sector,):
        places = [(size // sector - 1) * sector]
        if primary is not None and primary.alternate < size // sector:      # a disk copied onto a larger one
            places.append(primary.alternate * sector)
        for place in dict.fromkeys(places):
            found = _table(disk, place, sector, size) if place > sector else None
            if found is not None and not found.problems:
                return Checked(sector0, primary, found, lost)
    return Checked(sector0, primary, None, lost)


def cut(checked: Checked) -> bool:
    """Whether the primary's entries came only in part, and no backup is there: those that came are the disk's list."""
    table = checked.primary
    return checked.backup is None and table is not None and 0 < len(table.entries) < table.count * table.entry_size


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


def said(checked: Checked) -> str:
    """Why the backup is read in the primary's place, where it is, and what only the primary lists."""
    return (f"the primary GPT is damaged ({checked.reason}): read from the backup GPT at byte {checked.backup.offset}"
            + only_in_primary(checked))


def used(entry: bytes) -> bool:
    """Whether an entry is in the volume list: those with a first LBA, as dissect.volume lists them, so a volume has
    the same number whichever copy it is read from. The bytes of any other are nowhere else, so check-disk says them."""
    return entry[32:40] != bytes(8)


def _tiles(disk, name: str, header: int | None, sector: int, entries_at: int, length: int, entry_size: int,
           whole: Table | None = None) -> list:
    """(start, end, what) of one copy, by its header's sector and its entries: what no GPT keeps there (bytes past the
    header's 92, an unused entry's, the end of an entry longer than 128 bytes) is unexplained, as data can be put
    where no partition tool looks and the checksums made again. `whole`: for a copy that fails its checks, the one
    that passes them, whose entries are the ones listed: an entry that differs from it is unexplained too."""
    against = whole.entries if whole is not None and whole.entry_size == entry_size else None
    out = []
    if header is not None:
        rest = _read(disk, header + HEADER, sector - HEADER)
        hidden = any(rest)
        out.append((header, header + (HEADER if hidden else sector), name))
        if hidden:
            out.append((header + HEADER, header + sector, "unexplained: data after the end of a GPT header"))
    data = _read(disk, entries_at, -(-length // sector) * sector)
    odd = Capped(MAX_ODD)
    for at in range(0, len(data), entry_size):
        raw = data[at:at + 128]
        listed = at < length and (used(raw) if against is None else raw == against[at:at + 128])
        start = at + 128 if listed else at
        end = min(at + entry_size, len(data))
        if any(data[start:end]):
            if odd.items and odd.items[-1][1] == start:
                odd.items[-1] = (odd.items[-1][0], end)
            else:
                odd.add((start, end))
    if odd.dropped:                     # too many to place each: the whole array is what needs looking at
        odd.items[:] = [(0, len(data))]
    if length > USUAL_ENTRIES:
        name += f" (an array of {length} bytes: the usual one is {USUAL_ENTRIES})"
    position = 0
    for start, end in odd.items:
        out += [(entries_at + position, entries_at + start, name)] if start > position else []
        out.append((entries_at + start, entries_at + end, "unexplained: data in a GPT's unused entries"
                    + (", or unlike the copy that passes its checks" if against is not None else "")))
        position = end
    if position < len(data):
        out.append((entries_at + position, entries_at + len(data), name))
    return out


def areas(disk, checked: Checked, usable: int) -> list[tuple[int, int, str]]:
    """Where the disk's GPT copies are, as (start, end, what), for check-disk. Only a copy that passes its checks says
    how long its entries are; of one that does not, no more than the usual array is named, and of one with no header,
    that only where it holds what the other copy's holds."""
    sector = (checked.primary or checked.backup).sector
    last = (usable // sector - 1) * sector
    good = checked.backup or (checked.primary if not checked.primary.problems else None)
    back = checked.backup or _table(disk, last, sector, usable)
    if back is None and good is not None and good.alternate < usable // sector:
        back = _table(disk, good.alternate * sector, sector, usable)
    out = []
    for name, table, header, usual in (("GPT header and partition entries", checked.primary, sector, 2 * sector),
                                       ("backup GPT entries and header", back, last, last - USUAL_ENTRIES)):
        if table is not None and not table.problems:
            out += _tiles(disk, name, table.offset, sector, table.first_lba * sector, len(table.entries),
                          table.entry_size)
            continue
        if table is not None and table is back:     # its place is where its header was found, not the disk's end
            header, usual = table.offset, table.offset - USUAL_ENTRIES
        why = "; ".join(table.problems) if table is not None else \
            f"no GPT header is at LBA {header // sector}"
        same = good is not None and usual > 0 and _read(disk, usual, USUAL_ENTRIES) == good.entries[:USUAL_ENTRIES]
        if usual > 0 and (table is not None or same):
            out += _tiles(disk, f"{name} (damaged: {why})", header if table is not None else None, sector, usual,
                          USUAL_ENTRIES, 128, good)
    return out


def partitions(table: Table) -> list[tuple[int, int, bytes, str]]:
    """(offset, size, type GUID's bytes, name) of each entry used, in the table's order; one that ends before it starts
    has no bytes, and is listed all the same."""
    out = []
    if not table.entries:               # an array refused above, whose entry size may be 0
        return out
    for at in range(0, len(table.entries), table.entry_size):
        raw = table.entries[at:at + 128]
        if not used(raw):
            continue
        first, last = struct.unpack_from("<QQ", raw, 32)
        name = raw[56:128].decode("utf-16-le", "ignore").split("\0")[0].strip("\uffff")
        out.append((first * table.sector, max(0, last - first + 1) * table.sector, raw[:16], name))
    return out
