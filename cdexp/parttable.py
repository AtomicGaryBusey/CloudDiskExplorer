"""A disk's partition table as it is written: every MBR entry (each extended partition's container and every EBR down
its chain included) or every GPT entry, before cdexp decides which are volumes. The volume list shows what was found;
this shows what the table says, so a container, an empty slot with a type, or an entry past the disk's end is seen
(the MCP server's round r1203, ask 13). What the volume list would leave out, partsaid.py adds to it from here.

Every count and offset comes from the disk: the EBR chain is followed with a record of where it has been and at most
MAX_EBRS links; GPT entries are read up to MAX_GPT_ENTRIES. A GPT's checksums are checked (gptcheck.py): a primary that
fails them is listed as it is written, with the backup's entries after it ("in": "GPT backup").
"""

from __future__ import annotations

import struct
import uuid

from . import gptcheck

SECTOR = 512
MAX_EBRS = 256
MAX_NOTES = 16
MAX_GPT_ENTRIES = 1024
EXTENDED = (0x05, 0x0F, 0x85)


def _mbr_entries(raw: bytes) -> list[tuple[int, int, int, int]]:
    """(boot flag, type, first sector, sectors) of the four entries."""
    return [struct.unpack_from("<B3xB3xII", raw, 446 + 16 * i) for i in range(4)]


def read(disk) -> dict:
    """{"scheme": "mbr", "gpt" or None, "entries": [...], "notes": [...]}: each entry as the table writes it."""
    out: dict = {"scheme": None, "entries": [], "notes": []}
    from .unread import soft

    disk = soft(disk)
    try:
        size = disk.size
        disk.seek(0)
        mbr = disk.read(4096 * 2)          # a 4Kn disk's GPT header is at 4096 (the engineering review's D-501)
    except Exception as exc:                      # the table itself not read: said, never raised
        out["notes"].append(f"not read: {type(exc).__name__}")
        return out
    copies = gptcheck.check(disk)
    if len(mbr) < SECTOR or mbr[510:512] != b"\x55\xaa":
        table = copies.backup or copies.primary
        if table is not None:
            out["notes"].append(("sector 0 could not be read" if disk.missed(0, SECTOR) else
                                 "sector 0 holds no partition table") + f"; a GPT header is at byte {table.offset}")
            if table is copies.primary:
                disk.seek(table.offset)
                return _gpt(disk, disk.read(92), size, out, table.sector, copies)
            _backup(copies, size, out)
        elif disk.missed(0, SECTOR):
            out["notes"].append("sector 0 could not be read: whether it holds a partition table is not known")
        return out
    whole = _volume_boot_sector(mbr)
    if any(t == 0xEE for _, t, _, _ in _mbr_entries(mbr)):
        # the GPT header is at LBA 1: byte 512, or 4096 on a 4Kn disk, whose block numbers then count 4096-byte
        # sectors (the engineering review's D-501: a 4Kn GPT disk was not shown as GPT here)
        for sector in (SECTOR, 4096):
            if mbr[sector:sector + 8] == b"EFI PART":
                if sector != SECTOR:
                    out["notes"].append("GPT header at 4096: a disk of 4096-byte sectors (4Kn), its blocks counted so")
                return _gpt(disk, mbr[sector:sector + 92], size, out, sector, copies)
    if copies.sector0 == "protective" and copies.backup is not None:
        for slot, (boot, kind, first, count) in enumerate(_mbr_entries(mbr)):
            if kind or first or count:
                out["entries"].append(_entry("MBR", slot, boot, kind, first * SECTOR, count * SECTOR, size))
        _backup(copies, size, out)
        return out
    walk(disk, mbr, size, out)
    if whole:
        # Sector 0 also reads as a file system's boot sector, whose boot code ends in 55 AA too (exFAT fills it with
        # F4: the MCP server's round r1204, a whole-disk exFAT USB drive read as four partitions of type 0xF4, all
        # past the disk's end). The entries are listed whatever its name says, a name anyone can write (the commit
        # security review of adf8bf41); they are flagged as boot code only where their own places agree: every one
        # starting at 0 or running past the disk's end
        mbr_entries = [e for e in out["entries"] if e["in"] == "MBR"]
        if mbr_entries and all(e["start"] == 0 or e.get("past_end") for e in mbr_entries):
            for e in mbr_entries:
                e["likely_boot_code"] = True
            out["notes"].append(f"sector 0 is {whole} boot sector (a file system on the whole disk), and every MBR "
                                f"entry starts at 0 or runs past the disk's end: they are likely its boot code, not "
                                f"partitions (listed, flagged likely_boot_code)")
        else:
            out["notes"].append(f"sector 0 reads as {whole} boot sector too, yet its MBR entries lie within the "
                                f"disk: both readings are possible, and the entries are listed as an MBR's")
    return out


def walk(disk, mbr: bytes, size: int, out: dict, sector: int = SECTOR) -> None:
    """Add an MBR's own entries, then what each of its extended partitions' chains lists (a table should have one,
    and Linux follows every one)."""
    out["scheme"] = "mbr"
    bases = []
    for slot, (boot, kind, first, count) in enumerate(_mbr_entries(mbr)):
        if not kind and not first and not count:
            continue
        out["entries"].append(_entry("MBR", slot, boot, kind, first * sector, count * sector, size))
        if kind in EXTENDED and (first or count):
            bases.append(first)
    seen = {0}
    for n, base in enumerate(bases):
        before = len(out["entries"])
        _ebrs(disk, base, size, out, sector, seen)
        for entry in out["entries"][before:] if n else ():
            entry["second_extended"] = True


def _volume_boot_sector(sector: bytes) -> str | None:
    """Which file system's boot sector this is, where sector 0 is one (a jump instruction, then its OEM name or, for
    FAT, its file system type), else None. An MBR's first bytes are boot code, never these names at these places."""
    if sector[:1] not in (b"\xeb", b"\xe9"):
        return None
    if sector[3:11] == b"EXFAT   ":
        return "an exFAT"
    if sector[3:11] == b"NTFS    ":
        return "an NTFS"
    if sector[0x52:0x5A] == b"FAT32   " or sector[0x36:0x3B] in (b"FAT12", b"FAT16"):
        return "a FAT"
    return None


def _entry(where: str, slot: int, boot: int, kind: int, start: int, length: int, size: int) -> dict:
    entry = {"in": where, "slot": slot, "type": f"0x{kind:02x}", "boot": boot == 0x80, "start": start, "size": length,
             "extended": kind in EXTENDED}
    if boot not in (0, 0x80):
        entry["boot_flag"] = f"0x{boot:02x}"      # neither inactive nor active: written by something else
    if start + length > size:
        entry["past_end"] = True                  # the table says more than the disk holds
    return entry


def _sensible(entries: list[tuple[int, int, int, int]]) -> bool:
    """Whether a record with no 55 AA still reads as one: something in it, and every entry used with a boot flag a
    table can have, a type and a length."""
    used = [e for e in entries if any(e)]
    return bool(used) and all(boot in (0, 0x80) and kind and count for boot, kind, _, count in used)


def _ebrs(disk, base: int, size: int, out: dict, sector: int = SECTOR, seen: set[int] | None = None) -> None:
    """Each EBR down one extended partition's chain, its four entries as written: a logical partition's place is
    relative to that EBR, a link to the next EBR to the extended partition's start (`base`). `seen`: the EBRs read
    already, sector 0 among them, which a second extended partition's chain must not read again."""
    seen = {0} if seen is None else seen
    todo = [(base, "")]
    while todo:
        here, linked = todo.pop(0)
        if here in seen:
            _note(out, f"the extended partition's chain comes back to sector {here}: followed once")
            continue
        if len(seen) > MAX_EBRS:
            _note(out, f"more than {MAX_EBRS} EBRs: the rest are not listed")
            return
        seen.add(here)
        if here * sector + SECTOR > size:
            _note(out, (f"{linked} names" if linked else "the extended partition starts at") + f" sector {here}"
                  ", past the disk's end: what its chain lists from there cannot be read")
            continue
        try:
            disk.seek(here * sector)
            raw = disk.read(SECTOR)
        except Exception as exc:
            _note(out, f"EBR at sector {here} not read: {type(exc).__name__}")
            continue
        if len(raw) < SECTOR:
            _note(out, f"EBR at sector {here} not read whole: what its chain lists from there is not known")
            continue
        entries, signed = _mbr_entries(raw), raw[510:512] == b"\x55\xaa"
        if not signed:
            sensible = _sensible(entries)
            _note(out, f"no EBR signature at sector {here}: " + ("its entries are listed all the same" if sensible else
                                                                "nothing there reads as partition entries"))
            if not sensible:
                continue
        for slot, (boot, kind, first, count) in enumerate(entries):
            if not (kind or first or count):
                continue
            link = kind in EXTENDED
            if link and not first and not count:        # how HTC phones end the chain (partfix.py)
                continue
            entry = _entry(f"EBR at sector {here}", slot, boot, kind, ((base if link else here) + first) * sector,
                           count * sector, size)
            if not signed:
                entry["no_signature"] = True
            out["entries"].append(entry)
            if link:
                todo.append((base + first, f"a link in the EBR at sector {here}"))


def _note(out: dict, text: str) -> None:
    """Say `text` once; a crafted chain can give many, so those past MAX_NOTES are left at a word."""
    room = MAX_NOTES - len(out["notes"])
    if text not in out["notes"] and room >= 0:
        out["notes"].append(text if room else "and more of the same kind")


def _backup(copies, size: int, out: dict) -> None:
    """The backup GPT's entries, where the primary is damaged or gone."""
    out["scheme"] = "gpt"
    out["notes"].append(f"the primary GPT is damaged ({copies.reason}): the entries of the backup GPT at byte "
                        f"{copies.backup.offset}, which passes its checks, are listed as \"GPT backup\"")
    _gpt_entries(copies.backup.entries, copies.backup.entry_size, copies.backup.sector, size, out, "GPT backup")


def _gpt(disk, header: bytes, size: int, out: dict, sector: int, copies) -> dict:
    out["scheme"] = "gpt"
    if copies.backup is not None:
        _backup(copies, size, out)
    elif copies.primary is not None and copies.primary.problems:
        out["notes"].append(f"the primary GPT is damaged ({copies.reason}), and no backup GPT passes its checks: its "
                            "entries as they are written")
    lba, count, entry_size = struct.unpack_from("<QII", header, 72)
    if not 128 <= entry_size <= 4096 or count == 0:
        out["notes"].append(f"GPT entries of {entry_size} bytes, {count} of them: not read")
        return out
    if count > MAX_GPT_ENTRIES:
        out["notes"].append(f"{count} GPT entries: the first {MAX_GPT_ENTRIES} read")
        count = MAX_GPT_ENTRIES
    try:
        disk.seek(lba * sector)
        table = disk.read(count * entry_size)
    except Exception as exc:
        out["notes"].append(f"GPT entries not read: {type(exc).__name__}")
        return out
    _gpt_entries(table, entry_size, sector, size, out, "GPT")
    return out


def _gpt_entries(table: bytes, entry_size: int, sector: int, size: int, out: dict, where: str) -> None:
    for i in range(len(table) // entry_size):
        raw = table[i * entry_size:(i + 1) * entry_size]
        if not any(raw[:16]):
            continue
        first, last, attributes = struct.unpack_from("<QQQ", raw, 32)
        name = raw[56:128].decode("utf-16-le", errors="replace").split("\0", 1)[0]
        entry = {"in": where, "slot": i, "type": str(uuid.UUID(bytes_le=raw[:16])),
                 "guid": str(uuid.UUID(bytes_le=raw[16:32])), "name": "".join(c if c.isprintable() else "?" for c in name),
                 "start": first * sector, "size": max(0, last - first + 1) * sector, "attributes": f"0x{attributes:016x}"}
        if (last + 1) * sector > size:
            entry["past_end"] = True
        out["entries"].append(entry)
