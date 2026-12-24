"""Sector 0 that reads as a file system's boot sector and as a partition table.

Both end in 55 AA, and a boot sector's code lies where a table's entries would, so a sector that carries a file system's
name is taken for its boot sector (dissect.volume, disk.volumes) and its entries are not looked at. Eight bytes anyone
can write then took every partition out of the volume list. Volume 0 stays what it is; here it is decided, by what is
on the disk, whether the entries are partitions too:

- an entry is sound when its boot flag is 00 or 80, its type and length are not 0, and it starts after sector 0 and on
  the disk; code read as entries (exFAT's F4 fill, NTFS's messages) is not. One unsound entry does not speak against
  the others, as anyone can write it;
- it is a partition when what starts there is known: a file system or container, or a signed extended boot record;
- where no such place is known, the entries are partitions only if every one of them is sound, ends on the disk and
  overlaps no other, and no file system starts the disk: the one the boot sector describes is not where it says (its
  FAT, its $MFT, ...).

Where entries are sound and none of this settles it, they are named and not listed. Those whose bytes are all text are
not named either: Windows' NTFS boot code ends with "Press Ctrl+Alt+Del to restart" there, which reads as an entry of
type 72 at 983 GB, sound on every larger disk.
"""

from __future__ import annotations

import struct

from . import parttable

SECTOR = 512


def boot_sector_name(head: bytes) -> str | None:
    """Whose boot sector sector 0 is taken for, by its name alone, or None: as dissect.volume's MBR reader asks."""
    from .disk import _VBR_MARKS

    name = head[3:11]
    if head[18:38] == b"Hit Esc for .altboot" or head[168:174] == b"\r\nQNX ":
        return "a QNX"
    if not any(mark in name for mark in _VBR_MARKS):
        return None
    return "an NTFS" if b"NTFS" in name else "an exFAT" if b"EXFAT" in name else "a BitLocker" if b"-FVE-FS-" in name \
        else "a SYSLINUX" if b"SYSLINUX" in name else "a FAT"


def described_is_there(disk, head: bytes, usable: int) -> bool | None:
    """Whether the file system sector 0 describes has its first structure where the sector puts it; None where that
    place cannot be read (`disk`: an unread.Soft)."""
    unread = []
    return _described(disk, head, usable, unread) or (None if any(unread) else False)


def _described(disk, head: bytes, usable: int, unread: list[bool]) -> bool:
    from .diskcheck import boot_sector

    def at(offset: int, length: int) -> bytes:
        if not SECTOR <= offset <= usable - length:
            return b""
        disk.seek(offset)
        data = disk.read(length)
        unread.append(len(data) < length and getattr(disk, "missed", lambda *_: False)(offset, length))
        return data

    if boot_sector_name(head) == "a QNX":       # QNX4's root directory entry, or QNX6's superblock (either order)
        return at(512, 2) == b"/\0" or at(8192, 4) in (b"\x22\x11\x19\x68", b"\x68\x19\x11\x22")
    if head[3:11] == b"-FVE-FS-" or head[424:428] == b"\x3b\xd6\x67\x49":      # BitLocker, and BitLocker To Go
        places = [n for base in (176, 440) for n in struct.unpack_from("<QQQ", head, base)]
        places.append(struct.unpack_from("<Q", head, 0x38)[0] * head[13] * struct.unpack_from("<H", head, 11)[0])
        return any(at(place, 8) == b"-FVE-FS-" for place in places)
    info = boot_sector(head)
    if info is None:
        return False
    if info["fs"] == "NTFS":
        per = head[13] if head[13] <= 128 else 1 << min(256 - head[13], 31)     # above 128, a power of two
        return any(at(cluster * per * info["bps"], 4) in (b"FILE", b"BAAD")
                   for cluster in struct.unpack_from("<QQ", head, 0x30))       # $MFT, or its mirror
    if info["fs"] == "exFAT":
        return at(struct.unpack_from("<I", head, 80)[0] * info["bps"], 4) == b"\xf8\xff\xff\xff"
    first = info["layout"]["fats"][0]           # entry 0 of either FAT: the media byte, then ones
    return any(raw[:1] == head[21:22] and raw[1] & 0x0F == 0x0F
               for raw in (at(first, 2), at(first + info["fat_size"], 2)) if len(raw) == 2)


def sound(entry: tuple[int, int, int, int], sectors: int) -> bool:
    """Whether one entry could be a partition of a disk of `sectors` sectors."""
    boot, kind, first, count = entry
    return boot in (0, 0x80) and kind != 0 and count != 0 and 0 < first < sectors


def entries_are_partitions(disk, head: bytes, usable: int, sector: int, known,
                           there: bool | None) -> bool | None:
    """Whether the entries of a sector 0 that is taken for a boot sector are partitions: True, False (code), or None
    where some fit the disk and nothing settles it. `known(offset)`: what is known to start there, or None; `there`:
    whether a file system does start the disk, None where that cannot be read."""
    used = [e for e in parttable._mbr_entries(head) if any(e)]
    good = [e for e in used if sound(e, usable // sector) and e[1] != 0xEE]
    if not good:
        return False
    if any(_starts_something(disk, kind, first * sector, known) for _, kind, first, _ in good):
        return True
    if all(_is_text(head[at:at + 16]) for at in range(446, 510, 16)
           if sound(struct.unpack("<B3xB3xII", head[at:at + 16]), usable // sector)):
        return False
    places = sorted((first, first + count) for _, _, first, count in good)
    fit = len(good) == len(used) and all(end * sector <= usable for _, end in places) \
        and all(b[0] >= a[1] for a, b in zip(places, places[1:]))
    return True if fit and there is False else None


def _is_text(raw: bytes) -> bool:
    """Whether an entry's bytes after its boot flag (0, a message's end) are printable ASCII and line ends."""
    return all(32 <= byte < 127 or byte in (10, 13) for byte in raw[1:])


def _starts_something(disk, kind: int, at: int, known) -> bool:
    from .diskcheck import boot_sector

    disk.seek(at)
    raw = disk.read(SECTOR)
    if kind in parttable.EXTENDED:
        return raw[510:512] == b"\x55\xaa" and parttable._sensible(parttable._mbr_entries(raw))
    return boot_sector(raw) is not None or known(at) is not None
