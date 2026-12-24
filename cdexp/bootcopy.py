"""The copy of its boot sector that a FAT32, exFAT or NTFS volume keeps, for one whose own is damaged.

- FAT32 keeps it in sector 6 (BPB_BkBootSec; Microsoft's FAT specification allows no other), FAT12 and FAT16 none;
- exFAT keeps its whole boot region again from sector 12 on, with a checksum;
- NTFS keeps it in the partition's last sector (mftmirror.backup_boot).

A copy is taken only where its own numbers place it: its sector size, its volume's size, where it is. The detector
(disk.py) asks for one when nothing else is recognised, and the volume says that it was opened so."""

from __future__ import annotations

import struct

from . import mftmirror
from .unread import damage

SECTOR_SIZES = (512, 1024, 2048, 4096)
FAT32_COPY, EXFAT_COPY = 6, 12          # sectors


def _read(fh, at: int, size: int) -> bytes:
    """`size` bytes, or none where they cannot be read."""
    try:
        fh.seek(at)
        return fh.read(size)
    except OSError as exc:
        if damage(exc) is None:
            raise
        return b""


def fat32(fh, size: int) -> tuple[int, bytes] | None:
    from .diskcheck import boot_sector

    for sector in SECTOR_SIZES:
        boot = _read(fh, FAT32_COPY * sector, 512)
        info = boot_sector(boot)
        if info and info["fs"] == "FAT32" and info["bps"] == sector and info["size"] <= size \
                and struct.unpack_from("<H", boot, 50)[0] == FAT32_COPY:
            return FAT32_COPY * sector, boot
    return None


def exfat(fh, size: int) -> tuple[int, bytes] | None:
    from .diskcheck import boot_sector
    from .exfatcheck import boot_checksum

    for sector in SECTOR_SIZES:
        region = _read(fh, EXFAT_COPY * sector, 12 * sector)
        info = boot_sector(region[:512])
        if info and info["fs"] == "exFAT" and info["bps"] == sector and info["size"] <= size and \
                len(region) == 12 * sector and struct.unpack_from("<I", region, 11 * sector)[0] == boot_checksum(
                    region[:11 * sector]):
            return EXFAT_COPY * sector, region[:512]
    return None


def _opened(reader):
    """reader(stream) with the copy served in sector 0's place, only while the volume is opened."""
    def open_by(fh, found):
        view = mftmirror.Patched(fh, [(0, found[1])])
        fs = reader(view)
        view.patches = []
        return fs
    return open_by


def _fat(view):
    from dissect.fat import fat

    return fat.FATFS(view)


def _exfat(view):
    from .exfat import ExFAT

    return ExFAT(view)


def _ntfs(fh, found):
    fs, fs.cdexp_mirrored = mftmirror.open_by_copy(fh, found)
    return fs


KINDS = (("fat", "FAT32", fat32, _opened(_fat)), ("exfat", "exFAT", exfat, _opened(_exfat)),
         ("ntfs", "NTFS", mftmirror.backup_boot, _ntfs))
