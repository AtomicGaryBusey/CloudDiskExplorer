"""Disk layout: VHD footer, partitions, LVM logical volumes, and filesystem detection."""

from __future__ import annotations

import io
import json
from dataclasses import dataclass, field
from pathlib import Path

from .blob import LocalDisk, RemoteDisk

VHD_FOOTER = 512
VHD_TYPES = {2: "fixed", 3: "dynamic", 4: "differencing"}


@dataclass
class VhdFooter:
    disk_type: str
    current_size: int


@dataclass
class Volume:
    label: str               # "0", "1", ... or "lvm:VG/LV"
    offset: int | None       # absolute disk offset; None for LVM volumes
    size: int
    description: str
    fh: io.RawIOBase = field(repr=False)
    fs_type: str | None = None
    fs: object = field(default=None, repr=False)

    @property
    def is_contiguous(self) -> bool:
        return self.offset is not None


class SubFile(io.RawIOBase):
    """A window onto a parent file object, so filesystems see offsets relative to their volume."""

    def __init__(self, parent, offset: int, size: int):
        self.parent, self.offset, self.size, self._pos = parent, offset, size, 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=io.SEEK_SET):
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self._pos, io.SEEK_END: self.size}[whence]
        self._pos = base + offset
        return self._pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self._pos
        n = max(0, min(n, self.size - self._pos))
        self.parent.seek(self.offset + self._pos)
        data = self.parent.read(n)
        self._pos += len(data)
        return data

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)


def open_source(source: str, cache_dir: Path | None = None, **kwargs):
    if source.startswith(("https://", "http://")):
        return RemoteDisk(source, cache_dir=cache_dir, **kwargs)
    return LocalDisk(source)


def read_footer(disk) -> VhdFooter | None:
    if disk.size < VHD_FOOTER:
        return None
    disk.seek(disk.size - VHD_FOOTER)
    footer = disk.read(VHD_FOOTER)
    if footer[:8] != b"conectix":
        return None
    disk_type = VHD_TYPES.get(int.from_bytes(footer[60:64], "big"), "unknown")
    return VhdFooter(disk_type, int.from_bytes(footer[48:56], "big"))


def detect_filesystem(fh):
    """Return (fs_type, fs) for the first parser that accepts the volume, or (None, None)."""
    from dissect.extfs import ExtFS
    from dissect.fat import exfat, fat
    from dissect.ntfs import NTFS
    from dissect.xfs import XFS

    for name, parser in (("ntfs", NTFS), ("ext", ExtFS), ("xfs", XFS), ("fat", fat.FATFS), ("exfat", exfat.ExFAT)):
        try:
            fh.seek(0)
            return name, parser(fh)
        except Exception:
            continue
    return None, None


def _lvm_volumes(pv_fh):
    from dissect.volume.lvm import LVM2

    pv_fh.seek(0)
    lvm = LVM2([pv_fh])
    lvs = lvm.logical_volumes
    items = lvs.items() if isinstance(lvs, dict) else ((lv.name, lv) for lv in lvs)
    for name, lv in items:
        fh = lv.open() if hasattr(lv, "open") else lv
        size = getattr(lv, "size", None) or 0
        yield f"lvm:{lvm.metadata.name}/{name}", size, fh


def volumes(disk, detect: bool = True) -> list[Volume]:
    """List partitions (and LVM logical volumes inside them). A bare filesystem is volume "0"."""
    from dissect.volume.disk import Disk

    footer = read_footer(disk)
    usable = footer.current_size if footer and footer.disk_type == "fixed" else disk.size

    result = []
    try:
        disk.seek(0)
        partitions = Disk(disk).partitions
    except Exception:
        partitions = []

    if not partitions:
        result.append(Volume("0", 0, usable, "whole disk", SubFile(disk, 0, usable)))
    for i, part in enumerate(partitions):
        name = f" {part.name}" if part.name else ""
        desc = f"type={part.type}{name}"
        vol = Volume(str(i), part.offset, part.size, desc, SubFile(disk, part.offset, part.size))
        result.append(vol)
        try:
            for label, size, fh in _lvm_volumes(vol.fh):
                result.append(Volume(label, None, size, "LVM logical volume", fh))
        except Exception:
            pass

    if detect:
        for vol in result:
            vol.fs_type, vol.fs = detect_filesystem(vol.fh)
    return result


def _layout_cache(disk):
    return disk.cache_path / "volumes.json" if getattr(disk, "cache_path", None) else None


def get_volume(disk, label: str) -> Volume:
    """Open one volume, detecting only its filesystem. "auto" picks the largest with a filesystem.

    Detected filesystem types are remembered in the disk cache, so "auto" doesn't have to probe
    every partition on every command.
    """
    vols = volumes(disk, detect=False)
    cache = _layout_cache(disk)
    known = json.loads(cache.read_text()) if cache and cache.exists() else {}

    if label == "auto":
        if not all(v.label in known for v in vols):
            for vol in vols:
                if vol.label not in known:
                    known[vol.label], _ = detect_filesystem(vol.fh)
            if cache:
                cache.write_text(json.dumps(known))
        candidates = [v for v in vols if known.get(v.label)]
        if not candidates:
            raise KeyError("no volume with a recognized filesystem")
        label = max(candidates, key=lambda v: v.size).label

    for vol in vols:
        if vol.label == label:
            vol.fs_type, vol.fs = detect_filesystem(vol.fh)
            if cache and known.get(label) != vol.fs_type:
                known[label] = vol.fs_type
                cache.write_text(json.dumps(known))
            return vol
    raise KeyError(f"no volume {label!r}; available: {', '.join(v.label for v in vols)}")
