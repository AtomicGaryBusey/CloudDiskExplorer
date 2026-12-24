"""LVM2 volume groups that span several physical volumes on different disks or partitions, assembled through
``dissect.volume.lvm``. cdexp auto-detects a single-PV VG on each partition (see ``_lvm_volumes`` in disk.py); a VG
whose extents span PVs can only be assembled when all its PVs are fed together, so it is opened by naming the
disks/partitions that hold them, like MD RAID and Storage Spaces:

    vg:DISK1+DISK2[#vg/lv]

One logical volume is returned, its data read through dissect's LVM stream. ``#vg/lv`` (or ``#lv`` when the VG is
unambiguous) picks it; with a single obvious user volume and no selector, that one is chosen.
"""

from __future__ import annotations

import io
from typing import TYPE_CHECKING

from .unread import answered

if TYPE_CHECKING:
    from typing import BinaryIO


class LvmError(Exception):
    pass


def _device(fh: BinaryIO):
    """An LVM2Device for a PV, or raise if the volume is not an LVM physical volume."""
    from dissect.volume.lvm import LVM2Device

    fh.seek(0)
    return LVM2Device(fh)


def _vg_name(device) -> str | None:
    return next((k for k, v in device.metadata.items() if isinstance(v, dict)), None)


@answered()
def is_pv(fh: BinaryIO) -> bool:
    """True if the volume carries an LVM2 physical-volume label and metadata."""
    try:
        _device(fh)
        return True
    except Exception:
        return False


class LvmDisk(io.RawIOBase):
    """One assembled LVM logical volume as a read-only disk; keeps the LVM2 object (and member disks) alive."""

    def __init__(self, lvm, stream, name: str):
        self._lvm = lvm
        self._stream = stream
        self._kept: list = []
        self.size = getattr(stream, "size", 0) or 0
        self.name = name
        self.cache_path = None


    def close(self):
        """The member disks it keeps open, closed with it, as ldm.LdmDisk does: they stayed open until collected,
        holding their files (locked, on Windows) (the engineering review's D-522)."""
        for disk in self._kept:
            try:
                disk.close()
            except Exception:
                pass
        self._kept = []
        super().close()
    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        return self._stream.seek(offset, whence)

    def tell(self) -> int:
        return self._stream.tell()

    def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)

    def readinto(self, buffer) -> int:
        data = self._stream.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)

    def describe(self) -> str:
        return f"LVM logical volume {self.name!r} (assembled across its physical volumes)"


@answered()
def open_vg(spec: str, resolve, open_disk, cache_dir=None) -> LvmDisk:
    """Open ``vg:NAME1+NAME2[+...][#vg/lv]``: the disks/partitions holding a volume group's PVs, by saved name, URL
    or path. ``#vg/lv`` names the logical volume (``#lv`` when only one VG is present)."""
    kept: list = []         # closed again if it does not open: on Windows an open file stays locked
    try:
        return _open_vg(spec, resolve, open_disk, cache_dir, kept)
    except BaseException:
        for disk in kept:
            disk.close()
        raise


def _open_vg(spec: str, resolve, open_disk, cache_dir, kept: list) -> LvmDisk:
    from dissect.volume.lvm import LVM2

    from .disk import volumes

    body, _, selector = spec[len("vg:"):].partition("#")
    want_vg, slash, want_lv = selector.partition("/")
    if not slash:   # "#lv" with no VG part
        want_vg, want_lv = "", selector

    groups: dict[str | None, list] = {}
    first_disk = None
    for name in [n for n in body.split("+") if n]:
        disk = open_disk(resolve(name), cache_dir=cache_dir)
        first_disk = first_disk or disk
        kept.append(disk)
        for vol in volumes(disk, detect=False):
            try:
                device = _device(vol.fh)
            except Exception:
                continue
            groups.setdefault(_vg_name(device), []).append(device)
    if not groups:
        raise LvmError("no LVM physical volume found in the given disks")

    if want_vg:
        if want_vg not in groups:
            raise LvmError(f"no volume group {want_vg!r} in the given PVs (found: {', '.join(sorted(map(str, groups)))})")
        vg_name = want_vg
    elif len(groups) == 1:
        vg_name = next(iter(groups))
    else:
        raise LvmError(f"the PVs belong to several volume groups ({', '.join(sorted(map(str, groups)))}); choose one "
                       "with vg:...#VG/LV")

    try:
        vg = LVM2(groups[vg_name]).volume_group
    except Exception as exc:
        raise LvmError(f"{vg_name}: {exc}") from exc
    lvs = vg.logical_volumes

    if want_lv:
        lv = lvs.get(want_lv)
        if lv is None:
            raise LvmError(f"no logical volume {want_lv!r} in volume group {vg_name!r} (have: {', '.join(lvs)})")
        chosen = want_lv
    else:
        openable = []
        for lv_name, lv in lvs.items():
            if not getattr(lv, "is_visible", True):
                continue
            try:
                lv.open()
            except Exception:
                continue
            openable.append(lv_name)
        if len(openable) == 1:
            chosen = openable[0]
        else:
            listed = ", ".join(openable) or "none"
            raise LvmError(f"volume group {vg_name!r} has several logical volumes ({listed}); choose one with "
                           f"vg:...#{vg_name}/LV")

    try:
        stream = lvs[chosen].open()
    except Exception as exc:
        # A PV the LV's extents live on was not among the named disks.
        raise LvmError(f"{vg_name}/{chosen}: {exc}; name every disk holding the volume group's PVs") from exc
    disk = LvmDisk(vg, stream, f"{vg_name}/{chosen}")
    disk._kept = kept
    disk._stats_source = first_disk
    return disk
