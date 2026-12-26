"""LVM2 volume groups that span several physical volumes on different disks or partitions, assembled through
``cdexp.lvmread``. cdexp auto-detects a single-PV VG on each partition (see ``_lvm_volumes`` in disk.py); a VG
whose extents span PVs can only be assembled when all its PVs are fed together, so it is opened by naming the
disks/partitions that hold them, like MD RAID and Storage Spaces:

    vg:DISK1+DISK2[#vg/lv]

One logical volume is returned. ``#vg/lv`` (or ``#lv`` when the VG is unambiguous) picks it; with a single obvious
user volume and no selector, that one is chosen. Two different groups can have one name (two installations, a clone
made anew): ``#VGID/lv`` tells them apart. A physical volume inside a LUKS volume is found when the volume's key was
saved (`cdexp unlock`).
"""

from __future__ import annotations

import io
from typing import TYPE_CHECKING

from . import needs
from .lvmread import LvmError, Pv, groups_of
from .mdraid import read_or_end
from .unread import answered, lost_of

if TYPE_CHECKING:
    from typing import BinaryIO


@answered()
def is_pv(fh: BinaryIO) -> bool:
    """True if the volume carries an LVM2 physical-volume label."""
    try:
        Pv(fh)
        return True
    except LvmError:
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
        self.said: list[str] = []           # what there is to say of it, for describe()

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
        return read_or_end(self._stream, self.size, size)

    def readinto(self, buffer) -> int:
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)

    def describe(self) -> str:
        return f"LVM logical volume {self.name!r} (assembled across its physical volumes)" + \
            "".join(f"; {what}" for what in self.said)


@answered()
def open_vg(spec: str, resolve, open_disk, cache_dir=None) -> LvmDisk:
    """Open ``vg:NAME1+NAME2[+...][#vg/lv]``: the disks/partitions holding a volume group's PVs, by saved name, URL
    or path. ``#vg/lv`` names the logical volume (``#lv`` when only one VG is present)."""
    needs.check("dissect.volume", LvmError)
    kept: list = []         # closed again if it does not open: on Windows an open file stays locked
    try:
        return _open_vg(spec, resolve, open_disk, cache_dir, kept)
    except BaseException:
        for disk in kept:
            disk.close()
        raise


def _unlocked(vol, name: str):
    """The plaintext of a LUKS volume of the disk `name`, with the key saved for it (`cdexp unlock`)."""
    from .cli import load_keys
    from .disk import UnlockError, unlock

    key = load_keys(name).get(vol.label)
    if key is None:
        raise UnlockError(f"no key is saved for it (cdexp unlock {name} -v {vol.label}); a physical volume can be "
                          "inside")
    vol.encryption = "luks"
    unlock(vol, key)
    return vol.fh


def _open_vg(spec: str, resolve, open_disk, cache_dir, kept: list) -> LvmDisk:
    from .disk import UnlockError, encryption_left, volumes
    from .mdraid import array_start

    locked: list[str] = []                  # volumes no physical volume was read from, though one can be there, and why
    body, _, selector = spec[len("vg:"):].partition("#")
    want_vg, slash, want_lv = selector.partition("/")
    if not slash:   # "#lv" with no VG part
        want_vg, want_lv = "", selector

    pvs, unread = [], []
    first_disk = None
    for name in [n for n in body.split("+") if n]:
        disk = open_disk(resolve(name), cache_dir=cache_dir)
        first_disk = first_disk or disk
        kept.append(disk)
        here: dict[str, Pv] = {}            # this disk's, by its volume's label
        streams = {}
        for vol in volumes(disk, detect=False):
            if vol.beside or vol.label.startswith("lvm:") or ":lvm:" in vol.label:
                continue        # what is left over the disk's start, the same bytes again; a volume of a group is no disk
            streams[vol.label] = vol.fh
            try:
                here[vol.label] = Pv(vol.fh, len(kept))
                if lost := lost_of(vol.fh):
                    unread.append(f"disk {len(kept)}: {lost.said()} could not be read")
            except LvmError:
                if lost := lost_of(vol.fh):
                    locked.append(f"volume {vol.label} of {name}: {lost.said()} could not be read")
                if encryption_left(vol.fh) != "luks":
                    continue
                try:                        # LVM inside LUKS, as installers make it
                    here[vol.label] = Pv(_unlocked(vol, name), len(kept))
                except (LvmError, UnlockError) as exc:
                    locked.append(f"volume {vol.label} of {name} is LUKS: {exc}")
        # a member of an md RAID1 whose superblock is at its end begins as the array does: the same physical volume. An
        # array that begins further on is another place of the disk: one of the two is a copy, and which is not known (the
        # Daybreak review, 2026-12-25: the array's was taken, with no word of the other)
        for label, pv in here.items():
            array = here.get(f"{label}:md")
            if array is not None and array.id == pv.id:
                start = array_start(streams[label])
                if start == 0:
                    continue
                same = ("They are not the same bytes" if start else
                        "Where the array begins could not be read, so whether they are the same bytes is not known")
                raise LvmError(f"{name} holds two physical volumes with one id, {pv.id}: at the start of volume {label}, and "
                               f"in the RAID1 array in it ({label}:md). {same}, and which one belongs to "
                               f"the group is not known: look at each by its own volume label (`cdexp info` lists them)")
            pvs.append(pv)
    if not pvs:
        raise LvmError("; ".join(["no LVM physical volume found in the given disks", *locked]))
    groups, alone = groups_of(pvs)
    if not groups:
        raise LvmError("; ".join(f"disk {pv.given}: {pv.alone}" for pv in alone) + "".join(f"; {why}" for why in unread))
    names = ", ".join(sorted(group.name for group in groups))
    if want_vg:
        groups = [group for group in groups if want_vg in (group.name, group.id)]
        if not groups:
            raise LvmError(f"no volume group {want_vg!r} in the given PVs (found: {names})" + "".join(
                f"; disk {pv.given}: {why}" for pv in pvs for why in pv.problems))
        if len(groups) > 1:
            raise LvmError(f"the PVs hold {len(groups)} different volume groups named {want_vg!r}; choose one by its "
                           f"id: {', '.join(f'vg:...#{group.id}/LV' for group in groups)}")
    elif len(groups) > 1:
        raise LvmError(f"the PVs belong to several volume groups ({names}); choose one with vg:...#VG/LV")
    vg = groups[0]
    if vg.split:
        raise LvmError(vg.split)

    if want_lv:
        if want_lv not in vg.lvs:
            raise LvmError(f"no logical volume {want_lv!r} in volume group {vg.name!r} (have: {', '.join(vg.lvs)})")
        chosen = want_lv
    else:
        openable, others = [], []
        for lv_name in vg.lvs:
            if not vg.visible(lv_name):
                continue
            try:
                vg.open(lv_name)
            except LvmError:
                others.append(lv_name)
                continue
            openable.append(lv_name)
        if len(openable) == 1:
            chosen = openable[0]
        else:
            listed = ", ".join(openable) or "none of them opens: " + ", ".join(others)
            raise LvmError(f"volume group {vg.name!r} has several logical volumes ({listed}); choose one with "
                           f"vg:...#{vg.name}/LV")

    try:
        stream, said = vg.open(chosen)
    except LvmError as exc:
        hint = "; name every disk holding the volume group's PVs" if "Physical volume not found" in str(exc) else ""
        raise LvmError("; ".join([f"{vg.name}/{chosen}: {exc}{hint}", *locked])) from exc
    disk = LvmDisk(vg, stream, f"{vg.name}/{chosen}")
    missing = vg.cut_short()
    if not want_lv and others:
        said.append(f"chosen as the only volume of the group that opens: {', '.join(others)} did not")
    disk.said = vg.said + said + ([missing] if missing else []) + unread
    disk._kept = kept
    disk._stats_source = first_disk
    return disk
