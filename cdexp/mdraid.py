"""Linux MD software RAID (mdadm arrays), assembled from its member disks through ``dissect.volume.md``, so the
partition table and file system on the array can be read. Opened by naming the members, like Storage Spaces:
``md:DISK1+DISK2+...[#set]``. A RAID1 mirror assembles from a single member (the common case when one disk of a
mirror is imaged); RAID0/4/5/6/10 need enough members to reconstruct.

Member disks are also recognised in a volume listing and described (set name, level, member count). A RAID1
member's array is listed beside it, read from that member alone ("LABEL:md", from 2026-12-03); for the other levels
the examiner is told how to assemble the array from its members.
"""

from __future__ import annotations

import io
import struct
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import BinaryIO

_LEVEL_NAMES = {-1: "linear", 0: "RAID0", 1: "RAID1", 4: "RAID4", 5: "RAID5", 6: "RAID6", 10: "RAID10"}


class MdError(Exception):
    pass


def is_md(fh: BinaryIO) -> bool:
    """True if the volume carries an MD RAID member superblock (0.90 or 1.x)."""
    from dissect.volume.md import md as mdmod

    try:
        fh.seek(0)
        return mdmod.find_super_block(fh)[0] is not None
    except (OSError, ValueError, struct.error, EOFError):
        return False


def member_info(fh: BinaryIO) -> tuple[str, int, int] | None:
    """(set name, RAID level, member count) for an MD member, for the listing, or None if it cannot be read."""
    from dissect.volume.md.md import MDPhysicalDisk

    try:
        pd = MDPhysicalDisk(fh)
        name = pd.set_name or str(pd.set_uuid)
        return name, int(pd.sb.level), int(pd.sb.raid_disks)
    except Exception:
        return None


def describe_member(fh: BinaryIO) -> str:
    """The listing line for an MD member disk."""
    info = member_info(fh)
    if info is None:
        return "Linux MD RAID member (not read; open the array with md:DISK1+DISK2...)"
    name, level, disks = info
    kind = _LEVEL_NAMES.get(level, f"level {level}")
    if level == 1:      # its array is listed beside it as LABEL:md (disk.volumes)
        return f"Linux MD RAID member (set {name!r}, {kind}, {disks} members; the array is the :md volume below)"
    return f"Linux MD RAID member (set {name!r}, {kind}, {disks} members; open the array with md:DISK1+...+DISK{disks})"


def raid1_view(fh: BinaryIO):
    """(stream, size, set name) of the RAID1 array `fh` is a member of, read from this member alone, as
    ``md:DISK`` reads it; None for another level, or when it cannot be assembled from it. A volume listing shows it
    beside the member, so a mirror's file system is browsed without naming the array (before 2026-12-03 the listing
    only said how to open it)."""
    info = member_info(fh)
    if info is None or info[1] != 1:
        return None
    from dissect.volume.md.md import MD

    try:
        md = MD([fh])
        arrays = [vd for cfg in md.configurations for vd in cfg.virtual_disks]
        if len(arrays) != 1:
            return None
        stream = arrays[0].open()
        size = arrays[0].size
    except Exception:
        return None
    return stream, size, info[0]


class MdDisk(io.RawIOBase):
    """The assembled MD array as a read-only disk; it keeps the MD object (and its member disks) alive."""

    def __init__(self, md, stream, name: str, level: int, present: int, total: int):
        self._md = md
        self._stream = stream
        self._kept: list = []
        self.size = getattr(stream, "size", 0) or 0
        self.name = name
        self.level = level
        self.present = present
        self.total = total
        self.cache_path = None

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

    @property
    def stats(self):
        """The first member disk's counters (its requests and cache), as a Storage Spaces disk gives them."""
        return getattr(getattr(self, "_stats_source", None), "stats", None)

    @property
    def allocated(self):
        return None         # every byte of the array is read through its members

    def prefetch_ranges(self, ranges, progress=None) -> int:
        """None: the array's ranges are not mapped to its members' (the RAID geometry), so a planner's batch is read
        as the walk reads it."""
        return 0

    def describe(self) -> str:
        kind = _LEVEL_NAMES.get(self.level, f"level {self.level}")
        rebuilt = "; a missing member's data rebuilt from parity" if self.level in (4, 5, 6) and \
            self.present == self.total - 1 else ""
        return f"Linux MD RAID array {self.name!r} ({kind}, {self.present} of {self.total} members present{rebuilt})"


# dissect.volume's RAID4/5/6 and RAID10 streams read `length` (all that is still wanted) from each member where
# they mean `read_length` (what is left of this chunk), so a read crossing a chunk gave back too much, from the
# wrong places: a 3 MiB read of a RAID5 gave 77 MiB, and a 700,000-byte file read as 3,649,120 bytes. Reads of
# one aligned block inside a chunk were right, which is all the arrays of raw patterns exercised. Found 2026-12-03
# with the first fixtures holding a file system (tests/fixtures/make-mdraid.sh). The same loops, reading only to
# the chunk's end:

def _raid456_read(self, offset: int, length: int) -> bytes:
    result = []
    stripe_size = self.virtual_disk.stripe_size
    while length:
        stripe, offset_in_stripe, dd_idx, _, qd_idx, _ = self._get_stripe_read_info(offset)
        read_length = min(length, stripe_size - offset_in_stripe)
        at = stripe * stripe_size + offset_in_stripe
        if dd_idx in self.disk_map:
            dd_start, dd_dev = self.disk_map[dd_idx]
            dd_dev.fh.seek(dd_dev.offset + dd_start + at)
            piece = dd_dev.fh.read(read_length)
        else:
            piece = _rebuilt(self, dd_idx, qd_idx, at, read_length)
        result.append(piece)
        if len(piece) < read_length:
            break                       # a member shorter than the array says: no more to give
        length -= read_length
        offset += read_length
    return b"".join(result)


def _rebuilt(self, missing: int, qd_idx, at: int, length: int) -> bytes:
    """A missing member's chunk, rebuilt as mdadm would: the XOR of the same place on every other member, the P
    parity among them (Q, on RAID6, left out). One missing member only: two cannot be rebuilt this way."""
    others = [i for i in range(self.virtual_disk.num_disks) if i not in (missing, qd_idx)]
    absent = [i for i in others if i not in self.disk_map]
    if absent:
        raise MdError(f"members {missing} and {absent[0]} are both missing: their data cannot be rebuilt from parity")
    value = 0
    for i in others:
        start, dev = self.disk_map[i]
        dev.fh.seek(dev.offset + start + at)
        chunk = dev.fh.read(length)
        if len(chunk) < length:
            raise MdError(f"member {i} ends before the stripe that rebuilds member {missing}")
        value ^= int.from_bytes(chunk, "little")
    return value.to_bytes(length, "little")


def _raid10_read(self, offset: int, length: int) -> bytes:
    result = []
    stripe_size = self.virtual_disk.stripe_size
    while length:
        stripe_number, offset_in_stripe = divmod(offset, stripe_size)
        stripe, dev = divmod(stripe_number * self.near_copies, self.raid_disks)
        if self.far_offset:
            stripe *= self.far_copies
        device_start, device = self.disk_map[dev]
        read_length = min(length, stripe_size - offset_in_stripe)
        device.fh.seek(device.offset + device_start + stripe * stripe_size + offset_in_stripe)
        piece = device.fh.read(read_length)
        result.append(piece)
        if len(piece) < read_length:
            break
        length -= read_length
        offset += read_length
    return b"".join(result)


def _install_reads() -> None:
    from dissect.volume.raid import stream

    stream.RAID456Stream._read = _raid456_read
    stream.RAID10Stream._read = _raid10_read


_install_reads()


def array_size(vd) -> int:
    """The array's size in bytes. dissect.volume takes the superblock's `size` as the array's for RAID1/4/5/6/10, but
    in metadata 1.x it is the used size of each member ("used size of component devices", md_p.h): the array is that
    once for RAID1, (n - 1) times for RAID4 and 5, (n - 2) for RAID6, and n / copies for RAID10. Taken as it was, a
    RAID5 of 3 members read as half its size, the rest of its file system past the end (found 2026-12-03 with the
    first fixtures holding a file system, made by Linux)."""
    per_member, n = vd.size, vd.num_disks
    if vd.level in (4, 5):
        return per_member * (n - 1)
    if vd.level == 6:
        return per_member * (n - 2)
    if vd.level == 10:
        copies = (vd.layout & 0xFF) * ((vd.layout >> 8) & 0xFF)
        if copies <= 0 or copies > n:
            raise MdError(f"{vd.name}: a RAID10 layout of {copies} copies over {n} members")
        return per_member * n // copies
    return vd.size                                  # linear and RAID0 (dissect sums the members), RAID1


def open_array(spec: str, resolve, open_disk, cache_dir=None) -> MdDisk:
    """Open ``md:NAME1+NAME2[+...][#set]``: member disks by saved name, URL or path; ``#set`` picks one array when
    the members hold more than one."""
    kept: list = []         # closed again if it does not open: on Windows an open file stays locked
    try:
        return _open_array(spec, resolve, open_disk, cache_dir, kept)
    except BaseException:
        for disk in kept:
            disk.close()
        raise


def _open_array(spec: str, resolve, open_disk, cache_dir, kept: list) -> MdDisk:
    from .disk import volumes

    body = spec[len("md:"):]
    body, _, want = body.partition("#")
    member_fhs = []
    first_disk = None
    for name in [n for n in body.split("+") if n]:
        disk = open_disk(resolve(name), cache_dir=cache_dir)
        first_disk = first_disk or disk
        kept.append(disk)
        found = None
        for vol in volumes(disk, detect=False):
            if is_md(vol.fh):
                found = vol.fh
                break
        if found is None:
            raise MdError(f"{name} has no MD RAID member")
        member_fhs.append(found)
    if not member_fhs:
        raise MdError("no member disks given")

    from dissect.volume.md.md import MD

    try:
        md = MD(member_fhs)
    except Exception as exc:
        raise MdError(str(exc)) from exc
    arrays = [(cfg, vd) for cfg in md.configurations for vd in cfg.virtual_disks]
    if want:
        arrays = [(c, v) for c, v in arrays if v.name == want or v.name.rsplit(":", 1)[-1] == want]
        if not arrays:
            raise MdError(f"no MD array named {want!r} in the given members")
    if len(arrays) != 1:
        names = ", ".join(v.name for _, v in arrays) or "none"
        raise MdError(f"the members hold {len(arrays)} arrays ({names}); choose one with md:...#NAME")
    cfg, vd = arrays[0]
    vd.size = array_size(vd)
    try:
        stream = vd.open()
    except Exception as exc:
        raise MdError(f"{vd.name}: {exc}") from exc
    if stream is None:
        raise MdError(f"{vd.name}: {_LEVEL_NAMES.get(vd.level, f'level {vd.level}')} is not supported for reading")
    disk = MdDisk(md, stream, vd.name, vd.level, len(cfg.physical_disks), vd.num_disks)
    disk._kept = kept
    disk._stats_source = first_disk
    return disk
