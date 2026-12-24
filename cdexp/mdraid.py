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

from .blob import RemoteError
from .unread import answered

if TYPE_CHECKING:
    from typing import BinaryIO

_LEVEL_NAMES = {-1: "linear", 0: "RAID0", 1: "RAID1", 4: "RAID4", 5: "RAID5", 6: "RAID6", 10: "RAID10"}


class MdError(Exception):
    pass


def _patch(mdmod) -> None:
    """A member's superblock is in one of four places: one that cannot be read says nothing of the others."""
    from .unread import soft

    original = mdmod.find_super_block
    if not getattr(original, "cdexp", False):
        def find_super_block(fh):
            return original(soft(fh))
        find_super_block.cdexp = True
        mdmod.find_super_block = find_super_block


def is_md(fh: BinaryIO) -> bool:
    """True if the volume carries an MD RAID member superblock (0.90 or 1.x)."""
    from dissect.volume.md import md as mdmod

    _patch(mdmod)
    try:
        fh.seek(0)
        return mdmod.find_super_block(fh)[0] is not None
    except RemoteError:
        raise                               # a failed request says nothing of what is there
    except (OSError, ValueError, struct.error, EOFError):
        return False


DDF_MAGIC = b"\xde\x11\xde\x11"


def is_ddf(fh: BinaryIO) -> bool:
    """True if the volume's last sector holds a SNIA DDF anchor header (the on-disk RAID format of hardware
    controllers, and of mdadm --metadata=ddf)."""
    from .unread import soft

    fh = soft(fh)
    try:
        size = fh.seek(0, io.SEEK_END)
        if size < 512:
            return False
        fh.seek(size - 512)
        return fh.read(4) == DDF_MAGIC
    except (OSError, ValueError):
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
        from .blob import not_mapped

        return not_mapped()

    def describe(self) -> str:
        kind = _LEVEL_NAMES.get(self.level, f"level {self.level}")
        short = self.total - self.present
        rebuilt = "" if not short or self.level not in (4, 5, 6) else \
            "; a missing member's data rebuilt from parity" if short == 1 else \
            "; the missing members' data rebuilt from P and Q parity" if self.level == 6 and short == 2 else ""
        return f"{getattr(self, 'format', 'Linux MD RAID')} array {self.name!r} ({kind}, {self.present} of " \
               f"{self.total} members present{rebuilt})"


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


# GF(2^8) as Linux's RAID6 uses it (lib/raid6: generator 2, polynomial 0x11d): exp and log tables, and for a
# constant c the 256-byte table that multiplies every byte of a block by c in one bytes.translate.
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    return 0 if a == 0 or b == 0 else _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _gf_inv(a: int) -> int:
    return _GF_EXP[255 - _GF_LOG[a]]


def _gf_table(c: int) -> bytes:
    return bytes(_gf_mul(c, x) for x in range(256))


def _xor(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "little") ^ int.from_bytes(b, "little")).to_bytes(len(a), "little")


def _member_chunk(self, i: int, at: int, length: int, missing: int) -> bytes:
    start, dev = self.disk_map[i]
    dev.fh.seek(dev.offset + start + at)
    chunk = dev.fh.read(length)
    if len(chunk) < length:
        raise MdError(f"member {i} ends before the stripe that rebuilds member {missing}")
    return chunk


def _rebuilt(self, missing: int, qd_idx, at: int, length: int) -> bytes:
    """A missing member's chunk, rebuilt as Linux's md would. One member missing (RAID4/5, or RAID6 with P): the XOR
    of the same place on every other member, P among them. On RAID6, two missing are rebuilt from P and Q as
    lib/raid6/recov.c does: a data member and P from Q, two data members from both."""
    n = self.virtual_disk.num_disks
    others = [i for i in range(n) if i not in (missing, qd_idx)]
    absent = [i for i in others if i not in self.disk_map]
    if not absent:
        value = b"\0" * length
        for i in others:
            value = _xor(value, _member_chunk(self, i, at, length, missing))
        return value
    if self.level != 6 or len(absent) > 1 or qd_idx is None or qd_idx not in self.disk_map:
        raise MdError(f"members {missing} and {absent[0]} are both missing: their data cannot be rebuilt from parity")
    return _rebuilt_from_q(self, missing, absent[0], at, length)


def _rebuilt_from_q(self, missing: int, other: int, at: int, length: int) -> bytes:
    """RAID6, two members missing, Q present: `missing` is a data member; `other` is P or a data member. The stripe's
    data members in Q's order (data index k gets the coefficient 2^k) come from the layout itself."""
    n = self.virtual_disk.num_disks
    stripe_size = self.virtual_disk.stripe_size
    row = at // stripe_size
    order: dict[int, int] = {}          # member -> data index in this stripe
    pd = qd = None
    for k in range(n - 2):
        _, _, dd, pd, qd, _ = self._get_stripe_read_info((row * (n - 2) + k) * stripe_size)
        order[dd] = k
    q = _member_chunk(self, qd, at, length, missing)
    rest_p = b"\0" * length            # P of the data members present
    rest_q = b"\0" * length            # Q of the data members present
    for member, k in order.items():
        if member in (missing, other):
            continue
        chunk = _member_chunk(self, member, at, length, missing)
        rest_p = _xor(rest_p, chunk)
        rest_q = _xor(rest_q, chunk.translate(_gf_table(_GF_EXP[k])))
    x = order[missing]
    if other == pd:                     # a data member and P: D_x = (Q + Q_rest) * 2^-x
        return _xor(q, rest_q).translate(_gf_table(_gf_inv(_GF_EXP[x])))
    y = order[other]                    # two data members: recov.c's raid6_2data_recov
    p = _member_chunk(self, pd, at, length, missing)
    pxy, qxy = _xor(p, rest_p), _xor(q, rest_q)
    if x > y:
        x, y = y, x
    g = _GF_EXP[y - x]
    denominator = _gf_inv(g ^ 1)
    a, b = _gf_mul(g, denominator), _gf_mul(_gf_inv(_GF_EXP[x]), denominator)
    dx = _xor(pxy.translate(_gf_table(a)), qxy.translate(_gf_table(b)))
    return dx if order[missing] == x else _xor(pxy, dx)


def _raid10_read(self, offset: int, length: int) -> bytes:
    result = []
    stripe_size = self.virtual_disk.stripe_size
    while length:
        stripe_number, offset_in_stripe = divmod(offset, stripe_size)
        stripe, dev = divmod(stripe_number * self.near_copies, self.raid_disks)
        if self.far_offset:
            stripe *= self.far_copies
        # a member not present: its near copy on the next member in the same row, when there is one; else said (a
        # degraded array raised KeyError here: the engineering review's D-522)
        copy = next((dev + c for c in range(max(1, self.near_copies))
                     if dev + c < self.raid_disks and dev + c in self.disk_map), None)
        if copy is None:
            raise MdError(f"RAID10: member {dev} is missing, with no near copy of its data present")
        device_start, device = self.disk_map[copy]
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


@answered()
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
                found = ("md", vol.fh)
                break
            if is_ddf(vol.fh):
                found = ("ddf", vol.fh)
                break
        if found is None:
            raise MdError(f"{name} has no MD RAID or DDF member")
        member_fhs.append(found)
    if not member_fhs:
        raise MdError("no member disks given")
    kinds = {kind for kind, _ in member_fhs}
    if len(kinds) > 1:
        raise MdError("the members mix MD RAID and DDF: name the members of one array")
    ddf = kinds == {"ddf"}

    try:
        if ddf:
            from dissect.volume.ddf.ddf import DDF

            md = DDF([fh for _, fh in member_fhs])
        else:
            from dissect.volume.md.md import MD

            md = MD([fh for _, fh in member_fhs])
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
    if not ddf:                 # DDF's size is its virtual disk record's own
        vd.size = array_size(vd)
    try:
        stream = vd.open()
    except Exception as exc:
        raise MdError(f"{vd.name}: {exc}") from exc
    if stream is None:
        raise MdError(f"{vd.name}: {_LEVEL_NAMES.get(vd.level, f'level {vd.level}')} is not supported for reading")
    disk = MdDisk(md, stream, vd.name, vd.level, len(cfg.physical_disks), vd.num_disks)
    disk.format = "SNIA DDF" if ddf else "Linux MD RAID"
    disk._kept = kept
    disk._stats_source = first_disk
    return disk
