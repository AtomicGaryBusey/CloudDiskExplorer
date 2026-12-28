"""Linux MD software RAID (mdadm arrays), assembled from its member disks through ``dissect.volume.md``, so the
partition table and file system on the array can be read. Opened by naming the members, like Storage Spaces:
``md:DISK1+DISK2+...[#set]``. A RAID1 mirror assembles from a single member (the common case when one disk of a
mirror is imaged); RAID0/4/5/6/10 need enough members to reconstruct.

Member disks are also recognised in a volume listing and described (set name, level, member count). A RAID1
member's array is listed beside it, read from that member alone ("LABEL:md", from 2026-12-03), and what is inside
it: its partitions ("LABEL:md:0") and LVM volumes ("LABEL:md:lvm:VG/LV"); for the other levels
the examiner is told how to assemble the array from its members. A member can be an LVM logical volume (from
2026-12-28): its array is listed as "lvm:VG/LV:md", and ``md:DISK`` finds the members among a disk's logical volumes.
"""

from __future__ import annotations

import io
import struct
import zlib
from functools import wraps
from typing import TYPE_CHECKING

from dissect.util.stream import AlignedStream, RangeStream

from . import needs
from .blob import RemoteError
from .bounded import utc_text
from .unread import answered

if TYPE_CHECKING:
    from typing import BinaryIO

_LEVEL_NAMES = {-1: "linear", 0: "RAID0", 1: "RAID1", 4: "RAID4", 5: "RAID5", 6: "RAID6", 10: "RAID10"}


class MdError(Exception):
    pass


class CutShort(OSError):
    """A read past the end of a member's image, where its superblock says there is data."""


class MdDamage(MdError, CutShort):
    """A read of an array that cannot be answered. An OSError, as every failed read of a volume is: a file system's
    reader takes it for a damaged place, and what else the volume holds is still read."""


# What code that goes by the evidence's own numbers can raise. Never let out of a read as it is.
BROKEN = (ArithmeticError, AttributeError, EOFError, LookupError, MemoryError, RecursionError, TypeError, ValueError,
          struct.error)


def whole_read(error: type[OSError], *kinds: type[Exception]):
    """For a stream's `_read`: it gives every byte it is asked for, but past the stream's end, or raises an OSError
    (`error` in place of `kinds` and BROKEN). dissect's streams join what they are given: a piece cut short in the
    middle moves all that follows it."""
    def wrap(read):
        @wraps(read)
        def checked(self, offset: int, length: int) -> bytes:
            length = max(0, min(length, self.size - offset))
            try:
                data = read(self, offset, length)
            except OSError:
                raise
            except (*kinds, *BROKEN) as exc:
                raise error(str(exc) or type(exc).__name__) from exc
            if len(data) != length:
                raise error(f"{length} bytes at byte {offset} were asked for, and what is there gives {len(data)}")
            return data
        return checked
    return wrap


def end_of(fh) -> int:
    """Where the bytes there are end: a partition's window can go on past the end of a truncated image."""
    parent = getattr(fh, "parent", None)
    if parent is None or getattr(fh, "offset", None) is None:       # no window: a differencing disk has a parent too
        return fh.seek(0, io.SEEK_END)
    return max(0, min(fh.size, end_of(parent) - fh.offset))


class WholeReads:
    """A member's image, of which a read gives all the bytes it asks for or an error. Bytes missing from one member
    let those of the next one move up: a RAID0 with a truncated image gave its later data at wrong places."""

    def __init__(self, fh, what: str):
        self.fh, self.what = fh, what
        if (size := getattr(fh, "size", None)) is not None:
            self.size = size

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        return self.fh.seek(offset, whence)

    def tell(self) -> int:
        return self.fh.tell()

    def read(self, length: int) -> bytes:
        at = self.fh.tell()
        data = self.fh.read(length)
        if len(data) < length:
            raise CutShort(f"{self.what} is cut short: it ends at {end_of(self.fh)}, and the data asked "
                           f"for goes on to {at + length}")
        return data


@answered()
def is_md(fh: BinaryIO) -> bool:
    """True if the volume carries an MD RAID member superblock (0.90 or 1.x)."""
    from dissect.volume.md import md as mdmod

    try:
        fh.seek(0)
        return mdmod.find_super_block(fh)[0] is not None
    except RemoteError:
        raise                               # a failed request says nothing of what is there
    except (OSError, ValueError, struct.error, EOFError):
        return False


DDF_MAGIC = b"\xde\x11\xde\x11"


@answered()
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
    except RemoteError:
        raise
    except (OSError, ValueError):
        return False


@answered()
def _look(fh: BinaryIO) -> Member | None:
    from .unread import soft

    try:
        return Member(fh)
    except RemoteError:
        raise
    except Exception as exc:
        soft(fh).note(exc)
        return None


def member_info(fh: BinaryIO) -> tuple[str, int, int] | None:
    """(set name, RAID level, member count) for an MD member, for the listing, or None if it cannot be read."""
    pd = _look(fh)
    return None if pd is None else (set_label(pd), pd.level, pd.raid_disks)


def describe_member(fh: BinaryIO) -> str:
    """The listing line for an MD member disk."""
    pd = _look(fh)
    if pd is None:
        return "Linux MD RAID member (not read; open the array with md:DISK1+DISK2...)"
    name, level, disks = set_label(pd), pd.level, pd.raid_disks
    kind = _LEVEL_NAMES.get(level, f"level {level}")
    doubt = "" if pd.sum_right else "; its superblock does not match its checksum, so this may be wrong"
    if level == 1:      # its array is listed beside it as LABEL:md (disk.volumes)
        return f"Linux MD RAID member (set {name!r}, {kind}, {disks} members; the array is the :md volume below{doubt})"
    return (f"Linux MD RAID member (set {name!r}, {kind}, {disks} members; open the array with "
            f"md:DISK1+...+DISK{disks}{doubt})")


def array_start(fh: BinaryIO) -> int | None:
    """The byte of a member where its array's data begin, by its superblock; None where that cannot be read."""
    try:
        return Member(fh).offset
    except (MdError, OSError, ValueError, struct.error, EOFError):
        return None


def table_note(disk: BinaryIO, volumes: list) -> str:
    """What to say of a disk's partitions (`volumes`) when the disk as a whole is a member of an array, "" otherwise.
    With metadata 0.90 and 1.0, at the member's end, the array's own partition table is where a disk has one; with 1.1
    and 1.2 the array begins further on, and the table is of the disk itself (the Daybreak review, 2026-12-25)."""
    if not is_md(disk):
        return ""
    if any(is_md(fh) for fh in volumes):    # 0.90 does not say where it belongs: a last partition's, at the disk's end
        return ""
    pd = _look(disk)        # read once: where the array begins is from the same bytes as the rest (Codex, 2026-12-26)
    if pd is None:
        return " (the disk has the mark of a Linux MD RAID member, which could not be read)"
    name, level, disks = set_label(pd), pd.level, pd.raid_disks
    if start := pd.offset:
        how = "md:DISK1+DISK2" if level == 1 else f"md:DISK1+...+DISK{disks}"
        means = (f"the array begins at byte {start} of the disk, so the table is not the array's: it is the disk's own, "
                 f"written before the array was made or since; open the array with {how}")
    elif level == 1:
        means = ("the table is most likely the array's, and these partitions its own as this disk last held them: the "
                 "array went on without it if another member is newer; open it with md:DISK1+DISK2")
    else:
        means = ("the table is most likely the array's, and what these partitions show is not their data, which is "
                 f"spread over the members: open the array with md:DISK1+...+DISK{disks}")
    return (f" (the disk as a whole is a Linux MD RAID member, set {name!r}, "
            f"{_LEVEL_NAMES.get(level, f'level {level}')}, {disks} members: {means})")


def raid1_view(fh: BinaryIO):
    """(stream, size, set name, what is to be said) of the RAID1 array `fh` is a member of, read from this member
    alone, as ``md:DISK`` reads it; None for another level. An error says why it cannot be read from it. A volume
    listing shows it beside the member, so a mirror's file system is browsed without naming the array (before
    2026-12-03 the listing only said how to open it)."""
    pd = _look(fh)
    if pd is None or pd.level != 1:
        return None
    needs.check("dissect.volume", MdError)
    vd, said = assemble([pd])
    return open_stream(vd), vd.size, set_label(pd), [*alone(pd), *said]


def alone(pd) -> list[str]:
    """What a mirror's member read without the others cannot tell: whether it was still in use when they were last
    written. A disk that dropped out of the mirror keeps its old data and a superblock that calls it current."""
    if pd.raid_disks < 2:
        return []
    seconds = pd.sb.utime & (1 << 40) - 1 if pd.sb.major_version == 1 else pd.sb.utime
    return [f"this member's superblock was last written {utc_text(seconds)} (event {pd.events}); the array went on "
            f"without it if another of its {pd.raid_disks} members has more events: name them all (md:DISK1+DISK2) to "
            "read the current ones"]


def read_or_end(stream, size: int, length: int) -> bytes:
    """A read of an assembled disk. Its very last sector, where every disk is first looked at for a VHD footer, is
    answered as an end when a truncated image lacks it: otherwise the whole array could not be opened."""
    at = stream.tell()
    try:
        return stream.read(length)
    except CutShort:
        if at < size - 512:
            raise
        return b""


class MdDisk(io.RawIOBase):
    """The assembled MD array as a read-only disk; it keeps the MD object (and its member disks) alive."""

    def __init__(self, md, stream, name: str, level: int, present: int, total: int):
        self._md = md
        self._stream = self.parent = stream
        self.offset = 0                     # for end_of
        self._kept: list = []
        self.size = getattr(stream, "size", 0) or 0
        self.name = name
        self.level = level
        self.present = present
        self.total = total
        self.cache_path = None
        self.said: list[str] = []           # members left out and other warnings, for describe()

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
               f"{self.total} members present{rebuilt})" + "".join(f"; {what}" for what in self.said)


# dissect.volume's RAID4/5/6 and RAID10 streams read `length` (all that is still wanted) from each member where
# they mean `read_length` (what is left of this chunk), so a read crossing a chunk gave back too much, from the
# wrong places: a 3 MiB read of a RAID5 gave 77 MiB, and a 700,000-byte file read as 3,649,120 bytes. Reads of
# one aligned block inside a chunk were right, which is all the arrays of raw patterns exercised. Found 2026-12-03
# with the first fixtures holding a file system (tests/fixtures/make-mdraid.sh). The same loops, reading only to
# the chunk's end:

def _stripe_info(self, offset: int) -> tuple:
    """dissect's (stripe, offset in it, data member, P, Q, DDF layout), with Q on the last member for every stripe of
    layout 17 (right-asymmetric-6): dissect names it only in the stripes where the data lies past P."""
    stripe, within, dd_idx, pd_idx, qd_idx, ddf = self._get_stripe_read_info(offset)
    if self.level == 6 and qd_idx is None:
        qd_idx = self.virtual_disk.num_disks - 1
    return stripe, within, dd_idx, pd_idx, qd_idx, ddf


@whole_read(MdDamage, MdError)
def _raid456_read(self, offset: int, length: int) -> bytes:
    result = []
    stripe_size = self.virtual_disk.stripe_size
    while length:
        stripe, offset_in_stripe, dd_idx, _, qd_idx, _ = _stripe_info(self, offset)
        read_length = min(length, stripe_size - offset_in_stripe)
        at = stripe * stripe_size + offset_in_stripe
        if dd_idx in self.disk_map:
            dd_start, dd_dev = self.disk_map[dd_idx]
            dd_dev.fh.seek(dd_dev.offset + dd_start + at)
            piece = dd_dev.fh.read(read_length)
        else:
            piece = _rebuilt(self, dd_idx, qd_idx, at, read_length)
        if len(piece) < read_length:
            raise MdDamage(f"member {dd_idx} ends {read_length - len(piece)} bytes before its data does")
        result.append(piece)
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
        raise MdDamage(f"member {i} ends before the stripe that rebuilds member {missing}")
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
    """RAID6, two members missing, Q present: `missing` is a data member; `other` is P or a data member. Data index k
    has the coefficient 2^k in Q. The index is not the order the data is read in: until 2026-12-23 it was taken for
    that, which holds for the symmetric layouts only (see `order`), so every other layout gave wrong bytes."""
    n = self.virtual_disk.num_disks
    stripe_size = self.virtual_disk.stripe_size
    _, _, _, pd, qd, ddf = _stripe_info(self, at // stripe_size * (n - 2) * stripe_size)
    # raid5.c's raid6_d0 and raid6_idx_to_slot: the count starts after Q and goes round, P and Q left out; in the DDF
    # layouts it starts at member 0 and counts P and Q too
    order: dict[int, int] = {}          # member -> data index in this stripe
    count = 0
    for i in range(n):
        member = i if ddf else (qd + 1 + i) % n
        if member not in (pd, qd):
            order[member] = count
        if ddf or member not in (pd, qd):
            count += 1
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


def _raid10_copies(self, chunk: int):
    """Where the copies of the array's chunk number `chunk` are, as (member, chunk on the member), near copies first:
    raid10.c's __raid10_find_phys. A near copy after the last member is on member 0, a row down. Far copies are
    `stride` chunks on (one chunk in the offset layout), on members rotated within their far set."""
    vd, n = self.virtual_disk, self.raid_disks
    row, member = divmod(chunk * self.near_copies, n)
    stride = 1
    if self.far_offset:
        row *= self.far_copies
    elif self.far_copies > 1:           # calc_sectors: the chunks each member uses, over the far copies
        stride = -(-(vd.size // vd.stripe_size) * self.near_copies * self.far_copies // n) // self.far_copies
    copies = []
    for _ in range(max(1, self.near_copies)):
        copies.append((0, member, row))
        place, down = member, row
        for far in range(1, self.far_copies):
            group = self.far_set_size
            last = (n // group - 1) * group
            base = place // group * group
            place += self.near_copies
            if n % group and place > last:
                place = last + (place - last) % (group + n % group)
            else:
                place = place % group + base
            down += stride
            copies.append((far, place, down))
        member += 1
        if member >= n:
            member, row = 0, row + 1
    return [(place, down) for _, place, down in sorted(copies, key=lambda c: c[0])]


@whole_read(MdDamage, MdError)
def _raid10_read(self, offset: int, length: int) -> bytes:
    result = []
    stripe_size = self.virtual_disk.stripe_size
    while length:
        chunk, within = divmod(offset, stripe_size)
        copies = _raid10_copies(self, chunk)
        # a member not present: any other copy, near or far; else said (a degraded array raised KeyError here: the
        # engineering review's D-522)
        found = next(((place, row) for place, row in copies if place in self.disk_map), None)
        if found is None:
            raise MdError(f"RAID10: member {copies[0][0]} is missing, with no copy of its data present")
        start, device = self.disk_map[found[0]]
        read_length = min(length, stripe_size - within)
        device.fh.seek(device.offset + start + found[1] * stripe_size + within)
        piece = device.fh.read(read_length)
        if len(piece) < read_length:
            raise MdDamage(f"member {found[0]} ends {read_length - len(piece)} bytes before its data does")
        result.append(piece)
        length -= read_length
        offset += read_length
    return b"".join(result)


def _raid0_zones(sizes: dict, chunk: int) -> list[tuple[int, int, list[int]]]:
    """(end in the array, start on each member, members) of a RAID0's zones: raid0.c's create_strip_zones. Members of
    different sizes are striped together as far as the smallest goes, then the others as far as the next, and so on."""
    sizes = {n: size // chunk * chunk for n, size in sorted(sizes.items())}
    zones, end, start = [], 0, 0
    for stop in sorted(set(sizes.values())):
        inside = [n for n, size in sizes.items() if size >= stop]
        if stop > start:
            end += (stop - start) * len(inside)
            zones.append((end, start, inside))
            start = stop
    return zones


class Raid0Stream(AlignedStream):
    """A RAID0 as raid0.c reads it. dissect.volume compares rounded sizes with unrounded ones when it counts the
    zones of members of different sizes, so such an array did not open, and it does not know Linux's two layouts."""

    ORIGINAL, ALTERNATE = 1, 2          # raid0.h; which member a chunk past the first zone starts from

    def __init__(self, vd, layout: int):
        if len(vd.disk_map) != vd.num_disks:
            raise MdError(f"Missing disks in the RAID0: {len(vd.disk_map)} of {vd.num_disks} given")
        self.vd, self.layout = vd, layout
        self.zones = _raid0_zones({n: pd.size for n, (_, pd) in vd.disk_map.items()}, vd.stripe_size)
        super().__init__(min(vd.size, self.zones[-1][0] if self.zones else 0))

    @whole_read(MdDamage, MdError)
    def _read(self, offset: int, length: int) -> bytes:
        out, chunk = [], self.vd.stripe_size
        while length > 0:
            i = next(i for i, zone in enumerate(self.zones) if offset < zone[0])
            _, start, inside = self.zones[i]
            in_zone = offset - (self.zones[i - 1][0] if i else 0)
            picked = (offset if self.layout == self.ORIGINAL else in_zone) // chunk % len(inside)
            within = offset % chunk
            pd = self.vd.disk_map[inside[picked]][1]
            wanted = min(length, chunk - within)
            pd.fh.seek(pd.offset + start + in_zone // (chunk * len(inside)) * chunk + within)
            piece = pd.fh.read(wanted)
            if len(piece) < wanted:
                raise MdDamage(f"member {inside[picked]} ends {wanted - len(piece)} bytes before its data does")
            out.append(piece)
            offset += wanted
            length -= wanted
        return b"".join(out)


MD_MAGIC, MAX_ROLES = 0xA92B4EFC, 1920          # md_p.h; a 1.x superblock is at most 4 KiB, md.c: 1920 roles


def find_super_block(fh) -> tuple[int | None, int | None, int | None]:
    """(sector, major, minor) of the superblock, as mdadm and md look for it (super0.c, super1.c), or three Nones.
    dissect.volume looks for metadata 1.0 at 8 KiB from the end; Linux rounds that down to a multiple of 4 KiB, so a
    member on a disk or partition whose size is not one was not seen as a member at all. A place that cannot be read
    says nothing of the others, and is kept (unread.py)."""
    from .unread import soft

    fh = soft(fh)
    size = getattr(fh, "size", None)
    size = (fh.seek(0, io.SEEK_END) if size is None else size) // 512
    for sector, version in ((size // 128 * 128 - 128, 0), ((size - 16) // 8 * 8, 1), (0, 1), (8, 1)):
        if sector < 0:
            continue
        fh.seek(sector * 512)
        head = fh.read(256)
        if len(head) < 256:
            continue
        magic, major, minor = struct.unpack_from("<3I", head)
        if magic != MD_MAGIC or major != version:
            continue
        if major == 1 and (struct.unpack_from("<I", head, 220)[0] > MAX_ROLES
                           or struct.unpack_from("<Q", head, 144)[0] != sector):
            continue                    # it names its own place: a last partition's is not the whole disk's
        return sector, major, minor
    return None, None, None


class Member:
    """A member disk by its superblock, as md.c's super_90_load and super_1_load read one."""

    def __init__(self, fh: BinaryIO):
        from dissect.volume.md.md import c_md

        sector, major, _ = find_super_block(fh)
        if sector is None:
            raise MdError("no MD RAID superblock")
        fh.seek(sector * 512)
        raw = fh.read(4096)                     # the most a superblock of either kind takes
        length = 4096 if major == 0 else 256 + 2 * struct.unpack_from("<I", raw, 220)[0] if len(raw) >= 256 else 256
        if len(raw) < length:
            raise CutShort(f"its superblock is cut short: {len(raw)} of {length} bytes are there")
        raw = raw[:length]
        self.sum_right = struct.unpack_from("<I", raw, 152 if major == 0 else 216)[0] == _sum(raw, major)
        if major == 1:
            sb = self.sb = c_md.mdp_superblock_1(raw)
            self.set_uuid, self.events = sb.set_uuid, sb.events
            self.set_name = sb.set_name.split(b"\0", 1)[0].decode(errors="surrogateescape")
            self.chunk_size, self.dev_number = sb.chunksize * 512, sb.dev_number
            offset, size = sb.data_offset * 512, sb.data_size * 512
        else:
            sb = self.sb = c_md.mdp_super_t(raw)
            self.set_uuid = sb.set_uuid0 + sb.set_uuid1 + sb.set_uuid2 + sb.set_uuid3
            self.set_name, self.events = None, sb.events_hi << 32 | sb.events_lo
            self.chunk_size, self.dev_number = sb.chunk_size, sb.this_disk.number
            offset, size = 0, sector * 512
        self.level, self.layout, self.raid_disks = _signed(sb.level), sb.layout, sb.raid_disks
        self.sector = sector
        self.fh, self.offset, self.size = fh, offset, size

    def open(self) -> BinaryIO:
        return RangeStream(self.fh, self.offset, self.size)

    def role_of(self, number: int) -> int | None:
        """The place in the array this superblock gives the member numbered `number`; None for a spare, a failed
        member, a journal, or a number it does not know, which Linux takes for a spare."""
        if self.sb.major_version == 1:
            role = self.sb.dev_roles[number] if number < len(self.sb.dev_roles) else 0xFFFF
            return role if role < 0xFF00 else None
        if number >= len(self.sb.disks):
            return None
        disk = self.sb.disks[number]            # state: 1 faulty, 8 removed
        return disk.raid_disk if disk.raid_disk < self.raid_disks and not disk.state & 9 else None

    @property
    def dirty(self) -> bool:
        """Whether writes were under way when the array was last written down: its parity can be behind."""
        sb = self.sb
        if sb.major_version == 1:
            return sb.resync_offset != _ALL
        return not sb.state & 1


def _bad_blocks(pd) -> str | None:
    """What to say of a member with a list of bad blocks (md.c's super_1_load): a write that failed there was kept by
    the other members only, so what the member holds in those places is old. Linux reads them from the others."""
    sb = pd.sb
    if sb.major_version != 1 or not sb.feature_map & _BAD_BLOCKS:
        return None
    at, size = (pd.sector + sb.bblog_offset) * 512, min(sb.bblog_size, 8) * 512     # md.c: a page at most
    found = []
    if at > 0:
        pd.fh.seek(at)
        table = pd.fh.read(size)
        for entry, in struct.iter_unpack("<Q", table[:len(table) // 8 * 8]):
            if entry == _ALL:
                break
            found.append(((entry >> 10 << sb.bblog_shift) * 512, ((entry & 0x3FF) << sb.bblog_shift) * 512))
    where = ", ".join(f"{length} bytes at byte {start}" for start, length in found[:3])
    more = f" and {len(found) - 3} more" if len(found) > 3 else ""
    return (f"{pd.name} has a list of bad blocks ({where + more if found else 'which could not be read'}, counted from "
            "the start of its data): Linux reads those from the other members, here they are read from this one, and "
            "can be old")


def _sum(raw: bytes, major: int) -> int:
    """A superblock's checksum, as md.c's calc_sb_csum and calc_sb_1_csum make it."""
    at = 152 if major == 0 else 216
    raw = raw[:at] + bytes(4) + raw[at + 4:]
    total = sum(struct.unpack_from(f"<{len(raw) // 4}I", raw))
    if len(raw) % 4:
        total += struct.unpack_from("<H", raw, len(raw) - 2)[0]
    return (total & 0xFFFFFFFF) + (total >> 32) & 0xFFFFFFFF


def _install_reads() -> None:
    from dissect.volume.md import md
    from dissect.volume.raid import stream

    md.find_super_block = find_super_block
    stream.RAID456Stream._read = _raid456_read
    stream.RAID10Stream._read = _raid10_read


_install_reads()


def array_size(vd) -> int:
    """The array's size in bytes. dissect.volume takes the superblock's `size` as the array's for RAID1/4/5/6/10, but
    it is the used size of each member ("used size of component devices", md_p.h): the array is that
    once for RAID1, (n - 1) times for RAID4 and 5, (n - 2) for RAID6, and n / copies for RAID10. Taken as it was, a
    RAID5 of 3 members read as half its size, the rest of its file system past the end (found 2026-12-03 with the
    first fixtures holding a file system, made by Linux)."""
    per_member, n = vd.size, vd.num_disks
    if vd.level in (4, 5, 6, 10):       # whole chunks only
        per_member -= per_member % vd.stripe_size
    if vd.level in (4, 5):
        return per_member * (n - 1)
    if vd.level == 6:
        return per_member * (n - 2)
    if vd.level == 10:                  # raid10.c's raid10_size, rounded down where it rounds
        near, far = vd.layout & 0xFF, (vd.layout >> 8) & 0xFF
        if near * far <= 0 or near * far > n:
            raise MdError(f"{vd.name}: a RAID10 layout of {near * far} copies over {n} members")
        return per_member // vd.stripe_size // far * n // near * vd.stripe_size
    return per_member                               # RAID1; linear and RAID0, their members summed


_RECOVERY_OFFSET, _RESHAPE, _BAD_BLOCKS, _REPLACEMENT, _BACKWARDS, _NEW_OFFSET, _JOURNAL = 2, 4, 8, 16, 32, 64, 512
_ALL = (1 << 64) - 1


def set_label(pd) -> str:
    """The array's name, or its UUID as mdadm writes it (metadata 0.90 has no names, and keeps the UUID as numbers)."""
    if pd.set_name:
        return pd.set_name
    words = struct.unpack(">4I" if pd.sb.major_version == 1 else "<4I", pd.set_uuid)
    return ":".join(f"{word:08x}" for word in words)


def _role(pd) -> int | None:
    """The member's place in the array by its own superblock; None for a spare, a failed member or a journal."""
    if pd.sb.major_version == 1:
        return pd.role_of(pd.dev_number)
    this = pd.sb.this_disk
    return this.raid_disk if this.raid_disk < pd.raid_disks and not this.state & 1 else None


def current_members(disks: list) -> tuple[dict, list[str]]:
    """({place: member}, what was left out and why) for the superblocks of one array, as mdadm and md choose them
    (mdadm's Assemble.c, md.c's super_1_validate). A member that failed or was unplugged keeps its old superblock,
    which still names its place, and its old data: its event count is behind. dissect.volume takes every member there
    is, so an array with such a member gave its old contents in the stripes it held (found 2026-12-23 by comparing
    with Linux). Left out too: a journal (dissect takes it for member 0), a spare, a member whose rebuild had not
    ended, and one the newest superblock calls failed. Two members that differ by one event were both in the array
    when it stopped.

    Linux takes no member whose superblock does not match its checksum. Nor is it taken here while the array can be
    read without it. Where it cannot, what the superblock says is used, and said, if it agrees with the others."""
    for n, pd in enumerate(disks, 1):
        pd.name = f"disk {getattr(pd, 'given', n)}"
    trusted = [pd for pd in disks if pd.sum_right]
    doubtful = [pd for pd in disks if not pd.sum_right]
    if not trusted:                     # no superblock is better than another: all that agree are read
        newest = max(doubtful, key=lambda pd: pd.events)
        found, said = _by_events([pd for pd in doubtful if _agrees(pd, newest)])
        lacking = 0
    else:
        found, said = _by_events(trusted)
        newest = max(found.values() or trusted, key=lambda pd: pd.events)
        lacking = newest.raid_disks - len(found) - _spare(newest)
    for pd in doubtful:
        role = _role(pd)
        what = f"{pd.name}{'' if role is None else f' (member {role})'}: its superblock does not match its checksum"
        if pd in found.values() or lacking > 0 and role is not None and role not in found and _agrees(pd, newest):
            found[role] = pd
            lacking -= 1
            said.append(f"{what}, so Linux does not use this disk. The array cannot be read without it: it is read as "
                        "that superblock says, and what comes from it may be wrong")
        else:
            said.append(f"{what}: not read, as Linux does not")
    if not found:
        raise MdError("none of the disks is a member the array can be read from: " + "; ".join(said))
    return dict(sorted(found.items())), said


def _spare(pd) -> int:
    """How many members the array can be read without."""
    return {1: pd.raid_disks - 1, 4: 1, 5: 1, 6: 2,
            10: (pd.layout & 0xFF) * (pd.layout >> 8 & 0xFF) - 1}.get(pd.level, 0)


def _agrees(pd, newest) -> bool:
    """Whether a superblock that does not match its checksum says of the array what `newest` says, and is as new."""
    def shape(one):
        return (one.sb.major_version, one.set_uuid, one.level, one.layout, one.chunk_size, one.raid_disks, one.sb.size,
                one.offset)
    return shape(pd) == shape(newest) and abs(pd.events - newest.events) <= 1 and not (
        pd.sb.major_version == 1 and pd.sb.feature_map & _RECOVERY_OFFSET)


def _by_events(disks: list) -> tuple[dict, list[str]]:
    newest = max(disks, key=lambda pd: pd.events)
    # metadata 0.90: Linux asks each member's own superblock only, so one that failed a single event ago is read
    judges = [pd for pd in disks if pd.events == newest.events
              and (_role(newest) is None or newest.role_of(pd.dev_number) is not None)]
    found: dict = {}
    said = []
    for pd in disks:
        role = _role(pd)
        what = pd.name + (f" (member {role})" if role is not None else "")
        v1 = pd.sb.major_version == 1
        if role is None:
            known = not v1 or pd.dev_number < len(pd.sb.dev_roles)
            journal = v1 and known and pd.sb.dev_roles[pd.dev_number] == 0xFFFD
            said.append(f"{what} is {'the write journal' if journal else 'a spare or failed'}" + (
                "" if known else f": its number, {pd.dev_number}, is none of the array's"))
            continue
        apart = pd is not newest and _role(newest) is not None and newest.role_of(pd.dev_number) is None \
            and pd.role_of(newest.dev_number) is None
        if apart:                       # each was started and written without the other
            said.append(f"{what} and {newest.name} each call the other failed: they were used apart, and each holds what "
                        f"was written to it alone. Read from {newest.name}, which "
                        f"{'has more events' if newest.events > pd.events else 'was named first'}; md: with {pd.name} "
                        "alone, or named first, reads the other")
            continue
        if pd.events + 1 < newest.events:
            said.append(f"{what} is stale, {newest.events - pd.events} events behind the array: not read")
            continue
        judge = next((one for one in judges if one is not pd and one.role_of(pd.dev_number) is None), None)
        if judge is not None:
            said.append(f"{what} is out of the array by the newest superblock ({judge.name}'s): not read"
                        + (", though Linux reads a member that failed as the last thing that happened"
                           if not v1 or pd.events == judge.events else ""))
            continue
        if v1 and pd.sb.feature_map & _RECOVERY_OFFSET:
            said.append(f"{what} was still being rebuilt ({pd.sb.recovery_offset * 512} bytes done): not read")
            continue
        other = found.get(role)
        if other is not None:
            if v1 and pd.sb.feature_map & _REPLACEMENT:
                continue
            if not (other.sb.major_version == 1 and other.sb.feature_map & _REPLACEMENT):
                raise MdError(f"two of the disks are member {role} of the array: name each member once")
        found[role] = pd
    return found, said


def _whole(members: dict, newest, said: list[str]) -> dict:
    """The members without those whose images end before their data does, as Linux leaves them out, when the array can
    do without them; when it cannot, they stay and a read of what is missing fails."""
    level, total = newest.level, newest.raid_disks
    spare = _spare(newest) - (total - len(members))
    out = {}
    for role, pd in members.items():
        used = min(pd.size, newest.sb.size * (512 if newest.sb.major_version == 1 else 1024)) if level > 0 else pd.size
        if pd.offset + used > 1 << 62:
            raise MdError(f"the superblock of member {role} puts its data {pd.offset} bytes on, outside any disk")
        missing = pd.offset + used - end_of(pd.fh)
        if missing > 0:
            what = f"the image of {pd.name} (member {role})"
            if spare > 0:
                spare -= 1
                said.append(f"{what} is cut short, {missing} bytes of its data are missing: not read")
                continue
            if level == 1:                  # all that lies past the end is missing, as on any truncated image
                said.append(f"{what} is cut short, {missing} bytes of its data are missing: the array ends early")
            else:
                said.append(f"{what} is cut short, {missing} bytes of its data are missing: what lies there is refused")
        if level != 1:
            pd.fh = WholeReads(pd.fh, f"the image of {pd.name} (member {role})")
        out[role] = pd
    return out


def assemble(disks: list):
    """(dissect's VirtualDisk over the array's current members, what the examiner is told of the others)."""
    from dissect.volume.raid.raid import VirtualDisk

    members, said = current_members(disks)
    newest = max(members.values(), key=lambda pd: pd.events)
    members = _whole(members, newest, said)
    said += [what for pd in members.values() if (what := _bad_blocks(pd))]
    vd = VirtualDisk(set_label(newest), set_label(newest), 0, newest.level,
                     newest.layout, newest.chunk_size, newest.raid_disks,
                     {role: (0, pd) for role, pd in members.items()})
    _possible(vd)
    if vd.level == 0:                   # whole chunks, then raid0_size's mask, which a 12 KiB chunk feels
        vd.size = sum(pd.size // vd.stripe_size * vd.stripe_size & ~(vd.stripe_size - 1) for pd in members.values())
    elif vd.level == -1:                # linear.c: each member's whole chunks, one after another
        for pd in members.values():
            pd.size -= pd.size % (newest.chunk_size or 512)
        vd.size = sum(pd.size for pd in members.values())
    else:                               # what each member gives: sectors in metadata 1.x, KiB in 0.90
        vd.size = newest.sb.size * (512 if newest.sb.major_version == 1 else 1024)
        vd.size = array_size(vd)
    vd.reshape = _reshape(vd, newest, said)
    if vd.level == 0 and vd.layout not in (1, 2):
        zones = _raid0_zones({n: pd.size for n, pd in members.items()}, vd.stripe_size)
        if len(zones) > 1 and len(zones[1][2]) > 1:
            said.append("its members differ in size and its superblock does not say which of Linux's two RAID0 "
                        "layouts it has: read as kernels from 3.14 on write it; what lies past the first "
                        f"{zones[0][0]} bytes may be out of order")
    if vd.level in (4, 5, 6) and len(members) < vd.num_disks and any(pd.dirty for pd in members.values()):
        said.append("it was not shut down cleanly and a member is missing: where a write was under way, its parity "
                    "can be wrong, and so what is rebuilt from it (Linux does not start such an array unless forced)")
    if newest.sb.major_version == 1 and newest.sb.feature_map & _JOURNAL:
        said.append("the array has a write journal, which is not replayed: writes only it holds are missing here")
    return vd, said


def _ddf_sums(pd) -> str | None:
    """The parts of a DDF member's metadata that do not match their CRC-32 (each at its byte 4, counted as if it
    were all ones), or None. mdadm starts from 0 and does not invert; the usual CRC-32 is taken for right too, as
    controllers' own were not at hand. The array is read all the same, and this said."""
    unit, anchor, start = pd.sector_size, pd.anchor, pd.primary_header_offset
    size = pd.fh.seek(0, io.SEEK_END)
    parts = [("anchor header", size - unit, unit), ("primary header", start, unit)]
    for name, field in (("controller data", "Controller_Data"), ("list of physical disks", "Physical_Disk_Records"),
                        ("list of virtual disks", "Virtual_Disk_Records"), ("disk data", "Physical_Disk_Data")):
        at, length = getattr(anchor, f"{field}_Section"), getattr(anchor, f"{field}_Section_Length")
        if at != 0xFFFFFFFF:
            parts.append((name, start + at * unit, min(length * unit, 1 << 20)))
    each = anchor.Configuration_Record_Length * unit
    records = anchor.Configuration_Records_Section_Length // max(1, anchor.Configuration_Record_Length)
    for n in range(min(records, 1024, (16 << 20) // max(1, each))):
        parts.append(("configuration", start + anchor.Configuration_Records_Section * unit + n * each, each))
    wrong = []
    for name, at, length in parts:
        pd.fh.seek(at)
        data = pd.fh.read(length)
        if len(data) < 8 or name == "configuration" and data[:4] != b"\xee\xee\xee\xee":   # an unused place
            continue
        whole = data[:4] + b"\xff" * 4 + data[8:]
        if struct.unpack_from(">I", data, 4)[0] not in (zlib.crc32(whole, 0xFFFFFFFF) ^ 0xFFFFFFFF, zlib.crc32(whole)):
            wrong.append(name)
    return f"its DDF metadata does not match its checksum ({', '.join(dict.fromkeys(wrong))}): what it says may be " \
           "wrong" if wrong else None


def _ddf_places(vd, said: list[str]) -> None:
    """Makes the disk map say where on each disk the array's data is: from the block its configuration names, as many
    as it uses of each. dissect takes that block's number for a byte, so every array of a container but the one that
    begins at 0 was read from the wrong place (found 2026-12-23 by comparing with Linux)."""
    from dissect.volume.raid.raid import PhysicalDisk

    used = vd.vdcr.header.Block_Count
    if vd.level in (4, 5, 6) and len(vd.disk_map) < vd.num_disks and (vd.vdr.init_state & 3 != 2 or vd.vdr.state & 8):
        said.append("its parity had not been made, or was not in step, for the whole array (DDF's own state of it) and "
                    "a member is missing: what is rebuilt from parity can be wrong")
    vd.disk_map = {role: (0, PhysicalDisk(pd.fh, start * pd.block_size, used * pd.block_size))
                   for role, (start, pd) in vd.disk_map.items()}


def _possible(vd) -> None:
    """Raises for a geometry md itself would not run, before anything divides by it."""
    if vd.level in (0, 4, 5, 6, 10) and (vd.stripe_size <= 0 or vd.stripe_size % 512):
        raise MdError(f"the superblock gives a chunk of {vd.stripe_size} bytes")
    if vd.num_disks < {4: 2, 5: 2, 6: 3, 10: 2}.get(vd.level, 1):
        raise MdError(f"the superblock gives a RAID{vd.level} of {vd.num_disks} members")
    if vd.level in (0, 4, 5, 6, 10) and vd.num_disks > MAX_ROLES:      # each read counts through them
        raise MdError(f"the superblock gives an array of {vd.num_disks} members, and Linux has at most {MAX_ROLES}")
    layouts = {5: range(6), 6: (*range(6), 8, 9, 10, *range(16, 21))}.get(vd.level)     # raid5.h
    if layouts and vd.layout not in layouts:
        raise MdError(f"the superblock gives RAID{vd.level} the layout {vd.layout}, which Linux does not have")


def _reshape(vd, newest, said: list[str]):
    """An array stopped while it was being reshaped (mdadm --grow: another member, chunk, layout): (place in the array
    where the old and new layouts meet, whether it moves backwards, the old, the new). None for any other array.
    md writes the place down as it goes; `level`, `layout` and `chunksize` stay the old ones until the end, while
    raid_disks is the new count already. raid5.c's and raid10.c's make_request: going forwards, what lies before the
    place has the new layout; going backwards, what lies after it. The data may begin elsewhere in the new layout.
    Until 2026-12-23 the old layout was read over the new number of members: wrong bytes nearly everywhere."""
    from dissect.volume.raid.raid import VirtualDisk

    sb = newest.sb
    v1 = sb.major_version == 1
    if not (sb.feature_map & _RESHAPE if v1 else sb.minor_version >= 91):
        return None
    if vd.level not in (4, 5, 6, 10) or _signed(sb.new_level) != newest.level:
        raise MdError(f"the array was stopped while being changed from RAID{vd.level} to RAID{_signed(sb.new_level)}: "
                      "this change is not supported")
    if sb.reshape_position == _ALL:
        return None                     # marked, not begun
    delta = _signed(sb.delta_disks)
    if delta == 0 and not (v1 and sb.feature_map & _NEW_OFFSET):
        raise MdError("the array was stopped while being reshaped in place (another chunk size, layout or level, the "
                      "same members). Linux does not write down how far that has come before it moves data, so no "
                      "one can tell which layout holds where: only mdadm with its backup file can finish it")
    backwards = delta < 0 or v1 and delta == 0 and bool(sb.feature_map & _BACKWARDS)
    if v1 and any(pd.sb.reshape_position != sb.reshape_position for _, pd in vd.disk_map.values()):
        said.append("its members do not agree how far the reshape had come: the furthest in events is followed")
    old = VirtualDisk(vd.name, vd.uuid, 0, vd.level, vd.layout, vd.stripe_size, vd.num_disks - delta,
                      {role: at for role, at in vd.disk_map.items() if role < vd.num_disks - delta})
    new = VirtualDisk(vd.name, vd.uuid, 0, vd.level, sb.new_layout, sb.new_chunk * (512 if v1 else 1), vd.num_disks,
                      {role: (_signed(pd.sb.new_offset) * 512 if v1 and pd.sb.feature_map & _NEW_OFFSET else 0, pd)
                       for role, (_, pd) in vd.disk_map.items()})
    for each in (old, new):
        _possible(each)
        each.size = sb.size * (512 if v1 else 1024)
        each.size -= each.size % max(old.stripe_size, new.stripe_size)
        each.size = array_size(each)
    vd.size = min(old.size, new.size)   # raid5_size, raid10_size: the array grows when the reshape has ended
    place = sb.reshape_position * 512
    said.append(f"it was stopped while being reshaped, {place} bytes of {vd.size} from its start "
                f"({'going backwards' if backwards else 'going forwards'}): both layouts are read, each on its side")
    return place, backwards, old, new


class ReshapeStream(AlignedStream):
    """An array between two layouts, each read on its own side of the place the reshape had come to."""

    def __init__(self, vd):
        self.place, self.backwards, old, new = vd.reshape
        self.before, self.after = (old.open(), new.open()) if self.backwards else (new.open(), old.open())
        super().__init__(vd.size)

    @whole_read(MdDamage, MdError)
    def _read(self, offset: int, length: int) -> bytes:
        first = max(0, min(length, self.place - offset))
        out = b""
        if first:
            self.before.seek(offset)
            out = self.before.read(first)
            if len(out) < first:
                return out
        if first < length:
            self.after.seek(offset + first)
            out += self.after.read(length - first)
        return out


def open_stream(vd):
    """The array's bytes. dissect.volume gives a RAID1 as its first member's whole data area, which can be larger
    than the array (metadata 1.0 and 1.1, unequal disks): what lies past the array's end is not the array's."""
    if vd.level == 1:
        start, member = next(iter(vd.disk_map.values()))
        stream = RangeStream(member.fh, member.offset + start, vd.size)
        stream.parent, stream.offset = member.fh, member.offset + start     # for end_of
        return stream
    if vd.level == 0:
        return Raid0Stream(vd, vd.layout)
    if getattr(vd, "reshape", None):
        return ReshapeStream(vd)
    return vd.open()


def _signed(value: int) -> int:
    return value - (1 << 32) if value & 0x80000000 and value > 0 else value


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


def _named(fh, want: str) -> bool:
    """Whether `fh` is a member of the MD array NAME of md:...#NAME, with or without its computer's name."""
    info = member_info(fh) if is_md(fh) else None
    return info is not None and want in (info[0], info[0].rsplit(":", 1)[-1])


def _open_array(spec: str, resolve, open_disk, cache_dir, kept: list) -> MdDisk:
    from .disk import SubFile, volumes
    from .unread import damage, lost_of

    needs.check("dissect.volume", MdError)
    body = spec[len("md:"):]
    body, _, want = body.partition("#")
    member_fhs: list = []   # of each disk: its members, and what of it could not be read
    on_lvm = []
    said: list[str] = []
    first_disk = None
    for name in [n for n in body.split("+") if n]:
        disk = open_disk(resolve(name), cache_dir=cache_dir)
        first_disk = first_disk or disk
        kept.append(disk)
        # every member on the disk: one with a partition of each of two arrays (/boot and the rest) is usual. A disk
        # that is a member as a whole can begin with a partition table, the array's own (metadata 0.90 and 1.0)
        found, unread = [], []

        def look(fh, found=found, unread=unread, given=len(kept)) -> None:
            kind = "md" if is_md(fh) else "ddf" if is_ddf(fh) else None
            if kind:
                found.append((kind, fh, given))
            lost = lost_of(fh)
            if lost and (why := f"{lost.said()} could not be read") not in unread:
                unread.append(why)

        listed = volumes(disk, detect=False)
        for vol in listed:
            if ":" not in vol.label:
                look(vol.fh)
        if not found:
            look(SubFile(disk, 0, disk.size))
        # mdadm takes logical volumes as members too. They are looked at only where the disk itself has no member, or
        # none of the array asked for: a volume can be a virtual machine's disk, whose arrays are not this computer's
        logical = [vol for vol in listed if vol.logical and vol.size]
        if not found:
            for vol in logical:
                look(vol.fh)
        elif logical:
            on_lvm.append((logical, look))
        if not found and not unread:
            raise MdError(f"{name} has no MD RAID or DDF member")
        member_fhs.append((found, unread))
    if want and on_lvm and not any(_named(fh, want) for found, _ in member_fhs for kind, fh, _ in found if kind == "md"):
        for logical, look in on_lvm:
            for vol in logical:
                if _named(vol.fh, want):
                    look(vol.fh)
    said += [f"disk {given}: {why}" + ("" if found else "; no member found in what could: not read")
             for given, (found, unread) in enumerate(member_fhs, 1) for why in unread]
    member_fhs = [one for found, _ in member_fhs for one in found]
    if not member_fhs:
        raise MdError("; ".join(["no MD RAID or DDF member found", *said]) if said else "no member disks given")
    kinds = {kind for kind, _, _ in member_fhs}
    if len(kinds) > 1:
        raise MdError("the members mix MD RAID and DDF: name the members of one array")
    ddf = kinds == {"ddf"}

    try:
        if ddf:
            from dissect.volume.ddf.ddf import DDF

            md = DDF([WholeReads(fh, f"the image of disk {given}") for _, fh, given in member_fhs])
            said += [f"{pd.fh.what.removeprefix('the image of ')}: {what}" for cfg in md.configurations
                     for pd in cfg.physical_disks if (what := _ddf_sums(pd))]
            arrays = [(len(cfg.physical_disks), vd) for cfg in md.configurations for vd in cfg.virtual_disks]
        else:
            sets: dict = {}
            for _, fh, given in member_fhs:
                try:
                    pd = Member(fh)
                except OSError as exc:
                    if damage(exc) is None:
                        raise
                    said.append(f"the superblock of disk {given} could not be read whole ({exc}): not read")
                    continue
                pd.given = given
                sets.setdefault(pd.set_uuid, []).append(pd)
            md = list(sets.values())
            arrays = [(pds, pds[0]) for pds in md]
    except RemoteError:
        raise
    except Exception as exc:
        raise MdError(str(exc)) from exc

    def name_of(array) -> str:
        return array[1].name if ddf else set_label(array[1])

    names = ", ".join(sorted(name_of(a) for a in arrays)) or "none"
    if want:
        arrays = [a for a in arrays if name_of(a) == want or name_of(a).rsplit(":", 1)[-1] == want]
        if not arrays:
            raise MdError(f"no MD array named {want!r} in the given members (they hold: {names})")
    if len(arrays) != 1:
        if not arrays:
            raise MdError("; ".join(["no member's superblock could be read", *said]))
        raise MdError(f"the members hold {len(arrays)} arrays ({names}); choose one with md:...#NAME")
    present, vd = arrays[0]
    try:
        if ddf:
            _ddf_places(vd, said)
        else:
            vd, more = assemble(present)
            said += [*(alone(present[0]) if vd.level == 1 and len(present) == 1 else ()), *more]
            present = len(vd.disk_map)
        stream = open_stream(vd)
    except MdError as exc:
        raise MdError("; ".join([f"{name_of(arrays[0])}: {exc}", *said])) from exc
    except RemoteError:
        raise
    except Exception as exc:
        raise MdError("; ".join([f"{name_of(arrays[0])}: {exc}", *said])) from exc
    disk = MdDisk(md, stream, vd.name, vd.level, present, vd.num_disks)
    disk.said = said
    disk.format = "SNIA DDF" if ddf else "Linux MD RAID"
    disk._kept = kept
    disk._stats_source = first_disk
    return disk
