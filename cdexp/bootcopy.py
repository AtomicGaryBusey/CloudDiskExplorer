"""The copy of its boot sector, or of its superblock, that a volume keeps, for one whose own is damaged.

- FAT32 keeps it in sector 6 (BPB_BkBootSec; Microsoft's FAT specification allows no other), FAT12 and FAT16 none;
- exFAT keeps its whole boot region again from sector 12 on, with a checksum;
- NTFS keeps it in the partition's last sector (mftmirror.backup_boot);
- HFS+ keeps its volume header again 1,024 bytes before the volume's end;
- UFS keeps its superblock again in each cylinder group: one of those in the first FIND_IN bytes is taken. One of a later
  group would open nothing more: the root folder's inode lies just after the first group's copy, and is lost with it
  (tried 2026-12-27);
- ext2, ext3 and ext4 keep their superblock again in the block groups 1, 3 and others. Linux does not keep the state in a copy
  current (whether the volume was unmounted, the last mount, what is free): nothing is concluded from these;
- XFS keeps its superblock again at the start of each allocation group. How long a group is stands in the two headers that
  follow the first superblock (AGF and AGI); where these are lost too, the lengths that mkfs.xfs gives are tried;
- QNX6 has two superblocks, one at each end, which it writes in turn (F2FS's two are beside each other: f2fs.py).

A copy is taken only where its own numbers place it: its sector size, its volume's size, where it is. The detector
(disk.py) asks for one when nothing else is recognised, and for a superblock's also where the first has its signature and
no volume opens by its numbers. The volume says that it was opened so."""

from __future__ import annotations

import stat
import struct
from collections.abc import Iterator

from . import mftmirror
from .unread import damage, unanswered

FIND_IN = 1 << 20                       # bytes from a UFS volume's start in which a superblock's copy is looked for
TAIL = 64 << 10                         # and from a QNX6 volume's end
UFS_MAGIC_AT, UFS_SB = 1372, 1376       # in the superblock (struct fs), and its size (ufs.SB_SIZE)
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


def hfs(fh, size: int) -> Iterator[tuple[int, bytes, int]]:
    """Each gives (where the copy is, it, where the one it is a copy of belongs) of every copy that is placed right: one that
    was put before the others, or is damaged inside, must not be the only one tried."""
    at = size - 1024
    header = _read(fh, at, 512) if at > 1024 else b""
    if len(header) < 512 or header[:4] not in (b"H+\0\4", b"HX\0\5"):
        return
    block, total = struct.unpack_from(">II", header, 0x28)
    if block >= 512 and not block & (block - 1) and 0 <= size - total * block < block:
        yield at, header, 1024


def ufs(fh, size: int) -> Iterator[tuple[int, bytes, int]]:
    """Also the superblocks at UFS's own places, first: a false one at the place that is looked at first hides the others."""
    from dissect.ffs.c_ffs import c_ffs
    from dissect.ffs.ffs import SBLOCKSEARCH

    magics = [struct.pack("<I", magic) for magic in (c_ffs.FS_UFS2_MAGIC, c_ffs.FS_UFS1_MAGIC)]
    for at in SBLOCKSEARCH:
        sb = _read(fh, at, UFS_SB)
        if sb[UFS_MAGIC_AT:] in magics:
            yield at, sb, at
    window = _read(fh, 0, FIND_IN) or b"".join(_read(fh, at, 4096).ljust(4096, b"\0") for at in range(0, FIND_IN, 4096))
    for magic in (c_ffs.FS_UFS2_MAGIC, c_ffs.FS_UFS1_MAGIC):
        found = window.find(struct.pack("<I", magic))
        while found >= 0:
            at = found - UFS_MAGIC_AT
            if at > 0 and at % 512 == 0:
                sb = window[at:at + UFS_SB]
                block, = struct.unpack_from("<i", sb, 8)                            # fs_sblkno
                step, mask, groups = *struct.unpack_from("<ii", sb, 24), struct.unpack_from("<i", sb, 44)[0]
                fragment, per_group = struct.unpack_from("<i", sb, 52)[0], struct.unpack_from("<i", sb, 188)[0]
                own = SBLOCKSEARCH[1] if magic == c_ffs.FS_UFS1_MAGIC else struct.unpack_from("<q", sb, 1000)[0]
                if fragment >= 512 and per_group > 0 and groups > 0 and own in SBLOCKSEARCH and at != own:
                    group = at // (per_group * fragment)
                    start = per_group * group + (step * (group & ~mask) if magic == c_ffs.FS_UFS1_MAGIC else 0)
                    if group < groups and (start + block) * fragment == at and per_group * fragment * (groups - 1) < size:
                        yield at, sb, own
            found = window.find(struct.pack("<I", magic), found + 1)


def qnx6(fh, size: int) -> Iterator[tuple[int, bytes, int]]:
    from dissect.qnxfs.c_qnx6 import c_qnx6

    from .qnxfs import _superblock_ok

    start = max(0, size - TAIL) // 512 * 512
    for at in range(start, size - 511, 512):
        raw = _read(fh, at, 512)
        for endian in "<>":
            if len(raw) == 512 and struct.unpack_from(endian + "I", raw)[0] == c_qnx6.QNX6_SUPER_MAGIC:
                block, _inodes, _free, blocks = struct.unpack_from(endian + "IIII", raw, 48)
                own = at - c_qnx6.QNX6_SUPERBLOCK_AREA - block * blocks
                if own in (0, c_qnx6.QNX6_BOOTBLOCK_SIZE) and _superblock_ok(fh, at, endian):
                    yield at, raw, own


EXT_CHECKSUM = 0x400                    # s_feature_ro_compat: metadata_csum


def ext(fh, size: int) -> Iterator[tuple[int, bytes, int]]:
    """The copies in block groups 1 and 3, where the groups are as long as mke2fs makes them: 8 blocks for each byte of one, or as many
    clusters (bigalloc: 2, 4, 8 or more blocks each). A group is then a power of two long, so a few places do for all sizes. One is taken
    where its own numbers place it there."""
    from .refs.minstore import crc32c

    wrong = []
    bits = size.bit_length()                # a group of 2**23 bytes has blocks of 1024, the first of which is not in it
    for at in [(group << length) + 1024 * (length == 23) for length in (*range(23, bits, 2), *range(24, bits, 2)) for group in (1, 3)]:
        copy = _read(fh, at, 1024) if at + 1024 <= size else b""
        if len(copy) == 1024 and copy[56:58] == b"\x53\xef":
            first, shift = struct.unpack_from("<II", copy, 20)
            per_group, group = struct.unpack_from("<I", copy, 32)[0], struct.unpack_from("<H", copy, 90)[0]
            if group not in (1, 3) or shift > 6 or first > 1 or at != (first + group * per_group) * (1024 << shift):
                continue
            if struct.unpack_from("<I", copy, 100)[0] & EXT_CHECKSUM \
                    and struct.unpack_from("<I", copy, 1020)[0] != crc32c(copy[:1020]) ^ 0xFFFFFFFF:
                wrong.append((at, copy, 1024))
            else:
                yield at, copy, 1024
    yield from wrong


def xfs(fh, size: int) -> Iterator[tuple[int, bytes, int]]:
    """The copies of the second group and of the third, at one place for each size that a block can have. Those of version 5
    whose checksum is wrong come last."""
    from .refs.minstore import crc32c

    lengths, wrong = [], []
    for sector in SECTOR_SIZES:
        for magic, at in ((b"XAGF", sector), (b"XAGI", 2 * sector)):
            header = _read(fh, at, 16)
            if header[:4] == magic and len(header) == 16:
                blocks, = struct.unpack_from(">I", header, 12)
                lengths += [blocks << shift for shift in range(9, 17)]
    for groups in (4, 16, 32):                              # mkfs.xfs: 4 below 4 TiB, 16 or 32 for an array of disks
        for shift in (12, 10, 9, 11, 13, 14, 15, 16):
            blocks = size >> shift
            lengths.append(-(-blocks // groups) << shift)
    for length in dict.fromkeys(lengths):
        for at in (length, 2 * length):
            if not 0 < at <= size - 512:
                continue
            copy = _read(fh, at, 512)
            if copy[:4] != b"XFSB" or len(copy) < 512:
                continue
            block, blocks = struct.unpack_from(">IQ", copy, 4)
            per_group, groups = struct.unpack_from(">II", copy, 84)
            if per_group * block == length and at // length < groups and per_group * (groups - 1) < blocks <= per_group * groups:
                whole = _read(fh, at, struct.unpack_from(">H", copy, 102)[0])
                if copy[101] & 0xF == 5 and struct.unpack_from("<I", copy, 224)[0] != crc32c(whole[:224] + bytes(4) + whole[228:]):
                    wrong.append((at, copy, 0))
                else:
                    yield at, copy, 0
    yield from wrong


def by_first_that_opens(fh, copies, open_by):
    """(the copy, the reader it opens, None) by the first of `copies` that a volume opens by, or (the first copy, None, why
    not), or None where there is no copy. A UFS volume that opens with numbers that cannot be right is not taken."""
    failed = None
    for found in copies:
        try:
            fs = open_by(fh, found)
            doubt = fs.doubt() if hasattr(fs, "doubt") else None
            if not doubt:
                getattr(fs, "plan", lambda: None)()
                return found, fs, None
            why = ValueError(doubt)
        except Exception as exc:
            if unanswered(exc) is not None:
                raise
            why = exc
        failed = failed or (found, None, why)
    return failed


def _served(reader):
    """reader(stream) with the copy in the place of the damaged one, for as long as the volume is open."""
    def open_by(fh, found):
        return reader(mftmirror.Patched(fh, [(found[2], found[1])]), found[2])
    return open_by


def _hfs(view, _place):
    from .apple import HfsFS

    return HfsFS(view)


def _ufs(view, place):
    from .ufs import UfsFS

    return UfsFS(view, place)


def _qnx(view, _place):
    from .qnxfs import QnxFS

    return QnxFS(view)


def _ext(view, _place):
    from dissect.extfs import ExtFS

    fs = ExtFS(view)
    if not stat.S_ISDIR(fs.root.inode.i_mode):
        raise ValueError("its root folder's inode is not a folder's")
    fs.cdexp_by_copy = True
    return fs


def _xfs(view, _place):
    from .xfsfix import without_agi

    fs = without_agi(view)              # the sector with the first group's inode header can be lost with it
    if _read(view, 2 * fs.sb.sb_sectsize, 4) != b"XAGI":
        fs.cdexp_not_opened = ["the inode header (AGI) of its first allocation group"]
    return fs


SUPERBLOCKS = (("hfs", "HFS+", "volume header", hfs, _served(_hfs)), ("ufs", "UFS", "superblock", ufs, _served(_ufs)),
               ("qnx", "QNX6", "superblock", qnx6, _served(_qnx)), ("xfs", "XFS", "superblock", xfs, _served(_xfs)),
               ("ext", "ext2, ext3 or ext4", "superblock", ext, _served(_ext)))
