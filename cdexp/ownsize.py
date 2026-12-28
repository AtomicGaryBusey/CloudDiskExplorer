"""How large a file system says it is, against the volume it is on: an image that was cut short (a copy that stopped) of a
bare file system looked whole, as no partition table tells where it ends.

The numbers are read from the superblock or boot sector that the reader has just used, so nothing more is asked of the
source than a page that is there. Where a copy opened the volume, they are the copy's: those of the damaged one were refused.
QNX4 and JFFS2 record no size, and a write-once UDF disc's partition is as long as the disc, written or not. Anybody can write such a
number, so what is said is what it says and what is here, not why.
"""

import struct

from .mftmirror import Patched
from .unread import Lost, Soft, answered

BTRFS_DEVICE = 0xC9      # in the superblock: this device's own item (its size is the second number)


def _read(fh, offset: int, length: int) -> bytes:
    fh.seek(offset)
    data = fh.read(length)
    return data if len(data) == length else b""


def _ext(fh, fs) -> int | None:
    sb = _read(fh, 1024, 1024)
    if sb[0x38:0x3A] != b"\x53\xef":
        return None
    low, shift = struct.unpack_from("<I", sb, 4)[0], struct.unpack_from("<I", sb, 24)[0]
    high = struct.unpack_from("<I", sb, 0x150)[0] if struct.unpack_from("<I", sb, 96)[0] & 0x80 else 0
    return (high << 32 | low) << 10 + shift if shift <= 6 else None


def _xfs(fh, fs) -> int | None:
    sb = _read(fh, 0, 16)
    if sb[:4] != b"XFSB":
        return None
    block, blocks = struct.unpack(">IQ", sb[4:])
    return block * blocks


def _btrfs(fh, fs) -> int | None:
    sb = _read(fh, 65536, 4096)
    return struct.unpack_from("<Q", sb, BTRFS_DEVICE + 8)[0] if sb[64:72] == b"_BHRfS_M" else None


def _boot(fh, fs) -> int | None:
    from .diskcheck import boot_sector

    found = boot_sector(_read(fh, 0, 512))
    return found["size"] if found else None


def _hfs(fh, fs) -> int | None:
    header = _read(fh, 1024, 48)
    if header[:2] not in (b"H+", b"HX"):
        return None                     # an HFS+ volume in an HFS wrapper: its own header lies elsewhere
    block, blocks = struct.unpack_from(">II", header, 40)
    return block * blocks


def _erofs(fh, fs) -> int | None:
    sb = _read(fh, 1024, 128)
    if sb[:4] != b"\xe2\xe1\xf5\xe0" or sb[12] > 16:
        return None
    return struct.unpack_from("<I", sb, 36)[0] << sb[12]


def _squashfs(fh, fs) -> int | None:
    sb = _read(fh, 0, 48)
    return struct.unpack_from("<Q", sb, 40)[0] if sb[:4] == b"hsqs" and sb[28:30] == b"\x04\x00" else None


def _cramfs(fh, fs) -> int | None:
    sb = _read(fh, 0, 12)
    order = {b"\x45\x3d\xcd\x28": "<", b"\x28\xcd\x3d\x45": ">"}.get(sb[:4])
    return struct.unpack_from(order + "I", sb, 4)[0] if order and struct.unpack_from(order + "I", sb, 8)[0] & 1 else None


def _iso(fh, fs) -> int | None:
    pvd = _read(fh, 32768, 132)
    if pvd[:6] != b"\x01CD001":
        return None
    return struct.unpack_from("<I", pvd, 80)[0] * struct.unpack_from("<H", pvd, 128)[0]


def _ufs(fh, fs) -> int | None:
    sb = fs.fs.sb
    return (sb.fs_size if fs.fs.version == 2 else sb.fs_old_size) * fs.fs.fragment_size


SIZES = {"ext": _ext, "xfs": _xfs, "btrfs": _btrfs, "ntfs": _boot, "fat": _boot, "exfat": _boot, "hfs": _hfs, "erofs": _erofs,
         "squashfs": _squashfs, "cramfs": _cramfs, "iso9660": _iso, "ufs": _ufs, "udf": lambda fh, fs: fs.size,
         "qnx": lambda fh, fs: fs.fs.size if fs.version == 6 else None,
         "f2fs": lambda fh, fs: fs.sb["block_count"] * 4096,
         "reiserfs": lambda fh, fs: fs.sb["block_count"] * fs.block_size}


def missing(vol) -> int | None:
    """How many bytes larger than its volume a file system is, by its own record; None where it is not, or records none."""
    size_of = SIZES.get(vol.fs_type)
    if size_of is None or not vol.size:
        return None
    fh = Soft(vol.fh, Lost())
    copy = getattr(vol.fh, "cdexp_boot", None)          # (where it is, the copy, where the damaged one is: a boot sector's at 0)
    if copy is not None:
        fh = Patched(fh, [(copy[2] if len(copy) > 2 else 0, copy[1])])
    with answered():
        said = size_of(fh, vol.fs)
    return said - vol.size if said is not None and said > vol.size else None


def words(vol) -> str:
    return (f"the file system says it is {vol.size + vol.missing_bytes} bytes and {vol.size} are here: what lay in the last "
            f"{vol.missing_bytes} is missing")
