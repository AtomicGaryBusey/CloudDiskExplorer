"""Hyper-V VHD Sets (.vhds): the shared virtual disks of guest clusters, Windows Server 2016 and later.

A .vhds file holds no data. It names the file that does, a VHDX beside it (`NAME_GUID.avhdx`); after checkpoints that
file is a differencing VHDX whose parents are earlier .avhdx files, found by their own locators. Microsoft does not
document the format; what follows was read from sets New-VHD made on Windows 11 (tests/azure/seed-vhd-set.ps1).

- At 0 the file identifier, as in a VHDX: "vhdsetv1", then the creator in UTF-16 ("Microsoft Windows 10.0.26200.0").
- At 64 KiB and 128 KiB two 4 KiB headers, as in a VHDX: "shdr", at 8 a 64-bit sequence number (the higher valid one
  is current), at 0x10 a version (2), at 0x14 a CRC-32C of the 4 KiB with this field zeroed, at 0x18 a value seen as
  7, and at 0x1C and 0x20 where the current file's name is and its length in bytes (UTF-16, no terminator; 256 KiB).

Not seen: a set with checkpoints. Hyper-V makes those only through a VM that shares the disk, which needs storage
that supports sharing (a cluster shared volume); Windows 11 refuses ("does not support virtual hard disk sharing").
A set whose current file is a differencing disk is read through its parent locators like any .avhdx.
"""

from __future__ import annotations

import io
import re
import struct

from .refs.minstore import crc32c

SIGNATURE = b"vhdsetv1"
HEADERS = (64 * 1024, 128 * 1024)
HEADER = 4096
MAX_NAME = 520                      # bytes: 260 UTF-16 characters, Windows' MAX_PATH
# A plain file name beside the .vhds: no folder, no "..", a VHDX's extension.
NAME = re.compile(r"[^\\/:*?\"<>|\x00-\x1f]{1,255}\.a?vhdx", re.IGNORECASE)


class VhdSetError(Exception):
    pass


def is_vhd_set(fh) -> bool:
    try:
        fh.seek(0)
        return fh.read(8) == SIGNATURE
    except OSError:
        return False


def current_file(fh) -> str:
    """The name of the file that holds the set's disk now (beside the .vhds)."""
    fh.seek(0, io.SEEK_END)
    end = fh.tell()
    best = None
    problems = []
    for at in HEADERS:
        fh.seek(at)
        head = fh.read(HEADER)
        if len(head) < HEADER or head[:4] != b"shdr":
            problems.append(f"no set header at {at}")
            continue
        stored, = struct.unpack_from("<I", head, 0x14)
        body = bytearray(head)
        struct.pack_into("<I", body, 0x14, 0)
        if crc32c(bytes(body)) != stored:
            problems.append(f"the set header at {at} fails its checksum")
            continue
        sequence, = struct.unpack_from("<Q", head, 8)
        version, = struct.unpack_from("<I", head, 0x10)
        if version != 2:
            problems.append(f"the set header at {at} is version {version}; only 2 (Windows 11) has been seen")
            continue
        if best is None or sequence > best[0]:
            best = (sequence, at, head)
    if best is None:
        raise VhdSetError("; ".join(problems))
    _, at, head = best
    offset, length = struct.unpack_from("<II", head, 0x1C)
    if not 0 < length <= MAX_NAME or length % 2 or offset + length > end:
        raise VhdSetError(f"the set header at {at} names its current file with {length} bytes at {offset}")
    fh.seek(offset)
    try:
        name = fh.read(length).decode("utf-16-le")
    except UnicodeDecodeError:
        raise VhdSetError(f"the current file's name at {offset} is not UTF-16") from None
    if not NAME.fullmatch(name) or name.strip(". ") != name or ".." in name:
        raise VhdSetError(f"the set names {name!r} as its current file: not a plain .avhdx or .vhdx file name")
    return name
