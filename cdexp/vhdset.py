"""Hyper-V VHD Sets (.vhds): the shared virtual disks of guest clusters, Windows Server 2016 and later.

A .vhds file holds no data. It names the file that does, a VHDX beside it (`NAME_GUID.avhdx`); after checkpoints that
file is a differencing VHDX whose parents are earlier .avhdx files, found by their own locators, and each checkpoint
(a snapshot of the set) is kept in the .avhdx that was current when it was taken. Microsoft does not document the
format; what follows was read from sets New-VHD made on Windows 11 and Windows Server 2022 and 2025, the Server sets
with checkpoints Hyper-V took through a VM sharing the set (tests/azure/seed-vhd-set.ps1).

- At 0 the file identifier, as in a VHDX: "vhdsetv1", then the creator in UTF-16 ("Microsoft Windows 10.0.26200.0").
- At 64 KiB and 128 KiB two 4 KiB headers, as in a VHDX: "shdr", at 8 a 64-bit sequence number (the higher valid one
  is current), at 0x10 a version (2), at 0x14 a CRC-32C of the 4 KiB with this field zeroed.
- From 0x18 a table of 28-byte slots: a type, the offset and length in bytes of what it describes, and a GUID. Type 7
  is the current file's name (UTF-16, no terminator); type 0x2003 a snapshot, its GUID the snapshot ID Windows
  reports (Get-VHDSet), described by a 4 KiB "snapshot" record. Slots are reused out of order, so the name is not
  always in the first; a record no slot names is left over.
- A "snapshot" record: the signature, at 0x0A the number of items (5; the 16 bits before it 0), then from 0x20 that
  many 32-byte items (a key GUID, the offset and length in the record of its value, 8 reserved bytes): the snapshot ID, its creation time (a FILETIME), the name
  of the .avhdx that holds it, its resilient change tracking ID, and a GUID not identified.
"""

from __future__ import annotations

import io
import re
import struct
import uuid
from dataclasses import dataclass

from .blob import RemoteError
from .mftfast import filetime_ns
from .refs.minstore import crc32c
from .unread import answered

SIGNATURE = b"vhdsetv1"
HEADERS = (64 * 1024, 128 * 1024)
HEADER = 4096
SLOTS_AT, SLOT = 0x18, 28
CURRENT, SNAPSHOT = 7, 0x2003
RECORD = 4096
# The snapshot record's item keys (GUIDs, as stored).
KEY_ID = bytes.fromhex("0a7875fe6e56914b953680bae7352c6b")
KEY_CREATED = bytes.fromhex("6d3daf9ec65aad4d9d46bce0d8b01d8b")
KEY_FILE = bytes.fromhex("8e5fbe90a29d1f41901d2d9d20fac1a4")
KEY_RCT = bytes.fromhex("ed9ea5841f7e5c438c6d5e69247e5227")
MAX_NAME = 520                      # bytes: 260 UTF-16 characters, Windows' MAX_PATH
# A plain file name beside the .vhds: no folder, no "..", a VHDX's extension.
NAME = re.compile(r"[^\\/:*?\"<>|\x00-\x1f]{1,255}\.a?vhdx", re.IGNORECASE)


class VhdSetError(Exception):
    pass


@dataclass
class Snapshot:
    id: str                 # as Windows shows it (Get-VHDSet's SnapshotIdList)
    created: int | None     # ns since 1970
    file: str               # the .avhdx beside the set that holds the disk as it was
    rct_id: str | None


@answered()
def is_vhd_set(fh) -> bool:
    try:
        fh.seek(0)
        return fh.read(8) == SIGNATURE
    except RemoteError:
        raise                 # the source did not answer: not a "no" (an E01 was opened as a raw disk)
    except OSError:
        return False


def _header(fh) -> tuple[int, bytes]:
    """(offset, bytes) of the current set header: the valid one with the higher sequence number."""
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
            problems.append(f"the set header at {at} is version {version}; only 2 has been seen")
            continue
        if best is None or sequence > best[0]:
            best = (sequence, at, head)
    if best is None:
        raise VhdSetError("; ".join(problems))
    return best[1], best[2]


def _slots(head: bytes):
    """(type, offset, length, GUID) of each used slot of a set header."""
    for at in range(SLOTS_AT, HEADER - SLOT + 1, SLOT):
        kind, offset, length = struct.unpack_from("<III", head, at)
        if kind:
            yield kind, offset, length, head[at + 12:at + 28]


def _name(fh, end: int, offset: int, length: int, what: str) -> str:
    if not 0 < length <= MAX_NAME or length % 2 or offset + length > end:
        raise VhdSetError(f"{what} is named with {length} bytes at {offset}")
    fh.seek(offset)
    try:
        name = fh.read(length).decode("utf-16-le")
    except UnicodeDecodeError:
        raise VhdSetError(f"{what}'s name at {offset} is not UTF-16") from None
    if not NAME.fullmatch(name) or name.strip(". ") != name or ".." in name:
        raise VhdSetError(f"the set names {name!r} as {what}: not a plain .avhdx or .vhdx file name")
    return name


def _end(fh) -> int:
    fh.seek(0, io.SEEK_END)
    return fh.tell()


def current_file(fh) -> str:
    """The name of the file that holds the set's disk now (beside the .vhds)."""
    end = _end(fh)
    at, head = _header(fh)
    named = [(offset, length) for kind, offset, length, _ in _slots(head) if kind == CURRENT]
    if len(named) != 1:
        raise VhdSetError(f"the set header at {at} names {len(named)} current files")
    return _name(fh, end, *named[0], "its current file")


def snapshots(fh) -> list[Snapshot]:
    """The set's snapshots (its checkpoints), each with the .avhdx beside the set that holds it."""
    end = _end(fh)
    _, head = _header(fh)
    out = []
    for kind, offset, length, guid in _slots(head):
        if kind != SNAPSHOT:
            continue
        snapshot_id = str(uuid.UUID(bytes_le=guid)).upper()
        what = f"snapshot {snapshot_id}"
        if length != RECORD or offset + RECORD > end:
            raise VhdSetError(f"{what}: a record of {length} bytes at {offset}")
        fh.seek(offset)
        record = fh.read(RECORD)
        if record[:8] != b"snapshot":
            raise VhdSetError(f"{what}: no snapshot record at {offset}")
        count, = struct.unpack_from("<H", record, 0x0A)
        if count > (RECORD - 0x20) // 32:
            raise VhdSetError(f"{what}: {count} items in a {RECORD}-byte record")
        items = {}
        for at in range(0x20, 0x20 + 32 * count, 32):
            key = record[at:at + 16]
            value_at, value_length = struct.unpack_from("<II", record, at + 16)
            if value_at < 0x20 or value_at + value_length > RECORD:
                raise VhdSetError(f"{what}: an item of {value_length} bytes at {value_at} outside its record")
            items[key] = (offset + value_at, value_length, record[value_at:value_at + value_length])
        if KEY_FILE not in items:
            raise VhdSetError(f"{what}: its record names no file")
        if KEY_ID in items and items[KEY_ID][2] != guid:
            raise VhdSetError(f"{what}: its record is of another snapshot")
        file = _name(fh, end, *items[KEY_FILE][:2], what)
        created = None
        if KEY_CREATED in items and items[KEY_CREATED][1] == 8:
            created = filetime_ns(struct.unpack("<Q", items[KEY_CREATED][2])[0])
        rct = items.get(KEY_RCT, (0, 0, b""))[2].decode("utf-16-le", "replace") or None
        out.append(Snapshot(snapshot_id, created, file, rct))
    return out
