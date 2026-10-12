"""Storage Spaces reassembly against a synthetic pool built in the on-disk format azvhd reads.

The real-disk check (two Azure data disks, a 2-column simple space with BitLocker inside, files
verified against Windows' SHA-256) is in docs/findings/storage-spaces.md; this test guards the
reader without Azure: it stripes a known disk image across two sparse "member" files.
"""

import gzip
import hashlib
import shutil
import struct
from pathlib import Path

import pytest

from azvhd import spaces
from azvhd.disk import SubFile

UNIT = spaces.UNIT
FIX = Path(__file__).parent / "fixtures"


def _v(value: int) -> bytes:
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big") if value else b""
    return bytes([len(raw)]) + raw


def _records(entries: list[bytes]) -> bytes:
    out, number = bytearray(), 8
    for data in entries:
        parts = [data[i : i + 48].ljust(48, b"\x00") for i in range(0, len(data), 48)]
        first = number
        for index, part in enumerate(parts):
            out += b"SDBB" + struct.pack(">IIHH", number, first, index, len(parts)) + part
            number += 1
    return bytes(out)


def _metadata(guid: bytes, disk_guids: dict, space_name: str, size: int, slab: int, slabs: list) -> bytes:
    entries = []
    for disk_id, disk_guid in disk_guids.items():
        entries.append(b"\x02\x08" + bytes(6) + _v(disk_id) + b"\x01\x01" + disk_guid + bytes(8))
    name = space_name.encode("utf-16-be")
    entries.append(b"\x03\x0f" + bytes(6) + b"\x01\x05" + _v(2) + bytes(16) + struct.pack(">H", len(space_name))
                   + name + bytes(5) + b"\x02" + _v(size) + b"\x00\x02" + _v(slab) + bytes(8))
    for virtual_units, column, disk_id, physical_units in slabs:
        fields = [21, 0, 2, 0, 0, 4, 5, virtual_units, column, 0, 0xFFFFFFFF, disk_id, physical_units, 0, 0, 0]
        entries.append(b"\x04" + b"".join(_v(f) for f in fields))
    meta = bytearray(1 << 20)
    meta[0:8] = b"SPACEDB "
    meta[0x30:0x40] = guid
    meta[4096:4100] = b"SDBC"
    records = _records(entries)
    meta[4608 : 4608 + len(records)] = records
    return bytes(meta)


@pytest.fixture(scope="module")
def pool(tmp_path_factory):
    return build_pool(tmp_path_factory.mktemp("spaces"))


def build_pool(work: Path):
    """Stripe the multi-fs fixture across two member files in `work`: ({disk id: path}, original bytes)."""
    image = work / "virtual.img"
    with gzip.open(FIX / "multi-fs.img.gz") as src, open(image, "wb") as dst:
        shutil.copyfileobj(src, dst)
    data = image.read_bytes()
    interleave, columns, slab = 65536, 2, UNIT
    size = len(data) + (-len(data)) % (columns * slab)
    guids = {1: b"\x11" * 16, 2: b"\x22" * 16}
    rows = size // (columns * slab)
    slabs = [(row * columns * slab // UNIT, col, col + 1, 1 + row) for row in range(rows) for col in range(columns)]
    members = {}
    for disk_id, guid in guids.items():
        path = work / f"member{disk_id}.bin"
        with open(path, "wb") as f:
            f.write(_metadata(guid, guids, "TestStripe", size, slab, slabs))
            f.truncate((rows + 3) * UNIT)
        members[disk_id] = path
    handles = {d: open(p, "r+b") for d, p in members.items()}
    for offset in range(0, len(data), interleave):
        row, within = divmod(offset, columns * slab)
        unit = within // interleave
        column = unit % columns
        physical = (1 + row + spaces.DATA_START_UNITS) * UNIT + (unit // columns) * interleave
        handles[column + 1].seek(physical)
        handles[column + 1].write(data[offset : offset + interleave])
    for h in handles.values():
        h.close()
    return members, data


def _members(paths):
    out = []
    for p in paths:
        f = open(p, "rb")
        size = p.stat().st_size
        out.append(spaces.parse_member(SubFile(f, 0, size)))
    return out


def test_reassembled_space_matches_original(pool):
    paths, data = pool
    vdisk = spaces.assemble(_members(paths.values()), "TestStripe")
    assert vdisk.interleave == 65536 and vdisk.columns == 2
    vdisk.seek(0)
    assert hashlib.sha256(vdisk.read(len(data))).hexdigest() == hashlib.sha256(data).hexdigest()


def test_member_order_does_not_matter(pool):
    paths, data = pool
    vdisk = spaces.assemble(_members(reversed(list(paths.values()))), None)
    vdisk.seek(len(data) - 4096)
    assert vdisk.read(4096) == data[-4096:]


def test_missing_member_is_reported(pool):
    paths, _ = pool
    with pytest.raises(spaces.SpacesError, match="missing"):
        spaces.assemble(_members([paths[1]]), "TestStripe")


def test_unknown_space_name_is_reported(pool):
    paths, _ = pool
    with pytest.raises(spaces.SpacesError, match="no storage space"):
        spaces.assemble(_members(paths.values()), "Nope")
