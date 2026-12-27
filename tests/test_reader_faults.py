"""A volume whose reader fails on it does not keep the disk's other volumes from being listed (disk.detect_filesystem)."""

import gzip
import io
import struct
from pathlib import Path

import pytest

from cdexp import disk
from cdexp.blob import RemoteError
from test_ntfs_damage import BadDisk

FIXTURES = Path(__file__).parent / "fixtures"
MAGIC = struct.pack("<I", 0x19540119)                   # UFS2's, at byte 1372 of each copy of its superblock


def _two(first: bytes, second: bytes) -> bytes:
    """A disk with an MBR and the two volumes, each at a MiB."""
    start = 2048
    head, body, entries = bytearray(start * 512), b"", []
    for volume in (first, second):
        size = -(-len(volume) // (1 << 20)) * 2048
        entries.append((start, size))
        body += volume.ljust(size * 512, b"\0")
        start += size
    for n, (at, size) in enumerate(entries):
        struct.pack_into("<B3sB3sII", head, 446 + 16 * n, 0, b"\0\2\0", 0x83, b"\0\2\0", at, size)
    head[510:512] = b"\x55\xaa"
    return bytes(head) + body


def _ufs(field: int, value: bytes = bytes(4)) -> bytes:
    raw = bytearray(gzip.decompress((FIXTURES / "ufs2.img.gz").read_bytes()))
    at = raw.find(MAGIC)
    while at >= 0:                                      # in each copy too, or the volume opens by one
        raw[at - 1372 + field:at - 1372 + field + 4] = value
        at = raw.find(MAGIC, at + 1)
    return bytes(raw)


@pytest.mark.parametrize("field", [120, 184])           # inodes in a block, and in a group: divided by
def test_a_zero_in_a_ufs_superblock_does_not_stop_the_listing(field):
    good = gzip.decompress((FIXTURES / "f2fs-default.img.gz").read_bytes())
    vols = disk.volumes(BadDisk(_two(_ufs(field), good)))
    assert vols[-1].fs_type == "f2fs" and len(list(vols[-1].fs.entries())) > 3
    said = f"{vols[0].description} {list(getattr(vols[0].fs, 'problems', None) or [])}"
    if vols[0].fs is not None:
        list(vols[0].fs.entries())
        said += str(vols[0].fs.unreadable)
    assert {120: "it gives 0 inodes in a block", 184: "it gives 0 inodes in a cylinder group"}[field] in said


def test_a_fault_of_any_reader_is_said_of_its_volume(monkeypatch):
    from cdexp import ufs

    def broken(fh):
        raise KeyError("of its own")

    monkeypatch.setattr(ufs, "is_ffs", broken)
    fh = disk.SubFile(io.BytesIO(bytes(1 << 20)), 0, 1 << 20)
    assert disk.detect_filesystem(fh) == (None, None)
    assert fh.cdexp_unreadable == "its reader failed on what this volume holds (KeyError: 'of its own')"

    def away(fh):
        raise ValueError("a parser's words") from RemoteError("no answer")

    monkeypatch.setattr(ufs, "is_ffs", away)
    with pytest.raises(ValueError):
        disk.detect_filesystem(disk.SubFile(io.BytesIO(bytes(1 << 20)), 0, 1 << 20))
