"""VMware VMDK sparse extents (cdexp/vmdk.py).

Files come from tests/vmdkwriter.py; libvmdk (pyvmdk 20260714) read the same files byte for byte as cdexp, and on NGDC
2012 Tracy's VMware-made VM.vmdk (12 GiB) 203 sampled MiB were the same through both (docs/research-log.md).
"""

import gzip
import io
import random
import struct
from pathlib import Path

import pytest

import vmdkwriter as vw
from cdexp import cli, vmdk

FIX = Path(__file__).parent / "fixtures"


def _disk(size=8 << 20) -> bytes:
    assert size >= 4 << 20     # the writes below are inside the first 4 MiB
    rng = random.Random(3)
    disk = bytearray(size)
    disk[1 << 20:(1 << 20) + 200_000] = rng.randbytes(200_000)
    disk[(3 << 20) + 100:(3 << 20) + 70_000] = rng.randbytes(69_900)    # crosses a grain boundary
    disk[-512:] = b"LAST" * 128
    return bytes(disk)


@pytest.mark.parametrize("make", [vw.monolithic_sparse, vw.stream_optimized])
def test_a_sparse_extent_reads_as_the_disk(make):
    disk = _disk()
    image = vmdk.VmdkDisk(io.BytesIO(make(disk, gtes=16)))
    assert image.size == len(disk) and image.read() == disk
    for offset, length in ((0, 10), ((1 << 20) - 7, 5000), ((3 << 20) + 65_000, 70_000), (len(disk) - 600, 600)):
        image.seek(offset)
        assert image.read(length) == disk[offset:offset + length]
    image.seek(len(disk) + 100)
    assert image.read(10) == b""


def test_stream_optimized_with_a_short_last_grain():
    disk = random.Random(5).randbytes(3 * 65536 + 4096)       # the last grain is only 4 KiB of the disk
    image = vmdk.VmdkDisk(io.BytesIO(vw.stream_optimized(disk)))
    assert image.read() == disk and "streamOptimized" in image.describe()


def test_a_file_system_inside_a_vmdk(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    floppy = gzip.decompress((FIX / "floppy-1440.img.gz").read_bytes())
    path = tmp_path / "floppy.vmdk"
    path.write_bytes(vw.monolithic_sparse(floppy))
    cli.main(["info", str(path)])
    assert "VMDK, monolithicSparse" in capsys.readouterr().out
    cli.main(["ls", str(path), "/"])
    assert "README.TXT" in capsys.readouterr().out


def test_a_snapshot_disk_is_refused_not_read_as_zeros():
    """A delta disk's unwritten grains are its parent's: reading them as zeros would be wrong evidence."""
    with pytest.raises(vmdk.VmdkError, match="snapshot"):
        vmdk.VmdkDisk(io.BytesIO(vw.monolithic_sparse(_disk(), parent_cid="1a2b3c4d")))


def test_damaged_extents_are_errors_not_wrong_data():
    disk = _disk()
    good = vw.stream_optimized(disk)
    image = vmdk.VmdkDisk(io.BytesIO(good))
    first = next(g for g in range(image.grains) if image.grain_sector(g) > 1)
    at = image.grain_sector(first) * 512
    wrong_lba = bytearray(good)
    wrong_lba[at:at + 8] = struct.pack("<Q", 999_999)                     # a marker naming another grain
    with pytest.raises(vmdk.VmdkReadError, match="marker"):
        bad = vmdk.VmdkDisk(io.BytesIO(bytes(wrong_lba)))
        bad.seek(first * 65536)
        bad.read(10)
    huge = bytearray(good)
    huge[at + 8:at + 12] = struct.pack("<I", 1 << 30)                     # an impossible compressed size
    with pytest.raises(vmdk.VmdkReadError, match="impossible"):
        bad = vmdk.VmdkDisk(io.BytesIO(bytes(huge)))
        bad.seek(first * 65536)
        bad.read(10)
    sparse = bytearray(vw.monolithic_sparse(disk))
    struct.pack_into("<Q", sparse, 56, 10 ** 9)                            # the grain directory past the end
    with pytest.raises(vmdk.VmdkError, match="grain directory"):
        vmdk.VmdkDisk(io.BytesIO(bytes(sparse)))
    odd = bytearray(vw.monolithic_sparse(disk))
    struct.pack_into("<Q", odd, 20, 100)                                   # a grain size that is not a power of two
    with pytest.raises(vmdk.VmdkError, match="power of two"):
        vmdk.VmdkDisk(io.BytesIO(bytes(odd)))
    with pytest.raises(OSError):
        vmdk.VmdkDisk(io.BytesIO(vw.monolithic_sparse(disk))).seek(-1)


def test_crafted_descriptors_and_directories_stay_cheap():
    """A descriptor line built to make a regex backtrack, and a grain directory whose entries all name one table,
    neither take long nor make one copy of the table per entry (automated security review)."""
    import time

    disk = _disk()
    sparse = bytearray(vw.monolithic_sparse(disk, gtes=16))
    header = vmdk._header(bytes(sparse[:512]))
    line = b"a" + b" " * 60_000 + b"=" + b" " * 60_000 + b'"x'                    # no closing quote
    at = header["desc_off"] * 512
    sparse[at:at + header["desc_size"] * 512] = line[:header["desc_size"] * 512].ljust(header["desc_size"] * 512, b"\0")
    start = time.perf_counter()
    image = vmdk.VmdkDisk(io.BytesIO(bytes(sparse)))
    assert time.perf_counter() - start < 1 and image.descriptor == {}
    one = image.gd[0]
    for i in range(len(image.gd)):
        image.gd[i] = one                                                        # every entry names table 0
    for g in range(0, image.grains, image.gtes):
        image.grain_sector(g)
    assert len(image._tables) == 1
    assert image._table_limit * image.gtes * 4 <= vmdk.TABLE_CACHE_BYTES or image._table_limit == 1


def test_descriptor_settings_are_read():
    image = vmdk.VmdkDisk(io.BytesIO(vw.monolithic_sparse(_disk())))
    assert image.descriptor["createType"] == "monolithicSparse" and image.descriptor["parentCID"] == "ffffffff"
