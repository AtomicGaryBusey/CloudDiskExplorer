"""check-image on a DMG (cdexp/analyses/checks.py _check_udif): the CRC-32s that the image keeps of its own contents,
as `hdiutil verify` compares them. hdiutil called the unchanged fixtures valid (2026-12-27)."""

import io
import json
import plistlib
import struct
import types
import zlib
from pathlib import Path

import pytest

from cdexp import cli, imagesample, ops, udif

from test_dmg import sparse_dir  # noqa: F401 (fixture)
from test_gui import env, server  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"
NAMES = ["hfs-zlib", "hfs-adc", "hfs-bzip2", "apfs-lzfse", "apfs-lzma"]
HFS = 4                 # the fixtures' partition with the file system, counted from 0
OPTS = types.SimpleNamespace(sample=None, seed=None, resume=False)


def _data(name="hfs-zlib") -> bytearray:
    return bytearray((FIXTURES / f"dmg-{name}.dmg").read_bytes())


def _check(data, log=lambda *_: None):
    result = ops.run_check_image(udif.UdifDisk(io.BytesIO(bytes(data))), OPTS, log)
    return result.summary, list(result.rows)


def _with_table(data, number, change) -> bytes:
    """The image with one chunk table changed, and the master checksum left as it was."""
    koly = data[-512:]
    at, length = struct.unpack_from(">QQ", koly, 0xD8)
    plist = plistlib.loads(bytes(data[at:at + length]))
    entry = plist["resource-fork"]["blkx"][number]
    mish = bytearray(entry["Data"])
    change(mish)
    entry["Data"] = bytes(mish)
    xml = plistlib.dumps(plist)
    struct.pack_into(">QQ", koly, 0xD8, at, len(xml))
    return bytes(data[:at]) + xml + bytes(koly)


@pytest.mark.parametrize("name", NAMES)
def test_an_unchanged_image_verifies(name, env, capsys):  # noqa: F811
    cli.main(["check-image", str(FIXTURES / f"dmg-{name}.dmg"), "--json"])
    out = json.loads(capsys.readouterr().out)
    assert out["verified"] is True and out["findings"] == [] and out["damaged chunks"] == 0
    assert out["partition checksums"] == "8 of 8 match" and out["master checksum"] == "matches"
    assert out["data fork checksum"] == "not stored in the image" and out["bytes marked ignored"] > 0


def test_a_segmented_image_verifies(sparse_dir):  # noqa: F811
    with_parts = cli.open_any(str(sparse_dir / "segmented.dmg"))
    summary = ops.run_check_image(with_parts, OPTS, lambda *_: None).summary
    assert summary["verified"] is True and summary["master checksum"] == "matches"


def test_a_chunk_that_does_not_decompress_is_named_with_its_files(env, tmp_path, capsys):  # noqa: F811
    data = _data()
    chunk = max((c for c in udif.UdifDisk(io.BytesIO(bytes(data))).chunks if c.kind == udif.ZLIB), key=lambda c: c.length)
    for at in range(chunk.offset + chunk.length // 2, chunk.offset + chunk.length // 2 + 64):
        data[at] ^= 0xFF
    path = tmp_path / "hurt.dmg"
    path.write_bytes(data)
    cli.main(["index", str(path), "-v", "0"])
    capsys.readouterr()
    with pytest.raises(SystemExit, match="did not verify"):
        cli.main(["check-image", str(path), "--json"])
    out = json.loads(capsys.readouterr().out)
    assert out["verified"] is False and out["damaged chunks"] == 1
    (row,) = out["findings"]
    assert (row["offset"], row["length"]) == (chunk.sector * 512, chunk.sectors * 512)
    assert row["what"].startswith("damaged chunk: ") and "random.bin" in row["files"]
    assert "not checked: not all of its data could be read" in out["partition checksums"]
    assert out["partition checksums"].startswith("7 of 8 match")


def test_other_contents_that_decompress_differ_from_the_checksum():
    """A stored (raw) chunk has nothing of its own that would show a changed byte."""
    data = _data()
    disk = udif.UdifDisk(io.BytesIO(bytes(data)))
    small = disk.tables[0].chunks[0]            # the protective MBR: its zlib data put back changed, at the same length
    raw = bytearray(disk.chunk_bytes(small))
    raw[0] ^= 1
    packed = zlib.compress(bytes(raw), 9)
    assert len(packed) <= small.length + 8
    at, _ = struct.unpack_from(">QQ", data, len(data) - 512 + 0xD8)

    def change(mish):
        struct.pack_into(">QQ", mish, 0xCC + 24, at - struct.unpack_from(">Q", mish, 0x18)[0], len(packed))

    koly = data[-512:]
    xml_at, xml_len = struct.unpack_from(">QQ", koly, 0xD8)
    struct.pack_into(">QQ", koly, 0xD8, xml_at + len(packed), xml_len)
    moved = data[:at] + packed + data[at:-512] + koly
    summary, rows = _check(_with_table(moved, 0, change))
    assert summary["verified"] is False and summary["damaged chunks"] == 0
    assert summary["partition checksums"].startswith("7 of 8 match (partition 1 (")
    assert f"DIFFERS (stored {disk.tables[0].stored[1]:08x}, computed {zlib.crc32(bytes(raw)):08x})" in summary["partition checksums"]
    (row,) = rows
    assert (row["offset"], row["length"]) == (0, 512) and "differs from the one stored with it" in row["what"]


def test_a_changed_table_differs_from_the_trailer():
    """The partition's stored CRC-32 changed: it differs from the data, and the trailer's from the tables'."""
    def change(mish):
        mish[0x48] ^= 1

    summary, rows = _check(_with_table(_data(), HFS, change))
    assert summary["verified"] is False and summary["master checksum"].startswith("DIFFERS (stored ")
    assert [r["what"] for r in rows if "trailer" in r["what"]] == [
        "the CRC-32 of the partitions' checksums differs from the one in the image's trailer"]


@pytest.mark.parametrize("kind, words", [(0, "not stored in the image"), (4, "not checked: its type is 4, not CRC-32")])
def test_a_partition_with_no_crc32_is_not_verified(kind, words):
    summary, rows = _check(_with_table(_data(), HFS, lambda mish: struct.pack_into(">I", mish, 0x40, kind)))
    assert summary["verified"] is False and rows == []
    assert summary["partition checksums"].startswith("7 of 8 match") and words in summary["partition checksums"]
    assert summary["master checksum"] == "not checked: not every partition has a CRC-32"


def test_a_master_checksum_of_another_type_is_not_verified():
    data = _data()
    struct.pack_into(">I", data, len(data) - 512 + 0x160, 4)
    summary, rows = _check(data)
    assert summary["master checksum"] == "not checked: its type is 4, not CRC-32"
    assert summary["partition checksums"] == "8 of 8 match" and summary["verified"] is False and rows == []


def test_an_image_that_keeps_no_checksum_is_not_verified():
    disk = udif.UdifDisk(io.BytesIO(bytes(_data())))
    disk.master_stored = (0, 0)
    for table in disk.tables:
        table.stored = (0, 0)
    summary = ops.run_check_image(disk, OPTS, lambda *_: None).summary
    assert summary["master checksum"] == "not stored in the image" and summary["damaged chunks"] == 0
    assert summary["partition checksums"].startswith("0 of 8 match") and summary["verified"] is False


def test_the_data_forks_checksum():
    data = _data()
    start, length = struct.unpack_from(">QQ", data, len(data) - 512 + 0x18)
    right = zlib.crc32(data[start:start + length])
    struct.pack_into(">III", data, len(data) - 512 + 0x50, udif.CRC32, 32, right)
    summary, _ = _check(data)
    assert summary["data fork checksum"] == "matches" and summary["verified"] is True
    struct.pack_into(">I", data, len(data) - 512 + 0x58, right ^ 1)
    summary, rows = _check(data)
    assert summary["data fork checksum"].startswith("DIFFERS") and summary["verified"] is False and len(rows) == 1
    struct.pack_into(">Q", data, len(data) - 512 + 0x20, 1 << 40)       # a length past the file's end
    summary, _ = _check(data)
    assert summary["data fork checksum"].startswith("not checked: not all") and summary["verified"] is False


def test_zeros_are_summed_without_being_built():
    for crc in (0, 1, 0xDEADBEEF):
        for count in (0, 1, 7, 512, 99_999):
            assert udif.crc32_of_zeros(crc, count) == zlib.crc32(bytes(count), crc)
    huge = 1 << 62
    assert udif.crc32_of_zeros(udif.crc32_of_zeros(5, huge), huge) == udif.crc32_of_zeros(5, 2 * huge)


def test_a_source_that_does_not_answer_is_not_the_images_damage():
    from cdexp.blob import RemoteError

    disk = udif.UdifDisk(io.BytesIO(bytes(_data())))

    class Silent:
        def seek(self, *_):
            return 0

        def read(self, *_):
            raise RemoteError("no answer")

        def close(self):
            pass

    disk.fh = Silent()
    with pytest.raises(RemoteError):
        ops.run_check_image(disk, OPTS, lambda *_: None)


def test_no_sample_of_a_dmg():
    disk = udif.UdifDisk(io.BytesIO(bytes(_data())))
    with pytest.raises(imagesample.SampleError, match="none for a chunk: run without --sample"):
        imagesample.chunks_of(disk)


def test_info_and_the_gui_offer_the_check(env, server, capsys):  # noqa: F811
    path = str(FIXTURES / "dmg-hfs-zlib.dmg")
    cli.main(["info", path])
    assert "of 8 of its 8 partitions; check-image compares them" in capsys.readouterr().out
    assert "check-image-dmg" in server.json("GET", "/api/info")["features"]
    server.json("POST", "/api/disks", {"name": "mac", "url": path}, expect=201)
    facts = server.json("GET", "/api/disks/mac")["evidence"]
    assert [f["key"] for f in facts] == ["stored checksums"]
    job = server.json("POST", "/api/disks/mac/analysis/check-image", {}, expect=202)["job"]
    job = server.wait_job(job["id"], timeout=60)
    assert job["status"] == "done", job["message"]
    assert server.json("GET", f"/api/jobs/{job['id']}/result?offset=0&limit=10")["summary"]["verified"] is True
