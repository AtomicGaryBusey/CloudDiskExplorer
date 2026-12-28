"""`cdexp check-volume` on Btrfs (btrfscheck.py). Volumes that Linux wrote have nothing wrong; what is damaged in a copy of
one is found, as `btrfs scrub` of Linux 6.8 found it in the same images (2026-12-28: the same sectors, blocks and file)."""

import gzip
import io
import json
import lzma
import struct
from types import SimpleNamespace

import pytest

from cdexp import blob, btrfs, btrfscheck, cli
from cdexp.btrfs import BtrfsFS
from test_btrfs import FIXTURES
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)


def _image(name="btrfs-check.img.xz") -> bytearray:
    return bytearray((lzma if name.endswith(".xz") else gzip).open(FIXTURES / name).read())


def _checker(data, integrity=True, fh=None, **more):
    fs = BtrfsFS(io.BytesIO(bytes(data)))
    return btrfscheck._Check(fs, fh or io.BytesIO(bytes(data)), len(data), lambda message: None, integrity, **more)


def _found(data, integrity=True, **more):
    findings, coverage = _checker(data, integrity, **more).run_all()
    return [(f["check"], f["detail"]) for f in findings], coverage, findings


def _leaf(data, tree=256, n=0) -> list[int]:
    """Where the copies of a leaf of a tree lie."""
    check, met = _checker(data, False), []
    held = check.leaf
    check.leaf = lambda t, name, address, *rest: (met.append((t, address)), held(t, name, address, *rest))
    check.run_all()
    address = [a for t, a in met if t == tree][n]
    return [place for _, place, _, _ in check.places(check.chunk(address), address)]


def _patch(data, places, at, new, size=4096) -> None:
    """Change a tree block and give it a right checksum, as whoever crafts a volume can."""
    for place in places:
        data[place + at:place + at + len(new)] = new
        data[place:place + 4] = btrfs._checksum(0, bytes(data[place + 32:place + size]))


def _numbers(data) -> int:
    fs = BtrfsFS(io.BytesIO(bytes(data)))
    entry = next(e for e in fs.entries() if e.path == "/numbers.txt")
    fs.open(entry)
    return entry.runs[0][0]


@pytest.mark.parametrize("name", ["btrfs-check.img.xz", "btrfs-plain.img.gz", "btrfs-lzo.img.gz", "btrfs-zstd.img.gz",
                                  "btrfs-snapper.img.gz", "btrfs-subvols.img.gz", "btrfs-nodatacow.img.gz",
                                  "kernel-btrfs.img.xz", "xattrs-btrfs.img.xz"])
def test_volumes_that_linux_wrote_have_nothing_wrong(name):
    found, coverage, _ = _found(_image(name))
    assert found == [] and coverage["superblocks"].endswith("copies checked")
    if name == "btrfs-check.img.xz":        # as scrub counted: 95 blocks, 113 sectors; and the log's 2 and 11
        assert coverage["tree blocks"] == "97 in 12 trees, 194 copies checked"
        assert coverage["data"].startswith("124 sector(s) of 4096 bytes checked, 0 ") and "log tree" in coverage
    if name == "btrfs-nodatacow.img.gz":
        assert coverage["files without checksums"].startswith("2 (nodatacow")


def test_what_scrub_finds():
    """Two runs of sectors in one file, the second copy of one block, and both copies of another."""
    data = _image()
    at = _numbers(data)
    for n in (3, 4, 9):
        data[at + n * 4096 + 5] ^= 1
    second, both = _leaf(data, n=2)[1], _leaf(data, n=5)
    data[second + 3000] ^= 1
    for place in both:
        data[place + 3000] ^= 1
    found, coverage, findings = _found(data)
    assert [check for check, _ in found] == ["tree-block", "tree-block", "data", "data", "not checked"]
    assert f"the copy at byte {second} of the volume: its checksum is wrong. Another copy of it is sound" in found[0][1]
    assert all(f"byte {place} " in found[1][1] for place in both) and "There is no sound copy" in found[1][1]
    assert [f["path"] for f in findings[2:4]] == ["/numbers.txt"] * 2
    assert "2 sector(s)" in found[2][1] and "from byte 12288 of the file" in found[2][1]
    assert "1 sector(s)" in found[3][1] and "from byte 36864 of the file" in found[3][1]
    assert "124 sector(s)" in coverage["data"] and "3 with a copy" in coverage["data"]
    # the data is read only where it is asked for, and it is said that it was not
    found, coverage, _ = _found(data, False)
    assert "data" not in [check for check, _ in found] and coverage["data"].startswith("not checked (--integrity): 507904 bytes")


def test_a_file_in_a_compressed_extent_is_named():
    data = _image("btrfs-zlib.img.gz")
    fs = BtrfsFS(io.BytesIO(bytes(data)))
    entry = next(e for e in fs.entries() if e.path == "/big.bin")
    fs.open(entry)
    data[entry.runs[-1][0] + 1] ^= 1
    _, _, findings = _found(data)
    assert [f["path"] for f in findings] == ["/big.bin"] and "in a compressed part of the file" in findings[0]["detail"]


def test_the_superblocks_copies():
    clean, at = _image(), btrfscheck.COPIES[1]
    assert clean[96:104] == bytes(8) and clean[btrfscheck.COPIES[0] + 96:][:8] != clean[at + 96:at + 104]
    for change, said in (((72, struct.pack("<Q", 5)), "differs from the first: it is of generation 5, and the first of"),
                         ((300, b"other label"), "differs from the first"), ((48, bytes(8)), "it says that it belongs at byte 0"),
                         ((64, bytes(8)), "what is there is not one")):
        data = bytearray(clean)
        _patch(data, [at], *change)
        assert [said in detail for check, detail in _found(data)[0] if check == "superblock"][0]
    data = bytearray(clean)
    data[at + 300] ^= 1
    (check, detail), = _found(data)[0]
    assert check == "superblock" and "its checksum is wrong" in detail


@pytest.mark.parametrize("at,new,said", [
    (100, b"\3", "it is of level 3, and level 0 was due"), (96, struct.pack("<I", 5000), "it counts 5000 items"),
    (96, bytes(4), "it holds no items"), (101, bytes(17), "its first key is not the one that leads to it"),
    (101 + 25, bytes(17), "its keys are out of order"), (101 + 17, struct.pack("<I", 4000), "item 0 lies past its end")])
def test_a_block_with_a_right_checksum_that_cannot_be(at, new, said):
    data = _image()
    _patch(data, _leaf(data, n=3), at, new)
    found = [detail for check, detail in _found(data)[0] if check == "pointer"]
    assert len(found) == 1 and said in found[0]


def test_a_block_that_is_named_where_the_volume_has_none():
    data = _image()
    for leaf in range(2):
        data_root = _leaf(data, 1, leaf)
        raw = bytes(data[data_root[0]:data_root[0] + 4096])
        n = next((n for n in range(96) if btrfscheck.KEY.unpack_from(raw, 101 + n * 25)[:2] == (7, 132)), None)
        if n is not None:
            break
    item = 101 + struct.unpack_from("<I", raw, 101 + n * 25 + 17)[0]
    _patch(data, data_root, item + 176, struct.pack("<Q", 1 << 50))
    found = _found(data)[0]
    assert [c for c, _ in found] == ["pointer", "not checked"] and "the checksum tree names a block" in found[0][1]


class _Fails(io.BytesIO):
    def __init__(self, data, at, error):
        super().__init__(bytes(data))
        self.bad, self.error = at, error

    def read(self, size=-1):
        if self.tell() <= self.bad < self.tell() + size:
            raise self.error
        return super().read(size)


def test_a_sector_that_cannot_be_read_and_one_nobody_read():
    data = _image()
    at = _numbers(data) + 2 * 4096
    # the volume's own stream fails there; each copy is read through the chunk's, so the reader gets it too
    fh = _Fails(data, at + 100, OSError("bad sector"))
    check = btrfscheck._Check(BtrfsFS(fh), fh, len(data), lambda message: None, True)
    findings, _ = check.run_all()
    assert [f["path"] for f in findings] == ["/numbers.txt"] and "cannot be read" in findings[0]["detail"]
    fh = _Fails(data, at + 100, blob.RemoteError("the source is gone"))
    with pytest.raises(blob.RemoteError):
        btrfscheck._Check(BtrfsFS(fh), fh, len(data), lambda message: None, True).run_all()
    data[at:at + 4096] = bytes(4096)
    (_, detail), = _found(data, never=lambda place, size: size if place == at else 0)[0]
    assert "was never read by whoever made this image" in detail


def test_what_is_past_a_limit_is_said(monkeypatch):
    data = _image()
    at = _numbers(data)
    for n in (1, 3, 5):
        data[at + n * 4096] ^= 1
    monkeypatch.setattr(btrfscheck, "MAX_FINDINGS", 1)
    assert [d for c, d in _found(data)[0]][-1] == "2 more finding(s) of this kind"
    monkeypatch.setattr(btrfscheck, "MAX_WRONG", 2)
    assert "1 more run(s) of sectors that fail are not listed" in _found(data)[0][1][1]
    monkeypatch.setattr(btrfscheck, "MAX_TREE_BLOCKS", 20)
    found, coverage, _ = _found(_image())
    assert found[0][0] == "limit" and coverage["tree blocks"].startswith("20 in ")


def test_checksums_of_more_data_than_there_is_room_for():
    check = _checker(_image())
    check.data_read = 2 * check.size + 1
    check.data(check.logical.chunks[0].offset, bytes(4), False)
    assert check.data_stopped and check.findings[0]["check"] == "limit"


def test_a_chunk_that_names_more_copies_than_there_can_be():
    """A crafted chunk can name thousands: each block and sector was read in all of them, and counted as read once."""
    data = _image()
    check = _checker(data)
    chunks = check.logical.chunks
    for k, chunk in enumerate(chunks):
        chunks[k] = chunk._replace(stripes=chunk.stripes * 50, num_stripes=50 * len(chunk.stripes))
    findings, _ = check.run_all()
    assert check.copies == 2 * 97 and check.data_read == 124 * 4096
    crowded = [f["detail"] for f in findings if "copies, where its profile has" in f["detail"]]
    assert len(crowded) == len({c.offset for c in chunks} & check.crowded) >= 2
    assert all(len(btrfs._other_places(chunk, chunk.offset)) <= 1 for chunk in chunks)     # a read's too


def test_a_volume_whose_checksums_are_not_known():
    fs = SimpleNamespace(fs=SimpleNamespace(sb=SimpleNamespace(csum_type=9, nodesize=4096), sector_size=4096, _logical_fh=None))
    with pytest.raises(btrfscheck.BtrfsCheckError, match="checksum type 9 is not known"):
        btrfscheck._Check(fs, None, 0, print)


def test_the_command_and_the_api(server, env, capsys):  # noqa: F811
    data = _image()
    data[_numbers(data) + 5] ^= 1
    path = env / "check.img"
    path.write_bytes(data)
    cli.main(["check-volume", str(path), "--integrity"])
    out = capsys.readouterr().out
    assert "[data] inconsistent: /numbers.txt" in out and "124 sector(s)" in out
    cli.main(["check-volume", str(path), "--json"])
    assert json.loads(capsys.readouterr().out)["findings"] == []
    with pytest.raises(SystemExit, match="none of the NTFS and ReFS options but --integrity"):
        cli.main(["check-volume", str(path), "--ram-slack"])
    server.json("POST", "/api/disks", {"name": "web01", "url": str(path)}, expect=201)
    label = next(v for v in server.json("GET", "/api/disks/web01")["volumes"] if v["fs_type"])["label"]
    server.wait_job(server.json("POST", vol_url("web01", label, "index"), {}, expect=202)["job"]["id"])
    job = server.json("POST", vol_url("web01", label, "analysis/check-volume"), {"integrity": True}, expect=202)["job"]
    server.wait_job(job["id"])
    rows = server.json("GET", f"/api/jobs/{job['id']}/result")["rows"]
    assert [(r["check"], r["path"]) for r in rows] == [("data", "/numbers.txt")]
    assert "check-volume-btrfs" in server.json("GET", "/api/info")["features"]
