"""The checksums of Btrfs files' contents (the checksum tree): each sector read is checked, as Linux does, and read from
another copy where the first is wrong. A changed sector was given as it was, with nothing said."""

import errno
import gzip
import io
import json
import struct
from types import SimpleNamespace
from urllib.parse import unquote

import pytest

from cdexp import btrfs, cli, files
from cdexp.btrfs import BtrfsError, BtrfsFS
from cdexp.disk import volumes
from test_btrfs import FIXTURES, _image, _node, _remote_error
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

BIG = bytes(range(256)) * 4096
WRONG = "fail their checksum in every copy there is"


def _open(data, path="/big.bin"):
    fs = BtrfsFS(data if isinstance(data, io.BytesIO) else io.BytesIO(bytes(data)))
    return fs, next(e for e in fs.entries() if e.path == path)


def _place(path="/big.bin", raw=None) -> int:
    """Where a file of one extent begins on the volume."""
    fs, entry = _open(raw or _image(), path)
    fs.open(entry)
    return entry.runs[0][0]


def _harmed(*sectors) -> bytearray:
    data, at = bytearray(_image()), _place()
    for n in sectors:
        data[at + n * 4096 + 7] ^= 1
    return data


def _twice(data, first=None):
    """The volume with its data chunk in two copies, the second as mkfs.btrfs left it, and big.bin of it."""
    from dissect.btrfs.c_btrfs import BTRFS_BLOCK_GROUP

    raw = _image()
    fs, entry = _open(data if isinstance(data, io.BytesIO) else io.BytesIO(bytes(data) + raw))
    chunks = fs.fs._logical_fh
    k = next(k for k, c in enumerate(chunks.chunks) if c.type == 1)
    chunk = chunks.chunks[k]
    stripe, = chunk.stripes
    chunks.chunks[k] = chunk._replace(type=BTRFS_BLOCK_GROUP.DATA | BTRFS_BLOCK_GROUP.DUP, num_stripes=2,
                                      stripes=[stripe, stripe._replace(offset=stripe.offset + len(raw))])
    return fs, entry


def test_sound_contents_have_nothing_to_say():
    fs, entry = _open(_image())
    assert fs.open(entry).read() == BIG and fs.damage_said(entry.ref) == ""
    assert not fs._sectors[entry.ref].unchecked


def test_a_changed_sector_is_given_and_said():
    data = _harmed(3, 200)
    fs, entry = _open(data)
    fh = fs.open(entry)
    fh.seek(4096)
    assert fh.read(8192) == BIG[4096:12288] and fs.damage_said(entry.ref) == ""        # neither is in what was read
    for _ in range(2):                                                                  # and counted once
        got = fs.open(entry).read()
        assert [n for n in range(256) if got[n * 4096:][:4096] != BIG[n * 4096:][:4096]] == [3, 200]
    said = fs.damage_said(entry.ref)
    assert said.startswith(f"2 of the sectors read of this file {WRONG}") and said.count("0x") == 2
    other = next(e for e in fs.entries() if e.path == "/hello.txt")
    fs.open(other).read()
    assert fs.damage_said(other.ref) == ""


@pytest.mark.parametrize("step", [1000, 4096, 70000])
def test_reads_of_any_size(step):
    fs, entry = _open(_harmed(3, 200))
    fh, out = fs.open(entry), b""
    while piece := fh.read(step):
        out += piece
    assert len(out) == len(BIG) and fs.damage_said(entry.ref).startswith("2 of the sectors")


def test_the_second_copy_is_read_where_the_first_is_wrong():
    fs, entry = _twice(_harmed(0, 3, 255))
    assert fs.open(entry).read() == BIG
    said = fs.damage_said(entry.ref)
    assert said.startswith("3 of the sectors read of this file are damaged in the first copy and were read from another")
    assert WRONG not in said


class _Bad(io.BytesIO):
    bad = (0, 0)
    error = staticmethod(lambda: OSError(errno.EIO, "Input/output error"))

    def read(self, n=-1):
        at = self.tell()
        data = super().read(n)
        if at < self.bad[1] and self.bad[0] < at + len(data):
            raise self.error()
        return data


def test_a_first_copy_that_cannot_be_read():
    disk = _Bad(_image() * 2)
    fs, entry = _twice(disk)
    disk.bad = (_place() + 40960, _place() + 45056)
    assert fs.open(entry).read() == BIG and "were read from another" in fs.damage_said(entry.ref)
    disk = _Bad(_image())                                   # with one copy it is an error, as before
    fs, entry = _open(disk)
    disk.bad = (_place(), _place() + 4096)
    with pytest.raises(BtrfsError, match="Input/output error"):
        fs.open(entry).read()


def test_a_source_that_does_not_answer_is_no_damage():
    from cdexp.unread import unanswered

    disk = _Bad(_image() * 2)
    fs, entry = _twice(disk)
    disk.bad, disk.error = (_place(), _place() + 4096), _remote_error
    with pytest.raises(Exception) as caught:
        fs.open(entry).read()
    assert unanswered(caught.value) is not None and fs.damage_said(entry.ref) == ""


def _csum_leaf_harmed(data):
    """A harmless byte changed in every copy of the checksum tree's one block."""
    fs, _ = _open(_image())
    address = fs.fs._open_tree(btrfs.CSUM_TREE).root_offset
    chunk = next(c for c in fs.fs._logical_fh.chunks if c.offset <= address < c.offset + c.length)
    for stripe in chunk.stripes:
        data[stripe.offset + address - chunk.offset + 8000] ^= 1
    return data


def test_checksums_that_cannot_be_trusted_accuse_nothing():
    fs, entry = _open(_csum_leaf_harmed(_harmed(3)))
    assert len(fs.open(entry).read()) == len(BIG)
    said = fs.damage_said(entry.ref)
    assert "256 of the sectors read of this file have no checksum that could be read" in said and WRONG not in said


def test_a_file_written_without_checksums_is_not_said_to_lack_them():
    fs, entry = _open(_csum_leaf_harmed(bytearray(_image())))
    fs._inodes[entry.ref].inode.flags = btrfs.NODATASUM
    assert fs.open(entry).read() == BIG and fs.damage_said(entry.ref) == ""


def test_a_compressed_extent_that_does_not_decode_says_why():
    raw = gzip.open(FIXTURES / "btrfs-zlib.img.gz").read()
    data, at = bytearray(raw), _place(raw=raw)
    data[at:at + 64] = bytes(64)
    fs, entry = _open(data)
    with pytest.raises(BtrfsError, match=WRONG):
        fs.open(entry).read()


def test_the_files_remembered_are_bounded(monkeypatch):
    monkeypatch.setattr(btrfs, "FILES_KEPT", 2)
    fs, entry = _open(_harmed(3))
    fs._sectors.update({n: btrfs._Sectors() for n in (1001, 1002)})
    fs.open(entry).read()
    assert list(fs._sectors) == [1002, entry.ref] and fs.damage_said(entry.ref)


def test_each_kind_of_checksum_has_the_size_the_tree_keeps():
    assert {kind: len(btrfs._checksum(kind, bytes(4096))) for kind in btrfs.CSUM_SIZES} == btrfs.CSUM_SIZES


def test_the_item_that_holds_an_address_is_found_in_a_tree_of_levels():
    from dissect.btrfs import btrfs as module

    nodes = {0x1000: _node(0x1000, 1, [(10, 0x2000), (40, 0x3000)]), 0x2000: _node(0x2000, 0, [10, 20, 30]),
             0x3000: _node(0x3000, 0, [40, 50])}
    chunks = SimpleNamespace(_chunk_offsets=[0x1000], chunks=[SimpleNamespace(offset=0x1000, length=0x100000)])
    tree = module.BTree(SimpleNamespace(node_size=4096, _logical_fh=chunks, _read_node=nodes.__getitem__),
                        root_offset=0x1000)
    for wanted, found in ((5, 10), (10, 10), (19, 10), (39, 30), (40, 40), (99, 50)):
        cursor = tree.cursor()
        assert cursor.search_before(wanted, 255, 0) and cursor.item().key.objectid == found
    cursor = tree.cursor()
    cursor.search_before(39, 255, 0)
    cursor.next()
    assert cursor.item().key.objectid == 40


def test_cat_and_an_export_say_it(env, capsysbinary):  # noqa: F811
    path = env / "changed.img"
    path.write_bytes(_harmed(3))
    cli.main(["cat", str(path), "/big.bin"])
    out, err = capsysbinary.readouterr()
    assert len(out) == len(BIG) and WRONG.encode() in err
    cli.main(["cp", str(path), "/big.bin", "-o", str(env / "out")])
    manifest, = (env / "out").rglob("*manifest*.csv")
    assert WRONG in manifest.read_text(encoding="utf-8")
    vol, = volumes(cli.open_any(str(path)))
    ref = next(e.ref for e in vol.fs.entries() if e.path == "/big.bin")
    row = {"kind": "file", "ref": ref}
    assert files.damage_passed_said(vol, row) == ""         # not read yet
    vol.fs.open(vol.fs.entry(ref)).read()
    assert WRONG in files.damage_passed_said(vol, row)


def test_the_api_says_it_beside_the_bytes_and_in_the_record(server, env):  # noqa: F811
    from cdexp import case

    path = env / "changed.img"
    path.write_bytes(_harmed(255))
    server.json("POST", "/api/disks", {"name": "web01", "url": str(path)}, expect=201)
    label = next(v for v in server.json("GET", "/api/disks/web01")["volumes"] if v["fs_type"])["label"]
    server.wait_job(server.json("POST", vol_url("web01", label, "index"), {}, expect=202)["job"]["id"])
    folder = env / "case"
    case.open_case(cli.CONFIG, folder, "p-1", None)
    answer, body = server.request("GET", vol_url("web01", label, "download", path="/big.bin"))
    assert len(body) == len(BIG) and WRONG in unquote(answer.getheader("X-Cdexp-Damage-Passed"))
    lines = [json.loads(line) for file in folder.rglob("*.jsonl") for line in file.read_text().splitlines()]
    sent, = [line["sent"] for line in lines if line.get("sent")]
    assert WRONG in sent["damage_passed"] and "not_whole" not in sent
    from cdexp import casereport

    row, = casereport._downloads([line for line in lines if line.get("sent")])
    assert row["damage_passed"] == sent["damage_passed"]


def test_a_second_copy_that_is_wrong_too_is_not_called_sound():
    raw, at = _image(), _place()
    other = bytearray(raw)
    other[at + 7] ^= 1
    disk = _Bad(raw + bytes(other))
    fs, entry = _twice(disk)
    disk.bad = (at, at + 4096)
    fs.open(entry).read()
    said = fs.damage_said(entry.ref)            # (the rest of the block the bad sector is in: read from the second copy)
    assert f"1 of the sectors read of this file {WRONG}" in said and hex(next(iter(fs._sectors[entry.ref].unsound))) in said
    assert not set(fs._sectors[entry.ref].unsound) & set(fs._sectors[entry.ref].mended)


@pytest.mark.parametrize("size", [0, 1, 512, 1 << 31])
def test_a_sector_size_btrfs_does_not_have_checks_nothing_and_says_so(size):
    """One made up could have each byte checked by itself, or all of the disk read for one of them."""
    data = bytearray(_image())
    struct.pack_into("<I", data, 0x10090, size)
    fs = BtrfsFS(io.BytesIO(bytes(data)))
    assert any(f"a sector size of {size}, which Btrfs does not have" in line for line in fs.problems)
    entry = next(e for e in fs.entries() if e.path == "/big.bin")
    try:
        fs.open(entry)
    except BtrfsError:
        pass
    assert not fs._sectors
