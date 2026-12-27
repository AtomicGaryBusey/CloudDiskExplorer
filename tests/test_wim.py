"""WIM files that Windows' DISM made, against what Windows said of the files in them (tests/fixtures/make-wim.ps1)."""

from __future__ import annotations

import hashlib
import io
import json
import random
import struct
import tarfile
import time
from pathlib import Path

import pytest

from cdexp import cli
from cdexp.archive import ArchiveError, open_archive, wim
from cdexp.archive.check import check

FIXTURE = Path(__file__).parent / "fixtures" / "wim-dism.tar.xz"
IMAGES = {"none.wim": ["first"], "fast.wim": ["first"], "max.wim": ["first"], "two.wim": ["first", "second"],
          "left.wim": ["second"], "split.swm": ["split"]}


@pytest.fixture(scope="module")
def made() -> dict[str, bytes]:
    with tarfile.open(FIXTURE) as t:
        return {m.name: t.extractfile(m).read() for m in t.getmembers()}


@pytest.fixture(scope="module")
def said(made) -> dict:
    return json.loads(made["wim-files.json"].decode("utf-8-sig"))


def _open(data: bytes):
    return open_archive(io.BytesIO(data))


def _filetime(ns: int) -> int:
    return ns // 100 + 116444736000000000


@pytest.mark.parametrize("name", IMAGES)
def test_every_file_is_as_windows_had_it(made, said, name):
    fs = _open(made[name])
    got = {m.path: m for m in fs.entries()}
    assert fs.kind == "wim" and not fs.problems
    apart = 0
    for number, image in enumerate(IMAGES[name], 1):
        top = f"/{number}" if len(IMAGES[name]) > 1 else ""
        for want in said[image]:
            path = want["path"]
            m = got.pop(top + path)
            assert (m.kind == "dir") == (want["dir"] and path != "/junction") and m.attributes == want["attributes"], path
            # Windows lists a hard link, and a folder just written to, with times that NTFS brings up to date later
            if path == "/folder/hard link.txt":
                same = got.get(top + "/text.txt") or next(e for e in fs.entries() if e.path == top + "/text.txt")
                assert (m.mtime, m.btime, m.info["links"]) == (same.mtime, same.btime, same.info["links"])
            elif not (path == "/folder" and image != "first"):
                assert (_filetime(m.btime), _filetime(m.mtime)) == (want["created"], want["written"]), path
            for stream, size in want["streams"].items():
                s = got.pop(f"{top}{path}:{stream}")
                assert (s.kind, s.size) == ("file", size) and (s.info.get("split") or len(fs.open(s).read()) == size)
            if m.info.get("split"):
                apart += 1
                with pytest.raises(ArchiveError, match="not in this file, part 1 of a set of 2"):
                    fs.open(m)
            elif "sha256" in want:
                assert (hashlib.sha256(fs.open(m).read()).hexdigest(), m.size) == (want["sha256"], want["size"]), path
        # (PowerShell 5.1 does not list a folder's streams)
        stream = got.pop(f"{top}/folder:on a folder")
        assert stream.info.get("split") or fs.open(stream).read() == b"a stream of a folder\r\n"
        if len(IMAGES[name]) > 1:
            assert got.pop(top).info["note"] == f"image {number}, {image!r}"
    assert apart == (3 if name == "split.swm" else 0)
    assert all(p.startswith("/" + wim.UNREFERENCED) for p in got) and bool(got) == (name == "left.wim")


def test_links_say_where_they_lead(made):
    fs = _open(made["max.wim"])
    links = {m.path: m.link for m in fs.entries() if m.kind == "symlink"}
    assert links["/link.txt"] == "folder\\random.bin" and links["/junction"]== "C:\\folder\\deeper"   # (DISM's own change)


def test_what_a_deleted_image_left_is_listed(made, said):
    """DISM takes the image out and leaves its data in the file."""
    fs = _open(made["left.wim"])
    left = [m for m in fs.entries() if m.path.startswith("/" + wim.UNREFERENCED) and m.kind == "file"]
    gone = next(f for f in said["first"] if f["path"] == "/folder/random.bin")
    assert gone["sha256"] in {hashlib.sha256(fs.open(m).read()).hexdigest() for m in left}
    assert all(m.name == m.info["sha1"] and "its name is not in the WIM" in m.info["note"] for m in left)


def test_a_read_in_the_middle_costs_its_chunks_only(made):
    for name in ("fast.wim", "max.wim"):
        fs = _open(made[name])
        stream = fs.open(fs.lookup("/text.txt"))
        whole = stream.read()
        done, unpack = [], stream.decompress
        stream.decompress, stream._cache = lambda raw, size: done.append(size) or unpack(raw, size), None
        stream.seek(200_000)
        assert stream.read(100) == whole[200_000:200_100] and len(done) == 1


def test_the_recorded_sha1s_are_checked(made):
    data = made["max.wim"]
    rows = list(check(_open(data)))
    assert {r["status"] for r in rows} == {"ok"} and sum(r["detail"] == "SHA-1 matches" for r in rows) > 8
    fs = _open(data)
    at = fs.blobs[bytes.fromhex(fs.lookup("/folder/random.bin").info["sha1"])].offset
    bad = data[:at] + bytes([data[at] ^ 1]) + data[at + 1:]
    assert [(r["path"], r["detail"]) for r in check(_open(bad)) if r["status"] == "bad"] == \
        [("/folder/random.bin", "its data does not have the SHA-1 that the WIM records")]


def test_what_is_not_read_is_refused_by_name(made):
    with pytest.raises(ArchiveError, match="compressed with LZMS"):
        _open(made["solid.esd"])
    second = _open(made["split2.swm"])          # its data is listed, by its SHA-1
    assert len(second.members()) == 3 and "the list of files is in the first part" in second.problems[0]
    assert all(second.verify(m) == (True, "SHA-1 matches") and "were not all read" in m.info["note"] for m in second.members())
    with pytest.raises(ArchiveError, match="where its data is cannot be read"):
        _open(made["max.wim"][:30_000])
    wide = bytearray(made["max.wim"])
    struct.pack_into("<I", wide, 20, 1 << 20)
    fs = _open(bytes(wide))
    assert all("were not all read" in m.info["note"] for m in fs.members())
    assert "chunks of 1048576 bytes is not decompressed" in fs.problems[0]


# -- crafted metadata ----------------------------------------------------------------------------------------


def _dentry(name: str, below: int = 0, attributes: int = 0x20, extra: int = 0, sha1: bytes = bytes(20)) -> bytes:
    raw = name.encode("utf-16-le", "surrogatepass")
    size = -(-(wim.DENTRY + len(raw) + 2) // 8) * 8
    body = struct.pack("<QIiQQQQQQ20sIQHHH", size, attributes, -1, below, 0, 0, 0, 0, 0, sha1, 0, 0, extra, 0, len(raw))
    return (body + raw).ljust(size, b"\0")


def _wim(metadata: bytes, blobs=()) -> bytes:
    """A WIM, not compressed, of one image with this metadata."""
    data, table = bytearray(wim.HEADER), b""
    for flags, sha1, content in [(wim.IS_METADATA, b"m" * 20, metadata), *((0, s, c) for s, c in blobs)]:
        table += struct.pack("<QQQHI20s", len(content) | flags << 56, len(data), len(content), 1, 1, sha1)
        data += content
    struct.pack_into("<8sIIII16xHHI", data, 0, wim.MAGIC, wim.HEADER, 0x10D00, 0, 0, 1, 1, 1)
    struct.pack_into("<QQQ", data, 48, len(table), len(data), len(table))
    return bytes(data) + table


def _tree(*entries: bytes) -> bytes:
    """Metadata whose root folder has `entries`; the first of them is at byte 120."""
    root = _dentry("", below=8 + 104 + 8, attributes=0x10)
    assert len(root) == 104
    return struct.pack("<II", 8, 0) + root + bytes(8) + b"".join(entries) + bytes(8)


def test_names_make_no_other_path():
    fs = _open(_wim(_tree(*(_dentry(n) for n in ("a/b", "..", ".", "c\\d", "", "x\ud800")))))
    assert [m.path for m in fs.entries()] == ["/a\\x2Fb", "/\\x2E\\x2E", "/\\x2E", "/c\\d", "/\\x00", "/x\\x00\\xd8"]
    assert not fs.problems


def test_a_reparse_points_own_data_is_not_the_files():
    """Of a tag other than a link's (a file in the cloud, a deduplicated one): the first data is the tag's."""
    entry = bytearray(_dentry("f", attributes=0x420, extra=1, sha1=b"t" * 20))
    struct.pack_into("<I", entry, 88, 0x9000001A)
    stream = struct.pack("<QQ20sH", 40, 0, b"s" * 20, 0).ljust(40, b"\0")
    alone = bytearray(_dentry("g", attributes=0x420, sha1=b"t" * 20))
    fs = _open(_wim(_tree(bytes(entry) + stream, bytes(alone)), [(b"t" * 20, b"tag"), (b"s" * 20, b"content")]))
    assert [(m.path, fs.open(m).read()) for m in fs.entries()] == [("/f", b"content"), ("/g", b"")]
    assert fs.lookup("/f").info["note"] == "a reparse point (tag 0x9000001a)"


def test_lists_that_lead_to_each_other_end():
    loop = _open(_wim(_tree(_dentry("a", below=120, attributes=0x10), _dentry("b"))))
    assert [m.path for m in loop.entries()] == ["/a", "/b"] and "is damaged at byte 120" in loop.problems[0]


def test_lists_that_lie_over_each_other_are_not_read_for_ever():
    """Each folder leads into the same long run of stream entries, at another place."""
    count, streams = 3000, 60_000
    start = 120 + count * 112 + 8
    folders = [_dentry("d", below=start + 40 * 8 * n, attributes=0x10) for n in range(count)]
    assert len(folders[0]) == 112
    one = bytearray(320)                # a folder's list here: an entry of 120 bytes, then five streams of 40
    one[:120] = _dentry("in", extra=streams).ljust(120, b"\0")
    struct.pack_into("<Q", one, 0, 120)
    for at in range(120, 320, 40):
        struct.pack_into("<Q", one, at, 40)
    run = bytes(one) * count + struct.pack("<Q32x", 40) * streams
    began = time.monotonic()
    fs = _open(_wim(_tree(*folders, bytes(8), run)))
    fs.entries()
    assert fs.problems and time.monotonic() - began < 20


def test_long_paths_of_a_few_bytes_are_bounded(monkeypatch):
    monkeypatch.setattr(wim, "MAX_PATHS", 100_000)
    entries, at = [], 120
    for _ in range(400):
        size = len(_dentry("n" * 100, 0))
        entries.append(_dentry("n" * 100, below=at + size + 8, attributes=0x10) + bytes(8))
        at += size + 8
    fs = _open(_wim(_tree(*entries)))
    assert 0 < len(fs.members()) < 60 and "more than 100000 characters: the rest is not listed" in fs.problems[0]


def test_streams_with_long_paths_are_bounded_too(monkeypatch):
    monkeypatch.setattr(wim, "MAX_PATHS", 100_000)
    stream = struct.pack("<QQ20sH", 48, 0, bytes(20), 4) + "ab".encode("utf-16-le")
    fs = _open(_wim(_tree(_dentry("n" * 1000, extra=5000) + stream.ljust(48, b"\0") * 5000)))
    assert len(fs.members()) < 110 and "more than 100000 characters" in fs.problems[0]


def test_files_below_a_folder_marked_as_a_link_are_listed():
    """The mark is a bit of the file: it must not hide what is there."""
    for tag, kind in ((wim.SYMLINK, "symlink"), (0x9000001A, "dir")):
        folder = bytearray(_dentry("d", attributes=0x410, below=120 + 112 + 8))
        struct.pack_into("<I", folder, 88, tag)
        fs = _open(_wim(_tree(bytes(folder), bytes(8), _dentry("hidden", sha1=b"s" * 20)), [(b"s" * 20, b"content")]))
        got = {m.path: m for m in fs.entries()}
        assert fs.open(got["/d/hidden"]).read() == b"content" and kind in {m.kind for m in fs.members()}
        assert any("although it is a link" in p for p in fs.problems) == (kind == "symlink")


def test_a_damaged_entry_costs_itself_only():
    bad = bytearray(_dentry("bad"))
    struct.pack_into("<H", bad, 100, 5000)          # its name would be longer than the entry
    fs = _open(_wim(_tree(_dentry("a"), bytes(bad), _dentry("b")), [(b"s" * 20, b"content")]))
    got = {m.path: m for m in fs.entries() if m.kind == "file"}
    assert {"/a", "/b"} < set(got) and "is damaged at byte" in fs.problems[0]
    left = got[f"/{wim.UNREFERENCED}/{(b's' * 20).hex()}"]      # and what may be its data is listed
    assert fs.open(left).read() == b"content" and "were not all read" in left.info["note"]


def test_many_damaged_places_are_counted():
    fs = _open(_wim(_tree(*[_dentry("d", below=1 << 40, attributes=0x10)] * 100)))
    fs.entries()
    assert len(fs.problems) == wim.MAX_SAID + 1 and fs.problems[-1].startswith("80 more damaged places")


def test_one_images_list_named_again_and_again_is_read_once(monkeypatch):
    good = _wim(_tree(_dentry("f")))
    entry = good[-wim.ENTRY:]
    table, count = len(good) - wim.ENTRY, 5000
    data = bytearray(good + entry * count)
    struct.pack_into("<QQQ", data, 48, wim.ENTRY * (count + 1), table, wim.ENTRY * (count + 1))
    fs, read = _open(bytes(data)), []
    monkeypatch.setattr(fs, "_walk", lambda *a, walk=fs._walk: read.append(1) or walk(*a))
    assert [m.path for m in fs.entries()] == ["/1", "/1/f"] and len(read) == 1 and len(fs.problems) == wim.MAX_SAID + 1
    # at places that differ: no more than so much in all
    monkeypatch.setattr(wim, "MAX_METADATA_ALL", 1000)
    for n in range(count + 1):
        struct.pack_into("<QQQ", data, table + n * wim.ENTRY, 200 + n | wim.IS_METADATA << 56, wim.HEADER, 200 + n)
    fs = _open(bytes(data))
    fs.entries()
    assert len(fs.problems) < 8 and "more than the 1000 bytes that are read" in fs.problems[-1]


def test_a_table_of_countless_pieces_is_bounded(monkeypatch):
    monkeypatch.setattr(wim, "MAX_PATHS", 10_000)
    fs = _open(_wim(_tree(_dentry("f")), [(bytes([n]) * 20, b"") for n in range(1, 200)]))
    assert len(fs.members()) < 110 and "the data of no image: its paths have more than" in fs.problems[0]


def test_two_pieces_with_one_sha1_are_both_there():
    sha1 = b"s" * 20
    fs = _open(_wim(_tree(_dentry("f", sha1=sha1)), [(sha1, b"shown"), (sha1, b"hidden")]))
    got = {m.path: m for m in fs.entries() if m.kind == "file"}
    other = got[f"/{wim.UNREFERENCED}/{sha1.hex()}"]
    assert fs.open(got["/f"]).read() == b"shown" and fs.open(other).read() == b"hidden"
    assert "another piece with this SHA-1" in other.info["note"]
    assert [r["status"] for r in check(fs)] == ["bad", "bad"]


def test_the_images_names_are_found_in_a_line_of_time():
    fs = _open(_wim(_tree(_dentry("f"))))
    for text, names in (('<IMAGE INDEX="1">' * 400_000, {}), ('<IMAGE INDEX="1"><NAME>' * 200_000 + "</IMAGE>", {}),
                        ('<IMAGE INDEX="1"></IMAGE><IMAGE INDEX="2"><NAME>b</NAME></IMAGE>', {2: "b"})):
        raw = text.encode("utf-16")
        fs.fh, fs.end, fs.xml = io.BytesIO(raw), len(raw), wim.Resource(0, len(raw), len(raw), 0)
        began = time.monotonic()
        assert fs._image_names() == names and time.monotonic() - began < 5


def test_data_whose_place_or_size_cannot_be_is_an_error():
    sha1 = b"s" * 20
    good = _wim(_tree(_dentry("f", sha1=sha1)), [(sha1, b"content")])
    fs = _open(good)
    assert fs.open(fs.lookup("/f")).read() == b"content"
    entry = len(good) - wim.ENTRY
    for field, value, reason in ((8, 1 << 40, "before the end of this data"), (16, 1 << 50, "whose size is given as 7 and as")):
        crafted = bytearray(good)
        struct.pack_into("<Q", crafted, entry + field, value)
        fs = _open(bytes(crafted))
        with pytest.raises(ArchiveError, match=reason):
            fs.open(fs.lookup("/f"))


def test_damage_is_an_archive_error(made):
    """Bytes changed anywhere: listed and read with a reason, or not at all, and never another error."""
    chance = random.Random(1227)
    for name in ("none.wim", "max.wim"):
        source = _open(made[name])
        places = [(0, wim.HEADER), (source.table.offset, source.table.packed), (source.images[0].offset, source.images[0].packed)]
        for n in range(120):
            data = bytearray(made[name])
            start, size = places[n % 3]
            for _ in range(chance.randint(1, 4)):
                data[start + chance.randrange(size)] = chance.randrange(256)
            try:
                fs = _open(bytes(data))
                for m in fs.entries():
                    if m.kind != "dir" and m.size < 1 << 20:
                        try:
                            fs.open(m).read()
                        except ArchiveError:
                            pass
            except ArchiveError:
                pass


def test_the_command_reads_one(made, tmp_path, monkeypatch, capsysbinary):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    path = tmp_path / "boot.wim"
    path.write_bytes(made["max.wim"])
    cli.main(["cat", str(path), "/small.txt"])
    assert capsysbinary.readouterr().out == b"hello from a small file"
    cli.main(["ls", str(path), "/folder"])
    assert b"deeper" in capsysbinary.readouterr().out
    (tmp_path / "a.esd").write_bytes(made["solid.esd"])
    cli.main(["info", str(tmp_path / "a.esd")])
    assert b"compressed with LZMS" in capsysbinary.readouterr().out
