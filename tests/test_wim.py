"""WIM files that Windows' DISM made, against what Windows said of the files in them (tests/fixtures/make-wim.ps1)."""

from __future__ import annotations

import hashlib
import io
import json
import random
import re
import struct
import tarfile
import time
from pathlib import Path

import pytest

from cdexp import cli, lzms
from cdexp.archive import ArchiveError, open_archive, wim
from cdexp.archive.check import check
from cdexp.index import Index
from cdexp.parts import ConcatDisk, discover

FIXTURE = Path(__file__).parent / "fixtures" / "wim-dism.tar.xz"
IMAGES = {"none.wim": ["first"], "fast.wim": ["first"], "max.wim": ["first"], "two.wim": ["first", "second"],
          "left.wim": ["second"], "split.swm": ["split"], "solid.esd": ["first"]}


@pytest.fixture(scope="module")
def made() -> dict[str, bytes]:
    with tarfile.open(FIXTURE) as t:
        return {m.name: t.extractfile(m).read() for m in t.getmembers()}


@pytest.fixture(scope="module")
def said(made) -> dict:
    return json.loads(made["wim-files.json"].decode("utf-8-sig"))


def _open(data: bytes):
    return open_archive(io.BytesIO(data))


def _files(fs) -> list:
    """What it lists beside the images' lists of files themselves."""
    return [m for m in fs.entries() if not m.path.startswith("/" + wim.LISTS)]


def _filetime(ns: int) -> int:
    return ns // 100 + 116444736000000000


@pytest.mark.parametrize("name", IMAGES)
def test_every_file_is_as_windows_had_it(made, said, name):
    fs = _open(made[name])
    got = {m.path: m for m in _files(fs)}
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


WHO = {"BA": "S-1-5-32-544 (BUILTIN\\Administrators)", "SY": "S-1-5-18 (SYSTEM)", "BU": "S-1-5-32-545 (BUILTIN\\Users)",
       "AU": "S-1-5-11 (Authenticated Users)", "WD": "S-1-1-0 (Everyone)"}
WHAT = {"FA": "full control", "0x1301bf": "modify", "0x1200a9": "read and execute", "FR": "read", "DCRC": "0x20002",
        "GXGR": "read and execute (generic)"}
HOW = {"SA": "what is done", "FA": "what is refused", "IO": "for what is in it only", "ID": "inherited"}


def _of_sddl(text: str) -> dict:
    """Windows' words for a security descriptor, in cdexp's."""
    owner, group, access, audited = re.fullmatch(r"O:(.+?)G:(.+?)D:(.*?)(?:S:(.*))?", text).groups()

    def entries(acl):
        out = []
        for kind, flags, rights, who in re.findall(r"\((\w+);(\w*);(\w+);;;([\w-]+)\)", acl):
            how = [HOW[f] for f in re.findall("..", flags) if f in HOW]
            out.append(f"{dict(A='allow', D='deny', AU='audit')[kind]} {WHO.get(who, who)}: {WHAT[rights]}"
                       + (f" ({', '.join(how)})" if how else ""))
        return "; ".join(out)

    said = {"owner": WHO.get(owner, owner), "group": WHO.get(group, group),
            "access": "no access list: everybody may do everything" if access == "NO_ACCESS_CONTROL" else
            entries(access) or "an empty access list: nobody has access but by owning it"}
    return {**said, "audited": entries(audited)} if audited and audited != "NO_ACCESS_CONTROL" else said


def _owned(fs, path: str) -> dict:
    member = next(m for m in fs.entries() if m.path == path)
    return {label: text for label, text in fs.details(member) if label in ("owner", "group", "access", "audited")}


def test_owners_and_access_are_as_windows_says():
    """tests/fixtures/make-wim-owners.ps1: denied, with no list, with an empty one, audited, inherited."""
    said = json.loads((FIXTURE.parent / "wim-owners.json").read_text(encoding="utf-8"))
    fs = _open((FIXTURE.parent / "wim-owners.wim").read_bytes())
    assert len(said) == 8 and {path: _owned(fs, path) for path in said} == {path: _of_sddl(text) for path, text in said.items()}
    assert fs.problems == []


def test_a_streams_and_an_images_own_entries_have_no_owner(made):
    fs = _open(made["two.wim"])
    assert _owned(fs, "/1/small.txt")["owner"] == _owned(fs, "/2/small.txt")["owner"] == WHO["BA"]
    assert _owned(fs, "/1/small.txt:Zone.Identifier") == _owned(fs, "/1") == {}


def test_damaged_owners_cost_themselves_only(monkeypatch):
    fs = _open((FIXTURE.parent / "wim-owners.wim").read_bytes())
    whole, plain = _owned(fs, "/plain.txt"), next(m for m in fs.entries() if m.path == "/plain.txt")
    at = plain.info["_descriptor"]
    plain.info["_descriptor"] = 99
    assert "number 99 of" in _owned(fs, "/plain.txt")["access"]
    plain.info["_descriptor"] = at
    fs._security[1] = fs._security[1][:40]
    assert "damaged" in _owned(fs, "/plain.txt")["access"]
    monkeypatch.setattr(wim, "MAX_SECURITY", 100)
    fs = _open((FIXTURE.parent / "wim-owners.wim").read_bytes())
    assert _owned(fs, "/plain.txt") == {} and len([m for m in fs.entries() if m.kind == "file"]) >= 7
    assert "the owners and access of its files are not shown" in fs.problems[0] and whole["owner"] == WHO["BA"]


def test_a_damaged_descriptor_keeps_what_can_be_read():
    from cdexp.ntfsmeta import MAX_ACES, descriptor_fields

    sid = bytes([1, 1, 0, 0, 0, 0, 0, 5]) + struct.pack("<I", 18)
    ace = struct.pack("<BBHI", 0, 0, 20, 0x1F01FF) + sid

    def made(count, aces, owner=20):
        return struct.pack("<BBHIIII", 1, 0, 0x8004, owner, 20, 0, 32) + sid + struct.pack("<BBHHH", 2, 0, 8 + len(aces), count, 0) + aces

    allow = "allow S-1-5-18 (SYSTEM): full control"
    assert dict(descriptor_fields(made(1, ace))) == {"owner": WHO["SY"], "group": WHO["SY"], "access": allow}
    assert dict(descriptor_fields(made(1, ace, 5000)))["owner"] == "damaged in its security descriptor"
    assert dict(descriptor_fields(made(3, ace)))["access"] == allow + "; damaged from entry 2 of 3 on"
    assert dict(descriptor_fields(made(1, ace[:2] + bytes(2) + ace[4:])))["access"] == "damaged from entry 1 of 1 on"
    many = dict(descriptor_fields(made(MAX_ACES + 5, ace * (MAX_ACES + 5))))["access"]
    assert many.count(allow) == MAX_ACES and many.endswith("; 5 more")
    assert descriptor_fields(b"short") == [("access", "its security descriptor is damaged (5 bytes)")]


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
    second = _open(made["split2.swm"])          # its data is listed, by its SHA-1
    assert len(second.members()) == 3 and "the list of files is in the first part" in second.problems[0]
    assert all(second.verify(m) == (True, "SHA-1 matches") and "were not all read" in m.info["note"] for m in second.members())
    with pytest.raises(ArchiveError, match="where its data is cannot be read"):
        _open(made["max.wim"][:30_000])
    wide = bytearray(made["max.wim"])
    struct.pack_into("<I", wide, 20, 1 << 20)
    fs = _open(bytes(wide))
    notes = [m.info["note"] for m in fs.members()]      # its list of files is there too, as what it is
    assert len(notes) > 1 and notes[0].startswith("the list of files of image 1") and all("were not all read" in n for n in notes[1:])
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
    assert [m.path for m in _files(fs)] == ["/a\\x2Fb", "/\\x2E\\x2E", "/\\x2E", "/c\\d", "/\\x00", "/x\\x00\\xd8"]
    assert not fs.problems


def test_a_reparse_points_own_data_is_not_the_files():
    """Of a tag other than a link's (a file in the cloud, a deduplicated one): the first data is the tag's."""
    entry = bytearray(_dentry("f", attributes=0x420, extra=1, sha1=b"t" * 20))
    struct.pack_into("<I", entry, 88, 0x9000001A)
    stream = struct.pack("<QQ20sH", 40, 0, b"s" * 20, 0).ljust(40, b"\0")
    alone = bytearray(_dentry("g", attributes=0x420, sha1=b"t" * 20))
    fs = _open(_wim(_tree(bytes(entry) + stream, bytes(alone)), [(b"t" * 20, b"tag"), (b"s" * 20, b"content")]))
    assert [(m.path, fs.open(m).read()) for m in _files(fs)] == [
        ("/f", b"content"), ("/f:$REPARSE_POINT", b"tag"), ("/g", b""), ("/g:$REPARSE_POINT", b"tag")]
    assert fs.lookup("/f").info["note"] == "a reparse point (tag 0x9000001a)"


def test_lists_that_lead_to_each_other_end():
    loop = _open(_wim(_tree(_dentry("a", below=120, attributes=0x10), _dentry("b"))))
    assert [m.path for m in _files(loop)] == ["/a", "/b"] and "is damaged at byte 120" in loop.problems[0]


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


def test_streams_that_end_in_damage_count_too():
    """What a damaged entry made the reader walk through was not counted: each could lead into the same long run."""
    count, streams = 3000, 60_000
    head = _dentry("in", extra=streams + 1)
    start = 120 + count * 112 + 8
    folders = [_dentry("d", below=start + 40 * 8 * n, attributes=0x10) for n in range(count)]
    one = bytearray(320)
    one[:120] = head.ljust(120, b"\0")
    struct.pack_into("<Q", one, 0, 120)
    for at in range(120, 320, 40):
        struct.pack_into("<Q", one, at, 40)
    ends = struct.pack("<Q32x", 40) * (streams - 5 * count) + struct.pack("<Q32x", 1)       # the last one is damaged
    began = time.monotonic()
    fs = _open(_wim(_tree(*folders, bytes(8), bytes(one) * count + ends)))
    fs.entries()
    assert "lie over each other" in fs.problems[-1] and time.monotonic() - began < 20


def test_entries_that_lie_over_each_other_are_said():
    """Each entry has the start of the next two inside it: three lists of files over the same bytes."""
    count = 300
    start = 120 + 3 * 112 + 8
    folders = [_dentry("d", below=start + 120 * n, attributes=0x10) for n in range(3)]
    one = bytearray(_dentry("f").ljust(120, b"\0"))
    struct.pack_into("<Q", one, 0, 360)
    fs = _open(_wim(_tree(*folders, bytes(8), bytes(one) * count, bytes(400))))
    fs.entries()
    assert "lie over each other" in fs.problems[-1]


def test_an_images_list_counts_once_for_the_budget(monkeypatch):
    """What is read of it, not its size for each piece of it."""
    tree = _tree(*[_dentry("f" * 200)] * 5000)
    assert len(tree) > 2 << 20
    monkeypatch.setattr(wim, "MAX_METADATA_ALL", len(tree) + 1000)
    fs = _open(_wim(tree))
    assert len(_files(fs)) == 5000 and not fs.problems


def test_what_fails_counts_before_it_is_unpacked(made, monkeypatch):
    """Each of many images whose data is damaged cost its first chunk, and nothing was counted."""
    whole = made["max.wim"]
    table = struct.unpack_from("<Q", whole, 56)[0]
    count = struct.unpack_from("<Q", whole, 48)[0] // wim.ENTRY
    entry = next(whole[table + n * wim.ENTRY:][:wim.ENTRY] for n in range(count) if whole[table + n * wim.ENTRY + 7] & wim.IS_METADATA)
    packed, offset, size = struct.unpack_from("<QQQ", entry)
    assert packed >> 56 & wim.IS_COMPRESSED
    entries = b"".join(struct.pack("<QQQ", packed, offset + 1 + n % 7, size + n) + entry[24:] for n in range(1000)) + entry
    data = bytearray(whole + entries)
    struct.pack_into("<QQQ", data, 48, len(entries), len(whole), len(entries))
    monkeypatch.setattr(wim, "MAX_FAILED", 100 * size)
    fs, tried = _open(bytes(data)), []
    monkeypatch.setattr(wim._Chunks, "_chunk", lambda self, n, chunk=wim._Chunks._chunk: tried.append(n) or chunk(self, n))
    fs.members()
    assert 0 < len(tried) <= 102 and any("cannot be unpacked took more than" in p for p in fs.problems)
    # within that, they take nothing of what the images after them need
    monkeypatch.setattr(wim, "MAX_FAILED", 1 << 30)
    monkeypatch.setattr(wim, "MAX_METADATA_ALL", 2 * size)
    fs = _open(bytes(data))
    assert fs.lookup("/1001/text.txt") is not None


def test_a_large_piece_that_fails_counts_as_the_chunk_it_took(monkeypatch):
    spent = []
    monkeypatch.setattr(wim.WimFS, "_spend", lambda self, size: spent.append(size))
    good = _wim(_tree(_dentry("f")))
    data = bytearray(good)
    struct.pack_into("<II", data, 16, wim.FLAG_LZX, 32768)
    at = len(good) - wim.ENTRY
    packed = struct.unpack_from("<Q", good, at)[0] & (1 << 56) - 1
    struct.pack_into("<Q", data, at, packed | (wim.IS_METADATA | wim.IS_COMPRESSED) << 56)
    struct.pack_into("<Q", data, at + 16, 32768 * 20)
    _open(bytes(data)).members()
    assert spent and sum(spent) <= 32768 + 4 * 19


def test_data_with_the_sha1_of_a_list_of_files_is_there():
    fs = _open(_wim(_tree(_dentry("f")), [(b"m" * 20, b"hidden")]))
    assert fs._lists[0][0] == b"m" * 20
    assert fs.open(fs.lookup(f"/{wim.UNREFERENCED}/{(b'm' * 20).hex()}")).read() == b"hidden"


def test_the_streams_names_count_too():
    """A stream entry of 64 KB counted as one of 38 bytes: many entries could lead into the same ones."""
    streams, each = 200, 60_000
    run = (struct.pack("<QQ20sH", 38 + each, 0, bytes(20), each) + b"n" * each).ljust(-(-(38 + each) // 8) * 8, b"\0")
    heads = 100
    start = 120 + heads * 112 + 8
    folders = [_dentry("d", below=start + 112 * n, attributes=0x10) for n in range(heads)]
    # one entry after another, the last with the streams: each is so long that it ends where they begin
    entries = b"".join(struct.pack("<Q", 112 * (heads - n)) + _dentry("e", extra=streams).ljust(112, b"\0")[8:112] for n in range(heads))
    fs = _open(_wim(_tree(*folders, bytes(8), entries, run * streams)))
    fs.entries()
    assert "lie over each other" in fs.problems[-1]
    assert sum(len(m.stored) for m in fs.members()) < 3 * streams * each


def test_a_short_name_ends_with_its_entry():
    entry = bytearray(_dentry("f") + b"SECRET")
    struct.pack_into("<H", entry, 98, 60_000)
    fs = _open(_wim(_tree(bytes(entry), _dentry("g" * 50))))
    assert len(fs.lookup("/f").info["short"]) < 10


def test_the_images_lists_of_files_are_there(made):
    """What is marked as one can be anything, and one can hold more than its files."""
    fs = _open(made["two.wim"])
    for number, image in enumerate(fs.images, 1):
        m = fs.lookup(f"/{wim.LISTS}/{number}")
        assert fs.open(m).read() == fs._stream(image).read() and fs.verify(m) == (True, "SHA-1 matches")
    hides = _tree(_dentry("f")) + b"and more, of no file"
    fs = _open(_wim(hides))
    assert fs.open(fs.lookup(f"/{wim.LISTS}/1")).read() == hides


def test_long_paths_do_not_keep_the_data_from_being_listed(monkeypatch):
    monkeypatch.setattr(wim, "MAX_PATHS", 5000)
    fs = _open(_wim(_tree(*[_dentry("n" * 300)] * 50), [(b"s" * 20, b"content")]))
    assert fs.open(fs.lookup(f"/{wim.UNREFERENCED}/{(b's' * 20).hex()}")).read() == b"content"


def test_long_paths_of_a_few_bytes_are_bounded(monkeypatch):
    monkeypatch.setattr(wim, "MAX_PATHS", 100_000)
    entries, at = [], 120           # folders in each other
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


def test_files_below_what_is_not_marked_as_a_folder_are_listed():
    for attributes, tag in ((0x20, 0), (0x400, wim.SYMLINK), (0x400, 0x9000001A)):
        entry = bytearray(_dentry("d", attributes=attributes, below=120 + 112 + 8, sha1=b"o" * 20))
        struct.pack_into("<I", entry, 88, tag)
        fs = _open(_wim(_tree(bytes(entry), bytes(8), _dentry("hidden", sha1=b"s" * 20)),
                        [(b"s" * 20, b"content"), (b"o" * 20, b"its own")]))
        assert fs.open(fs.lookup("/d/hidden")).read() == b"content"
        assert "is there although it is" in fs.problems[0]
        assert [m for m in fs.members() if m.kind != "dir" and fs.open(m).read() == b"its own"]     # and its own data


def test_a_list_that_ends_in_what_is_no_end_says_so():
    fs = _open(_wim(_tree(_dentry("a"), struct.pack("<Q", 5))))
    assert fs.lookup("/a") is not None and "is damaged at byte" in fs.problems[0]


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
    assert [m.path for m in _files(fs)] == ["/1", "/1/f"] and len(read) == 1 and len(fs.problems) == wim.MAX_SAID + 1
    # at places that differ: no more than so much in all
    monkeypatch.setattr(wim, "MAX_METADATA_ALL", 1000)
    for n in range(count + 1):
        struct.pack_into("<QQQ", data, table + n * wim.ENTRY, 200 + n | wim.IS_METADATA << 56, wim.HEADER, 200 + n)
    fs = _open(bytes(data))
    fs.entries()
    assert len(fs.problems) < 8 and "more than the 1000 bytes that are read" in fs.problems[-1]


def _images(*entries) -> bytes:
    """A WIM with these entries (offset in the metadata, packed, size) for images, before the one of its file /f."""
    good = _wim(_tree(_dentry("f")))
    table = b"".join(struct.pack("<QQQHI20s", packed | wim.IS_METADATA << 56, wim.HEADER + at, size, 1, 1, b"m" * 20)
                     for at, packed, size in entries) + good[-wim.ENTRY:]
    data = bytearray(good[:-wim.ENTRY] + table)
    struct.pack_into("<QQQ", data, 48, len(table), len(good) - wim.ENTRY, len(table))
    return bytes(data)


def test_the_owners_of_many_images_are_bounded_in_all_and_said_once(monkeypatch):
    """The commit security review: images of a few bytes, thousands of them, each with a table of owners."""
    owners = struct.pack("<IIQ", 16, 0, 0)
    root = _dentry("", below=16 + 104 + 8, attributes=0x10)
    good, count = _wim(owners + root + bytes(8) + _dentry("f") + bytes(8 + 3000)), 3000
    table = b"".join(struct.pack("<QQQHI20s", size | wim.IS_METADATA << 56, wim.HEADER, size, 1, 1, b"m" * 20)
                     for size in range(256, 256 + count))
    data = bytearray(good[:-wim.ENTRY] + table)
    struct.pack_into("<QQQ", data, 48, len(table), len(good) - wim.ENTRY, len(table))
    monkeypatch.setattr(wim, "MAX_SECURITY", 1000)
    fs = _open(bytes(data))
    assert len([m for m in fs.entries() if m.path.endswith("/f")]) == count
    assert len(fs._security) == 62 and fs._secured == 992
    assert fs.problems == ["image 63 and 2937 more: the owners and access of its files are not shown: the images' are more than 1000 bytes"]


def test_entries_that_fail_do_not_hide_an_image_after_them():
    packed = len(_tree(_dentry("f")))
    most = wim.MAX_METADATA
    for before in ([(0, packed, most + 1)], [(0, packed, packed + 1)], [(0, most, most)] * 9, [(n, most, most) for n in range(9)],
                   [(0, packed, 1 << 50)] * 9):
        fs = _open(_images(*before))
        assert fs.lookup(f"/{len(before) + 1}/f") is not None and fs.problems, before


def test_marks_in_the_table_hide_no_data():
    """Data marked as another part's, or as an image's list of files."""
    sha1 = b"s" * 20
    for named in (sha1, bytes(20)):         # of a file, and of none
        good = _wim(_tree(_dentry("f", sha1=named)), [(sha1, b"content")])
        entry = len(good) - wim.ENTRY
        part, marked = bytearray(good), bytearray(good)
        struct.pack_into("<H", part, entry + 24, 7)
        marked[entry + 7] |= wim.IS_METADATA
        for data in (part, marked):
            fs = _open(bytes(data))
            found = [m for m in fs.entries() if m.kind == "file" and fs.open(m).read() == b"content"]
            assert found and (found[0].name == "f") == (named == sha1), data is part
            assert ("part 7 of a set" in found[0].info.get("caution", "")) == (data is part)
            assert bool(fs.problems) == (data is marked)


def test_data_with_a_sha1_of_zeros_is_there():
    """Zeros say "no data" in a file's entry: as a piece's SHA-1 they hid it."""
    link = bytearray(_dentry("l", attributes=0x420))        # a reparse point with no data
    fs = _open(_wim(_tree(_dentry("f"), bytes(link)), [(bytes(20), b"hidden")]))
    left = fs.lookup(f"/{wim.UNREFERENCED}/{'00' * 20}")
    assert fs.open(left).read() == b"hidden" and left.size == 6 and fs.open(fs.lookup("/f")).read() == b""
    assert fs.verify(left) == (False, "its data does not have the SHA-1 that the WIM records")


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
    assert [r["status"] for r in check(fs)] == ["bad", "bad", "bad"]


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
    for name in ("none.wim", "max.wim", "solid.esd"):
        source = _open(made[name])
        places = [(0, wim.HEADER), (source.table.offset, source.table.packed), (source.images[0].offset, source.images[0].packed)]
        for n in range(120 if name != "solid.esd" else 45):     # its machine code is decompressed whole each time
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
    assert b"Windows image (WIM) archive" in capsysbinary.readouterr().out
    cli.main(["cat", str(tmp_path / "a.esd"), "/small.txt"])
    assert capsysbinary.readouterr().out == b"hello from a small file"


# -- split sets ----------------------------------------------------------------------------------------------


def _set(*parts: bytes):
    """The parts end to end, as `cdexp` opens a split set."""
    disks = []
    for data in parts:
        disks.append(io.BytesIO(data))
        disks[-1].size = len(data)
    return open_archive(ConcatDisk(disks, [f"{n}.swm" for n in range(len(parts))]))


def _of(data: bytes, number: int, count: int, guid: bytes = b"") -> bytes:
    out = bytearray(data)
    struct.pack_into("<HH", out, 40, number, count)
    out[24:24 + len(guid)] = guid
    return bytes(out)


@pytest.mark.parametrize("order", (("split.swm", "split2.swm"), ("split2.swm", "split.swm")))
def test_a_split_set_is_read_as_one(made, said, order):
    """Every file as Windows had it, whichever part comes first (parts: takes them in any order)."""
    fs = _set(*(made[name] for name in order))
    files = {m.path: m for m in _files(fs)}
    assert not fs.problems and fs.summary().endswith("1 image), a set of 2 parts") and fs.label == "split"
    wanted = {w["path"]: w["sha256"] for w in said["split"] if "sha256" in w}
    assert len(wanted) >= 9 and {p: hashlib.sha256(fs.open(files[p]).read()).hexdigest() for p in wanted} == wanted
    assert not any(m.info.get("split") or m.info.get("caution") or m.info.get("cut") for m in fs.entries())
    assert not any(p.startswith("/" + wim.UNREFERENCED) for p in files)     # nothing passes for data of no file
    assert all(fs.verify(m) == (True, "SHA-1 matches") for m in fs.entries() if m.info.get("_blob"))


def test_the_place_of_a_file_in_a_later_part_is_its_own(made):
    fs = _set(made["split.swm"], made["split2.swm"])
    held = [m for m in _files(fs) if m.info.get("_blob") and m.info["_blob"].held == 2]
    assert len(held) == 4               # three files and a named stream
    for m in held:
        (at, size), = fs.placed(m)
        assert at >= len(made["split.swm"]) and size == m.info["packed"]


def test_a_set_that_lacks_a_part_says_so(made):
    fs = _set(_of(made["split.swm"], 1, 3), _of(made["split2.swm"], 3, 3))
    assert fs.members() and fs.problems == ["INCOMPLETE: parts 1, 3 of a set of 3 are here; files whose data is in another part are not read"]
    assert fs.summary().endswith("parts 1, 3 of a set of 3")


def test_a_file_of_another_set_is_not_read_as_a_part(made):
    """Its data would pass for this set's: another GUID, a number that is there already, or no WIM at all."""
    first, second = made["split.swm"], made["split2.swm"]
    for stranger in (_of(second, 2, 2, b"another set's id"), _of(second, 1, 2), _of(second, 3, 2), _of(second, 2, 5)):
        fs = _set(first, stranger)
        assert sum("split" in m.info for m in fs.entries()) == 4 and "1 of the 2 files given is no part of this set" in fs.problems[0]
    fs = _set(first, second, b"no WIM" * 100)
    assert "number 3" in fs.problems[0] and not any("split" in m.info for m in fs.entries())


def test_a_damaged_part_costs_its_own_files_only(made):
    broken = bytearray(made["split2.swm"])
    struct.pack_into("<Q", broken, 56, 1 << 40)     # where its table is
    fs = _set(made["split.swm"], bytes(broken))
    assert sum("split" in m.info for m in fs.entries()) == 4 and "the table of data of part 2 cannot be read" in fs.problems[0]


def test_data_past_its_parts_end_is_not_the_next_parts(made):
    fs = _set(made["split.swm"], made["split2.swm"])
    member = next(m for m in _files(fs) if m.info.get("_blob") and m.info["_blob"].held == 1 and m.size > 1000)
    data = bytearray(made["split.swm"])
    at = data.index(member.info["_sha1"], member.info["_blob"].offset + member.info["packed"]) - 30
    struct.pack_into("<Q", data, at + 8, len(data) - 100)
    fs = _set(bytes(data), made["split2.swm"])
    member = fs.lookup(member.path)
    assert "ends before the end" in member.info["cut"]
    with pytest.raises(ArchiveError, match=f"the file ends at byte {len(data)}"):
        fs.open(member)


def test_a_wim_cut_in_pieces_anywhere_is_one_file(made):
    data = made["split.swm"]
    fs = _set(data[:700_000], data[700_000:])
    assert not fs.problems and fs.summary().endswith("part 1 of a set of 2")
    assert fs.open(fs.lookup("/small.txt")).read() == b"changed since the first image"


def test_the_parts_beside_the_first_are_found(made, tmp_path, monkeypatch, capsysbinary):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    first, second = tmp_path / "install.swm", tmp_path / "install2.swm"
    first.write_bytes(made["split.swm"])
    second.write_bytes(made["split2.swm"])
    assert discover(str(first)) == [str(first), str(second)] and discover(str(second)) is None
    cli.main(["check-archive", str(first)])
    assert b"a set of 2 parts" in capsysbinary.readouterr().out
    # one that is gone does not end the set, and another set's file with the right name is not taken
    first.write_bytes(_of(made["split.swm"], 1, 4))
    (tmp_path / "install3.swm").write_bytes(_of(made["split2.swm"], 3, 4))
    (tmp_path / "install4.swm").write_bytes(_of(made["split2.swm"], 4, 4, b"another set's id"))
    second.unlink()
    assert discover(str(first)) == [str(first), str(tmp_path / "install3.swm")]


def test_a_set_inside_another_source_is_read_as_one(made, said, tmp_path, monkeypatch, capsysbinary):
    """A split image on a deployment share or in a recovery folder (the MCP server's session, 2026-12-28)."""
    import zipfile

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    with zipfile.ZipFile(tmp_path / "share.zip", "w") as z:
        z.writestr("images/install.swm", made["split.swm"])
        z.writestr("images/install2.swm", made["split2.swm"])
    source = f"inner:{tmp_path / 'share.zip'}#/images/install.swm"
    cli.main(["cat", source, "/big2.bin"])
    want = next(w["sha256"] for w in said["split"] if w["path"] == "/big2.bin")
    assert hashlib.sha256(capsysbinary.readouterr().out).hexdigest() == want
    cli.main(["check-archive", source])
    assert b"a set of 2 parts" in capsysbinary.readouterr().out


def test_check_archive_of_a_set_on_a_volume_reads_its_parts(made, tmp_path, monkeypatch, capsys):
    """By its path, or its folder's: the first part by itself left files "unchecked" whose data is in the file beside it."""
    import json
    import zipfile

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    with zipfile.ZipFile(tmp_path / "share.zip", "w") as z:
        z.writestr("images/install.swm", made["split.swm"])
        z.writestr("images/install2.swm", made["split2.swm"])
        z.writestr("images/none.wim", made["none.wim"])
        z.writestr("gap/x.7z.001", b"a" * 9)
        z.writestr("gap/x.7z.003", b"a" * 9)
        z.writestr("two/a.swm", made["split.swm"])
        z.writestr("two/b.swm", made["split.swm"])
    share = str(tmp_path / "share.zip")

    def ask(path):
        cli.main(["check-archive", share, "--path", path, "--json"])
        return json.loads(capsys.readouterr().out)
    report = ask("/images/install.swm")
    assert set(report["counts"]) == {"ok"} and "a set of 2 parts: " in report["archive"]
    alone = report["counts"]["ok"]
    report = ask("/images")
    assert [a["path"] for a in report["archives"]] == ["/images/install.swm", "/images/none.wim"]
    assert set(report["counts"]) == {"ok"} and report["archives"][0]["counts"]["ok"] == alone
    assert report["archives"][0]["parts"] == ["/images/install.swm", "/images/install2.swm"]
    listed = []                                         # a folder's list is read once, not for each part in it
    children = Index.children
    monkeypatch.setattr(Index, "children", lambda self, *a, **k: listed.append(k) or children(self, *a, **k))
    ask("/two")
    assert listed.count({"include_deleted": False}) == 1        # (the walk of the folder lists it too, deleted files with it)
    with pytest.raises(SystemExit, match="not an archive"):
        ask("/gap/x.7z.001")
    assert "x.7z.002 is missing" in capsys.readouterr().err


def test_a_part_that_cannot_be_opened_is_said_in_a_folders_check(made, tmp_path, monkeypatch, capsys):
    import json
    import zipfile

    from cdexp import files

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    with zipfile.ZipFile(tmp_path / "share.zip", "w") as z:
        z.writestr("i/install.swm", made["split.swm"])
        z.writestr("i/install2.swm", made["split2.swm"])
        z.writestr("i/none.wim", made["none.wim"])
    before = files.open_entry
    asked = []

    def refused(volume, row, *more, **kwargs):
        asked.append(row["name"])
        if row["name"] == "install2.swm" and asked.count(row["name"]) > 1:      # its header was read, to know it for a part
            raise files.ContentsUnavailable("encrypted, for this test")
        return before(volume, row, *more, **kwargs)
    monkeypatch.setattr(files, "open_entry", refused)
    cli.main(["check-archive", str(tmp_path / "share.zip"), "--path", "/i", "--json"])
    report = json.loads(capsys.readouterr().out)
    said, = [m for m in report["members"] if m["status"] == "not read" and m["archive"] == "/i/install.swm"]
    assert said["detail"] == "inner: /i/install2.swm, a part of the set: encrypted, for this test"
    assert [a["path"] for a in report["archives"]] == ["/i/none.wim"] and report["counts"]["ok"]


# -- solid blocks (.esd) -------------------------------------------------------------------------------------


def _solid(*blocks: bytes, files=(), chunk: int = 1 << 16, kind: int = 0, sizes=None) -> bytes:
    """A WIM of one image with an empty list of files, and a row of solid blocks (stored) with `files` of (offset, size)."""
    data = bytearray(_wim(_tree()))
    table_at = len(data) - wim.ENTRY
    table, data = bytes(data[table_at:]), data[:table_at]
    for block in blocks:
        parts = [block[at:at + chunk] for at in range(0, len(block), chunk)]
        raw = struct.pack("<QII", len(block), chunk, kind) + b"".join(struct.pack("<I", len(p)) for p in parts) + block
        table += struct.pack("<QQQHI20s", len(raw) | wim.IS_SOLID << 56, len(data), wim.SOLID, 1, 1, bytes(20))
        data += raw
    held = b"".join(blocks)
    for at, size in files:
        table += struct.pack("<QQQHI20s", size | wim.IS_SOLID << 56, at, 0, 1, 1, hashlib.sha1(held[at:at + size]).digest())
    struct.pack_into("<QQQ", data, 48, len(table), len(data), len(table))
    return bytes(data) + table


def _held(fs) -> list:
    return [m for m in _files(fs) if m.info.get("_blob")]


def test_solid_blocks_in_a_row_count_as_one():
    chance = random.Random(3)
    one, two = chance.randbytes(150_000), chance.randbytes(70_000)
    places = [(0, 10), (65_530, 20), (149_990, 100), (150_000, 70_000), (219_999, 1)]
    fs = _open(_solid(one, two, files=places))
    got = {m.info["_blob"].offset: m for m in _held(fs)}
    assert sorted(got) == [at for at, _ in places] and not fs.problems
    for at, size in places:
        assert fs.open(got[at]).read() == (one + two)[at:at + size] and fs.verify(got[at])[0]
        assert fs.placed(got[at]) == [] and got[at].runs == []


def test_a_solid_block_that_cannot_be_is_an_error(monkeypatch):
    data = _solid(bytes(100_000), files=[(0, 50), (99_999, 2)])
    fs = _open(data)
    first, past = sorted(_held(fs), key=lambda m: m.size, reverse=True)
    with pytest.raises(ArchiveError, match="past the end of the solid block"):
        fs.open(past)
    at = data.index(struct.pack("<QII", 100_000, 1 << 16, 0))

    def why(offset, form, *values):
        broken = bytearray(data)
        struct.pack_into(form, broken, at + offset, *values)
        fs = _open(bytes(broken))
        with pytest.raises(ArchiveError) as said:
            fs.open(next(m for m in _held(fs) if m.size == 50)).read()
        return str(said.value)
    assert "with LZMS compression in chunks of 134217728 bytes is not decompressed" in why(8, "<II", 1 << 27, 3)
    assert "unknown (9)" in why(12, "<I", 9) and "chunks of 0 bytes" in why(8, "<I", 0)
    assert "says it holds" in why(0, "<Q", 1 << 32) and "says it holds" in why(0, "<Q", 1 << 60)
    assert "a size that cannot be" in why(16, "<I", 1 << 30) and "a size that cannot be" in why(16, "<I", 0)
    assert "is damaged" in why(16, "<I", 100)
    monkeypatch.setattr(wim, "MAX_BLOCKS", 1)
    fs = _open(_solid(b"a" * 5, b"b" * 5, files=[(0, 5)]))
    with pytest.raises(ArchiveError, match="2 solid blocks"):
        fs.open(_held(fs)[0])


def test_the_chunks_of_all_solid_blocks_count_together(monkeypatch):
    """Blocks that lie over each other: a table of a million would else be kept for each."""
    monkeypatch.setattr(wim, "MAX_CHUNKS", 5)
    fs = _open(_solid(bytes(4096 * 3), bytes(4096 * 3), files=[(0, 5)], chunk=4096))
    with pytest.raises(ArchiveError, match="more than 5 chunks"):
        fs.open(_held(fs)[0])


def test_a_file_in_a_solid_block_costs_what_lies_before_it_only(made, monkeypatch):
    monkeypatch.setattr(lzms, "STEP", 1000)
    fs = _open(made["solid.esd"])
    fs._links = []
    monkeypatch.setattr(fs, "_lead", lambda: None)
    first = fs.lookup("/folder/random.bin")         # at 100000 to 132768
    with fs.open(first) as fh:
        assert len(fh.read()) == first.size
    (decoder,) = fs._kept.values()
    assert 132768 <= len(decoder.out) < 140000
    assert fs.open(fs.lookup("/small.txt")).read() == b"hello from a small file" and list(fs._kept.values()) == [decoder]
    assert len(decoder.raw) == 0 or len(decoder.out) < decoder.size


def test_only_a_few_chunks_are_kept(monkeypatch):
    monkeypatch.setattr(wim._Block, "_decoder", lambda self, data, whole, index: data.ljust(whole, b"\0"))
    data = random.Random(4).randbytes(4096 * 8)
    raw = bytearray(_solid(data, files=[(n * 4096, 100) for n in range(8)], chunk=4096, kind=2))
    at = raw.index(struct.pack("<QII", len(data), 4096, 2)) + 16
    struct.pack_into("<8I", raw, at, *[4000] * 8)               # no longer stored
    fs = _open(bytes(raw))
    for m in fs.reading_order(_held(fs)):
        fs.open(m).read()
    assert [index for _, index in fs._kept] == [5, 6, 7]


def test_a_stored_chunk_is_read_only_where_it_is_asked_for():
    """A stored block can say any size of chunk: a read of 10 bytes must not take all of it, nor keep it."""
    class Counted(io.BytesIO):
        most = 0

        def read(self, n=-1):
            got = super().read(n)
            self.most = max(self.most, len(got))
            return got

    fh = Counted(_solid(random.Random(5).randbytes(1 << 21), files=[((1 << 20) + 5, 10)], chunk=1 << 22))
    fs = wim.WimFS(fh)
    (m,) = _held(fs)
    fh.most = 0
    assert fs.verify(m)[0] and fh.most == 16 and not fs._kept


def test_a_block_that_cannot_be_takes_nothing_from_the_others(monkeypatch):
    """The chunks that blocks may have together: one that says it has more than it can hold used them up for all."""
    monkeypatch.setattr(wim, "MAX_CHUNKS", 5)
    data = bytearray(_solid(b"a" * 100, b"b" * 100, files=[(0, 5)]))
    good = _solid(b"c" * 100, files=[(0, 7)])
    fs = _open(good)
    (m,) = _held(fs)
    fs._runs.append([wim.replace(fs._runs[0][0], packed=17)])
    made, begin = [], wim._Block.__init__
    monkeypatch.setattr(wim._Block, "__init__", lambda self, *a: made.append(a) or begin(self, *a))
    for _ in range(9):
        with pytest.raises(ArchiveError, match="says it holds"):
            fs._blocks(1)
    assert len(made) == 1                       # said again, not read again for each file in it
    assert fs.verify(m)[0] and fs._chunks_left == 4
    fs = _open(bytes(data))                     # and one whose second block is damaged
    second = fs._runs[0][1]
    fs._runs[0][1] = wim.replace(second, packed=17)
    with pytest.raises(ArchiveError, match="says it holds"):
        fs._blocks(0)
    assert fs._chunks_left == 5
    monkeypatch.setattr(wim._Block, "load", lambda self: pytest.fail("a table was read"))
    fs._opened.clear()
    with pytest.raises(ArchiveError, match="says it holds"):
        fs._blocks(0)


def test_a_list_of_files_far_into_a_solid_block_costs_what_lies_before_it(made, monkeypatch):
    """Against the bytes that all images' lists may take, or a small list costs a chunk for each image."""
    fs = _open(made["solid.esd"])
    far = fs.lookup("/small.txt").info["_blob"]
    fs._kept.clear()
    before = fs._unpacked
    assert fs._pieces(far) == b"hello from a small file"
    assert fs._unpacked - before == wim.SET_UP + 47_452 + 553_930        # its last step ends where the chunk does
    assert fs._pieces(far) and fs._unpacked - before == wim.SET_UP + 47_452 + 553_930 + far.size     # at hand, and counted
    fs._kept.clear()
    monkeypatch.setattr(wim, "MAX_METADATA_ALL", fs._unpacked + 100_000)
    with pytest.raises(ArchiveError, match="more than the"):
        fs._pieces(far)
    assert not any(len(d.out) for d in fs._kept.values())


def test_several_readers_of_one_chunk(made):
    """The GUI reads on several threads: a decoder is one at a time."""
    from concurrent.futures import ThreadPoolExecutor

    fs = _open(made["solid.esd"])
    members = [m for m in _held(fs) if m.info.get("_blob")] * 4
    with ThreadPoolExecutor(6) as pool:
        assert all(good for good, _ in pool.map(fs.verify, members))


def test_links_in_solid_blocks_have_a_budget(made, monkeypatch):
    fs = _open(made["solid.esd"])
    assert fs.lookup("/link.txt").link == "folder\\random.bin" and fs.lookup("/junction").link.endswith("\\folder\\deeper")
    monkeypatch.setattr(lzms, "STEP", 10)
    cost = wim.SET_UP + 47_452 + 553_671 + 80           # of the link: the chunk as it is packed, and up to the link's end
    monkeypatch.setattr(wim, "MAX_LINKS", cost - 1)
    fs = _open(made["solid.esd"])
    assert fs.lookup("/link.txt").link is None and "was not read" in fs.lookup("/link.txt").info["note"]
    monkeypatch.setattr(wim, "MAX_LINKS", cost + 50)   # the junction's data is 95 bytes after it
    fs = _open(made["solid.esd"])
    assert fs.lookup("/link.txt").link == "folder\\random.bin" and fs.lookup("/junction").link is None


def test_a_solid_image_is_checked_in_the_order_of_its_blocks(made):
    fs = _open(made["solid.esd"])
    rows = [r["path"] for r in check(fs)]
    assert all(r["status"] == "ok" for r in check(fs)) and len(rows) >= 9
    order = [fs.lookup(p).info["_blob"].offset for p in rows if fs.lookup(p).info.get("_blob") and "[lists" not in p]
    assert order == sorted(order)
