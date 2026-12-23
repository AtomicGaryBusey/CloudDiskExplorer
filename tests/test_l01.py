"""EnCase logical evidence files (L01): cdexp/l01.py, archive/l01fs.py, and ewf.EwfDisk reading an L01's media data.

The real check was two L01s EnCase 7.2.4.2 wrote of an iPhone (Digital Corpora, 2012 National Gallery DC scenario,
extra/tracy-phone-encase): every file's bytes the same as libewf's ewfexport -f files wrote (9,219 and 13,867 files,
a sparse one and one with duplicate data among them), every folder there, every recorded MD5 matching (108 and 148);
test_the_real_l01s repeats it where those files and the export are in .cache/l01-ngdc
(tests/fixtures/get-l01-ngdc.sh; docs/research-log.md). The
tests here build L01s in the same layout as those (EnCase 7's column order, its 524160-sector volume section)."""

import hashlib
import os
import struct
import zlib
from pathlib import Path

import pytest

from cdexp import cli, ewf, l01
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

KEYS = ["mid", "ls", "be", "id", "cr", "ac", "wr", "mo", "dl", "sig", "ha", "sha", "p", "n", "du", "lo", "po", "pm",
        "oes", "opr", "src", "sub", "cid", "jq", "alt", "ep", "aq", "cfi", "sg", "lpt"]
CHUNK = 512
REAL = Path(__file__).parent.parent / ".cache" / "l01-ngdc"


def _adler(data: bytes) -> int:
    return zlib.adler32(data) & 0xFFFFFFFF


def _section(kind: str, at: int, body: bytes, last: bool = False) -> bytes:
    size = 76 + len(body)
    head = kind.encode().ljust(16, b"\0") + struct.pack("<QQ", at if last else at + size, size) + bytes(40)
    return head + struct.pack("<I", _adler(head)) + body


def ltree(entries: list[tuple[int, dict]], total: int, md5_ok: bool = True) -> bytes:
    """The ltree section's data: `entries` as (children, values) in pre-order, the root first."""
    lines = ["5", "rec", "tb\tcl", f"{total}\t1", "", "perm", "0\t1", "p\tn", "0\t0", "1\t", "", "srce", "0\t1",
             "p\tn", "0\t0", "\t", "", "sub", "0\t1", "p\tn", "0\t0", "\t", "", "entry", f"{len(entries)}\t1",
             "\t".join(KEYS)]
    for children, values in entries:
        lines += [f"26\t{children}", "\t".join(values.get(k, "") for k in KEYS)]
    text = ("\n".join(lines) + "\n\n").encode("utf-16-le", "surrogatepass")
    head = (hashlib.md5(text).digest() if md5_ok else bytes(16)) + struct.pack("<Q", len(text))
    head += struct.pack("<I", _adler(head + bytes(24))) + bytes(20)
    return head + text


def write_l01(path: Path, data: bytes, entries, md5_ok: bool = True) -> None:
    media = bytearray(1052)
    media[0] = 0x0E                                         # logical evidence
    struct.pack_into("<IIIQ", media, 4, 0, 1, CHUNK, 524160)   # EnCase 7: no chunk count, a placeholder sector count
    media[1048:1052] = struct.pack("<I", _adler(bytes(media[:1048])))
    out = bytearray(b"LVF\x09\x0d\x0a\xff\x00\x01" + struct.pack("<HH", 1, 0))
    out += _section("volume", len(out), bytes(media))
    chunks, offsets = b"", []
    sectors_at = len(out) + 76
    for i in range(0, max(len(data), 1), CHUNK):
        piece = data[i:i + CHUNK]
        offsets.append(sectors_at + len(chunks))
        chunks += piece + struct.pack("<I", _adler(piece))
    out += _section("sectors", len(out), chunks)
    head = struct.pack("<IIQI", len(offsets), 0, 0, 0)        # count, base offset 0: the offsets are the file's
    head += struct.pack("<I", _adler(head))
    table = struct.pack(f"<{len(offsets)}I", *offsets)
    out += _section("table", len(out), head + table + struct.pack("<I", _adler(table)))
    out += _section("ltree", len(out), ltree(entries, len(data), md5_ok))
    out += _section("done", len(out), b"", last=True)
    path.write_bytes(bytes(out))


def _entry(name, data_at=None, size=None, folder=False, **values):
    v = {"n": name, "mid": "0" * 32, "ha": "0" * 32, "sha": "0" * 40, "pm": "-1"}
    if folder:
        v["p"] = "1"
    if data_at is not None:
        v["be"] = f"1 {data_at[0]:x} {data_at[1]:x}"
    if size is not None:
        v["ls"] = str(size)
    v.update({k: str(x) for k, x in values.items()})
    return v


HELLO = b"hello from the phone\n"
NOTE = b"a note, deleted\n"
PROPS = b"\x02" + bytes(7) + b"EnCase record properties"
DUP = b"duplicated bytes!"


def sample() -> tuple[bytes, list]:
    """The media data and the tree: Docs/ (with folder data), Docs/hello.txt (MD5 recorded), Docs/a$b (deleted),
    Docs/x/y (a name with a slash), zeros.bin (sparse, 4096 x 0x00), dup.bin (sparse, its data at du), short.txt
    (its extent shorter than its size)."""
    data = b"\x01" + PROPS + HELLO + NOTE + b"\x00" + DUP + b"\x01" + b"abc"
    at = {}
    pos = 0
    for key, piece in (("root", b"\x01"), ("props", PROPS), ("hello", HELLO), ("note", NOTE), ("zero", b"\x00"),
                       ("dup", DUP), ("dupbyte", b"\x01"), ("short", b"abc")):
        at[key] = (pos, len(piece))
        pos += len(piece)
    entries = [
        (4, {"n": "LogicalEntries", "p": "1", "be": "0", "pm": "-1"}),
        (3, _entry("Docs", at["props"], folder=True)),
        (0, _entry("hello.txt", at["hello"], len(HELLO), ha=hashlib.md5(HELLO).hexdigest().upper(),
                   cr=1341520842, wr=1341520800)),
        (0, _entry("a$b", at["note"], len(NOTE), opr=l01.DELETED)),
        (0, _entry("x/y", at["hello"], len(HELLO))),
        (0, _entry("zeros.bin", at["zero"], 4096, opr=l01.SPARSE)),
        (0, _entry("dup.bin", at["dupbyte"], len(DUP), opr=l01.SPARSE, du=at["dup"][0])),
        (0, _entry("short.txt", at["short"], 10)),
    ]
    return data, entries


def test_the_files_of_an_l01(env, capsys):
    data, entries = sample()
    path = env / "phone.L01"
    write_l01(path, data, entries)
    disk = ewf.EwfDisk([open(path, "rb")], [str(path)])
    assert disk.size == len(data) and disk.read() == data      # the ltree's total, not 524160 sectors
    root, items, _ = disk.l01
    assert root == "LogicalEntries" and [e.name for e in items][:2] == ["Docs", "hello.txt"]
    assert [items[e.parent].name if e.parent is not None else None for e in items] == \
        [None, "Docs", "Docs", "Docs", None, None, None]
    disk.close()

    def out(*args):
        cli.main(list(args))
        return capsys.readouterr().out

    listing = out("ls", "-l", str(path), "/Docs")
    assert "[folder data]" in listing and "hello.txt" in listing and "x\\x2Fy" in listing
    assert out("cat", str(path), "/Docs/hello.txt").encode() == HELLO
    assert out("cat", str(path), "/Docs/x\\x2Fy").encode() == HELLO
    assert out("cat", str(path), "/zeros.bin").encode() == bytes(4096)          # one byte, repeated
    assert out("cat", str(path), "/dup.bin").encode() == DUP                     # the data at du, not the byte
    assert out("cat", str(path), "/short.txt") == "abc"
    assert out("cat", str(path), "/Docs/[folder data]").encode() == PROPS
    stat = out("stat", str(path), "/Docs/hello.txt")
    assert "md5 " + hashlib.md5(HELLO).hexdigest() in stat and "2012-07-05" in out(
        "ls", "-l", str(path), "/Docs")                                          # cr/wr, as POSIX seconds
    assert "not a file of the source" in out("stat", str(path), "/Docs/[folder data]")
    assert "deleted" in out("stat", str(path), "/Docs/a$b")
    assert "size 10 recorded, 3 bytes of data stored" in out("stat", str(path), "/short.txt")
    checked = out("check-archive", str(path))
    assert "1 ok, 0 bad" in checked


def test_a_wrong_hash_is_bad_and_a_damaged_ltree_is_refused(env, capsys):
    data, entries = sample()
    entries[2][1]["ha"] = "0123456789ABCDEF0123456789ABCDEF"
    path = env / "x.L01"
    write_l01(path, data, entries)
    with pytest.raises(SystemExit, match="1 member"):
        cli.main(["check-archive", str(path)])
    assert "0 ok, 1 bad" in capsys.readouterr().out
    write_l01(path, data, entries, md5_ok=False)
    with pytest.raises(SystemExit, match="does not match the MD5"):
        cli.main(["ls", str(path), "/"])


def test_the_gui_lists_and_reads_an_l01(server, env):
    data, entries = sample()
    path = env / "phone.L01"
    write_l01(path, data, entries)
    server.json("POST", "/api/disks", {"name": "ph", "url": str(path)}, expect=201)
    info = server.json("GET", "/api/disks/ph")
    assert "L01" in info["image"] and info["volumes"][0]["label"] == "0"
    assert info["volumes"][0]["fs_type"] == "archive"       # as its index records it (index.other_kind compares them)
    job = server.json("POST", vol_url("ph", "0", "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    rows = {r["name"]: r for r in server.json("GET", vol_url("ph", "0", "ls", path="/Docs"))}
    assert rows["hello.txt"]["size"] == len(HELLO) and rows["a$b"]["deleted"] is True
    assert set(rows) == {"hello.txt", "a$b", "x\\x2Fy", "[folder data]"}


def test_crafted_trees_are_refused():
    def text(lines):
        return "\n".join(["5", "rec", "tb", "100", "", "entry", "1\t1", "n\tbe\tp\tls"] + lines) + "\n\n"
    with pytest.raises(l01.L01Error, match="more entries than"):
        l01.entries(text(["26\t1", "R\t0\t1\t", "26\t0", "a\t1 0 5\t\t5", "26\t0", "b\t1 0 5\t\t5"]), 100)
    with pytest.raises(l01.L01Error, match="ends before"):
        l01.entries(text(["26\t2", "R\t0\t1\t", "26\t0", "a\t1 0 5\t\t5"]), 100)
    with pytest.raises(l01.L01Error, match="past the media data"):
        l01.entries(text(["26\t1", "R\t0\t1\t", "26\t0", "a\t1 60 5\t\t5"]), 100)   # 0x60 + 5 > 100
    with pytest.raises(l01.L01Error, match="extents"):
        l01.entries(text(["26\t1", "R\t0\t1\t", "26\t0", f"a\t{l01.MAX_EXTENTS + 1} 0 1\t\t1"]), 100)
    with pytest.raises(l01.L01Error, match="not numbers"):
        l01.entries(text(["26\t1", "R\t0\t1\t", "26\t0", "a\t1 0 zz\t\t5"]), 100)
    with pytest.raises(l01.L01Error, match="extents"):
        l01.entries(text(["26\t1", "R\t0\t1\t", "26\t0", "a\t" + "9" * 5000 + " 0 1\t\t5"]), 100)
    root, items, _ = l01.entries(text(["26\t1", "\ud800R\t0\t1\t", "26\t0", "\ud800a\t1 S 0 5\t\t5"]), 100)
    assert root == "\\uD800R" and items[0].name == "\\uD800a" and items[0].extents == [(0, 5)]   # lone surrogates


def test_segment_names_and_an_lx01_is_still_refused(env, tmp_path):
    assert ewf.segment_names("/x/phone.L01")[:2] == ["phone.L02", "phone.L03"]
    assert ewf.segment_names("/x/phone.l01")[-1] == "phone.zzz" and len(ewf.segment_names("/x/p.L01")) == 10238
    path = tmp_path / "x.Lx01"
    path.write_bytes(ewf.EWF2[1] + bytes(4096))
    with pytest.raises(SystemExit, match="Lx01"):
        cli.main(["info", str(path)])


PUBLISHED = __import__("json").loads((Path(__file__).parent / "fixtures" / "l01-ngdc.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def published_l01s():
    """The two L01s fetched from Digital Corpora once per machine (37 MB, kept in CDEXP_L01_CACHE or cdexp-l01-ngdc
    in the temporary folder), each checked by its SHA-256. The owner's choice, 2026-12-03: the real-L01 check ran
    only where someone had fetched them and run libewf by hand."""
    if os.environ.get("CDEXP_NETWORK_TESTS") != "1":
        pytest.skip("Digital Corpora's two L01s: set CDEXP_NETWORK_TESTS=1 to fetch them (37 MB)")
    import tempfile
    import urllib.request

    folder = Path(os.environ.get("CDEXP_L01_CACHE") or Path(tempfile.gettempdir()) / "cdexp-l01-ngdc")
    folder.mkdir(parents=True, exist_ok=True)
    for name, published in PUBLISHED["l01s"].items():
        path = folder / name
        if path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == published["sha256"]:
            continue
        with urllib.request.urlopen(published["url"], timeout=300) as response:
            data = response.read()
        assert hashlib.sha256(data).hexdigest() == published["sha256"], f"{name} is not the file published"
        path.write_bytes(data)
    return folder


@pytest.mark.parametrize("name", sorted(PUBLISHED["l01s"]))
def test_the_published_l01s_read_as_libewf_exports_them(name, published_l01s):
    """Every file's bytes and every folder as libewf's ewfexport -f files wrote them, compared by a digest of the
    sorted (path, SHA-256) lines (tests/fixtures/l01-ngdc.json), and every recorded MD5 matching."""
    expected = PUBLISHED["l01s"][name]
    with open(published_l01s / name, "rb") as fh:
        disk = ewf.EwfDisk([fh], [name])
        root, items, _ = disk.l01
        paths, files, folders, hashed = [], [], [root], 0
        for e in items:
            paths.append(e.name if e.parent is None else f"{paths[e.parent]}/{e.name}")
            if e.folder:
                folders.append(f"{root}/{paths[-1]}")
                continue
            files.append(f"{root}/{paths[-1]}\t{hashlib.sha256(l01.EntryReader(disk, e).read()).hexdigest()}")
            ok, why = l01.verify(disk, e)
            assert ok is not False, paths[-1]
            hashed += ok is True
            if ok:        # SHA-256 and SHA-384 too, from the same read (the owner's go-ahead, 2026-12-11)
                data = l01.EntryReader(disk, e).read()
                assert f"SHA-256 {hashlib.sha256(data).hexdigest()}, SHA-384 {hashlib.sha384(data).hexdigest()}" in why
        disk.close()
    assert (len(files), len(folders)) == (expected["files"], expected["folders"])
    assert hashlib.sha256("".join(f"{f}\n" for f in sorted(files)).encode()).hexdigest() == expected["files_sha256"]
    assert hashlib.sha256("".join(f"{f}\n" for f in sorted(folders)).encode()).hexdigest() == \
        expected["folders_sha256"]
    assert (len(files), hashed) in ((9219, 108), (13867, 148))


@pytest.mark.skipif(not (REAL / "oracle").is_dir(), reason="the Digital Corpora L01s and their ewfexport output "
                    "are not in .cache/l01-ngdc: tests/fixtures/get-l01-ngdc.sh fetches them (with CDEXP_NETWORK_TESTS=1 "
                    "test_the_published_l01s_read_as_libewf_exports_them checks them without)")
@pytest.mark.parametrize("name", ["tracy-phone-2012-07-05-1640.L01", "Tracy-phone-2012-07-15-1316.L01"])
def test_the_real_l01s(name):
    disk = ewf.EwfDisk([open(REAL / name, "rb")], [name])
    root, items, _ = disk.l01
    exported = REAL / "oracle" / f"{name}.files" / root
    paths, same, hashed = [], 0, 0
    for e in items:
        paths.append(e.name if e.parent is None else f"{paths[e.parent]}/{e.name}")
        on_disk = exported / paths[-1].replace("$", "\\x24")       # ewfexport writes "$" as "\x24"
        if e.folder:
            assert on_disk.is_dir(), paths[-1]
            continue
        assert l01.EntryReader(disk, e).read() == on_disk.read_bytes(), paths[-1]
        same += 1
        ok, _ = l01.verify(disk, e)
        assert ok is not False
        hashed += ok is True
    assert same == sum(len(f) for _, _, f in os.walk(exported))
    assert (same, hashed) in ((9219, 108), (13867, 148))
    disk.close()


def test_paths_of_deep_long_names_are_bounded(monkeypatch):
    """Each entry's path repeats its parents': a deep tree of long names is refused, not built."""
    from cdexp.archive import ArchiveError
    from cdexp.archive.l01fs import L01FS

    monkeypatch.setattr(l01, "MAX_PATH_TOTAL", 10_000)
    depth = 60
    lines = ["5", "rec", "tb", "100", "", "entry", "1\t1", "n\tbe\tp\tls", "26\t1", "R\t0\t1\t"]
    for i in range(depth):
        lines += [f"26\t{1 if i < depth - 1 else 0}", "n" * 200 + "\t0\t1\t"]
    media = type("M", (), {})()
    media.l01 = l01.entries("\n".join(lines) + "\n\n", 100)
    fs = L01FS(type("F", (), {"parent": media})())
    with pytest.raises(ArchiveError, match="more than 10000 characters"):
        fs.members()
