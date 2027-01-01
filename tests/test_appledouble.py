"""AppleDouble files (cdexp/appledouble.py): what macOS keeps in `._NAME` on volumes and in archives that have no place for it. The bytes here are
laid out as macOS 27's; tests/macos/compare.py, run by test_macos_compare.py on a Mac, checks the reader against macOS itself."""

import hashlib
import io
import json
import plistlib
import random
import struct
import tarfile
import zipfile

import pytest

from cdexp import appledouble, cli, filetype, quarantine
from test_gui import env, server  # noqa: F401 (fixtures)

FROMS = plistlib.dumps(["https://files.example/a.pdf", "https://mail.example/"], fmt=plistlib.FMT_BINARY)
MARK = b"q/0083;6ad80cdc;Safari;11111111-2222-3333-4444-555555555555"
HELD = {quarantine.ATTRIBUTE: MARK, quarantine.WHERE_FROMS: FROMS}


def made(attributes, finder=bytes(32), fork=None) -> bytes:
    """As macOS lays one out: the Finder part with the attributes behind it, then the resource fork."""
    names = b""
    at = 0x78 + sum((11 + len(n.encode()) + 1 + 3) & ~3 for n in attributes)
    values = b""
    for name, value in attributes.items():
        entry = struct.pack(">IIHB", at + len(values), len(value), 0, len(name.encode()) + 1) + name.encode() + b"\0"
        names += entry.ljust(len(entry) + 3 & ~3, b"\0")
        values += value
    head = b"ATTR" + struct.pack(">IIII12xHH", 0, at + len(values), at, len(values), 0, len(attributes)) if attributes else b""
    body = finder + (b"\0\0" + head + names + values if attributes else b"")
    fork = fork if fork is not None else appledouble.BLANK_FORK
    return (struct.pack(">II", appledouble.MAGIC, 0x20000) + b"Mac OS X        " + struct.pack(">H", 2)
            + struct.pack(">IIIIII", 9, 0x32, len(body), 2, 0x32 + len(body), len(fork)) + body + fork)


def test_what_one_holds():
    double = appledouble.parse(made({**HELD, "user.é": b""}, finder=b"PDF prvw" + bytes(24), fork=b"a real fork"))
    assert {a.name: a.value for a in double.attributes} == {
        **HELD, "user.é": b"", "com.apple.FinderInfo": b"PDF prvw" + bytes(24), "com.apple.ResourceFork": b"a real fork"}
    assert not list(double.problems)
    blank = appledouble.parse(made({}))
    assert blank.attributes == [] and not list(blank.problems)      # neither 32 zeros nor macOS's own blank fork is anything
    for other in (b"", b"\0\5\x16\7", b"text" * 20, made({}).replace(b"\0\2\0\0", b"\0\3\0\0", 1)):
        assert appledouble.parse(other) is None


def test_only_the_very_fork_that_macos_writes_for_none_is_left_out():
    """A fork that has that text somewhere in it was not shown, and nothing said so (the security review of 2026-12-31)."""
    text = b"This resource fork intentionally left blank"
    # as macOS 27.3.1 wrote it beside a file on FAT32
    assert appledouble.BLANK_FORK.hex() == ("0000010000000100000000000000001e" + text.hex() + "202020" + "00" * 194
                                            + "0000010000000100000000000000001e" + "00" * 8 + "001c001effff")
    blank = appledouble.BLANK_FORK
    for fork in (b"PREFIX|" + text + b"|SUFFIX", text, blank + b"more", blank[:-1], blank[:100] + b"hidden" + blank[106:], bytes(286)):
        double = appledouble.parse(made({}, fork=fork))
        assert [(a.name, a.size, a.value) for a in double.attributes] == [("com.apple.ResourceFork", len(fork), fork)]


def test_a_damaged_one_says_what_is_lost():
    raw = made(HELD)
    at = raw.index(struct.pack(">I", len(FROMS)))
    double = appledouble.parse(raw[:at] + struct.pack(">I", 1 << 31) + raw[at + 4:])
    assert double.value(quarantine.ATTRIBUTE) == MARK and double.value(quarantine.WHERE_FROMS) is None
    assert ["kMDItemWhereFroms" in p and "past the file's end" in p for p in double.problems] == [True]
    part = appledouble.parse(raw[:0x90], len(raw))
    assert "all that is read" in " ".join(part.problems)
    many = bytearray(raw)
    struct.pack_into(">H", many, 0x76, 0xFFFF)
    struct.pack_into(">H", many, 24, 0xFFFF)
    double = appledouble.parse(bytes(many))
    assert len(double.attributes) <= appledouble.MAX_ATTRIBUTES + appledouble.MAX_PARTS and list(double.problems)
    rng = random.Random(1)
    for _ in range(3000):
        bad = bytearray(raw)
        for _ in range(rng.randrange(1, 6)):
            bad[rng.randrange(8, len(bad))] = rng.randrange(256)
        appledouble.parse(bytes(bad[:rng.randrange(20, len(bad) + 1)]), len(raw))


def test_parts_that_overlap_and_values_made_to_be_large(tmp_path, monkeypatch, capsys):
    """Found by the review of the commit: thousands of attributes that all name the same bytes, a plist that names one string a thousand
    times, and a time of many digits, which ended the whole list."""
    count = 3000
    head = made({f"n{i:04}": b"" for i in range(count)})
    raw = bytearray(head + b"v" * 500_000)
    at = 0x78
    for _ in range(count):
        struct.pack_into(">II", raw, at, len(head), 500_000)
        at += (11 + raw[at + 10] + 3) & ~3
    double = appledouble.parse(bytes(raw))
    assert sum(len(a.value or b"") for a in double.attributes) <= len(raw) and any("overlap" in p for p in double.problems)
    twice = bytearray(made(HELD))
    struct.pack_into(">I", twice, 38, 9)
    assert any("a second part of type 9" in p for p in appledouble.parse(bytes(twice)).problems)
    big = made({}, fork=b"r" * (appledouble.HEAD + 10))
    double = appledouble.parse(big[:appledouble.HEAD], len(big))
    assert [(a.name, a.size, a.value) for a in double.attributes] == [("com.apple.ResourceFork", appledouble.HEAD + 10, None)]
    assert not list(double.problems) and "first 1 MiB" in appledouble.meaning("com.apple.ResourceFork", None)

    long = plistlib.dumps(["x" * 1000] * 5000, fmt=plistlib.FMT_BINARY)       # (one string, named 5000 times)
    assert len(long) < 20_000 and len(" | ".join(quarantine.where_froms(long))) < 70_000 and "the rest is not given" in quarantine.where_froms(long)[-1]
    digits = b"0083;" + b"f" * 5000 + b";Safari;"
    assert quarantine.parse_attribute(digits) is None and quarantine.parse_attribute(b"f" * 5000 + b";1;a;") is None
    assert "quarantined" in appledouble.meaning(quarantine.ATTRIBUTE, b"0083;" + b"f" * 16 + b";Safari;")

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    with zipfile.ZipFile(tmp_path / "bad.zip", "w") as z:
        z.writestr("._bad", made({quarantine.ATTRIBUTE: digits, quarantine.WHERE_FROMS: FROMS}))
        z.writestr("._large", made({quarantine.ATTRIBUTE: MARK, quarantine.WHERE_FROMS: b"x" * 70_000}))
        z.writestr("._good", made(HELD))
    cli.main(["quarantine", str(tmp_path / "bad.zip"), "--format", "json"])
    said = capsys.readouterr()
    assert {json.loads(line)["path"] for line in said.out.splitlines()} == {"/bad", "/large", "/good"}
    assert "is 70000 bytes, more than is read" in said.err

    def fails(*_):
        raise RuntimeError("no meaning")

    monkeypatch.setattr(appledouble, "meaning", fails)
    cli.main(["stat", str(tmp_path / "bad.zip"), "/._good"])
    out = capsys.readouterr().out
    assert "no meaning" in out and quarantine.WHERE_FROMS in out


def test_values_over_one_another_and_a_list_cut_short_are_said():
    """The engineering review of 7dfe68fe: two attributes over the file's own first bytes, and a name cut in its middle, were given with no word."""
    assert not list(appledouble.parse(made(HELD, fork=b"r" * 300)).problems)
    raw = bytearray(made({"a": b"1" * 26, "b": b"2" * 26}))
    second = 0x78 + 16
    for at in (0x78, second):
        struct.pack_into(">II", raw, at, 0, 26)
    double = appledouble.parse(bytes(raw))
    assert [a.name for a in double.attributes] == ["a", "b"] and any(p.startswith("2 of its values lie over another") for p in double.problems)
    raw = bytearray(made({"a": b"1" * 60, "b": b"2" * 5, "c": b"3" * 5}))       # two apart from each other, both in a third
    begins = struct.unpack_from(">I", raw, 0x78)[0]
    for n, at in ((1, 5), (2, 30)):
        struct.pack_into(">I", raw, 0x78 + 16 * n, begins + at)
    assert any(p.startswith("2 of its values lie over another") for p in appledouble.parse(bytes(raw)).problems)
    raw = bytearray(made({"a": b"1", "b": b"2"}))
    raw[second + 10] = 200
    double = appledouble.parse(bytes(raw))
    assert [a.name for a in double.attributes] == ["a"] and "the list of its attributes is cut short" in double.problems
    raw = made({"a": b"1", "b": b"2"}, fork=b"r" * 400)
    place = next(i for i in range(26, 62, 12) if struct.unpack_from(">I", raw, i)[0] == 9)
    start = struct.unpack_from(">I", raw, place + 4)[0]
    short = bytearray(raw)
    struct.pack_into(">I", short, place + 8, second - start)         # the part ends before the second entry
    double = appledouble.parse(bytes(short))
    assert "b" not in [a.name for a in double.attributes] and "the list of its attributes is cut short" in double.problems


def test_whose_it_is():
    for folder in ("/__MACOSX_backup", "/__MACOSX.old", "/a/__MACOSX"):
        assert appledouble.belongs_to(folder + "/._b") == folder + "/b"
    assert appledouble.belongs_to("/__MACOSX/._b") == "/b"
    assert appledouble.belongs_to("/a/._b") == "/a/b" and appledouble.belongs_to("/__MACOSX/a/._b") == "/a/b"
    assert appledouble.paths_for("/a/b") == ["/a/._b", "/__MACOSX/a/._b"] and appledouble.paths_for("/b") == ["/._b", "/__MACOSX/._b"]
    assert not appledouble.is_double("/a/._") and appledouble.is_double("/a/._b")


def test_a_link_kept_as_a_file_and_stored_characters():
    target = "../a folder/é".encode()
    for after in b"\n\0":                       # macOS's exFAT driver, and its FAT one
        raw = b"XSym\n%04d" % len(target) + bytes([after]) + hashlib.md5(target).hexdigest().encode() + b"\n" + target + b"\n"
        raw = raw.ljust(1067)
        assert appledouble.link_target(raw, 1067) == target.decode()
        assert filetype.describe("photo.jpg", lambda at, n, raw=raw: raw[at:at + n], 1067) == {"file_type": filetype.XSYM, "type_mismatch": None}
    assert appledouble.link_target(raw.replace(b"folder", b"fo1der"), 1067) is None         # (its MD5 is another's)
    assert appledouble.link_target(raw + b" ", 1068) is None
    script = b"XSym\n0001\nnot a link's hash\necho hidden\n".ljust(1067)      # (it was named a link by its first bytes)
    assert "does not fit" in filetype.describe("photo.jpg", lambda at, n: script[at:at + n], 1067)["type_mismatch"]
    assert filetype.describe("a.txt", lambda at, n: raw[at:at + n], 5000)["file_type"] != filetype.XSYM
    assert appledouble.mac_name("a\uf022b\uf028") == "a:b " and appledouble.mac_name("two.\uf029\uf001") == "two..\x01"
    assert appledouble.mac_name("plain \uf02a\uf000") is None


def test_the_type_of_one():
    raw = made(HELD)
    assert filetype.describe("._photo.jpg", lambda at, n: raw[at:at + n], len(raw)) == {"file_type": filetype.APPLEDOUBLE, "type_mismatch": None}
    assert "does not fit" in filetype.describe("photo.jpg", lambda at, n: raw[at:at + n], len(raw))["type_mismatch"]


@pytest.fixture
def archives(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    alone = made({quarantine.WHERE_FROMS: FROMS})
    with zipfile.ZipFile(tmp_path / "made.zip", "w") as z:
        for name, data in (("docs/a.pdf", b"%PDF-"), ("__MACOSX/docs/._a.pdf", made(HELD)), ("__MACOSX/docs/._gone.pdf", alone),
                           ("docs/._not one", b"text"), ("docs/plain.txt", b"1"), ("__MACOSX/docs/._plain.txt", made({"user.x": b"1"}))):
            z.writestr(name, data)
    with tarfile.open(tmp_path / "made.tar", "w") as t:
        for name, data in (("docs/._a.pdf", made(HELD)[:-60]), ("docs/a.pdf", b"%PDF-")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return tmp_path


def test_the_downloads_in_an_archive_made_on_a_mac(archives, capsys):
    cli.main(["quarantine", str(archives / "made.zip"), "--format", "json"])
    said = capsys.readouterr()
    rows = {r["path"]: r for r in map(json.loads, said.out.splitlines())}
    assert set(rows) == {"/docs/a.pdf", "/docs/gone.pdf"}
    a, gone = rows["/docs/a.pdf"], rows["/docs/gone.pdf"]
    assert (a["kind"], a["flags"], a["agent"], a["quarantined"]) == ("download", "0083", "Safari", "2026-10-21T00:52:44.0000000Z")
    assert a["where_froms"] == gone["where_froms"] == "https://files.example/a.pdf | https://mail.example/"
    assert "/__MACOSX/docs/._a.pdf" in a["note"] and "anyone can" in a["note"] and "is not there" not in a["note"]
    assert gone["flags"] is None and "the file itself is not there" in gone["note"]
    cli.main(["quarantine", str(archives / "made.tar"), "--format", "json"])
    said = capsys.readouterr()
    assert [json.loads(line)["path"] for line in said.out.splitlines()] == ["/docs/a.pdf"]
    assert "the resource fork is said to end at byte" in said.err           # what is lost of one is told


def test_stat_shows_them(archives, capsys):
    cli.main(["stat", str(archives / "made.zip"), "/docs/a.pdf"])
    out = capsys.readouterr().out
    assert "in /__MACOSX/docs/._a.pdf: https://files.example/a.pdf | https://mail.example/" in out
    assert "quarantined 2026-10-21T00:52:44Z, by Safari, flags 0083" in out
    cli.main(["stat", str(archives / "made.zip"), "/__MACOSX/docs/._plain.txt"])
    out = capsys.readouterr().out
    assert "for the file it is named after" in out and "user.x" in out
    cli.main(["stat", str(archives / "made.zip"), "/docs/._not one"])
    assert "AppleDouble" not in capsys.readouterr().out


def test_the_api_gives_them(archives, server):  # noqa: F811
    from test_gui import vol_url

    server.json("POST", "/api/disks", {"url": str(archives / "made.zip"), "name": "madezip"}, expect=201)
    cli.main(["index", "madezip"])
    entry = server.json("GET", vol_url("madezip", "0", "entry", path="/docs/a.pdf"))
    assert {a["name"] for a in entry["xattrs"]["attributes"]} == set(HELD) and entry["xattrs"]["problems"] == []
    assert "mac_name" not in entry and "mac_link" not in entry


def test_the_name_and_the_link_in_stat_and_the_api(tmp_path, server, capsys):  # noqa: F811
    from test_gui import vol_url

    raw = (b"XSym\n0001\n" + hashlib.md5(b"b").hexdigest().encode() + b"\nb\n").ljust(1067)
    with zipfile.ZipFile(tmp_path / "names.zip", "w") as z:
        z.writestr("a\uf022b", raw)
    cli.main(["stat", str(tmp_path / "names.zip"), "/a\uf022b"])
    out = capsys.readouterr().out
    assert "name on a Mac" in out and "a:b" in out and "-> b" in out
    server.json("POST", "/api/disks", {"url": str(tmp_path / "names.zip"), "name": "names"}, expect=201)
    cli.main(["index", "names"])
    entry = server.json("GET", vol_url("names", "0", "entry", path="/a\uf022b"))
    assert (entry["mac_name"], entry["mac_link"]) == ("a:b", "b")
