"""What a file is from its contents, and extension mismatches (cdexp/filetype.py; stat, find --type-mismatch, the GUI
API's types and type_mismatch, and the fat-orphans and udf-history columns)."""

import io
import json
import random
import struct
import zipfile
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import unquote

import pytest

from cdexp import cli, filetype, files
from test_gui import env, server  # noqa: F401 (fixtures)


def _read(data: bytes):
    return lambda offset, length: data[offset:offset + length]


def _ole(stream_name: str, via_difat: bool = False) -> bytes:
    """A minimal OLE2 (MS-CFB, 512-byte sectors) whose directory names one stream; with via_difat, its FAT sector is
    named only by a DIFAT sector, as in files of more than 109 FAT sectors."""
    sector = 512
    header = bytearray(sector)
    header[0:8] = filetype.OLE_MAGIC
    struct.pack_into("<HHHHH", header, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<I", header, 44, 1)               # FAT sectors
    struct.pack_into("<I", header, 48, 1)               # first directory sector
    difat = [0xFFFFFFFF] * 109
    if via_difat:
        struct.pack_into("<II", header, 68, 2, 1)       # first DIFAT sector 2, one of them
    else:
        difat[0] = 0
    struct.pack_into("<109I", header, 76, *difat)
    fat = struct.pack("<128I", 0xFFFFFFFD, 0xFFFFFFFE, 0xFFFFFFFC, *([0xFFFFFFFF] * 125))
    directory = bytearray(sector)
    for i, name in enumerate(("Root Entry", stream_name)):
        raw = name.encode("utf-16-le") + b"\0\0"
        directory[i * 128:i * 128 + len(raw)] = raw
        struct.pack_into("<H", directory, i * 128 + 64, len(raw))
    out = bytes(header) + fat + bytes(directory)
    if via_difat:
        out += struct.pack("<128I", 0, *([0xFFFFFFFF] * 126), 0xFFFFFFFE)
    return out


def _zip(names) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        for name in names:
            z.writestr(name, "x")
    return buffer.getvalue()


@pytest.mark.parametrize("data, kind", [
    (_ole("WordDocument"), "Word document (Office 97-2003)"),
    (_ole("PowerPoint Document", via_difat=True), "PowerPoint presentation (Office 97-2003)"),
    (_ole("Workbook"), "Excel workbook (Office 97-2003)"),
    (_zip(["[Content_Types].xml", "word/document.xml"]), "Word document (Office Open XML)"),
    (_zip(["[Content_Types].xml", "xl/workbook.xml"]), "Excel workbook (Office Open XML)"),
    (_zip(["readme.txt"]), "ZIP archive"),
    (b"%PDF-1.7\n", "PDF document"), (b"\xff\xd8\xff\xe0\0\x10JFIF", "JPEG image"),
    (b"#!AMR\n" + bytes(20), "AMR audio"), (b"\0\0\0\x18ftypqt  ", "QuickTime movie"),
    (b"RIFF\0\0\0\0AVI LIST", "AVI video"), (b"plain words\nand more\n", "text"),
])
def test_signatures(data, kind):
    assert filetype.identify(_read(data))["type"] == kind


def test_mismatches():
    word = filetype.identify(_read(_ole("WordDocument")))
    assert filetype.mismatch("winter_storm.amr", word) == \
        "the extension .amr does not fit the contents: Word document (Office 97-2003)"
    assert filetype.mismatch("report.doc", word) is None and filetype.mismatch("report.DOC", word) is None
    assert filetype.mismatch("notes.unknownext", word) is None            # no expectation: no claim
    assert filetype.mismatch("noext", word).startswith("no extension")
    text = filetype.identify(_read(b"just text\n"))
    assert filetype.mismatch("picture.jpg", text) == "the extension .jpg does not fit the contents: text"
    assert filetype.mismatch("readme", text) is None and filetype.mismatch("a.log", text) is None
    assert filetype.identify(_read(bytes(64))) is None and filetype.mismatch("x.jpg", None) is None


def test_damaged_containers_never_raise():
    for data in (filetype.OLE_MAGIC + bytes(40), _ole("WordDocument")[:600], filetype.OLE_MAGIC + b"\xff" * 600,
                 b"PK\x03\x04" + bytes(10)):
        filetype.describe("x.doc", _read(data), len(data))


def _index(tmp_path, contents: dict):
    from cdexp.index import Index, open_index

    index = Index(tmp_path / "i.sqlite")
    rows = [("/", None, "", "dir", 0, 5, 0, *(None,) * 7)]
    for n, (path, data) in enumerate(contents.items()):
        rows.append((path, "/", path[1:], "file", len(data), 10 + n, 0, *(None,) * 7))
    index._insert(rows)
    index._finish({"fs_type": "ntfs"})
    return open_index(tmp_path / "i.sqlite")


def test_find_type_mismatch_and_stat(tmp_path, monkeypatch, capsys):
    contents = {"/diary.txt": _zip(["[Content_Types].xml", "word/document.xml"]), "/real.docx": _zip(
        ["[Content_Types].xml", "word/document.xml"]), "/notes.txt": b"just notes\n", "/cars.db": _ole("Workbook")}
    index = _index(tmp_path, contents)
    monkeypatch.setattr(files, "open_entry", lambda volume, entry, *a, **k: (io.BytesIO(contents[entry["path"]]), [], 1))
    session = SimpleNamespace(volume=SimpleNamespace(fs_type="ntfs", label="0"), index=index,
                              case_insensitive=True, close=lambda: None)
    monkeypatch.setattr(cli, "Session", lambda args, **_: session)
    cli.main(["find", "x", "*", "--type-mismatch"])
    out = capsys.readouterr().out.splitlines()
    assert [line.split("  ")[-1] for line in out] == ["[contents: Excel workbook (Office 97-2003)]",
                                                      "[contents: Word document (Office Open XML)]"]
    assert "/cars.db" in out[0] and "/diary.txt" in out[1]
    assert files.file_type(session.volume, index.lookup("/diary.txt"))["type_mismatch"] == \
        "the extension .txt does not fit the contents: Word document (Office Open XML)"


def test_gui_types(server, fat_image):
    from test_gui import vol_url

    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    label = server.json("GET", "/api/disks/t")["volumes"][0]["label"]
    job = server.json("POST", vol_url("t", label, "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    rows = server.json("GET", vol_url("t", label, "ls", path="/", types=1))
    big = next(r for r in rows if r["name"].lower() == "big.bin")
    assert big["file_type"] is None and big["type_mismatch"] is None     # random bytes: nothing to claim
    plain = server.json("GET", vol_url("t", label, "ls", path="/"))
    assert "file_type" not in next(r for r in plain if r["name"].lower() == "big.bin")   # only when asked
    found = server.json("GET", vol_url("t", label, "find", pattern="*", types=1))
    hello = next(r for r in found if r["name"].lower() == "hello.txt")
    assert hello["file_type"] == "text" and hello["type_mismatch"] is None
    assert server.json("GET", vol_url("t", label, "find", pattern="*", type_mismatch=1)) == []
    entry = server.json("GET", vol_url("t", label, "entry", path=hello["path"]))
    assert entry["file_type"] == "text"
    assert "file-types" in server.json("GET", "/api/info")["features"]


def test_packet_captures():
    """pcap (either byte order, micro- or nanosecond) and pcapng (MCP rounds 8 and 12: the Hacking Case's
    `interception`, a pcap with no extension)."""
    for magic, kind in ((b"\xd4\xc3\xb2\xa1", "pcap capture"), (b"\xa1\xb2\xc3\xd4", "pcap capture"),
                        (b"\x4d\x3c\xb2\xa1", "pcap capture"), (b"\x0a\x0d\x0d\x0a", "pcapng capture")):
        data = magic + bytes(60)
        found = filetype.describe("interception", _read(data), len(data))
        assert found == {"file_type": kind, "type_mismatch": f"no extension, but the contents are: {kind}"}
    data = b"\xd4\xc3\xb2\xa1" + bytes(60)
    assert filetype.describe("x.pcap", _read(data), 64)["type_mismatch"] is None


def test_an_mp4_or_quicktime_movie_that_does_not_begin_with_ftyp():
    """The MCP server's eval round r1205: an MP4 whose first box is a skip box had no type. Leading skip, free,
    wide, pnot and uuid boxes are walked by their sizes to the ftyp (refined by its brand), or, in an old QuickTime
    movie with no ftyp, to its mdat or moov; a box running past the end, or another first box, is nothing."""
    import struct

    def box(kind, body=b""):
        return struct.pack(">I", 8 + len(body)) + kind + body

    def kind_of(data, name="a.bin"):
        return filetype.describe(name, lambda o, n: data[o:o + n], len(data))["file_type"]

    assert kind_of(box(b"skip", bytes(8)) + box(b"ftyp", b"qt  " + bytes(4)) + bytes(64)) == "QuickTime movie"
    assert kind_of(box(b"free") + box(b"ftyp", b"isom" + bytes(4)) + bytes(64)) == "MPEG-4 media"
    assert kind_of(box(b"wide") + box(b"mdat", bytes(64))) == "QuickTime movie"
    found = filetype.describe("holiday.jpg", lambda o, n, d=box(b"wide") + box(b"mdat", bytes(64)): d[o:o + n], 80)
    assert found["type_mismatch"].startswith("the extension .jpg does not fit")
    assert kind_of(box(b"mdat", bytes(64))) is None                 # a bare mdat first: too weak a mark alone
    assert kind_of(struct.pack(">I", 4000) + b"skip" + bytes(64)) is None         # runs past the end
    assert kind_of(box(b"skip") * 9 + box(b"ftyp", b"isom" + bytes(4))) is None    # more than 8 boxes before it


def _ends(data: bytes) -> str:
    return filetype.end_check(lambda o, n: data[o:o + n], len(data))


def test_end_checks_by_type():
    """Whether a file's bytes end as its type ends: JPEG, PNG, GIF, PDF and ZIP; "not checked" for the rest."""
    import io
    import zipfile

    jpeg = b"\xff\xd8\xff\xe0" + b"j" * 20 + b"\xff\xd9"
    png = b"\x89PNG\r\n\x1a\n" + bytes(30) + filetype.PNG_END
    pdf = b"%PDF-1.4\n1 0 obj\n%%EOF\r\n"
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w") as z:
        z.writestr("a.txt", "text")
    archive = packed.getvalue()
    for data, word in ((jpeg, "JPEG"), (png, "PNG"), (pdf, "PDF"), (b"GIF89a....;", "GIF"), (archive, "ZIP")):
        assert _ends(data).startswith(f"ends as a {word} should"), _ends(data)
        assert _ends(data[:-1] + b"!").startswith(f"does not end as a {word} should") or word == "PDF"
    assert _ends(jpeg + b"trailer").endswith("ends 7 bytes before it")
    assert _ends(pdf + b"more").startswith("does not end as a PDF should")
    assert _ends(archive + b"slack") == "does not end as a ZIP should: 5 bytes follow its end record and comment"
    assert _ends(b"plain words") == "not checked: no end mark is checked for this type"
    assert filetype.end_check(lambda o, n: jpeg[o:o + n], len(jpeg) + 100) == "not checked: its end could not be read"


# -- find --type ----------------------------------------------------------------------------------------------------

JPEG = b"\xff\xd8\xff\xe0" + bytes(60)
TYPED = {"/holiday.txt": JPEG, "/a.jpg": JPEG, "/fake.jpg": b"only words\n", "/noise.bin": bytes(range(256)),
         "/empty.jpg": b"", "/gone.jpg": JPEG, "/report.dat": None, "/plain.zip": None, "/app.bin": None}


def _typed(tmp_path, monkeypatch):
    contents = dict(TYPED, **{"/report.dat": _zip(["[Content_Types].xml", "word/document.xml"]),
                              "/plain.zip": _zip(["readme"]), "/app.bin": _zip(["AndroidManifest.xml"])})
    index = _index(tmp_path, contents)
    opened = []

    def open_entry(volume, entry, *a, **k):
        opened.append(entry["path"])
        if entry["path"] == "/gone.jpg":
            raise OSError("its clusters are in use again")
        return io.BytesIO(contents[entry["path"]]), [], 1

    monkeypatch.setattr(files, "open_entry", open_entry)
    session = SimpleNamespace(volume=SimpleNamespace(fs_type="ntfs", label="0"), index=index,
                              case_insensitive=True, close=lambda: None)
    monkeypatch.setattr(cli, "Session", lambda args, **_: session)
    return opened


def test_find_by_type_reads_contents_not_names_after_the_other_filters(tmp_path, monkeypatch, capsys):
    opened = _typed(tmp_path, monkeypatch)

    def run(*args):
        cli.main(["find", "x", *args])
        said = capsys.readouterr()
        return [line.split("  [")[0].split()[-1] for line in said.out.splitlines()], said.err

    names, err = run("*", "--type", "image")
    assert names == ["/a.jpg", "/holiday.txt"]
    assert ("the start of 7 file(s) read, 2 of the type(s) asked for, 1 of no type known here; 1 file(s) could not be "
            "read, so their type is not known; 1 empty") in err
    assert run("*", "--type", "zip-based")[0] == ["/app.bin", "/plain.zip", "/report.dat"]
    assert run("*", "--type", "word,apk")[0] == ["/app.bin", "/report.dat"]
    assert run("*", "--type", "document", "--type", "JPEG image")[0] == ["/a.jpg", "/holiday.txt", "/report.dat"]
    assert run("*", "--type", "image", "--type-mismatch")[0] == ["/holiday.txt"]
    # the other filters first: only what they leave is opened
    opened.clear()
    assert run("*.jpg", "--type", "image")[0] == ["/a.jpg"] and sorted(opened) == ["/a.jpg", "/fake.jpg", "/gone.jpg"]
    monkeypatch.setattr(files, "MAX_TYPE_READS", 2)
    opened.clear()
    _, err = run("*", "--type", "image")
    assert len(opened) == 2 and "6 more NOT read" in err
    with pytest.raises(SystemExit, match="no type 'pictures': give apk, archive"):
        cli.main(["find", "x", "*", "--type", "pictures"])


def test_every_type_cdexp_names_is_in_a_group():
    grouped = frozenset().union(*filetype.TYPE_GROUPS.values())
    plain = {"Windows shortcut (LNK)", "Windows registry hive", "Windows event log (EVTX)", "XML document",
             "binary property list", "Outlook data file (PST/OST)", "vCard", "iCalendar", "RIFF data",
             "Windows animated cursor", "Windows thumbnail cache (Thumbs.db)", filetype.APPLEDOUBLE, filetype.XSYM}
    assert set(filetype._every_type()) - grouped <= plain | {"HEIF image"}
    assert "HEIF image" in filetype.TYPE_GROUPS["image"] and all(filetype.TYPE_GROUPS.values())
    assert filetype.TYPE_GROUPS["image"] >= {"JPEG image", "PNG image", "BMP image", "HEIC image", "Photoshop image"}
    assert "Windows Media (ASF)" in filetype.TYPE_GROUPS["video"] and "Visio drawing (Office Open XML)" in \
        filetype.TYPE_GROUPS["office"]


def test_the_api_finds_by_type_and_says_what_it_read(server, fat_image):
    from test_gui import vol_url

    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    label = server.json("GET", "/api/disks/t")["volumes"][0]["label"]
    job = server.json("POST", vol_url("t", label, "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    response, data = server.request("GET", vol_url("t", label, "find", type="text"))
    rows = json.loads(data)
    assert response.status == 200 and response.getheader("X-Cdexp-Truncated") == "0"
    assert "hello.txt" in [r["name"].lower() for r in rows] and {r["file_type"] for r in rows} == {"text"}
    assert "by%20type" not in response.getheader("X-Cdexp-Note") and "by type: the start of" in \
        unquote(response.getheader("X-Cdexp-Note"))
    assert server.json("GET", vol_url("t", label, "find", type="image")) == []
    response, data = server.request("GET", vol_url("t", label, "find", type="pictures"))
    assert response.status == 400 and b"no type" in data


def test_a_find_by_type_ends_when_the_source_is_gone_and_goes_on_past_a_damaged_file(monkeypatch):
    """Every file after it would fail alike: "could not be read" of each would pass for damage in the image."""
    from cdexp import files
    from cdexp.blob import RemoteError

    rows = [{"kind": "file", "size": 9, "name": n, "deleted": 0} for n in ("a", "b", "c")]

    def opening(error):
        def open_entry(volume, row):
            if row["name"] == "b":
                raise error
            return io.BytesIO(b"GIF89a..;"), None, None
        return open_entry

    gif = filetype.wanted_types(["gif"])
    monkeypatch.setattr(files, "open_entry", opening(OSError("a damaged sector")))
    kept, counts = files.by_type(SimpleNamespace(fs_type="ntfs"), rows, gif)
    assert sorted(kept) == [0, 2] and counts["unread"] == 1
    monkeypatch.setattr(files, "open_entry", opening(RemoteError("no answer")))
    with pytest.raises(RemoteError):
        files.by_type(SimpleNamespace(fs_type="ntfs"), rows, gif)


def _described(name, data):
    said = filetype.describe(name, lambda offset, length: data[offset:offset + length], len(data))
    return said["file_type"], said["type_mismatch"]


@pytest.mark.parametrize("path, data, kind", [
    ("/usr/local/bin/tool", b"\xcf\xfa\xed\xfe" + bytes(60), "Mach-O executable"),
    ("/bin/ls", b"\xca\xfe\xba\xbe" + bytes(60), "Mach-O universal binary or Java class"),
    ("/usr/bin/ls", b"\x7fELF" + bytes(60), "ELF executable"),
    ("/Windows/System32/config/SYSTEM", b"regf" + bytes(60), "Windows registry hive"),
])
def test_what_has_no_extension_of_its_own_is_no_mismatch(path, data, kind):
    """The engineering review's D-902: every program of a Mac was flagged, and so was each registry hive."""
    assert _described(path, data) == (kind, None)
    assert _described(path + ".jpg", data) == (kind, f"the extension .jpg does not fit the contents: {kind}")
    assert _described("/photo", b"\xff\xd8\xff\xe0" + bytes(60))[1] == "no extension, but the contents are: JPEG image"


def test_a_byte_order_mark_alone_makes_no_text():
    """D-902: any file that began FF FE or FE FF was called text."""
    noise = bytes(i * 73 % 251 for i in range(1, 600)) + b"\x00\xd8\x41\x00"      # ends with half a pair, in UTF-16LE
    assert _described("/a.bin", b"\xff\xfe" + b"\x00\xdc" + noise) == (None, None)      # begins with the second half of one
    assert _described("/a.bin", b"\xfe\xff" + b"\xdc\x00" + noise) == (None, None)
    assert _described("/a.bin", b"\xff\xfe" + bytes(64)) == (None, None)                # NULs only
    assert _described("/a.bin", b"\xff\xfe" + b"\x01\x00\x02\x00" * 40) == (None, None)  # control characters only


@pytest.mark.parametrize("text", ["hello w\u00f6rld\r\n", "\u65e5\u672c text\n" * 900, "\U0001f600" * 3000])
def test_text_with_a_byte_order_mark_is_text(text):
    """The last one has its sample end inside a surrogate pair."""
    assert text[0] != "\U0001f600" or ("\ufeff" + text).encode("utf-16-le")[4094:4096] == b"\x3d\xd8"    # a first half
    for data in ("\ufeff" + text).encode("utf-16-le"), ("\ufeff" + text).encode("utf-16-be"), text.encode("utf-32"):
        assert _described("/a.txt", data) == ("text", None)
        assert _described("/a.jpg", data)[1] == "the extension .jpg does not fit the contents: text"


def test_a_byte_order_mark_with_no_character_after_it_is_no_text():
    """The engineering review of 7dfe68fe: nothing was decoded, and nothing is no text."""
    for data in (b"\xff\xfe", b"\xff\xfeA", b"\xff\xfe\x00\x00", b"\xfe\xff", b"\x00\x00\xfe\xff"):
        assert not filetype.textual(data)
    assert filetype.textual(b"\x00\x00\xfe\xff" + "text".encode("utf-32-be")) and filetype.textual("text".encode("utf-32"))


def test_utf16_text_that_ends_with_a_nul_is_text():
    assert _described("/a.txt", ("\ufeff" + "a line\r\n" * 30 + "\x00").encode("utf-16-le")) == ("text", None)
    assert _described("/a.txt", "\ufeffshort\x00".encode("utf-16-le")) == ("text", None)
    assert _described("/a.txt", ("\ufeff" + "ab\x00" * 90).encode("utf-16-le")) == (None, None)


def test_an_svg_without_the_xml_header_is_xml():
    data = b'<svg xmlns="http://www.w3.org/2000/svg"></svg>'
    assert _described("/a.svg", data) == _described("/a.html", data) == ("XML document", None)
    assert _described("/a.jpg", data)[1] == "the extension .jpg does not fit the contents: XML document"


def test_binary_data_after_a_byte_order_mark_is_no_text_and_short_real_texts_are():
    """The engineering review's rule for what D-902 left: characters for private use, and those that are none."""
    import random

    from cdexp.filetype import textual

    chance = random.Random(902)
    taken = {size: sum(textual(b"\xff\xfe" + chance.randbytes(size)) for _ in range(500)) for size in (64, 256)}
    assert taken[64] < 60 and taken[256] < 4           # 181 and 12 before
    assert not textual(b"\xff\xfe\x00\x01\x02\x03\x80\x81\x82\x83" * 5)
    for text in ("Made on a Mac \uf8ff", "invoice\u202efdp.exe", "a\u2060b", "\ufeffjoined", "\u2066ann\u2069 signed in", "\u200fשלום", "한국어",
                 "日本\u3000語", "👩\u200d💻", "ᎠᏂᏴᏫ", "می\u200cخواهم"):
        for coding in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
            assert textual(("\ufeff" + text).encode(coding)), (text, coding)


def test_utf16_with_no_byte_order_mark_is_told_by_its_zero_bytes():
    for coding in ("utf-16-le", "utf-16-be"):
        for text in ("Report of 3 May:\r\n\tcafé", "a windows string\0", "name = 보고서 (final)", "x" * 5000):
            found = filetype.describe("notes.txt", lambda at, length, data=text.encode(coding): data[at:at + length])
            assert found == {"file_type": "text", "type_mismatch": None}, (coding, text)
        # a picture's name on it: said
        assert "text" in filetype.describe("a.jpg", lambda at, length: "not a picture".encode(coding)[at:at + length])["type_mismatch"]
        for other in ("seven77",                            # too short to tell
                      "안녕하세요, 보고서입니다",                    # no sign of it
                      "".join(map(chr, range(1, 99))),      # numbers of two bytes
                      "numbers \x90 too", "a \ue001 private use", "two strings\0one file",
                      "low byte \u0100 zero"):
            assert not filetype.textual(other.encode(coding)), (coding, other)
    assert not filetype.textual("half a pair: ".encode("utf-16-le") + b"\x00\xdcx\x00") and not filetype.textual(bytes(64))
    assert not filetype.textual(b"A\0" * 20 + b"\x01\xd8" + b"B\0" * 20)          # half of a surrogate pair


@pytest.mark.parametrize(("coding", "text"), [("cp1251", "\u041f\u0440\u0438\u0432\u0435\u0442, \u043a\u0430\u043a \u0434\u0435\u043b\u0430?\r\n"), ("cp932", "\u65e5\u672c\u8a9e\u306e\u30c6\u30ad\u30b9\u30c8\u3067\u3059\u3002\r\n"), ("cp1252", "Gr\u00f6\u00dfe f\u00fcr alle Caf\u00e9s\r\n"), ("cp866", "\u041f\u0440\u0438\u0432\u0435\u0442\n")])
def test_text_in_an_old_character_set_is_text(coding, text):
    """It had no type at all, so a picture's name on such a text was not pointed out."""
    def kind(data, name="a.txt"):
        return tuple(filetype.describe(name, lambda offset, length: data[offset:offset + length], len(data)).values())

    data = (text * 20).encode(coding)
    assert kind(data) == ("text", None) and kind(data, "a.jpg") == ("text", "the extension .jpg does not fit the contents: text")
    assert kind(data + b"\0") == kind(data + b"\x01") == kind(text.encode(coding)[:20]) == (None, None)


def test_other_data_is_not_text_by_chance():
    chance = random.Random(5)
    assert not any(filetype._old_text(chance.randbytes(size)) for size in (64, 100, 128, 512) for _ in range(5000))
    assert filetype._old_text(b"a" * 48 + b"\xe9" * 16) and not filetype._old_text(b"a" * 47 + b"\xe9" * 17) and not filetype._old_text(b"a" * 47 + b"\xe9" * 16)
