"""Document metadata (cdexp/docmeta.py; cdexp doc-meta). Property-set streams and OOXML packages are built here; the
real check was usb-0716's NGDC_blank.doc and the Data Leakage PC's resignation letter (docs/research-log.md)."""

import io
import random
import struct
import types
import zipfile

import pytest

from cdexp import docmeta, files, ops

FT = 129_855_041_800_000_000                    # 2012-07-03T14:23:00Z


def property_stream(properties: list[tuple[int, int, bytes]], fmtid=docmeta.SUMMARY) -> bytes:
    """A [MS-OLEPS] property-set stream holding (id, type, value bytes) properties."""
    body, offsets = b"", []
    first = 8 + 8 * len(properties)
    for ident, kind, value in properties:
        offsets.append((ident, first + len(body)))
        item = struct.pack("<HH", kind, 0) + value
        body += item + bytes(-len(item) % 4)
    pset = struct.pack("<II", first + len(body), len(properties))
    pset += b"".join(struct.pack("<II", i, o) for i, o in offsets) + body
    header = b"\xfe\xff" + struct.pack("<HI", 0, 0x20006) + bytes(16) + struct.pack("<I", 1) + fmtid
    header += struct.pack("<I", len(header) + 4)
    return header + pset


def _lpstr(text: str) -> bytes:
    raw = text.encode("cp1252") + b"\0"
    return struct.pack("<I", len(raw)) + raw


def test_summary_information_properties():
    stream = property_stream([(1, docmeta.VT_I2, struct.pack("<h", 1252)), (4, docmeta.VT_LPSTR, _lpstr("NG_01")),
                              (8, docmeta.VT_LPSTR, _lpstr("NG_01")), (12, docmeta.VT_FILETIME, struct.pack("<Q", FT)),
                              (10, docmeta.VT_FILETIME, struct.pack("<Q", 27 * 600_000_000)),
                              (14, docmeta.VT_I4, struct.pack("<i", 1)), (99, docmeta.VT_I4, struct.pack("<i", 5))])
    found = docmeta.property_set(stream, docmeta.SUMMARY_NAMES)
    assert found == {"author": "NG_01", "last_saved_by": "NG_01", "created": (FT - docmeta.FILETIME_EPOCH) * 100,
                     "editing_time": "27 min", "pages": 1}


def test_ooxml_core_and_app_properties():
    core = ('<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/'
            'metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/'
            'dc/terms/"><dc:creator>Iaman Informant</dc:creator><cp:lastModifiedBy>Iaman Informant</cp:lastModifiedBy>'
            '<cp:revision>5</cp:revision><dcterms:created>2015-03-24T18:32:00Z</dcterms:created>'
            '<dc:description>It\'ll be all right!!!</dc:description></cp:coreProperties>')
    app = ('<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
           '<TotalTime>27</TotalTime><Company>Company</Company><Application>Microsoft Office Word</Application>'
           '</Properties>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as package:
        package.writestr("[Content_Types].xml", "<Types/>")
        package.writestr("docProps/core.xml", core)
        package.writestr("docProps/app.xml", app)
    found = docmeta.read(buf.getvalue())
    assert found["author"] == "Iaman Informant" and found["comments"] == "It'll be all right!!!"
    assert found["created"] == 1427221920 * 1_000_000_000 and found["editing_time"] == "27 min"
    assert found["company"] == "Company" and found["revision"] == "5"


def test_entities_in_ooxml_are_refused():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as package:
        package.writestr("[Content_Types].xml", "<Types/>")
        package.writestr("docProps/core.xml", '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><x>&a;</x>')
    with pytest.raises(Exception, match="(?i)entit"):
        docmeta.read(buf.getvalue())


@pytest.mark.parametrize("seed", range(5))
def test_damaged_property_sets_do_not_raise(seed):
    stream = bytearray(property_stream([(4, docmeta.VT_LPSTR, _lpstr("someone")),
                                        (12, docmeta.VT_FILETIME, struct.pack("<Q", FT))]))
    rnd = random.Random(seed)
    for _ in range(20):
        at = rnd.randrange(0, len(stream))
        stream[at] = rnd.randrange(256)
    docmeta.property_set(bytes(stream), docmeta.SUMMARY_NAMES)
    big = property_stream([(4, docmeta.VT_LPSTR, struct.pack("<I", 0xFFFFFFFF) + b"x")])
    assert docmeta.property_set(big, docmeta.SUMMARY_NAMES)["author"] == "x"


def test_the_command_leaves_out_recycle_bin_records(monkeypatch):
    rows = {("/a/report.doc", 0): {"path": "/a/report.doc"},
            ("/$RECYCLE.BIN/$I8FAFWF.doc", 0): {"path": "/$RECYCLE.BIN/$I8FAFWF.doc"},
            ("/old.docx", 1): {"path": "/old.docx", "deleted": 1, "kind": "file", "size": 9}}
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: (dict(rows), []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: row["path"].encode())
    monkeypatch.setattr(docmeta, "read", lambda data, *_: {"format": "OLE", "author": "NG_01", "created": 10 ** 18}
                        if data == b"/a/report.doc" else (_ for _ in ()).throw(ValueError("no data")))
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="hfs"))
    result = ops.run_doc_meta(session, types.SimpleNamespace(path=None), lambda m: None)
    found = list(result.rows)
    assert [(r["file"], r["deleted"], r["author"]) for r in found] == [("/a/report.doc", False, "NG_01"),
                                                                      ("/old.docx", True, None)]
    assert found[0]["created"].startswith("2001-09-09") and found[1]["note"] == "not read: no data"
    assert result.summary == {"documents": 2, "read": 1}
    # the preview's length and how to ask for more, said (the MCP server's round r1218: 300 characters and no word of
    # a longer one, so a PDF's whole text was taken to be out of reach)
    assert any("text_preview is the start of a document's text, 300 characters at most" in n
               and f"asks for up to {docmeta.MAX_PREVIEW} characters" in n for n in result.notes)
    longer = ops.run_doc_meta(session, types.SimpleNamespace(path=None, preview=5000), lambda m: None)
    list(longer.rows)
    assert any("5000 characters at most" in n for n in longer.notes)


def test_a_document_created_after_its_last_save_is_flagged(monkeypatch):
    """The cdexp MCP server's round 32: a document whose own created time is after its last save (by more than a
    minute) gets a note, and the summary counts them; a minute's difference does not."""
    rows = {("/a/late.doc", 0): {"path": "/a/late.doc"}, ("/a/fine.doc", 0): {"path": "/a/fine.doc"}}
    times = {b"/a/late.doc": (10 ** 18 + 3600 * 10 ** 9, 10 ** 18), b"/a/fine.doc": (10 ** 18 + 30 * 10 ** 9, 10 ** 18)}
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: (dict(rows), []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: row["path"].encode())
    monkeypatch.setattr(docmeta, "read", lambda data, *_: {"format": "OLE", "created": times[data][0],
                                                       "last_saved": times[data][1]})
    result = ops.run_doc_meta(types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="hfs")), types.SimpleNamespace(path=None), lambda m: None)
    found = {r["file"]: r for r in result.rows}
    assert found["/a/late.doc"]["note"].startswith("created 3600 s after its last save")
    # (its only note: why it has no text preview, which a row always says)
    assert found["/a/fine.doc"]["note"] == "no text preview: the text of this OLE document is not read here"
    assert result.summary["created_after_last_save"] == 1


FREE, END, FATSECT, DIFSECT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFC


def compound_file(streams: dict, mini: bool, difat: bool = False) -> bytes:
    """A version 3 [MS-CFB] file (512-byte sectors) holding `streams` in its root storage. mini=False pads every
    stream to the 4096-byte cutoff and writes no mini FAT, as Office sometimes does (the Data Leakage PC's
    Recycle Bin); mini=True keeps streams under the cutoff in the mini stream. difat=True lists the FAT sector in a
    DIFAT sector instead of the header."""
    sectors, fat = [], {}

    def place(data: bytes) -> int:
        data += bytes(-len(data) % 512)
        first = len(sectors)
        for i in range(len(data) // 512):
            sectors.append(data[i * 512:(i + 1) * 512])
            fat[first + i] = first + i + 1
        fat[len(sectors) - 1] = END
        return first

    entries, ministream, minifat = [], b"", []
    for name, data in streams.items():
        if mini:
            start = len(ministream) // 64
            ministream += data + bytes(-len(data) % 64)
            count = -(-len(data) // 64)
            minifat += [start + i + 1 for i in range(count - 1)] + [END]
            entries.append((name, 2, start, len(data)))
        else:
            data = data + bytes(max(0, 4096 - len(data)))
            entries.append((name, 2, place(data), len(data)))
    root_start, mini_start, mini_count = END, END, 0
    if mini:
        root_start = place(ministream)
        mini_start = place(struct.pack(f"<{len(minifat)}I", *minifat))
        mini_count = 1

    def entry(name, kind, start, size, left=FREE, right=FREE, child=FREE):
        raw = (name.encode("utf-16-le") + b"\0\0").ljust(64, b"\0")
        raw += struct.pack("<HBB", len(name) * 2 + 2, kind, 1) + struct.pack("<III", left, right, child)
        return raw + bytes(16 + 4 + 16) + struct.pack("<IQ", start, size)

    # the root's child is entry 1; each entry's right sibling is the next (a degenerate tree, still a tree)
    directory = entry("Root Entry", 5, root_start, len(ministream), child=1 if entries else FREE)
    for i, (name, kind, start, size) in enumerate(entries, 1):
        directory += entry(name, kind, start, size, right=i + 1 if i < len(entries) else FREE)
    directory += bytes(-len(directory) % 512)
    dir_start = place(directory)
    fat_sector = len(sectors)
    fat[fat_sector] = FATSECT
    sectors.append(b"")
    dif_start = END
    if difat:
        dif_start = len(sectors)
        fat[dif_start] = DIFSECT
        sectors.append(struct.pack("<128I", fat_sector, *([FREE] * 126), END))
    table = [fat.get(i, FREE) for i in range(128)]
    sectors[fat_sector] = struct.pack("<128I", *table)
    header = docmeta.OLE_MAGIC + bytes(16) + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + bytes(6)
    header += struct.pack("<IIIIIIIII", 0, 1, dir_start, 0, 4096, mini_start, mini_count, dif_start, int(difat))
    header += struct.pack("<109I", *([FREE] * 109 if difat else [fat_sector] + [FREE] * 108))
    return header + b"".join(sectors)


def _summary():
    return property_stream([(1, docmeta.VT_I2, struct.pack("<h", 1252)), (2, docmeta.VT_LPSTR, _lpstr("[secret]")),
                            (4, docmeta.VT_LPSTR, _lpstr("company")), (13, docmeta.VT_FILETIME, struct.pack("<Q", FT))])


WANTED = ("\x05SummaryInformation", "\x05DocumentSummaryInformation")


def test_a_compound_file_with_no_mini_fat():
    """dissect.ole 3.x cannot open it (it follows a chain from sector ENDOFCHAIN); cfb_streams can."""
    from dissect.ole import OLE

    data = compound_file({"WordDocument": b"w" * 5000, "\x05SummaryInformation": _summary()}, mini=False)
    with pytest.raises(Exception, match="ENDOFCHAIN"):
        OLE(io.BytesIO(data))
    found = docmeta.read(data)
    assert found == {"format": "OLE", "title": "[secret]", "author": "company",
                     "last_saved": (FT - docmeta.FILETIME_EPOCH) * 100,
                     # its WordDocument stream is a placeholder, with no FIB: said, not read (wordtext.py)
                     "text_note": "no text preview: not a Word 97-2003 document (no FIB at the start of WordDocument)"}


@pytest.mark.parametrize("difat", [False, True])
def test_cfb_streams_read_the_mini_stream_and_the_difat(difat):
    data = compound_file({"WordDocument": b"w" * 5000, "\x05SummaryInformation": _summary(),
                          "\x05DocumentSummaryInformation": b"d" * 200}, mini=True, difat=difat)
    ours = docmeta.cfb_streams(data, WANTED)
    assert ours == {"\x05SummaryInformation": _summary(), "\x05DocumentSummaryInformation": b"d" * 200}
    if not difat:       # dissect.ole reads the DIFAT only for FAT sectors past the header's 109, as Office writes them
        assert ours == docmeta._dissect_streams(data, WANTED)


@pytest.mark.parametrize("seed", range(30))
def test_damaged_compound_files_raise_only_value_error(seed):
    data = bytearray(compound_file({"\x05SummaryInformation": _summary()}, mini=seed % 2 == 0, difat=seed % 3 == 0))
    rnd = random.Random(seed)
    for _ in range(12):
        at = rnd.randrange(8, len(data))
        data[at] = rnd.randrange(256)
    try:
        docmeta.cfb_streams(bytes(data), WANTED)
    except ValueError:
        pass


def test_a_loop_in_a_chain_or_the_difat_is_refused():
    data = bytearray(compound_file({"\x05SummaryInformation": _summary()}, mini=False))
    fat_sector = struct.unpack_from("<I", data, 0x4C)[0]
    struct.pack_into("<I", data, 512 + fat_sector * 512 + 4 * 3, 0)    # sector 3 back to 0: the stream loops
    with pytest.raises(ValueError, match="broken"):
        docmeta.cfb_streams(bytes(data), WANTED)
    data = bytearray(compound_file({"\x05SummaryInformation": _summary()}, mini=False, difat=True))
    dif = struct.unpack_from("<I", data, 0x44)[0]
    struct.pack_into("<I", data, 0x2C, 2)                               # two FAT sectors wanted, so the DIFAT goes on
    struct.pack_into("<I", data, 512 + dif * 512 + 127 * 4, dif)        # and points at itself
    with pytest.raises(ValueError, match="loops"):
        docmeta.cfb_streams(bytes(data), WANTED)


def test_a_zip_that_is_not_an_ooxml_package_is_refused():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as package:
        package.writestr("photo.jpg", b"x")
    with pytest.raises(docmeta.NotOOXML):
        docmeta.read(buf.getvalue())


def _ooxml():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as package:
        package.writestr("[Content_Types].xml", "<Types/>")
        package.writestr("docProps/app.xml", '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/'
                                             'extended-properties"><Company>company</Company></Properties>')
    return buf.getvalue()


def test_by_content_reads_renamed_documents_under_a_folder(monkeypatch):
    plain = io.BytesIO()
    with zipfile.ZipFile(plain, "w") as package:
        package.writestr("a.txt", "x")
    contents = {"/$Recycle.Bin/S-1/$R1/diary.txt": compound_file({"\x05SummaryInformation": _summary()}, mini=False),
                "/$Recycle.Bin/S-1/$R1/landscape.png": _ooxml(), "/$Recycle.Bin/S-1/$R1/real.png": b"\x89PNG\r\n\x1a\n",
                "/$Recycle.Bin/S-1/$R1/photos.zip": plain.getvalue(), "/$Recycle.Bin/S-1/$R1/report.doc": b"not a document",
                "/$Recycle.Bin/S-1/$I1.txt": b"\x02" + bytes(30)}
    rows = {(p, 0): {"path": p, "name": p.rsplit("/", 1)[1], "size": len(d)} for p, d in contents.items()}

    def artifact_files(session, opts, default, wanted):
        return {k: r for k, r in rows.items() if wanted(r["name"])}, []

    monkeypatch.setattr(ops, "_artifact_files", artifact_files)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: contents[row["path"]])
    monkeypatch.setattr(files, "open_entry", lambda volume, row: (io.BytesIO(contents[row["path"]]), None, None))
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ntfs"))
    named = ops.run_doc_meta(session, types.SimpleNamespace(path=["/$Recycle.Bin"]), lambda m: None)
    assert [r["file"] for r in named.rows] == ["/$Recycle.Bin/S-1/$R1/report.doc"]
    assert any("4 other file(s)" in n and "--by-content" in n for n in named.notes), named.notes
    result = ops.run_doc_meta(session, types.SimpleNamespace(path=["/$Recycle.Bin"], by_content=True), lambda m: None)
    found = {r["file"]: r for r in result.rows}
    assert set(found) == {"/$Recycle.Bin/S-1/$R1/diary.txt", "/$Recycle.Bin/S-1/$R1/landscape.png", "/$Recycle.Bin/S-1/$R1/report.doc"}
    assert found["/$Recycle.Bin/S-1/$R1/diary.txt"]["author"] == "company" and found["/$Recycle.Bin/S-1/$R1/landscape.png"]["format"] == "OOXML"
    assert result.summary == {"documents": 3, "read": 2, "by_content": 2}
    assert any("1 zip file(s) that are not OOXML packages left out" in n for n in result.notes)
    with pytest.raises(SystemExit, match="name a folder"):
        ops.run_doc_meta(session, types.SimpleNamespace(path=None, by_content=True), lambda m: None)


def test_the_api_takes_by_content_with_a_path():
    from cdexp.gui import analysis
    from cdexp.gui.state import ApiError

    assert analysis.Analyses._options("doc-meta", {"path": "/x", "by_content": True}).by_content is True
    assert analysis.Analyses._options("doc-meta", {}).by_content is False
    for body in ({"by_content": True}, {"path": "/x", "by_content": "yes"}):
        with pytest.raises(ApiError):
            analysis.Analyses._options("doc-meta", body)


def test_a_fat_larger_than_the_file_or_naming_a_sector_twice_is_refused():
    """Repeating one FAT sector through the header and the DIFAT, with a huge FAT count, would otherwise build a FAT
    far larger than the file (the commit security review of 45f7359)."""
    base = compound_file({"\x05SummaryInformation": _summary()}, mini=False)
    fat_sector = struct.unpack_from("<I", base, 0x4C)[0]
    data = bytearray(base)
    struct.pack_into("<I", data, 0x2C, 0xFFFFFFF0)
    with pytest.raises(ValueError, match="larger than the file"):
        docmeta.cfb_streams(bytes(data), WANTED)
    data = bytearray(base)
    struct.pack_into("<I", data, 0x2C, 2)
    struct.pack_into("<I", data, 0x50, fat_sector)          # the header's second FAT slot repeats the first
    with pytest.raises(ValueError, match="twice"):
        docmeta.cfb_streams(bytes(data), WANTED)


def test_recovered_documents_are_read_from_their_data_runs(monkeypatch):
    """The cdexp MCP server's rounds 18, 21 and 22: doc-meta could not read what fat-orphans, udf-history and
    ext-deleted recover, which exists only as data runs. --recovered runs the volume's recovery and reads each
    document from its runs (the burned CD's 17 documents, which udf-history recovers, were the real check)."""
    ole = compound_file({"\x05SummaryInformation": _summary()}, mini=False)
    plain = io.BytesIO()
    with zipfile.ZipFile(plain, "w") as package:
        package.writestr("a.txt", "x")
    pieces = [ole, _ooxml(), plain.getvalue(), b"\x89PNG\r\n\x1a\n" + bytes(100)]
    volume, rows = b"", []
    for i, data in enumerate(pieces):
        half = len(data) // 2
        first, second = len(volume) + 512, len(volume) + 512 + half + 4096       # in two runs, a gap between
        volume += bytes(512) + data[:half] + bytes(4096) + data[half:]
        rows.append({"path": f"/tr/file{i}.txt", "size": len(data), "data_runs": f"{first}+{half};{second}+{len(data) - half}"})
    rows.append({"path": "/tr/none", "size": 10, "data_runs": None})
    monkeypatch.setattr(ops, "run_udf_history", lambda session, opts, log: types.SimpleNamespace(rows=iter(rows)))
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: ({}, []))
    index = types.SimpleNamespace(unreadable=dict, unread_unnamed=int, unread_above=lambda path: None,
                                  db=types.SimpleNamespace(execute=lambda *_: []))
    session = types.SimpleNamespace(index=index, volume=types.SimpleNamespace(fs_type="udf", fh=io.BytesIO(volume)))
    result = ops.run_doc_meta(session, types.SimpleNamespace(path=None, recovered=True), lambda m: None)
    found = {r["file"]: r for r in result.rows}
    assert set(found) == {"/tr/file0.txt", "/tr/file1.txt"}                  # not the plain zip, nor the picture
    assert (found["/tr/file0.txt"]["format"], found["/tr/file0.txt"]["author"]) == ("OLE", "company")
    assert found["/tr/file1.txt"]["company"] == "company" and found["/tr/file1.txt"]["deleted"] is True
    assert found["/tr/file0.txt"]["note"].startswith("recovered by udf-history from its data runs (")
    assert result.summary["recovered"] == 2 and result.summary["recovered_read"] == 2
    assert any(n.startswith("2 document(s) among the files udf-history recovers (4 looked at") for n in result.notes)
    # each file looked at and left out is named, so "4 looked at" against 2 rows is accounted for (the MCP server's
    # round r1221: "18 looked at", 17 rows, the 18th named nowhere)
    assert "1 recovered file(s) looked at are not documents by their first bytes: /tr/file3.txt" in result.notes
    assert "1 recovered zip file(s) looked at are not OOXML packages (no [Content_Types].xml): /tr/file2.txt" \
        in result.notes
    assert result.summary["recovered_not_documents"] == 2 and result.summary["recovered_unread"] == 0
    under = ops.run_doc_meta(session, types.SimpleNamespace(path=["/elsewhere"], recovered=True), lambda m: None)
    assert list(under.rows) == []
    # data_map puts each run at its place in the file: a hole (an unrecorded extent) ends what is read, where
    # data_runs, which leave it out, would join the run after it on (the round 12 adversarial review)
    ole_first, ole_second = rows[0]["data_runs"].split(";")
    holed = [{**rows[0], "data_map": f"0@{ole_first};{len(ole) // 2 + 512}@{ole_second}"}]
    monkeypatch.setattr(ops, "run_udf_history", lambda session, opts, log: types.SimpleNamespace(rows=iter(holed)))
    item, = ops.recovered_documents(session, types.SimpleNamespace(path=None), lambda m: None)["items"]
    assert item["read"]() == ole[:len(ole) // 2]
    ntfs = types.SimpleNamespace(index=index, volume=types.SimpleNamespace(fs_type="ntfs", fh=None))
    result = ops.run_doc_meta(ntfs, types.SimpleNamespace(path=None, recovered=True), lambda m: None)
    assert list(result.rows) == [] and any("in the index already" in n for n in result.notes)


def test_a_recovered_document_says_what_is_known_of_its_blocks(monkeypatch):
    """ext-deleted's words for the blocks were left behind: a document in blocks another file has was read as the
    deleted file's, with no word of it."""
    ole = compound_file({"\x05SummaryInformation": _summary()}, mini=False)
    row = {"inode": 12, "likely_name": "a.doc", "parent_dir": "/x", "size": len(ole), "data_runs": f"512+{len(ole)}",
           "recovery": "partly reallocated: 1 of 9 blocks are in use now"}
    monkeypatch.setattr(ops, "run_ext_deleted", lambda session, opts, log: types.SimpleNamespace(rows=iter([row])))
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: ({}, []))
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ext", fh=io.BytesIO(bytes(512) + ole)))
    found, = ops.run_doc_meta(session, types.SimpleNamespace(path=None, recovered=True), lambda m: None).rows
    assert found["file"] == "/x/a.doc" and found["recovery"] == row["recovery"]


def test_the_api_takes_recovered():
    from cdexp.gui import analysis
    from cdexp.gui.state import ApiError

    assert analysis.Analyses._options("doc-meta", {"recovered": True}).recovered is True
    assert analysis.Analyses._options("doc-meta", {}).recovered is False
    with pytest.raises(ApiError):
        analysis.Analyses._options("doc-meta", {"recovered": "yes"})


def _package(parts: dict) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        for name, text in parts.items():
            z.writestr(name, text)
    return out.getvalue()


W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
A = 'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"'


def test_the_text_of_an_ooxml_document():
    """The cdexp MCP server's round 14: a Word, Excel or PowerPoint file recovered from a range gave its properties and
    none of its words. text_preview gives the first 300 characters: a document's paragraphs, a workbook's shared
    strings, a presentation's slides in their numbered order."""
    docx = _package({"word/document.xml": f'<w:document {W}><w:body><w:p><w:r><w:t>Project </w:t></w:r><w:r><w:t>'
                                          f'Aurora</w:t></w:r></w:p><w:p><w:r><w:t>budget: 4 M</w:t></w:r></w:p>'
                                          f'</w:body></w:document>'})
    assert docmeta.ooxml_text(docx) == "Project Aurora\nbudget: 4 M"
    assert docmeta.read(docx)["text_preview"] == "Project Aurora budget: 4 M"         # a preview folds the lines
    xlsx = _package({"xl/sharedStrings.xml": '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                                             '<si><t>Name</t></si><si><r><t>Salary</t></r></si></sst>'})
    assert docmeta.ooxml_text(xlsx) == "Name\nSalary"
    pptx = _package({f"ppt/slides/slide{n}.xml": f'<p:sld xmlns:p="x" {A}><a:p><a:r><a:t>slide {n}</a:t></a:r></a:p>'
                                                f'</p:sld>' for n in (10, 2)})
    assert docmeta.ooxml_text(pptx) == "slide 2\nslide 10"                     # by number, not by name
    long = _package({"word/document.xml": f'<w:document {W}><w:body><w:p><w:r><w:t>{"word " * 200}</w:t></w:r>'
                                          f'</w:p></w:body></w:document>'})
    assert docmeta.read(long)["text_preview"].endswith("…") and len(docmeta.read(long)["text_preview"]) <= 301
    # The MCP server's round r1203: a per-file preview length, up to what an OOXML body is read to
    wider = docmeta.read(long, 800)["text_preview"]
    assert 300 < len(wider) <= 801 and wider.startswith("word word")
    assert len(docmeta.read(long, 20)["text_preview"]) <= 21
    assert docmeta.ooxml_text(_package({})) is None
    broken = _package({"word/document.xml": "<w:document"})                  # damaged: the properties still come
    assert "text_preview" not in docmeta.read(broken)
    bomb = _package({"word/document.xml": f'<!DOCTYPE d [<!ENTITY a "x">]><w:document {W}>&a;</w:document>'})
    assert "text_preview" not in docmeta.read(bomb)                           # entities refused (defusedxml)


def test_ooxml_text_is_one_pass_within_one_budget(monkeypatch):
    """The commit security review of 822d6ef: each paragraph walked its subtree again (nested paragraphs made it
    quadratic), and the size cap was per part (200 slides of 8 MiB). Now one pass, one budget for all the parts, and
    an element budget."""
    nested = "<w:p>" * 2000 + "<w:t>deep</w:t>" + "</w:p>" * 2000
    deep = _package({"word/document.xml": f"<w:document {W}><w:body>{nested}</w:body></w:document>"})
    assert docmeta.ooxml_text(deep) == "deep"
    slides = _package({f"ppt/slides/slide{n}.xml": f'<p:sld xmlns:p="x" {A}><a:p><a:r><a:t>s{n}</a:t></a:r></a:p>'
                                                  f'{"<b/>" * 100}</p:sld>' for n in range(1, 6)})
    one = len(f'<p:sld xmlns:p="x" {A}><a:p><a:r><a:t>s1</a:t></a:r></a:p>{"<b/>" * 100}</p:sld>')
    monkeypatch.setattr(docmeta, "MAX_BODY_XML", 2 * one + 1)                # room for two slides in all
    assert docmeta.ooxml_text(slides) == "s1\ns2"
    monkeypatch.setattr(docmeta, "MAX_BODY_XML", 8 << 20)
    monkeypatch.setattr(docmeta, "MAX_TEXT_ELEMENTS", 150)                   # the elements of about one slide
    assert docmeta.ooxml_text(slides) == "s1"


def test_a_missing_text_preview_always_has_a_reason():
    """The MCP server's round r1110c, item 4: two blank .doc files had text_preview null with words 0 and nothing to
    tell an empty document from one not read. An OOXML document with an empty body says so."""
    import io
    import zipfile

    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/'
                                        '2006/main"><w:body><w:p/></w:body></w:document>')
    found = docmeta.from_ooxml(out.getvalue())
    assert found.get("text_preview") is None and found["text_note"].startswith("no text preview: read, and no text")
    blank: dict = {}
    docmeta._word_preview(b"not a compound file", blank)
    assert blank["text_note"].startswith("no text preview: its streams could not be read")


def test_a_document_too_large_for_a_preview_says_so(monkeypatch):
    """The MCP server's round r1112: a 35 MB document gave "no text preview" with no reason (its body was larger than
    the parts read for a preview, and the row said it had no text)."""
    docx = _package({"word/document.xml": f'<w:document {W}><w:body><w:p><w:r><w:t>words</w:t></w:r></w:p>'
                                          f'</w:body></w:document>'})
    assert docmeta.read(docx)["text_preview"] == "words"
    monkeypatch.setattr(docmeta, "MAX_BODY_XML", 16)
    found = docmeta.read(docx)
    assert "text_preview" not in found
    assert found["text_note"].startswith("no text preview: its text was not read (0 MiB of text parts read for a "
                                         "preview: the rest of word/document.xml not read")
    # The MCP server's round r1205: a body far past the cap gives its preview from its start, read as a stream
    big = _package({"word/document.xml": f'<w:document {W}><w:body>'
                                         + "".join(f"<w:p><w:r><w:t>paragraph {n} of a long report</w:t></w:r></w:p>"
                                                   for n in range(20000)) + "</w:body></w:document>"})
    monkeypatch.setattr(docmeta, "MAX_BODY_XML", 64 << 10)              # the body is about 1.2 MB unpacked
    long = docmeta.read(big)
    assert long["text_preview"].startswith("paragraph 0 of a long report paragraph 1 of a long report")
    assert "text_note" not in long
    assert "read the file itself" in found["text_note"]


def test_a_damaged_document_stream_is_said_not_taken_for_no_document():
    """Suspected by the adversarial review of 2026-11-12, and so: a Word document whose main stream cannot be read
    (its chain broken) was "not a Word, Excel or PowerPoint document (none of their streams)". The stream is there."""
    from pathlib import Path

    data = bytearray((Path(__file__).parent / "fixtures" / "doc-textutil-table.doc").read_bytes())
    assert docmeta.read(bytes(data))["text_preview"].startswith("Quarterly figures")
    entry = bytes(data).find("WordDocument".encode("utf-16-le"))
    struct.pack_into("<I", data, entry + 0x74, 0x00FFFFF0)          # its starting sector: far past the file
    found = docmeta.read(bytes(data))
    assert "text_preview" not in found
    assert found["text_note"].startswith("no text preview: its WordDocument stream is there and could not be read")
    assert "damaged or cut short" in found["text_note"]


def test_a_wrapped_negative_editing_time_and_where_a_blank_documents_text_is():
    """The MCP server's round r1113: "4294942816 min" (a negative total wrapped in 32 bits), and words 7 beside "main
    text is empty" with nothing to say why."""
    from cdexp import wordtext

    assert docmeta._editing_time(27) == "27 min"
    assert docmeta._editing_time(4294942816).startswith("-24480 min (stored as 4294942816: a negative time")
    assert docmeta._editing_time(1 << 32) == f"{1 << 32} min"           # past 32 bits: not a wrapped number
    word = bytearray(0x200)
    struct.pack_into("<I", word, 0x54, 45)          # ccpHdd: headers and footers
    struct.pack_into("<I", word, 0x64, 12)          # ccpTxbx: text boxes
    assert wordtext.other_parts(bytes(word)) == {"headers and footers": 45, "text boxes": 12}
    assert wordtext.other_parts(bytes(0x200)) == {} and wordtext.other_parts(b"short") == {}


def test_the_preview_length_is_checked_where_it_is_given():
    from cdexp.gui import analysis

    opts = analysis.Analyses._options("doc-meta", {"preview": 2000})
    assert opts.preview == 2000
    for bad in (0, docmeta.MAX_PREVIEW + 1, "500", True):
        with pytest.raises(Exception, match="preview: characters of text"):
            analysis.Analyses._options("doc-meta", {"preview": bad})
    from cdexp import cli

    with pytest.raises(SystemExit, match="--preview: characters of text"):
        cli.cmd_doc_meta(cli.build_parser().parse_args(["doc-meta", "d", "--preview", "0"]))


def test_the_command_passes_the_preview_length_on(monkeypatch):
    seen = []
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: (
        {("/a.doc", 0): {"path": "/a.doc"}}, []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: b"x")
    monkeypatch.setattr(docmeta, "read", lambda data, chars=None: seen.append(chars) or {"format": "OLE"})
    list(ops.run_doc_meta(types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="hfs")), types.SimpleNamespace(path=None, preview=900), lambda m: None).rows)
    assert seen == [900]


def test_a_large_stream_read_in_part_is_read_from_the_regular_fat():
    """The engineering review's D-434 (2026-12-15): Compound.read chose the mini stream by the bytes asked for, not
    the stream's size, so a stream of 4096 bytes or more read with a smaller limit was looked for in the mini stream.
    MS-CFB places it by its size."""
    from cdexp import cfb

    body = bytes(range(256)) * 20                     # 5,120 bytes: in the regular FAT (mini=False: no mini stream)
    compound = cfb.Compound(compound_file({"WordDocument": body, "\x05SummaryInformation": _summary()}, mini=False))
    item = next(e for e in compound.children(compound.root) if e.name == "WordDocument")
    assert compound.read(item, 100) == body[:100]


def _raw(data: bytes) -> bytes:
    return struct.pack("<I", len(data)) + data


@pytest.mark.parametrize(("page", "codec", "text"), [
    (10000, "mac_roman", "Résumé – été"), (10007, "mac_cyrillic", "Отчёт"), (1251, "cp1251", "Отчёт"), (20866, "koi8_r", "Отчёт"),
    (28595, "iso8859_5", "Отчёт"), (932, "cp932", "表題"), (936, "gb18030", "标题"), (54936, "gb18030", "标题"), (949, "cp949", "제목"),
    (950, "cp950", "標題"), (51932, "euc_jp", "表題"), (874, "cp874", "ชื่อ"), (1255, "cp1255", "כותרת"), (1256, "cp1256", "عنوان"),
    (1200, "utf-16-le", "Отчёт 表題 😀"), (65001, "utf-8", "Отчёт 表題 😀")])
def test_properties_in_the_code_page_that_they_name(page, codec, text):
    end = b"\0\0" if codec == "utf-16-le" else b"\0"
    stream = property_stream([(1, docmeta.VT_I2, struct.pack("<H", page)), (2, docmeta.VT_LPSTR, _raw(text.encode(codec) + end))])
    assert docmeta.property_set(stream, docmeta.SUMMARY_NAMES) == {"title": text}


@pytest.mark.parametrize(("page", "data", "text", "said"), [
    (None, "été".encode("cp1252"), "été", "name no code page"), (0, "été".encode("cp1252"), "été", "name no code page"),
    (4, "été".encode("cp1252"), "été", "the code page 4, which is not known here"),
    (None, "Отчёт".encode(), "Отчёт", None), (None, b"plain", "plain", None), (4, b"plain", "plain", None)])
def test_a_guess_of_the_character_set_is_said(page, data, text, said):
    pages = [(1, docmeta.VT_I2, struct.pack("<H", page))] if page is not None else []
    found = docmeta.property_set(property_stream([*pages, (2, docmeta.VT_LPSTR, _raw(data + b"\0")), (4, docmeta.VT_LPSTR, _raw(b"x\0"))]), docmeta.SUMMARY_NAMES)
    assert found["title"] == text and ("encoding_note" in found) == bool(said)
    assert not said or said in found["encoding_note"] and "a guess" in found["encoding_note"]


def test_a_long_property_is_not_cut_inside_a_letter():
    for page, codec, lead in ((932, "cp932", "a"), (65001, "utf-8", ""), (1200, "utf-16-le", "a")):
        text = lead + ("😀" if page == 1200 else "表") * docmeta.MAX_TEXT
        found = docmeta.property_set(property_stream([(1, docmeta.VT_I2, struct.pack("<H", page)), (2, docmeta.VT_LPSTR, _raw(text.encode(codec)))]), docmeta.SUMMARY_NAMES)
        assert len(found["title"]) > 900 and text.startswith(found["title"]), page


def test_an_odd_byte_after_utf_16_is_no_letter():
    stream = property_stream([(1, docmeta.VT_I2, struct.pack("<H", 1200)), (2, docmeta.VT_LPSTR, _raw("été".encode("utf-16-le") + b"x"))])
    assert docmeta.property_set(stream, docmeta.SUMMARY_NAMES) == {"title": "été"}


def test_the_row_of_a_document_says_the_guess(monkeypatch):
    data = compound_file({"\x05SummaryInformation": property_stream([(2, docmeta.VT_LPSTR, _raw("été".encode("cp1252")))])}, mini=True)
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: ({("/a.doc", 0): {"path": "/a.doc"}}, []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: data)
    result = ops.run_doc_meta(types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="hfs")), types.SimpleNamespace(path=None), lambda m: None)
    (row,) = result.rows
    assert row["title"] == "été" and "name no code page: read as Windows-1252, which is a guess" in row["note"]
    assert (row["text_encoding"], row["text_encoding_basis"]) == ("cp1252", "guessed")
