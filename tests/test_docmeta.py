"""Document metadata (cdexp/docmeta.py; cdexp doc-meta). Property-set streams and OOXML packages are built here; the
real check was usb-0716's NGDC_blank.doc and the Data Leakage PC's resignation letter (docs/research-log.md)."""

import io
import random
import struct
import types
import zipfile

import pytest

from cdexp import docmeta, ops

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
        package.writestr("docProps/core.xml", core)
        package.writestr("docProps/app.xml", app)
    found = docmeta.read(buf.getvalue())
    assert found["author"] == "Iaman Informant" and found["comments"] == "It'll be all right!!!"
    assert found["created"] == 1427221920 * 1_000_000_000 and found["editing_time"] == "27 min"
    assert found["company"] == "Company" and found["revision"] == "5"


def test_entities_in_ooxml_are_refused():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as package:
        package.writestr("docProps/core.xml", '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><x>&a;</x>')
    with pytest.raises(Exception):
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
            ("/old.docx", 1): {"path": "/old.docx"}}
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: (dict(rows), []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: row["path"].encode())
    monkeypatch.setattr(docmeta, "read", lambda data: {"format": "OLE", "author": "NG_01", "created": 10 ** 18}
                        if data == b"/a/report.doc" else (_ for _ in ()).throw(ValueError("no data")))
    result = ops.run_doc_meta(types.SimpleNamespace(), types.SimpleNamespace(path=None), lambda m: None)
    found = list(result.rows)
    assert [(r["file"], r["deleted"], r["author"]) for r in found] == [("/a/report.doc", False, "NG_01"),
                                                                      ("/old.docx", True, None)]
    assert found[0]["created"].startswith("2001-09-09") and found[1]["note"] == "not read: no data"
    assert result.summary == {"documents": 2, "read": 1}
