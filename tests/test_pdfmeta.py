"""PDF metadata (cdexp/pdfmeta.py; `cdexp doc-meta`). PDFs are built here as [ISO 32000-1] lays them out; the real
check was poppler's pdfinfo on five PDFs (NIST's answer key, three journal papers, a 2005 book): every Info value
and page count the same."""

import random
import zlib

import pytest
from workcount import Bytes

from cdexp import docmeta, pdfmeta

XMP = ('<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/">'
       '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" '
       'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmp="http://ns.adobe.com/xap/1.0/" '
       'xmlns:pdf="http://ns.adobe.com/pdf/1.3/"><dc:creator><rdf:Seq><rdf:li>Iaman Informant</rdf:li>'
       '<rdf:li>Second Author</rdf:li></rdf:Seq></dc:creator><xmp:CreateDate>2015-03-24T14:32:00-04:00'
       '</xmp:CreateDate><pdf:Producer>Producer X</pdf:Producer></rdf:Description></rdf:RDF></x:xmpmeta>'
       '<?xpacket end="w"?>')


def pdf(info: bytes, *, extra=b"", update: bytes | None = None, packed=False, encrypt=False, image_xmp=False) -> bytes:
    """A PDF: catalog 1, pages 2 (3 pages), metadata stream 3 (XMP, FlateDecode), Info 4; `update` appends an
    incremental update rewriting object 4; `packed` puts Info in a FlateDecode object stream (5)."""
    xmp = zlib.compress(XMP.encode())
    objects = [b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Metadata 3 0 R >>\nendobj\n",
               b"2 0 obj\n<< /Type /Pages /Kids [] /Count 3 >>\nendobj\n",
               b"3 0 obj\n<< /Type /Metadata /Subtype /XML /Filter /FlateDecode /Length %d >>\nstream\n" % len(xmp)
               + xmp + b"\nendstream\nendobj\n"]
    if image_xmp:      # an embedded image's own XMP, which is not the document's
        objects.append(b"9 0 obj\n<< /Type /Metadata /Subtype /XML >>\nstream\n"
                       + XMP.replace("Iaman Informant", "Image Maker").encode() + b"\nendstream\nendobj\n")
    if packed:
        body = b"<< " + info + b" >>"
        head = b"4 0 "
        stream = zlib.compress(head + body)
        objects.append(b"5 0 obj\n<< /Type /ObjStm /N 1 /First %d /Filter /FlateDecode /Length %d >>\nstream\n"
                       % (len(head), len(stream)) + stream + b"\nendstream\nendobj\n")
    else:
        objects.append(b"4 0 obj\n<< " + info + b" >>\nendobj\n")
    trailer = b"trailer\n<< /Root 1 0 R /Info 4 0 R" + (b" /Encrypt 7 0 R" if encrypt else b"") + b" >>\n%%EOF\n"
    out = b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n" + b"".join(objects) + extra + b"xref\n0 0\n" + trailer
    if update is not None:
        out += b"4 0 obj\n<< " + update + b" >>\nendobj\nxref\n0 0\ntrailer\n<< /Root 1 0 R /Info 4 0 R >>\n%%EOF\n"
    return out


INFO = (b"/Title (Resignation \\(draft\\)) /Author <FEFF0049006100630061006E> /Creator (Microsoft\\256 Word 2013) "
        b"/Producer (PDF Lib) /CreationDate (D:20150324143200-04'00') /ModDate (D:20150324145900Z)")


def test_info_xmp_dates_strings_and_pages():
    found = docmeta.read(pdf(INFO))
    assert found["format"] == "PDF" and found["title"] == "Resignation (draft)"
    assert found["author"] == "Iacan"                                       # UTF-16BE hex, with its BOM
    assert found["application"] == "Microsoft\xae Word 2013" and found["producer"] == "PDF Lib"
    assert found["created"] == 1427221920 * 10 ** 9 and found["last_saved"] == 1427209140 * 10 ** 9
    assert found["pages"] == 3 and found["revision"] == 1
    assert "XMP author differs" in found["pdf_note"] and "Iaman Informant; Second Author" in found["pdf_note"]


def test_utf16_hex_and_a_date_without_a_zone():
    found = pdfmeta.read(pdf(b"/Author <FEFF004A006F0065> /CreationDate (D:20150324143200)"))
    assert found["author"] == "Joe" and found["created"] == "2015-03-24T14:32:00 (no zone)"


def test_xmp_fills_what_info_lacks_and_only_the_catalogs_packet_counts():
    found = pdfmeta.read(pdf(b"/Title (x)", image_xmp=True))
    assert found["author"] == "Iaman Informant; Second Author" and found["producer"] == "Producer X"
    assert found["created"] == 1427221920 * 10 ** 9                        # 14:32 at -04:00
    assert "Image Maker" not in str(found)


def test_an_earlier_revisions_info_is_reported():
    found = pdfmeta.read(pdf(b"/Author (First Writer) /Producer (Old)", update=b"/Author (Second Writer) /Producer (Old)"))
    assert found["author"] == "Second Writer" and found["revision"] == 2
    assert "an earlier revision's Info says author 'First Writer'" in found["pdf_note"]


def test_info_in_an_object_stream():
    found = pdfmeta.read(pdf(b"/Author (Packed Person) /Title (In a stream)", packed=True))
    assert (found["author"], found["title"]) == ("Packed Person", "In a stream")


def test_an_object_stream_cut_short_gives_no_part_of_its_last_object():
    """The zlib truncation audit (2026-10-24): an object stream cut short was read as it was, so its last object (the
    Info dictionary here) gave values from part of itself: a CreationDate cut to 14:00 rather than 14:32, or text past
    a cut. The objects before the last end where the next starts; the last is dropped when the stream does not end.
    Every value read is now the whole document's, or the XMP's."""
    info = (b"/Author <FEFF0049006100630061006E> /Title (A title of some length \\(with parens\\)) "
            b"/Creator (Microsoft\\256 Word) /CreationDate (D:20150324143200-04'00')")
    whole = pdf(info, packed=True)
    stream = zlib.compress(b"4 0 << " + info + b" >>")
    assert whole.count(stream) == 1
    full = pdfmeta.read(whole)
    xmp = {"author": "Iaman Informant; Second Author", "created": full["created"]}
    for cut in range(1, len(stream)):
        found = pdfmeta.read(whole.replace(stream, stream[:cut]))
        for key in ("author", "title", "creator", "created"):
            assert found.get(key) in (None, full.get(key), xmp.get(key)), (cut, key, found.get(key))


def test_an_encrypted_pdfs_strings_are_not_decoded():
    found = pdfmeta.read(pdf(INFO, encrypt=True))
    assert "title" not in found and "encrypted" in found["pdf_note"]
    assert found["author"] == "Iaman Informant; Second Author"           # its XMP, here not encrypted


def test_not_a_pdf():
    with pytest.raises(ValueError):
        pdfmeta.read(b"hello")


@pytest.mark.parametrize("seed", range(40))
def test_damaged_pdfs_do_not_raise(seed):
    rnd = random.Random(seed)
    data = bytearray(pdf(INFO, update=b"/Author (B)", packed=seed % 2 == 0))
    for _ in range(rnd.randrange(1, 30)):
        data[rnd.randrange(16, len(data))] = rnd.randrange(256)
    pdfmeta.read(bytes(data[:rnd.randrange(20, len(data) + 1)]))


def test_unbalanced_and_huge_literals_are_bounded():
    found = pdfmeta.read(pdf(b"/Title (" + b"(" * 50_000 + b"x"))
    assert len(found.get("title") or "") <= pdfmeta.MAX_TEXT


def test_many_objects_with_no_end_are_cheap():
    """Each object header used to search up to 1 MiB ahead for its endobj."""
    data = Bytes(b"%PDF-1.4\n" + b"1 0 obj << /A (x) >>\n" * 200_000)
    pdfmeta.read(data)


def test_overlapping_objects_and_open_xmp_tags_are_cheap():
    """The commit security review of 5a0e5b7: each object's body was kept as a slice (overlapping headers before one
    endobj copied up to 1 MiB each), and a lazy regex looked for the XMP packet."""
    data = (b"%PDF-1.4\\n" + b"1 0 obj " * 120_000 + b" endobj\\n"
            + b"trailer << /Root 1 0 R >>\\n" + b"<x:xmpmeta " * 200_000)
    pdfmeta.read(Bytes(data))


def test_an_update_that_packs_a_newer_info_wins_over_the_older_plain_one():
    """The engineering review's D-404 (2026-12-15): body_of took the last plain copy whenever there was one, and
    looked in object streams only when there was none, so an incremental update that rewrote Info into an /ObjStm
    lost to the older plain object, which copies_of did not even list as a revision."""
    head = b"4 0 "
    stream = zlib.compress(head + b"<< /Author (Second Writer) >>")
    update = (b"6 0 obj\n<< /Type /ObjStm /N 1 /First %d /Filter /FlateDecode /Length %d >>\nstream\n"
              % (len(head), len(stream)) + stream + b"\nendstream\nendobj\n"
              b"xref\n0 0\ntrailer\n<< /Root 1 0 R /Info 4 0 R >>\n%%EOF\n")
    found = docmeta.read(pdf(b"/Author (First Writer)") + update)
    assert found["author"] == "Second Writer" and found["revision"] == 2
    assert "an earlier revision's Info says author 'First Writer'" in found["pdf_note"]


@pytest.mark.parametrize(("raw", "text"), [
    (b"\xef\xbb\xbf" + "Отчёт 表題 😀".encode(), "Отчёт 表題 😀"), (b"\xfe\xff" + "Отчёт 😀".encode("utf-16-be"), "Отчёт 😀"),
    (b"\xff\xfe" + "Отчёт".encode("utf-16-le"), "Отчёт"), ("été ÿ".encode("latin-1"), "été ÿ"),
    (b"\x8dOne\x8e \x84 \xa0 5 \x90 \x80 \x92 \x93 \x95 \x9e \x18\x1f", "“One” — € 5 ’ • ™ ﬁ Ł ž ˘˜"), (b"a\x9fb\xad\x7f", "a\ufffdb\ufffd\ufffd"),
    (b"\xfe\xff" + "\x1bjaJP\x1b表\x1bde\x1bä".encode("utf-16-be"), "表ä"), (b"\xfe\xff", None), (b"", None)])
def test_text_strings_in_each_encoding(raw, text):
    assert pdfmeta._string(raw) == text


def test_a_long_text_string_is_not_cut_inside_a_letter():
    for mark, codec in ((b"\xfe\xff", "utf-16-be"), (b"\xef\xbb\xbf", "utf-8")):
        assert pdfmeta._string(mark + ("a" + "😀" * 2 * pdfmeta.MAX_TEXT).encode(codec)) == "a" + "😀" * (pdfmeta.MAX_TEXT - 1)
