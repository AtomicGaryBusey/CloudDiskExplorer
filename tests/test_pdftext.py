"""A PDF's text for doc-meta's text_preview (cdexp/pdftext.py; the MCP server's round r1203, ask 10).

tests/fixtures/pdf-quartz-cupsfilter.pdf was written by macOS 27.2's cupsfilter (`cupsfilter -m application/pdf`,
from a two-line text file): a Quartz PDF with a Type1 font and a TrueType subset font whose ToUnicode map gives the
Japanese characters. The other PDFs here are built, one rule each."""

import zlib
from pathlib import Path

from cdexp import docmeta, pdfmeta, pdftext

FIXTURE = Path(__file__).parent / "fixtures" / "pdf-quartz-cupsfilter.pdf"


def _pdf(objects: dict, root: int = 1, trailer_extra: bytes = b"") -> bytes:
    out = b"%PDF-1.4\n"
    for number, body in objects.items():
        out += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    return out + b"trailer\n<< /Root %d 0 R " % root + trailer_extra + b">>\n%%EOF\n"


def _stream(content: bytes, flate: bool = True, extra: bytes = b"") -> bytes:
    data = zlib.compress(content) if flate else content
    head = b"<< /Length %d" % len(data) + (b" /Filter /FlateDecode" if flate else b"") + extra + b" >>"
    return head + b"\nstream\n" + data + b"\nendstream"


def _doc(content: bytes, font: bytes = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>", more=None):
    objects = {1: b"<< /Type /Catalog /Pages 2 0 R >>",
               2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 /Resources << /Font << /F1 5 0 R >> >> >>",
               3: b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>",          # resources inherited from 2
               4: _stream(content), 5: font}
    objects.update(more or {})
    return _pdf(objects)


def test_a_real_quartz_pdf_gives_its_text():
    meta = docmeta.read(FIXTURE.read_bytes())
    assert meta["text_preview"] == "Quarterly plan, confidential. Résumé: 価格 and more."
    assert "text_note" not in meta and meta["producer"].endswith("Quartz PDFContext")
    assert docmeta.read(FIXTURE.read_bytes(), 12)["text_preview"] == "Quarterly…"      # doc-meta --preview 12


def test_strings_operators_and_line_breaks():
    content = (b"BT /F1 12 Tf 72 720 Td (Hello \\(world\\)) Tj 0 -14 Td <4E657874> Tj 0 -14 Td "
               b"[(Wide) -300 (gap) 20 (ped)] TJ T* (third) Tj (fourth) ' ET "
               b"BI /W 1 /H 1 ID \x00(junk) Tj\xff EI BT /F1 9 Tf (after the image) Tj ET")
    meta = pdfmeta.read(_doc(content))
    assert meta["text_preview"] == "Hello (world) Next Wide gapped third fourth after the image"


def test_a_tounicode_map_with_ranges():
    cmap = (b"begincmap 1 begincodespacerange <0000> <FFFF> endcodespacerange "
            b"2 beginbfchar <0001> <0048> <0002> <00E9> endbfchar "
            b"1 beginbfrange <0010> <0012> <0061> endbfrange "
            b"1 beginbfrange <0020> <0021> [<4FA1> <683C>] endbfrange endcmap")
    font = b"<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H /ToUnicode 6 0 R >>"
    content = b"BT /F1 10 Tf <0001000200100011001200200021> Tj <0099> Tj ET"
    meta = pdfmeta.read(_doc(content, font, {6: _stream(cmap)}))
    assert meta["text_preview"] == "Héabc価格�"                 # a code the map lacks: said, not dropped


def test_what_is_not_read_is_said():
    type0 = b"<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H >>"
    meta = pdfmeta.read(_doc(b"BT /F1 10 Tf <00410042> Tj ET", type0))
    assert "text_preview" not in meta and "two-byte codes with no ToUnicode map" in meta["text_note"]
    lzw = _pdf({1: b"<< /Type /Catalog /Pages 2 0 R >>", 2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                3: b"<< /Type /Page /Contents 4 0 R >>",
                4: b"<< /Length 3 /Filter /LZWDecode >>\nstream\nabc\nendstream"})
    assert "LZWDecode is not read" in pdfmeta.read(lzw)["text_note"]
    blank = pdfmeta.read(_doc(b"q 1 0 0 1 0 0 cm Q"))
    assert blank["text_note"].startswith("no text preview: its pages show no text")
    encrypted = _doc(b"BT /F1 1 Tf (secret) Tj ET").replace(b"trailer\n<<", b"trailer\n<< /Encrypt 9 0 R")
    assert pdfmeta.read(encrypted)["text_note"] == "no text preview: the document is encrypted"


def test_pages_in_order_a_contents_array_and_a_tree_that_loops():
    objects = {1: b"<< /Type /Catalog /Pages 2 0 R >>",
               2: b"<< /Type /Pages /Kids [3 0 R 6 0 R 2 0 R] /Count 2 >>",      # lists itself: read once
               3: b"<< /Type /Page /Contents 7 0 R >>",
               6: b"<< /Type /Page /Contents [4 0 R 5 0 R] >>",
               7: b"[8 0 R]",                                                    # a reference to an array
               8: _stream(b"BT (one) Tj ET"), 4: _stream(b"BT (two) Tj ET"), 5: _stream(b"BT (three) Tj ET", False)}
    assert pdfmeta.read(_pdf(objects))["text_preview"] == "one two three"


def test_hostile_input_is_bounded():
    # a string that never closes, nesting past the depth, a huge range, a cut stream: no exception, bounded work
    nested = b"[" * 5000
    content = b"BT (never closed " + b"x" * 100_000
    meta = pdfmeta.read(_doc(content, more={9: nested}))
    assert "text_preview" not in meta and meta["text_note"].startswith("no text preview")   # shown by no Tj
    cmap = b"1 beginbfrange <000000> <FFFFFF> <0041> endbfrange"
    font = b"<< /Subtype /Type0 /ToUnicode 6 0 R >>"
    assert len(pdftext._cmap(cmap)) == pdftext.MAX_CMAP
    pdfmeta.read(_doc(b"BT /F1 1 Tf <0000> Tj ET", font, {6: _stream(cmap)}))
    value, _ = pdftext.parse(nested)
    assert isinstance(value, list)
    cut = _doc(b"BT (whole) Tj ET")
    cut = cut.replace(b"endstream", b"")
    pdfmeta.read(cut)


def test_form_xobjects_are_read_and_a_name_is_a_font_per_page():
    """macOS's own FullSizeSynth.pdf keeps its labels in 36 form XObjects; a form drawing itself is read once."""
    cmap = b"1 beginbfchar <01> <0058> endbfchar"
    objects = {1: b"<< /Type /Catalog /Pages 2 0 R >>",
               2: b"<< /Type /Pages /Kids [3 0 R 9 0 R] /Count 2 >>",
               3: b"<< /Type /Page /Contents 4 0 R /Resources << /XObject << /X1 6 0 R >> >> >>",
               4: _stream(b"q /X1 Do Q /X1 Do"),
               6: _stream(b"BT /F1 9 Tf (in a form) Tj ET /X1 Do", extra=b" /Type /XObject /Subtype /Form "
                          b"/Resources << /Font << /F1 7 0 R >> /XObject << /X1 6 0 R >> >>"),
               7: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
               # page 2's /F1 is another font: its ToUnicode map, not page 1's font
               9: b"<< /Type /Page /Contents 10 0 R /Resources << /Font << /F1 11 0 R >> >> >>",
               10: _stream(b"BT /F1 9 Tf <01> Tj ET"),
               11: b"<< /Type /Font /Subtype /Type0 /ToUnicode 12 0 R >>", 12: _stream(cmap)}
    assert pdfmeta.read(_pdf(objects))["text_preview"] == "in a form X"


def test_the_commit_security_reviews_three_cases():
    """An empty code in a CMap matched without moving on (a hang); one content stream listed thousands of times was
    joined thousands of times; ranges with short destination arrays were walked in full."""
    import threading

    cmap = _stream(b"2 beginbfchar <> <0041> <01> <0042> endbfchar")
    font = b"<< /Subtype /Type0 /ToUnicode 6 0 R >>"
    done = {}
    worker = threading.Thread(target=lambda: done.setdefault(
        "meta", pdfmeta.read(_doc(b"BT /F1 9 Tf <0101> Tj ET", font, {6: cmap}))), daemon=True)
    worker.start()
    worker.join(10)
    assert done.get("meta", {}).get("text_preview") == "BB"           # finished, the empty code ignored
    objects = {1: b"<< /Type /Catalog /Pages 2 0 R >>", 2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
               3: b"<< /Type /Page /Contents [" + b"4 0 R " * 5000 + b"] >>",
               4: _stream(b"BT (once) Tj ET " + b"%" * 200_000, flate=False)}
    assert pdfmeta.read(_pdf(objects))["text_preview"] == "once"     # read once, not 5,000 times
    ranges = b"".join(b"<%04x> <ffff> [<0041>] " % n for n in range(200))
    # each range costs the one entry its array holds: walked in full, the first would use up the whole allowance and
    # the other 199 would be lost. (This test's ranges ended past 0xffff from the third on, so only two were read and
    # "at most 200" said nothing; and the 2 seconds it was bounded to passed the guard removed: 0.1 s)
    mapped = pdftext._cmap(b"200 beginbfrange " + ranges + b"endbfrange")
    assert len(mapped) == 200


def test_cmap_work_is_counted_per_document_and_codes_are_short(monkeypatch):
    """The commit security review of d9276322: CMap work was capped per font, so many fonts multiplied it, and a code
    of any length made every decode try long slices. Codes are 1 to 4 bytes (9.7.6.2); every map draws on one
    allowance; a ToUnicode stream several fonts name is parsed once; fonts past MAX_FONTS are not read."""
    assert pdftext._cmap(b"1 beginbfchar <0102030405> <0041> endbfchar") == {}
    assert pdftext._cmap(b"1 beginbfrange <0000000000> <0000000005> <0041> endbfrange") == {}
    allowance = [5]
    assert len(pdftext._cmap(b"1 beginbfrange <00> <09> <0041> endbfrange", allowance)) == 5 and allowance[0] == 0
    assert pdftext._cmap(b"1 beginbfchar <01> <0041> endbfchar", allowance) == {}          # nothing left
    parsed = []
    real = pdftext._cmap
    monkeypatch.setattr(pdftext, "_cmap", lambda data, allowance=None: parsed.append(1) or real(data, allowance))
    objects = {1: b"<< /Type /Catalog /Pages 2 0 R >>", 2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
               3: b"<< /Type /Page /Contents 4 0 R /Resources << /Font << /A 5 0 R /B 6 0 R /C 8 0 R >> >> >>",
               4: _stream(b"BT /A 9 Tf <01> Tj /B 9 Tf <01> Tj /C 9 Tf <41> Tj ET"),
               5: b"<< /Subtype /Type0 /ToUnicode 7 0 R >>", 6: b"<< /Subtype /Type0 /ToUnicode 7 0 R >>",
               7: _stream(b"1 beginbfchar <01> <0058> endbfchar"),
               8: b"<< /Subtype /Type1 /BaseFont /Helvetica >>"}
    assert pdfmeta.read(_pdf(objects))["text_preview"] == "XXA" and parsed == [1]       # 7 parsed once
    monkeypatch.setattr(pdftext, "MAX_FONTS", 2)
    meta = pdfmeta.read(_pdf(objects))
    assert meta["text_preview"] == "XX" and "more than 2 fonts" in meta["text_note"]


def test_inline_fonts_in_two_forms_are_two_fonts():
    """The engineering review's D-405 (2026-12-15): a font written inline in a form's resources was cached by the
    id() of its parsed dict, which is freed when the form has been read; CPython reuses the id for the next form's,
    so the next form got the earlier one's font and decoded its text with the earlier ToUnicode map."""
    objects = {1: b"<< /Type /Catalog /Pages 2 0 R >>", 2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"}
    names = []
    for n, letter in enumerate((b"0041", b"0042", b"0043", b"0044", b"0045", b"0046")):
        form, cmap = 10 + 2 * n, 11 + 2 * n
        names.append(b"/X%d %d 0 R" % (n, form))
        objects[form] = _stream(b"BT /F1 9 Tf <01> Tj ET", extra=b" /Type /XObject /Subtype /Form /Resources << "
                                b"/Font << /F1 << /Type /Font /Subtype /Type0 /ToUnicode %d 0 R >> >> >>" % cmap)
        objects[cmap] = _stream(b"1 beginbfchar <01> <" + letter + b"> endbfchar")
    objects[3] = b"<< /Type /Page /Contents 4 0 R /Resources << /XObject << " + b" ".join(names) + b" >> >> >>"
    objects[4] = _stream(b" ".join(b"/X%d Do" % n for n in range(6)))
    assert pdfmeta.read(_pdf(objects))["text_preview"].split() == ["A", "B", "C", "D", "E", "F"]
    # CPython seldom reuses the id here (each form's dict is still held while the next is parsed), so the reuse is
    # forced: with every id the same, a key by id would give every form the first font
    import builtins
    from cdexp import pdftext
    try:
        builtins_id, builtins.id = builtins.id, lambda obj: 1
        assert pdfmeta.read(_pdf(objects))["text_preview"].split() == ["A", "B", "C", "D", "E", "F"]
    finally:
        builtins.id = builtins_id
    assert pdftext._typed({"Encoding": pdftext.Name("X")}) != pdftext._typed({"Encoding": "X"})
    # our commit security review: the key is worked out once per font name in a stream, not at each Tf
    calls = []
    real = pdftext._typed
    try:
        pdftext._typed = lambda value, depth=0: (depth == 0 and calls.append(1)) or real(value, depth)
        many = dict(objects)
        many[4] = _stream(b"/X0 Do")
        many[10] = _stream(b"BT " + b"/F1 9 Tf <01> Tj " * 500 + b"ET", extra=b" /Type /XObject /Subtype /Form "
                           b"/Resources << /Font << /F1 << /Type /Font /Subtype /Type0 /ToUnicode 11 0 R >> >> >>")
        pdfmeta.read(_pdf(many))
    finally:
        pdftext._typed = real
    assert len(calls) == 1
