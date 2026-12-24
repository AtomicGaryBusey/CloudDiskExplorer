"""The text of .xls and .ppt files (cdexp/officetext.py), for doc-meta's text_preview: the MCP server's round r1109
ask, carried over. The streams here are built by hand from [MS-XLS] and [MS-PPT]: Excel and PowerPoint on the test
machine could not be driven to save real files, so this is not checked against their own output."""

import struct

import pytest
from workcount import at_most

from cdexp import docmeta, officetext


def rec(kind, data=b""):
    return struct.pack("<HH", kind, len(data)) + data


BOF8 = rec(0x0809, struct.pack("<HHHHII", 0x0600, 0x0005, 0, 0, 0, 0))


def xstr(text, wide=False, runs=0, ext=b""):
    flags = (1 if wide else 0) | (8 if runs else 0) | (4 if ext else 0)
    out = struct.pack("<HB", len(text), flags)
    if runs:
        out += struct.pack("<H", runs)
    if ext:
        out += struct.pack("<I", len(ext))
    out += text.encode("utf-16-le") if wide else text.encode("latin-1")
    return out + bytes(4 * runs) + ext


def test_shared_strings_one_byte_two_byte_rich_and_extended():
    strings = [xstr("Quarterly secret plan"), xstr("Zebra café"), xstr("東京", wide=True),
               xstr("bold bit", runs=2), xstr("phonetic", ext=b"\x01\x02\x03\x04\x05")]
    sst = rec(0x00FC, struct.pack("<II", 9, len(strings)) + b"".join(strings))
    stream = BOF8 + rec(0x0085, b"sheet") + sst + rec(0x00FF, b"x") + rec(0x000A)
    assert officetext.xls_text(stream) == "Quarterly secret plan\nZebra café\n東京\nbold bit\nphonetic"


def test_a_string_crossing_into_a_continue_record_changes_width_there():
    """[MS-XLS] 2.4.58: a string cut by the record's end goes on in a CONTINUE that begins with a new flags byte."""
    head = struct.pack("<II", 2, 2) + struct.pack("<HB", 10, 0) + b"abcd"            # 4 of 10 characters, one byte
    more = b"\x01" + "efé東gh".encode("utf-16-le") + xstr("next")           # the other 6, two bytes each
    stream = BOF8 + rec(0x00FC, head) + rec(0x003C, more) + rec(0x000A)
    assert officetext.xls_text(stream) == "abcdefé東gh\nnext"


def test_workbooks_that_are_not_read_say_why():
    with pytest.raises(officetext.OfficeTextError, match="encrypted"):
        officetext.xls_text(BOF8 + rec(0x002F, bytes(6)) + rec(0x00FC, struct.pack("<II", 0, 0)))
    with pytest.raises(officetext.OfficeTextError, match="Excel 95 or earlier"):
        officetext.xls_text(rec(0x0809, struct.pack("<HHHH", 0x0500, 5, 0, 0)))
    with pytest.raises(officetext.OfficeTextError, match="no BOF"):
        officetext.xls_text(b"junkjunkjunk")
    assert officetext.xls_text(BOF8 + rec(0x000A)) is None                            # no table at all
    # a table that claims more strings than it holds, and one cut mid-string: what is there, no error
    short = BOF8 + rec(0x00FC, struct.pack("<II", 5, 0xFFFFFFFF) + xstr("only one"))
    assert officetext.xls_text(short) == "only one"
    cut = BOF8 + rec(0x00FC, struct.pack("<II", 1, 1) + struct.pack("<HB", 50, 0) + b"begins and")
    assert officetext.xls_text(cut) == "begins and"


def atom(kind, data):
    return struct.pack("<HHI", 0, kind, len(data)) + data


def container(kind, inner):
    return struct.pack("<HHI", 0x000F, kind, len(inner)) + inner


def test_a_presentations_text_atoms_in_order():
    slide = container(0x03EE, atom(0x0F9F, bytes(4)) + atom(0x0FA0, "Title 東京\rSecond line\x0bbreak".encode(
        "utf-16-le")) + atom(0x0FA8, b"Plain body caf\xe9") + atom(0x0FBA, "a shape's name".encode("utf-16-le")))
    stream = container(0x03E8, atom(0x03E9, bytes(8))) + slide
    assert officetext.ppt_text(stream) == "Title 東京\nSecond line\nbreak\nPlain body café"
    assert officetext.ppt_text(container(0x03E8, atom(0x03E9, bytes(8)))) is None
    assert officetext.ppt_text(atom(0x0FA8, b"x") + struct.pack("<HHI", 0, 0x0FA8, 10_000) + b"cut") == "x"
    with pytest.raises(officetext.OfficeTextError):
        officetext.ppt_text(b"abc")


def test_doc_meta_previews_them(monkeypatch):
    workbook = BOF8 + rec(0x00FC, struct.pack("<II", 1, 1) + xstr("Budget for the merger")) + rec(0x000A)
    monkeypatch.setattr(docmeta, "_dissect_streams", lambda data, wanted, limit, unread=None: {"Workbook": workbook})
    found: dict = {}
    docmeta._word_preview(b"", found)
    assert found == {"text_preview": "Budget for the merger"}
    monkeypatch.setattr(docmeta, "_dissect_streams", lambda data, wanted, limit, unread=None: {
        "PowerPoint Document": container(0x03EE, atom(0x0FA8, b"Launch plan"))})
    found = {}
    docmeta._word_preview(b"", found)
    assert found == {"text_preview": "Launch plan"}
    monkeypatch.setattr(docmeta, "_dissect_streams", lambda data, wanted, limit, unread=None: {"Book": b"x"})
    found = {}
    docmeta._word_preview(b"", found)
    assert "Excel 95 or earlier" in found["text_note"]
    monkeypatch.setattr(docmeta, "_dissect_streams", lambda data, wanted, limit, unread=None: {"Workbook": BOF8 + rec(0x000A)})
    found = {}
    docmeta._word_preview(b"", found)
    assert found["text_note"].startswith("no text preview: the workbook has no shared string table")
    # a stream named in another case, as real files have it (the adversarial review of 2026-11-12)
    monkeypatch.setattr(docmeta, "_dissect_streams", lambda data, wanted, limit, unread=None: {"WORKBOOK": workbook})
    found = {}
    docmeta._word_preview(b"", found)
    assert found == {"text_preview": "Budget for the merger"}


def test_hostile_streams_finish_fast_and_never_raise_anything_else():
    import os

    for data in (BOF8 + os.urandom(200_000), BOF8 + rec(0x00FC, struct.pack("<II", 1, 0xFFFFFFFF)) * 5000,
                 BOF8 + rec(0x00FC, struct.pack("<II", 1, 0xFFFFFFFF) + struct.pack("<HB", 0, 0) * 2000),
                 os.urandom(200_000), struct.pack("<HHI", 0x000F, 1, 0) * 50_000):
        for read in (officetext.xls_text, officetext.ppt_text):
            with at_most(1_500_000, officetext):     # a count: a table claiming 4 billion strings ends where its bytes do
                try:
                    read(data)
                except officetext.OfficeTextError:
                    pass


def test_control_characters_in_a_cell_are_not_text():
    """The adversarial review of 2026-11-12: an escape sequence typed into a cell came back whole from a workbook,
    though a presentation's text drops it."""
    stream = BOF8 + rec(0x00FC, struct.pack("<II", 1, 1) + xstr("ok\x1b[2J\x1b[31mFAKE\x07\x00x")) + rec(0x000A)
    assert officetext.xls_text(stream) == "ok[2J[31mFAKEx"


def test_a_masters_placeholder_text_is_not_the_presentations():
    """The MCP server's round r1112: previews began "Click to edit Master title style ...". The main master's text,
    and the master's text list in the document (a SlideListWithText of instance 1), are the placeholders' prompts."""
    def instanced(kind, instance, inner):
        return struct.pack("<HHI", 0x000F | instance << 4, kind, len(inner)) + inner

    prompt = atom(0x0FA0, "Click to edit Master title style".encode("utf-16-le"))
    title = atom(0x0FA0, "Winter storm".encode("utf-16-le"))
    notes = atom(0x0FA8, b"speaker notes")
    document = container(0x03E8, instanced(0x0FF0, 1, prompt) + instanced(0x0FF0, 0, title)
                         + instanced(0x0FF0, 2, notes))
    master = container(0x03F8, container(0x040C, container(0xF00D, prompt + atom(0x0FA8, b"Second level"))))
    slide = container(0x03EE, atom(0x0FA8, b"The body of slide 1"))
    mark = officetext.MASTER_MARK
    # the slides' and the notes' text first; the masters' after it and marked, never left out (the commit security
    # review: text dropped on a container's type could be hidden by a file that calls its slides a master)
    assert officetext.ppt_text(document + master + slide) == (
        "Winter storm\nspeaker notes\nThe body of slide 1\n" + mark +
        " Click to edit Master title style / Click to edit Master title style / Second level")
    assert officetext.ppt_text(master + slide + master).startswith("The body of slide 1\n" + mark)
    # a container inside the master claiming to run past it (the engineering review's D-438): the slide after the
    # master is still the slides' text, not taken for the master's
    inflated = bytearray(master)
    struct.pack_into("<I", inflated, 8 + 4, 10_000_000)             # the master's first child: its size inflated
    assert officetext.ppt_text(bytes(inflated) + slide).startswith("The body of slide 1\n" + mark)
    hidden = container(0x03F8, atom(0x0FA8, b"the real text, in a container called a master"))
    assert officetext.ppt_text(hidden) == mark + " the real text, in a container called a master"
    # a master whose length runs past the stream's end: what is there is still read, and nothing raises
    assert officetext.ppt_text(struct.pack("<HHI", 0x000F, 0x03F8, 0xFFFFFFF0) + prompt) == \
        mark + " Click to edit Master title style"


def test_the_notes_master_and_the_handout_master_are_masters_and_a_slides_notes_are_not():
    """The MCP server's round r1113, on a real deck (the Data Leakage case's winter_storm.amr, read from its cached
    pages): the prompts came first, unmarked, from the notes master, a NotesContainer like a slide's notes whose
    NotesAtom names a master (0x80000003) and no slide; and from the handout master."""
    def notes(slide_ref, text):
        return container(0x03F0, atom(0x03F1, struct.pack("<IHH", slide_ref, 2, 0)) + container(
            0x040C, container(0xF00D, atom(0x0FA8, text))))

    prompts = b"Click to edit Master text styles"
    stream = (notes(0x80000003, prompts) + container(0x0FC9, container(0x040C, atom(0x0FA8, b"handout prompt")))
              + container(0x03EE, atom(0x0FA8, b"The title")) + notes(0x101, b"what the speaker says")
              + notes(0, b"a notes master that names no slide"))
    assert officetext.ppt_text(stream) == (
        "The title\nwhat the speaker says\n" + officetext.MASTER_MARK +
        " Click to edit Master text styles / handout prompt / a notes master that names no slide")
    # a notes container cut before its NotesAtom, or with another record first, is read as notes: never dropped
    assert officetext.ppt_text(container(0x03F0, atom(0x0FA8, b"notes with no atom first"))) == \
        "notes with no atom first"
