"""Document metadata: who wrote a file and when, as the file itself says.

- OLE compound files (Word, Excel and PowerPoint 97 to 2003, Outlook .msg, Visio, Publisher, MSI): the
  "\\x05SummaryInformation" and "\\x05DocumentSummaryInformation" property sets, read from the compound file by
  dissect.ole and decoded here from Microsoft's [MS-OLEPS] format (a header, then property sets of (ID, offset)
  pairs, each value a 32-bit type then the data). Strings are in the set's code page (property 1).
- OOXML (.docx, .xlsx, .pptx and their macro and template kinds): docProps/core.xml (Dublin Core: creator,
  lastModifiedBy, created, modified, lastPrinted, revision, title, subject, keywords, description) and
  docProps/app.xml (application, company, manager, total editing time, pages, words), read from the zip with
  defusedxml.

The times are the application's, as it wrote them: SummaryInformation's FILETIMEs are UTC, and OOXML's W3CDTF times
end in Z; EditTime is a duration, not a time.
"""

from __future__ import annotations

import codecs
import io
import struct
import uuid
import zipfile

from . import codepages

MAX_FILE = 64 << 20             # bytes of a document read
MAX_STREAM = 1 << 20            # bytes of a property-set stream read
MAX_PROPERTIES = 1024
MAX_TEXT = 4096
MAX_PREVIEW = 64 * 1024        # characters a text_preview may ask for: an OOXML body is read no further than 64 KiB
MAX_XML = 1 << 20
MAX_BODY_XML = 8 << 20          # bytes of OOXML parts read for a document's text, in all (word/document.xml, slides)
MAX_SLIDES = 200                # slides read for a presentation's text
MAX_TEXT_ELEMENTS = 1_000_000   # XML elements read for a document's text, in all its parts
FILETIME_EPOCH = 116_444_736_000_000_000
OLE_MAGIC = bytes.fromhex("d0cf11e0a1b11ae1")
MAXREGSECT = 0xFFFFFFFA            # the highest sector number; above it are FREESECT, ENDOFCHAIN, FATSECT, DIFSECT

SUMMARY = uuid.UUID("f29f85e0-4ff9-1068-ab91-08002b27b3d9").bytes_le
DOC_SUMMARY = uuid.UUID("d5cdd502-2e9c-101b-9397-08002b2cf9ae").bytes_le
SUMMARY_NAMES = {2: "title", 3: "subject", 4: "author", 5: "keywords", 6: "comments", 7: "template",
                 8: "last_saved_by", 9: "revision", 10: "editing_time", 11: "last_printed", 12: "created",
                 13: "last_saved", 14: "pages", 15: "words", 16: "characters", 18: "application", 19: "security"}
DOC_SUMMARY_NAMES = {2: "category", 3: "presentation_format", 4: "bytes", 5: "lines", 6: "paragraphs", 7: "slides",
                     8: "notes", 9: "hidden_slides", 14: "manager", 15: "company"}
VT_I2, VT_I4, VT_BOOL, VT_UI4, VT_LPSTR, VT_LPWSTR, VT_FILETIME = 2, 3, 0x0B, 0x13, 0x1E, 0x1F, 0x40
OOXML = {"cp:lastModifiedBy": "last_saved_by", "dc:creator": "author", "dcterms:created": "created",
         "dcterms:modified": "last_saved", "cp:lastPrinted": "last_printed", "cp:revision": "revision",
         "dc:title": "title", "dc:subject": "subject", "cp:keywords": "keywords", "dc:description": "comments",
         "cp:category": "category"}
OOXML_APP = {"Application": "application", "Company": "company", "Manager": "manager", "TotalTime": "editing_time",
             "Pages": "pages", "Words": "words", "Characters": "characters", "Slides": "slides",
             "Template": "template"}


def _filetime(value: int) -> int | None:
    return (value - FILETIME_EPOCH) * 100 if FILETIME_EPOCH < value < 0x7FFFFFFFFFFFFFFF else None


def _in_code_page(raw: bytes, whole: bool, codec: str | None) -> tuple[str, bool]:
    """(the text of a property up to its first NUL, whether its character set is a guess). Not `whole`: cut at MAX_TEXT, perhaps inside a letter."""
    if codec is None:
        text, guess = codepages.guessed(raw)
        return text.split("\0", 1)[0], guess
    if not whole:                               # the last letter may be there in part: left out, not shown as a wrong one
        text = codecs.getincrementaldecoder(codec)("replace").decode(raw)
        return codepages.HALF.sub("\ufffd", text).split("\0", 1)[0], False
    if codec.startswith("utf-16"):
        raw = raw[:len(raw) & ~1]
    return codepages.text(raw, codec).split("\0", 1)[0], False


def property_set(stream: bytes, names: dict) -> dict:
    """The named properties of the first property set in a property-set stream ([MS-OLEPS] 2.21). Where a text's character set is a guess,
    `encoding_note` says so."""
    out: dict = {}
    if len(stream) < 48 or stream[:2] != b"\xfe\xff":
        return out
    count = struct.unpack_from("<I", stream, 24)[0]
    if count < 1:
        return out
    start = struct.unpack_from("<I", stream, 44)[0]
    if start + 8 > len(stream):
        return out
    size, number = struct.unpack_from("<II", stream, start)
    end = min(start + size, len(stream))
    pairs = []
    for i in range(min(number, MAX_PROPERTIES)):
        at = start + 8 + 8 * i
        if at + 8 > end:
            break
        pairs.append(struct.unpack_from("<II", stream, at))
    values = {}
    for ident, offset in pairs:
        at = start + offset
        if at + 4 > end:
            continue
        kind = struct.unpack_from("<H", stream, at)[0]
        values[ident] = (kind, at + 4)
    codepage = None
    if 1 in values and values[1][0] == VT_I2 and values[1][1] + 2 <= end:
        codepage = struct.unpack_from("<H", stream, values[1][1])[0]
    codec = codepages.number(codepage)
    for ident, (kind, at) in values.items():
        name = names.get(ident)
        if name is None:
            continue
        try:
            if kind in (VT_I2,) and at + 2 <= end:
                out[name] = struct.unpack_from("<h", stream, at)[0]
            elif kind in (VT_I4, VT_UI4) and at + 4 <= end:
                out[name] = struct.unpack_from("<i" if kind == VT_I4 else "<I", stream, at)[0]
            elif kind == VT_BOOL and at + 2 <= end:
                out[name] = struct.unpack_from("<h", stream, at)[0] != 0
            elif kind == VT_LPSTR and at + 4 <= end:
                length = min(struct.unpack_from("<I", stream, at)[0], MAX_TEXT, end - at - 4)
                raw = stream[at + 4:at + 4 + length]
                text, guess = _in_code_page(raw, length < MAX_TEXT, codec)
                out[name] = text or None
                if guess and text:
                    out["encoding_note"] = (f"its properties name {'no code page' if not codepage else f'the code page {codepage}, which is not known here'}: "
                                            f"read as Windows-1252, which is a guess")
            elif kind == VT_LPWSTR and at + 4 <= end:
                chars = min(struct.unpack_from("<I", stream, at)[0], MAX_TEXT, (end - at - 4) // 2)
                out[name] = stream[at + 4:at + 4 + 2 * chars].decode("utf-16-le", "replace").split("\x00", 1)[0] or None
            elif kind == VT_FILETIME and at + 8 <= end:
                value = struct.unpack_from("<Q", stream, at)[0]
                if name == "editing_time":          # a duration, in 100 ns units
                    out[name] = _editing_time(value // 600_000_000) if value else None
                else:
                    out[name] = _filetime(value)
        except (struct.error, ValueError):
            continue
    return out


def _dissect_streams(data: bytes, wanted: tuple, limit: int = MAX_STREAM, unread: dict | None = None) -> dict:
    """The named streams that are there and can be read. One that is there and cannot be read (damage) goes in
    `unread` with why: left out in silence, a damaged document read as "not a Word, Excel or PowerPoint document"
    (suspected by the adversarial review of 2026-11-12)."""
    from dissect.ole import OLE

    ole = OLE(io.BytesIO(data))
    out = {}
    for name in wanted:
        try:
            entry = ole.get(name)
        except Exception:
            continue                # no such stream
        try:
            out[name] = entry.open().read(limit)
        except Exception as exc:
            if unread is not None:
                unread[name] = f"{type(exc).__name__}: {str(exc)[:120]}"
    return out


def cfb_streams(data: bytes, wanted: tuple, limit: int = MAX_STREAM) -> dict:
    """The named streams of a compound file's root storage, read by cfb.Compound from [MS-CFB] (the header's FAT
    sectors and DIFAT, the directory's red-black tree from the root entry, the mini stream for streams under the
    cutoff).

    For files dissect.ole cannot open: one with no mini FAT (the header's mini FAT start ENDOFCHAIN, every stream at
    least 4096 bytes; Office writes them) makes dissect.ole 3.x follow a chain from sector 0xFFFFFFFE, which ends in
    "DIF ENDOFCHAIN reached before table found". Six of the seven Office files in the Data Leakage PC's Recycle Bin
    are such files. Raises ValueError for a damaged file."""
    from .cfb import Compound

    compound = Compound(data)
    return {item.name: compound.read(item, limit) for item in compound.children(compound.root)
            if item.kind == 2 and item.name in wanted}


def from_ole(data: bytes, preview_chars: int | None = None) -> dict:
    """The summary properties of an OLE compound file (by dissect.ole, or cfb_streams where it cannot open it)."""
    wanted = ("\x05SummaryInformation", "\x05DocumentSummaryInformation")
    try:
        streams = _dissect_streams(data, wanted)
    except Exception as exc:
        try:
            streams = cfb_streams(data, wanted)
        except ValueError:
            raise exc from None
    found: dict = {"format": "OLE"}
    for stream_name, names in zip(wanted, (SUMMARY_NAMES, DOC_SUMMARY_NAMES)):
        if stream_name in streams:
            found.update({k: v for k, v in property_set(streams[stream_name], names).items() if v not in (None, "")})
    _word_preview(data, found, preview_chars)
    return found


MAX_WORD_STREAM = 32 << 20      # bytes of a .doc's WordDocument and table streams read for its text


def _word_preview(data: bytes, found: dict, preview_chars: int | None = None) -> None:
    """A Word 97-2003 document's text preview (wordtext.py), as text_preview; why there is none, as text_note, where
    the file is one (it has a WordDocument stream). Any other compound file is left as it is (the cdexp MCP server's
    round r1109: the Data Leakage removable media's .doc files had no preview, OOXML's had)."""
    from . import wordtext

    # Why a document has no text_preview is always said (the MCP server's round r1110c, item 4: two blank .doc files
    # had text_preview null, words 0, and nothing to tell "no text" from "not read")
    # an Excel stream's name is seen in other cases in real files ("WORKBOOK", "BOOK": compound file names compare
    # without regard to case), so those are asked for too (the adversarial review of 2026-11-12)
    wanted = ("WordDocument", "0Table", "1Table", "Workbook", "WORKBOOK", "workbook", "Book", "BOOK", "book",
              "PowerPoint Document", "POWERPOINT DOCUMENT")
    unread: dict = {}
    try:
        streams = _dissect_streams(data, wanted, MAX_WORD_STREAM, unread)
    except Exception:
        try:
            streams = cfb_streams(data, wanted, MAX_WORD_STREAM)
        except ValueError as exc:
            found["text_note"] = f"no text preview: its streams could not be read ({str(exc)[:120]})"
            return
    for name, same in (("WORKBOOK", "Workbook"), ("workbook", "Workbook"), ("BOOK", "Book"), ("book", "Book"),
                       ("POWERPOINT DOCUMENT", "PowerPoint Document")):
        if name in streams:
            streams.setdefault(same, streams[name])
    if "WordDocument" not in streams:
        # an Excel workbook's shared strings, a PowerPoint presentation's text atoms (officetext.py: the MCP
        # server's round r1109, carried over)
        from . import officetext
        from .mailstore import PREVIEW, preview

        try:
            if "Workbook" in streams:
                text, what = officetext.xls_text(streams["Workbook"]), "the workbook has no shared string table, " \
                    "or an empty one; text kept elsewhere (label cells, comments, sheet names), numbers and " \
                    "formula results are not read"
            elif "Book" in streams:
                raise officetext.OfficeTextError("an Excel 95 or earlier workbook (a Book stream): its text is in "
                                                 "its cells and is not read")
            elif "PowerPoint Document" in streams:
                text, what = officetext.ppt_text(streams["PowerPoint Document"]), "the presentation has no text " \
                    "(or it is encrypted, which leaves no text record readable)"
            elif unread:
                found["text_note"] = ("no text preview: its " + ", ".join(sorted(unread)) + " stream is there and "
                                      "could not be read (" + "; ".join(sorted(set(unread.values())))[:200] +
                                      "): the file is damaged or cut short")
                return
            else:
                found["text_note"] = ("no text preview: not a Word, Excel or PowerPoint document (none of their "
                                      "streams), and no other compound file's text is read here")
                return
        except (officetext.OfficeTextError, struct.error) as exc:
            found["text_note"] = f"no text preview: {exc}"
            return
        if text:
            found["text_preview"] = preview(text, preview_chars or PREVIEW)
        else:
            found["text_note"] = f"no text preview: {what}"
        return
    try:
        text = wordtext.text(streams["WordDocument"], streams)
    except (wordtext.WordTextError, struct.error) as exc:
        found["text_note"] = f"no text preview: {exc}"
        return
    if not text:
        # the text a .doc keeps outside its main text: headers and footers, text boxes, notes (the MCP server's round
        # r1219: NGDC_blank.doc's 7 words were in one), each part named, the main text being empty
        part_errors: list = []
        try:
            parts = wordtext.part_texts(streams["WordDocument"], streams, part_errors)
        except (wordtext.WordTextError, struct.error) as exc:
            parts, part_errors = {}, [f"the parts after the main text not read ({exc})"[:300]]
        unread_parts = ("; " + "; ".join(part_errors)) if part_errors else ""
        if parts:
            from .mailstore import PREVIEW, preview

            found["text_preview"] = preview("\n".join(f"[{name}] {said}" for name, said in parts.items()),
                                            preview_chars or PREVIEW)
            found["text_note"] = ("the main text is empty: text_preview is the text of the document's "
                                  + ", ".join(parts) + ", each marked by its part" + unread_parts)
            return
    if text:
        from .mailstore import PREVIEW, preview

        found["text_preview"] = preview(text, preview_chars or PREVIEW)
    else:
        # where its text is, when it has some: `words` and `characters` beside an empty main text read as a
        # contradiction (the cdexp MCP server's round r1113: NGDC_blank.doc, words 7 and characters 45)
        elsewhere = wordtext.other_parts(streams["WordDocument"])
        try:
            pictures = wordtext.pictures_only(streams["WordDocument"], streams)
        except (wordtext.WordTextError, struct.error):
            pictures = []
        if pictures and not elsewhere:
            # the main text is pictures only, and no other part holds text: said so, Word's counts explained
            found["text_note"] = ("no text preview: the document's main text is only " + ", ".join(pictures)
                                  + ", with no text of its own, and no header, footer, text box or note holds "
                                    "any; words and characters are the counts Word last stored in its properties, "
                                    "which can count a picture field's code (INCLUDEPICTURE ...), not text shown"
                                  + unread_parts)
            return
        found["text_note"] = ("no text preview: the document's main text is empty (read, and no characters in it), "
                              "and no header, footer, text box or note gives text either (pictures are not read)"
                              + unread_parts
                              + ("; it holds text elsewhere, by its own counts: " + ", ".join(
                                  f"{count} characters in {part}" for part, count in elsewhere.items())
                                 if elsewhere else "")
                              + ("; words and characters are the counts Word last stored in the document's "
                                 "properties, not a reading of its text"
                                 if found.get("words") or found.get("characters") else ""))


def _xml_values(raw: bytes, names: dict, prefixed: bool) -> dict:
    from defusedxml import ElementTree

    root = ElementTree.fromstring(raw[:MAX_XML])
    out = {}
    for element in root:
        tag = element.tag
        if prefixed:
            namespace, _, local = tag[1:].partition("}") if tag.startswith("{") else ("", "", tag)
            prefix = {"http://purl.org/dc/elements/1.1/": "dc", "http://purl.org/dc/terms/": "dcterms",
                      "http://schemas.openxmlformats.org/package/2006/metadata/core-properties": "cp"}.get(namespace)
            key = f"{prefix}:{local}" if prefix else None
        else:
            key = tag.rpartition("}")[2]
        name = names.get(key)
        if name and element.text and element.text.strip():
            out[name] = element.text.strip()[:MAX_TEXT]
    return out


def _editing_time(minutes: int) -> str:
    """A document's total editing time as it is shown. Office keeps the minutes in 32 bits before it stores them: a
    negative total (the clock was earlier at a save than when the editing began) is stored wrapped, and read as it
    stands it was "4294942816 min", some 8,000 years (the cdexp MCP server's round r1113, the Data Leakage PC's
    diary_#3d). Such a value is given as the negative number it is, and said."""
    if 1 << 31 <= minutes < 1 << 32:
        return (f"{minutes - (1 << 32)} min (stored as {minutes}: a negative time wrapped in 32 bits; the clock was "
                f"earlier at a save than when the editing began, or the property was edited)")
    return f"{minutes} min"


class NotOOXML(ValueError):
    """A zip file that is not an OOXML package (no [Content_Types].xml)."""


def from_ooxml(data: bytes, preview_chars: int | None = None) -> dict:
    """The core and app properties of an OOXML package."""
    import datetime

    with zipfile.ZipFile(io.BytesIO(data)) as package:
        if "[Content_Types].xml" not in package.namelist():
            raise NotOOXML("a zip file with no [Content_Types].xml, not an OOXML package")
        found: dict = {"format": "OOXML"}
        for member, names, prefixed in (("docProps/core.xml", OOXML, True), ("docProps/app.xml", OOXML_APP, False)):
            try:
                info = package.getinfo(member)
            except KeyError:
                continue
            if info.file_size > MAX_XML:
                continue
            found.update(_xml_values(package.read(member), names, prefixed))
    for name in ("created", "last_saved", "last_printed"):
        value = found.get(name)
        if isinstance(value, str):
            try:
                when = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
                if when.tzinfo is not None:
                    found[name] = int(when.timestamp()) * 1_000_000_000
            except ValueError:
                pass
    if isinstance(found.get("editing_time"), str) and found["editing_time"].isdigit():
        found["editing_time"] = _editing_time(int(found["editing_time"]))
    why = None
    skipped: list = []
    try:
        text = ooxml_text(data, skipped)
    except Exception as exc:   # a damaged or crafted part: the properties are still given
        text, why = None, f"no text preview: its text part could not be read ({type(exc).__name__})"
    if not text and not why and skipped:
        why = "no text preview: its text was not read (" + "; ".join(skipped) + "): read the file itself"
    if text:
        from .mailstore import PREVIEW, preview

        found["text_preview"] = preview(text, preview_chars or PREVIEW)
    else:
        found["text_note"] = why or ("no text preview: read, and no text in its body (a Word document's body, a "
                                     "workbook's shared strings, a presentation's slides; pictures, numbers in "
                                     "cells, headers and footers are not read)")
    return found


_TEXT_PARTS = ("word/document.xml", "xl/sharedStrings.xml")


def ooxml_text(data: bytes, skipped: list | None = None) -> str | None:
    """The text of an OOXML document, in its order: a Word document's body, a workbook's shared strings (its cells'
    text), a presentation's slides in their numbered order. Paragraphs become line breaks. None when it has none.
    For a document recovered from a range, whose words are otherwise not shown (the cdexp MCP server's round 14).
    One pass over each part (iterparse, elements cleared as read), within MAX_BODY_XML bytes for the whole document
    and MAX_TEXT_ELEMENTS elements, and no further than the text a preview needs (the commit security review: a
    paragraph walk per paragraph was quadratic, and the cap was per part)."""
    import re as _re

    from defusedxml.ElementTree import iterparse

    lines: list = []
    size = elements = read = 0
    with zipfile.ZipFile(io.BytesIO(data)) as package:
        names = set(package.namelist())
        slides = sorted((n for n in names if _re.fullmatch(r"ppt/slides/slide\d{1,6}\.xml", n)),
                        key=lambda n: int(n[len("ppt/slides/slide"):-4]))[:MAX_SLIDES]
        for name in [n for n in _TEXT_PARTS if n in names] + slides:
            if read >= MAX_BODY_XML:
                if skipped is not None:
                    skipped.append(f"{MAX_BODY_XML >> 20} MiB of text parts read for a preview: {name} and any "
                                   f"after it not read")
                break
            # The part read as a stream, no further than the budget left and the text a preview needs: a large
            # document's body gives its preview from its start (the MCP server's round r1205: a 35 MB document's
            # body, past the cap whole, was skipped and the row had no preview at all)
            budget = _Budget(package.open(name), MAX_BODY_XML - read)
            depth, words = 0, []                      # inside how many paragraphs; the innermost's text so far
            try:
                for event, element in iterparse(budget, events=("start", "end")):
                    elements += 1
                    if elements > MAX_TEXT_ELEMENTS:
                        if skipped is not None:
                            skipped.append(f"more than {MAX_TEXT_ELEMENTS} XML elements: the rest is not read")
                        return "\n".join(lines) or None
                    tag = element.tag.rsplit("}", 1)[-1]
                    if event == "start":
                        if tag in ("p", "si"):             # w:p and a:p paragraphs; a shared string
                            depth += 1
                        continue
                    if tag == "t" and depth:
                        words.append(element.text or "")
                    elif tag in ("p", "si") and depth:
                        depth -= 1
                        if not depth:
                            text = "".join(words).strip()
                            words = []
                            if text:
                                lines.append(text)
                                size += len(text)
                                if size > 64 * 1024:          # far more than a preview needs
                                    return "\n".join(lines)
                    element.clear()
            except _BudgetSpent:
                if skipped is not None:
                    skipped.append(f"{MAX_BODY_XML >> 20} MiB of text parts read for a preview: the rest of {name} "
                                   f"not read")
                read = MAX_BODY_XML
                break
            read += budget.used
    return "\n".join(lines) or None


class _BudgetSpent(Exception):
    pass


class _Budget(io.RawIOBase):
    """A part's stream, read no further than `left` bytes (then _BudgetSpent): what was parsed so far stands."""

    def __init__(self, stream, left: int):
        self.stream, self.left, self.used = stream, left, 0

    def readable(self):
        return True

    def read(self, n=-1):
        if self.used >= self.left:
            raise _BudgetSpent()
        want = self.left - self.used if n is None or n < 0 else min(n, self.left - self.used)
        chunk = self.stream.read(want)
        self.used += len(chunk)
        return chunk


def is_document_start(head: bytes) -> bool:
    """Whether a file's first bytes are an OLE compound file's, a zip's (OOXML) or a PDF's."""
    return head[:8] == OLE_MAGIC or head[:4] == b"PK\x03\x04" or head[:5] == b"%PDF-"


def read(data: bytes, preview_chars: int | None = None) -> dict:
    """The metadata of a document, by its first bytes; raises ValueError for anything else. `preview_chars`: how much
    of its text `text_preview` gives (default mailstore.PREVIEW, at most MAX_PREVIEW)."""
    if data[:8] == OLE_MAGIC:
        return from_ole(data, preview_chars)
    if data[:4] == b"PK\x03\x04":
        return from_ooxml(data, preview_chars)
    from . import pdfmeta

    if pdfmeta.is_pdf(data[:1024]):
        return pdfmeta.read(data, preview_chars)
    raise ValueError("not an OLE compound file, an OOXML package or a PDF")
