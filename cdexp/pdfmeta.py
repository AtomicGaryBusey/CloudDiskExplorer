"""PDF metadata: the document information dictionary and the XMP packet, as the file itself says, and what earlier
revisions said.

A PDF ([ISO 32000-1] 7.5, 14.3) keeps its document information (Title, Author, Subject, Keywords, Creator, Producer,
CreationDate, ModDate) in a dictionary the trailer names (`/Info N G R`), or, from PDF 1.5, the cross-reference
stream's dictionary; the object may sit in an object stream (`/Type /ObjStm`, usually FlateDecode), which is inflated
here, bounded. The XMP packet (`<x:xmpmeta>`, 14.3.2) is read with defusedxml from the bytes as they are, or from an
inflated stream. A PDF saved by incremental update keeps every revision: each `N G obj` body is looked at, and the
Info dictionaries of earlier revisions that differ from the current one are reported, as an earlier author or
producer is evidence.

Strings are literal `( )` with their escapes, or hex `< >`; text that starts with the UTF-16BE byte order mark is
UTF-16BE, the rest PDFDocEncoding (read as Latin-1, which differs in a few punctuation characters). A date
`D:YYYYMMDDHHmmSSOHH'mm'` with an offset is put on UTC; without one it is the writer's clock, given as it is. In an
encrypted PDF (`/Encrypt` in the trailer) the Info strings are encrypted and not decoded; its XMP may not be.
"""

from __future__ import annotations

import datetime
import re
import zlib

from . import bounded

MAX_FILE = 64 << 20
MAX_OBJECTS = 200_000           # object headers looked at
MAX_OBJECT_STREAMS = 2_000
MAX_INFLATED = 16 << 20         # bytes one stream may inflate to
MAX_TOTAL_INFLATED = 64 << 20
MAX_TEXT = 4096
MAX_XMP = 1 << 20

INFO_KEYS = {b"Title": "title", b"Author": "author", b"Subject": "subject", b"Keywords": "keywords",
             b"Creator": "application", b"Producer": "producer", b"CreationDate": "created", b"ModDate": "last_saved"}
OBJECT = re.compile(rb"(?<![0-9])(\d{1,10})\s+(\d{1,5})\s+obj\b")
INFO_REF = re.compile(rb"/Info\s+(\d{1,10})\s+(\d{1,5})\s+R")
ROOT_REF = re.compile(rb"/Root\s+(\d{1,10})\s+(\d{1,5})\s+R")
METADATA_REF = re.compile(rb"/Metadata\s+(\d{1,10})\s+(\d{1,5})\s+R")
PAGES_REF = re.compile(rb"/Pages\s+(\d{1,10})\s+(\d{1,5})\s+R")
COUNT = re.compile(rb"/Count\s+(\d{1,9})")
DATE = re.compile(r"^D?:?(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?([Zz+\-])?(\d{2})?'?(\d{2})?'?")
MAX_COPIES = 16                 # copies of one object (revisions) kept
XMP_KEYS = {"{http://purl.org/dc/elements/1.1/}title": "title", "{http://purl.org/dc/elements/1.1/}creator": "author",
            "{http://purl.org/dc/elements/1.1/}description": "subject",
            "{http://ns.adobe.com/xap/1.0/}CreatorTool": "application",
            "{http://ns.adobe.com/pdf/1.3/}Producer": "producer", "{http://ns.adobe.com/pdf/1.3/}Keywords": "keywords",
            "{http://ns.adobe.com/xap/1.0/}CreateDate": "created", "{http://ns.adobe.com/xap/1.0/}ModifyDate": "last_saved"}


def is_pdf(data: bytes) -> bool:
    return b"%PDF-" in data[:1024]


# PDFDocEncoding where it is not Latin-1 (ISO 32000-1, Annex D.2); 0x7F, 0x9F and 0xAD have no letter
DOC_LETTERS = {**dict(zip(range(0x18, 0x20), "\u02d8\u02c7\u02c6\u02d9\u02dd\u02db\u02da\u02dc")),
               **dict(zip(range(0x80, 0x9F), "\u2022\u2020\u2021\u2026\u2014\u2013\u0192\u2044\u2039\u203a\u2212\u2030\u201e\u201c\u201d\u2018"
                                             "\u2019\u201a\u2122\ufb01\ufb02\u0141\u0152\u0160\u0178\u017d\u0131\u0142\u0153\u0161\u017e")),
               0xA0: "\u20ac", 0x7F: "\ufffd", 0x9F: "\ufffd", 0xAD: "\ufffd"}
LANGUAGE = re.compile("\x1b[^\x1b]{2,8}\x1b")       # a language named inside a text in Unicode (7.9.2.2), which is no part of it


def _string(raw: bytes) -> str | None:
    """A text string (ISO 32000-2, 7.9.2.2): UTF-16 or UTF-8 by its mark, else PDFDocEncoding. UTF-16 with the other mark is against the rules, and
    readers take it."""
    raw = raw[:4 * MAX_TEXT + 4]
    for mark, codec in ((b"\xfe\xff", "utf-16-be"), (b"\xff\xfe", "utf-16-le"), (b"\xef\xbb\xbf", "utf-8")):
        if raw.startswith(mark):
            text = LANGUAGE.sub("", raw[len(mark):].decode(codec, "replace"))
            break
    else:
        text = raw.decode("latin-1").translate(DOC_LETTERS)
    return text[:MAX_TEXT].split("\x00", 1)[0] or None


def _literal(data: bytes, at: int) -> tuple[bytes, int]:
    """A literal string's bytes from just after its '(' (escapes undone, balanced parentheses), and where it ends."""
    out, depth, i = bytearray(), 1, at
    escapes = {ord("n"): b"\n", ord("r"): b"\r", ord("t"): b"\t", ord("b"): b"\b", ord("f"): b"\f"}
    while i < len(data) and len(out) < 4 * MAX_TEXT:
        c = data[i]
        if c == 0x5C and i + 1 < len(data):                     # backslash
            n = data[i + 1]
            if n in escapes:
                out += escapes[n]
                i += 2
            elif 0x30 <= n <= 0x37:
                digits = re.match(rb"[0-7]{1,3}", data[i + 1:i + 4]).group(0)
                out.append(int(digits, 8) & 0xFF)
                i += 1 + len(digits)
            elif n in (0x0A, 0x0D):                             # a line continued
                i += 2 + (n == 0x0D and data[i + 2:i + 3] == b"\n")
            else:
                out.append(n)
                i += 2
            continue
        if c == 0x28:
            depth += 1
        elif c == 0x29:
            depth -= 1
            if depth == 0:
                return bytes(out), i + 1
        out.append(c)
        i += 1
    return bytes(out), i


def info_values(body: bytes) -> dict:
    """{column: value} of the Info keys a dictionary's text holds."""
    found = {}
    for key, name in INFO_KEYS.items():
        match = re.search(rb"/" + key + rb"\s*([(<])", body)
        if not match:
            continue
        if match.group(1) == b"(":
            raw, _ = _literal(body, match.end())
        else:
            end = body.find(b">", match.end())
            if end < 0:
                continue
            hexed = re.sub(rb"\s", b"", body[match.end():end])[:8 * MAX_TEXT]
            try:
                raw = bytes.fromhex((hexed + b"0" * (len(hexed) % 2)).decode("ascii"))
            except ValueError:
                continue
        text = _string(raw)
        if text is not None:
            found[name] = date(text) if name in ("created", "last_saved") else text
    return found


def date(text: str):
    """A PDF or XMP date: ns since 1970 (UTC) when it has an offset, else the text with "(no zone)"."""
    text = text.strip()
    iso = re.match(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?(Z|[+-]\d{2}:\d{2})?$", text)
    try:
        if iso:
            y, mo, d, h, mi, s, zone = iso.groups()
            moment = datetime.datetime(int(y), int(mo), int(d), int(h), int(mi), int(s or 0))
            if not zone:
                return f"{moment.isoformat()} (no zone)"
            offset = 0 if zone == "Z" else (1 if zone[0] == "+" else -1) * (int(zone[1:3]) * 60 + int(zone[4:6]))
        else:
            m = DATE.match(text)
            if not m:
                return text[:64]
            y, mo, d, h, mi, s, sign, oh, om = m.groups()
            moment = datetime.datetime(int(y), int(mo or 1), int(d or 1), int(h or 0), int(mi or 0), int(s or 0))
            if sign is None:
                return f"{moment.isoformat()} (no zone)"
            offset = 0 if sign in "Zz" else (1 if sign == "+" else -1) * (int(oh or 0) * 60 + int(om or 0))
        utc = moment.replace(tzinfo=datetime.timezone(datetime.timedelta(minutes=offset)))
        return int(utc.timestamp()) * 1_000_000_000
    except (ValueError, OverflowError):
        return text[:64]


def _object_streams(data: bytes, budget: list, reserve: int = 0) -> dict:
    """{(number, 0): [(where, body), ...]} of the objects inside FlateDecode object streams (bounded), each copy with
    its object stream's position in the file, in file order: an incremental update can pack a newer copy."""
    found = {}
    count = 0
    for match in re.finditer(rb"/Type\s*/ObjStm\b", data):
        if count >= MAX_OBJECT_STREAMS or budget[0] <= reserve:
            break
        count += 1
        head_start = data.rfind(b"obj", max(0, match.start() - 4096), match.start())
        stream_at = data.find(b"stream", match.end(), match.end() + 4096)
        if head_start < 0 or stream_at < 0:
            continue
        head = data[head_start:stream_at]
        n = re.search(rb"/N\s+(\d{1,7})", head)
        first = re.search(rb"/First\s+(\d{1,9})", head)
        if not n or not first or b"/FlateDecode" not in head:
            continue
        start = stream_at + 6
        start += 2 if data[start:start + 2] == b"\r\n" else 1 if data[start:start + 1] in (b"\n", b"\r") else 0
        engine = zlib.decompressobj()
        try:
            out = engine.decompress(memoryview(data)[start:start + MAX_INFLATED],
                                    max(1, min(MAX_INFLATED, budget[0] - reserve)))
        except zlib.error:
            continue
        budget[0] -= len(out)
        pairs = re.findall(rb"(\d{1,10})\s+(\d{1,10})", out[:int(first.group(1))])[:int(n.group(1))]
        offsets = [(int(a), int(first.group(1)) + int(b)) for a, b in pairs]
        if not engine.eof:   # cut short, or at the cap: the last object may be part of itself (the zlib truncation
            offsets = offsets[:-1]   # audit, 2026-10-24); the others end where the next starts, so are whole
        for i, (number, at) in enumerate(offsets):
            end = offsets[i + 1][1] if i + 1 < len(offsets) else len(out)
            if 0 <= at <= end <= len(out):
                copies = found.setdefault((number, 0), [])
                copies.append((match.start(), out[at:end]))
                if len(copies) > MAX_COPIES:
                    del copies[0]
    return found


def _stream_bytes(body: bytes, budget: list) -> bytes | None:
    """An object's stream data from its body (the text between `obj` and `endobj`), inflated when FlateDecode."""
    at = body.find(b"stream")
    if at < 0:
        return None
    start = at + 6
    start += 2 if body[start:start + 2] == b"\r\n" else 1 if body[start:start + 1] in (b"\n", b"\r") else 0
    end = body.rfind(b"endstream")
    raw = body[start:end if end > start else len(body)]
    if b"/FlateDecode" not in body[:at]:
        return raw[:MAX_XMP]
    if budget[0] <= 0:
        return None
    try:
        out = zlib.decompressobj().decompress(raw, min(MAX_XMP, budget[0]))
    except zlib.error:
        return None
    budget[0] -= len(out)
    return out


def _xmp(packet: bytes) -> dict:
    """The values of an XMP packet (defusedxml)."""
    from defusedxml import ElementTree

    start = packet.find(b"<x:xmpmeta")              # finds, not a lazy regex over untrusted bytes
    end = packet.find(b"</x:xmpmeta>", start + 1) if start >= 0 else -1
    if end < 0:
        return {}
    try:
        root = ElementTree.fromstring(packet[start:end + 12][:MAX_XMP])
    except Exception:
        return {}
    found = {}
    for element in root.iter():
        name = XMP_KEYS.get(element.tag)
        if name is None or name in found:
            continue
        items = [li for li in element.iter("{http://www.w3.org/1999/02/22-rdf-syntax-ns#}li")]
        parts = [" ".join(t.strip() for t in li.itertext() if t.strip()) for li in items] if items else \
            [" ".join(t.strip() for t in element.itertext() if t.strip())]
        text = "; ".join(p for p in parts if p)          # an rdf:Seq of authors: one each
        if text:
            found[name] = date(text) if name in ("created", "last_saved") else text[:MAX_TEXT]
    return found


def _when(value) -> str:
    if isinstance(value, int):
        return bounded.utc(value / 1e9).isoformat()
    return repr(value)


def read(data: bytes, preview_chars: int | None = None) -> dict:
    """The metadata of a PDF, and the start of its text as text_preview (pdftext.py; why none, as text_note); raises
    ValueError for anything else."""
    if not is_pdf(data):
        raise ValueError("not a PDF")
    data = data[:MAX_FILE]
    budget = [MAX_TOTAL_INFLATED]
    found: dict = {"format": "PDF"}
    notes = []
    version = re.search(rb"%PDF-(\d\.\d)", data[:1024])
    revisions = max(1, data.count(b"%%EOF"))
    refs = INFO_REF.findall(data)
    current = (int(refs[-1][0]), int(refs[-1][1])) if refs else None
    import bisect

    spans: dict = {}
    ends = [m.start() for m in re.finditer(rb"endobj", data)]      # one pass; each object takes the next one
    for n, match in enumerate(OBJECT.finditer(data)):
        if n >= MAX_OBJECTS:
            notes.append(f"more than {MAX_OBJECTS} objects: the rest not looked at")
            break
        at = bisect.bisect_left(ends, match.end())
        if at == len(ends) or ends[at] - match.end() > (1 << 20):
            continue
        end = ends[at]
        key = (int(match.group(1)), int(match.group(2)))
        copies = spans.setdefault(key, [])                         # every revision's copy, in file order, as offsets
        copies.append((match.end(), end))
        if len(copies) > MAX_COPIES:
            del copies[0]
    packed: dict | None = None

    def copies_of(ref) -> list:
        """An object's copies, plain and packed in object streams, oldest first by where they are in the file. The
        current one is the last: an update that packed a newer copy lost to the older plain one, and was not even
        listed as a revision (the engineering review's D-404)."""
        nonlocal packed
        if packed is None:
            # read whenever the file has any (a newer copy may be packed), so part of the budget is kept back for
            # the XMP and the text preview read after them
            packed = _object_streams(data, budget, reserve=MAX_TOTAL_INFLATED // 4) if b"/ObjStm" in data else {}
        placed = [(a, a, b) for a, b in spans.get(ref, [])] + [(at, body, None) for at, body in packed.get(ref, [])]
        placed.sort(key=lambda item: item[0])
        return [data[x:y] if y is not None else x for _, x, y in placed]

    def body_of(ref):
        """The current copy of an object: the last in the file, plain or packed."""
        copies = copies_of(ref)
        return copies[-1] if copies else None

    current_copies = copies_of(current) if current is not None else []
    encrypted = re.search(rb"/Encrypt\s+\d+\s+\d+\s+R", data) is not None
    if current_copies and not encrypted:
        found.update(info_values(current_copies[-1]))
        earlier = []
        for body in current_copies[:-1]:
            values = info_values(body)
            changed = {k: v for k, v in values.items() if found.get(k) != v}
            if changed:
                earlier.append(changed)
        for ref in list({(int(a), int(b)) for a, b in refs} - {current})[:MAX_COPIES]:   # an earlier trailer's Info
            for body in copies_of(ref):
                changed = {k: v for k, v in info_values(body).items() if found.get(k) != v}
                if changed:
                    earlier.append(changed)
        for values in earlier[:8]:
            notes.append("an earlier revision's Info says " + "; ".join(f"{k} {_when(v)}" for k, v in values.items()))
    elif encrypted:
        notes.append("encrypted: the Info dictionary's strings are encrypted and not read")
    elif current is not None:
        notes.append(f"the Info object {current[0]} {current[1]} R the trailer names was not found")
    # The catalog the last trailer names: its /Metadata stream is the document's XMP (other packets belong to images
    # and fonts), its /Pages tree the page count.
    roots = ROOT_REF.findall(data)
    catalog = body_of((int(roots[-1][0]), int(roots[-1][1]))) if roots else None
    if catalog is not None:
        metadata = METADATA_REF.search(catalog)
        stream = body_of((int(metadata.group(1)), int(metadata.group(2)))) if metadata else None
        packet = _stream_bytes(stream, budget) if stream is not None else None
        for name, value in (_xmp(packet) if packet else {}).items():
            if found.get(name) in (None, ""):
                found[name] = value
            elif found[name] != value:
                notes.append(f"XMP {name} differs from the Info dictionary's: {_when(value)}"[:300])
        pages_ref = PAGES_REF.search(catalog)
        tree = body_of((int(pages_ref.group(1)), int(pages_ref.group(2)))) if pages_ref else None
        count = COUNT.search(tree) if tree is not None else None
        if count:
            found["pages"] = int(count.group(1))
    _text_preview(found, catalog, body_of, budget, encrypted, preview_chars)
    found["revision"] = revisions
    if version:
        notes.insert(0, f"PDF {version.group(1).decode()}, {revisions} revision(s)")
    if budget[0] <= 0:
        notes.append("the inflation budget was used up: some streams were not read")
    if notes:
        found["pdf_note"] = "; ".join(notes)[:2000]
    return found


def _text_preview(found: dict, catalog, body_of, budget: list, encrypted: bool, preview_chars: int | None) -> None:
    """text_preview from the pages' text (the MCP server's round r1203), or text_note saying why there is none."""
    from . import pdftext
    from .mailstore import PREVIEW, preview

    if encrypted:
        found["text_note"] = "no text preview: the document is encrypted"
        return
    if catalog is None:
        found["text_note"] = "no text preview: the catalog the trailer names was not found"
        return
    chars = preview_chars or PREVIEW
    try:
        text, notes = pdftext.text(catalog, body_of, budget, chars + 64)
    except (ValueError, TypeError, IndexError, KeyError, RecursionError, OverflowError) as exc:
        found["text_note"] = f"no text preview: its pages could not be read ({type(exc).__name__})"
        return
    if text:
        found["text_preview"] = preview(text, chars)
        if notes:
            found["text_note"] = "; ".join(notes)
    else:
        found["text_note"] = "no text preview: " + ("; ".join(notes) or "its pages show no text (a scan, or text "
                                                    "drawn as images or outlines)")
