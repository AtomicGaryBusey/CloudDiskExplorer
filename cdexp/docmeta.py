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

import io
import struct
import uuid
import zipfile

MAX_FILE = 64 << 20             # bytes of a document read
MAX_STREAM = 1 << 20            # bytes of a property-set stream read
MAX_PROPERTIES = 1024
MAX_TEXT = 4096
MAX_XML = 1 << 20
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
CODE_PAGES = {1200: "utf-16-le", 65001: "utf-8", 1252: "cp1252"}


def _filetime(value: int) -> int | None:
    return (value - FILETIME_EPOCH) * 100 if FILETIME_EPOCH < value < 0x7FFFFFFFFFFFFFFF else None


def property_set(stream: bytes, names: dict) -> dict:
    """The named properties of the first property set in a property-set stream ([MS-OLEPS] 2.21)."""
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
    codepage = 1252
    if 1 in values and values[1][0] == VT_I2 and values[1][1] + 2 <= end:
        codepage = struct.unpack_from("<H", stream, values[1][1])[0]
        codepage = {0xFDE9: 65001, 0x04B0: 1200}.get(codepage, codepage)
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
                encoding = CODE_PAGES.get(codepage, f"cp{codepage}")
                if encoding == "utf-16-le":
                    raw = raw[:len(raw) & ~1]
                try:
                    text = raw.decode(encoding, "replace")
                except LookupError:
                    text = raw.decode("cp1252", "replace")
                out[name] = text.split("\x00", 1)[0] or None
            elif kind == VT_LPWSTR and at + 4 <= end:
                chars = min(struct.unpack_from("<I", stream, at)[0], MAX_TEXT, (end - at - 4) // 2)
                out[name] = stream[at + 4:at + 4 + 2 * chars].decode("utf-16-le", "replace").split("\x00", 1)[0] or None
            elif kind == VT_FILETIME and at + 8 <= end:
                value = struct.unpack_from("<Q", stream, at)[0]
                if name == "editing_time":          # a duration, in 100 ns units
                    out[name] = f"{value // 600_000_000} min" if value else None
                else:
                    out[name] = _filetime(value)
        except (struct.error, ValueError):
            continue
    return out


def _dissect_streams(data: bytes, wanted: tuple) -> dict:
    from dissect.ole import OLE

    ole = OLE(io.BytesIO(data))
    out = {}
    for name in wanted:
        try:
            out[name] = ole.get(name).open().read(MAX_STREAM)
        except Exception:
            continue
    return out


def cfb_streams(data: bytes, wanted: tuple) -> dict:
    """The named streams of a compound file's root storage, read here from [MS-CFB] (the header's FAT sectors and
    DIFAT, the directory's red-black tree from the root entry, the mini stream for streams under the cutoff).

    For files dissect.ole cannot open: one with no mini FAT (the header's mini FAT start ENDOFCHAIN, every stream at
    least 4096 bytes; Office writes them) makes dissect.ole 3.x follow a chain from sector 0xFFFFFFFE, which ends in
    "DIF ENDOFCHAIN reached before table found". Six of the seven Office files in the Data Leakage PC's Recycle Bin
    are such files. Raises ValueError for a damaged file."""
    if len(data) < 512 or data[:8] != OLE_MAGIC:
        raise ValueError("not an OLE compound file")
    shift, mini_shift = struct.unpack_from("<HH", data, 30)
    if shift not in (9, 12) or mini_shift != 6:
        raise ValueError(f"sector shift {shift} and mini sector shift {mini_shift} are not [MS-CFB]'s")
    size = 1 << shift
    count = (len(data) - size) // size

    def sector(number: int) -> bytes:
        if number >= count:
            raise ValueError(f"sector {number} is past the end of the file")
        return data[size + number * size:size + (number + 1) * size]

    def chain(start: int, table, limit: int) -> list:
        out, seen = [], set()
        while start <= MAXREGSECT:
            if start >= len(table) or start in seen or len(out) >= limit:
                raise ValueError("a broken sector chain")
            seen.add(start)
            out.append(start)
            start = table[start]
        return out

    per = size // 4
    fat_count, dir_start = struct.unpack_from("<II", data, 0x2C)
    cutoff, mini_start, _, dif_start = struct.unpack_from("<IIII", data, 0x38)
    if fat_count > count:
        raise ValueError("the FAT is larger than the file")
    fat_sectors = [s for s in struct.unpack_from("<109I", data, 0x4C) if s <= MAXREGSECT]
    seen = set()
    while dif_start <= MAXREGSECT and len(fat_sectors) < fat_count:
        if dif_start in seen:
            raise ValueError("the DIFAT loops")
        seen.add(dif_start)
        table = struct.unpack(f"<{per}I", sector(dif_start))
        fat_sectors += [s for s in table[:-1] if s <= MAXREGSECT]
        dif_start = table[-1]
    fat_sectors = fat_sectors[:fat_count]
    if len(set(fat_sectors)) != len(fat_sectors):
        raise ValueError("the FAT names a sector twice")
    fat = []                                    # at most one entry per sector of the file, each sector read once
    for number in fat_sectors:
        fat.extend(struct.unpack(f"<{per}I", sector(number)))
    directory = b"".join(sector(s) for s in chain(dir_start, fat, count + 1))
    entries = len(directory) // 128

    def entry(sid: int) -> tuple:
        raw = directory[sid * 128:(sid + 1) * 128]
        length = min(struct.unpack_from("<H", raw, 64)[0], 64)
        name = raw[:max(length - 2, 0)].decode("utf-16-le", "replace")
        left, right, child = struct.unpack_from("<III", raw, 68)
        start, length = struct.unpack_from("<IQ", raw, 116)
        return name, raw[66], left, right, child, start, length if shift == 12 else length & 0xFFFFFFFF

    if not entries:
        raise ValueError("no directory")
    root = entry(0)
    found, stack, visited = {}, [root[4]], set()
    while stack:                                # the root storage's children: a tree through left and right
        sid = stack.pop()
        if sid >= entries or sid in visited:
            continue
        visited.add(sid)
        name, kind, left, right, _, start, length = entry(sid)
        stack += [left, right]
        if kind == 2 and name in wanted:
            found[name] = (start, length)
    out, minifat, ministream = {}, None, None
    for name, (start, length) in found.items():
        length = min(length, MAX_STREAM)
        if length < cutoff:
            if minifat is None:                 # read once; chain() bounds both by the file's sectors
                minifat = []
                for number in chain(mini_start, fat, count + 1):
                    minifat.extend(struct.unpack(f"<{per}I", sector(number)))
                ministream = chain(root[5], fat, count + 1)
            parts = []
            for mini in chain(start, minifat, length // 64 + 2):
                at = mini * 64
                parts.append(sector(ministream[at // size])[at % size:at % size + 64] if at // size < len(ministream)
                             else b"")
            out[name] = b"".join(parts)[:length]
        else:
            out[name] = b"".join(sector(s) for s in chain(start, fat, length // size + 2))[:length]
    return out


def from_ole(data: bytes) -> dict:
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
    return found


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


class NotOOXML(ValueError):
    """A zip file that is not an OOXML package (no [Content_Types].xml)."""


def from_ooxml(data: bytes) -> dict:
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
        found["editing_time"] = f"{found['editing_time']} min"
    return found


def is_document_start(head: bytes) -> bool:
    """Whether a file's first bytes are an OLE compound file's, a zip's (OOXML) or a PDF's."""
    return head[:8] == OLE_MAGIC or head[:4] == b"PK\x03\x04" or head[:5] == b"%PDF-"


def read(data: bytes) -> dict:
    """The metadata of a document, by its first bytes; raises ValueError for anything else."""
    if data[:8] == OLE_MAGIC:
        return from_ole(data)
    if data[:4] == b"PK\x03\x04":
        return from_ooxml(data)
    from . import pdfmeta

    if pdfmeta.is_pdf(data[:1024]):
        return pdfmeta.read(data)
    raise ValueError("not an OLE compound file, an OOXML package or a PDF")
