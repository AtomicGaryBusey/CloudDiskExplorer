"""What a file is, from its contents, and whether its name's extension says the same.

A document renamed to winter_storm.amr or diary_#1p.txt is still an Office document: hiding files under other
extensions is a common way to keep them from a casual look, and the mismatch is itself a finding. `identify` reads a
file's first bytes (each format's own signature, as its specification gives it: MS-CFB for OLE2, the ZIP application
note, ISO/IEC 14496-12 for MP4 boxes, RIFF, and so on), and for containers looks one level in: a ZIP's first member names an Office Open XML, OpenDocument, JAR or APK
package; an OLE2 compound file's directory names a Word, Excel, PowerPoint, Outlook, Installer or Visio file.
`mismatch` compares the result with the extension. Reads are bounded (HEAD bytes, one directory sector), and nothing
is written.
"""

from __future__ import annotations

import codecs
import struct

from . import seeking
from .account import NOT_READ
from .unread import unanswered, unread_because

HEAD = 8192                 # bytes read from the start of a file
OLE_MAGIC = bytes.fromhex("d0cf11e0a1b11ae1")

# (offset, bytes, type, its usual extensions): the first match wins, so more specific signatures come first.
APPLEDOUBLE, XSYM = "AppleDouble (what macOS keeps of another file)", "symbolic link kept as a file (XSym)"
SIGNATURES = [
    (0, OLE_MAGIC, "OLE2 compound file", ()),            # refined from its directory (_ole)
    (0, b"PK\x03\x04", "ZIP archive", ("zip",)),           # refined from its first members (_zip)
    (0, b"PK\x05\x06", "ZIP archive (empty)", ("zip",)),
    (0, b"%PDF-", "PDF document", ("pdf",)),
    (0, b"\xff\xd8\xff", "JPEG image", ("jpg", "jpeg", "jpe", "jfif")),
    (0, b"\x89PNG\r\n\x1a\n", "PNG image", ("png",)),
    (0, b"GIF87a", "GIF image", ("gif",)),
    (0, b"GIF89a", "GIF image", ("gif",)),
    (0, b"BM", None, ("bmp",)),                             # checked further (_bmp): two letters are weak
    (0, b"II*\x00", "TIFF image", ("tif", "tiff")),
    (0, b"MM\x00*", "TIFF image", ("tif", "tiff")),
    (0, b"8BPS", "Photoshop image", ("psd",)),
    (0, b"#!AMR", "AMR audio", ("amr",)),
    (0, b"ID3", "MP3 audio (ID3 tag)", ("mp3",)),
    (0, b"fLaC", "FLAC audio", ("flac",)),
    (0, b"OggS", "Ogg media", ("ogg", "oga", "ogv", "opus")),
    (0, b"\x1aE\xdf\xa3", "Matroska/WebM video", ("mkv", "webm")),
    (0, b"0&\xb2u\x8ef\xcf\x11", "Windows Media (ASF)", ("wmv", "wma", "asf")),
    (0, b"7z\xbc\xaf'\x1c", "7-Zip archive", ("7z",)),
    (0, b"Rar!\x1a\x07", "RAR archive", ("rar",)),
    (0, b"\x1f\x8b", "gzip data", ("gz", "tgz")),
    (0, b"BZh", "bzip2 data", ("bz2", "tbz2")),
    (0, b"\xfd7zXZ\x00", "xz data", ("xz", "txz")),
    (0, b"(\xb5/\xfd", "Zstandard data", ("zst",)),
    (0, b"MSCF", "Cabinet archive", ("cab",)),
    (0, b"MSWIM\x00\x00\x00", "Windows image (WIM)", ("wim", "swm", "esd")),
    (0, b"SQLite format 3\x00", "SQLite database", ("db", "sqlite", "sqlite3")),
    (0, b"\xd4\xc3\xb2\xa1", "pcap capture", ("pcap", "cap", "dmp")),       # libpcap, little-endian
    (0, b"\xa1\xb2\xc3\xd4", "pcap capture", ("pcap", "cap", "dmp")),       # big-endian
    (0, b"\x4d\x3c\xb2\xa1", "pcap capture", ("pcap", "cap", "dmp")),       # nanosecond, little-endian
    (0, b"\xa1\xb2\x3c\x4d", "pcap capture", ("pcap", "cap", "dmp")),       # nanosecond, big-endian
    (0, b"\x0a\x0d\x0d\x0a", "pcapng capture", ("pcapng", "pcap", "cap")),  # section header block
    (0, b"regf", "Windows registry hive", ("",)),           # SYSTEM, SOFTWARE, SAM: no extension of their own
    (0, b"ElfFile\x00", "Windows event log (EVTX)", ("evtx",)),
    (0, b"!BDN", "Outlook data file (PST/OST)", ("pst", "ost")),
    (0, b"L\x00\x00\x00\x01\x14\x02\x00", "Windows shortcut (LNK)", ("lnk",)),
    (0, b"MZ", "Windows executable", ("exe", "dll", "sys", "scr", "ocx", "cpl", "drv", "efi", "mui", "com")),
    (0, b"\x7fELF", "ELF executable", ("so", "o", "elf", "")),
    (0, b"\xca\xfe\xba\xbe", "Mach-O universal binary or Java class", ("class", "dylib", "")),
    (0, b"\xcf\xfa\xed\xfe", "Mach-O executable", ("dylib", "")),       # a program has no extension, as an ELF one
    (0, b"{\\rtf", "RTF document", ("rtf", "doc")),
    (0, b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d", "OneNote section", ("one",)),
    (0, b"BEGIN:VCARD", "vCard", ("vcf",)),
    (0, b"BEGIN:VCALENDAR", "iCalendar", ("ics",)),
    (0, b"<?xml", "XML document", ("xml", "plist", "config", "manifest", "xaml", "svg", "rss", "kml", "gpx")),
    (0, b"<svg", "XML document", ("svg", "xml", "html", "htm")),           # an SVG without the XML header
    (0, b"bplist00", "binary property list", ("plist",)),
    (0, b"\x00\x05\x16\x07\x00", APPLEDOUBLE, ()),            # ._NAME (appledouble.py)
    (0, b"XSym\n", None, ()),                              # checked further: a symbolic link kept as a file
    (4, b"ftyp", None, ("mp4", "m4a", "m4v", "mov", "3gp", "heic", "heif")),   # refined by brand (_ftyp)
    (257, b"ustar", "tar archive", ("tar",)),
    (0, b"RIFF", None, ("avi", "wav", "webp", "ani")),                         # refined by form (_riff)
]

# What the ZIP-based and OLE2-based formats are called, by what their contents name, and their extensions.
ZIP_KINDS = [
    (b"word/", "Word document (Office Open XML)", ("docx", "docm", "dotx", "dotm")),
    (b"xl/", "Excel workbook (Office Open XML)", ("xlsx", "xlsm", "xltx", "xltm", "xlsb")),
    (b"ppt/", "PowerPoint presentation (Office Open XML)", ("pptx", "pptm", "potx", "ppsx", "ppsm")),
    (b"visio/", "Visio drawing (Office Open XML)", ("vsdx", "vsdm")),
    (b"application/vnd.oasis.opendocument.text", "OpenDocument text", ("odt", "ott")),
    (b"application/vnd.oasis.opendocument.spreadsheet", "OpenDocument spreadsheet", ("ods", "ots")),
    (b"application/vnd.oasis.opendocument.presentation", "OpenDocument presentation", ("odp", "otp")),
    (b"AndroidManifest.xml", "Android package (APK)", ("apk",)),
    (b"META-INF/MANIFEST.MF", "Java archive (JAR)", ("jar", "war", "ear")),
    (b"[Content_Types].xml", "Office Open XML package", ("docx", "xlsx", "pptx", "xps", "oxps", "vsdx")),
]
OLE_KINDS = [
    ("WordDocument", "Word document (Office 97-2003)", ("doc", "dot")),
    ("Workbook", "Excel workbook (Office 97-2003)", ("xls", "xlt")),
    ("Book", "Excel workbook (Excel 5/95)", ("xls",)),
    ("PowerPoint Document", "PowerPoint presentation (Office 97-2003)", ("ppt", "pps", "pot")),
    ("__substg1.0_", "Outlook message", ("msg",)),
    ("VisioDocument", "Visio drawing (Office 97-2003)", ("vsd",)),
    ("EncryptedPackage", "encrypted Office document (Office Open XML in OLE2)", ("docx", "xlsx", "pptx")),
    ("Catalog", "Windows thumbnail cache (Thumbs.db)", ("db",)),
]
OLE_GENERIC_EXTENSIONS = ("doc", "xls", "ppt", "msg", "msi", "msp", "mst", "vsd", "pub", "db", "ole")
FTYP_KINDS = {b"qt  ": ("QuickTime movie", ("mov", "qt")), b"heic": ("HEIC image", ("heic", "heif")),
              b"heix": ("HEIC image", ("heic", "heif")), b"mif1": ("HEIF image", ("heif", "heic")),
              b"M4A ": ("MPEG-4 audio", ("m4a", "mp4")), b"3gp4": ("3GP video", ("3gp", "mp4")),
              b"3gp5": ("3GP video", ("3gp", "mp4"))}
RIFF_KINDS = {b"AVI ": ("AVI video", ("avi",)), b"WAVE": ("WAV audio", ("wav",)), b"WEBP": ("WebP image", ("webp",)),
              b"ACON": ("Windows animated cursor", ("ani",))}
TEXTUAL = ("txt", "log", "csv", "tsv", "ini", "cfg", "conf", "md", "json", "xml", "html", "htm", "js", "css", "py",
           "sh", "bat", "cmd", "ps1", "c", "h", "cpp", "java", "sql", "yaml", "yml", "reg", "inf", "url", "svg",
           "plist", "srt", "vcf", "ics", "rtf", "eml", "")


MAX_OLE_DIRECTORY = 64      # directory sectors read, following its chain through the FAT


def _ole(read, head: bytes):
    """An OLE2 file's kind from its directory's entry names (MS-CFB 2.2, 2.3, 2.6): the directory's sectors are found
    through the FAT, whose own sectors the header's first 109 DIFAT entries name."""
    try:
        shift, = struct.unpack_from("<H", head, 30)
        first_dir, = struct.unpack_from("<I", head, 48)
        difat = [n for n in struct.unpack_from("<109I", head, 76) if n < 0xFFFFFFFA]
    except struct.error:
        return None
    if shift not in (9, 12) or first_dir >= 0xFFFFFFFA:
        return None
    sector = 1 << shift
    per_fat = sector // 4
    # FAT sectors past the header's first 109 are named in a chain of DIFAT sectors (MS-CFB 2.5)
    next_difat, = struct.unpack_from("<I", head, 68)
    seen_difat = set()
    while next_difat < 0xFFFFFFFA and next_difat not in seen_difat and len(seen_difat) < MAX_OLE_DIRECTORY:
        seen_difat.add(next_difat)
        raw = read((next_difat + 1) * sector, sector)
        if len(raw) < sector:
            break
        values = struct.unpack(f"<{per_fat}I", raw)
        difat += [n for n in values[:-1] if n < 0xFFFFFFFA]
        next_difat = values[-1]

    def next_sector(n: int) -> int:
        index = n // per_fat
        if index >= len(difat):
            return 0xFFFFFFFE
        raw = read((difat[index] + 1) * sector + (n % per_fat) * 4, 4)
        return struct.unpack("<I", raw)[0] if len(raw) == 4 else 0xFFFFFFFE

    names, current, seen = set(), first_dir, set()
    while current < 0xFFFFFFFA and current not in seen and len(seen) < MAX_OLE_DIRECTORY:
        seen.add(current)
        data = read((current + 1) * sector, sector)
        for at in range(0, len(data) - 127, 128):
            length, = struct.unpack_from("<H", data, at + 64)
            if 2 <= length <= 64:
                names.add(data[at:at + length - 2].decode("utf-16-le", "replace"))
        current = next_sector(current)
    for marker, kind, extensions in OLE_KINDS:
        if any(name.startswith(marker) for name in names):
            return kind, extensions
    if names:
        return "OLE2 compound file", OLE_GENERIC_EXTENSIONS
    return None


def _zip(head: bytes):
    """A ZIP-based format from the names (and an OpenDocument mimetype) in its first local headers."""
    for marker, kind, extensions in ZIP_KINDS:
        if marker in head:
            return kind, extensions
    return None


def identify(read, size: int | None = None) -> dict | None:
    """{"type", "extensions"} for a file whose bytes `read(offset, length)` returns, or None when nothing matches
    (text and unknown binary formats: see `textual`)."""
    head = read(0, HEAD if size is None else min(HEAD, size))
    if not head:
        return None
    for offset, magic, kind, extensions in SIGNATURES:
        if head[offset:offset + len(magic)] != magic:
            continue
        if magic == OLE_MAGIC:
            found = _ole(read, head)
            if found:
                return {"type": found[0], "extensions": list(found[1])}
        elif magic == b"PK\x03\x04":
            found = _zip(head)
            if found:
                return {"type": found[0], "extensions": list(found[1])}
        elif magic == b"BM":
            if len(head) < 18 or struct.unpack_from("<I", head, 14)[0] not in (12, 40, 52, 56, 64, 108, 124):
                continue
            kind = "BMP image"
        elif magic == b"XSym\n":
            from .appledouble import link_target        # one that only starts as a link is what else it is

            if size != 1067 or link_target(head[:size], size) is None:
                continue
            kind = XSYM
        elif magic == b"ftyp":
            brand = head[8:12]
            kind, extensions = FTYP_KINDS.get(brand, ("MPEG-4 media", extensions))
        elif magic == b"RIFF":
            kind, extensions = RIFF_KINDS.get(head[8:12], ("RIFF data", ("avi", "wav", "webp", "ani")))
        return {"type": kind, "extensions": list(extensions)}
    found = _iso_boxes(read, head, size)
    if found:
        return found
    if textual(head) or _old_text(head[:4096]):
        return {"type": "text", "extensions": list(TEXTUAL)}
    return None


# Top-level boxes an MP4 or QuickTime file can begin with before (or, in an old QuickTime movie, instead of) ftyp
LEADING_BOXES = (b"skip", b"free", b"wide", b"pnot", b"uuid")
MOVIE_BOXES = (b"moov", b"mdat")
MAX_LEADING_BOXES = 8


def _iso_boxes(read, head: bytes, size: int | None) -> dict | None:
    """An MP4 or QuickTime file whose first box is not ftyp: a skip, free, wide, pnot or uuid box first (the MCP
    server's eval round r1205), walked by the boxes' own sizes to an ftyp, refined by its brand as at the start; or an
    old QuickTime movie, which has no ftyp, its moov or mdat after only such boxes. At most 8 boxes; a size past the
    file's end, or below 8, ends the walk with nothing found."""
    offset = 0
    for _ in range(MAX_LEADING_BOXES):
        box = head[offset:offset + 16] if offset + 16 <= len(head) else read(offset, 16)
        if len(box) < 12:
            return None
        length, kind = struct.unpack_from(">I", box)[0], box[4:8]
        if length == 1 and len(box) >= 16:
            length = struct.unpack_from(">Q", box, 8)[0]
        if kind == b"ftyp" and offset:
            brand = (head[offset + 8:offset + 12] if offset + 12 <= len(head) else read(offset + 8, 4))
            label, extensions = FTYP_KINDS.get(brand, ("MPEG-4 media", ("mp4", "m4a", "m4v", "mov", "3gp", "heic",
                                                                        "heif")))
            return {"type": label, "extensions": list(extensions)}
        if kind in MOVIE_BOXES:
            return {"type": "QuickTime movie", "extensions": ["mov", "qt"]} if offset else None
        if kind not in LEADING_BOXES or length < 8 or (size is not None and offset + length > size):
            return None
        offset += length
    return None


_NOT_IN_TEXT = bytes(n for n in range(32) if n not in b"\t\n\r\f") + b"\x7f"


def _old_text(sample: bytes) -> bool:
    """Text in a character set that is not Unicode, such as Windows-1251 or Shift JIS: no control characters, in so many bytes that other data has one.
    (None of 200,000 random samples of 128 bytes is such text. Of a shorter one, three quarters must be ASCII.)"""
    if len(sample) < 64 or sample.isascii() or sample.translate(None, _NOT_IN_TEXT) != sample:
        return False
    return len(sample) >= 128 or len(sample.translate(None, bytes(range(128)))) * 4 <= len(sample)


def _no_writing(char: str) -> bool:
    """A character that text in UTF-16 or UTF-32 hardly has: for private use, no character at all, or a byte order mark. Most
    pairs of bytes are some character, so in binary data these are what tells: one in ten. Characters not assigned yet
    are not counted, as which those are depends on Python's version."""
    code = ord(char)
    return 0xE000 <= code <= 0xF8FF or code >= 0xF0000 or code == 0xFEFF or 0xFDD0 <= code <= 0xFDEF or code & 0xFFFE == 0xFFFE


def _unmarked_utf16(sample: bytes) -> bool:
    """Text in UTF-16 with no byte order mark, of which at least half is Latin letters, digits and the like: every second byte of those is
    zero, and none of the others. Eight characters at least, and no control character but tabs and line ends, as numbers of two bytes
    have zeros there too. (Text in other scripts has no such sign.)"""
    sample = sample[:len(sample) & ~1]
    sample = sample[:-2] if sample.endswith(b"\0\0") else sample          # Windows' own end
    first, second = sample[::2], sample[1::2]
    for zeros, others, coding in ((second, first, "utf-16-le"), (first, second, "utf-16-be")):
        if len(zeros) >= 8 and zeros.count(0) * 2 >= len(zeros) and 0 not in others:
            text = codecs.getincrementaldecoder(coding)("replace").decode(sample)
            return "\ufffd" not in text and not any(ord(c) < 32 and c not in "\t\r\n" or 127 <= ord(c) < 160 or _no_writing(c) for c in text)
    return False


def textual(head: bytes) -> bool:
    """Whether the first bytes read as text (UTF-8, UTF-32 with a byte order mark, or UTF-16 with one or with the sign of
    Latin letters): few control characters, and in UTF-8 no NUL. A byte order mark alone proves nothing: what follows must
    decode (the engineering review's D-902)."""
    sample = head[:4096]
    if sample.startswith((b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")):
        coding = "utf-32" if sample.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")) else "utf-16"
        try:
            # not final: a character cut at the end of the sample is not an error
            text = codecs.getincrementaldecoder(coding)().decode(sample).removesuffix("\x00")   # Windows' own end
        except UnicodeDecodeError:
            return False
        # one is no sign: the Apple logo is for private use, and joined texts have a second mark
        if not text or sum(map(_no_writing, text)) > max(1, len(text) // 20):
            return False
    elif not sample or b"\x00" in sample:
        return _unmarked_utf16(sample)
    else:
        try:
            text = sample.decode("utf-8")
        except UnicodeDecodeError as exc:
            if exc.start < len(sample) - 4:     # a character cut at the end of the sample is not an error
                return False
            text = sample[:exc.start].decode("utf-8")
    controls = sum(1 for c in text if ord(c) < 32 and c not in "\t\r\n\f\x1b")
    return controls <= len(text) // 100


def _every_type() -> list[str]:
    """Every type identify() can give."""
    labels = [kind for _, _, kind, _ in SIGNATURES if kind] + [kind for _, kind, _ in ZIP_KINDS] + \
        [kind for _, kind, _ in OLE_KINDS] + [kind for kind, _ in FTYP_KINDS.values()] + \
        [kind for kind, _ in RIFF_KINDS.values()]
    return list(dict.fromkeys(labels + [XSYM, "OLE2 compound file", "BMP image", "MPEG-4 media", "RIFF data", "text"]))


def _groups() -> dict[str, frozenset]:
    every = _every_type()
    office = [kind for _, kind, _ in ZIP_KINDS if "Office Open XML" in kind or "OpenDocument" in kind] + \
        [kind for _, kind, _ in OLE_KINDS if kind not in ("Windows thumbnail cache (Thumbs.db)", "Outlook message")]

    def holding(*words):
        return [kind for kind in every if any(w in kind for w in words)]

    groups = {
        "image": holding(" image"),
        "audio": holding(" audio"),
        "video": holding(" video", " movie", "MPEG-4 media", "Windows Media", "Ogg media"),
        "archive": ["ZIP archive", "ZIP archive (empty)", "7-Zip archive", "RAR archive", "gzip data", "bzip2 data",
                    "xz data", "Zstandard data", "Cabinet archive", "tar archive"],
        # every format that is a ZIP inside: the plain archive and what is made of one
        "zip-based": ["ZIP archive", "ZIP archive (empty)"] + [kind for _, kind, _ in ZIP_KINDS],
        "ole": ["OLE2 compound file"] + [kind for _, kind, _ in OLE_KINDS],
        "office": office,
        "document": office + ["PDF document", "RTF document", "OneNote section"],
        "executable": holding("executable") + ["Mach-O universal binary or Java class"],
        "database": ["SQLite database"],
        "capture": ["pcap capture", "pcapng capture"],
    }
    one = {"jpeg": "JPEG", "png": "PNG", "gif": "GIF", "bmp": "BMP", "tiff": "TIFF", "webp": "WebP",
           "heic": "HEI", "psd": "Photoshop", "pdf": "PDF", "rtf": "RTF", "word": "Word document",
           "excel": "Excel workbook", "powerpoint": "PowerPoint", "zip": "ZIP archive", "sqlite": "SQLite",
           "pst": "PST", "lnk": "(LNK)", "evtx": "EVTX", "registry": "registry hive", "msg": "Outlook message",
           "apk": "(APK)", "jar": "(JAR)", "plist": "property list", "xml": "XML document"}
    for word, part in one.items():
        groups[word] = holding(part)
    groups["text"] = ["text"]
    return {word: frozenset(kinds) for word, kinds in groups.items()}


TYPE_GROUPS = _groups()


def wanted_types(asked) -> frozenset:
    """The types find --type asks for: each a word of TYPE_GROUPS or a type as cdexp names it (any case), commas
    between several. ValueError names the words for one it does not know."""
    by_name = {kind.lower(): kind for kind in _every_type()}
    out: set = set()
    for item in asked:
        for word in (w.strip().lower() for w in item.split(",")):
            if word in TYPE_GROUPS:
                out |= TYPE_GROUPS[word]
            elif word in by_name:
                out.add(by_name[word])
            elif word:
                raise ValueError(f"no type {word[:40]!r}: give {', '.join(sorted(TYPE_GROUPS))}, or a type as cdexp "
                                 f"names it ('JPEG image')")
    if not out:
        raise ValueError("no type named")
    return frozenset(out)


def extension(name: str) -> str:
    base = name.rsplit("/", 1)[-1]
    return base.rsplit(".", 1)[1].lower() if "." in base.strip(".") else ""


def mismatch(name: str, found: dict | None) -> str | None:
    """Why `name`'s extension does not fit what the contents are, or None (they fit, or either is unknown)."""
    if not found:
        return None
    ext = extension(name)
    if ext in found["extensions"]:
        return None
    if found["type"] == XSYM or found["type"] == APPLEDOUBLE and name.rsplit("/", 1)[-1].startswith("._"):
        return None             # the extension is that of the file it leads to, or is about
    known = {e for _, _, _, exts in SIGNATURES for e in exts} | {e for _, _, exts in ZIP_KINDS for e in exts} | \
        {e for _, _, exts in OLE_KINDS for e in exts} | set(TEXTUAL)
    if found["type"] == "text":
        # Text under a binary format's extension (a .jpg that is text) is a mismatch; under any other, nothing to say
        return None if not ext or ext in TEXTUAL or ext not in known else \
            f"the extension .{ext} does not fit the contents: text"
    if not ext:
        return f"no extension, but the contents are: {found['type']}"
    if ext not in known:
        return None          # an extension this table has no expectation for: no claim either way
    return f"the extension .{ext} does not fit the contents: {found['type']}"


def describe(name: str, read, size: int | None = None) -> dict:
    """{"file_type", "type_mismatch"} for a file: what it is, and why its extension does not fit (or None).
    The type is account.NOT_READ where the disk's source did not answer: not "unknown"."""
    try:
        found = identify(read, size)
    except (OSError, ValueError, struct.error) as exc:
        if unanswered(exc):
            return {"file_type": NOT_READ, "type_mismatch": None}
        found = None
    return {"file_type": found["type"] if found else None, "type_mismatch": mismatch(name, found)}


END_TAIL = 1 << 16          # bytes at a file's end looked at for where its type's end mark last is
PNG_END = bytes(4) + b"IEND\xaeB`\x82"      # the IEND chunk, whole: its length 0, its name and its CRC


class _ReadFile:
    """seek, tell and read over read(offset, length), for a reader that takes a file (archive.find_end)."""

    def __init__(self, read, size: int):
        self._read, self._size, self._at = read, size, 0

    def seek(self, offset: int, whence: int = 0) -> int:
        self._at = seeking.position(self._at, self._size, offset, whence)
        return self._at

    def tell(self) -> int:
        return self._at

    def read(self, length: int = -1) -> bytes:
        length = self._size - self._at if length < 0 else min(length, self._size - self._at)
        data = self._read(self._at, length) if length > 0 else b""
        self._at += len(data)
        return data


def end_check(read, size: int) -> str:
    """Whether a recovered file's content ends at its recorded size as its type ends, in words: the types with an end of
    their own are JPEG, PNG, GIF, PDF and ZIP (with the formats made of one). An end that fits does not show the middle
    is the file's; one that does not may also be the writer's own doing (bytes added after the end)."""
    try:
        head = read(0, min(8, size))
        start = max(0, size - END_TAIL)
        tail = read(start, size - start)
        if len(tail) < size - start:
            return "not checked: its end could not be read"
        if head.startswith(b"\xff\xd8\xff"):
            kind, mark, what = "JPEG", b"\xff\xd9", "FF D9 end marker"
        elif head.startswith(b"\x89PNG\r\n\x1a\n"):
            kind, mark, what = "PNG", PNG_END, "IEND chunk"
        elif head.startswith((b"GIF87a", b"GIF89a")):
            kind, mark, what = "GIF", b";", "trailer byte 3B (one byte, so weak evidence)"
        elif head.startswith(b"%PDF-"):
            kind, what = "PDF", "%%EOF"
            at = tail.rfind(b"%%EOF")
            mark = tail[at:] if at >= 0 and not tail[at + 5:].strip(b"\0\t\n\f\r ") else b"%%EOF"
        elif head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
            from .archive.zip import find_end

            found = find_end(_ReadFile(read, size))
            if found is None:
                return "does not end as a ZIP should: no end record whose directory checks out near its end"
            at, record = found
            after = size - at - 22 - struct.unpack_from("<H", record, 20)[0]
            if after == 0:
                return "ends as a ZIP should: its end record and comment stop at its end"
            return f"does not end as a ZIP should: {after} bytes follow its end record and comment"
        else:
            return "not checked: no end mark is checked for this type"
    except (OSError, ValueError, struct.error) as exc:
        return "not checked: its end " + unread_because(exc, "could not be read")
    if tail.endswith(mark):
        return f"ends as a {kind} should: its {what} is at its end"
    last = tail.rfind(mark)
    return f"does not end as a {kind} should: no {what} at its end" + (
        f"; the last one in its last {len(tail)} bytes ends {len(tail) - last - len(mark)} bytes before it"
        if last >= 0 else f", nor anywhere in its last {len(tail)} bytes")


def runs_held(fh, runs, size: int, holes: bool = False) -> int:
    """How many of a file's first `size` bytes its runs [(volume offset, length), ...] give before they end or leave
    the volume: a reader gives fewer bytes there, and no error. With `holes`, a run with no offset is of zeros (a UDF
    extent not recorded); else the file ends there. Reads at most a byte at a few places of each run."""
    def there(at: int) -> bool:
        fh.seek(at)
        return len(fh.read(1)) == 1

    held = 0
    for start, run in runs:
        run = min(run, size - held)
        if run <= 0:
            break
        if start is None:
            if not holes:
                break
        elif not there(start + run - 1):
            low, high = 0, run - 1          # the first byte of the run that the volume has not
            while low < high:
                middle = (low + high) // 2
                low, high = (middle + 1, high) if there(start + middle) else (low, middle)
            return held + low
        held += run
    return held


def not_all_held(held: int, size: int) -> str:
    """What is said of a recovered file with fewer bytes than its recorded size, or ""."""
    return "" if held >= size else (f"not whole: only {held} of its {size} bytes could be read (its extents hold fewer, or "
                                    f"lie past the end of the volume)")


def runs_reader(fh, runs, size: int):
    """(read(offset, length), chunks()) over a file held in byte runs [(volume offset, length), ...] of `fh`, up to
    `size` bytes: what fat-orphans and udf-history recover."""
    def read(offset: int, length: int) -> bytes:
        out, position = [], 0
        end = min(offset + length, size)
        for start, run in runs:
            if start is None or position >= end:
                break
            run = min(run, size - position)
            lo, hi = max(offset, position), min(end, position + run)
            if lo < hi:
                fh.seek(start + lo - position)
                out.append(fh.read(hi - lo))
            position += run
        return b"".join(out)

    def chunks(piece: int = 1 << 20):
        left = size
        for start, run in runs:
            if start is None or left <= 0:
                return
            run = min(run, left)
            for at in range(0, run, piece):
                fh.seek(start + at)
                data = fh.read(min(piece, run - at))
                if not data:
                    return
                yield data
            left -= run
    return read, chunks
