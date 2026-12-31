"""File names that are not valid Unicode, kept visible and storable.

UTF-16 file systems (NTFS, exFAT, FAT long names) accept any 16-bit units, including half of a surrogate
pair on its own, which is not a Unicode character: SQLite, JSON consumers and most terminals reject it. Such
a unit is shown as the text `\\uD83D` (backslash, `u`, four hex digits). NTFS, exFAT and FAT forbid `\\` in
names, so the escaped form cannot be mistaken for another real name. Valid pairs (emoji and other characters
past U+FFFF) are joined into one character as usual. Byte-named file systems (ext, XFS) have their own
escape for bytes that are not UTF-8 (`\\xNN`, in index.py).
"""

from __future__ import annotations

import os
import re
import stat

_LONE = re.compile("[\ud800-\udfff]")


# Characters that Unicode counts as printable and that show as nothing or as a blank: the grapheme joiner, the Hangul fillers, two
# Khmer vowels, Mongolian and other variation selectors, the empty Braille pattern, the Khitan filler, a musical null note head.
# The GUI has the same ranges (frontend/src/format.ts), and so has the MCP server.
BLANK = ((0x34F, 0x34F), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180D), (0x180F, 0x180F), (0x2800, 0x2800), (0x3164, 0x3164),
         (0xFE00, 0xFE0F), (0xFFA0, 0xFFA0), (0x16FE4, 0x16FE4), (0x1D159, 0x1D159), (0xE0100, 0xE01EF))
# What a zero-width joiner may join, but for VS16 (U+FE0F), and what else the text and emoji styles (U+FE0E, U+FE0F) are for
EMOJI = ((0x2300, 0x23FF), (0x2600, 0x27BF), (0x2B00, 0x2BFF), (0x1F000, 0x1FAFF))
STYLED = EMOJI + ((0xA9, 0xA9), (0xAE, 0xAE), (0x203C, 0x203C), (0x2049, 0x2049), (0x2122, 0x2122), (0x2139, 0x2139), (0x2194, 0x21AA),
                  (0x25AA, 0x25FE), (0x2934, 0x2935), (0x3030, 0x3030), (0x303D, 0x303D), (0x3297, 0x3297), (0x3299, 0x3299))


def within(c: str, ranges) -> bool:
    return any(lo <= ord(c) <= hi for lo, hi in ranges)


def shows_nothing(text: str, i: int) -> bool:
    """Whether the character at `i` is printable by Unicode's word and shows as nothing or as a blank there, so that two names could
    look the same. The style of an emoji (directly after it, or in a keycap such as 1, U+FE0F, U+20E3) is part of it."""
    c = text[i]
    if c.isascii() or not within(c, BLANK):
        return False
    if c not in "\ufe0e\ufe0f" or not i:
        return True
    return not (within(text[i - 1], STYLED) or c == "\ufe0f" and text[i - 1] in "0123456789#*" and text[i + 1:i + 2] == "\u20e3")


def mode_text(mode: int) -> str:
    """ls -l's ten characters for an st_mode (file type, then rwx with setuid, setgid and sticky). A mode has 16 bits;
    several file systems and formats keep it in 32 or 64, and stat.filemode raises where one is set past the 16."""
    return stat.filemode(mode & 0xFFFF)


def decode_utf16(raw: bytes) -> str:
    """UTF-16LE to text: surrogate pairs joined, lone surrogates escaped as \\uXXXX."""
    return escape_lone_surrogates(raw.decode("utf-16-le", "surrogatepass"))


def escape_lone_surrogates(name: str) -> str:
    return _LONE.sub(lambda m: f"\\u{ord(m.group()):04X}", name) if _LONE.search(name) else name


_ESCAPED = re.compile(r"\\u([Dd][89A-Fa-f][0-9A-Fa-f]{2})")    # either case: as stored, or as typed


def unescape_lone_surrogates(name: str) -> str:
    """The raw name again (for opening by name, e.g. an NTFS stream): undoes escape_lone_surrogates."""
    return _ESCAPED.sub(lambda m: chr(int(m.group(1), 16)), name) if "\\u" in name else name


_SEPARATOR = re.compile("[/\x00]")


def escape_component(name: str) -> str:
    """One name as stored in a path: `/` and NUL shown as \\x2f and \\x00.

    No file system allows `/` inside a name, but a crafted (or HFS+, where `:` is stored as `/`) directory
    entry can hold one. Joined as is, "Windows/System32/evil.dll" in the root would look like a file inside
    the real /Windows/System32. Escaped, it stays one name in its own directory; typing the escape text
    finds it, and the `\\` makes exports name it apart."""
    return _SEPARATOR.sub(lambda m: f"\\x{ord(m.group()):02x}", name) if _SEPARATOR.search(name) else name


def entry_name(name: str) -> tuple[str, str | None]:
    """A directory entry's name as its path shows it, and what is odd about it (None for an ordinary name).

    "." and ".." name the folder itself and its parent. An entry of that name for anything else is one no system
    writes, which hides a file from every tool that passes such names by: it is listed, with its dots shown as \\x2E
    (as the ZFS and archive readers do), so its path does not climb and an export cannot leave its folder. An empty
    name is shown as \\(empty)."""
    if name in (".", ".."):
        return name.replace(".", "\\x2E"), f"its name is {name!r}, which only a folder itself or its parent has"
    if not name:
        return "\\(empty)", "it has no name"
    return escape_component(name), None


_wchar_patched = False


def patch_wchar() -> None:
    """dissect.cstruct decodes UTF-16 (WCHAR) strictly, so one NTFS name holding a lone surrogate made the
    whole MFT record unreadable: its $FILE_NAME, and with it every attribute, so the file's data too. Decode
    with surrogatepass instead; names are escaped where they are stored or shown (escape_lone_surrogates)."""
    global _wchar_patched
    if _wchar_patched:
        return
    from dissect.cstruct.types.base import EOF
    from dissect.cstruct.types.wchar import Wchar

    def _read_array(cls, stream, count, context=None):
        if count == 0:
            return type.__call__(cls, "")
        if count != EOF:
            count *= 2
        data = stream.read(-1 if count == EOF else count)
        if count != EOF and len(data) != count:
            raise EOFError(f"Read {len(data)} bytes, but expected {count}")
        return type.__call__(cls, data.decode(cls.__encoding_map__[cls.cs.endian], "surrogatepass"))

    def _read_0(cls, stream, context=None):
        buf = []
        while True:
            point = stream.read(2)
            if len(point) != 2:
                raise EOFError(f"Read {len(point)} bytes, but expected 2")
            if point == b"\x00\x00":
                break
            buf.append(point)
        return type.__call__(cls, b"".join(buf).decode(cls.__encoding_map__[cls.cs.endian], "surrogatepass"))

    Wchar._read_array = classmethod(_read_array)
    Wchar._read_0 = classmethod(_read_0)
    _wchar_patched = True


def file_name(source: str) -> str:
    """The last part of what a source is called, for a message: a local path is split as this computer splits paths (a Windows
    one at "\\" too); a URL, without its query, and a file inside another source at "/" only, as a name in evidence can hold "\\"."""
    if source.startswith("inner:"):         # inner:SOURCE#PATH; SOURCE can be a URL with a signature in its query
        outer, _, path = source.partition("#")
        return path.rsplit("/", 1)[-1] if "/" in path else outer.split("?", 1)[0].rsplit("/", 1)[-1]
    if "://" in source:
        return source.split("?", 1)[0].rsplit("/", 1)[-1]
    return os.path.basename(source)
