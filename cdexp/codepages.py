"""Names of character sets, as mail, web pages and documents write them, and the decoding of their text.

A name means here what the programs that wrote it mean: mail that says `gb2312` or `iso-8859-1` holds letters that are only in gb18030 and
Windows-1252, and a strict reading loses them. Each such codec is a larger set that reads all of the smaller one the same way.
"""

from __future__ import annotations

import binascii
import codecs
import re

LABELS = {
    "cp1252": "iso-8859-1 iso8859-1 iso_8859-1 latin1 latin-1 l1 us-ascii ascii ansi_x3.4-1968 iso-ir-100 cp819 x-cp1252 x-ansi", "cp1254": "iso-8859-9 iso8859-9 iso_8859-9 latin5 latin-5 x-cp1254",
    "cp874": "iso-8859-11 iso8859-11 tis-620 tis620 windows-874 dos-874 x-cp874", "gb18030": "gb2312 gb_2312 gb_2312-80 csgb2312 gbk x-gbk cp936 windows-936 ms936 euc-cn x-euc-cn chinese iso-ir-58",
    "big5hkscs": "big5 big-5 cn-big5 csbig5 x-x-big5 big5-hkscs", "cp950": "windows-950 x-windows-950 ms950",
    "cp932": "shift_jis shift-jis sjis x-sjis ms_kanji csshiftjis windows-31j cswindows31j ms932 windows-932 x-ms-cp932", "euc_jp": "x-euc-jp x-euc cseucpkdfmtjapanese",
    "iso2022_jp_ext": "iso-2022-jp iso-2022-jp-ms csiso2022jp cp50220 cp50221 cp50222", "cp949": "euc-kr euckr x-euc-kr cseuckr ks_c_5601-1987 ks_c_5601-1989 ks_c_5601 ksc5601 ksc_5601 korean iso-ir-149 windows-949 ms949 uhc",
    "iso8859_8": "iso-8859-8-i iso-8859-8-e logical visual csiso88598i", "iso8859_6": "iso-8859-6-i iso-8859-6-e", "koi8_r": "koi koi8 x-koi8-r cskoi8r", "koi8_u": "koi8-ru x-koi8-u",
    "utf-8": "unicode-1-1-utf-8 x-unicode20utf8 cp65001 x-utf-8", "utf-7": "unicode-1-1-utf-7 x-unicode-2-0-utf-7 csunicode11utf7 cp65000", "utf-16": "unicode csunicode iso-10646-ucs-2 ucs-2",
    "mac_roman": "macintosh x-mac-roman mac csmacintosh", "mac_cyrillic": "x-mac-cyrillic x-mac-ukrainian", "mac_greek": "x-mac-greek", "mac_turkish": "x-mac-turkish", "mac_latin2": "x-mac-ce x-mac-centraleurroman"}
CODECS = {label: codec for codec, labels in LABELS.items() for label in labels.split()}
ASCII = {"us-ascii", "ascii", "ansi_x3.4-1968"}         # said of much that is not
NO_TEXT = {"idna", "punycode", "unicode_escape", "raw_unicode_escape", "undefined", "mbcs", "oem", "palmos", "charmap"}          # codecs of Python that are no character set
HALF = re.compile("[\ud800-\udfff]")
WORD = re.compile(r"=\?([^?\s]{1,64})\?([BbQq])\?([^?\r\n]*)\?=")


def codec(label: str | None) -> str | None:
    """Python's codec for the name of a character set; None where it is none that is known."""
    label = (label or "").strip().strip("\"'").lower()
    if found := CODECS.get(label):
        return found
    if not label or len(label) > 64:
        return None
    for name in (label, re.sub(r"^x-|^windows-|^cp-|^ibm-?(?=[0-9])", lambda m: "" if m[0] == "x-" else "cp", label)):
        try:
            found = codecs.lookup(name)
        except (LookupError, ValueError):
            continue
        name = found.name.replace("-", "_")
        if name in NO_TEXT or not getattr(found, "_is_text_encoding", True):
            return None
        return CODECS.get(found.name.replace("_", "-"), found.name)
    return None


def _kept(error):
    if not isinstance(error, UnicodeDecodeError):
        raise error
    return "".join(map(chr, error.object[error.start:error.end])), error.end


codecs.register_error("cdexp-kept", _kept)


def text(data: bytes, name: str) -> str:
    """The text of `data` in a codec that codec() gave. Of a Windows code page of single bytes, those that it has no letter for are kept, as the control
    characters of Latin-1 that they are on the web; of others a byte that is wrong is U+FFFD. So is half of a surrogate pair, which UTF-7 can give: no
    file can be written with it."""
    return HALF.sub("\ufffd", data.decode(name, "cdexp-kept" if re.fullmatch(r"cp(?:125[0-8]|874)", name) else "replace"))


def guessed(data: bytes) -> tuple[str, bool]:
    """(the text of bytes that name no character set, whether it is a guess). Text that is UTF-8 throughout is no guess: text in another character set
    is that by chance only where it is very short. Nor is text that is UTF-8 but for some damaged bytes. All other is read as Windows-1252, which is one."""
    try:
        return data.decode("utf-8"), False
    except ValueError:
        pass
    rest = data.translate(None, bytes(range(128)))
    right = sum(c > "\x7f" for c in rest.decode("utf-8", "ignore"))
    if right > rest.decode("utf-8", "replace").count("\ufffd"):
        return data.decode("utf-8", "replace"), False
    return text(data, "cp1252"), True


META = re.compile(rb"""<meta\s[^>]{0,500}?charset\s{0,9}=\s{0,9}["']?\s{0,9}([A-Za-z0-9_.:-]{1,64})""", re.IGNORECASE)


def body(data: bytes, label: str | None = None, html: bool = False) -> tuple[str, str | None]:
    """(the text of a body, what to say of it: None where its character set is known). `label`: what its headers name; a page that they name none
    for can name its own."""
    label = (label or "").strip()
    name = codec(label)
    if html and (name is None or label.lower() in ASCII) and (found := META.search(data, 0, 4096)):
        own = codec(found[1].decode("ascii"))
        if own is not None and not own.startswith("utf-16"):           # what was read as ASCII to there is not in UTF-16
            label, name = found[1].decode("ascii"), own
    if name not in (None, "utf-8") and label.lower() not in ASCII:
        return text(data, name), None
    given, guess = guessed(data)
    if not guess:
        return given, None
    return given, ("it names no character set" if not label else f"it names the character set {label[:64]!r}, "
                   + ("which is not known" if name is None else "which its bytes are not in")) + ": its text was read as Windows-1252, which is a guess"


def _bytes_of(how: str, coded: str) -> bytes | None:
    if not coded.isascii():
        return None
    if how in "qQ":
        return re.sub(rb"=([0-9A-Fa-f]{2})", lambda m: bytes([int(m[1], 16)]), coded.replace("_", " ").encode())
    coded = coded.replace(" ", "").rstrip("=")
    if not re.fullmatch(r"[A-Za-z0-9+/]*", coded) or len(coded) % 4 == 1:
        return None
    return binascii.a2b_base64(coded + "=" * (-len(coded) % 4))


def words(value: str) -> str:
    """A header's text with its encoded words (RFC 2047) decoded. Words side by side in one character set are decoded as one: many programs cut a
    letter in two between them. A word of an unknown character set, or one that is damaged, stays as it is written. The caller limits the length."""
    out, at, held = [], 0, None         # held: (codec, bytes) of the words just before, which a next one can go on

    def done():
        if held:
            out.append(text(held[1], held[0]))

    for found in WORD.finditer(value):
        name, data = codec(found[1].partition("*")[0]), _bytes_of(found[2], found[3])
        between = value[at:found.start()]
        if name is None or data is None:
            continue
        if held and not between.strip():
            if held[0] == name:
                held = (name, held[1] + data)
            else:
                done()
                held = (name, data)
        else:
            done()
            out.append(between)
            held = (name, data)
        at = found.end()
    done()
    return "".join(out) + value[at:]


def unescaped(value: str, charset: str | None = None) -> str:
    """A header's text whose bytes outside ASCII Python kept as halves of surrogate pairs: UTF-8 (RFC 6532) where they are that, else the character set that
    the message names for its text, else Windows-1252."""
    if value.isascii():
        return value
    try:
        data = value.encode("ascii", "surrogateescape")
    except ValueError:              # it is text already
        return value
    try:
        return data.decode("utf-8")
    except ValueError:
        named = codec(charset)
        return text(data, named) if named and not named.startswith(("utf", "iso2022", "hz")) else guessed(data)[0]
