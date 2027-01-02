"""The character set of a volume's old names: FAT's 8.3 names and labels, the names in zip, CAB and RAR 4 archives that say none, and those of a disc
with no Joliet and no Rock Ridge names. They are bytes in the code page of the computer that wrote them, and the volume does not say which. Only the
examiner can (`cdexp encoding DISK [-v LABEL] NAME`, kept in encodings.json beside sources.json); with none set, they are read as they always were:
cp437, cp1252 in a CAB, Latin-1 on a disc, Shift JIS in an archive with kana. An index is made again when this changes (index.other_kind)."""

from __future__ import annotations

import codecs
import json

from . import codepages

FILE = "encodings.json"
KINDS = ("fat", "archive", "iso9660")           # the file systems with such names
PREFIX = "cdexp_names_"
# What the GUI and `--list` offer: Python's codec, and whose it is
OFFERED = {"cp437": "DOS, United States", "cp850": "DOS, Western Europe", "cp852": "DOS, Central Europe", "cp855": "DOS, Cyrillic", "cp857": "DOS, Turkish", "cp860": "DOS, Portuguese",
           "cp861": "DOS, Icelandic", "cp862": "DOS, Hebrew", "cp863": "DOS, Canadian French", "cp864": "DOS, Arabic", "cp865": "DOS, Nordic", "cp866": "DOS, Russian",
           "cp737": "DOS, Greek", "cp775": "DOS, Baltic", "cp720": "DOS, Arabic (Windows)", "cp858": "DOS, Western Europe with the euro sign",
           "cp932": "Shift JIS, Japanese", "gb18030": "GBK and GB 18030, Simplified Chinese", "cp950": "Big5, Traditional Chinese", "big5hkscs": "Big5, Hong Kong", "cp949": "Korean",
           "cp874": "Thai", "cp1250": "Windows, Central Europe", "cp1251": "Windows, Cyrillic", "cp1252": "Windows, Western Europe", "cp1253": "Windows, Greek", "cp1254": "Windows, Turkish",
           "cp1255": "Windows, Hebrew", "cp1256": "Windows, Arabic", "cp1257": "Windows, Baltic", "cp1258": "Windows, Vietnamese", "koi8-r": "KOI8-R, Russian", "koi8-u": "KOI8-U, Ukrainian",
           "euc_jp": "EUC, Japanese", "mac-roman": "Mac, Western Europe", "mac-cyrillic": "Mac, Cyrillic", "utf-8": "UTF-8"}


class EncodingError(ValueError):
    pass


def parse(name: str) -> str:
    """Python's codec for the name of a character set that names can be in; EncodingError where there is none."""
    found = codepages.codec(name)
    ascii_ = bytes(c for c in range(0x20, 0x7F) if c != 0x25)        # (cp864 has an Arabic % there)
    if found is not None:
        try:
            plain = ascii_.decode(found) == ascii_.decode("ascii") and "é".encode("utf-8").decode(found, "replace") != ""
        except (ValueError, LookupError):
            plain = False
        if plain and not found.startswith(("utf_7", "utf-7", "iso2022", "hz")):
            return found
    raise EncodingError(f"no character set for names: {name[:80]!r} (`cdexp encoding --list` shows those that are usual)")


def chosen(config, disk: str) -> dict:
    """{volume label or "*": codec} the examiner set for a disk. What the file has that is no character set is left out."""
    from . import private

    try:
        found = json.loads(private.read_text(config / FILE))
    except (OSError, ValueError):
        return {}
    mine = found.get(private.setting_key(disk)) if isinstance(found, dict) else None
    out = {}
    for label, name in (mine.items() if isinstance(mine, dict) else ()):
        try:
            out[label] = parse(name) if isinstance(name, str) else None
        except EncodingError:
            continue
    return {label: name for label, name in out.items() if name}


def choose(config, disk: str, label: str | None, name: str | None) -> None:
    """Set (or with None, clear) the character set of a disk's names (label None: of all its volumes)."""
    from . import private

    codec = parse(name) if name is not None else None
    with private.changing(config / FILE) as found:
        key = private.setting_key(disk)
        mine = found.setdefault(key, {})
        if codec is None:
            mine.pop(label or "*", None)
        else:
            mine[label or "*"] = codec
        if not mine:
            found.pop(key, None)


def of(disk, label: str, fs_type: str | None) -> str | None:
    """The codec set for a volume of an open disk (`cdexp_encodings`, which who opened it put there): its own, that of the volume it is a shadow
    copy of, or the disk's."""
    if fs_type not in KINDS:
        return None
    return _set(disk, label)


def _set(disk, label: str) -> str | None:
    set_ = getattr(disk, "cdexp_encodings", None) or {}
    return set_.get(label) or set_.get(label.partition("@")[0]) or set_.get("*")


def of_raw(disk, label: str | None) -> str:
    """The codec for FAT names in raw bytes of a volume, or of the disk (None). What the volume holds now does not matter: it can have been FAT."""
    codec = _set(disk, label or "*")
    return tolerant(codec) if codec else "cp437"


def tolerant(codec: str) -> str:
    """The name of a codec that reads as `codec` does and never fails: a byte that is no letter in it is shown as \\xNN. dissect.fat takes a codec's
    name alone, and one such byte would cost the whole folder."""
    return PREFIX + codec.replace("-", "_")


def _find(name: str):
    if not name.startswith(PREFIX):
        return None
    real = codecs.lookup(name.removeprefix(PREFIX))

    def decode(data, errors="strict"):
        return bytes(data).decode(real.name, "backslashreplace"), len(data)
    return codecs.CodecInfo(real.encode, decode, name=name)


codecs.register(_find)


def apply(disk, volume) -> None:
    """Have the names of a volume that was just opened read in the character set that the examiner set."""
    codec = of(disk, volume.label, volume.fs_type)
    volume.name_encoding = codec
    if codec is None or volume.fs is None:
        return
    if volume.fs_type == "fat":
        volume.fs.encoding = tolerant(codec)
        raw = getattr(getattr(volume.fs, "bpb_ext", None), "BS_VolLab", None)
        if raw is not None:
            volume.fs.volume_label = bytes(raw).strip(b" ").decode(volume.fs.encoding)
    else:
        volume.fs.read_names_as(codec)
