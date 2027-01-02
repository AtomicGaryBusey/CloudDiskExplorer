"""The character sets in which `grep` and `free-search` look for a text, beside UTF-8 and UTF-16LE: those that the examiner names, else the code pages of
the disk's own Windows and the one of its Linux' locale. Old programs wrote in them, and a search for a Russian or Japanese word passed their files over.
"""

from __future__ import annotations

import unicodedata

from . import codepages, textform

MAX = 16
STATEFUL = ("iso2022", "hz", "utf_7", "utf-7")          # the same word is not always the same bytes in them
ALWAYS = ("utf-8", "utf-16-le")


def named(names: list[str]) -> list[str]:
    """Python's codecs for the names given; ValueError for one that cannot be searched in."""
    found = []
    for name in names:
        codec = codepages.codec(name)
        if codec is None:
            raise ValueError(f"{name!r} is no character set that is known here")
        if codec.startswith(STATEFUL):
            raise ValueError(f"{name}: a word has no bytes of its own in this character set, so it cannot be searched for")
        if codec not in found and codec not in ALWAYS:
            found.append(codec)
    if len(found) > MAX:
        raise ValueError(f"at most {MAX} character sets")
    return found


def of_system(session) -> tuple[list[str], str]:
    """(the codecs that the disk's systems used, where that is from)."""
    from .cli import _printable

    found, sources = [], []
    pages = session.code_pages() if hasattr(session, "code_pages") else None
    if pages:
        found += [codepages.number(pages.get(kind)) for kind in ("ansi", "oem")]
        sources.append(f"the code pages in {_printable(pages['source'])}")
    locale = session.locale() if hasattr(session, "locale") else None
    if locale:
        found.append(locale[0])
        sources.append(f"the character set in {_printable(locale[1])}")
    return [codec for codec in dict.fromkeys(found) if codec and codec not in ALWAYS and not codec.startswith(STATEFUL)], " and ".join(sources)


def written(forms: list[str], codec: str) -> list[bytes]:
    """The bytes of each form of a letter (one list of textform.forms) that the character set has."""
    forms = list(forms)
    for form in [form for form in forms if len(form) > 2 and all(map(unicodedata.combining, form[1:]))]:          # Vietnamese in cp1258: a letter with its first accent, then the other
        for n in range(1, len(form)):
            forms.append(unicodedata.normalize("NFC", form[0] + form[n]) + form[1:n] + form[n + 1:])
    found = []
    for form in forms:
        try:
            raw = form.encode(codec)
            if raw.decode(codec) == form and raw not in found:
                found.append(raw)
        except ValueError:
            pass
    return found


def plan(session, texts: list[str], given: list[str]) -> tuple[list[str], list[str]]:
    """(the codecs to search in, notes). A text of ASCII alone is the same bytes in nearly all of them as in UTF-8."""
    other = [text for text in texts if not text.isascii()]
    if given:
        codecs = named(given)
        return codecs, [f"text was searched for as {', '.join(codecs)} too, as asked"] if codecs and texts else []
    if not other:
        return [], []
    codecs, source = of_system(session)
    if not codecs:
        return [], ["old programs can have written the letters outside ASCII in another character set, and none is known of a system here: "
                    "name those to search in (--encoding)"]
    return codecs, [f"text with letters outside ASCII was searched for as {', '.join(codecs)} too: {source}"]


def not_written(texts: list[str], codecs: list[str], names: dict) -> list[str]:
    """Notes on the texts that have a letter which a character set has not."""
    from .cli import _printable

    have = set(names.values())
    return [f"{_printable(text[:80])!r} was not searched for as {', '.join(lacking)}, which {'has' if len(lacking) == 1 else 'have'} not all its letters"
            for text in texts if (lacking := [codec for codec in codecs if (text, codec) not in have])]
