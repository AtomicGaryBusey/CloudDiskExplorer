"""The same text in another form: in capitals of any script, and with its accents composed (é as one character) or decomposed (e, then the accent).

A name or a word is looked for in all of them. File systems differ in which of two names they take for one: what is a name's own place on a volume is for
index.Index.lookup_all.
"""

from __future__ import annotations

import functools
import re
import unicodedata

from . import bounded


def key(text: str) -> str:
    """Equal for two texts that differ in capitals and in the form of their accents only."""
    return text.lower() if text.isascii() else unicodedata.normalize("NFC", unicodedata.normalize("NFD", text).casefold())


@functools.lru_cache(maxsize=64)
def _wildcards(pattern: str):
    return bounded.wildcard(key(pattern)), bounded.wildcard(unicodedata.normalize("NFC", pattern).lower())


def matches(pattern: str, name: str) -> bool:
    """Whether a name matches a * and ? pattern, in any form. A ? is one letter of the name as it is written (the ß of Straße), or of its key (an s of ss)."""
    by_key, as_written = _wildcards(pattern)
    return by_key.fullmatch(key(name)) is not None or as_written.fullmatch(unicodedata.normalize("NFC", name).lower()) is not None


@functools.lru_cache(maxsize=1)
def _tables() -> tuple[dict, dict, dict]:
    """({the key of one letter: the letters that have it}, {a key of more than one: the same}, {a composed letter: others that are the same one to Unicode})."""
    one: dict = {}
    more: dict = {}
    same: dict = {}
    for char in map(chr, (*range(0x41, 0x5B), *range(0x80, 0xD800), *range(0xE000, 0x30000))):
        if char.casefold() == char and not unicodedata.decomposition(char):
            continue
        if (folded := key(char)) != char:
            (one if len(folded) == 1 else more).setdefault(folded, []).append(char)
        if len(composed := unicodedata.normalize("NFC", char)) == 1 and composed != char:
            same.setdefault(composed, []).append(char)
    return one, more, same


def other_than_ascii(pattern: str) -> bool:
    """Whether a name that is not in ASCII alone can match where SQLite's LIKE, which ignores the case of ASCII letters only, finds none: a pattern of
    ASCII too has an s (ſ), a k (the sign of the kelvin), or two letters that one sign stands for (ß, ﬁ)."""
    low = pattern.lower()
    return not low.isascii() or any(part in low for table in _tables()[:2] for part in table if part.isascii() and any(not c.isascii() for c in table[part]))


@functools.lru_cache(maxsize=4096)
def _ways(part: str) -> frozenset:
    """Each way to write a few letters of a key."""
    one, more, _ = _tables()
    found = {part, *one.get(part, ())} if len(part) == 1 else set(more.get(part, ()))
    for n in range(1, len(part)):
        found |= {a + b for a in _ways(part[:n]) for b in _ways(part[n:])}
    return frozenset(found | {unicodedata.normalize("NFD", c) for c in found if len(part) == 1 or len(c) == 1})


def forms(text: str, ignore_case: bool) -> list[list[str]]:
    """The ways that each letter of a text can be written, one list after the other, each with the longest first. Letters that one sign can stand for (ss
    and ß) are in one list; where two such pairs share a letter (sss), the first is taken as the pair."""
    one, more, same = _tables()
    if ignore_case:
        folded, longest, at, parts = key(text), max(map(len, more)), 0, []
        while at < len(folded):
            part = next((folded[at:at + n] for n in range(longest, 1, -1) if folded[at:at + n] in more), folded[at])
            parts.append(_ways(part))
            at += len(part)
    else:
        parts = []
        for piece in re.split(_alone(), text):          # a sign that composing would put another in the place of is one to itself
            for char in unicodedata.normalize("NFC", piece) if piece not in _signs() else piece:
                ways = {char} if char.isascii() else {char, unicodedata.normalize("NFC", char), *same.get(unicodedata.normalize("NFC", char), ())}
                parts.append(ways | {unicodedata.normalize("NFD", c) for c in ways})
    return [sorted(part, key=lambda c: (-len(c), c)) for part in parts]


@functools.lru_cache(maxsize=1)
def _signs() -> frozenset:
    return frozenset(char for others in _tables()[2].values() for char in others)


@functools.lru_cache(maxsize=1)
def _alone() -> re.Pattern:
    return re.compile("([" + "".join(sorted(_signs())) + "])")
