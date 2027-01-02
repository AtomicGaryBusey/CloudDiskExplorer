"""The same text in another form: in capitals of any script, and with its accents composed (é as one character) or decomposed (e, then the accent).

A name or a word is looked for in all of them. File systems differ in which of two names they take for one: what is a name's own place on a volume is for
index.Index.lookup_all.
"""

from __future__ import annotations

import functools
import unicodedata

from . import bounded

ALSO = {"σ": "ς", "ς": "σ", "μ": "µ", "µ": "μ", "ß": "ẞ"}          # other letters of one capital, and a capital that upper() does not give


def key(text: str) -> str:
    """Equal for two texts that differ in capitals and in the form of their accents only."""
    return text.lower() if text.isascii() else unicodedata.normalize("NFC", unicodedata.normalize("NFD", text).casefold())


@functools.lru_cache(maxsize=64)
def _wildcard(pattern: str):
    return bounded.wildcard(key(pattern))


def matches(pattern: str, name: str) -> bool:
    """Whether a name matches a * and ? pattern, in any form."""
    return _wildcard(pattern).fullmatch(key(name)) is not None


def forms(char: str, ignore_case: bool) -> list[str]:
    """The ways that one composed character can be written, the longest first."""
    written = {char}
    if ignore_case:
        written |= {char.lower(), char.upper()} | {ALSO[c] for c in (char, char.lower()) if c in ALSO}
    return sorted({unicodedata.normalize("NFD", c) for c in written} | written, key=lambda c: (-len(c), c))
