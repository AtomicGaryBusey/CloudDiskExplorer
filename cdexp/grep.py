"""A content search of a volume's files in one job (run where cdexp runs: cdexp in a cloud disk's region reads it
there, and only the matches come back): each selected file's bytes, as the file system gives them, searched for text
(as UTF-8 and as UTF-16LE), bytes in hex, or a regular expression (over the bytes, as UTF-8).

A file is read in pieces; a match that crosses from one piece into the next is found, up to SPAN bytes long for a
regular expression (a literal: its own length). Matches are reported in file order, each with its offset in the
file and the bytes around it as text.
"""

from __future__ import annotations

import re

from .freesearch import CONTEXT, MAX_PATTERN, _shown, compile_patterns

SPAN = 4096                 # the longest regular expression match found across a piece boundary
MAX_FILE_HITS = 100
MAX_HITS = 10_000


def compile_search(texts: list[str], hexes: list[str], regexes: list[str], ignore_case: bool):
    """(regex, {group: (pattern, encoding)}, overlap): one regex for every pattern, a named group each."""
    parts, names, overlap = [], {}, 1
    if texts or hexes:
        literal, literal_names, longest = compile_patterns(texts, hexes, ignore_case)
        # compile_patterns names its groups p0, p1, ...: renamed here so regexes can follow
        for name, value in literal_names.items():
            names["l" + name[1:]] = value
        parts.append(re.sub(rb"\(\?P<p(\d+)>", rb"(?P<l\1>", literal.pattern))
        overlap = max(overlap, longest)
    for n, text in enumerate(regexes):
        if not text or len(text) > MAX_PATTERN:
            raise ValueError("a regular expression must be 1 to 4096 characters")
        try:
            body = re.compile(text.encode("utf-8"), re.IGNORECASE if ignore_case else 0).pattern
        except re.error as exc:
            raise ValueError(f"regular expression {text!r}: {exc}") from None
        names[f"r{n}"] = (text, "regex")
        parts.append(b"(?P<r" + str(n).encode() + b">" + body + b")")
        overlap = max(overlap, SPAN)
    if not parts:
        raise ValueError("no pattern: give --text, --hex or --regex")
    flags = re.DOTALL | (re.IGNORECASE if ignore_case and regexes else 0)
    return re.compile(b"|".join(parts), flags), names, overlap


def search(pieces, regex, names: dict, overlap: int, max_hits: int = MAX_FILE_HITS):
    """Each match in a file's pieces (an iterable of bytes), in order: {offset, pattern, encoding, context}. Stops
    after max_hits, the last one carrying "more": True when the file may hold more."""
    tail, base, found = b"", 0, 0        # base: the file offset of tail's first byte
    decided = 0                          # matches starting before this file offset were reported (or are none)
    keep = max(overlap - 1, CONTEXT)
    pieces = iter(pieces)
    piece = next(pieces, None)
    while piece is not None:
        following = next(pieces, None)
        data = tail + piece
        # A match starting in the last overlap - 1 bytes may run into the next piece: it is decided there.
        limit = len(data) if following is None else len(data) - (overlap - 1)
        if base + limit > decided:
            for match in regex.finditer(data, max(0, decided - base)):
                if match.start() >= limit:
                    break
                pattern, encoding = names[match.lastgroup]
                shown = encoding if encoding in ("utf-8", "utf-16le") else "utf-8"
                before = data[max(0, match.start() - CONTEXT):match.start()]
                after = data[match.end():match.end() + CONTEXT]
                found += 1
                yield {"offset": base + match.start(), "pattern": pattern, "encoding": encoding,
                       "context": _shown(before, shown) + "[" + _shown(match.group()[:SPAN], shown) + "]"
                       + _shown(after, shown), "more": found >= max_hits}
                if found >= max_hits:
                    return
            decided = base + limit
        cut = max(0, len(data) - max(keep, overlap - 1 + max(0, len(data) - limit)))
        base += cut
        tail = data[cut:]
        piece = following
