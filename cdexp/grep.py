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


REPEAT_SMALL = 4   # a bounded repeat of at most this many cannot multiply an ambiguity past polynomial cost
RISKY = ("nested repetition (a repeated group that holds a repeat or |) or a back-reference, which can take "
         "without end on some text: write it without them")


def regex_risky(pattern: str) -> bool:
    """Whether a regular expression can backtrack without end (a repeat inside a repeat, an alternation inside one, a
    back-reference): Python's re has no time limit, and a GUI job cannot be cancelled inside one match. The MCP
    server's check (its _regex_risky, with its security reviews' changes), applied here to the GUI API's grep and
    unified-log patterns (the engineering review's D-308). A pattern the parser refuses is risky: fail closed."""
    import re._constants as constants
    import re._parser as parser

    try:
        parsed = parser.parse(pattern)
    except re.error:
        return True

    def walk(items, inside_repeat: bool) -> bool:
        for op, av in items:
            name = str(op)
            if name in ("GROUPREF", "GROUPREF_EXISTS"):
                return True
            if name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
                low, high, body = av
                unbounded = high == constants.MAXREPEAT or high > 1000
                if inside_repeat and (unbounded or low != high):
                    return True
                if walk(body, inside_repeat or unbounded or high > REPEAT_SMALL):
                    return True
            elif name == "BRANCH":
                if inside_repeat:
                    return True
                if any(walk(b, inside_repeat) for b in av[1]):
                    return True
            elif name == "ATOMIC_GROUP":       # its body is the argument itself, not a tuple's last item
                if walk(av, inside_repeat):
                    return True
            elif name in ("SUBPATTERN", "ASSERT", "ASSERT_NOT"):
                if walk(av[-1], inside_repeat):
                    return True
        return False

    try:
        return walk(parsed, False)
    except Exception:          # a parse shape not walked here: risky, never an error out of a check (fail closed)
        return True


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
        # case ignored in this regex's own group only: OR-ed onto the whole pattern, it made the hex and text
        # patterns' groups case-insensitive too, so a hex 41 matched a 61 (the engineering review's D-712)
        scoped = b"(?i:" + body + b")" if ignore_case else body
        parts.append(b"(?P<r" + str(n).encode() + b">" + scoped + b")")
        overlap = max(overlap, SPAN)
    if not parts:
        raise ValueError("no pattern: give --text, --hex or --regex")
    flags = re.DOTALL
    try:
        return re.compile(b"|".join(parts), flags), names, overlap
    except re.error as exc:
        # each compiled alone, but not joined: a back-reference (\1) then names another pattern's group
        raise ValueError(f"the regular expressions cannot be joined into one search: {exc}") from None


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
        deferred = None         # a match whose after-context runs past this piece: decided in the next (D-712)
        if base + limit > decided:
            for match in regex.finditer(data, max(0, decided - base)):
                if match.start() >= limit:
                    break
                # deferred only while what it needs (the match, and CONTEXT after it) fits the overlap and context
                # kept: a longer match (.* across a file) was deferred piece after piece, the tail growing without
                # bound and rescanned each time (our commit security review of fc2d93a0); it is decided here, its
                # after-context cut as before
                if following is not None and match.end() + CONTEXT > len(data) \
                        and len(data) - match.start() <= overlap + CONTEXT:
                    deferred = match.start()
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
            decided = base + (deferred if deferred is not None else limit)
        cut = max(0, len(data) - max(keep, overlap - 1 + max(0, len(data) - limit)))
        # the CONTEXT bytes before the first position not yet decided kept: a match decided in the next piece (one
        # starting in this piece's last bytes, or deferred) had its before-context cut short too (D-712)
        cut = min(cut, max(0, (deferred if deferred is not None else limit) - CONTEXT))
        base += cut
        tail = data[cut:]
        piece = following
