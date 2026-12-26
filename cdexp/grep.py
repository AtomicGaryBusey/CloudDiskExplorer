"""A content search of a volume's files in one job (run where cdexp runs: cdexp in a cloud disk's region reads it
there, and only the matches come back): each selected file's bytes, as the file system gives them, searched for text
(as UTF-8 and as UTF-16LE), bytes in hex, or a regular expression (over the bytes, as UTF-8).

A file is read in pieces; a match that crosses from one piece into the next is found, up to SPAN bytes long for a
regular expression (a literal: its own length). Matches are reported in file order, each with its offset in the
file and the bytes around it as text.
"""

from __future__ import annotations

import bisect
import functools
import re

from .freesearch import CONTEXT, MAX_PATTERN, _shown, compile_patterns

SPAN = 4096                 # the longest regular expression match found across a piece boundary
MAX_FILE_HITS = 100
MAX_HITS = 10_000


REPEAT_SMALL = 4   # a bounded repeat of at most this many cannot multiply an ambiguity past polynomial cost
RISKY = ("nested repetition (a repeated group that holds a repeat or |) or a back-reference, which can take "
         "without end on some text: write it without them")


def regex_risky(pattern: str | bytes) -> bool:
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


SLOW = ("repeats that can take the same characters, one after another ({why}), which can take without end on some text: join "
        "them into one, or put between them a character that the first cannot take ([^,]*, for .*,)")
RUNS_MAX = 1        # open repeats in a row that one repeated character can feed
SMALL_MAX = 4       # short ones (a?, a{1,3}) so
SMALLS_MAX = 8      # short ones that share a character, with others of theirs between ([ab]{0,4}ab, over and over)
TURNS_MAX = 12      # parts that can vary inside short repeats, each as often as those repeat it: (?:(?:b?ab){0,4}){0,4} has 36
OPEN_MAX = 3        # open repeats that share a character, with others of theirs between (.*foo.*bar)
PATHS_MAX = 400
WORK_MAX = 100_000  # what the check itself may take: an exact repeat's body is walked twice, so nested ones double it
CLASSES = {"DIGIT": r"\d", "SPACE": r"\s", "WORD": r"\w"}


def regex_slow(pattern: str, any_case: bool, as_bytes: bool = False, work: list | None = None) -> str:
    """Why a pattern that regex_risky passes can still be slow, or "" (any_case: it is matched so; as_bytes: over bytes, as
    `grep` does, where a character of two bytes is two and \\w is ASCII's). The pattern is walked once, with the repeats met on
    the way to each place: (whether in a row, the characters all of them take, open ones, short ones). `work`: what is left
    of the work the check may take, in a list, shared by the patterns of one request."""
    import re._parser as parser

    work = [WORK_MAX] if work is None else work
    given = pattern.encode("utf-8") if as_bytes else pattern
    try:
        parsed = parser.parse(given)
    except re.error:
        return "not read"
    fold = any_case or re.search(r"\(\?[a-zA-Z]*i", pattern) is not None
    # Latin-1 as it is, and for the rest of Unicode enough to answer whether two parts share a character. Of either case: every
    # letter that has one. Else what a range shares with a class, or with what is in none, begins at an end of a range
    # that the pattern names, beside one, or where the next run of a kind begins.
    named = set() if as_bytes else _named(parsed)
    if named:
        if fold:
            named |= _cased(odd=max(named) < 256)
        named |= {n + d for n in named for d in (-1, 1)}
        named |= {edges[at] for n in named for edges in _kind_edges() if (at := bisect.bisect_right(edges, n)) < len(edges)}
    every = frozenset(chr(n) for n in {*range(256), *named} if 0 <= n < 0x110000)
    unit = -(-len(every) // 256)
    # What a pattern takes may be put too large here, never too small. So in what a negation leaves out a letter stands for its
    # other case only where that is sure, and an (?a) somewhere leaves both readings of \\w open.
    sure = any_case and re.search(r"\(\?[a-zA-Z]*-[a-zA-Z]*i", pattern) is None
    narrow = as_bytes or re.search(r"\(\?[a-zA-Z]*a", pattern) is not None
    kept: dict = {}                 # what each part of the parsed pattern takes: a part walked again is not worked out again

    def spend(amount: int) -> None:
        work[0] -= amount
        if work[0] < 0:
            raise _Slow("too many to follow")

    def both(chars: Iterable, least: bool) -> frozenset:
        """Those characters, in either case where the pattern is matched so; least: only what is sure to be among them."""
        if not (sure if least else fold):
            return every & frozenset(chars)
        found = set()
        for c in chars:
            if not c.isascii() and (as_bytes or narrow and least):
                found.add(c)
            elif least:
                found |= {v for v in _same_letter(c) if v == c or v.isascii() or not narrow}
            else:
                found |= _cases().get(c, {c})
        return every & frozenset(found)

    def category(name: str, least: bool) -> frozenset:
        """A class, as the engine itself has it."""
        found = CLASSES[name.removeprefix("NOT_")]
        if name.startswith("NOT_"):
            return every - category(name.removeprefix("NOT_"), not least)
        if (name, least) not in kept:
            test = re.compile(found, re.ASCII if as_bytes or narrow and least else 0)
            kept[name, least] = frozenset(c for c in every if test.fullmatch(c))
        return kept[name, least]

    def one(op: str, av: object, least: bool = False) -> frozenset:
        if op == "LITERAL":
            return both(chr(av), least)
        spend(unit)
        if op == "NOT_LITERAL":
            return every - both(chr(av), True)
        if op == "RANGE":
            return both((c for c in every if av[0] <= ord(c) <= av[1]), least)
        if op == "CATEGORY":
            return category(str(av).removeprefix("CATEGORY_"), least)
        if op == "IN":
            if id(av) not in kept:
                negated = str(av[0][0]) == "NEGATE"
                inside = frozenset().union(*(one(str(o), v, negated) for o, v in av if str(o) != "NEGATE"))
                kept[id(av)] = every - inside if negated else inside
            return kept[id(av)]
        return every  # ANY, and whatever else takes a character

    def taken(items: object) -> frozenset:
        """Every character that items can take."""
        if id(items) in kept:
            return kept[id(items)]
        found: frozenset = frozenset()
        for op, av in items:
            name = str(op)
            spend(unit)
            if name == "BRANCH":
                found = found.union(*(taken(b) for b in av[1]))
            elif name == "SUBPATTERN":
                found |= taken(av[-1])
            elif name == "ATOMIC_GROUP":
                found |= taken(av)
            elif name in REPEATS:
                found |= taken(av[2])
            elif name not in NO_WIDTH:
                found |= one(name, av)
        kept[id(items)] = found
        return found

    def lead(items: object) -> tuple[list[frozenset], bool]:
        """What items take at each place from their start on, up to the first part whose length is not fixed, and whether
        that is all of them."""
        places: list[frozenset] = []
        for op, av in items:
            name = str(op)
            spend(unit)
            if name in ("SUBPATTERN", "ATOMIC_GROUP"):
                inside, whole = lead(av[-1] if name == "SUBPATTERN" else av)
                places += inside
                if not whole:
                    return places, False
            elif name in REPEATS or name == "BRANCH":
                return places, False
            elif name not in NO_WIDTH:
                places.append(one(name, av))
        return places, True

    def shared(branches: list) -> frozenset:
        """All that an alternation takes, where two of its branches can take the same text, or one the start of what another
        does: more ways than one through it. Two are told apart at a place where they take no character in common
        (server|signature)."""
        if sum(b.getwidth()[1] == 0 for b in branches) > 1:  # (ab|ab): the parser puts what they begin with before them
            raise _Slow("two alternatives that are the same")
        leads = [lead(b)[0] for b in branches]
        for n, a in enumerate(leads):
            for b in leads[:n]:
                spend(unit)
                if all(x & y for x, y in zip(a, b)):
                    return frozenset().union(*map(taken, branches))
        return frozenset()

    def varies(items: object) -> bool:
        """Whether the same text can be taken by items in more ways than one."""
        for op, av in items:
            name = str(op)
            spend(1)
            if name in REPEATS and (av[0] != av[1] or varies(av[2])) or name == "BRANCH" and (
                    shared(av[1]) or any(map(varies, av[1]))) or \
                    name in ("SUBPATTERN", "ASSERT", "ASSERT_NOT") and varies(av[-1]) or name == "ATOMIC_GROUP" and varies(av):
                return True
        return False

    def turns(items: object, times: int) -> int:
        """How many turns of repeats have a part that can vary: what is taken by one can be taken by the next."""
        found = 0
        for op, av in items:
            name = str(op)
            spend(1)
            if name in REPEATS:
                varied = times if times > 1 and av[0] != av[1] else 0
                found += varied + turns(av[2], times * max(1, min(av[1], TURNS_MAX + 1)))
            elif name == "BRANCH":
                found += (times if times > 1 and shared(av[1]) else 0) + sum(turns(b, times) for b in av[1])
            elif name in ("SUBPATTERN", "ASSERT", "ASSERT_NOT"):
                found += turns(av[-1], times)
            elif name == "ATOMIC_GROUP":
                found += turns(av, times)
        return found

    def repeat(paths: set, low: int, chars: frozenset, small: bool) -> set:
        new = {(True, chars, int(not small), int(small)), (False, chars, int(not small), int(small))}
        for row, run, opened, short in paths:
            if run & chars:
                new.add((row, run & chars, opened + (not small), short + small))
                if not row:
                    new.add((row, run, opened, short))  # past it, as past a character of its own
        for row, _, opened, short in new:
            if row and opened > RUNS_MAX or not row and opened > OPEN_MAX:
                raise _Slow("open ones")
            if short > (SMALL_MAX if row else SMALLS_MAX):
                raise _Slow("many short ones")
        return new | paths if low == 0 else new

    def walk(items: object, paths: set) -> set:
        for op, av in items:
            name = str(op)
            spend(1 + len(paths) * unit)
            if name in ("ASSERT", "ASSERT_NOT"):
                walk(av[-1], paths)         # what it takes is given back, but the repeats before it try it at each place
            elif name == "SUBPATTERN":
                paths = walk(av[-1], paths)
            elif name == "ATOMIC_GROUP":
                paths = walk(av, paths)
            elif name == "BRANCH":
                ends = set().union(*(walk(b, paths) for b in av[1]))
                chars = shared(av[1])
                # (an open repeat before it goes on through its branches, in ends, and not past them)
                paths = ends | repeat({p for p in paths if not p[2]}, 1, chars, True) if chars else ends
            elif name in REPEATS:
                low, high, body = av
                # each turn can take nothing, and one in another multiplies them; or it takes nothing and is there or not
                if low > 1 and body.getwidth()[0] == 0 or low != high and body.getwidth()[1] == 0:
                    raise _Slow("turns that can take nothing")
                if high <= REPEAT_SMALL and varies(body):
                    # a few times over, a body that has repeats of its own: each time is followed
                    ends, here = set(paths) if low == 0 else set(), paths
                    for n in range(1, high + 1):
                        here = walk(body, here)
                        ends |= here if n >= low else set()
                    paths = ends
                elif low != high:
                    paths = repeat(paths, low, taken(body), high <= REPEAT_SMALL)
                    walk(body, set())
                else:  # so many times exactly: twice shows what stands beside itself
                    for _ in range(min(low, 2 if high > REPEAT_SMALL else high)):
                        paths = walk(body, paths)
            elif name not in NO_WIDTH:  # a character that must be there: one no repeat before takes parts them
                chars = one(name, av)
                paths = {(row, run & chars if row else run, opened, short) for row, run, opened, short in paths
                         if run & chars and (not row or len(chars) > 2 or run <= chars)}
            if len(paths) > PATHS_MAX:
                raise _Slow("too many to follow")
        return paths

    try:
        if turns(parsed, 1) > TURNS_MAX:
            raise _Slow("many turns that can vary")
        walk(parsed, set())
    except _Slow as why:
        return str(why)
    except RecursionError:
        raise
    except Exception:  # a shape this walk does not know is refused, never let through (fail closed)
        return "not read"
    return ""


REPEATS = ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT")
NO_WIDTH = ("AT", "ASSERT", "ASSERT_NOT")


class _Slow(Exception):
    """A pattern that _regex_slow refuses, and why."""


@functools.cache
def _kind_edges() -> list[list[int]]:
    """Where the runs of each kind of character begin and end: digits, other letters, white space and the rest. Each class of
    the engine's, and what is in none of them, is one of these or some together."""
    text = "".join(map(chr, range(0x110000)))
    return [[place for run in re.finditer(f"{kind}+", text) for place in run.span()]
            for kind in (r"\d", r"[^\W\d]", r"\s", r"[^\w\s]")]


@functools.cache
def _cases() -> dict[str, set[str]]:
    """Each character that has another case, with all that are a case of it by any number of steps: more than the engine
    takes for one letter here and there, never less."""
    from re._casefix import _EXTRA_CASES

    found: dict[str, set[str]] = {}
    for one_of, others in _EXTRA_CASES.items():         # the engine's own list of letters with more than one
        together = set().union(*(found.get(chr(n), {chr(n)}) for n in (one_of, *others)))
        for v in together:
            found[v] = together
    for c in map(chr, range(0x110000)):
        if c.lower() != c or c.upper() != c:
            together = found.get(c, set()) | {c}
            for form in (c.lower(), c.upper()):
                if len(form) == 1 or c.lower() != c:        # (\u0130's lower case is an i and a dot)
                    together |= found.get(form[0], {form[0]})
            for v in tuple(together):
                together |= found.get(v, {v})
            for v in together:
                found[v] = together
    return found


@functools.cache
def _same_letter(c: str) -> frozenset[str]:
    """The cases of a character that the engine takes for it, by its own word."""
    return frozenset(v for v in _cases().get(c, {c}) if v == c or re.fullmatch(re.escape(c), v, re.IGNORECASE))


@functools.cache
def _cased(odd: bool) -> frozenset[int]:
    """The characters that have another case; odd: only those that have more than one (\u212a, Kelvin, is a k as K is), or whose
    other case is not in Latin-1 as they are (\u00ff)."""
    return frozenset(ord(c) for c, together in _cases().items()
                     if not odd or len(together) > 2 or min(together) < "\u0100" <= max(together))


def _named(items: object) -> set[int]:
    """The characters that a parsed pattern names: each literal, and both ends of each range."""
    found: set[int] = set()
    for op, av in items:
        name = str(op)
        if name in ("LITERAL", "NOT_LITERAL"):
            found.add(av)
        elif name == "RANGE":
            found.update(av)
        elif name in ("IN", "ATOMIC_GROUP"):
            found |= _named(av)
        elif name == "BRANCH":
            found = found.union(*map(_named, av[1]))
        elif name in REPEATS or name in ("SUBPATTERN", "ASSERT", "ASSERT_NOT"):
            found |= _named(av[-1])
    return found


def refused(pattern: str, any_case: bool = False, as_bytes: bool = False, work: list | None = None) -> str:
    """Why the GUI's API does not run this pattern of its caller's, or "": a job cannot be stopped inside one match, and
    Python's re has no time limit. Every option of the API that takes a regular expression asks it (the Daybreak review and the
    MCP server's session, 2026-12-25: three of the five did not, and a*a*a*a*b passed the check of the other two). It is no
    promise of an end: .*foo.*bar passes, and is slow on a long line full of foo. For what passes there is the time limit of
    matching.py; this answers at once, and says why."""
    if len(pattern) > MAX_PATTERN:
        return f"at most {MAX_PATTERN} characters"
    import re._parser as parser

    try:
        for form in (pattern, pattern.encode("utf-8")) if as_bytes else (pattern,):
            try:
                parser.parse(form)
            except re.error as exc:         # said as what it is: regex_risky takes it for one that repeats without end
                return f"not a valid regular expression: {exc}"
            if regex_risky(form):
                return RISKY
        why = regex_slow(pattern, any_case, as_bytes, work)
    except RecursionError:
        return "its groups are nested too deep"
    except OverflowError:
        return "a repeat in it is of too many times"
    return SLOW.format(why=why) if why else ""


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
