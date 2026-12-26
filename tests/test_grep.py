"""Content search (cdexp/grep.py; `cdexp grep`). On the cdexp-macOS VM, `grep --text Safari --text com.apple` over a
user's Preferences gave the same 749 matches, per file, pattern and encoding, as counting the copied files' bytes."""

import re
import time
import types

import pytest

from cdexp import files, grep, ops

from test_execution import _index


def _found(pieces, *, texts=(), hexes=(), regexes=(), ignore_case=False, max_hits=1000):
    regex, names, overlap = grep.compile_search(list(texts), list(hexes), list(regexes), ignore_case)
    return [(h["offset"], h["pattern"], h["encoding"]) for h in grep.search(pieces, regex, names, overlap, max_hits)]


def test_matches_across_every_split_are_found_once():
    data = b"x" * 37 + b"needle" + b"y" * 11 + "needle".encode("utf-16-le") + b"z" * 5 + b"needle"
    want = [(37, "needle", "utf-8"), (54, "needle", "utf-16le"), (71, "needle", "utf-8")]
    assert _found([data], texts=["needle"]) == want
    for size in (1, 2, 3, 5, 7, 11, 13, 40):
        pieces = [data[i:i + size] for i in range(0, len(data), size)]
        assert _found(pieces, texts=["needle"]) == want, size


def test_regex_hex_and_case():
    data = b"id=1234; ID=99; \x4d\x5a\x90\x00 tail"
    assert _found([data], regexes=[r"id=\d+"]) == [(0, r"id=\d+", "regex")]
    assert _found([data], regexes=[r"id=\d+"], ignore_case=True) == [(0, r"id=\d+", "regex"), (9, r"id=\d+", "regex")]
    assert _found([data], hexes=["4d5a90"]) == [(16, "4d5a90", "bytes")]
    assert _found([data[:14], data[14:]], regexes=[r"ID=\d+;"]) == [(9, r"ID=\d+;", "regex")]
    long = b"A" * 10 + b"<" + b"q" * 3000 + b">" + b"B"
    pieces = [long[i:i + 1000] for i in range(0, len(long), 1000)]
    assert _found(pieces, regexes=[r"<q+>"]) == [(10, "<q+>", "regex")]      # 3,002 bytes, across three pieces
    with pytest.raises(ValueError, match="regular expression"):
        grep.compile_search([], [], ["("], False)
    with pytest.raises(ValueError, match="no pattern"):
        grep.compile_search([], [], [], False)


def test_hit_limit_and_context():
    regex, names, overlap = grep.compile_search(["ab"], [], [], False)
    hits = list(grep.search([b"ab" * 10], regex, names, overlap, 3))
    assert len(hits) == 3 and hits[-1]["more"] and not hits[0]["more"]
    hit = next(grep.search([b"before\x00text ab after"], regex, names, overlap))
    assert hit["context"] == "before.text [ab] after"


def test_the_grep_command(tmp_path, monkeypatch):
    contents = {"/Users/a/notes.txt": b"meet at the dock at noon",
                "/Users/a/big.bin": b"dock" * 10,
                "/Users/a/Library/cache.txt": b"dock",
                "/Users/b/report.TXT": "the dock".encode("utf-16-le"),
                "/Windows/x.txt": b"dock",
                "/Users/a/broken.txt": b"dock"}
    index = _index(tmp_path, contents)
    index.db.execute("UPDATE entries SET deleted = 1 WHERE path = '/Users/b/report.TXT'")

    def stream(volume, disk, row):
        if row["path"].endswith("broken.txt"):
            raise files.ContentsUnavailable("not readable here")
        return iter([contents[row["path"]]])

    monkeypatch.setattr(files, "stream", stream)
    session = types.SimpleNamespace(index=index, case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    opts = types.SimpleNamespace(text=["dock"], name="*.txt", under="/Users", exclude=["*/library/*"], max_size=30)
    result = ops.run_grep(session, opts, lambda m: None)
    rows = list(result.rows)
    assert [(r["path"], r["offset"], r["encoding"], r["deleted"]) for r in rows] == [
        ("/Users/a/notes.txt", 12, "utf-8", False), ("/Users/b/report.TXT", 8, "utf-16le", True)]
    assert result.summary["selected"] == 3 and result.summary["unreadable"] == 1
    assert any("broken.txt: not readable here" in n for n in result.notes)
    only = list(ops.run_grep(session, types.SimpleNamespace(text=["dock"], deleted="only"), lambda m: None).rows)
    assert [r["path"] for r in only] == ["/Users/b/report.TXT"]
    sized = ops.run_grep(session, types.SimpleNamespace(text=["dock"], name="big.bin", max_size=30), lambda m: None)
    assert list(sized.rows) == [] and sized.summary["too_big"] == 1
    with pytest.raises(SystemExit, match="no pattern"):
        ops.run_grep(session, types.SimpleNamespace(), lambda m: None)


def test_cli_and_gui_registration():
    from cdexp import cli
    from cdexp.gui import analysis, server

    args = cli.build_parser().parse_args(["grep", "--text", "a", "--regex", "b+", "-i", "--name", "*.txt",
                                          "--exclude", "/Windows/*", "--deleted", "only", "d"])
    assert args.func is cli.cmd_grep and args.regex == ["b+"] and args.deleted == "only" and args.ignore_case
    assert analysis.KINDS["grep"][0] is None and "grep" in server.FEATURES
    opts = analysis.Analyses._options("grep", {"text": ["a"], "deleted": "only", "max_size": 10})
    assert opts.deleted == "only" and opts.max_size == 10
    for bad in ({"text": ["a"], "deleted": "some"}, {"regex": ["("]}, {"text": ["a"], "max_size": 0}):
        with pytest.raises(Exception):
            analysis.Analyses._options("grep", bad)
    assert re.compile(grep.compile_search(["x"], [], [], False)[0].pattern)


def test_a_grep_says_how_far_it_is_and_a_cancel_stops_it_inside_a_file(tmp_path, monkeypatch):
    """The MCP server's round r1215: a grep of a Windows 10 volume said nothing for about 14 minutes and ran on after
    its GUI job was cancelled (the log, where a cancel is taken, was called only at the start). It now says "checked N
    of M files, B bytes searched" (a job's progress) at least every PROGRESS_SECONDS, between a large file's pieces
    too, so a cancel raised from the log stops it mid-file."""
    from cdexp.gui.analysis import progress_of
    from cdexp.gui.jobs import Cancelled

    contents = {"/big.bin": None, "/small.txt": b"x"}
    index = _index(tmp_path, {"/big.bin": b"", "/small.txt": b"x"})
    read = []

    def stream(volume, disk, row):
        if row["path"] == "/big.bin":
            for n in range(64):
                read.append(n)
                yield bytes(64 << 10)
        else:
            yield contents[row["path"]]

    monkeypatch.setattr(files, "stream", stream)
    clock = iter(range(0, 100_000, ops.PROGRESS_SECONDS))
    monkeypatch.setattr(ops.time, "monotonic", lambda: next(clock))
    session = types.SimpleNamespace(index=index, case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    opts = types.SimpleNamespace(text=["needle"], max_size=1 << 40)
    said = []
    list(ops.run_grep(session, opts, said.append).rows)
    lines = [line for line in said if line.startswith("checked ")]
    assert lines[-1] == f"checked 2 of 2 files, {64 * (64 << 10) + 1} bytes searched"
    assert progress_of(lines[-1]) == 1.0 and progress_of(lines[0]) is not None
    searched = [int(line.split(", ")[1].split()[0]) for line in lines]
    assert searched == sorted(searched) and len(lines) > 10            # it moves inside the big file

    def cancel(line):
        if line.startswith("checked ") and not line.endswith(", 0 bytes searched"):
            raise Cancelled()
    read.clear()
    clock = iter(range(0, 100_000, ops.PROGRESS_SECONDS))
    monkeypatch.setattr(ops.time, "monotonic", lambda: next(clock))
    with pytest.raises(Cancelled):
        list(ops.run_grep(session, opts, cancel).rows)
    assert 0 < len(read) < 64                    # stopped inside the big file, not after it


def test_the_gui_api_refuses_a_pattern_that_can_backtrack_without_end():
    """The engineering review's D-308 (2026-12-15): grep's regexes and unified-log's grep ran with no complexity check,
    and a GUI job cannot be cancelled inside one match, so (a+)+b could hold a worker. The API refuses nested
    repetition, an alternation inside a repeat and back-references (the MCP server's check); plain patterns pass."""
    from cdexp.gui import analysis
    from cdexp.gui.state import ApiError

    for bad in ("(a+)+b", "(a|aa)*c", r"(\w+)\1", "(x{1,9})+", "(?:a*)*"):
        assert grep.regex_risky(bad), bad
        with pytest.raises(ApiError, match="nested repetition"):
            analysis.Analyses._options("grep", {"regex": [bad]})
        with pytest.raises(ApiError, match="nested repetition"):
            analysis.Analyses._options("unified-log", {"grep": bad})
    # atomic groups (a body that is not a tuple's last item) were a TypeError out of the check: the commit security
    # review of d801da9e
    assert grep.regex_risky("(?>a+)+b") and not grep.regex_risky("(?>ab)c")
    for good in (r"https?://[^\s]+", r"\d{3}-\d{4}", "password|passwd", "(ab){2}c"):
        assert not grep.regex_risky(good), good
        assert analysis.Analyses._options("grep", {"regex": [good]}).regex == [good]


TEXT = "".join(map(chr, range(0xd100)))
SLOW = ["a*a*a*a*b", r"\w+\s*\w+\s*\w+$", "a*aa*b", "a?a?a?a?a?", ".*a.*b.*c.*d", "x*(?:a|x*)b", "(?:x*)?(?:x*)?(?:x*)?y",
        "(?:x*y?){0,4}z", "x*(?=x*(?=x*y))", "x*(?!x*y)",
        "(?:a|aa)" * 30 + "z", "(?:ab|[ab]b)" * 30 + "z", "(?:(?:a|aa){1,4}){4}z", "((((((((\\b){5}){5}){5}){5}){5}){5}){5}){5}x",
        r"(?:((((\b){99}){99}){99}){99})?x", r"(?:((((\b){99}){99}){99}){99}){0,9}x",
        r"(?:a((((\b){99}){99}){99}){99})?x", r"(?:\b)?" * 30 + "x", "(?=a)?" * 30 + "x",
        r"(?:\b){1,2}" * 30 + "x", r"\u4e00*[\u4e00-\u4e05]*z",
        r"[\u2010-\u9fff]*\w*z", r"[\u4e00-\ua48d]*\W*z", r"[\u2010-\u2fff]*\s*z", r"(?i)k*[\u2100-\u214f]*z",
        r"(?i)[\u0400-\u0450]*[\u0a7c-\u1e04]*z",
        r"[\u4e00-\ua4d5]*\W*z", r"(?i)[\u1050-\u10cf]*[\u2ce5-\u2d2f]*z", r"[\u2010-\u2030]*[^\w\s]*z", r"[^\W\d]*[\u0660-\u0680]*z", r"(?:\U0001f600|[\U0001f600x]\U0001f600)" * 30 + "z",
        "[ab]{0,4}ab" * 12, "(?:(?:b?ab){0,4}){0,4}" * 5, "(?:ab|ab)" * 30, "[ab]*a{1,3}ba" * 12, r"(?a)\W*\u00e9*z"]
QUICK = [".*foo.*bar", r"\S+@\S+\.\S+", "[^,]*,[^,]*,[^,]*,[^,]*,[^,]*", r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",
         r"https?://[^\s]+", "password|passwd", "(?:GET|POST|PUT) /(?:api|app)/",
         "^(.*(server|email|user|name|from|reply|organ|login|signature).*)$", "a?b?c?d?e?f?", "(?:ab?){1,3}c", r"foo(?=\s*bar)",
         r"(?:\d{1,3}\.){3}\d{1,3}"]


@pytest.mark.parametrize("kind, key, whole", [
    ("text-logs", "grep", False), ("systemd-journal", "grep", False), ("search-index", "grep", False),
    ("unified-log", "grep", False), ("grep", "regex", True)])
def test_every_option_of_the_api_that_takes_a_pattern_refuses_a_slow_one(kind, key, whole):
    """Three of the five ran any pattern, and the other two passed repeats one after another (the Daybreak review and the MCP
    server's session, 2026-12-25)."""
    from cdexp.gui import analysis
    from cdexp.gui.state import ApiError

    def options(pattern):
        return getattr(analysis.Analyses._options(kind, {key: [pattern] if whole else pattern}), key)

    for bad in ("(a+)+$", *SLOW, "(" * 1500 + ")" * 1500, "x" * 5000):
        with pytest.raises(ApiError) as refused:
            options(bad)
        assert refused.value.args and "bad_request" in repr(vars(refused.value)), bad[:40]
    for good in QUICK:
        assert options(good) == ([good] if whole else good)
    # one that is no pattern at all is said to be that, not to repeat too much (the Linux run on Python 3.14, 2026-12-25)
    for wrong, why in (("foo(", "unterminated subpattern"), ("a**", "multiple repeat"), ("[z-a]", "bad character range")):
        with pytest.raises(ApiError, match=why):
            options(wrong)


def test_a_pattern_with_either_case_is_checked_so():
    assert grep.refused("[a-z]*[A-F]*1", any_case=True) and not grep.refused("[a-z]*[A-F]*1")
    assert grep.refused("(?i)[a-z]*[A-F]*1")


def test_a_pattern_run_over_bytes_is_checked_as_bytes():
    """`grep` matches UTF-8 bytes: é is two of them, and the star is the second's."""
    assert grep.refused("\u00e9*[\u00a9]*z", as_bytes=True) and not grep.refused("\u00e9*[\u00a9]*z")
    assert grep.refused(r"\W*\u00e9*z", as_bytes=True) and not grep.refused(r"\W*\u00e9*z")        # ASCII's letters only


def test_the_check_has_the_classes_and_the_cases_of_the_engine():
    """What it took for a class was Python's idea of the characters, not the engine's over bytes (the commit security review
    of 51a7e83b)."""
    assert grep.refused(r"\S*\x1c*z", as_bytes=True) and not grep.refused(r"\S*\x1c*z")     # white space in text only
    assert grep.refused(r"[^\xe0]*\xc0*z", any_case=True, as_bytes=True)                    # bytes past ASCII have no case
    assert not grep.refused(r"[^\xe0]*\xc0*z", any_case=True) and not grep.refused("[^a]*A*z", any_case=True)
    assert grep.refused("\u0130*i*z", any_case=True) and grep.refused("(?a)\u00c9*[^\u00e9]*z", any_case=True)
    assert grep.refused("(?i:b)[^a]*A*z") and grep.refused("(?-i:[^a]*)A*z", any_case=True)


def test_the_check_has_every_case_that_the_engine_has():
    """Of all of Unicode, by the engine's own tables: Python's lower() and upper() missed twelve letters."""
    import _sre
    from re._casefix import _EXTRA_CASES

    by_lower = {}
    for n in range(0x110000):
        by_lower.setdefault(_sre.unicode_tolower(n), set()).add(n)
    cases, compared = grep._cases(), 0
    for lower, group in by_lower.items():
        group = group.union({lower}, *(by_lower.get(other, {other}) for other in _EXTRA_CASES.get(lower, ())))
        if len(group) > 1:
            compared += 1
            assert all(set(map(chr, group)) <= cases.get(chr(n), set()) for n in group), group
    assert compared > 1000
    assert grep.refused("(?i)\u0390*\u1fd3*z") and not grep.refused("\u0390*\u1fd3*z")


def test_each_letter_of_latin_1_is_compared_in_every_case():
    """The other case of some is far from it: \u00df and \u00ff were taken to share nothing with what is not them."""
    for c in map(chr, range(0xaa, 0x100)):
        both = set(re.findall(c, TEXT, re.I)) & set(re.findall(f"(?-i:[^{c}])", TEXT, re.I))
        assert bool(both) == bool(grep.refused(f"{c}*(?-i:[^{c}]*)z", any_case=True)), (c, both)


def test_what_a_set_leaves_out_it_leaves_out_in_every_case():
    """[^a-z] of either case was taken to hold the Kelvin sign, and so to share it with [a-z] (found by the MCP server's
    session)."""
    for good in ("[a-z]*[^a-z]*z", "[^s]*s*z", "\u03c3*[^\u03c3]*z", "[\u0400-\u045f]*[^\u0400-\u045f]*z"):
        assert not grep.refused(good, any_case=True), good
    assert grep.refused("(?a)[^\u212a]*k*z", any_case=True)        # there the engine tells the two apart


def test_a_range_is_compared_by_all_that_it_holds():
    """With each class, by the engine's own word: ranges that begin or end at, or beside, the end of a run of a kind."""
    import random

    ends = [n for edges in grep._kind_edges() for n in edges if 0x100 < n < 0xd000]
    some = random.Random(1225)
    held = 0
    for _ in range(300):
        first = some.choice(ends) + some.choice((-1, 0, 1))
        one = f"[\\u{first:04x}-\\u{min(0xd0ff, some.choice([first + 3, first + 90, max(first, some.choice(ends))])):04x}]"
        other = some.choice([r"\w", r"\W", r"\s", r"\d", r"[^\w\s]", r"[^\W\d]"])
        if set(re.findall(one, TEXT)) & set(re.findall(other, TEXT)):
            held += 1
            assert grep.refused(f"{one}*{other}*z"), (one, other)
        else:
            assert not grep.refused(f"{one}*{other}*z"), (one, other)
    assert 50 < held < 300


def test_the_check_of_a_pattern_ends():
    """An exact repeat's body is walked twice: nested ones doubled the work at each level."""
    started = time.monotonic()
    assert "too many to follow" in grep.refused("(" * 40 + "a" + "{5})" * 40)
    wide = "[" + "".join(chr(0x4e00 + 3 * n) + "-" + chr(0x4e01 + 3 * n) for n in range(250)) + "]"
    assert "nested too deep" in grep.refused("(" * 2000 + "a" + ")" * 2000)
    assert "too many times" in grep.refused("a{99999999999999999999}")
    assert "not a valid regular expression: bad escape" in grep.refused(r"\u00e9", as_bytes=True)     # one of text only
    assert not grep.refused(r"\u00e9")
    work = [grep.WORK_MAX]                                              # shared by the patterns of one request
    assert not grep.refused(wide + "x", work=work) and work[0] < grep.WORK_MAX - 1000       # by what they take, not one each
    assert "too many to follow" in [grep.refused(wide + "x", work=work) for _ in range(100)][-1]
    assert time.monotonic() - started < 10
    assert not grep.refused("(" * 6 + "a" + "{5})" * 6)


def test_ignore_case_is_the_regexes_alone_and_context_is_whole_across_pieces():
    """The engineering review's D-712 (2026-12-15): -i was OR-ed onto the whole combined pattern, so a hex pattern's
    bytes matched in either case (41 found 61); and a match near a piece's end took its after-context from that piece
    only, so it was cut."""
    data = b"Aa id=1"
    found = _found([data], hexes=["61"], regexes=[r"ID=\d"], ignore_case=True)
    assert (0, "61", "bytes") not in found and (1, "61", "bytes") in found       # 0x61 only, not 0x41
    assert (3, r"ID=\d", "regex") in found                                      # the regex itself, case ignored
    regex, names, overlap = grep.compile_search(["needle"], [], [], False)
    text = b"x" * 50 + b"needle" + b" the context after it, whole"
    whole = next(grep.search([text], regex, names, overlap))["context"]
    for size in range(1, 91):                       # pieces smaller than the context too
        split = [text[i:i + size] for i in range(0, len(text), size)]
        assert next(grep.search(split, regex, names, overlap))["context"] == whole, size


def test_a_match_longer_than_the_overlap_is_not_deferred_piece_after_piece():
    """Our commit security review of fc2d93a0: a match running to the end of every piece (a greedy regex across a
    file) was deferred each time, so the kept tail grew without bound and was searched again and again. Only a match
    that fits the overlap and context is deferred; a longer one is decided at once, as before."""

    regex, names, overlap = grep.compile_search([], [], ["A.*"], False)
    pieces = [b"A" + b"x" * 4095] + [b"x" * 4096] * 400        # 1.6 MB, one match from the first byte to the end
    scanned = []

    class Watched:          # the regex, recording how much data each search is given
        def finditer(self, data, pos=0):
            scanned.append(len(data))
            return regex.finditer(data, pos)
    hits = list(grep.search(iter(pieces), Watched(), names, overlap))
    assert hits and hits[0]["offset"] == 0
    assert max(scanned) <= 2 * 4096 + overlap + 4 * grep.CONTEXT        # the kept tail stays bounded


@pytest.mark.parametrize("kind", ["grep", "yara"])
def test_an_error_nobody_expected_is_not_taken_for_a_file_that_cannot_be_read(tmp_path, monkeypatch, kind):
    """A fault of cdexp's inside a read gave "/odd.txt: 'NoneType' object is not iterable", like something said of the file."""
    if kind == "yara":
        pytest.importorskip("yara_x")
    names = ["/fine.txt", "/gone.txt", "/odd.txt", "/quiet.txt", *(f"/more{i:02}.txt" for i in range(60))]
    index = _index(tmp_path, dict.fromkeys(names, b"dock"))
    errors = {"/odd.txt": TypeError("'NoneType' object is not iterable"), "/quiet.txt": AssertionError(),
              "/gone.txt": files.ContentsUnavailable("not readable here")}

    def stream(volume, disk, row):
        if row["path"] == "/fine.txt":
            return iter([b"dock"])
        raise errors.get(row["path"], OSError(5, "a bad sector"))

    monkeypatch.setattr(files, "stream", stream)
    session = types.SimpleNamespace(index=index, case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0"))

    def run(**options):
        result = ops.run_grep(session, types.SimpleNamespace(text=["dock"], **options), lambda m: None) if kind == "grep" else \
            ops.run_yara(session, types.SimpleNamespace(rules_text='rule dock { strings: $a = "dock" condition: $a }', **options),
                         lambda m: None)
        assert [r["path"] for r in result.rows] == ["/fine.txt"]
        return result.summary, result.notes
    summary, notes = run(exclude=["/more*"])
    assert summary["unreadable"] == 3 and summary["errors_unexpected"] == 2
    assert "/gone.txt: not readable here" in notes
    said = "(an error cdexp did not expect here: damage it does not know, or a fault of its own)"
    assert f"/odd.txt: TypeError: 'NoneType' object is not iterable {said}" in notes
    assert f"/quiet.txt: AssertionError {said}" in notes
    assert any(n.startswith("2 file(s) ended with an error cdexp did not expect") for n in notes)
    assert not any("more file(s)" in n for n in notes)
    summary, notes = run(exclude=["/odd*", "/quiet*"])
    assert "errors_unexpected" not in summary and summary["unreadable"] == 61
    assert "and 11 more file(s) not searched to their end" in notes and not any("did not expect" in n for n in notes)


def test_what_an_error_nobody_expected_is():
    from cdexp import unread
    from cdexp.disk import VolumeLocked

    class Missing(KeyError):
        pass

    assert unread.failed_because(KeyError("InstallDate")).startswith("KeyError: 'InstallDate' (an error cdexp did not expect")
    assert unread.failed_because(ValueError("a bad header")) == "a bad header" and unread.failed_because(EOFError()) == "EOFError"
    assert not unread.unexpected(Missing("x")) and issubclass(VolumeLocked, KeyError)      # a reader's own
    try:
        try:
            raise TimeoutError("no answer")
        except TimeoutError:
            raise TypeError("nothing came") from None
    except TypeError as exc:
        assert not unread.unexpected(exc)       # made of a source that did not answer
    assert unread.unread_because(IndexError("list index out of range")).startswith("not read: IndexError: list index")


def test_every_analysis_says_why_by_the_same_words():
    """`str(exc)` alone after "not read:" gives an unforeseen error's bare words."""
    from pathlib import Path

    found = [f"{p.name}:{n}" for p in Path(ops.__file__).parent.joinpath("analyses").glob("*.py")
             for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1)
             if re.search(r"not read\W.*str\(exc\)", line)]
    assert not found, f"use unread.failed_because(exc): {found}"
