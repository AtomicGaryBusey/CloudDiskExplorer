"""cdexp/bounded.py's helpers, and the ratchet that keeps the raw forms they replace from growing (the owner's choice
of 2026-12-19: 15 of 78 commits that day were commit-security-review follow-ups of these patterns)."""
import datetime
import re
from pathlib import Path

from cdexp import bounded

ROOT = Path(__file__).resolve().parent.parent / "cdexp"
# The raw forms' counts on 2026-12-19, outside bounded.py. Lower them when code moves to the helpers; never raise them:
# new code uses Capped, Distinct and local_time
RAW_CAPS_AT_MOST = 175                    # `len(x) < MAX_...` / `len(x) >= MAX_...`
RAW_FROMTIMESTAMP_AT_MOST = 2             # case.py and gui/analysis.py, of this computer's own clock
CAP = re.compile(r"len\([^)]*\) *(?:<|>=) *MAX_")


def _count(pattern) -> int:
    return sum(len(pattern.findall(path.read_text(encoding="utf-8")))
               for path in sorted(ROOT.rglob("*.py")) if path.name != "bounded.py")


def test_capped_keeps_the_first_and_counts_the_rest():
    kept = bounded.Capped(2)
    assert [kept.add(x) for x in "abcd"] == [True, True, False, False]
    assert list(kept) == ["a", "b"] and kept.dropped == 2 and kept.said() == "a, b and 2 more"
    assert bounded.Capped(5).said() == ""


def test_a_table_keeps_its_first_keys_and_says_when_it_is_full():
    table = bounded.Table(2)
    assert table.put("a", 1) and table.put("b", 2) and table.put("a", 3) and not table.full
    assert not table.put("c", 4) and table.full and table == {"a": 3, "b": 2}
    assert not bounded.Table(2).put("a", 1, others=2)


def test_distinct_counts_values_not_sightings():
    ports = bounded.Distinct(2)
    for port in ("5000", "5000", "5001", "5001", "5002"):
        ports.add(port)
    assert list(ports) == ["5000", "5001"] and ports.said() == "5000, 5001 and at least 1 more"


def test_local_time_never_raises_for_the_evidences_value():
    at, why = bounded.local_time(1_570_274_000 * 10**9)
    assert why is None and at == datetime.datetime(2019, 10, 5, 11, 13, 20, tzinfo=datetime.timezone.utc)
    for value in (10**30, "x", None):
        at, why = bounded.local_time(value)
        assert at is None and why


def test_the_raw_forms_do_not_grow():
    """New code uses bounded.py: a raw cap or a bare fromtimestamp added anywhere fails here. Where old code moves to
    the helpers, lower the count above."""
    caps = _count(CAP)
    stamps = _count(re.compile(r"\bfromtimestamp\("))
    assert caps <= RAW_CAPS_AT_MOST, f"{caps} raw `len(x) < MAX_` caps: use bounded.Capped or bounded.Distinct"
    assert stamps <= RAW_FROMTIMESTAMP_AT_MOST, f"{stamps} bare fromtimestamp calls: use bounded.utc, utc_text or local_time"


def test_wildcard_matches_what_one_dot_star_per_star_did():
    import random
    rng = random.Random(1222)
    for _ in range(20_000):
        pattern = "".join(rng.choice("aB.*?[\n") for _ in range(rng.randrange(7)))
        text = "".join(rng.choice("abB.[\n") for _ in range(rng.randrange(9)))
        plain = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
        assert (bounded.wildcard(pattern).fullmatch(text) is None) == (
            re.fullmatch(plain, text, re.IGNORECASE | re.DOTALL) is None), (pattern, text)


def test_a_pattern_of_many_stars_does_not_hang():
    """In a process of its own, killed after 30 s: a regex that backtracks cannot be stopped from inside."""
    import subprocess
    import sys
    code = ("from cdexp import cli\n"
            "row = {'path': '/' + 'a' * 2000}\n"
            "assert cli.find_filter(exclude=['*?' * 40 + '*q'])(row)\n"
            "assert not cli.find_filter(exclude=['*?' * 40 + '*A'])(row)\n")
    subprocess.run([sys.executable, "-c", code], cwd=ROOT.parent, check=True, timeout=30)


def test_no_other_code_builds_a_wildcard_regex_by_hand():
    by_hand = re.compile(r"""["']\.\*["'] if \w+ == ["']\*["']""")
    assert _count(by_hand) == 0, "use bounded.wildcard"


def test_utc_is_fromtimestamp_on_every_platform_and_past_what_windows_takes():
    import random
    rng = random.Random(3001)
    for _ in range(20_000):                       # 1970 to 2100: every platform's fromtimestamp takes these
        seconds = rng.choice([rng.randrange(1 << 32), rng.randrange(1 << 32) + rng.random()])
        assert bounded.utc(seconds) == datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc)
    assert bounded.utc_text(253_402_300_799) == "9999-12-31T23:59:59Z"
    assert bounded.utc_text(-1) == "1969-12-31T23:59:59Z"
    assert bounded.local_time(-1_000_000_000)[0].year == 1969
    for forged in (253_402_300_800, 1 << 63, 1 << 80):
        assert bounded.utc_text(forged) == f"{forged} s since 1970 (out of range)"


def test_a_forged_time_in_a_zfs_label_does_not_keep_the_pool_from_opening():
    from types import SimpleNamespace

    from cdexp.zfs import volume
    kind = next(c for c in vars(volume).values() if isinstance(c, type) and c.__module__ == volume.__name__ and "describe" in vars(c))
    pool = SimpleNamespace(ub=SimpleNamespace(timestamp=1 << 63, txg=7), host=None, side=None, name="tank")
    assert f"last written {1 << 63} s since 1970 (out of range)" in kind.describe(pool)


def test_notes_are_capped_and_counted_and_some_always_kept():
    notes = bounded.Notes(3)
    for i in range(5):
        notes.append(f"n{i}")
    notes.always("the end")
    notes.append("n5")
    assert notes == ["n0", "n1", "n2", "and 3 more notes, not listed", "the end"]
    notes = bounded.Notes()
    notes.append("x" * 100_000)
    assert len(notes[0]) < 2100 and " [...] " in notes[0]


def test_a_block_named_again_is_read_a_few_times_and_said():
    blocks = bounded.Blocks(again=2)
    assert blocks.take(1, "/a") and blocks.take(2, "/a") and blocks.notes() == []
    assert blocks.take(1, "/b") and blocks.take(1, "/c") and not blocks.take(1, "/d") and not blocks.spent
    [said] = blocks.notes()
    assert said.startswith("3 time(s)") and "block 1 of /a, named again by /b" in said and "Past the first 2" in said


def test_paths_have_room_and_long_ones_their_own():
    from cdexp import index

    assert bounded.Paths().longest == index.MAX_PATH                 # what the index refuses is never kept
    paths = bounded.Paths(longest=6000, room=10, long_room=11000)
    assert paths.take("/" * 5000) and paths.take("/" * 6000) and not paths.take("/" * 5000)
    assert paths.take("/short") and not paths.take("/short") and paths.take("/abc")
    [said] = paths.notes()
    assert said.startswith("2 entries are not listed") and bounded.Paths().notes() == []


def test_the_places_out_of_order_are_the_damaged_ones():
    assert bounded.in_order([]) == set() and bounded.in_order([5]) == {0}
    assert bounded.in_order([10, 20, 30]) == {0, 1, 2}
    assert bounded.in_order([10, 90, 20, 30, 40]) == {0, 2, 3, 4}          # not everything after the 90
    assert bounded.in_order([10, 20, 5, 30]) == {0, 1, 3}
