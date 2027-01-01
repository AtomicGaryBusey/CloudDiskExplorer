"""The time limit of a caller's regular expression (cdexp/matching.py): it is matched in a process of its own, with the
answers Python's re gives, and one that takes without end is stopped, said, and never taken for "not found"."""

import ctypes
import gc
import os
import random
import re
import signal
import subprocess
import sys
import threading
import time

import pytest

from cdexp import account, grep, matching
from test_gui import env, vol_url  # noqa: F401 (fixture)
from test_gui_parity import gui, images  # noqa: F401 (fixtures)

# it passes grep.refused, as no list of such patterns is whole; each foo of a line is tried with each other one, and from
# each place in it
ENDLESS, LONG = ".*foo.*bar", "foo" * 40000


@pytest.fixture
def limited():
    made = []

    def make(pattern, flags=0):
        made.append(matching.Limited(re.compile(pattern, flags)))
        return made[-1]

    yield make
    for one in made:
        one.close()


def test_a_text_is_searched_as_re_searches_it(limited):
    texts = ["", "Failed password for root", "FAILED", "straße STRASSE", "a\nb", "\udcff\ud800 lone", "\x00", "ſ K", "x" * 2000]
    for pattern in ("fail(ed|ure)", "stra(ß|ss)e", "^b$", r"\w\s", "\udcff", "k", "", "(?m)^b$", r"(?a)\w+ß", "x{5,}$"):
        plain = re.compile(pattern, re.IGNORECASE)
        ours = limited(pattern, re.IGNORECASE)
        assert [ours.search(t) for t in texts] == [plain.search(t) is not None for t in texts], pattern


@pytest.mark.parametrize("many", [0, 1, 255, 256, 257, 1000])
def test_matches_in_data_are_res_own(limited, many):
    regex, names, _ = grep.compile_search(["needle"], ["ff00"], ["ne(e)d(le)?", "h[aeiou]y"], True)
    ours = limited(regex.pattern, regex.flags)
    rng = random.Random(many)
    data = b"".join(rng.choice([b"NEEDLE", b"\xff\x00", b"hay", b"need", b"n\0e\0e\0d\0l\0e\0"]) + b"." for _ in range(many))
    for start in (0, 1, len(data)):
        got = [(m.start(), m.end(), m.lastgroup, m.group()) for m in ours.finditer(data, start)]
        assert got == [(m.start(), m.end(), m.lastgroup, m.group()) for m in regex.finditer(data, start)]
    assert many == 0 or {m.lastgroup for m in ours.finditer(data)} <= set(names)


def test_a_file_in_pieces_is_searched_the_same(limited):
    regex, names, overlap = grep.compile_search(["root"], [], ["r.{0,40}t", "zz*"], False)
    rng = random.Random(5)
    data = bytes(rng.choice(b"rotz .") for _ in range(60000))
    pieces = [data[n:n + 9000] for n in range(0, len(data), 9000)]
    for most in (3, 400, 100000):
        assert (list(grep.search(pieces, limited(regex.pattern, regex.flags), names, overlap, most))
                == list(grep.search(pieces, regex, names, overlap, most)))


def test_a_new_search_ends_the_one_before(limited):
    ours = limited(b"a")
    first = ours.finditer(b"a" * 1000)
    assert next(first).start() == 0
    assert [m.start() for m in ours.finditer(b"bab")] == [1]


@pytest.mark.parametrize("data", [False, True])
def test_a_match_without_end_is_stopped(limited, monkeypatch, data):
    monkeypatch.setattr(matching, "TEXT_SECONDS", 1.0)
    monkeypatch.setattr(matching, "DATA_SECONDS", 1.0)
    ours = limited(ENDLESS.encode() if data else ENDLESS)
    others = []
    started = time.monotonic()
    ticking = threading.Thread(target=lambda: [others.append(time.sleep(0.05)) for _ in range(10)])
    ticking.start()
    with pytest.raises(matching.TooSlow, match="more than 1 seconds on one " + ("piece of a file" if data else "text")):
        list(ours.finditer(LONG.encode())) if data else ours.search(LONG)
    assert grep.refused(ENDLESS, as_bytes=data) == ""
    assert 1.0 <= time.monotonic() - started < 15
    ticking.join()
    assert len(others) == 10                                    # this process was not held
    assert ours._watch.process.returncode is not None           # and nothing goes on
    with pytest.raises(matching.Broken):                        # nor does it answer anything afterwards
        ours.search("x") if not data else list(ours.finditer(b"x"))


def test_a_cancel_is_heard_inside_a_match(limited):
    ours, cancel = limited(ENDLESS), threading.Event()
    threading.Timer(0.5, cancel.set).start()
    started = time.monotonic()
    with account.asked_by(account.Asker(cancel)), pytest.raises(account.Cancelled):
        ours.search(LONG)
    assert time.monotonic() - started < matching.TEXT_SECONDS


def test_a_process_that_ends_is_no_answer(limited):
    ours = limited("a")
    assert ours.search("a")
    ours._watch.process.kill()
    ours._watch.process.wait()
    with pytest.raises(matching.Broken, match="ended by itself"):
        ours.search("a")


def test_the_limit_is_of_one_answer_not_of_the_whole_search(limited, monkeypatch):
    monkeypatch.setattr(matching, "TEXT_SECONDS", 1.0)
    ours = limited("b$")
    until = time.monotonic() + 1.6
    while time.monotonic() < until:
        assert ours.search("ab")
        time.sleep(0.02)


def test_the_time_between_two_texts_is_not_the_patterns(limited, monkeypatch):
    """A log's next line can be long in coming (its file is read from far away): only an answer waited for counts."""
    monkeypatch.setattr(matching, "TEXT_SECONDS", 0.5)
    ours = limited("b$")
    assert ours.search("ab")
    time.sleep(1.2)
    assert ours.search("ab") and not ours.search("ba")


def test_nothing_is_left_running_when_it_is_dropped():
    ours = matching.Limited(re.compile("a"))
    watch = ours._watch
    del ours
    gc.collect()
    assert watch.process.returncode is not None and watch.over.is_set()


def _grep(gui, body):  # noqa: F811
    label = gui.json("GET", "/api/disks/ntfs-slack")["volumes"][0]["label"]
    return gui.wait_job(gui.json("POST", vol_url("ntfs-slack", label, "analysis/grep"), body, expect=202)["job"]["id"])


def test_a_job_that_was_stopped_says_that_it_did_not_end(gui, monkeypatch):  # noqa: F811
    monkeypatch.setattr(matching, "DATA_SECONDS", 1.0)
    monkeypatch.setattr(grep, "refused", lambda *a, **k: "")        # as for one that the check does not know
    job = _grep(gui, {"regex": [r"[\s\S]?" * 40 + r"[\s\S]{40}ZQX"]})
    assert (job["status"], job["error_code"]) == ("error", "pattern_timeout")
    assert "did not end, so what it did not list may be there all the same" in job["message"]
    page = gui.json("GET", f"/api/jobs/{job['id']}/result")
    assert page["summary"]["pattern_timeout"] is True and "cancelled" not in page["summary"]
    assert "not the whole result" in page["summary"]["notes"][0] and job["partial_rows"] == page["total"] == 0


def test_what_was_found_before_it_was_stopped_is_kept(gui, monkeypatch):  # noqa: F811
    whole = _grep(gui, {"regex": ["[a-z]{4}"], "max_file_hits": 1})
    assert whole["status"] == "done" and "error_code" not in whole and whole["result"]["rows"] > 2
    real, found, stopped = matching.Limited.finditer, [], []

    def finditer(self, data, start=0):
        if len(found) == 2:
            stopped.append(1)
            raise matching.TooSlow("the regular expression took more than 60 seconds on one piece of a file")
        for match in real(self, data, start):
            found.append(match)
            yield match

    monkeypatch.setattr(matching.Limited, "finditer", finditer)
    job = _grep(gui, {"regex": ["[a-z]{4}"], "max_file_hits": 1})
    page = gui.json("GET", f"/api/jobs/{job['id']}/result")
    assert job["error_code"] == "pattern_timeout" and job["partial_rows"] == len(page["rows"]) == 2
    assert len(stopped) == 1                  # it is no unreadable file, after which the next would be searched


def test_each_analysis_that_takes_a_pattern_asks_the_session_for_it():
    """grep, text-logs, systemd-journal, search-index, unified-log and linuxaudit: a new one that compiles its own is not limited."""
    from pathlib import Path

    folder = Path(matching.__file__).parent / "analyses"
    found = {p.name: [line.strip() for line in p.read_text(encoding="utf-8").splitlines()
                      if re.search(r"\bcompile\((opts\.|pattern\b)|session\.matcher\(", line)] for p in folder.glob("*.py")}
    lines = [line for some in found.values() for line in some]
    assert len(lines) >= 6 and all("session.matcher(" in line for line in lines), found


def test_the_structures_for_windows_have_its_sizes():
    from cdexp import winjob

    if ctypes.sizeof(ctypes.c_void_p) == 8:
        assert (ctypes.sizeof(winjob._Basic), ctypes.sizeof(winjob._Extended)) == (64, 144)


def _running(pid: int):
    """A function that says whether that process is still there, for one that is not a child of this one."""
    if sys.platform != "win32":
        def alive() -> bool:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return False
            return True
        return alive
    api = ctypes.WinDLL("kernel32")
    api.OpenProcess.restype = ctypes.c_void_p
    api.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    handle = api.OpenProcess(0x00100000, False, pid)        # SYNCHRONIZE; held, so that the number is not given again
    assert handle
    return lambda: api.WaitForSingleObject(handle, 0) == 0x102


KILLED = """
import re, sys, threading, time
from cdexp import matching
matching.TEXT_SECONDS, matching.GRACE = float(sys.argv[1]), 1.0
one = matching.Limited(re.compile(".*foo.*bar"))
print(one._watch.process.pid, flush=True)
one.search("foo")
print("ready", flush=True)
one.search("foo" * 40000)
"""


@pytest.mark.parametrize("busy", [True, False])
def test_the_process_ends_when_cdexp_is_killed(busy):
    """In a match it does not see that its stdin has ended: it went on for ever."""
    source = KILLED if busy else KILLED.replace('one.search("foo" * 40000)', "time.sleep(60)")
    parent = subprocess.Popen([sys.executable, "-c", source, "2"], stdout=subprocess.PIPE, text=True)
    try:
        pid = int(parent.stdout.readline())
        child = _running(pid)
        assert parent.stdout.readline() == "ready\n"
        time.sleep(0.5)
        assert child()
    finally:
        parent.kill()
        parent.communicate()
    until = time.monotonic() + 20
    while child() and time.monotonic() < until:
        time.sleep(0.1)
    left = child()
    if left:
        os.kill(pid, signal.SIGTERM)
    assert not left


def test_a_process_that_waits_is_not_ended_by_its_alarm(monkeypatch):
    monkeypatch.setattr(matching, "TEXT_SECONDS", 0.5)
    monkeypatch.setattr(matching, "GRACE", 0.0)
    one = matching.Limited(re.compile("foo"))
    try:
        assert one.search("foo")
        time.sleep(1.5)
        assert one.search("a foo") and not one.search("bar")
    finally:
        one.close()
