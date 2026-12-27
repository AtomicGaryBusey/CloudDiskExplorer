"""cdexp/case.py: the examination record, written by `cdexp` commands while a case is open, and its hash chain."""

import argparse
import errno
import json
import multiprocessing

import pytest

from cdexp import build, case, cli


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def run(capsys, *argv):
    cli.main(list(argv))
    return capsys.readouterr()


def lines(directory):
    return [json.loads(line) for line in (directory / case.RECORD).read_text(encoding="utf-8").splitlines()]


def test_nothing_is_recorded_without_a_case(env, capsys, fat_image):
    run(capsys, "add", "t", str(fat_image))
    run(capsys, "ls", "t", "/")
    assert "no case is open" in run(capsys, "case", "show").out
    assert not list(env.rglob(case.RECORD))


def test_a_case_records_each_command(env, capsys, fat_image):
    folder = env / "case-1"
    run(capsys, "case", "open", str(folder), "--name", "26-0042", "--authority", "Warrant 26-SW-0112")
    run(capsys, "add", "t", str(fat_image))
    run(capsys, "ls", "t", "/")
    with pytest.raises(SystemExit):
        cli.main(["cat", "t", "/no-such-file"])          # a failed command is recorded too, with its status
    capsys.readouterr()
    run(capsys, "case", "authority", "Consent of the owner, 2026-11-21")
    big = next(n for n in run(capsys, "ls", "t", "/").out.split() if n.lower() == "big.bin")
    run(capsys, "cp", "t", f"/{big}", "-o", str(env / "out"))
    closed = run(capsys, "case", "close").err
    assert "last hash" in closed

    found = lines(folder)
    assert [e["seq"] for e in found] == list(range(len(found)))
    assert [e["event"] for e in found] == ["libraries", "case opened"] + ["command started", "command"] * 3 + \
        ["authority"] + ["command started", "command"] * 2 + ["case closed"]
    commands = [e for e in found if e["event"] == "command"]
    assert [e["command"] for e in commands] == ["add", "ls", "cat", "ls", "cp"]
    # each command's line names the line written as it started: same command, options and start time
    for e in commands:
        start = found[e["start_seq"]]
        assert start["event"] == "command started" and start["seq"] == e["seq"] - 1
        assert (start["command"], start["options"], start["started"]) == (e["command"], e["options"], e["started"])
    # the library versions, once, before the first line that names them; every line after names them by digest
    assert found[0]["libraries"] == dict(sorted(build.libraries().items())) and found[0]["libraries"]
    assert {e["libraries"] for e in found[1:]} == {found[0]["digest"]} == {case.libraries_digest(build.libraries())}
    ls = commands[1]
    assert ls["case"] == "26-0042" and ls["authority"] == "Warrant 26-SW-0112" and ls["status"] == 0
    assert ls["build"] == build.version() and ls["options"]["disk"] == "t" and ls["started"] <= ls["ended"]
    assert commands[2]["status"] == 1 and commands[2]["options"]["path"] == "/no-such-file"
    cp = commands[4]
    assert cp["authority"] == "Consent of the owner, 2026-11-21"
    assert cp["exports"][0]["rows_added"] == 1 and cp["exports"][0]["manifest"].endswith("cdexp-manifest.csv")
    assert len(cp["exports"][0]["manifest_sha256"]) == 64
    assert "no case is open" in run(capsys, "case", "show").out
    run(capsys, "ls", "t", "/")                              # closed: no longer recorded
    assert len(lines(folder)) == len(found)
    assert run(capsys, "case", "verify", str(folder)).out.startswith(str(folder / case.RECORD))


def test_a_command_killed_before_it_ends_leaves_its_start_line(env, fat_image):
    """A command stopped by SIGKILL (here the GUI, which runs until stopped) writes no end line: the line written as
    it started stays, and `case report` names it as not ended."""
    import os
    import signal
    import subprocess
    import sys
    import time

    from cdexp import casereport

    folder = env / "case-k"
    case.open_case(cli.CONFIG, folder, "26-0099", None)
    # The child says its own pid: on Windows a venv's python.exe is a launcher that runs the base interpreter as a
    # process of its own, so Popen's pid is the launcher's, not cdexp's (Windows 11 ARM64 run, 2026-12-02).
    child = subprocess.Popen([sys.executable, "-I", "-c",
                              "import os, sys; print(os.getpid(), flush=True); from cdexp import cli; "
                              "cli.main(sys.argv[1:])",
                              "gui", "--no-browser"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             env={**os.environ, "CDEXP_CONFIG": str(cli.CONFIG), "CDEXP_CACHE": str(cli.CACHE)})
    pid = None
    try:
        pid = int(child.stdout.readline())
        if sys.platform != "win32":
            assert pid == child.pid
        assert b"#token=" in child.stdout.readline()           # running: its start line is written by now
    finally:
        # SIGKILL; on Windows os.kill with SIGTERM is TerminateProcess, as abrupt. cdexp itself, not the launcher.
        os.kill(pid or child.pid, signal.SIGTERM if sys.platform == "win32" else signal.SIGKILL)
        if pid and pid != child.pid:
            child.kill()
        child.wait(timeout=20)
        child.stdout.close()
    found = lines(folder)
    assert [e["event"] for e in found][-1] == "command started" and found[-1]["command"] == "gui"
    assert found[-1]["pid"] == pid
    data = casereport.draft(folder)
    assert [(e["command"], e["pid"]) for e in data["not_ended"]] == [("gui", pid)]
    assert "Commands that started and have no line saying they ended" in casereport.markdown(data)
    case.close_case(cli.CONFIG)


@pytest.mark.parametrize("damage", ["change", "remove", "insert", "reorder"])
def test_verify_finds_a_changed_record(tmp_path, damage):
    for n in range(5):
        case.append(tmp_path, {"event": "command", "command": f"ls {n}"})
    path = tmp_path / case.RECORD
    good = path.read_text(encoding="utf-8").splitlines()
    assert case.verify(tmp_path)["problems"] == []
    bad = list(good)
    if damage == "change":
        bad[2] = bad[2].replace("ls 2", "ls X")
    elif damage == "remove":
        del bad[2]
    elif damage == "insert":
        forged = json.loads(bad[1])
        forged["prev"] = case.line_hash(bad[1].encode())
        forged["seq"] = 2
        bad.insert(2, json.dumps(forged))
    else:
        bad[1], bad[2] = bad[2], bad[1]
    path.write_text("\n".join(bad) + "\n", encoding="utf-8")
    problems = case.verify(tmp_path)["problems"]
    assert problems and all(p.startswith("line ") for p in problems)


def test_a_record_that_does_not_verify_is_not_reopened(env):
    folder = env / "c"
    case.open_case(cli.CONFIG, folder, "c", None)
    case.close_case(cli.CONFIG)
    path = folder / case.RECORD
    path.write_text(path.read_text(encoding="utf-8").replace("case opened", "case opened!"), encoding="utf-8")
    with pytest.raises(SystemExit, match="does not verify"):
        case.open_case(cli.CONFIG, folder, "c", None)


def test_the_last_hash_anchors_the_record(tmp_path):
    for n in range(3):
        written = case.append(tmp_path, {"event": "command", "n": n})
    last = (tmp_path / case.RECORD).read_bytes().splitlines()[-1]
    assert case.verify(tmp_path)["last_hash"] == case.line_hash(last) and written["seq"] == 2


def test_a_url_is_recorded_as_its_host_and_file_name():
    path_token = "https://share.example.invalid/s/PATHTOKEN123/disk.vhd?dl=1"
    assert case.text_of(path_token) == "https://share.example.invalid/…/disk.vhd"
    chained = f"chain:{path_token}+https://u:pw@b.example.invalid/x/y/parent.vhd?sig=SIG"
    shown = case.text_of(chained)
    assert "PATHTOKEN123" not in shown and "pw" not in shown and "SIG" not in shown
    assert shown == "chain:(a source with credentials in it; not recorded)"
    assert case.text_of("https://1drv.example.invalid/u/s!AbCdEfTOKEN") == \
        "https://1drv.example.invalid/(path not recorded)"
    inner = case.text_of(f"inner:{path_token}#1:/a/b.vhd")
    assert inner == "inner:https://share.example.invalid/…/disk.vhd (its other parts not recorded)"
    assert case.text_of("web01") == "web01" and case.text_of("chain:/a/c.vhd+/a/p.vhd") == "chain:/a/c.vhd+/a/p.vhd"


@pytest.mark.parametrize("value, secret", [
    ("https://u:pa+ss@h.example.invalid/x/d.vhd", "ss"),               # + in a password
    ("https://u:pa#ss@h.example.invalid/x/d.vhd", "ss"),               # # in a password
    ("https://u:p/a@h.example.invalid/x/d.vhd", "p/a"),                # / in a password
    ("chain:https://u:pa+ss@h.example.invalid/d.vhd+parent.vhd", "ss"),
    ("https://h.example.invalid/x/d.vhd?sv=1&sig=ab+cd%2Bef#frag", "ab"),  # a raw SAS signature with + in it
    ("https://h.example.invalid/s/TOK+EN#x/d.vhd", "TOK"),             # a path token with + and #
    ("see https://u:pa+ss@h.example.invalid/d.vhd for it", "ss"),      # free text
    ("parents:/a+https://h.example.invalid/x?sig=AB+CD#https://h.example.invalid/c.vhd", "CD"),
    ("parents:https://u:p+w@h.example.invalid/f#child.vhd", "w@"),
    ("inner:https://h.example.invalid/d.zip?sig=AB#CD#1:/x.vhd", "CD"),
    ("inner:https://h.example.invalid/d.zip#https://u:pw@x.example.invalid/#1:/x.vhd", "pw"),
    ("chain:https://h.example.invalid/c.vhd?sig=AB+CD+parent.vhd", "CD"),
    ("https://user:12345+x@h.example.invalid/d.vhd", "12345"),        # cut at +, the rest reads as host:port
    ("chain:https://user:12345#x@h.example.invalid/d.vhd+p.vhd", "12345"),
])
def test_no_part_of_a_credential_survives(value, secret):
    shown = case.text_of(value)
    assert secret not in shown and "u:pa" not in shown and "pa+" not in shown, shown


def test_secrets_and_tokens_stay_out_of_the_record():
    args = argparse.Namespace(command="unlock", disk="https://example.invalid/d.vhd?sv=1&sig=SECRET",
                              recovery_password="111111-222222", passphrase="hunter2", password_file="/k.txt",
                              password_stdin=True, keyfile="/keys/luks.key", volume="1", func=print)
    options = case.options_of(args)
    text = json.dumps(options)
    assert "SECRET" not in text and "111111" not in text and "hunter2" not in text
    assert options["recovery_password"] == options["passphrase"] == case.NOT_RECORDED
    assert options["password_file"] == "/k.txt" and options["password_stdin"] is True   # where it came from is kept
    assert options["keyfile"] == "/keys/luks.key" and "func" not in options


def _append_many(folder, worker):
    for n in range(25):
        case.append(folder, {"event": "command", "worker": worker, "n": n})


def test_processes_appending_at_once_keep_one_chain(tmp_path):
    workers = [multiprocessing.get_context("spawn").Process(target=_append_many, args=(tmp_path, w)) for w in range(4)]
    for w in workers:
        w.start()
    for w in workers:
        w.join(60)
    check = case.verify(tmp_path)
    assert check["problems"] == [] and check["lines"] == 100


def test_the_command_name_includes_a_groups_own():
    assert case.command_name(argparse.Namespace(command="hashsets", hashsets_command="add")) == "hashsets add"


def test_the_record_can_be_read_while_an_append_holds_the_lock(tmp_path):
    """Windows' byte-range locks are mandatory: the lock covered byte 0, so reading the record during an append
    failed with PermissionError (Windows run of 0.1.0, test_gui's open case). The lock now covers a byte past the
    record's end. A second handle is locked out on Windows even in the same process, so this tests it there."""
    case.append(tmp_path, {"event": "case opened"})
    with open(tmp_path / case.RECORD, "a+b") as holder:
        case._lock(holder)
        try:
            text = (tmp_path / case.RECORD).read_text(encoding="utf-8")
            assert '"event":"case opened"' in text
        finally:
            case._unlock(holder)


def test_concurrent_appends_keep_the_order_of_their_times(tmp_path, monkeypatch):
    """The GUI appends from a thread per request. A line's time is taken under the lock, so the record's order is
    the order of its times (the Windows run of 5b5ea5f7 had later requests' lines before an earlier one's)."""
    import itertools
    import threading
    import time

    ticks = itertools.count()

    def slow_now():
        time.sleep(0.001)           # a time taken outside the lock would let another thread's line in between
        return f"{next(ticks):08d}"

    monkeypatch.setattr(case, "_now", slow_now)

    def worker():
        for _ in range(10):
            case.append(tmp_path, {"event": "gui", "at": slow_now()}, stamp="at")

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    lines = [json.loads(line) for line in (tmp_path / case.RECORD).read_text(encoding="utf-8").splitlines()]
    assert [line["seq"] for line in lines] == list(range(60))
    assert [line["at"] for line in lines] == sorted(line["at"] for line in lines)
    assert case.verify(tmp_path)["problems"] == []


class _FakeMsvcrt:
    LK_LOCK, LK_NBLCK, LK_UNLCK = 1, 2, 0

    def __init__(self, busy):
        self.busy, self.calls = busy, []

    def locking(self, fd, mode, length):
        self.calls.append(mode)
        if mode == self.LK_NBLCK and self.busy:
            self.busy -= 1
            raise OSError(errno.EACCES, "Permission denied")        # as the C runtime says of a lock another holds


def test_on_windows_a_busy_lock_is_retried_at_once_not_each_second(tmp_path, monkeypatch):
    """msvcrt's LK_LOCK sleeps a second between tries; the lock polls LK_NBLCK every 10 ms instead."""
    import sys

    fake = _FakeMsvcrt(busy=3)
    monkeypatch.setitem(sys.modules, "msvcrt", fake)
    monkeypatch.setattr(sys, "platform", "win32")
    slept: list = []                        # what is waited between tries, not how long this machine took
    monkeypatch.setattr(case.time, "sleep", slept.append)
    with open(tmp_path / "f", "a+b") as fh:
        case._lock(fh)
        assert fh.tell() == case.WINDOWS_LOCK_AT
    assert fake.calls == [fake.LK_NBLCK] * 4
    assert slept == [case.LOCK_POLL] * 3 and case.LOCK_POLL <= 0.05


def test_on_windows_a_lock_held_too_long_is_an_error(tmp_path, monkeypatch):
    import sys

    fake = _FakeMsvcrt(busy=10 ** 9)
    monkeypatch.setitem(sys.modules, "msvcrt", fake)
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(case, "LOCK_WAIT", 0.05)
    with open(tmp_path / "f", "a+b") as fh, pytest.raises(TimeoutError, match="another cdexp has held the case's record") as raised:
        case._lock(fh)
    assert "does not give locks" not in str(raised.value)


def test_the_records_lock_is_let_go_before_its_file_is_closed(tmp_path):
    from cdexp import proclock

    with open(tmp_path / "f", "a+b") as fh, open(tmp_path / "f", "a+b") as other:
        case._lock(fh)
        assert proclock.try_hold(other) is False
        case._unlock(fh)
        assert proclock.try_hold(other) is True
        proclock.release(other)


@pytest.mark.parametrize("number, winerror", [(errno.EACCES, 5), (errno.EINVAL, 1)])
def test_on_windows_a_share_that_gives_no_locks_is_said_at_once(tmp_path, monkeypatch, number, winerror):
    """Every refusal was taken for a lock that another cdexp holds, and the case folder waited its 60 seconds for it."""
    import sys

    from cdexp import crterror

    kept, tried = [33], []

    def locking(_fd, _mode, _length):
        tried.append(1)
        kept[0] = winerror
        raise OSError(number, "refused")

    monkeypatch.setitem(sys.modules, "msvcrt", argparse.Namespace(LK_NBLCK=2, LK_UNLCK=0, locking=locking))
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(crterror, "_doserrno", lambda: lambda: kept)
    monkeypatch.setattr(case.time, "sleep", lambda _seconds: pytest.fail("it waited"))
    with open(tmp_path / "f", "a+b") as fh, pytest.raises(OSError, match="does not give locks") as raised:
        case._lock(fh)
    assert raised.value.errno == number and tried == [1]


def test_a_gui_job_that_outlives_its_case_still_ends_in_that_cases_record(env):
    """A case closed from a terminal while a GUI job of it runs: the job's end goes into that case's record, marked
    after_case_closed, rather than nowhere (before 2026-12-03 it had no end, and case report listed it as not ended).
    Another case open by then is not written to."""
    first = env / "case-a"
    case.open_case(cli.CONFIG, first, "26-0100", None)
    start = case.record_gui_start(cli.CONFIG, "export", "d", "0", {}, lambda m: None)
    case.close_case(cli.CONFIG)
    other = env / "case-b"
    case.open_case(cli.CONFIG, other, "26-0101", None)
    case.record_gui_job_end(cli.CONFIG, start, "7", "export", "done", "Exported 3 of 3 file(s)", 1.0, 2.0,
                            lambda m: None)
    ended = lines(first)[-1]
    assert ended["event"] == "gui job ended" and ended["after_case_closed"] is True
    assert ended["start_seq"] == start[1] and ended["case"] == "26-0100" and ended["job"] == "7"
    assert case.verify(first)["problems"] == []                    # still one unbroken chain
    assert not [e for e in lines(other) if e["event"] == "gui job ended"]
    case.close_case(cli.CONFIG)


def test_notes_and_bookmarks_are_chained_into_the_record(env, capsys, fat_image):
    """`case note` and `case bookmark` put the examiner's notes and bookmarked entries in the record: chained like
    every line, so a note changed later shows (`case verify`), and listed in order by `case notes`. A bookmark
    keeps where the entry is and what it was (size, times, the SHA-256 with --hash); the disk's source as every line
    keeps one."""
    import hashlib

    folder = env / "case-n"
    run(capsys, "add", "t", str(fat_image))
    with pytest.raises(SystemExit, match="no case is open"):
        cli.main(["case", "note", "before the case"])
    run(capsys, "case", "open", str(folder), "--name", "26-0050")
    run(capsys, "case", "note", "Started on the FAT stick.\nSecond line.")
    name = next(n for n in run(capsys, "ls", "t", "/Windows/System32").out.split() if n.lower() == "hello.txt")
    run(capsys, "case", "bookmark", "t", f"/Windows/System32/{name}", "--hash", "--note", "the greeting")
    run(capsys, "case", "bookmark", "t", "/Windows")
    with pytest.raises(SystemExit, match="only a file's contents"):
        cli.main(["case", "bookmark", "t", "/Windows", "--hash"])
    with pytest.raises(SystemExit, match="empty note"):
        cli.main(["case", "note", "  "])

    noted = case.noted(folder)
    assert [entry["event"] for entry in noted] == ["note", "bookmark", "bookmark"]
    assert noted[0]["text"] == "Started on the FAT stick.\nSecond line." and noted[0]["case"] == "26-0050"
    item = noted[1]["item"]
    assert item["path"] == f"/Windows/System32/{name}" and item["kind"] == "file" and item["size"] == 15
    assert item["sha256"] == hashlib.sha256(b"hello from fat\n").hexdigest()
    assert item["fs"] == "fat" and item["times_local"] is True and item["times_ns"]["mtime"] > 0
    assert item["disk"] == "t" and noted[1]["text"] == "the greeting"
    assert noted[2]["item"]["kind"] == "dir" and "sha256" not in noted[2]["item"] and "text" not in noted[2]
    assert all(line["seq"] > noted[0]["seq"] for line in noted[1:])

    shown = run(capsys, "case", "notes").out
    assert "Started on the FAT stick." in shown and "    Second line." in shown
    assert f"bookmark t -v 0 /Windows/System32/{name}  sha256 {item['sha256']}" in shown
    assert json.loads(run(capsys, "case", "notes", "--json").out) == noted

    record = folder / case.RECORD             # a note changed afterwards breaks the chain
    text = record.read_text(encoding="utf-8")
    record.write_text(text.replace("Second line.", "Third line."), encoding="utf-8")
    assert case.verify(folder)["problems"]


def test_a_bookmarks_source_keeps_no_token(env, capsys, fat_image, range_server):
    """A bookmark of a disk given by URL keeps its host and file name, never its query (a SAS token)."""
    folder = env / "case-u"
    url = range_server(fat_image)
    run(capsys, "case", "open", str(folder))
    run(capsys, "case", "bookmark", url, "/Windows")
    (bookmark,) = case.noted(folder)
    assert "SECRET" not in json.dumps(bookmark) and "127.0.0.1" in bookmark["item"]["disk"]


def test_a_note_too_long_is_refused(env, capsys):
    run(capsys, "case", "open", str(env / "case-l"))
    with pytest.raises(SystemExit, match="at most"):
        cli.main(["case", "note", "x" * (case.MAX_NOTE + 1)])
    assert case.noted(env / "case-l") == []


def test_notes_from_an_edited_record_print_no_terminal_controls(env, capsys):
    """`case notes DIR` reads a record anyone could have edited: no field of it reaches the terminal as a control
    sequence (the time, the line number, the examiner, the bookmark's source, volume, path and hash alike)."""
    folder = env / "case-e"
    folder.mkdir()
    esc = "\x1b]0;owned\x07"
    line = {"seq": 0, "prev": case.GENESIS, "event": "bookmark", "at": esc, "examiner": esc, "text": esc,
            "item": {"disk": esc, "volume": esc, "path": esc, "sha256": esc}}
    (folder / case.RECORD).write_text(json.dumps(line) + "\n", encoding="utf-8")
    shown = run(capsys, "case", "notes", str(folder)).out
    assert "\x1b" not in shown and "\x07" not in shown and shown.count("owned") == 7


def test_a_line_written_by_an_agent_says_so(env, capsys):
    """written_by (from the API, as the MCP server sends it) is recorded on the line and shown by `case notes`:
    the record's examiner is the account the line was written from, not necessarily who wrote it. Absent for the
    examiner's own lines; anything but printable text of at most 200 characters is refused."""
    folder = env / "case-w"
    run(capsys, "case", "open", str(folder))
    run(capsys, "case", "note", "mine")
    case.add_note(cli.CONFIG, "from an agent", written_by="an AI agent through the cdexp MCP server")
    for bad in ("", " ", "x" * 201, "a\nb", "\x1b]0;x\x07", 5):
        with pytest.raises(SystemExit, match="written_by must be"):
            case.add_note(cli.CONFIG, "refused", written_by=bad)
    mine, agent = case.noted(folder)
    assert "written_by" not in mine and agent["written_by"] == "an AI agent through the cdexp MCP server"
    shown = run(capsys, "case", "notes").out
    assert "written by an AI agent through the cdexp MCP server" in shown and shown.count("written by") == 1


def test_verify_gives_the_whole_records_sha384_beside_the_last_hash(tmp_path):
    """SHA-384 beside SHA-256 (the owner's go-ahead, 2026-12-11): verify, and so case close and the case report, give
    the record file's SHA-384 from the same read; the chain stays SHA-256."""
    import hashlib

    from cdexp import case

    record = tmp_path / case.RECORD
    case.append(tmp_path, {"event": "test", "at": None}, stamp="at")
    case.append(tmp_path, {"event": "test", "at": None}, stamp="at")
    check = case.verify(tmp_path)
    assert check["record_sha384"] == hashlib.sha384(record.read_bytes()).hexdigest() and not check["problems"]
    assert len(check["last_hash"]) == 64


@pytest.mark.parametrize("seq", [True, 1.0, "1"])
def test_a_seq_cdexp_never_writes_is_not_a_record_line(tmp_path, seq):
    """The engineering review's D-212 (2026-12-15): verify and append read seq with int(), which takes true, 1.0 and
    "1" alike. A line chained right but with such a seq was taken for line 1; it is not a record line now, and a
    record ending in one is not appended to (as any other line cdexp did not write)."""
    case.append(tmp_path, {"event": "command", "command": "ls"})
    path = tmp_path / case.RECORD
    first = path.read_bytes().rstrip(b"\n")
    path.write_bytes(first + b"\n" + json.dumps({"seq": seq, "prev": case.line_hash(first), "event": "x"}).encode()
                     + b"\n")
    assert case.verify(tmp_path)["problems"] == ["line 2: not a record line"]
    with pytest.raises(ValueError, match="not a record line"):
        case.append(tmp_path, {"event": "command", "command": "ls"})
    good = json.dumps({"seq": 1, "prev": case.line_hash(first), "event": "x"}).encode()
    path.write_bytes(first + b"\n" + good + b"\n")
    assert case.verify(tmp_path)["problems"] == []
