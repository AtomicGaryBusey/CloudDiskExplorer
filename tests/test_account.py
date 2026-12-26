"""What the disk's source did not give a run (cdexp/account.py): said, counted, and the run stopped when it is gone."""

import contextlib
import errno
import gc
import http.server
import io
import json
import re
import sys
import tarfile
import threading
import types
import weakref

import pytest

from cdexp import account, blob, cli, disk, files, index, ops, unread
from cdexp.gui import jobs
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

FILE = 2 << 20          # each on its own megabytes: a request that fails takes what it was reading ahead with it
NAMES = [f"f{n}.txt" for n in range(8)]


class Source:
    """A web server of one file. `bad`: a request for any byte of these ranges is answered 503; `gone`: every one."""

    def __init__(self, data: bytes):
        self.data, self.bad, self.gone, self.asked = data, [], False, []
        self.after = None       # (byte, change): the change is made once that byte was asked for
        self.before = lambda first, last: None      # called with each request, before it is answered
        source = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_HEAD(self):
                self.send_response(200)
                self.send_header("Content-Length", str(len(source.data)))
                self.send_header("ETag", '"one"')
                self.end_headers()

            def do_GET(self):
                first, last = map(int, re.match(r"bytes=(\d+)-(\d+)", self.headers["Range"]).groups())
                source.asked.append((first, last))
                source.before(first, last)
                failing = source.gone or any(first < end and start <= last for start, end in source.bad)
                data = b"" if failing else source.data[first:last + 1]
                self.send_response(503 if failing else 206)
                self.send_header("Content-Range", f"bytes {first}-{last}/{len(source.data)}")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                if source.after and first <= source.after[0] <= last:
                    source.after[1]()

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/disk.tar"


@pytest.fixture
def source(env, monkeypatch):
    monkeypatch.setattr(blob, "STATUS_WAITS", (0, 0, 0, 0))
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for n, name in enumerate(NAMES):
            info = tarfile.TarInfo(name)
            info.size = FILE
            tar.addfile(info, io.BytesIO((b"needle %d\n" % n).ljust(FILE, b".")))
    made = Source(out.getvalue())
    made.at = {name: made.data.index(b"needle %d\n" % n) for n, name in enumerate(NAMES)}
    cli.main(["ls", made.url])              # the index is built, and kept
    try:
        yield made
    finally:
        made.httpd.shutdown()
        made.httpd.server_close()


def _fail(source, *names):
    source.bad = [(source.at[name] + (1 << 20), source.at[name] + (1 << 20) + 512) for name in names]


def _run(capsys, *args):
    """(the exit status, the rows, stderr) of a command."""
    capsys.readouterr()
    status = 0
    try:
        cli.main([*args])
    except SystemExit as exc:
        status = exc.code if isinstance(exc.code, int) else 1        # (words: what Python makes of them)
        print(exc.code if isinstance(exc.code, str) else "", end="", file=sys.stderr)
    said = capsys.readouterr()
    return status, said.out, said.err


def test_a_run_whose_every_read_was_answered_says_nothing(source, capsys):
    status, whole, err = _run(capsys, "grep", source.url, "--text", "needle", "--format", "csv")
    assert status == 0 and all(name in whole for name in NAMES) and "INCOMPLETE" not in err


def test_a_file_the_source_did_not_give_is_named(source, capsys, tmp_path):
    _fail(source, "f3.txt")
    out = tmp_path / "hits.csv"
    status, _, err = _run(capsys, "grep", source.url, "--text", "needle", "--format", "csv", "-o", str(out))
    rows = out.read_text(encoding="utf-8")
    assert status == account.EXIT_STATUS == 3
    assert [name for name in NAMES if name in rows] == [name for name in NAMES if name != "f3.txt"]     # it went on
    said = "INCOMPLETE: 1 file was not read because the source did not answer: /f3.txt. Run it again"
    notes = [line for line in err.splitlines() if said in line]
    assert len(notes) == 2 and err.rstrip().endswith(notes[-1])         # a note, and said last of all
    beside = json.loads((tmp_path / "hits.csv.provenance.json").read_text(encoding="utf-8"))
    assert beside["source_failures"] == {"reads": 1, "files": 1, "paths": ["/f3.txt"]}


def test_a_source_that_is_gone_ends_the_run_and_the_rows_before_are_kept(source, capsys):
    """Every read after it would wait out its retries: with thousands of files, days of them."""
    def gone():
        source.gone = True
    source.after = (source.at["f2.txt"] + (3 << 19), gone)     # past what building the index read
    source.asked.clear()
    status, out, err = _run(capsys, "grep", source.url, "--text", "needle", "--format", "csv")
    assert status == 3 and "f1.txt" in out and "f4.txt" not in out
    notes = [line for line in err.splitlines() if "INCOMPLETE: " in line]
    assert len(notes) == 2 and all("The source is gone" in line for line in notes)      # the note, and the last line
    failed = [asked for asked in source.asked if asked[0] > source.at["f3.txt"] - 4096]
    assert len({first for first, _ in failed}) == 1     # one place was asked for in vain, and then only the earlier one


def test_a_run_goes_on_past_bad_places(source, capsys):
    _fail(source, "f1.txt", "f2.txt", "f4.txt", "f5.txt")
    status, out, err = _run(capsys, "grep", source.url, "--text", "needle", "--format", "csv")
    assert status == 3 and "f3.txt" in out and "f7.txt" in out
    assert "4 files were not read because the source did not answer: /f1.txt, /f2.txt, /f4.txt and 1 more" in err


def test_files_in_a_row_end_the_run(source, capsys, monkeypatch):
    assert account.MAX_IN_A_ROW == 25
    _fail(source, *(f"f{n}.txt" for n in range(1, 6)))
    status, out, err = _run(capsys, "grep", source.url, "--text", "needle", "--format", "csv")
    assert status == 3 and "f0.txt" in out and "f7.txt" in out          # a damaged part of a source that is there
    said = [line for line in err.splitlines() if line.endswith("in a row could not be read; the source answers")]
    assert [line.split()[0] for line in said] == ["3", "4", "5"]         # as it happens
    monkeypatch.setattr(account, "MAX_IN_A_ROW", 5)
    status, out, err = _run(capsys, "grep", source.url, "--text", "needle", "--format", "csv")
    assert status == 3 and "f0.txt" in out and "f7.txt" not in out
    assert "5 files in a row could not be read" in err and "what comes after was not looked at" in err


def test_the_gui_says_it_first_in_the_summary_the_notes_and_the_job(source, env, server):
    server.json("POST", "/api/disks", {"name": "far", "url": source.url}, expect=201)
    label = server.json("GET", "/api/disks/far")["volumes"][0]["label"]
    server.json("GET", vol_url("far", label, "ls"))
    _fail(source, "f3.txt")
    waits, blob.PATIENT_WAITS = blob.PATIENT_WAITS, ()
    try:
        job = server.json("POST", vol_url("far", label, "analysis/grep"), {"text": ["needle"]}, expect=202)["job"]
        job = server.wait_job(job["id"])
    finally:
        blob.PATIENT_WAITS = waits
    assert job["status"] == "done"
    assert job["source_failures"] == {"reads": 1, "files": 1, "paths": ["/f3.txt"]}
    page = server.json("GET", f"/api/jobs/{job['id']}/result")
    assert page["summary"]["source_failures"] == job["source_failures"]
    assert page["summary"]["notes"][0].startswith("INCOMPLETE: 1 file was not read")


def _attempts(source, name):
    """How often the place of `name` that is not given was asked for."""
    at = source.at[name] + (1 << 20)
    return sum(1 for first, last in source.asked if first < at + 512 and at <= last)


def test_only_the_first_files_in_a_row_are_waited_for(source, env, server, monkeypatch):
    """25 files in a row, each waited for as an outage is, were three hours of a job."""
    monkeypatch.setattr(blob, "PATIENT_WAITS", (0, 0, 0, 0))
    server.json("POST", "/api/disks", {"name": "far", "url": source.url}, expect=201)
    label = server.json("GET", "/api/disks/far")["volumes"][0]["label"]
    server.json("GET", vol_url("far", label, "ls"))
    bad = [1, 2, 3, 4, 5, 7]                # f6.txt is read well
    _fail(source, *(f"f{n}.txt" for n in bad))
    # fetched ahead of the read; and read alone at once, that one again after each wait
    short, patient = 1 + blob.RETRIES, 1 + blob.RETRIES * (len(blob.PATIENT_WAITS) + 1)
    for _ in range(2):                      # the next job starts anew
        source.asked.clear()
        job = server.json("POST", vol_url("far", label, "analysis/grep"), {"text": ["needle"]}, expect=202)["job"]
        job = server.wait_job(job["id"])
        assert [_attempts(source, f"f{n}.txt") for n in bad] == [patient] * 3 + [short] * 2 + [patient]
        assert job["status"] == "done" and job["source_failures"]["files"] == 6
        assert job["source_failures"]["paths"] == [f"/f{n}.txt" for n in bad]
        assert "in a row could not be read" not in job["message"]
        notes = server.json("GET", f"/api/jobs/{job['id']}/result")["summary"]["notes"]
        assert any("6 read(s)" in note and "but 2, for files that came after others" in note for note in notes)


class File:
    """An open file on `disk`."""

    def __init__(self, disk, at):
        self.disk, self.at = disk, at

    def read(self):
        self.disk.seek(self.at)
        return self.disk.read(512)


def _read(run, far, source, name):
    fh = File(far, source.at[name] + (1 << 20))
    run.opened(fh, name)
    with contextlib.suppress(OSError):
        return fh.read()


def test_files_in_a_row_are_of_one_run_and_said_while_they_last(source, monkeypatch):
    monkeypatch.setattr(blob, "PATIENT_WAITS", (0, 0))
    _fail(source, "f0.txt", "f1.txt", "f2.txt", "f3.txt", "f4.txt")
    short, patient = 1 + blob.RETRIES, 1 + blob.RETRIES * 3
    said, job = [], jobs.Job("1", "analysis", "grep")
    job.account.log = said.append
    job.update("4 of 8 files")
    far, other = (blob.RemoteDisk(source.url, page=65536, readahead=1 << 17, memory_pages=64) for _ in range(2))
    run = account.Account(stops=True, outer=job.account)
    messages = []
    with account.use(run), blob.FAILED_REQUESTS.counted(patient=True):
        far.seek(0)
        far.read(1)
        for name in ("f0.txt", "f1.txt", "f2.txt"):
            messages.append(job.to_json()["message"])
            _read(run, far, source, name)
        messages.append(job.to_json()["message"])
        source.asked.clear()
        _read(run, far, source, "f3.txt")
        assert _attempts(source, "f3.txt") == short

        def another():                      # at the same time
            two = account.Account(stops=True)
            with account.use(two), blob.FAILED_REQUESTS.counted(patient=True):
                other.seek(0)
                other.read(1)
                _read(two, other, source, "f4.txt")
        source.asked.clear()
        thread = threading.Thread(target=another)
        thread.start()
        thread.join()
        assert _attempts(source, "f4.txt") == patient
        far.seek(source.at["f4.txt"] + (1 << 20))       # a read for no file is waited for: more can rest on it
        source.asked.clear()
        with pytest.raises(blob.RemoteError):
            far.read(1)
        assert _attempts(source, "f4.txt") == patient
        messages.append(job.to_json()["message"])
        assert _read(run, far, source, "f5.txt") and _read(run, far, source, "f6.txt")
        messages.append(job.to_json()["message"])
    three, four = (f"{n} files in a row could not be read; the source answers" for n in (3, 4))
    line = "4 of 8 files"
    assert messages == [line] * 3 + [f"{line}. {three}", f"{line}. {four}", line] and said == [three, four]


class Failing(blob.LocalDisk):
    """A local image whose share does not answer for some of it, or at all."""

    bad, there = (), True

    def read(self, n=-1):
        return self._given(self._some, n)

    def _some(self, n):
        at = self.tell()
        if not self.there or any(at < end and start < at + (n if n >= 0 else self.size) for start, end in self.bad):
            raise OSError(errno.ESTALE, "Stale file handle")
        return io.FileIO.read(self, n)

    def answers(self):
        return self.there


@pytest.fixture
def failing(tmp_path):
    path = tmp_path / "disk.img"
    path.write_bytes(bytes(1 << 20))
    with Failing(str(path)) as fh:
        yield fh


def _result(rows, notes=()):
    return ops.Result("test", [("n", "n")], rows, {}, notes=list(notes))


def test_there_is_none_after_a_read_in_vain_is_the_sources_error(failing):
    @account.analysis
    def run():
        try:
            disk.SubFile(failing, 0, 4096).read(512)
        except OSError:
            pass
        raise SystemExit("this volume has no change journal")

    with pytest.raises(SystemExit):
        run()
    failing.bad = [(0, 512)]
    with pytest.raises(OSError, match="Stale file handle") as raised:
        run()
    assert isinstance(raised.value.__cause__, SystemExit)


@pytest.mark.parametrize("in_rows", [False, True])
def test_what_ended_a_run_after_a_read_in_vain_is_said_too(failing, in_rows):
    """A file is passed over, and then a table of another one is damaged: the source's error is raised, and the damage,
    which reading again would not mend, is not lost with it."""
    def reads():
        with contextlib.suppress(OSError):
            disk.SubFile(failing, 0, 4096).read(512)
        raise ValueError("table 7 of /b.db is damaged\x1b[2J")

    def rows():
        yield {"n": 1}
        reads()

    @account.analysis
    def run():
        return _result(rows()) if in_rows else reads()

    failing.bad = [(0, 512)]
    command = account.Account()
    with account.use(command), pytest.raises(OSError, match="Stale file handle"):
        list(run().rows)
    assert command.summary()["later_error"].startswith("ValueError: table 7 of /b.db is damaged")
    said = command.note(failed=True)
    assert "for want of them or for a reason of its own: ValueError: table 7 of /b.db is damaged" in said
    assert "\x1b" not in said and said.endswith("Run it again")


@pytest.mark.parametrize("ends", [SystemExit(1), None])
def test_the_sources_own_error_is_not_said_twice(failing, ends):
    @account.analysis
    def run():
        try:
            disk.SubFile(failing, 0, 4096).read(512)
        except OSError as exc:
            raise ends or ValueError("not a database") from exc

    failing.bad = [(0, 512)]
    command = account.Account()
    with account.use(command), pytest.raises(OSError, match="Stale file handle"):
        run()
    assert "later_error" not in command.summary() and "What then" not in command.note(failed=True)


def test_damage_is_no_failure_of_the_source(failing):
    class Damaged(Failing):
        def _some(self, n):
            raise OSError(errno.EIO, "Input/output error")

    with Damaged(failing.name) as fh:
        @account.analysis
        def run():
            with contextlib.suppress(OSError):
                disk.SubFile(fh, 0, 4096).read(512)
            return _result([])
        assert "source_failures" not in run().summary


def test_a_read_made_again_and_answered_is_no_loss(failing, monkeypatch):
    monkeypatch.setattr(index, "DIR_RETRY_WAITS", (0, 0))
    tries = []

    def read():
        tries.append(1)
        failing.bad = [(0, 512)] if len(tries) < 3 else ()
        return disk.SubFile(failing, 0, 4096).read(512)

    @account.analysis
    def run():
        index.retry_remote(read)
        return _result([])
    assert "source_failures" not in run().summary and len(tries) == 3


def test_what_is_read_ahead_in_vain_is_no_loss(source, monkeypatch):
    from cdexp.archive.stream import Prefetcher

    far = blob.RemoteDisk(source.url, memory_pages=64)
    source.gone = True
    before = blob.FAILED_REQUESTS.count
    run = account.Account(stops=True)
    with account.use(run):
        Prefetcher(far).need(0, 1 << 20)
    assert run.reads == 0 and blob.FAILED_REQUESTS.count == before


def test_the_question_whether_the_source_is_there_passes_every_cache(source):
    far = blob.RemoteDisk(source.url, memory_pages=64)
    far.seek(source.at["f1.txt"])
    far.read(100)
    source.asked.clear()
    assert far.answers() and len(source.asked) == 1
    first, last = source.asked[0]
    assert first <= source.at["f1.txt"] and last - first < 512
    source.gone = True
    assert not far.answers()


def test_a_local_file_answers_while_it_can_be_opened(tmp_path):
    path = tmp_path / "x.img"
    path.write_bytes(b"x" * 4096)
    with blob.LocalDisk(str(path)) as fh:
        assert fh.answers()
    assert fh.answers()                 # asked by name: Windows lets nobody move a file that is held open
    path.rename(tmp_path / "y.img")
    assert not fh.answers()


def test_an_ebs_snapshot_is_asked_for_a_block_it_gave():
    from cdexp import ebs

    asked = []
    far = ebs.EbsSnapshotDisk.__new__(ebs.EbsSnapshotDisk)
    far.store = far.audit = None
    far.page = 1
    far._answered, far._tokens = 7, {3: "t", 7: "u"}
    far._token = far._tokens.__getitem__
    far._check_block = lambda index, reply, data: None

    def call(operation, **kwargs):
        asked.append((operation, kwargs["BlockIndex"]))
        if far.gone:
            raise blob.RemoteError("no")
        return {"BlockData": io.BytesIO(b"x")}
    far._call, far.gone = call, False
    assert far.answers()
    far.gone, far._answered = True, (0, 511)        # none given yet: the first it lists
    assert not far.answers()
    assert asked == [("get_snapshot_block", 7), ("get_snapshot_block", 3)]


def test_a_failure_keeps_its_own_status(source, capsys, monkeypatch):
    """1 (an analysis that failed, files not copied) says more than 3."""
    _fail(source, "f3.txt")
    real = ops.run_grep

    def fails(*args):
        list(real(*args).rows)
        raise SystemExit(1)
    monkeypatch.setattr(ops, "run_grep", fails)
    status, _, err = _run(capsys, "grep", source.url, "--text", "needle")
    assert status == 1 and "INCOMPLETE" in err


def test_the_file_is_the_one_being_read_not_the_one_opened_last(failing):
    volume = types.SimpleNamespace(fs_type="other", fs=types.SimpleNamespace(get=lambda path: types.SimpleNamespace(
        open=lambda: disk.SubFile(failing, 0 if path == "/a" else 4096, 4096))))

    def entry(path):
        return {"path": path, "ref": None, "kind": "file", "size": 4096, "deleted": 0, "ntfs": None}

    @account.analysis
    def run():
        first, _, _ = files.open_entry(volume, entry("/a"))
        second, _, _ = files.open_entry(volume, entry("/b"))
        second.read(100)
        failing.bad = [(0, 512)]
        with contextlib.suppress(OSError):
            first.read(100)
        failing.bad = ()
        return _result([])
    assert run().summary["source_failures"]["paths"] == ["/a"]


def test_rows_found_before_the_source_went_are_kept_and_nothing_is_asked_after(failing):
    volume, asked = disk.SubFile(failing, 0, 1 << 20), []

    @account.analysis
    def run():
        def rows():
            for n in range(100):
                failing.there = n < 5
                asked.append(n)
                volume.seek(n * 512)
                try:
                    volume.read(512)
                except Exception:           # as analyses do, file by file
                    continue
                yield {"n": n}
        return _result(rows(), ["a note"])
    result = run()
    assert [row["n"] for row in result.rows] == [0, 1, 2, 3, 4] and asked[-1] == 5
    assert result.summary["source_failures"]["stopped"].startswith("The source is gone")
    assert result.notes[0].startswith("INCOMPLETE: 1 read of the disk got no answer") and result.notes[1] == "a note"


def test_every_analysis_keeps_an_account():
    names = [name for name in vars(ops) if name.startswith("run_")]
    assert len(names) > 60 and all(hasattr(getattr(ops, name), "__wrapped__") for name in names)


def test_no_account_no_cost(failing):
    failing.bad = [(0, 512)]
    with pytest.raises(OSError):
        disk.SubFile(failing, 0, 4096).read(512)
    assert account.current() is None and unread.unanswered(OSError(errno.EIO, "x")) is None


def test_a_read_made_again_and_answered_is_no_loss_to_the_block_around_it():
    """unread.answered raised for a try that failed, though the next one was answered."""
    from cdexp import unread
    from cdexp.blob import RemoteError

    def ask(answers):
        with unread.answered():
            with account.made_again():
                for answer in answers:
                    if answer:
                        return answer
                    unread.met(RemoteError("HTTP 503"))
                raise RemoteError("HTTP 503")
    assert ask([None, "given"]) == "given"
    with pytest.raises(RemoteError):
        ask([None, None])


def _fails_at(failing, paths, stops=True, there=True):
    """An account that was told of a read in vain for each of `paths` (None: for no file)."""
    run = account.Account(stops=stops)
    failing.there = there
    with account.use(run), contextlib.suppress(account.Stopped):
        for path in paths:
            fh = disk.SubFile(failing, 0, 4096)
            failing.bad = [(0, 512)]
            if path is not None:
                run.opened(fh, path)
            Read(fh).read()
    return run


class Read:
    """A reader above the file, so that the file is found on the stack."""

    def __init__(self, fh):
        self.fh = fh

    def read(self):
        with contextlib.suppress(OSError):
            self.fh.read(512)


def test_files_and_structures_are_both_named(failing):
    run = _fails_at(failing, [None, "/a", None, "/b"])
    assert "2 files were not read because the source did not answer: /a, /b, and 2 other reads of the disk" in run.note()
    run = account.Account()
    for n in range(101):
        run.failed(OSError("x"), f"/{n}")
    assert "/2 and 98 more (source_failures lists the first 100 files only)" in run.note()
    assert len(run.summary()["paths"]) == 100 and run.summary()["files"] == 101


def test_the_reason_of_a_stop_is_a_word_too(failing):
    gone = _fails_at(failing, ["/a", "/b"], there=False)
    assert gone.summary()["stopped_reason"] == "source-gone" and gone.reads == 1
    row = _fails_at(failing, [f"/{n}" for n in range(30)])
    assert row.summary()["stopped_reason"] == "files-in-a-row" and row.reads == 25
    assert "stopped_reason" not in _fails_at(failing, ["/a"]).summary()


def test_a_stopped_run_with_no_row_is_not_an_empty_one(failing):
    failing.there = False

    @account.analysis
    def run():
        def rows():
            with contextlib.suppress(OSError):
                disk.SubFile(failing, 0, 4096).read(512)
            yield from ()
            result.summary["no_rows"] = "empty"
        result = _result(rows())
        return result
    result = run()
    assert list(result.rows) == [] and result.summary["no_rows"] == "not read"
    assert result.summary["source_failures"]["stopped_reason"] == "source-gone"


@pytest.mark.parametrize("ends, wanted", [(SystemExit("nothing of the kind on this volume"), 1), (RuntimeError("no"), 2)])
def test_a_command_that_failed_is_not_called_incomplete(source, capsys, monkeypatch, ends, wanted):
    _fail(source, "f3.txt")

    def fails(session, *args):
        fh, _, _ = files.open_entry(session.volume, session.entry("/f3.txt"))
        with contextlib.suppress(OSError):
            fh.read()
        raise ends
    monkeypatch.setattr(ops, "run_grep", fails)
    status, out, err = _run(capsys, "grep", source.url, "--text", "needle")
    assert status == wanted and not out and "INCOMPLETE" not in err
    assert "the disk's source did not answer for /f3.txt, which may be why this failed" in err


def _index_lacks(source, monkeypatch, *folders):
    """The volume's index, as if the source had not answered for `folders` when it was built."""
    found = {"unanswered_dirs": str(len(folders)), "unanswered_paths": json.dumps(folders),
             "unreadable_dirs": str(len(folders)), "unreadable_paths": json.dumps(dict.fromkeys(folders, "no answer"))}
    real = index.Index.meta
    monkeypatch.setattr(index.Index, "meta", lambda self: real(self) | found)


def test_what_a_short_index_leaves_out_is_said(source, capsys, tmp_path, monkeypatch):
    _index_lacks(source, monkeypatch, "/lost/deep")
    out = tmp_path / "hits.csv"
    status, _, err = _run(capsys, "grep", source.url, "--text", "needle", "--format", "csv", "-o", str(out))
    assert status == 3 and all(name in out.read_text(encoding="utf-8") for name in NAMES)
    beside = json.loads((tmp_path / "hits.csv.provenance.json").read_text(encoding="utf-8"))
    assert beside["source_failures"] == {"reads": 0, "files": 0, "paths": [], "index_folders": 1}
    last = err.splitlines()[-1]
    assert "INCOMPLETE: 1 folder of the volume was not read when its index was built" in last
    assert "Build the index again: cdexp index http://127.0.0.1" in last and "Run it again" not in last
    for command, wanted in ((("ls", source.url), 0), (("tree", source.url), 3), (("find", source.url, "*"), 3),
                            (("find", source.url, "*", "--under", "/other"), 0),
                            (("cp", source.url, "/f1.txt", "-o", str(tmp_path / "a")), 0),
                            (("cp", source.url, "-r", "/", "-o", str(tmp_path / "b")), 3)):
        status, _, err = _run(capsys, *command)
        assert status == wanted and ("INCOMPLETE" in err) == bool(wanted), command
    _index_lacks(source, monkeypatch, "/")
    assert _run(capsys, "ls", source.url)[0] == 3


def _manifest(folder):
    import csv

    with open(folder / "cdexp-manifest.csv", encoding="utf-8") as fh:
        return {row["path"]: (bool(row["sha256"]), row["output"] != "", row["notes"]) for row in csv.DictReader(fh)}


def test_a_copy_goes_on_past_a_bad_place(source, capsys, tmp_path, monkeypatch):
    _fail(source, "f3.txt")
    status, _, err = _run(capsys, "cp", source.url, "-r", "/", "-o", str(tmp_path / "a"))
    assert status == 3 and [path for path, row in _manifest(tmp_path / "a").items() if not row[0]] == ["/f3.txt"]
    real = cli.private.create

    def full(path):
        if str(path).endswith("f5.txt"):
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(path)
    monkeypatch.setattr(cli.private, "create", full)
    status, _, err = _run(capsys, "cp", source.url, "-r", "/", "-o", str(tmp_path / "b"))       # and one of its own
    assert status == 1 and [path for path, row in _manifest(tmp_path / "b").items() if not row[0]] == ["/f3.txt", "/f5.txt"]


def test_a_copy_stops_when_the_source_is_gone(source, capsys, tmp_path, monkeypatch):
    # one file after the other: what several requests ahead had fetched by then differed from run to run
    monkeypatch.setattr(files, "prefetch_entries", lambda *args, **kwargs: None)
    source.after = (source.at["f2.txt"] + (3 << 19), lambda: setattr(source, "gone", True))
    status, _, err = _run(capsys, "cp", source.url, *(f"/{name}" for name in NAMES), "-o", str(tmp_path / "c"))
    rows = _manifest(tmp_path / "c")
    assert status == 3 and list(rows) == [f"/{name}" for name in NAMES]
    left = [row for row in rows.values() if not row[0]]
    assert left and all(not output and note.startswith("NOT EXPORTED: ") for _, output, note in left)
    assert left[-1][2] == "NOT EXPORTED: not tried: the disk's source is gone" and "The source is gone" in err


def _far(server, source):
    server.json("POST", "/api/disks", {"name": "far", "url": source.url}, expect=201)
    label = server.json("GET", "/api/disks/far")["volumes"][0]["label"]
    server.json("GET", vol_url("far", label, "ls"))
    return label


def test_the_gui_export_names_the_files_it_did_not_reach(source, env, server, tmp_path):
    label = _far(server, source)
    source.gone = True
    job = server.json("POST", vol_url("far", label, "export"),
                      {"paths": [f"/{name}" for name in NAMES], "output": str(tmp_path / "out")}, expect=202)["job"]
    job = server.wait_job(job["id"])
    rows = _manifest(tmp_path / "out")
    assert list(rows) == [f"/{name}" for name in NAMES]
    lost = [row for row in rows.values() if not row[0]]
    assert lost and lost[-1][1:] == (False, "NOT EXPORTED: not tried: the disk's source is gone")
    assert job["status"] == "done" and f"Exported {8 - len(lost)} of 8 file(s)" in job["message"]
    assert "not tried: the disk's source is gone" in job["message"]
    assert job["source_failures"]["stopped_reason"] == "source-gone" and job["read_failures"] > 0
    assert not any(error.startswith("prefetch") for error in job["errors"])


@pytest.mark.parametrize("ends", ["error", "cancelled", "done"])
def test_a_job_says_what_its_source_did_not_give_however_it_ends(failing, ends):
    """`read_failures` too, though the read made no request (a share's), or was of a place known not to be given."""
    from cdexp.gui.jobs import JobManager

    def work(job):
        with contextlib.suppress(OSError):
            disk.SubFile(failing, 0, 4096).read(512)
        if ends == "error":
            raise ValueError("no")
        if ends == "cancelled":
            job.cancel_requested.set()
        job.check_cancelled()
    failing.bad = [(0, 512)]
    jobs = JobManager()
    job = jobs.start("analysis", "x", work)
    for thread in threading.enumerate():
        if thread.name == f"cdexp-job-{job.id}":
            thread.join(20)
    said = job.to_json()
    assert said["status"] == ends and said["read_failures"] == 1
    assert said["source_failures"] == {"reads": 1, "files": 0, "paths": []}


def test_a_report_for_people_has_the_note_too(failing):
    """CSV and JSON rows stay as they are."""
    @account.analysis
    def run(early):
        def rows():
            yield {"n": 1}
            disk.SubFile(failing, 0, 4096).read(512)

        def as_text(rows, summary):
            if early:
                yield "rows:\n"
            yield f"{len(list(rows))} row(s)\n"
            yield f"{summary['told at the end']}\n"
        return ops.Result("test", [("n", "n")], rows(), {"txt": as_text, "csv": lambda rows, _s: (str(r) for r in rows)})
    failing.bad, failing.there = [(0, 512)], False
    text = "".join(run(False).render("txt"))
    assert text.startswith("INCOMPLETE: 1 read of the disk") and text.endswith("1 row(s)\n")
    text = "".join(run(True).render("txt")).splitlines()
    assert text[:2] == ["rows:", text[1]] and any(line.startswith("INCOMPLETE: ") for line in text)
    assert "".join(run(False).render("csv")) == "{'n': 1}"


def test_a_failed_read_does_not_keep_the_disk(source, monkeypatch):
    """Its files stayed open until the next garbage collection, in a job for as long as the job was listed."""
    _fail(source, "f1.txt")
    held = []

    def fail():
        far = blob.RemoteDisk(source.url, memory_pages=64)
        held.append(weakref.ref(far))
        far.seek(source.at["f1.txt"] + (1 << 20))
        far.read(1)
    gc.collect()
    gc.disable()
    try:
        for budget in (None, 0):                # every try, and out of time after the first
            with contextlib.suppress(blob.RemoteError), blob.FAILED_REQUESTS.counted(patient=budget is not None,
                                                                                     budget=budget):
                fail()
            assert held.pop()() is None, budget

        def work(job):
            try:
                fail()
            except blob.RemoteError as exc:
                assert job.account.first is exc
        job = jobs.JobManager().start("analysis", "grep", work)
        while job.finished is None:
            threading.Event().wait(0.01)
        assert job.status == "done" and job.account.reads == 1 and held.pop()() is None
    finally:
        gc.enable()


def test_an_object_of_the_whole_is_not_made_of_a_part(failing):
    """journal --summary --format json ended with KeyError: 'report'."""
    def as_json(rows, summary):
        yield json.dumps({"rows": len(list(rows)), "told": summary["told at the end"]})

    @account.analysis
    def run():
        def rows():
            yield {"n": 1}
            disk.SubFile(failing, 0, 4096).read(512)
        return ops.Result("test", [("n", "n")], rows(), {"json": as_json})
    failing.bad = [(0, 512)]
    with pytest.raises(KeyError):           # a mistake in cdexp stays one
        "".join(ops.Result("test", [("n", "n")], [], {"json": as_json}).render("json"))
    failing.there = False
    with pytest.raises(OSError, match="Stale file handle"):
        "".join(run().render("json"))


def test_a_bad_place_among_what_is_fetched_ahead_costs_nothing(source):
    """It ended the analysis (index-slack's $MFT, a packet capture) before one byte that could be read was read."""
    far = blob.RemoteDisk(source.url, memory_pages=256)
    _fail(source, "f1.txt")
    run, before = account.Account(stops=True), blob.FAILED_REQUESTS.count
    with account.use(run):
        assert far.prefetch_ranges([(source.at["f1.txt"], FILE), (source.at["f5.txt"], 4096)]) == 1     # (a page)
    assert run.reads == 0 and blob.FAILED_REQUESTS.count == before
    source.asked.clear()
    far.seek(source.at["f5.txt"])
    assert far.read(8) == b"needle 5" and not source.asked          # the other was fetched
    with blob.FAILED_REQUESTS.apart(), pytest.raises(blob.RemoteError):      # for a caller that says so (cp)
        far.prefetch_ranges([(source.at["f1.txt"], FILE)])


def test_a_bad_place_read_ahead_does_not_take_the_page_before_it(source):
    """A read asks for up to 1 MiB: the 503 for one place in it was the answer for every page of it."""
    far = blob.RemoteDisk(source.url, page=65536, readahead=1 << 20, memory_pages=64)
    start = 4 * 65536
    source.bad, source.asked[:] = [(start + 5 * 65536, start + 5 * 65536 + 512)], []
    far.seek(start)
    assert far.read(5 * 65536) == source.data[start:start + 5 * 65536]
    assert len(source.asked) <= 2 * 5                   # once with what follows, once alone, for each page
    source.asked.clear()
    with pytest.raises(blob.RemoteError):
        far.read(1)
    assert len(source.asked) == 1 + blob.RETRIES        # one more request than before, and no wait for it
