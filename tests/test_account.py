"""What the disk's source did not give a run (cdexp/account.py): said, counted, and the run stopped when it is gone."""

import contextlib
import errno
import http.server
import io
import json
import re
import tarfile
import threading
import types

import pytest

from cdexp import account, blob, cli, disk, files, index, ops, unread
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

FILE = 2 << 20          # each on its own megabytes: a request that fails takes what it was reading ahead with it
NAMES = [f"f{n}.txt" for n in range(8)]


class Source:
    """A web server of one file. `bad`: a request for any byte of these ranges is answered 503; `gone`: every one."""

    def __init__(self, data: bytes):
        self.data, self.bad, self.gone, self.asked = data, [], False, []
        self.after = None       # (byte, change): the change is made once that byte was asked for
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
                failing = source.gone or any(first < end and start <= last for start, end in source.bad)
                data = b"" if failing else source.data[first:last + 1]
                self.send_response(503 if failing else 206)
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
        status = exc.code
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
    assert len(set(failed)) == 1                    # one place was asked for in vain, and then only the earlier one


def test_a_run_goes_on_past_bad_places(source, capsys):
    _fail(source, "f1.txt", "f2.txt", "f4.txt", "f5.txt")
    status, out, err = _run(capsys, "grep", source.url, "--text", "needle", "--format", "csv")
    assert status == 3 and "f3.txt" in out and "f7.txt" in out
    assert "4 files were not read because the source did not answer: /f1.txt, /f2.txt, /f4.txt and 1 more" in err


def test_three_files_in_a_row_end_the_run(source, capsys):
    _fail(source, "f1.txt", "f2.txt", "f3.txt")
    status, out, err = _run(capsys, "grep", source.url, "--text", "needle", "--format", "csv")
    assert status == 3 and "f0.txt" in out and "f7.txt" not in out
    assert "3 files in a row could not be read" in err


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
        path.rename(tmp_path / "y.img")
        assert not fh.answers()


def test_an_ebs_snapshot_is_asked_for_a_block_it_gave():
    from cdexp import ebs

    asked = []
    far = ebs.EbsSnapshotDisk.__new__(ebs.EbsSnapshotDisk)
    far.store = far.audit = None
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


def test_a_bad_place_among_what_is_fetched_ahead_costs_nothing(source):
    """It ended the analysis (index-slack's $MFT, a packet capture) before one byte that could be read was read."""
    far = blob.RemoteDisk(source.url, memory_pages=256)
    _fail(source, "f1.txt")
    run, before = account.Account(stops=True), blob.FAILED_REQUESTS.count
    with account.use(run):
        assert far.prefetch_ranges([(source.at["f1.txt"], FILE), (source.at["f5.txt"], 4096)]) == 0
    assert run.reads == 0 and blob.FAILED_REQUESTS.count == before
    far.seek(source.at["f5.txt"])
    assert far.read(8) == b"needle 5"
    with blob.FAILED_REQUESTS.apart(), pytest.raises(blob.RemoteError):      # for a caller that says so (cp)
        far.prefetch_ranges([(source.at["f1.txt"], FILE)])
