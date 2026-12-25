"""A source that stops answering: a cancel is heard while a read is tried again, whoever asked for the work is told after
the first try that fails, and what was asked for ahead of the read costs no round of tries of its own."""

import gc
import json
import threading
import time
import types
import weakref

import pytest

from cdexp import account, blob, index
from cdexp.gui import jobs
from test_account import FILE, NAMES, _fail, _far, _run, source  # noqa: F401 (a fixture)
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

LONG = 3600         # a wait that only a cancel ends: a test whose cancel is not heard fails at wait_job's own limit


def _gone_after(source, name):
    """The source gives nothing from the first request on for a part of `name` that listing the archive did not read."""
    at = source.at[name] + (3 << 19)

    def before(first, last):
        if first <= at <= last:
            source.gone = True
    source.before = before


def _grep(server, label):
    return server.json("POST", vol_url("far", label, "analysis/grep"), {"text": ["needle"]}, expect=202)["job"]["id"]


def _status(server, job, when):
    """The job's status, the first for which `when` holds."""
    for _ in range(3000):
        status = next(j for j in server.json("GET", "/api/jobs") if j["id"] == job)
        if when(status) or status["status"] != "running":
            return status
        threading.Event().wait(0.02)
    raise AssertionError(f"not seen: {status}")


def _cancelled(server, source, label, job):
    """Cancel `job`, whose source is gone from f3.txt on: it ends as cancelled, with its rows, and asks for nothing more."""
    asked = len(source.asked)
    said = server.json("POST", f"/api/jobs/{job}/cancel", {})
    if said["status"] == "running":         # (it can have ended before the answer was made)
        assert said["cancel_requested"] is True and said["message"].endswith("Cancelling") and "source_trying" not in said
    done = server.wait_job(job)
    assert done["status"] == "cancelled" and "cancel_requested" not in done and "source_trying" not in done
    assert len(source.asked) == asked
    assert done["message"].startswith("Cancelled. ") and "Cancelling" not in done["message"]
    assert done["read_failures"] == len(done["failed_reads"]) == 1 and done["source_failures"] == {"reads": 1, "files": 1, "paths": ["/f3.txt"]}
    page = server.json("GET", f"/api/jobs/{job}/result")
    assert done["partial_rows"] == len(page["rows"]) == 3 and page["summary"]["cancelled"] is True
    assert any(note.startswith("INCOMPLETE: 1 file was not read") for note in page["summary"]["notes"])
    # the same open disk serves the next job
    source.gone, source.before = False, lambda first, last: None
    again = server.wait_job(_grep(server, label))
    assert again["status"] == "done" and again["result"]["rows"] == len(NAMES) and "source_failures" not in again


def test_a_cancel_ends_the_wait_between_two_tries(source, env, server, monkeypatch):
    label = _far(server, source)
    _gone_after(source, "f3.txt")
    monkeypatch.setattr(blob, "STATUS_WAITS", (0, LONG, LONG, LONG))
    job = _grep(server, label)
    status = _status(server, job, lambda s: "up to 3 times more" in s.get("source_trying", ""))
    assert status["status"] == "running" and "cancel_requested" not in status and "source_waiting" not in status
    monkeypatch.setattr(blob, "STATUS_WAITS", (0, 0, 0, 0))
    _cancelled(server, source, label, job)


def test_a_cancel_ends_the_wait_for_an_outage(source, env, server, monkeypatch):
    label = _far(server, source)
    _gone_after(source, "f3.txt")
    monkeypatch.setattr(blob, "PATIENT_WAITS", (LONG,))
    job = _grep(server, label)
    status = _status(server, job, lambda s: "source_waiting" in s)
    assert "source_trying" not in status                    # one word at a time
    _cancelled(server, source, label, job)


def test_a_cancel_comes_before_the_next_try_and_before_the_question(source, env, server, monkeypatch):
    """The cancel comes with the second try of the read, or with its last: no third, and no question to the source."""
    monkeypatch.setattr(blob, "PATIENT_WAITS", ())
    label = _far(server, source)
    for tries in (2, blob.RETRIES):
        source.asked.clear()
        _gone_after(source, "f3.txt")
        gone, failed = source.before, []

        def before(first, last):
            gone(first, last)
            if source.gone:
                failed.append((first, last))
                if len(failed) == 1 + tries:            # (one was asked for ahead)
                    for one in server.json("GET", "/api/jobs"):
                        if one["status"] == "running":
                            server.json("POST", f"/api/jobs/{one['id']}/cancel", {})
        source.before = before
        done = server.wait_job(_grep(server, label))
        assert done["status"] == "cancelled" and len(failed) == 1 + tries
        assert done["read_failures"] == 1 and done["source_failures"]["paths"] == ["/f3.txt"]
        assert "stopped" not in done["source_failures"] and done["partial_rows"] == 3
        source.gone, source.before = False, lambda first, last: None


def test_a_cancel_leaves_a_request_the_source_does_not_answer(source, env, server, monkeypatch):
    label = _far(server, source)
    _gone_after(source, "f3.txt")
    monkeypatch.setattr(blob, "TIMEOUT", (LONG, LONG))
    gone, held, left = source.before, threading.Event(), threading.Event()

    def before(first, last):
        gone(first, last)
        if source.gone and len([1 for asked in source.asked if asked[1] >= source.at["f3.txt"]]) == 3:
            left.set()                      # the second try of the read: nothing comes back
            held.wait(LONG)
    source.before = before
    source.asked.clear()
    try:
        job = _grep(server, label)
        assert left.wait(60)
        _cancelled(server, source, label, job)      # and the next job reads the same open disk, while that one is still out
    finally:
        held.set()


def test_a_cancel_leaves_a_request_and_its_connection(source):
    """The answer that still comes would else be taken for that of the next request. The audit log has the request."""
    far = blob.RemoteDisk(source.url, memory_pages=64)
    far.audit = types.SimpleNamespace(write=lambda line: logged.append(json.loads(line)), closed=True)
    cancel, held, logged = threading.Event(), threading.Event(), []

    def before(first, last):
        cancel.set()
        held.wait(LONG)
    source.before, session = before, far._session
    try:
        with account.asked_by(account.Asker(cancel)), pytest.raises(account.Cancelled) as ended:
            far.read(8)
        assert ended.value.unanswered is None and far._session is not session
        assert [(line["method"], line["status"]) for line in logged] == [("GET", None)]
        source.before = lambda first, last: None
        assert far.read(8) == source.data[:8]
    finally:
        held.set()


def test_a_cancel_comes_before_the_question_of_any_source():
    """A network share's file, or an EBS snapshot, which make no request of blob's own."""
    cancel, asked = threading.Event(), []
    share = types.SimpleNamespace(answers=lambda: asked.append(1) or True)
    run = account.Account(stops=True)
    with account.use(run), account.asked_by(account.Asker(cancel)):
        account.met(OSError("no answer"), share)
        assert asked == [1]
        cancel.set()
        with pytest.raises(account.Cancelled):
            account.met(OSError("no answer"), share)
    assert asked == [1] and run.reads == 2


def test_a_request_that_fails_on_its_own_thread_does_not_keep_the_disk(source):
    held = []

    def work(job):
        far = blob.RemoteDisk(source.url, memory_pages=64)
        held.append(weakref.ref(far))
        source.httpd.shutdown()
        source.httpd.server_close()             # refused from here on: an error of the library's, not an answer
        far._session.close()
        far.read(1)
    gc.collect()
    gc.disable()
    try:
        assert _job("analysis", work).status == "error" and held[0]() is None
    finally:
        gc.enable()


def test_the_job_says_what_failed_and_how_long_it_can_take(source, env, server, monkeypatch):
    label = _far(server, source)
    _gone_after(source, "f3.txt")
    said, real = [], account.Asker.say
    monkeypatch.setattr(account.Asker, "say", lambda self, *args, **more: (real(self, *args, **more), said.append(
        next(job for job in server.app.jobs.jobs.values() if job.asker is self).to_json())) and None)
    monkeypatch.setattr(blob, "PATIENT_WAITS", (0, 0))
    done = server.wait_job(_grep(server, label))
    assert done["status"] == "done" and done["source_failures"]["stopped_reason"] == "source-gone"
    assert "source_trying" not in done and "asked" not in done["message"]
    words = [status["source_trying"] for status in said]
    # the try ahead, each of the first round's but its last (the rounds after a wait have source_waiting), the question
    assert [w.partition(" (")[0].partition(";")[0] for w in words] == [
        "a request to the disk's source for what is read next failed"] + ["a request to the disk's source failed"] * 4 + [
        "a read of the disk got no answer"] + ["the disk's source was asked whether it is still there, and that failed"] * 4
    assert "(HTTP 503); it is made again, up to 4 times more, for at most about " in words[1] and "up to 1 time more" in words[4]
    assert "is asked whether it is still there, for at most about 4 minutes" in words[5]
    assert "127.0.0.1" not in str(words)
    for status in said:
        text = status["source_trying"]
        assert status["message"].endswith(text[0].upper() + text[1:]) and status["message"].startswith("searching 8 file")


def test_the_longest_it_can_take_counts_every_try_and_wait(monkeypatch):
    monkeypatch.setattr(blob, "STATUS_WAITS", (0.5, 2, 8, 30))
    assert blob._round() == 5 * (10 + 30) + 0.5 + 2 + 8 + 30        # no try outlasts its two timeouts
    assert [account.about(s) for s in (0.2, 90, 90.5, 240, 241)] == ["1 second", "90 seconds", "2 minutes", "4 minutes",
                                                                      "5 minutes"]


def test_a_command_says_it_on_stderr_and_not_too_often(source, capsys, monkeypatch):
    _gone_after(source, "f3.txt")
    status, out, err = _run(capsys, "grep", source.url, "--text", "needle", "--format", "csv")
    lines = [line for line in err.splitlines() if "at most about" in line]
    assert status == 3 and "f2.txt" in out and "f3.txt" not in out and "at most about" not in out
    assert len(lines) == 3 and "for what is read next failed (HTTP 503)" in lines[0]
    assert "a request to the disk's source failed (HTTP 503); it is made again, up to 4 times more" in lines[1]
    assert "now the disk's source is asked whether it is still there" in lines[2]
    told, now = [], [100.0]
    monkeypatch.setattr(account.time, "monotonic", lambda: now[0])
    asker = account.Asker(log=told.append)
    for at, sort in ((100, "a"), (101, "b"), (129, "a"), (130, "a"), (131, "a")):
        now[0] = at
        asker.say(f"{sort}{at}", sort)
        assert asker.text() == f"{sort}{at}"
    assert told == ["a100", "b101", "a130"]


def test_a_failed_read_costs_one_round_of_tries(source, capsys):
    """What was asked for ahead of it had one of its own: 82 seconds with a source that answers 503, not 40."""
    _gone_after(source, "f3.txt")
    source.asked.clear()
    _run(capsys, "grep", source.url, "--text", "needle", "--format", "csv")
    at = source.at["f3.txt"]
    failed = [n for n, (first, last) in enumerate(source.asked) if first < at + FILE and last >= at]
    # ahead, and the read (its page alone at once: no second favour); then the question, of an earlier block
    assert len(failed) == 1 + blob.RETRIES and len(source.asked) - failed[0] == 1 + 2 * blob.RETRIES


def test_a_bad_place_does_not_end_what_is_fetched_ahead(source):
    """A passing error of one request in hundreds left the rest of an index build's reads to be made one by one."""
    far = blob.RemoteDisk(source.url, memory_pages=512, workers=1)
    _fail(source, "f1.txt", "f4.txt")
    source.asked.clear()
    ranges = [(source.at[name], FILE - (128 << 10)) for name in NAMES]
    far.prefetch_ranges(ranges)
    assert len(source.asked) == len(NAMES)                  # each once
    _fail(source)
    source.asked.clear()
    for n, name in enumerate(NAMES):
        far.seek(source.at[name])
        far.read(8)
    assert len(source.asked) == 2                           # of the two alone


def test_a_source_that_is_gone_ends_what_is_fetched_ahead(source):
    """The first that fail show it: no request begins once some failed and others are out."""
    far = blob.RemoteDisk(source.url, memory_pages=64, workers=4)
    source.asked.clear()
    out, most = threading.Barrier(4), []

    def before(first, last):
        most.append(first)
        out.wait(30)                    # the four of them are out at once, and fail at once
        source.gone = True
    source.before = before
    spans = [(n * (256 << 10), 4096) for n in range(40)]
    assert far.prefetch_ranges(spans) == 0 and len(most) == len(source.asked) == 4
    source.before = lambda first, last: None                # and a caller that has a word to say of it hears of it (cp)
    with blob.FAILED_REQUESTS.apart(once=True), pytest.raises(blob.RemoteError, match="HTTP 503"):
        far.prefetch_ranges(spans)


def test_a_cancel_ends_the_wait_for_what_another_reads(source):
    far = blob.RemoteDisk(source.url, memory_pages=64)
    far._inflight[0] = threading.Event()                    # another job's request, that does not end
    cancel = threading.Event()
    ended = []

    def read():
        with account.asked_by(account.Asker(cancel)):
            try:
                far.read(8)
            except account.Cancelled as exc:
                ended.append(exc.unanswered)
    thread = threading.Thread(target=read, daemon=True)
    thread.start()
    cancel.set()
    thread.join(30)
    assert ended == [None]
    del far._inflight[0]
    assert far.read(8) == source.data[:8]


def _job(kind, work):
    job = jobs.JobManager().start(kind, "x", work)
    while job.finished is None:
        time.sleep(0.01)
    return job


@pytest.mark.parametrize("then", ["nothing", "an error", "an exit"])
def test_a_cancel_that_was_made_something_else_of_still_ends_the_job(then):
    """A library in C makes an error of its own of what a read raises, or takes the read for empty."""
    def work(job):
        job.cancel_requested.set()
        try:
            account.check_cancelled()
        except account.Cancelled:
            pass
        if then == "an error":
            raise ValueError("cannot read block")
        if then == "an exit":
            raise SystemExit("no such file")
        return "whole"
    job = _job("analysis", work)
    assert job.status == "cancelled" and "whole" not in job.message


def test_a_job_that_was_whole_before_its_cancel_was_heard_is_done():
    job = _job("analysis", lambda job: job.cancel_requested.set() or "whole")
    assert (job.status, job.message) == ("done", "whole") and "cancel_requested" not in job.to_json()


def test_a_job_that_cannot_be_cancelled_is_not():
    """`aws open` and its like: their cancel does nothing, as before."""
    def work(job):
        job.cancel_requested.set()
        account.check_cancelled()
        assert "cancel_requested" not in job.to_json()
        return "opened"
    job = _job("aws", work)
    assert (job.status, job.message) == ("done", "opened")


def test_an_index_made_of_reads_a_cancel_ended_takes_no_ones_place(source, tmp_path, monkeypatch):
    far = blob.RemoteDisk(source.url)
    from cdexp import disk

    volume = next(v for v in disk.volumes(far) if v.fs_type)
    index.build_index(volume, far, tmp_path / "ix", log=lambda m: None).db.close()
    was = (tmp_path / "ix").read_bytes()
    real = index._build_optical

    def swallowing(*args):
        info = real(*args)
        cancel.set()
        try:
            account.check_cancelled()
        except account.Cancelled:
            pass
        return info
    monkeypatch.setattr(index, "_build_optical", swallowing)
    cancel = threading.Event()
    with account.asked_by(account.Asker(cancel)), pytest.raises(account.Cancelled):
        index.build_index(volume, far, tmp_path / "ix", log=lambda m: None)
    assert (tmp_path / "ix").read_bytes() == was


def test_a_cancel_ends_the_wait_before_a_folder_is_asked_for_again():
    cancel = threading.Event()
    waits = []

    class Waits(account.Asker):
        def wait(self, seconds):
            waits.append(seconds)
            cancel.set()
    asked = []

    def read():
        asked.append(1)
        raise blob.RemoteError("no answer")
    with account.asked_by(Waits(cancel)), pytest.raises(account.Cancelled):
        index.retry_remote(read)
    assert len(asked) == 1 and waits == [index.DIR_RETRY_WAITS[0]]


def test_an_export_cancelled_while_its_source_is_gone(source, env, server, tmp_path, monkeypatch):
    """The file being copied is not left behind looking like the file."""
    label = _far(server, source)
    source.bad = [(source.at["f2.txt"] + (1 << 20), 1 << 60)]
    monkeypatch.setattr(blob, "STATUS_WAITS", (LONG,) * 4)
    out = tmp_path / "out"
    job = server.json("POST", vol_url("far", label, "export"), {"paths": [f"/{name}" for name in NAMES], "output": str(out)},
                      expect=202)["job"]["id"]
    _status(server, job, lambda s: "it is made again" in s.get("source_trying", ""))
    server.json("POST", f"/api/jobs/{job}/cancel", {})
    done = server.wait_job(job)
    assert done["status"] == "cancelled" and done["read_failures"] == 1, done
    assert sorted(p.name for p in out.iterdir()) == ["cdexp-manifest.csv", "f0.txt", "f1.txt"]
