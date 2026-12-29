"""What a run asked of the disk's source and how that went (cdexp/sourcereads.py): beside each output, in a job, and in the
examination record. The counts are held against what the server itself was asked."""

import json
import os
import threading
import types
from datetime import datetime

import pytest

from cdexp import account, blob, cli, sourcereads
from test_account import NAMES, _fail, _far, _run, source  # noqa: F401 (a fixture)
from test_ebs import BLOCK, SNAP, StubEbs, _disk, image  # noqa: F401 (a fixture)
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

GREP = ("--text", "needle", "--format", "csv")


def _beside(path):
    return json.loads(path.with_name(path.name + ".provenance.json").read_text(encoding="utf-8")).get("source_reads")


def _grep(source, capsys, tmp_path):
    source.asked.clear()
    out = tmp_path / "hits.csv"
    status, _, err = _run(capsys, "grep", source.url, *GREP, "-o", str(out))
    return status, err, _beside(out)


def test_what_was_asked_is_counted_as_the_server_has_it(source, capsys, tmp_path):
    status, err, said = _grep(source, capsys, tmp_path)
    assert status == 0 and "warning" not in err
    assert said["all_answered"] is True and said["changed"] is False and said["failed_tries"] == 0
    heads = said["requests"] - len(source.asked)
    assert 1 <= heads <= 3 and source.asked                             # (each time the disk is opened: a HEAD, no bytes)
    assert said["bytes"] == sum(last - first + 1 for first, last in source.asked) > 0
    assert said["version"] == "strong" and said["local_files"] == 0
    first, last = (datetime.fromisoformat(said[key].replace("Z", "+00:00")) for key in ("first", "last"))
    assert first <= last and abs(datetime.now(first.tzinfo) - last).total_seconds() < 60
    assert said["pages_read_before"] > 0 and said["pages_from_cache"] == 0      # the index build, a command before it


def test_what_the_cache_gave_is_said(source, capsys, tmp_path):
    _grep(source, capsys, tmp_path)
    sourcereads._tags.clear()                                           # as another process would find the cache
    status, _, said = _grep(source, capsys, tmp_path)
    assert status == 0 and not source.asked and said["bytes"] == 0 and said["all_answered"] is True
    assert said["pages_from_cache"] >= len(NAMES) and said["pages_read_before"] == 0


def test_a_try_that_failed_is_counted_also_where_the_next_was_answered(source, capsys, tmp_path):
    failed = []

    def before(first, last):
        source.gone = len(failed) < 2 and first <= source.at["f3.txt"] + (3 << 19) <= last
        if source.gone:
            failed.append(first)
    source.before = before
    status, _, said = _grep(source, capsys, tmp_path)
    assert status == 0 and len(failed) == 2
    assert said["failed_tries"] == 2 and said["all_answered"] is True


def test_a_read_that_was_not_answered(source, capsys, tmp_path):
    _fail(source, "f3.txt")
    asked = []
    source.before = lambda first, last: asked.append(any(first < end and start <= last for start, end in source.bad))
    status, _, said = _grep(source, capsys, tmp_path)
    assert status == 3 and said["all_answered"] is False and said["failed_tries"] == sum(asked) > blob.RETRIES


@pytest.mark.parametrize("status", (206, 412))
def test_a_remote_file_that_changed(source, status):
    """The answer has another ETag, or the server says 412 to a request that names the version opened (If-Match)."""
    with account.use(account.Account()) as run:
        far = blob.RemoteDisk(source.url)
        try:
            far.etag_header = '"another"'                       # the version that was there when it was opened
            whole = far._sent

            def sent(*args, **options):
                answer = whole(*args, **options)
                answer.headers["ETag"], answer.status_code = '"one"', status
                return answer
            far._sent = sent
            with pytest.raises(blob.RemoteError, match="changed since it was opened"):
                far.pread(512, 0)
        finally:
            far.close()
    assert run.asked.summary(run)["changed"] is True


def test_a_local_image_that_changed_is_said(env, capsys, tmp_path, monkeypatch):
    path = tmp_path / "disk.tar"
    import tarfile

    (tmp_path / "a.txt").write_text("needle", encoding="utf-8")
    with tarfile.open(path, "w") as tar:
        tar.add(tmp_path / "a.txt", "a.txt")
    out = tmp_path / "hits.csv"
    status, _, err = _run(capsys, "grep", str(path), *GREP, "-o", str(out))
    said = _beside(out)
    assert status == 0 and sourcereads.CHANGED not in err
    assert said["local_files"] == 1 and said["changed"] is False and said["version"] is None and said["requests"] == 0
    from cdexp import ops

    run = ops.run_grep

    def written(*args, **kwargs):
        result = run(*args, **kwargs)
        rows = list(result.rows)
        result.rows = rows
        os.utime(path, ns=(1, 1_000_000_000))                   # another program wrote to it
        return result
    monkeypatch.setattr(ops, "run_grep", written)
    status, _, err = _run(capsys, "grep", str(path), *GREP, "-o", str(out))
    assert status == 0 and f"warning: {sourcereads.CHANGED}" in err and _beside(out)["changed"] is True


def test_a_local_image_that_cannot_be_looked_at_again(tmp_path):
    path = tmp_path / "disk.img"
    path.write_bytes(bytes(512))
    version = blob.local_version(path, os.stat(path))
    run = account.Account()
    with account.use(run):
        sourcereads.using(types.SimpleNamespace(cdexp_sources=[version, None, "0123456789abcdef", lambda: "x"]))
    assert run.asked.files == {version} and run.asked.summary(run)["changed"] is False
    path.unlink()
    assert run.asked.summary(run)["changed"] is None            # not known, and not "no"
    run.stopped_reason = account.GONE
    path.write_bytes(bytes(1024))
    assert run.asked.summary(run)["changed"] is None            # a share that is gone is not asked


def test_a_run_that_used_no_disk_has_no_record():
    run = account.Account()
    assert run.asked.summary(run) is None and sourcereads.of_command() is None


def test_runs_in_a_run(tmp_path):
    """What an analysis asked for is the command's too; a page asked for by one run is from before for the next."""
    tags, command = sourcereads.Tags(), account.Account()
    with account.use(command):
        first = account.Account(outer=command)
        with account.use(first):
            tags.fetched(5000, 2, sourcereads.latest())
            sourcereads.answered(100, blob.WEAK, 50.0)
            tags.given(5000, blob.WEAK)
        second = account.Account(outer=command)
        with account.use(second):
            tags.given(5001, blob.WEAK)
            tags.given(5002, blob.STRONG)
            sourcereads.answered(10, blob.STRONG, 40.0)
            assert sourcereads.of_command()["bytes"] == 110
    assert (first.asked.earlier, first.asked.kept) == (0, 0)
    assert (second.asked.earlier, second.asked.kept) == (1, 1)
    assert (command.asked.earlier, command.asked.kept) == (0, 1)        # it asked for the first two itself
    whole = command.asked.summary(command)
    assert whole["requests"] == 2 and whole["version"] == "weak"
    assert whole["first"] == "1970-01-01T00:00:40Z" and whole["last"] == "1970-01-01T00:00:50Z"
    assert second.asked.summary(second)["version"] == "weak"


def test_threads_count_in_one_run():
    run = account.Account()

    def work():
        for _ in range(2000):
            sourcereads.answered(1, blob.STRONG, 1.0)
    with account.use(run):
        threads = [threading.Thread(target=account.handed(work)) for _ in range(8)]
        for one in threads:
            one.start()
        for one in threads:
            one.join()
    assert run.asked.requests == run.asked.bytes == 16_000


def test_a_job_and_its_output_have_it(source, env, server):
    label = _far(server, source)
    source.asked.clear()
    done = server.wait_job(server.json("POST", vol_url("far", label, "analysis/grep"), {"text": ["needle"]}, expect=202)["job"]["id"])
    said = done["source_reads"]
    assert said["all_answered"] is True and said["changed"] is False
    assert said["bytes"] == sum(last - first + 1 for first, last in source.asked) > 0
    assert server.json("GET", f"/api/jobs/{done['id']}/result/provenance?format=csv")["source_reads"] == said


def test_a_job_whose_image_changed_says_so(env, server, tmp_path):
    import gzip
    from pathlib import Path

    path = tmp_path / "disk.img"
    path.write_bytes(gzip.decompress((Path(__file__).parent / "fixtures" / "ufs1.img.gz").read_bytes()))
    cli.main(["add", "near", str(path)])
    label = next(v["label"] for v in server.json("GET", "/api/disks/near")["volumes"] if v["fs_type"])
    done = server.wait_job(server.json("POST", vol_url("near", label, "index"), {}, expect=202)["job"]["id"])
    assert done["source_reads"]["local_files"] == 1 and done["source_reads"]["changed"] is False
    done = server.wait_job(server.json("POST", vol_url("near", label, "analysis/grep"), {"text": ["x"]}, expect=202)["job"]["id"])
    summary = server.json("GET", f"/api/jobs/{done['id']}/result")["summary"]
    assert "source_changed" not in summary and sourcereads.CHANGED_NOTE not in summary["notes"]
    before, rows = summary["notes"], done["message"]
    problems = [(v["label"], v["indexed"], v.get("problems")) for v in server.json("GET", "/api/disks/near")["volumes"]]
    os.utime(path, ns=(1, 1_000_000_000))
    done = server.wait_job(server.json("POST", vol_url("near", label, "analysis/grep"), {"text": ["x"]}, expect=202)["job"]["id"])
    assert done["status"] == "done" and done["source_reads"]["changed"] is True
    assert done["message"].endswith(sourcereads.CHANGED[1:])
    # it searched the index in use, not an empty one by the name that the changed file's index would have
    assert not rows.startswith("0 row") and done["message"].startswith(rows.split(";")[0])
    assert problems == [(v["label"], v["indexed"], v.get("problems")) for v in server.json("GET", "/api/disks/near")["volumes"]]
    for status in ("done", "cancelled"):            # who opens the results alone sees it, also those of a cancelled job
        job = server.app.jobs.get(done["id"])
        job.status, server.app.analyses.results[done["id"]].partial = status, status == "cancelled"
        for _ in range(2):                          # a second page does not say it twice
            summary = server.json("GET", f"/api/jobs/{done['id']}/result")["summary"]
            assert summary["source_changed"] is True and summary["notes"] == [sourcereads.CHANGED_NOTE, *before]


def test_the_examination_record_has_it(source, capsys, tmp_path):
    cli.main(["case", "open", str(tmp_path / "case"), "--name", "one"])
    _run(capsys, "grep", source.url, *GREP)
    _run(capsys, "sources")
    lines = [json.loads(line) for path in (tmp_path / "case").rglob("*.jsonl")
             for line in path.read_text(encoding="utf-8").splitlines()]
    ended = {one["command"]: one for one in lines if one.get("event") == "command"}
    assert ended["grep"]["source_reads"]["all_answered"] is True and "source_reads" not in ended["sources"]


def test_snapshot_blocks_are_counted(image, tmp_path):
    stub = StubEbs(image)
    with account.use(account.Account()) as run:
        with _disk(stub, tmp_path) as far:
            lists = stub.calls["list_snapshot_blocks"]
            far.pread(3 * BLOCK, stub.blocks[0] * BLOCK)
        assert run.asked.requests == lists + stub.calls["get_snapshot_block"]
        assert run.asked.bytes == stub.calls["get_snapshot_block"] * BLOCK > 0
        assert run.asked.failed_tries == run.asked.kept == 0
        stub.corrupt = next(b for b in reversed(stub.blocks))
        with _disk(stub, tmp_path / "other") as far, pytest.raises(blob.RemoteError, match="SHA-256"):
            far.pread(512, stub.corrupt * BLOCK)
        assert run.asked.failed_tries == 1


def test_the_index_in_use_stays_so_when_the_image_changes(env, server, tmp_path):
    """A local image's index is named by the size and time of the file: a job of the GUI looked for it by the name of the
    changed file, made an empty one there and searched that, and the volume list lost the index's problems (2026-12-29)."""
    import gzip
    import json
    import sqlite3
    from pathlib import Path

    from cdexp.gui.analysis import GuiSession

    path = tmp_path / "disk.img"
    path.write_bytes(gzip.decompress((Path(__file__).parent / "fixtures" / "ufs1.img.gz").read_bytes()))
    cli.main(["add", "near", str(path)])
    label = next(v["label"] for v in server.json("GET", "/api/disks/near")["volumes"] if v["fs_type"])
    server.wait_job(server.json("POST", vol_url("near", label, "index"), {}, expect=202)["job"]["id"])
    state = server.app.library.disk("near").volume(label)
    used = state.index_file()
    with sqlite3.connect(used) as db:
        db.execute("INSERT OR REPLACE INTO meta VALUES ('problems', ?)", (json.dumps(["a problem of the index"]),))
    db.close()
    server.json("GET", vol_url("near", label, "ls?path=/"))             # it is open now
    os.utime(path, ns=(1, 1_000_000_000))
    assert state.index_path != used and state.index_file() == used

    def problems():
        return next(v for v in server.json("GET", "/api/disks/near")["volumes"] if v["label"] == label).get("problems")

    assert problems() == ["a problem of the index"]
    session = GuiSession(state)
    try:
        assert session.index.path == used == session.index_path         # beside it are those of the disk's other volumes
    finally:
        session.close()
    assert not state.index_path.exists()                                # and nothing was made by the other name

    def search():
        response, raw = server.request("POST", vol_url("near", label, "analysis/grep"), {"text": ["x"]})
        if response.status != 202:
            return json.loads(raw)["code"], 0
        done = server.wait_job(json.loads(raw)["job"]["id"])
        rows = server.json("GET", f"/api/jobs/{done['id']}/result")["total"] if done["status"] == "done" else 0
        return done["status"] if rows else done["message"], rows

    # who is told that the volume is indexed can use the index, and who is told that it is not can build it: no circle
    assert server.json("POST", vol_url("near", label, "index"), {}, expect=202) == {"job": None, "indexed": True}
    assert search() == ("done", 100)
    held = state.index
    held.path = tmp_path / "gone"       # as if its file was deleted, which Windows refuses while it is open
    assert state.index is held and search() == ("not_indexed", 0) and not held.path.exists()
    done = server.wait_job(server.json("POST", vol_url("near", label, "index"), {}, expect=202)["job"]["id"])
    assert done["status"] == "done" and state.index_file() == state.index_path != used and search() == ("done", 100)
    with sqlite3.connect(state.index_file()) as db:                     # one that is not whole
        server.json("GET", vol_url("near", label, "ls?path=/"))
        db.execute("DELETE FROM meta")
    db.close()
    said, rows = search()
    assert not rows and "is not whole: build it again (rebuild)" in said
    done = server.wait_job(server.json("POST", vol_url("near", label, "index"), {"rebuild": True}, expect=202)["job"]["id"])
    assert done["status"] == "done" and search() == ("done", 100)
