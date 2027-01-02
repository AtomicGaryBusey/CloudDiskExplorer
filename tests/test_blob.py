import json
import os
import sys
import threading
import types
from pathlib import Path

import pytest

from cdexp import account
from cdexp.blob import RemoteDisk, redact


def test_redact_drops_sas():
    assert redact("https://a.blob.core.windows.net/c/d.vhd?sv=1&sig=SECRET") == "https://a.blob.core.windows.net/c/d.vhd"


def test_random_reads_match(tmp_path, range_server):
    data = os.urandom(5 * 1024 * 1024 + 777)
    image = tmp_path / "img"
    image.write_bytes(data)
    disk = RemoteDisk(range_server(image), cache_dir=tmp_path / "cache", page=64 * 1024, readahead=256 * 1024)
    for offset, length in [(0, 10), (262143, 3), (1_000_000, 300_000), (len(data) - 5, 100)]:
        disk.seek(offset)
        assert disk.read(length) == data[offset : offset + length]
    disk.close()


def test_cache_persists_and_audit_has_no_secret(tmp_path, range_server):
    image = tmp_path / "img"
    image.write_bytes(os.urandom(2 * 1024 * 1024))
    url = range_server(image)
    disk = RemoteDisk(url, cache_dir=tmp_path / "cache", page=64 * 1024, max_request=512 * 1024)
    disk.prefetch_ranges([(0, 2 * 1024 * 1024)])
    first = disk.stats.requests
    disk.close()

    again = RemoteDisk(url, cache_dir=tmp_path / "cache", page=64 * 1024)
    again.seek(0)
    assert again.read(2 * 1024 * 1024) == image.read_bytes()
    assert again.stats.requests == 1  # just the HEAD
    audit = (again.cache_path / "audit.jsonl").read_text(encoding="utf-8")
    again.close()
    assert first == 1 + 4  # HEAD + four 512 KiB runs
    assert "SECRET" not in audit
    assert "SECRET" not in (again.cache_path / "source.json").read_text(encoding="utf-8")
    lines = [json.loads(line) for line in audit.splitlines()]
    sessions = [line for line in lines if line.get("event") == "session"]
    assert len(sessions) == 2           # each opening names its build first (cdexp/build.py)
    assert all(s["version"].startswith("0.") and "libraries" in s for s in sessions)
    assert all("method" in line for line in lines if line.get("event") != "session")


def test_unwritten_chunks_are_not_fetched(tmp_path, range_server):
    image = tmp_path / "img"
    image.write_bytes(b"\x01" * (1024 * 1024))
    disk = RemoteDisk(range_server(image), page=64 * 1024)
    disk.allocated = [(0, 64 * 1024)]  # pretend only the first page was ever written
    disk.seek(512 * 1024)
    assert disk.read(16) == b"\x00" * 16
    assert disk.stats.requests == 1 and disk.stats.zero_pages == 1
    disk.seek(0)
    assert disk.read(4) == b"\x01" * 4


def test_scattered_reads_fetch_only_needed_pages(tmp_path, range_server):
    """Fragmented files: prefetching small scattered ranges must not pull whole megabytes."""
    image = tmp_path / "img"
    image.write_bytes(os.urandom(8 * 1024 * 1024))
    disk = RemoteDisk(range_server(image), page=64 * 1024)
    fragments = [(i * 1024 * 1024 + 1000, 4096) for i in range(8)]
    disk.prefetch_ranges(fragments)
    assert disk.stats.bytes == 8 * 64 * 1024  # one page per fragment
    data = image.read_bytes()
    for offset, length in fragments:
        disk.seek(offset)
        assert disk.read(length) == data[offset : offset + length]
    assert disk.stats.requests == 1 + 8


def test_legacy_chunk_cache_is_adopted(tmp_path, range_server):
    from cdexp.blob import PageStore

    image = tmp_path / "img"
    image.write_bytes(os.urandom(4 * 1024 * 1024))
    directory = tmp_path / "legacy"
    directory.mkdir()
    (directory / "source.json").write_text(json.dumps({"chunk": 1024 * 1024}), encoding="utf-8")
    (directory / "chunks.bitmap").write_bytes(bytes([0b0101]))  # chunks 0 and 2 present
    (directory / "chunks.bin").write_bytes(b"A" * (3 * 1024 * 1024))
    store = PageStore(directory, 4 * 1024 * 1024, 64 * 1024)
    assert all(store.has(p) for p in range(0, 16)) and not store.has(16) and store.has(32) and not store.has(48)
    store.close()


def test_connection_failures_are_described_in_words(monkeypatch):
    """A host that does not resolve, or refuses: a plain message, not urllib3's exception chain; no SAS in it."""
    import pytest

    from cdexp import blob

    monkeypatch.setattr(blob.time, "sleep", lambda _s: None)   # the retries' back-off
    with pytest.raises(blob.RemoteError) as raised:
        RemoteDisk("https://example.invalid/disk.vhd?sig=SECRET")
    assert "cannot resolve the host of the disk's source" in str(raised.value)
    assert raised.value.source == "https://example.invalid/disk.vhd"         # for the CLI's own error line
    assert "SECRET" not in str(raised.value) and "HTTPSConnectionPool" not in str(raised.value)
    assert "example.invalid" not in str(raised.value)
    with pytest.raises(blob.RemoteError, match="the disk's source refused the connection"):
        RemoteDisk("http://127.0.0.1:9/disk.vhd")


def _faulty_server(path, fault):
    """Serve `path` with Range support; fault(n, range) for the nth GET (from 1) returns None to answer normally, an
    HTTP status (with Retry-After: 1 for 429) to fail it, or "cut" to send half the body and close the connection."""
    import http.server
    import re
    import threading

    gets = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_HEAD(self):
            self.send_response(200)
            self.send_header("Content-Length", str(path.stat().st_size))
            self.end_headers()

        def do_GET(self):
            gets.append(self.headers.get("Range"))
            what = fault(len(gets), self.headers.get("Range"))
            start, end = map(int, re.match(r"bytes=(\d+)-(\d+)", self.headers["Range"]).groups())
            data = path.read_bytes()[start:end + 1]
            if isinstance(what, int):
                self.send_response(what)
                if what == 429:
                    self.send_header("Retry-After", "1")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {start}-{end}/*")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if what == "cut":
                self.wfile.write(data[:len(data) // 2])
                self.wfile.flush()
                self.connection.shutdown(2)
                return
            self.wfile.write(data)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}/disk.img", gets


def test_transient_failures_are_retried_and_a_cut_body_is_not_data(tmp_path, monkeypatch):
    """Throttling (429, waiting as long as its Retry-After says), a timeout (408), a failing gateway or server (502,
    503, 504) and a body cut short are each tried again; the bytes read are the image's."""
    from cdexp import blob

    waits = []
    monkeypatch.setattr(blob.time, "sleep", waits.append)
    data = os.urandom(3 * 1024 * 1024 + 5)
    image = tmp_path / "img"
    image.write_bytes(data)
    plan, faulted = [429, 408, 502, 503, "cut", 504], {}

    def fault(n, byte_range):   # the first attempt at each of six ranges fails, one way each; its retry succeeds
        if byte_range not in faulted and len(faulted) < len(plan):
            faulted[byte_range] = plan[len(faulted)]
            return faulted[byte_range]
        return None
    server, url, gets = _faulty_server(image, fault)
    try:
        disk = RemoteDisk(url, cache_dir=tmp_path / "cache", page=64 * 1024, readahead=256 * 1024)
        for offset, length in [(0, 300_000), (1_000_000, 1_500_000), (len(data) - 10, 10)]:
            disk.seek(offset)
            assert disk.read(length) == data[offset:offset + length]
        disk.close()
    finally:
        server.shutdown()
        server.server_close()
    assert list(faulted.values()) == plan and len(gets) >= len(faulted) * 2
    assert 1 in waits   # 429's Retry-After: 1, in place of the 0.5 s back-off


def test_a_lasting_failure_is_reported_after_the_retries(tmp_path, monkeypatch):
    import pytest

    from cdexp import blob

    waits = []
    monkeypatch.setattr(blob.time, "sleep", waits.append)
    image = tmp_path / "img"
    image.write_bytes(os.urandom(1024 * 1024))
    server, url, gets = _faulty_server(image, lambda n, r: 502)
    failed = blob.FAILED_REQUESTS.count
    try:
        disk = RemoteDisk(url, cache_dir=tmp_path / "cache", page=64 * 1024)
        with pytest.raises(blob.RemoteError, match="HTTP 502"):
            disk.read(4096)
    finally:
        server.shutdown()
        server.server_close()
    assert len(gets) == 1 + blob.RETRIES        # with what is read ahead, once; then the page alone
    # a server answering with errors is given about 40 s (archive.org's 500s outlasted the 7.5 s of before), and
    # the failure is counted, so a job that read past it says so
    assert waits == list(blob.STATUS_WAITS) and sum(waits) > 30
    assert blob.FAILED_REQUESTS.count == failed + 1


def test_cp_over_http_reports_a_file_it_could_not_read(tmp_path, monkeypatch, fat_image, capsys):
    """A source that stops answering part way through a copy: the file read before is kept and in the manifest, the
    one that failed is named, left out of the manifest and removed, and cp exits 3. (A run whose messages and exit
    status are thrown away, as `| tail -1` does, can look like a copy that skipped a file without a word.)"""
    import csv

    import pytest

    from cdexp import blob, cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.setattr(blob.time, "sleep", lambda _s: None)
    dead = []
    server, url, gets = _faulty_server(fat_image, lambda n, r: 500 if dead else None)
    out = tmp_path / "out"
    try:
        cli.main(["cat", url, "/Windows/System32/hello.txt"])   # indexed and read while the source answers: cached
        capsys.readouterr()
        dead.append(True)
        with pytest.raises(SystemExit) as exited:
            cli.main(["cp", url, "/Windows/System32/hello.txt", "/big.bin", "-o", str(out)])
    finally:
        server.shutdown()
        server.server_close()
    assert exited.value.code == 3         # nothing but the source stood in the way
    err = capsys.readouterr().err
    assert "! /big.bin: HTTP 500" in err and "the partial copy was removed" in err
    assert "warning: 1 file(s) failed" in err
    last = err.rstrip().splitlines()[-1]
    assert last.startswith("cdexp: warning: INCOMPLETE: 1 file was not read because the source did not answer: "
                           "/big.bin. The source is gone: ") and last.endswith("Run it again")
    with open(out / "cdexp-manifest.csv", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    # the manifest alone shows the export is incomplete: the failed file has a row, with no hash and no copy
    assert [r["path"] for r in rows] == ["/Windows/System32/hello.txt", "/big.bin"]
    assert rows[0]["sha256"] and not rows[0]["notes"].startswith("NOT EXPORTED")
    assert rows[1]["notes"].startswith("NOT EXPORTED: HTTP 500") and "partial copy was removed" in rows[1]["notes"]
    assert rows[1]["sha256"] == rows[1]["output"] == rows[1]["size"] == ""
    assert (out / "Windows" / "System32" / "hello.txt").read_text(encoding="utf-8") == "hello from fat\n"
    assert not (out / "big.bin").exists()


@pytest.mark.parametrize("command", [["cp", "/", "-r"], ["collect", "-t", "linux"]])
@pytest.mark.parametrize("comes_back", [False, True])
def test_a_prefetch_that_fails_does_not_end_a_copy(tmp_path, monkeypatch, capsys, command, comes_back):
    """The files are fetched ahead in one batch, and one place the source did not give ended cp and collect with status
    2 before a file was copied, with no row in the manifest. Each file is read on its own now: the one that cannot be
    has its row and the others are copied; and what was only fetched ahead in vain is not said to be missing."""
    import csv
    import io
    import tarfile

    from cdexp import blob, cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.setattr(blob, "STATUS_WAITS", (0, 0, 0, 0))
    disk, size = tmp_path / "disk.tar", 2 << 20
    with tarfile.open(disk, "w") as tar:
        for n in range(4):
            info = tarfile.TarInfo(f"var/log/f{n}.log")
            info.size = size
            tar.addfile(info, io.BytesIO((b"needle %d\n" % n).ljust(size, b".")))
    bad = disk.read_bytes().index(b"needle 2\n") + (1 << 20)
    failing, failed = [], []

    def fault(_n, wanted):
        first, last = map(int, wanted.removeprefix("bytes=").split("-"))
        if failing and first <= bad <= last and not (comes_back and len(failed) >= blob.RETRIES):
            failed.append(wanted)
            return 503
    server, url, _ = _faulty_server(disk, fault)
    status, out = 0, tmp_path / "out"
    try:
        cli.main(["ls", url])
        failing.append(True)
        capsys.readouterr()
        try:
            cli.main([command[0], url, *command[1:], "-o", str(out)])
        except SystemExit as exc:
            status = exc.code
    finally:
        server.shutdown()
        server.server_close()
    err = capsys.readouterr().err
    with open(out / "cdexp-manifest.csv", encoding="utf-8") as f:
        rows = {row["path"]: row for row in csv.DictReader(f)}
    assert len(failed) >= blob.RETRIES and "for what is read next failed (HTTP 503)" in err
    assert "prefetching failed" not in err              # the other files were fetched ahead
    assert list(rows) == [f"/var/log/f{n}.log" for n in range(4)]
    copied = [path for path, row in rows.items() if row["sha256"] and Path(row["output"]).stat().st_size == size]
    if comes_back:
        assert status == 0 and len(copied) == 4 and "INCOMPLETE" not in err and "failed after" not in err
    else:
        assert status == 3 and copied == [f"/var/log/f{n}.log" for n in (0, 1, 3)]
        assert rows["/var/log/f2.log"]["notes"].startswith("NOT EXPORTED: HTTP 503")
        assert "INCOMPLETE: 1 file was not read because the source did not answer: /var/log/f2.log" in err


def test_redact_drops_user_and_password():
    """A credential in the userinfo goes too (the MCP server's security scan)."""
    assert redact("https://user:pass@h.example/d.vhd?sig=x") == "https://h.example/d.vhd"
    assert redact("https://token@h.example:8443/d.vhd") == "https://h.example:8443/d.vhd"


def test_errors_name_a_source_by_host_and_file_only(monkeypatch):
    """The cdexp MCP server's round 23: a connection-reset error quoted a disk's whole source URL. A share link can
    carry its credential in the path, and a URL a user:password; neither reaches a message."""
    import pytest
    import requests

    from cdexp import blob

    assert blob.where("https://u:p@host.example/s/TOKENinPATH123/disk.E01?x=1") == "https://host.example/…/disk.E01"
    assert blob.where("https://host.example/disk.vhd") == "https://host.example/disk.vhd"
    assert blob.scrub("failed: https://alice:hunter2@host.example/a/b.vhd") == "failed: https://<redacted>@host.example/a/b.vhd"

    def reset(self, method, url, **kw):
        raise requests.ConnectionError(f"('Connection aborted.', ConnectionResetError(54, 'Connection reset by peer')) "
                                       f"url: {requests.utils.urlparse(url).path}")
    monkeypatch.setattr(requests.Session, "request", reset)
    monkeypatch.setattr(blob.time, "sleep", lambda _s: None)
    with pytest.raises(blob.RemoteError) as raised:
        RemoteDisk("https://alice:hunter2@share.example/s/TOKENinPATH123/evidence/disk.E01")
    text = str(raised.value)
    # the cdexp MCP server's eval round r1104: the message reaches row data, so it names neither host nor file either;
    # the exception carries them for the person running cdexp
    assert "the disk's source reset the connection" in text
    assert "share.example" not in text and "disk.E01" not in text
    assert "TOKENinPATH123" not in text and "hunter2" not in text and "alice" not in text
    assert raised.value.source == "https://share.example/…/disk.E01"


def test_redaction_does_not_depend_on_how_a_library_quoted_the_url(monkeypatch):
    """The commit security review of d6b5cf2: an exact-text replace missed a percent-encoded path, and the userinfo
    pattern stopped at the first "@" of a password holding one."""
    import pytest
    import requests

    from cdexp import blob

    assert blob.scrub("x https://al@ce:p@ss@host.example/a") == "x https://<redacted>@host.example/a"

    def reset(self, method, url, **kw):
        raise requests.ConnectionError(f"Max retries exceeded with url: /s/T%C3%B6KEN%20x/disk.E01 (Caused by "
                                       f"SomeError('boom') at https://share.example/s/T%C3%B6KEN%20x/disk.E01)")
    monkeypatch.setattr(requests.Session, "request", reset)
    monkeypatch.setattr(blob.time, "sleep", lambda _s: None)
    with pytest.raises(blob.RemoteError) as raised:
        RemoteDisk("https://share.example/s/TöKEN x/disk.E01")
    text = str(raised.value)
    assert "KEN" not in text and "disk.E01" not in text and "share.example" not in text
    assert raised.value.source == "https://share.example/…/disk.E01"


def test_a_gui_job_that_read_past_a_failed_request_says_so_first():
    """An analysis whose rows are read as they are stored, one of them past a request that failed after every retry:
    the job finishes, and leads its notes and its summary with the count (agents read a job with a buried "HTTP 500"
    note, which had left a hive out, as complete)."""
    import time as _time

    from cdexp import blob, ops
    from cdexp.gui.analysis import Analyses
    from cdexp.gui.jobs import JobManager
    from cdexp.gui.state import Library

    class App:
        jobs = JobManager()
        library = Library()

    def rows():
        yield {"n": 1}
        blob.FAILED_REQUESTS.add()          # as a RemoteDisk read does when it gives up
        yield {"n": 2}

    def build(job, log):
        return ops.Result("test", [("n", "n")], rows(), {}, notes=["/x/NTUSER.DAT: HTTP 500 from the server"])

    analyses = Analyses(App())
    job = App.jobs.jobs[analyses._run("Test", "test", "d", "0", build)["job"]["id"]]
    for _ in range(200):
        if job.status != "running":
            break
        _time.sleep(0.01)
    assert job.status == "done" and job.meta["read_failures"] == 1
    stored = analyses.results[job.id]
    assert stored.result.summary["read_failures"] == 1
    assert stored.result.notes[0].startswith("1 read(s) from the disk's source failed after every retry")
    assert job.message.startswith("2 row(s). 1 read(s) from the disk's source failed")


@pytest.mark.parametrize("lost", [0, 2])
def test_a_job_that_ends_without_a_result_says_its_reads_failed(lost):
    """An analysis that ends with "there is none" because it could not look: the job has read_failures, and its error
    says what the answer is worth; without a failed read, neither."""
    import time as _time

    from cdexp import blob
    from cdexp.gui.analysis import Analyses
    from cdexp.gui.jobs import JobManager
    from cdexp.gui.state import Library

    class App:
        jobs = JobManager()
        library = Library()

    def build(job, log):
        for _ in range(lost):
            blob.FAILED_REQUESTS.add()
        raise SystemExit("this volume has no change journal")

    job = App.jobs.jobs[Analyses(App())._run("Test", "test", "d", "0", build)["job"]["id"]]
    for _ in range(200):
        if job.status != "running":
            break
        _time.sleep(0.01)
    said = json.dumps(job.to_json())
    assert job.status == "error" and "this volume has no change journal" in said
    assert job.meta.get("read_failures") == (lost or None) and len(job.meta.get("failed_reads", ())) <= lost
    assert ("2 read(s) from the disk's source failed while it was looked for" in said) == bool(lost)


def test_a_rows_read_error_does_not_name_the_source(tmp_path, monkeypatch, capsys):
    """The cdexp MCP server's eval round r1104: exif rows' notes read "not read: HTTP 500 Internal Server Error from
    https://archive.org/.../001Win10.E14": row data, which goes into reports, named the host and the image's segment.
    The message says "the disk's source"; only the CLI's own error line adds the host and file name."""
    import pytest

    from cdexp import blob, cli

    path = tmp_path / "img"
    path.write_bytes(bytes(range(256)) * 64)
    server, url, gets = _faulty_server(path, lambda n, rng: 500)
    monkeypatch.setattr(blob, "STATUS_WAITS", (0, 0, 0, 0))
    monkeypatch.setattr(blob.time, "sleep", lambda _s: None)
    try:
        disk = RemoteDisk(url + "?sig=SECRET", cache_dir=None)
        with pytest.raises(blob.RemoteError) as raised:
            disk.seek(0)
            disk.read(100)
    finally:
        server.shutdown()
        server.server_close()
    assert str(raised.value).startswith("HTTP 500") and "from the disk's source" in str(raised.value)
    assert "127.0.0.1" not in str(raised.value) and "disk.img" not in str(raised.value)
    assert raised.value.source.endswith("/disk.img") and "SECRET" not in raised.value.source

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    server, url, gets = _faulty_server(path, lambda n, rng: 500)
    try:
        with pytest.raises(SystemExit):
            cli.main(["info", url + "?sig=SECRET"])
    finally:
        server.shutdown()
        server.server_close()
    err = capsys.readouterr().err
    assert "from the disk's source" in err and "/disk.img)" in err and "SECRET" not in err


def test_a_probe_for_a_part_that_is_not_there_is_no_failed_read(monkeypatch):
    """Opening the CFReDS Hacking Case's 8-part dd from NIST warned of a failed read every time, and so did a
    15-segment E01: the part after the last (SCHARDT.009, .E16) answered 404, and that was counted. A probe's "not
    there" is its answer; a server error during a probe is still counted, as it could hide a part that is there."""
    import http.server
    import threading

    from cdexp import blob, parts

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_HEAD(self):
            code = {"/x.001": 200, "/x.003": 500, "/x.004": 403}.get(self.path, 404)
            self.send_response(code)
            self.send_header("Content-Length", "1024" if code == 200 else "0")
            self.end_headers()

        do_GET = do_HEAD

    monkeypatch.setattr(blob, "STATUS_WAITS", (0, 0, 0, 0))
    monkeypatch.setattr(blob.time, "sleep", lambda _s: None)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        before = blob.FAILED_REQUESTS.count
        assert parts._exists(base + "/x.002") is False and blob.FAILED_REQUESTS.count == before
        # a server error is counted, and no longer ends the set as if the part were not there (round r1109)
        with pytest.raises(parts.ProbeFailed, match="whether x.003 exists could not be checked"):
            parts._exists(base + "/x.003")
        assert blob.FAILED_REQUESTS.count == before + 1
        # a refusal is not "not there" (the commit security review): it could hide a part, so it is counted
        assert parts._exists(base + "/x.004") is False and blob.FAILED_REQUESTS.count > before + 1   # HEAD, then GET
        refused = blob.FAILED_REQUESTS.count
        with pytest.raises(blob.RemoteError):                  # outside a probe, a 404 is a failed read
            RemoteDisk(base + "/x.002")
        assert blob.FAILED_REQUESTS.count > refused
    finally:
        server.shutdown()
        server.server_close()


def test_the_user_agent_is_cdexps_or_the_one_configured(tmp_path, range_server, monkeypatch):
    """The MCP server's round 12: dfirmadness.com answers 406 to requests' own User-Agent. cdexp sends its name and
    version, or CDEXP_USER_AGENT; one a header cannot carry is refused before any request."""
    from cdexp import __version__, blob

    agents = []
    image = tmp_path / "img"
    image.write_bytes(os.urandom(200_000))
    url = range_server(image)
    monkeypatch.setattr(range_server.handler, "handle_one_request", _seeing(agents), raising=False)
    monkeypatch.delenv("CDEXP_USER_AGENT", raising=False)
    RemoteDisk(url, page=64 * 1024).read(10)
    monkeypatch.setenv("CDEXP_USER_AGENT", "Mozilla/5.0 (examiner)")
    RemoteDisk(url, page=64 * 1024).read(10)
    assert agents[0] == f"cdexp/{__version__}" and agents[-1] == "Mozilla/5.0 (examiner)"
    assert set(agents) == {f"cdexp/{__version__}", "Mozilla/5.0 (examiner)"}
    seen = len(agents)
    monkeypatch.setenv("CDEXP_USER_AGENT", "x\r\nX-Injected: 1")
    with pytest.raises(blob.RemoteError, match="control character"):
        RemoteDisk(url, page=64 * 1024)
    assert len(agents) == seen


def _seeing(agents):
    import http.server

    def handle_one_request(self):
        http.server.BaseHTTPRequestHandler.handle_one_request(self)
        if getattr(self, "headers", None) is not None and self.headers.get("User-Agent"):
            agents.append(self.headers["User-Agent"])
    return handle_one_request


def test_a_prefetch_releases_each_run_as_it_comes_in(tmp_path, range_server):
    """The cdexp MCP server's round r1109: reads sent beside a running job (an index build, check-image) waited on any
    page of the job's prefetch until the whole batch was in. A run's pages are now free as soon as that run is."""
    import threading

    image = tmp_path / "img"
    image.write_bytes(os.urandom(1024 * 1024))
    disk = RemoteDisk(range_server(image), page=64 * 1024)
    real, go, late = disk._fetch_run, threading.Event(), threading.Event()

    def fetch(first, count):
        if first == 10:                       # the batch's last run, held back
            late.set()
            assert go.wait(10)
        real(first, count)
    disk._fetch_run = fetch
    job = threading.Thread(target=disk._ensure, args=([0, 10],), kwargs={"parallel": True})
    job.start()
    try:
        assert late.wait(10)
        for _ in range(200):                  # page 0's run done while page 10's still waits
            if disk.has_page(0):
                break
            threading.Event().wait(0.01)
        with disk._inflight_lock:
            assert 0 not in disk._inflight and 10 in disk._inflight
    finally:
        go.set()
        job.join(10)
    assert not disk._inflight
    disk.seek(0)
    assert disk.read(16) == image.read_bytes()[:16]


def test_a_cancel_stops_the_runs_of_a_prefetch_not_yet_started(tmp_path, range_server):
    """A GUI job's cancel raised from the progress callback drops the runs not yet started (Executor.map's iterator
    cancels them when it is left): check-image's batches now give that callback, so this is what makes its cancel
    quick. It held before r1109 too."""
    image = tmp_path / "img"
    image.write_bytes(os.urandom(4 * 1024 * 1024))
    disk = RemoteDisk(range_server(image), page=64 * 1024)
    disk.workers = 2
    fetched = []
    real = disk._fetch_run
    disk._fetch_run = lambda first, count: fetched.append(first) or real(first, count)

    class Cancelled(BaseException):
        pass

    def progress(done, total):
        raise Cancelled()
    with pytest.raises(Cancelled):
        disk._ensure(range(0, 64, 2), parallel=True, progress=progress)     # 32 runs of one page
    assert len(fetched) < 32
    assert not disk._inflight


def test_pread_reads_at_an_offset_without_the_position(tmp_path, range_server):
    image = tmp_path / "img"
    data = os.urandom(300_000)
    image.write_bytes(data)
    disk = RemoteDisk(range_server(image), page=64 * 1024)
    disk.seek(5)
    assert disk.pread(100_000, 70_000) == data[70_000:170_000]
    assert disk.pread(10, len(data) - 4) == data[-4:]
    assert disk.tell() == 5


def test_each_job_counts_only_its_own_failed_reads(tmp_path, range_server):
    """The cdexp MCP server's round r1109: read_failures was the process's count, so a job showed another's failures.
    Each job now counts the requests made for it, a prefetch thread's too, and names each one's source and range."""
    import threading

    from cdexp import blob

    image = tmp_path / "img"
    image.write_bytes(os.urandom(1024 * 1024))
    disk = RemoteDisk(range_server(image), page=64 * 1024)
    real = disk._fetch_run

    def fetch(first, count):
        if first == 4:                         # one run of the prefetch fails, in a pool thread
            blob.FAILED_REQUESTS.add(blob.where("http://127.0.0.1/s/TOKEN?sig=SECRET"),
                                     (first * disk.page, (first + count) * disk.page - 1))
            raise OSError("gave up")
        real(first, count)
    disk._fetch_run = fetch
    seen, other_ready, done = {}, threading.Event(), threading.Event()

    def other():
        with blob.FAILED_REQUESTS.counted() as mine:
            other_ready.set()
            assert done.wait(10)
        seen["other"] = mine

    t = threading.Thread(target=other)
    t.start()
    assert other_ready.wait(10)
    before = blob.FAILED_REQUESTS.count
    with blob.FAILED_REQUESTS.counted() as mine:
        with pytest.raises(OSError):
            disk._ensure([0, 4, 8], parallel=True)
    done.set()
    t.join(10)
    (failed,) = mine["requests"]
    assert mine["count"] == 1 and (failed["offset"], failed["length"]) == (4 * 65536, 65536)
    # result data never names the host, the file or the credential (the commit security review of 7e675fa)
    assert failed["source"] == "the disk's source" and len(failed["file"]) == 12
    assert not any(word in json.dumps(failed) for word in ("127.0.0.1", "TOKEN", "SECRET"))
    assert seen["other"]["count"] == 0 and seen["other"]["requests"] == []
    assert blob.FAILED_REQUESTS.count == before + 1


def test_a_patient_job_waits_out_an_outage(tmp_path, monkeypatch):
    """The cdexp MCP server's round r1110: long jobs lost files to an outage longer than the retries' 40 s. In a
    patient job a read that still fails waits PATIENT_WAITS and tries again; one that then succeeds is counted as
    recovered, not failed, and the job is told of the wait and of its end."""
    from cdexp import blob

    waits, said = [], []
    monkeypatch.setattr(blob.time, "sleep", waits.append)
    data = os.urandom(256 * 1024)
    image = tmp_path / "img"
    image.write_bytes(data)
    server, url, gets = _faulty_server(image, lambda n, r: 503 if n <= 2 * blob.RETRIES else None)
    try:
        disk = RemoteDisk(url, cache_dir=tmp_path / "cache", page=64 * 1024, readahead=64 * 1024)
        with blob.FAILED_REQUESTS.counted(patient=True, waiting=said.append) as mine:
            assert disk.read(4096) == data[:4096]
    finally:
        server.shutdown()
        server.server_close()
    assert len(gets) == 2 * blob.RETRIES + 1
    assert mine["count"] == 0 and mine["requests"] == [] and mine["recovered"] == 1
    assert blob.PATIENT_WAITS[0] in waits and blob.PATIENT_WAITS[1] in waits
    assert said[0].startswith("the disk's source did not answer") and "(1 of 4)" in said[0] and said[-1] is None
    assert not any("127.0.0.1" in text for text in said[:-1])


def test_a_patient_job_gives_up_after_the_waits_and_a_cancel_ends_them(tmp_path, monkeypatch):
    import threading

    import pytest

    from cdexp import blob

    waits = []
    monkeypatch.setattr(blob.time, "sleep", waits.append)
    monkeypatch.setattr(blob, "STATUS_WAITS", (0, 0, 0, 0))
    image = tmp_path / "img"
    image.write_bytes(os.urandom(256 * 1024))
    server, url, gets = _faulty_server(image, lambda n, r: 502)
    try:
        disk = RemoteDisk(url, cache_dir=tmp_path / "cache", page=64 * 1024, readahead=64 * 1024)
        with blob.FAILED_REQUESTS.counted(patient=True) as mine:
            with pytest.raises(blob.RemoteError, match="HTTP 502"):
                disk.read(4096)
        # every round tried, then counted once: one read given up, not five
        assert len(gets) == blob.RETRIES * (len(blob.PATIENT_WAITS) + 1)
        assert mine["count"] == 1 and mine["recovered"] == 0
        assert [w for w in waits if w] == list(blob.PATIENT_WAITS)
        # a cancel that came before the read: nothing is asked for, and no read failed
        gets.clear()
        stop = threading.Event()
        stop.set()
        with blob.FAILED_REQUESTS.counted(patient=True) as mine, account.asked_by(account.Asker(stop)) as asker:
            disk.seek(128 * 1024)
            with pytest.raises(account.Cancelled) as ended:
                disk.read(4096)
        assert not gets and mine["count"] == 0 and ended.value.unanswered is None and asker.heard
        # outside a patient job (a listing, a file opened by hand), and for a probe, no wait: as before
        gets.clear()
        with blob.FAILED_REQUESTS.counted() as mine:
            disk.seek(192 * 1024)
            with pytest.raises(blob.RemoteError):
                disk.read(4096)
        assert len(gets) == blob.RETRIES and mine["count"] == 1
        gets.clear()
        with blob.FAILED_REQUESTS.counted(patient=True) as mine, blob.probing():
            disk.seek(64 * 1024)
            with pytest.raises(blob.RemoteError):
                disk.read(4096)
        assert len(gets) == blob.RETRIES and mine["count"] == 1
    finally:
        server.shutdown()
        server.server_close()


def test_a_patience_budget_begins_no_wait_that_would_end_past_it(tmp_path, monkeypatch):
    """A raw download is patient within blob.RAW_PATIENCE (under the cdexp MCP server's 600 s read timeout): a wait
    that would end past the budget is not begun, and the read is given up and counted once."""
    import pytest

    from cdexp import blob

    waits, now = [], [0.0]
    monkeypatch.setattr(blob, "STATUS_WAITS", (0, 0, 0, 0))
    monkeypatch.setattr(blob.time, "monotonic", lambda: now[0])

    def sleep(seconds):
        waits.append(seconds)
        now[0] += seconds
    monkeypatch.setattr(blob.time, "sleep", sleep)
    image = tmp_path / "img"
    image.write_bytes(os.urandom(256 * 1024))
    server, url, gets = _faulty_server(image, lambda n, r: 502)
    try:
        disk = RemoteDisk(url, cache_dir=tmp_path / "cache", page=64 * 1024, readahead=64 * 1024)
        real = disk._attempts

        def attempts(*args):          # each round of attempts takes 50 s
            try:
                return real(*args)
            finally:
                now[0] += 50
        disk._attempts = attempts
        with blob.FAILED_REQUESTS.counted(patient=True, budget=100) as mine:
            with pytest.raises(blob.RemoteError):
                disk.read(4096)
    finally:
        server.shutdown()
        server.server_close()
    # 50 s after the start, a 15 s wait ends at 65 (begun); 115 s in, a 30 s wait would end at 145: given up
    assert [w for w in waits if w] == [15] and len(gets) == 2 * blob.RETRIES and mine["count"] == 1


def test_a_raw_download_waits_out_an_outage(tmp_path, monkeypatch):
    """The cdexp MCP server's round r1110: search_bytes over a whole remote disk was cut off by a passing outage. The
    GUI's raw download now waits it out, as an analysis job does, within RAW_PATIENCE."""
    import urllib.request

    from cdexp import blob
    from cdexp.gui.server import make_server

    monkeypatch.setattr(blob.time, "sleep", lambda _s: None)
    data = os.urandom(512 * 1024)
    image = tmp_path / "img"
    image.write_bytes(data)
    failing = {"on": False, "left": 0}

    def fault(n, r):
        if failing["on"] and failing["left"] > 0:
            failing["left"] -= 1
            return 503
        return None
    server, url, gets = _faulty_server(image, fault)
    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        from tests.test_gui import Client
    except ImportError:
        from test_gui import Client
    gui = Client(app.port, app.token)
    try:
        gui.json("POST", "/api/disks", {"name": "r", "url": url}, expect=201)
        failing.update(on=True, left=2 * blob.RETRIES)        # two rounds of attempts fail, then the source is back
        response, raw = gui.request("GET", "/api/disks/r/raw?offset=0&length=524288")
        assert response.status == 200 and raw == data and failing["left"] == 0
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.analyses.close()
        app.library.close()
        server.shutdown()
        server.server_close()


def test_the_disk_route_says_a_read_of_it_is_waiting_without_waiting_itself(tmp_path):
    """The cdexp MCP server's ask (r1110): GET /api/disks/{disk} gives source_waiting while a read of the disk waits
    out an outage, and answering it reads nothing and waits on no lock a read holds (the layout lock held here, as a
    first layout read waiting on its source would hold it)."""
    import time as _time

    from cdexp.gui import state as gui_state
    from cdexp.gui.server import FEATURES, make_server

    image = tmp_path / "disk.img"
    image.write_bytes(bytes(1 << 20))
    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        from tests.test_gui import Client
    except ImportError:
        from test_gui import Client
    gui = Client(app.port, app.token)
    try:
        assert "disk-source-waiting" in FEATURES
        gui.json("POST", "/api/disks", {"name": "w", "url": str(image)}, expect=201)
        first = gui.json("GET", "/api/disks/w")
        assert "source_waiting" not in first and "volumes" in first
        with gui_state.waiting_on("w") as waits:
            waits("the disk's source did not answer (HTTP 503); waiting 15 s before trying again (1 of 4)")
            answer = gui.json("GET", "/api/disks/w")
            assert answer["source_waiting"].startswith("the disk's source did not answer")
            assert "retry_after" not in answer
            waits.ends_in(15)
            assert 10 <= gui.json("GET", "/api/disks/w")["retry_after"] <= 15
            assert answer["volumes"] == first["volumes"]          # indexed from the local index files
            disk_state = app.library.opened("w")
            with disk_state.lock:                       # a layout being read: no queueing behind it
                # a clock: what is checked is that the route does not sit in a wait. It answers at once; the wait is far longer
                began = _time.monotonic()
                answer = gui.json("GET", "/api/disks/w")
                assert _time.monotonic() - began < 2
            assert answer["layout_skipped"] is True and "volumes" not in answer and answer["source_waiting"]
            # another thread's end of its wait leaves this one's
            done = threading.Thread(target=waits, args=(None,))
            done.start()
            done.join()
            assert gui.json("GET", "/api/disks/w")["source_waiting"]
            waits(None)
            assert "source_waiting" not in gui.json("GET", "/api/disks/w")
        # never opens a disk that is not open
        assert app.library.opened("nope") is None and gui_state.source_waiting("nope") is None
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.analyses.close()
        app.library.close()


def test_a_wait_announced_is_taken_back_however_the_read_ends(tmp_path, monkeypatch):
    """The adversarial review of 2026-11-12: source_waiting was cleared only when a read recovered, so after a read
    given up it stayed set for the rest of the job, and the disk's status kept taking its waiting branch. And a
    cancel that came during a wait was followed by one more round of attempts."""
    import threading

    import pytest

    from cdexp import blob

    monkeypatch.setattr(blob.time, "sleep", lambda s: None)
    monkeypatch.setattr(blob, "STATUS_WAITS", (0, 0, 0, 0))
    image = tmp_path / "img"
    image.write_bytes(os.urandom(256 * 1024))
    server, url, gets = _faulty_server(image, lambda n, r: 502)
    try:
        disk = RemoteDisk(url, cache_dir=tmp_path / "cache", page=64 * 1024, readahead=64 * 1024)
        said = []
        with blob.FAILED_REQUESTS.counted(patient=True, waiting=said.append):
            with pytest.raises(blob.RemoteError):
                disk.read(4096)
        assert len(said) == len(blob.PATIENT_WAITS) + 1 and said[-1] is None and all(said[:-1])
        # a cancel that comes while it waits: no further round
        gets.clear()
        stop = threading.Event()
        said = []

        def waiting(text):
            said.append(text)
            if text:
                stop.set()              # cancelled during the first wait
        with blob.FAILED_REQUESTS.counted(patient=True, waiting=waiting) as mine, account.asked_by(account.Asker(stop)):
            disk.seek(128 * 1024)
            with pytest.raises(account.Cancelled) as ended:
                disk.read(4096)
        assert "HTTP 502" in str(ended.value.unanswered)
        assert len(gets) == blob.RETRIES and said[-1] is None and mine["count"] == 1
        # the wait's length is told to a callback that takes it (the GUI's Waits: retry_after), before its text
        from cdexp.gui.state import Waits

        stop, ends = threading.Event(), []
        waits = Waits(lambda text: text and stop.set())
        told = waits.ends_in
        waits.ends_in = lambda seconds: (ends.append(seconds), told(seconds))
        with blob.FAILED_REQUESTS.counted(patient=True, waiting=waits), account.asked_by(account.Asker(stop)):
            disk.seek(192 * 1024)
            with pytest.raises(account.Cancelled):
                disk.read(4096)
        assert ends == [blob.PATIENT_WAITS[0]] and waits.text() is None and waits.left() is None
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot remove a folder holding an open file, so a "
                    "store's folder cannot go while the store is open")
def test_closing_a_page_store_whose_folder_is_gone_does_not_fail(tmp_path):
    """The full suite of 2026-11-12: a disk closed (or collected) after its cache folder was removed raised
    FileNotFoundError from the bitmap's flush. With the folder gone there is nothing to record; with the folder there
    and the write failing, the error is still raised."""
    import shutil

    from cdexp.blob import PageStore

    directory = tmp_path / "cache"
    directory.mkdir()
    store = PageStore(directory, 4 * 1024 * 1024, 64 * 1024)
    shutil.rmtree(directory)
    store.close()


def test_a_budget_also_bounds_a_round_of_attempts(tmp_path, monkeypatch):
    """Suspected by the adversarial review of 2026-11-12: within a round, the back-off and Retry-After sleeps (up to
    60 s each) and five timeouts ran on however far past the budget they went. No sleep goes past the budget now,
    and no further attempt begins after it."""
    import pytest

    from cdexp import blob

    waits, now = [], [0.0]
    monkeypatch.setattr(blob, "STATUS_WAITS", (40, 40, 40, 40))
    monkeypatch.setattr(blob.time, "monotonic", lambda: now[0])

    def sleep(seconds):
        waits.append(seconds)
        now[0] += seconds
    monkeypatch.setattr(blob.time, "sleep", sleep)
    image = tmp_path / "img"
    image.write_bytes(os.urandom(256 * 1024))
    server, url, gets = _faulty_server(image, lambda n, r: 503)
    try:
        disk = RemoteDisk(url, cache_dir=tmp_path / "cache", page=64 * 1024, readahead=64 * 1024)
        with blob.FAILED_REQUESTS.counted(patient=True, budget=100) as mine:
            with pytest.raises(blob.RemoteError, match=r"after 3 attempt\(s\)"):
                disk.read(4096)
        assert waits == [40, 40, 20] and now[0] == 100 and len(gets) == 3 and mine["count"] == 1
        # with no budget, a round is as it was: five attempts and the four waits between them
        del waits[:], gets[:]
        with pytest.raises(blob.RemoteError):
            disk.read(4096)
        assert waits == [40, 40, 40, 40] and len(gets) == blob.RETRIES
    finally:
        server.shutdown()
        server.server_close()


def test_a_remote_disk_whose_first_read_fails_is_closed_when_the_command_ends(tmp_path, monkeypatch):
    """The Windows x86 session, 2026-12-03: `info` on a source that answers 500 left its RemoteDisk open (its audit
    log and page store) until garbage collection, which on Windows also keeps the cache folder from being removed.
    The disk is opened, then probed for its format; the probe's failure is what reached `main`."""
    from cdexp import blob, cli

    path = tmp_path / "disk.img"
    path.write_bytes(bytes(1 << 20))
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(blob, "STATUS_WAITS", (0.01,) * 4)    # the retries' waits, short: the failure is the point
    monkeypatch.setattr(blob, "PATIENT_WAITS", (0.01,) * 4)
    made = []
    real = blob.RemoteDisk.__init__

    def keep(self, *args, **kwargs):
        made.append(self)
        real(self, *args, **kwargs)

    monkeypatch.setattr(blob.RemoteDisk, "__init__", keep)
    server, url, gets = _faulty_server(path, lambda n, rng: 500)
    try:
        with pytest.raises(SystemExit):
            cli.main(["info", url])
    finally:
        server.shutdown()
        server.server_close()
    assert made and all(disk.closed for disk in made)
    assert all(disk.audit is None or disk.audit.closed for disk in made)


def test_a_volume_probe_whose_reads_fail_says_so_not_that_nothing_is_recognized(tmp_path, monkeypatch, capsys):
    """The Linux ARM64 session, 2026-12-03: a read that failed after every retry was followed by "no volume with a
    recognized filesystem", which reads as a verdict on the format. When reads failed while the volumes were probed,
    that is what is said. Here a .tar.bz2 read by its blocks (as NIST's carving archive is) cannot be read in its middle."""
    import re

    from cdexp import blob, cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(blob, "STATUS_WAITS", (0.01,) * 4)
    monkeypatch.setattr(blob, "PATIENT_WAITS", (0.01,) * 4)

    import io
    import tarfile

    from cdexp.archive import stream

    monkeypatch.setattr(stream, "BZIP2_INDEX_MIN", 1 << 16)    # read by its blocks: the index scans the whole file
    archive = tmp_path / "set.tar.bz2"
    with tarfile.open(archive, "w:bz2") as tar:
        body = os.urandom(6 << 20)     # its middle is no place where the search for a volume under it reads
        info = tarfile.TarInfo("a.bin")
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body))
    middle = archive.stat().st_size // 2

    def fault(n, rng):
        start, stop = map(int, re.match(r"bytes=(\d+)-(\d+)", rng).groups())
        return 500 if start <= middle <= stop else None

    server, url, gets = _faulty_server(archive, fault)
    try:
        with pytest.raises(SystemExit):
            cli.main(["ls", url, "/"])
        said = capsys.readouterr().err          # the failure itself, which ends the probe (unread.answered)
        assert "HTTP 500 Internal Server Error from the disk's source" in said and "recognized" not in said
    finally:
        server.shutdown()
        server.server_close()


def test_a_composite_sources_urls_are_redacted_whole_before_any_split():
    """The engineering review's D-304 (2026-12-15): cli._describe split chain:, parts: and the like on + before
    redacting, and a SAS signature holds + itself (base64), so part of it was shown; the GUI's export redacted only a
    source starting with http, so inner:https://...?sig= reached every manifest row; scrub missed X-Amz-Signature,
    access_token and a password holding #."""
    from cdexp import blob, cli

    cases = {
        "chain:https://a.blob.core.windows.net/c/d.vhd?sv=1&sig=AB+CD%2F+EF+https://b/e.vhd?sig=Q+R":
            "chain:https://a.blob.core.windows.net/c/d.vhd",
        "inner:https://u:pa#ss@host/x.vhd?sig=AB+C#2": "inner:https://host/x.vhd#2",
        # a signed URL's query runs to the end: the parts after it are left out with it, never part of a signature
        "chain:https://a/x.vhd?sig=A+B+/local/child.avhdx": "chain:https://a/x.vhd",
        "chain:https://a/x.vhd?sig=AB+/CD+https://b/y.vhd": "chain:https://a/x.vhd",
        "chain:/local/base.vhd+https://a/x.vhd?sig=A+B": "chain:/local/base.vhd+https://a/x.vhd",
        "parts:/x/a.001+/x/a.002": "parts:/x/a.001+/x/a.002",
    }
    for source, shown in cases.items():
        assert cli._describe(source) == shown, source
        for secret in ("sig=", "AB+", "pa#ss", "Q+R", "/CD", "CD%2F"):
            assert secret not in cli._describe(source)
    assert blob.scrub("url: /disk.vhd?X-Amz-Signature=abc") == "url: /disk.vhd?<redacted>"
    assert blob.scrub("/disk?access_token=abc") == "/disk?<redacted>"
    assert "pa#ss" not in blob.scrub("https://user:pa#ss@host/x")


def test_overlapping_page_ranges_are_joined_so_no_written_page_reads_as_zeros(tmp_path, range_server):
    """The engineering review's D-315 (2026-12-15): the page-range map was only sorted, and _is_unwritten's binary
    search assumes disjoint ranges: with (0, 1 MiB) and (64 KiB, 128 KiB), a page past 128 KiB read as unwritten
    zeros. Azure sends disjoint ranges; one that is not, from a server that does not, is joined now."""
    from cdexp.blob import _disjoint

    assert _disjoint([(64 * 1024, 128 * 1024), (0, 1024 * 1024), (5, 5)]) == [(0, 1024 * 1024)]
    assert _disjoint([(0, 10), (10, 20), (30, 40)]) == [(0, 20), (30, 40)]
    assert _disjoint(None) is None
    image = tmp_path / "img"
    image.write_bytes(b"\x01" * (1024 * 1024))
    disk = RemoteDisk(range_server(image), page=64 * 1024)
    disk.allocated = _disjoint([(0, 1024 * 1024), (64 * 1024, 128 * 1024)])
    disk.seek(512 * 1024)
    assert disk.read(4) == b"\x01" * 4                       # written: read, not taken for zeros
