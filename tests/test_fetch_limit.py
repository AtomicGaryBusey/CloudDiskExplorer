"""diff --fetch-limit (fetchlimit.py): a run asks its remote sources for no more than it was allowed, whatever an estimate
said. (The review of the MCP server's cost gate, 2026-12-26: an estimate is a plan, not a limit on what a run fetches.)"""

import gzip
import json
import re
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from cdexp import account, blob, cli, fetchlimit
from rangehttp import RangeHandler
from test_ebs import SNAP, StubEbs
from test_ebs import image as ebs_image  # noqa: F401 (fixture)
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)
from test_index_build_id import _indexed
from test_hashplan import own_cache, served  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def asked(monkeypatch):
    """The bytes asked for, as they go out: every try of every request."""
    seen, real = [], blob.ask

    def ask(session, method, url, *args, **options):
        span = re.fullmatch(r"bytes=(\d+)-(\d+)", (options.get("headers") or {}).get("Range", ""))
        if method == "GET" and span:
            seen.append(int(span[2]) - int(span[1]) + 1)
        return real(session, method, url, *args, **options)
    monkeypatch.setattr(blob, "ask", ask)
    return seen


@pytest.fixture
def pair(served, tmp_path):  # noqa: F811
    paths = [tmp_path / "a.img", tmp_path / "b.img"]
    paths[0].write_bytes(gzip.decompress((FIXTURES / "fat32-names.img.gz").read_bytes()))
    shutil.copy(paths[0], paths[1])
    return [served(path) for path in paths]


@pytest.fixture
def weak(monkeypatch):
    """The servers give no strong version marker, so nothing that is read is kept."""
    monkeypatch.setenv("CDEXP_REUSE_UNVERSIONED", "0")
    real = RangeHandler.send_header
    monkeypatch.setattr(RangeHandler, "send_header",
                        lambda self, name, value: real(self, name, "W/" + value if name == "ETag" else value))


def test_a_limit_is_taken_to_its_last_byte_and_no_further():
    with fetchlimit.held(10) as limit:
        fetchlimit.take(4)
        fetchlimit.take(6)
        assert limit.asked == 10
    with pytest.raises(fetchlimit.Reached, match="more than the 10 bytes allowed .4 asked for"), fetchlimit.held(10):
        fetchlimit.take(4)
        fetchlimit.take(7)
    fetchlimit.take(1 << 50)                # no limit here


def test_work_that_passed_over_the_end_ends_all_the_same():
    """A library in C on the way makes an error of its own of it, or nothing."""
    for error in (None, ValueError("damaged")):
        with pytest.raises(fetchlimit.Reached), fetchlimit.held(10):
            with pytest.raises(fetchlimit.Reached):
                fetchlimit.take(11)
            with pytest.raises(fetchlimit.Reached):     # and nothing more is asked for, however small
                fetchlimit.take(1)
            with pytest.raises(fetchlimit.Reached):
                account.still_there()
            if error:
                raise error


def _cache(tmp_path, monkeypatch, name):
    monkeypatch.setattr(cli, "CACHE", tmp_path / name)


def test_the_command_stops_before_its_limit(own_cache, pair, asked, tmp_path, monkeypatch, capsys):  # noqa: F811
    cli.main(["diff", *pair, "--hash", "--json"])
    whole = sum(asked)
    rows = json.loads(capsys.readouterr().out)
    assert whole and rows == []
    for limit in (whole, whole - 1, whole // 2, 0):
        _cache(tmp_path, monkeypatch, f"cache-{limit}")
        asked.clear()
        out = tmp_path / f"out-{limit}.json"
        command = ["diff", *pair, "--hash", "--json", "-o", str(out), "--fetch-limit", str(limit)]
        if limit == whole:
            cli.main(command)
            assert sum(asked) == whole and json.loads(out.read_text(encoding="utf-8")) == []
            continue
        with pytest.raises(SystemExit, match=f"more than the {limit} bytes allowed .*the comparison is not whole"):
            cli.main(command)
        assert sum(asked) <= limit and not out.exists()
    # what the cache holds costs nothing
    _cache(tmp_path, monkeypatch, f"cache-{whole}")
    asked.clear()
    cli.main(["diff", *pair, "--hash", "--json", "--fetch-limit", str(whole // 2)])
    assert sum(asked) <= whole // 2
    with pytest.raises(SystemExit, match="0 or more"):
        cli.main(["diff", *pair, "--fetch-limit", "-1"])


def test_bytes_that_are_not_kept_count_each_time(served, weak, asked, tmp_path):  # noqa: F811
    path = tmp_path / "d.img"
    path.write_bytes(bytes(range(256)) * 4096)
    disk = blob.RemoteDisk(served(path), None)
    asked.clear()
    with pytest.raises(fetchlimit.Reached), fetchlimit.held(35) as limit:
        for _ in range(9):
            assert len(disk.pread(10, 0)) == 10
    assert asked == [10, 10, 10] and limit.asked == 30
    disk.close()


def test_each_try_counts(served, asked, tmp_path, monkeypatch):  # noqa: F811
    path = tmp_path / "d.img"
    path.write_bytes(bytes(1 << 20))
    disk = blob.RemoteDisk(served(path), None)
    asked.clear()
    monkeypatch.setattr(blob, "STATUS_WAITS", (0, 0, 0, 0))
    monkeypatch.setattr(blob, "RETRY_STATUS", {*blob.RETRY_STATUS, 206})        # none is good enough
    with pytest.raises(fetchlimit.Reached), fetchlimit.held(2 * 512):
        disk._request("GET", (0, 511))
    assert asked == [512, 512]
    disk.close()


def test_what_is_read_ahead_on_other_threads_counts(served, asked, tmp_path):  # noqa: F811
    path = tmp_path / "d.img"
    path.write_bytes(bytes(range(256)) * (1 << 15))
    disk = blob.RemoteDisk(served(path), None)
    asked.clear()
    apart = [(n * 4 * disk.page, 1) for n in range(max(2, disk.size // (4 * disk.page)))]
    most = 2 * disk.page
    with pytest.raises(fetchlimit.Reached), fetchlimit.held(most):
        disk.prefetch_ranges([*apart, (disk.size - 1, 1)])
        disk.pread(disk.size, 0)
    assert sum(asked) <= most
    disk.close()


class _Telling(StubEbs):
    """The stand-in for EBS, with botocore's events: it tells of each request before it sends it."""

    def __init__(self, image, tells=True):
        super().__init__(image)
        self.told, self.tells = [], tells
        self.meta = SimpleNamespace(events=SimpleNamespace(register=lambda name, tell, unique_id: self.told.append(tell)))

    def get_snapshot_block(self, **asked):
        for tell in self.told if self.tells else ():
            tell()
        return super().get_snapshot_block(**asked)


@pytest.mark.parametrize("client, most", [(StubEbs, 0), (lambda image: _Telling(image, tells=False), 1)], ids=["none", "silent"])
def test_an_aws_client_whose_requests_cannot_be_counted_is_refused(ebs_image, client, most):  # noqa: F811
    """A limit that cannot be kept ends the work: before the first request where the client has no events, and after one
    where it has them and says nothing. With no limit nothing is in the way."""
    from cdexp import ebs

    stub = client(ebs_image)
    disk = ebs.EbsSnapshotDisk(f"ebs://{SNAP}?region=us-east-2", ebs_client=stub)
    at = [start for start, _ in disk.allocated]
    with pytest.raises(fetchlimit.NotKept, match="could not be kept: this AWS client does not tell"), fetchlimit.held(1 << 30):
        for start in at:
            disk.pread(1, start)
    assert stub.calls["get_snapshot_block"] == most
    assert len(disk.pread(1, at[0])) == 1
    disk.close()


def test_the_blocks_of_a_snapshot_count(ebs_image, tmp_path):  # noqa: F811
    from cdexp import ebs

    disk = ebs.EbsSnapshotDisk(f"ebs://{SNAP}?region=us-east-2", cache_dir=tmp_path / "cache", ebs_client=_Telling(ebs_image))
    with pytest.raises(fetchlimit.Reached), fetchlimit.held(2 * disk.page) as limit:
        for start, end in disk.allocated:
            for at in range(start, end, disk.page):
                disk.pread(1, at)
    assert limit.asked == 2 * disk.page == disk.stats.bytes
    disk.close()


def _job(server, label, **options):  # noqa: F811
    body = {"other_disk": "b", "other_volume": label, "hash": True, **options}
    return server.wait_job(server.json("POST", vol_url("a", label, "analysis/diff"), body, expect=202)["job"]["id"])


def test_the_api_ends_the_job_with_a_code_of_its_own(server, pair, weak, asked, monkeypatch):  # noqa: F811
    for name, url in zip("ab", pair):
        server.json("POST", "/api/disks", {"name": name, "url": url}, expect=201)
    label = server.json("GET", "/api/disks/a")["volumes"][0]["label"]
    builds = {name: _indexed(server, name) for name in "ab"}
    asked.clear()
    done = _job(server, label, fetch_limit=0, expect_builds=builds)
    assert done["status"] == "error" and done["error_code"] == "fetch_limit" and "is not whole" in done["message"] and "Allow more" in done["message"], done
    assert not asked
    if "partial_rows" in done:              # (only where it had begun to give rows)
        assert server.json("GET", f"/api/jobs/{done['id']}/result")["summary"]["fetch_limit"] is True
    with monkeypatch.context() as patched:                  # a source that does not tell of each request: no higher limit helps
        patched.setattr(fetchlimit, "take", lambda length: fetchlimit.cannot_count("it does not tell"))
        done = _job(server, label, fetch_limit=1 << 40)
        assert done["error_code"] == "fetch_limit_not_kept" and "it does not tell" in done["message"] and "Allow more" not in done["message"], done
    done = _job(server, label, fetch_limit=1 << 40)         # the volumes are as usable as before
    assert done["status"] == "done" and "error_code" not in done and asked


def test_the_api_takes_whole_numbers_only():
    from cdexp.gui import analysis

    options = analysis.Analyses._options
    assert options("diff", {}).fetch_limit is None and options("diff", {"fetch_limit": 0}).fetch_limit == 0
    for bad in (-1, 1.5, "5", True, [1]):
        with pytest.raises(Exception, match="fetch_limit must be"):
            options("diff", {"fetch_limit": bad})


@pytest.fixture
def aws(monkeypatch):
    """boto3's own client for EBS, asking a server on this computer: (disk, blocks sent, ways the next sends go wrong)."""
    import base64
    import hashlib
    import http.server
    import threading

    boto3 = pytest.importorskip("boto3")
    from botocore.config import Config

    from cdexp import ebs

    page, sent, wrong = 512 * 1024, [], []
    data = b"block" + bytes(page - 5)

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def do_GET(self):
            if "/blocks/" not in self.path:
                body = json.dumps({"Blocks": [{"BlockIndex": n, "BlockToken": f"t{n}"} for n in range(4)],
                                   "BlockSize": page, "VolumeSize": 1, "ExpiryTime": 4_000_000_000}).encode()
                return self.give(200, body, {"Content-Type": "application/json"})
            sent.append(page)
            how = wrong.pop(0) if wrong else None
            if how == "gone":                       # nothing comes back
                self.close_connection = True
                return None
            return self.give(503 if how == "refused" else 200, data, {
                "x-amz-Data-Length": str(page), "x-amz-Checksum-Algorithm": "SHA256",
                "x-amz-Checksum": base64.b64encode(hashlib.sha256(data).digest()).decode()})

        def give(self, status, body, headers):
            self.send_response(status)
            for name, value in {**headers, "Content-Length": str(len(body))}.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

    here = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    here.daemon_threads = True
    thread = threading.Thread(target=here.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr("botocore.retries.standard.ExponentialBackoff.delay_amount", lambda *_: 0)
    client = boto3.client("ebs", region_name="us-east-2", aws_access_key_id="made", aws_secret_access_key="up",
                          endpoint_url=f"http://127.0.0.1:{here.server_address[1]}",
                          config=Config(retries={"max_attempts": 6, "mode": "adaptive"}, proxies={}))
    disk = ebs.EbsSnapshotDisk(f"ebs://{SNAP}?region=us-east-2", ebs_client=client)
    disk.readahead_pages = 1
    yield disk, sent, wrong
    disk.close()
    client.close()
    here.shutdown()
    here.server_close()
    thread.join()


@pytest.mark.parametrize("how", ["refused", "gone"])
def test_each_send_that_botocore_makes_by_itself_counts(aws, how):
    """The review of 35d3314b: botocore tries a failed request again inside one call, and only the call was counted. A
    refusal here comes with a body as long as a block."""
    disk, sent, wrong = aws
    wrong[:] = [how, how]
    with fetchlimit.held(3 * disk.page) as limit:           # to its last byte
        assert disk.pread(5, 0) == b"block"
    assert limit.asked == sum(sent) == 3 * disk.page
    del sent[:]
    wrong[:] = [how, how]
    with pytest.raises(fetchlimit.Reached), fetchlimit.held(3 * disk.page - 1) as limit:       # a byte short
        disk.pread(5, disk.page)
    assert limit.asked == sum(sent) == 2 * disk.page
    assert "stopped at the fetch limit" in disk._pending_log[-1]
    del sent[:], wrong[:]
    assert disk.pread(5, 2 * disk.page) == b"block" and len(sent) == 1                         # no limit: nothing in the way


def test_two_disks_of_one_client_count_each_send_once(aws):
    from cdexp import ebs

    disk, sent, wrong = aws
    other = ebs.EbsSnapshotDisk(f"ebs://{SNAP}?region=us-east-2", ebs_client=disk.client)
    wrong[:] = ["refused"]
    with fetchlimit.held(1 << 30) as limit:
        assert other.pread(5, 0) == b"block"
    assert limit.asked == sum(sent) == 2 * disk.page
    other.close()


def test_the_command_closes_both_disks_when_the_limit_ends_it(pair, weak, asked, monkeypatch):  # noqa: F811
    closed, real = [], cli.Session.close
    monkeypatch.setattr(cli.Session, "close", lambda self: closed.append(self) or real(self))
    parser = cli.build_parser()
    args = parser.parse_args(["diff", *pair, "--hash", "--fetch-limit", str(1 << 20)])
    monkeypatch.setattr(cli, "_emit", lambda *_: fetchlimit.take(1 << 30))
    with pytest.raises(SystemExit, match="fetch-limit"):
        cli.cmd_diff(args)
    assert len(closed) == 2
