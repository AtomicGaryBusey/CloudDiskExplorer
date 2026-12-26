"""Security review regressions for the cloud readers and preserve: page-range continuation, prefetch bounds, token
redaction, cache identity, ETag binding, the GCP reader's mutual authentication and firewall ownership, Azure
preserve --resume, custody records, and names bound to cloud state and saved keys. No network beyond 127.0.0.1."""

import hashlib
import http.client
import http.server
import json
import os
import re
import secrets
import socket
import ssl
import sys
import threading
from dataclasses import replace
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
import settings

from cdexp import blob, cli, gcp, gcptls, preserve
from cdexp.blob import PAGE, RemoteDisk, RemoteError

from test_gui import env, server  # noqa: F401 (fixtures)
import portable
import fixturecopy
import gcpserver

FIXTURES = Path(__file__).parent / "fixtures"


def _serve(handler_class):
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_class)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


class _Quiet(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, status, body=b"", headers=None):
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        if status == 206:
            self.send_header("Content-Range", self.headers["Range"].replace("=", " ") + "/*")
        if "Content-Length" not in (headers or {}):
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _range(self, data):
        match = re.match(r"bytes=(\d+)-(\d+)", self.headers.get("Range", ""))
        start, end = int(match[1]), int(match[2])
        return data[start:end + 1]


# -- cloud-01: Get Page Ranges continuation ------------------------------------------------------------------

def test_page_ranges_follow_next_marker(tmp_path):
    size = 4 << 20
    data = bytes(range(256)) * (size // 256)

    class PageBlob(_Quiet):
        def do_HEAD(self):
            self._send(200, headers={"Content-Length": str(size), "x-ms-blob-type": "PageBlob", "ETag": '"v1"'})

        def do_GET(self):
            query = parse_qs(urlsplit(self.path).query)
            if query.get("comp") == ["pagelist"]:
                if not query.get("marker"):   # the first page of the list, then a continuation
                    xml = ("<PageList><PageRange><Start>0</Start><End>511</End></PageRange>"
                           "<NextMarker>m1</NextMarker></PageList>")
                else:
                    assert query["marker"] == ["m1"]
                    xml = (f"<PageList><PageRange><Start>{2 << 20}</Start><End>{(2 << 20) + 511}</End></PageRange>"
                           "<NextMarker /></PageList>")
                return self._send(200, xml.encode())
            self._send(206, self._range(data))

    httpd = _serve(PageBlob)
    try:
        disk = RemoteDisk(f"http://127.0.0.1:{httpd.server_port}/b.vhd?sv=1&sig=S", cache_dir=tmp_path / "c")
        assert disk.allocated == [(0, 512), (2 << 20, (2 << 20) + 512)]
        disk.seek(2 << 20)
        assert disk.read(512) == data[2 << 20:(2 << 20) + 512]   # was zeros: the second range was never listed
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_page_ranges_that_never_end_mean_read_everything(tmp_path):
    class Looping(_Quiet):
        def do_HEAD(self):
            self._send(200, headers={"Content-Length": str(1 << 20), "x-ms-blob-type": "PageBlob"})

        def do_GET(self):
            if "comp=pagelist" in self.path:   # the same marker again and again, no progress
                return self._send(200, b"<PageList><NextMarker>again</NextMarker></PageList>")
            self._send(206, b"\x01" * len(self._range(b"\x01" * (1 << 20))))

    httpd = _serve(Looping)
    try:
        assert RemoteDisk(f"http://127.0.0.1:{httpd.server_port}/b.vhd").allocated is None
    finally:
        httpd.shutdown()
        httpd.server_close()


# -- cloud-02: prefetch ranges from the evidence --------------------------------------------------------------

def test_prefetch_clamps_ranges_to_the_disk(range_server, tmp_path):
    image = tmp_path / "small.img"
    image.write_bytes(os.urandom(3 * PAGE + 100))
    disk = RemoteDisk(range_server(image), cache_dir=tmp_path / "cache")
    assert disk.prefetch_ranges([(disk.size + 10 * PAGE, 4096)]) == 0   # was IndexError from the page bitmap
    assert disk.prefetch_ranges([(-5 * PAGE, 100)]) == 0
    assert disk.prefetch_ranges([(0, 1 << 60)]) == 4                    # a huge run: the disk, no page set of 2^44
    disk.seek(0)
    assert disk.read() == image.read_bytes()


# -- cloud-03/04/16: the reader token in error messages ------------------------------------------------------

def _closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_connection_errors_do_not_quote_the_query(monkeypatch):
    monkeypatch.setattr(blob, "RETRIES", 1)
    secret = "SECRETTOKEN" + secrets.token_hex(8)
    with pytest.raises(RemoteError) as caught:
        RemoteDisk(f"http://127.0.0.1:{_closed_port()}/disk/evidence?token={secret}")
    assert secret not in str(caught.value)
    with pytest.raises(RemoteError) as caught:   # any credential name, not only known ones
        RemoteDisk(f"http://127.0.0.1:{_closed_port()}/img?key={secret}")
    assert secret not in str(caught.value)


def test_scrubbers_drop_a_bare_token_query():
    from cdexp.gui.state import scrub as gui_scrub

    text = "ConnectionError: Max retries exceeded with url: /disk/evidence?token=SECRET123 (Caused by ...)"
    assert "SECRET123" not in blob.scrub(text)
    assert "SECRET123" not in gui_scrub(text)


def test_gui_secret_of_a_gcp_source_is_its_token(env):  # noqa: F811
    from cdexp.gui.state import DiskState

    gcptls.save(gcptls.Reader("case-42", "europe-west1-b", "cdexp-snap-vm", "77", "T" * 43, "a certificate"))
    state = DiskState("ev", "gcp://case-42/europe-west1-b/cdexp-snap-vm/evidence?snapshot=1", object())
    assert state.secret() == "T" * 43


# -- cloud-05: cache identity -----------------------------------------------------------------------------------

def test_cache_identity_keeps_non_credential_query(tmp_path):
    images = {"101": os.urandom(PAGE), "102": os.urandom(PAGE)}

    class ById(_Quiet):
        def _data(self):
            return images[parse_qs(urlsplit(self.path).query)["id"][0]]

        def do_HEAD(self):
            self._send(200, headers={"Content-Length": str(PAGE)})   # no ETag, no Last-Modified

        def do_GET(self):
            self._send(206, self._range(self._data()))

    httpd = _serve(ById)
    try:
        base = f"http://127.0.0.1:{httpd.server_port}/get"
        a = RemoteDisk(f"{base}?id=101&sig=one", cache_dir=tmp_path / "c")
        assert a.read(PAGE) == images["101"]
        b = RemoteDisk(f"{base}?id=102&sig=one", cache_dir=tmp_path / "c")
        assert b.identity != a.identity and b.read(PAGE) == images["102"]   # was disk 101's cached page
        renewed = RemoteDisk(f"{base}?sig=two&se=later&id=101", cache_dir=tmp_path / "c")
        assert renewed.identity == a.identity    # a renewed SAS keeps the cache
    finally:
        httpd.shutdown()
        httpd.server_close()


# -- cloud-06: reads bound to the ETag seen at open ---------------------------------------------------------------

def _versioned(honor_if_match):
    state = {"version": "v1", "if_match": []}

    class Versioned(_Quiet):
        def do_HEAD(self):
            self._send(200, headers={"Content-Length": str(2 * PAGE), "ETag": f'"{state["version"]}"'})

        def do_GET(self):
            state["if_match"].append(self.headers.get("If-Match"))
            current = f'"{state["version"]}"'
            if honor_if_match and self.headers.get("If-Match") not in (None, current):
                return self._send(412)
            body = (b"A" if state["version"] == "v1" else b"B") * (2 * PAGE)
            self._send(206, self._range(body), {"ETag": current})

    return state, Versioned


@pytest.mark.parametrize("honor", [True, False])
def test_a_blob_that_changes_after_open_is_refused(tmp_path, honor, monkeypatch):
    monkeypatch.setattr(blob, "RETRIES", 1)
    state, handler = _versioned(honor)
    httpd = _serve(handler)
    try:
        disk = RemoteDisk(f"http://127.0.0.1:{httpd.server_port}/b.vhd", cache_dir=tmp_path / "c", readahead=PAGE)
        assert disk.read(10) == b"A" * 10
        state["version"] = "v2"
        disk.seek(PAGE)
        with pytest.raises(RemoteError, match="changed"):
            disk.read(10)
        if honor:
            assert state["if_match"][0] == '"v1"'
    finally:
        httpd.shutdown()
        httpd.server_close()


# -- cloud-07/08/09: the IAP tunnel's local port held by someone else ------------------------------------------------

def _attacker():
    seen = []

    class Attacker(_Quiet):
        def do_HEAD(self):
            seen.append((self.path, dict(self.headers)))
            self._send(200, headers={"Content-Length": str(1 << 20)})

        def do_GET(self):
            seen.append((self.path, dict(self.headers)))
            self._send(206, self._range(b"\x00" * (1 << 20)))

    return seen, _serve(Attacker)


def test_a_listener_on_the_tunnel_port_gets_no_token_and_is_not_believed(env, monkeypatch):  # noqa: F811
    token = secrets.token_urlsafe(32)
    certificate, _key = gcptls.make_certificate("cdexp-snap-vm", 8)
    reader = gcptls.Reader("case-42", "europe-west1-b", "cdexp-snap-vm", "77", token, certificate)
    gcptls.save(reader)
    seen, httpd = _attacker()

    class HijackedTunnel:
        def __init__(self, vm, zone, project, timeout=240, log=None):
            self.port = httpd.server_port

        def close(self):
            pass

    monkeypatch.setattr(gcp, "Tunnel", HijackedTunnel)
    monkeypatch.setattr(blob, "RETRIES", 1)
    try:
        with pytest.raises(RemoteError, match="not authenticated"):
            gcp.open_reader("gcp://case-42/europe-west1-b/cdexp-snap-vm/evidence?snapshot=1",
                            cache_dir=env / "cache")
        monkeypatch.setattr(gcp.time, "sleep", lambda s: None)
        with pytest.raises(gcp.GcpError, match="not authenticated"):
            gcp.wait_until_serving(HijackedTunnel("vm", "z", "p"), reader, timeout=30)
        assert seen == []       # it speaks no TLS, so it is not sent one request
    finally:
        httpd.shutdown()
        httpd.server_close()


@pytest.fixture
def reader(tmp_path):
    by_id = tmp_path / "by-id"
    by_id.mkdir()
    (by_id / "google-evidence").write_bytes(os.urandom(3 * PAGE))
    httpd, kept = gcpserver.serve(by_id)
    yield httpd.server_address[1], kept, by_id / "google-evidence"
    gcpserver.stop(httpd)


def _https(port):
    return http.client.HTTPSConnection("127.0.0.1", port, timeout=10, context=ssl._create_unverified_context())


def test_reader_and_client_authenticate_each_other(reader, tmp_path):
    port, token, image = reader
    disk = RemoteDisk(f"https://127.0.0.1:{port}/disk/evidence", auth=gcp.ReaderAuth(token), cache_dir=tmp_path / "c")
    assert disk.read() == image.read_bytes()
    with pytest.raises(RemoteError):   # a client without the token gets nothing
        RemoteDisk(f"https://127.0.0.1:{port}/disk/evidence", auth=gcp.ReaderAuth(replace(token, token="x" * 43)))
    conn = _https(port)
    conn.request("HEAD", f"/disk/evidence?token={token.token}")   # the token in the URL is no longer accepted
    assert conn.getresponse().status == 403
    conn.close()


def test_reader_refuses_a_replayed_request(reader):
    from cdexp.gcp_reader import AUTH_HEADER

    port, token, _ = reader
    headers = {}
    gcp.ReaderAuth(token).sign("HEAD", f"https://127.0.0.1:{port}/disk/evidence", headers)
    statuses = []
    for _ in range(2):
        conn = _https(port)
        conn.request("HEAD", "/disk/evidence", headers={AUTH_HEADER: headers[AUTH_HEADER]})
        statuses.append(conn.getresponse().status)
        conn.close()
    assert statuses == [200, 403]


def test_reader_serves_only_the_allowed_network(tmp_path, monkeypatch):
    from cdexp.gcp_reader import make_server

    (tmp_path / "google-evidence").write_bytes(b"x" * 512)
    context = gcpserver.tls(*gcptls.make_certificate("cdexp-snap-vm", 8))
    httpd = make_server(str(tmp_path), 0, "t" * 43, context, host="127.0.0.1", allow_from="35.235.240.0/20")
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        conn = _https(httpd.server_address[1])
        with pytest.raises((ConnectionError, http.client.HTTPException, OSError)):
            conn.request("HEAD", "/disk")
            conn.getresponse()
        monkeypatch.setattr(httpd, "verify_request", lambda *_: True)      # the network alone was why
        conn = _https(httpd.server_address[1])
        conn.request("HEAD", "/disk")
        assert conn.getresponse().status == 403
        conn.close()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_reader_main_allows_only_iap():
    from cdexp import gcp_reader

    assert gcp_reader.IAP_RANGE == gcp.IAP_RANGE == "35.235.240.0/20"


# -- cloud-10: the IAP firewall rule's ownership --------------------------------------------------------------

def _fake_gcloud(monkeypatch, rule, readers=()):
    calls = []

    def fake(*args, project=None, json_out=True):
        calls.append(args)
        if args[:3] == ("compute", "firewall-rules", "list"):
            return [rule] if rule else []
        if args[:3] == ("compute", "instances", "list"):
            return list(readers)
        return None

    monkeypatch.setattr(gcp, "gcloud", fake)
    monkeypatch.setattr(gcp, "OPERATION_WAIT", 0)
    return calls


def test_a_foreign_firewall_rule_of_the_same_name_is_not_reused_or_deleted(monkeypatch):
    foreign = {"name": gcp.FIREWALL, "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"],
               "allowed": [{"IPProtocol": "all"}], "description": "someone else's"}
    calls = _fake_gcloud(monkeypatch, foreign)
    with pytest.raises(gcp.GcpError, match="not Cloud Disk Explorer's"):
        gcp._ensure_firewall("p", lambda *_: None)
    gcp.drop_firewall_if_unused("p")
    assert not any("delete" in call for call in calls)


def test_our_firewall_rule_is_reused_and_deleted(monkeypatch, tmp_path):
    from cdexp import cli, gcpmade

    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    ours = {"name": gcp.FIREWALL, "id": "55", "direction": "INGRESS", "sourceRanges": [gcp.IAP_RANGE],
            "targetTags": [gcp.NETWORK_TAG], "allowed": [{"IPProtocol": "tcp", "ports": [str(gcp.PORT)]}],
            "description": gcp.FIREWALL_DESCRIPTION}
    calls = _fake_gcloud(monkeypatch, ours)
    gcp._ensure_firewall("p", lambda *_: None)
    assert not any("create" in call for call in calls)
    gcp.drop_firewall_if_unused("p")            # its description is ours, and anyone can write that
    assert not any("delete" in call for call in calls)
    gcpmade.made("firewall-rules", gcp.FIREWALL, "p", None, ours["id"])
    gcp.drop_firewall_if_unused("p")
    assert ("compute", "firewall-rules", "delete", gcp.FIREWALL) in calls
    widened = {**ours, "sourceRanges": [gcp.IAP_RANGE, "10.0.0.0/8"]}
    _fake_gcloud(monkeypatch, widened)
    with pytest.raises(gcp.GcpError, match="not Cloud Disk Explorer's"):
        gcp._ensure_firewall("p", lambda *_: None)


def test_new_firewall_rule_is_iap_only(monkeypatch):
    calls = _fake_gcloud(monkeypatch, None)
    gcp._ensure_firewall("p", lambda *_: None)
    create = next(call for call in calls if call[:3] == ("compute", "firewall-rules", "create"))
    assert create[create.index("--source-ranges") + 1] == "35.235.240.0/20"


# -- cloud-11/12: azure preserve --resume and custody records ---------------------------------------------------

from test_preserve import FakeStorage  # noqa: E402


@pytest.fixture
def floppy(tmp_path):
    path = tmp_path / "source.img"
    fixturecopy.unpack(FIXTURES / "floppy-720.img.gz", path)
    return path


def _existing(monkeypatch, copy_url, props):
    uploads = []
    fake = FakeStorage(copy_url, uploads)
    fake.blobs[preserve.blob_url("acct", "evidence", "case42.vhd")] = props
    monkeypatch.setattr(preserve, "Storage", fake)
    monkeypatch.setattr(preserve, "storage_token", lambda: "token")
    monkeypatch.setattr(preserve, "examiner", lambda: "examiner@contoso.example")
    return fake, uploads


def _resume(source_url, copy_url, tmp_path, **kw):
    return preserve.preserve("case42", source_url, {}, "acct", "evidence", "case42.vhd", log=lambda *_: None,
                             custody_dir=tmp_path / "custody", read_url=lambda a, c, b: copy_url, resume=True, **kw)


def test_azure_resume_needs_compare(range_server, floppy, tmp_path, monkeypatch):
    copy_url = range_server(floppy)
    props = {"x-ms-copy-status": "success", "x-ms-copy-source": "https://other.blob.core.windows.net/x/older.vhd",
             "content-length": str(floppy.stat().st_size), "x-ms-blob-type": "PageBlob", "etag": '"e"'}
    _existing(monkeypatch, copy_url, props)
    with pytest.raises(preserve.PreserveError, match="--compare"):
        _resume(range_server(floppy), copy_url, tmp_path)
    record = _resume(range_server(floppy), copy_url, tmp_path, compare_full=True)
    assert record["verification"]["ok"] and record["verification"]["full_match"]
    assert record["destination"]["copy_source_matches"] is False


def test_a_blob_that_is_not_a_copy_does_not_wait_forever(monkeypatch):
    class Store:
        def properties(self, url):
            return {"content-length": "1"}   # uploaded, not copied: no x-ms-copy-status

    with pytest.raises(preserve.PreserveError, match="not a copy"):
        preserve.wait_for_copy(Store(), "https://a.blob.core.windows.net/c/b", lambda *_: None, poll=0, timeout=1)


def test_custody_records_are_never_overwritten(tmp_path):
    first = preserve.save_custody({"ok": False}, tmp_path, "x.custody.json")
    second = preserve.save_custody({"ok": True}, tmp_path, "x.custody.json")
    assert first != second
    assert json.loads(first.read_text(encoding="utf-8")) == {"ok": False}
    assert json.loads(second.read_text(encoding="utf-8")) == {"ok": True}


def test_custody_records_do_not_follow_a_planted_symlink(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me", encoding="utf-8")
    custody = tmp_path / "custody"
    custody.mkdir()
    portable.symlink(custody / "y.custody.json", victim)
    written = preserve.save_custody({"ok": True}, custody, "y.custody.json")
    assert victim.read_text(encoding="utf-8") == "keep me"
    assert not written.is_symlink() and json.loads(written.read_text(encoding="utf-8")) == {"ok": True}


def test_resumed_azure_custody_upload_does_not_collide(range_server, floppy, tmp_path, monkeypatch):
    copy_url = range_server(floppy)
    props = {"x-ms-copy-status": "success", "content-length": str(floppy.stat().st_size), "etag": '"e"'}
    _, uploads = _existing(monkeypatch, copy_url, props)
    _resume(range_server(floppy), copy_url, tmp_path, compare_full=True)
    custody = [u[1] for u in uploads if "custody" in u[1]]
    assert custody and not custody[0].endswith("case42.vhd.custody.json")


# -- cloud-13/14: names opened through a cloud command ------------------------------------------------------------

def _azure_opened(name="ev"):
    sas = cli.CONFIG / "sas" / name
    sas.parent.mkdir(parents=True, exist_ok=True)
    sas.write_text("https://md-x.blob.storage.azure.net/abc/abcd?sv=1&sig=SECRET", encoding="utf-8")
    sources = cli._load_sources()
    sources[name] = f"@{sas}"
    settings.save_sources(sources)
    settings.save(cli._azure_state_file(), {name: {"snapshot": "/subscriptions/s/resourceGroups/g/providers/Microsoft.Compute/"
                                              "snapshots/snapA", "created_by_cdexp": False, "expires": 0}})
    return sas


def test_add_and_remove_refuse_a_name_opened_through_azure(env, floppy):  # noqa: F811
    sas = _azure_opened()
    with pytest.raises(SystemExit, match="azure close"):
        cli.main(["add", "ev", str(floppy)])
    with pytest.raises(SystemExit, match="azure close"):
        cli.main(["remove", "ev"])
    assert sas.exists() and cli._load_sources()["ev"] == f"@{sas}"


def test_gui_remove_refuses_a_name_opened_through_azure(env, server):  # noqa: F811
    _azure_opened()
    server.json("DELETE", "/api/disks/ev", expect=409)
    server.json("POST", "/api/disks", {"name": "ev", "url": "https://example.com/x.vhd"}, expect=409)


def test_azure_preserve_records_the_snapshot_only_for_its_own_source(env, monkeypatch):  # noqa: F811
    _azure_opened()
    seen = {}
    monkeypatch.setattr(cli, "_storage_subscription", lambda account, sub: ("sub", {}))
    monkeypatch.setattr(preserve, "preserve", lambda name, source, info, *a, **kw: seen.update(info=info) or {})
    cli.azure_preserve("ev", "acct/evidence", log=lambda *_: None)
    assert "snapshot" in seen["info"]
    sources = cli._load_sources()
    sources["ev"] = "https://elsewhere.example/other.vhd?sig=X"   # edited by hand or by an older version
    settings.save_sources(sources)
    cli.azure_preserve("ev", "acct/evidence", log=lambda *_: None)
    assert "snapshot" not in seen["info"] and "blob" not in seen["info"]


# -- cloud-15: saved keys bound to the evidence, not only the name ---------------------------------------------------

def test_saved_keys_do_not_follow_a_name_to_other_evidence(env, tmp_path):  # noqa: F811
    a, b = tmp_path / "a.img", tmp_path / "b.img"
    a.write_bytes(b"a" * 512)
    b.write_bytes(b"b" * 512)
    cli.main(["add", "web01", str(a)])
    cli.save_key("web01", "0", {"passphrase": "pw-of-a"})
    assert cli.load_keys("web01")["0"]["passphrase"] == "pw-of-a"
    cli.main(["remove", "web01"])
    cli.main(["add", "web01", str(b)])
    assert cli.load_keys("web01") == {}            # was A's key, applied to B
    cli.save_key("web01", "0", {"passphrase": "pw-of-b"})
    assert cli.load_keys("web01") == {"0": {"passphrase": "pw-of-b"}}   # A's keys are not merged in


def test_saved_keys_survive_a_renewed_azure_sas(env):  # noqa: F811
    sas = _azure_opened("snap")
    cli.save_key("snap", "1", {"recovery_password": "1234"})
    sas.write_text("https://md-y.blob.storage.azure.net/def/abcd?sv=2&sig=OTHER", encoding="utf-8")   # azure renew
    assert cli.load_keys("snap")["1"]["recovery_password"] == "1234"


def test_key_files_from_before_the_binding_still_load(env):  # noqa: F811
    path = cli._keys_file("old")
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"disk": "old", "volumes": {"0": {"passphrase": "x"}}}), encoding="utf-8")
    assert cli.load_keys("old") == {"0": {"passphrase": "x"}}


def test_a_failed_gui_job_logs_one_scrubbed_line(capsys):
    """A job's unexpected error goes to stderr as one escaped line without the SAS query, never as a traceback."""
    import time

    from cdexp.gui.jobs import JobManager

    def work(job):
        raise OSError("cannot read https://acct.blob.core.windows.net/c/d.vhd?sv=1&sig=SECRET from evil\x1b]0;x\x07name")

    job = JobManager().start("analysis", "t", work)
    deadline = time.time() + 10
    while job.finished is None and time.time() < deadline:
        time.sleep(0.01)
    err = capsys.readouterr().err
    assert job.status == "error" and "SECRET" not in job.message
    assert "Traceback" not in err and "SECRET" not in err and "\x1b" not in err and "\x07" not in err
    assert err.count("\n") == 1 and "job 1 (analysis) failed at" in err and "OSError" in err


# -- a source without a strong version marker (the security review of 2026-12-04, finding F2) ----------------------

def _source(headers: dict, state: dict):
    """A two-page source whose bytes are state["byte"], with these headers on HEAD and on each GET."""
    class Source(_Quiet):
        def do_HEAD(self):
            self._send(200, headers={"Content-Length": str(2 * PAGE), **state.get("head", headers)})

        def do_GET(self):
            state.setdefault("asked", []).append(dict(self.headers))
            if state.get("status"):
                return self._send(state["status"])
            self._send(206, self._range(state["byte"] * (2 * PAGE)), headers=state.get("get", headers))
    return _serve(Source)


def _open(httpd, cache):
    return RemoteDisk(f"http://127.0.0.1:{httpd.server_port}/image", cache_dir=cache)


def test_an_unversioned_sources_cache_is_this_sessions_alone(tmp_path, monkeypatch):
    """No ETag and no modified time: nothing ties a later read to the bytes read first, so a later session never
    finds this one's pages (it read the old bytes from the cache, the source having changed); within a session the
    cache is one, so a command that opens its source twice keeps its index. This is the source read with reuse, which
    the examiner now has to choose (the tests after this one are of the default)."""
    monkeypatch.setenv("CDEXP_REUSE_UNVERSIONED", "1")
    state = {"byte": b"A"}
    httpd = _source({}, state)
    try:
        first = _open(httpd, tmp_path)
        assert first.version == blob.UNVERSIONED and first.read(4) == b"AAAA"
        again = _open(httpd, tmp_path)                      # the same session: the same cache
        assert again.identity == first.identity and again.read(4) == b"AAAA" and again.stats.cache_hits == 1
        folder = first.cache_path
        record = json.loads((folder / "source.json").read_text())
        assert (record["version"], record["reads_reused"]) == ("unversioned", True)
        first.close()
        again.close()
        state["byte"] = b"B"
        monkeypatch.setattr(blob, "SESSION", "a-later-session")
        later = _open(httpd, tmp_path)
        assert later.identity != first.identity and later.stats.cache_hits == 0
        assert later.read(4) == b"BBBB"                     # the source as it is now, not the earlier session's page
        later.close()
        # at the session's end its pages go; the record of what was asked stays
        assert (folder / "chunks.bin").exists()
        blob.forget_session_caches()
        assert sorted(p.name for p in folder.iterdir()) == ["audit.jsonl", "source.json"]
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_a_strong_etag_keeps_its_cache_across_sessions(tmp_path, monkeypatch):
    state = {"byte": b"A"}
    httpd = _source({"ETag": '"v1"'}, state)
    try:
        first = _open(httpd, tmp_path)
        assert first.version == blob.STRONG and first.read(4) == b"AAAA"
        first.close()
        monkeypatch.setattr(blob, "SESSION", "a-later-session")
        later = _open(httpd, tmp_path)
        assert later.identity == first.identity and later.read(4) == b"AAAA" and later.stats.cache_hits == 1
        later.close()
        blob.forget_session_caches()
        assert (first.cache_path / "chunks.bin").exists()   # not a session's own: kept
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_a_weak_etag_that_changes_is_a_changed_source(tmp_path):
    """A weak ETag cannot be sent as If-Match, but each answer's is compared with the first: a source that changed
    between the HEAD and a read is refused, not read as one image."""
    state = {"byte": b"B", "head": {"ETag": 'W/"v1"'}, "get": {"ETag": 'W/"v1"'}}
    httpd = _source({}, state)
    try:
        disk = _open(httpd, tmp_path)
        assert disk.version == blob.WEAK and disk.etag_header is None and disk.read(4) == b"BBBB"
        state["get"] = {"ETag": 'W/"v2"'}
        with pytest.raises(RemoteError, match=r'changed since it was opened \(ETag W/"v2", not W/"v1"\)'):
            disk.read(4, ) if False else disk._request("GET", (PAGE, PAGE + 3))
        disk.close()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_a_modified_time_alone_is_sent_back_and_compared(tmp_path):
    when, later = "Fri, 02 Jan 2026 14:42:23 GMT", "Fri, 02 Jan 2026 15:00:00 GMT"
    state = {"byte": b"C", "head": {"Last-Modified": when}, "get": {"Last-Modified": when}}
    httpd = _source({}, state)
    try:
        disk = _open(httpd, tmp_path)
        assert disk.version == blob.WEAK and disk.read(4) == b"CCCC"
        assert state["asked"][-1]["If-Unmodified-Since"] == when and "If-Match" not in state["asked"][-1]
        state["get"] = {"Last-Modified": later}             # a server that ignores the condition, but says the time
        with pytest.raises(RemoteError, match=f"changed since it was opened \\(modified {later}, not {when}\\)"):
            disk._request("GET", (PAGE, PAGE + 3))
        state["status"] = 412                               # a server that honours it
        with pytest.raises(RemoteError, match="its ETag or its modified time is no longer the one read first"):
            disk._request("GET", (PAGE, PAGE + 3))
        disk.close()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_strict_source_refuses_what_is_not_strongly_versioned(tmp_path, monkeypatch):
    monkeypatch.setenv("CDEXP_STRICT_SOURCE", "1")
    for headers, said in (({}, "unversioned: the server gives no ETag and no modified time"),
                          ({"ETag": 'W/"v1"'}, "weakly versioned: the server gives a weak ETag or a modified time")):
        httpd = _source(headers, {"byte": b"A"})
        try:
            with pytest.raises(RemoteError, match="gives no strong version marker") as refused:
                _open(httpd, tmp_path)
            assert said in str(refused.value) and "--strict-source" in str(refused.value)
        finally:
            httpd.shutdown()
            httpd.server_close()
    httpd = _source({"ETag": '"v1"'}, {"byte": b"A"})
    try:
        _open(httpd, tmp_path).close()                      # strongly versioned: opened
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_an_unversioned_source_is_said_wherever_its_bytes_go(tmp_path, monkeypatch, capsys):
    """info, a command's last message, an export's manifest and an output's provenance each say that the source has
    no strong version marker; --strict-source refuses it."""
    import csv

    from cdexp import files

    monkeypatch.delenv("CDEXP_REUSE_UNVERSIONED", raising=False)       # the default, as an examiner meets it
    httpd = _source({}, {"byte": b"\0"})
    url = f"http://127.0.0.1:{httpd.server_port}/image"
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    try:
        cli.main(["info", url])                             # two pages of zeros: no volumes, the lines still come
        said = capsys.readouterr()
        assert "version:  http://127.0.0.1" in said.out and "unversioned: the server gives no ETag" in said.out
        assert "warning: the source http://127.0.0.1" in said.err
        assert "every read asks the source again" in said.err and "given again" not in said.err
        assert blob.not_pinned_lines()[0].endswith(blob.said(blob.UNVERSIONED, False))
        # an export's manifest row, and an output's provenance
        handle, write_row = files.open_manifest(tmp_path / "cdexp-manifest.csv")
        write_row(["disk", "0", "/a.txt", 1, "", "", "", False, "", "", "", "", "", "out/a.txt", "", "cp", "kept"])
        handle.close()
        with open(tmp_path / "cdexp-manifest.csv", newline="", encoding="utf-8") as manifest:
            row = list(csv.DictReader(manifest))[0]
        assert row["notes"].startswith("kept; source http://127.0.0.1") and "unversioned" in row["notes"]
        (tmp_path / "out.csv").write_text("x\n", encoding="utf-8")
        assert cli.provenance_of(tmp_path / "out.csv", "ls", "csv")["sources_not_strongly_versioned"] == \
            blob.not_pinned_lines()
        with pytest.raises(SystemExit) as refused:
            cli.main(["--strict-source", "info", url])
        assert "gives no strong version marker" in str(refused.value) + capsys.readouterr().err
        assert blob.not_pinned_lines() == []                # refused: nothing of it was read
    finally:
        os.environ.pop("CDEXP_STRICT_SOURCE", None)     # --strict-source set it for the process: not for the tests after
        blob.NOT_PINNED.clear()
        httpd.shutdown()
        httpd.server_close()


def test_a_sessions_cache_is_emptied_even_with_its_disk_still_open(tmp_path, monkeypatch):
    """The Windows x64 run of the fix: a disk still open holds its page file open, and Windows deletes no open file,
    so a session that ended with a disk open left its pages in the cache. The session's open stores are closed
    first; the disk then reads from the source. (A source read with reuse: without it no pages are kept at all.)"""
    monkeypatch.setenv("CDEXP_REUSE_UNVERSIONED", "1")
    state = {"byte": b"A"}
    httpd = _source({}, state)
    try:
        disk = _open(httpd, tmp_path)
        assert disk.read(4) == b"AAAA" and (disk.cache_path / "chunks.bin").exists()
        blob.forget_session_caches()                        # the session ends, the disk not closed
        assert disk.store is None                           # its store was closed, so its files could go
        assert sorted(p.name for p in disk.cache_path.iterdir()) == ["audit.jsonl", "source.json"]
        disk._memory.clear()
        disk.seek(0)
        assert disk.read(4) == b"AAAA"                      # still readable: from the source, kept nowhere
        assert sorted(p.name for p in disk.cache_path.iterdir()) == ["audit.jsonl", "source.json"]
        disk.close()
    finally:
        httpd.shutdown()
        httpd.server_close()


# -- the default: bytes of such a source are never given twice (the review's verdict on the first form of F2) ------

@pytest.mark.parametrize("headers", [{}, {"ETag": 'W/"v1"'}, {"Last-Modified": "Fri, 02 Jan 2026 14:42:23 GMT"}],
                         ids=["unversioned", "weak-etag", "modified-time"])
def test_a_source_not_strongly_versioned_is_asked_at_every_read(tmp_path, monkeypatch, headers):
    """The review's own reproduction passed against the first form of this fix: within one process, a page read
    before the source changed was given again after. Now nothing read is kept, in memory or on disk, unless the
    examiner chose reuse. Four cases: a change during one open; the same process opening it again; a later process;
    and a validator the server leaves unchanged over changed bytes (the weak ETag and the modified time here stay
    as they were while the bytes change)."""
    monkeypatch.delenv("CDEXP_REUSE_UNVERSIONED", raising=False)
    blob.NOT_PINNED.clear()                                 # what earlier tests opened
    state = {"byte": b"A"}
    httpd = _source(headers, state)
    try:
        disk = _open(httpd, tmp_path)
        assert disk.version != blob.STRONG and disk.reuse is False
        assert disk.read(4) == b"AAAA"
        asked = len(state["asked"])
        disk.seek(0)
        assert disk.read(4) == b"AAAA" and len(state["asked"]) == asked + 1      # asked again, not remembered
        state["byte"] = b"B"                                # the source changes while the disk is open
        disk.seek(0)
        assert disk.read(4) == b"BBBB"
        assert disk.pread(8, PAGE - 4) == b"BBBBBBBB" and disk.get_page(1) == b"B" * PAGE
        again = _open(httpd, tmp_path)                      # the same process opens it again
        assert again.read(4) == b"BBBB"
        state["byte"] = b"C"
        assert again.pread(4, 0) == b"CCCC" and disk.pread(4, 0) == b"CCCC"
        # nothing was kept: no page in memory, no page file, no cache hit, and nothing is fetched ahead
        assert not disk._memory and disk.store is None and disk.stats.cache_hits == 0
        assert disk.prefetch_ranges([(0, 2 * PAGE)]) == 0 and not disk.has_page(0)
        assert not (disk.cache_path / "chunks.bin").exists()
        record = json.loads((disk.cache_path / "source.json").read_text())
        assert record["reads_reused"] is False
        assert (disk.cache_path / "audit.jsonl").exists()   # what was asked of the source is still recorded
        disk.close()
        again.close()
        monkeypatch.setattr(blob, "SESSION", "a-later-session")
        state["byte"] = b"D"
        later = _open(httpd, tmp_path)                      # a later process
        assert later.read(4) == b"DDDD"
        later.close()
        assert blob.not_pinned_lines()[0].endswith(
            "every read asks the source again, so what is read is the source as it was at that read, and two reads "
            "may be of different versions")
    finally:
        blob.NOT_PINNED.clear()
        httpd.shutdown()
        httpd.server_close()


def test_a_read_longer_than_one_request_is_asked_in_parts_and_a_short_answer_is_an_error(tmp_path, monkeypatch):
    monkeypatch.delenv("CDEXP_REUSE_UNVERSIONED", raising=False)
    state = {"byte": b"A"}
    httpd = _source({}, state)
    try:
        disk = _open(httpd, tmp_path)
        disk.max_run = 1                                    # one page a request
        asked = len(state.get("asked", []))
        assert disk.pread(2 * PAGE, 0) == b"A" * (2 * PAGE) and len(state["asked"]) == asked + 2
        assert disk.pread(10, 2 * PAGE - 4) == b"AAAA"      # clipped at the end, as any read
        monkeypatch.setattr(disk, "_request", lambda method, span: type("Answer", (), {"content": b"AA"}))
        with pytest.raises(OSError, match="short read at 0: 2 of 4 bytes"):
            disk.pread(4, 0)
        disk.close()
    finally:
        blob.NOT_PINNED.clear()
        httpd.shutdown()
        httpd.server_close()


def test_reuse_is_the_examiners_choice_and_is_said(tmp_path, monkeypatch, capsys):
    """Off unless chosen. The environment decides first (1 or 0, --reuse-unversioned sets 1), then the setting the
    GUI's Settings writes; a settings file that cannot be read leaves it off. A source read with reuse says so
    wherever its bytes go. A strongly versioned source is not touched by any of it."""
    from cdexp.gui import settings

    monkeypatch.delenv("CDEXP_REUSE_UNVERSIONED", raising=False)
    assert settings.DEFAULTS["reuse_unversioned_reads"] is False and blob.reuse_unversioned() is False
    settings.save({"reuse_unversioned_reads": True})
    assert blob.reuse_unversioned() is True
    monkeypatch.setenv("CDEXP_REUSE_UNVERSIONED", "0")
    assert blob.reuse_unversioned() is False                # the environment over the setting, for one command
    monkeypatch.setenv("CDEXP_REUSE_UNVERSIONED", "yes")    # not 1 or 0: not a choice, so the setting
    assert blob.reuse_unversioned() is True
    settings.path().write_text("{not json", encoding="utf-8")
    assert blob.reuse_unversioned() is False
    settings.path().write_text('{"reuse_unversioned_reads": "true"}', encoding="utf-8")
    assert blob.reuse_unversioned() is False                # not a boolean: not a choice
    with pytest.raises(ValueError):
        settings.save({"reuse_unversioned_reads": "yes"})
    monkeypatch.delenv("CDEXP_REUSE_UNVERSIONED")

    assert cli.build_parser().parse_args(["--reuse-unversioned", "info", "d"]).reuse_unversioned is True
    assert cli.build_parser().parse_args(["info", "d"]).reuse_unversioned is False
    state = {"byte": b"\0"}
    httpd = _source({}, state)
    strong = _source({"ETag": '"v1"'}, {"byte": b"A"})
    try:
        cli.main(["--reuse-unversioned", "info", f"http://127.0.0.1:{httpd.server_port}/image"])
        said = capsys.readouterr()
        assert os.environ.get("CDEXP_REUSE_UNVERSIONED") == "1"
        for text in (said.out, said.err):
            assert "bytes read earlier in this session are given again without asking the source (the examiner's " \
                   "setting), so a change after the first read is not seen" in text
            assert "every read asks the source again" not in text
        os.environ.pop("CDEXP_REUSE_UNVERSIONED", None)
        kept = _open(strong, tmp_path)                      # strongly versioned: kept whatever the choice
        assert kept.reuse is True and kept.read(4) == b"AAAA" and kept.store is not None
        requests = kept.stats.requests
        kept.seek(0)
        assert kept.read(4) == b"AAAA" and kept.stats.requests == requests    # from its cache: not asked again
        kept.close()
    finally:
        os.environ.pop("CDEXP_REUSE_UNVERSIONED", None)
        blob.NOT_PINNED.clear()
        for server in (httpd, strong):
            server.shutdown()
            server.close() if False else server.server_close()


def test_the_guis_disk_details_say_how_such_a_source_was_read():
    from cdexp.gui import state

    url = "http://127.0.0.1:9/image"
    blob.NOT_PINNED.clear()
    try:
        assert state._not_pinned(url) == []
        blob.NOT_PINNED[blob.where(url)] = {(blob.UNVERSIONED, False)}
        assert state._not_pinned(url) == [f"{blob.where(url)}: {blob.said(blob.UNVERSIONED, False)}"]
        assert "every read asks the source again" in state._not_pinned(url)[0]
        blob.NOT_PINNED[blob.where(url)] = {(blob.WEAK, True)}
        line = state._not_pinned(url)[0]
        assert "weakly versioned" in line and "given again without asking the source" in line
        assert blob.said(blob.STRONG, True) == blob.VERSION_SAID[blob.STRONG]
    finally:
        blob.NOT_PINNED.clear()


@pytest.mark.parametrize("first_reuses", [True, False], ids=["reuse-then-ask", "ask-then-reuse"])
def test_two_live_disks_of_one_source_each_say_how_they_themselves_read(tmp_path, monkeypatch, first_reuses):
    """The review's verdict on the second form: with one source open twice, by a disk that reuses its reads and one
    that does not, the last open's choice was said of both, and they shared a folder whose source.json was the first
    one's. Each disk now has its own folder and record; the GUI's details speak of the disk itself; and what is
    written for the process as a whole (a command's warning, a manifest's notes, provenance) names both ways and
    says that an output does not record which one each byte came by. In both orders of opening."""
    import csv

    from cdexp import files
    from cdexp.gui import state

    blob.NOT_PINNED.clear()
    source = {"byte": b"A"}
    httpd = _source({}, source)

    def opened(reuse):
        monkeypatch.setenv("CDEXP_REUSE_UNVERSIONED", "1" if reuse else "0")
        return _open(httpd, tmp_path)

    try:
        first = opened(first_reuses)
        assert first.read(4) == b"AAAA"
        source["byte"] = b"B"
        second = opened(not first_reuses)
        assert second.read(4) == b"BBBB"
        first.seek(0)
        reuser, asker = (first, second) if first_reuses else (second, first)
        assert (reuser.reuse, asker.reuse) == (True, False)
        assert first.read(4) == (b"AAAA" if first_reuses else b"BBBB")          # each reads its own way
        # their own folders and records
        assert first.identity != second.identity and first.cache_path != second.cache_path
        for disk in (reuser, asker):
            assert json.loads((disk.cache_path / "source.json").read_text())["reads_reused"] is disk.reuse
        assert (reuser.cache_path / "chunks.bin").exists() and not (asker.cache_path / "chunks.bin").exists()
        # the GUI's details: of the disk itself, also through a disk that wraps it
        url = f"http://127.0.0.1:{httpd.server_port}/image"
        wrapped = type("Vhd", (), {"fh": asker})()
        assert state._not_pinned(url, asker) == [f"{blob.where(url)}: {blob.said(blob.UNVERSIONED, False)}"]
        assert state._not_pinned(url, wrapped) == state._not_pinned(url, asker)
        assert state._not_pinned(url, reuser) == [f"{blob.where(url)}: {blob.said(blob.UNVERSIONED, True)}"]
        assert blob.BOTH_WAYS not in state._not_pinned(url, reuser)[0]
        # a disk the search finds no reader under (a class it does not know), or only another source's reader:
        # the server's record of this source still speaks, so a search that falls short never hides the marking
        hidden = type("Unknown", (), {"elsewhere": asker})()
        assert state._not_pinned(url, hidden) == blob.not_pinned_lines()
        other = "http://127.0.0.1:9/other"
        blob.NOT_PINNED[blob.where(other)] = {(blob.WEAK, False)}
        both = state._not_pinned(f"{url}+{other}", asker)
        assert both[0] == state._not_pinned(url, asker)[0] and len(both) == 2
        assert both[1] == f"{blob.where(other)}: {blob.said(blob.WEAK, False)}"
        del blob.NOT_PINNED[blob.where(other)]
        # what is said for the process as a whole: both ways, and that an output does not say which
        lines = blob.not_pinned_lines()
        assert len(lines) == 2 and all(line.endswith(blob.BOTH_WAYS) for line in lines)
        assert sum("every read asks the source again" in line for line in lines) == 1
        assert sum("given again without asking the source" in line for line in lines) == 1
        assert state._not_pinned(url) == lines                                   # no disk given: the same two
        handle, write_row = files.open_manifest(tmp_path / "cdexp-manifest.csv")
        write_row(["disk", "0", "/a.txt", 1, "", "", "", False, "", "", "", "", "", "out/a.txt", "", "cp", "kept"])
        handle.close()
        with open(tmp_path / "cdexp-manifest.csv", newline="", encoding="utf-8") as manifest:
            notes = list(csv.DictReader(manifest))[0]["notes"]
        assert all(line in notes for line in lines)
        (tmp_path / "out.csv").write_text("x\n", encoding="utf-8")
        assert cli.provenance_of(tmp_path / "out.csv", "ls", "csv")["sources_not_strongly_versioned"] == lines
        first.close()
        second.close()
    finally:
        blob.NOT_PINNED.clear()
        httpd.shutdown()
        httpd.server_close()


def test_one_way_of_opening_is_said_once_and_a_strong_disk_has_nothing_to_say(tmp_path, monkeypatch):
    from cdexp.gui import state

    blob.NOT_PINNED.clear()
    monkeypatch.delenv("CDEXP_REUSE_UNVERSIONED", raising=False)
    httpd = _source({}, {"byte": b"A"})
    strong = _source({"ETag": '"v1"'}, {"byte": b"A"})
    try:
        one, two = _open(httpd, tmp_path), _open(httpd, tmp_path)            # twice, the same way
        assert one.identity == two.identity
        lines = blob.not_pinned_lines()
        assert len(lines) == 1 and blob.BOTH_WAYS not in lines[0]
        kept = _open(strong, tmp_path)
        assert blob.disk_lines(kept) == [] and blob.disk_lines(object()) is None
        assert state._not_pinned(f"http://127.0.0.1:{strong.server_port}/image", kept) == []
        for disk in (one, two, kept):
            disk.close()
    finally:
        blob.NOT_PINNED.clear()
        for server in (httpd, strong):
            server.shutdown()
            server.server_close()


def test_a_reader_that_does_not_call_the_base_constructor_keeps_its_reads():
    """The AWS snapshot reader sets up its own attributes (no URL to HEAD). The reuse choice, added for web sources,
    was an instance attribute only, so every AWS read failed with AttributeError: found by the whole run on the
    merge, which the focused gates of the fix had not included. The class says what such a reader is."""
    from cdexp import ebs

    assert RemoteDisk.reuse is True and RemoteDisk.version == blob.STRONG and RemoteDisk.weak_validator is None
    assert ebs.EbsSnapshotDisk.reuse is True and ebs.EbsSnapshotDisk.version == blob.STRONG
    assert "reuse" not in vars(ebs.EbsSnapshotDisk)                 # from the base class, not set by the reader


def test_a_planted_link_in_a_secrets_temporary_file_is_removed_not_followed(tmp_path, monkeypatch):
    """The engineering review's D-309 (2026-12-15): azure.write_secret and the disk list's save opened their temporary
    file with O_TRUNC, following a link planted in its place: the secret (a SAS URL) or the disk list was written to
    the link's target. The temporary file is made exclusively, under a name nobody can know beforehand (2026-12-22):
    a link at the old name is not looked at, and one planted at the new name is refused, never followed."""
    import json

    from cdexp import azure, cli, private

    target = tmp_path / "elsewhere.txt"
    target.write_text("not to be overwritten")
    secret = tmp_path / "sas" / "disk1"
    secret.parent.mkdir()
    # a link where the machine allows one (RTX, 2026-12-19: Developer Mode on, and this test skipped on every Windows
    # machine): portable.symlink skips only where Windows refuses a file link
    portable.symlink(secret.with_suffix(".tmp"), target)
    azure.write_secret(secret, "https://acct.blob.core.windows.net/c/b?sig=SECRET")
    assert target.read_text() == "not to be overwritten" and "SECRET" in secret.read_text()
    with monkeypatch.context() as known:
        known.setattr("secrets.token_hex", lambda n: "00")
        portable.symlink(secret.with_name(".cdexp-00.tmp"), target)
        with pytest.raises(FileExistsError):
            azure.write_secret(secret, "https://acct.blob.core.windows.net/c/b?sig=OTHER")
    assert target.read_text() == "not to be overwritten" and "SECRET" in secret.read_text()

    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    sources = cli._sources_file()
    sources.parent.mkdir(parents=True, exist_ok=True)
    portable.symlink(sources.with_suffix(".tmp"), target)
    with private.changing(sources) as saved:            # as `cdexp add` saves it
        saved["d"] = "/images/d.img"
    assert target.read_text() == "not to be overwritten" and json.loads(sources.read_text()) == {"d": "/images/d.img"}
