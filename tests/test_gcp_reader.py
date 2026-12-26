"""The reader VM's block server (cdexp/gcp_reader.py), run locally over the multi-filesystem fixture and read
with the same RemoteDisk that reads Azure blobs."""

import gzip
import http.client
import io
import json
import ssl
from dataclasses import replace
from pathlib import Path

import pytest

from cdexp import files, index
from cdexp.blob import RemoteDisk
from cdexp.disk import get_volume
from cdexp.gcp import ReaderAuth
from cdexp.gcp_reader import AUTH_HEADER, MAX_RANGE
import fixturecopy
import gcpserver

FIXTURES = Path(__file__).parent / "fixtures"
MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def served(tmp_path_factory):
    by_id = tmp_path_factory.mktemp("gcp")  # stands for /dev/disk/by-id
    image = by_id / "google-evidence"
    with gzip.open(FIXTURES / "multi-fs.img.gz") as src, open(image, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    (by_id / "google-persistent-disk-0").write_bytes(b"the boot disk")  # never served
    server, reader = gcpserver.serve(by_id)
    yield server.server_address[1], reader, image
    gcpserver.stop(server)


def _request(port, method, path, headers=None, token=None):
    """A request, signed with the reader's token when given (the token itself never travels). TLS here checks nothing:
    tests/test_gcp_tls.py is about that."""
    headers = dict(headers or {})
    if token:
        ReaderAuth(token).sign(method, f"https://127.0.0.1:{port}{path}", headers)
    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=10, context=ssl._create_unverified_context())
    conn.request(method, path, headers=headers)
    response = conn.getresponse()
    body = response.read()
    conn.close()
    return response, body


def test_every_file_through_remote_disk(served, tmp_path):
    port, token, _ = served
    disk = RemoteDisk(f"https://127.0.0.1:{port}/disk", cache_dir=tmp_path / "cache", auth=ReaderAuth(token))
    for label, fs_type in (("0", "ext"), ("1", "xfs"), ("2", "ntfs")):
        volume = get_volume(disk, label)
        assert volume.fs_type == fs_type
        index.build_index(volume, disk, tmp_path / f"{label}.sqlite", log=lambda *_: None)
        idx = index.open_index(tmp_path / f"{label}.sqlite")
        for path, digest in MANIFEST["files"].items():
            assert files.extract(volume, disk, idx.lookup(path), io.BytesIO())["sha256"] == digest
    assert token.token not in (disk.cache_path / "source.json").read_text(encoding="utf-8")


def test_token_is_required(served):
    port, token, _ = served
    assert _request(port, "HEAD", "/disk")[0].status == 403
    assert _request(port, "HEAD", "/disk", token=replace(token, token="x" * 43))[0].status == 403
    assert _request(port, "HEAD", f"/disk?token={token.token}")[0].status == 403   # the token itself is not accepted
    assert _request(port, "HEAD", "/other", token=token)[0].status == 404
    assert _request(port, "HEAD", "/disk/other")[0].status == 403  # no probing without the token
    assert _request(port, "HEAD", "/disk", token=token)[0].status == 200
    assert _request(port, "HEAD", "/disk/evidence", token=token)[0].status == 200
    signed = {}
    ReaderAuth(token).sign("HEAD", f"https://127.0.0.1:{port}/disk", signed)
    assert _request(port, "GET", "/disk", {AUTH_HEADER: signed[AUTH_HEADER], "Range": "bytes=0-9"})[0].status == 403


def test_only_evidence_devices(served):
    port, token, image = served
    for name in ("persistent-disk-0", "../google-evidence", "evidence-2", "evidence-x", "evidence/../evidence"):
        assert _request(port, "HEAD", f"/disk/{name}", token=token)[0].status == 404, name
    second = image.parent / "google-evidence-2"
    second.write_bytes(b"x" * 4096)  # attached while the server runs
    try:
        ok, _ = _request(port, "HEAD", "/disk/evidence-2", token=token)
        assert ok.status == 200 and ok.getheader("Content-Length") == "4096"
    finally:
        try:
            second.unlink()
        except PermissionError:     # Windows deletes no file the server holds open; the folder goes with the run
            pass


def test_ranges(served):
    port, token, image = served
    size = image.stat().st_size
    ok, body = _request(port, "GET", "/disk", {"Range": "bytes=512-1023"}, token=token)
    assert ok.status == 206 and body == image.read_bytes()[512:1024]
    assert ok.getheader("Content-Range") == f"bytes 512-1023/{size}"
    assert _request(port, "GET", "/disk", token=token)[0].status == 400
    assert _request(port, "GET", "/disk", {"Range": f"bytes=0-{MAX_RANGE}"}, token=token)[0].status == 400
    assert _request(port, "GET", "/disk", {"Range": f"bytes={size}-{size + 9}"}, token=token)[0].status == 416
    tail, body = _request(port, "GET", "/disk", {"Range": f"bytes={size - 10}-{size + 99}"}, token=token)
    assert tail.status == 206 and len(body) == 10


def test_nothing_but_reads(served):
    port, token, _ = served
    for method in ("PUT", "POST", "DELETE"):
        assert _request(port, method, "/disk", token=token)[0].status == 405


def test_a_refused_requests_body_is_not_read_as_another_request(served):
    """The engineering review's D-306 (2026-12-15): _refuse answered 405 without reading the body, and on HTTP/1.1
    the body's bytes were parsed as the next request on the connection. The connection is closed after it."""
    import socket

    port, _token, _ = served
    inner = b"GET /disk HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    raw = (b"POST /disk HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: " + str(len(inner)).encode() + b"\r\n\r\n"
           + inner)
    plain = socket.create_connection(("127.0.0.1", port), timeout=5)
    with ssl._create_unverified_context().wrap_socket(plain) as conn:
        conn.sendall(raw)
        answer = b""
        try:
            while chunk := conn.recv(65536):
                answer += chunk
        except TimeoutError:
            pass
    assert answer.count(b"HTTP/1.1 ") == 1 and answer.startswith(b"HTTP/1.1 405"), answer[:300]
