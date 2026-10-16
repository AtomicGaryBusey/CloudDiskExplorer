"""`cdexp azure preserve` (cdexp/preserve.py) without Azure: the Blob service is replaced by a fake that "copies"
by serving a file, and the source and copy are real HTTP range servers."""

import gzip
import hashlib
import json
import stat
from pathlib import Path

import pytest

from cdexp import cli, preserve
from cdexp.blob import RemoteDisk

from test_gui import env, server  # noqa: F401 (fixtures)

FLOPPY = Path(__file__).parent / "fixtures" / "floppy-720.img.gz"


@pytest.fixture
def floppy(tmp_path):
    path = tmp_path / "source.img"
    path.write_bytes(gzip.decompress(FLOPPY.read_bytes()))
    return path


def test_sha256_reads_written_ranges_and_hashes_the_rest_as_zeros(range_server, floppy):
    data = bytearray(floppy.read_bytes())
    disk = RemoteDisk(range_server(floppy))
    assert preserve.sha256_of(disk, chunk=64 << 10) == hashlib.sha256(data).hexdigest()
    # a page blob reports only some ranges written: the others are hashed as zeros, never fetched
    disk.allocated = [(0, 65536), (131072, 196608)]
    expected = bytes(data[:65536]) + bytes(65536) + bytes(data[131072:196608]) + bytes(len(data) - 196608)
    seen = len(range_server.handler.requests_seen)
    assert preserve.sha256_of(disk, chunk=64 << 10) == hashlib.sha256(expected).hexdigest()
    assert len(range_server.handler.requests_seen) - seen == 2


def test_compare_finds_a_changed_copy(range_server, floppy, tmp_path):
    source = RemoteDisk(range_server(floppy))
    same = RemoteDisk(range_server(floppy))
    result = preserve.compare(source, same, log=lambda *_: None)
    assert result["ok"] and result["volumes"]["match"] and result["volumes"]["source"][0]["fs"] == "fat"
    changed = tmp_path / "changed.img"
    data = bytearray(floppy.read_bytes())
    data[100] ^= 1   # inside the first MiB, which is always sampled
    changed.write_bytes(data)
    result = preserve.compare(source, RemoteDisk(range_server(changed)), log=lambda *_: None)
    assert not result["ok"] and result["samples"]["mismatched_offsets"] == [0]


class FakeStorage:
    """The Blob service: a container set, and a copy that completes at once by serving a file."""

    def __init__(self, copy_url, uploads, containers=("evidence",)):
        self.copy_url, self.uploads, self.containers = copy_url, uploads, set(containers)
        self.blobs: dict[str, dict] = {}
        self.copies = []

    def __call__(self, token):
        assert token == "token"
        return self

    def container_exists(self, account, container):
        return container in self.containers

    def create_container(self, account, container):
        self.containers.add(container)

    def properties(self, url):
        return self.blobs.get(url)

    def start_copy(self, url, source, metadata):
        self.copies.append(source)
        self.blobs[url] = {"x-ms-copy-status": "success", "x-ms-copy-id": "copy-1", "content-length": "737280",
                           "x-ms-copy-completion-time": "now", "x-ms-copy-source": source, "etag": '"e"',
                           "x-ms-blob-type": "BlockBlob"}
        return {"copy_id": "copy-1", "status": "success"}

    def call(self, method, url, headers=None, **_):
        self.uploads.append((method, url, headers))

    def put_block_blob(self, url, data, content_type):
        self.uploads.append(("PUT", url, json.loads(data)))


def run(monkeypatch, tmp_path, source_url, copy_url, **kw):
    uploads = []
    fake = FakeStorage(copy_url, uploads)
    monkeypatch.setattr(preserve, "Storage", fake)
    monkeypatch.setattr(preserve, "storage_token", lambda: "token")
    monkeypatch.setattr(preserve, "examiner", lambda: "examiner@contoso.example")
    record = preserve.preserve("case42", source_url, {"snapshot": "/subscriptions/x/snap"}, "acct", "evidence",
                               "case42.vhd", log=lambda *_: None, custody_dir=tmp_path / "custody",
                               read_url=lambda a, c, b: copy_url, **kw)
    return record, fake, uploads


def test_preserve_copies_verifies_and_records(range_server, floppy, tmp_path, monkeypatch):
    source_url = range_server(floppy)
    record, fake, uploads = run(monkeypatch, tmp_path, source_url, range_server(floppy), sha256=True, compare_full=True)
    assert fake.copies == [source_url]   # Azure reads the source itself; the SAS goes only to the Blob service
    v = record["verification"]
    assert v["ok"] and v["full_match"] and v["sha256"] == hashlib.sha256(floppy.read_bytes()).hexdigest()
    custody = Path(record["custody_file"])
    assert stat.S_IMODE(custody.stat().st_mode) == 0o600
    text = custody.read_text(encoding="utf-8")
    assert "SECRET" not in text and json.loads(text)["destination"]["copy_id"] == "copy-1"
    uploaded = [u for u in uploads if u[1].endswith(".custody.json")]
    assert uploaded and uploaded[0][2]["verification"]["sha256"] == v["sha256"]
    assert any(h and h.get("x-ms-meta-cdexpsha256") == v["sha256"] for _, _, h in uploads if isinstance(h, dict))


def test_preserve_refuses_a_bad_copy_and_existing_blobs(range_server, floppy, tmp_path, monkeypatch):
    changed = tmp_path / "changed.img"
    data = bytearray(floppy.read_bytes())
    data[-10] ^= 1   # inside the last MiB, which is always sampled
    changed.write_bytes(data)
    with pytest.raises(preserve.PreserveError, match="does not verify"):
        run(monkeypatch, tmp_path, range_server(floppy), range_server(changed))
    # the custody record is still written: a failed verification is evidence too
    assert list((tmp_path / "custody").glob("*.json"))
    uploads = []
    fake = FakeStorage("", uploads)
    fake.blobs[preserve.blob_url("acct", "evidence", "case42.vhd")] = {"x-ms-copy-status": "success"}
    monkeypatch.setattr(preserve, "Storage", fake)
    with pytest.raises(preserve.PreserveError, match="already exists"):
        preserve.preserve("case42", range_server(floppy), {}, "acct", "evidence", "case42.vhd", log=lambda *_: None,
                          custody_dir=tmp_path / "c2", read_url=None)
    with pytest.raises(preserve.PreserveError, match="--create-container"):
        preserve.preserve("case42", range_server(floppy), {}, "acct", "other", "x.vhd", log=lambda *_: None,
                          custody_dir=tmp_path / "c2", read_url=None)


def test_cli_preserves_only_what_azure_can_read(env, floppy):  # noqa: F811
    cli.main(["add", "local", str(floppy)])
    with pytest.raises(SystemExit, match="a disk Azure can read"):
        cli.azure_preserve("local", "acct/evidence", log=lambda *_: None)


def test_gui_preserve_validates(env, server, floppy):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "local", "url": str(floppy)}, expect=201)
    for body in ({"to": "Bad Account/x"}, {"to": "acct"}, {"to": "acct/evidence", "legal_hold": "a b"},
                 {"to": "acct/evidence", "retention_days": 0}, {"to": "acct/evidence", "retention_days": True}):
        server.json("POST", "/api/azure/opened/local/preserve", body, expect=400)
    server.json("POST", "/api/azure/opened/nothere/preserve", {"to": "acct/evidence"}, expect=404)


def test_compare_samples_are_unpredictable_and_recorded():
    """The picks cannot be worked out in advance (they once came from the size alone); the seed and offsets are
    recorded so a check can be repeated exactly."""
    import io
    import random

    class Zeros(io.RawIOBase):
        size, pos, allocated = 256 << 20, 0, None

        def seek(self, offset, whence=0):
            self.pos = offset
            return offset

        def read(self, n=-1):
            n = max(0, min(n, self.size - self.pos))
            self.pos += n
            return bytes(n)

    first = preserve.compare(Zeros(), Zeros(), log=lambda *_: None)["samples"]
    second = preserve.compare(Zeros(), Zeros(), log=lambda *_: None)["samples"]
    assert first["offsets"] != second["offsets"] and first["seed"] != second["seed"]
    size, sample = Zeros.size, preserve.SAMPLE
    pool = [(o, min(sample, size - o)) for o in range(0, size, max(sample, size // 64))]
    again = sorted({(0, sample), (size - sample, sample), *random.Random(first["seed"]).sample(pool, preserve.SAMPLES)})
    assert [o for o, _ in again] == first["offsets"]
