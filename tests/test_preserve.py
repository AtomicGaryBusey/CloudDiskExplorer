"""`cdexp azure preserve` (cdexp/preserve.py) without Azure: the Blob service is replaced by a fake that "copies"
by serving a file, and the source and copy are real HTTP range servers."""

import hashlib
import json
from pathlib import Path

import pytest

from cdexp import cli, preserve
from cdexp.blob import RemoteDisk

from test_gui import env, server  # noqa: F401 (fixtures)
import portable
import fixturecopy

FLOPPY = Path(__file__).parent / "fixtures" / "floppy-720.img.gz"


@pytest.fixture
def floppy(tmp_path):
    path = tmp_path / "source.img"
    fixturecopy.unpack(FLOPPY, path)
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
    portable.assert_private(custody)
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
    again = sorted({(0, sample), (size - sample, sample),
                    *preserve.sample_windows([(0, size)], first["seed"], preserve.SAMPLES)})
    assert [o for o, _ in again] == first["offsets"]
    assert first["frame"]["from"] == "the whole disk" and first["frame"]["eligible_bytes"] == size


def test_samples_are_drawn_from_inside_a_long_written_range(monkeypatch):
    """The post-quantum evidence review (2026-12-11) reproduced it: the pool held only each written range's first
    MiB, so a disk written in one 8 GiB range was sampled at its first and last MiB whatever the seed, and a change
    in between was never seen. Windows now come from anywhere in the written bytes, and the frame is recorded."""
    import io

    class Disk(io.RawIOBase):
        size, pos = 8 << 30, 0

        def __init__(self, changed=None):
            self.allocated, self.changed = [(0, self.size)], changed

        def seek(self, offset, whence=0):
            self.pos = offset
            return offset

        def read(self, n=-1):
            n = max(0, min(n, self.size - self.pos))
            data = bytearray(n)
            if self.changed is not None and self.pos <= self.changed < self.pos + n:
                data[self.changed - self.pos] = 1
            self.pos += n
            return bytes(data)

    samples = preserve.compare(Disk(), Disk(), log=lambda *_: None)["samples"]
    inside = [o for o in samples["offsets"] if preserve.SAMPLE <= o < Disk.size - preserve.SAMPLE]
    assert len(inside) >= preserve.SAMPLES - 2 and samples["count"] >= preserve.SAMPLES
    assert samples["frame"]["from"] == "written ranges" and samples["frame"]["eligible_bytes"] == Disk.size
    assert all(o % preserve.SAMPLE_ALIGN == 0 for o in samples["offsets"])
    # a change inside the written range, where a window of the run's seed falls, is seen
    monkeypatch.setattr(preserve.secrets, "randbits", lambda bits: 1234)
    windows = preserve.sample_windows([(0, Disk.size)], 1234, preserve.SAMPLES)
    target = next(o for o, _ in windows if preserve.SAMPLE <= o < Disk.size - preserve.SAMPLE) + 12345
    result = preserve.compare(Disk(), Disk(changed=target), log=lambda *_: None)
    assert not result["ok"] and result["samples"]["mismatched_offsets"]
    assert preserve.sample_windows([(10, 20), (4096, 8192)], 7, 50) and all(
        10 <= o and o + n <= 20 or 4096 <= o and o + n <= 8192 for o, n in preserve.sample_windows([(10, 20), (4096, 8192)], 7, 50))


def test_a_full_hash_gives_sha384_beside_sha256_from_one_read():
    """SHA-384 beside SHA-256 (the owner's go-ahead, 2026-12-11): --sha256 and --compare record both in the custody
    record, from one read; --compare needs both to match."""
    import io

    class Disk(io.RawIOBase):
        def __init__(self, data):
            self.data, self.size, self.pos, self.allocated = data, len(data), 0, [(0, len(data))]
            self.reads = 0

        def seek(self, offset, whence=0):
            self.pos = offset
            return offset

        def read(self, n=-1):
            self.reads += 1
            out = self.data[self.pos:self.pos + n]
            self.pos += len(out)
            return out

    data = bytes(range(256)) * 4096
    got = preserve.digests_by_reading(Disk(data), chunk=64 << 10)
    assert got == {"sha256": hashlib.sha256(data).hexdigest(), "sha384": hashlib.sha384(data).hexdigest()}
    result = preserve.verify(Disk(data), Disk(data), lambda *_: None, True, True,
                             hash_with=preserve.digests_by_reading)
    assert result["full_match"] and result["sha384"] == result["source_sha384"] == got["sha384"]
    other = preserve.verify(Disk(data), Disk(data[:-1] + b"x"), lambda *_: None, False, True,
                            hash_with=preserve.digests_by_reading)
    assert not other["full_match"] and not other["ok"]


def test_metadata_is_ascii_and_its_failure_keeps_the_custody_record(range_server, floppy, tmp_path, monkeypatch):
    """The engineering review's D-208: a disk's saved name can be any Unicode, which an HTTP header cannot hold, so
    the copy failed before it began; and the metadata PUT, after a resumed --compare run's full hash, could fail
    before the custody record was saved, which was then lost. Values are percent-encoded (ASCII kept as is); a
    failed metadata PUT is recorded in the custody record, which is still saved and uploaded."""
    assert preserve.meta_value("case42 (copy) #1") == "case42 (copy) #1"
    assert preserve.meta_value("Fall Börje 100%\n") == "Fall B%C3%B6rje 100%25%0A"
    uploads = []
    fake = FakeStorage(range_server(floppy), uploads)

    def call(method, url, headers=None, **_):
        if url.endswith("?comp=metadata"):
            assert all(v.isascii() for v in headers.values())
            raise OSError("HTTP 400: metadata refused")
        uploads.append((method, url, headers))
    fake.call = call
    monkeypatch.setattr(preserve, "Storage", fake)
    monkeypatch.setattr(preserve, "storage_token", lambda: "token")
    monkeypatch.setattr(preserve, "examiner", lambda: "examiner@contoso.example")
    record = preserve.preserve("Fall Börje", range_server(floppy), {}, "acct", "evidence", "b.vhd",
                               log=lambda *_: None, custody_dir=tmp_path / "custody",
                               read_url=lambda a, c, b: range_server(floppy), sha256=True)
    assert record["verification"]["ok"]
    assert record["destination"]["metadata_error"].startswith("the blob's metadata (its SHA-256) was not set: ")
    assert Path(record["custody_file"]).exists() and any(u[1].endswith(".custody.json") for u in uploads)
