import json
import os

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
    assert all("method" in json.loads(line) for line in audit.splitlines())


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
    store = PageStore(directory, 4 * 1024 * 1024, 64 * 1024)
    assert all(store.has(p) for p in range(0, 16)) and not store.has(16) and store.has(32) and not store.has(48)


def test_connection_failures_are_described_in_words(monkeypatch):
    """A host that does not resolve, or refuses: a plain message, not urllib3's exception chain; no SAS in it."""
    import pytest

    from cdexp import blob

    monkeypatch.setattr(blob.time, "sleep", lambda _s: None)   # the retries' back-off
    with pytest.raises(blob.RemoteError) as raised:
        RemoteDisk("https://example.invalid/disk.vhd?sig=SECRET")
    assert "cannot resolve host example.invalid" in str(raised.value)
    assert "SECRET" not in str(raised.value) and "HTTPSConnectionPool" not in str(raised.value)
    with pytest.raises(blob.RemoteError, match="127.0.0.1 refused the connection"):
        RemoteDisk("http://127.0.0.1:9/disk.vhd")
