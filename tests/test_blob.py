import json
import os

from azvhd.blob import RemoteDisk, redact


def test_redact_drops_sas():
    assert redact("https://a.blob.core.windows.net/c/d.vhd?sv=1&sig=SECRET") == "https://a.blob.core.windows.net/c/d.vhd"


def test_random_reads_match(tmp_path, range_server):
    data = os.urandom(5 * 1024 * 1024 + 777)
    image = tmp_path / "img"
    image.write_bytes(data)
    disk = RemoteDisk(range_server(image), cache_dir=tmp_path / "cache", chunk=256 * 1024)
    for offset, length in [(0, 10), (262143, 3), (1_000_000, 300_000), (len(data) - 5, 100)]:
        disk.seek(offset)
        assert disk.read(length) == data[offset : offset + length]
    disk.close()


def test_cache_persists_and_audit_has_no_secret(tmp_path, range_server):
    image = tmp_path / "img"
    image.write_bytes(os.urandom(2 * 1024 * 1024))
    url = range_server(image)
    disk = RemoteDisk(url, cache_dir=tmp_path / "cache", chunk=256 * 1024)
    disk.prefetch_ranges([(0, 2 * 1024 * 1024)])
    first = disk.stats.requests
    disk.close()

    again = RemoteDisk(url, cache_dir=tmp_path / "cache", chunk=256 * 1024)
    again.seek(0)
    assert again.read(2 * 1024 * 1024) == image.read_bytes()
    assert again.stats.requests == 1  # just the HEAD
    audit = (again.cache_path / "audit.jsonl").read_text()
    again.close()
    assert first == 1 + 8  # HEAD + 8 chunks
    assert "SECRET" not in audit
    assert "SECRET" not in (again.cache_path / "source.json").read_text()
    assert all("method" in json.loads(line) for line in audit.splitlines())


def test_unwritten_chunks_are_not_fetched(tmp_path, range_server):
    image = tmp_path / "img"
    image.write_bytes(b"\x01" * (1024 * 1024))
    disk = RemoteDisk(range_server(image), chunk=256 * 1024)
    disk.allocated = [(0, 256 * 1024)]  # pretend only the first chunk was ever written
    disk.seek(512 * 1024)
    assert disk.read(16) == b"\x00" * 16
    assert disk.stats.requests == 1 and disk.stats.zero_chunks == 1
    disk.seek(0)
    assert disk.read(4) == b"\x01" * 4
