"""What the size that a server claims for its disk costs here: no memory, no disk space and no requests that go with it
(blob.PageStore's map, Azure's list of written ranges)."""

import json
import os
import time
import tracemalloc

import pytest

from cdexp import blob, sparse
from cdexp.blob import PageStore, RemoteDisk
from test_secreview_cloud import _Quiet, _serve

P, TIB = 64 << 10, 1 << 40


def _allocated(path) -> int:
    return os.stat(path).st_blocks * 512


def test_the_map_of_a_huge_disk_costs_nothing_until_used(tmp_path):
    """389 MiB of memory and 3.7 s at 64 TiB, and four times that here."""
    began = time.monotonic()
    tracemalloc.start()
    try:
        store = PageStore(tmp_path, 256 * TIB, P)
        store.put_run((255 * TIB) // P, b"x" * P)
        assert store.has((255 * TIB) // P) and not store.has(7)
        store.close()
        assert tracemalloc.get_traced_memory()[1] < 4 << 20
    finally:
        tracemalloc.stop()
    assert time.monotonic() - began < 20
    if hasattr(os.stat_result, "st_blocks"):
        assert _allocated(store.map_path) < 64 << 20 and _allocated(store.data_path) < 64 << 20
    again = PageStore(tmp_path, 256 * TIB, P)
    assert again.get((255 * TIB) // P, P) == b"x" * P
    again.close()


@pytest.mark.parametrize("piece", [1, 3, 1 << 20])
def test_an_older_caches_pages_are_taken_over_a_piece_at_a_time(tmp_path, monkeypatch, piece):
    monkeypatch.setattr(blob, "OLDER_PIECE", piece)
    monkeypatch.setattr(sparse, "ENDS_CUT", False)
    pages = {0, 9, 17, 63, 64, 70}
    held = bytearray(10)
    for page in pages:
        held[page >> 3] |= 1 << (page & 7)
    (tmp_path / f"pages-{P}.bitmap").write_bytes(held)
    (tmp_path / "chunks.bin").write_bytes(b"A" * (70 * P))         # page 70 is past its end: cut
    store = PageStore(tmp_path, 78 * P, P)
    assert {page for page in range(78) if store.has(page)} == pages - {70}
    store.close()


def test_the_oldest_caches_chunks_are_taken_over(tmp_path, monkeypatch):
    monkeypatch.setattr(sparse, "ENDS_CUT", False)
    (tmp_path / "source.json").write_text(json.dumps({"chunk": 4 * P}), encoding="utf-8")
    (tmp_path / "chunks.bitmap").write_bytes(bytes([0b10000010, 0b00000101]))      # chunks 1, 7, 8 and 10
    (tmp_path / "chunks.bin").write_bytes(b"A" * (42 * P))
    store = PageStore(tmp_path, 42 * P, P)                                          # chunk 10 is half there
    assert [page for page in range(42) if store.has(page)] == [*range(4, 8), *range(28, 36), 40, 41]
    store.close()


def _server(size: int, answer, asked: list):
    class Server(_Quiet):
        def do_HEAD(self):
            self._send(200, headers={"Content-Length": str(size), "x-ms-blob-type": "PageBlob", "ETag": '"1"'})

        def do_GET(self):
            asked.append(self.path)
            if "comp=pagelist" in self.path:
                return self._send(200, answer)
            first, last = map(int, self.headers["Range"].removeprefix("bytes=").split("-"))
            self._send(206, b"y" * (last - first + 1))
    return _serve(Server)


def test_a_size_that_no_cloud_has_is_read_and_not_kept(tmp_path):
    asked: list = []
    httpd = _server(1 << 60, b"<PageList/>", asked)
    try:
        disk = RemoteDisk(f"http://127.0.0.1:{httpd.server_port}/b.vhd", cache_dir=tmp_path)
        assert disk.store is None and disk.allocated is None and not asked      # no list: a request for each GiB
        disk.seek(1 << 59)
        assert disk.read(100) == b"y" * 100
        disk.close()
    finally:
        httpd.shutdown()
        httpd.server_close()
    assert sum(path.stat().st_size for path in tmp_path.rglob("*") if path.is_file()) < 1 << 20
    line, = [line for path in tmp_path.rglob("audit.jsonl") for line in path.read_text(encoding="utf-8").splitlines()
             if "pages not kept" in line]
    assert json.loads(line)["size"] == 1 << 60


@pytest.mark.parametrize("most, listed", [(8, True), (7, False)])
def test_a_list_of_written_ranges_has_an_end(tmp_path, monkeypatch, most, listed):
    """Two in each of four GiB. With more than are kept, nothing is taken for unwritten."""
    monkeypatch.setattr(blob, "MAX_RANGES", most)
    answer = b"<PageList><PageRange><Start>0</Start><End>511</End></PageRange><PageRange><Start>1024</Start><End>1535</End></PageRange></PageList>"
    httpd = _server(4 << 30, answer, [])
    try:
        disk = RemoteDisk(f"http://127.0.0.1:{httpd.server_port}/b.vhd", cache_dir=tmp_path)
        assert (disk.allocated == [(0, 512), (1024, 1536)]) if listed else (disk.allocated is None)
        disk.close()
    finally:
        httpd.shutdown()
        httpd.server_close()
