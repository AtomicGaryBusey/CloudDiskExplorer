"""What the size that a server claims for its disk costs here: no memory, no disk space and no requests that go with it
(blob.PageStore's map, Azure's list of written ranges)."""

import json
import os
import sys
import time
import tracemalloc

import pytest

from cdexp import blob, sparse
from cdexp.blob import PageStore, RemoteDisk
from test_secreview_cloud import _Quiet, _serve

P, TIB = 64 << 10, 1 << 40
ZEROS = (8 * TIB + (256 << 20)) // P


def _allocated(path) -> int:
    return sum(length for _, length in sparse.file_data_ranges(path, 0, os.path.getsize(path)))


def test_the_map_of_a_huge_disk_costs_nothing_until_used(tmp_path):
    """389 MiB of memory and 3.7 s at 64 TiB, and four times that here."""
    began = time.monotonic()
    tracemalloc.start()
    try:
        store = PageStore(tmp_path, 256 * TIB, P)
        store.put_run((8 * TIB) // P, b"x" * P)
        # zeros past the file's end: only its size. Not far past it: where they are written out, this costs that much disk
        store.put_run(ZEROS, bytes(P))
        assert store.has((8 * TIB) // P) and store.has(ZEROS) and not store.has(7) and store.failed is None
        store.put_run((255 * TIB) // P, b"y" * P)       # past the end of any file on ext4 and NTFS: kept or not, no error
        assert store.has((255 * TIB) // P) is (store.failed is None)
        store.close()
        assert tracemalloc.get_traced_memory()[1] < 4 << 20
    finally:
        tracemalloc.stop()
    assert time.monotonic() - began < 20
    if sys.platform != "darwin":        # (APFS allocates up to 16 MiB behind a write)
        assert _allocated(store.map_path) < 4 << 20 and _allocated(store.data_path) < 4 << 20
    else:
        assert _allocated(store.map_path) < 64 << 20 and _allocated(store.data_path) < 64 << 20
    again = PageStore(tmp_path, 256 * TIB, P)
    assert again.get((8 * TIB) // P, P) == b"x" * P and again.get(ZEROS, P) == bytes(P)
    again.close()


@pytest.mark.parametrize("writes_zeros", [False, True])
def test_a_file_is_given_its_size(tmp_path, monkeypatch, writes_zeros):
    monkeypatch.setattr(sparse, "WRITES_ZEROS", writes_zeros)
    with open(tmp_path / "f", "w+b") as f:
        sparse.mark_sparse(f)
        f.write(b"abc")
        for size, held in ((3, b"abc"), (2, b"ab"), (5, b"ab\0\0\0"), (5, b"ab\0\0\0")):
            f.seek(1)
            sparse.set_size(f, size)
            assert f.tell() == 1 and f.seek(0) == 0 and f.read() == held
    assert os.path.getsize(tmp_path / "f") == 5


class _Full:
    """The data file on a disk with no room: writes fail, or take a part (as a full disk's first does)."""

    def __init__(self, real, takes):
        self.real, self.takes = real, takes

    def write(self, data):
        if self.takes is None:
            raise OSError(28, "No space left on device")
        return self.real.write(data[:self.takes])

    def __getattr__(self, name):
        return getattr(self.real, name)


@pytest.mark.parametrize("takes", [None, 1000])
def test_what_the_cache_cannot_keep_is_read_all_the_same(tmp_path, takes):
    """The read failed, though the source had answered; and of a part written, the rest would have read as zeros."""
    whole = os.urandom(8 * P)

    class Server(_Quiet):
        def do_HEAD(self):
            self._send(200, headers={"Content-Length": str(len(whole)), "ETag": '"1"', "Accept-Ranges": "bytes"})

        def do_GET(self):
            first, last = (int(n) for n in self.headers["Range"].removeprefix("bytes=").split("-"))
            self._send(206, whole[first:last + 1])

    httpd = _serve(Server)
    disk = RemoteDisk(f"http://127.0.0.1:{httpd.server_port}/d", cache_dir=tmp_path)
    try:
        real, disk.store.data = disk.store.data, _Full(disk.store.data, takes)
        disk.seek(0)
        assert disk.read() == whole
        assert not any(disk.store.has(page) for page in range(8))
        disk.store.data = real
        disk._memory.clear()
        disk.seek(0)
        assert disk.read() == whole and disk.store.has(3)       # asked for again, and kept now
        lines = [json.loads(line) for line in (disk.cache_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
        assert len([line for line in lines if line.get("event") == "pages not kept"]) == 1
    finally:
        disk.close()
        httpd.shutdown()
        httpd.server_close()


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
