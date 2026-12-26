"""The page cache of a remote disk, shared by cdexp processes (2026-12-22: on macOS one process gave back pages another
had stored, which then read as zeros and counted as held; and two that opened a disk at the same instant failed on one
temporary file's name, which read as a segment of an E01 set missing)."""

import http.server
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from cdexp import blob, parts, proclock, sparse
from cdexp.blob import PageStore, RemoteDisk

P = 64 << 10


def test_a_write_never_blanks_or_drops_a_page_another_store_holds(tmp_path):
    a, b = PageStore(tmp_path, 4096 * P, P), PageStore(tmp_path, 4096 * P, P)
    try:
        b.put_run(90, b"B" * P)
        a.put_run(100, b"A" * P)            # on macOS this gives back the gap behind it, to the last page held
        a.put_run(300, bytes(2 * P))
        assert a.has(90) and b.has(100) and not a.has(91)       # one map: each sees the other's pages at once
        assert b.get(90, P) == a.get(90, P) == b"B" * P and b.get(100, P) == b"A" * P and b.get(301, P) == bytes(P)
    finally:
        a.close()
        b.close()
    assert not b.has(90)                    # asked after it was closed: no error, and nothing to be had of it
    later = PageStore(tmp_path, 4096 * P, P)
    try:
        assert later.get(90, P) == b"B" * P and later.get(100, P) == b"A" * P and later.get(300, P) == bytes(P)
    finally:
        later.close()


WORK = """
import random, sys
from pathlib import Path
from cdexp.blob import PageStore
P, n = 64 << 10, int(sys.argv[2])
def page(k): return bytes(P) if k % 7 == 0 else bytes([k % 251 + 1]) * P
sys.stdin.readline()
order, bad = random.Random(n), 0
for _ in range(12):
    store = PageStore(Path(sys.argv[1]), 2048 * P, P)
    for _ in range(40):
        k = order.randrange(2040)
        if store.has(k):
            bad += store.get(k, P) != page(k)
        else:
            store.put_run(k, page(k) + page(k + 1))
    store.close()
store = PageStore(Path(sys.argv[1]), 2048 * P, P)
print(bad + sum(store.get(k, P) != page(k) for k in range(2048) if store.has(k)))
"""


def test_processes_that_share_a_cache_read_what_was_stored(tmp_path):
    env = {**os.environ, "PYTHONPATH": str(Path(blob.__file__).parents[1])}
    runs = [subprocess.Popen([sys.executable, "-c", WORK, str(tmp_path), str(n)], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env) for n in range(4)]
    for run in runs:
        run.stdin.write("go\n")
        run.stdin.flush()
    for run in runs:
        out, err = run.communicate(timeout=120)
        assert (run.returncode, out.strip()) == (0, "0"), err[-2000:]


@pytest.fixture
def served(tmp_path):
    data = b"".join(bytes([k + 1]) * P for k in range(8)) + bytes(P)

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_GET(self):
            first, last = (int(n) for n in self.headers["Range"].split("=")[1].split("-"))
            self.answer(206, data[first:last + 1])

        def do_HEAD(self):
            self.answer(200, data)

        def answer(self, code, body):
            self.send_response(code)
            self.send_header("ETag", '"one"')
            self.send_header("Accept-Ranges", "bytes")
            if code == 206:
                self.send_header("Content-Range", f"{self.headers['Range'].replace('=', ' ')}/{len(data)}")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/x.E09", data, tmp_path / "cache"
    finally:
        server.shutdown()
        server.server_close()


def test_a_page_an_older_cache_blanked_is_read_again(served):
    """An older build's cache says it holds every page; one was given back and one is past the file's end."""
    url, data, cache = served
    with RemoteDisk(url, cache_dir=cache) as disk:
        folder = disk.cache_path
    (folder / "pages-65536.map").unlink()
    (folder / "pages-65536.bitmap").write_bytes(b"\xff\x01")
    (folder / "chunks.bin").write_bytes(data[:3 * P] + bytes(P) + data[4 * P:7 * P])
    for asked in (True, False):             # read again once, then held, the page that is zeros at the source too
        with RemoteDisk(url, cache_dir=cache) as disk:
            before = disk.stats.requests
            assert disk.read(len(data)) == data
            assert (disk.stats.requests > before) is asked


def test_a_bitmap_cut_short_by_two_writers_is_adopted_as_far_as_it_goes(tmp_path, monkeypatch):
    """Two processes of an older build wrote one temporary file: the bitmap could end early (an IndexError on Linux
    ARM64, the ZGX engineer's stress run of 2026-12-22). The pages past its end are not held."""
    monkeypatch.setattr(sparse, "ENDS_CUT", False)        # Windows drops the page of zeros at once: its end is a zero
    (tmp_path / "pages-65536.bitmap").write_bytes(b"\x03")
    (tmp_path / "chunks.bin").write_bytes(b"A" * P + bytes(P))
    store = PageStore(tmp_path, 64 * P, P)
    try:
        assert store.get(0, P) == b"A" * P and store.has(1) and store.get(1, P) is None and not store.has(63)
    finally:
        store.close()


def test_a_page_that_ends_in_ctrl_z_keeps_its_end(tmp_path, monkeypatch):
    """Windows takes a last byte of 0x1A off a file opened for reading and writing as text, once an open: the page at
    the file's end lost up to three bytes in a stress run, zeros once a later page was written (the Windows x64
    engineer, 2026-12-22). Checked by the bytes, and by the flag, which other systems do not have."""
    flags = []
    opened = os.open
    monkeypatch.setattr(os, "O_BINARY", getattr(os, "O_BINARY", 1 << 30), raising=False)
    monkeypatch.setattr(os, "open", lambda path, flag, *args, **kw: flags.append(flag) or opened(
        path, flag if sys.platform == "win32" else flag & ~os.O_BINARY, *args, **kw))
    for _ in range(3):
        store = PageStore(tmp_path, 64 * P, P)
        if not store.has(5):
            store.put_run(5, b"\x1a" * P)
        store.close()
    store = PageStore(tmp_path, 64 * P, P)
    store.put_run(9, b"Z" * P)
    assert store.get(5, P) == b"\x1a" * P
    store.close()
    assert len(flags) == 8 and all(flag & os.O_BINARY for flag in flags)


@pytest.mark.parametrize("cut", [True, False])
def test_a_page_already_short_when_its_cache_is_adopted_is_read_again(served, monkeypatch, cut):
    """The commit security review of 7b561cf3: the page at the file's end had lost its last byte and no later page was
    written yet, so it did not end in a zero byte; the next write after it put one there."""
    url, data, cache = served
    with RemoteDisk(url, cache_dir=cache) as disk:
        folder = disk.cache_path
    (folder / "pages-65536.map").unlink()
    (folder / "pages-65536.bitmap").write_bytes(b"\x03")
    (folder / "chunks.bin").write_bytes(data[:2 * P - 1])
    monkeypatch.setattr(sparse, "ENDS_CUT", cut)
    with RemoteDisk(url, cache_dir=cache) as disk:
        disk.seek(5 * P)
        assert disk.read(P) == data[5 * P:6 * P]
        disk.seek(0)
        assert disk.read(2 * P) == data[:2 * P]


def test_an_adoption_that_did_not_finish_is_made_again(tmp_path):
    """The same review: a process killed between making the map and going through the older cache left a map that
    counted as gone through. Its last byte says so now, written last."""
    (tmp_path / "pages-65536.bitmap").write_bytes(b"\x03")
    (tmp_path / "chunks.bin").write_bytes(b"A" * P + b"B" * (P - 1))
    (tmp_path / "pages-65536.map").write_bytes(b"\x02" + bytes(16))      # 64 pages: 8 + 8 bytes and the last
    for _ in range(2):
        store = PageStore(tmp_path, 64 * P, P)
        assert store.has(0) and not store.has(1)
        store.close()
    assert (tmp_path / "pages-65536.map").read_bytes() == b"\x01" + bytes(15) + b"\x01"


@pytest.mark.parametrize("cut", [True, False])
def test_an_older_windows_caches_pages_that_may_have_lost_their_end_are_read_again(served, monkeypatch, cut):
    url, data, cache = served
    with RemoteDisk(url, cache_dir=cache) as disk:
        folder = disk.cache_path
    (folder / "pages-65536.map").unlink()
    (folder / "pages-65536.bitmap").write_bytes(b"\x07")
    (folder / "chunks.bin").write_bytes(data[:P] + data[P:2 * P - 2] + b"\0\0" + data[2 * P:3 * P])
    monkeypatch.setattr(sparse, "ENDS_CUT", cut)
    with RemoteDisk(url, cache_dir=cache) as disk:
        assert [disk.store.has(k) for k in range(4)] == [True, not cut, True, False]
        assert (disk.read(3 * P) == data[:3 * P]) is cut        # elsewhere no page lost its end so: all are kept


def test_a_cache_another_process_does_not_let_go_is_read_around(served, monkeypatch):
    url, data, cache = served
    with RemoteDisk(url, cache_dir=cache) as disk:
        monkeypatch.setattr(blob, "STORE_WAIT", 0.05)
        with open(disk.cache_path / "pages-65536.map", "r+b") as other:
            assert proclock.try_hold(other)
            assert disk.read(3) == data[:3] and not disk.store.has(0)       # read, only not kept
            with pytest.raises(OSError, match="held by another cdexp process"):
                PageStore(disk.cache_path, len(data), P)
            proclock.release(other)


def test_a_cache_that_cannot_be_written_is_not_a_missing_segment(served, monkeypatch):
    url, _, cache = served

    def full(*args):
        raise OSError(28, "No space left on device")

    assert parts._exists(url, cache) is True
    monkeypatch.setattr(blob, "PageStore", full)
    with pytest.raises(parts.ProbeFailed, match=r"whether x.E09 exists could not be checked, .*No space left"):
        parts._exists(url, cache)


def test_a_remote_disk_and_an_image_inside_it_read_in_one_process(tmp_path, range_server, monkeypatch):
    """The way this happened in practice: one process with a remote disk open and, beside it, an image inside that disk
    (two readers of one source, one cache). Read by turns, each just after the other's last page, as a diff of the
    outer disk and an analysis of the inner one do; then every page the cache holds is compared with the source, by
    a reader that opens it later. The old store blanked pages here on macOS."""
    import io
    import random
    import tarfile

    from cdexp import cli

    contents = random.Random(1).randbytes(96 * P)               # no page of zeros in it
    source = tmp_path / "outer.tar"
    with tarfile.open(source, "w", format=tarfile.USTAR_FORMAT) as tar:
        for name in ("first.bin", "inner.img"):
            member = tarfile.TarInfo(name)
            member.size = len(contents)
            tar.addfile(member, io.BytesIO(contents))
    whole = source.read_bytes()
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    url = range_server(source)
    outer, inner = cli.open_any(url), cli.open_any(f"inner:{url}#/inner.img")
    at = whole.index(contents[:64], len(contents))              # where inner.img starts in the source
    try:
        for k in range(4, 90, 6):
            for reader, base in ((outer, at), (inner, 0)):
                reader.seek(base + k * P)
                assert reader.read(100) == contents[k * P:k * P + 100]
                k += 3
    finally:
        inner.close()
        outer.close()
    (folder,) = {p.parent for p in (tmp_path / "cache").rglob("chunks.bin")}
    store = PageStore(folder, len(whole), P)
    try:
        held = [k for k in range(store.count) if store.has(k)]
        wrong = [k for k in held if store.get(k, min(P, len(whole) - k * P)) != whole[k * P:(k + 1) * P]]
    finally:
        store.close()
    assert len(held) >= 30 and wrong == []
