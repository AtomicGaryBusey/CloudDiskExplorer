import http.server
import re
import threading
from pathlib import Path

import pytest


class RangeHandler(http.server.BaseHTTPRequestHandler):
    """Minimal HTTP server with Range support, standing in for a blob SAS URL."""

    path_on_disk: Path = None
    requests_seen: list = []

    def log_message(self, *args):
        pass

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", str(self.path_on_disk.stat().st_size))
        self.send_header("ETag", '"test-etag"')
        self.end_headers()

    def do_GET(self):
        match = re.match(r"bytes=(\d+)-(\d+)", self.headers.get("Range", ""))
        if not match:
            self.send_response(400)
            self.end_headers()
            return
        start, end = int(match[1]), int(match[2])
        type(self).requests_seen.append((start, end))
        with open(self.path_on_disk, "rb") as f:
            f.seek(start)
            data = f.read(end - start + 1)
        self.send_response(206)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def range_server(tmp_path):
    """Serve a file over HTTP with Range support. Yields a function mapping a Path to a URL."""
    servers = []

    def serve(path: Path) -> str:
        handler = type("Handler", (RangeHandler,), {"path_on_disk": path, "requests_seen": []})
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        serve.handler = handler
        return f"http://127.0.0.1:{server.server_port}/disk.vhd?sv=test&sig=SECRET"

    yield serve
    for server in servers:
        server.shutdown()


@pytest.fixture(scope="session")
def fat_image(tmp_path_factory):
    """A small MBR disk with one FAT32 partition and a couple of files (tests/fixtures/fat32-test.img.gz, made by
    macOS: make-fat-images.sh)."""
    import fixturecopy

    return fixturecopy.gunzip("fat32-test.img.gz", tmp_path_factory.mktemp("fat") / "t.cdr")


@pytest.fixture
def close_opened(monkeypatch):
    """Close, when the test ends, every disk it opened with cli.open_any or as a blob.LocalDisk, every CLI Session it
    made and every index it built or opened (index.Index, the GUI's SharedIndex). Tests drop them unclosed, and on
    Windows an open disk or index file cannot be deleted: only garbage collection closed them (ResourceWarnings,
    Windows run of 7bdb6e12; on the Mac, 2026-11-25, 401 disks and 559 SQLite connections over the other test
    files). Every test uses it (_close_what_each_test_opened, below). Returns the list, for a test that opens
    something itself and wants it closed too."""
    import warnings

    from cdexp import blob, cli, index
    from cdexp.gui import state

    opened: list = []
    open_any, session_init = cli.open_any, cli.Session.__init__
    index_init, disk_init = index.Index.__init__, blob.LocalDisk.__init__
    shared_init = state.SharedIndex.__init__

    here = threading.get_ident()

    def tracked_init(init, held):
        def made(self, *args, **kwargs):
            init(self, *args, **kwargs)
            if threading.get_ident() == here:   # a server thread's own (a GUI job's index) is closed there; SQLite
                opened.append(held(self))       # refuses a close from another thread, even of a closed connection
        return made

    def tracked_open(*args, **kwargs):
        disk = open_any(*args, **kwargs)
        opened.append(disk)
        return disk

    def tracked_session(self, *args, **kwargs):
        session_init(self, *args, **kwargs)
        opened.append(self)                 # its index; its disk is in the list already, and a second close is a no-op

    monkeypatch.setattr(cli, "open_any", tracked_open)
    monkeypatch.setattr(cli.Session, "__init__", tracked_session)
    monkeypatch.setattr(index.Index, "__init__", tracked_init(index_init, lambda made: made.db))
    monkeypatch.setattr(state.SharedIndex, "__init__", tracked_init(shared_init, lambda made: made.db))
    monkeypatch.setattr(blob.LocalDisk, "__init__", tracked_init(disk_init, lambda made: made))
    yield opened
    while opened:
        thing = opened.pop()
        try:
            thing.close()
        except Exception as exc:            # said, not passed over
            warnings.warn(f"{type(thing).__name__} the test opened did not close: {exc!r}", stacklevel=1)


@pytest.fixture(autouse=True)
def _close_what_each_test_opened(close_opened):
    """close_opened for every test."""
    yield
