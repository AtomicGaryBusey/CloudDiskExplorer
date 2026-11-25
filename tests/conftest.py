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
    """Close, when the test ends, every disk it opened with cli.open_any, every CLI Session it made (`cli.main`
    makes one per command and leaves it to the process's exit) and every index it built or opened with
    index.build_index or index.open_index. Tests drop them unclosed, and on Windows an open disk or index file cannot
    be deleted: only garbage collection closed them (ResourceWarnings, Windows run of 7bdb6e12).
    A file opts in with `pytestmark = pytest.mark.usefixtures("close_opened")`. Returns the list, for a test that
    opens something itself and wants it closed too."""
    import warnings

    from cdexp import cli, index

    opened: list = []
    open_any, session_init = cli.open_any, cli.Session.__init__
    build_index, open_index = index.build_index, index.open_index

    def tracked_index(make):
        def made(*args, **kwargs):
            built = make(*args, **kwargs)
            opened.append(built.db)
            return built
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
    monkeypatch.setattr(index, "build_index", tracked_index(build_index))
    monkeypatch.setattr(index, "open_index", tracked_index(open_index))
    yield opened
    while opened:
        thing = opened.pop()
        try:
            thing.close()
        except Exception as exc:            # said, not passed over
            warnings.warn(f"{type(thing).__name__} the test opened did not close: {exc!r}", stacklevel=1)
