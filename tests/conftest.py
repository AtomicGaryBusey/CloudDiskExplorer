import http.server
import threading
from pathlib import Path

import pytest
from rangehttp import RangeHandler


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
        server.server_close()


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
def _close_what_each_test_opened(request):
    """close_opened for every test, set up after the test's tmp_path so that it closes first: fixtures end in the
    reverse of their setup, and an autouse fixture is set up first, so the tmp_path of a passed test was removed
    while its disks were still open. On Windows that removal fails without a word (pytest ignores the errors): the
    Windows run of 554de98a kept 9.0 GB of test_dedup's damaged.vhd copies, each still open when it was removed."""
    if "tmp_path" in request.fixturenames:
        request.getfixturevalue("tmp_path")
    yield request.getfixturevalue("close_opened")
