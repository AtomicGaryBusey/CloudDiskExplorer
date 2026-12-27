"""What is made of a disk that reads several files (its list of volumes, its indexes) is kept under the versions of all of
them, when one is at a URL: not under that of the file opened first alone."""

from __future__ import annotations

import hashlib
import http.server
import re
import tarfile
import threading
from pathlib import Path

import pytest

from cdexp import blob, cli

FIXTURES = Path(__file__).parent / "fixtures"
# name: (its archive, the image, the last file it reads)
SETS = {"data file": ("qcow-datafile.tar.gz", "plain.qcow2", "plain.data"),
        "a parent's data file": ("qcow-datafile.tar.gz", "child.qcow2", "over.data"),
        "parent": ("qcow-sets.tar.gz", "grandchild.qcow2", "base.qcow2"),
        "VDI parent": ("vdi-chain.tar.xz", "grandchild.vdi", "base.vdi")}


class Folder(http.server.BaseHTTPRequestHandler):
    """The files of a folder; each with an ETag of what it holds, but those in `weak`, which have none."""

    root: Path = None
    weak: set = set()

    def log_message(self, *args):
        pass

    def _head(self, status, length):
        path = self.root / self.path.rpartition("/")[2]
        self.send_response(status)
        self.send_header("Content-Length", str(length))
        if path.name not in self.weak:
            self.send_header("ETag", f'"{hashlib.sha256(path.read_bytes()).hexdigest()[:16]}"')

    def _file(self) -> bytes | None:
        path = self.root / self.path.rpartition("/")[2]
        if path.is_file():
            return path.read_bytes()
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()
        return None

    def do_HEAD(self):
        data = self._file()
        if data is not None:
            self._head(200, len(data))
            self.end_headers()

    def do_GET(self):
        data = self._file()
        if data is not None:
            start, end = map(int, re.match(r"bytes=(\d+)-(\d+)", self.headers["Range"]).groups())
            part = data[start:end + 1]
            self._head(206, len(part))
            self.send_header("Content-Range", f"bytes {start}-{start + len(part) - 1}/{len(data)}")
            self.end_headers()
            self.wfile.write(part)


@pytest.fixture
def served(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    root = tmp_path / "ev"
    root.mkdir()
    handler = type("Handler", (Folder,), {"root": root, "weak": set()})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield root, f"http://127.0.0.1:{server.server_port}/ev", handler
    server.shutdown()
    server.server_close()
    thread.join()
    blob.forget_session_caches()


def _made(served, name, where):
    root, url, handler = served
    archive, image, last = SETS[name]
    with tarfile.open(FIXTURES / archive) as t:
        for member in t.getmembers():
            if member.isfile():
                (root / Path(member.name).name).write_bytes(t.extractfile(member).read())
    parents = f"+{url}/child.vdi+{url}/base.vdi" if name == "VDI parent" else ""     # (a VDI's is not looked for at a URL)
    if where == "all at a URL":
        return f"{'chain:' if parents else ''}{url}/{image}{parents}", root / last
    local = root.parent / "local"           # the image is here; what it reads is at a URL
    local.mkdir()
    (root / image).rename(local / image)
    return f"chain:{local / image}{parents}" if parents else f"parents:{url}#{local / image}", root / last


def _kept(source) -> Path:
    disk = cli.open_any(source)
    try:
        assert disk.cache_path.is_dir() and cli._index_path(source, disk, "0").parent == disk.cache_path
        return disk.cache_path
    finally:
        disk.close()


@pytest.mark.parametrize("where", ["all at a URL", "the image here"])
@pytest.mark.parametrize("name", SETS)
def test_a_change_of_any_file_is_another_folder(served, name, where):
    source, last = _made(served, name, where)
    before = _kept(source)
    assert _kept(source) == before
    with open(last, "ab") as fh:
        fh.write(bytes(512))
    after = _kept(source)
    assert after != before and _kept(source) == after


@pytest.mark.parametrize("where", ["all at a URL", "the image here"])
def test_with_a_file_of_no_known_version_it_is_this_sessions_own(served, where, monkeypatch):
    source, last = _made(served, "data file", where)
    served[2].weak = {last.name}
    folder = _kept(source)
    (folder / "volumes.json").write_text("{}", encoding="utf-8")
    assert _kept(source) == folder and folder.parent == cli.CACHE       # (where a killed session's is swept)
    assert (folder / blob.SESSION_LOCK).exists()
    blob.forget_session_caches()
    assert not (folder / "volumes.json").exists()
    monkeypatch.setattr(blob, "SESSION", "another")
    assert _kept(source) != folder


def test_a_snapshot_and_the_image_as_it_is_now_are_kept_apart(served):
    root, url, _ = served
    (root.parent / "local").mkdir()
    source, _last = _made((root, url, None), "parent", "all at a URL")
    disk = cli.open_any(source)
    one, _two = disk.cache_path, disk.close()
    kept = []
    for named in ("snapshot:1#a.qcow2", "a.qcow2"):         # the same files, and no folder of the image's own
        disk = cli.open_any(source)
        disk.cache_path = None
        blob.kept_by_all_sources(disk, named, cli.CACHE)
        kept.append(disk.cache_path)
        disk.close()
    assert len({one, *kept}) == 3


def test_a_disk_of_one_file_or_of_files_here_is_kept_as_before(served):
    root, url, _ = served
    _made(served, "parent", "all at a URL")
    disk = cli.open_any(f"{url}/base.qcow2")
    assert not disk.cache_path.name.startswith("sources-")
    disk.close()
    disk = cli.open_any(str(root / "grandchild.qcow2"))
    assert disk.cache_path is None
    disk.close()
