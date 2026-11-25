"""Regression tests for bugs found during documentation review (see docs/research-log.md)."""

import os
import http.server
import json
import re
import threading
from types import SimpleNamespace

import pytest

from cdexp import cli, index
from cdexp.blob import RemoteDisk, RemoteError, scrub
import fixturecopy
import portable


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def test_forbidden_sas_fails_fast_without_leaking_token(tmp_path):
    calls = []

    class Forbidden(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_HEAD(self):
            calls.append(1)
            self.send_response(403)
            self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Forbidden)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}/disk.vhd?sv=2021&sig=TOPSECRET"
    with pytest.raises(RemoteError) as info:
        RemoteDisk(url, cache_dir=tmp_path / "cache")
    server.shutdown()
    server.server_close()
    assert "TOPSECRET" not in str(info.value) and "403" in str(info.value)
    assert len(calls) == 1  # 4xx is not retried
    audit = (tmp_path / "cache" / "unopened-requests.jsonl").read_text(encoding="utf-8")
    assert "403" in audit and "TOPSECRET" not in audit


def test_cli_prints_scrubbed_one_line_error(env, capsys):
    with pytest.raises(SystemExit) as info:
        cli.main(["info", "http://127.0.0.1:9/x.vhd?sv=1&sig=TOPSECRET"])
    assert info.value.code == 2
    err = capsys.readouterr().err
    assert "TOPSECRET" not in err and "Traceback" not in err


def test_scrub():
    text = "403 Client Error: Forbidden for url: https://md-x.blob.storage.azure.net/a/abcd?sv=2021&sig=abc%2F"
    assert "sig=" not in scrub(text) and "https://md-x.blob.storage.azure.net/a/abcd?<redacted>" in scrub(text)


def test_key_bytes_round_trip(env):
    cli.save_key("disk", "1", {"passphrase": b"\x00raw-bytes\xff", "recovery_password": "1234"})
    cli.save_key("disk", "2", {"bek": b"BEK"})
    keys = cli.load_keys("disk")
    assert keys["1"] == {"passphrase": b"\x00raw-bytes\xff", "recovery_password": "1234"}
    assert keys["2"] == {"bek": b"BEK"}


def test_key_file_never_stores_a_sas_url(env):
    url = "https://md-x.blob.storage.azure.net/a/abcd?sv=1&sig=TOPSECRET"
    path = cli.save_key(url, "1", {"passphrase": "x"})
    assert "TOPSECRET" not in path.read_text(encoding="utf-8")


@pytest.mark.parametrize("name", ["evil\x1b[31mred", "invoice‮fdp.exe", "a\U0001f600b\x7f", "plain"])
def test_printable_round_trips(name):
    shown = cli._printable(name)
    assert shown.isprintable()
    assert cli._unescape(shown) == name


def test_fat_lookups_are_case_insensitive(env, capsys, fat_image):
    cli.main(["ls", str(fat_image), "/windows/system32"])
    assert "hello.txt" in capsys.readouterr().out.lower()


def test_unknown_volume_label_is_a_clean_error(env, fat_image, capsys):
    with pytest.raises(SystemExit) as info:
        cli.main(["ls", str(fat_image), "-v", "9", "/"])
    assert "no volume" in str(info.value.code)


def test_directory_loop_terminates(tmp_path):
    class Node:
        def __init__(self, inum, children=()):
            self.inum, self.children, self.filetype = inum, list(children), 0o040000

        def iterdir(self):
            return iter(self.children)

    root = Node(2)
    a = Node(10)
    a.filename = "a"
    looped = Node(2)  # same inode as root: a directory that contains its ancestor
    looped.filename = "back-to-root"
    a.children = [looped]
    root.children = [a]
    idx = index.Index(tmp_path / "i.sqlite")
    info = index._walk(root, idx, lambda *_: None, kind_of=index._generic_kind)
    assert info["directory_loops"] == 1


# -- second documentation review ---------------------------------------------------------------

import gzip
import stat as stat_mod
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def multi_image(tmp_path_factory):
    path = tmp_path_factory.mktemp("multi") / "disk.img"
    with gzip.open(FIXTURES / "multi-fs.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


@pytest.fixture(scope="module")
def luks_image(tmp_path_factory):
    path = tmp_path_factory.mktemp("luks") / "luks2.img"
    with gzip.open(FIXTURES / "luks2.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


def test_cp_copies_explicitly_named_deleted_entry(env, multi_image, capsys):
    out = env / "out"
    cli.main(["cp", str(multi_image), "-v", "2", "/deleted.txt", "-o", str(out)])
    assert (out / "deleted.txt").exists() or any(out.rglob("deleted*.txt"))


def test_cp_recursive_skips_deleted_without_flag(env, multi_image):
    out = env / "out"
    cli.main(["cp", str(multi_image), "-v", "2", "/", "-r", "-o", str(out)])
    assert not any(out.rglob("deleted*.txt"))


def test_extracted_files_and_cache_are_private(env, multi_image):
    # the umask on macOS and Linux; on Windows each exported file's access list, and the cache folder's, which what
    # is cached inherits (cdexp/private.py)
    out = env / "out"
    cli.main(["cp", str(multi_image), "-v", "0", "/known.txt", "-o", str(out)])
    portable.assert_private(out / "known.txt")
    if os.name == "nt":
        portable.assert_private(env / "cache")
        return
    for path in (env / "cache").rglob("*"):
        assert stat_mod.S_IMODE(path.stat().st_mode) & 0o077 == 0, path


def test_ntfs_paths_are_case_insensitive(env, multi_image, capsys):
    cli.main(["cat", str(multi_image), "-v", "2", "/KNOWN.TXT"])
    assert capsys.readouterr().out.startswith("azvhd fixture known content")


def test_ext_paths_stay_case_sensitive(env, multi_image):
    with pytest.raises(SystemExit):
        cli.main(["cat", str(multi_image), "-v", "0", "/KNOWN.TXT"])


def test_ext4_btime_is_creation_time_not_change_time(env, multi_image):
    import argparse

    session = cli.Session(argparse.Namespace(disk=str(multi_image), volume="0", rebuild=False))
    row = session.entry("/known.txt")
    node = session.volume.fs.get("/known.txt")
    assert row["btime"] == node.crtime_ns
    session.close()


def test_unlock_records_inner_filesystem(env, luks_image, range_server):
    url = range_server(luks_image)
    cli.main(["add", "lk", url])
    cli.main(["unlock", "lk", "-v", "0", "--passphrase", "azvhd-test-passphrase"])
    layout = next((env / "cache").rglob("volumes.json"))
    assert json.loads(layout.read_text(encoding="utf-8"))["0"] == "luks:ext"


def test_fat_directory_loop_terminates(tmp_path):
    class Entry:
        def __init__(self, name, cluster, children=()):
            self.name, self.cluster, self.children = name, cluster, list(children)

        def is_directory(self):
            return True

        def iterdir(self):
            return iter(self.children)

    root = Entry("", 2)
    sub = Entry("sub", 5)
    sub.children = [Entry("again", 5)]  # same first cluster: a loop
    root.children = [sub]
    info = index._walk(root, index.Index(tmp_path / "i.sqlite"), lambda *_: None, kind_of=index._generic_kind)
    assert info["directory_loops"] == 1


def test_head_without_size_is_a_clean_error(tmp_path):
    class NoSize(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_HEAD(self):
            self.send_response(200)
            self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), NoSize)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with pytest.raises(RemoteError, match="did not report a size"):
        RemoteDisk(f"http://127.0.0.1:{server.server_port}/d.vhd?sig=X")
    server.shutdown()
    server.server_close()


class SignedForGet(http.server.BaseHTTPRequestHandler):
    """Like a presigned S3 URL: the signature names GET, so HEAD is refused."""

    image: bytes = b""
    seen: list = []

    def log_message(self, *a):
        pass

    def do_HEAD(self):
        self.seen.append(("HEAD", None))
        self.send_response(403)   # S3: SignatureDoesNotMatch
        self.end_headers()

    def do_GET(self):
        match = re.fullmatch(r"bytes=(\d+)-(\d+)", self.headers.get("Range", ""))
        if "X-Amz-Signature=SECRET" not in self.path or not match:
            self.send_response(403)
            self.end_headers()
            return
        start, end = int(match[1]), min(int(match[2]), len(self.image) - 1)
        self.seen.append(("GET", (start, end)))
        data = self.image[start:end + 1]
        self.send_response(206)
        self.send_header("Content-Range", f"bytes {start}-{end}/{len(self.image)}")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("ETag", '"0123abcd"')
        self.end_headers()
        self.wfile.write(data)


def test_url_signed_for_get_only_opens_with_a_ranged_get(env, capsys):
    import gzip
    import hashlib
    from pathlib import Path

    fixtures = Path(__file__).parent / "fixtures"
    image = gzip.decompress((fixtures / "exfat.img.gz").read_bytes())
    expected = json.loads((fixtures / "exfat.json").read_text(encoding="utf-8"))["files"]
    path, want = next((p, f) for p, f in sorted(expected.items()) if f.get("sha256") and 0 < f["size"] < 1 << 20)
    handler = type("Handler", (SignedForGet,), {"image": image, "seen": []})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = (f"http://127.0.0.1:{server.server_port}/evidence/exfat.img?X-Amz-Algorithm=AWS4-HMAC-SHA256"
           "&X-Amz-Credential=AKIDEXAMPLE%2F20261016%2Fus-east-2%2Fs3%2Faws4_request&X-Amz-Expires=3600"
           "&X-Amz-SignedHeaders=host&X-Amz-Signature=SECRET")
    try:
        disk = RemoteDisk(url, cache_dir=env / "cache")
        assert disk.size == len(image) and disk.etag == "0123abcd"
        assert handler.seen[:2] == [("HEAD", None), ("GET", (0, 0))]
        disk.close()

        source = env / "url.txt"
        source.write_text(url + "\n", encoding="utf-8")
        cli.main(["add", "s3img", f"@{source}"])
        capsys.readouterr()
        cli.main(["cat", "s3img", "-v", "0", path])
        out = capsys.readouterr()
    finally:
        server.shutdown()
        server.server_close()
    data = out.out.encode("utf-8", "surrogateescape") if isinstance(out.out, str) else out.out
    assert hashlib.sha256(data).hexdigest() == want["sha256"]
    assert "SECRET" not in out.err and "AKIDEXAMPLE" not in out.err
    for log in (env / "cache").rglob("*.json*"):
        text = log.read_text(encoding="utf-8")
        assert "SECRET" not in text and "AKIDEXAMPLE" not in text, log


def test_get_only_fallback_reports_a_missing_total(tmp_path):
    class NoTotal(SignedForGet):
        def do_GET(self):
            self.send_response(206)
            self.send_header("Content-Range", "bytes 0-0/*")
            self.send_header("Content-Length", "1")
            self.end_headers()
            self.wfile.write(b"x")

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), type("H", (NoTotal,), {"seen": []}))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with pytest.raises(RemoteError, match="no total in the Content-Range"):
            RemoteDisk(f"http://127.0.0.1:{server.server_port}/d.img?X-Amz-Signature=SECRET")
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("name, expected", [
    ("CON", "_CON"), ("nul.txt", "_nul.txt"), ("COM1.log", "_COM1.log"), ("LPT9", "_LPT9"),
    ("trailing.", "trailing_"), ("trailing ", "trailing_"), ("a:b", "a_b"), ("pipe|", "pipe_"),
    ("con.d", "_con.d"), ("console.txt", "console.txt"), ("normal.txt", "normal.txt"),
])
def test_windows_safe_export_names(tmp_path, name, expected):
    from cdexp.files import safe_destination

    path = safe_destination(tmp_path, {"path": f"/names/{name}", "ref": 1, "deleted": 0}, set(), windows=True)
    assert path.name == expected


def test_undecodable_names_are_indexed(tmp_path):
    class Node:
        def __init__(self, inum, name=None, children=(), is_dir=False):
            self.inum, self.filename, self.children = inum, name, list(children)
            self.filetype = 0o040000 if is_dir else 0o100000

        def iterdir(self):
            return iter(self.children)

    bad = b"evil-\xff\xfe.bin".decode("utf-8", "surrogateescape")
    root = Node(2, children=[Node(12, bad)], is_dir=True)
    idx = index.Index(tmp_path / "i.sqlite")
    info = index._walk(root, idx, lambda *_: None, kind_of=index._generic_kind)
    idx._finish(info)
    names = [r["name"] for r in index.open_index(tmp_path / "i.sqlite").children("/")]
    assert names == ["evil-\\xff\\xfe.bin"]


def test_manifest_keeps_an_older_header(tmp_path):
    import csv

    from cdexp import files

    path = tmp_path / "cdexp-manifest.csv"
    path.write_text(",".join(files.MANIFEST_COLUMNS[:-2]) + "\r\n", encoding="utf-8", newline="")  # written before `notes` existed
    handle, write_row = files.open_manifest(path)
    with handle:
        write_row([str(i) for i in range(len(files.MANIFEST_COLUMNS))])
    rows = list(csv.reader(path.read_text(encoding="utf-8").splitlines()))
    assert [len(r) for r in rows] == [16, 16]

    before_version = tmp_path / "notes.csv"     # written before `tool_version`: no build column added to it
    before_version.write_text(",".join(files.MANIFEST_COLUMNS[:-1]) + "\r\n", encoding="utf-8", newline="")
    handle, write_row = files.open_manifest(before_version)
    with handle:
        write_row(["x"] * 17)
    assert [len(r) for r in csv.reader(before_version.read_text(encoding="utf-8").splitlines())] == [17, 17]

    fresh = tmp_path / "new.csv"
    handle, write_row = files.open_manifest(fresh)
    with handle:
        write_row(["x"] * 17)                  # the callers' 17 values; tool_version is filled by open_manifest
    rows = list(csv.reader(fresh.read_text(encoding="utf-8").splitlines()))
    assert [len(r) for r in rows] == [18, 18]
    from cdexp import build

    assert rows[0][-1] == "tool_version" and rows[1][-1] == build.version()


def test_efs_files_are_flagged(monkeypatch):
    import io

    from cdexp import files

    monkeypatch.setattr(files, "stream", lambda *a, **k: iter([b"ciphertext"]))
    entry = {"attributes": 0x4020, "reparse_tag": None, "size": 10}
    assert "EFS-encrypted" in files.extract(None, None, entry, io.BytesIO())["notes"]
    assert files.extract(None, None, entry, io.BytesIO(), ads="other")["notes"] == ""
    assert files.extract(None, None, {"attributes": 0x20, "reparse_tag": None}, io.BytesIO())["notes"] == ""


def test_efs_tail_keeps_the_whole_last_block():
    import io
    from types import SimpleNamespace

    from cdexp import files

    cluster = 4096
    disk = bytearray(8 * cluster)
    disk[2 * cluster : 3 * cluster] = bytes(range(256)) * 16  # the file's only cluster
    record = SimpleNamespace(dataruns=lambda name: [(2, 1)])
    fs = SimpleNamespace(cluster_size=cluster, mft=SimpleNamespace(get=lambda ref: record))
    volume = SimpleNamespace(fs_type="ntfs", fs=fs, fh=io.BytesIO(bytes(disk)))
    tail = files.efs_tail(volume, {"size": 1000, "ref": 40})
    assert tail == bytes(disk[2 * cluster + 1000 : 2 * cluster + 1024])  # up to the 512-byte boundary
    assert files.efs_tail(volume, {"size": 1024, "ref": 40}) == b""


def test_a_renamed_export_says_why_in_the_manifest(env, multi_image):
    # the Windows session's run of 2026-10-30: only the new name showed that an output was renamed
    import csv

    out = env / "out"
    for _ in range(2):
        cli.main(["cp", str(multi_image), "-v", "0", "/known.txt", "-o", str(out)])
    with open(out / "cdexp-manifest.csv", newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert [Path(r["output"]).name for r in rows] == ["known.txt", f"known (ref {rows[1]['ref']}).txt"]
    assert "renamed" not in rows[0]["notes"]
    assert rows[1]["notes"].startswith("renamed: a file of that name was already in the output folder")
