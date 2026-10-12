"""Regression tests for bugs found during documentation review (see docs/research-log.md)."""

import http.server
import threading
from types import SimpleNamespace

import pytest

from azvhd import cli, index
from azvhd.blob import RemoteDisk, RemoteError, scrub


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
    assert "TOPSECRET" not in str(info.value) and "403" in str(info.value)
    assert len(calls) == 1  # 4xx is not retried
    audit = (tmp_path / "cache" / "unopened-requests.jsonl").read_text()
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
    assert "TOPSECRET" not in path.read_text()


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
