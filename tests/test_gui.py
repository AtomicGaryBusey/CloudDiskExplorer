"""API tests for `cdexp gui` (stdlib HTTP client only)."""

import csv
import hashlib
import http.client
import http.server
import json
import threading
import os
import time
from types import SimpleNamespace
from pathlib import Path
from urllib.parse import quote

import pytest

from cdexp import cli
from cdexp.gui import server as gui_server
from cdexp import files
from cdexp.gui.export import MANIFEST_COLUMNS, safe_destination
from cdexp.gui.state import SharedIndex, resolve_entry
from cdexp.index import Index
from cdexp.gui.server import make_server
import fixturecopy
import portable


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


class Client:
    def __init__(self, port, token):
        self.port, self.token = port, token
        self.bodies = []  # every response body, to check none leaks a SAS token

    def request(self, method, path, body=None, token=True, host=None, headers=None, timeout=30):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        hdrs = {"Host": host or f"127.0.0.1:{self.port}", **(headers or {})}
        if token:
            hdrs["X-Cdexp-Token"] = self.token if token is True else token
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=data, headers=hdrs)
            response = conn.getresponse()
            raw = response.read()
        finally:
            # closed on a timeout too: an open socket left by one test failed another's teardown as an unraisable
            # warning (RTX, Windows ARM64, 2026-12-19)
            conn.close()
        self.bodies.append(raw)
        assert response.getheader("Access-Control-Allow-Origin") is None  # never any CORS
        if path.startswith("/api"):
            assert response.getheader("Cache-Control") == "no-store"
            assert response.getheader("Referrer-Policy") == "no-referrer"
        return response, raw

    def json(self, method, path, body=None, expect=200, **kwargs):
        response, raw = self.request(method, path, body, **kwargs)
        assert response.status == expect, raw
        return json.loads(raw)

    def wait_job(self, job_id, timeout=60):
        deadline = time.time() + timeout
        while time.time() < deadline:
            job = next(j for j in self.json("GET", "/api/jobs") if j["id"] == job_id)
            if job["status"] != "running":
                return job
            time.sleep(0.05)
        raise AssertionError(f"job {job_id} did not finish")


@pytest.fixture
def server(env):
    httpd, app = make_server(0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    client = Client(app.port, app.token)
    client.app = app
    yield client
    httpd.shutdown()
    httpd.server_close()
    app.library.close()


def vol_url(name, label, action, **query):
    qs = "&".join(f"{k}={quote(str(v), safe='')}" for k, v in query.items())
    return f"/api/disks/{quote(name, safe='')}/volumes/{quote(label, safe='')}/{action}" + (f"?{qs}" if qs else "")


def test_token_required(server):
    response, raw = server.request("GET", "/api/disks", token=False)
    assert response.status == 401
    response, _ = server.request("GET", "/api/disks", token="wrong")
    assert response.status == 401
    response, _ = server.request("GET", "/api/disks?token=" + server.token, token=False)
    assert response.status == 401  # never accepted in a URL
    assert server.json("GET", "/api/disks") == []
    # The page shell itself needs no token (it reads the token from the URL fragment).
    response, _ = server.request("GET", "/", token=False)
    assert response.status in (200, 503)


def test_no_cors_and_options_refused(server):
    for path in ("/api/disks", "/"):
        response, _ = server.request("OPTIONS", path, token=False, headers={
            "Origin": "http://evil.example", "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "x-cdexp-token"})
        assert response.status == 405
    # POST bodies must be JSON (a cross-site "simple" form/text POST is refused even with a token).
    response, _ = server.request("POST", "/api/disks", token=True, headers={"Content-Type": "text/plain"})
    assert response.status in (400, 415)


def test_browser_launch_keeps_token_out_of_argv(env, monkeypatch):
    """The browser is opened on a private file:// launch page, never on a URL holding the token."""
    opened = []
    monkeypatch.setattr("webbrowser.open", lambda url, *a, **k: opened.append(url))
    monkeypatch.setattr(gui_server.ThreadingHTTPServer, "serve_forever",
                        lambda self, *a, **k: (time.sleep(0.5), (_ for _ in ()).throw(KeyboardInterrupt)))
    gui_server.run(SimpleNamespace(port=0, no_browser=False))
    assert len(opened) == 1
    url = opened[0]
    assert url.startswith("file://") and "token" not in url and "#" not in url and "?" not in url
    # run() removes the launch file on exit; check the file contract on a fresh one.
    app = gui_server.App()
    app.port = 1234
    path = gui_server.launch_browser(app, opener=opened.append, delete_after=60)
    assert opened[-1] == path.as_uri() and app.token not in opened[-1]
    portable.assert_private(path)
    portable.assert_private(path.parent, 0o700)
    assert path.parent == cli.CONFIG / "gui"
    assert f"http://127.0.0.1:1234/#token={app.token}" in path.read_text(encoding="utf-8")
    # ... and it is deleted shortly afterwards.
    path = gui_server.launch_browser(app, opener=lambda url: None, delete_after=0.05)
    deadline = time.time() + 5
    while path.exists() and time.time() < deadline:
        time.sleep(0.02)
    assert not path.exists()


def test_no_browser_prints_session_url(env, monkeypatch, capsys):
    monkeypatch.setattr("webbrowser.open", lambda *a, **k: pytest.fail("browser opened"))
    monkeypatch.setattr(gui_server.ThreadingHTTPServer, "serve_forever",
                        lambda self, *a, **k: (_ for _ in ()).throw(KeyboardInterrupt))
    gui_server.run(SimpleNamespace(port=0, no_browser=True))
    assert "#token=" in capsys.readouterr().out
    assert not (cli.CONFIG / "gui").exists() or not list((cli.CONFIG / "gui").iterdir())


def test_unauthenticated_responses_never_contain_token(server):
    token = server.token.encode()
    for method, path in (("GET", "/"), ("GET", "/index.html"), ("GET", "/assets/nope.js"), ("GET", "/api/disks"),
                         ("GET", "/api/info"), ("POST", "/api/session"),
                         ("GET", vol_url("t", "0", "download", ticket="x")), ("OPTIONS", "/api/disks")):
        response, raw = server.request(method, path, token=False)
        assert token not in raw, path
        assert all(token not in value.encode() for _, value in response.getheaders()), path
    response, _ = server.request("POST", "/api/session", {"boot": "x"}, token=False)
    assert response.status == 401  # there is no unauthenticated token exchange


def test_url_files_are_never_echoed(server, env, capsys):
    secret_file = env / "notes.txt"
    secret_file.write_text("TOPSECRET-CONTENTS line one\nline two\n", encoding="utf-8")
    response, raw = server.request("POST", "/api/disks", {"name": "x", "url": f"@{secret_file}"})
    assert response.status == 400 and b"TOPSECRET" not in raw
    # Saved through the CLI (which doesn't validate), opening it must not leak the contents either.
    cli.main(["add", "y", f"@{secret_file}"])
    capsys.readouterr()
    response, raw = server.request("GET", "/api/disks/y")
    assert response.status == 502 and b"TOPSECRET" not in raw
    assert all(b"TOPSECRET" not in body for body in server.bodies)


def test_host_header_checked(server):
    for host in ("evil.example:%d" % server.port, "127.0.0.1", "localhost:1", "attacker.localhost:%d" % server.port):
        response, _ = server.request("GET", "/api/disks", host=host)
        assert response.status == 421, host
        response, _ = server.request("GET", "/", host=host, token=False)
        assert response.status == 421, host
    response, _ = server.request("GET", "/api/disks", host=f"localhost:{server.port}")
    assert response.status == 200


def test_add_disk_validation(server, env):
    server.json("POST", "/api/disks", {"name": "", "url": "x"}, expect=400)
    server.json("POST", "/api/disks", {"name": "a/b", "url": "https://h/x?sig=SECRET"}, expect=400)
    for name in (".", ".."):   # also a file name (sas/NAME), so never a directory
        server.json("POST", "/api/disks", {"name": name, "url": "https://h/x?sig=SECRET"}, expect=400)
    server.json("POST", "/api/disks", {"name": "a", "url": "/no/such/image"}, expect=400)
    server.json("POST", "/api/disks", {"name": "a", "url": "@/no/such/file"}, expect=400)
    sas_file = env / "disk.sas"
    sas_file.write_text("https://acct.blob.core.windows.net/c/d.vhd?sv=1&sig=SECRET\n", encoding="utf-8")
    added = server.json("POST", "/api/disks", {"name": "viafile", "url": f"@{sas_file}"}, expect=201)
    assert added == {"name": "viafile", "description": f"URL in {sas_file.resolve()}"}
    added = server.json("POST", "/api/disks", {"name": "direct", "url": "https://acct.blob.core.windows.net/c/d.vhd?sv=1&sig=SECRET"}, expect=201)
    assert added["description"] == "https://acct.blob.core.windows.net/c/d.vhd"
    names = [d["name"] for d in server.json("GET", "/api/disks")]
    assert names == ["direct", "viafile"]
    server.json("DELETE", "/api/disks/direct")
    assert [d["name"] for d in server.json("GET", "/api/disks")] == ["viafile"]
    assert all(b"SECRET" not in body for body in server.bodies)


def test_unreachable_disk_error_is_redacted(server):
    server.json("POST", "/api/disks", {"name": "gone", "url": "http://127.0.0.1:9/d.vhd?sv=1&sig=SECRET"}, expect=201)
    response, raw = server.request("GET", "/api/disks/gone")
    # no answer from the source: not a broken image, so a client may try again (the cdexp MCP server's round r1109)
    assert response.status == 503 and json.loads(raw)["code"] == "source_unreachable" and json.loads(raw)["retry"]
    assert b"SECRET" not in raw and b"127.0.0.1" not in raw
    server.json("GET", "/api/disks/nope", expect=404)


def test_a_saved_urls_query_is_not_taken_out_of_numbers(server, fat_image, range_server):
    """The Windows x64 engineer, 2026-12-24: beside a disk saved as .../disk.tar?2, every 2 of every answer was <redacted>."""
    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    before = server.json("GET", "/api/disks/t")
    size = str(before["size"])
    assert "4" in size and len(size) >= 4
    url = range_server(fat_image).split("?")[0]
    for name, query in (("short4", "4"), ("asize", size)):
        server.json("POST", "/api/disks", {"name": name, "url": f"{url}?{query}"}, expect=201)
        assert server.json("GET", f"/api/disks/{name}")["size"] == before["size"]
        assert query in server.app.library.secrets()            # it is open, so its query is looked for in every answer
        assert server.json("GET", "/api/disks/t")["size"] == before["size"]
        assert "short4" in [disk["name"] for disk in server.json("GET", "/api/disks")]       # nor is so short a one of texts


def test_a_secret_is_taken_out_of_every_text_of_an_answer():
    from cdexp.gui.server import _without

    assert _without({"a SECRET": ["SECRET", ("xSECRETy", 5), None, True]}, ["SECRET"]) == {
        "a <redacted>": ["<redacted>", ["x<redacted>y", 5], None, True]}


@pytest.mark.parametrize("remote", [False, True])
def test_browse_download_export(server, env, fat_image, range_server, remote, monkeypatch):
    source = range_server(fat_image) if remote else str(fat_image)
    added = server.json("POST", "/api/disks", {"name": "t", "url": source}, expect=201)
    assert "SECRET" not in added["description"]

    info = server.json("GET", "/api/disks/t")
    assert info["size"] == fat_image.stat().st_size
    fat = [v for v in info["volumes"] if v["fs_type"] == "fat"]
    assert len(fat) == 1 and fat[0]["indexed"] is False
    label = fat[0]["label"]

    # Not indexed yet: browsing says so, then an index job builds it.
    error = server.json("GET", vol_url("t", label, "ls", path="/"), expect=409)
    assert error["code"] == "not_indexed"
    job = server.json("POST", vol_url("t", label, "index"), {}, expect=202)["job"]
    assert job["kind"] == "index"
    assert server.wait_job(job["id"])["status"] == "done"
    assert server.json("GET", "/api/disks/t")["volumes"][int(label)]["indexed"] is True
    again = server.json("POST", vol_url("t", label, "index"), {}, expect=202)
    assert again == {"job": None, "indexed": True}

    root = server.json("GET", vol_url("t", label, "ls", path="/"))
    names = {row["name"].lower(): row for row in root}
    assert names["windows"]["kind"] == "dir"
    big = names["big.bin"]
    assert big["size"] == 3 * 1024 * 1024 + 123 and big["deleted"] is False
    assert set(big) >= {"path", "name", "kind", "size", "ref", "deleted", "btime", "mtime", "ctime", "atime",
                        "fn_btime", "fn_mtime", "link", "parent_path"}

    system32 = server.json("GET", vol_url("t", label, "ls", path=f"/{names['windows']['name']}/System32", deleted=0))
    hello = next(row for row in system32 if row["name"].lower() == "hello.txt")
    detail = server.json("GET", vol_url("t", label, "entry", path=hello["path"]))
    assert detail.pop("valid_data_length") is None  # only the single-entry endpoint reads it (FAT: none)
    assert detail.pop("never_read") == []      # a raw image keeps no record of unread sectors
    assert detail.pop("dedup") is None  # likewise: Data Deduplication's chunk store and recalled ranges
    assert detail.pop("on") is None  # likewise: the volume holding it, on a merged Mac volume only
    # the zone of record (a FAT stick: none until the examiner sets one): on the listing's rows too, since the
    # engineering review's D-822
    assert detail["zone"] is None and hello["zone"] is None
    assert detail.pop("file_type") == "text" and detail.pop("type_mismatch") is None   # likewise: what it is
    assert detail.pop("folder_classes") == []     # likewise: not a desktop.ini
    assert detail.pop("owner") is None  # likewise: an ext inode's uid, gid and mode (FAT: none)
    assert detail == hello
    server.json("GET", vol_url("t", label, "entry", path="/missing"), expect=404)

    found = server.json("GET", vol_url("t", label, "find", pattern="*.txt"))
    assert hello["path"] in [row["path"] for row in found]
    assert all(row["name"].lower().endswith(".txt") for row in found)

    response, raw = server.request("GET", vol_url("t", label, "download", path=hello["path"]))
    assert response.status == 200 and raw == b"hello from fat\n"
    assert "attachment" in response.getheader("Content-Disposition")
    # The session token is never accepted in a URL, even for downloads.
    response, _ = server.request("GET", vol_url("t", label, "download", path=big["path"], token=server.token),
                                 token=False)
    assert response.status == 401
    # Browser downloads use a single-use ticket bound to one path.
    ticket = server.json("POST", vol_url("t", label, "download-ticket"), {"path": big["path"]}, expect=201)["ticket"]
    response, _ = server.request("GET", vol_url("t", "lvm:other/lv", "download", ticket=ticket), token=False)
    assert response.status in (401, 404)  # wrong volume: refused (and the ticket is spent)
    ticket = server.json("POST", vol_url("t", label, "download-ticket"), {"path": big["path"]}, expect=201)["ticket"]
    # The ticket decides the path; a path parameter cannot redirect it to another file.
    response, raw = server.request("GET", vol_url("t", label, "download", ticket=ticket, path=hello["path"]),
                                   token=False)
    assert response.status == 200 and len(raw) == big["size"]
    big_sha = hashlib.sha256(raw).hexdigest()
    response, _ = server.request("GET", vol_url("t", label, "download", ticket=ticket), token=False)
    assert response.status == 401  # single use
    response, _ = server.request("GET", vol_url("t", label, "download", ticket="forged"), token=False)
    assert response.status == 401
    response, _ = server.request("POST", vol_url("t", label, "download-ticket"), {"path": big["path"]}, token=False)
    assert response.status == 401  # issuing a ticket needs the session token
    server.json("POST", vol_url("t", label, "download-ticket"), {"path": "/nope"}, expect=404)
    monkeypatch.setattr(gui_server, "TICKET_SECONDS", -1)  # issued already expired
    ticket = server.json("POST", vol_url("t", label, "download-ticket"), {"path": big["path"]}, expect=201)["ticket"]
    response, _ = server.request("GET", vol_url("t", label, "download", ticket=ticket), token=False)
    assert response.status == 401

    out = env / "export"
    job = server.json("POST", vol_url("t", label, "export"),
                      {"paths": [big["path"], f"/{names['windows']['name']}"], "output": str(out), "recursive": True},
                      expect=202)["job"]
    done = server.wait_job(job["id"])
    assert done["status"] == "done", done
    with open(out / "cdexp-manifest.csv", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        assert reader.fieldnames == MANIFEST_COLUMNS
        rows = {row["path"]: row for row in reader}
    assert rows[big["path"]]["sha256"] == big_sha
    assert (out / big["path"].lstrip("/")).read_bytes() == raw
    assert (out / hello["path"].lstrip("/")).read_text(encoding="utf-8") == "hello from fat\n"
    assert rows[hello["path"]]["volume"] == label
    assert "SECRET" not in (out / "cdexp-manifest.csv").read_text(encoding="utf-8")

    # Same path twice in one export, then the whole thing again into the same folder: nothing is
    # overwritten, and every manifest row's output file has that row's hash.
    for paths in ([big["path"], big["path"]], [big["path"]]):
        job = server.json("POST", vol_url("t", label, "export"), {"paths": paths, "output": str(out)}, expect=202)
        assert server.wait_job(job["job"]["id"])["status"] == "done"
    with open(out / "cdexp-manifest.csv", encoding="utf-8") as f:
        manifest = list(csv.DictReader(f))
    outputs = [row["output"] for row in manifest]
    assert len(outputs) == len(set(outputs)) == len(rows) + 3
    for row in manifest:
        with open(row["output"], "rb") as f:
            assert hashlib.sha256(f.read()).hexdigest() == row["sha256"], row["output"]

    server.json("POST", vol_url("t", label, "export"), {"paths": ["/nope"], "output": str(out)}, expect=404)
    server.json("POST", vol_url("t", label, "export"), {"paths": [big["path"]], "output": "relative"}, expect=400)

    assert all(b"SECRET" not in body for body in server.bodies)


def test_export_uses_shared_safe_destination(tmp_path):
    """The GUI export uses cdexp.files.safe_destination, the same helper as `cdexp cp`."""
    assert safe_destination is files.safe_destination
    helper = safe_destination
    out = tmp_path / "out"
    out.mkdir()
    root = out.resolve()
    taken = set()

    def entry(path, ref=7, deleted=False):
        return {"path": path, "ref": ref, "deleted": deleted}

    live = helper(out, entry("/Users/a/doc.txt", ref=10), taken)
    assert live == root / "Users" / "a" / "doc.txt"
    gone = helper(out, entry("/Users/a/doc.txt", ref=11, deleted=True), taken)
    assert "deleted, ref 11" in gone.name and gone.parent == live.parent
    link = helper(out, entry("/Users/a/doc.txt", ref=12), taken)
    again = helper(out, entry("/Users/a/doc.txt", ref=12), taken)
    assert "ref 12" in link.name and "ref 12" in again.name
    assert len({live, gone, link, again}) == 4

    # Existing files are never reused.
    (root / "x").write_text("already here", encoding="utf-8")
    assert helper(out, entry("/x", ref=None), taken) != root / "x"

    # Hostile names stay inside the output folder.
    for path in ("/../../etc/passwd", "/a/../../b", "/./.", "/a\\..\\b", "/c\x00d/e\x07f", "/"):
        dest = helper(out, entry(path), taken)
        assert dest.is_relative_to(root) and dest != root, path
        assert not any(part in ("..", ".") for part in dest.relative_to(root).parts), path
        assert not any(c in dest.relative_to(root).as_posix() for c in "\\\x00\x07"), path   # a separator isn't one

    # A symlink planted in the output folder cannot redirect writes (skipped from here only where Windows makes none).
    portable.symlink(root / "evil", tmp_path, directory=True)
    with pytest.raises(ValueError):
        helper(out, entry("/evil/file"), taken)


def test_shared_paths_resolve_by_ref(tmp_path):
    """A deleted file and its live replacement share a path; the ref picks the one the user chose."""
    path = tmp_path / "index.sqlite"
    index = Index(path)
    row = ("/a.txt", "/", "a.txt", "file")
    index._insert([("/", None, "", "dir", 0, 5, 0, None, None, None, None, None, None, None),
                   (*row, 100, 40, 0, None, None, None, None, None, None, None),
                   (*row, 50, 41, 1, None, None, None, None, None, None, None)])
    index._finish({})
    index.db.close()
    shared = SharedIndex(path)
    assert resolve_entry(shared, "/a.txt")["ref"] == 40  # default: the live one, like the CLI
    assert resolve_entry(shared, "/a.txt", 41)["deleted"] == 1
    assert resolve_entry(shared, "/a.txt", "41")["size"] == 50
    assert resolve_entry(shared, "@41")["deleted"] == 1
    assert resolve_entry(shared, "/a.txt", 99) is None
    shared.db.close()


def test_cp_manifest_header_matches_gui(env, capsys, fat_image):
    """The GUI export writes the same manifest columns as `cdexp cp`."""
    cli.main(["add", "t", str(fat_image)])
    big = next(n for n in (cli.main(["ls", "t", "/"]) or capsys.readouterr().out.split()) if n.lower() == "big.bin")
    cli.main(["cp", "t", f"/{big}", "-o", str(env / "cp")])
    with open(env / "cp" / "cdexp-manifest.csv", encoding="utf-8") as f:
        assert next(csv.reader(f)) == MANIFEST_COLUMNS


def test_volume_labels_with_slashes_route(server, fat_image):
    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    error = server.json("GET", vol_url("t", "lvm:vg/lv", "ls", path="/"), expect=404)
    assert error["code"] == "no_volume"  # routed as one label, not an unknown endpoint
    error = server.json("GET", "/api/disks/t/volumes/0/bogus", expect=404)
    assert error["code"] == "no_route"


def test_the_system_views_say_what_is_in_a_folder(server, tmp_path):
    """A Linux in a folder of a collection's zip: `found` was empty, with no word of it (2027-01-01)."""
    import zipfile

    with zipfile.ZipFile(tmp_path / "c.zip", "w") as made:
        made.writestr("auto/etc/passwd", "root:x:0:0::/root:/bin/sh\n")
    server.json("POST", "/api/disks", {"name": "z", "url": str(tmp_path / "c.zip")}, expect=201)
    job = server.json("POST", vol_url("z", "0", "index"), {}, expect=202)["job"]
    if job:
        server.wait_job(job["id"])
    for view in ("accounts", "network", "system", "timezone"):
        answer = server.json("GET", vol_url("z", "0", view))
        assert answer["found"] == [] and "Linux in /auto" in answer["system_in_folder"], view
    assert "system_in_folder" not in server.json("GET", vol_url("z", "0", "usb"))


# -- unlocking encrypted volumes ---------------------------------------------------------------

LUKS_PASSPHRASE = "azvhd-test-passphrase"


@pytest.fixture(scope="module")
def luks_image(tmp_path_factory):
    import gzip
    import shutil
    from pathlib import Path

    path = tmp_path_factory.mktemp("luks") / "luks2.img"
    with gzip.open(Path(__file__).parent / "fixtures" / "luks2.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


@pytest.fixture
def luks_disk(server, luks_image, range_server):
    server.json("POST", "/api/disks", {"name": "enc", "url": range_server(luks_image)}, expect=201)
    return "enc"


def _no_secret(server, *secrets):
    for body in server.bodies:
        for secret in ("SECRET", *secrets):
            assert secret.encode() not in body, secret


def test_unlock_luks_volume(server, luks_disk, capsys):
    info = server.json("GET", "/api/disks/enc")
    vol = info["volumes"][0]
    assert vol["encryption"] == "luks" and vol["key_saved"] is False and vol["locked"] is True
    assert vol["fs_type"] is None

    # Locked: browsing, indexing and downloading are refused with 423.
    for method, url in (("GET", vol_url("enc", "0", "ls", path="/")), ("POST", vol_url("enc", "0", "index")),
                        ("GET", vol_url("enc", "0", "download", path="/x"))):
        response, raw = server.request(method, url, {} if method == "POST" else None)
        assert response.status == 423 and json.loads(raw)["code"] == "locked", url

    # The token is required.
    response, _ = server.request("POST", vol_url("enc", "0", "unlock"), {"passphrase": LUKS_PASSPHRASE}, token=False)
    assert response.status == 401
    response, _ = server.request("POST", vol_url("enc", "0", "unlock"), {"passphrase": LUKS_PASSPHRASE}, token="bad")
    assert response.status == 401
    # JSON only.
    response, _ = server.request("POST", vol_url("enc", "0", "unlock"),
                                 headers={"Content-Type": "text/plain", "Content-Length": "2"})
    assert response.status in (400, 415)
    assert not cli.load_keys("enc")

    # Wrong passphrase: 422, nothing saved, the guess is not echoed.
    wrong = "wrong-guess-9f3c1a"
    error = server.json("POST", vol_url("enc", "0", "unlock"), {"passphrase": wrong}, expect=422)
    assert error["code"] == "bad_key"
    assert not cli.load_keys("enc")
    assert server.json("GET", "/api/disks/enc")["volumes"][0]["locked"] is True

    # Wrong method for LUKS, malformed bodies.
    for body in ({"recovery_password": "1"}, {"bek_base64": "AAAA"}, {}, {"passphrase": ""},
                 {"passphrase": 1}, {"passphrase": "a", "keyfile_base64": "AAAA"}, {"keyfile_base64": "!!!"},
                 {"passphrase": "a", "snapshot": "s"}, {"passphrase": "a", "other": 1},
                 {"keyfile_base64": "A" * 200_000}):
        error = server.json("POST", vol_url("enc", "0", "unlock"), body, expect=400)
        assert error["code"] in ("bad_request", "wrong_method"), body
    server.json("POST", vol_url("enc", "9", "unlock"), {"passphrase": "x"}, expect=404)

    # The right passphrase unlocks, saves the key, and the volume reports the filesystem inside.
    result = server.json("POST", vol_url("enc", "0", "unlock"), {"passphrase": LUKS_PASSPHRASE})
    assert result == {"unlocked": True, "encryption": "luks", "fs_type": "ext", "saved": True}
    assert cli.load_keys("enc")["0"]["passphrase"] in (LUKS_PASSPHRASE, LUKS_PASSPHRASE.encode())
    vol = server.json("GET", "/api/disks/enc")["volumes"][0]
    assert vol["fs_type"] == "ext" and vol["key_saved"] is True and vol["locked"] is False

    # ... and it opens: index, then ls.
    job = server.json("POST", vol_url("enc", "0", "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    assert server.json("GET", vol_url("enc", "0", "ls", path="/"))

    _no_secret(server, LUKS_PASSPHRASE, wrong)
    out = capsys.readouterr()
    assert LUKS_PASSPHRASE not in out.out + out.err and wrong not in out.out + out.err


def test_unlock_with_key_file_and_size_limit(server, luks_disk):
    import base64

    big = base64.b64encode(b"x" * (64 * 1024 + 1)).decode()
    server.json("POST", vol_url("enc", "0", "unlock"), {"keyfile_base64": big}, expect=400)
    # The fixture's passphrase as a key file (LUKS key files are raw passphrase bytes).
    keyfile = base64.b64encode(LUKS_PASSPHRASE.encode()).decode()
    result = server.json("POST", vol_url("enc", "0", "unlock"), {"keyfile_base64": keyfile})
    assert result["fs_type"] == "ext"
    assert cli.load_keys("enc")["0"] == {"keyfile": LUKS_PASSPHRASE.encode()}
    _no_secret(server, keyfile, LUKS_PASSPHRASE)


def test_unlock_rate_limit(server, luks_disk, monkeypatch):
    from cdexp.gui import state as gui_state

    for i in range(gui_state.UNLOCK_FAILURES):
        server.json("POST", vol_url("enc", "0", "unlock"), {"passphrase": f"guess-{i}"}, expect=422)
    error = server.json("POST", vol_url("enc", "0", "unlock"), {"passphrase": LUKS_PASSPHRASE}, expect=429)
    assert error["code"] == "rate_limited" and error["retry_after"] > 0
    assert not cli.load_keys("enc")  # not even tried
    # Once the window has passed, attempts are allowed again.
    real = time.monotonic
    monkeypatch.setattr(gui_state.time, "monotonic", lambda: real() + gui_state.UNLOCK_WINDOW + 1)
    server.json("POST", vol_url("enc", "0", "unlock"), {"passphrase": LUKS_PASSPHRASE})


def test_unlock_from_key_vault(server, luks_disk, monkeypatch):
    import base64

    from cdexp import azure

    snap = "/subscriptions/0/resourceGroups/rg/providers/Microsoft.Compute/snapshots/ev"
    calls = []

    def fake_az(*args, subscription=None):
        calls.append(args)
        if args[:2] == ("snapshot", "show"):
            return {"enabled": True, "encryptionSettings": [
                {"diskEncryptionKey": {"secretUrl": "https://kv.vault.azure.net/secrets/s/1"}}]}
        if args[:3] == ("keyvault", "secret", "show"):
            return base64.b64encode(LUKS_PASSPHRASE.encode()).decode()
        raise AssertionError(args)

    monkeypatch.setattr(azure, "az", fake_az)
    # No snapshot recorded by `cdexp azure open` and none given.
    error = server.json("POST", vol_url("enc", "0", "unlock"), {"keyvault": True}, expect=400)
    assert error["code"] == "no_snapshot" and not calls
    server.json("POST", vol_url("enc", "0", "unlock"), {"keyvault": "yes"}, expect=400)

    result = server.json("POST", vol_url("enc", "0", "unlock"), {"keyvault": True, "snapshot": snap})
    assert result["fs_type"] == "ext"
    assert ("keyvault", "secret", "show", "--id", "https://kv.vault.azure.net/secrets/s/1", "--query", "value") in calls
    assert cli.load_keys("enc")["0"]["passphrase"] in (LUKS_PASSPHRASE, LUKS_PASSPHRASE.encode())
    _no_secret(server, LUKS_PASSPHRASE, base64.b64encode(LUKS_PASSPHRASE.encode()).decode())

    # Azure errors are reported, scrubbed, as keyvault_failed.
    def failing_az(*args, subscription=None):
        raise azure.AzureError("ERROR: (Forbidden) no access")

    monkeypatch.setattr(azure, "az", failing_az)
    error = server.json("POST", vol_url("enc", "0", "unlock"), {"keyvault": True, "snapshot": snap}, expect=502)
    assert error["code"] == "keyvault_failed" and "Forbidden" in error["error"]


def test_cli_unlock_seen_after_refresh(server, luks_disk, capsys):
    """A key saved by `cdexp unlock` shows up when the GUI refreshes the disk."""
    assert server.json("GET", "/api/disks/enc")["volumes"][0]["locked"] is True
    cli.main(["unlock", "enc", "-v", "0", "--passphrase", LUKS_PASSPHRASE])
    capsys.readouterr()
    vol = server.json("GET", "/api/disks/enc?refresh=1")["volumes"][0]
    assert vol["locked"] is False and vol["fs_type"] == "ext"


def test_refresh_reopens_replaced_source(server, fat_image, tmp_path, capsys):
    import shutil

    copy = tmp_path / "copy.img"
    fixturecopy.copy(fat_image, copy)
    server.json("POST", "/api/disks", {"name": "r", "url": str(fat_image)}, expect=201)
    server.json("GET", "/api/disks/r")
    cli.main(["add", "r", str(copy)])  # replaced outside the GUI
    assert server.app.library.disk("r").source != cli.resolve_source("r")
    server.json("GET", "/api/disks/r")  # without refresh, the open disk is kept
    assert server.app.library.disk("r").source != cli.resolve_source("r")
    server.json("GET", "/api/disks/r?refresh=1")
    assert server.app.library.disk("r").source == cli.resolve_source("r")


def test_head_does_not_consume_ticket(server, fat_image):
    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    label = next(v["label"] for v in server.json("GET", "/api/disks/t")["volumes"] if v["fs_type"] == "fat")
    job = server.json("POST", vol_url("t", label, "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    big = next(r for r in server.json("GET", vol_url("t", label, "ls", path="/")) if r["name"].lower() == "big.bin")
    ticket = server.json("POST", vol_url("t", label, "download-ticket"), {"path": big["path"]}, expect=201)["ticket"]
    response, _ = server.request("HEAD", vol_url("t", label, "download", ticket=ticket), token=False)
    assert response.status == 200
    response, raw = server.request("GET", vol_url("t", label, "download", ticket=ticket), token=False)
    assert response.status == 200 and len(raw) == big["size"]
    response, _ = server.request("GET", vol_url("t", label, "download", ticket=ticket), token=False)
    assert response.status == 401


def test_bad_content_length(server):
    for value in ("abc", "-5"):
        response, raw = server.request("POST", "/api/disks", headers={"Content-Type": "application/json",
                                                                     "Content-Length": value})
        assert response.status == 400 and json.loads(raw)["code"] == "bad_request", value


def test_layout_failure_is_read_failed_everywhere(server, fat_image, monkeypatch):
    from cdexp.gui import state as gui_state

    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)

    def broken(self):
        raise OSError("disk went away")

    monkeypatch.setattr(gui_state.DiskState, "layout", broken)
    for url in ("/api/disks/t", vol_url("t", "0", "ls", path="/")):
        error = server.json("GET", url, expect=502)
        assert error["code"] == "read_failed", url


def test_unlock_from_vault_without_ade_settings(server, luks_disk, monkeypatch):
    """A data disk added after ADE: no settings on the snapshot; the vault is found through the VM."""
    import base64

    from cdexp import azure

    snap = "/subscriptions/0/resourceGroups/rg/providers/Microsoft.Compute/snapshots/data"
    vault_id = "/subscriptions/0/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-ade"
    secrets = {"https://kv-ade.vault.azure.net/secrets/other/1": "not the passphrase",
               "https://kv-ade.vault.azure.net/secrets/right/1": LUKS_PASSPHRASE}

    def fake_az(*args, subscription=None):
        query = args[args.index("--query") + 1] if "--query" in args else None
        if args[:2] == ("snapshot", "show"):
            return None if query == "encryptionSettingsCollection" else "/disks/data"
        if args[:2] == ("disk", "show"):
            if query == "managedBy":
                return "/vms/vm1"
            return {"encryptionSettings": [{"diskEncryptionKey": {"sourceVault": {"id": vault_id}}}]}
        if args[:2] == ("vm", "show"):
            return "/disks/os"
        if args[:3] == ("keyvault", "secret", "list"):
            assert args[args.index("--vault-name") + 1] == "kv-ade"
            return [{"id": url, "tags": {"DiskEncryptionKeyFileName": "x"}} for url in secrets]
        if args[:3] == ("keyvault", "secret", "show"):
            return base64.b64encode(secrets[args[args.index("--id") + 1]].encode()).decode()
        raise AssertionError(args)

    monkeypatch.setattr(azure, "az", fake_az)
    server.json("POST", vol_url("enc", "0", "unlock"), {"keyvault": True, "vault": "bad name"}, expect=400)
    server.json("POST", vol_url("enc", "0", "unlock"), {"passphrase": "x", "vault": "kv-ade"}, expect=400)
    result = server.json("POST", vol_url("enc", "0", "unlock"), {"keyvault": True, "snapshot": snap})
    assert result["fs_type"] == "ext"
    assert cli.load_keys("enc")["0"]["passphrase"] in (LUKS_PASSPHRASE, LUKS_PASSPHRASE.encode())
    _no_secret(server, LUKS_PASSPHRASE, "not the passphrase")

    # An explicit vault in which no key fits: one failure, a fixed message, nothing saved.
    secrets.pop("https://kv-ade.vault.azure.net/secrets/right/1")
    for saved in (cli.CONFIG / "keys").glob("*.json"):
        saved.unlink()
    error = server.json("POST", vol_url("enc", "0", "unlock"), {"keyvault": True, "vault": "kv-ade"}, expect=422)
    assert error["code"] == "bad_key" and "Key Vault" in error["error"]
    assert not cli.load_keys("enc")


def test_gui_opens_a_url_signed_for_get_only(server):
    """A presigned S3 URL refuses HEAD; the GUI opens it like the CLI does."""
    import gzip
    import http.server as hs
    from pathlib import Path

    from test_regressions import SignedForGet

    image = gzip.decompress((Path(__file__).parent / "fixtures" / "exfat.img.gz").read_bytes())
    handler = type("Handler", (SignedForGet,), {"image": image, "seen": []})
    remote = hs.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=remote.serve_forever, daemon=True).start()
    url = (f"http://127.0.0.1:{remote.server_port}/evidence/exfat.img?X-Amz-Credential=AKIDEXAMPLE%2Fx"
           "&X-Amz-Signature=SECRET")
    try:
        server.json("POST", "/api/disks", {"name": "s3img", "url": url}, expect=201)
        info = server.json("GET", "/api/disks/s3img")
        assert info["size"] == len(image)
        assert [v["fs_type"] for v in info["volumes"]] == ["exfat"]
        job = server.json("POST", vol_url("s3img", "0", "index"), {}, expect=202)["job"]
        assert server.wait_job(job["id"])["status"] == "done"
        names = {row["name"] for row in server.json("GET", vol_url("s3img", "0", "ls", path="/"))}
        assert "trash" in names
    finally:
        remote.shutdown()
        remote.server_close()
    assert handler.seen[0] == ("HEAD", None)
    assert all(b"SECRET" not in body and b"AKIDEXAMPLE" not in body for body in server.bodies)


def test_cli_add_refuses_names_that_are_not_file_names(env):
    for name in (".", "..", "a/b", "a\\b", "x\x1b[31m"):
        with pytest.raises(SystemExit, match="can't be a disk name"):
            cli.main(["add", name, "https://h/x.vhd"])
    assert not (env / "config" / "sources.json").exists()


def test_exit_on_stdin_eof_stops_when_the_parent_goes(env):
    """A parent that dies by SIGKILL can't stop its child; the closed pipe does."""
    import subprocess
    import sys

    child = subprocess.Popen([sys.executable, "-I", "-c", "import sys; from cdexp import cli; cli.main(sys.argv[1:])",
                              "gui", "--no-browser", "--exit-on-stdin-eof"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             encoding="utf-8", errors="replace",     # not the locale's (cp1252 on Windows)
                             env={**os.environ, "CDEXP_CONFIG": str(env / "config"), "CDEXP_CACHE": str(env / "cache"),
                                  "PYTHONIOENCODING": "utf-8"})
    try:
        assert "#token=" in child.stdout.readline()
        child.stdin.write("ignored\n")
        child.stdin.flush()
        time.sleep(0.3)
        assert child.poll() is None          # input alone doesn't stop it
        child.stdin.close()
        assert child.wait(timeout=20) == 0
        assert "stdin closed; stopping" in child.stderr.read()
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=20)
        for pipe in (child.stdin, child.stdout, child.stderr):
            pipe.close()                    # unclosed, two ResourceWarnings (Windows run of a18774b3)


def test_exit_on_stdin_eof_stops_when_nobody_reads_stderr_either(env):
    """The parent that died held the other end of stderr too: the line that says why cdexp stops cannot be written."""
    import subprocess
    import sys

    child = subprocess.Popen([sys.executable, "-I", "-c", "import sys; from cdexp import cli; cli.main(sys.argv[1:])",
                              "gui", "--no-browser", "--port", "0", "--exit-on-stdin-eof"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env={**os.environ, "CDEXP_CONFIG": str(env / "config"), "CDEXP_CACHE": str(env / "cache"),
                                  "PYTHONIOENCODING": "utf-8"})
    try:
        assert b"#token=" in child.stdout.readline()
        assert b"Ctrl+C" in child.stderr.readline()     # written while there was a reader
        child.stderr.close()
        child.stdin.close()
        child.wait(timeout=20)              # its exit status is no matter: Python's own flush of stderr fails as well
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=20)
        for pipe in (child.stdin, child.stdout, child.stderr):
            pipe.close()


def test_exit_on_stdin_eof_children_do_not_inherit_the_pipe():
    """With --exit-on-stdin-eof, a child cdexp starts gets the null device as stdin, not the parent's pipe: on Windows
    a child probing the inherited pipe blocks while the watcher reads it (`git status` hung GET /api/info, Windows
    11 ARM64, 2026-12-02). Checked in a process of its own, whose stdin is a pipe: the child reports what its fd 0
    is, before and after the detach, and the watcher's copy still reads the pipe to its end."""
    import subprocess
    import sys

    script = r"""
import os, stat, subprocess, sys
from cdexp.gui.server import _detach_stdin
probe = [sys.executable, "-I", "-c", "import os, stat; print(stat.S_ISFIFO(os.fstat(0).st_mode))"]
before = subprocess.run(probe, capture_output=True, text=True).stdout.strip()
watched = _detach_stdin()
after = subprocess.run(probe, capture_output=True, text=True).stdout.strip()
with open(watched, "rb", buffering=0) as pipe:
    got = b""
    while chunk := pipe.read(65536):
        got += chunk
print(before, after, got.decode(), os.get_inheritable(0))
"""
    done = subprocess.run([sys.executable, "-I", "-c", script], input="the parent's line", capture_output=True, text=True,
                          timeout=60)
    assert done.returncode == 0, done.stderr
    assert done.stdout.split() == ["True", "False", "the", "parent's", "line", "True"]


def _files_holding(root, *needles):
    """Files under `root` whose bytes contain any of `needles`."""
    from pathlib import Path

    found = []
    for path in Path(root).rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            found += [f"{path}: {n}" for n in needles if n.encode() in data]
    return found


def test_transient_disk_and_unsaved_keys_are_never_written(server, luks_image, range_server, env, capsys):
    """POST /api/disks with transient and unlock with save=false (memory-only secrets, for keys kept in a password
    manager): the URL and the key are on no file, in no response and in no log line; the disk and its key are gone
    after removal or a restart."""
    url = range_server(luks_image).replace("/disk.vhd", "/folder77/disk.vhd")   # the query holds sig=SECRET
    info = server.json("GET", "/api/info")
    assert {"transient-disks", "unlock-unsaved"} <= set(info["features"])

    added = server.json("POST", "/api/disks", {"name": "mem", "url": url, "transient": True}, expect=201)
    assert added["transient"] is True and added["volumes"][0]["locked"] is True
    listed = {d["name"]: d for d in server.json("GET", "/api/disks")}
    assert listed["mem"]["transient"] is True and "mem" not in cli._load_sources()

    # Names: a saved disk is never shadowed, and a transient name cannot be saved over.
    server.json("POST", "/api/disks", {"name": "saved1", "url": str(luks_image)}, expect=201)
    assert server.json("POST", "/api/disks", {"name": "saved1", "url": url, "transient": True},
                       expect=409)["code"] == "name_taken"
    assert server.json("POST", "/api/disks", {"name": "mem", "url": str(luks_image)}, expect=409)["code"] == "name_taken"
    assert server.json("POST", "/api/disks", {"name": "x", "url": url, "transient": "yes"}, expect=400)
    server.json("POST", "/api/disks", {"name": "x", "url": "@/etc/hosts", "transient": True}, expect=400)

    # A key given with save=false unlocks for this process only; a transient disk's key is never saved.
    for save in (True, False):
        result = server.json("POST", vol_url("mem", "0", "unlock"), {"passphrase": LUKS_PASSPHRASE, "save": save})
        assert result["unlocked"] is True and result["saved"] is False
    assert server.json("POST", vol_url("mem", "0", "unlock"), {"passphrase": "x", "save": "no"},
                       expect=400)["code"] == "bad_request"
    job = server.json("POST", vol_url("mem", "0", "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    assert server.json("GET", vol_url("mem", "0", "ls", path="/"))
    assert not cli.load_keys("mem")
    out_dir = env / "out77"
    job = server.json("POST", vol_url("mem", "0", "export"), {"paths": ["/"], "output": str(out_dir)}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    assert (out_dir / "cdexp-manifest.csv").is_file() and not _files_holding(out_dir, "folder77", "SECRET")

    # A saved disk unlocked with save=false: usable now, no key file, locked again after a restart.
    result = server.json("POST", vol_url("saved1", "0", "unlock"), {"passphrase": LUKS_PASSPHRASE, "save": False})
    assert result["saved"] is False and not cli.load_keys("saved1")
    assert server.json("GET", "/api/disks/saved1")["volumes"][0]["locked"] is False
    from cdexp.gui.server import App

    restarted = App()                                                  # a new process holds nothing
    assert restarted.library.keys("saved1") == {} and restarted.library.transient == {}

    # An open that fails says nothing of the URL, its path or its query, and leaves no disk behind.
    bad = url.replace(url.split("/")[2], "127.0.0.1:9")
    response, raw = server.request("POST", "/api/disks", {"name": "gone", "url": bad, "transient": True})
    assert response.status >= 400 and json.loads(raw)["code"] in ("open_failed", "read_failed",
                                                                         "source_unreachable"), raw
    assert "gone" not in {d["name"] for d in server.json("GET", "/api/disks")}

    assert not _files_holding(env / "config", "SECRET", "folder77", LUKS_PASSPHRASE)   # not even the path
    # Nor in the cache, which names a saved disk by its host and path: a path can be the secret itself.
    assert not _files_holding(env / "cache", "sig=SECRET", "folder77", LUKS_PASSPHRASE)
    named = [json.loads(p.read_text(encoding="utf-8"))["url"] for p in (env / "cache").glob("*/source.json")]
    digest = hashlib.sha256(url.partition("?")[0].encode()).hexdigest()[:12]
    assert any(digest in one and "held in memory only" in one for one in named), named
    assert "held in memory only" in (env / "cache" / "unopened-requests.jsonl").read_text(encoding="utf-8")
    _no_secret(server, LUKS_PASSPHRASE)      # the description shows host and path, as for a saved disk; never the query
    out = capsys.readouterr()
    assert not any(s in out.out + out.err for s in ("SECRET", LUKS_PASSPHRASE))

    server.json("DELETE", "/api/disks/mem")
    assert "mem" not in {d["name"] for d in server.json("GET", "/api/disks")}
    server.json("GET", "/api/disks/mem", expect=404)
    assert server.app.library.keys("mem") == {}


def test_the_gui_says_whether_a_case_is_open(server, env):
    """GET /api/case (feature case-status): the title bar's badge. A case opened or closed in a terminal while the
    GUI runs is seen on the next request."""
    from cdexp import case

    assert "case-status" in server.json("GET", "/api/info")["features"]
    assert server.json("GET", "/api/case") == {"open": False}
    folder = env / "case-badge"
    case.open_case(cli.CONFIG, folder, "26-0100", "Warrant 26-SW-0113")
    assert server.json("GET", "/api/case") == {"open": True, "name": "26-0100", "authority": "Warrant 26-SW-0113",
                                               "record": str(folder.resolve() / case.RECORD)}
    case.close_case(cli.CONFIG)
    assert server.json("GET", "/api/case") == {"open": False}


def test_a_case_is_opened_closed_and_checked_from_the_gui(server, env):
    """POST /api/case/open, /close and /authority, GET /api/case/verify and /report (feature case-manage): what
    `cdexp case` does in a terminal, each line of the case's own marked `via: gui`, and none of these requests
    recorded a second time as a `gui` line."""
    from cdexp import case

    assert "case-manage" in server.json("GET", "/api/info")["features"]
    folder = env / "gui-case"
    for bad in ({}, {"dir": ""}, {"dir": "relative/folder"}, {"dir": 5}, {"dir": str(folder), "name": "a\nb"},
                {"dir": str(folder), "authority": "x" * 501}, {"dir": str(folder), "name": 7}):
        assert server.json("POST", "/api/case/open", bad, expect=400)["code"] == "bad_case", bad
    assert not folder.exists()                                       # a refused request made nothing
    for method, url in (("POST", "/api/case/close"), ("GET", "/api/case/verify"), ("GET", "/api/case/report")):
        assert server.json(method, url, {} if method == "POST" else None, expect=409)["code"] == "no_case"
    assert server.json("POST", "/api/case/authority", {"text": "W"}, expect=409)["code"] == "no_case"

    opened = server.json("POST", "/api/case/open", {"dir": str(folder), "name": "26-0200", "authority": " "},
                         expect=201)
    record = folder.resolve() / case.RECORD
    assert opened == {"open": True, "name": "26-0200", "authority": None, "record": str(record), "reopened": False}
    assert server.json("GET", "/api/case") == {k: v for k, v in opened.items() if k != "reopened"}
    assert case.current(cli.CONFIG)["dir"] == str(folder.resolve())    # the terminal sees the same case
    again = server.json("POST", "/api/case/open", {"dir": str(env / "other")}, expect=409)
    assert again["code"] == "case_open" and not (env / "other").exists()

    assert server.json("POST", "/api/case/authority", {}, expect=400)["code"] == "bad_case"
    assert server.json("POST", "/api/case/authority", {"text": "Warrant 26-SW-0200"})["authority"] == "Warrant 26-SW-0200"
    assert server.json("GET", "/api/case/verify") == case.verify(folder.resolve())
    report = server.json("GET", "/api/case/report")
    assert report["format"] == "md" and report["verifies"] is True and "26-0200" in report["body"]
    assert json.loads(server.json("GET", "/api/case/report?format=json")["body"])["record"]["verifies"] is True
    assert server.json("GET", "/api/case/report?format=pdf", expect=400)["code"] == "bad_case"

    closed = server.json("POST", "/api/case/close", {})
    assert closed["open"] is False and closed["name"] == "26-0200" and closed["problems"] == []
    assert closed["lines"] == 4 and closed["last_hash"] == case.verify(folder.resolve())["last_hash"]
    assert server.json("GET", "/api/case") == {"open": False} and case.current(cli.CONFIG) is None

    lines = [json.loads(line) for line in record.read_text(encoding="utf-8").splitlines()]
    assert [line["event"] for line in lines] == ["libraries", "case opened", "authority", "case closed"]
    assert all(line.get("via") == "gui" for line in lines[1:])        # who made them; no second `gui` line beside
    assert lines[2]["authority"] == "Warrant 26-SW-0200"

    # a closed record is still checked and reported by its folder; reopening continues its chain
    assert server.json("GET", "/api/case/verify?dir=" + quote(str(folder)))["lines"] == 4
    assert server.json("GET", "/api/case/verify?dir=" + quote(str(env)), expect=404)["code"] == "no_record"
    assert "26-0200" in server.json("GET", "/api/case/report?dir=" + quote(str(folder)))["body"]
    assert server.json("POST", "/api/case/open", {"dir": str(folder)}, expect=201)["reopened"] is True
    server.json("POST", "/api/case/close", {})
    assert case.verify(folder.resolve())["problems"] == []

    # the Open case dialog's recent folders (the owner's decision of 2026-12-06): newest first, once each, removable
    from cdexp.gui import settings

    other = env / "gui-case-2"
    server.json("POST", "/api/case/open", {"dir": str(other)}, expect=201)
    server.json("POST", "/api/case/close", {})
    recent = server.json("GET", "/api/case/recent")
    assert [r["dir"] for r in recent] == [str(other.resolve()), str(folder.resolve())]       # once each, newest first
    assert all(r["record"] for r in recent) and all(r["opened"].endswith("Z") for r in recent)
    assert server.json("DELETE", "/api/case/recent?dir=" + quote(str(other.resolve()))) == recent[1:]
    assert (other.resolve() / case.RECORD).is_file()                   # off the list, the case itself untouched
    assert server.json("DELETE", "/api/case/recent", expect=400)["code"] == "bad_case"
    settings.recent_path().write_text('[{"dir": 5}, "x", {"dir": "/a", "opened": "2026-12-06T00:00:00Z"}]', encoding="utf-8")
    assert server.json("GET", "/api/case/recent") == [{"dir": "/a", "opened": "2026-12-06T00:00:00Z", "record": False}]
    settings.recent_path().write_text("not json", encoding="utf-8")
    assert server.json("GET", "/api/case/recent") == []


def test_a_record_that_does_not_verify_is_not_reopened_from_the_gui(server, env):
    from cdexp import case

    folder = env / "gui-case-broken"
    server.json("POST", "/api/case/open", {"dir": str(folder)}, expect=201)
    server.json("POST", "/api/case/close", {})
    record = folder.resolve() / case.RECORD
    lines = record.read_bytes().splitlines(keepends=True)
    record.write_bytes(lines[0] + lines[2])                           # a line taken out
    refused = server.json("POST", "/api/case/open", {"dir": str(folder)}, expect=409)
    assert refused["code"] == "record_unverified" and "does not verify" in refused["error"]
    assert server.json("GET", "/api/case") == {"open": False}
    assert record.read_bytes() == lines[0] + lines[2]                 # nothing added to it
    assert server.json("GET", "/api/case/verify?dir=" + quote(str(folder)))["problems"]


def test_the_folder_list_names_folders_only(server, env):
    """GET /api/folders (feature case-manage): for choosing a case folder. Folders' names, never files; the parent
    to go up to; whether a record is already there."""
    top = env / "pick"
    (top / "b-case").mkdir(parents=True)
    (top / "A-case").mkdir()
    (top / ".hidden").mkdir()
    (top / "notes.txt").write_text("not listed", encoding="utf-8")
    found = server.json("GET", "/api/folders?path=" + quote(str(top)))
    assert found["path"] == str(top.resolve()) and found["folders"] == ["A-case", "b-case"]
    assert found["parent"] == str(top.resolve().parent) and found["has_record"] is False and found["cut"] is False
    assert found["roots"] and Path(found["home"]).is_absolute()
    assert server.json("GET", "/api/folders")["path"] == str(Path(found["home"]).resolve())
    assert server.json("GET", "/api/folders?path=" + quote(str(top / "none")), expect=404)["code"] == "no_folder"
    assert server.json("GET", "/api/folders?path=" + quote(str(top / "notes.txt")), expect=400)["code"] == "bad_case"
    assert server.json("GET", "/api/folders?path=rel", expect=400)["code"] == "bad_case"
    # hidden=1: names that begin with a dot too (feature folders-hidden); still folders only
    shown = server.json("GET", "/api/folders?hidden=1&path=" + quote(str(top)))
    assert shown["folders"] == [".hidden", "A-case", "b-case"]
    assert server.json("GET", "/api/folders?hidden=yes&path=" + quote(str(top)), expect=400)["code"] == "bad_request"
    assert "folders-hidden" in server.json("GET", "/api/info")["features"]
    # POST /api/folders: one new folder inside the folder listed, private, never over anything (feature folders-new)
    made = server.json("POST", "/api/folders", {"path": str(top), "name": " new case "}, expect=201)
    assert made["made"] == str((top / "new case").resolve()) and "new case" in made["folders"]
    if os.name != "nt":
        assert (top / "new case").stat().st_mode & 0o077 == 0              # private, as a case folder is
    assert server.json("POST", "/api/folders", {"path": str(top), "name": "new case"}, expect=409)["code"] == "exists"
    # listed as the picker asked: hidden folders too when its box is ticked (the engineering review's D-815)
    made = server.json("POST", "/api/folders", {"path": str(top), "name": "with hidden", "hidden": True}, expect=201)
    assert ".hidden" in made["folders"] and "with hidden" in made["folders"]
    assert server.json("POST", "/api/folders", {"path": str(top), "name": "y", "hidden": "1"},
                       expect=400)["code"] == "bad_request"
    for bad in ("", "..", ".", "a/b", "a\\b", "c:", "x\x00y", "\n", "x" * 256, 5):
        assert server.json("POST", "/api/folders", {"path": str(top), "name": bad}, expect=400)["code"] == "bad_name", bad
    assert server.json("POST", "/api/folders", {"path": "rel", "name": "x"}, expect=400)["code"] == "bad_case"
    assert server.json("POST", "/api/folders", {"path": str(top / "notes.txt"), "name": "x"},
                       expect=400)["code"] == "bad_case"
    assert not (top / "x").exists() and "folders-new" in server.json("GET", "/api/info")["features"]
    server.json("POST", "/api/case/open", {"dir": str(top / "b-case")}, expect=201)
    try:
        assert server.json("GET", "/api/folders?path=" + quote(str(top / "b-case")))["has_record"] is True
    finally:
        server.json("POST", "/api/case/close", {})


def test_notes_and_bookmarks_through_the_api(server, env, fat_image):
    """POST /api/case/note, POST .../bookmark and GET /api/case/notes (feature case-notes): the same lines as
    `cdexp case note` and `case bookmark`, each written once (no `gui` line beside it), and refused with no case
    open, before the evidence is read."""
    import hashlib

    from cdexp import case

    assert "case-notes" in server.json("GET", "/api/info")["features"]
    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    label = next(v["label"] for v in server.json("GET", "/api/disks/t")["volumes"] if v["fs_type"] == "fat")
    job = server.json("POST", vol_url("t", label, "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    big = next(row for row in server.json("GET", vol_url("t", label, "ls", path="/")) if row["name"].lower() == "big.bin")
    for method, url, body in (("POST", "/api/case/note", {"text": "x"}), ("GET", "/api/case/notes", None),
                              ("POST", vol_url("t", label, "bookmark"), {"path": big["path"]})):
        assert server.json(method, url, body, expect=409)["code"] == "no_case"

    folder = env / "case-api"
    case.open_case(cli.CONFIG, folder, "api-case", None)
    server.json("POST", "/api/case/note", {"text": "First look at the stick."}, expect=201)
    assert server.json("POST", "/api/case/note", {"text": " "}, expect=400)["code"] == "bad_note"
    assert server.json("POST", "/api/case/note", {"text": 5}, expect=400)["code"] == "bad_note"
    written = server.json("POST", vol_url("t", label, "bookmark"),
                          {"path": big["path"], "ref": big["ref"], "note": "the big one", "hash": True}, expect=201)
    response, data = server.request("GET", vol_url("t", label, "download", path=big["path"]))
    want = hashlib.sha256(data).hexdigest()
    assert written["item"]["sha256"] == want and written["item"]["path"] == big["path"]
    assert written["item"]["disk"] == "t" and written["item"]["volume"] == label and written["text"] == "the big one"
    assert server.json("POST", vol_url("t", label, "bookmark"), {"path": "/", "hash": True},
                       expect=400)["code"] == "not_a_file"
    assert server.json("POST", vol_url("t", label, "bookmark"), {"path": "/nope"}, expect=404)

    agent = "an AI agent through the cdexp MCP server"
    by_agent = server.json("POST", "/api/case/note", {"text": "agent's", "written_by": agent}, expect=201)
    assert by_agent["written_by"] == agent and "case-written-by" in server.json("GET", "/api/info")["features"]
    assert server.json("POST", vol_url("t", label, "bookmark"), {"path": big["path"], "written_by": "a\nb"},
                       expect=400)["code"] == "bad_note"
    noted = [line for line in server.json("GET", "/api/case/notes") if line.get("text") != "agent's"]
    assert [(line["event"], line.get("text")) for line in noted] == [("note", "First look at the stick."),
                                                                     ("bookmark", "the big one")]
    time.sleep(0.3)      # a gui line is written after its response: none must come
    lines = [json.loads(line) for line in (folder / case.RECORD).read_text(encoding="utf-8").splitlines()]
    assert not [line for line in lines if line["event"] == "gui" and line["action"].split()[-1] in ("note", "bookmark")]
    assert case.verify(folder)["problems"] == []


def test_an_open_case_records_what_the_gui_reads_and_exports(server, env, fat_image):
    """The examination record (cdexp/case.py) of a GUI session: downloads, exports and state changes are lines of
    the case's record; browsing is not; an unlock's password is never written."""
    from cdexp import case

    folder = env / "case-gui"
    case.open_case(cli.CONFIG, folder, "gui-case", "Warrant 26-SW-0112")
    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    label = next(v["label"] for v in server.json("GET", "/api/disks/t")["volumes"] if v["fs_type"] == "fat")
    job = server.json("POST", vol_url("t", label, "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    root = server.json("GET", vol_url("t", label, "ls", path="/"))
    big = next(row for row in root if row["name"].lower() == "big.bin")
    response, _ = server.request("GET", vol_url("t", label, "download", path=big["path"]))
    assert response.status == 200
    server.json("POST", vol_url("t", label, "export"), {"paths": [big["path"]], "output": str(env / "out")},
                expect=202)
    server.request("POST", vol_url("t", label, "unlock"), {"password": "hunter2-SECRET"})
    server.request("GET", vol_url("t", label, "download", path="/missing"))

    deadline = time.time() + 10         # each line is written once its response has been sent: wait for the last
    while True:
        found = [json.loads(line) for line in (folder / case.RECORD).read_text(encoding="utf-8").splitlines()]
        gui = [line for line in found if line["event"] == "gui"]
        if len(gui) >= 6 or time.time() > deadline:
            break
        time.sleep(0.05)
    assert [line["action"] for line in gui] == ["POST disks", "POST index", "GET download", "POST export",
                                                "POST unlock", "GET download"]
    download = gui[2]
    assert (download["disk"], download["volume"], download["query"]["path"], download["status"]) == \
        ("t", label, big["path"], "ok")
    assert download["authority"] == "Warrant 26-SW-0112" and download["case"] == "gui-case"
    assert gui[3]["body"]["paths"] == [big["path"]]
    assert gui[4]["body"] == case.NOT_RECORDED and gui[5]["status"] == 404
    assert "hunter2" not in (folder / case.RECORD).read_text(encoding="utf-8")
    assert not any(line.get("action", "").endswith(" ls") for line in gui)      # browsing is not recorded
    assert case.verify(folder)["problems"] == []

    # Without the token, a forged ticket puts nothing in the record; a redeemed one records what the ticket names.
    before = len(found)
    response, _ = server.request("GET", vol_url("t", label, "download", ticket="forged", path="/planted"), token=False)
    assert response.status == 401
    ticket = server.json("POST", vol_url("t", label, "download-ticket"), {"path": big["path"]}, expect=201)["ticket"]
    response, _ = server.request("GET", vol_url("t", label, "download", ticket=ticket, path="/planted"), token=False)
    assert response.status == 200
    deadline = time.time() + 10
    def requests_after():
        # the export job's "gui job ended" line may land after `before` on a slow run: it is no request
        lines = [json.loads(line) for line in (folder / case.RECORD).read_text(encoding="utf-8").splitlines()]
        return [line for line in lines[before:] if line["event"] != "gui job ended"]

    while len(requests_after()) < 2 and time.time() < deadline:
        time.sleep(0.05)
    time.sleep(0.2)
    after = requests_after()
    assert [(line["event"], line["action"]) for line in after] == [("gui started", "GET download"),
                                                                   ("gui", "GET download")]
    assert after[1]["start_seq"] == after[0]["seq"]
    assert all(line["query"]["path"] == big["path"] and line["query"]["by"] == "ticket" for line in after)
    assert "/planted" not in (folder / case.RECORD).read_text(encoding="utf-8")


def test_the_api_serves_the_limitations_register(server):
    """GET /api/limits (standards item 6): the register of this build; caps=1 adds the readers' bounds."""
    from cdexp import limits

    info = server.json("GET", "/api/info")
    assert "limits" in info["features"]
    data = server.json("GET", "/api/limits")
    assert "caps" not in data and data["known"][0]["id"] == limits.KNOWN[0].id
    assert server.json("GET", "/api/limits?caps=1")["caps"]


def test_the_api_publishes_the_validation_requirements(server):
    """GET /api/validation (standards item 7): each function's requirements with their tests; running them is the
    CLI's (`cdexp validation --run`), in a source checkout."""
    from cdexp import validation

    assert "validation" in server.json("GET", "/api/info")["features"]
    data = server.json("GET", "/api/validation")
    assert [f["id"] for f in data["functions"]] == [f.id for f in validation.FUNCTIONS] and data["not_covered"]
    assert data["functions"][0]["requirements"][0]["tests"]


def test_an_export_manifest_names_only_its_own_disks_sources(server, env, fat_image, monkeypatch):
    """The review of F2's note (2026-12-04): a manifest's notes named every source the GUI had opened with no strong
    version marker, though its files came from one disk. A local image's export names none of another disk's."""
    from cdexp import blob

    monkeypatch.setitem(blob.NOT_PINNED, "https://elsewhere.example/other.vhd", {(blob.UNVERSIONED, True)})
    server.json("POST", "/api/disks", {"name": "own", "url": str(fat_image)}, expect=201)
    label = next(v["label"] for v in server.json("GET", "/api/disks/own")["volumes"] if v["fs_type"] == "fat")
    job = server.json("POST", vol_url("own", label, "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    first = next(r for r in server.json("GET", vol_url("own", label, "ls", path="/")) if r["kind"] == "file")
    out = env / "export-own-sources"
    job = server.json("POST", vol_url("own", label, "export"), {"paths": [first["path"]], "output": str(out)},
                      expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    manifest = (out / "cdexp-manifest.csv").read_text(encoding="utf-8")
    assert "elsewhere.example" not in manifest
    assert any("elsewhere.example" in line for line in blob.not_pinned_lines())    # the session does have it


def test_a_cloud_open_never_takes_the_name_of_a_disk_open_without_saving(server, luks_image, monkeypatch):
    """The engineering review's D-809 (2026-12-15): the Azure, AWS and Google Cloud opens refused only saved names,
    while Library._source reads the transient list first, so a cloud snapshot saved as X while a transient disk X was
    open was never read: every read of X went to the other image. Refused now, as add_disk refuses it; and a name a
    cloud open is saving is not taken by a transient disk meanwhile."""
    from cdexp import cli as cli_module

    server.json("POST", "/api/disks", {"name": "x", "url": str(luks_image), "transient": True}, expect=201)
    for route, body in (("/api/azure/open", {"target": "snap", "name": "x"}),
                        ("/api/aws/open", {"target": "snap-0123456789abcdef0", "name": "x", "region": "us-east-1"}),
                        ("/api/gcp/open", {"target": "snap", "name": "x", "project": "p", "zone": "us-central1-a"})):
        assert server.json("POST", route, body, expect=409)["code"] == "name_taken", route

    started, release = threading.Event(), threading.Event()

    def opening(*_args, **_kwargs):
        started.set()
        release.wait(30)

    monkeypatch.setattr(cli_module, "azure_open", opening)
    job = server.json("POST", "/api/azure/open", {"target": "snap", "name": "y"}, expect=202)["job"]
    assert started.wait(30)
    assert server.json("POST", "/api/disks", {"name": "y", "url": str(luks_image), "transient": True},
                       expect=409)["code"] == "name_taken"
    assert server.json("POST", "/api/azure/open", {"target": "snap", "name": "y"}, expect=409)["code"] == "name_taken"
    release.set()
    server.wait_job(job["id"])
    server.json("POST", "/api/disks", {"name": "y", "url": str(luks_image), "transient": True}, expect=201)


def test_a_download_is_sent_with_the_volumes_lock_released(server, fat_image, monkeypatch):
    """The engineering review's D-814: _download held the volume's parser lock while every chunk was written to the
    client, so a slow client held up every request that needs that volume for up to REQUEST_SECONDS. While the
    response is sent, another thread can take the lock; the bytes are the file's."""
    import threading

    from cdexp.gui import server as srv

    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    label = next(v["label"] for v in server.json("GET", "/api/disks/t")["volumes"] if v["fs_type"] == "fat")
    job = server.json("POST", vol_url("t", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    big = next(r for r in server.json("GET", vol_url("t", label, "ls", path="/")) if r["name"].lower() == "big.bin")
    state = server.app.library.disk("t").volume(label)
    free_while_sending = []
    original = srv.Handler._stream

    def watched(self, content_type, extra, first, chunks):
        def other():
            got = state.fs_lock.acquire(timeout=5)
            free_while_sending.append(got)
            if got:
                state.fs_lock.release()
        probe = threading.Thread(target=other)
        probe.start()
        probe.join()
        return original(self, content_type, extra, first, chunks)
    monkeypatch.setattr(srv.Handler, "_stream", watched)
    response, raw = server.request("GET", vol_url("t", label, "download", path=big["path"]))
    assert response.status == 200 and len(raw) == 3 * 1024 * 1024 + 123
    assert free_while_sending == [True]


def test_settings_saved_from_many_threads_at_once_all_land(env):
    """The engineering review's D-810: settings.save and the recent-cases list unlinked, opened (O_EXCL) and replaced
    one fixed '.json.new' with no lock, so two requests at once raised FileExistsError or FileNotFoundError (a 500),
    and a write could drop another's change. Saved from 16 threads at once: no error, and the recent list has every
    folder remembered."""
    import threading

    from cdexp.gui import settings

    errors = []
    barrier = threading.Barrier(16)

    def work(n):
        try:
            barrier.wait()
            settings.save({"confirm_known_bad": bool(n % 2)})
            settings.remember_case(f"/cases/{n}")
        except Exception as exc:              # noqa: BLE001 (the test counts them)
            errors.append(repr(exc))
    threads = [threading.Thread(target=work, args=(n,)) for n in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert len(settings.recent_cases()) == settings.MAX_RECENT_CASES       # the newest ten of sixteen, none lost


def test_what_is_opened_with_a_transient_disk_is_written_to_no_file_either(server, fat_image, env):
    """The commit security review of the first fix: the other files of a split image, and the place that a redirect leads
    to, have the secret in their paths too. Each is opened by a URL that the examiner did not give."""
    import rangehttp

    data, half = fat_image.read_bytes(), 1 << 20
    places = {"/folder77/d.001": data[:half], "/folder77/d.002": data[half:], "/folder88/moved.img": data,
              "/folder88/saved.img": data}
    for name, content in places.items():
        (env / "served" / name[1:]).parent.mkdir(parents=True, exist_ok=True)
        (env / "served" / name[1:]).write_bytes(content)

    class Folder(rangehttp.RangeHandler):
        def _answer(self, how):
            path = self.path.partition("?")[0]
            if path == "/folder66/r.img":
                self.send_response(302)
                self.send_header("Location", "/folder88/moved.img?sig=SECRET")
            elif path in places:
                self.path_on_disk = env / "served" / path[1:]
                return how()
            else:
                self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_HEAD(self):
            self._answer(super().do_HEAD)

        def do_GET(self):
            self._answer(super().do_GET)

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Folder)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_port}"
    try:
        for name, path in (("split", "/folder77/d.001"), ("moved", "/folder66/r.img")):
            added = server.json("POST", "/api/disks", {"name": name, "url": f"{base}{path}?sig=SECRET", "transient": True},
                                expect=201)
            label = added["volumes"][0]["label"]
            job = server.json("POST", vol_url(name, label, "index"), {}, expect=202)["job"]
            assert server.wait_job(job["id"])["status"] == "done"
            assert server.json("GET", vol_url(name, label, "ls", path="/"))
        logs = "".join(p.read_text(encoding="utf-8") for p in (env / "cache").rglob("*.json*"))
        assert "redirected_to" in logs and logs.count("held in memory only") > 3
        assert not _files_holding(env / "cache", *places, "moved.img", "d.002", "folder66", "folder77", "folder88", "SECRET")

        # A saved disk in the same folder, opened after them, still has its place recorded
        server.json("POST", "/api/disks", {"name": "kept", "url": f"{base}/folder88/saved.img?sig=SECRET"}, expect=201)
        server.json("GET", "/api/disks/kept")
        assert any("/folder88/saved.img" in p.read_text(encoding="utf-8") for p in (env / "cache").glob("*/source.json"))
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_a_refresh_keeps_a_transient_disk_open(server, fat_image, tmp_path):
    """The engineering review's D-816: Library.refresh resolved the source by the saved sources, where a transient or
    inner disk is not: its source read as None, never its own, so every GET /api/disks/NAME forgot and reopened it.
    A transient disk in a container (not raw, which is reopened on purpose) stays open across a refresh."""
    import gzip

    packed = tmp_path / "fat.img.gz"               # a container (gzip), not a raw image
    packed.write_bytes(gzip.compress(fat_image.read_bytes(), compresslevel=1))
    server.json("POST", "/api/disks", {"name": "tv", "url": str(packed), "transient": True}, expect=201)
    server.json("GET", "/api/disks/tv")
    opened = server.app.library._disks["tv"]
    assert opened._layout is not None and opened._layout.get("image") is not None      # not a raw image
    server.app.library.refresh("tv")
    assert server.app.library._disks.get("tv") is opened


def test_renewing_an_azure_sas_refreshes_the_open_disk(server, monkeypatch):
    """The engineering review's D-811: POST /api/azure/opened/NAME/renew wrote the new SAS but left the open disk
    reading with the old one, which may have expired, until the page refreshed the disk. The renew refreshes it (a
    disk a running job reads is left to the job, as a refresh does)."""
    refreshed = []
    monkeypatch.setattr(cli, "azure_renew", lambda name, duration, log, key=None: {"expires": "2026-12-18T12:00:00Z"})
    monkeypatch.setattr(server.app.library, "refresh", lambda name, busy=False: refreshed.append((name, busy)))
    out = server.json("POST", "/api/azure/opened/w/renew", {"duration": "1h"})
    assert out == {"expires": "2026-12-18T12:00:00Z"} and refreshed == [("w", False)]


def test_the_page_policy_lets_the_viewer_draw_blob_images_and_nothing_else():
    """The file viewer draws an image from a blob URL the page's own script made (the owner's request of 2026-12-18):
    img-src allows blob:, and no other directive does, so a blob never runs as a script, frame or object."""
    from cdexp.gui import server as gui_server

    rules = {part.split()[0]: part.split()[1:] for part in gui_server.CSP.split("; ")}
    assert "blob:" in rules["img-src"]
    assert [name for name, sources in rules.items() if "blob:" in sources] == ["img-src"]
    assert rules["script-src"] == ["'self'"] and rules["default-src"] == ["'none'"]


def test_the_file_viewer_route(server, fat_image, env):
    """The owner's request of 2026-12-18 (feature file-viewer): GET .../view gives a file's first bytes up to the
    viewer's cap (setting viewer_max_bytes: 8 MiB, 1 to 100 MiB), saying the file's size and whether it was cut; it
    is recorded in an open case as "GET view"; a file over 100 MiB is refused, to be downloaded instead."""
    import hashlib

    from cdexp import case
    from cdexp.gui import settings as gui_settings

    assert "file-viewer" in server.json("GET", "/api/info")["features"]
    assert server.json("GET", "/api/settings")["viewer_max_bytes"] == 8 << 20
    for bad in (0, (1 << 20) - 1, (100 << 20) + 1, True, "8"):
        assert server.json("POST", "/api/settings", {"viewer_max_bytes": bad}, expect=400)
    server.json("POST", "/api/settings", {"viewer_max_bytes": 1 << 20})
    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    label = next(v["label"] for v in server.json("GET", "/api/disks/t")["volumes"] if v["fs_type"] == "fat")
    job = server.json("POST", vol_url("t", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    root = server.json("GET", vol_url("t", label, "ls", path="/"))
    big = next(r for r in root if r["name"].lower() == "big.bin")
    folder = env / "viewer-case"
    case.open_case(cli.CONFIG, folder, "viewer", None)
    response, raw = server.request("GET", vol_url("t", label, "view", path=big["path"]))
    assert response.status == 200 and len(raw) == 1 << 20
    assert response.headers["X-Cdexp-Size"] == str(3 * 1024 * 1024 + 123)
    assert response.headers["X-Cdexp-View-Cap"] == str(1 << 20) and response.headers["X-Cdexp-View-Cut"] == "1"
    assert response.headers["X-Cdexp-Openable"] == ""        # its first bytes are no archive or disk image
    shown, whole = server.request("GET", vol_url("t", label, "download", path=big["path"]))
    assert raw == whole[:1 << 20] and "X-Cdexp-Openable" not in shown.headers     # said by the viewer only
    record = (folder / case.RECORD).read_text(encoding="utf-8")
    assert any("GET view" in line and hashlib.sha256(raw).hexdigest() in line for line in record.splitlines())
    assert server.json("GET", vol_url("t", label, "view", path=big["path"], offset="5"), expect=400)
    # a file over 100 MiB: refused, by the size the index gives (the limit lowered here, not a 100 MiB file)
    monkey = gui_settings.VIEWER_MAX
    try:
        gui_settings.VIEWER_MAX = 1000
        assert server.json("GET", vol_url("t", label, "view", path=big["path"]), expect=413)["code"] == \
            "too_large_to_view"
    finally:
        gui_settings.VIEWER_MAX = monkey


def test_static_files_answer_bad_paths_heads_and_missing_assets_rightly(server, tmp_path, monkeypatch):
    """The engineering review's D-802: a NUL in a static path (GET /%00) dropped the connection, as _static runs
    outside _dispatch's guard; the 503 for an unbuilt frontend wrote its body on HEAD too; and a missing /assets/x.js
    got the page shell marked immutable for a year. Now: a 400; no body on HEAD; the shell is never immutable."""
    from cdexp.gui import server as gui_server

    response, body = server.request("GET", "/%00", token=False)
    assert response.status == 400 and body == b"cdexp gui: not a path\n"
    # as on Windows, where resolve() does not raise on a NUL and gives a path no file has (Windows ARM64's evening
    # run of 3885abf2: a 200 with the page shell there): still the 400
    import pathlib

    real_resolve = pathlib.Path.resolve
    monkeypatch.setattr(pathlib.Path, "resolve",
                        lambda self, strict=False: self if "\x00" in str(self) else real_resolve(self, strict))
    response, body = server.request("GET", "/%00", token=False)
    assert response.status == 400 and body == b"cdexp gui: not a path\n"
    monkeypatch.setattr(pathlib.Path, "resolve", real_resolve)
    built = tmp_path / "static"
    (built / "assets").mkdir(parents=True)
    (built / "index.html").write_text("<!doctype html>", encoding="utf-8")
    (built / "assets" / "app.js").write_text("x", encoding="utf-8")
    monkeypatch.setattr(gui_server, "STATIC", built)
    response, _ = server.request("GET", "/assets/app.js", token=False)
    assert response.status == 200 and "immutable" in response.getheader("Cache-Control")
    response, body = server.request("GET", "/assets/missing.js", token=False)
    assert response.status == 200 and body == b"<!doctype html>" and response.getheader("Cache-Control") == "no-store"
    monkeypatch.setattr(gui_server, "STATIC", tmp_path / "unbuilt")
    response, body = server.request("HEAD", "/", token=False)
    assert response.status == 503 and body == b""



def test_a_ref_past_sqlites_integers_is_not_found(tmp_path):
    """The engineering review's D-802: @N past 2^63-1 reached SQLite, which raised OverflowError; no entry has it."""
    from cdexp.index import Index

    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 5, 0)])
    ix._finish({})
    assert ix.lookup_ref(5)["path"] == "/" and ix.lookup_ref(1 << 63) is None and ix.lookup_ref(-(1 << 64)) is None


def test_an_index_job_that_ends_at_once_leaves_no_stale_id(monkeypatch):
    """The engineering review's D-801: start_index started the job, then recorded its id; a job ending at once (a volume
    with no file system) cleared the id before it was recorded, which then pointed at a finished job. The clearing
    now waits for the record and clears only its own id; an id no longer listed counts as finished."""
    import threading
    import time
    from types import SimpleNamespace

    from cdexp.gui import jobs as gui_jobs
    from cdexp.gui import server as gui_server

    state = SimpleNamespace(index_job=None, fs_lock=threading.RLock(), is_indexed=lambda: False,
                            open_volume=lambda: SimpleNamespace(fs_type=None, trouble=None, fh=None, holds=[]),
                            disk_state=SimpleNamespace(source="/cases/d.img"))
    app = gui_server.App.__new__(gui_server.App)
    app.lock = threading.Lock()
    app.volume = lambda name, label: state
    registry = gui_jobs.JobManager()
    real_start = registry.start

    def slow_to_record(*args, **kwargs):           # the job runs to its end before start_index records its id
        job = real_start(*args, **kwargs)
        time.sleep(0.3)
        return job
    registry.start = slow_to_record
    registry.list = lambda: []
    app.jobs = registry
    job_id = app.start_index("d", "0", {})["job"]["id"]
    for _ in range(50):
        if registry.get(job_id).status != "running":
            break
        time.sleep(0.05)
    time.sleep(0.1)
    assert registry.get(job_id).status == "error" and state.index_job is None
    state.index_job = "no-such-job"                  # cleared from the list since: a new build starts
    assert app.start_index("d", "0", {})["job"]["id"] != "no-such-job"


def test_a_result_file_held_open_neither_fails_forget_nor_stays(monkeypatch):
    """The engineering review's D-812: on Windows, deleting a result while a page of it is read raises PermissionError
    (WinError 32), which path.unlink(missing_ok=True) does not catch, so DELETE /api/jobs failed. forget goes on,
    and the file is tried again at close."""
    from types import SimpleNamespace

    from cdexp.gui import analysis

    analyses = analysis.Analyses.__new__(analysis.Analyses)
    analyses.__init__(SimpleNamespace())
    tries = []

    class Held:
        def __init__(self, free_at):
            self.free_at = free_at

        def delete(self):
            tries.append(self)
            return len(tries) >= self.free_at
    held, free = Held(free_at=3), Held(free_at=1)
    analyses.results = {"1": held, "2": free}
    analyses.forget(["1", "2"])                      # held: refused; free: gone; neither raises
    assert analyses.results == {} and analyses.undeleted == [held]
    analyses.close()                                  # tried again, and gone
    assert analyses.undeleted == [] and tries.count(held) == 2
    # the real file: an OSError from unlink is a False, not a raise
    stored = analysis.StoredResult.__new__(analysis.StoredResult)
    stored.path = SimpleNamespace(unlink=lambda missing_ok: (_ for _ in ()).throw(PermissionError(32, "in use")))
    assert stored.delete() is False


def test_storage_keys_are_read_and_changed_under_the_lock():
    """The engineering review's D-807: every reply's redaction iterated storage_keys while another request could add
    or forget one, a rare RuntimeError. Each read and change now holds the app's lock: here, while the test holds it,
    none of them gets through."""
    import threading
    import time

    from cdexp.gui import server as gui_server

    app = gui_server.App.__new__(gui_server.App)
    app.lock = threading.Lock()
    app.storage_keys = {"acct": ("sub", "KEY2")}
    assert app.held_keys() == (["acct"], ["KEY2"]) and app.held_key("ACCT") == "KEY2"
    for call in (app.held_keys, lambda: app.held_key("acct"), lambda: app.forget_key("acct")):
        done = threading.Event()
        with app.lock:
            threading.Thread(target=lambda: (call(), done.set()), daemon=True).start()
            time.sleep(0.15)
            assert not done.is_set()                  # waiting on the lock
        assert done.wait(2)
    assert app.held_keys() == ([], [])


def test_an_inner_disks_job_is_titled_by_its_file_and_where_it_was():
    """TODO (the owner's GUI requests of 2026-12-18): Activities titled an inner disk's jobs by its saved name, only a
    hash ("Index inner-48e9bbdb4e5b / 0"); the tree names it by its file and where it was. A job's title does too,
    with no secret of the outer source in it."""
    from cdexp.gui.state import inner_title

    assert inner_title("inner-1a2b", "inner:/cases/meta.img#0:/inner.zip") == "inner.zip (inside meta.img)"
    assert inner_title("inner-9f", "inner:inner:/x/a.e01#1:/vm.vmdk#0:/docs.zip") == "docs.zip (inside vm.vmdk)"
    shown = inner_title("inner-3c", "inner:https://acct.blob.core.windows.net/c/case-4711.vhd?sv=1&sig=SECRET#1:/a/b.zip")
    assert shown == "b.zip (inside a URL)"          # no SAS token, host, folder or file name (commit security reviews)
    assert inner_title("inner-4d", "inner:/cases/rm#2.dd#0:/x#y.zip") == "x#y.zip (inside rm#2.dd)"     # "#" in names
    for composite in ("chain:https://a.blob.core.windows.net/c/p.vhd?sig=SECRET+https://a.blob.core.windows.net/c/d.vhd?sig=SECRET",
                      "parents:https://h/f/?sig=SECRET#https://h/c.vhd?sig=SECRET"):
        shown = inner_title("inner-5e", f"inner:{composite}#1:/x.zip")
        assert shown == "x.zip (inside a URL)" and "SECRET" not in shown, shown       # URLs inside a composite too
    assert inner_title("meta", "/cases/meta.img") == "meta"                    # any other disk: its saved name


def test_finds_answer_says_which_build_of_the_index_it_is_of(server, env, fat_image):
    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image[0] if isinstance(fat_image, tuple) else fat_image)}, expect=201)
    label = next(v["label"] for v in server.json("GET", "/api/disks/t")["volumes"] if v["fs_type"] == "fat")
    job = server.json("POST", vol_url("t", label, "index"), {}, expect=202)["job"]
    if job:
        server.wait_job(job["id"])
    response, raw = server.request("GET", vol_url("t", label, "find", pattern="*", limit=1))
    build = response.headers["X-Cdexp-Index-Build"]
    volume = next(v for v in server.json("GET", "/api/disks/t")["volumes"] if v["label"] == label)
    assert response.status == 200 and len(json.loads(raw)) == 1 and build == volume["index_build"]
    assert response.headers["X-Cdexp-Truncated"] == "1"
    server.json("GET", vol_url("t", label, "find", pattern="*", offset=1, index_build="0" * 32), expect=409)
    assert server.json("GET", vol_url("t", label, "find", pattern="*", offset=1, index_build=build))


def test_names_outside_ascii_are_found_and_looked_up_as_on_the_command_line(server, tmp_path):
    """The GUI's index was made by hand, and had nothing of what Index got later: each search with an "s" or a letter outside ASCII, and a
    path with such a letter that is not there, was an internal error."""
    import zipfile

    from cdexp import index

    names = ("hosts", "Stra\u00dfe.txt", "\u041e\u0442\u0447\u0451\u0442.txt")
    with zipfile.ZipFile(tmp_path / "n.zip", "w") as made:
        for name in names:
            made.writestr(name, "x")
    server.json("POST", "/api/disks", {"name": "n", "url": str(tmp_path / "n.zip")}, expect=201)
    job = server.json("POST", vol_url("n", "0", "index"), {}, expect=202)["job"]
    if job:
        server.wait_job(job["id"])
    for pattern, name in (("HOSTS", names[0]), ("strasse*", names[1]), ("\u041e\u0422\u0427\u0401\u0422*", names[2])):
        assert [row["name"] for row in server.json("GET", vol_url("n", "0", "find", pattern=pattern))] == [name], pattern
    state = server.app.volume("n", "0")
    with state.index_lock:
        shared = state.require_index()
        made = index.Index(shared.path)
        missing = set(vars(made)) - set(vars(shared))
        made.db.close()
        assert not missing
        assert [row["name"] for row in shared.lookup_all("/\u043e\u0442\u0447\u0451\u0442.TXT", case_insensitive=True)] == [names[2]]
        assert shared.lookup_all("/\u00c4rger", case_insensitive=True) == []


def test_the_caches_folders_are_listed_and_cleared_when_asked(server, env):
    """Feature cache-folders, as `cdexp cache` does; its rules are in tests/test_cachefolders.py."""
    from cdexp import case

    assert "cache-folders" in server.json("GET", "/api/info")["features"]
    gone = cli.CACHE / "local-0123456789abcdef01234567"
    gone.mkdir(parents=True)
    (gone / "image.json").write_text(json.dumps({"source": "/gone.img", "files": [["/gone.img", 1, 1]]}), encoding="utf-8")
    os.utime(gone / "image.json", (1, 1))
    os.utime(gone, (1, 1))
    found = server.json("GET", "/api/cache")
    assert found["cache"] == str(cli.CACHE)
    missing, = [one for one in found["states"] if one["state"] == "missing"]
    assert missing["folders"] == 1 and missing["bytes"] > 10 and missing["can_be_cleared"]
    for wrong in ({}, {"state": "present"}, {"state": ["missing"]}):
        server.json("POST", "/api/cache/clear", wrong, expect=400)
    assert gone.exists()
    folder = env / "cache-case"
    case.open_case(cli.CONFIG, folder, "cache", None)
    done = server.json("POST", "/api/cache/clear", {"state": "missing"})
    assert (done["deleted"], done["left"], done["leftovers"]) == (1, 0, 0) and done["deleted_bytes"] == missing["bytes"] and not gone.exists()
    assert all(one["folders"] == 0 for one in done["states"] if one["state"] == "missing")
    assert "POST cache clear" in (folder / case.RECORD).read_text(encoding="utf-8")
