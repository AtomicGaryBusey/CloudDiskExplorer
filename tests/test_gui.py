"""API tests for `azvhd gui` (stdlib HTTP client only)."""

import csv
import hashlib
import http.client
import json
import threading
import time
from urllib.parse import quote

import pytest

from azvhd import cli
from azvhd.gui.export import MANIFEST_COLUMNS
from azvhd.gui.server import make_server


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


class Client:
    def __init__(self, port, token):
        self.port, self.token = port, token
        self.bodies = []  # every response body, to check none leaks a SAS token

    def request(self, method, path, body=None, token=True, host=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        hdrs = {"Host": host or f"127.0.0.1:{self.port}", **(headers or {})}
        if token:
            hdrs["X-Azvhd-Token"] = self.token if token is True else token
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=hdrs)
        response = conn.getresponse()
        raw = response.read()
        conn.close()
        self.bodies.append(raw)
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
    yield Client(app.port, app.token)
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
    assert response.status == 401  # query-string token only accepted for downloads
    assert server.json("GET", "/api/disks") == []
    # The page shell itself needs no token (it reads the token from the URL fragment).
    response, _ = server.request("GET", "/", token=False)
    assert response.status in (200, 503)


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
    server.json("POST", "/api/disks", {"name": "a", "url": "/no/such/image"}, expect=400)
    server.json("POST", "/api/disks", {"name": "a", "url": "@/no/such/file"}, expect=400)
    sas_file = env / "disk.sas"
    sas_file.write_text("https://acct.blob.core.windows.net/c/d.vhd?sv=1&sig=SECRET\n")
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
    assert response.status == 502
    assert b"SECRET" not in raw
    server.json("GET", "/api/disks/nope", expect=404)


@pytest.mark.parametrize("remote", [False, True])
def test_browse_download_export(server, env, fat_image, range_server, remote):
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
    assert server.json("GET", vol_url("t", label, "entry", path=hello["path"])) == hello
    server.json("GET", vol_url("t", label, "entry", path="/missing"), expect=404)

    found = server.json("GET", vol_url("t", label, "find", pattern="*.txt"))
    assert hello["path"] in [row["path"] for row in found]
    assert all(row["name"].lower().endswith(".txt") for row in found)

    response, raw = server.request("GET", vol_url("t", label, "download", path=hello["path"]))
    assert response.status == 200 and raw == b"hello from fat\n"
    assert "attachment" in response.getheader("Content-Disposition")
    response, raw = server.request("GET", vol_url("t", label, "download", path=big["path"], token=server.token),
                                   token=False)
    assert response.status == 200 and len(raw) == big["size"]
    big_sha = hashlib.sha256(raw).hexdigest()
    response, _ = server.request("GET", vol_url("t", label, "download", path=hello["path"], token="bad"), token=False)
    assert response.status == 401

    out = env / "export"
    job = server.json("POST", vol_url("t", label, "export"),
                      {"paths": [big["path"], f"/{names['windows']['name']}"], "output": str(out), "recursive": True},
                      expect=202)["job"]
    done = server.wait_job(job["id"])
    assert done["status"] == "done", done
    with open(out / "azvhd-manifest.csv") as f:
        reader = csv.DictReader(f)
        assert reader.fieldnames == MANIFEST_COLUMNS
        rows = {row["path"]: row for row in reader}
    assert rows[big["path"]]["sha256"] == big_sha
    assert (out / big["path"].lstrip("/")).read_bytes() == raw
    assert (out / hello["path"].lstrip("/")).read_text() == "hello from fat\n"
    assert rows[hello["path"]]["volume"] == label
    assert "SECRET" not in (out / "azvhd-manifest.csv").read_text()

    server.json("POST", vol_url("t", label, "export"), {"paths": ["/nope"], "output": str(out)}, expect=404)
    server.json("POST", vol_url("t", label, "export"), {"paths": [big["path"]], "output": "relative"}, expect=400)

    assert all(b"SECRET" not in body for body in server.bodies)


def test_cp_manifest_header_matches_gui(env, capsys, fat_image):
    """The GUI export writes the same manifest columns as `azvhd cp`."""
    cli.main(["add", "t", str(fat_image)])
    big = next(n for n in (cli.main(["ls", "t", "/"]) or capsys.readouterr().out.split()) if n.lower() == "big.bin")
    cli.main(["cp", "t", f"/{big}", "-o", str(env / "cp")])
    with open(env / "cp" / "azvhd-manifest.csv") as f:
        assert next(csv.reader(f)) == MANIFEST_COLUMNS


def test_volume_labels_with_slashes_route(server, fat_image):
    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    error = server.json("GET", vol_url("t", "lvm:vg/lv", "ls", path="/"), expect=404)
    assert error["code"] == "no_volume"  # routed as one label, not an unknown endpoint
    error = server.json("GET", "/api/disks/t/volumes/0/bogus", expect=404)
    assert error["code"] == "no_route"
