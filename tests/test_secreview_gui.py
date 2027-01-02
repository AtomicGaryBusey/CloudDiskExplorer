"""Security review regressions for the GUI: downloads cut short, the ticket routes, bounded listings,
index file names, and the frontend's printable() against the CLI's _printable."""

import csv
import http.client
import json
import shutil
import socket
import subprocess
import sys
import threading
import unicodedata
from pathlib import Path
from types import SimpleNamespace

import pytest

from cdexp import cli
from cdexp.cli import _printable
from cdexp.gui import server as gui_server
from cdexp.gui.state import SharedIndex, VolumeState, index_is_complete, index_path
from cdexp.index import Index

from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

FRONTEND = Path(__file__).resolve().parent.parent / "frontend" / "src"


class _FakeVolumeState:
    fs_lock = threading.RLock()
    disk_state = SimpleNamespace(name="d", disk=None)       # what state.fs_locked names in a 503; no image under it
    label = "0"

    def open_volume(self):
        return None


def _failing_download(monkeypatch, app):
    """Downloads that send ten bytes, then fail as a corrupt compression unit or a lost connection would."""
    entry = {"name": "evil.bin", "path": "/evil.bin", "ref": 5, "kind": "file", "size": 20, "streams": None,
             "deleted": 0}
    monkeypatch.setattr(app, "downloadable", lambda *a, **k: (_FakeVolumeState(), entry, ""))

    def chunks(self, volume, state, entry, size, stream, variant):
        yield b"A" * 10
        raise ValueError("corrupt compression unit")

    monkeypatch.setattr(gui_server.Handler, "_variant_chunks", chunks)


def test_download_error_after_headers_fails_the_download(server, monkeypatch, capsys):
    """A read error mid-download must not end like a complete file, nor append an error response to it."""
    _failing_download(monkeypatch, server.app)
    conn = http.client.HTTPConnection("127.0.0.1", server.app.port, timeout=30)
    conn.request("GET", vol_url("d", "0", "download", path="/evil.bin"),
                 headers={"Host": f"127.0.0.1:{server.app.port}", "X-Cdexp-Token": server.token})
    try:
        response = conn.getresponse()
    except ConnectionError:
        # Windows: the reset drops what the client had not read yet, the status line included (Windows 11 ARM64,
        # 2026-12-02). The download fails all the same, which is what matters; docs/platforms.md.
        assert sys.platform == "win32"
    else:
        assert response.status == 200 and response.getheader("Transfer-Encoding") == "chunked"
        with pytest.raises((http.client.IncompleteRead, ConnectionError)):
            response.read()  # a browser shows the download as failed
    conn.close()
    assert "corrupt compression unit" in capsys.readouterr().err

    # An HTTP/1.0 client gets no chunking: the bytes, then a reset instead of a clean end.
    with socket.create_connection(("127.0.0.1", server.app.port), timeout=30) as sock:
        sock.sendall(f"GET {vol_url('d', '0', 'download', path='/evil.bin')} HTTP/1.0\r\n"
                     f"Host: 127.0.0.1:{server.app.port}\r\nX-Cdexp-Token: {server.token}\r\n\r\n".encode())
        received = b""
        with pytest.raises(ConnectionError):
            while chunk := sock.recv(65536):
                received += chunk
    if received or sys.platform != "win32":   # Windows may drop it all (above)
        assert received.startswith(b"HTTP/1.0 200") and b"500" not in received.split(b"\r\n\r\n", 1)[1]


def test_download_complete_is_chunked_and_whole(server, monkeypatch):
    entry = {"name": "ok.bin", "path": "/ok.bin", "ref": 5, "kind": "file", "size": 20, "streams": None,
             "deleted": 0}
    monkeypatch.setattr(server.app, "downloadable", lambda *a, **k: (_FakeVolumeState(), entry, ""))
    monkeypatch.setattr(gui_server.Handler, "_variant_chunks",
                        lambda self, *a: iter([b"x" * 70000, b"", b"y" * 3]))
    response, raw = server.request("GET", vol_url("d", "0", "download", path="/ok.bin"))
    assert response.status == 200 and raw == b"x" * 70000 + b"y" * 3


def test_result_download_error_after_headers_fails(server, monkeypatch):
    def render(fmt, rows):
        yield "a,b\n"
        raise OSError("result file vanished")

    stored = SimpleNamespace(result=SimpleNamespace(render=render), rows=lambda: [])
    monkeypatch.setattr(server.app.analyses, "redeem", lambda *a, **k: (stored, "csv", "result.csv"))
    conn = http.client.HTTPConnection("127.0.0.1", server.app.port, timeout=30)
    conn.request("GET", "/api/jobs/j1/result/download?ticket=t", headers={"Host": f"127.0.0.1:{server.app.port}"})
    # The download must fail. On Windows the reset can also take what the client had not read yet, the status line
    # included, so the failure comes at getresponse() instead (1 run in 40 on Windows 11 ARM64, at stable-20261204
    # and after; docs/platforms.md, "A download cut short after its headers").
    try:
        response = conn.getresponse()
    except ConnectionError:
        conn.close()
        return
    assert response.status == 200
    with pytest.raises((http.client.IncompleteRead, ConnectionError)):
        response.read()
    conn.close()


def test_only_the_download_routes_skip_the_token(server):
    """`?ticket=` on any other path ending in "download" (a disk named "download") still needs the token."""
    for path in ("/api/disks/download?ticket=x&refresh=1", "/api/disks/download?ticket=x",
                 "/api/jobs/download?ticket=x", "/api/disks/d/volumes/0/ls/download?ticket=x"):
        response, raw = server.request("GET", path, token=False)
        assert response.status == 401 and json.loads(raw)["code"] == "bad_token", path
    # The real ticket routes reach their own ticket check.
    response, raw = server.request("GET", vol_url("d", "0", "download", ticket="forged"), token=False)
    assert json.loads(raw)["code"] != "bad_token"
    response, raw = server.request("GET", "/api/jobs/j1/result/download?ticket=forged", token=False)
    assert response.status == 401 and json.loads(raw)["code"] == "bad_ticket"


def _big_index(tmp_path, n, streams=()):
    path = tmp_path / "index.sqlite"
    index = Index(path)
    rows = [("/", None, "", "dir", 0, 5, 0, None, None, None, None, None, None, None),
            ("/big", "/", "big", "dir", 0, 6, 0, None, None, None, None, None, None, None)]
    for i in range(n):
        name = f"f{i:06}"
        stream_json = json.dumps({s: 1 for s in streams}) if streams and i % 7 == 0 else None
        rows.append((f"/big/{name}", "/big", name, "file", 0, 100 + i, 0, None, None, None, None, None, None,
                     None, stream_json))
    rows += [(f"/big/d{i}", "/big", f"d{i}", "dir", 0, 50 + i, 0, None, None, None, None, None, None, None)
             for i in range(3)]
    index._insert(rows)
    index._finish({})
    index.db.close()
    return SharedIndex(path)


def _app_over(index):
    state = SimpleNamespace(index_lock=threading.Lock(), require_index=lambda: index)
    app = gui_server.App.__new__(gui_server.App)
    app.volume = lambda name, label: state
    return app


def test_ls_is_paged(tmp_path, monkeypatch):
    """A directory with more than LS_LIMIT entries comes a page at a time; the pages cover it exactly once."""
    monkeypatch.setattr(gui_server, "LS_LIMIT", 100)
    app = _app_over(_big_index(tmp_path, 250))
    seen, offset, pages = [], 0, 0
    while True:
        rows, more, _, _ = app.ls("d", "0", {"path": "/big", "offset": str(offset)})
        assert len(rows) <= 100
        seen += [row["path"] for row in rows]
        offset += len(rows)
        pages += 1
        if not more:
            break
    assert pages == 3 and len(seen) == len(set(seen)) == 253
    assert seen[:3] == ["/big/d0", "/big/d1", "/big/d2"]  # folders first, as before
    rows, more, _, _ = app.ls("d", "0", {"path": "/big/f000001"})  # a file: itself
    assert [row["path"] for row in rows] == ["/big/f000001"] and not more
    rows, more, _, _ = app.ls("d", "0", {"path": "/big", "limit": "5"})
    assert len(rows) == 5 and more
    for bad in ({"limit": "0"}, {"limit": "101"}, {"offset": "-1"}, {"limit": "x"}):
        with pytest.raises(gui_server.ApiError):
            app.ls("d", "0", {"path": "/big", **bad})


def test_find_stops_reading_after_the_limit(tmp_path, monkeypatch):
    """find '*' no longer loads every match before cutting to FIND_LIMIT; results stay in path order."""
    monkeypatch.setattr(gui_server, "FIND_LIMIT", 50)
    index = _big_index(tmp_path, 2000, streams=("zz.dll", "aa.dll"))
    pulled = []
    original = index.find

    def counting_find(*args, **kwargs):
        for row in original(*args, **kwargs):
            pulled.append(row)
            yield row

    index.find = counting_find
    app = _app_over(index)
    rows, truncated = app.find("d", "0", {"pattern": "*"})
    assert truncated and len(rows) == 50 and len(pulled) <= 51
    keys = [(row["path"], row.get("stream", "")) for row in rows]
    assert keys == sorted(keys)
    assert ("/big/f000000", "aa.dll") in keys and ("/big/f000000", "zz.dll") in keys
    rows, truncated = app.find("d", "0", {"pattern": "*.dll"})
    assert truncated and all(row["stream"].endswith(".dll") for row in rows)
    rows, truncated = app.find("d", "0", {"pattern": "f00000?"})
    assert not truncated and [row["name"] for row in rows] == [f"f{i:06}" for i in range(10)]


def test_find_gives_every_match_in_pages(tmp_path, monkeypatch):
    """The MCP server's request, 2026-12-28: a list of all deleted files had to be split by hand at 5000."""
    monkeypatch.setattr(gui_server, "FIND_LIMIT", 50)
    index = _big_index(tmp_path, 300, streams=("zz.dll", "aa.dll"))
    index.db.execute("INSERT INTO entries (path, parent_path, name, kind, deleted, size, ref) "
                     "SELECT path, parent_path, name, kind, 1, 7, 900000 + id FROM entries WHERE kind = 'file'")    # two at each path
    index.db.commit()
    app = _app_over(index)
    key = lambda row: (row["path"], row.get("stream", ""), row["ref"])  # noqa: E731
    whole, more = app.find("d", "0", {"pattern": "*", "limit": "20000"})
    assert not more and len(whole) > 600 and len({key(row) for row in whole}) == len(whole)
    for size in (None, "1", "7", "333"):
        seen, offset = [], 0
        while more or not seen:
            rows, more = app.find("d", "0", {"pattern": "*", "offset": str(offset), **({"limit": size} if size else {})})
            assert len(rows) == int(size or 50) or not more
            seen += rows
            offset += len(rows)
            if size == "1" and offset == 40:
                break
        assert [key(row) for row in seen] == [key(row) for row in whole][:len(seen)] and (size == "1" or len(seen) == len(whole))
    assert app.find("d", "0", {"pattern": "*", "offset": str(len(whole))}) == ([], False)
    assert not index.db.in_transaction
    for bad in ({"limit": "0"}, {"limit": "20001"}, {"offset": "-1"}, {"offset": "x"}, {"offset": str(1 << 80)},
                {"offset": "1", "type": "image"}, {"limit": "9", "type_mismatch": "1"}):
        with pytest.raises(gui_server.ApiError) as said:
            app.find("d", "0", {"pattern": "*", **bad})
        assert said.value.status == 400
    monkeypatch.setattr(gui_server.cli, "with_filters", lambda filters, kind: ([], ["ea"]))
    with pytest.raises(gui_server.ApiError, match="reads the files' inodes"):
        app.find("d", "0", {"with": "ea", "offset": "1"})


def test_pages_of_two_builds_of_an_index_are_not_mixed(tmp_path):
    index = _big_index(tmp_path, 5)
    app, told = _app_over(index), {}
    app.find("d", "0", {"pattern": "*"}, told)
    build = told["index_build"]
    assert build and build == index.build_id()
    assert app.find("d", "0", {"pattern": "*", "index_build": build, "offset": "2"})[0]
    index.db.execute("UPDATE meta SET value = 'another' WHERE key = 'build_id'")
    index.db.commit()
    with pytest.raises(gui_server.ApiError) as said:
        app.find("d", "0", {"pattern": "*", "index_build": build, "offset": "2"})
    assert (said.value.status, said.value.code) == (409, "index_changed") and not index.db.in_transaction


def test_index_file_names_never_collide(tmp_path):
    disk = SimpleNamespace(cache_path=tmp_path)
    labels = ["lvm:a_b/c", "lvm:a/b_c", "lvm:a_b_c", "lvm_a_b_c", "0:udf", "0_udf", "x" * 300 + ":1",
              "x" * 300 + ":2", "lvm:a/b\u202ec"]
    paths = [index_path("src", disk, label) for label in labels]
    assert len(set(paths)) == len(labels)
    assert all(p.parent == tmp_path and len(p.name) < 128 for p in paths)
    assert index_path("src", disk, "0").name == "index-0.sqlite"  # plain labels keep their existing index
    assert index_path("src", disk, "iso").name == "index-iso.sqlite"


def test_index_of_another_volume_is_not_used(tmp_path, monkeypatch):
    """An index file built for another label (a collision under the old naming) is not taken as this volume's."""
    path = tmp_path / "index-lvm_a_b_c.sqlite"
    index = Index(path)
    index._insert([("/", None, "", "dir", 0, 5, 0, None, None, None, None, None, None, None)])
    index._finish({"volume": "lvm:a_b/c"})
    index.db.close()
    assert index_is_complete(path, "lvm:a_b/c")
    assert not index_is_complete(path, "lvm:a/b_c")
    monkeypatch.setattr(VolumeState, "index_path", property(lambda self: path))
    state = VolumeState(SimpleNamespace(), "lvm:a/b_c")
    assert state.get_index() is None and not state.is_indexed()


def test_cli_rebuilds_an_index_of_another_volume(tmp_path, monkeypatch):
    path = tmp_path / "index.sqlite"
    index = Index(path)
    index._finish({"volume": "lvm:a_b/c"})
    index.db.close()
    built = []
    monkeypatch.setattr(cli, "build_index", lambda volume, disk, p, log: built.append(volume.label) or "new")
    session = cli.Session.__new__(cli.Session)
    session._index, session.rebuild = None, False
    session.volume = SimpleNamespace(label="lvm:a/b_c", fs_type="ext")
    session.disk = SimpleNamespace(stats="")
    monkeypatch.setattr(cli.Session, "index_path", property(lambda self: path))
    assert session.index == "new" and built == ["lvm:a/b_c"]


# -- the frontend's printable() follows the CLI's rule -------------------------------------------------

def _node_printable(strings):
    node = shutil.which("node")
    if not node:
        pytest.skip("needs node to run frontend/src/format.ts")
    driver = ("import { readFileSync } from 'node:fs'; import { pathToFileURL } from 'node:url';"
              "const m = await import(pathToFileURL(process.argv[1]).href);"
              "process.stdout.write(JSON.stringify(JSON.parse(readFileSync(0, 'utf8')).map((s) => m.printable(s))));")
    done = subprocess.run([node, "--input-type=module", "-e", driver, str(FRONTEND / "format.ts")],
                          input=json.dumps(strings), capture_output=True, text=True, encoding="utf-8")
    if done.returncode != 0 and ("Unknown file extension" in done.stderr or "strip" in done.stderr):
        pytest.skip("this node cannot run TypeScript directly")
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_gui_printable_matches_cli():
    """Every code point Python's Unicode tables know: the GUI escapes exactly what `cdexp ls` escapes.
    (Code points assigned only in a newer Unicode than Python's are left out: the browser's tables decide.)"""
    samples = [f"a{chr(c)}b" for c in range(0x110000)
               if not 0xD800 <= c <= 0xDFFF and unicodedata.category(chr(c)) != "Cn"]
    samples += ["a\u0378b", "a\U000e0080b", "a\U0010fffeb"]  # unassigned in every version so far
    samples += ["\U0001f468\u200d\U0001f469\u200d\U0001f467", "\u200d\U0001f468", "\U0001f468\u200d", "x\u200dy",
                "invoice\u2060.pdf", "a\nb\x1b[201~c", "tag\U000e0041", "\u2028\u2029\u00a0\u3000 "]
    styles = ["\ufe0e", "\ufe0f"]
    samples += [f"{c}{s}{after}" for c in ("", "a", "1", "#", "*", "\u2764", "\xa9", "\u2194", "\u25aa", "\u3299", "\U0001f3fb", "\u3164", "\ufe0f")
                for s in styles for after in ("", "\u20e3", "\ufe0f", "b")]
    gui = _node_printable(samples)
    wrong = [(s, g, _printable(s)) for s, g in zip(samples, gui) if g != _printable(s)]
    assert not wrong, wrong[:10]
    # The escaped form is one line with no control character, so copied paths stay one per line.
    assert all(c.isprintable() or c == "\u200d" for g in gui for c in g)


BLANKS = [0x34F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B, 0x180D, 0x180F, 0x2800, 0x3164, 0xFE00, 0xFE0F, 0xFFA0, 0x16FE4, 0x1D159, 0xE0100, 0xE01EF]


@pytest.mark.parametrize("code", BLANKS, ids=hex)
def test_a_character_that_shows_as_nothing_is_escaped(code):
    """They count as printable, so two names that look the same were listed the same."""
    from cdexp.casereport import _md
    from cdexp.cli import _unescape

    name = f"report{chr(code)}.txt"
    shown = _printable(name)
    assert shown == (f"report\\u{code:04x}.txt" if code <= 0xFFFF else f"report\\U{code:08x}.txt")
    assert _unescape(shown) == name                     # and it can be typed back
    assert chr(code) not in _md(name)


@pytest.mark.parametrize("name", ["\u2764\ufe0f.txt", "\u2764\ufe0e", "1\ufe0f\u20e3 first", "#\ufe0f\u20e3", "\xa9\ufe0f", "\U0001f3f3\ufe0f\u200d\U0001f308",
                                  "\u304b\u3099", "e\u0301", "\ud55c\uae00"])
def test_the_style_of_an_emoji_and_accents_stay(name):
    from cdexp.casereport import _md

    assert _printable(name) == name and "\ufe0f" * name.count("\ufe0f") in _md(name)


def test_two_styles_or_a_style_after_a_letter_do_not_hide():
    assert _printable("\u2764\ufe0f\ufe0f") == "\u2764\ufe0f\\ufe0f"
    assert _printable("a1\ufe0f") == "a1\\ufe0f"


# -- partial export copies; the server's error log -----------------------------------------------------

def test_failed_export_copy_leaves_no_partial_file(server, env, fat_image, monkeypatch):
    """A copy that fails part way (a read error, a cancel) leaves nothing at the destination."""
    from cdexp import files

    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    label = next(v["label"] for v in server.json("GET", "/api/disks/t")["volumes"] if v["fs_type"] == "fat")
    job = server.json("POST", vol_url("t", label, "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    big = next(row for row in server.json("GET", vol_url("t", label, "ls", path="/"))
               if row["name"].lower() == "big.bin")

    def failing_extract(volume, disk, entry, out, **kwargs):
        out.write(b"partial")
        raise ValueError("corrupt compression unit")

    monkeypatch.setattr(files, "extract", failing_extract)
    out = env / "export"
    job = server.json("POST", vol_url("t", label, "export"), {"paths": [big["path"]], "output": str(out)},
                      expect=202)["job"]
    done = server.wait_job(job["id"])
    assert "corrupt compression unit" in done["message"] and "partial copy was removed" in done["message"]
    assert not (out / big["path"].lstrip("/")).exists()
    with open(out / "cdexp-manifest.csv", encoding="utf-8") as f:
        (row,) = list(csv.DictReader(f))          # the manifest alone shows the file was not exported
    assert row["notes"].startswith("NOT EXPORTED: corrupt compression unit") and row["sha256"] == row["output"] == ""


def test_internal_error_log_is_escaped(server, monkeypatch, capsys):
    """Unexpected errors are logged on the terminal; evidence text in them must not reach it raw."""
    def boom(*args, **kwargs):
        raise ValueError("name \x1b]0;owned\x07‮exe.txt\nfake line")

    monkeypatch.setattr(server.app, "list_disks", boom)
    response, _ = server.request("GET", "/api/disks")
    assert response.status == 500
    err = capsys.readouterr().err
    assert "\x1b" not in err and "‮" not in err and "\\x1b]0;owned" in err and "fake line" in err
    assert err.count("\n") == 1


def test_the_same_lvm_name_on_two_partitions_gets_two_labels_and_two_indexes(monkeypatch):
    import io
    import struct

    from cdexp import cli, disk as diskmod

    image = bytearray(4 << 20)
    for slot, (start, count) in enumerate([(2048, 2048), (4096, 2048)]):   # two Linux LVM (0x8E) partitions
        struct.pack_into("<B3sB3sII", image, 446 + 16 * slot, 0, b"\0\0\0", 0x8E, b"\0\0\0", start, count)
    image[510:512] = b"\x55\xaa"
    monkeypatch.setattr(diskmod, "_lvm_volumes",
                        lambda fh, offset: iter([("lvm:vg0/root", offset, 1 << 20, io.BytesIO(bytes(1 << 20)), None)]))
    blob = io.BytesIO(bytes(image))
    blob.size = len(image)
    labels = [v.label for v in diskmod.volumes(blob, detect=False)]
    assert labels == ["0", "lvm:vg0/root", "1", "lvm:vg0/root@p1"]
    second = diskmod.get_volume(blob, "lvm:vg0/root@p1")
    assert second.offset == 4096 * 512 and "partition 0" in second.description
    assert cli.index_file_name("lvm:vg0/root") != cli.index_file_name("lvm:vg0/root@p1")


def _mixed_index(tmp_path):
    """2,000 live files in /a, then (later in path order) 5 deleted files and a folder in /z, on NTFS."""
    index = Index(tmp_path / "mixed.sqlite")
    blank = (None,) * 7
    rows = [("/", None, "", "dir", 0, 5, 0, *blank), ("/a", "/", "a", "dir", 0, 6, 0, *blank),
            ("/z", "/", "z", "dir", 0, 7, 0, *blank), ("/z/sub", "/z", "sub", "dir", 0, 8, 0, *blank)]
    rows += [(f"/a/f{i:06}", "/a", f"f{i:06}", "file", 0, 100 + i, 0, *blank) for i in range(2000)]
    rows += [(f"/z/gone{i}.doc", "/z", f"gone{i}.doc", "file", 0, 5000 + i, 1, *blank) for i in range(5)]
    index._insert(rows)
    index._finish({"fs_type": "ntfs"})
    index.db.close()
    return SharedIndex(tmp_path / "mixed.sqlite")


def test_find_filters_before_the_limit(tmp_path, monkeypatch):
    """deleted=only, under, kind and exclude are applied while reading, so the limit counts only real matches. Before,
    the 2,000 live files filled the limit and a client filtering afterwards found "at least 0" deleted entries."""
    monkeypatch.setattr(gui_server, "FIND_LIMIT", 50)
    app = _app_over(_mixed_index(tmp_path))
    rows, truncated = app.find("d", "0", {"pattern": "*", "deleted": "only"})
    assert not truncated and [r["name"] for r in rows] == [f"gone{i}.doc" for i in range(5)]
    rows, truncated = app.find("d", "0", {"pattern": "*", "under": "/Z"})   # NTFS: any case
    assert not truncated and len(rows) == 6 and all(r["path"].startswith("/z/") for r in rows)
    rows, truncated = app.find("d", "0", {"pattern": "*", "kind": "dir"})
    assert not truncated and [r["path"] for r in rows] == ["/", "/a", "/z", "/z/sub"]   # "*" matches the root too
    rows, truncated = app.find("d", "0", {"pattern": "*", "exclude": "/a*"})
    assert not truncated and [r["path"] for r in rows][:3] == ["/", "/z", "/z/gone0.doc"]
    rows, truncated = app.find("d", "0", {"pattern": "*", "deleted": "0", "under": "/z"})
    assert not truncated and [r["path"] for r in rows] == ["/z/sub"]
    for bad in ({"deleted": "2"}, {"kind": "file,disk"}):
        with pytest.raises(gui_server.ApiError):
            app.find("d", "0", {"pattern": "*", **bad})


def test_find_filter_rules():
    from cdexp.cli import find_filter

    row = lambda path, kind="file": {"path": path, "kind": kind}  # noqa: E731
    inside = find_filter(under="/Users/Alice")
    assert inside(row("/Users/Alice/x")) and not inside(row("/Users/Alice")) and not inside(row("/Users/AliceB/x"))
    assert not inside(row("/users/alice/x")) and find_filter(under="/Users/Alice", case_insensitive=True)(row("/users/alice/x"))
    assert find_filter(under="/")(row("/anything"))
    skip = find_filter(exclude=["/.Spotlight-V100*", "*.tmp"])
    assert not skip(row("/.Spotlight-V100/Store")) and not skip(row("/a/B.TMP")) and skip(row("/a/b.txt"))


def test_secrets_held_in_memory_are_scrubbed_from_any_text_until_released():
    """A transient disk's whole URL (even a secret in its path) and a key kept with save=false are removed from every
    scrubbed message: errors, job messages and log lines all go through scrub()."""
    from cdexp.gui.state import hold_secret, release_secret, scrub

    url = "https://example.invalid/tok-0f3a9c/disk.vhd?sv=1&sig=abc"
    hold_secret(url, "sv=1&sig=abc", "hunter2-key", "abc")          # "abc": too short to redact safely
    try:
        text = scrub(f"cannot open {url}: refused; tried hunter2-key; abc")
        assert "tok-0f3a9c" not in text and "hunter2-key" not in text and "sig=abc" not in text
        assert text.endswith("abc")
    finally:
        release_secret(url, "sv=1&sig=abc", "hunter2-key")
    assert "hunter2-key" in scrub("hunter2-key")


@pytest.mark.parametrize("form, count", [
    ("{0}", 1), ("snapshot:1#{0}", 1), ("inner:{0}#0:/a.zip", 1), ("inner:snapshot:1#{0}#0:/a.zip", 1),
    ("snapshot:1#inner:{0}#/a.qcow2", 1), ("parents:{0}+{1}#{2}", 3), ("snapshot:1#parents:/dir+{0}#{1}", 2),
    ("chain:{0}+saved+{1}", 2), ("spaces:{0}+{1}#Space", 2), ("optical:{0}+{1}#2", 2), ("parts:{0}+{1}", 2),
    ("chain:/a#b.vhd+{0}+{1}", 2), ("parts:{0}#1+{1}", 2), ("zpool:/a#b+{0}", 1),
    ("md:{0}+/a.img", 1), ("vg:{0}#VG/LV", 1), ("web01", 0), ("/a/b.img", 0), ("ebs://snap-0?region=us-east-2", 0)])
def test_every_url_of_a_disk_opened_for_the_session_is_held(form, count):
    """Only a source that is one URL was held: a chain's, a parents: folder's or a snapshot:'s could be quoted by an
    error or a job message (the commit security review, 2026-12-27)."""
    from cdexp.gui.state import _HELD, hold_source, release_source, scrub

    urls = [f"https://host{n}.example/tok-{n}aaaa/disk{n}.vhdx?key=secret{n}" for n in range(count)]
    before = dict(_HELD)
    source = form.format(*urls)
    hold_source(source)
    try:
        for n, url in enumerate(urls):
            text = scrub(f"cannot open {url}: refused; query key=secret{n}")
            assert f"tok-{n}" not in text and f"secret{n}" not in text
    finally:
        release_source(source)
    assert dict(_HELD) == before


def test_a_secret_two_disks_share_stays_redacted_until_both_are_gone(monkeypatch, tmp_path):
    """Held secrets are counted (automated security review): one password kept in memory for two disks, or a key
    replaced by another, never stops being redacted while something still holds it."""
    from cdexp import cli
    from cdexp.gui.state import Library, scrub

    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    library = Library()
    library.store_key("a", "0", {"passphrase": "shared-pass-77"}, save=False)
    library.store_key("b", "0", {"passphrase": "shared-pass-77"}, save=False)
    library.store_key("b", "1", {"passphrase": "other-pass-88"}, save=False)
    library.store_key("b", "1", {"passphrase": "newer-pass-99"}, save=False)       # replaces other-pass-88
    library.drop("a")
    assert "shared-pass-77" not in scrub("tried shared-pass-77")                   # b still holds it
    assert "other-pass-88" in scrub("other-pass-88")                               # replaced: released
    assert "newer-pass-99" not in scrub("newer-pass-99")
    library.drop("b")
    assert "shared-pass-77" in scrub("shared-pass-77") and "newer-pass-99" in scrub("newer-pass-99")


def test_a_transient_url_is_described_by_neither_host_nor_path():
    """A disk opened for the session holds its whole URL as a secret, and a path can carry a token (a Dropbox /s/
    link, a SharePoint "anyone" link): its description names no path (the MCP server's security scan), and no host
    either, which can name a storage account or bucket (the MCP server's review, 2026-10-24: an image open-inner opened
    on it showed the host). A saved disk keeps its path, never its user:password@."""
    from cdexp import cli

    url = "https://user:pass@acct1234.blob.core.windows.net/s/t0k3nSECRET/disk.vhd?dl=1"
    shown = cli._describe(url, hide_paths=True)
    assert shown == "URL (its host and path are not shown)"
    nested = cli._describe(f"inner:inner:{url}#/a.zip#/b.vhd", hide_paths=True)
    assert nested == "inner:inner:URL (its host and path are not shown)#/a.zip#/b.vhd"
    assert "acct1234" not in nested and "t0k3nSECRET" not in nested
    assert cli._describe(url) == "https://acct1234.blob.core.windows.net/s/t0k3nSECRET/disk.vhd"   # saved: no user:pass
    assert "pass" not in cli._describe(url)


def test_every_password_of_a_list_held_in_memory_is_redacted():
    """A key held in memory only (save false) is redacted from every response: each of `passwords` too."""
    from cdexp.gui.state import held_secrets, hold_secret, release_secret, scrub

    key = {"password": "first-secret", "passwords": ["first-secret", "second-secret"]}
    hold_secret(*key.values())
    try:
        assert {"first-secret", "second-secret"} <= set(held_secrets())
        assert "second-secret" not in scrub(Exception("tried second-secret here"))
    finally:
        release_secret(*key.values())
    assert not {"first-secret", "second-secret"} & set(held_secrets())


# -- connections that send no whole request (the security review of 2026-12-04, finding F3) -------------------------

def _serving(monkeypatch, tmp_path, header_seconds=None, cap=None):
    import threading

    from cdexp.gui import server as gui

    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "config"))
    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    if header_seconds is not None:
        monkeypatch.setattr(gui, "HEADER_SECONDS", header_seconds)
    if cap is not None:
        monkeypatch.setattr(gui, "MAX_CONNECTIONS", cap)
    httpd, app = gui.make_server()
    worker = threading.Thread(target=httpd.serve_forever, daemon=True)
    worker.start()
    return gui, httpd, app, worker


def _stop(httpd, app, worker):
    httpd.shutdown()
    httpd.server_close()
    worker.join(timeout=5)
    app.analyses.close()
    app.library.close()


def _info(httpd, app):
    import http.client

    conn = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=10)
    try:
        conn.request("GET", "/api/info", headers={"X-Cdexp-Token": app.token})
        return conn.getresponse().status
    finally:
        conn.close()


def test_a_request_whose_headers_do_not_come_is_closed_at_the_deadline(monkeypatch, tmp_path, capsys):
    """Before its headers are whole, nothing of a request has been checked: connections that sent part of one and
    waited each held a thread for as long as they liked. They are closed at the header deadline, the threads end,
    a real request is answered meanwhile and after, and nothing is printed for the closed ones."""
    import socket
    import threading
    import time

    gui, httpd, app, worker = _serving(monkeypatch, tmp_path, header_seconds=1)
    clients = []

    def handlers():                                         # threads, the server's one watch thread aside
        return sum(1 for t in threading.enumerate() if t.name != "cdexp-gui-watch")

    try:
        before = handlers()
        for _ in range(8):
            client = socket.create_connection(("127.0.0.1", httpd.server_port), timeout=5)
            client.sendall(b"GET /api/info HTTP/1.1\r\nHost: 127.0.0.1:")
            clients.append(client)
        time.sleep(0.3)
        assert handlers() >= before + 8          # held, for now
        assert _info(httpd, app) == 200                        # and a whole request is answered beside them
        # clocks in the header tests: they are real deadlines on real sockets, each set well under its bound here
        started = time.monotonic()
        for client in clients:                                 # each is closed by the server: its read ends
            assert client.recv(1) in (b"", b"H")               # closed (or a 408 line): not left waiting
        assert time.monotonic() - started < 5
        deadline = time.monotonic() + 5
        while handlers() > before and time.monotonic() < deadline:
            time.sleep(0.05)
        assert handlers() <= before              # the threads are gone
        assert _info(httpd, app) == 200
        assert "Traceback" not in capsys.readouterr().err      # a closed client is not a fault to print
        assert (gui.HEADER_SECONDS, gui.REQUEST_SECONDS) == (1, 600)
    finally:
        for client in clients:
            client.close()
        _stop(httpd, app, worker)


def test_at_the_cap_the_longest_silent_connection_makes_room_for_a_request(monkeypatch, tmp_path):
    """Connections that send nothing fill the cap; a real request then comes. It is answered at once: the connection
    that has waited longest without its headers is closed for it, well before its own deadline. The first version
    closed the newcomer, so silent connections could keep every real request out."""
    import socket
    import time

    gui, httpd, app, worker = _serving(monkeypatch, tmp_path, header_seconds=30, cap=4)
    clients = []
    try:
        for _ in range(4):                                     # four that send nothing: the cap is reached
            clients.append(socket.create_connection(("127.0.0.1", httpd.server_port), timeout=5))
            time.sleep(0.1)
        started = time.monotonic()
        assert _info(httpd, app) == 200                        # a real request: served, not refused
        assert time.monotonic() - started < 3                  # at once, not after the 30 s deadline
        assert (httpd.evicted, httpd.refused) == (1, 0)
        clients[0].settimeout(3)
        assert clients[0].recv(1) == b""                       # the oldest silent connection was the one closed
        for _ in range(10):                                    # and again and again: silence never keeps a request out
            assert _info(httpd, app) == 200
    finally:
        for client in clients:
            client.close()
        _stop(httpd, app, worker)


def test_the_servers_limits_are_the_documented_ones():
    from cdexp.gui import server as gui

    assert (gui.HEADER_SECONDS, gui.REQUEST_SECONDS, gui.MAX_CONNECTIONS) == (10, 600, 64)
    policy = (Path(__file__).resolve().parent.parent / "SECURITY.md").read_text(encoding="utf-8")
    assert "within 10 seconds of the server beginning to wait" in policy
    assert "each socket operation has 600 seconds. At most 64 connections are served at once." in policy
    assert gui.Handler.protocol_version == "HTTP/1.0"      # one request a connection: nothing waits between two


def test_headers_sent_a_byte_at_a_time_meet_the_same_deadline(monkeypatch, tmp_path):
    """A socket's timeout is per read: a connection sending a byte now and then would never reach it. The deadline
    counts from when the server began to wait for the request."""
    import socket
    import time

    gui, httpd, app, worker = _serving(monkeypatch, tmp_path, header_seconds=1)
    client = socket.create_connection(("127.0.0.1", httpd.server_port), timeout=5)
    try:
        started = time.monotonic()
        closed = False
        for byte in b"GET /api/info HTTP/1.1\r\nHost: 127.0.0.1:" * 3:
            try:
                client.sendall(bytes([byte]))
            except OSError:
                closed = True
                break
            time.sleep(0.2)                                 # well inside any per-read timeout
            if time.monotonic() - started > 6:
                break
        assert closed and time.monotonic() - started < 4     # closed near the deadline, not kept by its bytes
        assert _info(httpd, app) == 200
    finally:
        client.close()
        _stop(httpd, app, worker)


def test_only_when_every_connection_is_a_request_in_progress_is_a_newcomer_closed(monkeypatch, tmp_path):
    import socket

    gui, httpd, app, worker = _serving(monkeypatch, tmp_path, cap=2)
    mine, theirs = socket.socketpair()
    try:
        with httpd._open_lock:
            httpd._open = 2                                    # two requests being answered: none waits for headers
        httpd.process_request(theirs, ("127.0.0.1", 0))
        assert (httpd.refused, httpd.evicted) == (1, 0)
        mine.settimeout(3)
        assert mine.recv(1) == b""                             # the newcomer: closed
        with httpd._open_lock:
            httpd._open = 0
    finally:
        mine.close()
        _stop(httpd, app, worker)


def test_a_request_body_sent_after_its_headers_is_read_and_answered(monkeypatch, tmp_path):
    """The handler reads the headers itself; what follows them comes one receive at a time. Read through a buffered
    reader it waited to fill a whole buffer, so a short body sent after its headers was never answered."""
    import socket

    gui, httpd, app, worker = _serving(monkeypatch, tmp_path)
    sock = socket.create_connection(("127.0.0.1", httpd.server_port), timeout=10)
    try:
        body = b'{"name": "x", "url": "not a url"}'
        sock.sendall(f"POST /api/disks HTTP/1.1\r\nHost: 127.0.0.1:{httpd.server_port}\r\n"
                     f"X-Cdexp-Token: {app.token}\r\nContent-Type: application/json\r\n"
                     f"Content-Length: {len(body)}\r\n\r\n".encode())
        import time
        time.sleep(0.4)                                     # the body in a later packet
        sock.sendall(body)
        answer = sock.recv(65536)
        assert answer.startswith(b"HTTP/1.1 400")           # read whole, and refused for what it says
    finally:
        sock.close()
        _stop(httpd, app, worker)


def test_no_thread_of_the_server_outlives_it_and_its_queue_holds_a_burst(monkeypatch, tmp_path):
    """The Linux ARM64 run of the first version: its watch thread never ended, one for each server ever made, and
    the listen queue of 5 made a burst of connections wait a second. No thread is the server's own now, and the
    queue is 128."""
    import threading

    before = {t.ident for t in threading.enumerate()}
    gui, httpd, app, worker = _serving(monkeypatch, tmp_path)
    assert _info(httpd, app) == 200 and vars(type(httpd))["request_queue_size"] == 128     # its own, not conftest.py's
    _stop(httpd, app, worker)
    for thread in threading.enumerate():        # the client has its answer a moment before the request's own thread ends
        if thread.ident not in before and thread is not worker:
            thread.join(timeout=5)
    left = [t.name for t in threading.enumerate() if t.ident not in before and t.is_alive() and t is not worker]
    assert not [name for name in left if "cdexp" in name or "process_request" in name], left


def test_headers_that_never_end_are_closed_however_many_bytes_they_are(monkeypatch, tmp_path):
    """The commit security review of the rewrite: a request that filled the header limit without ending its headers
    was handed to the parser, which read on with the long per-read wait. It is closed, unanswered."""
    import socket
    import threading
    import time

    gui, httpd, app, worker = _serving(monkeypatch, tmp_path, header_seconds=30)
    monkeypatch.setattr(gui, "MAX_HEAD", 4096)
    before = threading.active_count()                          # before the connection, and so before its thread
    sock = socket.create_connection(("127.0.0.1", httpd.server_port), timeout=10)
    try:
        sock.sendall(b"GET /api/info HTTP/1.1\r\n" + b"X-Pad: " + b"a" * 8000 + b"\r\n")   # past the limit, no end
        started = time.monotonic()
        try:
            closed = sock.recv(1) == b""
        except ConnectionError:
            closed = True
        assert closed and time.monotonic() - started < 3      # closed at once: not at the 30 s deadline, not later
        deadline = time.monotonic() + 3
        while threading.active_count() > before and time.monotonic() < deadline:
            time.sleep(0.05)
        assert threading.active_count() <= before              # and its thread is gone
        assert _info(httpd, app) == 200
    finally:
        sock.close()
        _stop(httpd, app, worker)


def test_a_head_that_ends_just_past_the_limit_is_closed_not_parsed(monkeypatch, tmp_path):
    """The F3 review's note (2026-12-04): the last read could take the head up to 64 KiB past MAX_HEAD, and a head
    whose end came in those bytes was parsed. Reads now stop at MAX_HEAD and an ending's four bytes."""
    import socket

    gui, httpd, app, worker = _serving(monkeypatch, tmp_path, header_seconds=30)
    monkeypatch.setattr(gui, "MAX_HEAD", 4096)
    sock = socket.create_connection(("127.0.0.1", httpd.server_port), timeout=10)
    try:
        # one send: the whole head, ending 2,000 bytes past the limit
        sock.sendall(b"GET /api/info HTTP/1.1\r\nX-Pad: " + b"a" * 6000 + b"\r\n\r\n")
        try:
            answer = sock.recv(64)
        except ConnectionError:
            answer = b""
        assert answer == b"", answer                          # closed, unanswered: not parsed
        assert _info(httpd, app) == 200
    finally:
        sock.close()
        _stop(httpd, app, worker)


def test_a_flood_of_idle_connections_keeps_the_threads_bounded_and_a_request_still_gets_in(monkeypatch, tmp_path):
    """The F3 review's note on sustained churn, measured 2026-12-05: 1,000 idle connections opened in 0.08 s kept
    1,000 handler threads alive, as each newcomer evicted another and the evicted lived on until they saw the call.
    Threads alive are now at most twice the cap; a real request right after the flood is still answered."""
    import socket
    import threading
    import time

    gui, httpd, app, worker = _serving(monkeypatch, tmp_path, header_seconds=30, cap=8)
    peak, done = [0], threading.Event()

    def watch():
        while not done.is_set():
            peak[0] = max(peak[0], httpd._open)
            time.sleep(0.001)
    watcher = threading.Thread(target=watch, daemon=True)
    watcher.start()
    socks = []
    try:
        for _ in range(300):
            socks.append(socket.create_connection(("127.0.0.1", httpd.server_port), timeout=10))
        time.sleep(0.3)
        assert peak[0] <= gui.THREADS_PER_PLACE * 8, peak[0]
        assert httpd.refused > 0 and httpd.evicted > 0
        deadline = time.monotonic() + 5
        while True:                                   # the evicted leave within HEADER_POLL; then a request gets in
            try:
                if _info(httpd, app) == 200:
                    break
            except OSError:
                pass
            assert time.monotonic() < deadline, "no request answered within 5 s of the flood"
            time.sleep(0.1)
    finally:
        done.set()
        for sock in socks:
            sock.close()
        _stop(httpd, app, worker)


def test_an_opened_azure_blob_is_named_without_a_snapshot():
    """The engineering review's D-804 (2026-12-15): an opened page blob is saved with no snapshot, and the Azure
    panel's row read o.snapshot.split, a TypeError that unmounted the whole app (no error boundary). The name comes
    from the snapshot or the blob now; checked against the built app in Chromium too (it listed the blob, and the
    unfixed one threw 'Cannot read properties of undefined (reading 'split')')."""
    node = shutil.which("node")
    if not node:
        pytest.skip("needs node to run frontend/src/format.ts")
    driver = ("import { pathToFileURL } from 'node:url';"
              "const m = await import(pathToFileURL(process.argv[1]).href);"
              "process.stdout.write(JSON.stringify(["
              "m.azureOpenedName({blob: {account: 'acct', container: 'vhds', blob: 'disk.vhd'}, expires: 0}),"
              "m.azureOpenedName({snapshot: '/subscriptions/s/snapshots/snap1', expires: 0}),"
              "m.azureOpenedName({expires: 0})]));")
    done = subprocess.run([node, "--input-type=module", "-e", driver, str(FRONTEND / "format.ts")],
                          capture_output=True, text=True, encoding="utf-8")
    if done.returncode != 0 and ("Unknown file extension" in done.stderr or "strip" in done.stderr):
        pytest.skip("this node cannot run TypeScript directly")
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == ["acct/vhds/disk.vhd", "snap1", "(not known)"]


def test_the_pages_own_filters_take_letters_in_any_case():
    """As find does (cdexp/textform.py)."""
    node = shutil.which("node")
    if not node:
        pytest.skip("needs node to run frontend/src/format.ts")
    same = [("Stra\u00dfe", "STRASSE"), ("\u03bf\u03b4\u03bf\u03c2", "\u039f\u0394\u039f\u03a3"), ("\u03c3\u03bf\u03c2x", "\u03a3\u039f\u03a3X"), ("\u00e9t\u00e9", "E\u0301T\u00c9"), ("\u041f\u0440\u0438", "\u043f\u0440\u0418"), ("abc", "ABC")]
    other = [("a", "\u00e4"), ("e", "\u00e9"), ("s", "\u00df")]
    driver = ("const m = await import(process.argv[1]); const { readFileSync } = await import('node:fs');"
              "process.stdout.write(JSON.stringify(JSON.parse(readFileSync(0, 'utf-8')).map(([a, b]) => m.looked(a) === m.looked(b)).concat(m.looked('\u03bf\u03c2\u03bf').includes(m.looked('\u039f\u03a3')))));")
    done = subprocess.run([node, "--input-type=module", "-e", driver, (FRONTEND / "format.ts").as_uri()], input=json.dumps(same + other), capture_output=True, text=True, encoding="utf-8")
    if done.returncode != 0 and ("Unknown file extension" in done.stderr or "strip" in done.stderr):
        pytest.skip("this node cannot run TypeScript directly")
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == [True] * len(same) + [False] * len(other) + [True]           # the end of what is typed is no end of a word
