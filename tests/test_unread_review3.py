"""The third adversarial review (2026-11-12) of the unread-folder flags and diff-root: each case here was a false
absence, a 500, or a response a client could not read, proved by a script before it was fixed."""

import contextlib
import http.client
import json

import pytest

from cdexp import index as indexmod
from cdexp.blob import RemoteError
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)


@pytest.fixture(autouse=True)
def no_waits(monkeypatch):
    monkeypatch.setattr(indexmod, "DIR_RETRY_WAITS", (0, 0), raising=False)


def _add(server, fat_image, monkeypatch, unreadable=("system32",)):
    """The FAT fixture (/Windows/System32/hello.txt, /big.bin), indexed with the named folders failing to list."""
    real = indexmod._children

    def flaky(node):
        if str(getattr(node, "name", "")).lower() in unreadable:
            raise RemoteError("example.org did not answer in time")
        return real(node)
    monkeypatch.setattr(indexmod, "_children", flaky)
    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    label = next(v for v in server.json("GET", "/api/disks/t")["volumes"] if v["fs_type"] == "fat")["label"]
    job = server.wait_job(server.json("POST", vol_url("t", label, "index"), {"rebuild": True}, expect=202)["job"]["id"])
    assert job["status"] == "done"
    return label


def _meta(server, label, **values):
    state = server.app.volume("t", label)
    with state.index_lock:
        index = state.require_index()
        for key, value in values.items():
            index.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))
        index.db.commit()
    return state


def test_an_unread_folder_is_flagged_in_any_case_and_on_every_404(server, fat_image, monkeypatch, tmp_path):
    label = _add(server, fat_image, monkeypatch)
    for under in ("/Windows/System32/drivers", "/WINDOWS/SYSTEM32/drivers", "/windows/system32/drivers/etc"):
        response, raw = server.request("GET", vol_url("t", label, "find", pattern="hosts", under=under))
        assert json.loads(raw) == [] and response.getheader("X-Cdexp-Unread") == "1", under
    for path in ("/Windows/System32/config/SYSTEM", "/WINDOWS/system32/config/SYSTEM"):
        gone = server.json("GET", vol_url("t", label, "registry", hive=path, key=""), expect=404)
        assert gone["unread"] is True, path
    response, raw = server.request("POST", vol_url("t", label, "export"),
                                   {"paths": ["/Windows/System32/hello.txt"], "output": str(tmp_path / "out")})
    assert response.status == 404 and json.loads(raw)["unread"] is True
    # a folder whose name begins with @ is a path, with or without its leading slash; "@7" is a ref
    _meta(server, label, unreadable_paths=json.dumps({"/@eaDir": "ValueError: a bad directory entry"}))
    for path in ("/@eaDir/x.jpg", "@eaDir/x.jpg"):
        assert server.json("GET", vol_url("t", label, "entry", path=path), expect=404)["unread"] is True
    assert "unread" not in server.json("GET", vol_url("t", label, "entry", path="@99999"), expect=404)
    info = server.json("GET", "/api/info")["features"]
    assert {"unread-any-case", "unread-unnamed", "diff-root-unread"} <= set(info)


def test_find_folds_case_as_the_search_does(server, tmp_path, monkeypatch):
    from cdexp.index import Index

    index = Index.__new__(Index)
    index.unreadable = lambda: {"/Straße/Pläne": "why"}
    assert index.unread_above("/STRASSE/PLÄNE/x")[0] == "/Straße/Pläne"
    assert index.unread_above("/strasse/pläne") and index.unread_above("/Strasse") is None


def test_unread_folders_the_index_does_not_name(server, fat_image, monkeypatch):
    """More folders unread than the index names: an empty folder or a 404 may be one of them, and is said so."""
    label = _add(server, fat_image, monkeypatch)
    _meta(server, label, unreadable_dirs="1001", unreadable_paths=json.dumps({"/elsewhere": "why"}))
    response, raw = server.request("GET", vol_url("t", label, "ls", path="/Windows/System32"))
    assert json.loads(raw) == [] and response.getheader("X-Cdexp-Unread") == "1"
    assert "are not named in the index" in response.getheader("X-Cdexp-Note").replace("%20", " ")
    response, raw = server.request("GET", vol_url("t", label, "ls", path="/Windows"))      # it lists something
    assert json.loads(raw) and response.getheader("X-Cdexp-Unread") == "0"
    gone = server.json("GET", vol_url("t", label, "entry", path="/Windows/System32/hello.txt"), expect=404)
    assert gone["unread"] is True and "1000 directories" in gone["error"]
    sized = server.json("GET", vol_url("t", label, "diff-root", root="/Windows"))
    assert (sized["unread_dirs"], sized["unread_dirs_unnamed"]) == (0, 1000)


def test_diff_root_says_what_it_could_not_count_and_sums_any_sizes(server, fat_image, monkeypatch):
    label = _add(server, fat_image, monkeypatch)
    short = server.json("GET", vol_url("t", label, "diff-root", root="/Windows"))
    assert (short["files"], short["unread_dirs"], short["unread_dirs_unnamed"]) == (0, 1, 0)
    assert server.json("GET", vol_url("t", label, "diff-root"))["unread_dirs"] == 1


def test_diff_root_sums_sizes_past_a_signed_64_bit_number(server, fat_image, monkeypatch):
    label = _add(server, fat_image, monkeypatch, unreadable=())
    state = server.app.volume("t", label)
    with state.index_lock:
        index = state.require_index()
        index.db.execute("UPDATE entries SET size = ? WHERE kind = 'file' AND deleted = 0", (2 ** 62,))
        index.db.commit()
        files = index.db.execute("SELECT COUNT(*) FROM entries WHERE kind = 'file' AND deleted = 0").fetchone()[0]
    assert files >= 2 and int(server.json("GET", vol_url("t", label, "diff-root"))["bytes"]) == files * 2 ** 62
    # (a number past 2^53 is a string in the API's JSON, as a large ref is)


def test_a_note_of_long_names_still_fits_a_header(server, fat_image, monkeypatch):
    label = _add(server, fat_image, monkeypatch)
    deep = "/" + "/".join("漢" * 85 for _ in range(30))
    _meta(server, label, unreadable_dirs="3",
          unreadable_paths=json.dumps({f"{deep}/{n}": "ValueError: a bad directory entry" for n in "abc"}))
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", server.app.port)) as connection:        # (the server keeps it open)
        connection.request("GET", vol_url("t", label, "find", pattern="big.bin"), headers={"X-Cdexp-Token": server.app.token})
        response = connection.getresponse()     # LineTooLong before: the rows and the flag were lost
        assert response.status == 200 and response.getheader("X-Cdexp-Unread") == "1"
        assert len(response.getheader("X-Cdexp-Note")) < 20_000 and json.loads(response.read())
