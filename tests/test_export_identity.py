"""An export into a folder the caller has checked: `output_identity` (the security review's H2/H3)."""

import csv
import os
import sys

import pytest

from cdexp import files, outdir
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)


@pytest.fixture
def disk(server, fat_image):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    label = next(v["label"] for v in server.json("GET", "/api/disks/t")["volumes"] if v["fs_type"] == "fat")
    job = server.json("POST", vol_url("t", label, "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    listed, todo = [], ["/"]
    while todo:                                                      # the image holds a handful of entries
        for row in server.json("GET", vol_url("t", label, "ls", path=todo.pop(), deleted=0)):
            listed.append(row)
            if row["kind"] == "dir":
                todo.append(row["path"])
    rows = [r for r in listed
            if r["kind"] == "file" and not r.get("deleted") and r["size"] and not r["name"].startswith("._")]
    assert len(rows) >= 2, rows                                      # live files with contents
    return label, sorted(rows, key=lambda r: r["size"])


def _post(server, label, body, expect):  # noqa: F811
    return server.json("POST", vol_url("t", label, "export"), body, expect=expect)


def test_an_export_into_the_checked_folder_writes_relative_to_it(server, env, disk):  # noqa: F811
    label, rows = disk
    out = env / "root" / "export"
    out.mkdir(parents=True)
    body = {"paths": [rows[0]["path"]], "output": str(out), "output_identity": outdir.identity_of(out)}
    done = server.wait_job(_post(server, label, body, 202)["job"]["id"])
    assert done["status"] == "done", done
    assert (out / rows[0]["path"].lstrip("/")).stat().st_size == rows[0]["size"]
    with open(out / "cdexp-manifest.csv", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        assert reader.fieldnames == files.MANIFEST_COLUMNS and len(list(reader)) == 1
    # a second export into the same folder: the manifest's header is read, and rows are appended to it
    body["paths"] = [rows[1]["path"]]
    assert server.wait_job(_post(server, label, body, 202)["job"]["id"])["status"] == "done"
    with open(out / "cdexp-manifest.csv", encoding="utf-8", newline="") as f:
        listed = list(csv.DictReader(f))
    assert [r["path"] for r in listed] == [rows[0]["path"], rows[1]["path"]]
    assert [r["output"] for r in listed] == [rows[0]["path"].lstrip("/"), rows[1]["path"].lstrip("/")]
    done = [j for j in server.json("GET", "/api/jobs") if j["kind"] == "export"][-1]
    assert "into the output folder held open" in done["message"] and "NO LONGER" not in done["message"]
    assert done["output_path_names_it"] is True and done["output_identity"] == outdir.identity_of(out)
    assert f"which was given as {out}" in done["message"]
    # the same file again: its name is taken IN THE HELD FOLDER, so it gets another, and nothing is overwritten
    assert server.wait_job(_post(server, label, body, 202)["job"]["id"])["status"] == "done"
    with open(out / "cdexp-manifest.csv", encoding="utf-8", newline="") as f:
        again = list(csv.DictReader(f))[-1]
    assert again["output"] != rows[1]["path"].lstrip("/") and "renamed:" in again["notes"]
    assert (out / again["output"]).stat().st_size == rows[1]["size"]
    assert "export-output-identity" in server.json("GET", "/api/info")["features"]


def test_a_folder_that_is_not_the_one_checked_is_refused_before_any_work(server, env, disk):  # noqa: F811
    label, rows = disk
    out, other = env / "root" / "export", env / "other"
    other.mkdir()
    body = {"paths": [rows[0]["path"]], "output": str(out), "output_identity": outdir.identity_of(other)}
    refused = _post(server, label, body, 409)
    assert refused["code"] == "output_changed" and "is not there" in refused["error"]
    assert not (env / "root").exists()                               # no part of the path was made
    out.mkdir(parents=True)
    refused = _post(server, label, body, 409)                        # there now, but another object
    assert refused["code"] == "output_changed" and "not the one checked" in refused["error"]
    assert list(out.iterdir()) == [] and list(other.iterdir()) == []
    for bad in ({"device": 1}, "x", {"device": "a", "inode": 1}, None):
        answer = _post(server, label, {**body, "output_identity": bad}, 400)
        assert answer["code"] == "bad_output_identity"
    assert list(out.iterdir()) == []
    assert not [j for j in server.json("GET", "/api/jobs") if j["kind"] == "export"]     # no job was started


@pytest.mark.skipif(sys.platform == "win32", reason="Windows refuses to rename a folder held open: test_winat.py")
def test_a_swap_during_the_export_moves_nothing(server, env, disk, monkeypatch):  # noqa: F811
    """The review's case, at the API: after the request is accepted, the root is renamed and a new tree put at the
    path. Written by path, the files and the manifest went into the new tree. Here they stay in the folder that was
    checked, and the decoy holds nothing."""
    label, rows = disk
    root = env / "root"
    out = root / "case" / "export"
    out.mkdir(parents=True)
    real_extract, swapped = files.extract, []

    def extract(volume, disk_, entry, handle, **kwargs):
        if not swapped:                                              # at the first file's write: the swap
            root.rename(env / "root.moved")
            out.mkdir(parents=True)
            swapped.append(True)
        return real_extract(volume, disk_, entry, handle, **kwargs)

    monkeypatch.setattr(files, "extract", extract)
    body = {"paths": [rows[0]["path"], rows[1]["path"]], "output": str(out),
            "output_identity": outdir.identity_of(out)}
    done = server.wait_job(_post(server, label, body, 202)["job"]["id"])
    assert done["status"] == "done" and swapped, done
    real = env / "root.moved" / "case" / "export"
    assert list(out.iterdir()) == []                                 # the decoy at the path: nothing in it
    names = sorted(p.name for p in real.iterdir())
    assert "cdexp-manifest.csv" in names and len(names) == 3
    for row in rows[:2]:
        assert (real / row["path"].lstrip("/")).stat().st_size == row["size"]
    with open(real / "cdexp-manifest.csv", encoding="utf-8", newline="") as f:
        listed = list(csv.DictReader(f))
    assert len(listed) == 2
    # The record says where the files ARE: a place in the folder that was held, and which folder. Naming the path
    # that was asked for, as an export by path does, named the empty decoy (the review's finding on this option).
    identity = outdir.identity_of(real)
    for row, file in zip(listed, rows[:2]):
        assert row["output"] == file["path"].lstrip("/") and not row["output"].startswith("/")
        assert (real / row["output"]).stat().st_size == file["size"]
        assert f"output is relative to the output folder held open, device {identity['device']} inode " \
               f"{identity['inode']}" in row["notes"]
        assert str(out) not in row["output"] + row["notes"]
    assert "THAT PATH NO LONGER NAMES THIS FOLDER" in done["message"]
    assert done["output_path_names_it"] is False and done["output_identity"] == identity
    assert f"device {identity['device']}, inode {identity['inode']}" in done["message"]


def test_a_manifest_that_is_a_link_stops_the_export_and_nothing_is_written_outside(server, env, disk):  # noqa: F811
    label, rows = disk
    out, outside = env / "export", env / "outside"
    out.mkdir()
    outside.mkdir()
    try:
        os.symlink(outside / "manifest.csv", out / "cdexp-manifest.csv")
    except OSError as exc:      # Windows without Developer Mode; it skipped on every Windows machine before, the
        pytest.skip(f"this account cannot make a symbolic link here ({exc})")    # one that can make links included
    body = {"paths": [rows[0]["path"]], "output": str(out), "output_identity": outdir.identity_of(out)}
    done = server.wait_job(_post(server, label, body, 202)["job"]["id"])
    assert done["status"] == "error" and "link" in done["message"], done
    assert list(outside.iterdir()) == []


@pytest.mark.skipif(sys.platform == "win32", reason="Windows refuses to rename a folder held open: test_winat.py")
def test_the_job_never_makes_the_output_path_again(tmp_path):
    """Between the request (the folder opened and checked) and the job's start the folder can be renamed away. The
    job must not make the path again, as an export by path does first of all: what it writes goes to the folder it
    holds, and the path stays as it was left."""
    import threading
    import types

    from cdexp import account
    from cdexp.gui import export as gui_export

    out = tmp_path / "root" / "export"
    out.mkdir(parents=True)
    anchor = outdir.OutputDir(out, outdir.parse_identity(outdir.identity_of(out)))
    (tmp_path / "root").rename(tmp_path / "root.moved")
    state = types.SimpleNamespace(
        disk_state=types.SimpleNamespace(source="/images/t.img", disk=None), label="0", fs_lock=threading.Lock(),
        index_lock=threading.Lock(), get_index=lambda: None,
        open_volume=lambda: types.SimpleNamespace(fs_type="fat"), zone=lambda: None)
    job = types.SimpleNamespace(meta={}, update=lambda *a, **k: None, check_cancelled=lambda: None,
                                account=account.Account())
    summary = gui_export.export(job, state, [], out, False, anchor=anchor)
    assert summary.startswith("Exported 0 of 0 file(s)")
    assert not (tmp_path / "root").exists()                          # the path was not made again
    assert [p.name for p in (tmp_path / "root.moved" / "export").iterdir()] == ["cdexp-manifest.csv"]
    assert anchor._open == {}                                        # and the folder was let go when the job ended


@pytest.mark.skipif(sys.platform == "win32", reason="Windows refuses to rename a folder held open: test_winat.py")
def test_a_name_is_taken_by_what_the_held_folder_holds_not_by_what_the_path_names(tmp_path):
    """Which name a file gets where one is already there was looked up by path: after a swap, in the decoy. It is
    asked of the held folder."""
    out = tmp_path / "root" / "export"
    out.mkdir(parents=True)
    (out / "a.txt").write_text("in the real folder", encoding="utf-8")
    (out / "sub").write_text("a file where a folder is wanted", encoding="utf-8")
    anchor = outdir.OutputDir(out, outdir.parse_identity(outdir.identity_of(out)))
    (tmp_path / "root").rename(tmp_path / "root.moved")
    out.mkdir(parents=True)                                          # the decoy: empty
    try:
        assert anchor.kind(["a.txt"]) == "file" and anchor.kind(["nope"]) is None and anchor.kind([]) == "dir"
        assert not anchor.names_it()
        entry = {"path": "/a.txt", "deleted": False, "ref": 7}
        placed = files.safe_destination(out, entry, {}, why=(why := []), anchor=anchor)
        assert placed == out / "a (ref 7).txt" and why and "already in the output folder" in why[0]
        assert files.safe_destination(out, entry, {}) == out.resolve() / "a.txt"          # by path: the decoy's view
        deep = files.safe_destination(out, {"path": "/sub/b.txt", "deleted": False, "ref": 8}, {}, anchor=anchor)
        assert deep == out / "sub (dir)" / "b.txt"                   # the real folder has a FILE named sub
    finally:
        anchor.close()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX half; the bound itself is platform-neutral")
def test_a_name_that_can_never_be_free_is_given_up_not_tried_for_ever(tmp_path, monkeypatch):
    """Found by a weakened version of this code that never ended: where a folder of the file's path is a file or a
    link in the held folder, every name tried reads as taken. The search for a free name has a bound."""
    out = tmp_path / "export"
    out.mkdir()
    (out / "sub").write_text("a file where a folder is wanted", encoding="utf-8")
    monkeypatch.setattr(files, "MAX_NAME_TRIES", 50)
    monkeypatch.setattr(files, "_directory_parts", lambda root, parts, anchor=None, windows=False: parts)  # changed after
    with outdir.OutputDir(out, outdir.parse_identity(outdir.identity_of(out))) as anchor:
        asked, kind = [], anchor.kind
        monkeypatch.setattr(anchor, "kind", lambda parts: asked.append(parts) or kind(parts))
        with pytest.raises(ValueError, match="no free output name for /sub/b.txt after 50 tries"):
            files.safe_destination(out, {"path": "/sub/b.txt", "deleted": False, "ref": 8}, {}, anchor=anchor)
        assert len(asked) <= 52                                  # the bound is the number of names tried



def test_folders_made_under_an_output_folder_are_private_each_level(tmp_path):
    """The owner's choice (2026-12-16), after the Windows x64 session found that folders made for exported and
    extracted files, named after the evidence's own paths, inherited the output folder's access list: under one other
    users could list, those users could read the evidence's names. make_dirs makes each missing level private (0700;
    on Windows the private access list); a folder there already is left as it was."""
    import os
    import stat
    import sys

    from cdexp import private

    out = tmp_path / "out"
    out.mkdir(mode=0o755)
    os.chmod(out, 0o755)
    made = private.make_dirs(out / "Clients" / "acme" / "2024")
    assert made.is_dir()
    for level in (out / "Clients", out / "Clients" / "acme", made):
        if sys.platform == "win32":
            assert private.is_private(private.access_list(level), private.user_sid()), level
        else:
            assert stat.S_IMODE(level.stat().st_mode) == 0o700, level
    if sys.platform != "win32":
        assert stat.S_IMODE(out.stat().st_mode) == 0o755          # the examiner's own folder is not changed
    assert private.make_dirs(made) == made                         # already there: nothing to make


def test_a_new_manifest_is_made_through_private_create(tmp_path, monkeypatch):
    """The Windows x64 session's check of fc7e0596: cdexp-manifest.csv, which lists the evidence exported, was opened
    for appending by path and so took the folder's access list, private only while the folder stays private. A new
    one is now made through private.create, as the files it lists are; one there already is appended to."""
    from cdexp import files, private

    made = []
    real = private.create
    monkeypatch.setattr(private, "create", lambda path: made.append(str(path)) or real(path))
    handle, write_row = files.open_manifest(tmp_path / "cdexp-manifest.csv")
    handle.close()
    assert made == [str(files.io_path(tmp_path / "cdexp-manifest.csv"))]
    handle, write_row = files.open_manifest(tmp_path / "cdexp-manifest.csv")     # there now: appended, not made
    handle.close()
    assert len(made) == 1
