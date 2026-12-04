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
        assert len(list(csv.DictReader(f))) == 2


@pytest.mark.skipif(sys.platform == "win32", reason="a symbolic link needs a privilege there: test_winat.py")
def test_a_manifest_that_is_a_link_stops_the_export_and_nothing_is_written_outside(server, env, disk):  # noqa: F811
    label, rows = disk
    out, outside = env / "export", env / "outside"
    out.mkdir()
    outside.mkdir()
    os.symlink(outside / "manifest.csv", out / "cdexp-manifest.csv")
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

    from cdexp.gui import export as gui_export

    out = tmp_path / "root" / "export"
    out.mkdir(parents=True)
    anchor = outdir.OutputDir(out, outdir.parse_identity(outdir.identity_of(out)))
    (tmp_path / "root").rename(tmp_path / "root.moved")
    state = types.SimpleNamespace(
        disk_state=types.SimpleNamespace(source="/images/t.img", disk=None), label="0", fs_lock=threading.Lock(),
        open_volume=lambda: types.SimpleNamespace(fs_type="fat"), zone=lambda: None)
    job = types.SimpleNamespace(meta={}, update=lambda *a, **k: None, check_cancelled=lambda: None)
    summary = gui_export.export(job, state, [], out, False, anchor=anchor)
    assert summary.startswith("Exported 0 of 0 file(s)")
    assert not (tmp_path / "root").exists()                          # the path was not made again
    assert [p.name for p in (tmp_path / "root.moved" / "export").iterdir()] == ["cdexp-manifest.csv"]
    assert anchor._open == {}                                        # and the folder was let go when the job ended
