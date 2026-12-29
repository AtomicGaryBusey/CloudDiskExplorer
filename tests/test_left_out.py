"""What a copy leaves out as it has no contents: "copied 0 of 0 file(s)" with status 0 said nothing of a symlink or device asked
for by name, nor of those below a folder (the MCP server's check of 4209abdd)."""

import csv
import json
from pathlib import Path

import pytest

import fixturecopy
from cdexp import cli, files
from cdexp.unread import NO_SHORT_ENTRY
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"
WHY = "no contents to copy: it is a symlink"
BELOW = "not copied, as they have no contents of their own: 5 symlinks"


@pytest.fixture
def image(env):  # noqa: F811
    fixturecopy.unpack(FIXTURES / "kernel-ext4.img.xz", env / "v.img")
    return env / "v.img"


def _rows(out):
    with open(out / "cdexp-manifest.csv", newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def test_a_link_asked_for_by_name_is_said_and_has_its_row(image, env, capsys):  # noqa: F811
    with pytest.raises(SystemExit) as ended:
        cli.main(["cp", str(image), "/links/59", "-o", str(env / "out")])
    said = capsys.readouterr().err
    assert ended.value.code == 1 and f"  ! /links/59: {WHY}" in said
    assert "warning: 1 of the paths given have no contents that can be copied" in said and "not copied, as" not in said
    row, = _rows(env / "out")
    assert (row["path"], row["notes"], row["output"], row["sha256"]) == ("/links/59", f"NOT EXPORTED: {WHY}", "", "")


def test_those_below_a_folder_are_counted(image, env, capsys):  # noqa: F811
    cli.main(["cp", str(image), "/links", "-r", "-o", str(env / "out")])
    said = capsys.readouterr().err
    assert f"note: {BELOW}" in said and "warning" not in said and _rows(env / "out") == []


def test_the_guis_export_says_both(image, server, env):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "x", "url": str(image)}, expect=201)
    label = server.json("GET", "/api/disks/x")["volumes"][0]["label"]
    server.wait_job(server.json("POST", vol_url("x", label, "index"), {}, expect=202)["job"]["id"])

    def export(paths, out):
        job = server.json("POST", vol_url("x", label, "export"), {"paths": paths, "output": str(env / out)}, expect=202)["job"]
        return server.wait_job(job["id"])

    job = export(["/links/59"], "one")
    assert job["status"] == "done" and job["errors"] == [f"/links/59: {WHY}"] and "left_out" not in job
    assert [r["notes"] for r in _rows(env / "one")] == [f"NOT EXPORTED: {WHY}"]
    job = export(["/links"], "all")
    assert (job["errors"], job["left_out"]) == ([], {"symlink": 5}) and job["message"].endswith(f"; {BELOW}")
    assert "export-left-out" in server.json("GET", "/api/info")["features"]


def test_each_kind_has_its_word_and_what_is_copied_is_not_named():
    left = files.LeftOut()
    for kind, tag in (("file", None), ("dir", None), ("symlink", 0), ("symlink", 0xA000000C), ("junction", 0xA0000003),
                      ("other", None), ("other", None)):
        left.look({"kind": kind, "reparse_tag": tag}, "ntfs")
    assert left.said() == ("not copied, as they have no contents of their own: 1 junction, 2 devices, pipes, sockets or entries of "
                           "unknown type, 1 symlink")
    assert files.LeftOut().said() == "" and not left.named


@pytest.mark.parametrize("deleted, count", [(False, 1), (True, 2)])
def test_deleted_ones_are_counted_only_where_they_would_be_copied(monkeypatch, deleted, count):
    from types import SimpleNamespace

    from cdexp.gui import export

    class Held:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

    folder = {"id": 1, "path": "/d", "kind": "dir", "deleted": 0, "streams": None, "ntfs": None}
    rows = [{**folder, "id": n, "path": f"/d/{n}", "kind": "other", "deleted": n - 2} for n in (2, 3)]
    index = SimpleNamespace(walk=lambda path: rows)
    monkeypatch.setattr(export, "resolve_entry", lambda *_a, **_k: folder)
    state = SimpleNamespace(fs_lock=Held(), index_lock=Held(), open_volume=lambda: SimpleNamespace(fs_type="ext"),
                            require_index=lambda: index)
    left = files.LeftOut()
    assert export.collect_targets(state, ["/d"], True, left=left, deleted=deleted) == []
    assert left.kinds == {"other": count} and not left.named


NAME = "/A long file name.txt"


@pytest.fixture
def lost(env):  # noqa: F811
    """A floppy of whose file NAME only the long name is left."""
    from test_fat_damage import _built, _image
    from test_ntfs_damage import BadDisk

    data = _image("floppy-1440")
    at = _built(BadDisk(bytes(data)), env)[1][NAME]["ref"]
    data[at:at + 512] = bytes(512)
    (env / "lost.img").write_bytes(data)
    return env / "lost.img"


APART = "not copied, as only its name is left (contents can still be on the disk): 1 entry"


def test_an_entry_of_which_only_the_name_is_left_is_told_apart(lost, server, env, capsys):  # noqa: F811
    """It was "a device, pipe, socket or entry of unknown type" with "no contents of their own", though its contents can still be
    on the disk (the MCP server's session, 2026-12-29)."""
    why = f"where its contents are is not known: {NO_SHORT_ENTRY}"
    with pytest.raises(SystemExit) as ended:
        cli.main(["cp", str(lost), NAME, "-o", str(env / "one")])
    assert ended.value.code == 1 and f"  ! {NAME}: {why}" in capsys.readouterr().err
    row, = _rows(env / "one")
    assert row["notes"].startswith(f"NOT EXPORTED: {why}") and not row["sha256"] and not row["output"]
    cli.main(["cp", str(lost), "/", "-r", "-o", str(env / "all")])
    said = capsys.readouterr().err
    assert f"note: {APART}" in said and "of their own" not in said
    server.json("POST", "/api/disks", {"name": "x", "url": str(lost)}, expect=201)
    label = next(v["label"] for v in server.json("GET", "/api/disks/x")["volumes"] if v["fs_type"] == "fat")
    job = server.json("POST", vol_url("x", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    for path, errors, counted in ((NAME, [f"{NAME}: {why}"], None), ("/", [], {"other": 1})):
        body = {"paths": [path], "output": str(env / f"gui{len(errors)}")}
        job = server.wait_job(server.json("POST", vol_url("x", label, "export"), body, expect=202)["job"]["id"])
        assert (job["errors"], job.get("left_out")) == (errors, counted) and job["message"].endswith(f"; {APART}") is (not errors)


def test_both_kinds_are_said_beside_each_other():
    left, gone = files.LeftOut(), json.dumps({"inode_lost": "gone"})
    for kind, ntfs in (("symlink", None), ("other", gone), ("other", None), ("symlink", gone), ("file", gone), ("dir", gone)):
        left.look({"kind": kind, "reparse_tag": None, "ntfs": ntfs}, "ext")
    assert left.kinds == {"symlink": 2, "other": 2} and left.said() == (
        "not copied, as they have no contents of their own: 1 device, pipe, socket or entry of unknown type, 1 symlink; "
        "not copied, as only their names are left (contents can still be on the disk): 2 entries")
