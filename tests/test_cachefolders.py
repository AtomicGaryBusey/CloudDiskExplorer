"""`cdexp cache`: of which image each of the cache's folders is, and what is deleted when it is asked for (cachefolders.py)."""

import json
import os
import sqlite3
import time
import types
import zipfile

import pytest

from cdexp import cachefolders, cli


@pytest.fixture
def images(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    for name in ("kept", "gone", "other"):
        with zipfile.ZipFile(tmp_path / f"{name}.zip", "w") as z:
            z.writestr("a.txt", name)
        cli.main(["ls", str(tmp_path / f"{name}.zip"), "/"])
    (tmp_path / "gone.zip").unlink()
    os.utime(tmp_path / "other.zip", ns=(1, 1))
    return tmp_path


def _asked(capsys, *args) -> dict:
    capsys.readouterr()
    try:
        status = cli.main(["cache", "--format", "json", *args]) or 0
    except SystemExit as exc:
        status = exc.code
    return json.loads(capsys.readouterr().out) | {"status": status}


def _age(root, seconds=7200):
    for path in root.rglob("*"):
        os.utime(path, (time.time() - seconds,) * 2)


def test_each_folder_says_which_image_it_is_of(images, capsys):
    rows = {os.path.basename(row["source"]): row for row in _asked(capsys)["folders"]}
    assert {name: row["state"] for name, row in rows.items()} == {"kept.zip": "present", "gone.zip": "missing", "other.zip": "changed"}
    assert rows["gone.zip"]["files"] == [str(images / "gone.zip")] and rows["kept.zip"]["files"] == [] and rows["kept.zip"]["bytes"] > 1000
    cli.main(["cache"])
    out = capsys.readouterr().out
    assert "3 folders of local images" in out and "missing        1" in out and "gone.zip" not in out
    cli.main(["cache", "--all"])
    assert "gone.zip" in capsys.readouterr().out


def test_only_what_was_named_is_deleted_and_only_with_yes(images, capsys):
    folders = {row["state"]: images / "cache" / row["folder"] for row in _asked(capsys)["folders"]}
    remote = images / "cache" / ("a" * 24)
    remote.mkdir()
    (remote / "audit.jsonl").write_text("{}\n", encoding="utf-8")
    _age(images / "cache")
    capsys.readouterr()
    cli.main(["cache", "--clear", "missing"])
    said = capsys.readouterr()
    assert "gone.zip" in said.out and "other.zip" not in said.out and "nothing was deleted" in said.err and folders["missing"].exists()
    done = _asked(capsys, "--clear", "missing", "--yes")
    assert (done["deleted"], done["left"], done["status"]) == ([folders["missing"].name], [], 0)
    assert not folders["missing"].exists() and folders["changed"].exists() and folders["present"].exists() and remote.exists()
    cli.main(["cache", "--clear", "changed", "--yes"])
    assert "deleted 1 folder, " in capsys.readouterr().err and not folders["changed"].exists()
    for wrong in (["--yes"], ["--clear", "present"], ["--clear", "unknown"]):
        with pytest.raises(SystemExit):
            cli.main(["cache", *wrong])
    assert folders["present"].exists() and (images / "kept.zip").exists()


def test_a_folder_in_use_or_whose_image_is_back_is_left(images, capsys):
    rows = {row["state"]: row for row in _asked(capsys)["folders"]}
    folder = images / "cache" / rows["missing"]["folder"]
    done = _asked(capsys, "--clear", "missing", "--yes")           # written to just now
    assert (done["deleted"], done["left"], done["status"]) == ([], [folder.name], 1) and folder.exists()
    _age(images / "cache")
    row = next(row for row in cachefolders.survey(images / "cache") if row["state"] == "missing")
    (path, size, when), = json.loads((folder / cachefolders.RECORD).read_text(encoding="utf-8"))["files"]
    (images / "gone.zip").write_bytes(b"another")              # missing was asked for, and it is changed now
    assert cachefolders.clear(images / "cache", [row]) == ([], [row]) and folder.exists()
    (images / "gone.zip").write_bytes(bytes(size))
    os.utime(path, ns=(when, when))
    assert cachefolders.clear(images / "cache", [row]) == ([], [row]) and folder.exists()
    assert cachefolders.clear(images / "cache", [rows["present"] | {"written": 0}])[0] == []


def test_a_folder_written_to_since_it_was_listed_is_left(images, capsys):
    """The engineering review, 2027-01-01: the time in the list was believed, and a folder in use again was deleted."""
    (images / "gone.img").unlink(missing_ok=True)
    _age(images / "cache")
    row = next(row for row in cachefolders.survey(images / "cache") if row["state"] == "missing")
    folder = images / "cache" / row["folder"]
    (folder / "index-1.sqlite").write_bytes(b"new")
    assert cachefolders.clear(images / "cache", [row]) == ([], [row]) and folder.exists()
    _age(images / "cache")
    assert cachefolders.clear(images / "cache", [row]) == ([row], []) and not folder.exists()


def test_a_folder_with_an_open_file_is_left_whole_on_windows(images, capsys, monkeypatch):
    """Windows refuses the folder another name then, here it is a stand-in that refuses; and what an earlier stop left goes."""
    _age(images / "cache")
    rows = cachefolders.survey(images / "cache")
    with monkeypatch.context() as patch:
        patch.setattr(cachefolders.os, "rename", lambda *_: (_ for _ in ()).throw(PermissionError("in use")))
        gone, left = cachefolders.clear(images / "cache", [row for row in rows if row["state"] == "missing"])
    assert gone == [] and list((images / "cache" / left[0]["folder"]).glob("index-*.sqlite"))
    half = images / "cache" / "deleting-local-1"
    half.mkdir()
    assert cachefolders.clear(images / "cache", left) == (left, []) and not half.exists()
    assert [row["state"] for row in cachefolders.survey(images / "cache")].count("missing") == 0


def test_a_folder_with_only_a_new_empty_folder_in_it_is_in_use(images):
    _age(images / "cache")
    row = next(row for row in cachefolders.survey(images / "cache") if row["state"] == "missing")
    folder = images / "cache" / row["folder"]
    (folder / "new").mkdir()
    os.utime(folder, (1, 1))                                    # the new folder's own time is enough
    assert cachefolders.clear(images / "cache", [row]) == ([], [row]) and folder.exists()
    os.utime(folder / "new", (1, 1))
    os.utime(folder)                                            # and so is that of the folder itself: a name in it came or went
    assert cachefolders.clear(images / "cache", [row]) == ([], [row]) and folder.exists()


def test_what_could_not_be_removed_is_said_and_is_not_called_deleted(images, capsys, monkeypatch):
    from cdexp import winpath

    _age(images / "cache")
    cache = images / "cache"
    (cache / "deleting-local-file").write_text("not ours", encoding="utf-8")
    with monkeypatch.context() as patch:
        patch.setattr(winpath, "remove_tree", lambda path: [f"{path}: refused"])
        done = _asked(capsys, "--clear", "missing", "--yes")
    folder, = done["left"]
    assert done["deleted"] == [] and done["status"] == 1 and done["leftovers"] == sorted(["deleting-local-file", f"deleting-{folder}"])
    listed = _asked(capsys)                                     # told with nothing deleted too, and no fault then
    assert len(listed["leftovers"]) == 2 and listed["status"] == 0
    assert cli.main(["cache"]) in (None, 0) and "2 named like a folder that is being deleted" in capsys.readouterr().err
    done = _asked(capsys, "--clear", "missing", "--yes")        # no folder of that state now: what was left is still tried again
    assert (done["deleted"], done["left"], done["leftovers"], done["status"]) == ([], [], ["deleting-local-file"], 1)
    assert not (cache / f"deleting-{folder}").exists() and (cache / "deleting-local-file").read_text(encoding="utf-8") == "not ours"
    with pytest.raises(SystemExit) as stop:
        cli.main(["cache", "--clear", "missing", "--yes"])
    assert stop.value.code == 1
    said = capsys.readouterr().err
    assert "not removed, in " in said and "deleting-local-file" in said
    (cache / "deleting-local-file").unlink()
    assert _asked(capsys, "--clear", "missing", "--yes")["status"] == 0
    assert _asked(capsys)["leftovers"] == []


def test_a_link_named_like_a_folder_being_deleted_is_not_followed(images, tmp_path):
    other = tmp_path / "other folder"
    other.mkdir()
    (other / "keep.txt").write_text("x", encoding="utf-8")
    try:
        (images / "cache" / "deleting-local-link").symlink_to(other, target_is_directory=True)
    except OSError:
        pytest.skip("no links here")
    mode = other.stat().st_mode
    cachefolders.clear(images / "cache", [])
    assert (other / "keep.txt").exists() and other.stat().st_mode == mode
    assert cachefolders.leftovers(images / "cache") == ["deleting-local-link"]


def test_only_a_real_folder_is_handed_to_the_deletion(tmp_path, monkeypatch):
    """remove_tree refuses a link and a file too: this is the first of two guards, which a fault in it does not show without."""
    from cdexp import winpath

    (tmp_path / "elsewhere").mkdir()
    name = cachefolders.GOING + cachefolders.PREFIX
    (tmp_path / f"{name}folder").mkdir()
    (tmp_path / f"{name}file").write_bytes(b"x")
    try:
        (tmp_path / f"{name}link").symlink_to(tmp_path / "elsewhere", target_is_directory=True)
    except OSError:         # Windows without the right to make links: the file alone shows the guard
        pass
    asked = []
    monkeypatch.setattr(winpath, "remove_tree", lambda path: asked.append(path.name))
    assert cachefolders.clear(tmp_path, []) == ([], [])
    assert asked == [f"{name}folder"]


def test_a_junction_is_no_folder_to_delete(tmp_path, monkeypatch):
    """Windows' junctions are no symbolic links to Python: the first of the two guards let one pass (found by a Windows run)."""
    (tmp_path / "a").mkdir()
    assert cachefolders._is_folder(tmp_path / "a") and not cachefolders._is_folder(tmp_path / "none")
    found = types.SimpleNamespace(st_mode=(tmp_path / "a").lstat().st_mode, st_file_attributes=0x410)
    with monkeypatch.context() as patch:
        patch.setattr(cachefolders.Path, "lstat", lambda self: found)
        assert not cachefolders._is_folder(tmp_path / "a")


def test_an_older_folder_is_told_by_the_version_of_its_indexes(images, capsys):
    for row in _asked(capsys)["folders"]:
        (images / "cache" / row["folder"] / cachefolders.RECORD).unlink()
    assert {row["state"] for row in _asked(capsys)["folders"]} == {"unknown"}
    first, second, third = sorted((images / "cache").glob("local-*"))
    for folder in (first, second):
        with sqlite3.connect(next(folder.glob("index-*.sqlite"))) as db:
            db.execute("UPDATE meta SET value = '20' WHERE key = 'schema'")
        db.close()
    (second / "index-9.sqlite").write_bytes(b"not a database")       # not known: not called old
    (third / cachefolders.RECORD).write_text('{"files": [["/x", "y"]], "source": 1}', encoding="utf-8")
    states = {row["folder"]: row["state"] for row in _asked(capsys)["folders"]}
    assert states == {first.name: "old", second.name: "unknown", third.name: "unknown"}
    # the next use of the image says what it is of again, also where the record was damaged
    for folder in (first, second, third):
        (folder / cachefolders.RECORD).write_text("{", encoding="utf-8")
    cli.main(["ls", str(images / "kept.zip"), "/"])
    assert "present" in {row["state"] for row in _asked(capsys)["folders"]}


def test_every_file_of_an_image_counts_and_no_address_is_written(tmp_path):
    parts = [tmp_path / "a", tmp_path / "b"]
    for part in parts:
        part.write_bytes(b"12")
    files = [[str(part), 2, part.stat().st_mtime_ns] for part in parts]
    folder = tmp_path / "cache" / "local-1"
    folder.mkdir(parents=True)
    cachefolders.record(folder, "https://host.invalid/a?sig=secret", files)
    assert "secret" not in (folder / cachefolders.RECORD).read_text(encoding="utf-8")
    (row,) = cachefolders.survey(tmp_path / "cache")
    assert (row["state"], row["source"], row["files"]) == ("present", None, [])
    parts[1].unlink()
    (row,) = cachefolders.survey(tmp_path / "cache")
    assert (row["state"], row["files"]) == ("missing", [str(parts[1])])
    assert cachefolders.survey(tmp_path / "none") == []
    cachefolders.record(tmp_path / "not there", "a", files)          # no folder: no error
