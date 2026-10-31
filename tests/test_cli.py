import csv
import hashlib

import pytest

from cdexp import cli


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def run(capsys, *argv):
    cli.main(list(argv))
    return capsys.readouterr()


@pytest.mark.parametrize("remote", [False, True])
def test_fat_end_to_end(env, capsys, fat_image, range_server, remote):
    source = range_server(fat_image) if remote else str(fat_image)
    run(capsys, "add", "t", source)
    out = run(capsys, "info", "t").out
    assert "fat" in out
    assert "SECRET" not in out

    listing = run(capsys, "ls", "t", "/Windows/System32").out
    assert "hello.txt" in listing.lower()

    name = next(line for line in listing.split() if line.lower() == "hello.txt")
    assert run(capsys, "cat", "t", f"/Windows/System32/{name}").out == "hello from fat\n"

    big = next(line for line in run(capsys, "ls", "t", "/").out.split() if line.lower() == "big.bin")
    out_dir = env / "case"
    run(capsys, "cp", "t", f"/{big}", "-o", str(out_dir))
    extracted = (out_dir / big).read_bytes()
    assert len(extracted) == 3 * 1024 * 1024 + 123
    with open(out_dir / "cdexp-manifest.csv", encoding="utf-8") as f:
        row = list(csv.DictReader(f))[0]
    assert row["sha256"] == hashlib.sha256(extracted).hexdigest()
    # FAT records its writer's wall clock and no zone: written as that, with no Z claiming UTC (as `ls -l` shows it)
    assert row["mtime"] and not row["mtime"].endswith("Z") and row["mtime"][:4].isdigit()
    assert row["ctime"] == "-"                                   # FAT keeps no change time: no ' in front
    assert "SECRET" not in (out_dir / "cdexp-manifest.csv").read_text(encoding="utf-8")

    tree = run(capsys, "tree", "t").out
    assert "System32" in tree


def test_unknown_disk(env):
    with pytest.raises(SystemExit):
        cli.main(["info", "nope"])


def _entry(path, ref=7, deleted=0):
    return {"path": path, "ref": ref, "deleted": deleted}


def test_safe_destination_blocks_traversal_and_collisions(tmp_path):
    from cdexp.files import safe_destination

    taken = set()
    root = tmp_path.resolve()
    hostile = safe_destination(tmp_path, _entry("/../../etc/passwd"), taken)
    assert hostile.is_relative_to(root) and ".." not in hostile.parts
    weird = safe_destination(tmp_path, _entry("/a/b\\c\x00d"), taken)
    assert weird.parent == root / "a" and weird.name == "b_c_d"

    live = safe_destination(tmp_path, _entry("/Windows/notes.txt", ref=10), taken)
    dead = safe_destination(tmp_path, _entry("/Windows/notes.txt", ref=99, deleted=1), taken)
    link = safe_destination(tmp_path, _entry("/Windows/notes.txt", ref=99, deleted=1), taken)
    assert live.name == "notes.txt"
    assert dead.name == "notes (deleted, ref 99).txt"
    assert link.name == "notes (deleted, ref 99) 2.txt"
    assert len({live, dead, link}) == 3


def test_safe_destination_does_not_overwrite_existing_files(tmp_path):
    from cdexp.files import safe_destination

    (tmp_path / "x.log").write_text("earlier export", encoding="utf-8")
    path = safe_destination(tmp_path, _entry("/x.log", ref=5), set())
    assert path.name == "x (ref 5).log"


def test_safe_destination_says_why_a_name_changed(tmp_path):
    # the Windows session's run of 2026-10-30: a renamed output showed only its new name; the manifest's notes now say
    # why (provenance: an examiner must be able to tell the copy of /case/A.txt from that of /case/a.txt)
    from cdexp.files import safe_destination

    taken: dict = {}

    def placed(path, windows=False, **entry):
        why: list = []
        out = safe_destination(tmp_path, {**_entry(path), **entry}, taken, windows=windows, why=why)
        return out, why

    assert placed("/plain.txt") == (tmp_path.resolve() / "plain.txt", [])
    _, why = placed("/a/b\\c\x00d")
    assert why == ["renamed: 'b\\\\c\\x00d': control characters, / or \\ replaced with _"]
    _, why = placed("/dev/CON.txt", windows=True)
    assert why == ["renamed: 'CON.txt': CON is a reserved device name on Windows"]
    _, why = placed("/x/notes. ", windows=True)
    assert why == ["renamed: 'notes. ': Windows drops a name's trailing dots and spaces"]
    _, why = placed("/x/a?b", windows=True)
    assert why == ['renamed: \'a?b\': characters Windows does not allow in a name (< > : " | ? *) replaced with _']
    _, why = placed("/..")
    assert why == ["renamed: '..' is not a file name"]

    placed("/Windows/notes.txt", ref=10)
    out, why = placed("/Windows/notes.txt", ref=99, deleted=1)
    assert out.name == "notes (deleted, ref 99).txt"
    assert why == ["renamed: /Windows/notes.txt has the same output name (a deleted file and its replacement, or one "
                   "file's names)"]

    placed("/names/trailing ", ref=79, windows=True)             # two live names that become one once made valid
    out, why = placed("/names/trailing.", ref=80, windows=True)
    assert out.name == "trailing_ (ref 80)" and why[-1] == (
        "renamed: /names/trailing  has the same output name (two names that become one once made valid here)")

    first, _ = placed("/case/a.txt", ref=1)
    first.parent.mkdir(parents=True)
    first.write_text("written", encoding="utf-8")
    second, why = placed("/case/A.txt", ref=2)
    if (tmp_path / "case" / "A.txt").exists():         # a case-insensitive output folder (macOS, Windows)
        assert second.name == "A (ref 2).txt" and why == [
            "renamed: case collision with /case/a.txt (the output folder does not tell case apart)"]
    else:
        assert second.name == "A.txt" and why == []

    (tmp_path / "earlier.log").write_text("an earlier export", encoding="utf-8")
    _, why = placed("/earlier.log", ref=5)
    assert why == ["renamed: a file of that name was already in the output folder"]

    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "user").write_text("a file", encoding="utf-8")
    out, why = placed("/home/user/x.txt")
    assert out.parent.name == "user (dir)" and why == [
        "renamed: folder 'user' written as 'user (dir)' (a file in the output folder has its name)"]


def test_target_patterns():
    from cdexp.targets import compile_pattern

    rx, stream = compile_pattern("/Users/*/NTUSER.DAT*", True)
    assert rx.fullmatch("/Users/alice/ntuser.dat.LOG1") and not rx.fullmatch("/Users/a/b/NTUSER.DAT")
    rx, _ = compile_pattern("/Windows/System32/Tasks/**", True)
    assert rx.fullmatch("/Windows/System32/Tasks/Microsoft/Windows/X") and not rx.fullmatch("/Windows/System32/Tasks")
    rx, _ = compile_pattern("/Packages/Plugins/*/*/Downloads/**", True)
    assert rx.fullmatch("/Packages/Plugins/Microsoft.CPlat.Core.RunCommandWindows/1.1.9/Downloads/script0.ps1")
    rx, stream = compile_pattern("/$Extend/$UsnJrnl:$J", True)
    assert rx.fullmatch("/$Extend/$UsnJrnl") and stream == "$J"
    rx, _ = compile_pattern("/var/log/**", False)
    assert rx.fullmatch("/var/log/auth.log") and not rx.fullmatch("/VAR/log/auth.log")
