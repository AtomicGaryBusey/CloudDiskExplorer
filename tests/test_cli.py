import csv
import hashlib
import os
import sys

import pytest

from cdexp import cli, files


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


def test_a_long_windows_output_path_is_given_in_its_extended_form():
    r"""Windows opens a path of 260 characters or more only as \\?\ (LongPathsEnabled is off by default): exports
    into a deep folder failed there with WinError 3 and 206 (Windows 11 ARM64, 2026-12-02). Checked with ntpath."""
    import ntpath

    from cdexp import files

    short = "C:\\out\\a.txt"
    assert files._extended(short, ntpath.abspath) == short
    deep = "C:\\" + "\\".join(["d" * 50] * 5) + "\\a.txt"
    assert files._extended(deep, ntpath.abspath) == "\\\\?\\" + deep
    assert files._extended(deep.replace("\\", "/"), ntpath.abspath) == "\\\\?\\" + deep    # / normalised
    unc = "\\\\server\\share\\" + "\\".join(["d" * 50] * 5)
    assert files._extended(unc, ntpath.abspath) == "\\\\?\\UNC\\server\\share\\" + "\\".join(["d" * 50] * 5)
    assert files._extended("\\\\?\\" + deep, ntpath.abspath) == "\\\\?\\" + deep  # already extended
    # Windows counts UTF-16 units: 60 emoji are 120 of them, so this path is 248 units in 188 code points
    emoji = "C:\\" + "e" * 120 + "\\" + "\U0001F600" * 60 + ".txt"
    assert len(emoji) < files.LONG_PATH <= len(emoji.encode("utf-16-le")) // 2
    assert files._extended(emoji, ntpath.abspath) == "\\\\?\\" + emoji
    # a cache or configuration folder 120 units deep or more is extended from the start (winpath.root's limit)
    from cdexp import winpath

    middling = "C:\\" + "m" * 130
    assert files._extended(middling, ntpath.abspath) == middling
    assert files._extended(middling, ntpath.abspath, limit=winpath.ROOT_LONG) == "\\\\?\\" + middling
    # a folder to walk or remove is extended however short (winpath.tree_path): the walk's children are long
    assert files._extended(short, ntpath.abspath, limit=0) == "\\\\?\\" + short
    # a short relative path under a deep current folder is long once made absolute
    under = "C:\\" + "\\".join(["d" * 50] * 5)
    assert files._extended("a.txt", lambda p: ntpath.join(under, p)) == "\\\\?\\" + under + "\\a.txt"


def test_cp_into_a_folder_deeper_than_260_characters_writes_every_file(env, capsys, fat_image):
    """A case folder deep enough that the copies' paths pass 260 characters: on Windows (LongPathsEnabled off, the
    default) the copies and their folders are made through extended paths (files.io_path); before, test_dedup's
    ChunkStore exports failed there with WinError 3 and 206. Runs everywhere, so every Windows run checks it."""
    run(capsys, "add", "t", str(fat_image))
    out_dir = env.joinpath(*["d" * 40] * 6)                 # 240 characters below the test's own folder
    run(capsys, "cp", "t", "/", "-r", "-o", str(out_dir))
    with open(files.io_path(out_dir / "cdexp-manifest.csv"), encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert rows and not [r for r in rows if r["notes"].startswith("NOT EXPORTED")]
    assert max(len(r["output"]) for r in rows) > 260
    for row in rows:
        with open(files.io_path(row["output"]), "rb") as f:
            assert hashlib.sha256(f.read()).hexdigest() == row["sha256"]


def test_a_file_that_fails_to_export_has_a_manifest_row_saying_so(env, capsys, fat_image, monkeypatch):
    """The manifest alone must show an export is incomplete (Windows 11 ARM64, 2026-12-02: files that failed were in
    the console only). A failed file's row has no hash and no copy, and notes NOT EXPORTED with the reason."""
    run(capsys, "add", "t", str(fat_image))
    real = files.extract

    def extract(volume, disk, entry, out, **k):
        if entry["path"].lower().endswith("big.bin"):
            raise OSError("a read failed")
        return real(volume, disk, entry, out, **k)

    monkeypatch.setattr(files, "extract", extract)
    out_dir = env / "case"
    with pytest.raises(SystemExit) as exited:
        cli.main(["cp", "t", "/", "-r", "-o", str(out_dir)])
    assert exited.value.code == 1
    with open(out_dir / "cdexp-manifest.csv", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    (failed,) = [r for r in rows if r["path"].lower().endswith("big.bin")]
    assert failed["notes"] == "NOT EXPORTED: a read failed (the partial copy was removed)"
    assert failed["sha256"] == failed["output"] == ""
    assert all(r["sha256"] for r in rows if r is not failed)
    assert "the manifest lists each as NOT EXPORTED" in capsys.readouterr().err
    from cdexp import casereport

    checked = casereport._check_export({"manifest": str(out_dir / "cdexp-manifest.csv")}, env)
    assert checked["not_exported"] == 1 and checked["copies_missing"] == 0
    assert checked["copies_matching"] == len(rows) - 1


def test_an_export_onto_a_volume_without_access_lists_warns(env, capsys, fat_image, monkeypatch):
    """Exported files are private to the examiner (Windows: an access list each); an exFAT or FAT stick keeps no
    access lists, so every user of the computer can read them there: said once, not refused (Windows 11 ARM64,
    2026-12-02: no warning was given). keeps_access_lists itself asks Windows (GetVolumeInformationW)."""
    from cdexp import private

    assert private.keeps_access_lists(env) is (None if sys.platform != "win32" else True)
    run(capsys, "add", "t", str(fat_image))
    monkeypatch.setattr(private, "keeps_access_lists", lambda path: False)
    err = run(capsys, "cp", "t", "/", "-r", "-o", str(env / "stick")).err
    assert "is on a volume without access lists (FAT or exFAT?)" in err


@pytest.mark.parametrize("windows", [False, True])
def test_a_name_longer_than_the_examiners_file_system_takes_is_shortened_and_kept_apart(tmp_path, windows):
    """NTFS takes 255 UTF-16 units, APFS and ext4 255 UTF-8 bytes: 255 Cyrillic letters from an NTFS image are 510
    bytes, refused on a Mac, and a trailing dot's _ or a " (ref N)" can push a 255 name over on Windows. A long name
    keeps its extension and gets ~ and 8 hex digits of its SHA-256, so two that share a beginning stay apart."""
    from cdexp import files

    taken: dict = {}
    first, second = "Ж" * 300 + "a.docx", "Ж" * 300 + "b.docx"
    why: list = []
    a = files.safe_destination(tmp_path, _entry(f"/{first}"), taken, windows=windows, why=why)
    b = files.safe_destination(tmp_path, _entry(f"/{second}"), taken, windows=windows)
    assert a != b and a.suffix == b.suffix == ".docx"
    for path in (a, b):
        assert files._name_length(path.name, windows) <= 255 and "~" in path.name
    assert any("shortened" in reason for reason in why)
    again = files.safe_destination(tmp_path, _entry(f"/{first}", ref=9), taken, windows=windows)
    assert again != a and files._name_length(again.name, windows) <= 255      # its " (ref 9)" does not push it over
    edge = "x" * 254 + "."                              # Windows: its trailing dot becomes _, still 255
    assert files._name_length(files._safe_component(edge, windows=True), True) == 255
    assert files._safe_component("short.txt", windows) == "short.txt"


def test_a_shortened_name_is_written_on_this_platforms_file_system(tmp_path):
    from cdexp import files, private

    destination = files.safe_destination(tmp_path, _entry("/" + "Ж" * 255 + ".txt"), {})
    # refused before: ENAMETOOLONG on macOS and Linux; on Windows any folder + 255 units passes 260 characters, which
    # private.create takes in the extended form itself (Windows 11 ARM64, 2026-12-02: WinError 3 when it did not)
    with private.create(destination) as f:
        f.write(b"x")
    assert files.io_path(destination).read_bytes() == b"x"


def test_sqlite_is_opened_by_a_quoted_uri_and_a_long_windows_path_in_its_extended_form(tmp_path, monkeypatch):
    """SQLite on Windows refuses a database path of 260 characters or more ("unable to open database file": an index
    under a deep cache, Windows 11 ARM64, 2026-12-02), so every connect goes through winpath. A read-only URI quotes
    the path: a ? or # in a folder's name was read as the URI's query before (gui/state built it with an f-string)."""
    import sqlite3

    from cdexp import winpath

    folder = tmp_path / ("odd #% name" if os.name == "nt" else "odd ?#% name")     # Windows takes no ? in a name
    folder.mkdir()
    db = folder / "x.db"
    with sqlite3.connect(winpath.sqlite_path(db)) as made:
        made.execute("CREATE TABLE t (v)")
        made.execute("INSERT INTO t VALUES (7)")
    made.close()
    opened = sqlite3.connect(winpath.sqlite_uri(db, "mode=ro"), uri=True)
    try:
        assert opened.execute("SELECT v FROM t").fetchall() == [(7,)]
    finally:
        opened.close()
    monkeypatch.setattr(winpath.os, "name", "nt")
    long = "\\\\?\\C:\\" + "d" * 250 + "\\a?b.db"
    monkeypatch.setattr(winpath, "io_path", lambda p: long)
    monkeypatch.setattr(winpath, "Path", lambda p: type("P", (), {"resolve": lambda self: p})())
    assert winpath.sqlite_uri("ignored", "mode=ro") == "file:\\\\%3F\\C:\\" + "d" * 250 + "\\a%3Fb.db?mode=ro"


def test_a_whole_session_under_deep_cache_and_configuration_folders(tmp_path, fat_image):
    """CDEXP_CACHE and CDEXP_CONFIG about 230 characters deep, as the environment gives them: add, ls, cp and the
    GUI's start all work. On Windows such roots are taken in their extended form (winpath.root), so every path made
    below them is long-path safe; fixed call by call, the per-disk cache folder's mkdir was missed (WinError 206,
    Windows 11 ARM64, 2026-12-03). Runs everywhere; only Windows can fail it."""
    import subprocess
    import urllib.request

    deep = tmp_path.joinpath(*["r" * 38] * 5)
    env = {**os.environ, "CDEXP_CACHE": str(deep / "cache"), "CDEXP_CONFIG": str(deep / "config"),
           "PYTHONIOENCODING": "utf-8"}
    assert len(env["CDEXP_CACHE"]) > 200

    def cdexp(*argv):
        return subprocess.run([sys.executable, "-I", "-c", "import sys; from cdexp import cli; cli.main(sys.argv[1:])",
                               *argv], env=env, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=300)

    for argv in (["add", "t", str(fat_image)], ["ls", "t", "/"], ["cp", "t", "/", "-r", "-o", str(tmp_path / "out")]):
        done = cdexp(*argv)
        assert done.returncode == 0, (argv, done.stderr[-2000:])
    with open(tmp_path / "out" / "cdexp-manifest.csv", encoding="utf-8") as f:
        assert not [r for r in csv.DictReader(f) if r["notes"].startswith("NOT EXPORTED")]
    gui = subprocess.Popen([sys.executable, "-I", "-c", "import sys; from cdexp import cli; cli.main(sys.argv[1:])",
                            "gui", "--no-browser", "--port", "0", "--exit-on-stdin-eof"], env=env,
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                           encoding="utf-8", errors="replace")
    try:
        line = gui.stdout.readline()
        base, token = line.split()[-1].split("#token=")
        request = urllib.request.Request(base.rstrip("/") + "/api/disks/t", headers={"X-Cdexp-Token": token})
        with urllib.request.urlopen(request, timeout=120) as response:
            assert response.status == 200 and b'"volumes"' in response.read()
        gui.stdin.close()
        assert gui.wait(timeout=60) == 0
    finally:
        if gui.poll() is None:
            gui.kill()
            gui.wait(timeout=20)
        for pipe in (gui.stdin, gui.stdout, gui.stderr):
            pipe.close()


def test_a_rename_with_two_reasons_names_the_output_once_after_both(tmp_path, capsys):
    """Each reason was followed by "written as" and the final name, so the first read as if its rule alone made that
    name (on Windows: "trailing dots dropped, written as trailing_ (ref 80)", the suffix the clash's; the owner chose
    to have it reworded, 2026-12-03). Here, on any platform: a control character made _, and then the name clashes."""
    import zipfile

    archive = tmp_path / "names.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("a_b.txt", "first")
        z.writestr("a\x7fb.txt", "second")         # DEL sorts after "_": exported second, so both reasons are its
    out = tmp_path / "out"
    cli.main(["cp", "-o", str(out), "-r", str(archive), "/"])
    lines = [line for line in capsys.readouterr().err.splitlines() if "note:" in line and "a" in line]
    first = next(line for line in lines if "control characters" in line)
    second = next(line for line in lines if "same output name" in line)
    assert "written as" not in first
    assert first.split(": ")[1] == second.split(": ")[1]          # both of the same file
    assert "written as a_b" in second and second.index("same output name") < second.index("written as")


def test_an_export_records_sha384_beside_sha256_and_an_older_manifest_keeps_its_columns(env, capsys, fat_image):
    """SHA-384 beside SHA-256 (the post-quantum evidence review, 2026-12-11; the owner's go-ahead): each copied file's
    SHA-384 is computed in the same pass and written in a last column, sha384, so a manifest an older build began
    keeps its own header and every row in it the same width. The case report checks a copy by both."""
    from cdexp import casereport

    run(capsys, "add", "t", str(fat_image))
    out_dir = env / "case"
    run(capsys, "cp", "t", "/", "-r", "-o", str(out_dir))
    manifest = out_dir / "cdexp-manifest.csv"
    with open(manifest, encoding="utf-8") as f:
        header = next(csv.reader(f))
        f.seek(0)
        rows = list(csv.DictReader(f))
    assert header == files.MANIFEST_COLUMNS
    assert header[-5:] == ["tool_version", "sha384", "clusters", "clusters_in_use", "not_whole"]
    for row in rows:
        with open(row["output"], "rb") as f:
            data = f.read()
        assert row["sha384"] == hashlib.sha384(data).hexdigest() and row["sha256"] == hashlib.sha256(data).hexdigest()
    checked = casereport._check_export({"manifest": str(manifest)}, env)
    assert checked["copies_sha384_checked"] == checked["copies_matching"] == len(rows)
    # a copy whose SHA-256 is left alone but whose SHA-384 in its row is not its own: the report says it differs
    lines = manifest.read_text(encoding="utf-8").splitlines(keepends=True)
    rows[0]["sha384"] = "0" * 96
    with open(manifest, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=header)
        writer.writeheader()
        writer.writerows(rows)
    assert casereport._check_export({"manifest": str(manifest)}, env)["copies_differing"] == 1
    rows[0]["sha384"] = ""                       # blank in a manifest that has the column: an edited row, differs
    with open(manifest, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=header)
        writer.writeheader()
        writer.writerows(rows)
    assert casereport._check_export({"manifest": str(manifest)}, env)["copies_differing"] == 1
    manifest.write_text("".join(lines), encoding="utf-8")
    old = env / "old"
    old.mkdir()
    # bytes, not text: write_text turns \n into \r\n on Windows, and "\r\n" so into \r\r\n, an empty row (RTX, 2026-12-11)
    (old / "cdexp-manifest.csv").write_bytes((",".join(files.MANIFEST_COLUMNS[:18]) + "\r\n").encode())
    run(capsys, "cp", "t", "/", "-r", "-o", str(old))
    with open(old / "cdexp-manifest.csv", encoding="utf-8") as f:
        widths = {len(r) for r in csv.reader(f)}
    assert widths == {18}                   # its own columns, no sha384, no ragged row


def _left_over(argv_before, extras):
    """argparse before Python 3.12: the DISK seen, the optional positionals filled with nothing and the values written
    after options left over. Made here on any Python, by parsing without them."""
    parser = cli.build_parser("cdexp")
    args, none = parser.parse_known_args(argv_before)
    assert not none
    return parser, args, cli.take_left_over_positionals(parser, args, extras)


def test_values_written_after_options_are_taken_as_the_commands_positionals():
    # Found on Python 3.11 (2026-12-03, a work Mac's deploy): `cdexp evtx IMG --id 1 /hello.txt` was refused as
    # "unrecognized arguments", because only a single PATH was taken before. 3.12 and later parse it themselves.
    _, args, took = _left_over(["evtx", "IMG", "--id", "1"], ["/a.evtx", "/b.evtx"])
    assert took and args.path == ["/a.evtx", "/b.evtx"] and args.ids == [1]
    _, args, took = _left_over(["ls", "IMG", "-v", "1"], ["/Windows"])
    assert took and args.path == "/Windows"
    _, args, took = _left_over(["zone", "IMG", "-v", "0"], ["UTC"])
    assert took and args.zone == "UTC"
    # an option among them, or a value with nowhere to go, is still refused
    assert not _left_over(["evtx", "IMG", "--id", "1"], ["/a.evtx", "--bad"])[2]
    assert not _left_over(["ls", "IMG", "-v", "1"], ["/a", "/b"])[2]
    _, args, took = _left_over(["evtx", "IMG", "/a.evtx", "--id", "1"], ["/b.evtx"])
    assert not took and args.path == ["/a.evtx"]


def _minimum_python():
    import re
    import shutil
    import subprocess
    from pathlib import Path

    text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    major, minor = re.search(r'requires-python = ">=(\d+)\.(\d+)', text).groups()
    found = shutil.which(f"python{major}.{minor}")
    if not found and shutil.which("uv"):
        run = subprocess.run(["uv", "python", "find", "--no-python-downloads", f"{major}.{minor}"],
                             capture_output=True, text=True, timeout=60)
        found = run.stdout.strip() if run.returncode == 0 else None
    return f"{major}.{minor}", found


def test_every_tracked_python_file_parses_on_the_minimum_python():
    # 2026-12-03: two f-strings in cdexp (a backslash in one's expression, a quote reused across lines in another)
    # were syntax errors on Python 3.11, which pyproject.toml allows, so every command opening an image failed there.
    # Python 3.12 and later accept them, and ast.parse(feature_version=...) run on those does not catch it: only the
    # minimum Python itself does.
    import subprocess
    from pathlib import Path

    version, python = _minimum_python()
    if not python:
        pytest.skip(f"no Python {version} found (python{version} on PATH, or uv's)")
    root = Path(__file__).resolve().parents[1]
    tracked = subprocess.run(["git", "ls-files", "*.py"], cwd=root, capture_output=True, text=True, timeout=60)
    if tracked.returncode != 0:
        pytest.skip("not a git checkout")
    check = ("import ast, sys\nbad = []\nfor name in sys.stdin.read().splitlines():\n"
             "    try:\n        ast.parse(open(name, encoding='utf-8').read(), name)\n"
             "    except SyntaxError as exc:\n        bad.append(f'{name}:{exc.lineno}: {exc.msg}')\n"
             "print('\\n'.join(bad))\nsys.exit(1 if bad else 0)\n")
    run = subprocess.run([python, "-I", "-c", check], input=tracked.stdout, cwd=root, capture_output=True,
                         text=True, timeout=300)
    assert run.returncode == 0, f"syntax errors on Python {version}:\n{run.stdout}{run.stderr}"


def test_ls_tree_and_find_write_their_output_file_as_utf8_with_provenance(tmp_path, capsys):
    # The owner's choice (2026-12-14), from the Windows x64 session's measurements: PowerShell 5.1's `>`, and any pipe
    # into a cmdlet in 7.x, corrupt names outside ASCII, so ls, tree and find write the file themselves, as timeline
    # does: the same bytes as stdout, UTF-8 with LF line ends, and OUTPUT.provenance.json beside it.
    import json
    import zipfile

    archive = tmp_path / "names.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("dir/café-日本.txt", "x")
    for command in (["ls", str(archive), "/dir"], ["tree", str(archive), "/"], ["find", str(archive), "*.txt"]):
        cli.main(command)
        shown = capsys.readouterr().out
        out = tmp_path / f"{command[0]}.txt"
        cli.main(command + ["-o", str(out)])
        assert capsys.readouterr().out == ""
        written = out.read_bytes()
        assert "café-日本.txt".encode("utf-8") in written and b"\r\n" not in written
        assert written == shown.encode("utf-8")
        side = json.loads((tmp_path / f"{command[0]}.txt.provenance.json").read_text(encoding="utf-8"))
        assert side["analysis"] == command[0] and side["sha256"] == __import__("hashlib").sha256(written).hexdigest()


def test_a_csv_report_written_to_a_file_starts_with_a_bom_for_excel(tmp_path, capsysbinary):
    # Windows x64's check (2026-12-14): Excel, opening a CSV with a double click, reads UTF-8 without a byte-order
    # mark as the ANSI code page, so cafe with an accent came out wrong. A CSV written with -o has the mark (the
    # owner's choice); stdout has none, nor a JSON file, and the provenance's SHA-256 is of the bytes written.
    import hashlib
    import json

    class Result:
        analysis, notes = "test", []

        def render(self, fmt):
            yield "name,size\n" if fmt == "csv" else "["
            yield "caf\u00e9.txt,1\n" if fmt == "csv" else '"caf\u00e9.txt"]\n'

    out = tmp_path / "report.csv"
    cli._emit(Result(), "csv", str(out))
    written = out.read_bytes()
    assert written == b"\xef\xbb\xbf" + "name,size\ncaf\u00e9.txt,1\n".encode("utf-8")
    side = json.loads((tmp_path / "report.csv.provenance.json").read_text(encoding="utf-8"))
    assert side["sha256"] == hashlib.sha256(written).hexdigest()
    cli._emit(Result(), "csv")
    assert capsysbinary.readouterr().out == written[3:]
    cli._emit(Result(), "json", str(tmp_path / "report.json"))
    assert not (tmp_path / "report.json").read_bytes().startswith(b"\xef\xbb\xbf")


def test_a_name_too_long_to_stat_is_not_there_on_every_python(tmp_path, monkeypatch):
    """The Linux session's tier 2 of stable-20261215: on Python 3.11-3.13, Path.exists() raises ENAMETOOLONG (3.14
    says False), so checking Windows' 255 UTF-16 units on ext4 raised out of safe_destination. A name the file system
    will not stat is not there; the copy is still created exclusively."""
    import errno
    import pathlib

    from cdexp import files

    real = pathlib.Path.exists

    def exists_as_311(self, *args, **kwargs):          # 3.11-3.13: only ENOENT, ENOTDIR, EBADF, ELOOP give False
        if len(self.name.encode("utf-8")) > 255:
            raise OSError(errno.ENAMETOOLONG, "File name too long", str(self))
        return real(self, *args, **kwargs)

    monkeypatch.setattr(pathlib.Path, "exists", exists_as_311)
    path = files.safe_destination(tmp_path, _entry("/" + "Ж" * 300 + "a.docx"), {}, windows=True)
    assert files._name_length(path.name, True) <= 255 and path.suffix == ".docx"


def test_a_stream_windows_only_says_is_there_is_no_disk(tmp_path, monkeypatch):
    """The Windows x64 session's run of 1e28dfbd: os.path.exists said yes for the stream 1@vss2 of an image that has
    none, so --also IMAGE:1@vss2 was taken whole, as a disk of that name."""
    from cdexp import ops, winpath

    monkeypatch.setattr(os.path, "exists", lambda p: True)
    asked = []

    def attributes(path):
        asked.append(path)
        return 0x20 if path.endswith("::$DATA") else 0xFFFFFFFF
    for path, there in (("C:\\d\\x.vhd", True), ("C:\\d\\x.vhd:1@vss2", False), ("C:\\d\\x.vhd::$DATA", True),
                        ("x.vhd:1", False), ("\\\\?\\C:\\d\\x.vhd", True), ("\\\\?\\C:\\d\\x.vhd:1", False)):
        assert winpath.exists(path, windows=True, attributes=attributes) is there, path
    assert "C:\\d\\x.vhd" not in asked                                       # only where there is a stream's name
    assert winpath.exists("/d/x.vhd:1", windows=False, attributes=attributes)       # a file's name, elsewhere
    # what chooses by it
    monkeypatch.setattr(cli, "_load_sources", dict)
    monkeypatch.setattr(winpath, "exists", lambda p: False)
    monkeypatch.setattr(ops, "exists", lambda p: p == "x.vhd")
    assert ops.split_also("x.vhd:1@vss2") == ("x.vhd", "1@vss2")
    with pytest.raises(SystemExit, match="unknown disk"):
        cli.resolve_source("x.vhd:1")


def test_another_copys_name_in_check_times_has_no_signature(monkeypatch):
    """The commit security review: the name of an --also copy labels its findings in the report, and only one that began
    with http had its query taken out."""
    import types

    from cdexp import history, journal
    from cdexp.analyses import checks

    given = []

    def gather(disk, label, keys, others, log):
        given.extend(name for name, *_ in others)
        raise ValueError("far enough")

    monkeypatch.setattr(journal, "look_for", lambda session: None)
    monkeypatch.setattr(history, "gather", gather)
    monkeypatch.setattr(cli, "open_any", lambda source, keys=None: object())
    monkeypatch.setattr(cli, "load_keys", lambda name: {})
    monkeypatch.setattr(cli, "resolve_source", lambda name: name)
    session = types.SimpleNamespace(disk=None, keys={}, volume=types.SimpleNamespace(label="0"))
    sources = ["parts:https://h/a.001?sig=SECRET", "inner:https://h/b.zip?sig=SECRET#2", "https://h/c.vhd?sig=SECRET", "web01"]
    opts = types.SimpleNamespace(history=True, also=sources, also_pairs=[(source, "0") for source in sources])
    with pytest.raises(SystemExit, match="far enough"):
        checks._check_times(session, opts, print, None, None, None, None, None, (), None, [])
    assert given == ["parts:https://h/a.001", "inner:https://h/b.zip#2", "https://h/c.vhd", "web01"]


def test_an_also_item_is_split_at_the_longest_source_it_names(tmp_path, monkeypatch):
    """The engineering review's D-718 (2026-12-15): check-times --also SOURCE[:VOLUME] was split at the last colon, so
    a Windows path (C:\\img.vhd), a saved name or a volume label with a colon was cut in the wrong place. The longest
    part that names a source (a saved name, a path that exists) is the disk now, the rest its volume."""
    from cdexp import ops

    image = tmp_path / "x.vhd"
    image.write_bytes(b"")
    monkeypatch.setattr(cli, "_load_sources", lambda: {"case:one": "x"})
    assert ops.split_also(f"{image}:1@vss2") == (str(image), "1@vss2")
    assert ops.split_also(str(image)) == (str(image), "")
    assert ops.split_also("case:one") == ("case:one", "")                        # a saved name with a colon in it
    assert ops.split_also("case:one:apfs:0") == ("case:one", "apfs:0")          # and a label with one
    assert ops.split_also("unknown:2") == ("unknown", "2")                       # nothing known: the last colon
    monkeypatch.setattr(cli, "_load_sources", lambda: {"case": "x", "case:one": "y"})
    assert ops.split_also("case:one:0") == ("case:one", "0")                     # the longer of two names wins
    # our commit security review: no path probed for a request (allow_paths=False), and never a UNC one
    probed = []
    monkeypatch.setattr(ops.os.path, "exists", lambda p: probed.append(p) or False)
    ops.split_also(f"{image}:1", allow_paths=False)
    ops.split_also("\\\\host\\share\\x.vhd:1")
    ops.split_also("//host/share/x.vhd:1")
    assert probed == []
    assert ops.split_also("https://h/d.vhd") == ("https://h/d.vhd", "")


def test_a_long_folder_renamed_for_a_file_fits_and_a_dangling_link_is_taken(tmp_path):
    """The engineering review's D-312 (2026-12-15): a folder whose name a file already holds is written as
    "NAME (dir)", added without _fit, so a 250-character name became longer than a name can be and its files failed
    to export; and a dangling link where a file would go counted as free (exists() is False for it), so the exclusive
    create failed, an error where the next name would have done."""
    import os

    from cdexp import files
    from cdexp.files import safe_destination

    root = tmp_path.resolve()
    long = "f" * 250
    # through io_path, as cdexp writes: past 260 characters on Windows with long paths off (its default) a plain path
    # cannot be made (the Windows ARM64 run, 2026-12-16)
    files.io_path(root / long).write_bytes(b"a file holding the folder's name")
    placed = safe_destination(tmp_path, _entry(f"/{long}/inside.txt"), set())
    assert len(placed.parent.name.encode()) <= files.NAME_LIMIT and placed.parent.name != long
    files.io_path(placed.parent).mkdir()
    files.io_path(placed).write_bytes(b"the folder's file")       # it can be written

    try:
        (root / "notes.txt").symlink_to(root / "nowhere")
    except OSError:                                                 # Windows without Developer Mode
        pytest.skip("this account cannot make a symlink: the dangling-link half is not run")
    assert not (root / "notes.txt").exists() and os.path.lexists(root / "notes.txt")
    taken = safe_destination(tmp_path, _entry("/notes.txt"), set())
    assert taken.name != "notes.txt"


def test_each_files_progress_line_keeps_its_own_number_after_a_rename(tmp_path, capsys):
    """The engineering review's D-706: the rename notes' loop reused n, so after a file with two rename reasons, its
    progress line said [2/3] (the reasons counted) where it was the third file."""
    import zipfile

    archive = tmp_path / "names.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("1.txt", "x")
        z.writestr("a_b.txt", "first")
        z.writestr("a\x7fb.txt", "second")         # the third: two reasons (a control character, then the clash)
    cli.main(["cp", "-o", str(tmp_path / "out"), "-r", str(archive), "/"])
    progress = [line for line in capsys.readouterr().err.splitlines() if "sha256=" in line and "/3]" in line]
    assert [line.split("]")[0].split("[")[-1] for line in progress] == ["1/3", "2/3", "3/3"], progress


def test_info_on_a_disk_of_no_bytes_with_a_page_list(monkeypatch, capsys):
    """The engineering review's D-710: info gave the written share as 100 * used / disk.size whenever the disk has a
    page list, so a 0-byte sparse or page-blob disk raised ZeroDivisionError (exit 2). The share is left out then."""
    import types

    import io

    class Empty(io.BytesIO):
        size, allocated, cache_path, stats = 0, [], None, ""
    disk = Empty(b"")
    monkeypatch.setattr(cli, "Session", lambda args, need_volume=False: types.SimpleNamespace(
        disk=disk, source="https://acct.blob.core.windows.net/c/empty.vhd", close=lambda: None))
    monkeypatch.setattr(cli, "image_format", lambda d: None)
    monkeypatch.setattr(cli, "read_footer", lambda d: None)
    cli.cmd_info(types.SimpleNamespace(disk="empty"))
    out = capsys.readouterr().out
    assert "written:  0.00 GiB in 0 page ranges" in out and "%" not in out.split("written:")[1].splitlines()[0]


def test_output_is_written_whole_or_an_earlier_file_kept(env, capsys, fat_image, tmp_path):
    """The engineering review's D-704: -o OUTPUT was opened, and so emptied, before the command ran, so a command that
    failed left an earlier OUTPUT empty. It is written beside OUTPUT and put in its place when the command ends."""
    run(capsys, "add", "t", str(fat_image))
    out = tmp_path / "listing.txt"
    out.write_text("an earlier listing\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        cli.main(["ls", "-o", str(out), "t", "/no/such/folder"])
    assert out.read_text(encoding="utf-8") == "an earlier listing\n" and not (tmp_path / "listing.txt.partial").exists()
    cli.main(["ls", "-o", str(out), "t", "/"])
    assert "Windows" in out.read_text(encoding="utf-8") and not (tmp_path / "listing.txt.partial").exists()
    capsys.readouterr()


def test_a_written_path_equal_to_its_default_is_not_given_a_leftover():
    """The engineering review's D-704: before Python 3.12, take_left_over_positionals gave a leftover value to any
    optional positional whose value equalled its default, so `ls DISK / extra` read extra in place of the written
    /. The parser tells a written value from its default (_NotGiven), and only the unwritten take leftovers."""
    parser = cli.build_parser()
    written = parser.parse_known_args(["ls", "t", "/"])[0]
    assert written.path == "/" and not cli.take_left_over_positionals(parser, written, ["extra"], unset=set())
    unwritten = parser.parse_known_args(["ls", "t"])[0]
    assert cli.take_left_over_positionals(parser, unwritten, ["/Windows"], unset={"path"})
    assert unwritten.path == "/Windows"
    # the stand-in defaults never reach a command, and the parser's own defaults are put back
    assert parser.parse_args(["ls", "t"]).path == "/"
    ls = next(a for a in cli._command_parser(parser, written)._actions if a.dest == "path")
    assert ls.default == "/"


def test_collect_asks_for_the_seal_only_when_it_writes_a_manifest(env, capsys, fat_image, monkeypatch, tmp_path):
    """The engineering review's D-702: cmd_collect called _seal_begin (the passphrase prompt, the timestamp service
    check) before its --list and --dry-run branches, which write nothing to seal. Only a real collection asks."""
    asked = []
    monkeypatch.setattr(cli, "_seal_begin", lambda args: asked.append(args.dry_run) or None)
    monkeypatch.setattr(cli, "_seal_end", lambda args, passphrase, manifest: None)
    run(capsys, "add", "t", str(fat_image))
    cli.main(["collect", "--list", "--seal"])
    cli.main(["collect", "t", "--dry-run", "--seal"])
    assert asked == []
    cli.main(["collect", "t", "-o", str(tmp_path / "out"), "--seal"])
    assert asked == [False]
    capsys.readouterr()
