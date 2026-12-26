"""The manifest a case's record names is the one the export wrote (the Daybreak review, 2026-12-25): its hash was taken
by the output folder's path as the job ended, so a folder put there in between had its own manifest recorded."""

import csv
import hashlib
import json
import shutil
import sys
import time
from pathlib import Path

import pytest

from cdexp import blob, carve, case, casereport, cli, files, outdir
from test_export_identity import disk  # noqa: F401 (fixture)
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)
from test_not_whole import _ended

swaps = pytest.mark.skipif(sys.platform == "win32", reason="Windows refuses to rename a folder held open: test_winat.py")
CARVED = {"f0000001.jpg": b"first carved", "f0000002.png": b"second carved file"}


@pytest.fixture
def photorec(monkeypatch):
    """A stand-in for PhotoRec, which writes two files and its report as PhotoRec does."""
    def ran(argv, cwd, stop, log, watch=None):
        folder = cwd / "carved.1"
        folder.mkdir()
        listed = ""
        for n, (name, data) in enumerate(CARVED.items()):
            (folder / name).write_bytes(data)
            listed += (f"<fileobject><filename>{name}</filename><filesize>{len(data)}</filesize><byte_runs>"
                       f"<byte_run offset='0' img_offset='{n * 512}' len='512'/></byte_runs></fileobject>")
        (folder / "report.xml").write_text(f"<dfxml>{listed}</dfxml>", encoding="utf-8")
        return 0, ""

    monkeypatch.setattr(carve, "photorec", lambda path=None: "photorec")
    monkeypatch.setattr(carve, "version", lambda program: "7.2")
    monkeypatch.setattr(carve, "run_photorec", ran)


def _swap_before_the_summary(monkeypatch, out, moved) -> list:
    """As the export ends, after its last look at the folder and before its manifest is hashed: the folder is renamed,
    and one put at its path with files of its own and a manifest that is true of them."""
    real, decoy = case.manifest_summary, []

    def summary(path, *args, **kwargs):
        out.rename(moved)
        shutil.copytree(moved, out)
        with open(out / "cdexp-manifest.csv", encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        for row in rows:
            data = b"planted " + row["output"].encode()
            (out / row["output"]).write_bytes(data)
            row.update(size=len(data), sha256=hashlib.sha256(data).hexdigest(), sha384=hashlib.sha384(data).hexdigest())
        with open(out / "cdexp-manifest.csv", "w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
        decoy.append(_sha(out / "cdexp-manifest.csv"))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(case, "manifest_summary", summary)
    return decoy


def _sha(path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _carve(server, out) -> dict:  # noqa: F811
    body = {"out": str(out), "types": "jpg,png", "output_identity": outdir.identity_of(out)}
    return server.wait_job(server.json("POST", "/api/disks/t/analysis/carve", body, expect=202)["job"]["id"])


def _export(server, label, rows, out) -> dict:  # noqa: F811
    body = {"paths": [r["path"] for r in rows[:2]], "output": str(out), "output_identity": outdir.identity_of(out)}
    return server.wait_job(server.json("POST", vol_url("t", label, "export"), body, expect=202)["job"]["id"])


@swaps
@pytest.mark.parametrize("kind", ["export", "carve"])
def test_a_folder_put_at_the_path_as_the_export_ends_is_not_recorded(server, env, disk, photorec, monkeypatch, kind):  # noqa: F811
    label, rows = disk
    out, moved = env / "out", env / "moved"
    out.mkdir()
    identity = outdir.identity_of(out)
    case.open_case(cli.CONFIG, env / "case", "n", "auth")
    decoy = _swap_before_the_summary(monkeypatch, out, moved)
    done = _carve(server, out) if kind == "carve" else _export(server, label, rows, out)
    assert done["status"] == "done" and decoy, done
    recorded, = _ended(env / "case", "analysis" if kind == "carve" else "export")["exports"]
    assert recorded["manifest_sha256"] == _sha(moved / "cdexp-manifest.csv") != decoy[0]
    assert recorded["manifest_size"] == (moved / "cdexp-manifest.csv").stat().st_size and recorded["rows_added"] == 2
    assert recorded["folder"] == identity and recorded["path_names_it"] is False
    # the draft: the decoy's files do match the decoy's rows, and that certifies nothing
    data = casereport.draft(env / "case")
    checked, = data["exports"]
    assert checked["untied"] and not checked["complete"] and checked["copies_checked"] == 0, checked
    text = casereport.markdown(data)
    assert "not shown to be the manifest recorded" in text and "files are in the folder that was checked" in text
    # put back, the recorded folder is checked in full
    shutil.rmtree(out)
    moved.rename(out)
    checked, = casereport.draft(env / "case")["exports"]
    assert checked["complete"] and checked["copies_matching"] == checked["copies_checked"] == 2


@pytest.mark.parametrize("of", ["disk", "volume"])
def test_a_carves_manifest_names_only_its_own_disks_sources(server, env, disk, photorec, monkeypatch, of):  # noqa: F811
    """A carve's rows named every source without a strong version marker that the GUI had open, though its files came from
    one disk. The carved disk's own is still named, and only that."""
    monkeypatch.setitem(blob.NOT_PINNED, "https://elsewhere.example/other.vhd", {(blob.UNVERSIONED, True)})
    route = "/api/disks/t/analysis/carve" if of == "disk" else vol_url("t", disk[0], "analysis/carve")
    for name, own in (("none", []), ("own", ["https://own.example/this.vhd: unversioned"])):
        monkeypatch.setattr(blob, "disk_lines", lambda found, own=own: own)
        out = env / name
        out.mkdir()
        done = server.wait_job(server.json("POST", route, {"out": str(out), "types": "jpg,png"}, expect=202)["job"]["id"])
        assert done["status"] == "done", done
        text = (out / "cdexp-manifest.csv").read_text(encoding="utf-8")
        assert "elsewhere.example" not in text and text.count("source https://own.example/this.vhd") == 2 * len(own)
    assert any("elsewhere.example" in line for line in blob.not_pinned_lines())     # the process does have it


def test_a_carve_into_a_held_folder_names_its_files_below_it(server, env, disk, photorec):  # noqa: F811
    out = env / "out"
    out.mkdir()
    done = _carve(server, out)
    assert done["status"] == "done", done
    identity = outdir.identity_of(out)
    assert done["output_identity"] == identity and done["output_path_names_it"] is True
    with open(out / "cdexp-manifest.csv", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    assert [r["output"] for r in rows] == [f"carved.1/{name}" for name in CARVED]
    for row, data in zip(rows, CARVED.values()):
        assert (out / row["output"]).read_bytes() == data
        assert row["notes"].endswith(f"{files.HELD_OUTPUT}, device {identity['device']} inode {identity['inode']}")


def test_a_carve_stopped_part_way_records_the_rows_it_wrote(server, env, disk, photorec, monkeypatch):  # noqa: F811
    case.open_case(cli.CONFIG, env / "case", "n", "auth")
    real = carve.hash_file

    def hashed(path):
        if path.name == "f0000002.png":
            raise carve.CarveError("the second file could not be read")
        return real(path)

    monkeypatch.setattr(carve, "hash_file", hashed)
    out = env / "out"
    out.mkdir()
    assert _carve(server, out)["status"] == "error"
    recorded, = _ended(env / "case", "analysis")["exports"]
    assert recorded["rows_added"] == 1 and recorded["manifest_sha256"] == _sha(out / "cdexp-manifest.csv")
    checked, = casereport.draft(env / "case")["exports"]
    assert checked["copies_matching"] == checked["copies_checked"] == 1


@swaps
def test_a_carve_whose_path_names_another_folder_by_its_end_says_so(server, env, disk, photorec, monkeypatch):  # noqa: F811
    out, moved = env / "out", env / "moved"
    out.mkdir()
    real, swapped = carve.hash_file, []

    def hashed(path):
        if not swapped:
            out.rename(moved)
            out.mkdir()
            swapped.append(True)
        return real(path)

    monkeypatch.setattr(carve, "hash_file", hashed)
    done = _carve(server, out)
    assert done["status"] == "done" and done["output_path_names_it"] is False
    assert "NO LONGER NAMES THE OUTPUT FOLDER" in json.dumps(done)
    assert list(out.iterdir()) == [] and (moved / "carved.1" / "f0000002.png").exists()


def test_a_draft_tells_added_rows_from_another_manifest(server, env, disk):  # noqa: F811
    label, rows = disk
    out = env / "out"
    out.mkdir()
    case.open_case(cli.CONFIG, env / "case", "n", "auth")
    _export(server, label, rows, out)
    _ended(env / "case", "export")
    manifest = out / "cdexp-manifest.csv"
    whole = manifest.read_bytes()
    # a row added by no recorded export, true of a file that is there: it is said, and certified by nothing
    manifest.write_bytes(whole + whole.splitlines(keepends=True)[1])
    data = casereport.draft(env / "case")
    checked, = data["exports"]
    assert checked["manifest_unchanged"] is False and checked["complete"]
    assert (checked["copies_checked"], checked["rows_unrecorded"], data["copies"]["unrecorded"]) == (2, 1, 1)
    assert "1 manifest row(s) were added by no export in this record" in casereport.warnings(data)[0]
    assert "**1 after them that no export in this record added" in casereport.markdown(data)
    for changed in (whole.replace(b"hello.txt", b"jello.txt", 1), whole[:-20]):    # edited; cut short
        assert changed != whole
        manifest.write_bytes(changed)
        checked, = casereport.draft(env / "case")["exports"]
        assert checked["untied"] and not checked["complete"] and checked["copies_checked"] == 0
    # a later export to the same path, sound itself, does not hide the one before it
    manifest.unlink()
    _export(server, label, rows, out)
    for _ in range(600):
        data = casereport.draft(env / "case")
        if len(data["exports"]) == 2:
            break
        time.sleep(0.05)
    assert [x["complete"] for x in data["exports"]] == [False, True] and data["copies"]["untied"] == 1
    assert "the manifest of 1 export(s) is not shown to be the one recorded" in casereport.warnings(data)[0]


def test_the_rows_of_every_recorded_export_into_a_folder_are_checked(server, env, disk):  # noqa: F811
    label, rows = disk
    out = env / "out"
    out.mkdir()
    case.open_case(cli.CONFIG, env / "case", "n", "auth")
    for n in (1, 2):
        _export(server, label, rows, out)
        for _ in range(600):
            data = casereport.draft(env / "case")
            if len(data["exports"]) == n:
                break
            time.sleep(0.05)
    assert [(x["copies_checked"], x["rows_unrecorded"], x["manifest_unchanged"]) for x in data["exports"]] == \
        [(4, 0, False), (4, 0, True)]
    assert data["copies"]["copies"] == 4 and data["copies"]["untied"] == data["copies"]["unrecorded"] == \
        data["copies"]["unaccounted"] == 0


def _recorded(folder, data=b"source-A"):
    """(an export's record, its manifest, the bytes of one that is as long and true of other contents)."""
    folder.mkdir()

    def manifest(contents):
        return ("source,volume,path,size,sha256,sha384,output,notes\n"
                f"web01,0,/copy.bin,{len(contents)},{hashlib.sha256(contents).hexdigest()},"
                f"{hashlib.sha384(contents).hexdigest()},copy.bin,\n").encode()
    (folder / "copy.bin").write_bytes(data)
    path = folder / "cdexp-manifest.csv"
    path.write_bytes(manifest(data))
    return case.manifest_summary(path, 1), path, manifest(b"plantedB")


def _after_the_first_hash(monkeypatch, does):
    real, done = casereport._sha256, []

    def hashed(*args, **kwargs):
        found = real(*args, **kwargs)
        if not done:
            done.append(does())
        return found
    monkeypatch.setattr(casereport, "_sha256", hashed)
    return done


@swaps
def test_a_folder_put_there_while_the_report_is_made_is_not_the_one_certified(tmp_path, monkeypatch):
    """The manifest was hashed by its path and opened again to be read (Codex's review of 0d344ab0, 2026-12-25)."""
    record, path, other = _recorded(tmp_path / "out")

    def swap():
        path.parent.rename(tmp_path / "moved")
        path.parent.mkdir()
        path.write_bytes(other)
        (path.parent / "copy.bin").write_bytes(b"plantedB")
        return True
    done = _after_the_first_hash(monkeypatch, swap)
    checked = casereport._check_export(record, tmp_path)
    assert done and checked["complete"] and checked["rows"][0]["sha256"] == hashlib.sha256(b"source-A").hexdigest()
    assert (checked["copies_checked"], checked["copies_matching"]) == (1, 1)        # the held folder's own
    again = casereport._check_export(record, tmp_path)                              # and from then on, not this one
    assert again["untied"] and not again["rows"] and not again["copies_checked"]


def test_a_manifest_written_over_while_the_report_is_made_certifies_nothing(tmp_path, monkeypatch):
    """In place, so that the open file is the same one."""
    record, path, other = _recorded(tmp_path / "out")

    def edit():
        with open(path, "r+b") as fh:
            fh.write(other)
        (path.parent / "copy.bin").write_bytes(b"plantedB")
        return True
    done = _after_the_first_hash(monkeypatch, edit)
    checked = casereport._check_export(record, tmp_path)
    assert done and checked["untied"] and not checked["complete"] and not checked["manifest_unchanged"]
    assert "changed while it was checked" in checked["problem"]
    assert not checked["rows"] and not checked["copies_checked"] and not checked["rows_total"]


def test_a_draft_reads_each_manifest_through_one_open_file(tmp_path, monkeypatch):
    """Its coverage, the hash of each export in it, and its rows; rows edited after that make no copy certified."""
    record, path, _ = _recorded(tmp_path / "out")
    made, real = [], casereport._Manifest

    class Counted(real):
        def __init__(self, path):
            made.append(path)
            super().__init__(path)
    monkeypatch.setattr(casereport, "_Manifest", Counted)
    directory = tmp_path / "case"
    directory.mkdir()
    for n in range(3):
        case.append(directory, {"event": "command", "command": "cp", "exports": [record], "at": f"2026-12-25T00:00:0{n}Z"})
    data = casereport.draft(directory)
    assert made == [path] and [x["copies_matching"] for x in data["exports"]] == [1, 1, 1]


def test_a_copy_is_read_below_the_held_folder_and_never_through_a_link(tmp_path):
    record, path, _ = _recorded(tmp_path / "out")
    copy = path.parent / "copy.bin"
    linked = tmp_path / "link"
    try:
        linked.symlink_to(path.parent, target_is_directory=True)
    except OSError:
        pytest.skip("links cannot be made here")
    # the folder named through a link is that folder: an output folder can be a link to another drive
    assert casereport._check_export(dict(record, manifest=str(linked / path.name)), tmp_path)["copies_matching"] == 1
    copy.rename(tmp_path / "elsewhere.bin")
    copy.symlink_to(tmp_path / "elsewhere.bin")
    checked = casereport._check_export(record, tmp_path)
    assert (checked["copies_unreadable"], checked["copies_matching"], checked["copies_missing"]) == (1, 0, 0)


def test_a_copy_that_is_there_and_cannot_be_read_is_not_said_to_be_missing(tmp_path, monkeypatch):
    """Windows x64, 2026-12-25: a copy that another program held was "not found"."""
    record, path, _ = _recorded(tmp_path / "out")
    directory = tmp_path / "case"
    directory.mkdir()
    case.append(directory, {"event": "command", "command": "cp", "exports": [record], "at": "2026-12-25T00:00:00Z"})
    real = outdir.OutputDir.open_read

    def held(self, parts):
        if list(parts) == ["copy.bin"]:
            raise PermissionError(13, "held by another program")
        return real(self, parts)
    with monkeypatch.context() as patched:
        patched.setattr(outdir.OutputDir, "open_read", held)
        data = casereport.draft(directory)
    found, text = data["exports"][0], casereport.markdown(data)
    assert (found["copies_checked"], found["copies_unreadable"], found["copies_missing"]) == (1, 1, 0)
    assert found["rows"][0]["copy"] == "unreadable"
    assert ", 1 there but not read." in text and "there, but **not read**" in text and "not found" not in text
    (path.parent / "copy.bin").unlink()
    data = casereport.draft(directory)
    assert (data["exports"][0]["copies_missing"], data["exports"][0]["copies_unreadable"]) == (1, 0)
    assert ", 1 not found." in casereport.markdown(data)


@pytest.fixture
def read_only():
    """Makes a folder one this account may read and not write in, until the test ends."""
    undo = []

    def made(folder):
        if sys.platform == "win32":
            import os
            import subprocess

            def icacls(*args):
                subprocess.run(["icacls", str(folder), *args], check=True, capture_output=True)

            who = f"{os.environ['USERDOMAIN']}\\{os.environ['USERNAME']}"
            undo.append(lambda: icacls("/reset"))
            # OWNER RIGHTS, SYSTEM and Administrators: on Windows 11 build 26200 a new folder has their entries as its own,
            # not as inherited ones, so /inheritance:r left the owner every right (ASUS, 2026-12-26)
            icacls("/inheritance:r", "/remove:g", "*S-1-3-4", "*S-1-5-18", "*S-1-5-32-544", "/grant:r", f"{who}:(OI)(CI)RX")
            with pytest.raises(PermissionError):
                (folder / "new").write_bytes(b"")
        else:
            undo.append(lambda: folder.chmod(0o700))
            folder.chmod(0o500)
    yield made
    for does in undo:
        does()


def test_an_export_made_read_only_is_checked_all_the_same(tmp_path, monkeypatch, read_only):
    """RTX, Windows ARM64, 2026-12-25: the folder was opened with the right to add files to it, so the manifest of an
    export this account may only read was "not found or not readable now"."""
    record, path, _ = _recorded(tmp_path / "out")
    below = path.parent / "below"
    below.mkdir()
    (path.parent / "copy.bin").rename(below / "copy.bin")
    path.write_bytes(path.read_bytes().replace(b",copy.bin,", b",out/below/copy.bin,"))
    record = case.manifest_summary(path, 1)
    asked = []
    for name in ("open_root", "open_dir_at"):
        module = outdir._Posix if sys.platform != "win32" else __import__("cdexp.winat", fromlist=["winat"])
        real = getattr(module, name)

        def opened(*args, _real=real, **kwargs):
            asked.append((*args, *kwargs.values())[-1])
            return _real(*args, **kwargs)
        monkeypatch.setattr(module, name, opened)
    read_only(path.parent)
    assert casereport._check_export(record, tmp_path)["copies_matching"] == 1
    assert len(asked) >= 2 and not any(asked)           # the folder, and the one in it: neither to be written in


def test_a_folder_that_is_read_is_opened_without_the_right_to_add_to_it():
    winat = pytest.importorskip("cdexp.winat")
    adds = winat.FILE_ADD_FILE | winat.FILE_ADD_SUBDIRECTORY
    assert not winat.DIR_READ & adds and winat.DIR_ACCESS == winat.DIR_READ | adds
    assert winat.DIR_READ & winat.FILE_LIST_DIRECTORY   # without it and FILE_TRAVERSE Windows lets the held folder be renamed


def test_rows_put_in_before_a_recorded_export_are_said(server, env, disk):  # noqa: F811
    label, rows = disk
    out = env / "out"
    out.mkdir()
    _export(server, label, rows, out)                   # no case is open: this record knows nothing of these two rows
    case.open_case(cli.CONFIG, env / "case", "n", "auth")
    _export(server, label, rows, out)
    _ended(env / "case", "export")
    data = casereport.draft(env / "case")
    assert (data["exports"][0]["rows_total"], data["copies"]["unaccounted"]) == (4, 2)
    assert "2 more manifest row(s) are listed than the exports in this record added" in casereport.warnings(data)[0]
    assert "**2 more than the exports in this record added" in casereport.markdown(data)


def test_an_export_whose_manifest_was_replaced_accounts_for_no_row_of_the_new_one(server, env, disk):  # noqa: F811
    label, rows = disk
    out = env / "out"
    out.mkdir()
    case.open_case(cli.CONFIG, env / "case", "n", "auth")
    _export(server, label, rows, out)
    _ended(env / "case", "export")
    manifest = out / "cdexp-manifest.csv"
    head, *lines = manifest.read_bytes().splitlines(keepends=True)
    manifest.write_bytes(head + b"".join(reversed(lines)))          # as many rows as were recorded, and not those
    _export(server, label, rows, out)
    for _ in range(600):
        data = casereport.draft(env / "case")
        if len(data["exports"]) == 2:
            break
        time.sleep(0.05)
    assert [bool(x.get("untied")) for x in data["exports"]] == [True, False]
    assert data["copies"]["unaccounted"] == 2


def test_a_manifest_that_could_not_be_hashed_ties_no_file_to_its_export(server, env, disk, monkeypatch):  # noqa: F811
    label, rows = disk
    out = env / "out"
    out.mkdir()
    case.open_case(cli.CONFIG, env / "case", "n", "auth")

    def unread(self, parts):
        raise PermissionError(13, "in use")

    with monkeypatch.context() as patch:        # the report, which reads through a held folder too, can read it again
        patch.setattr(outdir.OutputDir, "open_read", unread)
        patch.setattr(outdir.OutputDir, "head", lambda self, parts, limit=0: None)     # its header is read for appending
        _export(server, label, rows, out)
    recorded, = _ended(env / "case", "export")["exports"]
    assert recorded["manifest_sha256"] is None and recorded["manifest_size"] is None and recorded["rows_added"] == 2
    data = casereport.draft(env / "case")
    assert data["exports"][0]["untied"] and data["exports"][0]["copies_checked"] == 0 and data["copies"]["untied"] == 1


def _folder(tmp_path, name, copies):
    """An export's record and folder: one copy for each letter, r (read), m (not there), u (there, not readable) or d
    (another than the manifest says)."""
    folder = tmp_path / name
    folder.mkdir()
    rows = [",".join(["output", "size", "sha256", "notes"])]
    for number, kind in enumerate(copies):
        data = f"{name} {number}".encode()
        rows.append(f"{kind}{number}.bin,{len(data)},{hashlib.sha256(data).hexdigest()},")
        if kind != "m":
            (folder / f"{kind}{number}.bin").write_bytes(b"other" if kind == "d" else data)
    text = ("\n".join(rows) + "\n").encode()
    (folder / "cdexp-manifest.csv").write_bytes(text)
    return {"manifest": str(folder / "cdexp-manifest.csv"), "manifest_sha256": hashlib.sha256(text).hexdigest(),
            "manifest_size": len(text), "rows_added": len(copies)}


@pytest.mark.parametrize("folders, sentence, warned", [
    (["r"], "each copy (1 in all) was then hashed again for this draft, as the table shows.", None),
    (["rd"], "each copy (2 in all) was then hashed again for this draft, as the table shows.", None),
    (["u"], "0 of the 1 copies were then hashed again for this draft, as the table shows; the others were not "
            "(1 there but not read), and this draft does not certify them.", "1 of the 1 copies listed were not hashed"),
    (["m"], "0 of the 1 copies were then hashed again for this draft, as the table shows; the others were not "
            "(1 not found), and this draft does not certify them.", "1 of the 1 copies listed were not hashed"),
    (["rr", "rmu"], "3 of the 5 copies were then hashed again for this draft, as the table shows; the others were not "
                    "(1 not found and 1 there but not read), and this draft does not certify them.",
     "2 of the 5 copies listed were not hashed again (1 not found and 1 there but not read), and are not certified"),
    (["r!", "ru"], "1 of the 2 copies of the other export(s) were then hashed again for this draft, as the table shows; "
                   "the others were not (1 there but not read), and this draft does not certify them; 1 of 2 export(s) "
                   "could not be checked in full, and their copies are not certified by this draft.", "1 of the 2 copies"),
    (["r!"], "no copy is certified; 1 of 1 export(s) could not be checked in full, and their copies are not certified "
             "by this draft.", None),
], ids=["read", "differs", "unreadable", "missing", "mixed", "mixed-and-untied", "untied"])
def test_a_draft_says_hashed_only_of_the_copies_that_were(tmp_path, monkeypatch, folders, sentence, warned):
    """Codex's review of 689d20c7 (2026-12-26): with a copy that could not be read, the statement to be signed still said
    that each copy was hashed again."""
    directory = tmp_path / "case"
    directory.mkdir()
    for number, copies in enumerate(folders):
        record = _folder(tmp_path, f"out{number}", copies.rstrip("!"))
        if copies.endswith("!"):                # edited since
            Path(record["manifest"]).write_bytes(b"x" + Path(record["manifest"]).read_bytes()[1:])
        case.append(directory, {"event": "command", "command": "cp", "exports": [record], "at": "2026-12-25T00:00:00Z"})
    real = outdir.OutputDir.open_read

    def held(self, parts):
        if parts[-1].startswith("u"):
            raise PermissionError(13, "held by another program")
        return real(self, parts)
    monkeypatch.setattr(outdir.OutputDir, "open_read", held)
    data = casereport.draft(directory)
    text = casereport.markdown(data)
    assert sentence in text and ("each copy (" in text) == sentence.startswith("each copy")
    said = [w for w in casereport.warnings(data) if "not hashed again" in w]
    assert (len(said) == 1 and warned in said[0]) if warned else not said


def test_copies_of_one_folder_are_counted_once_in_the_statement(tmp_path):
    """Each export into a folder lists all the rows so far."""
    one, two = ({"manifest": "m", "complete": True, "copies_checked": n, "copies_missing": 0, "copies_unreadable": 0}
                for n in (1, 3))
    assert "each copy (3 in all)" in casereport._rehash_sentence([one, two])
