"""Copies that are not the whole file they were copied from (files.not_whole): the export manifest's column, and what
repeats or checks its rows: the case report's draft, the seal, the examination record, the GUI. And the copies that are
whole, which never get the mark."""

import csv
import gzip
import hashlib
import http.client
import json
import lzma
import struct
import time
from pathlib import Path

import pytest

from cdexp import case, casereport, cli, files, seal
import fixturecopy
from test_allocation import FILE, patch_record
from test_archive_forms import END, _lines, _tar, case_lines
from test_gui import env, server, vol_url  # noqa: F401  (fixtures)

FIX = Path(__file__).parent / "fixtures"
CUT = ("cut short after 3464 bytes: only 3464 of its 16527 bytes are here: the archive ends inside it")
CUT_NOTE = f"CUT SHORT, not the whole file: the size and the hashes are of the 3464 bytes that are there ({CUT})"
USED = "deleted: 2 of its 5 cluster(s) are in use again, so the copy most likely holds a later file's bytes"
LOST = "8192 of its 16384 bytes are in no node left (garbage collection erased them) and read as zeros: bytes 0-8191"
UNKNOWN = files.recovery_said(files.RECOVERY_UNKNOWN)
UNKNOWN_BEFORE = "deleted: whether its clusters are in use again is not known, so the copy may hold a later file's bytes"
# what the notes of a whole copy can say
WHOLE_NOTES = ("", "EFS-encrypted: contents are ciphertext", "decompressed from WOF (XPRESS4K)", "source a.img not pinned",
               f"{files.HELD_OUTPUT}, device 1 inode 2", "carved by PhotoRec from volume 0, disk bytes 512-1023",
               "bytes from 4096 on read as zeros: past the file's valid data length")


@pytest.fixture
def ntfs(env):  # noqa: F811
    path = env / "meta.img"
    with gzip.open(FIX / "ntfs-meta.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


def _delete(raw):
    struct.pack_into("<H", raw, 0x16, struct.unpack_from("<H", raw, 0x16)[0] & ~1)


@pytest.fixture
def cut_tar(env):  # noqa: F811
    path = env / "cut.tar"
    path.write_bytes((_tar(b"a.txt", b"whole") + _tar(b"b.txt", _lines(900)))[:5000])
    return path


def _rows(folder) -> list[dict]:
    with open(folder / "cdexp-manifest.csv", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def _manifest(folder: Path, rows, columns=files.MANIFEST_COLUMNS) -> Path:
    """A manifest of `rows` ({column: value}), each with its copy beside it, so that every hash matches."""
    folder.mkdir()
    with open(folder / "cdexp-manifest.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for n, row in enumerate(rows):
            data = b"copy %d" % n
            (folder / f"{n}.txt").write_bytes(data)
            writer.writerow({"path": f"/{n}.txt", "output": f"{n}.txt", "deleted": "0",
                             "sha256": hashlib.sha256(data).hexdigest(), "sha384": hashlib.sha384(data).hexdigest(),
                             **row})
    return folder / "cdexp-manifest.csv"


def _row_count(manifest) -> int:
    try:
        with open(manifest, encoding="utf-8", newline="") as f:
            return sum(1 for _ in csv.DictReader(f))
    except (OSError, ValueError, csv.Error):
        return 1


def _drafted(folder: Path, *manifests) -> dict:
    """The draft of a case whose record names these manifests, one export each."""
    case.open_case(cli.CONFIG, folder, "n", "auth")
    start = case.record_gui_start(cli.CONFIG, "POST export", "d", "0", {}, lambda m: None)
    case.record_gui_job_end(cli.CONFIG, start, "1", "export", "done", "Exported", 1.0, 2.0, lambda m: None,
                            exports=[case.manifest_summary(m, _row_count(m)) for m in manifests])
    return casereport.draft(folder)


# The rule

@pytest.mark.parametrize("note", [CUT_NOTE, USED, LOST])
def test_an_older_manifests_notes_tell_a_copy_that_is_not_whole(note):
    for before in ("", "renamed; "):
        for row in ({"notes": before + note}, {"notes": before + note, "not_whole": None}):     # None: a short row
            assert files.not_whole(row) == note
    assert files.not_whole({"notes": f"{CUT_NOTE}; {USED}"}) == f"{CUT_NOTE}; {USED}"


def test_the_column_decides_where_a_row_has_it():
    assert files.not_whole({"notes": CUT_NOTE, "not_whole": ""}) == ""
    assert files.not_whole({"notes": "", "not_whole": CUT}) == CUT


@pytest.mark.parametrize("note", WHOLE_NOTES + (UNKNOWN, f"renamed: the name was 'x {CUT_NOTE}'"))
def test_a_whole_copys_notes_are_not_taken_for_the_mark(note):
    assert files.not_whole({"notes": note}) == files.not_whole({"notes": note, "not_whole": None}) == ""


def test_the_words_of_every_reason_written_today_are_in_the_shared_list(env):  # noqa: F811
    """A manifest an older build began has no column, whichever build adds the row: its notes must still tell."""
    (env / "old").mkdir()
    old = env / "old" / "cdexp-manifest.csv"
    old.write_text(",".join(files.MANIFEST_COLUMNS[:-1]) + "\r\n", encoding="utf-8")
    handle, write_row = files.open_manifest(old)
    with handle:
        row = dict.fromkeys(files.ROW_COLUMNS, "")
        assert write_row([row[c] for c in files.ROW_COLUMNS], recovery=(5, 2)) == USED
        row["notes"] = CUT_NOTE
        assert write_row([row[c] for c in files.ROW_COLUMNS], not_whole=CUT) == CUT
    first, second = _rows(env / "old")
    assert "not_whole" not in first and None not in first           # its columns are kept
    assert (files.not_whole(first), files.not_whole(second)) == (USED, CUT_NOTE)


def test_what_is_not_known_is_told_apart():
    copy = {"deleted": "1", "output": "a", "notes": ""}
    assert files.not_known_whole({**copy, "clusters": "unknown", "not_whole": ""})
    for said in (UNKNOWN, UNKNOWN_BEFORE):                      # this build's words, and those of the one before
        assert files.not_known_whole({**copy, "notes": said}).startswith("deleted: whether its clusters")
    assert "does not say" in files.not_known_whole(copy)
    assert not files.not_known_whole({**copy, "clusters": "5", "clusters_in_use": "0", "not_whole": ""})
    assert not files.not_known_whole({**copy, "clusters": "", "not_whole": ""})
    assert not files.not_known_whole({**copy, "deleted": "0"})
    assert not files.not_known_whole({**copy, "output": ""})                        # NOT EXPORTED: no copy
    assert not files.not_known_whole({**copy, "clusters": "unknown", "not_whole": LOST})


# Real exports: a mixed one, and whole ones

def test_a_mixed_export_marks_the_cut_member_only(env, cut_tar, capsys):  # noqa: F811
    cli.main(["cp", str(cut_tar), "/", "-r", "-o", str(env / "out")])
    whole, cut = _rows(env / "out")
    assert whole["not_whole"] == "" and cut["not_whole"] == CUT
    assert cut["notes"].startswith(CUT_NOTE + "; 1 problem noted when the volume was indexed")
    assert "warning: 1 of them not the whole file(s) copied from" in capsys.readouterr().err


def test_a_deleted_files_clusters_in_use_again_are_a_reason(env, ntfs, capsys):  # noqa: F811
    cli.main(["cp", str(ntfs), f"@{FILE}", "-o", str(env / "live")])
    assert "not the whole file" not in capsys.readouterr().err
    patch_record(ntfs, FILE, _delete)
    cli.main(["cp", str(ntfs), f"@{FILE}", "--deleted", "-o", str(env / "gone")])
    assert "warning: 1 of them not the whole file(s) copied from" in capsys.readouterr().err
    (live,), (gone,) = _rows(env / "live"), _rows(env / "gone")
    assert live["not_whole"] == "" and gone["not_whole"] in gone["notes"] and "in use again" in gone["not_whole"]


def test_bytes_a_flash_no_longer_holds_are_a_reason_and_a_recovered_whole_file_is_not_marked(env, capsys):  # noqa: F811
    for name in ("jffs2-gc", "jffs2-deleted"):
        (env / f"{name}.img").write_bytes(lzma.decompress((FIX / f"{name}.img.xz").read_bytes()))
        cli.main(["cp", str(env / f"{name}.img"), "/", "-r", "--deleted", "-o", str(env / name)])
    marked = [r for r in _rows(env / "jffs2-gc") if r["not_whole"]]
    want = json.loads((FIX / "jffs2-gc.json").read_text(encoding="utf-8"))["deleted"]
    row, = marked
    assert row["path"] == f"/(inode {want['inode']})" and row["deleted"] == "1"
    assert "are in no node left" in row["not_whole"] and row["not_whole"] in row["notes"]
    assert files.not_whole({**row, "not_whole": None}) == row["not_whole"]
    want = json.loads((FIX / "jffs2-deleted.json").read_text(encoding="utf-8"))["deleted"]
    whole = {r["path"]: r for r in _rows(env / "jffs2-deleted") if r["deleted"] == "1"}
    for path, was in want.items():
        assert whole[path]["sha256"] == was["sha256"] and whole[path]["not_whole"] == "", path


def test_whole_copies_never_get_the_mark(env, ntfs):  # noqa: F811
    """Every file and alternate stream of the NTFS fixture, and a file with a hole of its own (ext4, sparse) and one
    whose zeros its copy keeps as holes."""
    cli.main(["cp", str(ntfs), "/", "-r", "-o", str(env / "out")])
    rows = _rows(env / "out")
    assert len(rows) > 10 and any(r["path"].count(":") for r in rows)
    zeros = env / "zeros.tar"
    zeros.write_bytes(_tar(b"holes.bin", b"a" + bytes(300_000) + b"b") + END)
    cli.main(["cp", str(zeros), "/", "-r", "-o", str(env / "zeros")])
    row, = _rows(env / "zeros")
    assert row["size"] == "300002"
    for row in rows + [row]:
        assert (row["not_whole"], files.not_whole({**row, "not_whole": None}), files.not_known_whole(row)) == ("",) * 3, row


def test_a_sparse_files_own_holes_are_not_missing_bytes(env):  # noqa: F811
    """Linux's sparse file on JFFS2; and a deleted one, whose hole has a node of its own: the same file without that
    node is missing those bytes."""
    from cdexp import jffs2 as J
    from test_flashfs import _dirent, _inode, _node

    (env / "k.img").write_bytes(lzma.decompress((FIX / "jffs2-kernel.img.xz").read_bytes()))
    cli.main(["cp", str(env / "k.img"), "/etc/sparse.bin", "-o", str(env / "k")])
    row, = _rows(env / "k")
    want = json.loads((FIX / "jffs2-kernel.json").read_text(encoding="utf-8"))
    assert row["sha256"] == want.get("entries", want)["/etc/sparse.bin"]["sha256"] and row["not_whole"] == ""
    hole = _inode("<", 2, 1, 4096, 0, bytes(4096), compr=J.COMPR_ZERO, stored=b"")
    for name, nodes in (("own", hole), ("lost", b"")):
        image = (_node("<", 0x2003, b"") + _dirent("<", 1, 1, 2, b"gone.txt") + nodes
                 + _inode("<", 2, 2, 4100, 4096, b"end\n") + _dirent("<", 1, 2, 0, b"gone.txt"))
        (env / f"{name}.img").write_bytes(image + b"\xff" * (-len(image) % 0x10000))
        cli.main(["cp", str(env / f"{name}.img"), "/gone.txt", "--deleted", "-o", str(env / name)])
    (own,), (lost,) = _rows(env / "own"), _rows(env / "lost")
    assert own["sha256"] == lost["sha256"] == hashlib.sha256(bytes(4096) + b"end\n").hexdigest()
    assert own["not_whole"] == "" and lost["not_whole"].startswith("4096 of its 4100 bytes are in no node left")
    # an earlier version is lost, and every byte is there: said, and no reason to call the copy a part
    image = (_node("<", 0x2003, b"") + _dirent("<", 1, 1, 2, b"gone.txt") + _inode("<", 2, 2, 4, 0, b"end\n")
             + _dirent("<", 1, 2, 0, b"gone.txt"))
    (env / "older.img").write_bytes(image + b"\xff" * (-len(image) % 0x10000))
    cli.main(["cp", str(env / "older.img"), "/gone.txt", "--deleted", "-o", str(env / "older")])
    older, = _rows(env / "older")
    assert older["not_whole"] == "" and "1 of its 2 versions are in no node left" in older["notes"]


# The draft a person signs

def _top(text: str) -> str:
    return text[:text.index("## The examination record")]


def test_the_draft_says_it_at_its_top_and_at_the_row(env):  # noqa: F811
    manifest = _manifest(env / "m", [{"not_whole": ""}, {"not_whole": CUT, "notes": CUT_NOTE}, {"not_whole": USED}])
    data = _drafted(env / "case", manifest, manifest)               # two exports into one folder: counted once
    assert data["copies"] == {"copies": 3, "not_whole": 2, "not_known_whole": 0, "missing": 0, "unreadable": 0, "not_read": 0, "untied": 0, "unrecorded": 0, "unaccounted": 0}
    assert [(r["copy"], r["not_whole"]) for r in data["exports"][0]["rows"]] == [
        ("matches", None), ("matches", CUT), ("matches", USED)]
    text = casereport.markdown(data)
    assert "2 of the 3 copies listed are not the whole files they were copied from" in _top(text)
    assert "4. 2 of the 3 copies listed below are not the whole files" in text
    lines = [line for line in text.splitlines() if line.startswith("|") and ".txt |" in line]
    assert len(lines) == 6 and lines[0].endswith("| matches its manifest row |")
    assert lines[1].endswith(f"| matches its manifest row, but **the copy is not the whole file: {CUT}** |")


def test_a_whole_exports_draft_has_no_mark(env):  # noqa: F811
    text = casereport.markdown(_drafted(env / "case", _manifest(env / "m", [{"notes": n} for n in WHOLE_NOTES])))
    assert "not the whole" not in text and "Before this draft is signed" not in text


@pytest.mark.parametrize("columns", [16, 17, 18, 19, 21])
def test_an_older_manifest_is_told_by_its_words_in_the_draft(env, columns):  # noqa: F811
    old = files.MANIFEST_COLUMNS[:columns]
    rows = [{"notes": CUT_NOTE}, {"notes": ""}, {"notes": "", "deleted": "1"}]
    data = _drafted(env / "case", _manifest(env / "m", rows, old))
    assert data["copies"]["not_whole"] == (1 if "notes" in old else 0)
    # a deleted file's row from before the clusters columns says nothing of them
    assert data["copies"]["not_known_whole"] == (0 if "clusters" in old else 1)
    text = casereport.markdown(data)
    assert ("whether they hold those files' own bytes is not known" in _top(text)) == ("clusters" not in old)


def test_a_row_an_older_build_added_to_a_newer_manifest_is_told_by_its_words(env):  # noqa: F811
    manifest = _manifest(env / "m", [{"not_whole": ""}])
    data = b"copy"
    (env / "m" / "late.txt").write_bytes(data)
    row = {"path": "/late.txt", "output": "late.txt", "sha256": hashlib.sha256(data).hexdigest(),
           "sha384": hashlib.sha384(data).hexdigest(), "notes": CUT_NOTE}
    with open(manifest, "a", newline="", encoding="utf-8") as f:
        csv.writer(f).writerow([row.get(c, "") for c in files.MANIFEST_COLUMNS[:-1]])       # a cell short
    checked = casereport._check_export({"manifest": str(manifest)}, env)
    assert (checked["not_whole"], checked["copies_matching"], checked["rows"][1]["not_whole"]) == (1, 2, CUT_NOTE)


def test_a_marked_row_is_shown_however_late_it_is(env, monkeypatch):  # noqa: F811
    rows = [{"not_whole": CUT if n in (249, 254) else ""} for n in range(255)]
    manifest = _manifest(env / "m", rows)
    data = _drafted(env / "case", manifest)
    text = casereport.markdown(data)
    assert "| /249.txt |" in text and "| /254.txt |" in text and "| /248.txt |" not in text
    assert "53 more rows in the manifest" in text
    monkeypatch.setattr(casereport, "MAX_ROWS_LISTED", 3)           # past what the JSON lists too
    checked = casereport._check_export({"manifest": str(manifest)}, env)
    assert [r["path"] for r in checked["rows"]] == ["/0.txt", "/1.txt", "/2.txt", "/249.txt", "/254.txt"]
    monkeypatch.setattr(casereport, "MAX_ROWS_LISTED", 1)
    data = casereport.draft(env / "case")
    assert data["copies"]["not_whole"] == 2 and data["exports"][0]["rows_unlisted"] == 253
    assert "**1 of them copies that are not the whole file** (the manifest says why)" in casereport.markdown(data)


def test_a_reason_is_escaped_as_every_value_of_the_evidence(env):  # noqa: F811
    text = casereport.markdown(_drafted(env / "case", _manifest(
        env / "m", [{"not_whole": "x** | matches |\n# Signed\x1b[2J"}])))
    line = next(line for line in text.splitlines() if line.startswith("|") and "/0.txt" in line)
    assert "\n# Signed" not in text and "\x1b" not in text and "| matches |" not in line


@pytest.mark.parametrize("tail", [b"\x00\x00,,\r\n", b'"' + b"x" * 200_000, b"a\r\n" * 5, b"," * 60 + b"\r\n"])
def test_a_damaged_manifest_raises_nothing_and_a_marked_row_before_it_stays(env, tail):  # noqa: F811
    manifest = _manifest(env / "m", [{"not_whole": CUT}])
    with open(manifest, "ab") as f:
        f.write(tail)
    data = _drafted(env / "case", manifest)
    assert data["copies"]["not_whole"] == 1
    assert "not the whole files they were copied from" in _top(casereport.markdown(data))


def test_a_manifest_with_a_byte_that_is_not_text_is_said_at_the_top(env):  # noqa: F811
    """Its rows are read by the buffer: one marked before the byte may be lost with it, so the top says so."""
    manifest = _manifest(env / "m", [{"not_whole": CUT}])
    with open(manifest, "ab") as f:
        f.write(b"\xff\r\n")
    assert "could not be read in full" in _top(casereport.markdown(_drafted(env / "case", manifest)))


def test_a_manifest_that_is_gone_is_said_at_the_top(env):  # noqa: F811
    data = _drafted(env / "case", env / "gone" / "cdexp-manifest.csv")
    assert data["copies"]["not_read"] == 1
    assert "could not be read in full" in _top(casereport.markdown(data))


# The seal

def test_the_seal_counts_them_and_verify_says_so_for_older_seals_too(env, monkeypatch, capsys):  # noqa: F811
    trusted = seal.make_key(env / "config", "correct horse battery")["fingerprints"]
    new, old = _manifest(env / "new", [{"not_whole": CUT}, {}]), _manifest(env / "old", [{"not_whole": CUT}, {}])
    path = seal.seal(env / "config", new, "correct horse battery")
    result = seal.verify(path, trusted)
    assert result["ok"] and result["statement"]["counts"] == {"rows": 2, "not_exported": 0, "not_whole": 1}
    real = seal._kind_and_counts

    def before(subject):
        kind, counts = real(subject)
        return kind, {k: v for k, v in counts.items() if k != "not_whole"}
    with monkeypatch.context() as m:                                # a seal as made before 2026-12-23
        m.setattr(seal, "_kind_and_counts", before)
        path = seal.seal(env / "config", old, "correct horse battery")
    result = seal.verify(path, trusted)
    assert result["ok"] and "not_whole" not in result["statement"]["counts"] and result["not_whole"] == 1
    cli.main(["seal", "verify", str(path), "--trust", ",".join(trusted)])
    assert "note: 1 of the manifest's copies are not the whole files" in capsys.readouterr().out
    with open(old, "a", encoding="utf-8") as f:
        f.write("changed\n")
    result = seal.verify(path, trusted)                             # not the sealed manifest: not counted
    assert not result["ok"] and "not_whole" not in result


def test_a_sealed_manifest_that_cannot_be_read_as_one_still_verifies(env, monkeypatch):  # noqa: F811
    trusted = seal.make_key(env / "config", "correct horse battery")["fingerprints"]
    manifest = _manifest(env / "m", [{}])
    path = seal.seal(env / "config", manifest, "correct horse battery")

    def unreadable(subject):
        raise csv.Error("field larger than field limit")
    monkeypatch.setattr(seal, "_kind_and_counts", unreadable)
    result = seal.verify(path, trusted)
    assert result["ok"] and "not_whole" not in result


# The record and the GUI

def test_a_command_records_how_many_and_the_report_command_says_so(env, cut_tar, capsys):  # noqa: F811
    case.open_case(cli.CONFIG, env / "case", "n", "auth")
    for folder in ("one", "two"):
        cli.main(["cp", str(cut_tar), "/a.txt" if folder == "one" else "/", "-r", "-o", str(env / folder)])
    one, two = [x for line in case_lines(env / "case") for x in line.get("exports", [])]
    assert "not_whole" not in one and (two["rows_added"], two["not_whole"]) == (2, 1)
    capsys.readouterr()
    cli.main(["case", "report", str(env / "case"), "-o", str(env / "draft.md")])
    assert "1 of the 3 copies listed are not the whole files" in capsys.readouterr().err
    cli.main(["case", "report", str(env / "case")])
    assert "1 of the 3 copies listed are not the whole files" in _top(capsys.readouterr().out)


def _run(server, disk, action, body):  # noqa: F811
    job = server.json("POST", vol_url(disk, "0", action), body, expect=202)["job"]
    return server.wait_job(job["id"])


def _ended(folder, kind) -> dict:
    for _ in range(600):                # a job's line is written just after its status
        found = [e for e in case_lines(folder) if e["event"] == "gui job ended" and e.get("kind") == kind]
        if found:
            return found[-1]
        time.sleep(0.05)
    raise AssertionError(f"no line says the {kind} job ended")


def test_a_gui_export_is_in_the_draft_with_its_marks(server, env, cut_tar):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "c", "url": str(cut_tar)}, expect=201)
    _run(server, "c", "index", {})
    case.open_case(cli.CONFIG, env / "case", "n", "auth")
    job = _run(server, "c", "export", {"paths": ["/a.txt", "/b.txt"], "output": str(env / "out")})
    assert "; 1 not the whole file(s) copied from (first: /b.txt: cut short after " in job["message"]
    assert job["not_whole"] == [f"/b.txt: {CUT}"] and len(job["cut_short"]) == 1
    export, = _ended(env / "case", "export")["exports"]
    assert (export["rows_added"], export["not_whole"]) == (2, 1)
    report = server.json("GET", "/api/case/report?format=json")
    data = json.loads(report["body"])
    assert data["copies"]["not_whole"] == 1 and data["exports"][0]["manifest_unchanged"]
    assert data["exports"][0]["command"] == "GUI POST export" and data["exports_not_listed"] == []
    assert report["warnings"] == ["1 of the 2 copies listed are not the whole files they were copied from"]


def test_a_gui_export_recorded_without_its_manifest_is_said_at_the_top(env):  # noqa: F811
    """As every GUI export was before 2026-12-23: the draft had none of them, and did not say so."""
    case.open_case(cli.CONFIG, env / "case", "n", "auth")
    for exports in (None, []):          # an older line; one that copied nothing, and says so
        start = case.record_gui_start(cli.CONFIG, "POST export", "d", "0", {"output": "/x|y"}, lambda m: None)
        case.record_gui(cli.CONFIG, "POST export", "d", "0", {}, {"output": "/x|y"}, "ok", lambda m: None, job="7",
                        start=start)
        case.record_gui_job_end(cli.CONFIG, start, "7", "export", "done", "Exported 3 of 3 file(s)", 1.0, 2.0,
                                lambda m: None, exports=exports)
    data = casereport.draft(env / "case")
    assert len(data["exports_not_listed"]) == 1
    text = casereport.markdown(data)
    assert "1 export(s) made in the GUI are recorded without their manifest" in _top(text)
    assert "Exported in the GUI, and not listed or checked in this draft" in text


def test_the_guis_collect_and_carve_are_exports_too():
    from cdexp.gui.server import recorded_action

    volume = ["disks", "d", "volumes", "0"]
    asked = [[*volume, "export"], [*volume, "analysis", "collect"], [*volume, "analysis", "carve"],
             ["disks", "d", "analysis", "carve"]]
    assert {recorded_action("POST", parts)[0] for parts in asked} == casereport._GUI_EXPORTS


def test_a_cancelled_gui_export_still_names_its_manifest(server, env, cut_tar, monkeypatch):  # noqa: F811
    from cdexp.gui.jobs import Cancelled, Job

    server.json("POST", "/api/disks", {"name": "c", "url": str(cut_tar)}, expect=201)
    _run(server, "c", "index", {})
    case.open_case(cli.CONFIG, env / "case", "n", "auth")
    real, asked = Job.check_cancelled, []

    def check(job):
        if job.kind == "export":
            asked.append(1)
            if len(_rows(env / "out")) if (env / "out" / "cdexp-manifest.csv").exists() else 0:
                raise Cancelled()
        return real(job)
    monkeypatch.setattr(Job, "check_cancelled", check)
    job = _run(server, "c", "export", {"paths": ["/b.txt", "/a.txt"], "output": str(env / "out")})
    assert job["status"] == "cancelled" and asked
    export, = _ended(env / "case", "export")["exports"]
    assert (export["rows_added"], export["not_whole"]) == (1, 1)


def test_a_download_and_a_bookmarks_hash_of_an_overwritten_file_say_so(server, env, ntfs):  # noqa: F811
    patch_record(ntfs, FILE, _delete)
    server.json("POST", "/api/disks", {"name": "x", "url": str(ntfs)}, expect=201)
    _run(server, "x", "index", {})
    case.open_case(cli.CONFIG, env / "case", "n", "auth")
    response, raw = server.request("GET", vol_url("x", "0", "download", path=f"@{FILE}", deleted="1"))
    assert response.status == 200 and raw
    server.json("POST", vol_url("x", "0", "bookmark"), {"path": f"@{FILE}", "deleted": True, "hash": True}, expect=201)
    lines = case_lines(env / "case")
    sent, = [e["sent"] for e in lines if e.get("sent")]
    assert sent["complete"] and "in use again, so the download most likely holds" in sent["not_whole"]
    item, = [e["item"] for e in lines if e.get("event") == "bookmark"]
    assert "in use again, so the SHA-256 most likely holds" in item["sha256_note"]
    data = casereport.draft(env / "case")
    text = casereport.markdown(data)
    assert "1 of the 1 downloads listed are not whole" in _top(text)
    assert "**not the whole file: deleted: " in text and "so the SHA-256 most likely holds" in text


def test_a_download_broken_off_where_its_file_is_cut_says_why(server, env, cut_tar):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "c", "url": str(cut_tar)}, expect=201)
    _run(server, "c", "index", {})
    case.open_case(cli.CONFIG, env / "case", "n", "auth")
    with pytest.raises((http.client.HTTPException, OSError)):
        server.request("GET", vol_url("c", "0", "download", path="/b.txt"))
    server.request("GET", vol_url("c", "0", "download", path="/a.txt"))
    sent = {e["body"]["path"] if e.get("body") else e.get("query", {}).get("path"): e["sent"]
            for e in case_lines(env / "case") if e.get("sent")}
    marked = [s for s in sent.values() if s.get("not_whole")]
    assert len(marked) == 1 and marked[0]["complete"] is False and "cut short after" in marked[0]["not_whole"]
