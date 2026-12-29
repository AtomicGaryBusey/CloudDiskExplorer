"""diff's moves, deleted entries, content hashes, path filters and labels (ops.run_diff), on two indexes built here."""

import csv
import io
import json
import tarfile
import types
from pathlib import Path

import pytest

import fixturecopy
from cdexp import cli, files, ops
from cdexp.analyses import casework
from cdexp.index import Index

SEC = 1_000_000_000


def _index(path: Path, entries):
    """entries: (path, kind, size, ref, btime, mtime, deleted)."""
    rows = [("/", None, "", "dir", 0, 5, 0)]
    for path_, kind, size, ref, btime, mtime, deleted in entries:
        parent, name = path_.rsplit("/", 1)
        rows.append((path_, parent or "/", name, kind, size, ref, int(deleted), btime, mtime))
    ix = Index(path)
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    return ix


def _session(ix, fs_type="ntfs", label="0"):
    return types.SimpleNamespace(index=ix, case_insensitive=fs_type in ("ntfs", "fat"), disk=None,
                                 volume=types.SimpleNamespace(fs_type=fs_type, label=label))


def _diff(a, b, **opts):
    result = ops.run_diff(a, b, types.SimpleNamespace(only=opts.pop("only", None), **opts))
    rows = list(result.rows)
    return {(r["change"], r["path"], r.get("from")) for r in rows}, rows, result


def test_moves_by_record_and_by_creation_time(tmp_path):
    a = _index(tmp_path / "a", [("/docs", "dir", 0, 30, None, None, 0),
                                ("/docs/report.doc", "file", 100, 40, 1 * SEC, 2 * SEC, 0),
                                ("/old name.txt", "file", 7, 41, 3 * SEC, 3 * SEC, 0),
                                ("/kept.txt", "file", 5, 42, 4 * SEC, 4 * SEC, 0)])
    b = _index(tmp_path / "b", [("/archive", "dir", 0, 30, None, None, 0),       # /docs moved: same record
                                ("/archive/report.doc", "file", 100, 40, 1 * SEC, 2 * SEC, 0),
                                ("/new name.txt", "file", 7, 41, 3 * SEC, 3 * SEC, 0),
                                ("/kept.txt", "file", 5, 42, 4 * SEC, 4 * SEC, 0)])
    changes, rows, result = _diff(_session(a), _session(b))
    assert changes == {("moved", "/archive", "/docs"), ("moved", "/new name.txt", "/old name.txt")}
    # the record and, where both sides have one, the created time (the fixture's /docs has none)
    assert {r["detail"] for r in rows} == {"directory, same record (no created time on both sides to check it by)",
                                           "same record and created time"}
    assert result.summary["counts"]["moved"] == 2 and "2 moved" in result.notes[-1]
    # FAT's ref is a directory entry's place, not the file's: moves there go by creation time and size.
    fat_a = _index(tmp_path / "fa", [("/x.txt", "file", 9, 1000, 7 * SEC, 7 * SEC, 0),
                                     ("/slot.txt", "file", 3, 2000, 8 * SEC, 8 * SEC, 0)])
    fat_b = _index(tmp_path / "fb", [("/sub", "dir", 0, 3000, None, None, 0),
                                     ("/sub/x.txt", "file", 9, 4000, 7 * SEC, 7 * SEC, 0),
                                     ("/other.txt", "file", 3, 2000, 9 * SEC, 9 * SEC, 0)])   # the same slot, reused
    changes, rows, _ = _diff(_session(fat_a, "fat"), _session(fat_b, "fat"))
    assert ("moved", "/sub/x.txt", "/x.txt") in changes
    # and says that nothing records when it moved (the cdexp MCP server's round 14)
    assert next(r for r in rows if r["change"] == "moved")["detail"] == (
        "same created time and size; when it moved is not recorded: FAT keeps no change time, and the moved entry "
        "carries the file's own times")
    assert ("removed", "/slot.txt", None) in changes and ("added", "/other.txt", None) in changes


@pytest.mark.parametrize("fs_type", ["btrfs", "udf", "iso9660", "archive", "squashfs", "cramfs", "erofs"])
def test_a_number_that_is_only_a_files_place_in_the_list_is_no_change(tmp_path, fs_type):
    a = _index(tmp_path / "a", [("/b.txt", "file", 5, 1, 4 * SEC, 4 * SEC, 0), ("/c.txt", "file", 5, 2, 4 * SEC, 4 * SEC, 0),
                                ("/d.txt", "file", 5, 3, None, 4 * SEC, 0)])
    b = _index(tmp_path / "b", [("/a.txt", "file", 9, 1, 5 * SEC, 5 * SEC, 0), ("/b.txt", "file", 5, 2, 4 * SEC, 4 * SEC, 0),
                                ("/c.txt", "file", 5, 3, 6 * SEC, 4 * SEC, 0), ("/d.txt", "file", 5, 4, 4 * SEC, 4 * SEC, 0)])
    changes, rows, result = _diff(_session(a, fs_type), _session(b, fs_type), hash_changed=False)
    # c.txt was put in the place of another of the same size and modified time: its created time tells
    assert changes == {("added", "/a.txt", None), ("modified", "/c.txt", None)}
    detail = next(r for r in rows if r["change"] == "modified")["detail"]
    assert detail == "created 1970-01-01T00:00:04Z -> 1970-01-01T00:00:06Z"
    assert not any("record numbers" in note for note in result.notes)
    # where the number is the file's own, or the place of its entry, it is a change
    assert {"/b.txt", "/c.txt", "/d.txt"} <= {r["path"] for r in _diff(_session(a, "f2fs"), _session(b, "f2fs"))[1]}


def test_two_times_within_one_second_are_shown_with_their_fractions(tmp_path):
    a = _index(tmp_path / "a", [("/a.txt", "file", 5, 1, 4 * SEC, 4 * SEC, 0)])
    b = _index(tmp_path / "b", [("/a.txt", "file", 5, 1, 4 * SEC + 100, 4 * SEC + 200, 0)])
    row, = _diff(_session(a, "btrfs"), _session(b, "btrfs"))[1]
    assert row["detail"] == ("modified 1970-01-01T00:00:04.0000000Z -> 1970-01-01T00:00:04.0000002Z; "
                             "created 1970-01-01T00:00:04.0000000Z -> 1970-01-01T00:00:04.0000001Z")


def test_a_btrfs_volume_against_its_replayed_view(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    path = tmp_path / "v.img"
    fixturecopy.unpack(Path(__file__).parent / "fixtures" / "btrfs-log.img.xz", path)
    cli.main(["diff", str(path), str(path), "-a", "0", "-b", "0@replayed", "--format", "json"])
    rows = json.loads(capsys.readouterr().out)
    assert "/home/letters/one.txt" not in {r["path"] for r in rows}         # it did not change
    assert [r["path"] for r in rows if r["change"] == "modified"] == ["/etc/app.conf"]


def test_deleted_entries(tmp_path):
    a = _index(tmp_path / "a", [("/gone.txt", "file", 4, 50, SEC, SEC, 0), ("/old.tmp", "file", 1, 51, SEC, SEC, 1)])
    b = _index(tmp_path / "b", [("/gone.txt", "file", 4, 50, SEC, SEC, 1), ("/brief.txt", "file", 2, 52, SEC, SEC, 1),
                                ("/old.tmp", "file", 1, 51, SEC, SEC, 1)])
    changes, rows, _ = _diff(_session(a), _session(b))
    assert changes == {("removed", "/gone.txt", None)}                        # without --deleted: as before
    changes, rows, result = _diff(_session(a), _session(b), deleted=True)
    assert changes == {("deleted", "/gone.txt", None), ("deleted", "/brief.txt", None)}
    details = {r["path"]: r["detail"] for r in rows}
    assert details["/gone.txt"] == "live in A, deleted in B"
    assert details["/brief.txt"] == "not in A: made and deleted between them"
    assert "2 deleted" in result.notes[-1]
    changes, _, _ = _diff(_session(a), _session(b), deleted=True, only=["deleted"])
    assert {c[0] for c in changes} == {"deleted"}


def test_hash_finds_new_contents_behind_the_same_size_and_times(tmp_path, monkeypatch):
    a = _index(tmp_path / "a", [("/same.txt", "file", 4, 60, SEC, SEC, 0), ("/forged.txt", "file", 4, 61, SEC, SEC, 0),
                                ("/copied.bin", "file", 6, 62, SEC, SEC, 0)])
    b = _index(tmp_path / "b", [("/same.txt", "file", 4, 60, SEC, SEC, 0), ("/forged.txt", "file", 4, 61, SEC, SEC, 0),
                                ("/elsewhere/copied.bin", "file", 6, 99, 5 * SEC, 5 * SEC, 0)])
    contents = {("a", "/same.txt"): b"abcd", ("b", "/same.txt"): b"abcd", ("a", "/forged.txt"): b"abcd",
                ("b", "/forged.txt"): b"wxyz", ("a", "/copied.bin"): b"123456", ("b", "/elsewhere/copied.bin"): b"123456"}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[(volume.label, row["path"])]]))
    sa, sb = _session(a, "ext", "a"), _session(b, "ext", "b")
    changes, _, _ = _diff(sa, sb)
    assert ("modified", "/forged.txt", None) not in changes                  # size and times agree: not seen
    changes, rows, _ = _diff(sa, sb, hash=True)
    assert ("modified", "/forged.txt", None) in changes and ("modified", "/same.txt", None) not in changes
    assert next(r for r in rows if r["path"] == "/forged.txt")["detail"] == "contents differ (SHA-256)"
    move = next(r for r in rows if r["change"] == "moved")
    assert (move["from"], move["path"], move["detail"]) == ("/copied.bin", "/elsewhere/copied.bin",
                                                             "same contents (SHA-256) and size")


def test_under_exclude_and_labels(tmp_path, capsys):
    a = _index(tmp_path / "a", [("/Users", "dir", 0, 70, None, None, 0),
                                ("/Users/a.txt", "file", 1, 71, SEC, SEC, 0),
                                ("/Users/AppData", "dir", 0, 72, None, None, 0),
                                ("/Users/AppData/cache.bin", "file", 1, 73, SEC, SEC, 0),
                                ("/Windows/x.dll", "file", 1, 74, SEC, SEC, 0)])
    b = _index(tmp_path / "b", [("/Users", "dir", 0, 70, None, None, 0)])
    changes, _, result = _diff(_session(a), _session(b), under="/Users", exclude=["*/AppData*"],
                               label_a="before", label_b="after")
    assert changes == {("removed", "/Users/a.txt", None)}
    assert result.summary["a"] == "before" and result.summary["b"] == "after"
    assert "A is before, B is after" in result.notes and any("under /Users" in n for n in result.notes)
    out = "".join(result.render("txt", [{"change": "moved", "path": "/n", "from": "/o", "kind": "file", "size": 1,
                                         "detail": "same record"}]))
    assert out == "R /o -> /n   (same record)\n"


def test_cli_options(tmp_path):
    from cdexp import cli

    args = cli.build_parser().parse_args(["diff", "x", "y", "--deleted", "--hash", "--under", "/U", "--exclude", "*.tmp",
                              "--label-a", "A1", "--label-b", "B1", "--only", "moved"])
    assert (args.deleted, args.hash, args.under, args.exclude, args.label_a, args.label_b, args.only) == \
        (True, True, "/U", ["*.tmp"], "A1", "B1", ["moved"])


def test_moves_windows_made(tmp_path, monkeypatch, capsys):
    """NTFS volumes Windows 11 changed between two images (tests/fixtures/make-ntfs-moves-windows.ps1)."""
    from cdexp import cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    with tarfile.open(Path(__file__).parent / "fixtures" / "ntfs-moves-windows.tar.xz") as tar:
        tar.extractall(tmp_path, filter="data")
    base = ["diff", str(tmp_path / "moves-before.vhd"), str(tmp_path / "moves-after.vhd"), "--exclude", "/$*",
            "--exclude", "/System Volume Information*"]
    cli.main(base)
    assert capsys.readouterr().out.splitlines() == [
        "R /docs -> /archive   (directory, same record and created time)",
        "- /copyme.bin",
        "- /doomed.txt",
        "+ /elsewhere",
        "+ /elsewhere/copyme.bin",
        "R /old name.txt -> /new name.txt   (same record and created time)"]
    cli.main(base + ["--deleted", "--hash"])
    assert capsys.readouterr().out.splitlines() == [
        "R /docs -> /archive   (directory, same record and created time)",
        "D /doomed.txt   (live in A, deleted in B)",
        "+ /elsewhere",
        "R /copyme.bin -> /elsewhere/copyme.bin   (same contents (SHA-256) and size; the old one is a deleted entry "
        "in B)   [hash: same]",
        "R /old name.txt -> /new name.txt   (same record and created time)   [hash: same]"]     # its contents compared too
    # As a table: the same rows as the JSON has, to a file or to stdout
    cli.main(base + ["--json"])
    rows = json.loads(capsys.readouterr().out)
    cli.main(base + ["--format", "csv"])
    table = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert list(table[0]) == ["change", "path", "kind", "size", "created", "modified", "modified_a", "detail", "from",
                              "noise", "category"]
    assert table == [{key: "" if row.get(key) is None else str(row[key]) for key in table[0]} for row in rows] and len(rows) == 6
    assert [row["from"] for row in table if row["change"] == "moved"] == ["/docs", "/old name.txt"]
    cli.main(base + ["--format", "csv", "-o", str(tmp_path / "changes.csv")])
    assert capsys.readouterr().out == ""
    with open(tmp_path / "changes.csv", encoding="utf-8-sig", newline="") as saved:
        assert list(csv.DictReader(saved)) == table
    assert (tmp_path / "changes.csv.provenance.json").is_file()
    cli.main(base + ["--hash-estimate", "--format", "csv"])
    assert capsys.readouterr().out.startswith("where,max_size,")


def test_a_moved_directory_keeps_its_case(tmp_path):
    """A directory move's `from` is the path as A stores it, not the lowercase key paths are compared by on NTFS
    (usb-0716's inner VM: "/users/coral/appdata/..." for /Users/Coral/AppData/...)."""
    a = _index(tmp_path / "a", [("/Users", "dir", 0, 20, None, None, 0),
                                ("/Users/Coral", "dir", 0, 21, None, None, 0),
                                ("/Users/Coral/IE History", "dir", 0, 30, None, None, 0),
                                ("/Users/Coral/IE History/index.DAT", "file", 100, 40, SEC, SEC, 0)])
    b = _index(tmp_path / "b", [("/Users", "dir", 0, 20, None, None, 0),
                                ("/Users/Coral", "dir", 0, 21, None, None, 0),
                                ("/Users/Coral/AppData", "dir", 0, 22, None, None, 0),
                                ("/Users/Coral/AppData/IE History", "dir", 0, 30, None, None, 0),
                                ("/Users/Coral/AppData/IE History/index.DAT", "file", 100, 40, SEC, SEC, 0)])
    changes, _, _ = _diff(_session(a), _session(b))
    assert ("moved", "/Users/Coral/AppData/IE History", "/Users/Coral/IE History") in changes
    assert ("added", "/Users/Coral/AppData", None) in changes and len(changes) == 2
    changes, _, _ = _diff(_session(a), _session(b), root_a="/Users", root_b="/Users")   # under a root too
    assert ("moved", "/Users/Coral/AppData/IE History", "/Users/Coral/IE History") in changes
    # the root by the volume's case rule (the engineering review's D-719: --root-a /users failed, "not a folder")
    assert _diff(_session(a), _session(b), root_a="/users", root_b="/USERS")[0] == changes
    import pytest

    with pytest.raises(SystemExit, match="not a folder"):           # where case counts, the wrong case is not it
        _diff(_session(a, "ext"), _session(b, "ext"), root_a="/users", root_b="/Users")
    # two folders that differ only in case (the commit security review of 8dfaa016): an exact one is taken, else
    # both are named and neither picked
    twin = _index(tmp_path / "twin", [("/Users", "dir", 0, 20, None, None, 0), ("/users", "dir", 0, 21, None, None, 0),
                                      ("/users/x.txt", "file", 1, 22, SEC, SEC, 0)])
    assert ops._diff_root(_session(twin), "/users") == "/users" and ops._diff_root(_session(twin), "/Users") == "/Users"
    with pytest.raises(SystemExit, match="2 folders on 0 match /USERS but for case: /Users, /users"):
        ops._diff_root(_session(twin), "/USERS")


def test_hash_says_what_it_did_with_each_row(tmp_path, monkeypatch):
    """--hash gives every row a hash status: same, differs, not hashed (sizes differ), or unreadable (MCP rounds 8-9:
    /VM.vmdk was reported by size and time with nothing to say whether it was hashed)."""
    a = _index(tmp_path / "a", [("/VM.vmdk", "file", 100, 60, SEC, SEC, 0), ("/touched.txt", "file", 4, 61, SEC, SEC, 0),
                                ("/forged.txt", "file", 4, 62, SEC, SEC, 0), ("/lost.bin", "file", 3, 63, SEC, SEC, 0)])
    b = _index(tmp_path / "b", [("/VM.vmdk", "file", 200, 60, SEC, 9 * SEC, 0),
                                ("/touched.txt", "file", 4, 61, SEC, 9 * SEC, 0),
                                ("/forged.txt", "file", 4, 62, SEC, SEC, 0), ("/lost.bin", "file", 3, 63, SEC, 9 * SEC, 0),
                                ("/new.txt", "file", 1, 64, SEC, SEC, 0)])
    contents = {("a", "/touched.txt"): b"same", ("b", "/touched.txt"): b"same", ("a", "/forged.txt"): b"abcd",
                ("b", "/forged.txt"): b"wxyz", ("a", "/lost.bin"): b"abc"}

    def stream(volume, disk, row):
        if (volume.label, row["path"]) not in contents:
            raise OSError("unreadable")
        return iter([contents[(volume.label, row["path"])]])
    monkeypatch.setattr(files, "stream", stream)
    _, rows, result = _diff(_session(a, "ext", "a"), _session(b, "ext", "b"), hash=True)
    status = {r["path"]: r["hash"] for r in rows}
    assert status == {"/VM.vmdk": "not hashed: sizes differ", "/touched.txt": "same", "/forged.txt": "differs",
                      "/lost.bin": "unreadable on side B", "/new.txt": None}
    assert result.summary["hash"] == {"not hashed: sizes differ": 1, "same": 1, "differs": 1,
                                      "unreadable on side B": 1}
    assert "[hash: not hashed: sizes differ]" in "".join(result.renderers["txt"](rows, result.summary))
    _, rows, _ = _diff(_session(a, "ext", "a"), _session(b, "ext", "b"))
    assert all("hash" not in r for r in rows)                                 # without --hash: no such field


def test_made_and_moved_between_them(tmp_path, monkeypatch):
    """A file made after A and moved before B leaves a deleted entry B has and A does not: on FAT and exFAT that and
    the added file are one move (MCP rounds 7 and 11: usb-0716's four PDFs, made in the root and moved into
    "NGDC things", showed as added plus "made and deleted between them")."""
    a = _index(tmp_path / "a", [("/kept.txt", "file", 5, 1, SEC, SEC, 0)])
    b = _index(tmp_path / "b", [("/kept.txt", "file", 5, 1, SEC, SEC, 0),
                                ("/NGDC things", "dir", 0, 2, None, None, 0),
                                ("/NGDC things/s1.pdf", "file", 189553, 3, 7 * SEC, 6 * SEC, 0),
                                ("/s1.pdf", "file", 189553, 4, 7 * SEC, 6 * SEC, 1),
                                ("/NGDC things/sr.pdf", "file", 64529, 5, 8 * SEC, 8 * SEC, 0),
                                ("/sr.pdf", "file", 64529, 6, 9 * SEC, 8 * SEC, 1),       # created time differs
                                ("/brief.txt", "file", 2, 7, SEC, SEC, 1)])
    changes, rows, result = _diff(_session(a, "exfat", "a"), _session(b, "exfat", "b"), deleted=True)
    # not in A at all: added, keeping where it was made (the MCP server's rounds r1220 and r1221: counted as moved)
    assert ("added", "/NGDC things/s1.pdf", "/s1.pdf") in changes
    made = next(r for r in rows if r["path"] == "/NGDC things/s1.pdf")
    assert made["detail"] == (
        "made and moved between them: same created time and size; the old one is a deleted entry in B, not in A: made "
        "and moved between them; when it moved is not recorded: exFAT keeps no change time, and the moved entry "
        "carries the file's own times")
    assert made["modified_a"] is None and result.summary["added_then_moved"] == 1
    assert result.summary["counts"]["moved"] == 0
    assert ("added", "/NGDC things/sr.pdf", None) in changes and ("deleted", "/sr.pdf", None) in changes
    assert ("deleted", "/brief.txt", None) in changes
    # With --hash the deleted entry's contents are read from B, where it is: the same contents make it a move.
    contents = {("b", "/sr.pdf"): b"pdf", ("b", "/NGDC things/sr.pdf"): b"pdf"}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[(volume.label, row["path"])]]))
    changes, rows, _ = _diff(_session(a, "exfat", "a"), _session(b, "exfat", "b"), deleted=True, hash=True)
    assert ("added", "/NGDC things/sr.pdf", "/sr.pdf") in changes
    assert ("deleted", "/brief.txt", None) in changes
    # The MCP server's round r1212: without --deleted the moves read as added; the note says why, and how to pair them
    changes, rows, result = _diff(_session(a, "exfat", "a"), _session(b, "exfat", "b"))
    assert ("added", "/NGDC things/s1.pdf", None) in changes
    # and how many have a deleted twin in B, the likely moves (the MCP server's round r1217): s1.pdf, not sr.pdf
    assert any(n.startswith("2 file(s) added on exFAT, 1 of them with a deleted entry in B of the same size and created "
                            "time") and "--deleted" in n for n in result.notes), result.notes
    changes, rows, result = _diff(_session(a, "exfat", "a"), _session(b, "exfat", "b"), deleted=True)
    assert not any("a move there leaves the old entry deleted" in n for n in result.notes)


def test_a_modified_disk_image_says_to_diff_inside_it(tmp_path, monkeypatch):
    a = _index(tmp_path / "a", [("/VM.vmdk", "file", 100, 1, SEC, SEC, 0), ("/notes.txt", "file", 1, 2, SEC, SEC, 0)])
    b = _index(tmp_path / "b", [("/VM.vmdk", "file", 200, 1, SEC, 9 * SEC, 0), ("/notes.txt", "file", 2, 2, SEC, SEC, 0)])
    # the call ready to use, with the disks' names, volumes and quoting (the MCP server's round r1218: DISK_A and
    # DISK_B left to fill in, and the agent opened, indexed and diffed both images by hand)
    from cdexp import cli

    monkeypatch.setattr(cli, "_load_sources", lambda: {"usb-0703": "/x/a.E01", "usb 0716": "/x/b.E01"})
    first, second = _session(a), _session(b, label="1")
    first.disk_name, second.disk_name = "usb-0703", "usb 0716"
    _, rows, _ = _diff(first, second)
    detail = {r["path"]: r["detail"] for r in rows}
    assert detail["/VM.vmdk"].endswith(
        "; a disk image: diff what is inside it in the same call with --into-images (API into_images: true), or on "
        "its own: cdexp diff 'inner:usb-0703#0:/VM.vmdk' 'inner:usb 0716#1:/VM.vmdk'")
    assert "disk image" not in detail["/notes.txt"]
    # The commit security review of d7b392bc: a disk given as a URL (a SAS token in it) is never repeated, the
    # placeholder standing for it; a "#" in the path (from the evidence) would split the selector, so no call is made
    second.disk_name = "https://acct.blob.core.windows.net/c/b.vhd?sv=2024&sig=SECRET"
    _, rows, _ = _diff(first, second)
    said = {r["path"]: r["detail"] for r in rows}["/VM.vmdk"]
    assert "SECRET" not in said and "blob.core" not in said and "'inner:DISK_B#1:/VM.vmdk'" in said
    hashed = _index(tmp_path / "c", [("/a#/VM.vmdk", "file", 100, 1, SEC, SEC, 0)])
    hashed_b = _index(tmp_path / "d", [("/a#/VM.vmdk", "file", 200, 1, SEC, 9 * SEC, 0)])
    _, rows, _ = _diff(_session(hashed), _session(hashed_b))
    said = rows[0]["detail"]
    assert said.endswith("diff what is inside it in the same call with --into-images (API into_images: true)")


def test_a_acquired_after_b_is_said(tmp_path):
    """diff reads B against A; when A's EnCase header says it was acquired after B's, a note says so (MCP round 5)."""
    a = _index(tmp_path / "a", [("/x.txt", "file", 1, 1, SEC, SEC, 0)])
    b = _index(tmp_path / "b", [("/x.txt", "file", 1, 1, SEC, SEC, 0)])

    def session(ix, when):
        found = _session(ix)
        found.disk = types.SimpleNamespace(evidence=types.SimpleNamespace(details={"acquired": when}))
        return found
    later, earlier = "2012-07-16 15:17:45 UTC", "2012-07-03 16:10:22 UTC"
    _, _, result = _diff(session(a, later), session(b, earlier))
    assert any(n.startswith(f"B is the earlier side (A: acquired {later} (its EnCase header); B: acquired "
                            f"{earlier}") for n in result.notes)
    assert result.summary["acquired"] == {"a": later, "b": earlier}
    assert result.summary["sides_order"] == {"older": "B", "basis": f"A: acquired {later} (its EnCase header); B: "
                                             f"acquired {earlier} (its EnCase header)", "swapped": False}
    _, _, result = _diff(session(a, earlier), session(b, later))
    assert not any("earlier side" in n for n in result.notes) and result.summary["sides_order"]["older"] == "A"
    _, _, result = _diff(_session(a), _session(b))                       # no E01: nothing said
    assert "acquired" not in result.summary


def test_hash_compares_a_moved_files_contents(tmp_path, monkeypatch):
    """The cdexp MCP server's rounds 18, 23 and 25: with --hash, a file moved (matched by its record, or its created
    time and size) had no hash: its contents were never compared, though a file moved and then changed keeps both."""
    a = _index(tmp_path / "a", [("/docs", "dir", 0, 30, None, None, 0),
                                ("/docs/kept.doc", "file", 4, 40, SEC, SEC, 0),
                                ("/docs/edited.doc", "file", 4, 41, SEC, SEC, 0),
                                ("/docs/lost.doc", "file", 4, 42, SEC, SEC, 0)])
    b = _index(tmp_path / "b", [("/docs", "dir", 0, 30, None, None, 0),
                                ("/archive", "dir", 0, 31, None, None, 0),
                                ("/archive/kept.doc", "file", 4, 40, SEC, SEC, 0),
                                ("/archive/edited.doc", "file", 4, 41, SEC, SEC, 0),
                                ("/archive/lost.doc", "file", 4, 42, SEC, SEC, 0)])
    contents = {("a", "/docs/kept.doc"): b"same", ("b", "/archive/kept.doc"): b"same",
                ("a", "/docs/edited.doc"): b"abcd", ("b", "/archive/edited.doc"): b"wxyz",
                ("a", "/docs/lost.doc"): b"gone"}

    def stream(volume, disk, row):
        if (volume.label, row["path"]) not in contents:
            raise OSError("unreadable")
        return iter([contents[(volume.label, row["path"])]])
    monkeypatch.setattr(files, "stream", stream)
    _, rows, _ = _diff(_session(a, "ext", "a"), _session(b, "ext", "b"), hash=True)
    moved = {r["path"]: (r["hash"], r["detail"]) for r in rows if r["change"] == "moved"}
    assert moved["/archive/kept.doc"] == ("same", "same record and created time")
    assert moved["/archive/edited.doc"] == ("differs", "same record and created time; contents differ (SHA-256)")
    assert moved["/archive/lost.doc"][0] == "unreadable on side B"
    from cdexp.gui import server

    assert "diff-move-hash" in server.FEATURES and "ext-deleted-times" in server.FEATURES


def test_noise_is_marked_counted_and_filtered(tmp_path):
    """The cdexp MCP server's round 23 (usb-0703 against usb-0716, exFAT): of 45 modified, most were the stick's
    macOS trees (.Spotlight-V100, .fseventsd, ._ files); its agent filtered them by hand to find the 13 that
    mattered. The Trash and the Recycle Bin are not noise: often evidence."""
    a = _index(tmp_path / "a", [("/.Spotlight-V100", "dir", 0, 30, None, None, 0),
                                ("/.Spotlight-V100/store.db", "file", 4, 40, SEC, SEC, 0),
                                ("/._report.pdf", "file", 4, 41, SEC, SEC, 0),
                                ("/report.pdf", "file", 4, 42, SEC, SEC, 0),
                                ("/.Trashes", "dir", 0, 31, None, None, 0),
                                ("/.Trashes/501", "dir", 0, 32, None, None, 0)])
    b = _index(tmp_path / "b", [("/.Spotlight-V100", "dir", 0, 30, None, None, 0),
                                ("/.Spotlight-V100/store.db", "file", 8, 40, SEC, 2 * SEC, 0),
                                ("/._report.pdf", "file", 6, 41, SEC, 2 * SEC, 0),
                                ("/report.pdf", "file", 9, 42, SEC, 2 * SEC, 0),
                                ("/.Trashes", "dir", 0, 31, None, None, 0),
                                ("/.Trashes/501", "dir", 0, 32, None, None, 0),
                                ("/.Trashes/501/plan.xlsx", "file", 5, 43, SEC, SEC, 0)])
    _, rows, result = _diff(_session(a, "exfat", "a"), _session(b, "exfat", "b"))
    marked = {r["path"]: r["noise"] for r in rows}
    assert marked == {"/.Spotlight-V100/store.db": True, "/._report.pdf": True, "/report.pdf": False,
                      "/.Trashes/501/plan.xlsx": False}
    assert result.summary["noise"]["modified"] == 2 and result.summary["counts"]["modified"] == 3
    assert any("2 of 3 modified" in n for n in result.notes)
    _, rows, result = _diff(_session(a, "exfat", "a"), _session(b, "exfat", "b"), noise="exclude")
    assert {r["path"] for r in rows} == {"/report.pdf", "/.Trashes/501/plan.xlsx"}
    assert result.summary["counts"]["modified"] == 1 and result.summary["noise"]["modified"] == 2
    _, rows, _ = _diff(_session(a, "exfat", "a"), _session(b, "exfat", "b"), noise="only")
    assert {r["path"] for r in rows} == {"/.Spotlight-V100/store.db", "/._report.pdf"}
    text = "".join(result.renderers["txt"](list(_diff(_session(a, "exfat", "a"), _session(b, "exfat", "b"))[1]), {}))
    assert "/._report.pdf   (size 4 -> 6" in text and "[noise]" in text


def test_the_api_takes_noise():
    from cdexp.gui import analysis, server

    assert analysis.Analyses._options("diff", {"noise": "exclude"}).noise == "exclude"
    assert "diff-noise" in server.FEATURES
    with pytest.raises(Exception, match="noise must be"):
        analysis.Analyses._options("diff", {"noise": "hide"})


def test_a_moves_side_a_copy_is_the_live_one(tmp_path, monkeypatch):
    """The cdexp MCP server's round 26 (the USB case, FAT): a moved file read "unreadable on side A" though its copy
    in A was live: the deleted entry B keeps at the old path was read instead. A file made after A has no side A."""
    a = _index(tmp_path / "a", [("/x.pdf", "file", 4, 1000, 7 * SEC, 7 * SEC, 0)])
    b = _index(tmp_path / "b", [("/x.pdf", "file", 4, 1000, 7 * SEC, 7 * SEC, 1),               # deleted in B
                                ("/sub", "dir", 0, 3000, None, None, 0),
                                ("/sub/x.pdf", "file", 4, 4000, 7 * SEC, 7 * SEC, 0),
                                ("/made.pdf", "file", 5, 1100, 9 * SEC, 9 * SEC, 1),            # made after A
                                ("/sub/made.pdf", "file", 5, 4100, 9 * SEC, 9 * SEC, 0)])
    contents = {("a", "/x.pdf"): b"data", ("b", "/sub/x.pdf"): b"data", ("b", "/sub/made.pdf"): b"later"}

    def stream(volume, disk, row):
        if (volume.label, row["path"]) not in contents or row["deleted"]:
            raise OSError("unreadable")
        return iter([contents[(volume.label, row["path"])]])
    monkeypatch.setattr(files, "stream", stream)
    _, rows, _ = _diff(_session(a, "fat", "a"), _session(b, "fat", "b"), hash=True, deleted=True)
    moved = {r["path"]: r["hash"] for r in rows if r.get("from")}     # a made-and-moved one is added, with from
    assert moved == {"/sub/x.pdf": "same",
                     "/sub/made.pdf": "not on side A: made after A; its old deleted entry in B unreadable"}
    # The MCP server's round r1218: made after A, its old deleted entry in B still readable: compared with that
    for old, said in ((b"later", "not on side A: made after A; the same as its old deleted entry in B"),
                      (b"other", "not on side A: made after A; differs from its old deleted entry in B, whose "
                                 "clusters may have been used again since")):
        readable = {**contents, ("b", "/made.pdf"): old}

        def stream_old(volume, disk, row, readable=readable):
            key = (volume.label, row["path"])
            if key not in readable or (row["deleted"] and key != ("b", "/made.pdf")):
                raise OSError("unreadable")
            return iter([readable[key]])
        monkeypatch.setattr(files, "stream", stream_old)
        _, rows, _ = _diff(_session(a, "fat", "a"), _session(b, "fat", "b"), hash=True, deleted=True)
        assert {r["path"]: r["hash"] for r in rows if r.get("from")}["/sub/made.pdf"] == said


def test_one_time_offset_for_every_file_is_named(tmp_path):
    """The cdexp MCP server's round 30: the same files on FAT (local time) and UDF (UTC) differ by the time zone in
    every modified time. One offset shared by most of them is named in a note; scattered changes are not."""
    files_ = [(f"/f{n}.txt", "file", 10 + n, 40 + n, None, (1000 + n) * SEC, 0) for n in range(5)]
    a = _index(tmp_path / "a", files_)
    shifted = _index(tmp_path / "b", [(p, k, s, r, bt, mt + 7 * 3600 * SEC + 1, d)
                                      for p, k, s, r, bt, mt, d in files_[:4]] + [files_[4][:5] + (99 * SEC, 0)])
    _, _, result = _diff(_session(a, "fat"), _session(shifted, "udf"))
    assert result.summary["time_offset_minutes"] == 420
    assert any(n.startswith("4 of the 5 matching files whose modified times differ are B = A +7:00") for n in
               result.notes)
    scattered = _index(tmp_path / "c", [(p, k, s, r, bt, mt + n * 600 * SEC, d)
                                        for n, (p, k, s, r, bt, mt, d) in enumerate(files_)])
    _, _, result = _diff(_session(a), _session(scattered))
    assert "time_offset_minutes" not in result.summary and not any("B = A" in n for n in result.notes)


@pytest.mark.parametrize("path, noise", [
    ("INetCache/IE/ABC123/a.gif", True), ("INetCache/Low/IE/X/a.gif", True),
    ("Temporary Internet Files/Content.IE5/X/a.gif", True),
    ("INetCache/Content.Outlook/QX1/invoice.pdf", False), ("INetCache/Content.Word/~WRS0001.tmp", False),
    ("INetCache/Content.MSO/12AB.docx", False), ("Temporary Internet Files/Content.Outlook/Y/b.pdf", False)])
def test_only_internet_explorers_own_cache_is_noise(path, noise):
    """The cdexp MCP server's review (2026-11-04): all of INetCache was noise, so --noise exclude left out Outlook's
    copies of opened attachments (Content.Outlook), Word's AutoRecover and temporary files (Content.Word) and Office's
    copies of opened documents (Content.MSO), which are evidence."""
    from cdexp import ops

    assert bool(ops.DIFF_NOISE.search(f"/Users/u/AppData/Local/Microsoft/Windows/{path}")) is noise
    packaged = "/Users/u/AppData/Local/Packages/App_8wekyb3d8bbwe/AC/INetCache/"
    assert ops.DIFF_NOISE.search(packaged + "ABCD1234/x.js")
    assert not ops.DIFF_NOISE.search(packaged + "Content.MSO/x.docx")


def test_changes_are_summed_by_folder(tmp_path):
    """The cdexp MCP server's eval runs of 2026-11-04: a diff of thousands of rows gave no view of where the changes
    were. summary.by_folder counts them by folder (3 levels below the root by default, folder_depth otherwise), with
    each kind and the noise, most first; a note names the top ten."""
    from cdexp import ops

    a = _index(tmp_path / "a", [("/Users", "dir", 0, 30, None, None, 0), ("/Users/al", "dir", 0, 31, None, None, 0),
                                ("/Users/al/Docs", "dir", 0, 32, None, None, 0),
                                ("/Users/al/Docs/a.txt", "file", 4, 40, SEC, SEC, 0),
                                ("/Users/al/Docs/old.txt", "file", 4, 41, SEC, SEC, 0)])
    b = _index(tmp_path / "b", [("/Users", "dir", 0, 30, None, None, 0), ("/Users/al", "dir", 0, 31, None, None, 0),
                                ("/Users/al/Docs", "dir", 0, 32, None, None, 0),
                                ("/Users/al/Docs/a.txt", "file", 9, 40, SEC, 2 * SEC, 0),
                                ("/Users/al/Docs/deep", "dir", 0, 33, None, None, 0),
                                ("/Users/al/Docs/deep/new.txt", "file", 5, 42, SEC, SEC, 0),
                                ("/._top", "file", 5, 43, SEC, SEC, 0)])
    _, rows, result = _diff(_session(a, "exfat", "a"), _session(b, "exfat", "b"))
    folders = {f["folder"]: f for f in result.summary["by_folder"]}
    docs = folders["/Users/al/Docs"]                      # deep/new.txt counts here at 3 levels
    assert (docs["total"], docs["added"], docs["removed"], docs["modified"]) == (4, 2, 1, 1)
    assert folders["/"]["noise"] == 1 and result.summary["by_folder"][0]["folder"] == "/Users/al/Docs"
    assert any(n.startswith("by folder (3 levels below the root compared") and "/Users/al/Docs 4 (2 added, 1 removed, "
               "1 modified)" in n for n in result.notes)
    _, _, shallow = _diff(_session(a, "exfat", "a"), _session(b, "exfat", "b"), folder_depth=1)
    assert [f["folder"] for f in shallow.summary["by_folder"]] == ["/Users", "/"]
    assert ops._diff_by_folder(rows, ("/", "/"), True, 0)["depth"] == 1


def test_the_api_takes_folder_depth():
    from cdexp.gui import analysis

    assert analysis.Analyses._options("diff", {}).folder_depth == 3
    assert analysis.Analyses._options("diff", {"folder_depth": 5}).folder_depth == 5
    for bad in (0, 65, "3", True):
        with pytest.raises(Exception, match="folder_depth"):
            analysis.Analyses._options("diff", {"folder_depth": bad})


def test_into_images_compares_what_is_inside_a_changed_image(tmp_path, monkeypatch, capsys):
    """The cdexp MCP server's carried-over ask (diff into nested images): a disk image that changed was named, and
    comparing inside it was left to the examiner. With --into-images each side's image is opened where it lies and its
    file system compared: rows IMAGE#PATH. Here two zips hold an ext4 image, and the second's has notes.txt deleted."""
    import gzip
    import json
    import zipfile

    from test_ext_journal import FIXTURES as EXT_FIXTURES, _deleted_image

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    before = gzip.decompress((EXT_FIXTURES / "linux-ext4.img.gz").read_bytes())
    after = bytes(_deleted_image(journal=False)[0])
    for name, image, when in (("a.zip", before, (2024, 1, 1, 0, 0, 0)), ("b.zip", after, (2024, 2, 1, 0, 0, 0))):
        with zipfile.ZipFile(tmp_path / name, "w", compression=zipfile.ZIP_STORED) as z:
            z.writestr(zipfile.ZipInfo("disk.img", date_time=when), image)
    cli.main(["diff", str(tmp_path / "a.zip"), str(tmp_path / "b.zip"), "--json"])
    plain = json.loads(capsys.readouterr().out)
    assert [r["path"] for r in plain] == ["/disk.img"] and "in the same call with --into-images" in plain[0]["detail"]
    real = ops.run_diff

    said = []

    def chatty(*args, **kwargs):            # an inner comparison that reports its progress, as a large one does
        log = args[3] if len(args) > 3 else kwargs.get("log")
        if getattr(args[2], "into_images", False):      # the outer comparison: its log is listened to
            return real(args[0], args[1], args[2], said.append)
        log("checked 1 of 2 files")
        return real(*args, **kwargs)
    monkeypatch.setattr(ops, "run_diff", chatty)
    cli.main(["diff", str(tmp_path / "a.zip"), str(tmp_path / "b.zip"), "--json", "--into-images"])
    monkeypatch.setattr(ops, "run_diff", real)
    captured = capsys.readouterr()
    # the inner comparison's progress line comes behind a prefix, so it cannot set the whole job's progress back
    assert "inside image 1 of 1: checked 1 of 2 files" in said and "checked 1 of 2 files" not in said
    rows = {r["path"]: r for r in json.loads(captured.out)}
    assert rows["/disk.img"]["detail"].endswith("a disk image: its contents are compared below, as IMAGE#PATH")
    inner = rows["/disk.img#/home/alice/notes.txt"]
    assert inner["change"] == "removed" and inner["detail"].startswith("inside the image")
    assert "inside /disk.img: volume 0 against 0, 1 removed (its rows' paths are IMAGE#PATH)" in captured.err
    # with --older-first, the images inside are compared in the outer order, not swapped again by their own times
    # (the engineering review's D-720)
    inner_orders = []

    def watched(*args, **kwargs):
        if not getattr(args[2], "into_images", False):
            inner_orders.append(args[2].older_first)
        return real(*args, **kwargs)
    monkeypatch.setattr(ops, "run_diff", watched)
    cli.main(["diff", str(tmp_path / "a.zip"), str(tmp_path / "b.zip"), "--json", "--into-images", "--older-first"])
    monkeypatch.setattr(ops, "run_diff", real)
    rows = {r["path"]: r for r in json.loads(capsys.readouterr().out)}
    assert inner_orders == [False] and rows["/disk.img#/home/alice/notes.txt"]["change"] == "removed"
    # each inner comparison's own side order, beside its counts (the MCP server's round r1221: left to infer)
    import argparse

    sides = [cli.Session(argparse.Namespace(disk=str(tmp_path / n), volume="auto", rebuild=False))
             for n in ("a.zip", "b.zip")]
    try:
        # (the builds expected are of these two: an image inside has an index of its own)
        opts = types.SimpleNamespace(only=None, into_images=True, expect_builds={
            side: session.index.build_id() for side, session in zip("ab", sides, strict=True)})
        result = ops.run_diff(sides[0], sides[1], opts)
        list(result.rows)
        # and its files are read to the sizes in that index, as the outer ones to those in theirs
        from cdexp import files

        asked, stream = [], files.stream
        monkeypatch.setattr(files, "stream", lambda *a, **how: asked.append((a[2]["size"], how.get("length"))) or stream(*a, **how))
        for held in (True, False):
            asked.clear()
            opts.hash, opts.expect_builds = True, opts.expect_builds if held else None
            list(ops.run_diff(sides[0], sides[1], opts).rows)
            assert len(asked) >= 2 and all(length == (size + 1 if held else None) for size, length in asked), asked
        # --hash-max-size holds for the files inside the images too
        asked.clear()
        opts.hash_max_size = 1
        list(ops.run_diff(sides[0], sides[1], opts).rows)
        assert [size for size, _ in asked if size > 1] == []
        monkeypatch.setattr(files, "stream", stream)
    finally:
        for side in sides:
            side.close()
    order = result.summary["inside_images"]["/disk.img"]["sides_order"]
    assert order is not None and set(order) <= {"older", "images_older", "likely_older", "basis"} and order["basis"]


def test_an_image_that_does_not_open_is_said(tmp_path, monkeypatch, capsys):
    import json
    import zipfile

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    for name, data, when in (("a.zip", b"not a disk" * 100, (2024, 1, 1, 0, 0, 0)),
                             ("b.zip", b"still not" * 120, (2024, 2, 1, 0, 0, 0))):
        with zipfile.ZipFile(tmp_path / name, "w") as z:
            z.writestr(zipfile.ZipInfo("disk.img", date_time=when), data)
    cli.main(["diff", str(tmp_path / "a.zip"), str(tmp_path / "b.zip"), "--json", "--into-images"])
    captured = capsys.readouterr()
    assert [r["path"] for r in json.loads(captured.out)] == ["/disk.img"]             # the rest kept
    assert "inside /disk.img: " in captured.err


def test_an_image_path_that_would_parse_elsewhere_is_refused_and_errors_are_scrubbed(monkeypatch):
    """The commit security review of be15488: an evidence path holding "#/" made the inner: source split elsewhere;
    and a side's SAS URL could reach the note through an error."""
    from cdexp import ops

    side = types.SimpleNamespace(source="https://acct.blob.core.windows.net/c/disk.vhd?sig=SECRET",
                                 volume=types.SimpleNamespace(label="0"), case_insensitive=True,
                                 index=types.SimpleNamespace(lookup_all=lambda path, case_insensitive: [{"id": 7}]))
    inside = {}
    rows = ops._diff_into_images(side, side, [({"path": "/a#/b.vhd"}, {"path": "/a#/b.vhd"})],
                                 types.SimpleNamespace(), inside, lambda m: None)
    assert rows == [] and "cannot name unambiguously" in inside["/a#/b.vhd"]["error"]

    def fail(args):
        raise SystemExit(f"could not open {args.disk}")
    monkeypatch.setattr(cli, "Session", fail)
    inside = {}
    ops._diff_into_images(side, side, [({"path": "/x.vhd", "id": 7}, {"path": "/x.vhd", "id": 7})], types.SimpleNamespace(), inside,
                          lambda m: None)
    assert "SECRET" not in inside["/x.vhd"]["error"] and "<redacted>" in inside["/x.vhd"]["error"]


def test_a_record_used_again_by_another_folder_or_file_is_no_move(tmp_path):
    """The cdexp MCP server's round r1109: on the Data Leakage PC, live against its shadow copy, Eraser's Logs folder
    (created 2015-03-25 15:29:37, after the copy) took up the MFT record of a Recycle Bin folder the copy had, and diff
    called it one directory moved, "same record". A move keeps a record's created time; one used again has the new
    file's or folder's."""
    a = _index(tmp_path / "a", [("/Eraser 6", "dir", 0, 20, 1 * SEC, 1 * SEC, 0),
                                ("/Eraser 6/Logs", "dir", 0, 25354, 9 * SEC, 9 * SEC, 0),
                                ("/new.txt", "file", 5, 600, 8 * SEC, 8 * SEC, 0)])
    b = _index(tmp_path / "b", [("/Eraser 6", "dir", 0, 20, 1 * SEC, 1 * SEC, 0),
                                ("/$Recycle.Bin/$R55Z163", "dir", 0, 25354, 3 * SEC, 3 * SEC, 0),
                                ("/old.txt", "file", 5, 600, 2 * SEC, 2 * SEC, 0)])
    changes, rows, result = _diff(_session(a), _session(b))
    assert not any(c[0] == "moved" for c in changes)
    assert {("removed", "/Eraser 6/Logs", None), ("added", "/$Recycle.Bin/$R55Z163", None),
            ("removed", "/new.txt", None), ("added", "/old.txt", None)} <= changes
    assert result.summary["records_reused"] == 2
    assert any(n.startswith("2 record number(s) held another file or folder on each side") for n in result.notes)


def test_diff_says_which_side_is_older_and_puts_it_first_when_asked(tmp_path):
    """The cdexp MCP server's round r1109: a diff of the live volume against its shadow copy reads history backwards
    ("added" is what was in the copy and is gone). A shadow copy of the other side is the earlier one; --older-first
    swaps them, roots and labels with them."""
    a = _index(tmp_path / "a", [("/kept.txt", "file", 1, 1, SEC, SEC, 0),
                                ("/new.txt", "file", 2, 2, 5 * SEC, 5 * SEC, 0)])
    b = _index(tmp_path / "b", [("/kept.txt", "file", 1, 1, SEC, SEC, 0),
                                ("/gone.txt", "file", 3, 3, 2 * SEC, 2 * SEC, 0)])
    live, copy = _session(a, "ntfs", "1"), _session(b, "ntfs", "1@vss1")
    live.source = copy.source = "pc.E01"
    changes, _, result = _diff(live, copy, label_a="live", label_b="copy")
    assert result.summary["sides_order"] == {"older": "B", "basis": "1@vss1 is a shadow copy of volume 1",
                                             "swapped": False}
    assert ("added", "/gone.txt", None) in changes and any(n.startswith("B is the earlier side") for n in result.notes)
    changes, _, result = _diff(live, copy, label_a="live", label_b="copy", older_first=True)
    assert result.summary["sides_order"]["swapped"] is True and result.summary["a"] == "copy"
    assert {("added", "/new.txt", None), ("removed", "/gone.txt", None)} <= changes
    assert any(n.startswith("--older-first: the sides were swapped") for n in result.notes)
    other = _session(b, "ntfs", "1@vss1")
    other.source = "another.E01"            # not the same source: nothing known
    assert _diff(live, other)[2].summary["sides_order"]["older"] is None
    from cdexp import cli

    assert cli.build_parser().parse_args(["diff", "x", "y", "--older-first"]).older_first is True


def test_a_hashed_diff_says_how_far_it_is_and_a_cancel_stops_it_inside_a_file(tmp_path, monkeypatch):
    """The MCP server's round r1110b, item 1: a hashed diff of two large images said nothing for 23 minutes, and its
    GUI job's cancel did not stop it (the job's log was never passed in, and the log is where a cancel is taken).
    Progress lines give paths compared of the total and bytes hashed, inside a large file too, so a cancel raised
    from the log stops the hash mid-file."""
    from cdexp.gui.jobs import Cancelled

    a = _index(tmp_path / "a", [("/big.img", "file", 4 << 20, 60, SEC, SEC, 0), ("/small.txt", "file", 3, 61, SEC, SEC, 0)])
    b = _index(tmp_path / "b", [("/big.img", "file", 4 << 20, 60, SEC, SEC, 0), ("/small.txt", "file", 3, 61, SEC, SEC, 0)])
    read = []

    def stream(volume, disk, row):
        for n in range(64):
            read.append(n)
            yield bytes(64 << 10)
    monkeypatch.setattr(files, "stream", stream)
    clock = iter(range(0, 10_000, 3))
    monkeypatch.setattr(ops.time, "monotonic", lambda: next(clock))
    said = []
    result = ops.run_diff(_session(a, "ext", "a"), _session(b, "ext", "b"),
                          types.SimpleNamespace(only=None, hash=True), said.append)
    list(result.rows)
    assert said[0] == "read 0 of 3 paths compared, 0 bytes hashed"
    # each file is 64 pieces of 64 KiB on both sides: the last line counts every byte hashed
    assert said[-1].endswith(f", {4 * 64 * (64 << 10)} bytes hashed") or any(
        line.endswith(f", {4 * 64 * (64 << 10)} bytes hashed") for line in said)
    counts = [int(line.split(", ")[1].split()[0]) for line in said]
    assert counts == sorted(counts) and counts[-1] > counts[0]            # it moves, and never backwards

    def cancel(line):
        if "bytes hashed" in line and not line.endswith(", 0 bytes hashed"):
            raise Cancelled()
    read.clear()
    clock = iter(range(0, 10_000, 3))
    monkeypatch.setattr(ops.time, "monotonic", lambda: next(clock))
    with pytest.raises(Cancelled):
        list(ops.run_diff(_session(a, "ext", "a"), _session(b, "ext", "b"),
                          types.SimpleNamespace(only=None, hash=True), cancel).rows)
    assert len(read) < 64                       # stopped inside the first file, not after it


def test_a_jobs_progress_comes_from_the_start_of_a_line_and_stays_within_one():
    from cdexp.gui import analysis

    assert analysis.progress_of("read 3 of 12 paths compared, 100 bytes hashed") == 0.25
    assert analysis.progress_of("checked 5 of 5 free clusters") == 1.0
    assert analysis.progress_of("opening the image /vm/read 950 of 1 backups.vmdk on side A") is None
    assert analysis.progress_of("read 950 of 1 things") == 1.0 and analysis.progress_of("reading 3 files") is None


def test_inner_disks_take_the_acquisition_of_the_image_they_are_in(tmp_path):
    """The MCP server's round r1110b, item 2: two VMDKs inside E01s with acquisition dates had sides_order "not
    known". An inner disk takes its outer image's acquisition, labelled as that image's."""
    a = _index(tmp_path / "a", [("/x.txt", "file", 1, 1, SEC, SEC, 0)])
    b = _index(tmp_path / "b", [("/x.txt", "file", 1, 1, SEC, SEC, 0)])

    import io

    from cdexp.inner import InnerDisk

    def e01(when):
        return types.SimpleNamespace(evidence=types.SimpleNamespace(details={"acquired": when}))

    def inner(ix, when, container=True):
        found = _session(ix)
        file = InnerDisk(io.BytesIO(), 0, e01(when), None, [], 1, "0:/vm.vmdk", "vm.vmdk")
        # as cdexp opens it: a container (VmdkDisk) whose fh is the file, its `parent` the disk it is a difference of
        found.disk = types.SimpleNamespace(evidence=None, fh=file, parent=None) if container else file
        return found

    def exact(ix, when):
        found = _session(ix)
        found.disk = e01(when)
        return found
    later, earlier = "2012-07-16 15:17:45 UTC", "2012-07-03 16:10:22 UTC"
    _, _, result = _diff(inner(a, later), inner(b, earlier, container=False))
    order = result.summary["sides_order"]
    # found through the container too; but two bounds do not order the sides (the adversarial review of 2026-11-12)
    assert order["older"] is None and order["images_older"] == "B"
    assert "the EnCase header of the image it is a file in: the parent's acquisition" in order["basis"]
    assert result.summary["acquired"] == {"a": later, "b": earlier}
    assert result.summary["acquired_from"] == {"a": "the image it is a file in", "b": "the image it is a file in"}
    # an inner disk whose image was acquired before the other side's exact moment is the earlier; the reverse is not
    assert _diff(inner(a, earlier), exact(b, later))[2].summary["sides_order"]["older"] == "A"
    unsure = _diff(inner(a, later), exact(b, earlier))[2].summary["sides_order"]
    assert unsure["older"] is None and unsure["images_older"] == "B"
    # What the contents say, as an inference beside it (the MCP server's rounds to r1113: "older is null even though
    # the two outer images are clearly ordered"): the side whose image was acquired later holds a file dated after
    # the other side's image was acquired, so it was written to after that. `older` stays null.
    import datetime

    def ns(text):
        return int(datetime.datetime.fromisoformat(text + "+00:00").timestamp()) * 1_000_000_000
    between, after_both = ns("2012-07-10T09:00:00"), ns("2013-01-01T00:00:00")
    written = _index(tmp_path / "w", [("/x.txt", "file", 1, 1, SEC, SEC, 0),
                                      ("/late.txt", "file", 1, 2, between, between, 0),
                                      ("/forged.txt", "file", 1, 3, after_both, after_both, 0)])
    likely = _diff(inner(written, later), inner(b, earlier, container=False))[2].summary["sides_order"]
    assert likely["older"] is None and likely["images_older"] == "B" and likely["likely_older"] == "B"
    assert "Likely B: side A holds entries dated up to 2012-07-10" in likely["basis"]       # not the 2013 one
    assert "an inference from file times, which can be set" in likely["basis"]
    notes = _diff(inner(written, later), inner(b, earlier, container=False))[2].notes
    assert any(n.startswith("which side shows the earlier moment: not known for certain") and "Likely B" in n
               for n in notes)          # in a note too: the command line prints notes, and has no summary
    assert "likely_older" not in order and "likely_older" not in unsure
    # --older-first swaps on certainty only; --older-first-likely ("likely") on the inference too, and says so (the
    # MCP server's round r1203: "older_first cannot use likely_older")
    plain = _diff(inner(written, later), inner(b, earlier, container=False), older_first=True)[2]
    assert plain.summary["sides_order"]["swapped"] is False
    swapped = _diff(inner(written, later), inner(b, earlier, container=False), older_first="likely")[2]
    told = swapped.summary["sides_order"]
    assert told["swapped"] is True and told["swapped_on"] == "likely_older, an inference"
    assert told["older"] is None and told["likely_older"] == "A"
    assert any(n.startswith("--older-first-likely: the sides were swapped on an inference") for n in swapped.notes)
    sure = _diff(inner(a, later), exact(b, earlier), older_first="likely")[2].summary["sides_order"]
    assert sure["swapped"] is False         # nothing certain nor inferred puts B first: not swapped


def test_the_summary_says_where_each_side_was_compared_from(tmp_path):
    """Asked by the MCP server (2026-11-11): a Time Machine side is compared from its backup folder with no root
    given, so an absolute-path exclude does not match; the summary's roots say where, and whether diff chose it."""
    a = _index(tmp_path / "a", [("/2026-01-01-000000.backup", "dir", 0, 5, None, None, 0),
                                ("/2026-01-01-000000.backup/x.txt", "file", 1, 6, SEC, SEC, 0)])
    b = _index(tmp_path / "b", [("/x.txt", "file", 1, 6, SEC, SEC, 0)])
    _, _, result = _diff(_session(a, "apfs", "a"), _session(b, "apfs", "b"))
    assert result.summary["roots"] == {"a": "/2026-01-01-000000.backup", "b": "/", "a_chosen": True,
                                       "b_chosen": False}
    assert any("relative to those folders; a row's path is the whole path on its volume" in n for n in result.notes)
    assert all(r["path"].startswith("/") for r in result.rows)
    _, _, plain = _diff(_session(b, "apfs", "b"), _session(b, "apfs", "b"))
    assert plain.summary["roots"] == {"a": "/", "b": "/", "a_chosen": False, "b_chosen": False}
    # the same answer before a job, from the index alone, by diff's own rule (GET .../diff-root; asked by the MCP
    # server, 2026-11-12, so its gate need not copy the folder test)
    import threading

    from cdexp.gui import server as gui_server
    from cdexp.gui.state import ApiError

    NONE_GONE = {"deleted_files": 0, "deleted_bytes": 0, "unread_dirs": 0, "unread_dirs_unnamed": 0}

    largest = {}

    def ask(index, **query):
        state = types.SimpleNamespace(index_lock=threading.Lock(), require_index=lambda: index)
        app = types.SimpleNamespace(volume=lambda name, label: state)
        found = gui_server.App.diff_root(app, "d", "0", query)
        largest["last"] = found.pop("largest")          # checked on its own below
        return found

    assert ask(a) == {"root": "/2026-01-01-000000.backup", "chosen": True, "files": 1, "bytes": 1, **NONE_GONE}
    assert ask(b) == {"root": "/", "chosen": False, "files": 1, "bytes": 1, **NONE_GONE}
    assert ask(a, root="/2026-01-01-000000.backup/") == {"root": "/2026-01-01-000000.backup", "chosen": False,
                                                         "files": 1, "bytes": 1, **NONE_GONE}
    assert ask(a, root="/") == {"root": "/", "chosen": False, "files": 1, "bytes": 1, **NONE_GONE}
    # the live files under the folder alone: not a folder beside it whose name begins the same, not a deleted file
    sized = _index(tmp_path / "sized", [("/d", "dir", 0, 5, None, None, 0), ("/d/a", "file", 100, 6, SEC, SEC, 0),
                                        ("/d/sub", "dir", 0, 7, None, None, 0),
                                        ("/d/sub/b", "file", 23, 8, SEC, SEC, 0),
                                        ("/d/gone", "file", 1000, 9, SEC, SEC, 1),
                                        ("/d2", "dir", 0, 10, None, None, 0), ("/d2/c", "file", 5000, 11, SEC, SEC, 0),
                                        ("/d.txt", "file", 7, 12, SEC, SEC, 0)])
    assert ask(sized, root="/d") == {"root": "/d", "chosen": False, "files": 2, "bytes": 123,
                                     "deleted_files": 1, "deleted_bytes": 1000, "unread_dirs": 0,
                                     "unread_dirs_unnamed": 0}
    assert ask(sized) == {"root": "/", "chosen": False, "files": 4, "bytes": 5130,
                          "deleted_files": 1, "deleted_bytes": 1000, "unread_dirs": 0, "unread_dirs_unnamed": 0}
    assert ask(sized, root="/d2")["deleted_files"] == 0 and "diff-root-deleted" in gui_server.FEATURES
    assert ask(sized, root="/d/sub")["bytes"] == 23 and "diff-root-bytes" in gui_server.FEATURES
    # the largest live files under the root, biggest first, with their refs (the MCP server's round r1204: a hashed
    # diff refused for one 8 GB file that find could not name): not a deleted one, not one outside the root
    ask(sized, root="/d")
    assert largest["last"] == [{"path": "/d/a", "size": 100, "ref": 6}, {"path": "/d/sub/b", "size": 23, "ref": 8}]
    ask(sized)
    assert [f["path"] for f in largest["last"]] == ["/d2/c", "/d/a", "/d/sub/b", "/d.txt"]
    assert "diff-root-largest" in gui_server.FEATURES
    # a crafted ReFS folder's ID makes refs past 2^63: given exactly, as the file is opened by it, not rounded
    crafted = (1 << 80) | 7
    ask(_index(tmp_path / "crafted", [("/f", "file", 9, crafted, SEC, SEC, 0)]), root="/")
    assert largest["last"] == [{"path": "/f", "size": 9, "ref": crafted}]
    with pytest.raises(ApiError, match="not a folder on 0"):
        ask(a, root="/2026-01-01-000000.backup/x.txt")
    two = _index(tmp_path / "two", [("/2026-01-01-000000.backup", "dir", 0, 5, None, None, 0),
                                    ("/2026-01-02-000000.previous", "dir", 0, 6, None, None, 0)])
    assert ask(two)["root"] == "/" and ask(two)["chosen"] is False          # two backup folders: none is chosen
    assert {"diff-summary-roots", "diff-root-route"} <= set(gui_server.FEATURES)


def test_two_inner_disks_of_one_image_are_not_the_same_moment(tmp_path):
    """The second adversarial review of 2026-11-12: with equal times the bound logic was passed by, and two inner
    disks of one image read "both show the same moment"."""
    import io

    from cdexp.inner import InnerDisk

    a = _index(tmp_path / "a", [("/x.txt", "file", 1, 1, SEC, SEC, 0)])
    outer = types.SimpleNamespace(evidence=types.SimpleNamespace(details={"acquired": "2012-07-03 16:10:22 UTC"}))

    def inner():
        found = _session(a)
        found.disk = InnerDisk(io.BytesIO(), 0, outer, None, [], 1, "0:/vm.vmdk", "vm.vmdk")
        return found
    order = _diff(inner(), inner())[2].summary["sides_order"]
    assert order["older"] is None and order["basis"].startswith("not known: A: acquired")


def test_an_inner_comparisons_progress_lines_do_not_move_the_jobs():
    """Suspected by the adversarial review of 2026-11-12: a nested comparison's "checked N of M" lines, logged as
    they were, set the whole job's progress back to 0 for each image. (The nested diff test above checks the prefix
    on a real run.)"""
    from cdexp.gui.analysis import progress_of

    assert progress_of("checked 5 of 10 files") == 0.5
    assert progress_of("inside image 1 of 3: checked 5 of 10 files") is None


def test_hash_max_size_leaves_large_files_unread_and_says_so(tmp_path, monkeypatch):
    """The MCP server's round r1205, item 1: --hash read every compared file, a few large ones taking the time.
    --hash-max-size BYTES hashes only files up to that size; the larger say so in their hash column, as a modified
    pair and as a move, and a move by contents is not looked for among them."""
    # /docs/copy.bin: a large file only its contents could match (a new record, no created time)
    a = _index(tmp_path / "a", [("/small.txt", "file", 4, 60, SEC, SEC, 0), ("/big.vhdx", "file", 900, 61, SEC, SEC, 0),
                                ("/docs", "dir", 0, 30, None, None, 0), ("/docs/big.iso", "file", 800, 62, SEC, SEC, 0),
                                ("/docs/copy.bin", "file", 700, 70, None, SEC, 0)])
    b = _index(tmp_path / "b", [("/small.txt", "file", 4, 60, SEC, SEC, 0), ("/big.vhdx", "file", 900, 61, SEC, SEC, 0),
                                ("/docs", "dir", 0, 30, None, None, 0), ("/old", "dir", 0, 31, None, None, 0),
                                ("/old/big.iso", "file", 800, 62, SEC, SEC, 0),
                                ("/old/copy.bin", "file", 700, 71, None, SEC, 0)])
    read = []

    def stream(volume, disk, row):
        read.append(row["path"])
        return iter([b"x" if row["path"] != "/small.txt" or volume.label == "a" else b"y"])
    monkeypatch.setattr(files, "stream", stream)
    _, rows, result = _diff(_session(a, "ext", "a"), _session(b, "ext", "b"), hash=True, hash_max_size=100)
    status = {r["path"]: r["hash"] for r in rows}
    cap = "not hashed: larger than 100 bytes (--hash-max-size)"
    assert status == {"/small.txt": "differs", "/old": None, "/old/big.iso": cap,    # /old: a folder added
                      "/docs/copy.bin": None, "/old/copy.bin": None}       # no move by contents looked for
    assert sorted(set(read)) == ["/small.txt"]                           # nothing over the cap was read
    assert result.summary["hash"] == {"differs": 1, cap: 1}
    _, rows, _ = _diff(_session(a, "ext", "a"), _session(b, "ext", "b"), hash=True)
    status = {r["path"]: (r["change"], r["hash"]) for r in rows}
    assert status["/old/big.iso"] == ("moved", "same")                   # without the cap: read as before
    assert status["/old/copy.bin"] == ("moved", "same")                  # and moved by its contents


def test_hash_changed_reads_only_what_already_shows_a_change(tmp_path, monkeypatch):
    """The MCP server's round r1229: where a whole --hash is refused as too much, a "modified" row rested on size and time."""
    a = _index(tmp_path / "a", [("/touched.txt", "file", 4, 60, SEC, SEC, 0), ("/edited.txt", "file", 4, 61, SEC, SEC, 0),
                                ("/forged.txt", "file", 4, 62, SEC, SEC, 0), ("/grown.txt", "file", 4, 63, SEC, SEC, 0),
                                ("/vm.vhdx", "file", 900, 64, SEC, SEC, 0), ("/was.bin", "file", 7, 65, SEC, SEC, 0),
                                ("/copy.bin", "file", 8, 66, None, SEC, 0)])
    b = _index(tmp_path / "b", [("/touched.txt", "file", 4, 60, SEC, 9 * SEC, 0), ("/edited.txt", "file", 4, 61, SEC, 9 * SEC, 0),
                                ("/forged.txt", "file", 4, 62, SEC, SEC, 0), ("/grown.txt", "file", 5, 63, SEC, 9 * SEC, 0),
                                ("/vm.vhdx", "file", 900, 64, SEC, 9 * SEC, 0), ("/is.bin", "file", 7, 65, SEC, SEC, 0),
                                ("/copied.bin", "file", 8, 76, None, SEC, 0)])
    read = []

    def stream(volume, disk, row, **_):
        read.append(row["path"])
        changed = volume.label == "b" and row["path"] in ("/edited.txt", "/forged.txt")
        return iter([b"new" if changed else b"old"])
    monkeypatch.setattr(files, "stream", stream)
    works = True
    monkeypatch.setattr(casework, "_diff_into_images",
                        lambda a, b, images, opts, inside, log, plan=None, compared=None:
                        compared.update(id(after) for _, after in images if works) or [])
    sides = _session(a, "ext", "a"), _session(b, "ext", "b")
    _, rows, result = _diff(*sides, hash_changed=True, into_images=True)
    assert {r["path"]: (r["change"], r["hash"]) for r in rows} == {
        "/touched.txt": ("modified", "same"), "/edited.txt": ("modified", "differs"),
        "/grown.txt": ("modified", "not hashed: sizes differ"), "/is.bin": ("moved", "same"),
        "/vm.vhdx": ("modified", casework.INSIDE),
        "/copy.bin": ("removed", None), "/copied.bin": ("added", None)}
    assert sorted(set(read)) == ["/edited.txt", "/is.bin", "/touched.txt", "/was.bin"]
    assert any(n.startswith("--hash-changed: ") and "was NOT read" in n for n in result.notes)
    # what only has an image's name, or is one more than are looked inside, is not said to have been compared (the commit
    # security review of c8d81e8a)
    works = False
    _, rows, _ = _diff(*sides, hash_changed=True, into_images=True)
    assert {r["path"]: r["hash"] for r in rows}["/vm.vhdx"] == casework.NOT_INSIDE
    # without --into-images an image is read as any file is
    read.clear()
    _, rows, _ = _diff(*sides, hash_changed=True)
    assert {r["path"]: r["hash"] for r in rows}["/vm.vhdx"] == "same" and "/vm.vhdx" in read
    # the estimate counts what this run reads, not what --hash would
    read.clear()
    planned = ops.run_diff(*sides, types.SimpleNamespace(only=None, hash_changed=True, hash_estimate=True))
    assert planned.summary["files"] == 8 and planned.summary["possible_files"] == 0 and read == []
    assert any("--hash-changed with no --hash-max-size" in n for n in planned.notes)
    with pytest.raises(SystemExit, match="give one of them"):
        _diff(*sides, hash_changed=True, hash=True)


def test_two_entries_of_one_image_path_are_each_said_as_they_turned_out(tmp_path, monkeypatch):
    """The commit security review of ba2a9320: a second entry planted under an image's path took the other's outcome."""
    twin = [("/vm.vhdx", "file", 900, 64), ("/vm.vhdx", "file", 900, 65)]
    a = _index(tmp_path / "a", [(*e, SEC, SEC, 0) for e in twin])
    b = _index(tmp_path / "b", [(*e, SEC, 9 * SEC, 0) for e in twin])
    opened = []

    class Session:
        volume = types.SimpleNamespace(label="0")

        def __init__(self, opts):
            opened.append(opts.disk)                # by its path: the first entry's, whichever of the two is asked for

        def close(self):
            pass
    monkeypatch.setattr(cli, "Session", Session)
    sides = _session(a, "ext", "a"), _session(b, "ext", "b")
    for side in sides:
        side.source = "disk"
    real = ops.run_diff
    monkeypatch.setattr(ops, "run_diff", lambda *_: types.SimpleNamespace(rows=[], summary={}))
    result = real(*sides, types.SimpleNamespace(only=None, hash_changed=True, into_images=True))
    assert sorted(r["hash"] for r in result.rows) == sorted([casework.INSIDE, casework.NOT_INSIDE])
    inside = result.summary["inside_images"]
    assert len(inside) == 2 and "error" not in inside["/vm.vhdx"]
    (error,) = [v["error"] for k, v in inside.items() if k != "/vm.vhdx"]
    assert "another entry has the same path" in error and "(record 65)" in error and len(opened) == 2


def test_an_image_left_out_of_the_estimate_takes_only_its_own_place_with_it(monkeypatch):
    """The commit security review of 6bb5bebe: a second entry of one path, not opened, took the first one's counts out."""
    from cdexp import hashplan
    side = types.SimpleNamespace(source="disk", volume=types.SimpleNamespace(label="0"), case_insensitive=True,
                                 index=types.SimpleNamespace(lookup_all=lambda path, case_insensitive: [{"id": 7}]))
    monkeypatch.setattr(cli, "Session", lambda args: types.SimpleNamespace(close=lambda: None, volume=side.volume))

    def counted(a, b, opts, log):
        opts._plan[0].place(opts._plan[1])
        return types.SimpleNamespace(rows=[], summary={})
    monkeypatch.setattr(ops, "run_diff", counted)
    plan, inside = hashplan.Plan(), {}
    pairs = [({"path": "/vm.vhdx", "id": n, "ref": n}, {"path": "/vm.vhdx", "id": n, "ref": n}) for n in (7, 8)]
    ops._diff_into_images(side, side, pairs, types.SimpleNamespace(), inside, lambda m: None, plan)
    assert [p.where for p in plan.places] == ["/vm.vhdx"] and len(inside) == 2

    def failed(a, b, opts, log):
        counted(a, b, opts, log)
        raise ValueError("damaged")
    monkeypatch.setattr(ops, "run_diff", failed)            # and one that fails when it was counted takes its own out
    plan, inside = hashplan.Plan(), {}
    ops._diff_into_images(side, side, pairs[::-1], types.SimpleNamespace(), inside, lambda m: None, plan)
    assert not plan.places and [v["error"] for v in inside.values()][1] == "ValueError: damaged"


def test_the_api_takes_hash_changed():
    from cdexp.gui import analysis, server

    options = analysis.Analyses._options
    assert options("diff", {"hash_changed": True}).hash_changed is True and options("diff", {}).hash_changed is False
    assert "diff-hash-changed" in server.FEATURES
    for bad in ({"hash_changed": "yes"}, {"hash_changed": 1}, {"hash_changed": True, "hash": True}):
        with pytest.raises(Exception, match="hash_changed"):
            options("diff", bad)


def test_the_api_takes_hash_max_size():
    """The MCP server, reading 9eab2a64: hash_max_size was among the defaults but never read from a request, so a
    POST with it hashed every file. Read as folder_depth is: a whole number of at least 1, else a 400; declared."""
    from cdexp.gui import analysis, server

    assert analysis.Analyses._options("diff", {"hash": True, "hash_max_size": 1 << 20}).hash_max_size == 1 << 20
    assert analysis.Analyses._options("diff", {}).hash_max_size is None
    assert "diff-hash-max-size" in server.FEATURES
    for bad in (0, -5, True, "100", 1.5):
        with pytest.raises(Exception, match="hash_max_size must be"):
            analysis.Analyses._options("diff", {"hash_max_size": bad})


def test_diff_root_sizes_the_images_into_images_would_open(tmp_path, monkeypatch):
    """The MCP server's round r1212 (USB r1): a hashed into_images diff hashed inside a VM image at 2 MB/s, sized by
    its gate from the outer volume's bytes alone. diff-root's images=1 lists the images under the root a diff may open,
    with each one's logical size, opened as diff opens it (inner:SOURCE#VOLUME:PATH); one that cannot be opened is
    said and counted as not sized, never left out."""
    import threading

    from cdexp import cli
    from cdexp.gui import server as gui_server

    index = _index(tmp_path / "imgs", [("/vm", "dir", 0, 5, None, None, 0),
                                       ("/vm/Disk.VMDK", "file", 100, 6, SEC, SEC, 0),
                                       ("/vm/b.vhd", "file", 50, 7, SEC, SEC, 0),
                                       ("/vm/notes.txt", "file", 9000, 8, SEC, SEC, 0),
                                       ("/vm/old.img", "file", 70, 9, SEC, SEC, 1),
                                       ("/other.iso", "file", 30, 10, SEC, SEC, 0)])
    opened = []

    def fake_open(source):
        opened.append(source)
        if source.endswith("b.vhd"):
            raise SystemExit("VHD: a damaged footer")
        return types.SimpleNamespace(size=10 << 30, close=lambda: None)
    monkeypatch.setattr(cli, "open_any", fake_open)
    state = types.SimpleNamespace(index_lock=threading.Lock(), require_index=lambda: index,
                                  disk_state=types.SimpleNamespace(source="/cases/usb.E01"))
    app = types.SimpleNamespace(volume=lambda name, label: state, _images_under=gui_server.App._images_under,
                                _allocated_under=None)
    found = gui_server.App.diff_root(app, "d", "0", {"root": "/vm", "images": "1"})["images"]
    assert found["count"] == 2 and found["unsized"] == 1 and found["logical_bytes"] == 10 << 30
    assert [(i["path"], i["size"], i["logical_size"]) for i in found["listed"]] == [
        ("/vm/Disk.VMDK", 100, 10 << 30), ("/vm/b.vhd", 50, None)]        # biggest file first; no .txt, no deleted
    assert found["listed"][1]["error"] == "VHD: a damaged footer"
    assert opened == ["inner:/cases/usb.E01#0:/vm/Disk.VMDK", "inner:/cases/usb.E01#0:/vm/b.vhd"]
    assert "images" not in gui_server.App.diff_root(app, "d", "0", {"root": "/vm"})       # asked for only
    # past the time allowed, the rest are counted as not sized, with why
    monkeypatch.setattr(gui_server, "DIFF_ROOT_IMAGES_SECONDS", -1.0)
    late = gui_server.App.diff_root(app, "d", "0", {"images": "1"})["images"]
    assert late["count"] == 3 and late["unsized"] == 3 and late["logical_bytes"] == 0
    assert all(i["error"].startswith("not sized: diff-root sizes images for") for i in late["listed"])
    assert "diff-root-images" in gui_server.FEATURES


def test_under_naming_a_file_compares_that_file_and_a_missing_path_is_said(tmp_path):
    """The MCP server's round r1217 (USB diff): --under naming a file returned 0 rows and no word, as find's filter
    keeps only what is inside a folder. The named file is compared; a path on neither side says so."""
    a = _index(tmp_path / "a", [("/Users", "dir", 0, 70, None, None, 0),
                                ("/Users/a.txt", "file", 1, 71, SEC, SEC, 0),
                                ("/Users/b.txt", "file", 1, 72, SEC, SEC, 0)])
    b = _index(tmp_path / "b", [("/Users", "dir", 0, 70, None, None, 0),
                                ("/Users/a.txt", "file", 5, 71, 2 * SEC, 2 * SEC, 0)])
    changes, _, result = _diff(_session(a), _session(b), under="/Users/a.txt")
    assert changes == {("modified", "/Users/a.txt", None)}, changes
    assert not any("nothing at or inside" in n for n in result.notes)
    changes, _, result = _diff(_session(a), _session(b), under="/Users/none.txt")
    assert changes == set() and any("--under /Users/none.txt: nothing at or inside" in n for n in result.notes)


def test_a_change_in_fseventsd_says_a_mac_mounted_the_volume(tmp_path):
    """The MCP server's round r1217 (USB diff): /.fseventsd was counted as noise, though a change there means macOS
    wrote its event log, so a Mac mounted the volume between the sides. Still noise as files, and said in a note."""
    a = _index(tmp_path / "a", [("/kept.txt", "file", 5, 1, SEC, SEC, 0)])
    b = _index(tmp_path / "b", [("/kept.txt", "file", 5, 1, SEC, SEC, 0), ("/.fseventsd", "dir", 0, 2, None, None, 0),
                                ("/.fseventsd/0000000000a1b2c3", "file", 40, 3, 2 * SEC, 2 * SEC, 0)])
    changes, rows, result = _diff(_session(a, "exfat"), _session(b, "exfat"))
    assert ("added", "/.fseventsd/0000000000a1b2c3", None) in changes
    assert any("in /.fseventsd: macOS keeps its file-system event log there, so a Mac mounted this volume" in n
               for n in result.notes), result.notes
    changes, rows, result = _diff(_session(a, "exfat"), _session(a, "exfat"))
    assert not any("fseventsd" in n for n in result.notes)


@pytest.mark.parametrize("path, category, noise", [
    ("/Users/u/AppData/Roaming/Microsoft/Windows/Cookies/Low/coral@famousstamps[2].txt", "cookies", False),
    ("/Users/u/AppData/Local/Microsoft/Windows/INetCookies/ESE/container.dat", "cookies", False),
    ("/Documents and Settings/u/Cookies/u@google[1].txt", "cookies", False),
    ("/Users/u/AppData/LocalLow/Microsoft/CryptnetUrlCache/Content/94308059B57B3142E455B38A6EB92015",
     "certificate cache", True),
    ("/Users/u/AppData/Local/Microsoft/Windows/Temporary Internet Files/Content.IE5/X/a.gif", "browser cache", True),
    ("/Users/u/AppData/Local/Microsoft/Windows/INetCache/Content.Outlook/QX1/invoice.pdf", "Office copies", False),
    ("/.Spotlight-V100/store.db", "search index", True),
    ("/Documents and Settings/u/Local Settings/Temporary Internet Files/Content.IE5/X/a.gif", "browser cache", True),
    ("/Documents and Settings/u/Local Settings/Temporary Internet Files/a.gif", "browser cache", False),
    ("/Users/u/Documents/plan.docx", None, False)])
def test_rows_name_their_category_and_cookies_are_not_noise(path, category, noise):
    """The MCP server's round r1218 (the USB case's VM diff): noise "exclude" still left about 60 IE cookie rows,
    paged through by hand. Each row now names its category to filter by; the certificate cache (CryptnetUrlCache) is
    noise as caches are; cookies are not, as they name the sites visited (famousstamps, mail.google there)."""
    from cdexp import ops

    assert ops._diff_category(path) == category
    assert bool(ops.DIFF_NOISE.search(path)) is noise


GUID = "{F750E6C3-38EE-11D1-85E5-00C04FC295EE}"


@pytest.mark.parametrize("path, category", [
    (f"/Windows/System32/catroot/{GUID}/Microsoft-Windows-ICM-Package~31bf3856ad364e35~amd64~~6.1.7601.17514.cat", "Windows upkeep"),
    (f"/Windows/System32/catroot2/{GUID}/catdb", "Windows upkeep"),
    ("/WINDOWS/SoftwareDistribution/DataStore/Logs/edb00012.log", "Windows upkeep"),
    ("/Windows/System32/LogFiles/WMI/RtBackup/EtwRTUBPM.etl", "Windows upkeep"),
    ("/Windows/Prefetch/ReadyBoot/Trace3.fx", "Windows upkeep"),
    ("/ProgramData/Microsoft/RAC/StateData/RacDatabase.sdf", "Windows upkeep"),
    ("/System Volume Information/SPP/metadata-2", "Windows upkeep"),
    ("/Windows/System32/winevt/Logs/Security.evtx", "event logs"), ("/WINDOWS/system32/config/SecEvent.Evt", "event logs"),
    ("/Windows/System32/config/SYSTEM.LOG1", "registry"), ("/Users/u/ntuser.dat", "registry"),
    ("/Users/u/NTUSER.DAT{016888bd-6c6f-11de-8d1d-001e0bcde3ec}.TM.blf", "registry"),
    ("/Users/u/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat", "browser history"),
    ("/Users/u/AppData/Local/Microsoft/Windows/History/Low/History.IE5/MSHist012012062920120630/index.dat", "browser history"),
    ("/$MFT", "NTFS metadata"), ("/$Extend/$RmMetadata/$TxfLog/$TxfLog.blf", "NTFS metadata"),
    # a file someone put in such a folder is not Windows' own by being there
    (f"/Windows/System32/catroot/{GUID}/tool.exe", None), ("/Windows/System32/catroot/x.cat", None),
    ("/Windows/SoftwareDistribution/DataStore/stolen.zip", None), ("/Windows/System32/winevt/Logs/a.ps1", None),
    ("/Windows/System32/LogFiles/WMI/RtBackup/x.dll", None), ("/$Extend/hidden.txt", None),
    ("/System Volume Information/SPP/secret.docx", None), ("/Users/u/Windows/System32/config/SYSTEM", None),
    # looks like upkeep and is evidence
    ("/Windows/System32/wbem/Repository/OBJECTS.DATA", None), ("/System Volume Information/Syscache.hve", None),
    ("/Windows/Prefetch/SC.EXE-945D79AE.pf", None), ("/Windows/System32/Tasks/Updater", None),
    ("/$Extend/$Deleted/00010000000000AB12", None)])
def test_what_windows_writes_as_it_runs_has_a_category_and_is_no_noise(path, category):
    """The MCP server's round r1225: 295 of a VM's 604 rows with no category were its signature catalogs."""
    from cdexp import ops

    assert ops._diff_category(path) == category
    assert not ops.DIFF_NOISE.search(path)


def test_the_summary_counts_rows_by_category(tmp_path):
    a = _index(tmp_path / "a", [("/c", "dir", 0, 30, None, None, 0)])
    b = _index(tmp_path / "b", [("/c", "dir", 0, 30, None, None, 0),
                                ("/Cookies", "dir", 0, 31, None, None, 0),
                                ("/Cookies/u@site[1].txt", "file", 4, 40, SEC, SEC, 0),
                                ("/Cookies/u@other[1].txt", "file", 4, 41, SEC, SEC, 0),
                                ("/report.pdf", "file", 4, 42, SEC, SEC, 0)])
    _, rows, result = _diff(_session(a, "ntfs", "a"), _session(b, "ntfs", "b"))
    assert {r["path"]: r["category"] for r in rows if r["kind"] == "file"} == {
        "/Cookies/u@site[1].txt": "cookies", "/Cookies/u@other[1].txt": "cookies", "/report.pdf": None}
    assert result.summary["categories"] == {"cookies": 2}
    assert any(n.startswith("category names what kind of file a row is, to filter by: 2 cookies") for n in result.notes)


def test_each_row_carries_its_times_and_a_s_modified_time(tmp_path):
    """The MCP server's rounds r1220 and r1221: added rows (inside images too) carried no times, so each needed an ls
    to date it, and mtime_a / mtime_b were asked for. Each row gives its own created and modified time (B's; A's for a
    removed one) and, where A had it, A's modified time."""
    a = _index(tmp_path / "a", [("/changed.txt", "file", 5, 40, 1 * SEC, 2 * SEC, 0),
                                ("/gone.txt", "file", 7, 41, 3 * SEC, 4 * SEC, 0),
                                ("/old.txt", "file", 9, 42, 5 * SEC, 6 * SEC, 0)])
    b = _index(tmp_path / "b", [("/changed.txt", "file", 8, 40, 1 * SEC, 20 * SEC, 0),
                                ("/new.txt", "file", 3, 43, 30 * SEC, 31 * SEC, 0),
                                ("/sub", "dir", 0, 44, None, None, 0),
                                ("/sub/old.txt", "file", 9, 42, 5 * SEC, 6 * SEC, 0)])
    _, rows, result = _diff(_session(a), _session(b))
    by = {r["path"]: r for r in rows}
    t = lambda s: cli._time_full(s * SEC)  # noqa: E731
    assert (by["/changed.txt"]["modified"], by["/changed.txt"]["modified_a"]) == (t(20), t(2))
    assert (by["/new.txt"]["created"], by["/new.txt"]["modified"], by["/new.txt"]["modified_a"]) == (t(30), t(31), None)
    assert (by["/gone.txt"]["change"], by["/gone.txt"]["modified"], by["/gone.txt"]["modified_a"]) == \
        ("removed", t(4), None)
    assert (by["/sub/old.txt"]["change"], by["/sub/old.txt"]["modified_a"]) == ("moved", t(6))
    assert ("modified_a", "modified_a") in result.columns


def test_a_change_to_the_accessed_time_alone_is_counted_and_listed_with_atime(tmp_path):
    """The MCP server's round r1220: $I8FAFWF.doc read 07-03 -> 07-05 was found only by comparing find by hand. A file
    whose accessed time alone changed is counted (summary accessed_only, with a note) and, with --atime, listed as
    modified; one with no accessed time on a side is not counted."""
    entries = [("/read.doc", "file", 5, 40, 1 * SEC, 2 * SEC, 0), ("/untouched.doc", "file", 6, 41, 1 * SEC, 2 * SEC, 0),
               ("/no-atime.doc", "file", 7, 42, 1 * SEC, 2 * SEC, 0)]
    a, b = _index(tmp_path / "a", entries), _index(tmp_path / "b", entries)
    for ix, when in ((a, 3), (b, 50)):
        ix.db.execute("UPDATE entries SET atime = ? WHERE path = '/read.doc'", (when * SEC,))
        ix.db.execute("UPDATE entries SET atime = ? WHERE path = '/untouched.doc'", (3 * SEC,))
    b.db.execute("UPDATE entries SET atime = ? WHERE path = '/no-atime.doc'", (60 * SEC,))
    changes, _, result = _diff(_session(a), _session(b))
    assert changes == set() and result.summary["accessed_only"] == 1
    assert any(n.startswith("1 file(s) changed only their accessed time") for n in result.notes)
    from cdexp.gui import analysis, server

    # declared, so a client can tell a cdexp that ignores atime from one that applies it (the MCP server, 2026-12-19)
    assert "diff-atime" in server.FEATURES
    assert analysis.Analyses._options("diff", {"atime": True}).atime is True
    changes, rows, result = _diff(_session(a), _session(b), atime=True)
    assert changes == {("modified", "/read.doc", None)} and result.summary["accessed_only"] == 1
    assert rows[0]["detail"] == f"accessed only: {cli._time(3 * SEC)} -> {cli._time(50 * SEC)}"
    assert not any("changed only their accessed time" in n for n in result.notes)


def test_files_whose_accessed_time_alone_changed_are_named(tmp_path, monkeypatch):
    """The MCP server's round r1224: accessed_only was a number, its files found only by a second diff with --atime.
    And with --hash, one whose contents differ (a forged modified time) is not among them."""
    from cdexp import files

    entries = [(f"/read{n:02}.doc", "file", 5, 40 + n, 1 * SEC, 2 * SEC, 0) for n in range(23)]
    a, b = _index(tmp_path / "a", entries), _index(tmp_path / "b", entries)
    for ix, when in ((a, 3), (b, 50)):
        ix.db.execute("UPDATE entries SET atime = ?", (when * SEC,))
    changes, _, result = _diff(_session(a), _session(b))
    named = result.summary["accessed_only_files"]
    assert changes == set() and result.summary["accessed_only"] == 23
    assert [f["path"] for f in named] == [f"/read{n:02}.doc" for n in range(20)]
    then, now = cli._time_full(3 * SEC), cli._time_full(50 * SEC)
    assert named[0] == {"path": "/read00.doc", "accessed_a": then, "accessed": now}
    note = next(n for n in result.notes if "changed only their accessed time" in n)
    assert f"/read04.doc ({then} -> {now}); and 18 more" in note and "/read05.doc" not in note

    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter(
        [b"forged" if row["path"] == "/read01.doc" and volume.label == "b" else b"same"]))
    changes, rows, result = _diff(_session(a, "ext", "a"), _session(b, "ext", "b"), hash=True)
    assert changes == {("modified", "/read01.doc", None)} and rows[0]["detail"] == "contents differ (SHA-256)"
    assert result.summary["accessed_only"] == 22
    assert "/read01.doc" not in {f["path"] for f in result.summary["accessed_only_files"]}


def test_a_moved_files_old_entry_on_its_own_clusters_is_the_move(tmp_path, monkeypatch):
    """The MCP server's round r1221 (the USB case, exFAT): a file made after A and moved before B read "its old
    deleted entry in B unreadable", though that entry's clusters were exactly the moved file's (in use again because
    the moved file holds them). The same first cluster and size is said as the move itself."""
    import json

    a = _index(tmp_path / "a", [("/kept.txt", "file", 5, 1, SEC, SEC, 0)])
    b = _index(tmp_path / "b", [("/kept.txt", "file", 5, 1, SEC, SEC, 0),
                                ("/NGDC things", "dir", 0, 2, None, None, 0),
                                ("/NGDC things/s1.pdf", "file", 189553, 3, 7 * SEC, 6 * SEC, 0),
                                ("/s1.pdf", "file", 189553, 4, 7 * SEC, 6 * SEC, 1)])
    b.db.execute("UPDATE entries SET ntfs = ? WHERE path = '/s1.pdf'",
                 (json.dumps({"exfat_deleted": {"cluster": 77, "contents": "clusters in use again"}}),))
    b.db.commit()

    def stream(volume, disk, row):
        if row["deleted"]:
            raise OSError("in use again")
        return iter([b"pdf"])
    monkeypatch.setattr(files, "stream", stream)
    side_b = _session(b, "exfat", "b")
    for cluster, said in ((77, "names the same first cluster and size as the moved file, as a move leaves it (from "
                                "the directory entries; contents not compared)"),
                          (99, "its old deleted entry in B unreadable")):
        side_b.volume.fs = types.SimpleNamespace(entry_at=lambda ref, c=cluster: types.SimpleNamespace(first_cluster=c))
        _, rows, _ = _diff(_session(a, "exfat", "a"), side_b, deleted=True, hash=True)
        moved = next(r for r in rows if r["path"] == "/NGDC things/s1.pdf")
        assert said in moved["hash"], moved["hash"]


def test_a_moved_files_unread_old_entry_and_an_accessed_file_do_not_end_the_diff(tmp_path, monkeypatch):
    """The MCP server's round r1225: a hashed diff ended with "'NoneType' object is not iterable". The digest of a
    moved file's old entry (None: unreadable) had taken the name of side A's listing, and the note naming the files
    only accessed that of --under's path: with both, the check for a path not found went through None."""
    a = _index(tmp_path / "a", [("/read.doc", "file", 3, 1, SEC, SEC, 0), ("/gone/x.txt", "file", 1, 9, SEC, SEC, 0)])
    b = _index(tmp_path / "b", [("/read.doc", "file", 3, 1, SEC, SEC, 0),
                                ("/sub/new/made.pdf", "file", 5, 4, 7 * SEC, 6 * SEC, 1),
                                ("/sub/made.pdf", "file", 5, 3, 7 * SEC, 6 * SEC, 0)])
    for index, atime in ((a, SEC), (b, 5 * SEC)):
        index.db.execute("UPDATE entries SET atime = ? WHERE path = '/read.doc'", (atime,))
    readable = [False]

    def stream(volume, disk, row):
        if row["deleted"] and not readable[0]:
            raise OSError("unreadable")
        return iter([b"bytes"])
    monkeypatch.setattr(files, "stream", stream)
    sides = _session(a, "exfat", "a"), _session(b, "exfat", "b")
    _, rows, result = _diff(*sides, deleted=True, hash=True)
    assert next(r for r in rows if r["path"] == "/sub/made.pdf")["hash"].endswith("old deleted entry in B unreadable")
    assert result.summary["accessed_only"] == 1 and not any("nothing at or inside" in n for n in result.notes)
    # nor is a path that is there said to be missing: --under a file only accessed, and a folder only side A has
    _, _, result = _diff(*sides, deleted=True, hash=True, under="/read.doc")
    assert result.summary["accessed_only"] == 1 and not any("nothing at or inside" in n for n in result.notes)
    for readable[0] in (False, True):               # --under a folder with the move in it: the first name alone
        for root in ("/sub", "/gone"):
            _, _, result = _diff(*sides, deleted=True, hash=True, under=root)
            assert not any("nothing at or inside" in n for n in result.notes), root
    assert any("nothing at or inside" in n for n in _diff(*sides, under="/nowhere")[2].notes)


def test_the_acquisition_is_found_around_a_split_set_too():
    """A set inside an E01, and a container in such a set, are of the time the E01 was made."""
    from types import SimpleNamespace

    from cdexp.inner import InnerDisk
    from cdexp.ops import _acquired
    from cdexp.parts import ConcatDisk

    part = object.__new__(InnerDisk)
    part._close, part.fh = None, None
    part.parent = SimpleNamespace(evidence=SimpleNamespace(details={"acquired": "2026-12-01 10:00:00 UTC"}))
    joined = object.__new__(ConcatDisk)
    joined.disks = [part]
    for disk in (joined, SimpleNamespace(fh=joined)):
        assert _acquired(SimpleNamespace(disk=disk), outer=True) == ("2026-12-01 10:00:00 UTC", 1)
