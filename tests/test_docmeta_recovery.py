"""doc-meta's `recovery`: how far a deleted document's bytes can be taken for its own, in the words of what recovered it
(the index's, as stat gives them; fat-orphans', udf-history's and ext-deleted's with --recovered). The FAT volumes are
written byte by byte, so what each cluster holds is known."""

import io
import json
import types

import pytest

from cdexp import cli, ops
from test_docmeta import _ooxml
from test_fat_claims import DIRECTORY, MADE, _entry, _folder, _image
from test_gui import env  # noqa: F401 (fixture)
import fixturecopy

DOC = _ooxml()


def _documents(capsys, *args) -> tuple[dict, str]:
    cli.main(["doc-meta", "--format", "json", *map(str, args)])
    said = capsys.readouterr()
    return {(row := json.loads(line))["file"]: row for line in said.out.splitlines() if line.startswith("{")}, said.err


def test_a_deleted_fat_document_says_what_stat_says(env, tmp_path, capsys):  # noqa: F811
    image = _image(tmp_path / "docs.img",
                   [_entry(b"\xe5NE     DOC", 10, len(DOC)), _entry(b"\xe5WO     DOC", 10, len(DOC), made=MADE + 0x20),
                    _entry(b"\xe5LONE   DOC", 13, len(DOC)), _entry(b"LIVE    DOC", 14, len(DOC))],
                   {10: DOC, 13: DOC, 14: DOC}, [(14, 1)])
    rows, err = _documents(capsys, image)
    assert {row["company"] for row in rows.values()} == {"company"} and len(rows) == 4      # all read alike
    assert rows["/?NE.DOC"]["recovery"] == ("contiguous and free; clusters also claimed by /?WO.DOC (deleted too: one was "
                                            "written over the other, so these contents may be that one's)")
    assert "clusters also claimed by /?NE.DOC" in rows["/?WO.DOC"]["recovery"]
    assert rows["/?LONE.DOC"]["recovery"] == "contiguous and free"
    assert rows["/LIVE.DOC"]["recovery"] is None
    assert "3 deleted document(s) have a recovery" in err


def test_an_orphaned_document_says_what_fat_orphans_says(env, tmp_path, capsys):  # noqa: F811
    more = DOC + b"\0" * 100                                    # a zip with bytes after its end: end_check's doubt
    image = _image(tmp_path / "orphan.img", [], {50: _folder(50, 40, _entry(b"WHOLE   DOC", 51, len(DOC)),
                                                             _entry(b"LONGER  DOC", 52, len(more))),
                                                 51: DOC, 52: more}, [])
    rows, err = _documents(capsys, "--recovered", image)
    found = {path.rsplit("/", 1)[-1]: row["recovery"] for path, row in rows.items()}
    assert found == {"WHOLE.DOC": "contiguous and free; ends as a ZIP should: its end record and comment stop at its end",
                     "LONGER.DOC": "contiguous and free; does not end as a ZIP should: 100 bytes follow its end record "
                                   "and comment"}
    assert "recovery gives what fat-orphans says of each" in err


@pytest.mark.parametrize("fs_type, runner, told, said", [
    ("udf", "run_udf_history",
     {"contents": "recorded; a live file's data is in the same place: it may have been overwritten", "runs_complete": True},
     "recorded; a live file's data is in the same place: it may have been overwritten"),
    ("ext", "run_ext_deleted", {"inode": 12, "parent_dir": "/", "likely_name": "a.docx", "unread_bytes": 512,
                                "recovery": "partly reallocated: 1 of 2 blocks are in use now"},
     "partly reallocated: 1 of 2 blocks are in use now; 512 of its bytes lie in sectors the image's acquisition could not "
     "read (zeros in the image)")])
def test_each_recovery_gives_its_own_words(monkeypatch, fs_type, runner, told, said):
    rows = [{"path": "/a.docx", "size": len(DOC), "data_runs": f"0+{len(DOC)}", **told},
            {"path": "/short.docx", "size": len(DOC) + 50, "data_runs": f"0+{len(DOC)}", **told, "likely_name": "short.docx"}]
    monkeypatch.setattr(ops, runner, lambda session, opts, log: types.SimpleNamespace(rows=iter(rows)))
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: ({}, []))
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type=fs_type, fh=io.BytesIO(DOC)))
    result = ops.run_doc_meta(session, types.SimpleNamespace(path=None, recovered=True), lambda m: None)
    whole, short = result.rows
    assert whole["recovery"] == short["recovery"] == said and "short read" not in whole["note"]
    # runs that end before its size: read as far as they go, and said
    assert f"short read: only {len(DOC)} of {len(DOC) + 50} bytes could be read" in short["note"]


def test_exfat_with_recovered_reads_what_the_index_has(env, tmp_path, capsys):  # noqa: F811
    """fat-orphans does not read exFAT, and doc-meta --recovered stopped with its refusal, listing nothing."""
    image = tmp_path / "exfat.img"
    fixturecopy.gunzip("exfat.img.gz", image)
    rows, err = _documents(capsys, "--recovered", image, "/staging/stale.bin")
    assert rows["/staging/stale.bin"]["recovery"] == "clusters in use again"
    assert "on exfat deleted documents are in the index already" in err


def test_a_deleted_ntfs_document_whose_clusters_are_used_again_says_so(monkeypatch):
    from cdexp import files

    row = {"path": "/a.docx", "name": "a.docx", "size": len(DOC), "deleted": 1, "kind": "file", "ref": 40, "ntfs": None}
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: ({("/a.docx", 1): row}, []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: DOC)
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ntfs", fs=None))
    for state, said in (((3, 2), "deleted: 2 of its 3 cluster(s) are in use again, so the document most likely holds a "
                                 "later file's bytes"), ((3, 0), None), (None, None)):
        monkeypatch.setattr(files, "_ntfs_deleted_clusters", lambda fs, entry, stream, state=state: state)
        found, = ops.run_doc_meta(session, types.SimpleNamespace(path=None), lambda m: None).rows
        assert found["recovery"] == said and found["company"] == "company"


def test_a_file_whose_inode_was_cleared_is_read_at_the_size_the_journal_gives(monkeypatch):
    """ext4 sets a deleted inode's size to 0; ext-deleted gives the journal copy's as earlier_size, with the data runs.
    Every such file was passed over unsaid: 1,744 of the 3,971 with data runs on the OSDFCon webserver (2026-12-23)."""
    row = {"inode": 12, "parent_dir": "/", "likely_name": "a.docx", "size": 0, "earlier_size": len(DOC),
           "data_runs": f"0+{len(DOC)}", "recovery": "recoverable"}
    monkeypatch.setattr(ops, "run_ext_deleted", lambda session, opts, log: types.SimpleNamespace(rows=iter([row])))
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: ({}, []))
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ext", fh=io.BytesIO(DOC)))
    found, = ops.run_doc_meta(session, types.SimpleNamespace(path=None, recovered=True), lambda m: None).rows
    assert (found["file"], found["company"], found["recovery"]) == ("/a.docx", "company", "recoverable")


def test_a_recovery_with_bytes_missing_says_so_beside_its_own_words():
    assert ops._recovery_caution("ext-deleted", {"recovery": "partly", "runs_complete": False, "unread_bytes": 512}) == \
        "partly; its data runs do not cover the whole file; 512 of its bytes lie in sectors the image's acquisition could " \
        "not read (zeros in the image)"
    assert ops._recovery_caution("fat-orphans", {"contents": "assumed", "end_check": "ends early"}) == "assumed; ends early"
    assert ops._recovery_caution("udf-history", {"contents": None, "runs_complete": True}) is None
