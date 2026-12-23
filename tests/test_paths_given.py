"""A path given to an analysis that names nothing it can read is said, never passed by."""

import types

import pytest

from cdexp import ops
from cdexp.gui.analysis import Analyses
from cdexp.index import Index

KINDS = {"lnk": "run_lnk", "jumplists": "run_jumplists", "shellbags": "run_shellbags", "mail": "run_mail",
         "ps-history": "run_ps_history", "doc-meta": "run_doc_meta", "exif": "run_exif", "recycle-bin": "run_recycle_bin",
         "sticky-notes": "run_sticky_notes", "google-drive": "run_google_drive", "explorer": "run_explorer",
         "evtx": "run_evtx", "pcap": "run_pcap", "browser-history": "run_browser_history", "prefetch": "run_prefetch",
         "srum": "run_srum", "text-logs": "run_text_logs", "logins": "run_logins", "search-index": "run_search_index",
         "systemd-journal": "run_systemd_journal"}


@pytest.fixture
def session(tmp_path):
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 5, 0), ("/empty", "/", "empty", "dir", 0, 6, 0),
                ("/link", "/", "link", "file", 0, 7, 0), ("/pipe", "/", "pipe", "file", 0, 8, 0),
                ("/gone.log", "/", "gone.log", "file", 0, 9, 1)])
    ix._finish({})
    ix.db.execute("UPDATE entries SET kind = 'symlink', link = '/real/place' WHERE path = '/link'")
    ix.db.execute("UPDATE entries SET kind = 'other' WHERE path = '/pipe'")
    return types.SimpleNamespace(index=ix, case_insensitive=False, disk=None, source=None, sources=[],
                                 volume=types.SimpleNamespace(fs_type="ext4", label="0", fs=None))


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_a_link_given_as_a_path_is_said_not_passed_by(session, kind):
    """The MCP server's session, 2026-12-23: a symbolic link among the paths was neither read nor named, and the other
    paths' rows hid it."""
    opts = Analyses._options(kind, {"path": ["/link", "/pipe", "/nowhere", "/empty"]})
    result = getattr(ops, KINDS[kind])(session, opts, lambda m: None)
    list(result.rows)
    notes = [n for n in result.notes if n.startswith(("not found: ", "not read: /"))]
    assert notes == ["not read: /link is a symbolic link to /real/place, which is not followed: give the path it "
                     "leads to", "not read: /pipe is neither a file nor a folder", "not found: /nowhere"], result.notes


def test_a_deleted_log_given_to_text_logs_is_said(session):
    opts = Analyses._options("text-logs", {"path": ["/gone.log"]})
    result = ops.run_text_logs(session, opts, lambda m: None)
    assert list(result.rows) == []
    assert "not read: /gone.log is a deleted file: only live ones are read here" in result.notes
