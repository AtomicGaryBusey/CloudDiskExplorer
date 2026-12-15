"""index.build_index closes its connection when the build fails: a GUI job runs it in a long-lived server, and on
Windows an open SQLite connection keeps the index file locked."""

import sqlite3
from types import SimpleNamespace

import pytest

from cdexp import index


def test_a_failed_build_closes_its_connection(tmp_path, monkeypatch):
    made = []
    real = index.Index

    def recording(path):
        made.append(real(path))
        return made[-1]

    def failing(volume, disk, idx, log):
        raise RuntimeError("the volume could not be walked")

    monkeypatch.setattr(index, "Index", recording)
    monkeypatch.setattr(index, "_build_walk", failing)
    volume = SimpleNamespace(fs_type="unknown-fs", label="0")
    with pytest.raises(RuntimeError, match="could not be walked"):
        index.build_index(volume, None, tmp_path / "index.db", log=lambda *_: None)
    assert len(made) == 1
    with pytest.raises(sqlite3.ProgrammingError):       # "Cannot operate on a closed database."
        made[0].db.execute("SELECT 1")
    (tmp_path / "index.db").unlink()                    # what Windows refused while the connection was open


def test_a_name_that_is_not_utf8_never_fails_a_build(tmp_path):
    """The engineering review's D-1004 (2026-12-15): a squashfs, qnxfs or ufs name with a byte that is not UTF-8
    reaches the index as a lone surrogate (surrogateescape), and SQLite refused it, failing the whole volume's build.
    Every row's path, parent, name and link are escaped where they are stored, as _walk escaped its own."""
    from cdexp.index import Index

    lone, lone2 = chr(0xDCFF), chr(0xDCFE)          # what surrogateescape makes of the bytes FF and FE
    back = chr(92)
    bad = f"bad{lone}{lone2}name"
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 1, 0), (f"/d{lone}", "/", f"d{lone}", "dir", 0, 2, 0),
                (f"/d{lone}/{bad}", f"/d{lone}", bad, "file", 3, 3, 0, None, None, None, None, None, None,
                 f"/x{lone}")])
    ix._finish({})
    shown_dir, shown_bad = f"/d{back}uDCFF", f"bad{back}uDCFF{back}uDCFEname"
    assert sorted(r["path"] for r in ix.db.execute("SELECT path FROM entries")) == ["/", shown_dir,
                                                                                f"{shown_dir}/{shown_bad}"]
    (child,) = ix.children(shown_dir)
    assert child["name"] == shown_bad and child["link"] == f"/x{back}uDCFF"
