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
