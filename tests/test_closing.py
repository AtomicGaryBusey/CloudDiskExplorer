"""What cdexp opens is closed when it is done with it, or when what it was opening fails: on Windows an open file
cannot be deleted and an index file stays locked (the Windows runs of 7bdb6e12 and a18774b3; on the Mac, the
other test files left 401 disks and 559 SQLite connections to garbage collection, 2026-11-25)."""

import argparse
import sqlite3

import pytest

from cdexp import cli, index, sqlitewal
from cdexp.gui import state


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


@pytest.fixture
def opened(monkeypatch):
    """Every disk cli.open_any returns, in order."""
    found = []
    real = cli.open_any

    def recording(*args, **kwargs):
        found.append(real(*args, **kwargs))
        return found[-1]

    monkeypatch.setattr(cli, "open_any", recording)
    return found


@pytest.fixture
def connections(monkeypatch):
    """Every SQLite connection made, in order."""
    found = []
    real = sqlite3.connect

    def recording(*args, **kwargs):
        found.append(real(*args, **kwargs))
        return found[-1]

    monkeypatch.setattr(sqlite3, "connect", recording)
    return found


def _closed(connection) -> bool:
    try:
        connection.execute("SELECT 1")
    except sqlite3.ProgrammingError:        # "Cannot operate on a closed database."
        return True
    return False


def test_a_command_that_stops_closes_what_it_opened_and_not_what_its_caller_did(fat_image, env, opened):
    """`cli.main` called in-process (the tests, a script): a command that stops on an error (here `cat` of a path
    not on the volume) closes its Session's disk when it ends; a disk the caller opened before is the caller's."""
    mine = cli.open_any(str(fat_image))
    with pytest.raises(SystemExit):
        cli.main(["cat", str(fat_image), "-v", "auto", "/no-such-file"])
    assert len(opened) == 2 and opened[0] is mine
    assert opened[1].closed and not mine.closed
    mine.close()


def test_a_volume_that_does_not_open_closes_its_disk(fat_image, env, opened):
    with pytest.raises(SystemExit):
        cli.Session(argparse.Namespace(disk=str(fat_image), volume="99", rebuild=False))
    assert len(opened) == 1 and opened[0].closed


def test_an_empty_database_is_a_database_error_and_closes_its_connection(connections):
    """An empty settings.db (Android's time zone, timezone.py): SQLite raised MemoryError, which the caller does not
    catch, and the connection was left open. Now a DatabaseError, which it reports as "could not be read"."""
    with pytest.raises(sqlite3.DatabaseError, match="0 bytes: not a database"):
        sqlitewal.open_bytes(b"")
    assert len(connections) == 1 and _closed(connections[0])


@pytest.mark.parametrize("kind", [index.Index, state.SharedIndex])
def test_a_file_that_is_not_an_index_closes_its_connection(tmp_path, connections, kind):
    path = tmp_path / "index.db"
    path.write_bytes(b"not a database, " * 512)
    with pytest.raises(sqlite3.DatabaseError):
        kind(path)
    assert len(connections) == 1 and _closed(connections[0])
    path.unlink()                           # what Windows refuses while the connection is open
