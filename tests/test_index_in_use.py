"""A finished index takes the place of the one before it, which can be in use: a reader is waited for, for a time, and
the index that was there is as it was whenever the new one does not come (test_source_gone.py has the build itself).
Time is counted by the sleeps asked for, so nothing here waits."""

import sqlite3
import time
from types import SimpleNamespace

import pytest

from cdexp import index
from test_source_gone import _build, _entries, _kept, _open, _reads

IMAGE = "ufs1.img.gz"


class _Clock(SimpleNamespace):
    """The time module for index.py: a sleep moves it on, and calls `then` with the number of sleeps so far."""

    def __init__(self, then=lambda count: None):
        super().__init__(now=0.0, count=0, then=then, perf_counter=time.perf_counter, time=time.time)

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds
        self.count += 1
        self.then(self.count)


class _Reader:
    """Another program in the middle of a SELECT."""

    def __init__(self, path):
        self.db = sqlite3.connect(path, timeout=0)
        self.rows = self.db.execute("SELECT path FROM entries")
        self.first = self.rows.fetchone()

    def close(self):
        self.rows.close()               # (SQLite keeps a closed connection while a statement of it is half read)
        self.db.close()


@pytest.fixture
def made(tmp_path):
    """(the entries of the index that is there, a source and its volume to index again, the index's path)."""
    whole = _reads(tmp_path, IMAGE)[0]
    old = sqlite3.connect(tmp_path / "ix")              # told apart from a new one by a mark of its own
    old.execute("INSERT INTO meta VALUES ('mark', 'old')")
    old.commit()
    old.close()
    return whole, *_open(tmp_path, IMAGE), tmp_path / "ix"


def _is_old(path, whole):
    assert _kept(path) == whole and not path.with_name("ix.new").exists()
    ix = index.open_index(path)
    try:
        return ix.meta().get("mark") == "old"
    finally:
        ix.db.close()


def test_a_reader_that_stays_ends_the_wait_and_the_index_stays(made, monkeypatch):
    whole, source, volume, path = made
    clock, said, reader = _Clock(), [], _Reader(path)
    monkeypatch.setattr(index, "time", clock)
    with pytest.raises(index.IndexInUse, match="was in use for 60 seconds.*the index made before is kept"):
        index.build_index(volume, source, path, log=said.append)
    assert clock.count == index.PUT_WAIT / index.PUT_AGAIN
    waits = [m for m in said if "waits for another cdexp" in m]
    assert len(waits) == index.PUT_WAIT / index.PUT_SAID and "(5 of 60 seconds)" in waits[1]
    assert reader.rows.fetchall()                       # it read on undisturbed
    reader.close()
    assert _is_old(path, whole)


def test_a_reader_that_ends_in_time_is_waited_for(made, monkeypatch):
    whole, source, volume, path = made
    reader = _Reader(path)

    def then(count):
        if count < 30:                                  # the index that is there can be opened and read meanwhile
            another = _Reader(path)
            assert another.first
            another.close()
        elif count == 30:
            reader.close()
    clock = _Clock(then)
    monkeypatch.setattr(index, "time", clock)
    assert _build(volume, source, path)[0] == whole
    assert clock.count == 30 and not _is_old(path, whole)


def test_a_cancel_is_heard_while_it_waits(made, monkeypatch):
    whole, source, volume, path = made

    class Cancelled(BaseException):
        pass

    asked = []

    def log(message):
        if "waits for another cdexp" in message:
            asked.append(message)
            if len(asked) == 2:
                raise Cancelled
    clock, reader = _Clock(), _Reader(path)
    monkeypatch.setattr(index, "time", clock)
    with pytest.raises(Cancelled):
        index.build_index(volume, source, path, log=log)
    assert clock.count == index.PUT_SAID / index.PUT_AGAIN
    reader.close()
    assert _is_old(path, whole)


def test_a_reader_that_comes_as_the_copy_starts_does_not_hold_it(made):
    """SQLite's own copy asks again for ever. It ends when its progress function raises, and what was there stays."""
    whole, _, _, path = made
    new, readers, steps = index.open_index(path.with_name("other")), [], []

    def backup(target, progress):
        readers.append(_Reader(path))

        def step(*told):
            steps.append(told[0])
            assert len(steps) < 3
            progress(*told)
        new.db.backup(target, progress=step)
    with pytest.raises(index._Read):
        index._copy(SimpleNamespace(db=SimpleNamespace(backup=backup)), path)
    assert steps == [sqlite3.SQLITE_BUSY]
    readers[0].close()
    assert _is_old(path, whole)
    index._copy(new, path)
    new.db.close()
    ix = index.Index(path)
    assert _entries(ix) == []
    ix.db.close()


def test_another_error_of_the_copy_is_no_wait(made, monkeypatch):
    path = made[-1]

    def backup(target, progress):
        raise sqlite3.OperationalError("disk I/O error")
    with pytest.raises(sqlite3.OperationalError, match="disk I/O error"):
        index._copy(SimpleNamespace(db=SimpleNamespace(backup=backup)), path)
