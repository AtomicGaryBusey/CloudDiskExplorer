"""A finished index takes the place of the one before it, which can be in use: a reader is waited for, for a time, and
the index that was there is as it was whenever the new one does not come (test_source_gone.py has the build itself).
Time is counted by the sleeps asked for, so nothing here waits."""

import re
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


def _is_old(path, whole, beside=False):
    assert _kept(path) == whole and path.with_name("ix.new").exists() == beside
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
    assert _is_old(path, whole, beside=True)


def _left(made, monkeypatch):
    """Builds while the index is read all the time: gives the id of the build that is kept beside it."""
    _, source, volume, path = made
    reader = _Reader(path)
    with monkeypatch.context() as patch:
        patch.setattr(index, "time", _Clock())
        with pytest.raises(index.IndexInUse, match="The new one is kept too.*without building it again"):
            index.build_index(volume, source, path, log=lambda _: None)
    reader.close()
    ix = index.Index(path.with_name("ix.new"))
    try:
        assert ix.complete
        return ix.build_id()
    finally:
        ix.db.close()


def _next(made, volume=None):
    """(the id, whether anything was built, what was said) of the next build."""
    _, source, own, path = made
    said, built, real = [], [], index._build
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(index, "_build", lambda *args: built.append(1) or real(*args))
        ix = index.build_index(volume or own, source, path, log=said.append)
    try:
        assert not path.with_name("ix.new").exists()
        return ix.build_id(), bool(built), said
    finally:
        ix.db.close()


def test_the_next_build_uses_the_one_that_was_finished(made, monkeypatch):
    whole, _, _, path = made
    left = _left(made, monkeypatch)
    build, built, said = _next(made)
    assert build == left and not built and not _is_old(path, whole)
    assert any(re.search(r"finished at 20\d\d-\d\d-\d\d.\d\d:\d\d:\d\d\S*, which could not take its place then, is used", m) for m in said), said
    build, built, _ = _next(made)                       # once: the next makes another
    assert built and build != left


def test_one_that_waits_in_vain_again_stays(made, monkeypatch):
    left = _left(made, monkeypatch)
    assert _left(made, monkeypatch) == left and _next(made)[:2] == (left, False)


@pytest.mark.parametrize("key, value", [("source_version", "another"), ("source_version", index.NOT_KNOWN), ("volume", "7"),
                                        ("fs_type", "ext"), ("volume_offset", "512"), ("complete", "0"), ("schema", "1"),
                                        ("ufs_reader", "0"), ("unanswered_dirs", "1")])
def test_one_that_is_not_right_is_not_used(made, monkeypatch, key, value):
    left, path = _left(made, monkeypatch), made[-1]
    db = sqlite3.connect(path.with_name("ix.new"))
    db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))
    db.commit()
    db.close()
    build, built, _ = _next(made)
    assert built and build != left


def test_a_source_with_no_known_version_loses_it_as_before(made, monkeypatch):
    whole, source, volume, path = made
    monkeypatch.setattr(index, "source_version", lambda disk: None)
    reader = _Reader(path)
    monkeypatch.setattr(index, "time", _Clock())
    with pytest.raises(index.IndexInUse, match="and the new one is lost"):
        index.build_index(volume, source, path, log=lambda _: None)
    reader.close()
    assert _is_old(path, whole)


def test_a_full_disk_is_not_filled_further(made, monkeypatch):
    whole, source, volume, path = made

    def full(*args):
        raise sqlite3.OperationalError("database or disk is full")
    monkeypatch.setattr(index, "_copy", full)
    with pytest.raises(sqlite3.OperationalError, match="disk is full"):
        index.build_index(volume, source, path, log=lambda _: None)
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
    assert _is_old(path, whole, beside=True)
    assert _next(made)[1] is False                      # it was finished: nothing is read again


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
