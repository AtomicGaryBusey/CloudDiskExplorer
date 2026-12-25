"""A lock that another holds, and a file system that has none: proclock tells them apart on Windows too, and its callers
neither wait for a holder that is not there nor take a live session's folder for an ended one's."""

import errno
import sys
import types

import pytest
from test_page_store import served  # noqa: F401 (fixture)

from cdexp import blob, index, proclock

HELD = [errno.EACCES, errno.EDEADLK]
NONE = [errno.EINVAL, errno.EBADF, errno.EIO]


@pytest.fixture
def windows(monkeypatch):
    """windows(number): msvcrt's locking fails with that error, as it does for LK_NBLCK."""
    def fail(number):
        def locking(fd, mode, length):
            assert (mode, length) == (2, 1)
            raise OSError(number, "from the C runtime")
        monkeypatch.setitem(sys.modules, "msvcrt", types.SimpleNamespace(LK_NBLCK=2, LK_UNLCK=0, locking=locking))
        monkeypatch.setattr(proclock, "sys", types.SimpleNamespace(platform="win32"))
    return fail


@pytest.mark.parametrize("number", HELD + NONE)
def test_only_a_lock_another_holds_is_held(tmp_path, windows, number):
    windows(number)
    with open(tmp_path / "f", "w+b") as fh:
        if number in HELD:
            assert proclock.try_hold(fh) is False and proclock.hold(fh, 0.01) is False
        else:
            with pytest.raises(OSError) as raised:
                proclock.hold(fh, 5)           # said at once, not after the wait
            assert raised.value.errno == number


def test_a_build_where_there_are_no_locks_waits_for_nobody(tmp_path, windows):
    windows(errno.EINVAL)

    def log(message):
        raise AssertionError(message)       # it would say so without end
    with index._one_build(tmp_path / "ix", "0", log) as (made, waited):
        assert made.name not in ("ix", "ix.new") and made.name.endswith(".new") and not waited


@pytest.mark.parametrize("number", [errno.EACCES, errno.EINVAL])
def test_a_session_whose_lock_cannot_be_asked_for_counts_as_alive(tmp_path, monkeypatch, windows, number):
    folder = tmp_path / "live"
    folder.mkdir()
    for name in ("chunks.bin", blob.SESSION_LOCK):
        (folder / name).write_bytes(b"x")
    monkeypatch.setattr(blob, "_SWEPT", set())
    windows(number)
    assert blob.sweep_ended_sessions(tmp_path) == []
    assert (folder / "chunks.bin").exists() and (folder / blob.SESSION_LOCK).exists()


def test_a_page_cache_whose_lock_fails_is_read_around(served, windows):  # noqa: F811
    """The error is the cache's file system's: raised from a read, it would be taken for the source's."""
    url, data, cache = served
    with blob.RemoteDisk(url, cache_dir=cache) as disk:
        windows(errno.EINVAL)
        assert disk.read(3) == data[:3] and not disk.store.has(0)
        disk.store.forget(0)
