"""A lock that another holds, and a file system that has none: proclock tells them apart on Windows too, and its callers
neither wait for a holder that is not there nor take a live session's folder for an ended one's."""

import errno
import os
import subprocess
import sys
import types

import pytest
from test_page_store import served  # noqa: F401 (fixture)

from cdexp import blob, crterror, index, proclock

HELD = [(errno.EACCES, 33), (errno.EACCES, None)]     # None: the C runtime has no number to ask for
NONE = [(errno.EACCES, 5), (errno.EDEADLK, 33), (errno.EINVAL, 1), (errno.EBADF, 0), (errno.EIO, None)]


@pytest.fixture
def windows(monkeypatch):
    """windows(number, winerror): msvcrt's locking fails with that error, as it does for LK_NBLCK, and the C runtime
    keeps that Windows number for it; the 33 of an earlier failure is there before."""
    def fail(number, winerror):
        kept = [33]

        def locking(fd, mode, length):
            assert (mode, length) == (2, 1)
            if winerror:
                kept[0] = winerror
            raise OSError(number, "from the C runtime")
        monkeypatch.setitem(sys.modules, "msvcrt", types.SimpleNamespace(LK_NBLCK=2, LK_UNLCK=0, locking=locking))
        monkeypatch.setattr(proclock, "sys", types.SimpleNamespace(platform="win32"))
        monkeypatch.setattr(crterror, "_doserrno", lambda: None if winerror is None else lambda: kept)
    return fail


@pytest.mark.parametrize("number, winerror", HELD + NONE)
def test_only_a_lock_another_holds_is_held(tmp_path, windows, number, winerror):
    windows(number, winerror)
    with open(tmp_path / "f", "w+b") as fh:
        if (number, winerror) in HELD:
            assert proclock.try_hold(fh) is False and proclock.hold(fh, 0.01) is False
        else:
            with pytest.raises(OSError) as raised:
                proclock.hold(fh, 5)           # said at once, not after the wait
            assert raised.value.errno == number


@pytest.mark.skipif(os.name != "nt", reason="the C runtime's Windows error is Windows'")
def test_a_lock_windows_refuses_is_not_held(tmp_path):
    """A handle that may neither read nor write: Windows answers access denied (5) to its lock, as a share may to every
    one, and the C runtime makes the same EACCES of it as of a lock another holds."""
    import ctypes
    import ctypes.wintypes as wintypes
    import msvcrt

    path = tmp_path / "f"
    path.write_bytes(b"")
    create = ctypes.WinDLL("kernel32", use_last_error=True).CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD,
                       wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    handle = create(str(path), 0x80, 7, None, 3, 0, None)       # FILE_READ_ATTRIBUTES, shared with all, OPEN_EXISTING
    assert handle != wintypes.HANDLE(-1).value, ctypes.get_last_error()
    with os.fdopen(msvcrt.open_osfhandle(handle, os.O_RDONLY), "rb", buffering=0) as fh:
        with pytest.raises(PermissionError):
            proclock.hold(fh, 5)


@pytest.mark.skipif(os.name != "nt", reason="the C runtime's Windows error is Windows'")
def test_a_lock_another_process_holds_is_held_until_it_ends(tmp_path):
    path = tmp_path / "f"
    path.write_bytes(b"")
    code = ("import sys\nfrom cdexp import proclock\nfh = open(sys.argv[1], 'r+b')\n"
            "print(proclock.try_hold(fh), flush=True)\nsys.stdin.read()")
    with subprocess.Popen([sys.executable, "-c", code, str(path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True) as other, open(path, "r+b") as fh:
        try:
            assert other.stdout.readline().strip() == "True"
            with pytest.raises(FileNotFoundError):
                os.open(tmp_path / "absent", os.O_RDONLY)       # its 2 is not the lock's
            assert proclock.try_hold(fh) is False
        finally:
            other.kill()
        other.wait()
        assert proclock.hold(fh, 5)
        proclock.release(fh)


@pytest.mark.parametrize("number, winerror", [(errno.EINVAL, 1), (errno.EACCES, 5)])
def test_a_build_where_there_are_no_locks_waits_for_nobody(tmp_path, windows, number, winerror):
    windows(number, winerror)

    def log(message):
        raise AssertionError(message)       # it would say so without end
    with index._one_build(tmp_path / "ix", "0", log) as (made, waited):
        assert made.name not in ("ix", "ix.new") and made.name.endswith(".new") and not waited


@pytest.mark.parametrize("number, winerror", [(errno.EACCES, 33), (errno.EACCES, 5), (errno.EINVAL, 1)])
def test_a_session_whose_lock_cannot_be_asked_for_counts_as_alive(tmp_path, monkeypatch, windows, number, winerror):
    folder = tmp_path / "live"
    folder.mkdir()
    for name in ("chunks.bin", blob.SESSION_LOCK):
        (folder / name).write_bytes(b"x")
    monkeypatch.setattr(blob, "_SWEPT", set())
    windows(number, winerror)
    assert blob.sweep_ended_sessions(tmp_path) == []
    assert (folder / "chunks.bin").exists() and (folder / blob.SESSION_LOCK).exists()


def test_a_page_cache_whose_lock_fails_is_read_around(served, windows):  # noqa: F811
    """The error is the cache's file system's: raised from a read, it would be taken for the source's."""
    url, data, cache = served
    with blob.RemoteDisk(url, cache_dir=cache) as disk:
        windows(errno.EINVAL, 1)
        assert disk.read(3) == data[:3] and not disk.store.has(0)
        disk.store.forget(0)
