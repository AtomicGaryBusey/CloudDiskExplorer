"""A lock a process holds on a file for as long as it lives, so another process can tell whether it still does: the
operating system lets it go when the process ends, however it ends (killed, crashed). Used to tell a dead session's
cache folder from a live one's (blob.sweep_ended_sessions). On Windows a byte-range lock (msvcrt), on one byte far
past any content, as the examination record's (case.py); elsewhere flock, which is per open file, so it is seen even
by another open of the same file in the same process. A flock is shared with a child made by fork that does not exec
(the Linux ARM64 engineer's note, 2026-12-05): such a child would keep a dead session's folder counted as live (the
safe way to be wrong: nothing removed). cdexp has no fork-based workers today; subprocess execs and closes the file."""

from __future__ import annotations

import contextlib
import errno
import os
import sys
import time

from . import crterror

LOCK_AT = (1 << 31) - 1     # Windows: a byte no reader reads (a byte-range lock there stops reads of the bytes it covers)
LOCK_VIOLATION = 33         # Windows: ERROR_LOCK_VIOLATION, another handle has the byte


def try_hold(fh) -> bool:
    """Take the lock on the open file `fh` if nobody holds it: True when taken (and held until released, or until
    this process ends), False when another holder has it. Never waits. Any other error is raised: a file system or share
    without such locks is not one where another process holds it, which a caller would wait for without end. On Windows a
    lock that is held and one that is refused (access denied, 5) are both EACCES: the Windows number tells them apart."""
    if sys.platform == "win32":
        import msvcrt

        fh.seek(LOCK_AT)
        number = crterror.cleared()
        try:
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            if number() in (LOCK_VIOLATION, 0) and exc.errno == errno.EACCES:       # 0: there is no number to ask
                return False
            raise
        return True
    import fcntl

    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        if exc.errno in (errno.EWOULDBLOCK, errno.EAGAIN, errno.EACCES):
            return False
        raise
    return True


def hold(fh, wait: float) -> bool:
    """try_hold, tried again for up to `wait` seconds: False when another holder kept it all that time."""
    deadline = time.monotonic() + wait
    while not try_hold(fh):
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.001)
    return True


@contextlib.contextmanager
def alone(path, wait: float):
    """Held while the file `path` is locked by this caller, made if it is not there: gives False when another holder kept it for
    `wait` seconds. For a folder of folders that have a lock each: held while a new one gets its lock, and while others look
    for those whose lock nobody holds, which could otherwise find a lock file just made and not held yet."""
    # (O_BINARY: without it, Windows' C runtime takes a last byte of 0x1A off a file opened so)
    with os.fdopen(os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600), "r+b", buffering=0) as fh:
        held = hold(fh, wait)
        try:
            yield held
        finally:
            if held:
                release(fh)


def release(fh) -> None:
    if sys.platform == "win32":
        import msvcrt

        fh.seek(LOCK_AT)
        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        return
    import fcntl

    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
