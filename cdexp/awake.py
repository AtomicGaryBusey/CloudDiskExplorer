"""Keeps the computer from going to sleep for want of a user while cdexp works: a hash or an export of hours, started before
leaving, stopped a few minutes later with the computer, and a cloud disk's reads failed as it woke.

Only idle sleep is held off, and only while work of over a minute goes on. The display still turns off; a closed lid, a low battery or
the person's own "Sleep" still put it to sleep. CDEXP_ALLOW_SLEEP=1 turns this off. Linux is left alone: a desktop's idle sleep there
is asked of its session manager, and servers have none."""

from __future__ import annotations

import contextlib
import os
import subprocess
import sys
import threading

DELAY = 60.0                # seconds of work before sleep is held off: a shorter command starts nothing
CAFFEINATE = "/usr/bin/caffeinate"
ES_CONTINUOUS, ES_SYSTEM_REQUIRED = 0x80000000, 0x00000001

_lock = threading.Lock()
_works = 0                  # how many are at work in this process
_over: threading.Event | None = None


def _hold(over: threading.Event) -> None:
    """Waits DELAY, then holds sleep off until `over`. Windows ties it to the thread that asks, so this one stays."""
    if over.wait(DELAY):
        return
    if sys.platform == "darwin":
        try:                # -w: it ends with this process, however that ends
            child = subprocess.Popen([CAFFEINATE, "-i", "-w", str(os.getpid())], stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            return          # the work goes on all the same
        over.wait()
        child.terminate()
        child.wait()
    elif sys.platform == "win32":
        import ctypes

        ask = ctypes.WinDLL("kernel32").SetThreadExecutionState
        ask.argtypes, ask.restype = [ctypes.c_uint32], ctypes.c_uint32
        ask(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)
        over.wait()
        ask(ES_CONTINUOUS)


@contextlib.contextmanager
def held():
    """While the block runs. Blocks that overlap, in one thread or several, share one hold, which ends with the last."""
    global _works, _over
    if sys.platform not in ("darwin", "win32") or os.environ.get("CDEXP_ALLOW_SLEEP") == "1":
        yield
        return
    with _lock:
        _works += 1
        if _works == 1:
            _over = threading.Event()
            threading.Thread(target=_hold, args=(_over,), name="cdexp-awake", daemon=True).start()
    try:
        yield
    finally:
        with _lock:
            _works -= 1
            if not _works:
                _over.set()
