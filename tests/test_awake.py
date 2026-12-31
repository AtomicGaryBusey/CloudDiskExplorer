"""A long command or job holds off the computer's idle sleep, and only while it runs."""

import subprocess
import sys
import threading
import time

import pytest

from cdexp import awake, cli, gui
from cdexp.gui.jobs import JobManager


@pytest.fixture
def holds(monkeypatch):
    """Each hold begun, as its `over` event; the platform is one that has them."""
    begun = []
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.delenv("CDEXP_ALLOW_SLEEP", raising=False)
    monkeypatch.setattr(awake, "_hold", begun.append)
    return begun


def test_overlapping_work_shares_one_hold_that_ends_with_the_last(holds):
    with awake.held():
        with awake.held():
            pass
        assert len(holds) == 1 and not holds[0].is_set()
    assert holds[0].is_set()
    with pytest.raises(ValueError):
        with awake.held():
            raise ValueError
    assert len(holds) == 2 and holds[1].is_set()


def test_it_can_be_turned_off(holds, monkeypatch):
    monkeypatch.setenv("CDEXP_ALLOW_SLEEP", "1")
    with awake.held():
        assert not holds
    monkeypatch.setenv("CDEXP_ALLOW_SLEEP", "0")            # says the opposite, and does it
    with awake.held():
        assert len(holds) == 1


def test_short_work_starts_nothing(monkeypatch):
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("a program was started"))
    over = threading.Event()
    over.set()
    awake._hold(over)


def test_a_command_holds_it_and_the_gui_server_only_for_its_jobs(holds, monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(cli, "cmd_limits", lambda args: seen.append(len(holds) == 1 and not holds[0].is_set()))
    monkeypatch.setattr(gui, "_run", lambda args: seen.append(len(holds)))
    cli.main(["limits"])
    assert seen == [True] and holds[0].is_set()
    cli.main(["gui"])
    assert seen == [True, 1]                    # waiting for someone to click is no work
    done = threading.Event()
    job = JobManager().start("analysis", "t", lambda job: seen.append(not holds[1].is_set()) or done.set())
    assert done.wait(10) and seen[-1] is True
    deadline = time.monotonic() + 10
    while (job.finished is None or not holds[1].is_set()) and time.monotonic() < deadline:
        time.sleep(0.01)
    assert holds[1].is_set()


@pytest.mark.skipif(sys.platform != "darwin", reason="asks macOS itself")
def test_macos_says_that_idle_sleep_is_held_off(monkeypatch):
    monkeypatch.delenv("CDEXP_ALLOW_SLEEP", raising=False)
    monkeypatch.setattr(awake, "DELAY", 0.0)
    started, real = [], subprocess.Popen
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: started.append(real(*a, **k)) or started[-1])

    def said():
        with real(["/usr/bin/pmset", "-g", "assertions"], stdout=subprocess.PIPE, text=True) as p:
            lines = p.stdout.read().splitlines()
        return any(started and f"pid {started[0].pid}(caffeinate)" in line and "PreventUserIdleSystemSleep" in line for line in lines)

    def until(wanted):
        deadline = time.monotonic() + 20
        while said() != wanted and time.monotonic() < deadline:
            time.sleep(0.1)
        return said() == wanted

    with awake.held():
        assert until(True)
    assert until(False) and started[0].wait(10) is not None


@pytest.mark.skipif(sys.platform != "win32", reason="asks Windows itself")
def test_windows_takes_the_request_and_its_end(monkeypatch):
    import ctypes

    monkeypatch.setattr(awake, "DELAY", 0.0)
    ask = ctypes.WinDLL("kernel32").SetThreadExecutionState
    ask.argtypes, ask.restype = [ctypes.c_uint32], ctypes.c_uint32
    states = []

    class Over(threading.Event):
        def wait(self, timeout=None):
            if timeout is None:                 # held: asking gives the state before, which is this thread's
                states.append(ask(awake.ES_CONTINUOUS | awake.ES_SYSTEM_REQUIRED))
            return timeout is None

    awake._hold(Over())
    states.append(ask(awake.ES_CONTINUOUS))
    assert states[0] & awake.ES_SYSTEM_REQUIRED and not states[1] & awake.ES_SYSTEM_REQUIRED
