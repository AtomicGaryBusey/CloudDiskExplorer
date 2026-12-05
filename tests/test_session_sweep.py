"""A killed session's cache pages (blob.sweep_ended_sessions): emptied by a later process, a live session's never."""

import json
import subprocess
import sys
import textwrap

import pytest

from cdexp import blob, proclock


def _folder(root, name, lock=True):
    folder = root / name
    (folder / "index").mkdir(parents=True)
    (folder / "chunks.bin").write_bytes(b"page")
    (folder / "index" / "names.db").write_bytes(b"built from the pages")
    (folder / "source.json").write_text("{}")
    (folder / "audit.jsonl").write_text('{"event": "session"}\n')
    if lock:
        (folder / blob.SESSION_LOCK).write_bytes(b"")
    return folder


@pytest.fixture
def fresh(monkeypatch):
    monkeypatch.setattr(blob, "_SWEPT", set())
    monkeypatch.setattr(blob, "_SESSION_CACHES", set())
    monkeypatch.setattr(blob, "_SESSION_LOCKS", {})


HOLDER = textwrap.dedent("""
    import sys
    from cdexp import proclock
    fh = open(sys.argv[1], "a+b")
    assert proclock.try_hold(fh)
    print("held", flush=True)
    sys.stdin.read()
""")


def test_an_ended_sessions_pages_go_and_a_live_ones_stay(tmp_path, fresh):
    ended = _folder(tmp_path, "ended")
    live = _folder(tmp_path, "live")
    strong = _folder(tmp_path, "strong", lock=False)       # a strongly versioned source's: kept across sessions
    holder = subprocess.Popen([sys.executable, "-c", HOLDER, str(live / blob.SESSION_LOCK)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout.readline().strip() == "held"     # another process, alive, holds the live one's lock
        assert blob.sweep_ended_sessions(tmp_path) == [str(ended)]
        assert sorted(p.name for p in ended.iterdir()) == ["audit.jsonl", "source.json"]
        last = json.loads((ended / "audit.jsonl").read_text().splitlines()[-1])
        assert last["event"] == "pages removed" and last["by_session"] == blob.SESSION and last["whole"] is True
        for kept in (live, strong):
            assert {"audit.jsonl", "chunks.bin", "index", "source.json"} <= {p.name for p in kept.iterdir()}
        assert blob.sweep_ended_sessions(tmp_path) == []        # once per process
    finally:
        holder.stdin.close()
        holder.wait(timeout=30)
        holder.stdout.close()
    blob._SWEPT.clear()
    assert blob.sweep_ended_sessions(tmp_path) == [str(live)]   # its process has ended now
    assert not (live / "chunks.bin").exists() and (strong / "chunks.bin").exists()


def test_this_processs_own_session_is_never_swept_and_its_exit_removes_the_lock(tmp_path, fresh):
    own = tmp_path / "own"
    own.mkdir()
    (own / "chunks.bin").write_bytes(b"page")
    blob._forget_at_exit(own)
    assert (own / blob.SESSION_LOCK).is_file() and str(own) in blob._SESSION_LOCKS
    with open(own / blob.SESSION_LOCK, "r+b") as other:
        assert not proclock.try_hold(other)                     # held: another open of it sees that
    assert blob.sweep_ended_sessions(tmp_path) == [] and (own / "chunks.bin").exists()
    blob.forget_session_caches()
    assert sorted(p.name for p in own.iterdir()) == [] and not blob._SESSION_LOCKS


def test_a_lock_that_is_a_link_or_a_folder_is_not_followed(tmp_path, fresh):
    odd = _folder(tmp_path, "odd", lock=False)
    (odd / blob.SESSION_LOCK).mkdir()
    assert blob.sweep_ended_sessions(tmp_path) == [] and (odd / "chunks.bin").exists()
    if sys.platform != "win32":
        target = tmp_path / "elsewhere.lock"
        target.write_bytes(b"")
        linked = _folder(tmp_path, "linked", lock=False)
        (linked / blob.SESSION_LOCK).symlink_to(target)
        blob._SWEPT.clear()
        assert blob.sweep_ended_sessions(tmp_path) == [] and (linked / "chunks.bin").exists()
