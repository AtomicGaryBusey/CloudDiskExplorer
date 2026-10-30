"""Windows behaviour found on the first Windows 11 x86-64 run (2026-10-30): redirected output in the ANSI code page,
a SQLite handle left open before a delete, and os.kill(pid, 0) as a liveness probe. Each is emulated here so the
tests fail on the old code on any platform; the last two tests run only on Windows, against the real thing."""

import collections
import gzip
import io
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from cdexp import cli, owner
from cdexp.gui import analysis
from test_gui import env  # noqa: F401 (fixture)
from test_owner import _image, _session

FIXTURES = Path(__file__).parent / "fixtures"


class _Console(io.TextIOWrapper):
    def isatty(self):
        return True


def test_redirected_output_is_utf8_with_lf_on_windows(monkeypatch):
    # a redirected stdout on Windows is cp1252 and strict: an emoji file name stopped `cdexp ls x > list.txt`
    piped = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    with pytest.raises(UnicodeEncodeError):
        piped.write("\U0001f4c1")
    monkeypatch.setattr(sys, "platform", "win32")
    out, err = io.TextIOWrapper(io.BytesIO(), encoding="cp1252"), io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    cli._utf8_redirected_output()
    print("\U0001f4c1 café")
    sys.stdout.flush()
    assert out.buffer.getvalue() == "\U0001f4c1 café\n".encode()   # UTF-8, and LF as `-o` files are
    assert err.encoding == "utf-8"


def test_a_windows_console_is_left_alone(monkeypatch):
    # the console is written with WriteConsoleW, which takes any name: not reconfigured
    monkeypatch.setattr(sys, "platform", "win32")
    console = _Console(io.BytesIO(), encoding="cp437")
    monkeypatch.setattr(sys, "stdout", console)
    cli._utf8_redirected_output()
    assert console.encoding == "cp437"


def test_a_stale_owner_table_is_rebuilt_with_no_handle_left_open(env, tmp_path, monkeypatch):
    # Windows cannot delete a file that is still open. sqlite3's `with` only commits, so a stale extents table was
    # unlinked while its connection was open: PermissionError, every run, until deleted by hand.
    session = _session(_image(tmp_path, "ntfs-meta.img.gz"))
    table = owner.build(session.volume, session.index)
    db = sqlite3.connect(table)
    db.execute("UPDATE meta SET value = '0' WHERE key = 'complete'")      # stale, as after a rebuilt index
    db.commit()
    db.close()

    still_open = collections.Counter()
    real_connect, real_unlink = sqlite3.connect, Path.unlink

    class Tracked(sqlite3.Connection):
        def __init__(self, database, *args, **kwargs):
            super().__init__(database, *args, **kwargs)
            self._name, self._done = str(database), False
            still_open[self._name] += 1

        def close(self):
            if not self._done:
                still_open[self._name] -= 1
                self._done = True
            super().close()

    def windows_unlink(path, *args, **kwargs):
        if still_open.get(str(path), 0) > 0:
            raise PermissionError(32, "The process cannot access the file because it is being used by another "
                                      "process", str(path))
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", lambda database, *a, **k: real_connect(database, *a, factory=Tracked, **k))
    monkeypatch.setattr(Path, "unlink", windows_unlink)
    rebuilt = owner.build(session.volume, session.index)
    session.close()
    with real_connect(rebuilt) as check:
        assert dict(check.execute("SELECT key, value FROM meta"))["complete"] == "1"


def test_stale_gui_results_are_cleaned_and_live_ones_kept(env):
    # a dead server's result file goes; a live process's (here the test's parent) stays
    finished = subprocess.Popen([sys.executable, "-c", "pass"])
    finished.wait()
    directory = cli.CONFIG / "gui" / "results"
    directory.mkdir(parents=True)
    dead = directory / f"{finished.pid}-job1-deadbeef.jsonl"
    live = directory / f"{os.getppid()}-job1-cafef00d.jsonl"
    dead.write_text("{}")
    live.write_text("{}")
    assert not analysis._pid_alive(finished.pid) and analysis._pid_alive(os.getppid())
    analysis.clean_stale_results()
    assert not dead.exists() and live.exists()


@pytest.mark.skipif(os.name != "nt", reason="the Windows console-control behaviour of os.kill(pid, 0)")
def test_the_liveness_probe_sends_no_ctrl_c_on_windows():
    # os.kill(pid, 0) on Windows is GenerateConsoleCtrlEvent(CTRL_C_EVENT): it killed the GUI server at startup
    finished = subprocess.Popen([sys.executable, "-c", "pass"])
    finished.wait()
    assert analysis._pid_alive(os.getpid()) and not analysis._pid_alive(finished.pid)   # and we are still here


@pytest.mark.skipif(sys.platform != "win32", reason="Windows' ANSI code page for a redirected stdout")
def test_ls_piped_on_windows_writes_utf8(tmp_path):
    image = tmp_path / "emoji.img"
    image.write_bytes(gzip.decompress((FIXTURES / "emoji.img.gz").read_bytes()))
    environ = {k: v for k, v in os.environ.items() if k not in ("PYTHONIOENCODING", "PYTHONUTF8")}
    environ["CDEXP_CACHE"], environ["CDEXP_CONFIG"] = str(tmp_path / "cache"), str(tmp_path / "config")
    result = subprocess.run([sys.executable, "-X", "utf8=0", "-m", "cdexp.cli", "ls", str(image), "/"],
                            capture_output=True, env=environ)
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")
    assert b"\r\n" not in result.stdout
    result.stdout.decode("utf-8")


def _export_sparse_img(tmp_path):
    """cdexp cp of /sparse.img (3 MiB, almost all zeros) from tests/fixtures/archives/sparse.tar; the output path."""
    out = tmp_path / "out"
    cli.main(["cp", "-o", str(out), str(FIXTURES / "archives" / "sparse.tar"), "/sparse.img"])
    return out / "sparse.img"


def _original_sparse_img():
    import argparse

    from cdexp import files

    session = cli.Session(argparse.Namespace(disk=str(FIXTURES / "archives" / "sparse.tar"), volume="auto"))
    try:
        return b"".join(files.stream(session.volume, session.disk, session.index.lookup("/sparse.img")))
    finally:
        session.close()


class _CountingSeeks:
    """An output file that counts the bytes extract() skips with a relative seek (the holes it leaves)."""

    def __init__(self, f):
        self.f, self.skipped = f, 0

    def __getattr__(self, name):
        return getattr(self.f, name)

    def seek(self, offset, whence=0):
        if whence == 1:
            self.skipped += offset
        return self.f.seek(offset, whence)


def _extract_sparse_img(tmp_path):
    import argparse

    from cdexp import files

    session = cli.Session(argparse.Namespace(disk=str(FIXTURES / "archives" / "sparse.tar"), volume="auto"))
    try:
        with open(tmp_path / "sparse.img", "xb") as f:
            out = _CountingSeeks(f)
            files.extract(session.volume, session.disk, session.index.lookup("/sparse.img"), out)
        return (tmp_path / "sparse.img").read_bytes(), out.skipped
    finally:
        session.close()


def test_an_export_leaves_holes_inside_a_big_chunk(env, tmp_path, monkeypatch):
    # The tar reader hands /sparse.img (3 MiB: 64 KiB pieces 0 and 48 hold data) over as ONE chunk; zeros were looked
    # for per chunk, so it was written out dense on every platform. They are now looked for in 64 KiB pieces, and the
    # output is marked sparse once, at the first hole (NTFS needs that). Whether a gap becomes a hole is then the
    # file system's call (APFS zero-fills gaps of a few MiB), so this counts what extract skips.
    from cdexp import files

    calls = []
    real = files.sparse.mark_sparse
    monkeypatch.setattr(files.sparse, "mark_sparse", lambda f: calls.append(f) or real(f))
    data, skipped = _extract_sparse_img(tmp_path)
    assert data == _original_sparse_img()
    assert len(calls) == 1 and skipped == 47 * 65536


def test_where_a_volume_cannot_hold_holes_the_zeros_are_written(env, tmp_path, monkeypatch):
    # NTFS refusing the sparse flag, or FAT/exFAT: the zeros are written, so the copy is right and the free-space
    # check counts them (a skipped gap there would be allocated anyway, uncounted)
    from cdexp import files

    monkeypatch.setattr(files.sparse, "mark_sparse", lambda f: False)
    data, skipped = _extract_sparse_img(tmp_path)
    assert data == _original_sparse_img() and skipped == 0
    assert _export_sparse_img(tmp_path).read_bytes() == data      # and through `cdexp cp`


def test_free_space_is_known_without_fstatvfs(tmp_path, monkeypatch):
    # Windows has no os.fstatvfs: the export's free-space guard returned None there and never stopped a copy
    from cdexp import files

    monkeypatch.delattr(os, "fstatvfs", raising=False)
    with open(tmp_path / "x.bin", "wb") as f:
        free = files._free_space(f)
    assert isinstance(free, int) and free > 0


def test_a_backslash_path_gets_a_hint_not_a_translation():
    assert cli._slash_hint("\\case") == "; image paths use '/': try /case"
    assert cli._slash_hint("\\Windows\\System32").endswith("try /Windows/System32")
    assert cli._slash_hint("/names/back\\slash") == ""        # a real name with a backslash in it: no hint


def test_the_remote_disk_page_cache_is_marked_sparse(tmp_path, monkeypatch):
    # chunks.bin holds pages at their disk offsets; on NTFS an unmarked file allocates the whole remote disk
    from cdexp import blob

    marked = []
    monkeypatch.setattr(blob.sparse, "mark_sparse", lambda f: marked.append(f) or True)
    store = blob.PageStore(tmp_path / "cache", 1 << 40, 1 << 20)       # a 1 TiB disk
    store.data.close()
    assert marked == [store.data]


@pytest.mark.skipif(sys.platform != "darwin", reason="F_PUNCHHOLE is macOS's")
def test_a_punched_hole_is_given_back_and_reads_as_zeros(tmp_path):
    # APFS allocates the gap a seek leaves (here 4 MiB of each 4 MiB + 4 KiB): punched out, it is free again
    from cdexp.sparse import punch_hole

    path = tmp_path / "holes.bin"
    with open(path, "wb") as f:
        for k in range(16):
            f.seek(k * (4 << 20))
            f.write(b"x" * 4096)
        f.flush()
        os.fsync(f.fileno())
        assert path.stat().st_blocks * 512 > 32 << 20
        for k in range(16):
            assert punch_hole(f, k * (4 << 20) + 4096, (4 << 20) - 4096)
    assert path.stat().st_blocks * 512 < 1 << 20
    data = path.read_bytes()
    assert all(data[k << 22:(k << 22) + 4096] == b"x" * 4096 for k in range(16))
    assert data.count(b"x") == 16 * 4096
