"""Windows behaviour found on the first Windows 11 x64 run (2026-10-30): redirected output in the ANSI code page,
a SQLite handle left open before a delete, and os.kill(pid, 0) as a liveness probe. Each is emulated here so the
tests fail on the old code on any platform; the last two tests run only on Windows, against the real thing."""

import collections
import errno
import io
import json
import os
import sqlite3
import subprocess
import shutil
import sys
import zipfile
from pathlib import Path

import pytest

from cdexp import case, cli, owner
from cdexp.gui import analysis
from test_gui import env  # noqa: F401 (fixture)
from test_owner import _image, _session
import fixturecopy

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


@pytest.mark.parametrize(("console", "named", "encoding", "written"), [
    (False, None, "utf-8", "Отчёт é 😀\n".encode()), (True, None, "koi8-r", "Отчёт ".encode("koi8-r") + b"\\xe9 \\U0001f600\n"),
    (False, "koi8-r", "koi8-r", "Отчёт ".encode("koi8-r") + b"\\xe9 \\U0001f600\n")])
def test_a_locale_that_is_not_utf8_elsewhere(monkeypatch, console, named, encoding, written):
    """`cdexp find` ended with an error at the first name that the locale has no letter for, its list cut there."""
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("PYTHONIOENCODING", named or "")
    out = (_Console if console else io.TextIOWrapper)(io.BytesIO(), encoding="koi8-r", newline="\n")            # as the system that it plays has it
    monkeypatch.setattr(sys, "stdout", out)
    cli._utf8_redirected_output()
    print("Отчёт é 😀")
    out.flush()
    assert out.buffer.getvalue() == written and out.encoding == encoding


def test_a_list_is_whole_in_a_locale_that_is_not_utf8(tmp_path):
    with zipfile.ZipFile(tmp_path / "a.zip", "w") as made:
        for name in ("表題.txt", "Отчёт é.txt", "z.txt"):
            made.writestr(name, "x")
    base = {**os.environ, "PYTHONPATH": str(Path(cli.__file__).parents[1]), "CDEXP_CONFIG": str(tmp_path / "c"), "CDEXP_CACHE": str(tmp_path / "k"),
            "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0", "LC_ALL": "C"}
    for more, first in (({}, "表題.txt"), ({"PYTHONIOENCODING": "ascii"}, "\\u8868\\u984c.txt")):
        run = subprocess.run([sys.executable, "-m", "cdexp", "find", str(tmp_path / "a.zip"), "*.txt"], env={**base, **more}, capture_output=True, timeout=60)
        said = run.stdout.decode()
        assert run.returncode == 0 and said.count(".txt") == 3, run.stderr
        assert first in said or sys.platform == "win32"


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
    import contextlib

    with contextlib.closing(real_connect(rebuilt)) as check:    # sqlite's own `with` commits; it does not close
        assert dict(check.execute("SELECT key, value FROM meta"))["complete"] == "1"


def test_stale_gui_results_are_cleaned_and_live_ones_kept(env):
    # a dead server's result file goes; a live process's (here the test's parent) stays
    finished = subprocess.Popen([sys.executable, "-c", "pass"])
    finished.wait()
    directory = cli.CONFIG / "gui" / "results"
    directory.mkdir(parents=True)
    dead = directory / f"{finished.pid}-job1-deadbeef.jsonl"
    live = directory / f"{os.getppid()}-job1-cafef00d.jsonl"
    dead.write_text("{}", encoding="utf-8")
    live.write_text("{}", encoding="utf-8")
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
    fixturecopy.unpack(FIXTURES / "emoji.img.gz", image)
    environ = {k: v for k, v in os.environ.items() if k not in ("PYTHONIOENCODING", "PYTHONUTF8")}
    environ["CDEXP_CACHE"], environ["CDEXP_CONFIG"] = str(tmp_path / "cache"), str(tmp_path / "config")
    result = subprocess.run([sys.executable, "-X", "utf8=0", "-m", "cdexp.cli", "ls", str(image), "/"],
                            capture_output=True, env=environ)
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")
    assert b"\r\n" not in result.stdout
    result.stdout.decode("utf-8")


def test_a_reader_that_quits_early_is_no_error(tmp_path):
    # `cdexp ls ... | head`, `| more`, `| Select-Object -First 3`: on Windows the write after the reader has gone
    # is OSError EINVAL, not BrokenPipeError, and cdexp said "error: OSError: [Errno 22] Invalid argument" and
    # exited with 2
    archive = tmp_path / "many.zip"
    with zipfile.ZipFile(archive, "w") as z:
        for n in range(3000):                                    # far more than a pipe holds
            z.writestr(f"a-long-enough-name-to-fill-the-pipe-{n:05}.txt", b"")
    child = subprocess.Popen([sys.executable, "-m", "cdexp.cli", "ls", str(archive), "/"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    child.stdout.readline()
    child.stdout.close()
    said = child.stderr.read().decode("utf-8", "replace")
    child.stderr.close()
    assert child.wait() == 0, said
    assert "error" not in said and "Exception ignored" not in said, said


def _with_a_reader_gone(tmp_path, body: str) -> tuple[int, str]:
    """(status, stderr) of `cdexp sources` whose command is `body`, run once nothing reads its stdout any more."""
    code = ("import errno, sys\nfrom cdexp import cli\nsys.stdin.read()\n"
            f"def command(args):\n    {body}\ncli.cmd_sources = command\ncli.main(['sources'])\n")
    child = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE)
    child.stdout.close()
    child.stdin.close()
    said = child.stderr.read().decode("utf-8", "replace")
    child.stderr.close()
    return child.wait(), said


@pytest.mark.parametrize("body, status", [
    ("print('a line that is still in the buffer as the command ends')", 0),
    ("print('x'); raise BrokenPipeError", 0),       # macOS and Linux: what was buffered failed again at exit
    ("print('x'); return 1", 1),                    # a command's own status is not the reader's to change
])
def test_output_still_buffered_when_the_reader_has_gone(tmp_path, body, status):
    got, said = _with_a_reader_gone(tmp_path, body)
    assert got == status and "Exception ignored" not in said and "error" not in said, (got, said)


@pytest.mark.parametrize("body, cut", [
    ("print('a line that is still in the buffer as the command ends')", True),
    ("print('x' * 1_000_000)", True),               # cut while it is written
    ("pass", None),
])
def test_the_examination_record_says_that_output_was_cut(tmp_path, monkeypatch, body, cut):
    from cdexp import casereport

    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "config"))
    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    folder = tmp_path / "case"
    subprocess.run([sys.executable, "-m", "cdexp.cli", "case", "open", str(folder)], check=True, capture_output=True)
    assert _with_a_reader_gone(tmp_path, body)[0] == 0
    last = json.loads((folder / case.RECORD).read_text(encoding="utf-8").splitlines()[-1])
    assert (last["event"], last["command"], last["status"], last.get("output_cut")) == ("command", "sources", 0, cut)
    subprocess.run([sys.executable, "-m", "cdexp.cli", "case", "report", "-o", str(tmp_path / "report.md")], check=True,
                   capture_output=True)
    assert ("the output of 1 was cut" in (tmp_path / "report.md").read_text(encoding="utf-8")) == bool(cut)


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows gives EINVAL for a reader that has gone")
@pytest.mark.parametrize("body", [
    "open('not?a?name', 'w')",                                     # an -o file that cannot be made
    "raise OSError(errno.EINVAL, 'negative seek position -1')",    # a damaged image's offset
])
def test_another_invalid_argument_is_said_though_the_reader_has_gone(tmp_path, body):
    got, said = _with_a_reader_gone(tmp_path, body)
    assert got == 2 and "OSError" in said, (got, said)


def test_a_write_that_fails_as_the_command_ends_is_recorded(monkeypatch, capsys, tmp_path):
    # `> file` on a full disk: the last of the output was written at Python's exit, after the examination record
    # had the command ending with 0
    class Full(io.StringIO):
        def flush(self):
            raise OSError(errno.ENOSPC, "No space left on device")

    recorded = []
    monkeypatch.setattr(cli, "cmd_sources", lambda args: print("x"))
    from cdexp import case

    monkeypatch.setattr(case, "record_command", lambda config, args, started, status, *a, **k: recorded.append(status))
    full = Full()
    monkeypatch.setattr(sys, "stdout", full)
    with pytest.raises(SystemExit) as stopped:
        cli.main(["sources"])
    monkeypatch.undo()
    assert stopped.value.code == 2 and recorded == [2] and "No space left" in capsys.readouterr().err


def test_a_cut_cat_of_an_unpinned_source_ends_quietly_too(tmp_path):
    # cat adds a note to an error of a source whose pages were reused, and on Windows took the reader's going for one
    archive = tmp_path / "big.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("big.bin", b"x" * (1 << 20))
    code = ("import sys\nfrom cdexp import cli\nsys.stdin.read()\n"
            "cli.reused_note = lambda session, entry: 'pages were reused'\n"
            f"cli.main(['cat', {str(archive)!r}, '/big.bin'])\n")
    child = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE)
    child.stdout.close()          # gone before cat writes: Windows then says EINVAL, not EPIPE
    child.stdin.close()
    said = child.stderr.read().decode("utf-8", "replace")
    child.stderr.close()
    assert child.wait() == 0 and "error" not in said and "Exception ignored" not in said, said


def test_another_invalid_argument_is_still_an_error(monkeypatch, capsys):
    def fails(args):
        raise OSError(errno.EINVAL, "Invalid argument")

    monkeypatch.setattr(cli, "cmd_sources", fails)
    with pytest.raises(SystemExit) as stopped:
        cli.main(["sources"])
    assert stopped.value.code == 2 and "Invalid argument" in capsys.readouterr().err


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


class _CountingWrites:
    """An output file that counts the bytes extract() writes (the rest of the file are the holes it leaves)."""

    def __init__(self, f):
        self.f, self.written = f, 0

    def __getattr__(self, name):
        return getattr(self.f, name)

    def write(self, data):
        self.written += len(data)
        return self.f.write(data)


def _allocated(path) -> int:
    """Bytes allocated to `path` (portable.allocated: GetCompressedFileSizeW on Windows)."""
    import portable

    return portable.allocated(path)


def _extract_sparse_img(tmp_path):
    import argparse

    from cdexp import files

    session = cli.Session(argparse.Namespace(disk=str(FIXTURES / "archives" / "sparse.tar"), volume="auto"))
    try:
        with open(tmp_path / "sparse.img", "xb") as f:
            out = _CountingWrites(f)
            files.extract(session.volume, session.disk, session.index.lookup("/sparse.img"), out)
        data = (tmp_path / "sparse.img").read_bytes()
        return data, len(data) - out.written
    finally:
        session.close()


def test_an_export_leaves_holes_inside_a_big_chunk(env, tmp_path, monkeypatch):
    # The tar reader hands /sparse.img (3 MiB: 64 KiB pieces 0 and 48 hold data) over as ONE chunk; zeros were looked
    # for per chunk, so it was written out dense on every platform. They are now looked for in 64 KiB pieces, and the
    # output is marked sparse once, at the first hole (NTFS needs that). The 3 MiB gap is made by setting the size
    # before the next write: APFS allocated it whole when a seek alone left it (gaps up to 16 MiB, macOS 27).
    from cdexp import files

    calls = []
    real = files.sparse.mark_sparse
    monkeypatch.setattr(files.sparse, "mark_sparse", lambda f: calls.append(f) or real(f))
    data, skipped = _extract_sparse_img(tmp_path)
    assert data == _original_sparse_img()
    assert len(calls) == 1 and skipped == 47 * 65536
    allocated = _allocated(tmp_path / "sparse.img")
    assert allocated is None or allocated <= 1 << 20, allocated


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
    store.close()
    assert marked == [store.data, store.guard]         # its pages, and the map of them


def test_the_page_cache_leaves_gaps_between_pages_unallocated(tmp_path):
    # pages are written at their disk offsets, often past the end of chunks.bin: APFS allocated each gap of up to
    # 16 MiB that such a write left, so the cache grew to the span read across, not the pages it holds. And pages of
    # zeros (most of a mostly empty disk) were written out: a test's 2 GiB VHD took 1,985 MiB of cache for 70 of data
    from cdexp import blob

    page = 64 << 10
    store = blob.PageStore(tmp_path / "cache", 1 << 30, page)
    runs = {0: b"a" * page, 48: b"b" * 2 * page, 160: b"c" * page, 20: b"d" * page,    # the last inside the file
            300: b"e" * page + bytes(2 * page) + b"f" * page, 400: b"g" * page + bytes(3 * page)}
    for first, data in runs.items():
        store.put_run(first, data)
    try:
        for first, data in runs.items():
            assert store.get(first, len(data)) == data
        assert store.get(1, page) is None and store.get(403, page) == bytes(page)     # never stored; stored as zeros
        assert all(store.has(p) for p in range(400, 404))
    finally:
        store.close()
    assert store.data_path.stat().st_size == 404 * page
    allocated = _allocated(store.data_path)
    assert allocated is None or allocated <= 640 << 10, allocated   # 25 MiB spanned, 512 KiB of data held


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
        if path.stat().st_blocks * 512 <= 32 << 20:
            # some APFS volumes (an external drive's, 2026-12-15) keep the gaps a seek leaves sparse: nothing is
            # allocated there, so there is nothing to give back and this cannot be shown here
            pytest.skip("this volume keeps the gaps a seek leaves sparse: no allocated space to punch out")
        for k in range(16):
            assert punch_hole(f, k * (4 << 20) + 4096, (4 << 20) - 4096)
    assert path.stat().st_blocks * 512 < 1 << 20
    data = path.read_bytes()
    assert all(data[k << 22:(k << 22) + 4096] == b"x" * 4096 for k in range(16))
    assert data.count(b"x") == 16 * 4096


def test_the_gui_reads_a_local_image_without_os_pread(tmp_path, monkeypatch):
    # Windows has no os.pread: every GUI read of a local raw image failed (502, "module 'os' has no attribute
    # 'pread'"). Found by the Windows suite run at 4304e13.
    from cdexp.disk import LocalDisk
    from cdexp.gui.state import DiskView

    image = tmp_path / "raw.img"
    image.write_bytes(bytes(range(256)) * 64)
    monkeypatch.delattr(os, "pread", raising=False)
    view = DiskView(LocalDisk(str(image)))
    view.seek(1000)
    assert view.read(300) == (bytes(range(256)) * 64)[1000:1300]


def test_a_parent_beside_a_child_is_found_on_a_windows_path(monkeypatch):
    # posixpath's dirname of C:\imgs\child.vmdk is "": the parent was looked for in the current folder, and VMDK,
    # qcow2, VHD, VHDX and VDI chains given as Windows paths did not open
    import ntpath
    import types

    from cdexp import vhd

    monkeypatch.setattr(vhd, "os", types.SimpleNamespace(path=ntpath))
    assert vhd.relative_candidate(r"C:\Users\AGB\imgs\child.vmdk", "base.vmdk") == r"C:\Users\AGB\imgs\base.vmdk"
    assert vhd.relative_candidate(r"C:\imgs\snap\child.vhdx", "..\\base.vhdx") == r"C:\imgs\base.vhdx"
    assert vhd.relative_candidate("https://h/c/d/child.vhd?sig=x", "base.vhd") == "https://h/c/d/base.vhd?sig=x"


def test_a_bare_compressed_file_is_named_from_a_windows_path(monkeypatch):
    # notes.txt.zst given as C:\...\notes.txt.zst listed its member as "\Users\...\notes.txt"
    import ntpath
    import types

    from cdexp import archive

    monkeypatch.setattr(archive, "os", types.SimpleNamespace(path=ntpath, sep="\\"))
    assert archive.source_name(types.SimpleNamespace(path=r"C:\Users\AGB\fixtures\notes.txt.zst")) == "notes.txt.zst"
    assert archive.source_name(types.SimpleNamespace(url="https://h/c/random.bin.xz?sig=x")) == "random.bin.xz"


def test_bundles_open_where_there_is_no_o_nofollow(tmp_path, monkeypatch):
    # os.O_NOFOLLOW does not exist on Windows: opening any band of a local Parallels or sparse bundle raised
    # AttributeError. The realpath check before the open still refuses a link out of the bundle.
    from cdexp import parallels

    (tmp_path / "b.hdd").mkdir()
    (tmp_path / "b.hdd" / "band").write_bytes(b"data")
    monkeypatch.delattr(os, "O_NOFOLLOW", raising=False)
    opener = parallels.local_opener(str(tmp_path / "b.hdd"))
    with opener(str(tmp_path / "b.hdd" / "band")) as f:
        assert f.read() == b"data"


def test_a_refused_connection_is_described_in_windows_words():
    import requests

    from cdexp import blob

    exc = requests.ConnectionError("HTTPConnectionPool(host='127.0.0.1', port=9): Max retries exceeded (Caused by "
                                   "NewConnectionError('[WinError 10061] No connection could be made because the "
                                   "target machine actively refused it'))")
    assert blob._plain_failure(exc, "127.0.0.1") == "127.0.0.1 refused the connection"


def test_windows_own_tar_is_used_as_bsdtar_only_from_system32(monkeypatch):
    # Windows 10 and later ship libarchive's bsdtar as System32\tar.exe; cdexp looked only for "bsdtar" on the PATH.
    # It is taken by its full path, never a tar.exe from the PATH, and only when it says it is bsdtar (Git's is GNU).
    import subprocess
    import types

    from cdexp.archive import external

    ran = []

    def version(says):
        def run(argv, **_):
            ran.append(argv)
            return types.SimpleNamespace(stdout=says)
        return run

    monkeypatch.setattr(external, "program", lambda name: None)
    monkeypatch.setattr(external.os, "name", "nt")
    monkeypatch.setenv("SystemRoot", "C:\\Windows")
    for says, found in (("bsdtar 3.7.7 - libarchive 3.7.7 zlib/1.2.13.1-motley\n", True),
                        ("tar (GNU tar) 1.35\n", False)):
        monkeypatch.setattr(external, "_WINDOWS_TAR", [])
        monkeypatch.setattr(external.subprocess, "run", version(says))
        exe = external.os.path.join("C:\\Windows", "System32", "tar.exe")
        assert external.bsdtar() == (exe if found else None)
        assert ran[-1] == [exe, "--version"]
    monkeypatch.setattr(external.subprocess, "run", subprocess.run)
    monkeypatch.setattr(external, "program", lambda name: "/usr/bin/bsdtar" if name == "bsdtar" else None)
    assert external.bsdtar() == "/usr/bin/bsdtar"        # one on the PATH named bsdtar comes first


def test_an_access_list_is_private_only_with_this_user_system_and_administrators():
    # cdexp/private.py's check (the security review of 0760db2): protected, and nobody but this user (by SID, not
    # "owner rights": a folder someone else made would let its owner in), SYSTEM and Administrators
    from cdexp.private import is_private

    me = "S-1-5-21-1-2-3-1001"
    ours = f"D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
    assert is_private(ours, me) and is_private("D:PAI(A;;FA;;;SY)(A;;FA;;;" + me + ")", me)
    assert not is_private(ours.replace("D:P", "D:", 1), me)                     # inherits from the folder above
    assert not is_private(ours + "(A;;FR;;;WD)", me)                             # Everyone may read
    assert not is_private(ours.replace(me, "S-1-5-21-1-2-3-1002"), me)           # another user
    assert not is_private(f"D:P(A;;FA;;;OW)(A;;FA;;;SY)", me)                    # whoever owns it
    assert not is_private(ours + "(OA;;FA;;;WD)", me) and not is_private(None, me) and not is_private("", me)
    assert is_private("D:P(A;;FA;;;LA)(A;;FA;;;SY)", "S-1-5-21-1-2-3-500")     # the built-in Administrator account


def test_a_sparse_bundle_is_known_by_a_windows_path_to_its_info_plist(monkeypatch):
    # is_sparse_bundle looked for "/Info.plist" and ".sparsebundle/" only: a Windows path to one was a plain file
    import ntpath
    import types

    from cdexp import applesparse

    monkeypatch.setattr(applesparse, "os", types.SimpleNamespace(path=ntpath, sep="\\"))
    assert applesparse.is_sparse_bundle(r"C:\cases\b.sparsebundle\Info.plist")
    assert not applesparse.is_sparse_bundle(r"C:\cases\b.sparsebundle\token")
    assert applesparse.is_sparse_bundle("https://h/c/b.sparsebundle/Info.plist?sig=x")


def test_gui_result_pages_count_newlines_as_written(tmp_path, monkeypatch):
    # StoredResult kept each row's offset counting "\n"; Windows' text mode wrote "\r\n", so every page after the first
    # seeked into the middle of a row (500, JSONDecodeError). Written with newline="\n" now: one byte per row end.
    import types

    from cdexp import ops
    from cdexp.gui import analysis

    monkeypatch.setattr(analysis.cli, "CONFIG", tmp_path / "config")
    rows = [{"n": n, "text": f"row {n}"} for n in range(25)]
    job = types.SimpleNamespace(id=1, check_cancelled=lambda: None, update=lambda *a: None)
    stored = analysis.StoredResult(job, ops.Result("x", [("n", "n")], iter(rows), {}))
    stored.fill(job)
    data = stored.path.read_bytes()
    assert b"\r" not in data and data.count(b"\n") == 25
    assert list(stored.rows(10, 5)) == rows[10:15] and list(stored.rows(24)) == rows[24:]


def test_a_capped_read_allocates_what_it_reads_not_its_cap():
    # sys.stdin.buffer.read(2 GiB + 1) in the mail store worker, and GzipFile.read(512 MiB + 1) for a compressed log,
    # allocated their cap before reading: 2 GB for a 4 KiB store (the Windows suite's test_mailstore peak)
    import gzip
    import io
    import tracemalloc

    from cdexp.seeking import read_at_most

    data = gzip.compress(b"x" * 5000)
    tracing = tracemalloc.is_tracing()
    tracemalloc.start()
    tracemalloc.reset_peak()
    held = tracemalloc.get_traced_memory()[0]
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as fh:
        out = read_at_most(fh, (512 << 20) + 1)
    peak = tracemalloc.get_traced_memory()[1] - held
    if not tracing:
        tracemalloc.stop()
    assert out == b"x" * 5000 and peak < 16 << 20, peak
    assert read_at_most(io.BytesIO(b"abcdef"), 4) == b"abcd"          # the cap, as fh.read(cap)


def _text_io_without_an_encoding(path):
    """(line, what) of each call in a source file that reads or writes text in the locale's encoding: a subprocess
    in text mode, open() in text mode, read_text() or write_text(), with no encoding given."""
    import ast

    out = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if not isinstance(node, ast.Call):
            continue
        keywords = {k.arg: k.value for k in node.keywords if k.arg}
        if "encoding" in keywords:
            continue
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if name in ("run", "Popen", "check_output", "check_call", "call") and isinstance(func, ast.Attribute) \
                and getattr(func.value, "id", "") == "subprocess":
            if any(isinstance(keywords.get(k), ast.Constant) and keywords[k].value is True
                   for k in ("text", "universal_newlines")):
                out.append((node.lineno, "a subprocess in text mode"))
        elif name == "open" and isinstance(func, ast.Name):
            mode = node.args[1] if len(node.args) > 1 else keywords.get("mode")
            if mode is None or (isinstance(mode, ast.Constant) and isinstance(mode.value, str)
                                and "b" not in mode.value):
                out.append((node.lineno, "open() in text mode"))
        elif name == "read_text" and isinstance(func, ast.Attribute) and not node.args:
            out.append((node.lineno, "read_text()"))
        elif name == "write_text" and isinstance(func, ast.Attribute) and len(node.args) < 2:
            out.append((node.lineno, "write_text()"))
    return out


def test_no_text_is_read_or_written_in_the_locales_encoding():
    """Windows' locale encoding is cp1252, not UTF-8: a tool's output or a file read without naming an encoding
    turns non-ASCII names into other letters there, or fails on a byte cp1252 does not define. Fifteen subprocess
    calls in cdexp and its tools read their output so before 2026-12-03 (git, pytest, PhotoRec, gcloud, tar,
    ssh-keygen). Every text read and write in cdexp and tools names its encoding; this test reads the source."""
    root = Path(__file__).parent.parent
    found = [f"{path.relative_to(root)}:{line}: {what}"
             for folder in ("cdexp", "tools") for path in sorted((root / folder).rglob("*.py"))
             if "static" not in path.parts for line, what in _text_io_without_an_encoding(path)]
    assert found == []


@pytest.mark.parametrize("folder", ["tests", "bench", "docs"])
def test_nor_do_the_tests_read_or_write_a_file_so(folder):
    """Two tests that read cdexp's own source failed on Windows alone, once one file had a letter with a byte that cp1252 does not define
    (2027-01-02). The output of programs is left out here: that of the system's own ones is in the system's encoding."""
    root = Path(__file__).parent.parent
    files = sorted((root / folder).rglob("*.py"))
    found = [f"{path.relative_to(root)}:{line}: {what}" for path in files for line, what in _text_io_without_an_encoding(path) if what != "a subprocess in text mode"]
    assert files and found == []


def test_a_folder_is_removed_past_read_only_files(tmp_path):
    """Windows refuses to delete a file marked read-only, which git's object files are: a plain rmtree with
    ignore_errors left the .git folders of the tests' repositories in each CI run's temporary folder (Windows 11
    x64, 2026-12-03). remove_tree makes such a file writable and tries again, and says what it could not remove.
    On POSIX it is a folder without write permission that blocks its files' removal: the same call clears that."""
    import stat

    from cdexp import winpath

    tree = tmp_path / "repo" / ".git" / "objects" / "ab"
    tree.mkdir(parents=True)
    packed = tree / "cdef0123"
    packed.write_bytes(b"object")
    packed.chmod(stat.S_IREAD)                          # read-only: what Windows will not delete
    if sys.platform != "win32":
        tree.chmod(stat.S_IREAD | stat.S_IEXEC)         # and what POSIX will not delete from
    try:
        shutil.rmtree(tmp_path / "repo", ignore_errors=True)
        assert packed.exists()                          # the plain way leaves it, and says nothing
        assert winpath.remove_tree(tmp_path / "repo") == []
        assert not (tmp_path / "repo").exists()
    finally:
        if tree.exists():
            tree.chmod(stat.S_IRWXU)
    assert winpath.remove_tree(tmp_path / "not there") == []


def test_cdexp_starts_without_a_home_folder_when_its_folders_are_named(tmp_path):
    """On Windows a process started without USERPROFILE has no home (Path.home() raises): cdexp stopped with a
    traceback before it read a single argument, though CDEXP_CONFIG and CDEXP_CACHE named both of its folders
    (Windows 11 x64, 2026-12-03: a service, a scheduled task or a launcher with a minimal environment starts it so).
    Here the home is taken away on any platform. Without the folders named, it says which variable to set."""
    code = ("import pathlib, sys\n"
            "def none(cls=None):\n    raise RuntimeError('Could not determine home directory.')\n"
            "pathlib.Path.home = classmethod(none)\n"
            "from cdexp import cli\n"
            "sys.argv = ['cdexp', '--version']\n"
            "cli.main()\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CDEXP_", "AZVHD_"))}
    named = {**env, "CDEXP_CONFIG": str(tmp_path / "config"), "CDEXP_CACHE": str(tmp_path / "cache")}
    done = subprocess.run([sys.executable, "-c", code], env=named, capture_output=True, text=True, encoding="utf-8")
    assert done.returncode == 0 and "Traceback" not in done.stderr, done.stderr
    assert done.stdout.strip()
    bare = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, encoding="utf-8")
    assert bare.returncode != 0 and "Traceback" not in bare.stderr
    assert "CDEXP_CONFIG" in bare.stderr and "no home folder" in bare.stderr
