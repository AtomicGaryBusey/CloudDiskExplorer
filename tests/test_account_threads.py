"""Reads made on other threads: a thread has neither the run (account.current) nor the file being read, unless they are
handed to it (account.handed). A read there that got no answer was in no account, or was taken for a damaged archive."""

import bz2
import io
import random
import re
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from cdexp import account, blob, preserve, unread
from cdexp.archive import external, stream
from test_account import source  # noqa: F401  (fixture)
from test_gui import env  # noqa: F401  (fixture)

GONE = "example.org did not answer in time"
PACKAGE = Path(account.__file__).parent


def test_very_many_files_not_read_are_counted_without_their_names(monkeypatch):
    """Each was looked for in a list of all those before it, and every path was kept twice (the Daybreak review,
    2026-12-25)."""
    run, failure = account.Account(), blob.RemoteError(GONE)
    for n in range(3000):
        for _ in range(2):
            run.failed(failure, f"/folder/{n}\udcff")
    found = run.summary()
    assert (found["reads"], found["files"], len(found["paths"])) == (6000, 3000, 100) and "files_at_least" not in found
    assert len(run.files.names) == len(run._row.names) == account.MAX_PATHS         # no other path is held
    assert not any(isinstance(key, str) for key in (*run.files._keys.values, *run._row._keys.values))
    assert "3000 files were not read" in run.note() and " and 2997 more" in run.note()
    mark = run.mark()
    run.failed(failure, "/again")
    run.forget(mark)                                        # asked again, and given
    assert len(run.files) == 3000 and "/again" not in run.files and "/folder/7\udcff" in run.files
    run.forget((1, failure, 2, 1, 0))
    assert list(run.files) == ["/folder/0\udcff", "/folder/1\udcff"] and len(run.files) == 2 and len(run._row) == 1
    run = account.Account()                                 # a build, in a part of the volume that no path names yet
    for run.part in (object(), object(), "/folder"):
        run.failed(failure, None)
        run.failed(failure, None)
    assert (run.reads, run.others, len(run._row), len(run.files)) == (6, 6, 3, 0)
    monkeypatch.setattr(account, "MAX_COUNTED", 2)
    run = account.Account()
    for name in "abc":
        run.failed(failure, name)
    assert run.summary()["files"] == 2 and run.summary()["files_at_least"] is True
    assert "at least 2 files were not read" in run.note()


class _Source(io.BytesIO):
    """Gives no answer for what lies from `bad` on, once `bad` is set."""
    bad, there, threads = None, True, ()

    def read(self, n=-1):
        at = self.tell()
        data = super().read(n)
        if self.bad is not None and at + len(data) > self.bad:
            self.threads = {*self.threads, threading.current_thread() is threading.main_thread()}
            exc = blob.RemoteError(GONE)
            unread.met(exc, self)
            raise exc
        return data

    def answers(self):
        return self.there


def _bzip2(there):
    """A bzip2 file of some ten blocks whose magics are found (the scan of its bytes is answered), and whose blocks are
    then not given."""
    source = _Source(bz2.compress(random.Random(1).randbytes(3_000_000), 3))
    source.there, reader = there, stream.IndexedBzip2(source)
    real = reader._block

    def block(*args):
        source.bad = 1000
        return real(*args)
    reader._block = block
    return source, reader


@pytest.mark.parametrize("there", [True, False])
def test_a_block_of_a_bzip2_file_not_given_is_in_the_account_and_the_files(there):
    source, reader = _bzip2(there)
    run = account.Account(stops=True)

    class Opened:               # as an analysis has it: the reader of the blocks is under it, and not known by a path
        def read(self):
            return reader.read(10)
    fh = Opened()
    run.opened(fh, "/logs/big.bz2")
    with account.use(run), pytest.raises(OSError if there else account.Stopped):
        fh.read()
    assert source.threads == {False} and run.reads and list(run.files) == ["/logs/big.bz2"] and not run.others
    assert run.stopped_reason == ("" if there else account.GONE)


ECHO = "import shutil, sys; shutil.copyfileobj(sys.stdin.buffer, sys.stdout.buffer)"


def _through_a_tool(source, size):
    fs = SimpleNamespace(fh=io.BytesIO(bytes(100)), kind="7z")
    return external._run("tool", [sys.executable, "-c", ECHO], fs, SimpleNamespace(size=size, info={}),
                         feed=lambda sink: external._feed(source, sink))


@pytest.mark.parametrize("there", [True, False])
def test_an_archive_a_tool_is_fed_with_and_not_given_is_no_damage(there):
    source = _Source(bytes(3 * external.COPY))
    code, out, _ = _through_a_tool(source, 3 * external.COPY)
    out.close()
    assert code == 0
    source.bad, source.there = external.COPY, there
    run = account.Account(stops=True)
    with account.use(run), pytest.raises(blob.RemoteError if there else account.Stopped):
        _through_a_tool(source, 3 * external.COPY)
    assert source.threads == {False} and run.reads == 1 and bool(run.stopped) is not there


def test_a_tool_that_stops_reading_is_no_error():
    source = _Source(bytes(30 * external.COPY))
    code, out, _ = external._run("tool", [sys.executable, "-c", "import sys; sys.stdin.buffer.read(1)"],
                                 SimpleNamespace(fh=io.BytesIO()), SimpleNamespace(size=5, info={}),
                                 feed=lambda sink: external._feed(source, sink))
    out.close()
    assert code == 0


class _Told(blob.RemoteDisk):
    """Notes whether each request was made on the main thread."""

    def _request(self, *args, **kwargs):
        self.__dict__.setdefault("mine", set()).add(threading.current_thread() is threading.main_thread())
        return super()._request(*args, **kwargs)


def test_pages_of_a_file_read_in_parallel_count_when_the_file_is_read(source):  # noqa: F811
    """The page pool only reads ahead, and what fails there is told to no account. The read that needs a page is made on
    the thread that has the file open: it is that file's, and counts towards the files in a row."""
    far = _Told(source.url, page=512, max_request=512, readahead=0)
    far.read(8)
    source.bad = [(512, len(source.data))]
    run = account.Account(stops=True)

    class File:
        def __init__(self, at):
            self.at = at

        def read(self):
            far.seek(self.at)
            return far.read(100)
    size = 4 * 512
    assert len(source.data) > (account.MAX_IN_A_ROW + 1) * size
    with account.use(run):
        for n in range(1, account.MAX_IN_A_ROW + 1):
            fh, before = File(n * size), run.reads
            run.opened(fh, f"/f{n}")
            far.mine.clear()
            far.prefetch_ranges([(n * size, size)])
            assert far.mine == {False} and run.reads == before
            with pytest.raises(blob.RemoteError if n < account.MAX_IN_A_ROW else account.Stopped):
                fh.read()
    assert run.others == 0 and len(run.files) == account.MAX_IN_A_ROW and run.stopped_reason == account.IN_A_ROW


def test_a_whole_disks_hash_that_a_thread_could_not_read_for_ends_with_an_error(monkeypatch):
    class Session:
        def request(self, *args, **kwargs):
            raise blob.requests.ConnectionError("gone")
    monkeypatch.setattr(preserve, "http_session", Session)
    monkeypatch.setattr(preserve.time, "sleep", lambda s: None)
    with pytest.raises(preserve.PreserveError, match="reading the copy at 0: ConnectionError"):
        preserve.digests_of(SimpleNamespace(size=1 << 20, url="https://example.org/d", allocated=None), chunk=1 << 18)


# Every thread or pool the package starts, and why a read in it that gets no answer is not lost. A new one belongs here
# after the question was asked.
STARTED = {
    "archive/external.py": 2,       # the tool's output, no read of the source; its input: handed
    "archive/stream.py": 1,         # bzip2 blocks: handed
    "awake.py": 1,                  # holds off the computer's sleep: it reads nothing
    "blob.py": 3,                   # the ranges in use, without which all is read; pages read ahead (the test above); one
                                    # request of a job, whose answer or error the reader waits for and takes
    "carve.py": 1,                  # PhotoRec's output
    "gui/jobs.py": 1,               # a job: it has its own account
    "gui/server.py": 3,             # a file to delete, the browser window, standard input
    "mailstore.py": 2,              # a time limit; bytes already read, to the worker process
    "matching.py": 1,               # a time limit: it reads nothing
    "preserve.py": 1,               # the whole disk's hash: the error is raised (the test above)
}


def test_every_thread_is_known():
    found = {}
    for path in PACKAGE.rglob("*.py"):
        count = len(re.findall(r"threading\.(?:Thread|Timer)\(|(?:with|=) ThreadPoolExecutor\(",
                               path.read_text(encoding="utf-8")))
        if count:
            found[path.relative_to(PACKAGE).as_posix()] = count
    assert found == STARTED
