"""What the disk's source did not give, for one run (a command, or one analysis): one account, which every reader adds to.

A read whose retries are used up says nothing of what the disk holds. Whatever an analysis then makes of it (a file
passed over, a table with no rows, "there is none"), the account has it: the readers of a source (blob.py), and the
windows onto a disk (disk.SubFile), tell it of each read that got no answer, whoever catches the error after that.
Damage of the disk itself is no such read (unread.damage): it is said with its place, and is not counted here.

`analysis` is put around every analysis (ops.py). It says in the result what is missing: `summary["source_failures"]`
and the first note. It also ends a run whose source is gone. After a failed read, a block the source gave earlier is
asked for again, past every cache: if that fails too, the run stops there and the rows found before are kept; if it is
answered, the fault is the file's own, and the run goes on, but not past MAX_IN_A_ROW such files with none read well in
between. `Stopped` is no Exception, as gui.jobs.Cancelled: an analysis passes over a file for any error of its own.
"""

from __future__ import annotations

import contextlib
import contextvars
import functools
import sys
import threading
import weakref

MAX_PATHS = 100             # files named in source_failures; the count goes on
MAX_NAMED = 3               # and in the note
MAX_IN_A_ROW = 3            # files not read, one after the other, though the source answers: the run stops
MAX_HANDLES = 4096          # open files whose path is kept, the last ones opened
MAX_FRAMES = 1000
SAID = "INCOMPLETE: "
EXIT_STATUS = 3             # a command that finished, with something the source did not give (cli.main)
NO_ANSWER = "the disk's source did not answer"
NOT_READ = f"not read: {NO_ANSWER}"    # what a row says of a file, or of a part of it


def named(paths: list[str]) -> str:
    """The first MAX_NAMED of `paths`, as printed, and how many more."""
    return ", ".join(paths[:MAX_NAMED]) + (f" and {len(paths) - MAX_NAMED} more" if len(paths) > MAX_NAMED else "")


_current: contextvars.ContextVar = contextvars.ContextVar("cdexp_account", default=None)


class Stopped(BaseException):
    """The analysis ends here: its source is gone, or gives nothing of file after file. `needed`: or it gave no answer to
    what the whole result rests on (unread.needed), so that there is no result."""

    needed = False


class Account:
    """The reads of one run that got no answer. `outer`: the account of the command the analysis runs in."""

    def __init__(self, stops: bool = False, outer: Account | None = None):
        self.stops, self.outer = stops, outer
        self.reads = 0                      # failed reads
        self.first: OSError | None = None   # the first one's error
        self.files: dict[str, bool] = {}    # each file a failed read was for, in order
        self.stopped = ""                   # why the run was ended early
        self.needed = 0                     # unread.needed blocks the run is in
        self._row: list[str] = []           # files not read, since one was read well
        self._last: str | None = None       # the file opened last
        self._handles: dict[int, tuple] = {}    # id(open file): (a weak reference to it, its path)

    # -- what readers tell -------------------------------------------------------------------------------------

    def opened(self, fh, path: str) -> None:
        """`fh` is `path`'s contents, opened to be read. The file opened before it was read well if nothing failed."""
        if self._last is not None and self._last != path and self._last not in self._row:
            self._row.clear()
        self._last = path
        try:
            kept = weakref.ref(fh)
        except TypeError:                   # (a file whose bytes were all read: nothing of it can fail now)
            return
        self._handles.pop(id(fh), None)
        self._handles[id(fh)] = (kept, path)
        if len(self._handles) > MAX_HANDLES:
            del self._handles[next(iter(self._handles))]

    def mark(self) -> tuple:
        """The account as it is, for `forget`."""
        return self.reads, self.first, len(self.files), len(self._row)

    def forget(self, mark: tuple) -> None:
        """What failed since `mark` was asked for again, and given: nothing of it is missing."""
        self.reads, self.first, files, row = mark
        for path in list(self.files)[files:]:
            del self.files[path]
        del self._row[row:]

    def failed(self, exc: OSError, path: str | None) -> None:
        self.reads += 1
        self.first = self.first or exc
        if path is not None:
            self.files[path] = True
            if path not in self._row:
                self._row.append(path)

    def path_of(self, frame) -> str | None:
        """The file being read where `frame` is: the outermost open file, or call of files.py for an entry, on the
        stack. None for a read of the file system's own structures, or of the disk."""
        from . import files

        found = None
        for _ in range(MAX_FRAMES):
            if frame is None:
                break
            code = frame.f_code
            if code.co_filename == files.__file__ and "entry" in code.co_varnames[:code.co_argcount]:
                with contextlib.suppress(Exception):
                    found = str(frame.f_locals["entry"]["path"])
            elif "self" in code.co_varnames[:1]:
                kept = self._handles.get(id(frame.f_locals.get("self")))
                if kept is not None and kept[0]() is frame.f_locals["self"]:
                    found = kept[1]
            frame = frame.f_back
        return found

    # -- what the run says -------------------------------------------------------------------------------------

    def summary(self) -> dict:
        found = {"reads": self.reads, "files": len(self.files), "paths": list(self.files)[:MAX_PATHS]}
        return found | ({"stopped": self.stopped} if self.stopped else {})

    def note(self) -> str:
        """What is missing, in a sentence; "" when every read was answered."""
        from .cli import _printable

        if not self.reads:
            return ""
        count = len(self.files)
        if count:
            named = ", ".join(_printable(path) for path in list(self.files)[:MAX_NAMED])
            said = (f"{SAID}{count} file{'s were' if count > 1 else ' was'} not read because the source did not answer: "
                    f"{named}" + (f" and {count - MAX_NAMED} more" if count > MAX_NAMED else ""))
        else:
            said = (f"{SAID}{self.reads} read{'s' if self.reads > 1 else ''} of the disk got no answer from its source, so "
                    "what they would have shown is missing here")
        return said + (f". {self.stopped}" if self.stopped else "") + ". Run it again"

    def tell(self, result) -> None:
        """Say in an ops.Result what is missing from it, as known now (asked again as its rows are read)."""
        if not self.reads:
            return
        result.summary["source_failures"] = self.summary()
        result.notes[:] = [self.note(), *(note for note in result.notes if not note.startswith(SAID))]


def current() -> Account | None:
    return _current.get()


_lock = threading.Lock()
_END = object()


@contextlib.contextmanager
def made_again():
    """For reads that are made again when they fail: the block ends well when one try was answered, and then the tries
    before it are no loss."""
    from . import unread

    marks, one = [], _current.get()
    while one is not None:
        marks.append((one, one.mark()))
        one = one.outer
    watches = [(watch, watch.first) for watch in getattr(unread._watches, "open", None) or ()]
    yield
    for watch, first in watches:        # nor is it one to the unread.answered blocks this is in
        watch.first = first
    for account, mark in marks:
        if account.reads != mark[0]:
            account.forget(mark)


@contextlib.contextmanager
def use(account: Account | None):
    token = _current.set(account)
    try:
        yield account
    finally:
        _current.reset(token)


def met(exc: OSError, reader=None) -> None:
    """A read got no answer (unread.met: `exc` is that error itself). `reader` is what reads the source, when it is the
    one to say so. An error is counted once, however many windows it leaves through. May raise Stopped."""
    account = _current.get()
    if account is None or getattr(exc, "cdexp_counted", None) is account:
        return
    try:
        exc.cdexp_counted = account
    except AttributeError:
        pass
    path = account.path_of(sys._getframe(1))
    with _lock:
        one: Account | None = account
        while one is not None:
            one.failed(exc, path)
            one = one.outer
    if not account.stops:
        return
    if account.needed:
        stop = Stopped()
        stop.needed = True
        raise stop from exc
    if not account.stopped:
        with use(None):                     # the question itself is no read of the run
            answers = reader.answers() if hasattr(reader, "answers") else None
        if answers is False:
            account.stopped = ("The source is gone: a block it gave earlier could not be read again either, so the run "
                               "stopped there, and these are the results found before")
        elif len(account._row) >= MAX_IN_A_ROW:
            account.stopped = (f"{MAX_IN_A_ROW} files in a row could not be read, so the run stopped there, and these are "
                               "the results found before")
    if account.stopped:
        one = account.outer
        while one is not None:              # the command says why too, in its last line
            one.stopped, one = one.stopped or account.stopped, one.outer
        raise Stopped(account.stopped) from exc


@contextlib.contextmanager
def _watched(account: Account):
    """A step of the analysis. An error after a read that got no answer is that read's: "there is none" of what could
    not be looked at is no answer, nor is the damage a parser sees in what it was not given."""
    with use(account):
        try:
            yield
        except (Exception, SystemExit) as exc:
            if account.first is None or exc is account.first or getattr(exc, "cdexp_whole", False):
                raise
            raise account.first from (None if exc.__cause__ is account.first else exc)


def _rows(account: Account, result, rows):
    rows = iter(rows)
    try:
        while True:
            try:
                with _watched(account):
                    row = next(rows, _END)
            except Stopped as stop:
                if stop.needed:
                    raise account.first from None
                break
            if row is _END:
                break
            yield row
    finally:
        with use(account), contextlib.suppress(Stopped):
            getattr(rows, "close", lambda: None)()
        account.tell(result)


def analysis(run):
    """`run`, a function that gives an ops.Result, with an account of its own; inside another analysis, `run` itself."""
    @functools.wraps(run)
    def accounted(*args, **kwargs):
        outer = _current.get()
        if outer is not None and outer.stops:
            return run(*args, **kwargs)
        account = Account(stops=True, outer=outer)
        try:
            with _watched(account):
                result = run(*args, **kwargs)
        except Stopped:
            raise account.first from None       # before there was a result: it has no rows to keep
        result.account = account
        if not isinstance(result.rows, (list, tuple)):      # read as they are asked for: the account goes on
            result.rows = _rows(account, result, result.rows)
        account.tell(result)
        return result
    return accounted
