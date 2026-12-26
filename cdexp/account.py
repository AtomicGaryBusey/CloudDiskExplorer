"""What the disk's source did not give, for one run (a command, or one analysis): one account, which every reader adds to.

A read whose retries are used up says nothing of what the disk holds. Whatever an analysis then makes of it (a file
passed over, a table with no rows, "there is none"), the account has it: the readers of a source (blob.py), and the
windows onto a disk (disk.SubFile), tell it of each read that got no answer, whoever catches the error after that.
Damage of the disk itself is no such read (unread.damage): it is said with its place, and is not counted here.

`analysis` is put around every analysis (ops.py). It says in the result what is missing: `summary["source_failures"]`
and the first note. It also ends a run whose source is gone. After a failed read, a block the source gave earlier is
asked for again, past every cache: if that fails too, the run stops there and the rows found before are kept; if it is
answered, the fault is the file's own, and the run goes on, but not past MAX_IN_A_ROW such files with none read well in
between, and after PATIENT_FILES of them the long waits of a patient job (blob.PATIENT_WAITS) are left out until a file is
read well: they are for a source that is away, not for a bad place. `Stopped` is no Exception, as gui.jobs.Cancelled: an
analysis passes over a file for any error of its own.

The build of a volume's index has an account as well (`Account(build=True)`, index.build_index). It stops when the source
is gone, as every run does; but not for folders not given while the source answers: those are asked for once more at its
end, and then the index says that they are missing.

Whoever asked for the work (`Asker`: a job's person, a command's) is heard and told while the source does not answer: a
cancel ends the tries, the waits between them and the question whether the source is there (`Cancelled`), and after the
first try that fails they are told what failed, that it is tried again, and the longest that can take.

A volume's index can be short too: folders the source did not give when it was built (Index.unanswered). A run that
rests on it says so in the same place, though every read of its own was answered.
"""

from __future__ import annotations

import contextlib
import contextvars
import functools
import hashlib
import math
import sqlite3
import sys
import threading
import time
import weakref

from . import bounded, fetchlimit

MAX_PATHS = 100             # files named in source_failures; the count goes on
MAX_COUNTED = 1_000_000     # files not read that are told apart, so that each is counted once; "at least" past them
MAX_NAMED = 3               # and in the note
MAX_IN_A_ROW = 25           # files not read, one after the other, though the source answers: the run stops
PATIENT_FILES = 3           # of them, the first ones: only these are waited for as a source that is away is
MAX_HANDLES = 4096          # open files whose path is kept, the last ones opened
MAX_FRAMES = 1000
MAX_LATER = 500             # characters of Account.later
SAID_AGAIN = 30.0           # seconds between two lines of a command about the same sort of trouble (Asker.say)
LOOK = 0.1                  # seconds between two looks at a cancel, while something else is waited for
SAID = "INCOMPLETE: "
GONE, IN_A_ROW = "source-gone", "files-in-a-row"      # Account.stopped_reason: more may come
EXIT_STATUS = 3             # a command that finished, with something the source did not give (cli.main)
STOPPED_THERE = "stopped there: these are the results found before, and what comes after was not looked at"
NO_ANSWER = "the disk's source did not answer"
NOT_READ = f"not read: {NO_ANSWER}"    # what a row says of a file, or of a part of it


def named(paths: list[str]) -> str:
    """The first MAX_NAMED of `paths`, as printed, and how many more."""
    return ", ".join(paths[:MAX_NAMED]) + (f" and {len(paths) - MAX_NAMED} more" if len(paths) > MAX_NAMED else "")


class _Files:
    """Files that were not read, each once, in order. The first ones by name; the rest by a digest, as a path from the
    evidence can take 32,767 characters and a million files can fail (the Daybreak review, 2026-12-25: they were kept in a
    list that was searched for each)."""

    __slots__ = ("_keys", "_names")

    def __init__(self):
        self._keys = bounded.Distinct(MAX_COUNTED)
        self._names = bounded.Capped(MAX_PATHS)

    @staticmethod
    def _key(path) -> object:
        if not isinstance(path, str):       # the part of a build that no path names yet (index.py): itself
            return path
        return hashlib.sha256(path.encode("utf-8", "surrogatepass")).digest()[:16]

    @property
    def names(self) -> list[str]:
        return self._names.items

    @property
    def over(self) -> bool:
        """Whether more failed than are told apart."""
        return self._keys.dropped > 0

    def add(self, path: str) -> None:
        if path not in self and self._keys.add(self._key(path)):
            self._names.add(path)

    def __contains__(self, path: str) -> bool:
        return self._key(path) in self._keys.values

    def __len__(self) -> int:
        return len(self._keys.values)

    def __iter__(self):
        return iter(self.names)

    def cut(self, length: int) -> None:
        """Only the first `length` stay."""
        while len(self) > length:
            self._keys.values.popitem()
        del self.names[length:]

    def count(self) -> str:
        return f"{'at least ' if self.over else ''}{len(self)}"


_current: contextvars.ContextVar = contextvars.ContextVar("cdexp_account", default=None)


class Stopped(BaseException):
    """The analysis ends here: its source is gone, or gives nothing of file after file. `needed`: or it gave no answer to
    what the whole result rests on (unread.needed), so that there is no result."""

    needed = False


class Cancelled(BaseException):
    """The person who asked for the work ended it. Not an Exception, so code that reports per-item errors (or wraps them, as
    the analyses do) lets it through. `unanswered`: the error of the last try of the read it ended, when one had failed: that
    read got no answer, and what it was for is missing as after any other."""

    unanswered: OSError | None = None


class Asker:
    """Who asked for the work done here: whether they want it ended (`cancel`, an Event a job's cancel sets; None where there
    is none), and what they are told of a source that does not answer: in a job's status (`text`), and by `log`, a line of a
    command. Used by every thread that reads for the work."""

    def __init__(self, cancel: threading.Event | None = None, log=None):
        self.cancel, self.log = cancel, log
        self.heard = False                      # a read, or a wait, was ended by the cancel: the work is not whole
        self._lock = threading.Lock()
        self._said: dict[int, str] = {}         # by thread: of the request it makes now
        self._ahead = ""                        # of one made ahead, that is not made again: until any is answered
        self._logged: dict[str, float] = {}     # by sort of trouble: when a line of it was last printed

    # -- the cancel --------------------------------------------------------------------------------------------

    def check(self, unanswered: OSError | None = None) -> None:
        """Raise Cancelled when the work is to end. `unanswered`: what the read's last try failed with, if one did."""
        if self.cancel is not None and self.cancel.is_set():
            self.heard = True
            ended = Cancelled()
            ended.unanswered = unanswered
            raise ended

    def wait(self, seconds: float) -> None:
        """Wait, or until the cancel: whoever goes on asks `check`."""
        if self.cancel is None:
            time.sleep(seconds)
        else:
            self.cancel.wait(seconds)

    @contextlib.contextmanager
    def ending(self):
        """Around the whole work: once a read was ended by the cancel, the work ends as cancelled, also where something on
        the way (a library in C, a parser) made an error of its own of that, or nothing at all."""
        try:
            yield
        except (Exception, SystemExit) as exc:
            if self.heard:
                raise Cancelled() from exc
            raise
        if self.heard:
            raise Cancelled()

    # -- what they are told ------------------------------------------------------------------------------------

    def say(self, words: str, sort: str = "", ahead: bool = False) -> None:
        """What happens to the request this thread makes, until `over`. With `ahead`, of one that is not made again."""
        with self._lock:
            if ahead:
                self._ahead = words
            else:
                self._said[threading.get_ident()], self._ahead = words, ""
            last, now = self._logged.get(sort), time.monotonic()
            told = self.log is not None and (last is None or now - last >= SAID_AGAIN)
            if told:
                self._logged[sort] = now
        if told:
            self.log(words)

    def over(self, answered: bool = False) -> None:
        """This thread's request was answered, or is given up."""
        with self._lock:
            self._said.pop(threading.get_ident(), None)
            if answered:
                self._ahead = ""

    def text(self) -> str:
        with self._lock:
            return next(reversed(self._said.values()), self._ahead)


_asker: contextvars.ContextVar = contextvars.ContextVar("cdexp_asker", default=None)


@contextlib.contextmanager
def asked_by(asker: Asker | None):
    token = _asker.set(asker)
    try:
        yield asker
    finally:
        _asker.reset(token)


def asker() -> Asker | None:
    return _asker.get()


def check_cancelled() -> None:
    """Raise Cancelled where whoever asked for this work wants it ended."""
    who = _asker.get()
    if who is not None:
        who.check()


def pause(seconds: float) -> None:
    """Wait before something is tried again. Raises Cancelled as soon as the work is to end."""
    who = _asker.get()
    if who is None:
        time.sleep(seconds)
    else:
        who.wait(seconds)
        who.check()


def wait_for(event: threading.Event) -> None:
    """Wait for `event`, which another thread sets. Raises Cancelled as soon as the work is to end."""
    who = _asker.get()
    if who is None or who.cancel is None:
        event.wait()
        return
    while not event.wait(LOOK):
        who.check()


def about(seconds: float) -> str:
    """A length of time, rounded up, as it is said."""
    many, unit = (math.ceil(seconds), "second") if seconds <= 90 else (math.ceil(seconds / 60), "minute")
    return f"{many} {unit}{'' if many == 1 else 's'}"


class Account:
    """The reads of one run that got no answer. `outer`: the account of the command the analysis runs in."""

    def __init__(self, stops: bool = False, outer: Account | None = None, build: bool = False):
        self.stops, self.outer, self.build = stops or build, outer, build
        self.part = None                    # a build: the folder, or the entry, that is being listed now
        self.reads = 0                      # failed reads
        self.first: OSError | None = None   # the first one's error
        self.later = ""                     # another error, which ended the run after it: `first` is raised in its place
        self.files = _Files()               # each file a failed read was for, in order
        self.others = 0                     # failed reads that were for no file: the file system's own structures
        self.stopped = ""                   # why the run was ended early, in words
        self.stopped_reason = ""            # and in one: GONE, ...
        self.index_folders = 0              # folders the source did not give when the volume's index was built
        self.index_again = ""               # the command that builds that index again
        self.needed = 0                     # unread.needed blocks the run is in
        self.progress = ""                  # said beside the run's progress, while file after file is not read
        self.log = None                     # where a command prints that
        self._answers = False               # whether the source answered when it was asked after the last failed read
        self._row = _Files()                # files not read, since one was read well
        self._last: str | None = None       # the file opened last
        self._handles: dict[int, tuple] = {}    # id(open file): (a weak reference to it, its path)

    # -- what readers tell -------------------------------------------------------------------------------------

    def opened(self, fh, path: str) -> None:
        """`fh` is `path`'s contents, opened to be read. The file opened before it was read well if nothing failed."""
        if self._last is not None and self._last != path and self._row and self._last not in self._row:
            self._row.cut(0)
            self.say_progress("")
        self._last = path
        try:
            kept = weakref.ref(fh)
        except TypeError:                   # (a file whose bytes were all read: nothing of it can fail now)
            return
        self._handles.pop(id(fh), None)
        self._handles[id(fh)] = (kept, path)
        if len(self._handles) > MAX_HANDLES:
            del self._handles[next(iter(self._handles))]

    def index_short(self, folders: int, again: str) -> None:
        """The run rests on an index that misses what `folders` folders hold; `again` is the command that builds it."""
        one: Account | None = self if folders else None
        while one is not None:
            if folders > one.index_folders:
                one.index_folders, one.index_again = folders, again
            one = one.outer

    def stop(self, reason: str, words: str) -> None:
        """The run ends here. The command it runs in says why too, in its last line."""
        one: Account | None = self
        while one is not None:
            if not one.stopped:
                one.stopped, one.stopped_reason = words, reason
            one = one.outer

    def ended_by(self, exc: BaseException) -> None:
        """The run ends with `exc`, and its first failed read's error is raised in its place. `exc` may be for want of that
        read, or be damage of the disk that has nothing to do with it: it is said too, in the command's last line."""
        from . import unread
        from .blob import scrub

        if unread.unanswered(exc) is not None:      # the source's own error, whatever was made of it
            return
        if isinstance(exc, SystemExit) and not isinstance(exc.code, str):
            return
        words = str(exc) if isinstance(exc, SystemExit) else f"{type(exc).__name__}: {exc}"
        one: Account | None = self
        while one is not None:
            one.later = one.later or scrub(words)[:MAX_LATER]
            one = one.outer

    def say_progress(self, words: str) -> None:
        """What the run's progress says beside its own lines, now; "" for nothing. The command or job it runs in too."""
        one: Account | None = self
        while one is not None:
            if words and words != one.progress and one.log is not None:
                one.log(words)
            one.progress = words
            one = one.outer

    @property
    def in_vain(self) -> bool:
        """Whether PATIENT_FILES in a row, or more, were not given though the source answers: that is no outage."""
        return self._answers and len(self._row) >= PATIENT_FILES

    def patient(self, frame) -> bool:
        """Whether the read made where `frame` is may be waited for as long as an outage lasts. Not for a file that
        comes after others in vain."""
        if not self.in_vain:
            return True
        path = self.path_of(frame) or self.part
        return path is None or path in self._row.names[:PATIENT_FILES]

    def over(self) -> None:
        """The run has ended, and the account of it may be kept: its first error without the way it came, which holds the
        disk and all that was being read."""
        if self.first is not None:
            self.first.__traceback__ = self.first.__context__ = self.first.__cause__ = None

    def not_tried(self) -> str:
        """Why a file that comes after the end was not copied, for its row."""
        return "not tried: " + ("the disk's source is gone" if self.stopped_reason == GONE else
                                f"{MAX_IN_A_ROW} files in a row before it could not be read")

    def mark(self) -> tuple:
        """The account as it is, for `forget`."""
        return self.reads, self.first, len(self.files), len(self._row), self.others

    def forget(self, mark: tuple) -> None:
        """What failed since `mark` was asked for again, and given: nothing of it is missing."""
        self.reads, self.first, files, row, self.others = mark
        self.files.cut(files)
        self._row.cut(row)
        if len(self._row) < PATIENT_FILES and self.progress:
            self.say_progress("")

    def failed(self, exc: OSError, path: str | None) -> None:
        self.reads += 1
        self.first = self.first or exc
        if path is not None:
            self.files.add(path)
            self._row.add(path)
        else:
            self.others += 1
            if self.part is not None:
                self._row.add(self.part)

    def listed(self) -> None:
        """A build: `part` was given."""
        if self._row:
            self._row.cut(0)
            self.say_progress("")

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
        return found or _handed.get()

    # -- what the run says -------------------------------------------------------------------------------------

    @property
    def short(self) -> bool:
        """Whether something is missing from the run's result."""
        return bool(self.reads or self.index_folders)

    def summary(self) -> dict:
        found = {"reads": self.reads, "files": len(self.files), "paths": list(self.files.names)}
        if self.files.over:
            found["files_at_least"] = True
        if self.index_folders:
            found["index_folders"] = self.index_folders
        if self.later:
            found["later_error"] = self.later
        if self.stopped:
            found |= {"stopped": self.stopped, "stopped_reason": self.stopped_reason}
        return found

    def _missing(self) -> list[str]:
        """What got no answer: the files, and the reads that were for none."""
        from .cli import _printable

        said = []
        if self.files:
            said.append(", ".join(_printable(path) for path in self.files.names[:MAX_NAMED])
                        + (f" and {len(self.files) - MAX_NAMED} more" if len(self.files) > MAX_NAMED else ""))
        if self.others:
            said.append(f"{self.others} {'other ' if self.files else ''}read{'s' if self.others > 1 else ''} of the disk")
        return said

    def note(self, failed: bool = False) -> str:
        """What is missing, in a sentence; "" when nothing is. `failed`: the command ended with an error, and has no
        output that could be incomplete."""
        from .cli import _printable

        if not self.short:
            return ""
        count, missing = len(self.files), self._missing()
        if failed:
            if not self.reads:
                return ""
            return (f"the disk's source did not answer for {' and '.join(missing)}, which may be why this failed: "
                    "what is said above may be for want of them, not what the disk holds. "
                    + (f"What then ended it, for want of them or for a reason of its own: {_printable(self.later)}. "
                       if self.later else "") + "Run it again")
        said = []
        if count:
            said.append(f"{self.files.count()} file{'s were' if count > 1 else ' was'} not read because the source did not answer: "
                        + ", and ".join(missing)
                        + (f" (source_failures lists the first {MAX_PATHS} files only)" if count > MAX_PATHS else ""))
        elif self.reads:
            said.append(f"{self.reads} read{'s' if self.reads > 1 else ''} of the disk got no answer from its source, so "
                        "what they would have shown is missing here")
        if self.stopped:
            said.append(self.stopped)
        if self.reads:
            said.append("Run it again")
        if self.index_folders:
            many = self.index_folders > 1
            said.append(f"{self.index_folders} folder{'s' if many else ''} of the volume {'were' if many else 'was'} not "
                        "read when its index was built because the source did not answer, so what "
                        f"{'they hold' if many else 'it holds'} is missing here. Build the index again: "
                        f"{self.index_again}")
        return SAID + ". ".join(said)

    def tell(self, result) -> None:
        """Say in an ops.Result what is missing from it, as known now (asked again as its rows are read)."""
        if not self.short:
            return
        result.summary["source_failures"] = self.summary()
        result.notes[:] = [self.note(), *(note for note in result.notes if not note.startswith(SAID))]


def current() -> Account | None:
    return _current.get()


def building() -> Account | None:
    """The account of the index build this is in (index.build_index), or None."""
    run = _current.get()
    return run if run is not None and run.build else None


def still_there() -> None:
    """Raise Stopped where the run has ended, Cancelled where a read was ended by the cancel, or fetchlimit.Reached: a library in C on the way
    (libfshfs) makes an error of its own of it, and the reader above goes on."""
    who = _asker.get()
    if who is not None and who.heard:
        raise Cancelled()
    run = _current.get()
    if run is not None and run.stops and run.stopped:
        raise Stopped(run.stopped)
    fetchlimit.still_there()


_handed: contextvars.ContextVar = contextvars.ContextVar("cdexp_handed", default=None)     # the file work was handed on for


def handed(work):
    """`work`, to be called on other threads: in the run this thread is in, and for the file being read here. A thread of
    its own has neither, so that a read in it that gets no answer was in no account."""
    run, context = _current.get(), contextvars.copy_context()
    if run is not None:
        context.run(_handed.set, run.path_of(sys._getframe(1)))
    return lambda *args: context.copy().run(work, *args)        # (one context is in one thread at a time)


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


def lost(exc: OSError) -> bool:
    """A read got no answer: the run's account, and those around it, have it. False where they had it already, or there is
    none."""
    account = _current.get()
    if account is None or getattr(exc, "cdexp_counted", None) is account:
        return False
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
    return True


def _ask(reader) -> bool | None:
    """Whether the source still answers (blob.RemoteDisk.answers), None where it cannot be asked. Whoever asked for the work
    is told before, as it can take as long as the read did; a cancel comes before the question."""
    if not hasattr(reader, "answers"):
        return None
    who = _asker.get()
    if who is not None:
        who.check()
        longest = getattr(reader, "longest_question", None)
        who.say("a read of the disk got no answer; now the disk's source is asked whether it is still there"
                + (f", for at most about {about(longest())}" if longest is not None else ""), "question")
    try:
        with use(None):                     # the question itself is no read of the run
            return reader.answers()
    finally:
        if who is not None:
            who.over()


def met(exc: OSError, reader=None) -> None:
    """A read got no answer (unread.met: `exc` is that error itself). `reader` is what reads the source, when it is the
    one to say so. An error is counted once, however many windows it leaves through. May raise Stopped, or Cancelled."""
    account = _current.get()
    if not lost(exc):
        return
    if not account.stops:
        return
    if account.needed:
        stop = Stopped()
        stop.needed = True
        raise stop from exc
    if not account.stopped:
        answers = _ask(reader)
        account._answers = answers is True
        if answers is False:
            account.stop(GONE, "The source is gone: a block it gave earlier could not be read again either, so the run "
                               f"{STOPPED_THERE}")
        elif len(account._row) >= MAX_IN_A_ROW and not account.build:
            account.stop(IN_A_ROW, f"{MAX_IN_A_ROW} files in a row could not be read, so the run {STOPPED_THERE}")
        elif account._answers and len(account._row) >= PATIENT_FILES:
            account.say_progress(f"{len(account._row)} {'folders' if account.build else 'files'} in a row could not be read; the source answers")
    if account.stopped:
        account.say_progress("")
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
            account.ended_by(exc)
            raise account.first from (None if exc.__cause__ is account.first else exc)


def _indexes(account: Account, args: tuple) -> None:
    """The indexes the analysis read, of the sessions it was given: whether folders are missing from them."""
    opts = next((arg for arg in args if hasattr(arg, "__dict__") and not hasattr(arg, "_index")), None)
    for session in args:
        index = getattr(session, "_index", None)
        if index is None or not hasattr(index, "unanswered"):
            continue
        with contextlib.suppress(sqlite3.Error):        # (closed: the analysis said what it had to)
            account.index_short(index.unanswered(getattr(opts, "path", None)),
                                rebuild(session.disk_name, session.volume.label))


def rebuild(disk_name: str, label: str) -> str:
    """The command that builds a volume's index again."""
    from .cli import _describe, _printable

    return _printable(f"cdexp index {_describe(disk_name)} -v {label}")


def _none(account: Account, result, rows: int, args: tuple) -> None:
    """A result with no row that something is missing from was never found empty: norows.NO_ROWS' "not read". So too one
    of an analysis that gives no reason of its own, where a folder that may hold what it looks for is not in the index."""
    if rows:
        return
    if account.stopped or account.reads and "no_rows" in result.summary:
        result.summary["no_rows"] = "not read"
    elif "no_rows" not in result.summary:
        from . import norows

        opts = next((arg for arg in args if hasattr(arg, "__dict__") and not hasattr(arg, "_index")), None)
        for session in args:
            if getattr(session, "_index", None) is not None and result.analysis in norows.BY_INDEX:
                with contextlib.suppress(sqlite3.Error):        # (closed: as in _indexes)
                    if reasons := norows.of_folders(session, norows.asked_places(getattr(opts, "path", None) or getattr(opts, "under", None))):
                        norows.no_rows(result, reasons)
                return


def _rows(account: Account, result, rows, args: tuple):
    rows, given = iter(rows), 0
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
            given += 1
            yield row
    finally:
        with use(account), contextlib.suppress(Stopped):
            getattr(rows, "close", lambda: None)()
        account.say_progress("")
        _indexes(account, args)
        _none(account, result, given, args)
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
            result.rows = _rows(account, result, result.rows, args)
        else:
            account.say_progress("")
            _none(account, result, len(result.rows), args)
        _indexes(account, args)
        account.tell(result)
        return result
    return accounted
