"""A count of work in place of a clock: the same on a fast machine and a loaded one. A test gives the most it may take;
past that the run is stopped where it is, so a lost guard fails the test at once instead of running for minutes (or for
ever, where a bound on the time, looked at after the call, never got to fail).

at_most counts the Python lines, calls and returns run inside the named modules, in this thread. What C does in one line is one
line to it, however long it takes: Bytes counts the two kinds a parser does most, searching a file with find and copying
parts of it. The rest (a regular expression's backtracking, `x in a_list`, bisect.insort, sorted) neither sees: count
those calls, or keep a clock, generous enough for a slow machine."""

from __future__ import annotations

import contextlib
import sys


class TooMuchWork(BaseException):
    """A BaseException, so that a parser's `except Exception` cannot swallow it."""


@contextlib.contextmanager
def at_most(most: int, *modules):
    """Run the block, in this thread, with at most `most` lines, calls and returns in `modules`; yields [the count so far]. A
    block that ran none of them is an error too: the work is done somewhere this does not look (another module since,
    another thread), and the count would pass whatever it cost. Another tracer (a debugger's, coverage's) is set aside
    for the block and put back after it."""
    files = {module.__file__ for module in modules}
    names = sorted(module.__name__ for module in modules)
    count = [0]

    def trace(frame, event, arg):
        if frame.f_code.co_filename not in files:
            return None
        count[0] += 1
        if count[0] > most:
            raise TooMuchWork(f"more than {most} lines and calls in {names}")
        return trace

    before = sys.gettrace()
    sys.settrace(trace)
    try:
        yield count
    except TooMuchWork:
        raise
    except BaseException as exc:
        if count[0] > most:         # turned into another error on its way out, which a test may expect
            raise TooMuchWork(f"more than {most} lines and calls in {names}, given as {exc!r}") from exc
        raise
    finally:
        sys.settrace(before)
    if count[0] > most:             # swallowed on its way out (a bare except, a generator closed)
        raise TooMuchWork(f"more than {most} lines and calls in {names}")
    assert count[0], f"nothing was run in {names}: the count is blind"


class Bytes(bytes):
    """A file's bytes that count those gone over by find and those copied out by slices, slices of slices among them,
    and stop past `times` their number. A regular expression reads them uncounted."""

    def __new__(cls, data, times: int = 4, tally=None):
        self = super().__new__(cls, data)
        self.tally = tally if tally is not None else [0, times * len(data)]        # the count, and the most it may be
        return self

    @property
    def gone_over(self) -> int:
        return self.tally[0]

    def _count(self, n: int) -> None:
        self.tally[0] += n
        if self.tally[0] > self.tally[1]:
            raise TooMuchWork(f"more than {self.tally[1]} bytes searched or copied: the file is gone over again and again")

    def __getitem__(self, at):
        got = super().__getitem__(at)
        if not isinstance(at, slice):
            return got
        if len(got) == len(self):           # all of it: no copy is made of bytes
            return self
        self._count(len(got))
        return Bytes(got, tally=self.tally)

    def _find(self, search, sub, start, end):
        start, end, _ = slice(start, end).indices(len(self))
        at = search(sub, start, end)
        self._count(max(0, end - start if at < 0 else at - start if search.__name__ == "find" else end - at))
        return at

    def find(self, sub, start=None, end=None):
        return self._find(super().find, sub, start, end)

    def rfind(self, sub, start=None, end=None):
        return self._find(super().rfind, sub, start, end)
