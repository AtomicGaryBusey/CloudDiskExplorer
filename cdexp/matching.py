"""A caller's regular expression with a time limit (the GUI's API: `grep`, `text-logs`, `systemd-journal`, `search-index`,
`unified-log`).

Python's re cannot be stopped inside a match, and holds the interpreter's lock meanwhile, so one pattern that takes without
end held the whole server and could not be cancelled. grep.refused turns away the patterns known to do that; no such list
is complete (the Daybreak review, 2026-12-25). So the matching is done by a process of its own (matchchild.py), which is
ended when one answer takes longer than its limit, or when the job is cancelled. The search has then not ended: `TooSlow`
goes through the analyses, which report an Exception as one more unreadable file, and the job says that what it did not list
may be there all the same.

The command line matches with re itself: there the person can stop it.
"""

from __future__ import annotations

import re
import struct
import subprocess
import sys
import threading
import time
import weakref
from collections.abc import Iterator
from pathlib import Path

from . import account, winjob
from .matchchild import BATCH, LENGTH, MATCH

TEXT_SECONDS = 10.0     # one text: a log line, a message, an indexed document
DATA_SECONDS = 60.0     # one piece of a file (4 MiB and what is kept of the one before), or 256 matches in it
GRACE = 10.0            # seconds after its limit in which the process ends itself, where nobody is left to end it
LOOK = 0.1              # seconds between two looks at the limit and the cancel


class TooSlow(BaseException):
    """The pattern took longer than its limit on one text or piece. Not an Exception: see above."""


class Broken(RuntimeError):
    """The process ended by itself, which no pattern should make it do."""


class _Match:
    """What grep.search asks of a match."""

    __slots__ = ("_data", "_start", "_end", "lastgroup")

    def __init__(self, data: bytes, start: int, end: int, lastgroup: str | None):
        self._data, self._start, self._end, self.lastgroup = data, start, end, lastgroup

    def start(self) -> int:
        return self._start

    def end(self) -> int:
        return self._end

    def group(self) -> bytes:
        return self._data[self._start:self._end]


class _Watch:
    """The process and the thread that ends it: apart from Limited, so that this thread does not keep that alive."""

    def __init__(self, process: subprocess.Popen):
        self.process, self.lock, self.tied = process, threading.Lock(), winjob.tie(process)
        self.until: float | None = None     # of the answer that is waited for
        self.cancel: threading.Event | None = None
        self.slow, self.over = False, threading.Event()

    def run(self) -> None:
        while not self.over.wait(LOOK):
            with self.lock:
                if self.until is None:
                    continue
                late = time.monotonic() > self.until
                if late or self.cancel is not None and self.cancel.is_set():
                    self.slow = late and not (self.cancel is not None and self.cancel.is_set())
                    self.process.kill()
                    return

    def end(self) -> None:
        self.over.set()
        self.process.kill()
        for pipe in (self.process.stdin, self.process.stdout):
            try:
                pipe.close()
            except OSError:
                pass            # what was still to be written, to a process that has ended
        self.process.wait()
        if self.tied is not None:
            self.tied.close()


class Limited:
    """As a compiled pattern: search(text) for one over text, finditer(data, start) for one over bytes."""

    def __init__(self, regex: re.Pattern):
        self.pattern, self.seconds = regex.pattern, TEXT_SECONDS if isinstance(regex.pattern, str) else DATA_SECONDS
        self._groups = {number: name for name, number in regex.groupindex.items()}
        text = isinstance(regex.pattern, str)
        process = subprocess.Popen([sys.executable, "-I", "-S", str(Path(__file__).with_name("matchchild.py")),
                                    str(self.seconds + GRACE)],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            self._watch = _Watch(process)
        except OSError:                 # not tied to this process: not used
            process.kill()
            process.communicate()
            raise
        self._end = weakref.finalize(self, self._watch.end)
        threading.Thread(target=self._watch.run, name="cdexp-pattern-limit", daemon=True).start()
        body = regex.pattern.encode("utf-8", "surrogatepass") if text else regex.pattern
        self._send((b"T" if text else b"B") + struct.pack("<I", regex.flags) + body)

    def close(self) -> None:
        self._end()

    def _send(self, message: bytes) -> None:
        self._watch.process.stdin.write(LENGTH.pack(len(message)) + message)
        self._watch.process.stdin.flush()

    def _ask(self, message: bytes, read):
        watch, asker = self._watch, account.asker()
        if watch.over.is_set():
            raise Broken("this pattern's process was ended")
        with watch.lock:
            watch.cancel = asker.cancel if asker is not None else None
            watch.until = time.monotonic() + self.seconds
        try:
            self._send(message)
            answer = read(watch.process.stdout)
        except OSError:
            answer = None
        finally:
            with watch.lock:
                watch.until = None
        if answer is not None:
            return answer
        self.close()
        account.check_cancelled()
        if watch.slow:
            raise TooSlow(f"the regular expression took more than {self.seconds:g} seconds on one "
                          f"{'text' if isinstance(self.pattern, str) else 'piece of a file'}")
        raise Broken("the process that matches the regular expression ended by itself")

    def search(self, text: str) -> bool:
        def read(out):
            return out.read(1) or None

        return self._ask(b"S" + text.encode("utf-8", "surrogatepass"), read) == b"\1"

    def finditer(self, data: bytes, start: int = 0) -> Iterator[_Match]:
        """Of one search at a time: the next call ends the one before."""
        def read(out):
            head = out.read(4)
            if len(head) < 4:
                return None
            size = struct.unpack("<I", head)[0] * MATCH.size
            body = out.read(size)
            return body if len(body) == size else None

        message = b"F" + LENGTH.pack(start) + data
        while True:
            batch = self._ask(message, read)
            for first, end, group in MATCH.iter_unpack(batch):
                yield _Match(data, first, end, self._groups.get(group))
            if len(batch) < BATCH * MATCH.size:
                return
            message = b"N"
