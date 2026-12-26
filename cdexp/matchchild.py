"""The process that matches a caller's regular expression for matching.py, so that a match without end can be stopped.

Run by its path as `python -I -S matchchild.py`: the standard library only, none of cdexp. On stdin: a first message, the
pattern (`T` or `B`: over text or bytes; its flags; the pattern), then one message for each search. `S` TEXT is answered by
one byte: 1 found, 0 not. `F` START DATA is answered by a batch of the matches from START on, and `N` by the next batch of
the same search. A message is its length (8 bytes) and its bytes. The process ends when stdin does.

In a match that takes without end it does not see that stdin has ended: when cdexp was killed, it went on for ever (the
Linux engineer's question, 2026-12-25). So where there are alarms it has one (the first argument: seconds for one message),
which ends it inside a match too, well after matching.py would have. On Windows winjob.py ties it to cdexp.
"""

import re
import signal
import struct
import sys

BATCH = 256
LENGTH = struct.Struct("<Q")
MATCH = struct.Struct("<QQI")       # start, end, the number of its last group (0: none)


def alarm(seconds: float):
    """A function that sets the alarm, or with 0 takes it back."""
    if not hasattr(signal, "setitimer"):        # Windows
        return lambda on: None
    signal.signal(signal.SIGALRM, signal.SIG_DFL)       # the system ends the process: Python would wait for the match
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGALRM})
    return lambda on: signal.setitimer(signal.ITIMER_REAL, seconds if on else 0)


def serve(source, out, limit=lambda on: None) -> None:
    def message():
        head = source.read(LENGTH.size)
        if len(head) < LENGTH.size:
            return None
        size, = LENGTH.unpack(head)
        body = source.read(size)
        return body if len(body) == size else None

    first = message()
    if first is None:
        return
    flags, = struct.unpack_from("<I", first, 1)
    body = first[5:]
    regex = re.compile(body.decode("utf-8", "surrogatepass") if first[:1] == b"T" else body, flags)
    found = iter(())
    while (asked := message()) is not None:
        limit(1)
        kind = asked[:1]
        if kind == b"S":
            out.write(b"\1" if regex.search(asked[1:].decode("utf-8", "surrogatepass")) else b"\0")
        else:
            if kind == b"F":
                start, = LENGTH.unpack_from(asked, 1)
                found = regex.finditer(asked[1 + LENGTH.size:], start)
            batch = []
            for match in found:
                batch.append(MATCH.pack(match.start(), match.end(), match.lastindex or 0))
                if len(batch) == BATCH:
                    break
            out.write(struct.pack("<I", len(batch)) + b"".join(batch))
        limit(0)
        out.flush()


if __name__ == "__main__":
    serve(sys.stdin.buffer, sys.stdout.buffer, alarm(float(sys.argv[1])))
