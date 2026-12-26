"""The process that matches a caller's regular expression for matching.py, so that a match without end can be stopped.

Run by its path as `python -I -S matchchild.py`: the standard library only, none of cdexp. On stdin: a first message, the
pattern (`T` or `B`: over text or bytes; its flags; the pattern), then one message for each search. `S` TEXT is answered by
one byte: 1 found, 0 not. `F` START DATA is answered by a batch of the matches from START on, and `N` by the next batch of
the same search. A message is its length (8 bytes) and its bytes. The process ends when stdin does.
"""

import re
import struct
import sys

BATCH = 256
LENGTH = struct.Struct("<Q")
MATCH = struct.Struct("<QQI")       # start, end, the number of its last group (0: none)


def serve(source, out) -> None:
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
        out.flush()


if __name__ == "__main__":
    serve(sys.stdin.buffer, sys.stdout.buffer)
