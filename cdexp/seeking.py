"""The new position of a seek on one of cdexp's file objects, refusing a negative one as a real file does.

A negative position would otherwise reach the reader below: a window onto a disk would read from before its
start, and a page or block cache would ask for page -1. Evidence decides many seek targets (an offset in a
header, a relative seek from a parser), so every seekable stream here goes through this. `size` is needed only
for SEEK_END: a stream whose size costs work to find (a decompressed member) passes None otherwise.
"""

import errno
import io


def position(current: int, size: int | None, offset: int, whence: int = io.SEEK_SET) -> int:
    if whence == io.SEEK_SET:
        target = offset
    elif whence == io.SEEK_CUR:
        target = current + offset
    elif whence == io.SEEK_END:
        target = (size or 0) + offset
    else:
        raise ValueError(f"invalid whence {whence!r}")
    if target < 0:
        raise OSError(errno.EINVAL, f"negative seek position {target}")
    return target


def merge_ranges(*lists) -> list[tuple[int, int]]:
    """(start, end) ranges from several lists, sorted, overlapping and touching ones joined."""
    out: list[list[int]] = []
    for start, end in sorted(r for ranges in lists for r in ranges):
        if out and start <= out[-1][1]:
            out[-1][1] = max(out[-1][1], end)
        else:
            out.append([start, end])
    return [(a, b) for a, b in out]


def intersect_ranges(a, b) -> list[tuple[int, int]]:
    """Where two sorted lists of non-overlapping (start, end) ranges overlap: one pass over both (a nested loop is
    quadratic, and a snapshot's ranges can number in the millions; automated security review)."""
    out, i, j = [], 0, 0
    while i < len(a) and j < len(b):
        start, end = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if start < end:
            out.append((start, end))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return out


def parent_ranges(parent, size: int) -> list[tuple[int, int]] | None:
    """A parent disk's written ranges up to `size`, or None when it cannot tell (a raw file: all of it)."""
    if parent is None:
        return []
    found = getattr(parent, "allocated", None)
    if found is None and hasattr(parent, "allocated_ranges"):
        found = parent.allocated_ranges()
    if found is None:
        return None
    return [(a, min(b, size)) for a, b in found if a < size]


def read_at_most(fh, limit: int, step: int = 1 << 20) -> bytes:
    """Up to `limit` bytes of `fh`, read `step` at a time. fh.read(limit) on a buffered stream (stdin, a GzipFile, an
    io.BufferedReader) allocates `limit` bytes before it reads: a 2 GiB cap cost 2 GB for a 4 KiB input (committed in
    full on Windows). Callers pass their cap plus one to tell "exactly the cap" from "more"."""
    out = bytearray()
    while len(out) < limit:
        piece = fh.read(min(step, limit - len(out)))
        if not piece:
            break
        out += piece
    return bytes(out)
