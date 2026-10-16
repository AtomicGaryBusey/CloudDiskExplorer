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
