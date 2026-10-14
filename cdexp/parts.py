"""Sets of files that are one thing: split archives and split images, read as one disk.

A set is given as "parts:A+B+C" (each a saved name, URL or path, in order) or found from its first part, beside
it (a local file, or a URL with the same query, as a differencing disk's parent is found):

    X.001, X.002, ...                       a byte split (7-Zip -v, split(1), FTK/dd split images)
    X.z01, X.z02, ..., X.zip                a split zip (Info-ZIP zip -s); X.zip or X.z01 may be named
    X.part1.rar, X.part2.rar, ...           RAR volumes (any digit width)
    X.rar, X.r00, X.r01, ...                RAR volumes, old naming
    A.cab, then the name each cabinet records as the next one (cabinet sets: the names are in the headers)

The parts are joined end to end (`ConcatDisk`), with the place where each starts kept (`boundaries`): a byte
split needs nothing more; a split zip's offsets count from the start of the part they name, and a RAR volume
starts with its own headers, which the readers use.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
from bisect import bisect_right
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

MAX_PARTS = 9999


def _split_name(source: str) -> tuple[str, str]:
    """(where, name): a local folder or a URL with its last path segment taken out, and that segment."""
    if source.startswith(("http://", "https://")):
        parts = urlsplit(source)
        folder, _, name = parts.path.rpartition("/")
        return source, name
    return os.path.dirname(source), os.path.basename(source)


def sibling(source: str, name: str) -> str:
    """The file called `name` beside `source`: in the same folder, or at the same URL with the same query."""
    if source.startswith(("http://", "https://")):
        parts = urlsplit(source)
        folder = parts.path.rpartition("/")[0]
        return urlunsplit(parts._replace(path=f"{folder}/{name}"))
    return os.path.join(os.path.dirname(source), name)


def candidates(source: str) -> list[str] | None:
    """The names a set starting at `source` would have, in order, as a generator of names to try; None when the
    name is not the first part of a set."""
    _, name = _split_name(source)
    m = re.fullmatch(r"(.+)\.(0*1)", name)
    if m and len(m[2]) >= 3:
        width = len(m[2])
        return [f"{m[1]}.{n:0{width}d}" for n in range(1, MAX_PARTS + 1)]
    m = re.fullmatch(r"(.+)\.part(0*1)\.rar", name, re.IGNORECASE)
    if m:
        width = len(m[2])
        return [f"{m[1]}.part{n:0{width}d}.rar" for n in range(1, MAX_PARTS + 1)]
    m = re.fullmatch(r"(.+)\.(rar)", name, re.IGNORECASE)
    if m:
        r = "r" if m[2] == "rar" else "R"
        return [name] + [f"{m[1]}.{r}{n:02d}" for n in range(0, 100)]
    m = re.fullmatch(r"(.+)\.(zip|z01)", name, re.IGNORECASE)
    if m:
        z = "z" if m[2][0] == "z" else "Z"
        zipname = f"{m[1]}.{'zip' if z == 'z' else 'ZIP'}"
        return [f"{m[1]}.{z}{n:02d}" for n in range(1, 100)] + [zipname]
    return None


def _exists(source: str) -> bool:
    if source.startswith(("http://", "https://")):
        from .blob import RemoteDisk, RemoteError

        try:
            RemoteDisk(source).close()
            return True
        except (RemoteError, OSError):
            return False
    return os.path.isfile(source)


def _head(source: str, n: int) -> bytes:
    if source.startswith(("http://", "https://")):
        from .blob import RemoteDisk, RemoteError

        try:
            disk = RemoteDisk(source)
        except (RemoteError, OSError):
            return b""
        try:
            disk.seek(0)
            return disk.read(min(n, disk.size))
        finally:
            disk.close()
    try:
        with open(source, "rb") as f:
            return f.read(n)
    except OSError:
        return b""


def _cab_next(head: bytes) -> tuple[bool, str | None]:
    """(has a previous cabinet, the next cabinet's name) from a cabinet header."""
    import struct

    if len(head) < 36 or head[:4] != b"MSCF":
        return False, None
    flags, = struct.unpack_from("<H", head, 30)
    at = 36
    if flags & 4:
        reserve, = struct.unpack_from("<H", head, at)
        at += 4 + reserve
    for wanted in (1, 2):
        if flags & wanted:
            names = []
            for _ in range(2):
                end = head.find(b"\0", at)
                if end < 0:
                    return bool(flags & 1), None
                names.append(head[at:end].decode("cp1252", "replace"))
                at = end + 1
            if wanted == 2:
                return bool(flags & 1), names[0]
    return bool(flags & 1), None


def cabinet_set(source: str) -> list[str] | None:
    """A cabinet set from its first cabinet: each header names the next cabinet, found beside it."""
    has_previous, nxt = _cab_next(_head(source, 4096))
    if has_previous or not nxt:
        return None
    found = [source]
    while nxt and len(found) < MAX_PARTS:
        path = sibling(source, nxt.replace("\\", "/").rsplit("/", 1)[-1])
        head = _head(path, 4096)
        if not head.startswith(b"MSCF"):
            break
        found.append(path)
        _, nxt = _cab_next(head)
    return found if len(found) > 1 else None


def discover(source: str) -> list[str] | None:
    """The parts of the set `source` begins (two or more), or None when it is a single file."""
    if source.lower().split("?", 1)[0].endswith(".cab"):
        return cabinet_set(source)
    names = candidates(source)
    if names is None:
        return None
    _, name = _split_name(source)
    if names[-1].lower().endswith(".zip"):   # split zip: X.z01 ... then X.zip; nothing to do without X.z01
        found = []
        for candidate in names[:-1]:
            path = sibling(source, candidate)
            if not _exists(path):
                break
            found.append(path)
        if not found:
            return None
        last = sibling(source, names[-1])
        return found + [last] if _exists(last) else None
    found = [source]
    for candidate in names[1:]:
        path = sibling(source, candidate)
        if not _exists(path):
            break
        found.append(path)
    return found if len(found) > 1 else None


class ConcatDisk(io.RawIOBase):
    """Several disks read as one, end to end."""

    def __init__(self, disks: list, names: list[str], cache_root: Path | None = None):
        self.disks = disks
        self.names = names
        self.boundaries: list[tuple[int, int]] = []
        start = 0
        for disk in disks:
            self.boundaries.append((start, disk.size))
            start += disk.size
        self.size = start
        self._starts = [b[0] for b in self.boundaries]
        self.pos = 0
        self.allocated = None
        self.cache_path = None
        roots = [getattr(d, "cache_path", None) for d in disks]
        identity = "|".join(str(r) if r is not None else f"{n}:{d.size}" for r, n, d in zip(roots, names, disks))
        base = cache_root or (roots[0].parent if roots[0] is not None else None)
        if base is not None:
            self.cache_path = Path(base) / f"parts-{hashlib.sha256(identity.encode()).hexdigest()[:24]}"
            self.cache_path.mkdir(parents=True, exist_ok=True)

    @property
    def stats(self):
        return getattr(self.disks[0], "stats", None)

    def describe(self) -> str:
        return f"split into {len(self.disks)} parts ({self.names[0].rsplit('/', 1)[-1].split('?')[0]} ...)"

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = offset if whence == io.SEEK_SET else self.pos + offset if whence == io.SEEK_CUR else self.size + offset
        return self.pos

    def readinto(self, buffer):
        want = min(len(buffer), max(0, self.size - self.pos))
        done = 0
        while done < want:
            i = bisect_right(self._starts, self.pos) - 1
            start, size = self.boundaries[i]
            inside = self.pos - start
            n = min(want - done, size - inside)
            disk = self.disks[i]
            disk.seek(inside)
            chunk = disk.read(n)
            if not chunk:
                break
            buffer[done:done + len(chunk)] = chunk
            done += len(chunk)
            self.pos += len(chunk)
        return done

    def prefetch_ranges(self, ranges, progress=None) -> int:
        per = [[] for _ in self.disks]
        for offset, length in ranges:
            end = offset + length
            while offset < end:
                i = bisect_right(self._starts, offset) - 1
                start, size = self.boundaries[i]
                n = min(end, start + size) - offset
                if n <= 0:
                    break
                per[i].append((offset - start, n))
                offset += n
        total = 0
        for disk, wanted in zip(self.disks, per):
            if wanted and hasattr(disk, "prefetch_ranges"):
                total += disk.prefetch_ranges(wanted) or 0
        return total

    def close(self):
        for disk in self.disks:
            try:
                disk.close()
            except Exception:
                pass
        super().close()


def boundaries_of(fh) -> list[tuple[int, int]] | None:
    """Where each part starts, relative to `fh` (a window onto a ConcatDisk), or None when it is not a set."""
    from .archive.stream import root_of

    root, offset = root_of(fh)
    bounds = getattr(root, "boundaries", None)
    if not bounds:
        return None
    return [(start - offset, size) for start, size in bounds]
