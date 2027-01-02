"""Sets of files that are one thing: split archives and split images, read as one disk.

A set is given as "parts:A+B+C" (each a saved name, URL or path, in order) or found from its first part, beside
it (a local file, or a URL with the same query, as a differencing disk's parent is found):

    X.001, X.002, ...                       a byte split (7-Zip -v, split(1), FTK/dd split images)
    X.z01, X.z02, ..., X.zip                a split zip (Info-ZIP zip -s); X.zip or X.z01 may be named
    X.part1.rar, X.part2.rar, ...           RAR volumes (any digit width)
    X.rar, X.r00, X.r01, ...                RAR volumes, old naming
    X.swm, X2.swm, X3.swm, ...              a split Windows image (DISM /Split-Image)
    A.cab, then the name each cabinet records as the next one (cabinet sets: the names are in the headers)

The parts are joined end to end (`ConcatDisk`), with the place where each starts kept (`boundaries`): a byte
split needs nothing more; a split zip's offsets count from the start of the part they name, and a RAR volume
starts with its own headers, which the readers use.
"""

from __future__ import annotations

import errno
import hashlib
import io
import os
import re
import struct
from bisect import bisect_right
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from . import codepages
from .names import file_name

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


def candidates(source: str, look: "Beside | None" = None) -> list[str] | None:
    """The names a set starting at `source` would have, in order, as a generator of names to try; None when the
    name is not the first part of a set."""
    name = (look or Beside()).name(source)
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


def _exists(source: str, cache_dir: Path | None = None) -> bool:
    if source.startswith(("http://", "https://")):
        from .blob import RemoteDisk, RemoteError

        from .blob import probing

        try:   # with the cache folder, so the request is in the audit log (or unopened-requests.jsonl if it fails)
            with probing():
                RemoteDisk(source, cache_dir=cache_dir).close()
            return True
        except OSError as exc:
            if not isinstance(exc, RemoteError):
                # the server answered or was not asked: something here failed (the page cache could not be written: a
                # full disk). It read as "not there", and the set as cut short ("segment 9 is missing", 2026-12-22)
                raise ProbeFailed(f"whether {_short_name(source)} exists could not be checked, as this computer's "
                                  f"cache could not be used ({type(exc).__name__}: {exc.strerror or exc}): the "
                                  "image is not at fault") from None
            if getattr(exc, "retry", False):
                # no answer (a timeout, the connection lost) or a server error says nothing of whether the file is
                # there: ending the set here called it broken ("segment 2 is missing", the cdexp MCP server's round
                # r1109). Any answer of 4xx is still "not there": a presigned URL's sibling is refused (403).
                raise ProbeFailed(f"whether {_short_name(source)} exists could not be checked, as {exc} (the "
                                  "network or the server failed, not the image): try again") from None
            return False
    return os.path.isfile(source)


class ProbeFailed(OSError):
    """A remote probe for the next file of a set got no answer: the set's end is not known. `retry` says it is the
    kind of failure that trying again can clear."""

    retry = True


def _short_name(source: str) -> str:
    from .blob import where

    return where(source).rsplit("/", 1)[-1]


def _head(source: str, n: int, cache_dir: Path | None = None) -> bytes:
    if source.startswith(("http://", "https://")):
        from .blob import RemoteDisk, RemoteError

        from .blob import probing

        try:
            with probing():
                disk = RemoteDisk(source, cache_dir=cache_dir)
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


class Beside:
    """How the files beside a set's first part are looked for: on this computer, or at the same URL. For a set inside
    another source, inner.Folder has the same methods."""

    def __init__(self, cache_dir: Path | None = None):
        self.cache_dir = cache_dir

    def remote(self, source: str) -> bool:
        return source.startswith(("http://", "https://"))

    def name(self, source: str) -> str:
        return _split_name(source)[1]

    def sibling(self, source: str, name: str) -> str:
        return sibling(source, name)

    def exists(self, source: str) -> bool:
        return _exists(source, self.cache_dir)

    def head(self, source: str, n: int) -> bytes:
        return _head(source, n, self.cache_dir)

    def names(self, source: str) -> set[str]:
        return set(os.listdir(os.path.dirname(source) or "."))


def _cab_set(head: bytes) -> tuple[int, int]:
    """(set ID, number in the set) from a cabinet header."""
    return struct.unpack_from("<HH", head, 32)


def _cab_next(head: bytes) -> tuple[bool, str | None]:
    """(has a previous cabinet, the next cabinet's name) from a cabinet header."""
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
                name, guess = codepages.guessed(head[at:end])
                names.append(codepages.names([(head[at:end], "cp1252")], [False])[0][0] if guess else name)
                at = end + 1
            if wanted == 2:
                return bool(flags & 1), names[0]
    return bool(flags & 1), None


def cabinet_set(source: str, look: Beside) -> list[str] | None:
    """A cabinet set from its first cabinet: each header names the next cabinet, found beside it. The names come from
    the evidence, so the set stops at a name already in it (a loop) and at a cabinet that is not the next one of the
    same set (its set ID differs, or its number is not one more)."""
    head = look.head(source, 4096)
    has_previous, nxt = _cab_next(head)
    if has_previous or not nxt:
        return None
    found = [source]
    set_id, number = _cab_set(head)
    while nxt and len(found) < MAX_PARTS:
        path = look.sibling(source, nxt.replace("\\", "/").rsplit("/", 1)[-1])
        if path in found:
            break
        head = look.head(path, 4096)
        if not head.startswith(b"MSCF") or len(head) < 36 or _cab_set(head) != (set_id, number + 1):
            break
        found.append(path)
        number += 1
        _, nxt = _cab_next(head)
    return found if len(found) > 1 else None


def wim_set(source: str, look: Beside) -> list[str] | None:
    """A split Windows image from its first part, X.swm: the parts beside it, X2.swm and on, that have the set's GUID and
    the number that their name says. One that is missing does not end the set: each part says how many there are."""
    head = look.head(source, 48)
    if len(head) < 48 or not head.startswith(b"MSWIM\0\0\0"):
        return None
    number, count = struct.unpack_from("<HH", head, 40)
    if number != 1 or not 2 <= count <= MAX_PARTS:
        return None
    stem, dot, ending = look.name(source).rpartition(".")
    found = [source]
    for n in range(2, count + 1):
        path = look.sibling(source, f"{stem}{n}{dot}{ending}")
        if not look.exists(path):
            if look.remote(source):                  # a request for each: the count is what the file says
                break
            continue
        one = look.head(path, 48)
        if one[:8] == head[:8] and one[24:40] == head[24:40] and one[40:44] == struct.pack("<HH", n, count):
            found.append(path)
    return found if len(found) > 1 else None


def discover(source: str, cache_dir: Path | None = None, look: Beside | None = None) -> list[str] | None:
    """The parts of the set `source` begins (two or more), or None when it is a single file. `cache_dir` is where
    requests to remote parts are logged, as for the source itself. `look`: how the other parts are looked for."""
    look = look or Beside(cache_dir)
    if source.lower().split("?", 1)[0].endswith(".cab"):
        return cabinet_set(source, look)
    if look.name(source).lower().endswith(".swm"):
        return wim_set(source, look)
    names = candidates(source, look)
    if names is None:
        return None
    if names[-1].lower().endswith(".zip"):   # split zip: X.z01 ... then X.zip; nothing to do without X.z01
        found = []
        for candidate in names[:-1]:
            path = look.sibling(source, candidate)
            if not look.exists(path):
                break
            found.append(path)
        if not found:
            return None
        last = look.sibling(source, names[-1])
        return found + [last] if look.exists(last) else None
    found = [source]
    for candidate in names[1:]:
        path = look.sibling(source, candidate)
        if not look.exists(path):
            break
        found.append(path)
    return found if len(found) > 1 else None


MAX_ASKED = 2000        # later parts asked for by name, one by one, where their folder cannot be listed


def missing(source: str, found: list[str] | None, look: Beside | None = None) -> str | None:
    """What a local set lacks: it is read to its first missing part, and when a later one is there the rest of the disk
    is somewhere, so a short disk must not pass for the whole. Not asked of a remote set (a request for each name)."""
    look = look or Beside()
    if look.remote(source) or (names := candidates(source, look)) is None:
        return None
    if names[-1].lower().endswith(".zip"):      # its last part has a name of its own: not read at all without the rest
        return None
    count = len(found) if found else 1
    try:
        beside = look.names(source)
    except OSError:         # a folder whose names may not be listed, as by macOS's privacy settings: its files can still be asked for
        beside = {n for n in names[count + 1:count + 1 + MAX_ASKED] if look.exists(look.sibling(source, n))}
    later = [n for n in names[count + 1:] if n in beside]
    if not later:
        return None
    return (f"INCOMPLETE: part {names[count]} is missing and {later[0]} is here, so only the {count} part"
            f"{'s' if count > 1 else ''} before it {'are' if count > 1 else 'is'} read")


def next_name(source: str, found: list[str] | None, look: Beside | None = None) -> str | None:
    """The name of the part after the last one that is here, for a numbered set (X.001, ...)."""
    names = candidates(source, look)
    count = len(found) if found else 1
    return names[count] if names and re.search(r"\.0+1$", names[0]) and count < len(names) else None


def _past_its_end(disk) -> list[str]:
    """The volumes that go on past the disk's end: by numbers, as a description can hold text from the disk."""
    from .disk import volumes
    from .unread import answered

    with answered():
        return [v.label for v in volumes(disk)
                if v.offset is not None and v.offset + v.size + (v.missing_bytes or 0) > disk.size]


def _some(labels: list[str]) -> str:
    return f"volume {', '.join(labels[:5])}{' and others' if len(labels) > 5 else ''}"


def cut_short(disk) -> str | None:
    """That an image which is no numbered set is most likely not whole: a volume goes on past its end."""
    cut = _past_its_end(disk)
    return (f"the image is cut short, most likely (a copy that stopped), or a size on it is wrong: {_some(cut)} "
            f"{'goes' if len(cut) == 1 else 'go'} on past its end") if cut else None


def last_parts_missing(disk) -> str | None:
    """That a numbered set lacks its last parts, where a partition or a file system goes on past the last one that is here: nothing else
    tells, as no later part shows that there is more."""
    after = getattr(disk, "cdexp_next_part", None)
    if not after:
        return None
    cut = _past_its_end(disk)
    return (f"INCOMPLETE, most likely: {_some(cut)} goes on past the last part that is here, so {after} and those after it "
            "can be missing") if cut else None


def _local_identity(name: str, disk) -> str:
    """A local part as the cache knows it: its absolute path, size, modification time and inode, so another case's
    parts with the same names and sizes (or parts replaced in place) don't reuse this set's index."""
    try:
        st = os.stat(name)
    except OSError:
        return f"{name}:{disk.size}"
    return f"{os.path.abspath(name)}:{st.st_size}:{st.st_mtime_ns}:{st.st_ino}"


class ConcatDisk(io.RawIOBase):
    """Several disks read as one, end to end."""

    def __init__(self, disks: list, names: list[str], cache_root: Path | None = None, inside: bool = False):
        """`inside`: the names are of files in another source. They are never looked up on this computer, where one can
        be the path of another host's share."""
        self.disks = disks
        self.names = names
        self.inside = inside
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
        base = cache_root or (roots[0].parent if roots[0] is not None else None)
        if base is not None:
            identity = "|".join(str(r) if r is not None else f"{n}:{d.size}" if inside else _local_identity(n, d)
                                for r, n, d in zip(roots, names, disks))
            self.cache_path = Path(base) / f"parts-{hashlib.sha256(identity.encode()).hexdigest()[:24]}"
            self.cache_path.mkdir(parents=True, exist_ok=True)

    @property
    def stats(self):
        return getattr(self.disks[0], "stats", None)

    def describe(self) -> str:
        first = self.names[0].rsplit("/", 1)[-1] if self.inside else file_name(self.names[0])
        return f"split into {len(self.disks)} parts ({first} ...)"

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        pos = offset if whence == io.SEEK_SET else self.pos + offset if whence == io.SEEK_CUR else self.size + offset
        if pos < 0:   # as a real file does: part -1 would be the last part
            raise OSError(errno.EINVAL, f"negative seek position {pos}")
        self.pos = pos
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
    if not bounds or offset:
        # A window that starts inside the set (an archive in a partition of a split disk image) is not a set of
        # parts: those are the disk image's, not its own. Measured from it they began at negative offsets, a split
        # zip's disks shifted and a cabinet opened at a negative base (the engineering review's D-519)
        return None
    return [(start, size) for start, size in bounds]
