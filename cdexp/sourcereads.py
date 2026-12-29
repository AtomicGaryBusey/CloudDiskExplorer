"""What one run (a command, or a job) asked of the disk's source, and how that went: for OUTPUT.provenance.json, a job and
the examination record.

account.py tells what a run did not get. This tells the rest, also where nothing is missing: how many requests were answered
and when, how many tries failed on the way, how much was not asked for because cdexp had read it before, whether each file
could be tied to one version, and whether one was seen to change. Every account (account.Account) has a `Record`; what is
counted for a run is counted for the runs around it too, by whichever thread reads for it. No request is made for it.
"""

from __future__ import annotations

import array
import contextlib
import contextvars
import itertools
import os
import threading

from . import account, bounded

ORDER = ("strong", "weak", "unversioned")       # blob.STRONG, ...: the last one met is what is said
CHUNK = 4096                                    # pages whose tags are kept in one piece
_runs = itertools.count(1)
_latest = 0                                     # the run that began last
_lock = threading.Lock()


class Record:
    """The counts of one run."""

    def __init__(self):
        global _latest
        with _lock:
            self.serial = _latest = next(_runs)
        self.requests = self.bytes = self.failed_tries = 0
        self.earlier = self.kept = 0
        self.first = self.last = None           # when a request was answered (time.time())
        self.versions: set[str] = set()
        self.files: set[str] = set()            # local files, each as blob.local_version had it when it was opened
        self.changed = False                    # a remote file was not the version it was opened as

    def files_changed(self) -> bool | None:
        """Whether a local file has another size or time now than when it was opened; None where one cannot be looked at."""
        return _files_changed(self.files)

    def summary(self, run) -> dict | None:
        """The record of `run`, whose record this is, as data; None for one that used no disk."""
        if not (self.requests or self.failed_tries or self.versions or self.files or run.short):
            return None
        # (a share that is gone can take long to say so)
        changed = True if self.changed else None if run.stopped_reason == account.GONE and self.files else self.files_changed()
        return {"all_answered": not run.short, "requests": self.requests, "bytes": self.bytes,
                "first": _utc(self.first), "last": _utc(self.last), "failed_tries": self.failed_tries,
                "pages_read_before": self.earlier, "pages_from_cache": self.kept,
                "version": max(self.versions, key=ORDER.index) if self.versions else None,
                "local_files": len(self.files), "changed": changed}


def _files_changed(files) -> bool | None:
    from .blob import local_version

    changed: bool | None = False
    for version in files:
        path = version.rsplit("|", 2)[0]
        try:
            if local_version(path, os.stat(path)) != version:
                return True
        except (OSError, ValueError):       # gone, or a share that is away
            changed = None
    return changed


def _local(noted) -> set[str]:
    """Of the versions of the files opened for a disk (`cdexp_sources`), those of local files (blob.local_version)."""
    return {one for one in noted or () if isinstance(one, str) and one.count("|") >= 2}


def of_disk(disk) -> bool | None:
    """Whether the source of an opened disk was seen to change since it was opened; None where that is not known. Its local
    files are looked at now. A remote one is not asked: each read of it says so where the version it was opened as is gone."""
    from .blob import readers_found

    readers, _whole = readers_found(disk)
    if any(reader.source_changed for reader in readers):
        return True
    noted = set(getattr(disk, "cdexp_sources", None) or ())
    files = _local(noted)
    changed = _files_changed(files)
    if changed is False and (not noted or noted - files - {reader.opened_version for reader in readers if reader.opened_version}):
        return None         # a device, a source with no strong version marker, or a file whose reader was not found
    return changed


def of_command() -> dict | None:
    """The record so far of the command, or the job, that this is in: of its outermost run."""
    run = account.current()
    while run is not None and run.outer is not None:
        run = run.outer
    return run.asked.summary(run) if run is not None else None


def _utc(when: float | None) -> str | None:
    return None if when is None else bounded.utc_text(when)


CHANGED = ("the disk's source changed after it was opened, so what was read can be of two versions of it, and may not fit "
           "together. Read a copy or a snapshot that nothing writes to")
CHANGED_NOTE = CHANGED[:1].upper() + CHANGED[1:]        # as a sentence of its own


_apart: contextvars.ContextVar = contextvars.ContextVar("cdexp_reads_apart", default=None)


def _run():
    return account.current() or _apart.get()


@contextlib.contextmanager
def still_counted():
    """Around requests whose failure is in no account, as it loses nothing (blob._Failures.apart: what is read ahead, most of
    what a run asks for): they are requests of the run all the same."""
    token = _apart.set(_run())
    try:
        yield
    finally:
        _apart.reset(token)


def _records():
    run = _run()
    while run is not None:
        yield run.asked
        run = run.outer


def answered(received: int, version: str, when: float) -> None:
    """A request was answered, with `received` bytes of the disk."""
    with _lock:
        for one in _records():
            one.requests += 1
            one.bytes += received
            one.first = when if one.first is None else min(one.first, when)
            one.last = when if one.last is None else max(one.last, when)
            one.versions.add(version)


def failed_try(count: int = 1) -> None:
    """A try of a request failed, whether or not a later one was answered."""
    with _lock:
        for one in _records():
            one.failed_tries += count


def seen_changed(reader) -> None:
    """The remote file of `reader` (blob.RemoteDisk) is not the version that it was opened as."""
    reader.source_changed = True
    with _lock:
        for one in _records():
            one.changed = True


def using(disk) -> None:
    """The run reads `disk` (as cli.open_any opened it): its local files are looked at again when the run is told of."""
    files = _local(getattr(disk, "cdexp_sources", None))
    if files:
        with _lock:
            for one in _records():
                one.files |= files


class Tags:
    """For each page of a source: the run that was the latest when this process asked for it; 0 for one it never did."""

    def __init__(self):
        self._chunks: dict[int, array.array] = {}

    def fetched(self, first: int, count: int, latest: int) -> None:
        for page in range(first, first + count):
            chunk = self._chunks.get(page // CHUNK)
            if chunk is None:
                chunk = self._chunks.setdefault(page // CHUNK, array.array("L", bytes(CHUNK * array.array("L").itemsize)))
            chunk[page % CHUNK] = latest

    def given(self, page: int, version: str) -> None:
        """A page was given without a request. A run that began after it was asked for has it from before."""
        run = _run()
        if run is None:
            return
        chunk = self._chunks.get(page // CHUNK)
        tag = chunk[page % CHUNK] if chunk is not None else 0
        if tag >= run.asked.serial:             # and so of every run around it, which began earlier
            return
        with _lock:
            for one in _records():
                if not tag:
                    one.kept += 1
                elif tag < one.serial:
                    one.earlier += 1
                one.versions.add(version)


def latest() -> int:
    """The run that began last, for Tags.fetched: asked before the request, so that a run that begins during it has the
    page from before."""
    return _latest


_tags: dict[str, Tags] = {}


def tags_of(directory) -> Tags:
    """The tags of a cache folder: one for every disk of this process that keeps its pages there."""
    if directory is None:
        return Tags()
    with _lock:
        return _tags.setdefault(str(directory), Tags())
