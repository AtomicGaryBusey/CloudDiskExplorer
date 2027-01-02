"""Server-side state for the GUI: open disks, volumes and indexes, shared safely between threads.

One disk object is kept per saved disk name. RemoteDisk's chunk access is thread-safe but its file
position is not, so every volume reads through its own DiskView (an independent position over the
shared disk). dissect parsers are not thread-safe either, so each volume has a lock around its
parser (`fs_lock`) and a separate lock around its SQLite index (`index_lock`), which lets browsing
continue while a long download holds the parser.
"""

from __future__ import annotations

import io
import math
import json
import os
import re
import sqlite3
import contextlib
import threading
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

from .. import cli, files
from ..blob import RemoteDisk
from ..ewf import EwfDisk
from ..disk import (UnlockError, VolumeLocked, at_place, detect_encryption, detect_filesystem, encryption_of, holds_note,
                    no_volume_at, open_source, read_detached_header, read_footer, resolve_key, unlock, volumes, volumes_at,
                    volumes_for)
from ..index import Index, build_of, meta_problems, never_read_said, other_kind, other_source, row_factory
from .. import nameencoding, seeking, sourcereads, standsfor
from ..unread import met
from ..winpath import sqlite_uri


_ENCRYPTION_NAMES = {"bitlocker": "BitLocker", "luks": "LUKS", "archive": "password-protected archive",
                     "apfs": "FileVault (APFS)"}


class ApiError(Exception):
    """An error with an HTTP status and a short machine-readable code for the frontend."""

    def __init__(self, status: int, message: str, code: str = "error", **extra):
        super().__init__(message)
        self.status, self.message, self.code, self.extra = status, message, code, extra


def unreachable(exc: BaseException) -> bool:
    """Whether a failure, or one it came from, is the disk's source not answering (a timeout, the connection lost, a
    server error or throttling): trying again can clear it, and the image is not shown to be broken. The cdexp MCP
    server's round r1109: one timeout came back as no_disk, open_failed, or "segment 2 is missing"."""
    from ..blob import RemoteError
    from ..parts import ProbeFailed

    seen = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        if isinstance(exc, (ProbeFailed, RemoteError)) and getattr(exc, "retry", False):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


def source_unreachable(name: str, exc: BaseException, secret: str | None = None) -> ApiError:
    return ApiError(503, f"the source of disk {name!r} did not answer: {scrub(exc, secret)}. The network or the server "
                         f"failed, not the image: try again", "source_unreachable", retry=True)


_URL_QUERY = re.compile(r"""(https?://[^\s?#'"<>]+)\?[^\s'"<>)]*""")
# requests also reports bare paths ("with url: /disk.vhd?sv=...&sig=..."), so catch SAS-looking queries too.
_SAS_QUERY = re.compile(r"""\?[^\s'"<>)]*\b(?:sig|sv|se|sp|sr|st|spr|skoid|sktid|ske|sks|skv|token)=[^\s'"<>)]*""",
                        re.I)


# Secrets this process holds in memory only (transient disks' URLs, keys given with save=false): every scrub() removes
# them, so no error, job message or log line can carry one, wherever it came from. Longest first, so a URL goes
# before its own query. Counted: each holder (a transient disk's URL, one key kept in memory) holds its values once
# and releases them once, so a value two disks share stays redacted until both are gone.
_HELD: Counter = Counter()
_HELD_LOCK = threading.Lock()
MIN_HELD = 4   # shorter values are not redacted (they would mangle unrelated text); none is ever echoed anyway


def redactable(values):
    """The text values to redact, a list's (several passwords) each."""
    flat = [x for v in values for x in (v if isinstance(v, (list, tuple)) else [v])]
    return [v for v in flat if isinstance(v, str) and len(v) >= MIN_HELD]


def hold_secret(*values) -> None:
    with _HELD_LOCK:
        _HELD.update(redactable(values))


def release_secret(*values) -> None:
    with _HELD_LOCK:
        for value in redactable(values):
            if _HELD[value] > 1:
                _HELD[value] -= 1
            else:
                _HELD.pop(value, None)


def _source_secrets(source: str) -> list[str]:
    """Each URL as it was given and as it is asked for (with no "#..."), and its query."""
    return [text for url in cli.source_urls(source) for text in (url, url.partition("#")[0], urlsplit(url).query)]


def hold_source(source: str) -> None:
    """The URLs of a disk opened for the session, and their queries, redacted from here on (release_source)."""
    hold_secret(*_source_secrets(source))


def release_source(source: str) -> None:
    release_secret(*_source_secrets(source))


class Waits:
    """The reads of one job or download that are waiting out an outage of the disk's source, by thread (a job's
    prefetch threads wait each on its own read): blob.FAILED_REQUESTS.counted's `waiting` callback. Registered
    against the disk's name while it runs, so GET /api/disks/{disk} can say a read of it is waiting (the cdexp MCP
    server's round r1110) without taking any lock a read holds."""

    def __init__(self, on_change=None):
        self.lock = threading.Lock()
        self.telling = threading.Lock()
        self.by_thread: dict[int, str] = {}
        self.until: dict[int, float] = {}       # by thread: when its wait ends (time.monotonic())
        self.on_change = on_change
        self.since: float | None = None         # when the first of the reads now waiting began to wait
        self.spent = 0.0                        # seconds in which a read was waiting, of the waits now over

    def ends_in(self, seconds: float) -> None:
        """The wait this thread is about to announce ends in `seconds` (blob's _request says so before the text)."""
        with self.lock:
            self.until[threading.get_ident()] = time.monotonic() + seconds

    def __call__(self, text: str | None) -> None:
        with self.lock:
            if text is None:
                self.by_thread.pop(threading.get_ident(), None)
                self.until.pop(threading.get_ident(), None)
                if not self.by_thread and self.since is not None:
                    self.spent += time.monotonic() - self.since
                    self.since = None
            else:
                self.by_thread[threading.get_ident()] = scrub(text)
                if self.since is None:
                    self.since = time.monotonic()
        if self.on_change is not None:
            with self.telling:      # one at a time, each with the text as it is now: two threads' calls could
                self.on_change(self.text())     # arrive in the other order and leave a wait shown that was over

    def text(self) -> str | None:
        with self.lock:
            return next(reversed(self.by_thread.values()), None)

    def waited(self) -> float:
        """Seconds so far in which at least one read was waiting: the time of the clock, so two reads that waited
        through the same outage count once. The other work of a job can go on in that time (a prefetch thread
        waits, the reader does not), so a job's time less this is at least its time with no read waiting."""
        with self.lock:
            return self.spent + (time.monotonic() - self.since if self.since is not None else 0.0)

    def left(self) -> int | None:
        """Whole seconds until the soonest of the waits now on ends (at least 1), or None when none gave an end. A
        wait that is over while its read tries the source again (that takes up to its timeouts) gives 5: the
        answer can change at any moment, and 1 made a client ask every second (the adversarial review of
        2026-11-12, which also found the last wait announced was given, not the soonest)."""
        with self.lock:
            ends = [self.until[thread] for thread in self.by_thread if thread in self.until]
        if not ends:
            return None
        left = min(ends) - time.monotonic()
        return 5 if left <= 0 else max(1, math.ceil(left))


_WAITS_LOCK = threading.Lock()
_WAITS: dict[str, list[Waits]] = {}


class waiting_on:
    """`with waiting_on(name) as waits:` registers a Waits against disk `name` for the block."""

    def __init__(self, name: str | None, on_change=None):
        self.name, self.waits = name, Waits(on_change)

    def __enter__(self) -> Waits:
        if self.name is not None:
            with _WAITS_LOCK:
                _WAITS.setdefault(self.name, []).append(self.waits)
        return self.waits

    def __exit__(self, *exc) -> None:
        if self.name is not None:
            with _WAITS_LOCK:
                found = _WAITS.get(self.name, [])
                if self.waits in found:
                    found.remove(self.waits)
                if not found:
                    _WAITS.pop(self.name, None)


@contextlib.contextmanager
def fs_locked(state):
    """A volume's parser lock, for a request: taken as `with state.fs_lock`, but a request does not queue behind a
    read that holds it while it waits out an outage of the disk's source (minutes). It answers 503 source_waiting
    within about a second, with what that read waits for (asked by the MCP server, 2026-11-12: the volume routes
    hung behind such a read, and a client could only guess why)."""
    while not state.fs_lock.acquire(timeout=1):
        name = state.disk_state.name
        waiting = source_waiting(name)
        if waiting:
            # (the holder is not known to be the read that waits: one may hold the volume for its own work while
            # another read of the disk waits. Either way this request would not be answered soon)
            raise ApiError(503, f"volume {state.label} of {name} is in use and a read of the disk is waiting out "
                                f"an outage of its source: {waiting}. Try again when it has ended",
                           "source_waiting", retry=True, source_waiting=waiting, **retry_after(name))
    try:
        yield
    finally:
        state.fs_lock.release()


def source_waiting(name: str) -> str | None:
    """What a read of disk `name` is waiting out now, or None. Reads nothing, and takes only _WAITS_LOCK and each
    Waits' own lock, which no read holds while it waits."""
    with _WAITS_LOCK:
        found = list(_WAITS.get(name, []))
    texts = [t for t in (w.text() for w in found) if t]
    return texts[-1] if texts else None


def retry_after(name: str) -> dict:
    """{"retry_after": N} for a 503 source_waiting: the seconds until the waiting read of disk `name` tries the
    source again (asked by the MCP server, 2026-11-12: the answer said to retry, not when). That read may fail again
    and wait longer, or be given up: N is when the answer can next change, not when the source is back. {} when no
    read is waiting, or its wait gave no end."""
    with _WAITS_LOCK:
        found = list(_WAITS.get(name, []))
    lefts = [left for left in (waits.left() for waits in found if waits.text()) if left is not None]
    return {"retry_after": min(lefts)} if lefts else {}


def held_secrets() -> list[str]:
    with _HELD_LOCK:
        return sorted(_HELD, key=len, reverse=True)


def scrub(text, secret: str | None = None) -> str:
    """Remove query strings (SAS tokens) from any URLs in a message, and every secret held in memory."""
    from ..blob import scrub as scrub_urls

    text = str(text)
    for held in ([secret] if secret else []) + held_secrets():
        text = text.replace(held, "<redacted>")
    return scrub_urls(_SAS_QUERY.sub("?<redacted>", _URL_QUERY.sub(r"\1?<redacted>", text)))   # and user:pass@


def iso_time(ns) -> str | None:
    """Nanoseconds since the epoch as an RFC 3339 UTC string, keeping sub-second precision.

    Sent as a string because nanosecond integers exceed JavaScript's exact integer range.
    """
    if ns is None:
        return None
    seconds, fraction = divmod(int(ns), 1_000_000_000)  # ns may be decimal text beyond 64 bits
    try:
        text = (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S")
    except (ValueError, OverflowError):
        return None
    if fraction:
        text += "." + f"{fraction:09d}".rstrip("0")
    return text + "Z"


def entry_json(row, fs_type: str | None = None, zone=..., mac_volume: bool = False) -> dict:
    """An index row for the API; with `zone` (a zoneofrecord.Zone or None), each time on both clocks too.
    `mac_volume`: macOS wrote on this exFAT volume (zoneofrecord.mac_traces)."""
    found = _entry_json(row, fs_type)
    if zone is not ...:
        from .. import zoneofrecord

        found["times"] = zoneofrecord.times(row, fs_type, zone, mac_volume)
    if fs_type == "exfat":   # the UTC offset each time was recorded at (minutes east), null for none recorded
        from ..cli import indexed_offsets

        offsets = indexed_offsets(row)   # none for the root, which has no directory entry to record them
        if offsets is not None:
            from .. import zoneofrecord

            found["utc_offsets"] = dict(zip(("btime", "mtime", "atime"), offsets))
            writer = zoneofrecord.writer_offsets(row, offsets, mac_volume) if mac_volume else None
            if writer:
                found["writer_utc_offsets"] = writer
            # every time's writer offset, normalised: macOS's inverted sign put right where it is identified, the
            # recorded one otherwise, each with its basis (the MCP server's round r1218: +240 from the Mac beside -240
            # from Windows for one zone, left to the reader)
            found["writer_offsets"] = zoneofrecord.normalised_offsets(offsets, writer)
            found["writers"] = zoneofrecord.writers(found["writer_offsets"])
    if fs_type == "fat":   # FAT records local times with no zone: the times above are that wall clock, not UTC
        found["local_times"] = True
    if fs_type == "jffs2":      # extended attributes since removed or replaced, still on the flash
        from ..cli import _ntfs_extra

        history = _ntfs_extra(row).get("attribute_history")
        if history:
            found["attribute_history"] = history
    if "recovery_note" in (row["ntfs"] or ""):  # what a deleted entry was read from, or what is odd in a live one: its reader's,
        from ..cli import _ntfs_extra           # whatever the file system (a list of them had left FAT's out)

        note = _ntfs_extra(row).get("recovery_note")
        if note:
            found["recovery_note" if row["deleted"] else "entry_note"] = note
    if fs_type == "exfat" and row["deleted"]:   # a deleted exFAT entry: what can be said of its contents
        from ..cli import _ntfs_extra

        state = _ntfs_extra(row).get("exfat_deleted")
        if state:
            found["exfat_recovery"] = state
    if fs_type == "fat" and row["deleted"]:   # a deleted FAT entry: how its name and contents were recovered
        from ..cli import _ntfs_extra

        extra = _ntfs_extra(row)
        if "fat_deleted" in extra:
            found["fat_recovery"] = {"short_name": extra.get("fat_short"), **extra["fat_deleted"]}
        if extra.get("carved"):     # not in the index: the directory entry at its ref, decoded where it is
            found["carved"] = extra["carved"]
    if fs_type == "ext" and row["id"] is None:
        # a deleted inode read where it is (@N), or a deleted name from a folder's directory blocks (ls)
        from ..cli import _ntfs_extra

        extra = _ntfs_extra(row)
        if extra.get("carved"):
            found["carved"] = extra["carved"]
            found["ext_recovery"] = {k: extra.get(k) for k in ("inode", "uid", "gid", "mode", "links", "dtime",
                                                               "block", "offset_in_block", "inode_names",
                                                               "live_namesake", "inode_fields",
                                                               "earlier_files")}
    if fs_type == "xfs" and row["id"] is None:
        # a deleted name from a folder's directory blocks (ls, cli.xfs_slack_entries): its ref is null, as a free
        # inode is not opened as a file here, so the inode number it named is given here (asked by the MCP server,
        # 2026-11-19: it had stayed in the row's ntfs JSON)
        from ..cli import _ntfs_extra

        extra = _ntfs_extra(row)
        if extra.get("carved"):
            found["carved"] = extra["carved"]
            found["xfs_recovery"] = {k: extra.get(k) for k in ("inode", "inode_low32", "offset_in_directory",
                                                               "live_namesake", "inode_fields")}
    if fs_type == "udf" and files.is_carved(row):   # a File Entry by its byte (@at:OFFSET), decoded where it is
        from ..cli import _ntfs_extra

        extra = _ntfs_extra(row)
        if extra.get("carved"):
            found["carved"] = extra["carved"]
            found["udf_recovery"] = {k: extra.get(k) for k in ("entry_offset", "unique_id", "contents")}
    return found


def _entry_json(row, fs_type: str | None = None) -> dict:
    out = {
        "path": row["path"],
        "parent_path": row["parent_path"],
        "name": row["name"],
        "kind": row["kind"],
        "size": row["size"],
        "ref": row["ref"],
        "deleted": bool(row["deleted"]),
        "btime": iso_time(row["btime"]),
        "mtime": iso_time(row["mtime"]),
        "ctime": iso_time(row["ctime"]),
        "atime": iso_time(row["atime"]),
        "fn_btime": iso_time(row["fn_btime"]),
        "fn_mtime": iso_time(row["fn_mtime"]),
        "fn_ctime": iso_time(_column(row, "fn_ctime")),
        "fn_atime": iso_time(_column(row, "fn_atime")),
        "added": iso_time(_column(row, "added")),   # APFS date_added
        "link": row["link"],
        "streams": _streams(row),  # NTFS alternate data streams: {name: size}
        "attributes": _attributes(row, fs_type),
        "reparse": _reparse(row),
    }
    if fs_type == "archive":        # a member the archive ends inside: how much of it is there
        from ..files import cut_short

        cut = cut_short(row)
        if cut:
            out["cut_short"] = cut
    if fs_type in ("ext", "xfs", "hfs", "apfs", "iso9660") and not row["deleted"]:      # the owner and group the index keeps (UNIX_READER 2)
        from ..cli import _ntfs_extra

        ids = _ntfs_extra(row)
        if isinstance(ids.get("uid"), int) and isinstance(ids.get("gid"), int):
            out["unix_owner"] = {"uid": ids["uid"], "gid": ids["gid"]}
    if fs_type in ("hfs", "apfs"):
        from ..apple import flag_names
        from ..cli import _ntfs_extra

        out["mac_flags"] = flag_names(_ntfs_extra(row).get("bsd_flags") or 0)
    return out


def _column(row, name):
    try:
        return row[name]
    except (IndexError, KeyError):
        return None


def _attributes(row, fs_type: str | None = None) -> list[str] | None:
    """The attributes column as words (Windows file attributes; the POSIX mode on HFS+, APFS and the other Unix file
    systems in cli.POSIX_MODE_FS; ISO 9660 and UDF flags, with Rock Ridge's mode), or None if the filesystem has none."""
    from ..cli import _ntfs_extra, attribute_names

    value = _column(row, "attributes")
    if value is None:
        return None
    mode = _ntfs_extra(row).get("posix_mode") if fs_type == "iso9660" else None        # Rock Ridge
    return attribute_names(value, fs_type) + (attribute_names(mode, "hfs") if mode is not None else [])


def _reparse(row) -> str | None:
    from ..mftfast import REPARSE_NAMES

    tag = _column(row, "reparse_tag")
    if tag is None:
        return None
    return "Interix symlink" if tag == 0 else f"{REPARSE_NAMES.get(tag, 'unknown')} ({tag:#010x})"


def _streams(row) -> dict:
    try:
        value = row["streams"]
    except (IndexError, KeyError):
        return {}
    try:
        streams = json.loads(value or "{}")
    except ValueError:
        return {}
    return streams if isinstance(streams, dict) else {}


def _not_pinned(source: str, disk=None) -> list[str]:
    """What to say of this disk's source where it has no strong version marker: shown with the disk's details, so
    the GUI and its API's clients see it. Of the opened disk itself where its readers are found (how THIS disk reads:
    another disk of the same source may read it the other way); else what this server opened of that source."""
    from ..blob import NOT_PINNED, disk_lines, not_pinned_lines, where

    own = (disk_lines(disk) if disk is not None else None) or []
    # The search for a disk's readers is by the attributes the disk classes are known to keep them in, and it stops
    # at a bound. So it only ever sharpens what is said: a source this disk names that the search did not reach
    # (a class it does not know, a set with more parts than it follows) is still spoken for by the server's own
    # record of what it opened. A partial search never replaces that record (the commit security review).
    reached = {line.split(": ", 1)[0] for line in own}
    named = {where(part) for part in str(source).split("+") if part.startswith(("http://", "https://"))}
    rest = [line for line in not_pinned_lines()
            if line.split(": ", 1)[0] in named - reached and line.split(": ", 1)[0] in NOT_PINNED]
    return own + rest


class DiskView(io.RawIOBase):
    """An independent read position over a shared disk object."""

    def __init__(self, disk):
        super().__init__()
        self.disk = disk
        self.size = disk.size
        self._pos = 0
        sourcereads.using(disk)

    def __getattr__(self, name):
        # cache_path, allocated, stats, prefetch_ranges, ... come from the shared disk.
        return getattr(self.__dict__["disk"], name)

    @property
    def same_bytes_as(self):
        """The disk that this is a view of, whose bytes are these: `carve` gives PhotoRec a local raw image itself."""
        return self.disk

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=io.SEEK_SET):
        self._pos = seeking.position(self._pos, self.size, offset, whence)
        return self._pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self._pos
        try:
            return self._read(max(0, min(n, self.size - self._pos)))
        except OSError as exc:
            met(exc, self.disk)
            raise

    def _read(self, n: int) -> bytes:
        out = bytearray()
        disk = self.disk
        while n:
            if isinstance(disk, RemoteDisk):  # get_page is thread-safe; only the position isn't
                page, offset = divmod(self._pos, disk.page)
                piece = disk.get_page(page)[offset: offset + n]
            elif isinstance(disk, io.FileIO) and hasattr(os, "pread"):     # Windows has none: locked below
                piece = os.pread(disk.fileno(), n, self._pos)
            elif isinstance(disk, EwfDisk):      # and Ex01, its subclass
                # thread-safe by chunk (each segment's own lock, none for a remote one): one slow remote read no
                # longer holds up the others (the cdexp MCP server's round r1109)
                piece = disk.pread(n, self._pos)
            else:
                # Composite disks (Storage Spaces) keep one position; serialize their reads.
                lock = disk.__dict__.setdefault("_cdexp_read_lock", threading.Lock())
                with lock:
                    disk.seek(self._pos)
                    piece = disk.read(n)
            if not piece:
                break
            out += piece
            self._pos += len(piece)
            n -= len(piece)
        return bytes(out)

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)

    def close(self):
        pass  # the shared disk is closed by its DiskState


class SharedIndex(Index):
    """An Index whose SQLite connection may be used from any thread (callers hold index_lock)."""

    def __init__(self, path: Path):
        super().__init__(path, any_thread=True)     # made by hand here, it had nothing of what Index got later: such a look-up was an internal error
        self.db.row_factory = row_factory(self.db)


def index_path(source: str, disk, label: str) -> Path:
    """Where the CLI keeps this volume's index, so the GUI and CLI share it."""
    fake = SimpleNamespace(source=source, disk=disk, volume=SimpleNamespace(label=label))
    return cli.Session.index_path.fget(fake)


def index_is_complete(path: Path, label: str, offset: int | None = None, listed: dict | None = None,
                      disk=None) -> bool:
    """Whether `path` holds a finished index of volume `label` (the CLI's rule, schema included), built where the
    volume is now (an index that recorded another offset is of an earlier reading of the partition table) and, with
    `listed` (the volume in the layout), of what the volume is now (index.other_kind); with `disk`, of the version of its source that is open."""
    if not path.exists():
        return False
    try:
        db = sqlite3.connect(sqlite_uri(path, "mode=ro"), uri=True)   # quoted: a ? or # in a folder name
        try:
            built_for = db.execute("SELECT value FROM meta WHERE key = 'volume'").fetchone()
            built_at = db.execute("SELECT value FROM meta WHERE key = 'volume_offset'").fetchone()
            moved = offset is not None and built_at is not None and built_at[0] != str(offset)
            if listed is not None:
                kind = db.execute("SELECT value FROM meta WHERE key = 'fs_type'").fetchone()
                archive = "archive" in (listed.get("fs_type"), listed.get("encryption"))
                named = db.execute("SELECT value FROM meta WHERE key = 'name_encoding'").fetchone()
                if other_kind({"fs_type": kind and kind[0], "name_encoding": named and named[0]}, SimpleNamespace(
                        tree="archive:" if archive else None, fs_type=listed.get("fs_type"), name_encoding=nameencoding.of(disk, label, kind and kind[0]))):
                    return False
            made_of = db.execute("SELECT value FROM meta WHERE key = 'source_version'").fetchone()
            if disk is not None and made_of is not None and other_source({"source_version": made_of[0]}, disk):
                return False
            return Index.complete.fget(SimpleNamespace(db=db)) and built_for == (label,) and not moved
        finally:
            db.close()
    except sqlite3.Error:
        return False


def index_problems(path: Path, disk=None) -> tuple[list[str], dict]:
    """The problems recorded in a finished index (Index.problems), and {"index_build": index.build_of, and
    "journal_not_replayed": true, false or null of a volume that has that recorded} and index.never_read_said, read from its
    file."""
    try:
        db = sqlite3.connect(sqlite_uri(path, "mode=ro"), uri=True)
        try:
            meta = dict(db.execute("SELECT key, value FROM meta WHERE key IN ('problems', 'journal_not_replayed', "
                                   "'build_id', 'built_at', 'never_read_bytes')"))
            journal = {"true": True, "false": False, "null": None}
            said = meta.get("journal_not_replayed")
            return meta_problems(meta), {"index_build": build_of(meta)} | (
                {"journal_not_replayed": journal[said]} if said in journal else {}) | never_read_said(meta, disk)
        finally:
            db.close()
    except sqlite3.Error:
        return [], {}


def resolve_entry(index: Index, path: str, ref=None, volume=None, deleted: bool = False):
    """The entry at `path`; with `ref`, the one with that MFT segment / inode number.

    Several entries can share a path (a deleted file and its live replacement, same-named orphans),
    so the GUI always sends the ref of the row the user picked. "@N" paths work like the CLI's, and with `volume`,
    "@SEGMENT-SEQUENCE" on NTFS (cli.entry_with_sequence): a 404 when the record holds another file now.
    With `deleted` and no ref, only a deleted entry at `path`: the row picked was a deleted one, and an ext or XFS
    deleted name from a folder's blocks has no ref and no index entry, so its path alone would give a live file of
    the same name (the adversarial review of 2026-11-12, reproduced 2026-11-20).
    """
    if deleted and ref is None and not re.fullmatch(r"@\d+", path or "") and not cli.AT_REF.fullmatch(path or "") \
            and not cli.REF_WITH_SEQUENCE.fullmatch(path or ""):
        return next((row for row in index.lookup_all(path) if row["deleted"]), None)
    if ref is None and re.fullmatch(r"@\d+", path or ""):
        return index.lookup_ref(int(path[1:]))
    if ref is None and cli.AT_REF.fullmatch(path or ""):
        # FAT and exFAT: @at:N is @N, the entry's directory entry byte; UDF's are decoded there (carved_entry)
        return index.lookup_ref(int(path[4:])) if index.meta().get("fs_type") in ("fat", "exfat") else None
    if ref is None and cli.REF_WITH_SEQUENCE.fullmatch(path or ""):
        if volume is None:
            raise ApiError(400, "@SEGMENT-SEQUENCE is not taken here: use @N", "bad_request")
        try:
            return cli.entry_with_sequence(volume, index, path)[0]
        except LookupError as exc:
            raise ApiError(404, scrub(str(exc)), "not_found") from None
    if ref is None:
        return index.lookup(path)
    try:
        ref = int(ref)
    except (TypeError, ValueError):
        raise ApiError(400, "ref must be an integer", "bad_ref") from None
    return next((row for row in index.lookup_all(path) if row["ref"] == ref), None)


class VolumeState:
    def __init__(self, disk_state: "DiskState", label: str):
        self.disk_state = disk_state
        self.label = label
        self.fs_lock = threading.RLock()
        self.index_lock = threading.Lock()
        self.volume = None
        self.index: SharedIndex | None = None
        self.index_job: str | None = None  # id of a running index build
        self._zone = ...                   # the zone of record, once resolved (zoneofrecord)
        self._zone_seen = None             # what it was resolved from: see _zone_sources
        self._clock = None                 # (ops.clock_known, its notes), once asked for
        self._text_encoding = ...          # text_encoding, once asked for
        self._clock_lock = threading.Lock()

    @property
    def index_path(self) -> Path:
        return index_path(self.disk_state.source, self.disk_state.disk, self.label)

    def open_volume(self):
        """The parsed volume (call with fs_lock held)."""
        sourcereads.using(self.disk_state.disk)
        if self.volume is None and ("@vss" in self.label or "@snap" in self.label or "@txg" in self.label
                                    or self.label.endswith("@replayed") or self.label.startswith("at:")):
            from .. import cli
            from ..disk import get_volume

            try:
                self.volume = get_volume(DiskView(self.disk_state.disk), self.label,
                                         keys=self.disk_state.keys())
            except VolumeLocked as exc:
                raise ApiError(423, f"volume {self.label} is {exc.encryption}-encrypted; unlock it with Unlock… in the "
                                    f"GUI or `cdexp unlock {self.disk_state.name} -v {exc.label} ...`", "locked") from None
            except (KeyError, UnlockError) as exc:
                if "@vss" in self.label and not self.label.endswith("@replayed"):
                    raise ApiError(404, f"no shadow copy {self.label!r}", "no_volume") from None
                if isinstance(exc, UnlockError):    # never the underlying error: it could quote key material
                    raise ApiError(423, f"the saved key no longer unlocks volume {self.label}; unlock it again",
                                   "locked") from None
                if self.label.startswith("at:") or self.label.endswith("@replayed"):   # the message says why (no such volume there, past the end)
                    raise ApiError(404, str(exc).strip(chr(39)), "no_volume") from None
                raise ApiError(404, f"cannot open {self.label!r}: {str(exc).strip(chr(39))}", "no_volume") from None
            return self.volume
        if self.volume is None:
            view = DiskView(self.disk_state.disk)
            all_vols = volumes(view, detect=False)
            for vol in all_vols:
                if vol.label == self.label:
                    from .. import cli

                    from ..disk import merged_data_label

                    keys = self.disk_state.keys()     # (a merged Mac volume's key is its Data volume's)
                    saved = keys.get(self.label) or keys.get(merged_data_label(self.label) or "")
                    vol.encryption, _ = encryption_of(vol, all_vols, saved)
                    if vol.encryption:
                        key = saved
                        if key is None:
                            raise ApiError(423, f"volume {self.label} is {vol.encryption}-encrypted; unlock it with "
                                                f"Unlock… in the GUI or `cdexp unlock {self.disk_state.name} "
                                                f"-v {self.label} ...`", "locked")
                        try:
                            unlock(vol, resolve_key(all_vols, key))
                        except UnlockError:
                            # Record the failure so the layout shows the volume as locked and offers Unlock….
                            self.disk_state.remember(self.label, vol.encryption, "locked")
                            self.disk_state.invalidate(self.label)
                            # Never echo the underlying error: it could quote key material.
                            raise ApiError(423, f"the saved key no longer unlocks volume {self.label}; "
                                                "unlock it again", "locked") from None
                    from ..disk import apply_saved_password, detect_into

                    detect_into(vol)

                    apply_saved_password(vol, saved)
                    inside = getattr(vol.fh, "cdexp_encrypted", None)
                    if inside in ("apfs", "zfs") and vol.fs is None:
                        what = "an encrypted APFS volume" if inside == "apfs" else "a ZFS dataset with native encryption"
                        raise ApiError(423, f"volume {self.label} is {what}; unlock it with Unlock… "
                                            f"in the GUI or `cdexp unlock {self.disk_state.name} -v {self.label}`",
                                       "locked")
                    nameencoding.apply(self.disk_state.disk, vol)
                    if vol.encryption:
                        self.disk_state.remember(self.label, vol.encryption, vol.fs_type)
                    self.volume = vol
                    break
            else:
                raise ApiError(404, f"no volume {self.label!r}", "no_volume")
        return self.volume

    def get_index(self) -> SharedIndex | None:
        """The completed index, or None if it has not been built (call with index_lock held)."""
        if self.index is None:
            path = self.index_path
            if self._complete(path):
                self.index = SharedIndex(path)
        return self.index

    def _complete(self, path: Path) -> bool:
        """index_is_complete, with what the current layout says of the volume (nothing for one it does not list, as
        at:OFFSET, or when it cannot be read)."""
        try:
            found = next((v for v in self.disk_state._detected()["volumes"] if v["label"] == self.label), None)
        except Exception:
            found = None
        offset = found["offset"] if found and isinstance(found.get("offset"), int) else None
        return index_is_complete(path, self.label, offset, found, getattr(self.disk_state, "disk", None))

    def index_file(self) -> Path | None:
        """The file of the finished index in use, None where there is none. Not always `index_path`: a local image's index is
        named by the file's size and time as they are now, and the one that is open here stays in use when they change. A job
        opened that other name, where nothing was, and searched the empty index this made (2026-12-29)."""
        held = self.index
        if held is not None and held.path.exists():         # (deleted under a running server: there is none, so one is built)
            return held.path
        path = self.index_path
        return path if self._complete(path) else None

    def is_indexed(self) -> bool:
        return self.index_file() is not None

    def index_said(self, indexed: bool | None = None) -> dict:
        """`indexed`, which build of the index it is (`index_build`), and of a volume whose index has problems how many (`problem_count`) and the first of them
        (`problems`), for the volume list; on ext, XFS and Btrfs also `journal_not_replayed`, and of an
        image that records sectors not read `never_read_bytes`."""
        indexed = self.is_indexed() if indexed is None else indexed
        held = self.index
        found, journal = index_problems(held.path if held is not None else self.index_path, getattr(self.disk_state, "disk", None)) if indexed else ([], {})
        return {"indexed": indexed} | journal | ({"problem_count": len(found), "problems": [
            scrub(problem) for problem in found[:cli.MAX_PROBLEMS_SHOWN]]} if found else {})

    def require_index(self) -> SharedIndex:
        index = self.get_index()
        if index is None:
            raise ApiError(409, f"volume {self.label} is not indexed yet", "not_indexed", job=self.index_job)
        return index

    def carved_entry(self, path, ref=None):
        """FAT: for "@N" that the index has no entry for, the directory entry at volume byte N decoded where it is
        (cli.carved_fat_entry: a file fat-orphans recovered, by its entry_offset); None otherwise. Takes fs_lock, so
        call it with index_lock released (the order is fs_lock, then index_lock). 404 when no entry can be there."""
        path = str(path or "")
        at = cli.AT_REF.fullmatch(path) if ref is None else None
        udf = cli.UDF_CARVED_PATH.fullmatch(path) if ref is None else None
        if ref is None and re.fullmatch(r"@\d+", path):
            offset = int(path[1:])
        elif at or udf:
            offset = int((at or udf)[1])   # UDF: the File Entry at that byte (udf-history's entry_offset)
        elif ref is not None and re.fullmatch(r"\d+", str(ref)) and path.startswith(f"/(directory entry at {ref})/"):
            offset = int(ref)           # the path and ref such an entry was given as (a download ticket keeps both)
        elif ref is not None and re.fullmatch(r"\d+", str(ref)) and path == f"/(inode {ref})":
            # ext: a deleted inode as carved_ext_entry names it, given back with its ref by a download ticket (the
            # MCP server's round r1204: reading @1177370 gave not_found when its ticket was redeemed)
            offset = int(ref)
        else:
            return None
        with fs_locked(self):       # (503 source_waiting, not a queue behind a read that waits out an outage)
            volume = self.open_volume()
            try:
                if volume.fs_type == "udf" and (at or udf):
                    return cli.carved_udf_entry(volume, offset)
                if udf:
                    return None
                if at and volume.fs_type != "fat":
                    if volume.fs_type == "exfat":
                        return None             # in the index or nowhere (resolve_entry looked)
                    raise ValueError(f"@at:OFFSET is taken on UDF, FAT and exFAT; this volume is {volume.fs_type}")
                return cli.carved_fat_entry(volume, offset) or (cli.carved_ext_entry(volume, offset)
                                                                if not (at or udf) else None)
            except ValueError as exc:
                raise ApiError(404, f"not found: {path}: {scrub(str(exc))}", "not_found") from None

    def reset_index(self):
        with self.index_lock:
            if self.index is not None:
                self.index.db.close()
                self.index = None
        self._zone = ...
        self._clock = None
        self._text_encoding = ...

    def code_pages(self) -> dict | None:
        """cli.Session.code_pages, through a volume and an index connection of its own: with no lock held."""
        from .analysis import GuiSession

        session = GuiSession(self)
        try:
            return session.code_pages()
        finally:
            if session._index is not None:
                session._index.db.close()

    def text_encoding(self) -> tuple[str, str, str] | None:
        """(the character set of text that is not in Unicode on this volume, the file that says so, and "system", or "copy" for a guess): its Windows' code page,
        else its Linux' locale, else those of another volume, and last a locale of its own that accounts other than root can change. None where no system is
        known, or the volume is not indexed. A copy of a registry does not count: whose it is is not known. Kept until the index is made again, as hives that
        cannot be read would be read again for each file that is viewed."""
        from .. import ansi, codepages, unixtext
        from .analysis import GuiSession

        if self._text_encoding is not ...:
            return self._text_encoding
        session = GuiSession(self)
        try:
            here = session.volume, session.disk, session.index
            known = None                    # kept once it is found: another file viewed meanwhile was told that no system is known
            for pages, locale in ((lambda: ansi.of_volume(*here), lambda: unixtext.of_volume(*here)), (session.code_pages, session.locale)):
                found = pages()
                if found and (found["basis"] == "system" or "volume" in found) and (codec := codepages.number(found["ansi"])):
                    known = codec, found["source"], found["basis"]
                elif named := locale():
                    known = named[:3]
                if known and known[2] == "system":
                    break
            self._text_encoding = known
            return known
        except ApiError:
            return None
        finally:
            if session._index is not None:
                session._index.db.close()

    def clock(self):
        """(ops.clock_known, its notes): what the event logs say of this Windows' clock, for the routes that judge
        registry times by it. The first call reads both logs, as clock-changes does; kept until the index is rebuilt.
        Read through its own volume and index connection, so call it with no lock held: nothing waits but another call
        for the same."""
        from .. import ops
        from .analysis import GuiSession

        with self._clock_lock:
            known = self._clock
            if known is None:
                with self.index_lock:
                    index = self.require_index()
                session = GuiSession(self)
                notes: list = []
                try:
                    changes = ops.run_clock_changes(session, None, lambda message: None)
                    known = (ops.clock_known(session, changes=changes, notes=notes), notes)
                except SystemExit as exc:
                    raise ApiError(400, scrub(str(exc)), "bad_request") from None
                finally:
                    if session._index is not None:
                        session._index.db.close()
                # a log that could not be read this time (an outage) is tried again; an index rebuilt meanwhile has
                # its own logs
                if self.index is index and not any(": not read: " in note for note in changes.notes):
                    self._clock = known
            return known

    def _system_finding(self):
        """This volume's own system zone finding (cached in its index), or None; under its locks."""
        from .. import zoneofrecord

        with fs_locked(self), self.index_lock:      # (503 source_waiting behind a read that waits out an outage)
            index = self.get_index()
            if index is None:
                return None
            return zoneofrecord.system_finding(self.open_volume(), self.disk_state.disk, index)

    def zone(self):
        """The zone of record (zoneofrecord): the examiner's, this volume's system's, or that of another volume of the
        same disk already indexed. Kept until the examiner sets one, here or with `cdexp zone` in another process, this
        index is rebuilt, or, where this volume has none of its own, another volume's index is made."""
        seen = self._zone_sources()
        if self._zone is not ... and seen == self._zone_seen:
            return self._zone
        from .. import zoneofrecord

        library = getattr(self.disk_state, "library", None)
        found = library.session_zone(self.disk_state.name, self.label) if library is not None else None
        if found is None and not (library is not None and self.disk_state.name in library.transient):
            found = zoneofrecord.examiner_zone(cli.CONFIG, self.disk_state.name, self.label)
        if found is None:
            try:
                finding = self._system_finding()
            except ApiError:
                raise           # the volume is held by a waiting read: not "no zone", and not kept as one
            except Exception:
                finding = None
            if finding:
                found = zoneofrecord.from_finding(finding, f"the system on this volume: {finding.get('artifact')}")
        if found is None:
            try:
                labels = self.disk_state.labels()
            except Exception:
                labels = []
            for label in labels:
                other = self.disk_state.volume(label)
                if label == self.label or not other.is_indexed():
                    continue
                try:
                    finding = other._system_finding()
                except ApiError:
                    raise
                except Exception:
                    finding = None
                if finding:
                    found = zoneofrecord.from_finding(finding, f"the system on volume {label} of this disk: "
                                                               f"{finding.get('artifact')}")
                    break
        self._zone, self._zone_seen = found, seen
        return found

    def _zone_sources(self) -> tuple:
        """What a zone of record depends on that changes with no word to this process or this volume: the examiner's
        file and which volumes of the disk are indexed. Cheap (a stat, and the cached layout with a look at each
        index), as every request asks; a "none" kept without it stayed for as long as the server ran."""
        from .. import zoneofrecord

        try:
            at = (cli.CONFIG / zoneofrecord.ZONES_FILE).stat()
            file = (at.st_mtime_ns, at.st_size)
        except OSError:
            file = None
        try:
            layout = self.disk_state.layout(nowait=True)
        except Exception:
            layout = None
        if layout is None:          # being read: nothing new is known of the others
            return file, self._zone_seen[1] if self._zone_seen else ()
        return file, tuple(v["label"] for v in layout["volumes"] if v.get("indexed"))

    def close(self):
        self.reset_index()


MAX_PLACES_KEPT = 64         # places at an offset whose volumes a disk's state keeps
UNLOCK_FAILURES = 5          # failed unlock attempts allowed per volume ...
UNLOCK_WINDOW = 60.0         # ... in this many seconds
MAX_KEY_FILE = 64 * 1024     # BEK and LUKS key files, decoded
MAX_KEY_TEXT = 1024          # passphrases and recovery passwords, in characters



def inner_title(name: str, source: str) -> str:
    """How a disk is named in a job's title: an image or archive opened inside another (inner:OUTER#[VOLUME:]PATH) by
    its file's name and the file it was inside, since its saved name is only a hash ("inner-1a2b..."); any other disk
    by its saved name. A job's title goes further than the tree (the job list, the MCP server, logs), so an outer read
    from a URL is named "a URL", never by its host, folders or file (the commit security reviews of this change); the
    source is split as inner.py splits it, so a "#" in a file's name does not move the boundary."""
    if not source.startswith("inner:"):
        return name
    from ..inner import split_outer

    def base(p: str) -> str:
        return p.replace("\\", "/").rsplit("/", 1)[-1] or p

    def file_of(selector: str) -> str:
        return base(selector.split(":", 1)[1] if ":" in selector and not selector.startswith("/") else selector)
    outer, selector = split_outer(source)
    if outer.startswith("inner:"):
        where_from = file_of(split_outer(outer)[1])
    elif "://" in outer:
        # a URL anywhere in it, a composite's (chain:, parents:, md: ...) included: never its last segment, which
        # can hold a SAS token's query (the commit security review of 1b83e435)
        where_from = "a URL"
    else:
        where_from = base(outer)
    return f"{file_of(selector)} (inside {where_from})"

def _missing_bytes(vol) -> dict:
    """A field of its own: the description can hold text from the disk, such as a partition's name."""
    return {"missing_bytes": vol.missing_bytes} if vol.missing_bytes else {}


class DiskState:
    def __init__(self, name: str, source: str, disk, library: "Library | None" = None, stands_for: str | None = None):
        self.name, self.source, self.disk = name, source, disk
        self.stands_for = stands_for        # standsfor.of its name when it was opened; None where that was not known
        self.library = library
        self.lock = threading.Lock()
        self._layout: dict | None = None
        self._at: dict[str, list] = {}      # the volumes at an offset asked about ({at:OFFSET[:SIZE]: rows})
        self._volumes: dict[str, VolumeState] = {}
        # Filesystems found inside encrypted volumes ({label: "luks:ext"}), for disks with no cache
        # directory (local images); remote disks also keep them in volumes.json, shared with the CLI.
        self._inner: dict[str, str] = {}
        self.unlock_lock = threading.Lock()  # one unlock attempt at a time per disk (rate limit)
        self._failures: dict[str, list[float]] = {}

    def _cache_file(self) -> Path | None:
        return self.disk.cache_path / "volumes.json" if getattr(self.disk, "cache_path", None) else None

    def keys(self) -> dict:
        """The keys that open this disk's volumes: saved ones, and those held in memory (save=false)."""
        if self.library is not None:
            return self.library.keys(self.name)
        from .. import cli

        return cli.load_keys(self.name)

    def store_key(self, label: str, key: dict, save: bool) -> bool:
        """Keep a verified key: saved (0600) like `cdexp unlock`, or in memory only. Returns whether it was saved."""
        if self.library is not None:
            return self.library.store_key(self.name, label, key, save)
        from .. import cli

        cli.save_key(self.name, label, key)
        return True

    def _known(self) -> dict:
        cache = self._cache_file()
        try:
            known = json.loads(cache.read_text(encoding="utf-8")) if cache and cache.exists() else {}
        except (OSError, ValueError):
            known = {}
        return {**known, **self._inner}

    def remember(self, label: str, encryption: str, fs_type: str | None) -> None:
        """Record the filesystem inside an unlocked volume, in the same format as disk.get_volume."""
        kind = f"{encryption}:{fs_type}"
        self._inner[label] = kind
        cache = self._cache_file()
        if cache is None:
            return
        try:
            known = json.loads(cache.read_text(encoding="utf-8")) if cache.exists() else {}
            if known.get(label) != kind:
                known[label] = kind
                cache.write_text(json.dumps(known), encoding="utf-8")
        except (OSError, ValueError):
            pass

    def invalidate(self, label: str | None = None) -> None:
        """Drop the cached layout (and one volume's parsed state) so the next request re-reads them."""
        with self.lock:
            self._layout = None
            self._at = {}
            state = self._volumes.get(label) if label is not None else None
        if state is not None:
            # Not under fs_lock: a running download keeps its own reference and finishes normally.
            state.volume = None

    # -- unlocking ---------------------------------------------------------------------------

    def _check_rate(self, label: str) -> None:
        now = time.monotonic()
        recent = [t for t in self._failures.get(label, []) if now - t < UNLOCK_WINDOW]
        self._failures[label] = recent
        if len(recent) >= UNLOCK_FAILURES:
            wait = int(UNLOCK_WINDOW - (now - recent[0])) + 1
            raise ApiError(429, f"too many failed unlock attempts for volume {label}; try again in {wait} s",
                           "rate_limited", retry_after=wait)

    def unlock_archive(self, label: str, password: str | list[str], save: bool = True) -> dict:
        """Check an archive's password (or several: members of one archive can have different ones) as `cdexp unlock
        --password-file` does, then save it (0600). An APFS volume's: each of several tried in turn."""
        from ..archive import ArchiveError, check_password, open_archive

        with self.unlock_lock:
            self._check_rate(label)
            view = DiskView(self.disk)
            vol = next((v for v in self._volumes_for(view, label) if v.label == label), None)
            if vol is None:
                raise ApiError(404, f"no volume {label!r}", "no_volume")
            if (vol.tree or "").startswith(("apfs:", "zfs:")):
                opener = self._unlock_apfs if vol.tree.startswith("apfs:") else self._unlock_zfs
                for n, one in enumerate(password if isinstance(password, list) else [password]):
                    try:
                        return opener(vol, label, one, save)
                    except ApiError as exc:
                        if exc.code != "bad_key" or n == len(password) - 1 or not isinstance(password, list):
                            raise
                        self._check_rate(label)        # each wrong one counts against the volume
            if not (vol.tree or "").startswith("archive:"):
                raise ApiError(409, f"volume {label} is not an archive", "not_encrypted")
            try:
                fs = open_archive(vol.fh, vol.tree[len("archive:"):], password=password)
                check_password(fs)
            except ArchiveError as exc:
                self._failures.setdefault(label, []).append(time.monotonic())
                # the reason never contains the password: it names the check that failed
                raise ApiError(422, f"the password does not unlock this archive: {exc}", "bad_key") from None
            self._failures.pop(label, None)
            if isinstance(password, list) and len(password) > 1:
                key = {"password": password[0], "passwords": password}
            else:
                key = {"password": password[0] if isinstance(password, list) else password}
            saved = self.store_key(label, key, save)
        self.invalidate(label)
        return {"unlocked": True, "encryption": "archive", "fs_type": "archive", "saved": saved}

    @staticmethod
    def _volumes_for(view, label: str) -> list:
        """The volumes `label` is looked for among (disk.volumes_for): 404 with the reason for a place at an offset
        that does not fit the disk, or holds no such volume."""
        try:
            found = volumes_for(view, label)
        except KeyError as exc:
            raise ApiError(404, exc.args[0], "no_volume") from None
        if label.startswith("at:") and not any(v.label == label for v in found):
            raise ApiError(404, no_volume_at(label, found), "no_volume")
        return found

    def _unlock_apfs(self, vol, label: str, password: str, save: bool = True) -> dict:
        """An encrypted APFS volume's password or recovery key (call with unlock_lock held): checked, then saved."""
        from ..apple import AppleError, ApfsFS, ApfsWrongPassword

        detect_filesystem(vol.fh, vol.tree)
        if getattr(vol.fh, "cdexp_encrypted", None) != "apfs":
            raise ApiError(409, f"volume {label} is an APFS volume that is not encrypted", "not_encrypted")
        try:
            ApfsFS(vol.fh, int(vol.tree[5:]), password=password)
        except ApfsWrongPassword:
            self._failures.setdefault(label, []).append(time.monotonic())
            raise ApiError(422, "the password does not unlock this APFS volume", "bad_key") from None
        except AppleError as exc:   # the volume's own reason; never holds the password
            raise ApiError(422, f"this APFS volume cannot be unlocked: {exc}", "unsupported") from None
        self._failures.pop(label, None)
        saved = self.store_key(label, {"password": password}, save)
        self.invalidate(label)
        return {"unlocked": True, "encryption": "apfs", "fs_type": "apfs", "saved": saved}

    def _unlock_zfs(self, vol, label: str, password: str, save: bool = True) -> dict:
        """A ZFS dataset's passphrase (call with unlock_lock held): checked, then saved."""
        from ..zfs.volume import ZfsError, ZfsFS, ZfsWrongPassword

        detect_filesystem(vol.fh, vol.tree)
        if getattr(vol.fh, "cdexp_encrypted", None) != "zfs":
            raise ApiError(409, f"volume {label} is a ZFS dataset without native encryption", "not_encrypted")
        try:
            ZfsFS(vol.fh, int(vol.tree[4:]), password=password)
        except ZfsWrongPassword:
            self._failures.setdefault(label, []).append(time.monotonic())
            what = "key file" if isinstance(password, bytes) else "passphrase"
            raise ApiError(422, f"the {what} does not open this ZFS dataset", "bad_key") from None
        except ZfsError as exc:     # the dataset's own reason; never holds the passphrase
            raise ApiError(422, f"this ZFS dataset cannot be unlocked: {exc}", "unsupported") from None
        self._failures.pop(label, None)
        saved = self.store_key(label, {"keyfile": password} if isinstance(password, bytes) else {"password": password},
                               save)
        self.invalidate(label)
        return {"unlocked": True, "encryption": "zfs", "fs_type": "zfs", "saved": saved}

    def _zfs_state(self, vol, keys: dict):
        """(encryption, locked, fs_type, description) of a ZFS dataset: "zfs" and locked when it uses native
        encryption and no saved passphrase opens it."""
        if getattr(vol.fh, "cdexp_encrypted", None) != "zfs":
            return None, False, vol.fs_type, vol.description
        from ..zfs.volume import ZfsError, ZfsFS

        saved = keys.get(vol.label, {})
        password = saved.get("password") if saved.get("password") is not None else saved.get("keyfile")
        if password is not None:
            try:
                ZfsFS(vol.fh, int(vol.tree[4:]), password=password)
                return "zfs", False, "zfs", f"{vol.description} (unlocked with the saved passphrase)"
            except ZfsError:
                pass
        return ("zfs", True, None, f"{vol.description}, locked: unlock it here or run "
                                   f"`cdexp unlock {self.name} -v {vol.label}`")

    def _apfs_state(self, vol, keys: dict):
        """(encryption, locked, fs_type, description) of an APFS volume: "apfs" and locked when it is encrypted and no
        saved password opens it."""
        if getattr(vol.fh, "cdexp_encrypted", None) != "apfs":
            return None, False, vol.fs_type, vol.description
        from ..apple import AppleError, ApfsFS

        password = keys.get(vol.label, {}).get("password")
        if password is not None:
            try:
                ApfsFS(vol.fh, int(vol.tree[5:]), password=password)
                return "apfs", False, "apfs", f"{vol.description} (unlocked with the saved password)"
            except AppleError:
                pass
        return ("apfs", True, None, f"{vol.description}, locked: unlock it here or run "
                                    f"`cdexp unlock {self.name} -v {vol.label}`")

    def _archive_state(self, vol, keys: dict):
        """(encryption, locked, fs_type, description) of an archive volume: "archive" when it is password-protected
        (an encrypted file list: locked until a password is saved; encrypted members: browsable, members readable once a
        password is saved), else None."""
        from ..archive import ArchiveError, open_archive

        saved = keys.get(vol.label, {})
        password = saved.get("passwords") or saved.get("password")
        reason = getattr(vol.fh, "cdexp_unreadable", "") or ""
        if vol.fs is None:
            if "encrypted" not in reason:
                return None, False, None, vol.description
            if password is not None:
                try:
                    fs = open_archive(vol.fh, vol.tree[len("archive:"):], password=password)
                    return "archive", False, "archive", f"{fs.describe()} (opened with the saved password)"
                except ArchiveError:
                    pass
            return ("archive", True, None, f"the file list is encrypted, locked: unlock it here or run "
                                           f"`cdexp unlock {self.name} -v {vol.label}`")
        if getattr(vol.fs, "kind", None) not in ("zip", "7z", "rar"):
            return None, False, "archive", vol.description
        try:
            encrypted = sum(1 for m in vol.fs.members() if m.info.get("encrypted"))
        except ArchiveError:
            encrypted = 0
        if not encrypted:
            return None, False, "archive", vol.description
        note = " (password saved)" if password is not None else ""
        return "archive", False, "archive", f"{vol.description} · {encrypted} encrypted member(s){note}"

    def unlock_volume(self, label: str, get_key, header: str | None = None, save: bool = True) -> dict:
        """Verify a key as `cdexp unlock` does (unlock, detect the filesystem inside, save the key).

        `get_key(encryption)` returns the key dict for disk.unlock, or raises ApiError. Error
        messages never include key material or the underlying exception text.
        """
        with self.unlock_lock:
            self._check_rate(label)
            view = DiskView(self.disk)
            all_vols = volumes(view, detect=False)
            if label.startswith("at:"):     # an encrypted volume found at an offset
                all_vols += self._volumes_for(view, label)
            vol = next((v for v in all_vols if v.label == label), None)
            if vol is None:
                raise ApiError(404, f"no volume {label!r}", "no_volume")
            vol.encryption, extra = encryption_of(vol, all_vols)
            if header:  # a detached LUKS header, as `cdexp unlock --header LABEL:PATH`
                if vol.encryption == "bitlocker":
                    raise ApiError(400, "a detached header applies to LUKS; this volume is BitLocker", "wrong_method")
                vol.encryption, extra = "luks", {**extra, "detached_header": header}
                try:
                    found = read_detached_header(all_vols, header)
                except Exception:
                    found = None
                if not found or found[:6] != b"LUKS\xba\xbe":
                    raise ApiError(400, f"no LUKS header at {header}: give LABEL:/PATH of the header file on "
                                        f"another volume of this disk", "bad_header")
            if not vol.encryption:
                # an APFS container or ZFS pool said for what it is (the engineering review's D-817: a passphrase for
                # one of its volumes read as "not encrypted"), as the CLI says it
                raise ApiError(409, f"volume {label} is not BitLocker or LUKS encrypted" + holds_note(vol),
                               "not_encrypted")
            got = get_key(vol.encryption)
            what = {"bitlocker": "BitLocker", "luks": "LUKS"}[vol.encryption]
            if isinstance(got, dict):
                key = {**got, **extra}
                try:
                    unlock(vol, resolve_key(all_vols, key))
                except UnlockError:
                    self._failures.setdefault(label, []).append(time.monotonic())
                    raise ApiError(422, f"the key did not unlock this {what} volume", "bad_key") from None
            else:
                # Several candidates (every ADE key in a vault): try each on a fresh volume object.
                key = None
                for candidate in got:
                    trial = next(v for v in volumes_for(view, label) if v.label == label)
                    trial.encryption = vol.encryption
                    try:
                        unlock(trial, resolve_key(all_vols, {**candidate, **extra}))
                    except UnlockError:
                        continue
                    key, vol = {**candidate, **extra}, trial
                    break
                if key is None:
                    self._failures.setdefault(label, []).append(time.monotonic())
                    raise ApiError(422, f"no key in the Key Vault unlocks this {what} volume", "bad_key")
            self._failures.pop(label, None)
            fs_type, _ = detect_filesystem(vol.fh, vol.tree)
            saved = self.store_key(label, key, save)
            self.remember(label, vol.encryption, fs_type)
        self.invalidate(label)
        return {"unlocked": True, "encryption": vol.encryption, "fs_type": fs_type, "saved": saved,
                **({"header_note": vol.header_note} if vol.header_note else {})}

    def layout(self, nowait: bool = False) -> dict | None:
        """Disk summary and volume list (filesystem detection is cached after the first call). With `nowait`, the
        cached layout only, without the volumes' indexed flags, and None when it is not known yet or the lock is
        held (a layout being read): this reads nothing from the source and waits on nothing. `indexed` comes from
        the local index files, with the cached offsets."""
        if nowait:
            if not self.lock.acquire(blocking=False):
                return None
            try:
                if self._layout is None:
                    return None
                layout = json.loads(json.dumps(self._layout))
                states = {}
                for v in layout["volumes"]:
                    states[v["label"]] = self._volumes.get(v["label"]) or self._volumes.setdefault(
                        v["label"], VolumeState(self, v["label"]))
            finally:
                self.lock.release()
            for v in layout["volumes"]:
                state = states[v["label"]]
                offset = v.get("offset") if isinstance(v.get("offset"), int) else None
                try:
                    v |= state.index_said(state.index is not None
                                          or index_is_complete(state.index_path, v["label"], offset, v,
                                                               getattr(self, "disk", None)))
                except Exception:
                    pass                # unknown: left out, as the MCP server takes it
            return layout
        layout = self._detected()
        layout["volumes"] = [dict(v, **self.volume(v["label"]).index_said())
                             for v in layout["volumes"]]
        return layout

    def _detected(self) -> dict:
        """The layout without the volumes' indexed flags (which themselves need the volumes' offsets)."""
        with self.lock:
            if self._layout is None:
                disk = self.disk
                view = DiskView(disk)
                footer = read_footer(view)
                written = sum(end - start for start, end in disk.allocated) if disk.allocated is not None else None
                from .. import cli
                from ..vmdk import keep_said

                vols = self._rows(view, volumes(view))
                keep_said(getattr(disk, "disk", disk))
                self._layout = {
                    "size": disk.size,
                    "vhd": {"type": footer.disk_type, "size": footer.current_size} if footer else None,
                    "image": cli.image_format(view),
                    "evidence": [{"key": k, "value": v} for k, v in cli.evidence_lines(disk)]
                    + [{"key": "source version", "value": line} for line in _not_pinned(self.source, disk)],
                    "written_bytes": written,
                    "page_ranges": len(disk.allocated) if disk.allocated is not None else None,
                    "partition_table": _partition_table(disk),
                    "volumes": vols,
                }
            return dict(self._layout)

    def _rows(self, view, listed: list, others: list | None = None) -> list:
        """The layout's rows of the volumes `listed`, detected: each with its encryption and whether it is locked, then
        their shadow copies and snapshots. `others`: where a detached LUKS header may be (default: `listed`)."""
        others = listed if others is None else others
        vols = []
        keys = self.keys()
        # Filesystems inside encrypted volumes, as detected by earlier unlocks ("bitlocker:ntfs").
        known = self._known()
        for vol in listed:
            if (vol.tree or "").startswith(("archive:", "apfs:", "zfs:")):
                state = self._archive_state if vol.tree.startswith("archive:") else \
                    self._zfs_state if vol.tree.startswith("zfs:") else self._apfs_state
                encryption, locked, fs_type, description = state(vol, keys)
                vols.append({"label": vol.label, "size": vol.size, "fs_type": fs_type,
                             "description": description, "offset": vol.offset, "encryption": encryption,
                             "key_saved": vol.label in keys, "locked": locked, **_missing_bytes(vol)})
                continue
            encryption = encryption_of(vol, others, keys.get(vol.label))[0] if not vol.fs_type else None
            fs_type, description, locked = vol.fs_type, vol.description, False
            if fs_type == "refs":  # recognized, not browsable yet
                description = f"{vol.fs.describe()} · {description}"
            if encryption:
                inner = (known.get(vol.label) or "").partition(":")[2]
                if vol.label in keys and inner in ("", "locked"):
                    # A key saved by `cdexp unlock` whose filesystem nobody has recorded yet.
                    inner = self._probe(vol, encryption, resolve_key(others, keys[vol.label]))
                if vol.label in keys and inner and inner != "locked":
                    fs_type = None if inner == "None" else inner
                    description = f"{_ENCRYPTION_NAMES.get(encryption, encryption)} (unlocked with saved key) · {description}"
                else:
                    locked = True
                    description = (f"{_ENCRYPTION_NAMES.get(encryption, encryption)}-encrypted, locked: unlock it here or run "
                                   f"`cdexp unlock {self.name} -v {vol.label} ...` · {description}")
            vols.append({"label": vol.label, "size": vol.size, "fs_type": fs_type,
                         "description": description, "offset": vol.offset,
                         "encryption": encryption, "key_saved": bool(encryption and vol.label in keys),
                         "locked": locked, **_missing_bytes(vol)})
        replayed = self._replayed_volumes(view, vols, keys)
        vols += self._shadow_volumes(view, vols, keys) + replayed
        vols += self._apfs_snapshots(listed, vols)
        return vols

    def at_volumes(self, label: str, nowait: bool = False) -> list | None:
        """The rows of the volumes at the offset `label` names (at:OFFSET[:SIZE] and what is in it), as the layout gives
        the listed ones; [] when the place does not fit the disk (opening it says so). Kept until the layout is read
        again. With `nowait`, only those already known, else None."""
        place = at_place(label)
        if place is None:
            return []
        if nowait:
            return self._at.get(place)
        with self.lock:
            if place not in self._at:
                view = DiskView(self.disk)
                try:
                    found = volumes_at(view, place, detect=True)
                except KeyError:
                    return []
                self._at[place] = self._rows(view, found, volumes(view, detect=False) + found)
                for oldest in list(self._at)[:-MAX_PLACES_KEPT]:        # each is a client's to name
                    del self._at[oldest]
            return self._at[place]

    def _replayed_volumes(self, view, vols: list, keys: dict) -> list:
        """The volumes whose journal holds what is not in place, as extra volumes LABEL@replayed; where Linux would not
        replay it, or cdexp does not, the volume's own row says why (`not_replayed`). A source that does not answer
        fails the layout: a list without the view would say that there is none."""
        from .. import replayed
        from ..disk import get_volume

        extra = []
        for info in vols:
            if info["fs_type"] not in replayed.MADE_OF or info.get("locked"):
                continue
            try:
                volume, why = replayed.offered(get_volume(view, info["label"], keys=keys))
            except (KeyError, UnlockError):
                continue
            if why:
                info["not_replayed"] = scrub(why)
            if volume is not None:
                replay = volume.replay
                extra.append({"label": volume.label, "size": info["size"], "fs_type": volume.fs_type,
                              "description": scrub(volume.description), "offset": None, "encryption": None,
                              "key_saved": False, "locked": False,
                              "replayed": {"of": info["label"], "note": scrub(replay.note),
                                           "transactions": replay.transactions, "blocks": replay.blocks,
                                           "different_in_place": replay.differs, **replay.unfinished}})
        return extra

    def _shadow_volumes(self, view, vols: list, keys: dict) -> list:
        """Volume Shadow Copies of readable NTFS volumes, as extra volumes LABEL@vssN."""
        from ..disk import get_volume, shadow_copies

        extra = []
        for info in vols:
            if info["fs_type"] != "ntfs" or info.get("locked"):
                continue
            try:
                base = get_volume(view, info["label"], keys=keys)
                for index, created, _store in shadow_copies(base.fh):
                    extra.append({"label": f"{info['label']}@vss{index}", "size": info["size"], "fs_type": "ntfs",
                                  "description": f"Volume Shadow Copy {index} of volume {info['label']}, "
                                                 f"created {iso_time(created) or 'unknown'}",
                                  "offset": None, "encryption": None, "key_saved": False, "locked": False})
            except Exception:
                continue  # shadow copies are a bonus: never fail the layout because of them
        return extra

    def _apfs_snapshots(self, listed: list, vols: list) -> list:
        """APFS snapshots, as extra volumes LABEL@snapN (oldest first); locked with their volume."""
        from ..apple import apfs_snapshots

        extra = []
        apfs = {info["label"]: info for info in vols if info["fs_type"] == "apfs" or info.get("encryption") == "apfs"}
        for vol in listed:
            info = apfs.get(vol.label)
            if info is None or not (vol.tree or "").startswith("apfs:"):
                continue
            try:
                for number, name, created, _xid in apfs_snapshots(vol.fh, int(vol.tree[5:])):
                    extra.append({"label": f"{info['label']}@snap{number}", "size": info["size"], "fs_type": "apfs",
                                  "description": f"APFS snapshot {name!r} of volume {info['label']}, created "
                                                 f"{iso_time(created) or 'unknown'}"
                                                 + (f"; unlock volume {info['label']} to read it"
                                                    if info.get("locked") else ""),
                                  "offset": None, "encryption": info.get("encryption"),
                                  "key_saved": info.get("key_saved", False), "locked": info.get("locked", False)})
            except Exception:
                continue  # snapshots are a bonus: never fail the layout because of them
        return extra

    def _probe(self, vol, encryption: str, key: dict) -> str:
        """Unlock with a saved key and record the filesystem inside; "" if the key fails."""
        vol.encryption = encryption
        try:
            unlock(vol, key)
            fs_type, _ = detect_filesystem(vol.fh)
        except Exception:
            return ""
        self.remember(vol.label, encryption, fs_type)
        return str(fs_type)

    def labels(self) -> list[str]:
        return [v["label"] for v in self.layout()["volumes"]]

    def volume(self, label: str) -> VolumeState:
        with self.lock:
            state = self._volumes.get(label)
            if state is None:
                state = self._volumes[label] = VolumeState(self, label)
            return state

    def secret(self) -> str | None:
        """The SAS query string (or a GCP reader's token), so responses can be checked for it."""
        if self.source.startswith(("http://", "https://")):
            return urlsplit(self.source).query or None
        if self.source.startswith("gcp://"):
            from .. import gcp, gcptls

            try:
                return gcptls.load(*gcp.parse(self.source)).token
            except (OSError, gcp.GcpError, ValueError):
                return None
        return None

    def close(self):
        with self.lock:
            for state in self._volumes.values():
                state.close()
            self._volumes.clear()
        self.disk.close()


class Library:
    """Saved disks opened on demand and kept open for the life of the server."""

    def __init__(self):
        self.lock = threading.Lock()
        self._disks: dict[str, DiskState] = {}
        self._opening: dict[str, threading.Lock] = {}
        self._image_unlock = threading.Lock()
        self._image_failures: dict[str, list[float]] = {}
        # Disks opened for browsing only, never saved to sources.json: {name: source}, from open-inner
        # (inner:SAVED#VOLUME:PATH) or POST /api/disks with transient (a URL held in memory only).
        self.transient: dict[str, str] = {}
        # Keys verified with save=false, in memory only: {disk name: {volume label: key}}
        self.memory_keys: dict[str, dict[str, dict]] = {}
        # Zones of record set with save=false, for this GUI process only: {disk name: {volume label or "*": zone}}
        self.memory_zones: dict[str, dict[str, str]] = {}
        self.memory_encodings: dict[str, dict[str, str]] = {}       # the same of the character sets of names

    def encodings(self, name: str) -> dict:
        """{volume label or "*": codec} of a disk's old names (nameencoding): those saved (none for a transient disk), then those of this session."""
        with self.lock:
            held, transient = dict(self.memory_encodings.get(name, {})), name in self.transient
        return {**({} if transient else nameencoding.chosen(cli.CONFIG, name)), **held}

    def set_encoding(self, name: str, label: str | None, encoding: str | None, save: bool) -> bool:
        """Set or clear it, saved or for this session, and have the disk's volumes opened again; whether it was saved."""
        codec = nameencoding.parse(encoding) if encoding is not None else None
        with self.lock:
            save = save and name not in self.transient
            mine = self.memory_encodings.setdefault(name, {})
            mine.pop(label or "*", None)
            if codec is not None and not save:
                mine[label or "*"] = codec
            if not mine:
                self.memory_encodings.pop(name)
        if save:
            nameencoding.choose(cli.CONFIG, name, label, codec)
        state = self.disk(name)
        state.disk.cdexp_encodings = self.encodings(name)
        state.invalidate()
        for volume in list(state._volumes.values()):
            volume.volume = None
            volume.reset_index()
        return save

    def session_zone(self, name: str, label: str):
        """The zone set for this session only (save=false), or None: it comes before the saved ones."""
        from .. import zoneofrecord

        with self.lock:
            mine = dict(self.memory_zones.get(name, {}))
        text = mine.get(label) or mine.get("*")
        if not text:
            return None
        try:
            return zoneofrecord.parse(text, "set by the examiner for this session only, not saved"
                                      + ("" if label in mine else ", for the whole disk"))
        except zoneofrecord.ZoneError:
            return None

    def set_session_zone(self, name: str, label: str | None, zone: str | None) -> None:
        with self.lock:
            mine = self.memory_zones.setdefault(name, {})
            if zone is None:
                mine.pop(label or "*", None)
            else:
                mine[label or "*"] = zone
            if not mine:
                self.memory_zones.pop(name, None)

    def keys(self, name: str) -> dict:
        """Saved keys (none for a transient disk: nothing about it is on disk), then those held in memory."""
        with self.lock:
            held = dict(self.memory_keys.get(name, {}))
            transient = name in self.transient
        return {**({} if transient else cli.load_keys(name)), **held}

    def store_key(self, name: str, label: str, key: dict, save: bool) -> bool:
        """A transient disk's keys are never saved, whatever `save` says."""
        with self.lock:
            transient = name in self.transient
        if save and not transient:
            cli.save_key(name, label, key)
            with self.lock:
                replaced = self.memory_keys.get(name, {}).pop(label, None)
            if replaced is not None:
                release_secret(*replaced.values())
            return True
        hold_secret(*key.values())
        with self.lock:
            replaced = self.memory_keys.setdefault(name, {}).get(label)
            self.memory_keys[name][label] = key
        if replaced is not None:   # the key this one replaces no longer holds its values
            release_secret(*replaced.values())
        return False

    def drop(self, name: str) -> None:
        """Forget a removed disk's keys held in memory, and stop redacting them."""
        with self.lock:
            held = self.memory_keys.pop(name, {})
            self.memory_zones.pop(name, None)
            self.memory_encodings.pop(name, None)
        for key in held.values():
            release_secret(*key.values())

    def opened(self, name: str) -> DiskState | None:
        """The disk's state if it is open already, else None: never opens it."""
        with self.lock:
            state = self._disks.get(name)
        return None if state is None else self._same(name, state)

    def _stands_for(self, name: str) -> str | None:
        try:
            return standsfor.of(self.transient.get(name, name))
        except standsfor.NotKnown:
            return None

    def opened_as(self, name: str) -> str | None:
        """What the name stood for when the disk that is open under it was opened; None where that is not known."""
        with self.lock:
            state = self._disks.get(name)
        return None if state is None else state.stands_for

    def another(self, name: str, stood_for: str | None) -> bool:
        """Whether the name stands for something else now than `stood_for`, or for nothing."""
        now = None if stood_for is None else self._stands_for(name)
        return now is not None and now != stood_for

    def replaced(self, name: str) -> bool:
        """Whether the name stands for another image now than the one opened under it here."""
        return self.another(name, self.opened_as(name))

    def _same(self, name: str, state: DiskState) -> DiskState:
        """The open disk, while its name still stands for it. Another program (`cdexp remove` and `add`) can give the
        name to another image: what is read of the open one would then be shown as the new one's."""
        if name not in self.transient and name not in cli._load_sources():
            raise ApiError(404, f"unknown disk {name!r}: it was removed since it was opened here", "no_disk")
        if self.replaced(name):
            raise ApiError(409, f"{name!r} stands for another image now than the one that was opened here, or one that it is "
                                f"made of does: nothing more is read under this name until the disk is refreshed, which "
                                f"opens the new one. A job that still reads the earlier image must end or be cancelled "
                                f"first", "disk_replaced")
        return state

    def source_changed(self, name: str) -> bool | None:
        """Whether the source of a disk was seen to change since it was opened here (sourcereads.of_disk); None too for one
        that is not open, which this does not open."""
        state = self.opened(name)
        if state is None:
            self._source(name)          # 404 for a disk that there is not
            return None
        return sourcereads.of_disk(state.disk)

    def disk(self, name: str) -> DiskState:
        with self.lock:
            state = self._disks.get(name)
            opening = self._opening.setdefault(name, threading.Lock())
        if state is not None:
            return self._same(name, state)
        with opening:  # opening a remote disk takes a round trip or two; don't block other disks
            with self.lock:
                state = self._disks.get(name)
            if state is not None:
                return self._same(name, state)
            stands_for = self._stands_for(name)     # before the source is read: a change between the two is then seen
            source = self._source(name)
            from ..applecrypt import IMAGE_LABEL, ImageLocked, describe_header
            from ..ad1 import Ad1Locked
            from ..aff4 import Aff4Locked
            from ..qcow import QcowLocked

            try:
                disk = cli.open_any(source, self.keys(name))
            except ImageLocked as exc:
                raise ApiError(423, f"{name} is an encrypted Apple disk image ({describe_header(exc.header)}): enter its "
                                    f"password to open it", "image_locked",
                               unlock=f"cdexp unlock {name} -v {IMAGE_LABEL}") from None
            except QcowLocked:              # an encrypted qcow2 (LUKS, or qcow's old AES): the same image password
                raise ApiError(423, f"{name} is an encrypted qcow2 image: enter its password to open it",
                               "image_locked",
                               unlock=f"cdexp unlock {name} -v {IMAGE_LABEL}") from None
            except Aff4Locked:              # an encrypted AFF4 container: the same image password
                raise ApiError(423, f"{name} is an encrypted AFF4 container: enter its password to open it",
                               "image_locked",
                               unlock=f"cdexp unlock {name} -v {IMAGE_LABEL}") from None
            except Ad1Locked:               # an encrypted AD1: the same image password, or a certificate's key
                raise ApiError(423, f"{name} is an image FTK Imager encrypted (AD encryption): enter its password, or give its "
                                    f"certificate's private key, to open it", "image_locked",
                               unlock=f"cdexp unlock {name} -v {IMAGE_LABEL}") from None
            except (SystemExit, Exception) as exc:
                secret = urlsplit(source).query or None if source.startswith(("http://", "https://")) else None
                if unreachable(exc):
                    raise source_unreachable(name, exc, secret) from None
                if isinstance(exc, SystemExit):
                    raise ApiError(404, scrub(exc), "no_disk") from None
                raise ApiError(502, f"cannot open disk {name!r}: {scrub(exc, secret)}", "open_failed") from None
            disk.cdexp_encodings = self.encodings(name)
            state = DiskState(name, source, disk, self, stands_for)
            with self.lock:
                self._disks[name] = state
            return state

    def _source(self, name: str) -> str:
        """What a saved name stands for (404 for an unknown name; nothing a referenced file holds is echoed)."""
        if name in self.transient:
            return self.transient[name]
        sources = cli._load_sources()
        if name not in sources:
            raise ApiError(404, f"unknown disk {name!r}", "no_disk")
        source = ""
        try:
            source = cli.resolve_source(name)
        except SystemExit as exc:
            raise ApiError(404, scrub(exc), "no_disk") from None
        except Exception:
            # Never include the exception text: it could quote the referenced file.
            raise ApiError(502, f"cannot read the URL file saved for {name!r}", "open_failed") from None
        if sources[name].startswith("@") and not source.startswith(("http://", "https://")):
            # The file did not hold a URL. Don't treat its contents as a path (or echo them).
            raise ApiError(502, f"the file saved for {name!r} does not contain an http(s) URL", "open_failed")
        return source

    def unlock_image(self, name: str, password: str | None, save: bool = True, keyfile: bytes | None = None) -> dict:
        """Check an encrypted Apple disk image's, a LUKS qcow2 image's or an encrypted AFF4 container's password as
        `cdexp unlock DISK -v image` does, then save it (0600); or an encrypted AFF4 container's certificate private key
        (`keyfile`), checked by opening the container with it.
        Failures count against the disk as volume unlocks do; messages never hold the password. An encrypted AD1
        (FTK Imager) takes its password or its certificate's private key the same way."""
        from ..ad1 import Ad1Locked
        from ..aff4 import Aff4Locked
        from ..applecrypt import IMAGE_LABEL, AppleCipher, AppleCryptError, ImageLocked, WrongPassword
        from ..qcow import QcowLocked

        with self._image_unlock:
            now = time.monotonic()
            recent = [t for t in self._image_failures.get(name, []) if now - t < UNLOCK_WINDOW]
            self._image_failures[name] = recent
            if len(recent) >= UNLOCK_FAILURES:
                wait = int(UNLOCK_WINDOW - (now - recent[0])) + 1
                raise ApiError(429, f"too many failed unlock attempts for disk {name}; try again in {wait} s",
                               "rate_limited", retry_after=wait)
            stands_for = self._stands_for(name)
            source = self._source(name)
            header = None
            try:
                disk = cli.open_any(source)   # without keys: an encrypted image is refused, with its header
            except ImageLocked as exc:
                header = exc.header
            except (QcowLocked, Aff4Locked, Ad1Locked) as locked:  # LUKS qcow2, AFF4, AD1: checked by opening
                if keyfile is not None and isinstance(locked, QcowLocked):
                    raise ApiError(409, f"disk {name} is not an encrypted AFF4 container or AD1: keyfile_base64 is "
                                        f"for one's certificate private key", "not_encrypted") from None
                key = {"keyfile": keyfile} if keyfile is not None else {"password": password}
                try:
                    opened = cli.open_any(source, {IMAGE_LABEL: key})
                except (QcowLocked, Aff4Locked, Ad1Locked):
                    self._image_failures[name].append(time.monotonic())
                    raise ApiError(422, "the private key does not unlock this container" if keyfile is not None
                                   else "the password does not unlock this image", "bad_key") from None
                except SystemExit as exc:
                    if keyfile is not None:      # the key file's own reason (encrypted itself, not RSA): no key bytes
                        raise ApiError(422, f"this key file cannot be used: {scrub(exc)}", "unsupported") from None
                    raise ApiError(502, f"cannot open disk {name!r}", "open_failed") from None
                except Exception:
                    raise ApiError(502, f"cannot open disk {name!r}", "open_failed") from None
                self._image_failures.pop(name, None)
                try:
                    saved = self.store_key(name, IMAGE_LABEL, key, save)
                    self.forget(name)
                except BaseException:
                    opened.close()
                    raise
                # The disk just opened is kept as this disk's: opening it again for the next request would run the
                # image's key derivation again (LUKS1's PBKDF2: seconds on any machine after the right password, 35 s
                # where the interpreter's OpenSSL is slow, Windows 11 ARM64, 2026-12-03).
                with self.lock:
                    if name in self._disks:
                        opened.close()
                    else:
                        self._disks[name] = DiskState(name, source, opened, self, stands_for)
                return {"unlocked": True, "encryption": "image", "saved": saved}
            except (SystemExit, Exception) as exc:
                secret = urlsplit(source).query or None if source.startswith(("http://", "https://")) else None
                if unreachable(exc):
                    raise source_unreachable(name, exc, secret) from None
                if isinstance(exc, SystemExit):
                    raise ApiError(404, scrub(exc, secret), "no_disk") from None
                raise ApiError(502, f"cannot open disk {name!r}", "open_failed") from None
            else:
                disk.close()
                raise ApiError(409, f"disk {name} is not an encrypted Apple disk image", "not_encrypted")
            try:
                AppleCipher(header, password, keyfile)   # keyfile: an image encrypted to a certificate
            except WrongPassword:
                self._image_failures[name].append(time.monotonic())
                raise ApiError(422, "the private key does not unlock this image" if keyfile is not None
                               else "the password does not unlock this image", "bad_key") from None
            except AppleCryptError as exc:   # the header's own reason (an unseen cipher, too much work): no password
                raise ApiError(422, f"this image cannot be unlocked: {exc}", "unsupported") from None
            self._image_failures.pop(name, None)
            saved = self.store_key(name, IMAGE_LABEL, {"keyfile": keyfile} if keyfile is not None
                                   else {"password": password}, save)
        self.forget(name)
        return {"unlocked": True, "encryption": "image", "saved": saved}

    def refresh(self, name: str, busy: bool = False) -> None:
        """Pick up changes made outside the GUI: a renewed or replaced source URL, or a CLI unlock.

        The source is resolved again; if it changed, the disk is reopened (unless `busy`, meaning a job
        is using it). A disk opened as a raw image (no container format found) is reopened too: a read that
        failed while its format was being recognised may be why. Otherwise the cached volume list is dropped
        so it is read again.
        """
        with self.lock:
            state = self._disks.get(name)
        if state is None:
            return
        # A transient or inner disk is not in the saved sources: resolve_source refused it, its source read as None,
        # never equal to its own, and every GET of the disk forgot and reopened it (the engineering review's D-816)
        try:
            source = self.transient[name] if name in self.transient else cli.resolve_source(name)
        except (SystemExit, Exception):
            source = None
        with state.lock:
            layout = state._layout
        # Raw only where the layout was read and says so. A disk whose layout is not read yet was just opened (an
        # image unlock keeps the disk it opened): reopening that one ran an encrypted image's key derivation again,
        # 37 s after the 37 s unlock on a slow machine, and the page asks for a refresh right after an unlock
        # (Windows 11 ARM64 sweep, 2026-12-03).
        raw = layout is not None and layout.get("image") is None
        if (source != state.source or raw) and not busy:
            self.forget(name)
        else:
            state.invalidate()

    def forget(self, name: str) -> None:
        """Close a disk so the next request reopens it (e.g. after its SAS URL was replaced)."""
        with self.lock:
            state = self._disks.pop(name, None)
        if state is not None:
            try:
                state.close()
            except Exception:
                pass

    def secrets(self) -> list[str]:
        with self.lock:
            return [s for s in (d.secret() for d in self._disks.values()) if s]

    def close(self):
        with self.lock:
            names = list(self._disks)
        for name in names:
            self.forget(name)


def _partition_table(disk) -> dict | None:
    """The partition table's own entries (parttable.py): the MCP server's round r1203, ask 13."""
    from ..parttable import read

    try:
        return read(disk)
    except Exception:
        return None
