"""Analyses in the GUI: the CLI's own code (cdexp/ops.py) run as background jobs, with their rows kept
on disk so the GUI can page through them and save them in the CLI's formats, byte for byte.

Each job opens its own copy of the volume and its own index connection (a GuiSession), so browsing
continues while it runs; the shared disk and its page cache are reused.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import threading
import time
import types
from datetime import datetime, timezone
from pathlib import Path

from .. import account, blob, cli, fetchlimit, imagesample, matching, ops, private, sourcereads
from ..disk import UnlockError, get_volume
from ..index import open_index
from ..targets import MAX_FILE_SIZE
from .jobs import Cancelled, Job
from .state import ApiError, DiskView, VolumeState, inner_title, scrub, waiting_on

EARLIER_IMAGE = ("these results are of the image that the disk's name stood for when the analysis was started: the name was "
                 "given to another image since, or removed")
PAGE_MAX = 5000
TICKET_SECONDS = 60
EXTENSIONS = {"csv": "csv", "json": "json", "bodyfile": "body", "txt": "txt"}

# kind -> (file systems it works on, None for any; option defaults as the CLI's argparse would give them)
NTFS = ("ntfs",)
# how a refusal names the file systems a kind works on (every fs_type in KINDS)
FS_NAMES = {"ntfs": "NTFS", "refs": "ReFS", "archive": "archive", "apfs": "APFS", "fat": "FAT", "exfat": "exFAT",
            "udf": "UDF", "ext": "ext", "xfs": "XFS", "f2fs": "F2FS", "reiserfs": "ReiserFS", "zfs": "ZFS",
            "btrfs": "Btrfs"}

KINDS = {
    "check-volume": (("ntfs", "refs", "fat", "exfat", "udf", "xfs", "btrfs"), {"extract_bad": None, "extract_slack": None, "extract_unowned": None,
                                        "ram_slack": False, "integrity": False, "json": False}),
    "check-disk": (None, {"extract": None, "extract_all": False, "json": False}),
    # PhotoRec over the disk, or a volume (carve.py); its program only from CDEXP_PHOTOREC or the PATH, never the
    # request (the MCP server's round r1216: fat-orphans and check-disk point at `cdexp carve`, which the API lacked)
    "carve": (None, {"out": None, "types": None, "free_only": False, "volume": None, "photorec": None,
                     "format": "csv", "output": None}),
    "check-image": (None, {"json": False, "sample": None, "seed": None, "resume": False}),
    "check-archive": (("archive",), {"all": True, "json": False, "csv": False, "path": None}),
    "check-times": (("ntfs", "apfs", "fat", "exfat"), {"path": "/", "only": None, "history": False, "also": [], "json": False}),
    "journal": (("ntfs", "refs"), {"reason": None, "since": None, "until": None, "name": None, "ref": None, "rules": None,
                                   "under": None, "exclude": None, "keep_unresolved": False, "closes_only": False, "lifecycles": False,
                                   "lifecycle_reason": None, "clock_corrected": False,
                       "summary": False, "format": "csv", "output": None}),
    "logfile": (NTFS, {"record": None, "format": "csv", "output": None}),
    "dedup": (NTFS, {"extract": None, "max_size": MAX_FILE_SIZE, "format": "csv", "output": None}),
    "mlog": (("refs",), {"format": "csv", "output": None}),
    "fat-orphans": (("fat",), {"no_hash": False, "format": "csv", "output": None}),
    "udf-history": (("udf",), {"extract": None, "no_hash": False, "format": "csv", "output": None}),
    "reiserfs-deleted": (("reiserfs",), {"no_hash": False, "format": "csv", "output": None}),
    "f2fs-deleted": (("f2fs",), {"earlier": False, "no_hash": False, "format": "csv", "output": None}),
    "ext-deleted": (("ext",), {"no_hash": False, "after": None, "before": None, "journal_volume": None, "names": None,
                               "exclude": None, "no_earlier_files": False, "uids": None, "format": "csv",
                               "output": None}),
    "ext-journal": (("ext",), {"journal_volume": None, "format": "csv", "output": None}),
    "owner": (None, {"offsets": None, "disk_offset": False, "cluster": False, "format": "csv", "output": None}),
    "recycle-bin": (None, {"path": None, "contents_info": False, "format": "csv", "output": None}),
    "logins": (None, {"path": None, "remote": False, "format": "csv", "output": None}),
    "pcap": (None, {"path": None, "format": "csv", "output": None}),
    "doc-meta": (None, {"path": None, "by_content": False, "recovered": False, "preview": None, "format": "csv", "output": None}),
    "text-logs": (None, {"path": None, "grep": None, "after": None, "before": None, "collapse": False, "group": False,
                         "no_kernel": False, "address": None,
                         "format": "csv",
                         "output": None}),
    "systemd-journal": (None, {"path": None, "units": None, "grep": None, "after": None, "before": None, "limit": None,
                               "fields": False, "format": "csv", "output": None}),
    "evtx": (None, {"path": None, "ids": None, "providers": None, "events": None, "after": None, "before": None, "sort": "record",
                    "free": False, "ranges": False, "clock_corrected": False, "format": "csv", "output": None}),
    "browser-history": (None, {"path": None, "kinds": None, "after": None, "before": None, "search_once": False,
                               "search_urls": False, "visits_once": False, "no_ad_hosts": False, "clock_corrected": False,
                               "format": "csv", "output": None}),
    "mail": (None, {"path": None, "bodies": False, "message": None, "format": "csv", "output": None}),
    "lnk": (None, {"path": None, "all": False, "clock_corrected": False, "format": "csv", "output": None}),
    "jumplists": (None, {"path": None, "clock_corrected": False, "format": "csv", "output": None}),
    "ps-history": (None, {"path": None, "format": "csv", "output": None}),
    "shellbags": (None, {"path": None, "clock_corrected": False, "format": "csv", "output": None}),
    "exif": (None, {"path": None, "format": "csv", "output": None}),
    "explorer": (None, {"path": None, "clock_corrected": False, "format": "csv", "output": None}),
    "sticky-notes": (None, {"path": None, "format": "csv", "output": None}),
    "google-drive": (None, {"path": None, "format": "csv", "output": None}),
    "packages": (None, {"format": "csv", "output": None}),
    "webapps": (None, {"format": "csv", "output": None}),
    "ai-agents": (None, {"format": "csv", "output": None}),
    "ai-settings": (None, {"format": "csv", "output": None}),
    "browser-profiles": (None, {"format": "csv", "output": None}),
    "linuxaudit": (None, {"path": None, "kinds": None, "all": False, "records": False, "grep": None, "after": None, "before": None, "format": "csv",
                          "output": None}),
    "containers": (None, {"root": None, "format": "csv", "output": None}),
    "crypto-inventory": (None, {"format": "csv", "output": None}),
    "zfs-history": (("zfs",), {"format": "csv", "output": None}),
    "clock-changes": (None, {"check_times": None, "format": "csv", "output": None}),
    "burns": (("ntfs",), {"format": "csv", "output": None}),
    "launched": (None, {"clock_corrected": False, "format": "csv", "output": None}),
    "forte-agent": (None, {"format": "csv", "output": None}),
    "hashset": (None, {"path": None, "sets": None, "set_files": None, "show": "matches", "deleted": False,
                       "max_size": None, "format": "csv", "output": None}),
    "sqlite": (None, {"path": None, "table": None, "state": None, "format": "csv", "output": None}),
    "nonzero-map": (None, {"start": None, "min_run": None, "granularity": None, "max_runs": None, "live": False,
                           "format": "csv",
                           "output": None}),
    "mft-search": (None, {"format": "csv", "output": None}),
    "free-search": (("ext", "ntfs", "fat", "exfat"), {"text": None, "hex": None, "encoding": None, "ignore_case": False, "max_bytes": None, "format": "csv",
                           "output": None}),
    "search-index": (None, {"path": None, "stores": None, "grep": None, "text": False, "format": "csv",
                            "output": None}),
    "zipscan": (None, {"path": None, "offset": None, "length": None, "disk_offset": None, "format": "csv",
                       "output": None}),
    "prefetch": (None, {"path": None, "files": False, "names": None, "files_matching": None, "list_only": False,
                        "run_counts": False,
                        "clock_corrected": False, "format": "csv",
                        "output": None}),
    "execution": (None, {"sources": None, "clock_corrected": False, "format": "csv", "output": None}),
    "srum": (None, {"path": None, "tables": None, "clock_corrected": False, "format": "csv", "output": None}),
    "tasks": (None, {"clock_corrected": False, "format": "csv", "output": None}),
    "tcc": (None, {"format": "csv", "output": None}),
    "biome": (None, {"streams": None, "format": "csv", "output": None}),
    "quarantine": (None, {"all": False, "format": "csv", "output": None}),
    "recent": (None, {"format": "csv", "output": None}),
    "xfs-deleted": (("xfs",), {"no_hash": False, "format": "csv", "output": None}),
    "xfs-log": (("xfs",), {"no_hash": False, "log_volume": None, "format": "csv", "output": None}),
    "yara": (None, {"rules": None, "rules_text": None, "name": None, "under": None, "exclude": None,
                    "deleted": "include", "max_size": None, "max_bytes": None, "timeout": None, "format": "csv",
                    "output": None}),
    "grep": (None, {"text": None, "hex": None, "regex": None, "encoding": None, "ignore_case": False, "name": None, "under": None,
                    "exclude": None, "deleted": "include", "max_size": None, "max_bytes": None, "max_file_hits": None,
                    "max_hits": None, "format": "csv", "output": None}),
    "spotlight": (None, {"deleted_only": False, "grep": None, "attributes": False, "format": "csv",
                         "output": None}),
    "ds-store": (None, {"under": None, "records": False, "format": "csv", "output": None}),
    "installs": (None, {"files": None, "check": False, "format": "csv", "output": None}),
    "persistence": (None, {"all": False, "format": "csv", "output": None}),
    "fsevents": (None, {"path": None, "grep": None, "flags": None, "format": "csv", "output": None}),
    "unified-log": (None, {"path": None, "after": None, "before": None, "grep": None, "process": None,
                           "subsystem": None, "kinds": None, "levels": None, "fast": False, "format": "csv",
                           "output": None}),
    "index-slack": (("ntfs", "refs"), {"path": "/", "all": False, "old_pages": False, "extract": None, "format": "csv",
                                       "output": None}),
    "timeline": (None, {"no_deleted": False, "fractions": False, "clock_corrected": False, "output": None}),
    "collect": (None, {"target": None, "deleted": False, "no_streams": False, "dry_run": False}),
    "mail-diff": (None, {"path": None, "format": "csv", "output": None}),
    "diff": (None, {"only": None, "under": None, "exclude": None, "deleted": False, "hash": False, "hash_changed": False, "noise": "include",
                    "hash_max_size": None, "hash_estimate": False, "fetch_limit": None, "folder_depth": 3, "into_images": False, "older_first": False,
                    "atime": False, "expect_builds": None, "label_a": None,
                    "label_b": None, "json": False}),
}
TIMES_CHECKS = {"mftmirr", "i30", "records", "usn", "logfile", "history"}
DIFF_CHANGES = {"added", "removed", "modified", "moved", "deleted", "undetermined"}



def _ext_deleted_uids(uid):
    """ext-deleted's `uid`: one uid, or a list of at most 1000 (the MCP server's round r1217); anything else refused."""
    uids = [uid] if isinstance(uid, int) and not isinstance(uid, bool) else uid
    if uids is not None and (not isinstance(uids, list) or len(uids) > 1000 or not all(
            isinstance(u, int) and not isinstance(u, bool) and 0 <= u < 2 ** 32 for u in uids)):
        raise ApiError(400, "uid must be a uid or a list of them (0 to 4294967295)", "bad_request")
    return uids or None

def _identity(folder: Path, anchor) -> tuple[int, int] | None:
    """Which folder the carved files were written to, for carved_file: None where the file system gives no identity."""
    from .. import outdir

    if anchor is not None:
        return anchor.identity
    try:
        return outdir.parse_identity(outdir.identity_of(folder))
    except (OSError, ValueError, outdir.Unsupported):
        return None


def _carve(session, opts, log, disk_state, job=None):
    """carve.run with the folder the request named; PhotoRec's own failures as a 400 (not installed, refused), a
    held folder that changed as export's 409 output_changed."""
    from .. import carve
    from .state import _not_pinned

    # each row names the sources of the carved disk only, as an export's do: this process may have other disks open
    opts.sources = lambda: _not_pinned(disk_state.source, disk_state.disk)
    opts.stop = job.cancel_requested if job is not None else None    # PhotoRec polled, and stopped on a cancel
    opts.rows_written = 0
    try:
        result = carve.run(session, opts, log, Path(opts.out))
        result.carved_in = (Path(opts.out), _identity(Path(opts.out), getattr(opts, "anchor", None)))
        return result
    except carve.CarveError as exc:
        if "the output folder changed" in str(exc):
            raise ApiError(409, scrub(str(exc)), "output_changed") from None
        raise ApiError(400, f"carve: {scrub(str(exc))}", "bad_request") from None
    finally:
        # for the examination record (case.record_gui_job_end), also of a carve cancelled or stopped by an error: the
        # rows it wrote are in the manifest. Before the held folder is closed: the manifest is read through it
        anchor = getattr(opts, "anchor", None)
        try:
            if job is not None:
                from ..case import manifest_summary

                job.exports = [manifest_summary(Path(opts.out) / "cdexp-manifest.csv", opts.rows_written,
                                                anchor=anchor)] if opts.rows_written else []
                if anchor is not None:
                    job.meta["output_identity"] = {"device": str(anchor.identity[0]), "inode": str(anchor.identity[1])}
                    job.meta["output_path_names_it"] = anchor.names_it()
        finally:
            if anchor is not None:
                anchor.close()


# analyses whose times are the registry's, a jump list's or SRUM's: --clock-corrected is a plain switch (ops.with_clock)
CLOCKED = ("execution", "explorer", "jumplists", "launched", "shellbags", "srum", "tasks")


class GuiSession(cli.Session):
    """A cli.Session over the GUI's shared disk: the same code paths, its own volume and index."""

    def __init__(self, state: VolumeState):
        self.disk_name = state.disk_state.name     # for the zone of record (cli.Session.zone)
        self._zone = ...
        self.source = state.disk_state.source
        self.disk = DiskView(state.disk_state.disk)
        self.keys = state.disk_state.keys()
        try:
            self.volume = get_volume(self.disk, state.label, keys=self.keys)
        except (UnlockError, KeyError) as exc:
            raise ApiError(423, f"volume {state.label} could not be opened: {scrub(str(exc))}", "locked") from None
        if self.volume.encryption and not self.volume.unlocked:
            raise ApiError(423, f"volume {state.label} is {self.volume.encryption}-encrypted; unlock it first", "locked")
        self.rebuild = False
        self._state = state
        self._index = None
        self._matchers: list = []
        self.notes: list[str] = []  # what the CLI logs about the entry used (several share a path, ...)
        if getattr(self.volume, "replay", None) is not None:
            self.notes.append(f"volume {self.volume.label} is {self.volume.replay.short}")

    def note(self, message: str) -> None:
        self.notes.append(message)

    def matcher(self, regex):
        """A request's pattern, matched in a process of its own with a time limit (matching.py)."""
        self._matchers.append(matching.Limited(regex))
        return self._matchers[-1]

    def close(self):
        while self._matchers:
            self._matchers.pop().close()
        super().close()

    def zone(self):
        """As cli.Session.zone, after the zone the examiner set for this session only (save false), which the browsing
        routes use: an analysis' local times went without it."""
        if self._zone is ...:
            library = getattr(self._state.disk_state, "library", None)
            found = library.session_zone(self.disk_name, self._state.label) if library is not None else None
            if found is not None:
                self._zone = found
        return super().zone()

    @property
    def index(self):
        if self._index is None:
            path = self._state.index_file()
            if path is None:
                raise ApiError(409, f"volume {self._state.label} is not indexed yet", "not_indexed")
            index = open_index(path)
            if not index.complete:      # an empty one says that nothing is there
                index.db.close()
                raise ApiError(409, f"the index of volume {self._state.label} is not whole: build it again (rebuild)",
                               "not_indexed")
            self._index = index
        return self._index

    @property
    def index_path(self) -> Path:
        """Of the index in use, beside which those of the disk's other volumes are (cli.Session.zone)."""
        return self._state.index_file() or self._state.index_path


def _regex_allowed(pattern: str) -> None:
    """Of an option that matches it in either case, as every `grep` of a job does."""
    from .. import grep

    try:
        re.compile(pattern)                 # for its own words about a pattern that is not one
    except RecursionError:
        pass                                # said below
    if why := grep.refused(pattern, any_case=True):
        raise ValueError(why)


MAX_IDENTIFIER = 800        # a Maildir message's is its path in the store: a folder's name and a file's, 255 characters each


def _message_ok(value: str) -> bool:
    """A mail `message` option: an identifier, or STORE#IDENTIFIER, its store a path of up to
    4,096 (the MCP server's round r1215: a STORE#IDENTIFIER, keyed on the store's full path, was refused by a 64-character
    cap on the whole value)."""
    if "/" in value and not value.startswith(("/", "#")) and len(value) <= MAX_IDENTIFIER:
        return True                 # a Maildir message's own, whose file name can have a "#" anywhere
    store, sep, identifier = value.rpartition("#")
    if sep and not identifier:      # the same in a store: a "#" at its end is the name's
        store, sep, identifier = value.rstrip("#").rpartition("#")
    if not sep:
        return "#" not in value and len(value) <= MAX_IDENTIFIER
    return 0 < len(store) <= 4096 and 0 < len(identifier) <= MAX_IDENTIFIER


def progress_of(message: str) -> float | None:
    """A job's progress (0 to 1) from a log line that begins "checked N of M" or "read N of M"; None for any other.
    At the line's start only, and never past 1: a line can quote evidence (diff's "opening the image PATH"), and a
    file named "read 950 of 1 x.vmdk" set the progress to 950 (the adversarial review of 2026-11-12)."""
    found = re.match(r"(?:checked|read) (\d{1,18}) of (\d{1,18})\b", message.strip())
    return min(1.0, int(found[1]) / max(1, int(found[2]))) if found else None


PHASE_LINE = re.compile(r"(?:checked|read) (?P<done>\d{1,18}) of (?:up to )?(?P<total>\d{1,18})(?P<rest>.*)$", re.S)
PHASE_UNIT = re.compile(r"\s*(?P<unit>[A-Za-z][A-Za-z ]{0,40}?)(?=\s*(?:\(|,|:|$| of partition))")
PHASE_PART = re.compile(r"\bof (?P<part>partition \d{1,9})\b")
PHASE_MARK = re.compile(r"\((?:phase|source) (?P<phase>\d{1,3}) of (?P<phases>\d{1,3})\)")
PHASE_BYTES = re.compile(r"(?P<done>\d{1,20})(?: of (?P<total>\d{1,20}))? bytes\b")


def phase_of(message: str) -> dict | None:
    """A job's progress_phase from a line that begins "checked N of M" or "read N of M" (feature job-progress-phase;
    the MCP server's list of notes it matched by their words, 2026-12-19, item 3): {name, done, total, bytes_done,
    bytes_total, phase, phases, part}, each an integer, a short word or null; null for any other line. `phase` and
    `phases` come from a "(phase K of P)" (or "(source K of P)") marker, `part` from "of partition N" (udf-history
    scans each partition on its own, so `done` starting again there is a new part, not going back)."""
    found = PHASE_LINE.match(message.strip())
    if found is None:
        return None
    rest = found["rest"]
    unit = PHASE_UNIT.match(rest)
    part = PHASE_PART.search(rest)
    mark = PHASE_MARK.search(rest)
    sized = PHASE_BYTES.search(rest) if not (unit and unit["unit"].strip() == "bytes") else None
    name = unit["unit"].strip() if unit else None
    done, total = int(found["done"]), int(found["total"])
    whole_bytes = name == "bytes"
    return {"name": name, "done": done, "total": total,
            "bytes_done": done if whole_bytes else int(sized["done"]) if sized else None,
            "bytes_total": total if whole_bytes else (int(sized["total"]) if sized and sized["total"] else None),
            "phase": int(mark["phase"]) if mark else None, "phases": int(mark["phases"]) if mark else None,
            "part": part["part"] if part else None}


# A CSV the GUI's own Download button saves starts with UTF-8's byte order mark, so Excel reads it as UTF-8, as the
# CLI's -o does (the owner's choice of 2026-12-14, extended to the button 2026-12-20, D-1001); the API's and the MCP
# server's downloads, which programs parse, stay plain UTF-8
CSV_BOM = "\ufeff".encode("utf-8")


def results_dir() -> Path:
    path = cli.CONFIG / "gui" / "results"
    private.mkdir(path)
    path.chmod(0o700)
    return path


class StoredResult:
    """An analysis's rows as JSON lines in a private file, with an offset per row for paging."""

    def __init__(self, job: Job, result: ops.Result):
        self.result = result
        self.path = results_dir() / f"{os.getpid()}-{job.id}-{secrets.token_hex(4)}.jsonl"
        self.offsets: list[int] = []
        self.lock = threading.Lock()
        self.partial = False        # cancelled, or a pattern past its time limit: the rows before that

    def fill(self, job: Job) -> None:
        fd = private.open_new(self.path, os.O_WRONLY | os.O_EXCL)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:     # offsets count "\n" (Windows wrote \r\n)
            position = 0
            for n, row in enumerate(self.result.rows, 1):
                if n % 1000 == 0:
                    job.check_cancelled()
                    job.update(f"{n} rows", None)
                line = json.dumps(row, default=str) + "\n"
                self.offsets.append(position)
                out.write(line)
                position += len(line.encode("utf-8"))

    def rows(self, offset: int = 0, limit: int | None = None):
        stop = len(self.offsets) if limit is None else min(len(self.offsets), offset + limit)
        if offset >= stop:
            return
        with open(self.path, "rb") as fh:          # byte offsets: a text file's seek takes cookies, not bytes
            fh.seek(self.offsets[offset])
            for _ in range(offset, stop):
                yield json.loads(fh.readline())

    def delete(self) -> bool:
        """Remove the rows' file; False where it could not be (Windows refuses while a page of it is being read,
        WinError 32): the caller tries again later, never fails over it (the engineering review's D-812)."""
        try:
            self.path.unlink(missing_ok=True)
            return True
        except OSError:
            return False



def _max_size(value) -> int:
    """collect's --max-size from a request: bytes, 0 for no limit."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ApiError(400, "max_size must be a whole number of bytes (0: no limit)", "bad_request")
    return value

class Analyses:
    """Analysis jobs, their stored results, and single-use tickets to download them."""

    def __init__(self, app):
        self.app = app
        self.results: dict[str, StoredResult] = {}
        self.undeleted: list[StoredResult] = []      # rows' files a delete could not remove yet (D-812)
        self.tickets: dict[str, tuple[float, str, str]] = {}
        self.lock = threading.Lock()

    # -- options ----------------------------------------------------------------------------------

    @staticmethod
    def _options(kind: str, body: dict) -> argparse.Namespace:
        def text(key):
            value = body.get(key)
            if value is None or value == "":
                return None
            if not isinstance(value, str) or len(value) > 4096:
                raise ApiError(400, f"{key} must be text", "bad_request")
            return value

        def strings(key, allowed=None):
            value = body.get(key)
            if value in (None, []):
                return None
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise ApiError(400, f"{key} must be a list of strings", "bad_request")
            if allowed is not None and set(value) - allowed:
                raise ApiError(400, f"{key}: unknown value(s) {', '.join(sorted(set(value) - allowed))}", "bad_request")
            return value

        def folder(key):
            value = text(key)
            if value is None:
                return None
            path = Path(value).expanduser()
            if not path.is_absolute():
                raise ApiError(400, f"{key} must be an absolute folder", "bad_output")
            if path.exists() and not path.is_dir():
                raise ApiError(400, f"{path} is not a folder", "bad_output")
            return str(path)

        opts = dict(KINDS[kind][1])
        if kind == "check-volume":
            opts["extract_bad"] = folder("extract_bad")
            opts["extract_slack"] = folder("extract_slack")
            opts["extract_unowned"] = folder("extract_unowned")
            opts["ram_slack"] = bool(body.get("ram_slack"))
            opts["integrity"] = bool(body.get("integrity"))
        elif kind == "check-image":
            sample, seed, resume = body.get("sample"), body.get("seed"), body.get("resume", False)
            if not isinstance(resume, bool):
                raise ApiError(400, "resume must be true or false", "bad_request")
            try:
                if sample not in (None, ""):
                    opts["sample"] = cli._share_argument(str(sample) if not isinstance(sample, bool) else "true")
                if seed not in (None, ""):
                    opts["seed"] = cli._seed_argument(str(seed) if not isinstance(seed, bool) else "true")
            except argparse.ArgumentTypeError as exc:
                raise ApiError(400, f"check-image: {exc}", "bad_request")
            if opts["sample"] is None and (resume or opts["seed"] is not None):
                raise ApiError(400, "resume and seed go with sample", "bad_request")
            opts["resume"] = resume
        elif kind == "check-disk":
            opts.update(extract=folder("extract"), extract_all=bool(body.get("extract_all")))
        elif kind == "carve":
            out = folder("out")
            if out is None:
                raise ApiError(400, "out (an absolute folder for the carved files and their manifest) is required",
                               "bad_output")
            types = text("types")
            if types is not None and not re.fullmatch(r"[a-z0-9]{1,12}(?:,[a-z0-9]{1,12}){0,63}", types.lower()):
                raise ApiError(400, "types must be PhotoRec file type names, comma-separated (jpg,png,...)",
                               "bad_request")
            if not isinstance(body.get("free_only", False), bool):
                raise ApiError(400, "free_only must be true or false", "bad_request")
            opts.update(out=out, types=types, free_only=body.get("free_only") is True, photorec=None)
        elif kind == "clock-changes":
            opts["check_times"] = strings("check_times")
            try:
                ops.times_to_check(opts["check_times"])
            except SystemExit as exc:
                raise ApiError(400, f"check_times: {exc}", "bad_request")
        elif kind == "check-archive":
            opts.update(path=text("path"), all=bool(body.get("all", True)))   # path: an archive file in the volume
        elif kind == "check-times":
            also = strings("also") or []
            saved = cli._load_sources()
            pairs = []
            for item in also:   # saved disks only, as diff's other disk: never a URL or a path to open
                pair = ops.split_also(item, allow_paths=False)     # names only: no path probed
                if pair[0] not in saved:
                    raise ApiError(400, f"also: {cli._printable(item)!r} does not name a saved disk (NAME or NAME:VOLUME)",
                                   "bad_request")
                pairs.append(pair)
            # the pairs checked here are the ones opened: split again with paths allowed, an item could name another
            # source than the saved disk checked (our commit security review of ffa81f6e)
            opts.update(path=text("path") or "/", only=strings("only", TIMES_CHECKS), history=bool(body.get("history")),
                        also=also, also_pairs=pairs)
        elif kind == "journal":
            ref = body.get("ref")
            if isinstance(ref, bool) or (isinstance(ref, int) and ref < 0) or \
                    (ref not in (None, "") and not isinstance(ref, (int, str))):
                raise ApiError(400, "ref must be a segment number, or SEGMENT-SEQUENCE", "bad_request")
            if isinstance(ref, str) and ref:
                from .. import journal

                try:
                    journal.parse_ref(ref)
                except ValueError as exc:
                    raise ApiError(400, str(exc), "bad_request") from None
            name = body.get("name")      # one glob, or a list of them
            names = strings("name") if isinstance(name, list) else ([text("name")] if text("name") else None)
            # the built-in rules only: an API caller never names a file on this computer (as for hashset and yara;
            # journal.load_rules opens any path it is given: the engineering review's D-305)
            if text("rules") not in (None, "default"):
                raise ApiError(400, "rules: only \"default\" (the built-in rules) is taken here; a rules file is "
                                    "cdexp journal --rules FILE's", "bad_request")
            opts.update(reason=strings("reason"), since=text("since"), until=text("until"), name=names,
                        ref=None if ref in (None, "") else ref, rules=text("rules"),
                        summary=bool(body.get("summary")),
                        under=text("under"), exclude=strings("exclude"),
                        keep_unresolved=bool(body.get("keep_unresolved")), closes_only=body.get("closes_only") is True,
                        lifecycles=body.get("lifecycles") is True, lifecycle_reason=strings("lifecycle_reason"))
            if not isinstance(body.get("clock_corrected", False), bool):
                raise ApiError(400, "clock_corrected must be true or false", "bad_request")
            opts["clock_corrected"] = body.get("clock_corrected") is True
            if opts["clock_corrected"] and (opts["summary"] or opts["lifecycles"]):
                raise ApiError(400, "clock_corrected corrects each record's time: not with summary or lifecycles",
                               "bad_request")
            if opts["lifecycle_reason"]:
                if not opts["lifecycles"]:
                    raise ApiError(400, "lifecycle_reason keeps whole lifecycles: give lifecycles true",
                                   "bad_request")
                try:
                    ops.lifecycle_reasons(opts["lifecycle_reason"])
                except ValueError as exc:
                    raise ApiError(400, f"lifecycle_reason: {exc}", "bad_request") from None
        elif kind == "logfile":
            record = body.get("record")
            if record not in (None, "") and (not isinstance(record, int) or isinstance(record, bool) or record < 0):
                raise ApiError(400, "record must be an MFT record number", "bad_request")
            opts["record"] = None if record in (None, "") else record
        elif kind == "udf-history":
            opts.update(extract=folder("extract"), no_hash=body.get("hash", True) is False)
        elif kind == "fat-orphans":
            opts["no_hash"] = body.get("hash", True) is False
        elif kind == "reiserfs-deleted":
            opts["no_hash"] = body.get("hash", True) is False
        elif kind == "f2fs-deleted":
            opts.update(no_hash=body.get("hash", True) is False, earlier=body.get("earlier") is True)
        if kind in ("ext-deleted", "ext-journal"):
            opts["journal_volume"] = text("journal_volume") or None     # an external journal's volume, this disk's
        if kind == "ext-deleted":
            opts["no_hash"] = body.get("hash", True) is False
            for key in ("after", "before"):
                try:
                    cli._when(text(key))
                except SystemExit as exc:
                    raise ApiError(400, f"{key}: {exc}", "bad_request")
            name = body.get("name")      # one glob, or a list of them
            body = dict(body, name=[name] if isinstance(name, str) and name else None if name == "" else name)
            exclude = body.get("exclude")   # one glob, or a list of them (the MCP server's round r1212)
            body = dict(body, exclude=[exclude] if isinstance(exclude, str) and exclude else None if exclude == ""
                        else exclude)
            if not isinstance(body.get("earlier_files", True), bool):
                raise ApiError(400, "earlier_files must be true or false", "bad_request")
            opts.update(uids=_ext_deleted_uids(body.get("uid")))
            opts.update(after=text("after"), before=text("before"), names=strings("name"),
                        exclude=strings("exclude"), no_earlier_files=body.get("earlier_files", True) is False)
        elif kind == "owner":
            offsets = body.get("offsets")
            if not isinstance(offsets, list) or not 1 <= len(offsets) <= ops.MAX_OWNER_OFFSETS or not all(
                    isinstance(o, (int, str)) and not isinstance(o, bool) for o in offsets):
                raise ApiError(400, f"offsets must be a list of 1 to {ops.MAX_OWNER_OFFSETS} byte offsets (numbers, "
                                    f"or strings with 0x for hex)", "bad_request")
            opts.update(offsets=[str(o) for o in offsets], disk_offset=bool(body.get("disk_offset")),
                        cluster=bool(body.get("cluster")))
        elif kind == "hashset":
            # registered sets by name only: an API caller never names a file on this computer (`cdexp hashsets add`)
            from .. import hashset

            for key in ("path", "sets"):
                value = body.get(key)
                if isinstance(value, str):
                    body = dict(body, **{key: [value] if value else None})
            names = strings("sets")
            if not names:
                raise ApiError(400, "sets: the names of registered hash sets (`cdexp hashsets add` registers one)",
                               "bad_request")
            known = hashset.registry(cli.CONFIG)
            unknown = [n for n in names if n not in known]
            if unknown:
                raise ApiError(400, f"no hash set {unknown[0]!r}" + (f"; registered: {', '.join(sorted(known))}"
                                                                     if known else "; none registered"),
                               "bad_request")
            show = body.get("show", "matches")
            if show not in ops.HASHSET_SHOW:
                raise ApiError(400, f"show is one of {', '.join(ops.HASHSET_SHOW)}", "bad_request")
            if not isinstance(body.get("deleted", False), bool):
                raise ApiError(400, "deleted must be true or false", "bad_request")
            limit = body.get("max_size")
            if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or limit < 0):
                raise ApiError(400, "max_size must be a whole number of bytes", "bad_request")
            opts.update(path=strings("path"), sets=names, show=show, deleted=body.get("deleted") is True,
                        max_size=limit)
        elif kind in ("logins", "pcap"):
            path = body.get("path")
            body = dict(body, path=[path] if isinstance(path, str) and path else path or None)
            opts["path"] = strings("path")
            if kind == "logins":
                if not isinstance(body.get("remote", False), bool):
                    raise ApiError(400, "remote must be true or false", "bad_request")
                opts["remote"] = body.get("remote", False)
        elif kind == "systemd-journal":
            for key in ("path", "unit"):
                if isinstance(body.get(key), str):
                    body = dict(body, **{key: [body[key]] if body[key] else None})
            grep = text("grep")
            if grep is not None:
                try:
                    if len(grep) > ops.MAX_GREP:
                        raise ValueError(f"at most {ops.MAX_GREP} characters")
                    _regex_allowed(grep)
                except (ValueError, re.error) as exc:
                    raise ApiError(400, f"grep: {exc}", "bad_request")
            for key in ("after", "before"):
                try:
                    cli._when(text(key))
                except SystemExit as exc:
                    raise ApiError(400, f"{key}: {exc}", "bad_request")
            limit = body.get("limit")
            if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or limit < 1):
                raise ApiError(400, "limit must be a whole number of entries, 1 or more", "bad_request")
            if not isinstance(body.get("fields", False), bool):
                raise ApiError(400, "fields must be true or false", "bad_request")
            opts.update(path=strings("path"), units=strings("unit"), grep=grep, after=text("after"),
                        before=text("before"), limit=limit, fields=body.get("fields") is True)
        elif kind == "text-logs":
            path = body.get("path")
            body = dict(body, path=[path] if isinstance(path, str) and path else path or None)
            grep = text("grep")
            if grep is not None:
                try:
                    if len(grep) > ops.MAX_GREP:
                        raise ValueError(f"at most {ops.MAX_GREP} characters")
                    _regex_allowed(grep)
                except (ValueError, re.error) as exc:
                    raise ApiError(400, f"grep: {exc}", "bad_request")
            for key in ("after", "before"):
                try:
                    cli._when(text(key))
                except SystemExit as exc:
                    raise ApiError(400, f"{key}: {exc}", "bad_request")
            for key in ("collapse", "group", "no_kernel"):
                if not isinstance(body.get(key, False), bool):
                    raise ApiError(400, f"{key} must be true or false", "bad_request")
            if body.get("collapse") is True and body.get("group") is True:
                raise ApiError(400, "give collapse or group, not both", "bad_request")
            address = text("address")
            if address is not None:
                from .. import textlogs

                try:
                    textlogs.address_matcher(address)
                except ValueError as exc:
                    raise ApiError(400, f"address: {exc}", "bad_request")
                if body.get("collapse") is True or body.get("group") is True:
                    raise ApiError(400, "address gives every line in time order: not with collapse or group",
                                   "bad_request")
            opts.update(path=strings("path"), address=address, grep=grep, after=text("after"), before=text("before"),
                        collapse=body.get("collapse") is True, group=body.get("group") is True,
                        no_kernel=body.get("no_kernel") is True)
        elif kind == "evtx":
            path = body.get("path")
            if isinstance(path, str):
                path = [path] if path else None
            ids = body.get("ids")
            if ids not in (None, []) and (not isinstance(ids, list) or not all(
                    isinstance(i, int) and not isinstance(i, bool) and 0 <= i <= 0xFFFF for i in ids)):
                raise ApiError(400, "ids must be a list of event IDs (0 to 65535)", "bad_request")
            if body.get("sort", "record") not in ("record", "time"):
                raise ApiError(400, 'sort must be "record" or "time"', "bad_request")
            opts["sort"] = body.get("sort", "record")
            opts["free"] = body.get("free") is True
            if not isinstance(body.get("ranges", False), bool):     # "true" or 1 ran the whole read in silence
                raise ApiError(400, "ranges must be true or false", "bad_request")
            opts["ranges"] = body.get("ranges") is True
            if not isinstance(body.get("clock_corrected", False), bool):
                raise ApiError(400, "clock_corrected must be true or false", "bad_request")
            opts["clock_corrected"] = body.get("clock_corrected") is True
            if opts["ranges"] and (body.get("ids") or body.get("providers") or body.get("events") or body.get("after")
                                   or body.get("before") or opts["free"] or opts["sort"] != "record"
                                   or opts["clock_corrected"]):
                raise ApiError(400, "ranges gives one row per log, from its headers: it takes no ids, providers, "
                                    "events, after, before, sort, free or clock_corrected", "bad_request")
            try:
                from ..ops import evtx_pairs

                evtx_pairs(strings("events"))
            except ValueError as exc:
                raise ApiError(400, f"events: {exc}", "bad_request")
            for key in ("after", "before"):
                try:
                    cli._when(text(key))
                except SystemExit as exc:
                    raise ApiError(400, f"{key}: {exc}", "bad_request")
            body = dict(body, path=path)
            opts.update(path=strings("path"), ids=ids or None, providers=strings("providers"),
                        events=strings("events"), after=text("after"), before=text("before"))
        elif kind == "browser-history":
            path = body.get("path")
            if isinstance(path, str):
                body = dict(body, path=[path] if path else None)
            for key in ("after", "before"):
                try:
                    cli._when(text(key))
                except SystemExit as exc:
                    raise ApiError(400, f"{key}: {exc}", "bad_request")
            for key in ("search_once", "search_urls", "visits_once", "no_ad_hosts", "clock_corrected"):
                if not isinstance(body.get(key, False), bool):
                    raise ApiError(400, f"{key} must be true or false", "bad_request")
            if body.get("search_once") and body.get("search_urls"):
                raise ApiError(400, "search_once and search_urls cannot both be given", "bad_request")
            opts.update(path=strings("path"), kinds=strings("kinds", {"visit", "search", "download", "host", "use", "tab"}),
                        after=text("after"), before=text("before"), search_once=body.get("search_once") is True,
                        search_urls=body.get("search_urls") is True,
                        visits_once=body.get("visits_once") is True, no_ad_hosts=body.get("no_ad_hosts") is True,
                        clock_corrected=body.get("clock_corrected") is True)
        elif kind in ("lnk", "jumplists", "ps-history", "shellbags", "recycle-bin", "mail", "mail-diff", "doc-meta", "explorer", "sticky-notes",
                      "google-drive"):
            path = body.get("path")
            if isinstance(path, str):
                path = [path] if path else None
            body = dict(body, path=path)
            opts["path"] = strings("path")
            if kind == "lnk":
                if body.get("all") not in (None, True, False):
                    raise ApiError(400, "all must be true or false", "bad_request")
                opts["all"] = body.get("all") is True
                if not isinstance(body.get("clock_corrected", False), bool):
                    raise ApiError(400, "clock_corrected must be true or false", "bad_request")
                opts["clock_corrected"] = body.get("clock_corrected") is True
                if opts["all"] and opts["path"]:
                    raise ApiError(400, "give path or all, not both", "bad_request")
            if kind == "recycle-bin":
                if not isinstance(body.get("contents_info", False), bool):
                    raise ApiError(400, "contents_info must be true or false", "bad_request")
                opts["contents_info"] = body.get("contents_info") is True
            if kind == "mail":
                if not isinstance(body.get("bodies", False), bool):
                    raise ApiError(400, "bodies must be true or false", "bad_request")
                opts["bodies"] = body.get("bodies") is True
                message = body.get("message")
                if isinstance(message, (str, int)) and not isinstance(message, bool):
                    message = [message]
                if message is not None and (not isinstance(message, list) or len(message) > 1000 or not all(
                        isinstance(m, (str, int)) and not isinstance(m, bool) and _message_ok(str(m)) for m in message)):
                    raise ApiError(400, "message must be an identifier or a list of them (as rows give "
                                        f"`identifier`), each up to {MAX_IDENTIFIER} characters, or STORE#IDENTIFIER with the "
                                        "store's path (up to 4,096 characters)", "bad_request")
                opts["message"] = [str(m) for m in message] if message else None
            if kind == "doc-meta":
                if not isinstance(body.get("by_content", False), bool):
                    raise ApiError(400, "by_content must be true or false", "bad_request")
                if body.get("by_content") is True and not opts["path"]:
                    raise ApiError(400, "by_content reads the first bytes of every file under the folders named: "
                                        "give a path", "bad_request")
                opts["by_content"] = body.get("by_content") is True
                if not isinstance(body.get("recovered", False), bool):
                    raise ApiError(400, "recovered must be true or false", "bad_request")
                opts["recovered"] = body.get("recovered") is True
                chars = body.get("preview")
                if chars is not None and (isinstance(chars, bool) or not isinstance(chars, int)
                                          or not 1 <= chars <= docmeta_max_preview()):
                    raise ApiError(400, f"preview: characters of text, 1 to {docmeta_max_preview()}", "bad_request")
                opts["preview"] = chars
        elif kind == "search-index":
            path = body.get("path")
            body = dict(body, path=[path] if isinstance(path, str) and path else None if path == "" else path)
            grep = text("grep")
            if grep is not None:
                try:
                    _regex_allowed(grep)
                except (ValueError, re.error) as exc:
                    raise ApiError(400, f"grep: {exc}", "bad_request")
            if not isinstance(body.get("text", False), bool):
                raise ApiError(400, "text must be true or false", "bad_request")
            opts.update(path=strings("path"), stores=strings("stores"), grep=grep, text=body.get("text") is True)
        elif kind == "sqlite":
            path = body.get("path")
            body = dict(body, path=[path] if isinstance(path, str) and path else path)
            paths = strings("path")
            if not paths:
                raise ApiError(400, "path: the database file to read", "bad_request")
            opts.update(path=paths, table=strings("table"), state=strings("state", {"live", "older copy", "deleted"}))
        elif kind == "nonzero-map":
            from .. import rawread

            for key in ("start", "min_run", "granularity", "max_runs"):
                value = body.get(key)
                if value is None or value == "":
                    continue
                try:
                    if isinstance(value, bool) or not isinstance(value, (int, str)):
                        raise ValueError(f"{key} must be a number of bytes (or a string with 0x for hex)")
                    opts[key] = str(rawread.parse_number(value, key))
                except ValueError as exc:
                    raise ApiError(400, str(exc), "bad_request")
            if not isinstance(body.get("live", False), bool):
                raise ApiError(400, "live must be true or false", "bad_request")
            opts["live"] = body.get("live") is True
            # refused now, not by a job that starts and then fails (asked by the MCP server, 2026-11-12); a start
            # past the volume's end is still the job's to say, with the volume open
            from .. import nonzero
            try:
                nonzero.check_options(int(opts.get("start") or 0), int(opts.get("min_run") or 1 << 20),
                                      int(opts.get("granularity") or 4096))
            except ValueError as exc:
                raise ApiError(400, str(exc), "bad_request")
        elif kind == "free-search":
            from .. import freesearch, searchcodes

            texts, hexes, encodings = strings("text") or [], strings("hex") or [], strings("encoding") or []
            if len(texts) + len(hexes) > 64:
                raise ApiError(400, "at most 64 patterns", "bad_request")
            if not isinstance(body.get("ignore_case", False), bool):
                raise ApiError(400, "ignore_case must be true or false", "bad_request")
            limit = body.get("max_bytes")
            if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or limit < 1):
                raise ApiError(400, "max_bytes must be a whole number of bytes", "bad_request")
            try:
                freesearch.compile_patterns(texts, hexes, body.get("ignore_case") is True, searchcodes.named(encodings))
            except ValueError as exc:
                raise ApiError(400, str(exc), "bad_request")
            opts.update(text=texts, hex=hexes, ignore_case=body.get("ignore_case") is True, max_bytes=limit, encoding=encodings)
        elif kind == "exif":
            path = body.get("path")
            if isinstance(path, str):
                path = [path] if path else None
            body = dict(body, path=path)
            opts["path"] = strings("path")         # none: every file the index has named as an image
        elif kind == "zipscan":
            from .. import rawread

            path = text("path")
            numbers = {}
            for key in ("offset", "length", "disk_offset"):
                value = body.get(key)
                if value is None or value == "":
                    continue
                try:
                    if isinstance(value, bool) or not isinstance(value, (int, str)):
                        raise ValueError(f"{key} must be a number of bytes (or a string with 0x for hex)")
                    numbers[key] = str(rawread.parse_number(value, key))
                except ValueError as exc:
                    raise ApiError(400, str(exc), "bad_request")
            if path and "disk_offset" in numbers:
                raise ApiError(400, "give path (a file, with offset into it) or disk_offset, not both", "bad_request")
            if not path and "disk_offset" not in numbers and "offset" not in numbers:
                raise ApiError(400, "give path (a file to scan, with offset into it), offset alone (bytes of the "
                               "volume) or disk_offset (bytes of the disk), with length: none was given", "bad_request")
            if not path and "offset" in numbers and "disk_offset" in numbers:
                raise ApiError(400, "give offset (into the volume) or disk_offset (into the disk), not both",
                               "bad_request")
            body = dict(body, path=path or None)
            opts.update(path=path or None, offset=numbers.get("offset"), length=numbers.get("length"),
                        disk_offset=numbers.get("disk_offset"))
        elif kind == "prefetch":
            path = body.get("path")
            body = dict(body, path=[path] if isinstance(path, str) and path else None if path == "" else path)
            opts["path"] = strings("path")
            if not isinstance(body.get("files", False), bool):
                raise ApiError(400, "files must be true or false", "bad_request")
            opts["files"] = body.get("files") is True
            name = body.get("name")
            body = dict(body, name=[name] if isinstance(name, str) and name else None if name == "" else name)
            opts["names"] = strings("name")
            loaded = body.get("files_matching")
            body = dict(body, files_matching=[loaded] if isinstance(loaded, str) and loaded else
                        None if loaded == "" else loaded)
            opts["files_matching"] = strings("files_matching")
            if not isinstance(body.get("list", False), bool):
                raise ApiError(400, "list must be true or false", "bad_request")
            opts["list_only"] = body.get("list") is True
            if opts["list_only"] and opts["files"]:
                raise ApiError(400, "list reads no file, so it cannot give files: leave one out", "bad_request")
            if not isinstance(body.get("run_counts", False), bool):
                raise ApiError(400, "run_counts must be true or false", "bad_request")
            opts["run_counts"] = body.get("run_counts") is True
            if opts["run_counts"] and not opts["list_only"]:
                raise ApiError(400, "run_counts adds run counts to list; without list every row has them",
                               "bad_request")
            if not isinstance(body.get("clock_corrected", False), bool):
                raise ApiError(400, "clock_corrected must be true or false", "bad_request")
            opts["clock_corrected"] = body.get("clock_corrected") is True
            if opts["clock_corrected"] and opts["list_only"]:
                raise ApiError(400, "list reads no prefetch file: it takes no clock_corrected", "bad_request")
        elif kind == "execution":
            opts["sources"] = strings("sources", set(ops.EXECUTION_SOURCES))
        elif kind == "srum":
            from .. import srum

            path = body.get("path")
            body = dict(body, path=[path] if isinstance(path, str) and path else None if path == "" else path)
            opts.update(path=strings("path"), tables=strings("tables", set(srum.TABLES)))
        elif kind == "biome":
            opts["streams"] = strings("streams")
        elif kind == "unified-log":
            for key in ("path", "after", "before", "grep", "process", "subsystem"):
                opts[key] = text(key)
            if opts["grep"]:
                try:
                    _regex_allowed(opts["grep"])
                except (ValueError, re.error) as exc:
                    raise ApiError(400, f"grep: {exc}", "bad_request")
            for key in ("after", "before"):
                # _when refuses a bad time with SystemExit, which the handler does not catch: a dropped connection,
                # not a 400 (the engineering review's D-806), as the other branches already guard
                try:
                    bad = opts[key] and cli._when(opts[key]) is None
                except SystemExit as exc:
                    raise ApiError(400, f"{key}: {exc}", "bad_request")
                if bad:
                    raise ApiError(400, f"{key}: not an ISO 8601 time", "bad_request")
            opts["kinds"] = strings("kinds", {"log", "activity", "signpost", "statedump", "simpledump", "loss"})
            opts["levels"] = strings("levels", {"Default", "Info", "Debug", "Error", "Fault"})
            if not isinstance(body.get("fast", False), bool):
                raise ApiError(400, "fast must be true or false", "bad_request")
            opts["fast"] = body.get("fast") is True
        elif kind == "linuxaudit":
            from ..linuxaudit import KIND_NAMES

            for key in ("path", "kind"):
                if isinstance(body.get(key), str):
                    body = dict(body, **{key: [body[key]] if body[key] else None})
            grep = text("grep")
            if grep is not None:
                try:
                    if len(grep) > ops.MAX_GREP:
                        raise ValueError(f"at most {ops.MAX_GREP} characters")
                    _regex_allowed(grep)
                except (ValueError, re.error) as exc:
                    raise ApiError(400, f"grep: {exc}", "bad_request")
            for key in ("after", "before"):
                try:
                    cli._when(text(key))
                except SystemExit as exc:
                    raise ApiError(400, f"{key}: {exc}", "bad_request")
            for key in ("all", "records"):
                if not isinstance(body.get(key, False), bool):
                    raise ApiError(400, f"{key} must be true or false", "bad_request")
            kinds = strings("kind")
            if set(kinds or ()) - set(KIND_NAMES):
                raise ApiError(400, f"kind: each is one of {', '.join(KIND_NAMES)}", "bad_request")
            opts.update(path=strings("path"), kinds=kinds, grep=grep, after=text("after"), before=text("before"), all=body.get("all") is True,
                        records=body.get("records") is True)
        elif kind == "containers":
            from ..containers import ENGINES

            opts["root"] = strings("root")
            for place in opts["root"] or ():
                if place.partition(":")[0] not in ENGINES or not place.partition(":")[2].startswith("/"):
                    raise ApiError(400, "root: each is ENGINE:PATH, ENGINE one of " + ", ".join(ENGINES), "bad_request")
        elif kind in ("xfs-deleted", "xfs-log"):
            if not isinstance(body.get("no_hash", False), bool):
                raise ApiError(400, "no_hash must be true or false", "bad_request")
            opts["no_hash"] = body.get("no_hash") is True
            if kind == "xfs-log":
                opts["log_volume"] = text("log_volume") or None      # an external log's volume, this disk's
        elif kind == "grep":
            from .. import grep, searchcodes

            encodings = strings("encoding") or []
            texts, hexes, regexes = strings("text") or [], strings("hex") or [], strings("regex") or []
            if len(texts) + len(hexes) + len(regexes) > 64:
                raise ApiError(400, "at most 64 patterns", "bad_request")
            if not isinstance(body.get("ignore_case", False), bool):
                raise ApiError(400, "ignore_case must be true or false", "bad_request")
            for key in ("max_size", "max_bytes", "max_file_hits", "max_hits"):
                value = body.get(key)
                if value is not None and (not isinstance(value, int) or isinstance(value, bool) or value < 1):
                    raise ApiError(400, f"{key} must be a whole number above 0", "bad_request")
                opts[key] = value
            if body.get("deleted", "include") not in ("include", "exclude", "only"):
                raise ApiError(400, "deleted must be include, exclude or only", "bad_request")
            work = [grep.WORK_MAX]                      # for them all
            for regex in regexes:                       # D-308: each checked alone, before anything is compiled
                if why := grep.refused(regex, body.get("ignore_case") is True, as_bytes=True, work=work):
                    raise ApiError(400, f"regex {regex!r}: {why}", "bad_request")
            try:
                grep.compile_search(texts, hexes, regexes, body.get("ignore_case") is True, searchcodes.named(encodings))
            except ValueError as exc:
                raise ApiError(400, str(exc), "bad_request")
            opts.update(text=texts, hex=hexes, regex=regexes, encoding=encodings, ignore_case=body.get("ignore_case") is True,
                        name=text("name"), under=text("under"), exclude=strings("exclude") or [],
                        deleted=body.get("deleted", "include"))
        elif kind == "yara":
            from .. import yarascan

            # rule text only: an API client never names a file on this computer, and `include` is refused
            rules = body.get("rules")
            if not isinstance(rules, str) or not rules.strip():
                raise ApiError(400, "rules: the YARA rules' text", "bad_request")
            for key in ("max_size", "max_bytes", "timeout"):
                value = body.get(key)
                if value is not None and (not isinstance(value, int) or isinstance(value, bool) or value < 1):
                    raise ApiError(400, f"{key} must be a whole number above 0", "bad_request")
                opts[key] = value
            if opts["timeout"] is not None and opts["timeout"] > 3600:
                raise ApiError(400, "timeout is at most 3600 seconds", "bad_request")
            if opts["max_size"] is not None and opts["max_size"] > 4 << 30:
                raise ApiError(400, "max_size is at most 4 GiB (each file is read whole into memory)", "bad_request")
            if body.get("deleted", "include") not in ("include", "exclude", "only"):
                raise ApiError(400, "deleted must be include, exclude or only", "bad_request")
            try:
                yarascan.compile_rules(text=rules)
            except yarascan.RulesError as exc:
                raise ApiError(400, str(exc), "bad_request")
            opts.update(rules_text=rules, name=text("name"), under=text("under"), exclude=strings("exclude") or [],
                        deleted=body.get("deleted", "include"))
        elif kind == "spotlight":
            for key in ("deleted_only", "attributes"):
                if not isinstance(body.get(key, False), bool):
                    raise ApiError(400, f"{key} must be true or false", "bad_request")
                opts[key] = body.get(key) is True
            opts["grep"] = text("grep")
        elif kind == "ds-store":
            if not isinstance(body.get("records", False), bool):
                raise ApiError(400, "records must be true or false", "bad_request")
            opts.update(under=text("under"), records=body.get("records") is True)
        elif kind == "installs":
            if not isinstance(body.get("check", False), bool):
                raise ApiError(400, "check must be true or false", "bad_request")
            opts.update(files=strings("files"), check=body.get("check") is True)
            if opts["check"] and not opts["files"]:
                raise ApiError(400, "check needs files", "bad_request")
        elif kind == "persistence":
            if not isinstance(body.get("all", False), bool):
                raise ApiError(400, "all must be true or false", "bad_request")
            opts["all"] = body.get("all") is True
        elif kind == "fsevents":
            from .. import fsevents

            opts.update(path=text("path"), grep=text("grep"), flags=strings("flags", set(fsevents.FLAG_NAMES)))
        elif kind == "quarantine":
            if not isinstance(body.get("all", False), bool):
                raise ApiError(400, "all must be true or false", "bad_request")
            opts["all"] = body.get("all") is True
        elif kind == "dedup":
            opts.update(extract=folder("extract"), max_size=_max_size(body.get("max_size", MAX_FILE_SIZE)))
        elif kind == "index-slack":
            opts.update(path=text("path") or "/", all=bool(body.get("all")), old_pages=bool(body.get("old_pages")),
                        extract=folder("extract"))
        elif kind == "timeline":
            opts.update(no_deleted=not body.get("deleted", True), fractions=body.get("fractions") is True,
                        clock_corrected=body.get("clock_corrected") is True)
        elif kind == "collect":
            opts.update(target=strings("targets"), deleted=bool(body.get("deleted")),
                        no_streams=not body.get("streams", True), dry_run=bool(body.get("dry_run")),
                        output=folder("output"), max_size=_max_size(body.get("max_size", MAX_FILE_SIZE)))
            if not opts["dry_run"] and not opts["output"]:
                raise ApiError(400, "an output folder is required (or a dry run)", "bad_output")
        elif kind == "diff":
            opts.update(only=strings("only", DIFF_CHANGES), root_a=text("root_a") or None, root_b=text("root_b") or None,
                        under=text("under") or None, exclude=strings("exclude") or None,
                        deleted=bool(body.get("deleted")), hash=bool(body.get("hash")),
                        label_a=text("label_a") or None, label_b=text("label_b") or None)
            if body.get("noise", "include") not in ("include", "exclude", "only"):
                raise ApiError(400, "noise must be include, exclude or only", "bad_request")
            opts["noise"] = body.get("noise", "include")
            depth = body.get("folder_depth", 3)
            if not isinstance(depth, int) or isinstance(depth, bool) or not 1 <= depth <= 64:
                raise ApiError(400, "folder_depth must be a whole number from 1 to 64", "bad_request")
            opts["folder_depth"] = depth
            cap = body.get("hash_max_size")          # files larger than this not read for hash (r1205, item 1)
            if cap is not None and (not isinstance(cap, int) or isinstance(cap, bool) or cap < 1):
                raise ApiError(400, "hash_max_size must be a whole number of bytes, at least 1", "bad_request")
            opts["hash_max_size"] = cap
            most = body.get("fetch_limit")
            if most is not None and (not isinstance(most, int) or isinstance(most, bool) or most < 0):
                raise ApiError(400, "fetch_limit must be a whole number of bytes, 0 or more", "bad_request")
            opts["fetch_limit"] = most
            if not isinstance(body.get("hash_estimate", False), bool):      # refused, not run as a whole hashed diff
                raise ApiError(400, "hash_estimate must be true or false", "bad_request")
            opts["hash_estimate"] = body.get("hash_estimate", False)
            if "expect_builds" in body:
                builds = body["expect_builds"]
                if not isinstance(builds, dict) or set(builds) != {"a", "b"} or not all(
                        isinstance(build, str) and 0 < len(build) <= 200 for build in builds.values()):
                    raise ApiError(400, "expect_builds must give the index_build of each side: {\"a\": ..., \"b\": ...}",
                                   "bad_request")
                opts["expect_builds"] = builds
            if not isinstance(body.get("hash_changed", False), bool):
                raise ApiError(400, "hash_changed must be true or false", "bad_request")
            opts["hash_changed"] = body.get("hash_changed", False)
            if opts["hash_changed"] and opts["hash"]:
                raise ApiError(400, "hash reads what hash_changed does, and more: give one of them", "bad_request")
            opts["into_images"] = body.get("into_images") is True
            opts["atime"] = body.get("atime") is True
            opts["older_first"] = "likely" if body.get("older_first") == "likely" else body.get("older_first") is True
        if kind in CLOCKED:
            if not isinstance(body.get("clock_corrected", False), bool):
                raise ApiError(400, "clock_corrected must be true or false", "bad_request")
            opts["clock_corrected"] = body.get("clock_corrected") is True
        return argparse.Namespace(**opts)

    def _indexed_volumes(self, disk_state) -> list:
        """As cli.Session.indexed_volumes, from the GUI's layout: each volume read through its own GuiSession (its own
        volume over a view of the disk, and its own index connection), so no shared lock is held."""
        found = []
        for info in disk_state.layout()["volumes"]:
            if not isinstance(info.get("offset"), int) or not info.get("size"):
                continue
            state = disk_state.volume(info["label"])
            run = None
            if not info.get("locked") and state.is_indexed():
                def run(fn, state=state):
                    session = GuiSession(state)
                    try:
                        return fn(session.volume, session.index)
                    finally:   # its own index connection only: Session.close would close the shared disk too
                        if session._index is not None:
                            session._index.db.close()
            found.append((info["label"], info["offset"], info["size"], run))
        return found

    # -- jobs ---------------------------------------------------------------------------------------

    def start(self, name: str, label: str | None, kind: str, body: dict) -> dict:
        app = self.app
        if label is None:
            if kind not in ("pageranges", "check-disk", "check-image", "carve"):
                raise ApiError(404, "no such analysis", "no_route")
            app.disk_info(name)  # 404 for unknown disks
            disk_state = app.library.disk(name)
            if kind == "pageranges":
                return self._run(f"Page ranges of {name}", "pageranges", name, None,
                                 lambda job, log: ops.run_pageranges(DiskView(disk_state.disk)))
            opts = self._options(kind, body)
            if kind == "carve":
                # every refusal before the folder is opened, and the folder closed if the job never takes it
                # (Codex's carve review, C3: a disk-level free_only refusal left it open)
                if opts.free_only:
                    raise ApiError(400, "free_only carves a volume's free space: ask it of a volume", "bad_request")
                whole = types.SimpleNamespace(disk=DiskView(disk_state.disk), source=disk_state.source, volume=None)
                opts.anchor = app._output_anchor(Path(opts.out), body)     # output_identity, as export's
                return self._run_holding(opts, f"Carve {name}", "carve", name, None,
                                         lambda job, log: _carve(whole, opts, log, disk_state, job))
            if kind == "check-image":
                if opts.sample is not None:
                    opts.progress = imagesample.progress_path(cli.CACHE, disk_state.source)
                return self._run(f"Check image {name}", "check-image", name, None,
                                 lambda job, log: ops.run_check_image(DiskView(disk_state.disk), opts, log,
                                                                      self._indexed_volumes(disk_state)))
            return self._run(f"Check disk {name}", "check-disk", name, None,
                             lambda job, log: ops.run_check_disk(DiskView(disk_state.disk), opts, log,
                                                                     self._indexed_volumes(disk_state)))
        if kind not in KINDS or kind in ("check-disk", "check-image"):  # disk-level (carve: either)
            raise ApiError(404, f"no analysis {kind!r} for a volume", "no_route")
        state = app.volume(name, label)
        allowed, _ = KINDS[kind]
        layout = next((v for v in app.disk_info(name)["volumes"] if v["label"] == label), None)
        if layout is not None:
            fs_type = layout.get("fs_type")
        else:   # a volume the partition table does not list (at:OFFSET): its file system as opened
            with state.fs_lock:
                fs_type = state.open_volume().fs_type
        if allowed and fs_type not in allowed and not (kind == "check-archive" and isinstance(body, dict)
                                                       and body.get("path")):   # an archive file in any volume
            names = [FS_NAMES.get(f, f) for f in allowed]
            listed = " and ".join(names) if len(names) < 3 else ", ".join(names[:-1]) + " and " + names[-1]
            raise ApiError(400, f"{kind} works on {listed} volumes only", "bad_request")
        # (nonzero-map reads no index, but for its `live`; mft-search is for volumes that have none)
        needs_index = kind not in ("nonzero-map", "carve", "mft-search") or (isinstance(body, dict) and body.get("live") is True
                                                                and kind == "nonzero-map")
        if needs_index and (not state.is_indexed() or self.app.index_running(state)):
            raise ApiError(409, f"volume {label} is not indexed yet, or its index is being rebuilt", "not_indexed",
                           job=state.index_job)
        opts = self._options(kind, body)
        title = {"carve": "Carve", "check-volume": "Check volume", "check-times": "Check timestamps", "journal": "Change journal",
                 "index-slack": "Index slack", "timeline": "Timeline", "collect": "Collect",
                 "diff": "Compare", "mail-diff": "Compare mail", "logfile": "$LogFile", "dedup": "Deduplication", "mlog": "Metadata log", "check-archive": "Check archive",
                 "fat-orphans": "Orphaned FAT directories", "udf-history": "Earlier UDF directories", "f2fs-deleted": "Deleted F2FS files", "reiserfs-deleted": "Deleted ReiserFS files", "ext-deleted": "Deleted ext inodes", "ext-journal": "ext journal", "owner": "Owner of offsets", "recycle-bin": "Recycle Bin",
                 "evtx": "Event logs", "browser-history": "Browser history", "browser-profiles": "Browsers and profiles", "mail": "Mail stores", "lnk": "Shortcuts", "jumplists": "Jump lists", "ps-history": "PowerShell history", "shellbags": "Shellbags", "exif": "Photo EXIF", "zipscan": "ZIP records", "logins": "Login records", "pcap": "Packet captures", "text-logs": "Text logs", "linuxaudit": "Linux audit log", "systemd-journal": "systemd journal", "doc-meta": "Document metadata", "search-index": "Search index", "explorer": "Explorer history", "sticky-notes": "Sticky Notes", "google-drive": "Google Drive", "free-search": "Free-space search", "nonzero-map": "Non-zero map", "mft-search": "MFT records", "sqlite": "SQLite records", "packages": "Linux packages", "webapps": "Web applications", "ai-agents": "AI agents and apps", "ai-settings": "AI agent settings", "containers": "Containers", "crypto-inventory": "Cryptography inventory", "zfs-history": "ZFS pool history", "clock-changes": "Clock changes", "burns": "Disc burns", "launched": "Programs run", "forte-agent": "Forté Agent news", "hashset": "Hash sets", "prefetch": "Prefetch", "execution": "Execution evidence", "srum": "SRUM", "tasks": "Scheduled tasks", "tcc": "Privacy grants", "biome": "Biome streams", "quarantine": "Downloads (quarantine)", "fsevents": "FSEvents", "persistence": "Persistence", "installs": "Install history", "recent": "Recent items", "ds-store": ".DS_Store files", "spotlight": "Spotlight store", "grep": "Content search", "xfs-deleted": "XFS deleted files", "xfs-log": "XFS log", "yara": "YARA scan", "unified-log": "Unified logs"}[kind] \
            + f" {inner_title(name, state.disk_state.source)} / {label}"    # an inner disk by its file, not its hash

        if kind in ("diff", "mail-diff"):
            other_disk, other_label = body.get("other_disk"), body.get("other_volume")
            if not isinstance(other_disk, str) or not isinstance(other_label, str):
                raise ApiError(400, "other_disk and other_volume are required", "bad_request")
            other = app.volume(other_disk, other_label)
            if not other.is_indexed() or app.index_running(other):
                raise ApiError(409, f"volume {other_label} of {other_disk} is not indexed yet", "not_indexed")
            title = f"Compare {name} / {label} with {other_disk} / {other_label}"

            def work(job, log):
                a, b = GuiSession(state), GuiSession(other)
                job.sessions = [a, b]
                return ops.run_mail_diff(a, b, opts, log) if kind == "mail-diff" else ops.run_diff(a, b, opts, log)
            return self._run(title, kind, name, label, work, getattr(opts, "fetch_limit", None))     # (mail-diff has none)
        if kind == "collect" and not opts.dry_run:
            return self._collect(state, name, label, opts, body)

        def work(job, log):
            session = GuiSession(state)
            job.sessions = [session]
            if kind == "carve":
                opts.volume = label
                return _carve(session, opts, log, state.disk_state, job)
            if kind == "check-volume":
                return ops.run_check_volume(session, opts, log)
            if kind == "check-times":
                return ops.run_check_times(session, opts, log)
            if kind == "journal":
                return ops.run_journal(session, opts, log)
            if kind == "index-slack":
                return ops.run_index_slack(session, opts, log)
            if kind == "check-archive":
                return ops.run_check_archive(session, opts, log)
            if kind == "logfile":
                return ops.run_logfile(session, opts, log)
            if kind == "dedup":
                return ops.run_dedup(session, opts, log)
            if kind == "mlog":
                return ops.run_mlog(session, opts, log)
            if kind == "fat-orphans":
                return ops.run_fat_orphans(session, opts, log)
            if kind == "udf-history":
                return ops.run_udf_history(session, opts, log)
            if kind == "f2fs-deleted":
                return ops.run_f2fs_deleted(session, opts, log)
            if kind == "reiserfs-deleted":
                return ops.run_reiserfs_deleted(session, opts, log)
            if kind == "ext-deleted":
                return ops.run_ext_deleted(session, opts, log)
            if kind == "ext-journal":
                return ops.run_ext_journal(session, opts, log)
            if kind == "owner":
                return ops.run_owner(session, opts, log)
            if kind == "recycle-bin":
                return ops.run_recycle_bin(session, opts, log)
            if kind == "evtx":
                return ops.run_evtx(session, opts, log)
            if kind == "browser-history":
                return ops.run_browser_history(session, opts, log)
            if kind == "mail":
                return ops.run_mail(session, opts, log)
            if kind == "lnk":
                return ops.run_lnk(session, opts, log)
            if kind == "jumplists":
                return ops.run_jumplists(session, opts, log)
            if kind == "ps-history":
                return ops.run_ps_history(session, opts, log)
            if kind == "shellbags":
                return ops.run_shellbags(session, opts, log)
            if kind == "exif":
                return ops.run_exif(session, opts, log)
            if kind == "zipscan":
                return ops.run_zipscan(session, opts, log)
            if kind == "pcap":
                return ops.run_pcap(session, opts, log)
            if kind == "logins":
                return ops.run_logins(session, opts, log)
            if kind == "systemd-journal":
                return ops.run_systemd_journal(session, opts, log)
            if kind == "text-logs":
                return ops.run_text_logs(session, opts, log)
            if kind == "doc-meta":
                return ops.run_doc_meta(session, opts, log)
            if kind == "search-index":
                return ops.run_search_index(session, opts, log)
            if kind == "srum":
                return ops.run_srum(session, opts, log)
            if kind == "tasks":
                return ops.run_tasks(session, opts, log)
            if kind == "tcc":
                return ops.run_tcc(session, opts, log)
            if kind == "biome":
                return ops.run_biome(session, opts, log)
            if kind == "quarantine":
                return ops.run_quarantine(session, opts, log)
            if kind == "unified-log":
                return ops.run_unified_log(session, opts, log)
            if kind == "fsevents":
                return ops.run_fsevents(session, opts, log)
            if kind == "persistence":
                return ops.run_persistence(session, opts, log)
            if kind == "installs":
                return ops.run_installs(session, opts, log)
            if kind == "recent":
                return ops.run_recent(session, opts, log)
            if kind == "ds-store":
                return ops.run_ds_store(session, opts, log)
            if kind == "spotlight":
                return ops.run_spotlight(session, opts, log)
            if kind == "grep":
                return ops.run_grep(session, opts, log)
            if kind == "xfs-deleted":
                return ops.run_xfs_deleted(session, opts, log)
            if kind == "xfs-log":
                return ops.run_xfs_log(session, opts, log)
            if kind == "yara":
                return ops.run_yara(session, opts, log)
            if kind == "explorer":
                return ops.run_explorer(session, opts, log)
            if kind == "sticky-notes":
                return ops.run_sticky_notes(session, opts, log)
            if kind == "google-drive":
                return ops.run_google_drive(session, opts, log)
            if kind == "nonzero-map":
                return ops.run_nonzero_map(session, opts, log)
            if kind == "mft-search":
                return ops.run_mft_search(session, opts, log)
            if kind == "free-search":
                return ops.run_free_search(session, opts, log)
            if kind == "sqlite":
                return ops.run_sqlite(session, opts, log)
            if kind == "packages":
                return ops.run_packages(session, opts, log)
            if kind == "linuxaudit":
                return ops.run_linuxaudit(session, opts, log)
            if kind == "containers":
                return ops.run_containers(session, opts, log)
            if kind == "ai-agents":
                return ops.run_ai_agents(session, opts, log)
            if kind == "browser-profiles":
                return ops.run_browser_profiles(session, opts, log)
            if kind == "ai-settings":
                return ops.run_ai_settings(session, opts, log)
            if kind == "webapps":
                return ops.run_webapps(session, opts, log)
            if kind == "crypto-inventory":
                return ops.run_crypto_inventory(session, opts, log)
            if kind == "zfs-history":
                return ops.run_zfs_history(session, opts, log)
            if kind == "clock-changes":
                return ops.run_clock_changes(session, opts, log)
            if kind == "burns":
                return ops.run_burns(session, opts, log)
            if kind == "launched":
                return ops.run_launched(session, opts, log)
            if kind == "forte-agent":
                return ops.run_forte_agent(session, opts, log)
            if kind == "hashset":
                return ops.run_hashset(session, opts, log)
            if kind == "prefetch":
                return ops.run_prefetch(session, opts, log)
            if kind == "execution":
                return ops.run_execution(session, opts, log)
            if kind == "timeline":
                return ops.run_timeline(session, opts, log)
            return ops.run_collect_dry(session, opts)
        if kind == "carve":
            opts.anchor = app._output_anchor(Path(opts.out), body)        # output_identity, as export's
            return self._run_holding(opts, title, kind, name, label, work)
        return self._run(title, kind, name, label, work)

    def _run_holding(self, opts, *args) -> dict:
        """_run, the held output folder (opts.anchor) closed if the job is not started: _carve closes it once it is."""
        try:
            return self._run(*args)
        except BaseException:
            if getattr(opts, "anchor", None) is not None:
                opts.anchor.close()
            raise

    def _run(self, title: str, kind: str, name: str, label: str | None, build, fetch_limit: int | None = None) -> dict:
        named_at = self.app.times_forgotten(name) if kind == "hashset" else None     # (note_known_bad)

        def work(job: Job) -> str:
            from .. import evtx as evtx_mod

            def log(message: str) -> None:
                # "N of M ..." lines (fat-orphans, udf-history, free-search) give the job its progress; the line is
                # kept before a cancel is taken, so a cancelled job says how far it got
                job.update(message.strip(), progress_of(message))
                job.meta["progress_phase"] = phase_of(message)
                job.check_cancelled()

            stored = None
            failures = {"count": 0, "requests": [], "recovered": 0}
            waits = None

            def show(text):
                # While a read waits out an outage the job says so (its status's source_waiting), beside its progress
                if text is None:
                    job.meta.pop("source_waiting", None)
                else:
                    job.meta["source_waiting"] = text

            try:
                # patient: a read that fails retryably waits out blob.PATIENT_WAITS before it is given up (the cdexp
                # MCP server's round r1110: long jobs lost files to a passing outage); a cancel ends the wait. The
                # waits are registered against the disk too, for GET /api/disks/{disk}'s source_waiting
                with job.asker.ending(), waiting_on(name, show) as waiting, blob.FAILED_REQUESTS.counted(
                        patient=True, waiting=waiting) as failures, fetchlimit.held(fetch_limit):   # fill() too
                    waits = job.waits = waiting
                    result = build(job, log)
                    stored = StoredResult(job, result)
                    with self.lock:
                        self.results[job.id] = stored
                    stored.fill(job)
                    if kind == "hashset" and label is not None:     # asked about before a download (server.py)
                        untold = self.app.note_known_bad(name, label, stored.rows(),
                                                         result.summary["known_bad_compared"],
                                                         result.summary["index_build"], named_at)
                        if untold:
                            result.notes.insert(0, untold)
            except (Cancelled, matching.TooSlow, fetchlimit.Reached) as ended:
                # the rows found before the cancel are kept, said to be partial (the cdexp MCP server's eval runs of
                # 2026-11-04: a cancelled free-search lost every hit it had found)
                # what ended it, where that is not the cancel: its error_code, and the summary's word for it
                code = {matching.TooSlow: "pattern_timeout", fetchlimit.Reached: "fetch_limit",
                        fetchlimit.NotKept: "fetch_limit_not_kept"}.get(type(ended))
                if stored is not None:
                    stored.partial = True
                    where = job.message.strip()
                    if result.account is not None:
                        result.account.tell(result)
                    result.summary[code or "cancelled"] = True
                    result.notes.insert(0, (f"{ended}" if code else "cancelled") +
                                           f": these {len(stored.offsets)} row(s) are what was found before "
                                           f"{'it was stopped' if code else 'the cancel'}, not the whole result" + (f"; it had {where}" if where else "")
                                           + ". The notes after this may be missing what the end of the run says")
                    job.meta["partial_rows"] = len(stored.offsets)
                    job.meta["result"] = {"rows": len(stored.offsets), "formats": result.formats}
                if code:
                    job.meta["error_code"] = code
                    raise ApiError(400, f"{ended}: the search did not end, so what it did not list may be there all the "
                                        f"same. Give a simpler pattern" if code == "pattern_timeout" else
                                   f"{ended}: the comparison is not whole, so what it does not list may have changed all "
                                   f"the same" + (". Allow more, or compare less" if code == "fetch_limit" else ""), code) from None
                raise
            except ops.IndexChanged as exc:
                job.meta["error_code"] = "index_changed"
                raise ApiError(409, str(exc), "index_changed") from None
            except SystemExit as exc:  # the CLI's own message for bad input or an unreadable artifact
                said = str(exc.code)
                if failures["count"]:       # "there is none" of what could not be looked for is no answer
                    said += (f" ({failures['count']} read(s) from the disk's source failed while it was looked for, so this "
                             f"may be for want of them, not what the disk holds: run it again)")
                raise ApiError(400, said, "analysis_failed") from None
            finally:
                job.meta.pop("source_waiting", None)
                # however the job ends: one that says "there is none" because it could not look, or was cancelled, had
                # no sign of its failed reads in the API (the cdexp MCP server, 2026-12-23)
                if failures["count"]:
                    job.meta["read_failures"] = failures["count"]
                    job.meta["failed_reads"] = failures["requests"]
                if waits is not None and round(waits.waited(), 1):
                    job.meta["outage_waited_seconds"] = round(waits.waited(), 1)
                for session in getattr(job, "sessions", []):
                    session.close()
            result.notes[:0] = [n for session in getattr(job, "sessions", []) for n in session.notes]
            # a file the analysis could not read is one note among many, so this is said first. This job's own
            # requests only (the cdexp MCP server's round r1109: the count was the process's, so another job's
            # failures showed here).
            failed = failures["count"]
            waited = round(waits.waited(), 1) if waits is not None else 0
            if waited:
                # the job's time includes its waits, so a pace taken from it would be too slow (asked by the MCP
                # server, 2026-11-12): the seconds in which a read of this job was waiting out an outage
                result.summary["outage_waited_seconds"] = waited
            if failures.get("recovered"):
                result.summary["reads_recovered"] = failures["recovered"]
                job.meta["reads_recovered"] = failures["recovered"]
                result.notes.insert(0, f"{failures['recovered']} read(s) from the disk's source failed and succeeded "
                                       f"only after waiting out an outage (up to {sum(blob.PATIENT_WAITS)} s): what "
                                       f"they held is in these results")
            if failed:
                result.summary["read_failures"] = failed
                result.summary["failed_reads"] = failures["requests"]
                result.notes.insert(0, f"{failed} read(s) from the disk's source failed after every retry while this "
                                       "job ran (a server error, or the connection lost), each after waiting out an "
                                       f"outage of up to {sum(blob.PATIENT_WAITS)} s"
                                       + (f" (but {failures['not_waited']}, for files that came after others the source "
                                          "did not give though it answers)" if failures.get("not_waited") else "")
                                       + ": what they held is missing from these results. failed_reads gives each one's "
                                         "byte range in the source's files"
                                       + (f" (the first {len(failures['requests'])})"
                                          if len(failures["requests"]) < failed else "")
                                       + "; a note below names a file left out only where the analysis saw one. "
                                         "Run it again")
            # event-log chunks with a record that could not be decoded (evtx.py says so per chunk, in every analysis
            # that reads a log): counted as a field, not left to a client to count the notes' words (the MCP server's
            # list of notes it matched by their words, 2026-12-19, item 7)
            undecoded = sum(1 for n in result.notes if evtx_mod.UNDECODED_MARK in n)
            if undecoded:
                result.summary["chunks_not_decoded"] = undecoded
            if result.summary.get("missing_readers"):   # evidence this install could not read (mail without libpff)
                job.meta["missing_readers"] = result.summary["missing_readers"]
            if job.account.reads and not failed:
                result.summary["read_failures"] = job.account.reads
            # the job's account has the analysis's, and what its volume and index were opened with; its note comes first
            result.account = job.account
            job.account.tell(result)
            job.meta["result"] = {"rows": len(stored.offsets), "formats": result.formats}
            notes = "; ".join(result.notes)
            return f"{len(stored.offsets)} row(s)" + (f". {notes.removeprefix('0 rows: ')}" if notes else "")

        stands_for = self.app.library.opened_as(name)
        job = self.app.jobs.start("analysis", title, work, disk=name, volume=label, analysis=kind)
        job.stands_for = stands_for
        return {"job": job.to_json()}

    def _collect(self, state: VolumeState, name: str, label: str, opts, body=None) -> dict:
        from .export import export

        output = Path(opts.output)
        # output_identity, as the export route takes it: the folder held open and written relative to, never by path
        # (the engineering review's D-301: collect, an export too, had none of that protection)
        anchor = self.app._output_anchor(output, body if isinstance(body, dict) else {})

        def work(job: Job) -> str:
            session = GuiSession(state)
            try:
                names, selected, _total, warning = ops.select_collect(session, opts)
                none = ops.collect_unmatched(session, names, selected)
                job.account.index_short(session.index.unanswered(), account.rebuild(name, label))
            except SystemExit as exc:
                if anchor is not None:      # export, which closes it, is not reached
                    anchor.close()
                raise ApiError(400, str(exc.code), "analysis_failed") from None
            except BaseException:
                if anchor is not None:
                    anchor.close()
                raise
            finally:
                session.close()
            targets = [{**dict(entry), "_explicit": True, **({"_stream": stream} if stream else {})}
                       for entry, stream in selected]
            job.title = f"Collect {', '.join(names)} from {name} / {label}"
            if warning:     # shown while the copy runs, and kept in the job's final message
                job.update(f"Warning: {warning}", None)
            done = export(job, state, targets, output, deleted=True, command=f"gui collect {','.join(names)}",
                          anchor=anchor, known_bad=lambda sha256: self.app.known_bad_contents(name, label, sha256),
                          compared=lambda build: self.app.known_bad_compared(name, label, build))
            return done + (f" Warning: {warning}" if warning else "") + (f" {none}" if none else "")

        try:
            job = self.app.jobs.start("export", f"Collect from {name} / {label}", work, disk=name, volume=label,
                                      output=str(output), analysis="collect")
        except BaseException:
            if anchor is not None:
                anchor.close()
            raise
        return {"job": job.to_json()}

    # -- results ------------------------------------------------------------------------------------

    def stored(self, job_id: str) -> StoredResult:
        job = self.app.jobs.get(job_id)
        with self.lock:
            stored = self.results.get(job_id)
        if stored is None or not (job.status == "done" or job.status in ("cancelled", "error") and stored.partial):
            raise ApiError(409, "the analysis has no results (still running, failed, or not an analysis)", "not_ready")
        return stored

    def page(self, job_id: str, query: dict) -> dict:
        stored = self.stored(job_id)
        try:
            offset = max(0, int(query.get("offset", 0)))
            limit = min(PAGE_MAX, max(1, int(query.get("limit", 500))))
        except ValueError:
            raise ApiError(400, "offset and limit must be integers", "bad_request") from None
        result = stored.result
        job = self.app.jobs.get(job_id)
        summary = {k: v for k, v in result.summary.items() if k not in ("report",)}
        if "report" in result.summary and "txt" in result.renderers:  # journal --summary: the CLI's text
            summary["text"] = "".join(result.render("txt", []))
        summary["notes"] = result.notes
        if (job.meta.get("source_reads") or {}).get("changed"):     # also of a cancelled job, whose message has no word of it
            summary["source_changed"] = True
            summary["notes"] = [sourcereads.CHANGED_NOTE, *result.notes]
        if self.app.library.another(job.meta["disk"], job.stands_for):
            summary["disk_replaced"] = True
            summary["notes"] = [EARLIER_IMAGE, *summary["notes"]]
        return {"analysis": job.meta.get("analysis"), "total": len(stored.offsets), "offset": offset,
                "columns": [{"key": key, "label": label} for key, label in result.columns],
                "rows": [ops.public(row) for row in stored.rows(offset, limit)],
                "summary": json.loads(json.dumps(summary, default=str)), "formats": result.formats}

    def carved_file(self, job_id: str, query: dict) -> tuple[dict, bytes]:
        """A carve's row, and the bytes of its file, for the viewer (feature carve-view). The page names a row of the job, never
        a path: the file is opened below the folder that the carve wrote to, if that is the same folder still, through no
        link, and is given only if its SHA-256 is the row's. A file changed since is not shown as evidence."""
        from .. import bulkhash, outdir
        from . import settings

        stored = self.stored(job_id)
        folder, identity = getattr(stored.result, "carved_in", (None, None))
        if folder is None:
            raise ApiError(404, "this job carved no files", "not_found")
        number = str(query.get("row", ""))
        row = next(stored.rows(int(number), 1), None) if re.fullmatch(r"[0-9]{1,9}", number) else None
        if row is None:
            raise ApiError(404, "no such row: row is a number, from 0", "not_found")
        name = row["file"]
        if row["size"] > settings.VIEWER_MAX:
            raise ApiError(413, f"{name} is {row['size']} bytes, more than the viewer shows ({settings.VIEWER_MAX} bytes)",
                           "too_large_to_view")
        try:
            if identity is None:
                raise outdir.Unsupported("the output folder's file system does not say which folder it is")
            with outdir.OutputDir(folder, identity, write=False) as held:
                found = held.open_read(Path(row["output"]).parts[-2:])
                if found is None:
                    raise FileNotFoundError("it is not there")
                with found as fh:
                    data = fh.read(row["size"] + 1)
        except (OSError, ValueError, outdir.Changed, outdir.Unsupported) as exc:
            raise ApiError(409, scrub(f"{name} cannot be read from the output folder any more: {exc}"), "output_changed") from None
        if bulkhash.sha256(data).hexdigest() != row["sha256"]:
            raise ApiError(409, f"{name} in the output folder is not what was carved: its SHA-256 is another now", "output_changed")
        return row, data

    def issue_ticket(self, job_id: str, body: dict) -> dict:
        stored = self.stored(job_id)
        fmt = body.get("format")
        if fmt not in stored.result.formats:
            raise ApiError(400, f"format must be one of {', '.join(stored.result.formats)}", "bad_format")
        ticket = secrets.token_urlsafe(24)
        now = time.monotonic()
        with self.lock:
            self.tickets = {k: v for k, v in self.tickets.items() if v[0] > now}
            self.tickets[ticket] = (now + TICKET_SECONDS, job_id, fmt)
        return {"ticket": ticket, "expires_in": TICKET_SECONDS}

    def redeem(self, job_id: str, ticket: str, consume: bool = True) -> tuple[StoredResult, str, str]:
        with self.lock:
            grant = self.tickets.pop(ticket, None) if consume else self.tickets.get(ticket)
        if grant is None or grant[0] < time.monotonic() or grant[1] != job_id:
            raise ApiError(401, "download ticket is missing, expired, already used, or for another result", "bad_ticket")
        stored = self.stored(job_id)
        return stored, grant[2], self.filename(job_id, grant[2])

    def filename(self, job_id: str, fmt: str) -> str:
        job = self.app.jobs.get(job_id)
        parts = [job.meta.get("analysis") or "result", job.meta.get("disk") or "", job.meta.get("volume") or ""]
        return "-".join(p for p in parts if p) + "." + EXTENSIONS[fmt]

    def provenance(self, job_id: str, fmt: str, bom: bool = False) -> dict:
        """What NAME.provenance.json says of a result downloaded in `fmt`, as the CLI's OUTPUT.provenance.json does of
        an --output file (cli.provenance_of): the analysis, the volumes it read, the build, and the SHA-256 and size of
        the download, from the stored result rendered again (the same bytes a download of it gives)."""
        import hashlib

        from .. import build
        from ..case import text_of

        stored = self.stored(job_id)
        if fmt not in stored.result.formats:
            raise ApiError(400, f"format must be one of {', '.join(stored.result.formats)}", "bad_request")
        job = self.app.jobs.get(job_id)
        digest, size = hashlib.sha256(), 0
        if bom and fmt == "csv":            # the Download button's bytes, BOM first (D-1001): the hash is of those
            digest.update(CSV_BOM)
            size += len(CSV_BOM)
        for chunk in stored.result.render(fmt, stored.rows()):
            data = chunk.encode("utf-8")
            digest.update(data)
            size += len(data)
        sessions = getattr(job, "sessions", None) or []
        read_from = [{"disk": text_of(str(s.disk_name)), "volume": s.volume.label, "fs_type": s.volume.fs_type}
                     for s in sessions] or [{"disk": text_of(str(job.meta.get("disk"))), "volume": job.meta.get("volume"),
                                             "fs_type": None}]

        def utc(t):
            return None if t is None else datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds") \
                .replace("+00:00", "Z")

        return {"output": self.filename(job_id, fmt), "analysis": job.meta.get("analysis"), "format": fmt,
                "read_from": read_from, "job": {"id": job.id, "started": utc(job.started), "finished": utc(job.finished),
                                                "status": job.status, "rows": len(stored.offsets),
                                                "partial": stored.partial},
                **{key: job.meta[key] for key in ("source_failures", "source_reads") if key in job.meta},
                "written_at": utc(time.time()), "size": size, "sha256": digest.hexdigest(), "build": build.stamp()}

    def forget(self, job_ids) -> None:
        with self.lock:
            for job_id in job_ids:
                stored = self.results.pop(job_id, None)
                if stored is not None and not stored.delete():
                    # held open (a page being read, on Windows): tried again at close, and a server's leftovers are
                    # removed at the next start (clean_stale_results) if that fails too
                    self.undeleted.append(stored)

    def close(self) -> None:
        self.forget(list(self.results))
        with self.lock:
            self.undeleted = [stored for stored in self.undeleted if not stored.delete()]


def _pid_alive(pid: int) -> bool:
    """Whether a process with this id exists. Not os.kill(pid, 0) on Windows: there signal 0 is CTRL_C_EVENT, so it
    sends Ctrl+C to every process on that console (the server itself included) and fails for a missing process with
    a generic OSError rather than ProcessLookupError."""
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(0x1000, False, pid)        # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return ctypes.get_last_error() == 5                  # ERROR_ACCESS_DENIED: it exists (another user's)
        try:
            code = ctypes.c_ulong()
            ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
            return not ok or code.value == 259                   # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:                                              # it exists (perhaps another user's)
        return True
    return True


def clean_stale_results() -> None:
    """Remove result files left by servers that did not exit cleanly."""
    directory = cli.CONFIG / "gui" / "results"
    if directory.is_dir():
        for path in directory.glob("*.jsonl"):
            pid = path.name.split("-", 1)[0]
            if pid.isdigit() and int(pid) != os.getpid() and not _pid_alive(int(pid)):
                path.unlink(missing_ok=True)     # that server is gone


def docmeta_max_preview() -> int:
    from ..docmeta import MAX_PREVIEW

    return MAX_PREVIEW
