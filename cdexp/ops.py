"""The analyses behind both the CLI and the GUI, so the two give the same results in the same formats.

Each `run_*` takes a session (cli.Session, or the GUI's session over its shared disk), the options as
an argparse-style namespace, and a log function, and returns a Result: lazy rows (dicts; keys starting
with "_" are internal), a summary filled in as the rows are consumed, and one renderer per output
format. `cdexp journal --format csv` prints `result.render("csv")`; the GUI keeps the rows and saves
the same renderer's output, byte for byte. Errors are raised as SystemExit with the CLI's message.
"""

from __future__ import annotations

import argparse
import bisect
import collections
import csv
import calendar
import datetime
import dataclasses
import fnmatch
import io
import json
import os
import re
import time
import struct
import uuid
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator

from . import account, cli, neverread, private, rawread, registry
from .winpath import exists, io_path, sqlite_path

TEXT_FORMATS = ("txt",)         # those with a place for a sentence: the rows of CSV and JSON stay as they are
Renderer = Callable[[Iterable[dict], dict], Iterator[str]]


@dataclass
class Result:
    analysis: str
    columns: list[tuple[str, str]]          # (row key, label) shown in the GUI
    rows: Iterable[dict]                    # consumed once
    renderers: dict[str, Renderer]          # format -> text chunks
    summary: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)   # what the CLI logs to stderr afterwards
    account: account.Account | None = None  # of the reads the disk's source did not answer (account.analysis)

    @property
    def formats(self) -> list[str]:
        return list(self.renderers)

    def render(self, fmt: str, rows: Iterable[dict] | None = None) -> Iterator[str]:
        chunks = self.renderers[fmt](self.rows if rows is None else rows, self.summary)
        return self._whole(chunks) if fmt not in TEXT_FORMATS else self._said(chunks)

    def _whole(self, chunks: Iterator[str]) -> Iterator[str]:
        """A format for programs. One that is of the whole (journal --summary's object) does not exist when the run was
        ended early: that is the source's error."""
        try:
            yield from chunks
        except KeyError:
            if self.account is None or not self.account.stopped or self.account.first is None:
                raise
            raise self.account.first from None

    def _said(self, chunks: Iterator[str]) -> Iterator[str]:
        """A report for people with the note of what the disk's source did not give: before the rest when it is known by
        then (most read every row before they write a line), else after it. A run that was ended early never got to
        what its report says of the whole."""
        run, said, chunks = self.account, "", iter(chunks)
        while True:
            try:
                chunk = next(chunks, None)
            except KeyError:
                if run is None or not run.stopped:
                    raise
                chunk = None
            note = run.note() if run is not None else ""
            if note and (not said or chunk is None and note != said):
                yield f"{note}\n"
                said = note
            if chunk is None:
                return
            yield chunk


def public(row: dict) -> dict:
    return {k: v for k, v in row.items() if not k.startswith("_")}


# A spreadsheet (Excel, LibreOffice, Google Sheets) runs a cell that starts with one of these as a formula,
# so a file named '=HYPERLINK(...)' or '@SUM(...)' would run when the examiner opens the CSV (OWASP "CSV
# injection"). Such a text cell is written with one ' in front, which the spreadsheet shows as text. A text
# cell that already starts with ' gets one too, so the rule is reversible: drop the first ' of any cell
# that starts with one to get the exact value back. Numbers are left alone; JSON output is never changed.
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r", "'")


def _cell(value):
    # a lone "-" (a time not recorded) is no formula in any of them: left as it is
    return "'" + value if isinstance(value, str) and value.startswith(_FORMULA_START) and value != "-" else value


def uncell(value):
    """The value _cell was given, from the cell it wrote: its one added ' taken off (a name that itself starts with '
    was written with two). For a reader of cdexp's own CSV that needs the exact value: an export manifest's output
    names a file (the engineering review's D-205: an export of '-dash.txt' was reported missing)."""
    if isinstance(value, str) and value[:1] == "'" and value[1:].startswith(_FORMULA_START) and value[1:] != "-":
        return value[1:]
    return value


def _csv_line(values: list) -> str:
    buffer = io.StringIO()
    csv.writer(buffer).writerow([_cell(v) for v in values])
    return buffer.getvalue()


def _body_name(text: str) -> str:
    """The NAME field of a Sleuth Kit bodyfile line. mactime (TSK 4.x, tools/timeline/mactime.base, tm_split)
    splits each line on every '|' with no escape, then decodes %XX in every field:
        for (@fields = split(/\\|/, $line)) { s/%([A-F0-9][A-F0-9])/pack("C", hex($1))/egis; }
    So '|' is written as %7C and '%' as %25 (first, so mactime shows a name's own "%1B" as text). Control
    characters are escaped with _printable before that, never as %XX: mactime would turn %1B back into ESC
    in its own output."""
    return cli._printable(text).replace("%", "%25").replace("|", "%7C")


def _jsonl(rows, _summary):
    for row in rows:
        yield json.dumps(public(row)) + "\n"


def _require_ntfs(session, command: str) -> None:
    if session.volume.fs_type != "ntfs":
        raise SystemExit(f"{command} works on NTFS volumes only")


def _directories_under(db, root: str, columns: str = "ref, path", kind_dir: bool = True):
    where = "deleted = 0 AND ref IS NOT NULL" + (" AND kind = 'dir'" if kind_dir else "")
    if root == "/":
        return db.execute(f"SELECT {columns} FROM entries WHERE {where}").fetchall()
    like = root.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "/%"
    return db.execute(f"SELECT {columns} FROM entries WHERE {where} AND (path = ? OR path LIKE ? ESCAPE '\\')",
                      (root, like)).fetchall()


# -- journal ----------------------------------------------------------------------------------------

CORRECTED_COLUMNS = ["time_corrected", "clock_note", "time_estimated"]      # what --clock-corrected adds (clock_corrected)
JOURNAL_COLUMNS = ["usn", "time", "reasons", "file", "parent", "name", "path", "attributes", "source",
                   "security_id", "version", "renamed_from", "file_now", "took_name_of", "name_taken_by",
                   "path_before_delete", "path_now", "recycled"]
MAX_NAMED_FILES = 1_000_000     # files a journal name filter follows through their other names
MAX_PENDING_RENAMES = 100_000   # RENAME_OLD_NAME records held until their RENAME_NEW_NAME
MAX_REPLACEMENTS = 100_000      # names given up, and replacements found, held by journal's first pass


LIFECYCLE_COLUMNS = ["file", "path", "names", "name_times", "first", "last", "created", "deleted", "deleted_as",
                     "records", "closes", "reasons", "took_name_of", "name_taken_by", "file_now", "hard_links", "names_outside_bin",
                     "wipe_renames", "overwritten_before_delete", "path_before_delete", "path_now"]
WIPE_RENAMES, WIPE_SECONDS = 5, 2       # renames one after another, each at most this long after the one before
# The names browsers give a download while it is under way (Chromium's, Firefox's, Internet Explorer's and old Edge's,
# Safari's): a file deleted under one is a download given up or failed, or its placeholder, not one the user deleted
DOWNLOAD_SUFFIXES = {".crdownload": "Chromium (Chrome, Edge, Brave, Opera, Vivaldi)", ".part": "Firefox",
                     ".partial": "Internet Explorer and the old Edge", ".download": "Safari"}
MAX_LIFECYCLES = 1_000_000          # files held for journal --lifecycles; past it, the rest are counted
REPLACE_SECONDS = 60                # a name taken by another file this soon after it was given up: a replacement
MAX_OTHER_NAMES = 16                # names outside the bin kept for one recycled file
# A Recycle Bin at a volume's root: Vista and later ($Recycle.Bin), NT to XP (RECYCLER), Windows 9x (RECYCLED)
RECYCLE_BIN = re.compile(r"/(?:\$recycle\.bin|recycler|recycled)/", re.IGNORECASE)


def lifecycle_reasons(names) -> set[str]:
    """--lifecycle-reason names (any case, a USN_REASON_ prefix or not, comma-joined or not) as the journal writes them;
    ValueError for an unknown one."""
    from . import journal

    journal.reason_mask(list(names))           # refuses an unknown name
    return {part.strip().upper().removeprefix("USN_REASON_") for name in names
            for part in name.replace("|", ",").split(",") if part.strip()}


# -- index-slack ------------------------------------------------------------------------------------

SLACK_COLUMNS = ["path", "status", "now", "file", "created", "modified", "changed", "accessed", "size", "allocated",
                 "namespace", "directory_ref", "vcn", "offset", "free_block", "copies"]
NAMESPACES = {0: "POSIX", 1: "WIN32", 2: "DOS", 3: "WIN32_AND_DOS"}


MLOG_COLUMNS = ["lsn", "action", "path", "old_path", "file", "kind", "size", "created", "modified", "changed",
                "accessed", "opcodes", "in_checkpoint"]


# -- fat-orphans ------------------------------------------------------------------------------------

ORPHAN_COLUMNS = ["directory", "parent", "name", "path", "kind", "size", "file_type", "type_mismatch", "sha256", "end_check",
                  "first_cluster", "data_offset", "data_runs", "unread_bytes", "contents", "name_from", "created", "modified", "accessed",
                  "entry_offset"]


# -- recycle-bin -----------------------------------------------------------------------------------------

RECYCLE_COLUMNS = ["original_path", "deleted", "size", "format", "user", "record", "drive", "purged", "removed",
                   "removed_how", "contents", "contents_kind", "contents_type", "contents_type_mismatch",
                   "contents_sha256", "contents_read_from", "members", "members_total", "folder_was_empty", "other_names",
                   "record_file", "record_file_deleted", "note"]
MAX_BIN_MEMBERS = 100           # a recycled folder's files given in its row (members_total counts them all)
MAX_BIN_NAMES = 1_000_000        # Recycle Bin contents names (and renames out of the bin) the journal pass keeps
MAX_SHADOW_LOOKUPS = 16          # shadow copies searched for an item that is not on the volume
MAX_SHADOW_RECORDS = 10_000      # record files read from shadow copies' Recycle Bins
MAX_SHADOW_RECORD_BYTES = 256 << 20   # and their bytes, in all


OTHER_NAMES_SAID = 3     # a recycled file's other names said in its note (all in other_names)


# -- evtx ------------------------------------------------------------------------------------------------

EVTX_COLUMNS = ["file", "record", "time_created", "event_id", "level", "provider", "channel", "computer", "user_sid",
                "data", "decoded", "account", "logon_type", "logon_address", "linked_logon", "chunk",
                "recovered", "header_time"]
EVTX_DEFAULT = "/Windows/System32/winevt/Logs"
DHCP_ADAPTER_WINDOW_NS = 300 * 1_000_000_000   # a Tcpip 4201 this long before a Dhcp 1007 is offered as its adapter
MAX_ADAPTERS_KEPT = 16


EVT_DEFAULT = "/Windows/System32/config"        # Windows NT to XP and Server 2003 keep .evt logs with the hives


MAX_EVENT_PAIRS = 100_000       # (provider, event ID) pairs counted for evtx's summary
CLEARING_PROVIDERS = {"microsoft-windows-eventlog", "eventlog"}   # the providers whose 104 and 1102 are log clearings
MAX_SORTED_EVENTS = 1_000_000   # records held to sort by time; past it they are given in record order
MAX_SORTED_BYTES = 512 << 20     # and bytes of them (a record's data can be 64 KiB)


EVTX_CHUNK_SIGNATURE = "456c6643686e6b00"      # "ElfChnk\0", in hex for freesearch


EVTX_RANGE_COLUMNS = ["file", "format", "oldest_record", "oldest_written", "newest_record", "newest_written",
                      "chunks", "chunks_with_records", "header_chunks", "next_record", "dirty", "read", "doubt",
                      "note"]


def evtx_pairs(items) -> set[tuple[str, int]]:
    """`--event PROVIDER:ID` pairs as (provider in lower case, event ID): a record must match one pair whole (the MCP
    server's round r1203: by ID alone, Defender's 20001 and 20003 came with other providers' events of those IDs).
    The ID is after the last colon, so a provider name may hold one. ValueError for one that is not PROVIDER:ID."""
    pairs = set()
    for item in items or []:
        provider, colon, number = str(item).rpartition(":")
        if not colon or not provider.strip() or not number.strip().isdigit():
            raise ValueError(f"{item!r} is not PROVIDER:ID (e.g. Microsoft-Windows-Windows Defender:1116)")
        pairs.add((provider.strip().lower(), int(number)))
    return pairs


# -- pcap --------------------------------------------------------------------------------------------------

PCAP_COLUMNS = ["file", "kind", "first", "last", "protocol", "source", "source_port", "destination",
                "destination_port", "packets", "bytes", "name", "detail", "source_mac", "destination_mac",
                "user_agents", "http", "request", "status", "local_side", "local_from", "mac_known_as"]
MAX_SNIFFED = 2000              # files with no extension whose first bytes are checked for a capture's signature
PCAP_SUFFIXES = (".pcap", ".pcapng", ".cap", ".dmp")     # .cap and .dmp only when their header says so
MAX_PCAP_FILES = 1000


MAX_LOGGED_ADDRESSES = 64      # this machine's addresses pcap keeps from the System log
MAX_LOGGED_TIMES = 4096        # and their times, in all


MAX_PCAP_AGENTS = 50            # distinct User-Agents in pcap's summary, by conversations that sent each


# -- browser-history -------------------------------------------------------------------------------------

_MSHIST_DATES = re.compile(r"(?i)MSHist01(\d{8})(\d{8})\b")   # an MSHist container's days: from, to (not held)
IE_SAME_VISIT_NS = 1_000_000_000     # copies of one IE visit in History.IE5's files: their times this close
BROWSER_COLUMNS = ["browser", "user", "profile", "database", "kind", "time", "url", "host", "title", "search_terms",
                   "search_engine", "search_from", "visit_count", "typed", "transition", "visit_id", "from_visit", "download_path", "received_bytes",
                   "total_bytes", "state", "end_time", "referrer", "mime_type", "same_as", "times_seen", "last_time",
                   "search_url_count", "search_copies", "url_accounts", "url_kind", "ai_service", "older_copy", "driven_by", "visit_source", "from_device", "conversation", "copied_by",
                   "seconds_open", "seconds_viewed", "key_presses", "seconds_typing", "seconds_scrolling", "in_history"]
MAX_ACCOUNTS_COUNTED = 1000          # accounts URLs name, in the summary


HISTORY_REACH_NS = 86_400 * 1_000_000_000   # a zone the System log names covers a day either side of its events


# -- exif ------------------------------------------------------------------------------------------------

EXIF_COLUMNS = ["file", "deleted", "media", "make", "model", "software", "datetime_original", "datetime_digitized", "datetime",
                "latitude", "longitude", "altitude", "gps_time", "map_datum", "gps_edit_signs", "orientation", "width",
                "height", "duration", "note", "latitude_dms", "longitude_dms", "copied", "copied_basis"]
OTHER_VIDEO = ("avi", "mkv", "wmv", "asf", "mpg", "mpeg", "m2v", "vob", "flv", "webm", "ogv", "mts", "m2ts", "ts",
               "divx", "rm", "rmvb")    # video exif does not read: named, not read


# -- zipscan ---------------------------------------------------------------------------------------------

ZIPSCAN_OVERLAP = 136 << 10      # a record's most: a 46-byte header, a name and an extra field of 64 KiB each


# -- logins ----------------------------------------------------------------------------------------------

MAX_ADDRESS_ROWS = 200_000      # rows text-logs --address holds back to give in time order
MAX_DELETED_PATHS = 1_000_000    # paths ext-deleted keeps to tell one deleted more than once
MAX_DELETED_PATH_CHARS = 128 << 20   # ... and the characters in them, as a crafted path can be long
MAX_ADDRESS_CHARS = 128 << 20    # ... and the characters in them, as one line can be long
MAX_FAILED_PAIRS = 100_000      # (user, host) pairs `logins` counts btmp's failed logins for
LOGIN_COLUMNS = ["file", "record", "type", "event", "time", "user", "uid", "line", "host", "address", "id", "pid",
                 "session", "exit", "service", "note"]
# What a record is, in words (the MCP server's round r1204: btmp's failed logins typed LOGIN_PROCESS, as sshd writes
# them, read as something else): a btmp record is a failed login whatever type its writer gave it; the rest by type
LOGIN_EVENTS = {"USER_PROCESS": "login", "DEAD_PROCESS": "logout (the session's end)",
                "LOGIN_PROCESS": "a login prompt, or a login under way", "INIT_PROCESS": "a process init started",
                "BOOT_TIME": "boot", "RUN_LVL": "run level change (a shutdown or a boot's)",
                "NEW_TIME": "clock set: the new time", "OLD_TIME": "clock set: the old time", "ACCOUNTING": "accounting",
                "EMPTY": "an empty slot", "LASTLOG": "the user's last login"}
DOC_META_COLUMNS = ["file", "deleted", "format", "title", "subject", "author", "last_saved_by", "created", "last_saved",
                    "last_printed", "editing_time", "revision", "application", "producer", "company", "manager",
                    "template",
                    "pages", "words", "characters", "slides", "comments", "keywords", "category", "text_preview",
                    "note", "recovery"]
DOC_EXTENSIONS = ("doc", "dot", "xls", "xlt", "ppt", "pot", "pps", "msg", "vsd", "pub", "docx", "docm", "dotx", "dotm",
                  "xlsx", "xlsm", "xltx", "xltm", "pptx", "pptm", "potx", "potm", "ppsx", "ppsm", "pdf")


MAX_RECOVERED_CHECKS = 20_000   # recovered files whose first bytes doc-meta reads for a document's


MAX_RECOVERED_NAMED = 50       # recovered files looked at and left out, named in a note (the rest counted)


def _recovery_caution(source: str, row: dict) -> str | None:
    """What the recovery a document comes from says of its contents, in that analysis's own words: ext-deleted's
    `recovery`, else `contents`, with fat-orphans' `end_check`; and the bytes the image never had."""
    said = [row.get("recovery") if source == "ext-deleted" else row.get("contents"), row.get("end_check")]
    if row.get("runs_complete") is False:
        said.append("its data runs do not cover the whole file")
    if row.get("unread_bytes"):
        said.append(f"{row['unread_bytes']} of its bytes lie in sectors the image's acquisition could not read (zeros "
                    f"in the image)")
    return "; ".join(filter(None, said)) or None


def recovered_documents(session, opts, log) -> dict:
    """{"items": [...], "notes": [...]}: the documents the volume's own recovery finds (fat-orphans on FAT, udf-history on
    UDF, ext-deleted on ext), each a file whose first bytes are an OLE file's, a zip's or a PDF's, read from its data
    runs (volume byte ranges) through the volume, with what that recovery says of its contents (`recovery`)."""
    import argparse

    from . import docmeta, filetype

    fs_type = session.volume.fs_type
    runner = {"fat": ("fat-orphans", run_fat_orphans),
              "udf": ("udf-history", run_udf_history), "ext": ("ext-deleted", run_ext_deleted)}.get(fs_type)
    if runner is None:
        return {"items": [], "notes": [f"--recovered reads what fat-orphans, udf-history and ext-deleted recover (FAT, "
                                       f"UDF, ext); on {fs_type} deleted documents are in the index already"]}
    source, run = runner
    log(f"recovering deleted files with {source}")
    result = run(session, argparse.Namespace(no_hash=True, extract=None), log)
    wanted = [p.rstrip("/").lower() + "/" for p in (opts.path or [])]
    from .bounded import Capped

    items, checked, capped = [], 0, False
    # looked at and left out: not a document by its first bytes, or its runs not read; named, so "N looked at"
    # against fewer rows is accounted for (the MCP server's round r1221: "18 looked at", 17 rows, the 18th
    # desktop.ini named nowhere)
    not_documents, unread = Capped(MAX_RECOVERED_NAMED), Capped(MAX_RECOVERED_NAMED)
    fh = session.volume.fh
    for row in result.rows:
        runs_text = row.get("data_runs")
        # ext4 clears a deleted inode's size with its blocks: the size its runs are of is then the journal's copy's
        size = row.get("size") or row.get("earlier_size")
        if not runs_text or not size:
            continue
        if source == "ext-deleted":
            name = row.get("likely_name") or f"(inode {row['inode']})"
            path = f"{(row.get('parent_dir') or '(folder unknown)').rstrip('/')}/{name}"
        else:
            path = row.get("path") or row.get("name") or "(no name)"
        if wanted and not any(path.lower().startswith(w) or path.lower() + "/" == w for w in wanted):
            continue
        if checked >= MAX_RECOVERED_CHECKS:
            capped = True
            break
        checked += 1
        try:
            if row.get("data_map"):   # each run at its place in the file: a hole ends what is read, not shifts it
                runs, at = [], 0
                for part in row["data_map"].split(";"):
                    start, rest = part.split("@")
                    offset, length = rest.split("+")
                    if int(start) != at:
                        runs.append((None, 0))
                        break
                    runs.append((int(offset), int(length)))
                    at += int(length)
            else:
                runs = [(int(a), int(b)) for a, b in (part.split("+") for part in runs_text.split(";"))]
        except ValueError:
            unread.add(path)
            continue
        read, _ = filetype.runs_reader(fh, runs, size)
        said = _recovery_caution(source, row)
        try:
            head = read(0, 8)
        except Exception:
            unread.add(path)
            continue
        if not docmeta.is_document_start(head):
            not_documents.add(path)
            continue
        if size > docmeta.MAX_FILE:
            items.append({"path": path, "source": source, "runs_text": runs_text, "recovery": said, "size": size,
                          "read": lambda size=size: (_ for _ in ()).throw(
                              ValueError(f"{size} bytes, larger than {docmeta.MAX_FILE}"))})
            continue
        items.append({"path": path, "source": source, "runs_text": runs_text, "recovery": said, "size": size,
                      "read": lambda read=read, size=size: read(0, size)})
    notes = [f"more than {MAX_RECOVERED_CHECKS} recovered files: the rest were not looked at"] if capped else []
    if len(not_documents) or not_documents.dropped:
        notes.append(f"{len(not_documents) + not_documents.dropped} recovered file(s) looked at are not documents by "
                     f"their first bytes: " + not_documents.said(show=cli._printable))
    if len(unread) or unread.dropped:
        notes.append(f"{len(unread) + unread.dropped} recovered file(s) looked at could not be read from their data "
                     f"runs: " + unread.said(show=cli._printable))
    return {"items": items, "notes": notes, "source": source, "checked": checked,
            "not_documents": len(not_documents) + not_documents.dropped, "unread": len(unread) + unread.dropped,
            "capped": bool(capped)}


SEARCH_INDEX_COLUMNS = ["database", "doc_id", "store", "path", "url", "item_type", "size", "created", "modified",
                        "accessed", "indexed", "owner", "subject", "from", "to", "cc", "sent", "received", "attachments",
                        "ie_title", "ie_visit_count", "deleted", "text_length", "text_preview", "text", "on_volume"]
MAX_UNPLACED_ROWS = 1000        # search-index rows held while their drive letter is not yet known to be this volume


TASK_COLUMNS = ["path", "hidden", "xml_changed", "enabled", "hidden_setting", "author", "registration_date", "stored",
                "last_run", "last_result", "user", "run_level", "triggers", "actions", "tree_written", "xml_file",
                "guid", "software_hive", "note"]


UNIFIED_LOG_COLUMNS = ["time", "kind", "level", "process", "pid", "euid", "subsystem", "category", "message", "sender",
                       "thread", "activity", "parent", "signpost_name", "signpost_type", "signpost_scope",
                       "signpost_id", "format", "boot", "file"]
UNIFIED_LOG_FOLDERS = ("Persist", "Special", "Signpost", "HighVolume")


QUARANTINE_COLUMNS = ["kind", "user", "path", "quarantined", "agent", "flags", "event", "where_froms", "downloaded",
                      "event_time", "event_agent", "data_url", "origin_url", "origin_title", "sender", "type",
                      "created", "size", "note"]


BIOME_COLUMNS = ["stream", "owner", "time", "end", "app", "event", "detail", "state", "written", "crc_ok", "record",
                 "segment", "tombstone", "device", "fields"]


XFS_DELETED_COLUMNS = ["inode", "names", "deleted", "modified", "accessed", "created", "blocks", "size_up_to",
                       "extents", "blocks_state", "file_type", "blocks_sha256", "note", "generation"]
XFS_HASH_MAX = 256 << 20


def xfs_file_bytes(fh, geo, extents, offset: int, length: int) -> bytes:
    """A deleted XFS file's bytes by file offset: each extent (file block, volume block, count, unwritten) at its own
    file block, holes and unwritten extents as zeros (as the file reads). Joined end to end, an extent past a hole
    came out at the wrong place or not at all, and blocks_sha256 was of other bytes than its extents hold (the
    engineering review's D-714)."""
    out = bytearray(length)
    for file_block, fsb, count, unwritten in extents:
        start, end = file_block * geo.block_size, (file_block + count) * geo.block_size
        if unwritten or end <= offset or start >= offset + length:
            continue
        lo, hi = max(offset, start), min(offset + length, end)
        fh.seek(geo.fsb_to_byte(fsb) + lo - start)
        chunk = fh.read(hi - lo)
        out[lo - offset:lo - offset + len(chunk)] = chunk
    return bytes(out)


XFS_LOG_COLUMNS = ["lsn", "state", "transaction", "item", "inode", "kind", "mode", "size", "links", "generation",
                   "modified", "accessed", "changed", "created", "extents", "link", "block", "directory", "entries",
                   "entries_json", "names", "inode_now", "blocks_state", "sha256", "extents_from", "attributes",
                   "attributes_json", "attributes_from"]


# a v5 directory entry's file type -> the mode bits of that type, and its name
XFS_FTYPE_MODES = {1: 0o100000, 2: 0o040000, 3: 0o020000, 4: 0o060000, 5: 0o010000, 6: 0o140000, 7: 0o120000}
XFS_FTYPE_NAMES = {1: "file", 2: "folder", 3: "character device", 4: "block device", 5: "FIFO", 6: "socket",
                   7: "symbolic link"}


XFS_ATTRIBUTE_BYTES = 1 << 20     # attribute values given whole in one row's attributes_json (past it, value null)


GREP_COLUMNS = ["path", "offset", "pattern", "encoding", "context", "size", "deleted", "ref", "note"]
GREP_MAX_SIZE = 256 << 20


YARA_COLUMNS = ["path", "rule", "namespace", "tags", "meta", "count", "matches", "matches_json", "size", "deleted",
                "sha256", "ref", "note"]
YARA_MAX_SIZE = 256 << 20


SPOTLIGHT_COLUMNS = ["scope", "path", "name", "on_volume", "id", "parent_id", "kind", "content_type", "app", "url",
                     "created", "modified", "added", "last_used", "use_count", "used_dates", "downloaded",
                     "where_froms", "size", "owner_uid", "updated", "store", "copy", "note", "attributes"]
_VOLUME_STORE = re.compile(r"^(?:/System/Volumes/Data)?/\.Spotlight-V100/Store-V2/[^/]+$")


DS_STORE_COLUMNS = ["folder", "name", "in_folder", "state", "modified", "physical_size", "logical_size",
                    "icon_location", "comment", "put_back_name", "put_back_folder", "other", "source",
                    "source_modified", "note"]
DS_STORE_RECORD_COLUMNS = ["folder", "name", "in_folder", "state", "code", "meaning", "type", "value", "offset",
                           "source", "source_modified"]


RECENT_COLUMNS = ["user", "list", "position", "name", "target", "url", "target_created", "volume_name", "volume_uuid",
                  "file_id", "hidden", "pinned", "list_modified", "source", "note"]


INSTALLS_COLUMNS = ["time", "kind", "name", "version", "process", "content_type", "packages", "package_file", "prefix",
                    "token", "paths", "path", "note"]
INSTALL_FILES_COLUMNS = ["package", "path", "kind", "mode", "uid", "gid", "size", "mtime", "checksum", "link",
                         "on_volume", "differences", "bom"]


PERSISTENCE_COLUMNS = ["kind", "scope", "user", "label", "program", "run_at_load", "keep_alive", "schedule", "disabled",
                       "btm_user", "btm_state", "btm_type", "btm_flags", "developer", "team_id", "btm_name",
                       "executable", "last_used", "requirement", "path", "created", "modified", "changed", "note",
                       # of Windows alone (winpersist.py)
                       "registry_key", "value", "key_written", "library", "target", "target_state", "windows_value"]


FSEVENTS_COLUMNS = ["event_id", "path", "flags", "kind", "node", "rename_pair", "previous_page_written",
                    "page_written", "page_file", "flags_hex", "version"]


TCC_COLUMNS = ["database", "scope", "user", "table", "service", "what", "client", "client_type", "access", "reason",
               "last_modified", "last_reminded", "expired_at", "indirect_object", "requirement", "policy",
               "auth_version", "flags"]


SRUM_COLUMNS = ["database", "table", "time", "app", "app_kind", "user", "bytes_sent", "bytes_received", "interface",
                "profile_id", "connected_seconds", "connected_since", "foreground_cycles", "background_cycles",
                "foreground_bytes_read", "foreground_bytes_written", "background_bytes_read",
                "background_bytes_written"]


TEXT_LOG_COLUMNS = ["file", "line", "time", "time_local", "time_from", "time_after", "time_before", "year_from", "kind",
                    "host",
                    "program", "pid", "address", "user", "request", "status", "size", "referrer", "agent", "message",
                    "repeated", "collapsed", "last_time", "note"]


TEXT_LOG_NAMES = __import__("re").compile(r"(?i)^(?:auth\.log|syslog|messages|secure|kern\.log|mail\.log|mail\.err|"
                                          r"daemon\.log|cron|user\.log|.*access\.log|.*error\.log|access_log|"
                                          r"error_log)(?:[.-]\d+(?:\.gz)?|\.gz|-\d{8}(?:\.gz)?)?$")
TEXT_LOG_FOLDERS = ("/var/log", "/var/log/apache2", "/var/log/httpd", "/var/log/nginx")
MAX_MIRC_LOGS = 10_000          # mIRC log files read with no PATH, at most


MAX_GREP = 500


SYSTEMD_JOURNAL_COLUMNS = ["file", "offset", "sequence", "time", "monotonic", "boot_id", "source_time", "host", "unit",
                           "user_unit", "about_unit", "transport", "identifier", "command", "pid", "uid", "priority",
                           "level", "message", "listed", "fields", "note"]
# journald's folders: a machine's (or MACHINE.NAMESPACE, or remote), and the file names it gives
SYSTEMD_JOURNAL_FILES = __import__("re").compile(r"^/(?:var|run)/log/journal/(?:[^/]+/)?[^/]+\.journal~?$")
SYSTEMD_ABOUT_UNIT = ("UNIT", "USER_UNIT", "OBJECT_SYSTEMD_UNIT", "OBJECT_SYSTEMD_USER_UNIT", "COREDUMP_UNIT",
                      "COREDUMP_USER_UNIT")         # the unit a message is about, by systemd or another sender
SYSTEMD_UNIT_FIELDS = ("_SYSTEMD_UNIT", "_SYSTEMD_USER_UNIT", *SYSTEMD_ABOUT_UNIT)
SYSLOG_LEVELS = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")
MAX_JOURNAL_FILES_TOLD = 1000       # journal files described one by one in the summary


MAX_MIRC_SESSIONS = 2000      # mIRC sessions summed up in a logs result's summary
MIRC_TOP_SPEAKERS = 10


# the client port of a connection ("from 10.0.0.5 port 51234"), the one number --collapse masks when it compares
# two messages: any other number may be evidence (uid=0 against uid=1000, a status, a count), so it is never masked
# (the commit security review of 4b189472: every free-standing number was, after '=' included)
COLLAPSE_NUMBER = __import__("re").compile(r"(?<=\bport )\d{1,5}\b")
MAX_COLLAPSED_PORTS = 50


MAX_TEXT_GROUPS = 100_000      # distinct messages --group keeps; lines past them are given as they are, counted


LOGIN_FOLDERS = ("/var/log",)
LOGIN_DEFAULT = ("/var/run/utmp", "/run/utmp", "/var/log/lastlog", "/var/lib/lastlog/lastlog2.db")


BURN_COLUMNS = ["session", "started", "ended", "staging_files", "folder", "burn_numbers", "queued_files", "queued_detail",
                "in_folder_at_start", "drive_events", "note"]
MAX_BURN_AT_START = 200         # items a Burn folder held when a burn began, listed per burn
# Windows' Burn folder, "Files Ready to Be Written to the Disc": what a user queues for a disc, deleted once written
BURN_QUEUE = __import__("re").compile(r"(?i)/(?:appdata/local/microsoft/windows/burn/burn"
                                      r"|local settings/application data/microsoft/cd burning)/(.+)$")
BURN_STAGING = __import__("re").compile(r"(?i)^(DAT|FIL|POST)(\d{5})\.tmp$")
BURN_GAP_SECONDS = 120          # staging files this close together belong to one burn
MAX_BURN_QUEUED = 100_000       # deletions from Burn folders kept


# -- prefetch --------------------------------------------------------------------------------------------

PREFETCH_NO_CREATED = ("the prefetch file gives no usable creation time for this volume (zero, or out of range), so "
                       "it is not dated here; match its serial against `usb`'s and `lnk`'s volume serials to find "
                       "which volume it was")
PREFETCH_CANDIDATES = 5         # files of an executable's name on the volume, when its prefetch file holds no path
PREFETCH_COLUMNS = ["executable", "executable_path", "executable_volume", "executable_volume_serial",
                    "executable_relative", "executable_on_this_volume", "executable_path_here",
                    "executable_candidates_here", "prefetch_hash", "version", "run_count", "last_run", "run_times",
                    "volumes", "loaded_only_here", "files", "files_total", "files_matching", "file", "compressed",
                    "note"]
PREFETCH_LIST_COLUMNS = ["executable", "prefetch_hash", "file", "size", "file_created", "file_modified", "run_count",
                         "last_run", "note"]
PREFETCH_ONLY_HERE = 20     # files of loaded_only_here given at most
PREFETCH_DEFAULT = "/Windows/Prefetch"


# -- execution -------------------------------------------------------------------------------------------

EXECUTION_COLUMNS = ["source", "path", "time", "time_is", "run_count", "focus_count", "focus_time_ms", "position",
                     "sha1", "size", "link_date", "user", "artifact", "key", "note"]
EXECUTION_SOURCES = ("userassist", "shimcache", "amcache", "bam", "recentfilecache")


MAX_RAN_NOT_INSTALLED = 200     # programs launched lists as ran with no Uninstall key matching
LAUNCHED_COLUMNS = ["program", "ran", "last_run", "last_run_from", "prefetch_runs", "prefetch_files", "prefetch_first",
                    "userassist_runs", "bam_last", "users", "shimcache", "amcache", "jump_list", "uninstall_entry",
                    "uninstall_match", "store_package", "sources", "paths", "folders", "per_path", "note"]
# Windows' known folders as UserAssist writes them, for matching a program's path to an Uninstall key's folder
KNOWN_FOLDERS = {"{6d809377-6af0-444b-8957-a3773f02200e}": "c:\\program files",
                 "{7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e}": "c:\\program files (x86)",
                 "{1ac14e77-02e7-4e5d-b744-2eb1ae5198b7}": "c:\\windows\\system32",
                 "{f38bf404-1d43-42f2-9305-67de0b28fc23}": "c:\\windows"}


# What an Uninstall key's InstallLocation may claim as one program's own folder: one level below a known program root
# or deeper, or two levels below a drive's root outside the system's folders. An allowlist: InstallLocation is
# anyone's to write, and a list of shared folders to refuse was never complete (the commit security reviews of
# 3193e1d3 to f82870af: a drive's root, Windows, profiles, AppData, ProgramData, device forms each claimed programs)
PROGRAM_FOLDER = re.compile(
    r"\\(?:program files(?: \(x86\))?\\(?!common files(?:\\|$))|users\\[^\\]+\\appdata\\local\\programs\\)[^\\]+(?:\\.+)?"
    r"|\\(?!(?:windows(?:\.old)?|users|programdata|program files(?: \(x86\))?|documents and settings|temp|perflogs|"
    r"recovery|system volume information|\$recycle\.bin|onedrive)(?:\\|$))[^\\]+\\[^\\]+(?:\\.+)?")
# the folders programs are installed to as a rule; one elsewhere (a drive's other folders) is matched as an inference
STANDARD_PROGRAM_FOLDER = re.compile(
    r"\\(?:program files(?: \(x86\))?\\(?!common files(?:\\|$))|users\\[^\\]+\\appdata\\local\\programs\\)[^\\]+(?:\\.+)?")
# a file an uninstall command or icon names, by its drive's path, quoted or not (C:\\PROGRA~1\\Agent\\UNWISE.EXE
# C:\\PROGRA~1\\Agent\\INSTALL.LOG); no colon inside, so a search never passes the next drive
COMMAND_FILE = re.compile(r"[a-z]:\\[^\"<>|?*:]*?\.(?:exe|com|dll|ini|log|ico|msi|dat|bat|cmd)(?=$|[\s\",])", re.IGNORECASE | re.ASCII)
MAX_UNINSTALL_COMMAND = 4096    # characters of one looked at
DEVICE_PREFIX = re.compile(r"^\\(?:device\\harddiskvolume\d+|volume\{[0-9a-f-]+\})(?=\\|$)")


MAX_LAUNCHED_PATHS = 8          # paths listed for one program


LAUNCHED_SHARES = (58, 15, 13, 14)     # each source's share of launched's time, per cent (the W10 image, measured)


# -- lnk, jumplists, shellbags -----------------------------------------------------------------------------------

LINK_COLUMNS = ["target_path", "arguments", "working_dir", "target_created", "target_modified", "target_accessed",
                "target_size", "drive_type", "volume_serial", "volume_label", "network_share", "machine_id",
                "droid_mac", "description", "relative_path", "id_list_path"]
LNK_COLUMNS = ["lnk", "user", "deleted", "lnk_created", "lnk_modified", "lnk_accessed"] + LINK_COLUMNS \
    + ["usb_volume", "usb_pairing", "note"]
JUMPLIST_COLUMNS = ["jumplist", "user", "app_id", "application", "kind", "stream", "entry", "mru_position",
                    "last_access", "pinned", "access_count", "netbios_name", "destlist_path"] + LINK_COLUMNS \
    + ["times", "usb_volume", "usb_pairing", "note"]
SHELLBAG_COLUMNS = ["hive", "user", "key", "slot", "mru_position", "path", "item_type", "key_written",
                    "folder_written", "item_modified", "item_created", "item_accessed", "mft_entry", "mft_sequence",
                    "device", "note"]


def _ns_text(ns):
    return cli._time_full(ns) if ns is not None else None


def _artifact_files(session, opts, default, wanted) -> tuple[dict, list]:
    """{(path, deleted): index row} of the files named in opts.path (for a folder, every file under it whose name
    `wanted` accepts), or with no path every file whose path matches `default` (a regex), live and deleted; and the
    paths not found."""
    index = session.index
    found, missing = {}, []
    if not opts.path:
        for row in index.db.execute("SELECT * FROM entries WHERE kind = 'file' ORDER BY path, deleted"):
            if default.match(row["path"]):
                found.setdefault((row["path"], row["deleted"]), row)
        return found, missing
    for path in opts.path:
        entries = index.lookup_all(path, case_insensitive=session.case_insensitive)
        if not entries:
            missing.append(path)
            continue
        entry = entries[0]          # a live entry before a deleted one at the same path
        if entry["kind"] == "dir":
            for row in index.walk(entry["path"]):
                if row["kind"] == "file" and wanted(row["name"]):
                    found.setdefault((row["path"], row["deleted"]), row)
        elif entry["kind"] == "file":
            found.setdefault((entry["path"], entry["deleted"]), entry)
        else:
            missing.append(path)
    return found, missing


def not_read_paths(session, missing: list) -> list[str]:
    """A note for each path given that gave nothing to read: not on the volume, or a symbolic link (or a device, a
    socket), which is not followed. Such a path was passed by with no word, and the other paths' rows hid it (the MCP
    server's session, 2026-12-23)."""
    from . import norows

    notes, below = [], None
    for path in missing:
        found = session.index.lookup_all(path, case_insensitive=session.case_insensitive)
        shown = cli._printable(path)
        if not found:
            below = norows.systems_below(session.index) if below is None else below
            here = norows.here_below(session.index, path, below)
            notes.append(f"not found: {shown}" if here is None else
                         f"not read: {shown} is not at the root of the volume, and {cli._printable(here)} is here, of a system in a folder: "
                         f"give that path")
        elif found[0]["kind"] == "symlink":
            link = found[0]["link"]
            notes.append(f"not read: {shown} is a symbolic link" + (f" to {cli._printable(link)}" if link else "")
                         + ", which is not followed: give the path it leads to")
        elif found[0]["kind"] == "file":
            notes.append(f"not read: {shown} is a deleted file: only live ones are read here")
        else:
            notes.append(f"not read: {shown} is neither a file nor a folder")
    return notes


FORTE_COLUMNS = ["folder", "kind", "group", "subscribed", "store", "articles", "name", "address", "server",
                 "subject", "date", "message_id", "newsgroups", "newsreader", "body", "from_this_account", "note"]
MAX_FORTE_FILE = 256 << 20          # bytes of one of Agent's files read
MAX_FORTE_ARTICLES = 1_000_000      # articles given from one Data folder


def _read_capped(session, row, limit) -> bytes:
    from . import files

    if (row["size"] or 0) > limit:
        raise ValueError(f"{row['size']} bytes, larger than {limit}")
    return b"".join(files.stream(session.volume, session.disk, row))[:limit]


def _table_csv(result) -> None:
    """Let a result that has other formats be written as CSV too: its columns, a row of names first. Last of its
    formats, as the first is what the GUI offers first. None is an empty cell."""
    def as_csv(rows, _summary):
        keys = [key for key, _ in result.columns]
        yield _csv_line(keys)
        for row in rows:
            yield _csv_line(["" if row.get(key) is None else row[key] for key in keys])

    result.renderers["csv"] = as_csv


def _simple_result(kind, columns, rows) -> Result:
    def as_csv(rows, _summary):
        yield _csv_line(columns)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in columns])

    result = Result(kind, [(c, c.replace("_", " ")) for c in columns], [], {})
    result.rows = rows(result)
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


MAIL_COLUMNS = ["store", "store_index", "user", "deleted", "folder", "orphan", "orphan_basis", "kind", "newsgroups", "subject", "sender", "from", "sender_address", "to", "cc", "date",
                "recipients", "delivered", "submitted", "created", "modified", "conversation_topic", "attachments",
                "attachment_count", "attachment_sha256", "attachment_mentioned", "attachments_removed", "mime_parts", "body_format", "body_length", "body_preview", "identifier", "file_ref", "message_id",
                "from_owner", "filled_from_index", "note", "body", "cut_short"]
SENT_FOLDERS = {"sent items", "sent", "sent mail", "sent messages", "outbox"}
# mail other programs keep, which mail does not read: (what, SQL LIKE patterns on the name)
UNREAD_MAIL = [("Outlook for Mac (.olk14Message, .olk15Message)", ("%.olk14message", "%.olk15message")),
               ("Lotus Notes databases (.nsf)", ("%.nsf",)),
               (".mbx files that do not begin as an mbox (Outlook Express 4 kept its mail in such)", ("%.mbx",))]
_ADDRESS = __import__("re").compile(r"<([^<>@\s]+@[^<>@\s]+)>|([^\s<>,;\"@]+@[^\s<>,;\"@]+)")
MAX_ADDRESS_TEXT = 1024         # a From header searched for an address, at most: the evidence's text, and a search
                                # that fails at every start is quadratic in its length (the commit security review)


def _mail_address(m) -> str | None:
    """A message's sender's address, casefolded: its own, else the one in its From header."""
    if m.get("sender_address") and "@" in m["sender_address"]:
        return m["sender_address"].strip().casefold()
    if m.get("sender_address") == "":           # mbox.py has looked, in the header as it is stored
        return None
    text = (m.get("header_from") or "")[:MAX_ADDRESS_TEXT]
    found = _ADDRESS.search(text) if "@" in text else None
    return (found[1] or found[2]).casefold() if found else None


OE_ACCOUNTS = "Software\\Microsoft\\Internet Account Manager\\Accounts"
OE_ADDRESS_VALUES = ("SMTP Email Address", "NNTP Email Address")
MAX_OE_ACCOUNTS = 200


def _store_owner(items, path) -> tuple[str | None, str | None]:
    """(the address a store's own account sends from, what says so), or (None, None): the address that sent most of
    the messages in its Sent Items (or Sent, Outbox) folder, when it sent at least half of them; else, for an Outlook
    store named after an address (Outlook names an .ost after the account's), that address. An inference either way."""
    import collections

    sent = collections.Counter(a for m in items
                               if (m.get("folder") or "").rstrip("/").rsplit("/", 1)[-1].casefold() in SENT_FOLDERS
                               and (a := _mail_address(m)))
    if sent:
        address, count = sent.most_common(1)[0]
        if count * 2 >= sum(sent.values()):
            return address, f"sent {count} of the {sum(sent.values())} messages with an address in its Sent folder"
    stem = path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    found = _ADDRESS.fullmatch(stem[:MAX_ADDRESS_TEXT])
    if found and path.lower().endswith((".ost", ".pst")):
        return stem.casefold(), "the store's file name (Outlook names a store after its account's address)"
    return None, None


MATCH_SECONDS = 1               # a recovered message and an indexed one: sent (or received) times this close


def _search_person(names, addresses):
    """Windows Search's parallel name and address lists as "name <address>; ...", or what there is of them."""
    names = (names or "").split("; ") if names else []
    addresses = (addresses or "").split("; ") if addresses else []
    if len(names) == len(addresses):
        return "; ".join(f"{n} <{a}>" if n and a and n != a else (a or n) for n, a in zip(names, addresses)) or None
    return "; ".join(filter(None, [*names, *addresses])) or None


MAX_STORES_SUMMARISED = 500       # stores the mail summary lists one by one


MAIL_DIFF_COLUMNS = ["change", "message_id", "matched_by", "subject", "from", "date", "in_a", "in_b", "detail"]
MAX_MAIL_DIFF_MESSAGES = 2_000_000      # messages a side gives mail diff, at most


LNK_ANYWHERE = re.compile(r"(?i).*\.lnk$", re.S)
LNK_FOLDERS_SHOWN = 20         # folders named in the note on the shortcuts the default leaves out


PS_HISTORY_COLUMNS = ["history", "user", "deleted", "history_modified", "line", "command", "first_word", "program",
                      "prefetch_executables", "prefetch_run_count", "prefetch_run_times", "likely_run",
                      "why_no_likely_run", "note"]


CLOCK_COLUMNS = ["logged", "old_time", "new_time", "jump_seconds", "large", "wrong_since", "logged_again",
                 "already_past_old", "slow_since", "stamped_early", "past_old_by", "events_in_window", "also_in", "source", "reason", "process", "user", "log", "record",
                 "basis", "explained_by", "explained_record", "explained_log"]
# clock-changes' `basis`: a change a log recorded; a step back in a log's own record order; one before the log's first
# boot; and one that is only the order a boot's records are written in (no clock change)
BY_LOG, BY_ORDER, BY_FIRST_BOOT, BY_LATE = "logged", "record order", "before first boot", "written late"
UNLOGGED_STEP_NS = 120_000_000_000   # a log's records stepping back this far in record order, with no change logged
MAX_STEP_CANDIDATES = 64             # logged set-backs looked at for one step, at most
MAX_UNLOGGED_STEPS = 200             # such steps listed per log
CLOCK_SAME_NS = 2_000_000_000   # a change's old and new times from both logs within this of each other: one change
STARTS = {"system start", "event log started", "startup"}      # WINDOW_EVENTS that mark a boot
STOPS = {"event log stopped", "system shutdown", "shutdown"}    # and those that mark a clean shutdown
SHUTDOWN_AGREE_NS = 300 * 1_000_000_000         # a logged shutdown this close to ShutdownTime is that shutdown


STEP_BESIDE_NS = 120 * 10**9      # a step's end this close before a logged change: said beside the step's verdict
CLOCK_JUMP = 60                 # seconds: Windows Time's own corrections are a few; a clock set wrong jumps by hours
# Logons, logoffs, startups and shutdowns: their logged times inside a large jump's window are on a clock that ran
# that stretch twice (set back) or never (set forward)
WINDOW_EVENTS = {("microsoft-windows-security-auditing", 4624): "logon",
                 ("microsoft-windows-security-auditing", 4634): "logoff",
                 ("microsoft-windows-security-auditing", 4647): "logoff (user)",
                 ("microsoft-windows-security-auditing", 4608): "startup",
                 ("microsoft-windows-security-auditing", 4609): "shutdown",
                 ("eventlog", 6005): "event log started", ("eventlog", 6006): "event log stopped",
                 ("eventlog", 6008): "unexpected shutdown", ("user32", 1074): "shutdown or restart asked",
                 ("microsoft-windows-kernel-general", 12): "system start",
                 ("microsoft-windows-kernel-general", 13): "system shutdown",
                 ("microsoft-windows-kernel-power", 41): "unexpected power loss"}
MAX_WINDOW_EVENTS = 200_000
MAX_EVENTS_SHOWN = 8


MAX_CLOCK_SESSIONS = 2000
SESSION_OFFSET_AGREE_NS = 60 * 1_000_000_000    # corrections this close are one offset, for an estimate
CHANGE_RECORD_WITHIN = 4         # a change's own record is this few after the log's first at the new time, at most
SERVICE_START_RECORDS = 3        # records the event log service writes at its start after 6005 (6013, the uptime)
WRITTEN_LATE = "not a clock change: records written late at a boot"         # a step back that is only write order
BOOT_START_WITHIN = 32          # records of a boot a log has before its own start record, at most
BEFORE_FIRST_BOOT = "not known: records stamped before the log's first boot"      # counted unexplained, no window
BOOT_EVENTS_NS = 300 * 1_000_000_000            # start events this close after a boot's first are that boot


SLOW_START_WITHIN_NS = 24 * 3600 * 10**9   # a slow start's correction looked for within a day of the boot
SLOW_START_OFF_NS = 24 * 3600 * 10**9      # and the machine off at most a day between the sessions


SET_AT_BOOT_NS = 120 * 1_000_000_000      # a first correction this soon after boot: the clock set at boot


ZFS_HISTORY_COLUMNS = ["time", "txg", "kind", "command", "event", "detail", "dataset", "dataset_id",
                       "hostname", "uid", "zone"]


SQLITE_COLUMNS = ["file", "table", "rowid", "state", "where", "values", "note"]
MAX_SQLITE_FILE = 256 << 20


NONZERO_COLUMNS = ["offset", "length", "end", "disk_offset", "first_bytes_type", "live_bytes", "not_live",
                   "not_live_ranges", "not_live_first_bytes"]
MAX_NOT_LIVE_RANGES = 256       # a run's not-live ranges listed in its row (all are counted)
MAX_HOLDER_LOOKUPS = 500        # ext-deleted rows whose first block in use now is named by its holder
MAX_NOT_LIVE_TYPED = 16         # a run's not-live ranges whose first bytes are matched against known formats


MFT_SEARCH_COLUMNS = ["offset", "disk_offset", "record_size", "piece", "place", "record", "sequence", "state", "kind",
                      "base_record", "name", "path", "path_whole", "path_note", "other_paths", "short_name", "size", "data",
                      "clusters", "runs", "streams", "created", "modified", "changed", "accessed", "fn_created",
                      "fn_modified", "fn_changed", "fn_accessed", "lsn", "copies", "by_lsn", "note"]


FREE_SEARCH_COLUMNS = ["offset", "disk_offset", "block", "pattern", "encoding", "context"]


GDRIVE_COLUMNS = ["user", "folder", "source", "time", "event", "name", "path", "doc_id", "ino", "mft_entry",
                  "mft_sequence", "file_now", "size", "modified", "created", "checksum", "shared", "value", "state", "where", "line",
                  "note"]
GDRIVE_FILES = re.compile(r"(?i)^(?P<folder>/(?:users|documents and settings)/[^/]+/(?:appdata/local|local settings/"
                          r"application data|library/application support)/google/drive/[^/]+)/"
                          r"(?P<name>snapshot\.db|sync_config\.db|sync_log\.log)(?P<wal>-wal)?$")
MAX_GDRIVE_FILE = 256 << 20


MAX_GDRIVE_SHADOWS = 64        # shadow copies listed in google-drive's summary


STICKY_COLUMNS = ["path", "user", "file_deleted", "source", "note_id", "id_time", "created", "modified", "text",
                  "rtf", "note"]
STICKY_FILES = re.compile(r"(?i)^/(?:users|documents and settings)/[^/]+/(?:appdata/roaming|application data)"
                          r"/microsoft/sticky notes/stickynotes\.snt$")


EXPLORER_COLUMNS = ["hive", "user", "list", "key", "position", "value", "text", "target", "key_written", "opened",
                    "note", "used_estimate", "used_not_before", "used_not_after", "used_basis"]


# -- owner -----------------------------------------------------------------------------------------------

OWNER_COLUMNS = ["offset", "disk_offset", "cluster", "path", "stream", "deleted", "claimed", "offset_in_file", "extent",
                 "mft_record",
                 "mft_record_is", "note"]
MAX_OWNER_OFFSETS = 1000


SHARED_CLAUSE_ROWS = 3        # a note's clause in at least this many rows is said once, in the result's notes
SHARED_CLAUSE_LENGTH = 40     # and only one at least this long: a short one costs less than its reference
SHARED_CLAUSE_LEAD_WORDS = 6    # a shared clause's first words, kept in each row with its [N]


def shared_clauses(notes: list) -> tuple[list, list]:
    """Each note with its long clauses that recur across rows said once, and the legend [(text, rows)]. The first note
    holding a clause keeps it whole, followed by its number [N]; each later one has "same as [N]" and the clause's first
    words. A note's clauses are its "; " parts; a clause "WHERE: TEXT" whose WHERE differs row to row (a block number)
    shares its TEXT. Nothing is dropped: every row's note with the legend's texts put back is the note it had."""
    def parts(note):
        out = []
        for clause in (note or "").split("; ") if note else []:
            head, sep, tail = clause.partition(": ")
            out.append((head + sep, tail) if sep and len(tail) >= SHARED_CLAUSE_LENGTH else ("", clause))
        return out
    split = [parts(n) for n in notes]
    counts: dict = {}
    for row in split:
        for text in {tail for _, tail in row}:
            counts[text] = counts.get(text, 0) + 1
    shared = [t for t, c in counts.items() if c >= SHARED_CLAUSE_ROWS and len(t) >= SHARED_CLAUSE_LENGTH]
    order = sorted(shared, key=lambda t: min(i for i, row in enumerate(split) if any(x == t for _, x in row)))
    number = {t: n for n, t in enumerate(order, 1)}

    said: set = set()

    def ref(text: str) -> str:
        # whole where it is first met, then pointed to in words: "[2]", and "[2: first words …]", read as a note cut
        # short, its text only in the summary (the MCP server's rounds r1221, r1224 and r1225)
        if text not in said:
            said.add(text)
            return f"{text} [{number[text]}]"
        words = text.split()
        lead = " ".join(words[:SHARED_CLAUSE_LEAD_WORDS])
        return f"(same as [{number[text]}] above: {lead}" + (" …)" if len(words) > SHARED_CLAUSE_LEAD_WORDS else ")")
    out = []
    for note, row in zip(notes, split):
        if note is None:
            out.append(None)
            continue
        out.append("; ".join(head + (ref(tail) if tail in number else tail) for head, tail in row))
    return out, [(t, counts[t]) for t in order]


# -- udf-history ------------------------------------------------------------------------------------

F2FS_DELETED_COLUMNS = ["path", "name", "kind", "size", "state", "node_id", "parent_inode", "copies", "inode_block",
                        "modified", "changed", "accessed", "created", "data", "data_runs", "unread_bytes", "data_map",
                        "runs_complete", "live_overlap", "reused_by",
                        "file_type", "type_mismatch", "sha256"]


REISERFS_DELETED_COLUMNS = ["path", "name", "kind", "size", "object", "parent_object", "name_note", "transaction",
                            "journal_block", "leaf_block", "modified", "changed", "accessed", "data", "data_runs", "unread_bytes",
                            "data_map", "runs_complete", "live_overlap", "reused_by", "file_type", "type_mismatch",
                            "sha256", "found_in"]


def _run_columns(pieces, size: int) -> tuple[list[tuple[int, int]], str | None, bool | None]:
    """From (file offset, length, volume offset or None, inline bytes or None) pieces: the volume runs in file order,
    adjacent ones merged; `data_map`, each run as FILEOFF@VOLOFF+LEN, so a hole or a part no record names never moves
    a later run; and whether the runs and inline bytes cover the whole file."""
    merged: list[list[int]] = []
    covered = 0
    for start, length, at, inline in pieces:
        length = max(0, min(length, size - start))
        if inline is not None:
            covered += length
            continue
        if at is None or not length:
            continue
        covered += length
        if merged and merged[-1][0] + merged[-1][2] == start and merged[-1][1] + merged[-1][2] == at:
            merged[-1][2] += length
        else:
            merged.append([start, at, length])
    runs = [(at, n) for _, at, n in merged]
    data_map = ";".join(f"{f}@{at}+{n}" for f, at, n in merged) or None
    return runs, data_map, (covered >= size) if size else None


UDF_HISTORY_COLUMNS = ["path", "kind", "size", "file_type", "type_mismatch", "earlier_names", "earlier_names_json",
                       "renamed", "renamed_json",
                       "unique_id", "entry_offset", "versions", "version_times", "last_named", "removed", "removal",
                       "contents", "inside", "data_runs", "data_map", "runs_complete", "unread_bytes", "modified",
                       "created", "changed", "accessed", "sha256", "extracted"]


def unread_ranges(disk, offset: int, length: int) -> list[tuple[int, int]] | None:
    """The byte ranges (offset, length) of the disk's [offset, offset + length) that its image says the acquisition
    could not read, in order and joined; None when the image keeps no such record (a raw image)."""
    record = neverread.recorded(disk)
    return None if record is None else list(record.within(offset, length))


def _counting_unread(session, result, rows):
    """`rows`, with the summary's rows_with_unread_bytes set once they are all read: how many have unread_bytes above
    0, where the image keeps a record of unread sectors (absent where it keeps none), as udf-history gives it (asked
    by the cdexp MCP server, 2026-11-19, which counted the rows itself, up to 50,000)."""
    count = 0
    for row in rows:
        if row.get("unread_bytes"):
            count += 1
        yield row
    if unread_in_runs(session, []) is not None:
        result.summary["rows_with_unread_bytes"] = count


def unread_in_runs(session, runs) -> int | None:
    """How many bytes of these runs of the volume [(offset, length)] lie in sectors the disk image says its
    acquisition could not read (EWF's error2, AFF's missing pages, AFF4's unreadable data: zeros in the image,
    not the disk's bytes). None when the image keeps no such record, or the volume is not one range of the disk.
    A recovered file's row said its runs were complete and gave a hash, with nothing on whether the hash is of such
    zeros (the cdexp MCP server's round r1113, the Data Leakage case's rm3)."""
    disk, volume = getattr(session, "disk", None), getattr(session, "volume", None)
    record = neverread.recorded(disk)
    if record is None or not getattr(volume, "is_contiguous", False):
        return None
    try:
        return sum(n for offset, length in runs if offset is not None
                   for _, n in record.within(volume.offset + offset, length))
    except Exception:
        return None


def journal_file_lost(session, what: str, where: str, value, stream: str = "") -> list[str]:
    """[a note] where an NTFS journal, the file of the index entry `where` = `value`, lies on sectors nobody read."""
    row = session.index.db.execute(f"SELECT * FROM entries WHERE {where} = ? AND deleted = 0 AND kind = 'file'",
                                   (value,)).fetchone()
    if row is None:
        return []
    look = neverread.Look(session.volume, session.disk, row, stream)
    if look.pending:
        return [f"{what}: {neverread.NOT_KNOWN}"]
    said = neverread.journal_said(look.gap, what)
    return [said] if said else []


def change_journal_lost(session) -> list[str]:
    """The same of the volume's change journal, NTFS's or ReFS's: [] where it has none."""
    from . import journal
    from .unread import unanswered

    what, disk = "the change journal", getattr(session, "disk", None)
    if not neverread.keeps(disk):
        return []
    volume = session.volume
    if volume.fs_type != "refs":
        try:
            segment = journal.record(volume.fs).segment
        except Exception as exc:        # whoever reads the journal says that it is not there, or damaged
            if unanswered(exc) is not None:
                raise
            return []
        return journal_file_lost(session, what, "ref", segment, "$J")
    stream = journal.refs_journal(volume.fs)
    if stream is None:
        return []
    if not neverread.only_its_own(disk) or not volume.is_contiguous:
        return [f"{what}: {neverread.NOT_KNOWN}"]
    places, at, cluster = [], 0, volume.fs.cluster
    for lcn, count in volume.fs.physical_runs(stream):
        if lcn is not None:
            places.append((at, volume.offset + lcn * cluster, count * cluster))
        at += count * cluster
    said = neverread.journal_said(neverread.of_places(disk, places, at), what)
    return [said] if said else []


MAX_UDF_VERSIONS_SAID = 32


# -- ext-deleted, ext-journal -----------------------------------------------------------------------

MAX_PARENT_DIRS = 200_000        # live directories whose blocks are mapped for ext-deleted's parent_dir
MAX_PARENT_RUNS = 4096           # and runs of each
MAX_PARENT_RANGES = 1_000_000    # and runs in all
EXT_DELETED_COLUMNS = ["inode", "kind", "permissions", "uid", "gid", "size", "links", "deleted", "modified",
                       "changed", "accessed", "created", "inode_in_use", "extents_zeroed", "inline_data", "link_target",
                       "names",
                       "names_json",
                       "likely_name", "likely_from", "likely_basis", "likely_seen", "earlier_name", "earlier_name_seen",
                       "earlier_name_basis",
                       "parent_dir", "journal_copies", "earlier_size", "earlier_extents",
                       "earlier_from", "recovery", "data_runs", "unread_bytes", "file_type", "type_mismatch", "sha256",
                       "earlier_file",
                       "names_now", "earlier_files_count", "orphan_next_inode", "held_now_by", "generation",
                       "modified_from", "file_key", "file_key_note", "file_copies", "names_now_basis"]
MAX_DIR_READ = 4 << 20           # bytes of one live directory ext-deleted reads for deleted names in its slack
MAX_NOW_NAME_BYTES = 512 << 20   # and of all of them
MAX_EARLIER_FILES = 16           # other files of one inode number ext-deleted lists from the journal's copies
EXT_JOURNAL_COLUMNS = ["sequence", "committed", "state", "journal_block", "block", "block_type", "group", "inodes",
                       "changes", "entries", "entries_changed", "changes_json", "entries_json"]
MAX_BLOCK_CLAIMS = 2_000_000     # block ranges the journal gives to files, kept to tell which were used again
MAX_LIST_BYTES = 64 << 20        # of deleted inodes' lists of blocks (indirect blocks), read to tell which files share blocks
MAX_NAMES_PER_INODE = 16
MAX_COPIES_PER_INODE = 256
MAX_BITMAP_CHECKS = 1 << 20
MAX_BLOCKS_GIVEN_AGAIN = 1 << 20    # blocks kept at once of which the journal's block bitmaps say that they were used again
# Over the whole scan: crafted inodes can all point at the same large extents, so per-inode caps alone don't bound it.
MAX_TOTAL_BITMAP_CHECKS = 1 << 26
MAX_TOTAL_HASHED = 4 << 30        # bytes read for sha256 and file_type


def _ext_layout(session, what):
    from . import extdeleted

    if session.volume.fs_type != "ext":
        raise SystemExit(f"{what} works on ext2, ext3 and ext4 volumes only")
    from .replayed import refuse_deleted

    refuse_deleted(session.volume, what)
    notes: list[str] = []
    return session.volume.fs, extdeleted.Layout(session.volume.fs, notes), notes


JOURNAL_DEV = 0x8                # ext incompat: this volume is an external journal device
COMPAT_HAS_JOURNAL = 0x4


# -- logfile ----------------------------------------------------------------------------------------

LOGFILE_COLUMNS = ["lsn", "transaction", "redo", "undo", "record", "attribute", "path", "now", "created",
                   "modified", "changed", "accessed", "file_attributes", "details", "in_copy"]


DEDUP_COLUMNS = ["store", "container", "sequence", "size", "chunks", "status", "files", "recovered", "sha256"]


REFS_SLACK_COLUMNS = ["path", "status", "now", "file", "created", "modified", "changed", "accessed", "size",
                      "source", "page_cluster", "page_clock", "copies", "recovered", "sha256", "data_runs"]


# -- check-archive ----------------------------------------------------------------------------------

ARCHIVE_COLUMNS = [("status", "status"), ("archive", "archive"), ("path", "path"), ("method", "compression"), ("size", "size"),
                   ("modified", "modified"), ("time_basis", "time basis"),
                   ("stored_crc", "stored CRC-32"), ("read_crc", "read CRC-32"), ("detail", "detail")]


MAX_FOLDER_FILES = 10_000      # files under a folder check-archive tries to open as archives
MAX_FOLDER_ARCHIVES = 200      # and archives it checks there


# -- check-volume -----------------------------------------------------------------------------------

FINDING_COLUMNS = [("check", "check"), ("severity", "severity"), ("path", "path"), ("ref", "ref"),
                   ("detail", "detail")]


# -- check-disk -------------------------------------------------------------------------------------

# `files` and `placed` are added where a row has them
CHECK_DISK_COLUMNS = [("offset", "offset"), ("length", "length"), ("nonzero", "non-zero"), ("what", "what"),
                      ("first_bytes", "first bytes"), ("finding", "finding"), ("fill_pattern", "fill pattern")]


# -- check-times ------------------------------------------------------------------------------------


def split_also(spec: str, allow_paths: bool = True) -> tuple[str, str]:
    """A check-times --also item, SOURCE[:VOLUME], as (disk, volume or ""). The longest part before a colon that names a
    source (a saved name, a path that exists) is the disk, the rest its volume: split at the last colon, a Windows path
    (C:\\img.vhd), a saved name or a volume label with a colon in it was cut in the wrong place (the engineering
    review's D-718). An http(s) URL is taken whole; with nothing recognised, the last colon splits it, as before."""
    if ":" not in spec or spec.startswith(("http:", "https:")):
        return spec, ""
    from . import cli

    try:
        saved = set(cli._load_sources())
    except Exception:
        saved = set()

    def names_one(text: str) -> bool:
        # a path is probed only where the caller allows (the examiner's CLI, not a request), and never a UNC or //
        # one: asking whether \\host\share exists makes Windows authenticate to that host (our commit security review)
        if not text:
            return False
        if text in saved:
            return True
        return allow_paths and not text.startswith(("\\\\", "//")) and exists(text)
    if names_one(spec):
        return spec, ""
    for at in range(len(spec) - 1, 0, -1):          # the longest prefix first
        if spec[at] == ":" and names_one(spec[:at]):
            return spec[:at], spec[at + 1:]
    name, _, label = spec.rpartition(":")
    return (name, label) if name else (spec, "")


# Baselines on a macOS 27 Data volume in ordinary use (a virtual Mac, 59,061 entries; docs/research-log.md 34): no
# entry was modified or changed before it was born; one, a system cleanup file, was changed 28 s before it was added
# to its folder; 10,407 files had a whole-second birth over a minute before they were added (installers and archives
# keep their files' times), 69 of them under /Users. Times forged with touch -t or Foundation's NSFileCreationDate
# gave that last pattern, all three tested.
APFS_ADDED_SLACK_NS = 60 * 1_000_000_000


# -- diff, timeline, pageranges, collect ------------------------------------------------------------

# The folder a Time Machine backup keeps at the root of its snapshot on the backup disk (the live backup
# volume has the latest one as .previous, or .inprogress during a backup).
TM_BACKUP_FOLDER = re.compile(r"^/\d{4}-\d{2}-\d{2}-\d{6}\.(backup|previous|inprogress)$")
TM_XATTRS = {"com.apple.system.Security", "com.apple.timemachine.private.directorycompletiondate",
             "com.apple.finder.copy.clone.extents#N"}
TM_TIME_SLACK = 2000   # ns


DIFF_CHANGES = ("added", "removed", "modified", "moved", "deleted", "undetermined")
DIFF_FOLDER_DEPTH = 3       # levels below the root compared that diff's by-folder summary groups changes at
MAX_DIFF_FOLDERS = 100      # folders the summary lists, those with the most changes first
# diff --hash-estimate: what --hash would read under each maximum size, for the volumes and each image inside them
DIFF_ESTIMATE_COLUMNS = ["where", "max_size", "files_a", "bytes_a", "files_b", "bytes_b", "possible_files",
                         "possible_bytes", "fetch_a", "fetch_b", "fetch_both", "fetch_unknown_files", "fetch_unknown_bytes"]


# File systems whose record numbers stay with a file when it moves (an MFT segment, an inode, a catalog ID); on FAT and
# exFAT the ref is a directory entry's place, which another file can take.
STABLE_REFS = {"ntfs", "refs", "ext", "xfs", "apfs", "hfs"}
# Those whose entries cdexp numbers in the order it lists them, or by their place in an image that is written as a whole:
# one file more shifts the numbers of all after it, so they say nothing of a file.
LISTING_REFS = {"btrfs", "udf", "iso9660", "archive", "squashfs", "cramfs", "erofs"}
# A modified file with one of these names is a disk image `inner:` can open: diff inside it too.
INNER_IMAGES = (".vmdk", ".vhd", ".vhdx", ".e01", ".dd", ".img", ".raw", ".iso", ".dmg")


def _acquired(session, outer: bool = False):
    """When the image under a session was acquired, as its EnCase (E01) header says ("... UTC", or the acquiring
    computer's local time), or None. With `outer`: (that, how many images out it was found: 0 the disk's own, 1 the
    image holding an inner disk, ...), so an inner disk (a VMDK in an E01) takes the acquisition of the image it was
    in (the MCP server's round r1110b, item 2: two VMDKs in E01s with acquisition dates had sides_order "not known")."""
    from .inner import InnerDisk
    from .parts import ConcatDisk

    disk, depth = getattr(session, "disk", None), 0
    for _ in range(32):
        here = getattr(disk, "disk", disk)          # the GUI's DiskView wraps the disk
        evidence = getattr(here, "evidence", None)
        value = (getattr(evidence, "details", None) or {}).get("acquired")
        if isinstance(value, str):
            return (value, depth) if outer else value
        if not outer:
            return None
        if isinstance(here, ConcatDisk) and isinstance(here.disks[0], InnerDisk):   # a split set inside another image
            here = here.disks[0]
        if isinstance(getattr(here, "fh", None), ConcatDisk) and isinstance(here.fh.disks[0], InnerDisk):
            disk = here.fh.disks[0]                 # a container in such a set
        elif isinstance(here, InnerDisk):           # a file of an opened volume: out to the image holding it
            disk, depth = here.parent, depth + 1
        elif isinstance(getattr(here, "fh", None), InnerDisk):
            # a container (VMDK, VHD, VHDX, QCOW, VDI) opened from such a file: the file is its fh. Its `parent` is
            # the disk it is a difference of, not the image it is in (the adversarial review of 2026-11-12: a VMDK
            # in an E01, the very case, found nothing)
            disk = here.fh
        else:
            break
        if disk is None:
            break
    return (None, 0) if outer else None


# What an operating system changes on its own, whose changes rarely matter in a diff: macOS's Spotlight index, its
# file-system event log, AppleDouble (._) files and .DS_Store; Windows Search's index data, browser caches, and the
# paging, hibernation and swap files. Not the Trash or Recycle Bin, Prefetch or event logs: often evidence. Of
# INetCache (Temporary Internet Files before Windows 8) only Internet Explorer's own cache, IE and Content.IE5 (and
# their Low/ copies): its Content.Outlook holds copies of attachments opened from Outlook, Content.Word Word's
# AutoRecover and temporary files, Content.MSO Office's copies of opened documents (the cdexp MCP server's review,
# 2026-11-04: the whole folder was noise, so --noise exclude left them out).
_FSEVENTSD = __import__("re").compile(r"(?i)(?:^|/)\.fseventsd(?:/|$)")
DIFF_NOISE = __import__("re").compile(
    r"(?i)(?:^|/)(?:\.Spotlight-V100|\.fseventsd|\.TemporaryItems|\.DocumentRevisions-V100)(?:/|$)"
    r"|(?:^|/)\._[^/]*$|(?:^|/)\.DS_Store$"
    r"|^/(?:pagefile|hiberfil|swapfile)\.sys$"
    r"|/ProgramData/Microsoft/Search/Data/"
    r"|/AppData/Local/(?:Microsoft/Windows/(?:INetCache/(?:Low/)?IE|Temporary Internet Files/(?:Low/)?Content\.IE5)"
    r"|Google/Chrome/User Data/[^/]+/(?:Cache|Code Cache|GPUCache|Media Cache)|Mozilla/Firefox/Profiles/[^/]+/cache2)/"
    r"|/AppData/Local/Packages/[^/]+/AC/INetCache/(?!(?:Low/)?Content\.)"
    r"|/Local Settings/Temporary Internet Files/Content\.IE5/"         # Windows XP's
    # Windows' certificate revocation downloads (the MCP server's round r1218: about 60 rows on the USB case's VM)
    r"|/AppData/LocalLow/Microsoft/CryptnetUrlCache/")

# What kind of file a diff row is, to filter by (the MCP server's round r1218: noise "exclude" left about 60 IE cookie
# rows, paged through by hand). A category is not noise: cookies name the sites visited, and stay in every view
_GUID = r"\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}"
_HIVE_TAIL = rf"(?:\.LOG[12]?|{_GUID}\.TM(?:\.blf|Container\d+\.regtrans-ms))?"
DIFF_CATEGORIES = (
    ("cookies", __import__("re").compile(
        r"(?i)/AppData/(?:Roaming/Microsoft/Windows/Cookies|Local/Microsoft/Windows/INetCookies)/"
        r"|/Local Settings/Temporary Internet Files/Cookies/|/Cookies/[^/]+@[^/]+\.txt$"
        r"|/Google/Chrome/User Data/[^/]+/(?:Network/)?Cookies(?:-journal)?$"
        r"|/Mozilla/Firefox/Profiles/[^/]+/cookies\.sqlite(?:-wal|-shm)?$")),
    ("certificate cache", __import__("re").compile(r"(?i)/AppData/LocalLow/Microsoft/CryptnetUrlCache/")),
    # Outlook's copies of opened attachments, Word's and Office's: evidence, not a browser's cache
    ("Office copies", __import__("re").compile(
        r"(?i)/(?:INetCache|Temporary Internet Files)/(?:Low/)?Content\.(?:Outlook|Word|MSO)/")),
    ("browser cache", __import__("re").compile(
        r"(?i)/AppData/Local/(?:Microsoft/Windows/(?:INetCache|Temporary Internet Files)"
        r"|Google/Chrome/User Data/[^/]+/(?:Cache|Code Cache|GPUCache|Media Cache)|Mozilla/Firefox/Profiles/[^/]+/cache2)/"
        r"|/AppData/Local/Packages/[^/]+/AC/INetCache/|/Local Settings/Temporary Internet Files/")),
    ("search index", __import__("re").compile(r"(?i)/ProgramData/Microsoft/Search/Data/|(?:^|/)\.Spotlight-V100(?:/|$)")),
    ("macOS metadata", __import__("re").compile(
        r"(?i)(?:^|/)(?:\.fseventsd|\.TemporaryItems|\.DocumentRevisions-V100)(?:/|$)|(?:^|/)\._[^/]*$"
        r"|(?:^|/)\.DS_Store$")),
    ("swap", __import__("re").compile(r"(?i)^/(?:pagefile|hiberfil|swapfile)\.sys$")),
    # What Windows writes as it runs (asked by the MCP server's round r1225: 295 of a VM's 604 other rows were its
    # signature catalogs). Never noise: evidence, or a place to hide a file. So each is told by its file's own form,
    # not its folder, and what looks like upkeep and is evidence has none: the WMI repository, Syscache.hve, prefetch
    # and SuperFetch files, scheduled tasks
    ("browser history", __import__("re").compile(
        r"(?i)/(?:AppData/Local/Microsoft/Windows|Local Settings)/History/(?:Low/)?History\.IE5/(?:MSHist\d+/)?index\.dat$"
        r"|/AppData/Local/Microsoft/Windows/WebCache/(?:WebCacheV\d+\.(?:dat|tmp|jfm)|V[0-9A-F]+\.(?:log|chk|jrs))$"
        r"|/Google/Chrome/User Data/[^/]+/History(?:-journal)?$"
        r"|/Mozilla/Firefox/Profiles/[^/]+/places\.sqlite(?:-wal|-shm)?$")),
    ("event logs", __import__("re").compile(
        r"(?i)^/(?:Windows|WINNT)/System32/(?:winevt/Logs/[^/]+\.evtx|config/[^/]+\.evt)$")),
    ("registry", __import__("re").compile(
        r"(?i)^/(?:Windows|WINNT)/System32/config/(?:SYSTEM|SOFTWARE|SAM|SECURITY|DEFAULT|COMPONENTS|BCD-Template|DRIVERS)"
        rf"{_HIVE_TAIL}$|/(?:ntuser|UsrClass)\.dat{_HIVE_TAIL}$")),
    ("NTFS metadata", __import__("re").compile(
        r"(?i)^/\$(?:MFT|MFTMirr|LogFile|Volume|AttrDef|Bitmap|Boot|BadClus|Secure|UpCase)$"
        r"|^/\$Extend/\$(?:ObjId|Quota|Reparse|UsnJrnl|RmMetadata/\$(?:Repair|Txf|TxfLog(?:/\$TxfLog(?:\.blf|Container\d+))?))$")),
    ("Windows upkeep", __import__("re").compile(
        rf"(?i)^/(?:Windows|WINNT)/(?:System32/(?:CatRoot/{_GUID}/[^/]+\.cat"
        rf"|catroot2/(?:edb[^/]*\.(?:log|chk|jrs)|dberr\.txt|{_GUID}/catdb)"
        r"|LogFiles/(?:Scm/[0-9a-f]{8}-[0-9a-f-]{27}|WMI/RtBackup/EtwRT[^/]*\.etl)"
        r"|7B296FB0-376B-497e-B012-9C450E1B7327-5P-[01]\.C7483456-A289-439d-8115-601632D005A0)"
        r"|SoftwareDistribution/DataStore/(?:DataStore\.(?:edb|jfm)|Logs/edb[^/]*\.(?:log|chk|jrs))"
        r"|Prefetch/ReadyBoot/Trace\d+\.fx"
        r"|ServiceProfiles/LocalService/AppData/Local/(?:FontCache[^/]*|lastalive\d)\.dat)$"
        r"|^/ProgramData/Microsoft/RAC/(?:PublishedData|StateData)/Rac\w+\.(?:sdf|dat)$"
        rf"|^/System Volume Information/SPP/(?:metadata-\d+|snapshot-\d+|SppCbsHiveStore|SppGroupCache(?:/{_GUID}_\w+)?)$")),
)


DIFF_OFFSET_FILES = 3        # matching files sharing one modified-time offset before diff names it


MAX_INNER_DIFFS = 8          # changed disk images diff --into-images looks inside, at most


def _side_time(session) -> tuple[int | None, str | None, bool]:
    """(UTC ns, what it rests on, whether it is only a bound) of the moment a diff side shows: a shadow copy's
    creation, or an EnCase image's acquisition in UTC; (None, None, False) when neither is known. An inner disk's
    time is the acquisition of the image it is a file in: its contents are no later than that, and can be much
    earlier (a virtual machine not started for a year), so it is a bound, not the moment."""
    import datetime

    volume = getattr(session, "volume", None)
    created = getattr(volume, "created_ns", None)
    if created:
        return created, f"shadow copy {getattr(volume, 'label', '?')} made {cli._time(created)}", False
    acquired, depth = _acquired(session, outer=True)
    if acquired and acquired.endswith(" UTC"):
        try:
            when = datetime.datetime.strptime(acquired, "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            return None, None, False
        where = "its EnCase header" if not depth else (
            "the EnCase header of the image it is a file in" + (f", {depth} images out" if depth > 1 else "")
            + ": the parent's acquisition, which the inner disk's contents are no later than")
        return int(when.timestamp()) * 1_000_000_000, f"acquired {acquired} ({where})", bool(depth)
    return None, None, False


def _newest_entry_time(session, no_later_than: int) -> int | None:
    """The latest modified, changed or created time among a side's live entries that is not after `no_later_than`
    (its own image's acquisition: a time after that is not one the image can hold truly); None when its index
    cannot be asked."""
    try:
        row = session.index.db.execute(
            "SELECT MAX(mtime), MAX(ctime), MAX(btime) FROM (SELECT CASE WHEN mtime <= :t THEN mtime END AS mtime, "
            "CASE WHEN ctime <= :t THEN ctime END AS ctime, CASE WHEN btime <= :t THEN btime END AS btime "
            "FROM entries WHERE deleted = 0)", {"t": no_later_than}).fetchone()
    except Exception:
        return None
    times = [t for t in (row or ()) if isinstance(t, int)]
    return max(times) if times else None


def diff_order(a, b) -> dict:
    """Which side of a diff shows the earlier moment: {"older": "A", "B" or None, "basis": why}. A shadow copy is older
    than the volume it is a copy of (the same source, its base label) even when no acquisition time is known; else
    the shadow copies' creation and the images' acquisition times are compared (the cdexp MCP server's round r1109:
    a live-first diff of a shadow copy read history backwards)."""
    (ta, why_a, bound_a), (tb, why_b, bound_b) = _side_time(a), _side_time(b)
    labels = [getattr(getattr(s, "volume", None), "label", "") or "" for s in (a, b)]
    same_source = getattr(a, "source", None) is not None and getattr(a, "source", None) == getattr(b, "source", None)
    for older, (copy, base) in (("A", labels), ("B", labels[::-1])):
        if same_source and "@vss" in copy and copy.partition("@vss")[0] == base:
            return {"older": older, "basis": f"{copy} is a shadow copy of volume {base}"}
        if same_source and copy == f"{base}@replayed":      # `older` is this side's label: the volume is the earlier
            return {"older": "B" if older == "A" else "A",
                    "basis": f"{copy} is volume {base} with what its journal holds later replayed in memory"}
    if ta is not None and tb is not None and ta != tb:
        first = "A" if ta < tb else "B"
        # A bound is not a moment: an inner disk's contents are no later than its image's acquisition. The side
        # whose bound is before the other side's exact moment is the earlier one; any other pairing with a bound
        # is not ordered, and `images_older` says which image was acquired first (the adversarial review of
        # 2026-11-12: two inner disks, and an inner disk against a later exact time, were ordered as if exact)
        certain = (not bound_a and not bound_b) or (first == "A" and bound_a and not bound_b) or \
            (first == "B" and bound_b and not bound_a)
        if certain:
            return {"older": first, "basis": f"A: {why_a}; B: {why_b}"}
        found = {"older": None, "images_older": first,
                 "basis": f"not known for certain: A: {why_a}; B: {why_b}. An inner disk shows a moment no later than "
                          f"its image's acquisition, and possibly much earlier, so these times do not order the "
                          f"sides; side {first}'s image was acquired first"}
        # What the sides' own contents say, as an inference and never as `older`: when the side whose image was
        # acquired later holds entries dated after the other side's image was acquired, it was written to after
        # that, so it shows the later moment, if those dates are true. (The cdexp MCP server's rounds r1110b to
        # r1113: two VMDKs in two USB images, "older is null even though the two outer images are clearly
        # ordered", and each run worked the order out by hand.)
        later, bound = (b, ta) if first == "A" else (a, tb)
        newest = _newest_entry_time(later, tb if first == "A" else ta)
        if newest is not None and newest > bound:
            other = "B" if first == "A" else "A"
            found["likely_older"] = first
            found["basis"] += (f". Likely {first}: side {other} holds entries dated up to {cli._time(newest)}, after "
                               f"side {first}'s image was acquired, so side {other} was written to after that; an "
                               f"inference from file times, which can be set, and from a guest's clock, which "
                               f"can be wrong")
        return found
    if ta is not None and tb is not None and (bound_a or bound_b):
        # the same time, one of them a bound: not "the same moment" (two inner disks of one image)
        return {"older": None, "basis": f"not known: A: {why_a}; B: {why_b}. An inner disk shows a moment no later "
                                        f"than its image's acquisition, and possibly much earlier"}
    return {"older": None, "basis": "not known: neither side is a shadow copy of the other, and their times are not "
                                    "both known" if ta is None or tb is None else "both show the same moment"}


TIMELINE_MODES = {"dir": "d/drwxr-xr-x", "file": "r/rrwxr-xr-x", "symlink": "l/lrwxrwxrwx"}


def guest_clock_session(session, log=lambda message: None, changes=None) -> dict | None:
    """For an inner image (a virtual disk inside another source) whose guest recorded a shutdown: guest_clock's offset
    for it (the guest's ShutdownTime less the host file's last write), and the times it stands for: the last session,
    from its boot (or from the last time the clock was set in it: before that it ran on another clock) to the
    shutdown. `not_offered` says why where it stands for none. None where there is no such offset. `changes`: a
    clock-changes Result whose rows were read, to read none again."""
    from . import winsys

    source = getattr(session, "source", None)
    outer = cli.outer_modified(source) if isinstance(source, str) else None
    if not outer:
        return None
    try:
        found = winsys.find_system(session.volume, session.disk, session.index)
        shutdown = next((f.get("shutdown_time") for f in found if f.get("shutdown_time") is not None), None)
        changes = changes or run_clock_changes(session, None, log)
        collections.deque(changes.rows, maxlen=0)       # the summary is filled as the rows are read
        last = changes.summary.get("last_session") or {}
    except Exception:
        return None
    anchor = cli.guest_clock(shutdown, outer)
    if anchor is None:
        return None
    start = last.get("clock_set") or last.get("boot")
    start = _printed_ns(start) if start else None
    # ShutdownTime is the last clean shutdown's: the last session's only where the log has that shutdown in it (not
    # after a crash, or in an image of a running machine), and one clock's only where every setting of the clock has
    # its place (the commit security review of 51938fdf)
    logged = _printed_ns(last["shutdown_logged"]) if last.get("shutdown_logged") else None
    why = ("the logs have no boot to start it from" if start is None else
           f"the clock was set in it by a change only another log has: {last['clock_set_elsewhere']}"
           if last.get("clock_set_elsewhere") else
           f"a log is not there or was not read whole, so a clock change in it can be missing: {', '.join(last['logs_not_read_whole'])}"
           if last.get("logs_not_read_whole") else
           "the log has no shutdown at the SYSTEM hive's ShutdownTime after its last start and clock change (a crash, "
           "or a machine imaged running)" if logged is None or abs(logged - int(shutdown)) > SHUTDOWN_AGREE_NS else
           "it starts after its own shutdown" if not start < int(shutdown) else None)
    return {"offset_seconds": anchor["offset_seconds"], "guest_shutdown": _ns_text(int(shutdown)),
            "host_modified": _ns_text(int(anchor["host_modified"])), "host_file": anchor["host_file"],
            "from": None if why else _ns_text(start), "until": None if why else _ns_text(int(shutdown)),
            "not_offered": why, "_from": start, "_until": int(shutdown)}


def measured_session(session, log=lambda message: None, changes=None) -> dict | None:
    """guest_clock_session's offset and the times it stands for: an anchor for that one session, offered beside its
    times, never applied (the owner's choice of 2026-12-17, on the MCP server's round r1217). None otherwise."""
    clock = guest_clock_session(session, log, changes)
    if clock is None:
        return None
    if clock["not_offered"]:
        log(f"the guest clock's offset at its last shutdown is not offered for the last session: {clock['not_offered']}")
        return None
    return {"from": clock["_from"], "until": clock["_until"], "offset_ns": clock["offset_seconds"] * 10**9,
            "said": f"guest_clock: {clock['offset_seconds']:+d} s at the shutdown, against {clock['host_file']}"}


def measured_note(measured: dict | None, ns) -> str | None:
    """For a time inside the measured last session: the offset offered, and the time it would give. None outside."""
    if not measured or ns is None or not measured["from"] <= ns <= measured["until"]:
        return None
    return (f"in the last session ({_ns_text(measured['from'])}, its boot or the last time its clock was set, to its "
            f"shutdown, {_ns_text(measured['until'])}), "
            f"whose clock was measured ({measured['said']}): offered, not applied: "
            f"{_ns_text(ns - measured['offset_ns'])} if that offset held the whole session")


def _unexplained_step(change: dict) -> bool:
    """A clock-changes row that `unlogged_steps` counts: a step back no logged change explains."""
    source = str(change.get("source") or "")
    return source == BEFORE_FIRST_BOOT or source.startswith("no change logged")


def _logged_unsized(change: dict) -> bool:
    """A clock-changes row for a change a log recorded, large or of a size that could not be read. Told from the steps
    by its source, which cdexp writes: `logged` is the record's own time, which a crafted record can lack."""
    source = str(change.get("source") or "")
    step = _unexplained_step(change) or source == WRITTEN_LATE or source.startswith("the log's own records step back")
    return not step and bool(change.get("large") or change.get("jump_seconds") is None)


def clock_windows(session, log=lambda message: None, sessions_out: list | None = None, changes=None,
                  notes: list | None = None) -> list[dict]:
    """The stretches of time this volume's Windows wrote on a clock a large change later set back (clock-changes'
    wrong_since to old_time), each with its error and its part the clock ran twice. A clock e seconds fast wrote
    W = real + e from `since` to `old`; after the change it ran from old - e again, and where the log shows it reached
    that stretch again (logged_again), a time there may be either: it is not corrected. One change both logs record
    is one stretch. `notes` gets what these stretches cannot show, for the caller's own result."""
    windows: dict = {}
    first_boots = steps_seen = 0
    unplaced: list = []             # large logged changes that give no stretch
    changes = changes or run_clock_changes(session, None, log)
    for change in changes.rows:
        first_boots += change.get("source") == BEFORE_FIRST_BOOT
        steps_seen += _unexplained_step(change)
        if change.get("logged") is None and str(change.get("source") or "").startswith("no change logged") \
                and change.get("old_time") and change.get("new_time"):
            # A step back no change explains, inferred from a log's record order: the clock read old_time and was
            # set back to new_time, so it ran that stretch twice. When the wrong clock began is not known, so its
            # times are flagged, never corrected (the MCP server's round r1216: such sessions' rows had no flag)
            high, low = _printed_ns(change["old_time"]), _printed_ns(change["new_time"])
            doubt = False
            if change.get("_slow_until"):
                # the step read as the session it starts beginning slow, until a logged change set it forward, so that
                # slow clock's stretch is flagged (2026-12-22: the Windows 10 image's evening of 04-29 was flagged as
                # 17554 s fast against the step's own reason). One later record can be made, so the other reading, a
                # fast session before, stays: said as not known (the commit security review of ec8ac10a)
                until = _printed_ns(change["_slow_until"])
                if low is not None and until is not None and until >= low:
                    windows[("slow", until, low)] = {
                        "since": low, "old": until, "error": -change["_slow_by"] * 10**9, "record": None,
                        "again": None, "log": change["log"], "inferred": True, "both": (low, until)}
                    doubt = True
            if high is not None and low is not None and high > low:
                windows[("inferred", high, low, doubt)] = {      # both readings kept, the firm one first
                    "since": low, "old": high, "error": high - low, "record": None, "again": None,
                    "log": change["log"], "inferred": True, "both": (low, high), "doubt": doubt}
            continue
        if not change.get("large") or not change.get("wrong_since") or not change.get("old_time"):
            if _logged_unsized(change):
                unplaced.append(change)
            continue
        since, old = _printed_ns(change["wrong_since"]), _printed_ns(change["old_time"])
        if since is None or old is None:
            log(f"{cli._printable(str(change.get('log')))}: record {change.get('record')}: a clock change's time is "
                f"outside what can be read: not used to correct any time")
            unplaced.append(change)
            continue
        error = -int(round(change["jump_seconds"] * 1e9))       # what the old clock was ahead by (> 0: set back)
        key = (old, error)                                       # the System and Security logs' record of one change
        again = change.get("logged_again")
        if key in windows:
            if again is not None and (windows[key]["again"] is None or again > windows[key]["again"]):
                windows[key]["again"] = again
            continue
        windows[key] = {"since": since, "old": old, "error": error, "record": change["record"], "again": again,
                        "log": change["log"]}
    for w in windows.values():
        if w.get("inferred"):
            continue
        # the clock ran the stretch again only if a record says so; else nothing in it was written after the change
        # (an unknown count is taken as run again: nothing is corrected on a count that was not made)
        w["both"] = (1, 0) if w["again"] == 0 else (max(w["since"], w["old"] - w["error"]), w["old"])
    if notes is not None:
        # else a volume whose only sign is one of these read as one whose clock was right (the commit security review
        # of 3b549474)
        if first_boots:
            notes.append(f"clock: {first_boots} step(s) back at a log's first boot, by records written late or a clock "
                         f"set back, which is not known: no time is flagged for them (see clock-changes)")
        summary = getattr(changes, "summary", None) or {}
        # the two below: the commit security review of ad259652
        if unplaced:
            notes.append(f"clock: {len(unplaced)} clock change record(s), large or of a size not read, with no known start of "
                         f"the wrong clock "
                         f"(the first: {unplaced[0].get('source')}, record {unplaced[0].get('record')}): times before "
                         f"them can be wrong, and are not flagged (see clock-changes)")
        if (unlisted := (summary.get("unlogged_steps") or 0) - steps_seen) > 0:
            notes.append(f"clock: {unlisted} more step(s) back in a log's record order past those listed: no time is "
                         f"flagged for them")
        unread = summary.get("logs_not_read_whole") or []
        if unread:
            notes.append("clock: not there, or not read whole, so a clock change there is not known: "
                         + ", ".join(cli._printable(path) for path in unread))
    # the logged windows first: a time is checked against them before any inferred one, so a step back from record
    # order (one crafted record can make one) never keeps a logged change's correction from a time (our commit
    # security review of 495e3a57)
    if sessions_out is not None:    # the sessions the same run summed up, for an estimate (no second reading)
        sessions_out.extend((getattr(changes, "summary", None) or {}).get("sessions") or [])
    return sorted(windows.values(), key=lambda w: (bool(w.get("inferred")), bool(w.get("doubt")), w["since"]))


def slow_stretches(changes) -> list[tuple[int, int, dict]]:
    """(from, to, change) of each clock that ran slow from a boot until a logged change set it forward."""
    return [(low, high, c) for c in changes if _logged_unsized(c) and c.get("slow_since")
            and (low := _printed_ns(c["slow_since"])) is not None and (high := _printed_ns(c["old_time"])) is not None]


def slow_note(slow: list, ns) -> str | None:
    """For a time in slow_stretches: the clock it may be on, and the time then."""
    late = next((c for low, high, c in slow if low <= ns <= high), None) if ns is not None else None
    return late and (f"may be on a clock {late['jump_seconds']:.0f} s slow, then "
                     f"{_ns_text(ns + round(late['jump_seconds'] * 1e9))}: from the boot at {late['slow_since']} until "
                     f"{late['source']} (record {late['record']}) set it forward; an earlier session on the right clock "
                     f"can have written the same time, so not corrected")


AFTER_LOG_END_NS = 24 * 3600 * 10**9        # a time this long after a log's last record is still its last session's


class SetClocks:
    """The stretches a logged change's clock ran on (clock-changes' `_set`): from the time it was set to, to the next
    boot or change. A time there needs no correction, where a session before it did: said, else a table that calls the
    session corrected and a check that calls its time "not known" were one output's. The one that reaches furthest
    of those that begin at or before a time is looked at: found by bisection, whatever number a log holds."""

    def __init__(self, changes):
        found = []
        for change in changes:
            at = change.get("_set")
            if at:
                until = at["until"] + (AFTER_LOG_END_NS if at["ended"] == "log end" else 0)
                # of the same stretch in two logs, one that ends at a boot before one that ends at a change
                found.append((at["from"], until, at["ended"] != "change", change, at))
        found.sort(key=lambda f: f[:3])
        self.starts, self.reach = [f[0] for f in found], []
        for f in found:
            best = self.reach[-1] if self.reach else None
            self.reach.append(f if best is None or f[1:3] >= best[1:3] else best)

    def of(self, ns) -> tuple | None:
        """(the change, its stretch) for a time in one, or None."""
        i = bisect.bisect_right(self.starts, ns) if ns is not None else 0
        return self.reach[i - 1][3:] if i and ns <= self.reach[i - 1][1] else None

    def note(self, ns) -> tuple[str, str] | None:
        """("after_correction" or "not_known", why) for a time in one, or None."""
        found = self.of(ns)
        if found is None:
            return None
        change, at = found
        jump = change["jump_seconds"]
        said = (f"{change['source']} (record {change['record']}) set {'back' if jump < 0 else 'forward'} "
                f"{abs(jump):.0f} s to {_ns_text(at['from'])}")
        since = _printed_ns(change["wrong_since"]) if change.get("wrong_since") else None
        if jump < 0 and (since is None or since <= ns) and ns <= at["from"] + round(-jump * 1e9):
            # what clock_windows answers for where it can place the change; where it cannot, never "no correction"
            return "not_known", (f"the clock here is not known: {said}, and the clock before it can have run this time "
                                 f"too; not corrected")
        if at["ended"] == "change":
            other = at["by"]
            return "not_known", (f"the clock here is not known: on the clock {said}, which {other['source']} (record "
                                 f"{other['record']}) then moved {other['jump_seconds']:+.0f} s with no boot between; "
                                 f"not corrected")
        last = f"to its last record, {_ns_text(at['last'])}" if at["last"] is not None else None
        ran = (f"{last or ''}, the log's end" if at["ended"] == "log end" else
               f"{last}, then the next boot" if last else "until the next boot")
        return "after_correction", (f"after its session's correction, on the clock {said}; it ran from there {ran}: no "
                                    f"correction applies, if that change set the clock right")


def clock_known(session, log=lambda message: None, changes=None, notes: list | None = None):
    """All that judges a time against the clock changes, from one reading of the logs: clock_windows (its `notes`), what
    is said outside them, the session measured, the sessions estimated, the slow stretches and the clocks a change
    set. For clock_checked and check_times, which have to agree."""
    from types import SimpleNamespace

    if session is not None and session.volume.fs_type != "ntfs":
        raise SystemExit("--clock-corrected reads the clock changes this Windows volume logged: an NTFS volume's")
    changes = changes or run_clock_changes(session, None, log)
    changes.rows = list(changes.rows)
    estimates: list = []
    windows = clock_windows(session, log, estimates, changes=changes, notes=notes)
    return SimpleNamespace(windows=windows, unknown=clock_unknown(windows), estimates=Estimates(estimates),
                           measured=measured_session(session, log, changes=changes),
                           slow=slow_stretches(changes.rows), after=SetClocks(changes.rows))


def outside_windows(clock, ns) -> tuple[str | None, str | None, int | None]:
    """A time no stretch of clock_windows holds: (the verdict, why, the time less an offset offered for its session in
    ns, never applied), all None where the volume shows no wrong clock."""
    if note := slow_note(clock.slow, ns):
        return "slow", note, None
    if note := measured_note(clock.measured, ns):
        return "measured", note, ns - clock.measured["offset_ns"]
    after = clock.after.note(ns)
    row = clock.estimates.of(ns)
    if row and not row.get("estimate"):
        return (*after, None) if after and after[0] == "after_correction" else ("not_known", _bound_said(row), None)
    if row:
        last = _printed_ns(row.get("last_logged"))
        if after and after[0] == "after_correction":
            if last is not None and ns > last:
                return *after, None             # the uncorrected session had ended by then
            return "ambiguous", (f"either {after[1]}; or {_estimate_said(row)}: the clock ran this "
                                 f"time in both sessions"), None
        return "estimated", _estimate_said(row), ns - row.get("estimate_seconds", 0) * 10**9
    if after:
        return *after, None
    row = clock.estimates.corrected(ns)
    if row:         # what the session table says of it, and why this time is not judged so
        first = row["corrections"][0]
        at = _printed_ns(first["at"])
        if at is not None and ns <= at and first["clock_was"] == "slow":
            return "not_known", (f"the clock here is not known: its session, from the boot at {row['boot']}, had its clock "
                                 f"set forward {first['seconds']} s at {first['at']} by {first['by']}: "
                                 f"{_ns_text(ns + first['seconds'] * 10**9)}, if it had been slow since that boot; as "
                                 f"written, if it stopped after this time (sleep, a paused virtual machine), which nothing "
                                 f"logs; not corrected"), None
        return "not_known", (f"the clock here is not known: by its time it is in the session from the boot at "
                             f"{row['boot']}, whose clock {first['by']} set "
                             f"{'forward' if first['clock_was'] == 'slow' else 'back'} {first['seconds']} s at {first['at']}, but it is not a time the logs show that session's "
                             f"clock reading; not corrected"), None
    return ("not_known", clock.unknown, None) if clock.unknown else (None, None, None)


def clock_judged(clock, ns) -> tuple[str | None, int | None, int | None, str | None]:
    """A time against everything clock_known has: (the verdict check_times gives, the corrected time, the time an
    estimate gives, why), the times in ns. One place for it: --clock-corrected's rows and check_times each had their
    own rules, and disagreed on a slow clock. All None for a volume that shows no wrong clock."""
    if ns is None:
        return None, None, None, None
    fixed, said = clock_fix(clock.windows, ns)
    if said and fixed is not None:
        return "corrected", fixed, None, said
    if said:
        # the window clock_fix answered by: the first that holds the time
        first = next(w for w in clock.windows if w["since"] <= ns <= w["old"])
        # a logged change before what a log's record order only suggests; and one of two readings of a step, that the
        # session before ran fast, is wrong for a time that session's clock wrote after a change set it, no boot since
        if first.get("inferred") and slow_note(clock.slow, ns):
            pass
        elif first.get("doubt") and (after := clock.after.note(ns)) and after[0] == "after_correction":
            return "after_correction", None, None, after[1]
        else:
            verdict = ("ambiguous" if not first.get("inferred") else "not_known" if first.get("doubt") else
                       "slow" if first["error"] < 0 else "inferred")
            return verdict, None, None, said
    verdict, note, offered = outside_windows(clock, ns)
    return verdict, None, offered, note


def estimated_note(sessions: list, ns) -> str | None:
    """For a time in a session with no correction logged whose offset the other sessions agree on (clock-changes'
    summary.sessions estimate): that estimate, offered and labelled as one, never applied (the MCP server's round
    r1219: prefetch and browser-history left such sessions "not known" while summary.sessions estimated them)."""
    row = estimated_session(sessions, ns)
    return _estimate_said(row) if row and row.get("estimate") else None


def _bound_said(row: dict) -> str:
    """Of a session with no correction whose clock a set clock before it bounds (clock-changes' most_fast_seconds)."""
    most = row["most_fast_seconds"]
    return (f"the clock here is not known, but "
            + (f"at most {most} s fast" if most >= 0 else f"at least {-most} s slow")
            + f": the session from its boot at {row['boot']} logged no correction, and a clock a logged change had set "
              f"already read {row['set_clock_read']} before that boot (clock-changes' summary.sessions); not corrected")


def _estimate_said(row: dict) -> str:
    return (f"in the session from its boot at {row['boot']}, which logged no correction: {row['estimate']} "
            f"(clock-changes' summary.sessions); offered, not applied")


def estimated_session(sessions: list, ns) -> dict | None:
    """The clock-changes session a time lies in, where that session has no correction, and an estimate or a bound
    (`most_fast_seconds`)."""
    return Estimates(sessions).of(ns)


class Estimates:
    """clock-changes' summary.sessions, their times read once: a timeline asks for each time of each file."""

    def __init__(self, sessions: list):
        self.rows = sorted(((start, row) for row in sessions if row.get("boot")
                            and (start := _printed_ns(row["boot"])) is not None), key=lambda r: r[0])
        self.starts = [start for start, _ in self.rows]
        # by time: a row's own `until` is the next boot in the logs' order, on that boot's clock
        self.ends = [*self.starts[1:], None]
        if self.rows and (row := self.rows[-1][1]).get("until"):      # not the last by its log: to its last record
            self.ends[-1] = max(self.starts[-1], _printed_ns(row.get("last_logged") or row["boot"]) or 0)
        # of the sessions with no correction that begin at or before each, the one whose records reach furthest: it can
        # have run past the time of a boot on another clock
        self.reach: list = []
        for _, row in self.rows:
            last = _printed_ns(row["last_logged"]) if row.get("last_logged") and not row.get("corrections") else None
            best = self.reach[-1] if self.reach else (None, None)
            self.reach.append((last, row) if last is not None and (best[0] is None or last >= best[0]) else best)

    def logged_past(self, ns) -> dict | None:
        """The session with no correction whose records run from before a time to it or later."""
        i = bisect.bisect_right(self.starts, ns) - 1
        last, row = self.reach[i] if i >= 0 else (None, None)
        return row if last is not None and ns <= last else None

    def corrected(self, ns) -> dict | None:
        """The corrected session a time lies in, by its time."""
        i = bisect.bisect_right(self.starts, ns) - 1
        row, end = (self.rows[i][1], self.ends[i]) if i >= 0 else (None, None)
        if row is None or not row.get("corrections") or (end is not None and ns >= end):
            return None
        return None if self.logged_past(ns) else row

    def of(self, ns) -> dict | None:
        i = bisect.bisect_right(self.starts, ns) - 1 if ns is not None else -1
        if i < 0:
            return None
        row, end = self.rows[i][1], self.ends[i]
        if row.get("corrections") or (end is not None and ns >= end):
            row = self.logged_past(ns)
            if row is None:
                return None
        return row if row.get("estimate") or row.get("set_clock_read") else None


def clock_fix(windows: list, ns):
    """A time against clock_windows: (the corrected time, "+N s") inside a wrong clock's stretch, (None, "may be on a
    clock N s off: ...") where the clock ran that part twice, else (ns, None)."""
    if ns is None:
        return None, None
    for w in windows:
        if w["since"] <= ns <= w["old"]:
            if w.get("inferred") and w["error"] < 0:
                return None, (f"may be on a clock {-w['error'] / 1e9:.0f} s slow, then {_ns_text(ns - w['error'])}: a "
                              f"boot whose clock a logged change set forward soon after, inferred from {w['log']}'s "
                              f"record order; the session before, on the right clock, can have written the same time")
            if w.get("doubt"):
                return None, (f"the clock here is not known: most likely right, as the boot after it reads as a slow "
                              f"start a logged change then set forward; if the clock was set back there instead "
                              f"({w['log']}'s record order), {w['error'] / 1e9:+.0f} s fast, then "
                              f"{_ns_text(ns - w['error'])}")
            if w.get("inferred"):
                return None, (f"may be on a clock {w['error'] / 1e9:+.0f} s fast, then {_ns_text(ns - w['error'])}: "
                              f"a set-back with no change logged, inferred from {w['log']}'s record order (the session "
                              f"before it may have run fast throughout)")
            if w["both"][0] <= ns <= w["both"][1]:
                return None, f"may be on a clock {w['error'] / 1e9:+.0f} s off, then {_ns_text(ns - w['error'])}"
            return ns - w["error"], f"{-w['error'] / 1e9:+.0f} s (clock change, record {w['record']})"
    return ns, None


def _printed_ns(text) -> int | None:
    """A time an analysis printed, back as UTC ns; None for one outside the years Python reads (a crafted record's:
    it ended the whole analysis, the commit security review of bc64b126)."""
    try:
        return cli._when(text)
    except (SystemExit, ValueError, OverflowError):
        return None


MAX_CHECK_TIMES = 200


def check_times(session, times: list, result, log=lambda message: None) -> list[dict]:
    """Each of `times` (as given, with its UTC ns) against the clock changes in `result` (a clock-changes Result
    whose rows were read), by the rules --clock-corrected follows: {time, utc, verdict, corrected, note}. For a time
    no command corrects: a registry key's, a file's, a mail's (the MCP server's round r1224). `corrected` only for the
    verdict `corrected`: what is measured or estimated is offered in `estimated` and the note, never applied."""
    clock = clock_known(session, log, changes=result)
    # what clock_windows leaves out, as it corrects nothing: every other large change, whose times before it can be
    # wrong (the commit security review of bc64b126)
    changes = [c for c in result.rows if _logged_unsized(c)]
    unread = result.summary.get("logs_not_read_whole") or []
    unlogged = result.summary.get("unlogged_steps") or 0
    out = []
    for given, ns in times:
        verdict, corrected, offered, note = clock_judged(clock, ns)
        if verdict:
            pass
        elif changes:
            verdict = "not_known"
            note = (f"the clock here is not known: the logs have {len(changes)} clock change record(s), large or of a size not "
                    f"read (the first: "
                    f"{changes[0]['source']}, record {changes[0]['record']}), and when the clock before went wrong is "
                    f"not known; not corrected")
        elif unlogged:          # a log's first boot, or one past those listed (the commit security review of 3b549474)
            verdict = "not_known"
            note = (f"the clock here is not known: {unlogged} step(s) back in a log's record order have no logged change, "
                    f"and what they say of this time is not known (see the rows)")
        elif unread:
            verdict = "not_known"
            note = ("the clock here is not known: not there, or not read whole: "
                    + ", ".join(cli._printable(path) for path in unread))
        else:
            verdict = "no_wrong_clock_shown"
            note = ("no change logged or inferred shows this volume's clock off by more than "
                    f"{CLOCK_JUMP} s: not proof that it was right")
        out.append({"time": given, "utc": _ns_text(ns), "verdict": verdict, "corrected": _ns_text(corrected),
                    "estimated": _offered_text(offered), "note": note})
    return out


def times_to_check(values) -> list[tuple[str, int]]:
    """clock-changes' check_times as given and as UTC ns, refused before anything is read."""
    values = list(values or [])
    if len(values) > MAX_CHECK_TIMES:
        raise SystemExit(f"at most {MAX_CHECK_TIMES} times to check at once ({len(values)} given)")
    return [(value, cli._when(value)) for value in values]


def clock_unknown(windows: list) -> str | None:
    """For a time outside every stretch the volume shows on a wrong clock, where it shows one somewhere: that its
    clock is not known, never a correction (the owner's choice of 2026-12-17, on the MCP server's round r1217: rows
    of sessions with no clock change logged, inferred or measured came with no note, beside sessions measured three
    hours fast). None where the volume shows no wrong clock at all."""
    if not windows:
        return None
    largest = max([w for w in windows if not w.get("doubt")] or windows, key=lambda w: abs(w["error"]))
    return (f"the clock here is not known: no change logged or inferred covers this time, and the volume shows the "
            f"clock off elsewhere (up to {largest['error'] / 1e9:+.0f} s, {'inferred from' if largest.get('inferred') else 'logged in'} "
            f"{largest['log']}); not corrected")


UNREAD_TIME = "outside the years that can be read, so not checked against the clock changes"


def row_time(value) -> int | None:
    """A row's time as UTC ns to check against the clock changes; None for none, and for one outside the years Python
    reads (evidence can hold any: one such time ended the analysis; the commit security review of a6da1186)."""
    return _printed_ns(value) if isinstance(value, str) and value else None


def _offered_text(ns) -> str | None:
    """A time an estimate gives, in whole seconds (it holds to about a minute); None in a year no calendar holds."""
    return _ns_text(ns)[:19] + "Z" if ns is not None and row_time(_ns_text(ns)) is not None else None


# summary.clock_corrected's name for each verdict: every time that may be right or wrong is "ambiguous"
JUDGED_TALLY = {"corrected": "corrected", "slow": "ambiguous", "ambiguous": "ambiguous", "inferred": "ambiguous",
                "measured": "measured session", "estimated": "estimated session",
                "after_correction": "after a correction", "not_known": "not known"}


def clock_checked(r: dict, keys: tuple, clock, tally) \
        -> tuple[int | None, str | None, str | None]:
    """One row's times against the clock changes: (the first key's time corrected, else None; the note; the first
    key's time less an offset measured or estimated for its session, where the note offers one, in whole seconds: an
    estimate holds to about a minute, and was only words in the note (the MCP server's round r1225)). The first
    key's time gets its own verdict whatever the others hold: a second time that evidence made unreadable, or one that
    is corrected, never takes its warning away (the commit security review of 19915f8a)."""
    notes, corrected, offered = [], None, None
    for key in keys:
        values = r.get(key)
        for value in values if isinstance(values, list) else [values]:
            ns = row_time(value)
            if ns is None and value:
                notes.append(f"{key}{f' {value}' if isinstance(values, list) else ''}: {UNREAD_TIME}")
                tally["not checked"] += 1
                continue
            verdict, fixed, at, said = clock_judged(clock, ns)
            if key == keys[0]:
                corrected, offered = fixed, _offered_text(at)
            elif verdict == "after_correction" or said == clock.unknown:
                continue                # said of the row's own time only: neither moves this one
            if said:
                named = f"{key} {value}:" if isinstance(values, list) else key if said.startswith("may be") \
                    or verdict == "corrected" else f"{key}:"
                notes.append(f"{named} {said}")
                tally[JUDGED_TALLY[verdict]] += 1
    return corrected, "; ".join(notes) or None, offered


def said_of(tally) -> str:
    """A tally in words, for an output with no analysis' own note."""
    return (", ".join(f"{n} time(s) {kind}" for kind, n in sorted(tally.items())) or "no time to judge") + (
        "; an estimated time is an offer, never a corrected one: do not compare the two as if both were known"
        if tally.get("estimated session") or tally.get("measured session") else "")


def outside_said(tally) -> str:
    """For --clock-corrected's note: the times with no correction that are not simply right, and those a set clock wrote."""
    return ((f", {n} in a session only estimated or measured (time_estimated: an offer, never a corrected time, so do not "
             f"compare it with one as if both were known)"
             if (n := tally["estimated session"] + tally["measured session"]) else "")
            + (f", {tally['after a correction']} written after their session's correction, which need none"
               if tally["after a correction"] else ""))


def clock_corrected(session, rows, keys: tuple, result, log, what: str):
    """`rows` with time_corrected (the first of `keys`, corrected) and clock_note (each of `keys` inside a stretch
    Windows wrote on a wrong clock), as browser-history and timeline --clock-corrected give them (the MCP server's
    rounds r1204 and r1215: agents wrote each window's caveat by hand for Prefetch and evtx times). A key whose value
    is a list (Prefetch's run_times) is checked time by time. The recorded times are never changed."""
    clock = clock_known(session, log, notes=result.notes)
    windows = clock.windows
    tally = collections.Counter()
    for r in rows:
        fixed, note, offered = clock_checked(r, keys, clock, tally)
        r["time_corrected"], r["clock_note"], r["time_estimated"] = _ns_text(fixed), note, offered
        yield r
    result.summary["clock_corrected"] = dict(tally)
    result.notes.append(
        f"--clock-corrected: {len(windows)} stretch(es) Windows wrote on a wrong clock (clock-changes), "
        f"{sum(1 for w in windows if w.get('inferred'))} of them inferred from a log's record order (no change logged: "
        f"flagged, never corrected); "
        f"{tally['corrected']} time(s) corrected, {tally['ambiguous']} left as written where the clock ran the same "
        f"stretch twice, {tally['not known']} outside every such stretch said to be on a clock not known"
        f"{outside_said(tally)}; "
        f"{keys[0]} keeps what {what} recorded, time_corrected the corrected time, clock_note each "
        f"correction (" + ", ".join(keys) + ")")


def with_clock(session, opts, log, result: Result, keys: tuple, what: str, *said: str) -> Result:
    """`result` with clock_corrected's columns where `opts` asks for them (--clock-corrected), its CSV and JSON written
    by its columns; else as it is. `said`: notes on the times that the correction does not fit."""
    if not getattr(opts, "clock_corrected", False):
        return result
    if session.volume.fs_type != "ntfs":
        raise SystemExit("--clock-corrected reads the clock changes this Windows volume logged: an NTFS volume's")
    columns = [name for name, _ in result.columns] + CORRECTED_COLUMNS
    source = result.rows

    def rows(made):
        yield from clock_corrected(session, source, keys, made, log, what)
        made.notes.extend(f"--clock-corrected: {note}" for note in said)
    made = _simple_result(result.analysis, columns, rows)
    made.summary, made.notes = result.summary, result.notes         # the source's rows write to these as they are read
    return made


REGISTRY_ELSEWHERE = ("a hive made elsewhere (Windows' installation image, a profile copied here) keeps the times another "
                      "computer wrote, which this correction does not fit")


def clock_key(clock, key: dict) -> None:
    """A registry key as key_json gives it: written_corrected (ns, as written), clock_note and written_estimated on it
    and each of its subkeys, and clock_corrected, the counts."""
    tally = collections.Counter()
    for item in [key, *key["subkeys"]]:
        row = {"written": cli._time_full(item["written"]) if item["written"] is not None else None}
        fixed, item["clock_note"], item["written_estimated"] = clock_checked(row, ("written",), clock, tally)
        # evidence can hold any time: one corrected to outside the years Python reads never ends the command (the
        # commit security review of f3a56e49)
        item["written_corrected"] = row_time(_ns_text(fixed))
        if fixed is not None and item["written_corrected"] is None:
            item["clock_note"] += "; the corrected time is outside the years that can be read"
    key["clock_corrected"] = dict(tally)


# a finding's fields that hold a time this Windows' clock gave, in ns: not when an account expires, which a person set
CLOCK_FIELD = re.compile(r"(?:^|_)(?:written|time|logon|set|installed|arrival|removal|obtained|connected)(?:$|_)")


def clock_finding(clock, finding: dict) -> list[dict]:
    """The times in what accounts, network, system or usb found, each once, that the clock changes say something of:
    {time, fields (where it is), verdict, corrected, estimated, note}, as clock-changes' check_times judges it."""
    times: dict = {}
    waiting = [("", finding)]
    while waiting:
        path, value = waiting.pop()
        items = value.items() if isinstance(value, dict) else enumerate(value)
        for name, inner in items:
            at = f"{path}[{name}]" if isinstance(name, int) else f"{path}.{name}" if path else str(name)
            if isinstance(inner, (dict, list)):
                waiting.append((at, inner))
            elif type(inner) is int and abs(inner) > 10**17 and isinstance(name, str) and CLOCK_FIELD.search(name):
                times.setdefault(inner, []).append(at)
    out = []
    for ns, fields in sorted(times.items()):
        if row_time(_ns_text(ns)) is None:
            verdict, fixed, offered, note = "not_checked", None, None, UNREAD_TIME
        else:
            verdict, fixed, offered, note = clock_judged(clock, ns)
        if verdict:
            out.append({"time": _ns_text(ns), "fields": sorted(fields), "verdict": verdict, "corrected": _ns_text(fixed),
                        "estimated": _offered_text(offered), "note": note})
    return out


def seconds_with_fraction(ns) -> int | str:
    """Nanoseconds since 1970 as whole seconds and a decimal part (no float error), or an int when whole. The sign
    apart: divmod floors, so -0.5 s was written -1.5, a pre-1970 time a second off (the engineering review's D-1002)."""
    sign, (whole, part) = ("-" if int(ns) < 0 else ""), divmod(abs(int(ns)), 1_000_000_000)
    return f"{sign}{whole}.{part:09d}".rstrip("0").rstrip(".") if part else int(f"{sign}{whole}")


def select_collect(session, opts) -> tuple[list[str], list, int, str]:
    """The target names, the (entry, stream) pairs `collect` copies, their total size, and a warning naming the
    files left out for size ("" if none), which the CLI logs and the GUI shows in the job."""
    from . import targets

    names = opts.target or targets.DEFAULTS.get(session.volume.fs_type)
    if not names:
        raise SystemExit(f"no default targets for {session.volume.fs_type}; pass -t (see --list)")
    case_insensitive = targets.any_case(session)
    apart: list = []
    try:
        selected = list(targets.select(session.index, names, case_insensitive, include_deleted=opts.deleted,
                                       listed_streams=session.volume.fs_type in ("apfs", "hfs"), apart=apart))
        if not opts.no_streams:  # e.g. Zone.Identifier on downloads, or data hidden in a stream
            expanded, seen = [], set()
            for entry, stream in selected:
                for item in [(entry, stream)] if stream else cli._with_streams([entry],
                                                                                fs_type=session.volume.fs_type):
                    if (item[0]["id"], item[1]) not in seen:
                        seen.add((item[0]["id"], item[1]))
                        expanded.append(item)
            selected = expanded
    except KeyError as exc:
        raise SystemExit(str(exc).strip("'\""))
    limit = getattr(opts, "max_size", targets.MAX_FILE_SIZE)
    sizes: dict = {}

    def size_of(entry, stream):         # a stream the index does not list ($UsnJrnl:$J), asked of the volume once
        key = (entry["id"], stream)
        if key not in sizes:
            from . import files

            try:
                fh, _extents, _unit = files.open_entry(session.volume, entry, stream)
                sizes[key] = fh.seek(0, 2)
            except Exception:           # unreadable: no size to go by, as before
                sizes[key] = 0
        return sizes[key]

    selected, skipped = targets.split_oversized(selected, limit, size_of)
    warning = ""
    if skipped:
        shown = ", ".join(cli._printable(e["path"] + (f":{st}" if st else "")) for e, st in skipped[:10])
        warning = (f"{len(skipped)} file(s) larger than {cli._size(limit)} not collected (--max-size raises the "
                   f"limit): {shown}{', ...' if len(skipped) > 10 else ''}")
    if apart:
        shown = ", ".join(cli._printable(e["path"]) + (" (deleted)" if e["deleted"] else "") for e in apart[:10])
        warning += (". " if warning else "") + (f"{len(apart)} file(s) with sign-ins or keys of AI apps not collected (the target ai-agents-keys takes "
                                                f"them): {shown}{', ...' if len(apart) > 10 else ''}")
    total = sum(targets.item_size(e, st, size_of) for e, st in selected)
    return names, selected, total, warning


def collect_unmatched(session, names: list, selected: list) -> str:
    """What select_collect looked for and did not take, in words ("": everything was there). A set that has no user's registry
    hive is copied as well as a whole one, and looked whole (the Windows audit of 2027-01-01)."""
    from . import targets

    none = targets.unmatched(names, selected, targets.any_case(session))
    return f"looked for, and no file was there to take: {'; '.join(none)}" if none else ""


# -- check-image -------------------------------------------------------------------------------------

MAX_PLACED_FILES = 20     # files named for one damaged range on one volume


def files_in_range(volume, index, lo: int, hi: int, log=lambda message: None) -> str:
    """The files whose data overlaps volume bytes [lo, hi) (owner.py), and on UDF those earlier directory versions name
    (udfhistory.py), as one line."""
    from . import owner

    table = owner.build(volume, index, log)
    found, more = owner.overlapping(index, table, lo, hi, MAX_PLACED_FILES)
    names = [cli._printable(item["path"]) + (f":{cli._printable(item['stream'])}" if item["stream"] else "")
             + (" (deleted)" if item["deleted"] else "") for item in found]
    checked = 0
    if volume.fs_type == "udf":
        from . import udfhistory

        for item in udfhistory.history(volume.fs, log):
            checked += 1
            if any(o is not None and o < hi and lo < o + n for o, n in item.version.runs):
                names.append(f"{cli._printable(item.path)} (an earlier directory version names it: udf-history)")
    if not names:
        # Say what was looked at, so "nothing here" is not read as "not checked".
        if volume.fs_type == "udf":
            return (f"no indexed file's data, and none of the {checked} files earlier directory versions name "
                    f"(udf-history)")
        if volume.fs_type == "fat":
            return ("no indexed file's data (files in orphaned directories, which fat-orphans finds, were not "
                    "checked)")
        return "no indexed file's data"
    shown = names[:MAX_PLACED_FILES]
    more += len(names) - len(shown)
    return ", ".join(shown) + (f" and {more} more" if more else "")


def place_findings(rows, volumes, log=lambda message: None) -> None:
    """Add "files" to each finding row of a disk range: per volume it overlaps, the files whose data is there.
    `volumes`: (label, disk offset, size, run) for each volume one range of the disk holds; run(fn) calls
    fn(volume, index) under whatever locks it needs, or is None when the volume is not indexed."""
    for row in rows:
        start, end = row["offset"], row["offset"] + row["length"]
        if not row.get("finding") or not row["length"] or row.get("whole"):
            continue
        parts = []
        for label, offset, size, run in volumes:
            lo, hi = max(start, offset), min(end, offset + size)
            if lo >= hi:
                continue
            if run is None:
                parts.append(f"volume {label}: not indexed (index it to name the files here)")
                continue
            try:
                parts.append(f"volume {label}: " + run(lambda volume, index: files_in_range(
                    volume, index, lo - offset, hi - offset, log)))
            except Exception as exc:
                parts.append(f"volume {label}: not read ({cli._printable(str(exc))[:200]})")
        row["files"] = "; ".join(parts) if parts else "in no volume (partition gaps or tables)"


PROGRESS_SECONDS = 5           # check-image's progress (and a GUI job's cancel) at least this often
CHECK_BATCH = 1024             # chunks fetched ahead at once by check-image


MAX_IMAGE_HASHES = 32        # an AFF4 image's image-level block-map hash values checked (a crafted one can hold many)


# -- check-disk --------------------------------------------------------------------------------------


# -- hashset ---------------------------------------------------------------------------------------------

HASHSET_COLUMNS = ["path", "deleted", "size", "md5", "sha1", "sha256", "sha384", "verdict", "sets", "note",
                   "clusters", "clusters_in_use"]
HASHSET_SHOW = ("matches", "known-bad", "not-known-good", "all")
HASHSET_LOG_EVERY = 1000        # files hashed between progress lines


HASHSET_RANK = {"none": 0, "conflict": 1, "md5-only": 2, "match": 3}
HASHSET_SAID = {"match": "by {by}", "md5-only": "by md5 alone: a lead, not set aside",
                "conflict": "conflict: {by}"}


# Analyses moved to their own modules (the owner's lifecycle choice of 2026-12-19), their names kept here for callers
from .analyses.aiagents import (AI_AGENT_COLUMNS, run_ai_agents)  # noqa: E402,F401
from .analyses.browserprofiles import (BROWSER_PROFILE_COLUMNS, run_browser_profiles)  # noqa: E402,F401
from .analyses.aisettings import (AI_SETTING_COLUMNS, run_ai_settings)  # noqa: E402,F401
from .analyses.linuxsoftware import (PACKAGE_COLUMNS, PACKAGE_LOGS, WEBAPP_COLUMNS,  # noqa: E402,F401
                                     run_containers, run_packages, run_webapps)
from .analyses.macos import (_one_copy, _seconds_text, run_biome, run_ds_store, run_fsevents, run_quarantine, run_spotlight, run_tcc, run_unified_log)  # noqa: E402,F401
from .analyses.winexec import (_userassist_count_note, run_execution, run_prefetch)  # noqa: E402,F401
from .analyses.winshell import (run_jumplists, run_lnk, run_recent, run_shellbags)  # noqa: E402,F401
from .analyses.linuxfs import (_XfsLogBlocks, _XfsLogClaims, _earlier_name, _ext_time, _live_overlap, _read_pieces, run_ext_deleted, run_ext_journal, run_f2fs_deleted, run_reiserfs_deleted, run_xfs_deleted, run_xfs_log)  # noqa: E402,F401
from .analyses.mail import (_cross_reference_search_index, _indexed_messages, _indexed_only, _indexed_only_row, run_mail, run_mail_diff)  # noqa: E402,F401
from .analyses.winapps import (_OnVolume, run_forte_agent, run_google_drive, run_search_index, run_srum, run_sticky_notes, run_tasks)  # noqa: E402,F401
from .analyses.linuxaudit import run_linuxaudit  # noqa: E402,F401
from .analyses.linuxsys import (_collapsed, run_installs, run_logins, run_persistence, run_systemd_journal, run_text_logs)  # noqa: E402,F401
from .analyses.records import (_dhcp_adapter, _state_in_utc, run_browser_history, run_evtx, run_pcap)  # noqa: E402,F401
from .analyses.recovery import (_udf_removal, run_burns, run_fat_orphans, run_recycle_bin, run_udf_history)  # noqa: E402,F401
from .analyses.content import (_selected_files, run_doc_meta, run_exif, run_grep, run_yara, run_zipscan)  # noqa: E402,F401
from .analyses.checks import (_duration, run_check_archive, run_check_disk, run_check_image, run_check_times, run_check_volume)  # noqa: E402,F401
from .analyses.ntfs import (_deleted_as, _lifecycles, _lifecycles_with, _refs_index_slack, _replacement, run_dedup, run_index_slack, run_journal, run_logfile, run_mlog)  # noqa: E402,F401
from .analyses.volumes import (run_free_search, run_mft_search, run_nonzero_map, run_pageranges, run_zfs_history)  # noqa: E402,F401
from .analyses.casework import (IndexChanged, _diff_by_folder, _diff_category, _diff_into_images, _diff_root, run_collect_dry, run_diff, run_hashset, run_timeline)  # noqa: E402,F401
from .analyses.winruns import (_clock_sessions, _command_folders, _count_after, _uninstall_of, run_clock_changes, run_launched, run_ps_history)  # noqa: E402,F401
from .analyses.inventory import (run_crypto_inventory, run_explorer, run_owner, run_sqlite)  # noqa: E402,F401

for _name in [name for name in globals() if name.startswith("run_")]:      # each keeps account of what it was not given
    globals()[_name] = account.analysis(globals()[_name])
