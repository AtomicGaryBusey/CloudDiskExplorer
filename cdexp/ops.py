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

from . import cli, private, rawread, registry
from .winpath import io_path, sqlite_path

Renderer = Callable[[Iterable[dict], dict], Iterator[str]]


@dataclass
class Result:
    analysis: str
    columns: list[tuple[str, str]]          # (row key, label) shown in the GUI
    rows: Iterable[dict]                    # consumed once
    renderers: dict[str, Renderer]          # format -> text chunks
    summary: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)   # what the CLI logs to stderr afterwards

    @property
    def formats(self) -> list[str]:
        return list(self.renderers)

    def render(self, fmt: str, rows: Iterable[dict] | None = None) -> Iterator[str]:
        return self.renderers[fmt](self.rows if rows is None else rows, self.summary)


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

JOURNAL_COLUMNS = ["usn", "time", "reasons", "file", "parent", "name", "path", "attributes", "source",
                   "security_id", "version", "renamed_from", "file_now", "took_name_of", "name_taken_by"]
MAX_NAMED_FILES = 1_000_000     # files a journal name filter follows through their other names
MAX_PENDING_RENAMES = 100_000   # RENAME_OLD_NAME records held until their RENAME_NEW_NAME
MAX_REPLACEMENTS = 100_000      # names given up, and replacements found, held by journal's first pass


LIFECYCLE_COLUMNS = ["file", "path", "names", "name_times", "first", "last", "created", "deleted", "deleted_as",
                     "records", "closes", "reasons", "took_name_of", "name_taken_by", "file_now", "hard_links"]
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

ORPHAN_COLUMNS = ["directory", "parent", "name", "path", "kind", "size", "file_type", "type_mismatch", "sha256",
                  "first_cluster", "data_offset", "data_runs", "unread_bytes", "contents", "name_from", "created", "modified", "accessed",
                  "entry_offset"]


# -- recycle-bin -----------------------------------------------------------------------------------------

RECYCLE_COLUMNS = ["original_path", "deleted", "size", "format", "user", "record", "drive", "purged", "removed",
                   "removed_how", "contents", "contents_kind", "contents_type", "contents_type_mismatch",
                   "contents_sha256", "contents_read_from", "members", "members_total", "other_names",
                   "record_file", "record_file_deleted", "note"]
MAX_BIN_MEMBERS = 100           # a recycled folder's files given in its row (members_total counts them all)
MAX_BIN_NAMES = 1_000_000        # Recycle Bin contents names (and renames out of the bin) the journal pass keeps
MAX_SHADOW_LOOKUPS = 16          # shadow copies searched for an item that is not on the volume
MAX_SHADOW_RECORDS = 10_000      # record files read from shadow copies' Recycle Bins
MAX_SHADOW_RECORD_BYTES = 256 << 20   # and their bytes, in all


OTHER_NAMES_SAID = 3     # a recycled file's other names said in its note (all in other_names)


# -- evtx ------------------------------------------------------------------------------------------------

EVTX_COLUMNS = ["file", "record", "time_created", "event_id", "level", "provider", "channel", "computer", "user_sid",
                "data", "decoded", "account", "logon_type", "logon_address", "chunk", "recovered"]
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
                   "search_from", "visit_count", "typed", "transition", "visit_id", "from_visit", "download_path", "received_bytes",
                   "total_bytes", "state", "end_time", "referrer", "mime_type", "same_as", "times_seen", "last_time"]


HISTORY_REACH_NS = 86_400 * 1_000_000_000   # a zone the System log names covers a day either side of its events


# -- exif ------------------------------------------------------------------------------------------------

EXIF_COLUMNS = ["file", "deleted", "media", "make", "model", "software", "datetime_original", "datetime_digitized", "datetime",
                "latitude", "longitude", "altitude", "gps_time", "map_datum", "gps_edit_signs", "orientation", "width",
                "height", "duration", "note", "latitude_dms", "longitude_dms"]
OTHER_VIDEO = ("avi", "mkv", "wmv", "asf", "mpg", "mpeg", "m2v", "vob", "flv", "webm", "ogv", "mts", "m2ts", "ts",
               "divx", "rm", "rmvb")    # video exif does not read: named, not read


# -- zipscan ---------------------------------------------------------------------------------------------

ZIPSCAN_OVERLAP = 136 << 10      # a record's most: a 46-byte header, a name and an extra field of 64 KiB each


# -- logins ----------------------------------------------------------------------------------------------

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
                    "note"]
DOC_EXTENSIONS = ("doc", "dot", "xls", "xlt", "ppt", "pot", "pps", "msg", "vsd", "pub", "docx", "docm", "dotx", "dotm",
                  "xlsx", "xlsm", "xltx", "xltm", "pptx", "pptm", "potx", "potm", "ppsx", "ppsm", "pdf")


MAX_RECOVERED_CHECKS = 20_000   # recovered files whose first bytes doc-meta reads for a document's


MAX_RECOVERED_NAMED = 50       # recovered files looked at and left out, named in a note (the rest counted)


def recovered_documents(session, opts, log) -> dict:
    """{"items": [...], "notes": [...]}: the documents the volume's own recovery finds (fat-orphans on FAT and exFAT,
    udf-history on UDF, ext-deleted on ext), each a file whose first bytes are an OLE file's, a zip's or a PDF's, read from
    its data runs (volume byte ranges) through the volume."""
    import argparse

    from . import docmeta, filetype

    fs_type = session.volume.fs_type
    runner = {"fat": ("fat-orphans", run_fat_orphans), "exfat": ("fat-orphans", run_fat_orphans),
              "udf": ("udf-history", run_udf_history), "ext": ("ext-deleted", run_ext_deleted)}.get(fs_type)
    if runner is None:
        return {"items": [], "notes": [f"--recovered reads what fat-orphans, udf-history and ext-deleted recover (FAT, "
                                       f"exFAT, UDF, ext); on {fs_type} deleted documents are in the index already"]}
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
        size = row.get("size")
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
        try:
            head = read(0, 8)
        except Exception:
            unread.add(path)
            continue
        if not docmeta.is_document_start(head):
            not_documents.add(path)
            continue
        if size > docmeta.MAX_FILE:
            items.append({"path": path, "source": source, "runs_text": runs_text,
                          "read": lambda size=size: (_ for _ in ()).throw(
                              ValueError(f"{size} bytes, larger than {docmeta.MAX_FILE}"))})
            continue
        items.append({"path": path, "source": source, "runs_text": runs_text,
                      "read": lambda read=read, size=size: read(0, size)})
    notes = [f"more than {MAX_RECOVERED_CHECKS} recovered files: the rest were not looked at"] if capped else []
    if len(not_documents) or not_documents.dropped:
        notes.append(f"{len(not_documents) + not_documents.dropped} recovered file(s) looked at are not documents by "
                     f"their first bytes: " + not_documents.said(show=cli._printable))
    if len(unread) or unread.dropped:
        notes.append(f"{len(unread) + unread.dropped} recovered file(s) looked at could not be read from their data "
                     f"runs: " + unread.said(show=cli._printable))
    return {"items": items, "notes": notes, "source": source, "checked": checked,
            "not_documents": len(not_documents) + not_documents.dropped, "unread": len(unread) + unread.dropped}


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
                 "segment", "tombstone", "fields"]


XFS_DELETED_COLUMNS = ["inode", "names", "deleted", "modified", "accessed", "created", "blocks", "size_up_to",
                       "extents", "blocks_state", "file_type", "blocks_sha256", "note"]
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
                       "executable", "last_used", "requirement", "path", "created", "modified", "changed", "note"]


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
                    "uninstall_match", "sources", "paths", "folders", "per_path", "note"]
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
DEVICE_PREFIX = re.compile(r"^\\(?:device\\harddiskvolume\d+|volume\{[0-9a-f-]+\})(?=\\|$)")


def _windows_path(path: str | None) -> tuple[str | None, str] | None:
    """(drive letter or None, the path from its volume's root, lower case) of a program's path or an InstallLocation,
    whatever form it came in: a drive letter, \\??\\, a known folder's GUID put back, or a device (\\Device\\
    HarddiskVolumeN, \\Volume{GUID}) as BAM writes it, whose drive is not known (None). None for another form."""
    if not path:
        return None
    text = path.strip().strip('"').replace("/", "\\").lower()
    for prefix in ("\\??\\", "\\\\?\\"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    head, _, rest = text.partition("\\")
    if head in KNOWN_FOLDERS:
        text = KNOWN_FOLDERS[head] + "\\" + rest
    if re.match(r"^[a-z]:(?:\\|$)", text):
        return text[0], (text[2:].rstrip("\\") or "\\")
    device = DEVICE_PREFIX.match(text)
    if device:
        return None, (text[device.end():].rstrip("\\") or "\\")
    return None


def _uninstall_of(paths: list, name: str, programs: list) -> tuple[str | None, str | None]:
    """(the Uninstall entries that name a program run, how): every entry whose InstallLocation (a program's folder,
    PROGRAM_FOLDER) holds one of its paths, the most specific first, the drives compared where both are known; else
    every entry whose name's first word is the file name's (an inference), but not one whose InstallLocation holds
    none of its paths. (None, None) where none does."""
    runs = [p for p in (_windows_path(x) for x in paths) if p]
    held, unchecked = [], False
    for program in programs:
        place = _windows_path(program.get("install_location"))
        if place is None or place[0] is None or not PROGRAM_FOLDER.fullmatch(place[1]):
            continue                    # no drive letter, or not a folder one program can own
        for drive, path in runs:
            if path.startswith(place[1] + "\\") and (drive is None or drive == place[0]):
                held.append((len(place[1]), program, bool(STANDARD_PROGRAM_FOLDER.fullmatch(place[1]))))
                unchecked |= drive is None
                break
    if held:
        held.sort(key=lambda item: -item[0])
        standard = all(item[2] for item in held)
        names = [item[1]["name"] for item in held]
        shown = " | ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")
        how = (f"its folder: InstallLocation {held[0][1]['install_location']}" if len(held) == 1 else
               f"its folder, held by {len(held)} entries' InstallLocations, the most specific first "
               f"({held[0][1]['install_location']})")
        if not standard:
            how += ("; a folder outside the standard program folders (Program Files, AppData\\Local\\Programs): "
                    "an inference, as anyone can name any folder there")
        if unchecked:
            how += "; its path names a device, not a drive, so which volume was not checked"
        return shown, how
    # by name: the entry's first word is the file name's first word, a bitness or version number at its end aside
    # (CCleaner64, Eraser 6.2), never a word that only begins it (googledrivesync is not Google Chrome's); an entry
    # that gives an InstallLocation is taken only where that folder holds one of its paths
    first = re.match(r"[a-z]+", name.lower())
    stem = first.group(0) if first else ""
    matched = []
    for program in programs:
        word = re.match(r"[a-z]+", (program.get("name") or "").lower())
        if not word or len(word.group(0)) < 4 or word.group(0) != stem:
            continue
        if program.get("install_location"):
            place = _windows_path(program["install_location"])
            if place is None or place[0] is None or not PROGRAM_FOLDER.fullmatch(place[1]) or runs and not any(
                    path.startswith(place[1] + "\\") and (drive is None or drive == place[0]) for drive, path in runs):
                continue
        matched.append(program)
    if not matched:
        return None, None
    shown = " | ".join(p["name"] for p in matched[:3]) + (f" and {len(matched) - 3} more" if len(matched) > 3 else "")
    return shown, ("its name (the entry's first word is the file name's: an inference)" if len(matched) == 1 else
                   f"its name, by {len(matched)} entries alike (each one's first word is the file name's: an inference)")

MAX_LAUNCHED_PATHS = 8          # paths listed for one program


def _program_key(path: str | None, cut: bool = False) -> tuple[str, str] | None:
    """(key, name) of an executable's path, any separator: the file name upper-cased and cut at 29 characters, as a
    prefetch file's name is; None where it is not an .exe. `cut`: a prefetch file's name, which at 29 characters has
    lost its end, .EXE included."""
    name = (path or "").replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    if not name.lower().endswith(".exe") and not (cut and len(name) == 29):
        return None
    return name.upper()[:29], name


def _per_path_text(per_path: dict) -> str | None:
    """Where a program's name was seen in two or more folders: each path, by what, with its runs where counted."""
    if len(per_path) < 2:
        return None
    parts = []
    for held in per_path.values():
        seen = ", ".join(f"{source} {runs} run(s)" if runs is not None else source
                         for source, runs in sorted(held["sources"].items()))
        parts.append(f"{held['path']}: {seen}")
    return " | ".join(parts)


LAUNCHED_SHARES = (58, 15, 13, 14)     # each source's share of launched's time, per cent (the W10 image, measured)


def run_launched(session, opts, log) -> Result:
    """Every program Windows recorded as run, one row each, across Prefetch (run counts and last run), UserAssist (a
    user's launches from Explorer), BAM (last run, per user), the Shimcache and Amcache (files Windows saw, which is
    not a run), and jump lists (programs that opened files). The MCP server's round r1203, ask 6: an "ever launched"
    summary, put together by hand from five analyses before. Executables are joined by file name, cut at 29
    characters as Prefetch cuts them, so two programs of one name in different folders are one row (paths lists
    them); jump lists name a program by its AppID, not its file, and are rows of their own."""
    import types as _types

    from .gui.analysis import KINDS

    programs: dict = {}
    notes: list = []
    left_out = Counter()

    def entry(key, name):
        got = programs.get(key)
        if got is None:
            got = programs[key] = {"program": name, "sources": set(), "paths": [], "prefetch_runs": None,
                                   "prefetch_files": 0, "prefetch_first": None, "prefetch_last": None,
                                   "userassist_runs": None, "userassist_last": None, "bam_last": None,
                                   "users": set(), "shimcache": 0, "amcache": 0, "jumplist": False,
                                   "per_path": {}}
        if len(name) > len(got["program"]):
            got["program"] = name            # the whole name, where Prefetch gave it cut
        return got

    def later(a, b):
        return b if a is None or (b is not None and b > a) else a

    def add_path(got, path):
        if path and path not in got["paths"] and len(got["paths"]) < MAX_LAUNCHED_PATHS:
            got["paths"].append(path)

    def per(got, path, source, runs=None):
        """What each path of a program's name was seen by, and its runs: one row joins same-named programs from
        different folders, and their counts were added together (the MCP server's round r1218: whois.exe from
        D:\\Drivers\\Whois and C:\\Program Files\\Whois)."""
        if not path:
            return
        key = path.casefold()
        if key not in got["per_path"] and len(got["per_path"]) >= MAX_LAUNCHED_PATHS:
            return
        held = got["per_path"].setdefault(key, {"path": path, "sources": {}})
        if runs is None:
            held["sources"].setdefault(source, None)
        else:
            held["sources"][source] = (held["sources"].get(source) or 0) + runs

    # each step as "read K of 100", which a GUI job and the MCP server take its progress from: launched ran 315 s with
    # none (the MCP server's round r1218). In hundredths by each source's share of the time, not quarters: the
    # registry's step is over half the run (measured on the Windows 10 image: 58, 15, 13 and 14 per cent), and an
    # estimate taken from equal quarters grew from 431 s to 1,323 s (the MCP server's round r1221)
    log(f"read 0 of 100 (source 1 of 4); reading execution evidence in the registry (UserAssist, Shimcache, Amcache, "
        f"BAM)")
    try:
        execution = run_execution(session, _types.SimpleNamespace(**KINDS["execution"][1]), lambda m: None)
        for row in execution.rows:
            known = _program_key(row["path"])
            if known is None:
                left_out[row["source"]] += 1
                continue
            got = entry(*known)
            got["sources"].add(row["source"])
            add_path(got, row["path"])
            per(got, row["path"], row["source"], row.get("run_count") if row["source"] == "userassist" else None)
            if row["source"] == "userassist":
                got["userassist_runs"] = (got["userassist_runs"] or 0) + (row["run_count"] or 0)
                got["userassist_last"] = later(got["userassist_last"], row["time"])
                if row["user"]:
                    got["users"].add(row["user"])
            elif row["source"] == "bam":
                got["bam_last"] = later(got["bam_last"], row["time"])
                if row["user"]:
                    got["users"].add(row["user"])
            elif row["source"] in ("shimcache", "amcache"):
                got[row["source"]] += 1
        notes.extend(f"execution: {n}" for n in execution.notes if "not found" in n or "not read" in n)
    except SystemExit as exc:
        notes.append(f"the registry's execution evidence not read: {exc}")
    log(f"read {LAUNCHED_SHARES[0]} of 100 (source 2 of 4); reading Prefetch's run counts")
    try:
        prefetch_opts = _types.SimpleNamespace(**{**KINDS["prefetch"][1], "list_only": True, "run_counts": True})
        for row in run_prefetch(session, prefetch_opts, lambda m: None).rows:
            known = _program_key(row["executable"], cut=True)
            if known is None:
                left_out["prefetch"] += 1
                continue
            got = entry(*known)
            got["sources"].add("prefetch")
            got["prefetch_files"] += 1
            per(got, row.get("executable_path"), "prefetch", row["run_count"] if row["run_count"] is not None else None)
            if row["run_count"] is not None:
                got["prefetch_runs"] = (got["prefetch_runs"] or 0) + row["run_count"]
            got["prefetch_last"] = later(got["prefetch_last"], row["last_run"])
            if row["file_created"] and (got["prefetch_first"] is None or row["file_created"] < got["prefetch_first"]):
                got["prefetch_first"] = row["file_created"]
    except SystemExit as exc:
        notes.append(f"Prefetch not read: {exc}")
    log(f"read {sum(LAUNCHED_SHARES[:2])} of 100 (source 3 of 4); reading the installed programs (Uninstall keys)")
    try:
        from . import winsys

        uninstall = [p for finding in winsys.find_system(session.volume, session.disk, session.index)
                     for p in finding.get("programs") or []]
    except Exception as exc:     # not Windows, or a hive not read: said, the column left empty
        uninstall = []
        notes.append(f"the installed programs (Uninstall keys) not read: {cli._printable(str(exc))[:200]}")
    log(f"read {sum(LAUNCHED_SHARES[:3])} of 100 (source 4 of 4); reading jump lists")
    apps: dict = {}
    try:
        for row in run_jumplists(session, _types.SimpleNamespace(**KINDS["jumplists"][1]), lambda m: None).rows:
            app = row.get("application") or "unknown AppID"
            if app == "unknown AppID":
                app = f"unknown AppID {row.get('app_id')}"
            got = apps.setdefault(app, {"last": None, "entries": 0, "users": set()})
            got["entries"] += row.get("times") or 1
            got["last"] = later(got["last"], row.get("last_access"))
            if row.get("user"):
                got["users"].add(row["user"])
    except SystemExit as exc:
        notes.append(f"jump lists not read: {exc}")

    def rows():
        made = []
        for got in programs.values():
            ran = bool(got["sources"] & {"prefetch", "userassist", "bam"})
            last, came = None, None
            for value, where in ((got["prefetch_last"], "prefetch"), (got["userassist_last"], "userassist"),
                                 (got["bam_last"], "bam")):
                if value is not None and (last is None or value > last):
                    last, came = value, where
            entry, how = _uninstall_of(got["paths"], got["program"], uninstall)
            made.append({"program": got["program"], "ran": "yes" if ran else "no run recorded",
                         "uninstall_entry": entry, "uninstall_match": how,
                         "last_run": last, "last_run_from": came, "prefetch_runs": got["prefetch_runs"],
                         "prefetch_files": got["prefetch_files"] or None, "prefetch_first": got["prefetch_first"],
                         "userassist_runs": got["userassist_runs"], "bam_last": got["bam_last"],
                         "users": " | ".join(sorted(got["users"])) or None, "shimcache": got["shimcache"] or None,
                         "amcache": got["amcache"] or None, "sources": " ".join(sorted(got["sources"])),
                         "paths": " | ".join(got["paths"]) or None,
                         # how many folders this name ran or was seen from: past 1, the row joins programs from
                         # different folders and its counts are their sum (per_path splits them; the MCP server's
                         # round r1220: whois.exe from D:\ and C:\ read as one program)
                         "folders": len({p.casefold().replace("/", "\\").rsplit("\\", 1)[0]
                                         for p in got["paths"]}) or None,
                         "per_path": _per_path_text(got["per_path"]),
                         "jump_list": None,
                         "note": None if ran else "only the Shimcache or Amcache: a file Windows saw, which is not "
                                                  "a run"})
        for app, got in apps.items():
            # an AppID cdexp computed from an executable's path names that executable: joined to its row (the
            # AppID is the hash of that path, so the match is exact, not by name alone)
            computed = re.search(r"\(computed from (.+\.exe)\)$", app, re.IGNORECASE)
            known = _program_key(computed.group(1)) if computed else None
            row = next((r for r in made if known and _program_key(r["program"]) and
                        _program_key(r["program"])[0] == known[0] and r["sources"] != "jumplists"), None)
            if row is not None:
                row["sources"] = " ".join(sorted(set(row["sources"].split()) | {"jumplists"}))
                row["ran"] = "yes"
                row["jump_list"] = f"{app}: {got['entries']} entries" + (
                    f", last {got['last']}" if got["last"] else "")
                if row["note"] and row["note"].startswith("only the Shimcache"):
                    row["note"] = None
                continue
            made.append({"program": app, "ran": "yes", "last_run": got["last"], "last_run_from": "jumplists",
                         "prefetch_runs": None, "prefetch_files": None, "prefetch_first": None,
                         "userassist_runs": None, "bam_last": None, "users": " | ".join(sorted(got["users"])) or None,
                         "shimcache": None, "amcache": None, "sources": "jumplists", "paths": None, "folders": None, "jump_list": None,
                         "uninstall_entry": None, "uninstall_match": None,
                         "note": f"a jump list's program, named by its AppID ({got['entries']} entries): it opened "
                                 f"files; not joined to an executable: its AppID was not computed from one's path"})
        made.sort(key=lambda r: r["last_run"] or "", reverse=True)     # latest run first; none last
        yield from made
        result.summary.update(programs=len(programs), ran=sum(1 for r in made if r["ran"] == "yes"),
                              jump_list_programs=len(apps), **({"left_out": dict(left_out)} if left_out else {}))
        # Ran, and installed by no Uninstall key: listed (the MCP server's round r1219: worked out by hand from the
        # rows, bettercap, Burp Suite and SDelete on the Windows 10 image); only where Uninstall keys were read
        if uninstall:
            loose = sorted(r["program"] for r in made if r["ran"] == "yes" and not r["uninstall_entry"])
            result.summary["ran_not_installed"] = loose[:MAX_RAN_NOT_INSTALLED]
            if loose:
                result.notes.append(
                    f"{len(loose)} program(s) ran with no Uninstall key matching them (summary.ran_not_installed"
                    + (f", the first {MAX_RAN_NOT_INSTALLED}" if len(loose) > MAX_RAN_NOT_INSTALLED else "")
                    + "): copied in or unpacked, portable, part of Windows or of another program, or removed after; "
                      "where each ran from is in its paths")
        joined = sorted(r["program"] for r in made if (r.get("folders") or 0) > 1)
        result.summary["joined_folders"] = joined[:MAX_RAN_NOT_INSTALLED]
        if joined:
            # said once, by name, not left to a column a call may not ask for (the MCP server's round r1220)
            result.notes.append(
                f"{len(joined)} row(s) join programs of one name from different folders, their counts added "
                f"together: {', '.join(joined[:10])}{' and more' if len(joined) > 10 else ''} (summary."
                f"joined_folders; folders counts them, per_path gives each folder's own sources and runs)")
        result.notes.append(
            "one row per program: executables joined by file name (upper-cased and cut at 29 characters, as Prefetch "
            "cuts it), so programs of one name in different folders are one row (paths lists up to "
            f"{MAX_LAUNCHED_PATHS}); ran is yes where Prefetch, UserAssist or BAM records a run, or a jump list shows "
            "the program opened files (a jump list whose AppID cdexp computed from an executable's path is joined to "
            "it, in jump_list; the others are rows of their own); the Shimcache and Amcache list files Windows saw, which is not a run (on "
            "Windows 8 and later the Shimcache's entries are not executions). last_run is the latest of Prefetch's "
            "last run, UserAssist's and BAM's; prefetch_first is the earliest prefetch file's creation, as a rule "
            "the first run Prefetch kept. Times are UTC. A program run and since cleared from all five leaves no "
            "row: this is what they hold, not every program ever run. uninstall_entry names the installed program "
            "(an Uninstall key) whose folder holds it, or whose name begins its file name (an inference, said in "
            "uninstall_match); none where no Uninstall key does: a program that ran with none was removed after, "
            "is portable (never installed), or keeps no folder there"
            + (f"; left out, not .exe files: {dict(left_out)} (shortcuts, folders, GUIDs in UserAssist)"
               if left_out else ""))
        result.notes.extend(notes)

    result = Result("launched", [(c, c.replace("_", " ")) for c in LAUNCHED_COLUMNS], [], {})
    result.rows = rows()
    result.renderers = {"csv": lambda rows, _s: (_csv_line(r) for r in [LAUNCHED_COLUMNS] + [
        [x[c] if x[c] is not None else "" for c in LAUNCHED_COLUMNS] for x in rows]), "json": _jsonl}
    return result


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
    return found, missing


FORTE_COLUMNS = ["folder", "kind", "group", "subscribed", "store", "articles", "name", "address", "server",
                 "subject", "date", "message_id", "newsgroups", "newsreader", "body", "from_this_account", "note"]
MAX_FORTE_FILE = 256 << 20          # bytes of one of Agent's files read
MAX_FORTE_ARTICLES = 1_000_000      # articles given from one Data folder


def _read_capped(session, row, limit) -> bytes:
    from . import files

    if (row["size"] or 0) > limit:
        raise ValueError(f"{row['size']} bytes, larger than {limit}")
    return b"".join(files.stream(session.volume, session.disk, row))[:limit]


def _simple_result(kind, columns, rows) -> Result:
    def as_csv(rows, _summary):
        yield _csv_line(columns)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in columns])

    result = Result(kind, [(c, c.replace("_", " ")) for c in columns], [], {})
    result.rows = rows(result)
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


MAIL_COLUMNS = ["store", "store_index", "user", "deleted", "folder", "orphan", "orphan_basis", "kind", "newsgroups", "subject", "sender", "from", "to", "cc", "date",
                "recipients", "delivered", "submitted", "created", "modified", "conversation_topic", "attachments",
                "attachment_count", "attachment_sha256", "attachment_mentioned", "attachments_removed", "body_format", "body_length", "body_preview", "identifier", "message_id",
                "from_owner", "filled_from_index", "note", "body"]
SENT_FOLDERS = {"sent items", "sent", "sent mail", "sent messages", "outbox"}
# mail other programs keep, which mail does not read: (what, SQL LIKE patterns on the name)
UNREAD_MAIL = [("Windows Live Mail, Windows Mail or loose messages (.eml)", ("%.eml",)),
               ("Apple Mail (.emlx)", ("%.emlx", "%.partial.emlx")),
               ("Outlook for Mac (.olk14Message, .olk15Message)", ("%.olk14message", "%.olk15message")),
               ("Lotus Notes databases (.nsf)", ("%.nsf",)),
               ("Eudora mailboxes (.mbx)", ("%.mbx",))]
_ADDRESS = __import__("re").compile(r"<([^<>@\s]+@[^<>@\s]+)>|([^\s<>,;\"@]+@[^\s<>,;\"@]+)")
MAX_ADDRESS_TEXT = 1024         # a From header searched for an address, at most: the evidence's text, and a search
                                # that fails at every start is quadratic in its length (the commit security review)


def _mail_address(m) -> str | None:
    """A message's sender's address, casefolded: its own, else the one in its From header."""
    if m.get("sender_address") and "@" in m["sender_address"]:
        return m["sender_address"].strip().casefold()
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


def run_ps_history(session, opts, log) -> Result:
    """PowerShell's command history (pshistory.py): each PSReadLine history file named, or under each folder named,
    or with none every user's, live and deleted: one row per command, in the file's order, with the program it would
    start and, where Prefetch has that program, its run count and last run times. The history records no times: the
    run times are the PROGRAM's, from any shell or script, set beside the line as candidates (the MCP server's eval
    round r1205: an agent lined them up by hand)."""
    from . import pshistory

    found, missing = _artifact_files(session, opts, pshistory.HISTORY,
                                     lambda name: name.lower().endswith("_history.txt"))
    log(f"reading {len(found)} history file(s)")
    runs: dict = {}                 # a program's file name, lower case -> {"names", "count", "times"}
    prefetch_note = None
    if found and session.volume.fs_type in ("ntfs", "refs", "fat", "exfat"):
        import types as _types

        from .gui.analysis import KINDS

        # said, as it is most of the time taken (the MCP server's round r1221: over 60 s on a 564-byte history)
        log("reading Prefetch for the programs' run times (most of this job's time)")
        try:
            for row in run_prefetch(session, _types.SimpleNamespace(**KINDS["prefetch"][1]), lambda m: None).rows:
                name = str(row.get("executable") or "").lower()
                if not name:
                    continue
                got = runs.setdefault(name, {"names": set(), "count": 0, "times": set()})
                got["names"].add(row["executable"])
                got["count"] += row.get("run_count") or 0
                got["times"].update(t for t in row.get("run_times") or [] if t)
        except (SystemExit, Exception) as exc:
            prefetch_note = f"Prefetch not read, so no run times are given: {cli._printable(str(exc))[:200]}"
    problems = []

    def ran(program: str):
        """The Prefetch entries of a program's name: NAME itself, or NAME.exe and NAME.com for a bare name; Prefetch
        cuts a name at 29 characters."""
        wanted = [program] if "." in program else [program + ".exe", program + ".com"]
        hit = [runs[w[:29]] for w in wanted if w[:29] in runs]
        if not hit:
            return None
        return (sorted(n for h in hit for n in h["names"]), sum(h["count"] for h in hit),
                sorted({t for h in hit for t in h["times"]}, reverse=True))

    def rows(result):
        commands = programs = with_runs = 0
        files = []
        whole = True                # every history read in full: else no line is paired with a run
        for (path, deleted), row in sorted(found.items()):
            try:
                if (row["size"] or 0) > pshistory.MAX_HISTORY:
                    raise ValueError(f"{row['size']} bytes, larger than {pshistory.MAX_HISTORY}")
                raw = _read_capped(session, row, pshistory.MAX_HISTORY)
            except Exception as exc:
                problems.append(f"{cli._printable(path)}: not read: {cli._printable(str(exc))[:200]}")
                whole = False
                continue
            listed, more = pshistory.commands(raw.decode("utf-8-sig", "replace"))
            if more:
                problems.append(f"{cli._printable(path)}: {more} more command(s) NOT GIVEN: only the first "
                                f"{pshistory.MAX_COMMANDS} of a file are")
                whole = False
            files.append(((path, deleted), row, listed, more))
        # Each program's lines, across the histories: where one history alone runs it, as many times as Prefetch
        # counts runs with each run's time kept (eight at most), its k-th line is most likely its k-th run, both
        # in order. An inference, said; elsewhere none is given (the MCP server's round r1218: every line listed
        # every run, and which went with which was guessed)
        # Keyed by the Prefetch entries a line resolves to ("nmap", "nmap.exe" and a path to it are one program),
        # each source by its path and whether it is deleted (a live and a deleted copy are two), and the line by its
        # place; none at all where a history was not read whole (our commit security review of 83a8f8a4)
        uses: dict = {}
        for source, row, listed, more in files:
            for place, (line, command) in enumerate(listed):
                program, kind = pshistory.program(command)
                found_runs = ran(program) if program and kind == "program" else None
                if found_runs is not None:
                    uses.setdefault(tuple(found_runs[0]), []).append((source, place))
        # which keys share an entry with another, found once by an index of entry -> keys (a scan of every key per
        # line was quadratic in a crafted history's lines: our commit security review of 7a0359fa)
        keys_of: dict = {}
        for key in uses:
            for name in key:
                keys_of.setdefault(name, set()).add(key)
        shared = {key for key in uses if any(len(keys_of[name]) > 1 for name in key)}
        for source, row, listed, more in files:
            path = source[0]
            for place, (line, command) in enumerate(listed):
                program, kind = pshistory.program(command)
                seen = ran(program) if program and kind == "program" else None
                likely = why = None
                if seen is not None and not whole:
                    why = "a history was not read whole, so no line is paired with a run"
                if seen is not None and whole:
                    mine = uses.get(tuple(seen[0]), [])
                    times = sorted(seen[2])
                    # no other set of entries sharing one with these ("nmap" can be NMAP.EXE and NMAP.COM, "nmap.exe"
                    # NMAP.EXE alone): their lines would be runs of the same entries, uncounted here (our commit
                    # security review of 5306a5a3)
                    overlapping = tuple(seen[0]) in shared
                    if not overlapping and len({s for s, _ in mine}) == 1 and len(mine) == seen[1] == len(times):
                        k = mine.index((source, place))
                        likely = (f"{times[k]}: an inference, as this is its {k + 1} of {len(mine)} lines in the "
                                  f"only history that runs it, and Prefetch counts {len(times)} runs, each time kept")
                    else:
                        # why not, in the counts' own terms (the MCP server's round r1221: the 4th nmap line had no
                        # likely run and no word of why)
                        why = ("its Prefetch entries share a name with another form of this program, whose lines "
                               "are not counted here" if overlapping else
                               f"{len({s for s, _ in mine})} histories run it: which line was which run is not known"
                               if len({s for s, _ in mine}) > 1 else
                               f"{len(mine)} lines run it, Prefetch counts {seen[1]} runs: more lines than runs (a "
                               f"line whose program did not start, or ran while Prefetch was off or before its "
                               f"file was made)" if len(mine) > seen[1] else
                               f"{len(mine)} lines run it, Prefetch counts {seen[1]} runs: more runs than lines (it "
                               f"was also started from elsewhere)" if len(mine) < seen[1] else
                               f"Prefetch counts {seen[1]} runs but keeps {len(times)} of their times (eight at "
                               f"most)")
                note = None
                if len(command) > pshistory.MAX_COMMAND:
                    note = f"the command is {len(command)} characters: the first {pshistory.MAX_COMMAND} are given"
                    command = command[:pshistory.MAX_COMMAND]
                commands += 1
                programs += kind == "program"
                with_runs += seen is not None
                yield {"history": path, "user": shortcuts_user(path), "deleted": bool(row["deleted"]),
                       "history_modified": _ns_text(row["mtime"]), "line": line, "command": command,
                       "first_word": kind, "program": program,
                       "prefetch_executables": seen[0] if seen else None,
                       "prefetch_run_count": seen[1] if seen else None,
                       "prefetch_run_times": seen[2] if seen else None, "likely_run": likely,
                       "why_no_likely_run": why, "note": note}
        result.summary.update(files=len(found), commands=commands, programs=programs, with_run_times=with_runs,
                              problems=len(problems))
        result.notes.append(
            f"{len(found)} history file(s), {commands} command(s); the history records NO times: history_modified "
            f"is when the file's last line was written (the file's own modified time, UTC), and nothing dates the "
            f"lines before it; a file's lines are in the order they were entered")
        result.notes.append(
            "prefetch_run_times are the PROGRAM's last runs (Prefetch keeps eight, newest first, UTC), whoever or "
            "whatever started it: candidates for when a line ran, never the line's own time; a line with no run "
            "times ran no program Prefetch has (a cmdlet, an alias, a program that never started, or Prefetch off)")
        if prefetch_note:
            result.notes.append(prefetch_note)
        result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)
        result.notes.extend(problems)

    from .shortcuts import user_of as shortcuts_user

    return _simple_result("ps-history", PS_HISTORY_COLUMNS, rows)


CLOCK_COLUMNS = ["logged", "old_time", "new_time", "jump_seconds", "large", "wrong_since", "logged_again",
                 "already_past_old", "slow_since", "stamped_early", "past_old_by", "events_in_window", "also_in", "source", "reason", "process", "user", "log", "record"]
UNLOGGED_STEP_NS = 120_000_000_000   # a log's records stepping back this far in record order, with no change logged
MAX_STEP_CANDIDATES = 64             # logged set-backs looked at for one step, at most
MAX_UNLOGGED_STEPS = 200             # such steps listed per log
CLOCK_SAME_NS = 2_000_000_000   # a change's old and new times from both logs within this of each other: one change
STARTS = {"system start", "event log started", "startup"}      # WINDOW_EVENTS that mark a boot


def _count_after(records: list, asked: list) -> list[int]:
    """For each (first, low, high, _) of `asked`: how many of `records` (record number, UTC ns), in record order, from
    index `first` on, have a time from low to high. One pass from the end, inserting each record's time into a
    Fenwick tree over the distinct times, so the whole is O((records + asked) log records)."""
    import bisect

    values = sorted({at for _, at in records})
    tree = [0] * (len(values) + 1)

    def add(at):
        i = bisect.bisect_left(values, at) + 1
        while i <= len(values):
            tree[i] += 1
            i += i & -i

    def upto(i):                # how many inserted times are among values[:i]
        total = 0
        while i > 0:
            total += tree[i]
            i -= i & -i
        return total

    out = [0] * len(asked)
    inserted = len(records)
    for k in sorted(range(len(asked)), key=lambda k: asked[k][0], reverse=True):
        first, low, high = asked[k][:3]
        while inserted > first:
            inserted -= 1
            add(records[inserted][1])
        out[k] = upto(bisect.bisect_right(values, high)) - upto(bisect.bisect_left(values, low)) if low <= high else 0
    return out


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
BOOT_EVENTS_NS = 300 * 1_000_000_000            # start events this close after a boot's first are that boot


SLOW_START_WITHIN_NS = 24 * 3600 * 10**9   # a slow start's correction looked for within a day of the boot
SLOW_START_OFF_NS = 24 * 3600 * 10**9      # and the machine off at most a day between the sessions


SET_AT_BOOT_NS = 120 * 1_000_000_000      # a first correction this soon after boot: the clock set at boot


def _clock_sessions(boots: list, bigs: list) -> list:
    """One row per session, from a boot to the next (the MCP server's round r1218: 18 verdict lines, some read as
    contradicting each other, where a report wanted "boot, offset at boot, corrected or not"): its large changes
    logged in it, the first one's offset as the offset at boot ("fast": the clock was set back, so times before it
    read late), and for a session with none logged, the offset the other sessions' first corrections agree on (two or
    more within a minute), offered as an estimate, never measured. `bigs`: (old, new, change) of each large change,
    once. Boot times are as logged, on the clock of their session. Each session's changes found by bisection."""
    # one boot logs several start events seconds apart (Kernel-General 12, EventLog 6005, Security 4608): those
    # within BOOT_EVENTS_NS of the first are one boot (on the Data Leakage PC each boot was three sessions)
    grouped: list = []
    for at in boots:
        if not grouped or at - grouped[-1] > BOOT_EVENTS_NS:
            grouped.append(at)
    boots = grouped
    changes = sorted(((old, new, c) for old, new, c in bigs if old is not None and new is not None),
                     key=lambda t: (t[0], t[1]))
    olds = [old for old, _, _ in changes]
    out, measured = [], []
    first_old: list = []            # each session's first large change's old time, kept as it is built
    for i, start in enumerate(boots[:MAX_CLOCK_SESSIONS]):
        end = boots[i + 1] if i + 1 < len(boots) else None
        mine = changes[bisect.bisect_left(olds, start):bisect.bisect_left(olds, end) if end is not None else None]
        corrections = [{"at": _ns_text(old), "seconds": round(abs(old - new) / 1e9),
                        "clock_was": "fast" if new < old else "slow",
                        "by": f"{c['source']} (record {c['record']})"} for old, new, c in mine[:MAX_CLOCK_SESSIONS]]
        first_old.append(mine[0][0] if mine else None)
        if mine:
            measured.append(mine[0][0] - mine[0][1])        # positive: the clock was fast
        out.append({"boot": _ns_text(start), "until": _ns_text(end) if end is not None else None,
                    "corrections": corrections,
                    "offset_at_boot": (f"{corrections[0]['seconds']} s {corrections[0]['clock_was']}, until "
                                       f"{corrections[0]['at']}") if corrections else
                    "not known: no correction logged"})
    if len(measured) >= 2:
        measured.sort()
        middle = measured[len(measured) // 2]
        agree = [m for m in measured if abs(m - middle) <= SESSION_OFFSET_AGREE_NS]
        if len(agree) >= 2:
            seconds = round(sum(agree) / len(agree) / 1e9)
            for row in out:
                if not row["corrections"]:
                    row["estimate"] = (f"about {abs(seconds)} s {'fast' if seconds > 0 else 'slow'}, as {len(agree)} "
                                       f"of the {len(measured)} corrected sessions were at their boot: an estimate, "
                                       f"not measured in this session")
    # one verdict per session, in a few words (the MCP server's round r1221: 8 runs found the verdicts long or
    # self-contradicting; a change made seconds after boot read as "written on a clock 18002 s slow"): a first
    # correction within SET_AT_BOOT_NS of the boot is the clock set at boot, its records after it on the right clock
    for i, row in enumerate(out):
        first = row["corrections"][0] if row["corrections"] else None
        if first is not None:
            # the value kept as the row was built: a search of every change by its text, for each session, was
            # quadratic in the changes (the commit security review of a518983c)
            if 0 <= first_old[i] - boots[i] <= SET_AT_BOOT_NS:
                row["verdict"] = (f"set {'forward' if first['clock_was'] == 'slow' else 'back'} {first['seconds']} s "
                                  f"at boot ({first['at']}): its times after that on the corrected clock")
            else:
                row["verdict"] = (f"{first['seconds']} s {first['clock_was']} from boot until {first['at']}, then "
                                  f"corrected")
        elif row.get("estimate"):
            row["verdict"] = "estimated " + row["estimate"].split(",")[0] + " (no correction logged)"
        else:
            row["verdict"] = "unknown: no correction logged"
    return out


def run_clock_changes(session, opts, log) -> Result:
    """Each change of the system clock Windows logged: the System log's Kernel-General event 1 (the old and new time,
    the reason) and the Security log's event 4616 (the process and account that changed it)."""
    import datetime as _dt

    from . import evtx

    index = session.index
    wanted = {("microsoft-windows-kernel-general", 1): "System log, Kernel-General 1",
              ("microsoft-windows-security-auditing", 4616): "Security log, 4616"}
    logs = []
    for name in ("System.evtx", "Security.evtx"):
        row = index.lookup(f"{EVTX_DEFAULT}/{name}")
        if row is not None and row["kind"] == "file":
            logs.append(row)
    log(f"reading {len(logs)} event log(s)")
    problems: list = []

    def ns(value):
        if isinstance(value, _dt.datetime):
            moment = value if value.tzinfo else value.replace(tzinfo=_dt.timezone.utc)
            return int(moment.timestamp()) * 1_000_000_000 + moment.microsecond * 1000
        try:
            return cli._when(str(value)) if value else None
        except SystemExit:
            return None

    def rows(result):
        import bisect

        found = large = 0
        capped = False
        changes: list = []
        events: list = []               # (UTC ns, what, event ID) of logons, logoffs, startups and shutdowns
        written: dict = {}              # log path: [(record number, UTC ns)] of every record, for logged_again
        for row in logs:
            try:
                data = _read_capped(session, row, evtx.MAX_EVTX)
                told: list = []
                records = list(evtx.read(data, told))
                # each of the reader's notes with the log it is about (the MCP server's round r1112: "chunk 2 ..."
                # named no log, with several logs read)
                problems.extend(f"{cli._printable(row['path'])}: {t}" for t in told if t != evtx.DIRTY_NOTE)
                problems.extend(t for t in told if t == evtx.DIRTY_NOTE and t not in problems)
            except Exception as exc:
                problems.append(f"{cli._printable(row['path'])}: not read: {cli._printable(str(exc))[:200]}")
                continue
            # every record, uncapped (they are all in memory already): a cap would drop the later ones, which are the
            # ones that show a stretch run again, and a stretch would read as not run again (the commit security review)
            written[row["path"]] = [(rec.record, ns(rec.time_created)) for rec in records
                                    if rec.time_created is not None]
            for rec in records:
                key = ((rec.provider or "").lower(), rec.event_id)
                if key in WINDOW_EVENTS and rec.time_created is not None:
                    if len(events) < MAX_WINDOW_EVENTS:
                        events.append((ns(rec.time_created), WINDOW_EVENTS[key], rec.event_id, row["path"],
                                       rec.record))
                    else:
                        capped = True
                source = wanted.get(key)
                if source is None:
                    continue
                d = rec.data
                old, new = ns(d.get("OldTime") or d.get("PreviousTime")), ns(d.get("NewTime"))
                jump = round((new - old) / 1e9, 3) if old is not None and new is not None else None
                big = jump is not None and abs(jump) > CLOCK_JUMP
                found += 1
                large += big
                changes.append(({"logged": rec.time_created.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if rec.time_created
                                 else None, "old_time": _ns_text(old), "new_time": _ns_text(new),
                                 "jump_seconds": jump, "large": big, "wrong_since": None, "logged_again": None,
                                 "already_past_old": None, "slow_since": None, "stamped_early": None,
                                 "past_old_by": None,
                                 "events_in_window": None, "also_in": None,
                                 "source": source,
                                 "reason": d.get("Reason"), "process": d.get("ProcessName"),
                                 "user": d.get("SubjectUserName"), "log": row["path"], "record": rec.record},
                                old, new))
        # Steps back no change explains: a log writes its records in order, so a later record stamped well before the
        # one before it means the clock was set back between them with no change logged, as a VM's time sync does at
        # boot after a session that ran fast (the MCP server's rounds r1212 and r1214: "sessions with no logged
        # correction"). An inference from record order, said as one; a logged change near it explains it.
        # only a logged set-back to about then explains a step (the commit security review of 1f082e16: any logged
        # change near it did, so one crafted record hid a step); and an explained step is still listed, said so
        set_backs = sorted(((new, c, old) for c, old, new in changes
                            if new is not None and old is not None and new < old and c["large"]), key=lambda t: t[0])
        logged_new = [new for new, _, _ in set_backs]
        # Large forward corrections by the time they were made (old): a boot's step back can be the next session
        # starting slow, set right later (the MCP server's round r1219: W10's 04-30 00:51 to 04-29 19:58 step read as
        # "the session before ran fast", while that session was set forward 18002 s at 00:58:42)
        set_forwards = sorted(((old, new, c) for c, old, new in changes
                               if new is not None and old is not None and new > old and c["large"]),
                              key=lambda t: t[0])
        forward_olds = [old for old, _, _ in set_forwards]

        def slow_start(path, r2, t1, t2):
            """The first forward correction after t2 that the step fits: logged in the step's own log after the boot
            and before that log's next start (the commit security review of f1512feb: one from anywhere, or after a
            later boot, matched), its jump at least the step and no more than a day over it (the time the machine was
            off). (correction, jump s, off s) or None."""
            # the log's next boot: a start record past this boot's own start events (one boot logs several within
            # BOOT_EVENTS_NS of each other, Kernel-General 12 and EventLog 6005 among them); each log's starts sorted
            # once, looked up by bisection (the commit security review of 24986eb5: re-sorted on every step)
            mine = starts_by_log.get(path, [])
            numbers = [n for n, _ in mine]
            i = bisect.bisect_left(numbers, r2)
            own = mine[i][1] if i < len(mine) and mine[i][0] < r2 + 5 else None
            if own is None:
                return None
            j = i
            while j < len(mine) and mine[j][1] - own <= BOOT_EVENTS_NS:
                j += 1
                if j - i > MAX_STEP_CANDIDATES:     # a boot of countless start events: no next one looked for
                    return None
            next_start = mine[j][0] if j < len(mine) else None
            at, looked = bisect.bisect_left(forward_olds, t2), 0
            while at < len(set_forwards) and set_forwards[at][0] - t2 <= SLOW_START_WITHIN_NS:
                old, new, c = set_forwards[at]
                at += 1
                looked += 1
                if looked > MAX_STEP_CANDIDATES:    # candidates looked through, at most (as for set-backs)
                    return None
                if c["log"] != path or c["record"] is None or c["record"] <= r2 or \
                        (next_start is not None and c["record"] >= next_start):
                    continue
                off = (new - old) - (t1 - t2)
                if 0 <= off <= SLOW_START_OFF_NS:
                    return c, round((new - old) / 1e9), round(off / 1e9)
                return None         # the first in the session decides: a later one is another change
            return None
        # each logged set-back explains one step at most: following[i] leads past the used ones (path-halved), so a
        # log of many set-backs to one time is not looked through again for every step (the commit security review
        # of ace078ff: the used ones were rescanned, quadratic)
        following = list(range(len(set_backs) + 1))

        def unused(i):
            while following[i] != i:
                following[i] = following[following[i]]
                i = following[i]
            return i
        capped_candidates = 0
        starts_at = {(e[3], e[4]) for e in events if e[1] in STARTS}
        starts_by_log: dict = {}
        for e in events:
            if e[1] in STARTS and e[4] is not None and e[0] is not None:
                starts_by_log.setdefault(e[3], []).append((e[4], e[0]))
        for listed_starts in starts_by_log.values():
            listed_starts.sort()
        unlogged = 0
        steps: list = []                # rows of their own, after the logged changes, kept out of their reckoning
        for path, records_times in written.items():
            ordered_rt = sorted((rn, t) for rn, t in records_times if rn is not None and t is not None)
            listed = {True: 0, False: 0}        # steps listed, explained and not: each kind its own cap
            unlisted = {True: 0, False: 0}
            for (r1, t1), (r2, t2) in zip(ordered_rt, ordered_rt[1:]):
                if t1 - t2 <= UNLOGGED_STEP_NS:
                    continue
                # a logged set-back explains a step only when it fits both ends: its new time within two minutes of
                # the later record's, and the clock it set back from no earlier than the earlier record (the commit
                # security review of 3927c8b6: the new time alone matched, so a crafted change hid a real step)
                # ... and the change's jump matches the records' step (within two minutes): its new time near the
                # later record's and its old one, so, near the earlier's (the review of ace078ff: an old time merely
                # no earlier than the first record's let a jump of any size explain the step)
                explained = None
                at, looked = unused(bisect.bisect_left(logged_new, t2 - UNLOGGED_STEP_NS)), 0
                while at < len(logged_new) and logged_new[at] <= t2 + UNLOGGED_STEP_NS:
                    if looked >= MAX_STEP_CANDIDATES:
                        capped_candidates += 1
                        break
                    looked += 1
                    change, old, new_at = set_backs[at][1], set_backs[at][2], set_backs[at][0]
                    if abs((old - new_at) - (t1 - t2)) <= UNLOGGED_STEP_NS:
                        following[at] = at + 1
                        explained = (change, old, new_at)
                        break
                    at = unused(at + 1)
                unlogged += explained is None      # every unexplained step counted, listed or not
                kind = explained is not None
                if listed[kind] >= MAX_UNLOGGED_STEPS:
                    unlisted[kind] += 1
                    continue
                listed[kind] += 1
                if explained is not None:
                    explained = explained[0]
                boot = any((path, n) in starts_at for n in range(r2, r2 + 5))
                slow = slow_start(path, r2, t1, t2) if boot else None
                steps.append(({"logged": None, "old_time": _ns_text(t1), "new_time": _ns_text(t2),
                                 "jump_seconds": round((t2 - t1) / 1e9, 3), "large": True, "wrong_since": None,
                                 "logged_again": None, "already_past_old": None, "slow_since": None,
                                 "stamped_early": None, "past_old_by": None, "events_in_window": None,
                                 "also_in": None,
                                 "source": ("the log's own records step back, as a logged change set back: "
                                            f"{explained['source']} (record {explained['record']})") if explained
                                 else "no change logged: the log's own records step back",
                                 "reason": (f"record {r1} is stamped {_ns_text(t1)} and the next, {r2}, "
                                            f"{_ns_text(t2)}" + (
                                                f": at a boot, consistent with the session it starts beginning slow: "
                                                f"its clock was set forward {slow[1]} s at "
                                                f"{slow[0]['logged'] or 'its correction'} by {slow[0]['source']} "
                                                f"(record {slow[0]['record']}, the same log, before its next boot), "
                                                f"so this step reads as that slow start, the machine off about "
                                                f"{slow[2]} s between them, rather than the session before running "
                                                f"fast (the logged records it rests on can be altered, as any can)"
                                                if slow else
                                                ": at a boot, so the session before it ran fast and was set right as "
                                                "it started, or the one it starts began slow (its hardware clock "
                                                "behind) and no correction was logged: which is not known (a "
                                                "virtual machine's time sync does either)" if boot else
                                                ": set back with no change logged") + "; an inference "
                                            "from the order the log wrote its records"),
                                 "process": None, "user": None, "log": path, "record": None}, t1, t2))
            for kind, n in unlisted.items():
                if n:
                    problems.append(f"{cli._printable(path)}: {n} more step(s) back "
                                    + ("that a logged set-back explains" if kind else "with no change logged")
                                    + f" not listed (at most {MAX_UNLOGGED_STEPS} of each kind a log; "
                                      f"summary.unlogged_steps counts every one unexplained)")
        result.summary["unlogged_steps"] = unlogged
        if capped_candidates:
            problems.append(f"{capped_candidates} step(s) back had more than {MAX_STEP_CANDIDATES} logged set-backs to "
                            f"about their time: the rest were not looked at, and such a step is counted unexplained")
        if unlogged:
            result.notes.append(f"{unlogged} step(s) back in a log's own record order that no logged change "
                                f"explains (source \"no change logged: ...\"): the clock was set back with no change "
                                f"logged; at a boot, the session before most likely ran fast. Each is an inference "
                                f"from record order")
        # A record with no record number or no time (a crafted or damaged one) takes no part in any order below: it
        # was sorted and compared, and aborted the analysis (the adversarial review of 2026-11-12)
        events = [e for e in events if e[0] is not None]
        events.sort(key=lambda e: e[0])
        times = [e[0] for e in events]
        boots = [at for at, what, *_ in events if what in STARTS]
        if boots:
            result.summary["last_boot"] = _ns_text(max(boots))     # the session guest_clock measures, from here
        boot_records: dict = {}          # log path: [(record number, UTC ns)] of its boots, in record order
        for at, what, _, path, record in events:
            if what in STARTS and record is not None:
                boot_records.setdefault(path, []).append((record, at))
        for found_boots in boot_records.values():
            found_boots.sort()
        ordered = {path: sorted((record, at) for record, at in found if record is not None and at is not None)
                   for path, found in written.items()}             # each log's records, in record order
        numbers = {path: [record for record, _ in found] for path, found in ordered.items()}
        # each log's large changes, in record order: the stretch between two of them is one clock
        large_records: dict = {}
        for change, old, new in changes:
            if change["large"] and change["record"] is not None:
                large_records.setdefault(change["log"], []).append(change["record"])
        for found_records in large_records.values():
            found_records.sort()
        # When a clock a large change set back had gone fast: the last boot logged before the change (set wrong at
        # boot from the hardware clock), or the last large change before it, whichever is later. A clock set forward
        # is most often one that stopped while the machine slept or a VM was paused, which nothing logs: its start
        # is not inferred. logged_again: the records the same log wrote after the change with times in that stretch
        # (the clock ran it again while they were written; 0: it did not, as far as the log was kept)
        corrected_to = sorted(new for change, old, new in changes if change["large"] and new is not None)
        again: dict = {}                # log path: [(index of the first record after the change, start, end, change)]
        # each log's large set-backs by new time, with the furthest old time reached among those up to each: for
        # past_old_by, looked up by bisection (a scan of every change for each forward jump was quadratic)
        set_backs: dict = {}
        for path in {c["log"] for c, *_ in changes}:
            backs = sorted(((n, o, c) for c, o, n in changes if c["log"] == path and c["large"] and o is not None
                            and n is not None and n < o), key=lambda b: b[0])
            reach, best = [], None
            for n, o, c in backs:
                if best is None or o > best[0]:
                    best = (o, c)
                reach.append(best)
            if backs:
                set_backs[path] = ([n for n, _, _ in backs], reach)
        # each log's large changes by record number, with the time each set the clock to
        set_to: dict = {}
        for c, o, n in changes:
            if c["large"] and c["record"] is not None and n is not None:
                set_to.setdefault(c["log"], []).append((c["record"], n))
        for change, old, new in changes:
            if change["large"] and old is not None and new is not None and new < old:
                # before the change in its own log's record order where that log has boots or large changes: a
                # reboot just after a fast clock was set back has a real time below old, and by time alone it was
                # taken for one before the change (the engineering review's D-402). A log with neither (another log's
                # numbers are not comparable) keeps the time-only rule
                record = change["record"]
                own_boots = boot_records.get(change["log"])
                own_sets = set_to.get(change["log"])
                if own_boots is not None and record is not None:
                    from_boots = [at for r, at in own_boots if r < record and at <= old]
                else:
                    from_boots = [at for at in boots if at <= old]
                if own_sets is not None and record is not None:
                    from_sets = [at for r, at in own_sets if r < record and at <= old and at != new]
                else:
                    from_sets = [at for at in corrected_to if at <= old and at != new]
                since = from_boots + from_sets
                if since and change["record"] is not None:
                    start_at = max(since)
                    change["wrong_since"] = _ns_text(start_at)
                    first = bisect.bisect_right(numbers.get(change["log"], ()), change["record"])
                    again.setdefault(change["log"], []).append((first, start_at, old, change))
        # logged_again, counted exactly for every set-back: the records after each change (by record number) with
        # times in its stretch, read once per log from its end with a count of the times inserted so far
        # (_count_after). A scan from each change to the log's end was quadratic, and the budget that bounded it
        # ran out after about 25 set-backs on a 200,000-record log, so `--clock-corrected` corrected nothing (the
        # adversarial review of 2026-11-12, reproduced 2026-11-20)
        for path, asked in again.items():
            for (_first, _start, _old, change), count in zip(asked, _count_after(ordered.get(path, ()), asked)):
                change["logged_again"] = count
        # A clock set forward over times the same log had already written, on records before the change: the clock
        # had been set back with no change logged, most often at boot from a hardware clock kept in another zone
        # (local time read as UTC, or the reverse), and this change set it right (the MCP server's round r1110, item
        # 10: on the Windows 10 desktop, a jump from 19:58 to 00:58 after records of 00:17 and 00:46). Only the
        # records since the log's last large change before this one are looked at: before it the clock was another
        # (a fast clock a logged change set back leaves such records too, and they say nothing of this one). The
        # boot after those records and before the change is when it went slow (slow_since), and the records
        # written from it to the change with times up to the old time are stamped about jump_seconds early. Each
        # stretch between two large changes is read once, so the whole is linear in the log
        for change, old, new in changes:
            if not (change["large"] and old is not None and new is not None and new > old) or \
                    change["record"] is None:
                continue
            mine, mine_numbers = ordered.get(change["log"], ()), numbers.get(change["log"], ())
            before = large_records.get(change["log"], ())
            at_change = bisect.bisect_left(before, change["record"])
            last_change = before[at_change - 1] if at_change else -1
            lo, hi = bisect.bisect_right(mine_numbers, last_change), bisect.bisect_left(mine_numbers, change["record"])
            stretch = mine[lo:hi]
            past = [record for record, at in stretch if at > old]
            change["already_past_old"] = len(past)
            if not past:
                continue
            # A large set-back logged in another log only (System's own record of it rolled over, or never written)
            # that reached past these records and came back to before this jump's old time: a fast clock it set
            # right can have written them, so no slow clock is inferred (the review of the repairs, 2026-11-12,
            # reproduced 2026-11-20). The stretch above is bounded by this log's own changes only, as record numbers
            # do not order two logs
            earliest = min(at for _, at in stretch if at > old)
            other = None
            for path, (news, reach) in set_backs.items():
                if path != change["log"]:
                    k = bisect.bisect_right(news, old)     # the set-backs whose new time is at or before old
                    if k and reach[k - 1][0] >= earliest:
                        other = reach[k - 1][1]
                        break
            if other is not None:
                change["past_old_by"] = (f"{other['log'].rsplit('/', 1)[-1]} record {other['record']}: a clock set "
                                         f"back from {other['old_time']} to {other['new_time']}, which the records "
                                         f"past old_time can have been written before")
                continue
            # the boot that came after the last of those records: the slow session's start
            after = [(record, at) for record, at in boot_records.get(change["log"], ())
                     if past[-1] < record < change["record"] and at <= old]
            if after:
                record, at = after[0]
                change["slow_since"] = _ns_text(at)
                change["stamped_early"] = sum(1 for r, when in stretch if r >= record and when <= old)
        # One change logged by both logs (Kernel-General 1 and Security 4616, within a second or two of each other):
        # one row, the other record named in also_in and its process and account taken in (the MCP server's round
        # r1212: the Data Leakage PC's change read as two)
        merged = set()
        twin_of: dict = {}      # the pair by index, both ways: not by also_in's text, which two records can share
        # (old, new) in CLOCK_SAME_NS steps -> log -> its indices in order, with a pointer past those used or passed:
        # each candidate looked at once (a log of thousands of changes stays linear: the review of 2026-11-12)
        buckets: dict = {}
        for i, (change, old, new) in enumerate(changes):
            if old is not None and new is not None:
                buckets.setdefault((old // CLOCK_SAME_NS, new // CLOCK_SAME_NS), {}).setdefault(
                    change["log"], [[], 0])[0].append(i)
        for i, (change, old, new) in enumerate(changes):
            if i in merged or old is None or new is None:
                continue
            found_j = None
            for bo in (-1, 0, 1):
                for bn in (-1, 0, 1):
                    for path, held in buckets.get((old // CLOCK_SAME_NS + bo, new // CLOCK_SAME_NS + bn), {}).items():
                        if path == change["log"]:
                            continue
                        indices = held[0]
                        while held[1] < len(indices) and (indices[held[1]] <= i or indices[held[1]] in merged):
                            held[1] += 1
                        if held[1] < len(indices):
                            j = indices[held[1]]
                            other, o2, n2 = changes[j]
                            if abs(o2 - old) <= CLOCK_SAME_NS and abs(n2 - new) <= CLOCK_SAME_NS and (
                                    found_j is None or j < found_j):
                                found_j = j
            if found_j is not None:
                # Both rows kept, each naming the other: a log's records can be written by anyone who controls the
                # machine, so neither is dropped, and neither's process or account is taken for the other's (the
                # commit security review of 1b7f1faa: a crafted 4616 timed to match a real change hid its fields)
                other = changes[found_j][0]
                merged.add(found_j)
                twin_of[i], twin_of[found_j] = found_j, i
                change["also_in"] = f"{other['source']} (record {other['record']})"
                other["also_in"] = f"{change['source']} (record {change['record']})"
        result.summary["changes_distinct"] = len(changes) - len(merged)
        # Each large change's window: from it to the next large change, the times written on the clock it set,
        # moved by jump_seconds from the clock before it: which times a change touched, in wall-clock terms (the MCP
        # server's round r1212: which of my times are shifted, and by how much)
        bigs = sorted(((old, new, c) for k, (c, old, new) in enumerate(changes)
                       if k not in merged and c["large"] and old is not None and new is not None),   # a change once
                      key=lambda t: (t[2]["logged"] or "", t[2]["record"] or 0))
        windows = []
        for k, (old, new, c) in enumerate(bigs):
            until = bigs[k + 1][0] if k + 1 < len(bigs) else None
            windows.append({"from": _ns_text(new), "until": _ns_text(until) if until is not None else None,
                            "clock_moved_seconds": round((new - old) / 1e9), "change_logged": c["logged"],
                            "change": f"{c['source']} (record {c['record']})"})
        result.summary["affected_windows"] = windows
        sessions = _clock_sessions(sorted(set(boots)), bigs)
        if sessions:
            result.summary["sessions"] = sessions
            estimated = sum(1 for s in sessions if s.get("estimate"))
            result.notes.insert(0, f"{len(sessions)} session(s) from one boot to the next (summary.sessions), the "
                                   f"plain reading: each with the corrections logged in it and the offset at its boot "
                                   f"(how far the clock ran from the real time until corrected); a session with none "
                                   f"logged has its offset not known"
                                   + (f", {estimated} with the other sessions' offset offered as an estimate"
                                      if estimated else "")
                                   + ". The verdicts below give each stretch's detail")
            # the table first: one line a session, before the prose (the MCP server's round r1221)
            table = "; ".join(f"{n}) {s['boot']} to {s['until'] or 'the log end'}: {s['verdict']}"
                              for n, s in enumerate(sessions, 1))
            result.notes.insert(0, f"per session, one verdict each (summary.sessions[].verdict): {table}")
        # the steps back no change logged, on their own: an inference, never another window's end (the commit security
        # review of 1f082e16), by the time the clock was set back to
        result.summary["inferred_windows"] = [
            {"from": c["new_time"], "clock_moved_seconds": round((new - old) / 1e9), "log": c["log"],
             "change": c["source"],
             "explained_by": None if c["source"].startswith("no change logged") else c["source"]}
            for c, old, new in sorted(steps, key=lambda t: t[2])]
        # A short verdict per stretch, in the words a report needs (the MCP server's rounds r1215 and r1216: still
        # asked, after both rounds turned wrong_since, slow_since and already_past_old into it by hand)
        verdicts = []
        # One verdict for one change logged by both logs (System's Kernel-General 1 and Security's 4616; the MCP
        # server's round r1217: two verdicts for one stretch). Built from whichever record of the pair dates the
        # wrong clock (each from its own log's boot): a pair whose kept record has no start but whose twin has one
        # still gets its verdict (the commit security review of dbb10424), naming both records, and the other's
        # start where both have one and they differ. The twins found by a table, once (a scan per change was
        # quadratic in the changes)
        # The pair by index (twin_of), never by also_in's text: two records can print alike (the commit security
        # review of 364537c5). A pair is large if either record is, the verdict built from a large one: a twin that
        # alone is large is not skipped with its partner
        for k, (c, old, new) in enumerate(changes):
            if old is None or new is None or k in merged:
                continue
            twin = changes[twin_of[k]][0] if k in twin_of else None
            if not (c["large"] or (twin is not None and twin["large"])):
                continue
            dated = "wrong_since" if new < old else "slow_since"
            candidates = [r for r in (c, twin) if r is not None and r["large"]]
            basis = next((r for r in candidates if r.get(dated)), candidates[0])
            other = twin if basis is c else c
            by = (f"{c['source']}, record {c['record']}" + (f"; also {c['also_in']}" if c.get("also_in") else ""))
            if other is not None and other.get(dated) and other[dated] != basis.get(dated):
                by += f"; by {other['source']}, from {other[dated]}"
            if basis.get("wrong_since") and new < old:
                again = basis.get("logged_again")
                verdicts.append(
                    f"times between {basis['wrong_since']} and {c['old_time']} were written on a clock "
                    f"{round((old - new) / 1e9)} s fast (set back by {by}): each reads that much later "
                    f"than the real time" + ("" if again == 0 else
                                    f"; except from {_ns_text(max(cli._when(basis['wrong_since']), new))} to "
                                    f"{c['old_time']}, which the clock ran again after the change"
                                    + (f" ({again} record(s) logged then)" if again else "")
                                    + ": a time there may be either"))
            elif basis.get("slow_since") and new > old:
                verdicts.append(f"times between {basis['slow_since']} and {c['old_time']} were written on a clock "
                                f"{round((new - old) / 1e9)} s slow (set forward by {by}): each reads that much "
                                f"earlier than the real time")
        # A step with a logged change seconds away (the MCP server's round r1217: steps at a boot read as jumps, a
        # second verdict for one stretch): its high side moments before a logged set-back (the clock that change
        # corrected), or its low side moments before a logged set-forward (a clock that came up slow at the boot).
        # Said beside the step's verdict, which stays, as the step stays listed and counted: one end of a step near a
        # change is a reading, not the both-ends fit that explains one above, and a crafted change must not hide one
        logged = sorted(((old, new, c) for k, (c, old, new) in enumerate(changes)
                         if k not in merged and c["large"] and c["logged"] and old is not None and new is not None),
                        key=lambda t: (t[0], t[1]))
        logged_old = [t[0] for t in logged]

        def beside(t: int, back: bool):
            at = bisect.bisect_left(logged_old, t)
            for old, new, c in logged[at:at + 8]:
                if old - t > STEP_BESIDE_NS:
                    break
                if (new < old) == back:
                    return old, new, c
            return None

        for c, old, new in sorted(steps, key=lambda t: t[2]):
            if c["source"].startswith("no change logged"):
                line = (f"times between {c['new_time']} and {c['old_time']} may have been written on a "
                        f"clock {round((old - new) / 1e9)} s fast: {c['log']}'s records step back there with "
                        f"no change logged (an inference from record order; when that clock began is not "
                        f"known, and the session before may have run fast throughout)")
                fast = beside(old, True)
                slow = beside(new, False) if fast is None else None
                if fast:
                    o, n, change = fast
                    line += (f"; but its high side is {round((o - old) / 1e9, 1)} s before {change['source']} "
                             f"(record {change['record']}) set the clock back {round((o - n) / 1e9)} s: most likely "
                             f"that clock, fast for moments, and the records at the boot written out of order, not a "
                             f"session that ran {round((old - new) / 1e9)} s fast (that change's own verdict covers it)")
                elif slow:
                    o, n, change = slow
                    line += (f"; but its low side is {round((o - new) / 1e9, 1)} s before {change['source']} "
                             f"(record {change['record']}) set the clock forward {round((n - o) / 1e9)} s: most "
                             f"likely the clock came up slow at the boot, times from {c['new_time']} to "
                             f"{_ns_text(o)} reading about that much early, and the session before ran right")
                verdicts.append(line)
        if verdicts:
            result.summary["verdicts"] = verdicts[:MAX_UNLOGGED_STEPS * 2]
            result.notes.append(f"{len(verdicts)} stretch(es) with a verdict (summary.verdicts): which times were "
                                f"written on a clock how far off, in a line each"
                                + (f"; the first {MAX_UNLOGGED_STEPS * 2} given" if len(verdicts) >
                                   MAX_UNLOGGED_STEPS * 2 else ""))
        if windows:
            result.notes.append(f"{len(windows)} window(s) of times written on a clock a large change set "
                                f"(summary.affected_windows): from each change's new time to the next large change's "
                                f"old time, the clock read clock_moved_seconds from the one before it; a time "
                                f"recorded in a window was written on that clock, which of the two was right being "
                                f"another question (wrong_since, already_past_old)")
        if merged:
            result.notes.append(f"{len(merged)} change(s) logged by both logs (old and new times within "
                                f"{CLOCK_SAME_NS // 1_000_000_000} s): both rows kept, each naming the other in also_in "
                                f"(summary.changes_distinct counts them once); compare their process and account")
        spans: list = []                # (first, last) index ranges of events in some window, to count each once
        for change, old, new in changes:
            if change["large"] and old is not None and new is not None:
                start = bisect.bisect_left(times, min(old, new))      # the window found by bisection: no scan
                end = bisect.bisect_right(times, max(old, new))
                if end > start:
                    spans.append((start, end))
                    shown = "; ".join(f"{what} ({event_id}) at {_ns_text(at)}" for at, what, event_id, *_ in
                                      events[start:min(end, start + MAX_EVENTS_SHOWN)])
                    change["events_in_window"] = f"{end - start}: {shown}" + (
                        "; ..." if end - start > MAX_EVENTS_SHOWN else "")
            yield change
        for step_row, _, _ in steps:       # after the logged changes: inferred from record order, said as such
            yield step_row
        flagged, reach = 0, 0
        for start, end in sorted(spans):  # the union of the windows' index ranges
            if end > reach:
                flagged += end - max(start, reach)
                reach = end
        result.summary.update(changes=found, large=large, logs=len(logs), events_in_windows=flagged)
        if capped:
            result.notes.append(f"more than {MAX_WINDOW_EVENTS} logon, logoff, startup and shutdown events: only the "
                                f"first {MAX_WINDOW_EVENTS} read are checked against the clock changes' windows")
        if flagged:
            result.notes.append(f"{flagged} logon, logoff, startup or shutdown event(s) were logged with times inside a "
                                f"large jump's window (events_in_window): set back, the clock ran those times twice, so "
                                f"such an event may come from before or after the change; set forward, it never "
                                f"showed them, so the event was logged on the clock before the change, or, where "
                                f"already_past_old counts records, in an earlier session on the right clock")
        if large:
            result.notes.append("wrong_since, for a clock set back: when it had gone fast, if the change set it right: "
                                "the last boot logged before it, or the last large change before it (an inference). "
                                "logged_again: records the same log wrote after the change with times in that "
                                "stretch; 0 means the clock did not run it again while the log was kept, so, if the change set it right, a time "
                                "in it was written on the fast clock (`timeline --clock-corrected` corrects those). A "
                                "clock set forward had most often stopped (sleep, a paused VM) at a moment nothing "
                                "logs: no wrong_since. already_past_old, for a clock set forward: the records the same "
                                "log wrote before the change, since its last large change, with times after its old "
                                "time; when there are any, the clock had most likely been set back with no change "
                                "logged, most often at boot from a hardware "
                                "clock kept in another zone, and this change set it right: slow_since is then the "
                                "first boot the log wrote after those records and before the change (its time on "
                                "the slow clock; empty when there is none), and stamped_early counts the records "
                                "from that boot to the change with times up to old_time, each stamped about "
                                "jump_seconds early, while the records counted in already_past_old are on the "
                                "right clock. past_old_by names a large set-back logged in another log that reached past "
                                "those records and came back before old_time (System's own record of it rolled over): "
                                "a fast clock it set right can have written them, so no slow_since is inferred. "
                                "Only records since the log's last large change before this one are "
                                "looked at: before it the clock was another one (an inference; `timeline "
                                "--clock-corrected` does not correct these, as the earlier session can have "
                                "written the same times rightly). logged_again is counted for every clock set back that "
                                "has a wrong_since")
        result.notes.append(f"{found} clock change(s), {large} of more than {CLOCK_JUMP} s; times are UTC; "
                            f"jump_seconds is new minus old: a guest clock set wrong at boot, or by hand, jumps by "
                            f"hours; Windows Time's corrections are seconds")
        result.notes.extend(problems)

    return _simple_result("clock-changes", CLOCK_COLUMNS, rows)


ZFS_HISTORY_COLUMNS = ["time", "txg", "kind", "command", "event", "detail", "dataset", "hostname", "uid", "zone"]


def run_crypto_inventory(session, opts, log) -> Result:
    """The cryptography the volume holds or uses (cryptoinv.py; docs/design/pqc-audit.md): certificates, private keys
    (their type only), SSH keys and algorithm settings, each classified by what breaks it."""
    from collections import Counter

    from . import cryptoinv

    log("reading certificates, keys and SSH settings")
    rows, notes = cryptoinv.find(session.volume, session.disk, session.index)
    result = _simple_result("crypto-inventory", cryptoinv.COLUMNS, lambda result: iter(rows))
    counts = Counter(r["class"] for r in rows)
    result.summary.update(rows=len(rows), **{c.replace(" ", "_").replace("-", "_"): n for c, n in counts.items()})
    result.notes.extend(notes)
    result.notes.append(f"{len(rows)} item(s): " + (", ".join(f"{n} {c}" for c, n in sorted(counts.items())) or "none")
                        + f". The classes are a fixed table of {cryptoinv.TABLE_DATE} (cdexp/cryptoinv.py): what "
                          f"breaks each item, not a judgement of the system. Private keys give their type only")
    return result


SQLITE_COLUMNS = ["file", "table", "rowid", "state", "where", "values", "note"]
MAX_SQLITE_FILE = 256 << 20


def run_sqlite(session, opts, log) -> Result:
    """Any SQLite database's records (sqlitecarve.py), without SQLite: live, older copies in its -wal, and deleted ones
    carved from free space; the file and its -wal read live or deleted."""
    from . import sqlitecarve

    index = session.index
    wanted_tables = set(getattr(opts, "table", None) or [])
    states = set(getattr(opts, "state", None) or [])
    files_found = []
    for path in opts.path:
        entries = index.lookup_all(path, case_insensitive=session.case_insensitive)
        entry = next((e for e in entries if e["kind"] == "file"), None)
        if entry is None:
            raise SystemExit(f"sqlite: not found: {cli._printable(path)}")
        wal = next((e for e in index.lookup_all(entry["path"] + "-wal", case_insensitive=session.case_insensitive)
                    if e["kind"] == "file"), None)
        files_found.append((entry, wal))

    def rows(result):
        listed = 0
        for entry, wal in files_found:
            notes: list = []
            data = _read_capped(session, entry, MAX_SQLITE_FILE)
            wal_data = _read_capped(session, wal, MAX_SQLITE_FILE) if wal is not None else None
            tables, records = sqlitecarve.read(data, wal_data, entry["name"], notes)
            for r in records:
                if (wanted_tables and r.table not in wanted_tables) or (states and r.state not in states):
                    continue
                listed += 1
                yield {"file": entry["path"], "table": r.table, "rowid": r.rowid, "state": r.state, "where": r.where,
                       "values": json.dumps({k: (v.hex() if isinstance(v, bytes) else v) for k, v in r.values.items()},
                                            ensure_ascii=False, default=str),
                       "note": "; ".join(r.notes) or None}
            result.notes.append(f"{cli._printable(entry['path'])}{' (deleted)' if entry['deleted'] else ''}: tables "
                                + (", ".join(t.name for t in tables) or "none found")
                                + (f"; -wal {'(deleted) ' if wal['deleted'] else ''}read" if wal is not None else
                                   "; no -wal"))
            result.notes.extend(f"{cli._printable(entry['path'])}: {cli._printable(n)}" for n in notes)
        result.summary.update(records=listed)
        result.notes.append(f"{listed} record(s); state: live (in the newest copy of a page a table reaches), older "
                            f"copy (an earlier version of its page, in the -wal), deleted (not necessarily by a "
                            f"DELETE: an update leaves old cells too; carved from free space, "
                            f"or in a page no table reaches); values as JSON, blobs in hex; read without SQLite, "
                            f"so a database deleted or written over is read from what is left")

    return _simple_result("sqlite", SQLITE_COLUMNS, rows)


NONZERO_COLUMNS = ["offset", "length", "end", "disk_offset", "first_bytes_type", "live_bytes", "not_live",
                   "not_live_ranges", "not_live_first_bytes"]
MAX_NOT_LIVE_RANGES = 256       # a run's not-live ranges listed in its row (all are counted)
MAX_HOLDER_LOOKUPS = 500        # ext-deleted rows whose first block in use now is named by its holder
MAX_NOT_LIVE_TYPED = 16         # a run's not-live ranges whose first bytes are matched against known formats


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
                    "note"]


def run_explorer(session, opts, log) -> Result:
    """Explorer's most-recently-used lists and disc burning setting (explorermru.py) in each NTUSER.DAT named (or
    under each folder named), or with none in every user's, with their transaction logs replayed."""
    from . import explorermru, shortcuts, timezone, winsys

    found, missing = _artifact_files(session, opts, shortcuts.USER_HIVES, lambda name: name.lower() == "ntuser.dat")
    found = {k: v for k, v in found.items() if not v["deleted"] and k[0].lower().endswith("/ntuser.dat")}
    log(f"reading {len(found)} NTUSER.DAT hive(s)")
    problems = []

    def rows(result):
        listed = 0
        for (path, _deleted), row in sorted(found.items()):
            try:
                hive, _replayed, _logs = timezone.load_hive(session.volume, session.disk, session.index, row)
            except Exception as exc:
                problems.append(f"{cli._printable(path)}: {cli._printable(winsys._hive_error(path, exc))}")
                continue
            for entry in explorermru.entries(hive):
                listed += 1
                yield {"hive": path, "user": shortcuts.user_of(path), **entry,
                       "key_written": _ns_text(entry["key_written"]), "opened": _ns_text(entry["opened"])}
            problems.extend(f"{cli._printable(path)}: {cli._printable(n)}" for n in registry.lookup_notes(hive))
        result.summary.update(hives=len(found), entries=listed, problems=len(problems))
        result.notes.append(f"{len(found)} NTUSER.DAT hive(s), transaction logs replayed, {listed} entries; position "
                            f"0 is each list's most recent, and key_written (UTC) is the key's last write: probably "
                            f"when it was added or moved to the front; target is the shell items' path where a value holds them; opened (UTC) is when Office "
                            f"last opened the item, as its File MRU or Place MRU value records it")
        result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)
        result.notes.extend(problems)

    return _simple_result("explorer", EXPLORER_COLUMNS, rows)


# -- owner -----------------------------------------------------------------------------------------------

OWNER_COLUMNS = ["offset", "disk_offset", "cluster", "path", "stream", "deleted", "claimed", "offset_in_file", "extent",
                 "mft_record",
                 "mft_record_is", "note"]
MAX_OWNER_OFFSETS = 1000


SHARED_CLAUSE_ROWS = 3        # a note's clause in at least this many rows is said once, in the result's notes
SHARED_CLAUSE_LENGTH = 40     # and only one at least this long: a short one costs less than its reference
SHARED_CLAUSE_LEAD_WORDS = 6    # a shared clause's first words, kept in each row with its [N]


def shared_clauses(notes: list) -> tuple[list, list]:
    """Each note with its long clauses that recur across rows replaced by [N], and the legend [(text, rows)]. A note's
    clauses are its "; " parts; a clause "WHERE: TEXT" whose WHERE differs row to row (a block number) shares its
    TEXT. Nothing is dropped: every row's note with the legend's texts put back is the note it had."""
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

    def ref(text: str) -> str:
        # its number and its first words, so a row reads on its own (the MCP server's round r1221: "block 33 of
        # partition 8192: [2]; [1]" was unclear until the summary was read)
        words = text.split()
        lead = " ".join(words[:SHARED_CLAUSE_LEAD_WORDS])
        return f"[{number[text]}: {lead}" + (" …]" if len(words) > SHARED_CLAUSE_LEAD_WORDS else "]")
    out = []
    for note, row in zip(notes, split):
        if note is None:
            out.append(None)
            continue
        out.append("; ".join(head + (ref(tail) if tail in number else tail) for head, tail in row))
    return out, [(t, counts[t]) for t in order]


def run_owner(session, opts, log) -> Result:
    """Which file's data is at each byte offset (owner.py): one row per file whose extent covers it, or one row
    saying what the space is when none does. Offsets are the volume's, or the disk's with disk_offset; with cluster,
    FAT and exFAT cluster numbers (the start of each cluster)."""
    from . import owner, rawread

    volume = session.volume
    offsets = list(opts.offsets or [])
    by_cluster = bool(getattr(opts, "cluster", False))
    if not offsets or len(offsets) > MAX_OWNER_OFFSETS:
        raise SystemExit(f"give from 1 to {MAX_OWNER_OFFSETS} offsets")
    if by_cluster and getattr(opts, "disk_offset", False):
        raise SystemExit("give cluster numbers or disk offsets, not both")
    if by_cluster and volume.fs_type not in ("fat", "exfat"):
        raise SystemExit(f"cluster numbers are for FAT and exFAT volumes; volume {volume.label} is "
                         f"{volume.fs_type or 'not a recognized file system'}: give byte offsets")
    wanted, clusters = [], {}
    for text in offsets:
        try:
            value = rawread.parse_number(text, "a cluster number" if by_cluster else "an offset")
        except ValueError as exc:
            raise SystemExit(str(exc))
        if by_cluster:
            start = owner.cluster_start(volume, value)
            if start is None:
                raise SystemExit(f"cluster {value} is outside the data area of volume {volume.label}")
            clusters[start] = value
            value = start
        elif getattr(opts, "disk_offset", False):
            if not volume.is_contiguous:
                raise SystemExit("this volume is not one range of the disk (LVM, Storage Spaces): give volume offsets")
            if not volume.offset <= value < volume.offset + volume.size:
                raise SystemExit(f"disk offset {value} is outside volume {volume.label} "
                                 f"(bytes {volume.offset} to {volume.offset + volume.size - 1} of the disk)")
            value -= volume.offset
        elif value >= volume.size:
            raise SystemExit(f"offset {value} is past the end of volume {volume.label} ({volume.size} bytes)")
        wanted.append(value)
    log("reading where each file's data is (once per index)")
    table = owner.build(volume, session.index, log)
    result = Result("owner", [(c, c.replace("_", " ")) for c in OWNER_COLUMNS], [], {})

    unread = getattr(session.disk, "unread_sectors", None) if volume.is_contiguous else None

    def unread_note(value: int) -> str | None:
        """When the disk image says its acquisition could not read the bytes at this offset (EWF's error2, AFF's
        missing pages, AFF4's aff4:UnreadableData; the cdexp MCP server's round 33)."""
        try:
            ranges = unread(volume.offset + value, 1) if unread else []
        except Exception:
            return None
        if not ranges:
            return None
        first, count = ranges[0]
        where = f"sector {first}" if count == 1 else f"sectors {first} to {first + count - 1}"
        return (f"in a range not read (read error): the acquisition could not read disk {where}, so the image's "
                f"bytes here are not the disk's")

    def looked_up():
        for value in wanted:
            found = owner.lookup(volume, session.index, table, value)
            base = {"offset": value, "disk_offset": volume.offset + value if volume.is_contiguous else None,
                    "cluster": clusters.get(value)}
            extra = unread_note(value)
            if extra:
                found = {**found, "note": "; ".join(filter(None, [extra, found["note"]]))}
            if not found["owners"]:
                yield {**{c: None for c in OWNER_COLUMNS[3:-1]}, **base, "note": found["note"]}
            for item in found["owners"]:
                yield {**base, "path": item["path"], "stream": item["stream"], "deleted": item["deleted"],
                       "claimed": item["claimed"],
                       "offset_in_file": item["offset_in_file"], "extent": item["extent"],
                       "mft_record": item.get("mft_record"), "mft_record_is": item.get("mft_record_is"),
                       "note": found["note"]}

    def rows():
        # The same long explanation in many rows' notes is said once (the MCP server's round r1218: rm#3's 16 offsets
        # gave 16 near-identical notes): each row keeps what is its own and a [N] for the rest, said in the notes
        listed = list(looked_up())
        notes, legend = shared_clauses([r["note"] for r in listed])
        for row, note in zip(listed, notes):
            row["note"] = note
        for n, (text, count) in enumerate(legend, 1):
            result.notes.append(f"[{n}] in {count} rows' notes: {text}")
        yield from listed

    def as_csv(rows, _summary):
        yield _csv_line(OWNER_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in OWNER_COLUMNS])

    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


# -- udf-history ------------------------------------------------------------------------------------

F2FS_DELETED_COLUMNS = ["path", "name", "kind", "size", "state", "node_id", "parent_inode", "copies", "inode_block",
                        "modified", "changed", "accessed", "created", "data", "data_runs", "unread_bytes", "data_map",
                        "runs_complete", "live_overlap",
                        "file_type", "type_mismatch", "sha256"]


REISERFS_DELETED_COLUMNS = ["path", "name", "kind", "size", "object", "parent_object", "transaction",
                            "journal_block", "leaf_block", "modified", "changed", "accessed", "data", "data_runs", "unread_bytes",
                            "data_map", "runs_complete", "live_overlap", "file_type", "type_mismatch", "sha256",
                            "found_in"]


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
                       "unique_id", "entry_offset", "versions", "version_times", "last_named", "removed", "removal",
                       "contents", "inside", "data_runs", "data_map", "runs_complete", "unread_bytes", "modified",
                       "created", "changed", "accessed", "sha256", "extracted"]


def unread_ranges(disk, offset: int, length: int) -> list[tuple[int, int]] | None:
    """The byte ranges (offset, length) of the disk's [offset, offset + length) that its image says the acquisition
    could not read, in order and joined; None when the image keeps no such record (a raw image)."""
    unread = getattr(disk, "unread_sectors", None)
    sector = getattr(disk, "sector_size", None) or getattr(getattr(getattr(disk, "evidence", None), "media", None),
                                                           "bytes_per_sector", None)
    if unread is None or not isinstance(sector, int) or sector <= 0:
        return None
    if length <= 0:
        return []
    found: list = []
    for first, count in sorted(set(unread(offset, length))):
        start, end = max(first * sector, offset), min((first + count) * sector, offset + length)
        if end <= start:
            continue
        if found and start <= found[-1][1]:
            found[-1][1] = max(found[-1][1], end)
        else:
            found.append([start, end])
    return [(start, end - start) for start, end in found]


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
    unread = getattr(disk, "unread_sectors", None)
    if unread is None or not getattr(volume, "is_contiguous", False):
        return None
    sector = getattr(disk, "sector_size", None) or getattr(getattr(getattr(disk, "evidence", None), "media", None),
                                                           "bytes_per_sector", None)
    if not isinstance(sector, int) or sector <= 0:
        return None
    total = 0
    try:
        for offset, length in runs:
            if offset is None or length <= 0:
                continue
            lo, hi = volume.offset + offset, volume.offset + offset + length
            spans = sorted({(first * sector, (first + count) * sector) for first, count in unread(lo, length)})
            reached = lo
            for start, end in spans:
                start, end = max(start, reached), min(end, hi)
                if end > start:
                    total += end - start
                    reached = end
    except Exception:
        return None
    return total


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
                       "names_now", "earlier_files_count", "orphan_next_inode"]
MAX_DIR_READ = 4 << 20           # bytes of one live directory ext-deleted reads for deleted names in its slack
MAX_NOW_NAME_BYTES = 512 << 20   # and of all of them
MAX_EARLIER_FILES = 16           # other files of one inode number ext-deleted lists from the journal's copies
EXT_JOURNAL_COLUMNS = ["sequence", "committed", "state", "journal_block", "block", "block_type", "group", "inodes",
                       "changes", "entries", "entries_changed", "changes_json", "entries_json"]
MAX_NAMES_PER_INODE = 16
MAX_COPIES_PER_INODE = 256
MAX_BITMAP_CHECKS = 1 << 20
# Over the whole scan: crafted inodes can all point at the same large extents, so per-inode caps alone don't bound it.
MAX_TOTAL_BITMAP_CHECKS = 1 << 26
MAX_TOTAL_HASHED = 4 << 30        # bytes read for sha256 and file_type


def _ext_layout(session, what):
    from . import extdeleted

    if session.volume.fs_type != "ext":
        raise SystemExit(f"{what} works on ext2, ext3 and ext4 volumes only")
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
        return allow_paths and not text.startswith(("\\\\", "//")) and os.path.exists(text)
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


DIFF_CHANGES = ("added", "removed", "modified", "moved", "deleted")
DIFF_FOLDER_DEPTH = 3       # levels below the root compared that diff's by-folder summary groups changes at
MAX_DIFF_FOLDERS = 100      # folders the summary lists, those with the most changes first


# File systems whose record numbers stay with a file when it moves (an MFT segment, an inode, a catalog ID); on FAT and
# exFAT the ref is a directory entry's place, which another file can take.
STABLE_REFS = {"ntfs", "refs", "ext", "xfs", "apfs", "hfs"}
# A modified file with one of these names is a disk image `inner:` can open: diff inside it too.
INNER_IMAGES = (".vmdk", ".vhd", ".vhdx", ".e01", ".dd", ".img", ".raw", ".iso", ".dmg")


def _acquired(session, outer: bool = False):
    """When the image under a session was acquired, as its EnCase (E01) header says ("... UTC", or the acquiring
    computer's local time), or None. With `outer`: (that, how many images out it was found: 0 the disk's own, 1 the
    image holding an inner disk, ...), so an inner disk (a VMDK in an E01) takes the acquisition of the image it was
    in (the MCP server's round r1110b, item 2: two VMDKs in E01s with acquisition dates had sides_order "not known")."""
    from .inner import InnerDisk

    disk, depth = getattr(session, "disk", None), 0
    for _ in range(32):
        here = getattr(disk, "disk", disk)          # the GUI's DiskView wraps the disk
        evidence = getattr(here, "evidence", None)
        value = (getattr(evidence, "details", None) or {}).get("acquired")
        if isinstance(value, str):
            return (value, depth) if outer else value
        if not outer:
            return None
        if isinstance(here, InnerDisk):             # a file of an opened volume: out to the image holding it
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
    # Windows' certificate revocation downloads (the MCP server's round r1218: about 60 rows on the USB case's VM)
    r"|/AppData/LocalLow/Microsoft/CryptnetUrlCache/")

# What kind of file a diff row is, to filter by (the MCP server's round r1218: noise "exclude" left about 60 IE cookie
# rows, paged through by hand). A category is not noise: cookies name the sites visited, and stay in every view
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
        r"|/AppData/Local/Packages/[^/]+/AC/INetCache/")),
    ("search index", __import__("re").compile(r"(?i)/ProgramData/Microsoft/Search/Data/|(?:^|/)\.Spotlight-V100(?:/|$)")),
    ("macOS metadata", __import__("re").compile(
        r"(?i)(?:^|/)(?:\.fseventsd|\.TemporaryItems|\.DocumentRevisions-V100)(?:/|$)|(?:^|/)\._[^/]*$"
        r"|(?:^|/)\.DS_Store$")),
    ("swap", __import__("re").compile(r"(?i)^/(?:pagefile|hiberfil|swapfile)\.sys$")),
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


def measured_session(session, log=lambda message: None) -> dict | None:
    """For an inner image (a virtual disk inside another source) whose guest logged a boot and recorded a shutdown:
    the last session, from that boot to the shutdown, and guest_clock's offset for it (the guest's ShutdownTime less
    the host file's last write). An anchor for that one session, offered beside its times, never applied (the
    owner's choice of 2026-12-17, on the MCP server's round r1217). None otherwise."""
    from . import winsys

    source = getattr(session, "source", None)
    outer = cli.outer_modified(source) if isinstance(source, str) else None
    if not outer:
        return None
    try:
        found = winsys.find_system(session.volume, session.disk, session.index)
        shutdown = next((f.get("shutdown_time") for f in found if f.get("shutdown_time") is not None), None)
        boot = run_clock_changes(session, None, log).summary.get("last_boot")
    except Exception:
        return None
    anchor = cli.guest_clock(shutdown, outer)
    start = cli._when(boot) if boot else None
    if anchor is None or start is None or not start < int(shutdown):
        return None
    return {"from": start, "until": int(shutdown), "offset_ns": anchor["offset_seconds"] * 10**9,
            "said": f"guest_clock: {anchor['offset_seconds']:+d} s at the shutdown, against {anchor['host_file']}"}


def measured_note(measured: dict | None, ns) -> str | None:
    """For a time inside the measured last session: the offset offered, and the time it would give. None outside."""
    if not measured or ns is None or not measured["from"] <= ns <= measured["until"]:
        return None
    return (f"in the last session ({_ns_text(measured['from'])} to its shutdown, {_ns_text(measured['until'])}), "
            f"whose clock was measured ({measured['said']}): offered, not applied: "
            f"{_ns_text(ns - measured['offset_ns'])} if that offset held the whole session")


def clock_windows(session, log=lambda message: None, sessions_out: list | None = None) -> list[dict]:
    """The stretches of time this volume's Windows wrote on a clock a large change later set back (clock-changes'
    wrong_since to old_time), each with its error and its part the clock ran twice. A clock e seconds fast wrote
    W = real + e from `since` to `old`; after the change it ran from old - e again, and where the log shows it reached
    that stretch again (logged_again), a time there may be either: it is not corrected. One change both logs record
    is one stretch."""
    windows: dict = {}
    changes = run_clock_changes(session, None, log)
    for change in changes.rows:
        if change.get("logged") is None and str(change.get("source") or "").startswith("no change logged") \
                and change.get("old_time") and change.get("new_time"):
            # A step back no change explains, inferred from a log's record order: the clock read old_time and was
            # set back to new_time, so it ran that stretch twice. When the wrong clock began is not known, so its
            # times are flagged, never corrected (the MCP server's round r1216: such sessions' rows had no flag)
            high, low = cli._when(change["old_time"]), cli._when(change["new_time"])
            if high is not None and low is not None and high > low:
                windows[("inferred", high, low)] = {
                    "since": low, "old": high, "error": high - low, "record": None, "again": None,
                    "log": change["log"], "inferred": True, "both": (low, high)}
            continue
        if not change.get("large") or not change.get("wrong_since") or not change.get("old_time"):
            continue
        since, old = cli._when(change["wrong_since"]), cli._when(change["old_time"])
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
    # the logged windows first: a time is checked against them before any inferred one, so a step back from record
    # order (one crafted record can make one) never keeps a logged change's correction from a time (our commit
    # security review of 495e3a57)
    if sessions_out is not None:    # the sessions the same run summed up, for an estimate (no second reading)
        sessions_out.extend((getattr(changes, "summary", None) or {}).get("sessions") or [])
    return sorted(windows.values(), key=lambda w: (bool(w.get("inferred")), w["since"]))


def estimated_note(sessions: list, ns) -> str | None:
    """For a time in a session with no correction logged whose offset the other sessions agree on (clock-changes'
    summary.sessions estimate): that estimate, offered and labelled as one, never applied (the MCP server's round
    r1219: prefetch and browser-history left such sessions "not known" while summary.sessions estimated them)."""
    if ns is None:
        return None
    for row in sessions:
        start = cli._when(row["boot"]) if row.get("boot") else None
        end = cli._when(row["until"]) if row.get("until") else None
        if start is None or ns < start or (end is not None and ns >= end):
            continue
        if row.get("corrections") or not row.get("estimate"):
            return None
        return (f"in the session from its boot at {row['boot']}, which logged no correction: {row['estimate']} "
                f"(clock-changes' summary.sessions); offered, not applied")
    return None


def clock_fix(windows: list, ns):
    """A time against clock_windows: (the corrected time, "+N s") inside a wrong clock's stretch, (None, "may be on a
    clock N s off: ...") where the clock ran that part twice, else (ns, None)."""
    if ns is None:
        return None, None
    for w in windows:
        if w["since"] <= ns <= w["old"]:
            if w.get("inferred"):
                return None, (f"may be on a clock {w['error'] / 1e9:+.0f} s fast, then {_ns_text(ns - w['error'])}: "
                              f"a set-back with no change logged, inferred from {w['log']}'s record order (the session "
                              f"before it may have run fast throughout)")
            if w["both"][0] <= ns <= w["both"][1]:
                return None, f"may be on a clock {w['error'] / 1e9:+.0f} s off, then {_ns_text(ns - w['error'])}"
            return ns - w["error"], f"{-w['error'] / 1e9:+.0f} s (clock change, record {w['record']})"
    return ns, None


def clock_unknown(windows: list) -> str | None:
    """For a time outside every stretch the volume shows on a wrong clock, where it shows one somewhere: that its
    clock is not known, never a correction (the owner's choice of 2026-12-17, on the MCP server's round r1217: rows
    of sessions with no clock change logged, inferred or measured came with no note, beside sessions measured three
    hours fast). None where the volume shows no wrong clock at all."""
    if not windows:
        return None
    largest = max(windows, key=lambda w: abs(w["error"]))
    return (f"the clock here is not known: no change logged or inferred covers this time, and the volume shows the "
            f"clock off elsewhere (up to {largest['error'] / 1e9:+.0f} s, {'inferred from' if largest.get('inferred') else 'logged in'} "
            f"{largest['log']}); not corrected")


def clock_corrected(session, rows, keys: tuple, result, log, what: str):
    """`rows` with time_corrected (the first of `keys`, corrected) and clock_note (each of `keys` inside a stretch
    Windows wrote on a wrong clock), as browser-history and timeline --clock-corrected give them (the MCP server's
    rounds r1204 and r1215: agents wrote each window's caveat by hand for Prefetch and evtx times). A key whose value
    is a list (Prefetch's run_times) is checked time by time. The recorded times are never changed."""
    if session.volume.fs_type != "ntfs":
        raise SystemExit("--clock-corrected reads the clock changes this Windows volume logged: an NTFS volume's")
    estimates: list = []
    windows = clock_windows(session, log, estimates)
    unknown = clock_unknown(windows)
    measured = measured_session(session, log)
    tally = collections.Counter()
    for r in rows:
        notes = []
        r["time_corrected"] = None
        for key in keys:
            values = r.get(key)
            for value in values if isinstance(values, list) else [values]:
                ns = cli._when(value) if isinstance(value, str) and value else None
                fixed, said = clock_fix(windows, ns)
                if said:
                    notes.append(f"{key} {value}: {said}" if isinstance(values, list) else f"{key} {said}")
                    tally["ambiguous" if fixed is None else "corrected"] += 1
                if key == keys[0] and not isinstance(values, list) and fixed is not None and said:
                    r["time_corrected"] = cli._time_full(fixed)
        offered = measured_note(measured, cli._when(r[keys[0]]) if isinstance(r.get(keys[0]), str) and r.get(keys[0])
                                else None) if not notes else None
        estimated = estimated_note(estimates, cli._when(r[keys[0]]) if isinstance(r.get(keys[0]), str)
                                   and r.get(keys[0]) else None) if not notes and not offered else None
        if offered:
            notes.append(f"{keys[0]}: {offered}")
            tally["measured session"] += 1
        elif estimated:
            notes.append(f"{keys[0]}: {estimated}")
            tally["estimated session"] += 1
        elif not notes and unknown and r.get(keys[0]):
            notes.append(f"{keys[0]}: {unknown}")
            tally["not known"] += 1
        r["clock_note"] = "; ".join(notes) or None
        yield r
    result.summary["clock_corrected"] = dict(tally)
    result.notes.append(
        f"--clock-corrected: {len(windows)} stretch(es) Windows wrote on a wrong clock (clock-changes), "
        f"{sum(1 for w in windows if w.get('inferred'))} of them inferred from a log's record order (no change logged: "
        f"flagged, never corrected); "
        f"{tally['corrected']} time(s) corrected, {tally['ambiguous']} left as written where the clock ran the same "
        f"stretch twice, {tally['not known']} outside every such stretch said to be on a clock not known; {keys[0]} keeps what {what} recorded, time_corrected the corrected time, clock_note each "
        f"correction (" + ", ".join(keys) + ")")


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
    case_insensitive = session.case_insensitive
    try:
        selected = list(targets.select(session.index, names, case_insensitive, include_deleted=opts.deleted,
                                       listed_streams=session.volume.fs_type in ("apfs", "hfs")))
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
    total = sum(targets.item_size(e, st, size_of) for e, st in selected)
    return names, selected, total, warning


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

HASHSET_COLUMNS = ["path", "deleted", "size", "md5", "sha1", "sha256", "sha384", "verdict", "sets", "note"]
HASHSET_SHOW = ("matches", "known-bad", "not-known-good", "all")
HASHSET_LOG_EVERY = 1000        # files hashed between progress lines


HASHSET_RANK = {"none": 0, "conflict": 1, "md5-only": 2, "match": 3}
HASHSET_SAID = {"match": "by {by}", "md5-only": "by md5 alone: a lead, not set aside",
                "conflict": "conflict: {by}"}


# Analyses moved to their own modules (the owner's lifecycle choice of 2026-12-19), their names kept here for callers
from .analyses.linuxsoftware import (PACKAGE_COLUMNS, PACKAGE_LOGS, WEBAPP_COLUMNS,  # noqa: E402,F401
                                     run_packages, run_webapps)
from .analyses.macos import (_one_copy, _seconds_text, run_biome, run_ds_store, run_fsevents, run_quarantine, run_spotlight, run_tcc, run_unified_log)  # noqa: E402,F401
from .analyses.winexec import (_userassist_count_note, run_execution, run_prefetch)  # noqa: E402,F401
from .analyses.winshell import (run_jumplists, run_lnk, run_recent, run_shellbags)  # noqa: E402,F401
from .analyses.linuxfs import (_XfsLogBlocks, _XfsLogClaims, _earlier_name, _ext_time, _live_overlap, _read_pieces, run_ext_deleted, run_ext_journal, run_f2fs_deleted, run_reiserfs_deleted, run_xfs_deleted, run_xfs_log)  # noqa: E402,F401
from .analyses.mail import (_cross_reference_search_index, _indexed_messages, _indexed_only, _indexed_only_row, run_mail, run_mail_diff)  # noqa: E402,F401
from .analyses.winapps import (_OnVolume, run_forte_agent, run_google_drive, run_search_index, run_srum, run_sticky_notes, run_tasks)  # noqa: E402,F401
from .analyses.linuxsys import (_collapsed, run_installs, run_logins, run_persistence, run_text_logs)  # noqa: E402,F401
from .analyses.records import (_dhcp_adapter, _state_in_utc, run_browser_history, run_evtx, run_pcap)  # noqa: E402,F401
from .analyses.recovery import (_udf_removal, run_burns, run_fat_orphans, run_recycle_bin, run_udf_history)  # noqa: E402,F401
from .analyses.content import (_selected_files, run_doc_meta, run_exif, run_grep, run_yara, run_zipscan)  # noqa: E402,F401
from .analyses.checks import (_duration, run_check_archive, run_check_disk, run_check_image, run_check_times, run_check_volume)  # noqa: E402,F401
from .analyses.ntfs import (_deleted_as, _lifecycles, _lifecycles_with, _refs_index_slack, _replacement, run_dedup, run_index_slack, run_journal, run_logfile, run_mlog)  # noqa: E402,F401
from .analyses.volumes import (run_free_search, run_nonzero_map, run_pageranges, run_zfs_history)  # noqa: E402,F401
from .analyses.casework import (_diff_by_folder, _diff_category, _diff_into_images, _diff_root, run_collect_dry, run_diff, run_hashset, run_timeline)  # noqa: E402,F401
