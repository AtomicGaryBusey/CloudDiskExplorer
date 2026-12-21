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


def _replacement(record, left: dict, pairs: dict, show) -> None:
    """journal's first pass: a name given up (deleted, or renamed away) and taken by another file in the same folder
    within REPLACE_SECONDS, kept in `pairs` by (file, folder, name, "gave" or "took") for both files' records (the
    cdexp MCP server's round 31: outside --lifecycles too)."""
    spot = (tuple(record.parent), (record.name or "").lower())
    when = None if record.time is None else record.time // 1_000_000_000
    if record.reason & (0x200 | 0x1000):            # FILE_DELETE, RENAME_OLD_NAME
        gone = "deleted" if record.reason & 0x200 else "renamed away"
        if len(left) < MAX_REPLACEMENTS or spot in left:
            left[spot] = (tuple(record.ref), when, gone)
        # the other order: the name taken before this delete's record, which Windows 10 writes when the last handle
        # closes (the cdexp MCP server's eval round r1104)
        after = left.get(("took", spot))
        if after and after[0] != tuple(record.ref) and when is not None and after[1] is not None and \
                0 <= when - after[1] <= REPLACE_SECONDS and len(pairs) < MAX_REPLACEMENTS:
            late = when - after[1]
            pairs.setdefault((after[0], spot, "took"),
                             f"{show(tuple(record.ref))}: {after[2]} its name {late} s before its {gone} record "
                             f"(written when its last handle closed: the name was already free)")
            pairs.setdefault((tuple(record.ref), spot, "gave"),
                             f"{show(after[0])}, {late} s before this was {gone} (the journal's order)")
    elif record.reason & (0x100 | 0x2000):          # FILE_CREATE, RENAME_NEW_NAME
        if len(left) < MAX_REPLACEMENTS or ("took", spot) in left:
            left[("took", spot)] = (tuple(record.ref), when, "created with" if record.reason & 0x100 else "renamed to")
        before = left.get(spot)
        if before and before[0] != tuple(record.ref) and when is not None and before[1] is not None and \
                0 <= when - before[1] <= REPLACE_SECONDS and len(pairs) < MAX_REPLACEMENTS:
            how = "created with" if record.reason & 0x100 else "renamed to"
            pairs.setdefault((tuple(record.ref), spot, "took"),
                             f"{show(before[0])}: {how} its name {when - before[1]} s after it was {before[2]}")
            pairs.setdefault((before[0], spot, "gave"),
                             f"{show(tuple(record.ref))}, {when - before[1]} s after this was {before[2]}")


def run_journal(session, opts, log) -> Result:
    from . import journal

    refs = session.volume.fs_type == "refs"
    if not refs:
        _require_ntfs(session, "journal")
    try:
        rules = journal.load_rules(opts.rules) if opts.rules else []
        segment, sequence = journal.parse_ref(opts.ref) if opts.ref not in (None, "") else (None, None)
        if refs and sequence is not None:
            raise ValueError("on ReFS --ref is a directory object ID, with no sequence number")
        names = [opts.name] if isinstance(opts.name, str) else list(opts.name or [])
        wanted = journal.Filter(journal.reason_mask(opts.reason or []), cli._when(opts.since), cli._when(opts.until),
                                tuple(n for n in names if n) or None, segment, sequence)
    except (ValueError, OSError) as exc:
        raise SystemExit(str(exc))
    try:
        if refs:
            if journal.refs_journal(session.volume.fs) is None:
                raise LookupError
        else:
            session.volume.fs.mft.get("$Extend/$UsnJrnl")
    except Exception:
        raise SystemExit("this volume has no change journal: it was never turned on (Windows turns it on for "
                         "system volumes, not always for data volumes) or it was deleted (fsutil usn "
                         "deletejournal); `journal` on an older snapshot or shadow copy may still find one")
    live = dict(session.index.db.execute(
        "SELECT ref, path FROM entries WHERE deleted = 0 AND kind = 'dir' AND ref IS NOT NULL"))
    paths = journal.RefsPaths(live) if refs else journal.Paths(session.volume.fs, live)
    reader = journal.read_refs if refs else journal.read
    show = (lambda ref: f"{ref[0]:#x}:{ref[1]:#x}") if refs else (lambda ref: f"{ref[0]}-{ref[1]}")
    versions: Counter = Counter()
    tally = journal.Summary()
    result = Result("journal", [], [], {})
    under = (getattr(opts, "under", None) or "").strip("/")
    inside = ("/" + under + "/").casefold() if under else None   # NTFS and ReFS names ignore case
    keep_unresolved = bool(getattr(opts, "keep_unresolved", False))
    if inside:
        result.notes.append(f"only records whose path is under /{cli._printable(under)}: a record whose folder the "
                            f"journal and the volume no longer place (a path starting with {journal.UNRESOLVED}...) "
                            + ("is kept too, as it may be there (--keep-unresolved)" if keep_unresolved else
                               "is left out (--keep-unresolved keeps them)"))
    excludes = [re.compile("".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern),
                           re.IGNORECASE | re.DOTALL) for pattern in (getattr(opts, "exclude", None) or ())]
    if excludes:
        result.notes.append("leaving out records whose path matches " + ", ".join(
            cli._printable(p) for p in opts.exclude) + " (a rename's path is its new one: a file renamed or moved out "
            "of an excluded folder is kept, its old path in renamed_from)")
    closes_only = bool(getattr(opts, "closes_only", False))
    if closes_only:
        result.notes.append("only CLOSE records: one row per change, its reasons all those of the change "
                            "(RENAME_NEW_NAME rows still name the old path in renamed_from); a change still open "
                            "when the disk was copied has no CLOSE record and is not listed")
    pending_renames: dict = {}     # file ref -> the path its RENAME_OLD_NAME record gave, until its RENAME_NEW_NAME
    # A name filter also keeps a RENAME_NEW_NAME row whose old name it matches: the file's new name, by its old one.
    unnamed = dataclasses.replace(wanted, name=None) if wanted.name else None
    if unnamed is not None:
        result.notes.append(f"names matching {cli._printable(' or '.join(wanted.names()))}, and every record of a file that had "
                            f"such a name at any time, under its other names too (renamed to or from one, then "
                            f"written or deleted under the other)")

    replacements: dict = {}         # see _replacement
    # Files renamed into a Recycle Bin, seen before any filter: a lifecycle's deleted_as says "recycled" though an
    # exclude of the bin left out the rename's record (the MCP server's round r1110, item 9)
    recycled: dict = {}
    named_files: set = set()        # with a name filter: every file that had a matching name, by (segment, sequence)

    def rows():
        listed = 0
        by_ref: dict = {"own": 0, "children": 0, "folder": False, "renames": 0, "seen": 0}
        try:
            left: dict = {}
            for record in reader(session.volume, session.disk, log, Counter()):
                paths.learn_ahead(record)
                _replacement(record, left, replacements, show)
                # A name filter keeps a matched file's whole lifecycle: every record of a file that had a matching
                # name at any time, under its other names too, before and after (the cdexp MCP server's round 37:
                # a file renamed to another name and deleted under it lost its delete record)
                if unnamed is not None and record.name and wanted.name_matches(record.name) and \
                        len(named_files) < MAX_NAMED_FILES:
                    named_files.add(tuple(record.ref))
            left.clear()
            for record in reader(session.volume, session.disk, lambda *_: None, versions):
                paths.learn(record)
                renamed_from = None
                if record.reason & 0x1000:          # RENAME_OLD_NAME: remembered (filtered or not) for the new name
                    if len(pending_renames) < MAX_PENDING_RENAMES or tuple(record.ref) in pending_renames:
                        pending_renames[tuple(record.ref)] = paths.path(record)
                elif record.reason & 0x2000:        # RENAME_NEW_NAME: the old name it pairs with, by file ref
                    renamed_from = pending_renames.pop(tuple(record.ref), None) if record.reason & 0x80000000 \
                        else pending_renames.get(tuple(record.ref))
                    into = paths.path(record) or ""
                    when = cli._time_full(record.time) if record.time is not None else "an unknown time"
                    from_bin = bool(renamed_from and RECYCLE_BIN.match(renamed_from))
                    if RECYCLE_BIN.match(into) and not from_bin and \
                            (len(recycled) < MAX_LIFECYCLES or show(record.ref) in recycled):
                        # [its path in the bin, when, when deleted from it, where it was moved out to, when]: a
                        # file recycled again after a restore starts afresh
                        recycled[show(record.ref)] = [into, when, None, None, None, {}]
                    elif from_bin and not RECYCLE_BIN.match(into):
                        # moved out of the bin (restored, or dragged out): it is not in it any more, and a delete
                        # of it later, wherever it is, is not one from the bin (the adversarial review of
                        # 2026-11-12: a restored file, and one deleted an hour after its restore, read "recycled")
                        back = recycled.get(show(record.ref))
                        if back is not None and back[2] is None:
                            back[3], back[4] = into, when
                # A name of a recycled file outside the bin, while it lies there (after a move out, deleted_as does not
                # read these: the file is not "recycled" then): another name of
                # the same file, a hard link (the MCP server's round r1203, ask 7: on the Data Leakage PC, file
                # 74620-285's Burn/Burn name was recycled on 03-24 while its Desktop/temp name stayed, to be
                # wiped the next day; deleted_as read "recycled" alone)
                if recycled:
                    held = recycled.get(show(record.ref))
                    elsewhere = paths.path(record) if held is not None and held[2] is None else None
                    if elsewhere and not RECYCLE_BIN.match(elsewhere) and \
                            (elsewhere in held[5] or len(held[5]) < MAX_OTHER_NAMES):
                        held[5][elsewhere] = cli._time_full(record.time) if record.time is not None else None
                if record.reason & 0x200 and recycled:      # FILE_DELETE: one of those deleted from the bin after
                    gone = recycled.get(show(record.ref))
                    if gone is not None and gone[2] is None and gone[3] is None and \
                            RECYCLE_BIN.match(paths.path(record) or ""):
                        gone[2] = cli._time_full(record.time) if record.time is not None else "an unknown time"
                if segment is not None and record.ref[0] == segment and (sequence is None or
                                                                         record.ref[1] == sequence):
                    # the file's own records as the journal has them, before any filter: what was listed is
                    # compared with this, and its renames counted here, by RENAME_OLD_NAME, which (unlike
                    # RENAME_NEW_NAME) is not carried onto the file's later records until it closes (the commit
                    # security review)
                    by_ref["seen"] += 1
                    if record.reason & 0x1000:
                        by_ref["renames"] += 1
                if not wanted.match(record) and not (
                        unnamed is not None and unnamed.match(record) and (
                            tuple(record.ref) in named_files
                            or (renamed_from and wanted.name_matches(renamed_from.rsplit("/", 1)[-1])))):
                    continue
                if closes_only and not record.reason & 0x80000000:
                    continue
                record.path = paths.path(record)
                if inside and not (record.path or "").casefold().startswith(inside) and not (
                        keep_unresolved and (record.path or "").startswith(journal.UNRESOLVED)):
                    continue
                if any(rx.fullmatch(record.path or "") for rx in excludes):
                    continue
                record.rules = [rule.id for rule in rules if rule.match(record)]
                if rules and not record.rules:
                    continue
                tally.add(record)
                if segment is not None:     # its own records, and its children's (records whose parent it is)
                    own = record.ref[0] == segment and (sequence is None or record.ref[1] == sequence)
                    by_ref["own" if own else "children"] += 1
                    if own and record.attributes & journal.DIRECTORY:
                        by_ref["folder"] = True
                if opts.summary:
                    continue
                listed += 1
                yield {"usn": record.usn, "time": cli._time_full(record.time),
                       "reasons": journal.flag_names(record.reason, journal.REASONS),
                       "file": show(record.ref), "parent": show(record.parent),
                       "name": record.name, "path": record.path,
                       "attributes": journal.flag_names(record.attributes, journal.ATTRIBUTES),
                       "source": journal.flag_names(record.source, journal.SOURCES),
                       "security_id": record.security_id, "version": record.version, "renamed_from": renamed_from,
                       "file_now": paths.file_now(tuple(record.ref)),
                       "took_name_of": replacements.get((tuple(record.ref), (tuple(record.parent), (
                           record.name or "").lower()), "took")) if record.reason & (0x100 | 0x2000) else None,
                       "name_taken_by": replacements.get((tuple(record.ref), (tuple(record.parent), (
                           record.name or "").lower()), "gave")) if record.reason & (0x200 | 0x1000) else None,
                       **({"rules": record.rules} if rules else {}),
                       "_seconds": 0 if record.time is None else record.time // 1_000_000_000,
                       "_segment": (record.ref[0] << 32 | record.ref[1]) if refs else record.ref[0],
                       "_directory": bool(record.attributes & journal.DIRECTORY)}
        except Exception as exc:
            if isinstance(exc, (SystemExit, KeyboardInterrupt)):
                raise
            raise SystemExit(f"the change journal is not readable: {type(exc).__name__}: {exc}")
        result.summary["report"] = tally.as_dict(cli._time_full)
        if replacements and listed:
            result.notes.append(f"took_name_of and name_taken_by mark a name given up (deleted, or renamed away) and "
                                f"taken by another file in the same folder within {REPLACE_SECONDS} s, on both files' "
                                f"records: a replacement, as a browser's download placeholder and the partial file "
                                f"renamed onto it")
        if versions[4]:
            result.notes.append(f"{versions[4]} range-tracking records (version 4) not listed")
        if segment is not None and not refs:
            # the records of the file itself and of the files in it, counted apart (the MCP server's round r1220: a
            # folder's ref gave its own 3 records, and none of its files', with no word whether it was empty or the
            # filter does not take children)
            shown_ref = f"{segment}-{sequence}" if sequence is not None else str(segment)
            result.summary["ref_records"] = {"own": by_ref["own"], "own_in_journal": by_ref["seen"],
                                             "children": by_ref["children"], "renames": by_ref["renames"]}
            whole = by_ref["own"] == by_ref["seen"] and not opts.summary
            # its renames counted, and every record listed: a rename absent here is absent from the journal, not
            # folded into another row (the MCP server's round r1220: SDelete's renames, expected and not shown, read
            # as perhaps collapsed; on the W10 image SDelete overwrote accountNum.zip and deleted it, with none)
            result.notes.append(
                f"--ref {shown_ref}: {by_ref['own']} record(s) of the {'folder' if by_ref['folder'] else 'file'} "
                f"itself, of {by_ref['seen']} the journal has; {by_ref['renames']} rename(s) in those, counted "
                f"before any filter"
                + ("; every one is listed, none folded into another" if whole else
                   "; the filters leave some out")
                + f"; {by_ref['children']} of files in it (records whose parent it is)"
                + (": no file was made in it, renamed into or out of it, or deleted from it while the journal kept "
                   "the records it has now, as far as these filters show" if by_ref["folder"] and not
                   by_ref["children"] else ""))
        # as fields, not only words (the MCP server's list of notes it matched by their words, 2026-12-19, item 5)
        result.summary["journal_records"] = sum(versions[v] for v in (2, 3))
        if not opts.summary:
            result.summary["listed"] = listed
            result.notes.append(f"{listed} of {sum(versions[v] for v in (2, 3))} records listed"
                                + (f" ({len(rules)} rules)" if rules else ""))
            if listed and not refs:
                result.notes.append("path is the one the journal's records give (the file's name under its folder "
                                    "then), not today's; two files can have one path at once, so file_now says "
                                    "whether the record's file (its MFT segment and sequence) is on the volume now, "
                                    "or deleted with its MFT record free or holding another file")
            if listed and not closes_only:
                result.notes.append("NTFS writes a record as each change is made and one more, with CLOSE and all "
                                    "the change's reasons, when the file is closed: a rename is two rows with different "
                                    "USNs (--closes-only, API closes_only, keeps one row per change)")

    def as_csv(rows, _summary):
        yield _csv_line(JOURNAL_COLUMNS + (["rules"] if rules else []))
        for row in rows:
            yield _csv_line([row["usn"], row["time"], "|".join(row["reasons"]), row["file"], row["parent"],
                             row["name"], row["path"], "|".join(row["attributes"]), "|".join(row["source"]),
                             row["security_id"], row["version"], row["renamed_from"], row["file_now"],
                             row["took_name_of"], row["name_taken_by"]]
                            + (["|".join(row["rules"])] if rules else []))

    def as_bodyfile(rows, _summary):
        for row in rows:
            name = f"{row['path']} ($UsnJrnl: {'|'.join(row['reasons'])})"
            mode = "d/drwxr-xr-x" if row["_directory"] else "r/rrwxr-xr-x"
            yield "|".join(["0", _body_name(name), str(row["_segment"]), mode, "0", "0", "0",
                            *[str(row["_seconds"])] * 4]) + "\n"

    def summary_text(rows, summary):
        for _ in rows:
            pass
        for key, value in summary["report"].items():
            if isinstance(value, dict):
                yield f"{key}:\n"
                for k, v in value.items():
                    yield f"  {v:>9}  {cli._printable(k)}\n"
            elif isinstance(value, list):
                yield f"{key}:\n"
                for item in value:
                    yield f"  {item['deletions']:>9}  {item['minute']}  {cli._printable(item['directory'])}\n"
            else:
                yield f"{key}: {value}\n"

    def summary_json(rows, summary):
        for _ in rows:
            pass
        yield json.dumps(summary["report"], indent=2) + "\n"

    result.rows = rows()
    if getattr(opts, "lifecycles", False) and not opts.summary:
        result.rows = _lifecycles(result.rows, result, recycled)
        if getattr(opts, "lifecycle_reason", None):
            result.rows = _lifecycles_with(result.rows, result, opts.lifecycle_reason)
        result.columns = [(c, c.replace("_", " ")) for c in LIFECYCLE_COLUMNS]

        def lifecycle_csv(rows, _summary):
            yield _csv_line(LIFECYCLE_COLUMNS)
            for row in rows:
                yield _csv_line([row[c] if row[c] is not None else "" for c in LIFECYCLE_COLUMNS])
        result.renderers = {"csv": lifecycle_csv, "json": _jsonl}
        return result
    if opts.summary:
        result.renderers = {"txt": summary_text, "json": summary_json}
    else:
        result.columns = [(c, c.replace("_", " ")) for c in JOURNAL_COLUMNS] + ([("rules", "rules")] if rules else [])
        result.renderers = {"csv": as_csv, "json": _jsonl, "bodyfile": as_bodyfile}
    return result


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


def _lifecycles_with(lives, result, names):
    """--lifecycle-reason: only the lifecycles one of whose records has one of these reasons, each whole: every record
    of the file is gathered first (the MCP server's round r1203: --reason filters records, so a lifecycle came out with
    only those records, created and deleted null)."""
    wanted = lifecycle_reasons(names)
    kept = left = 0
    kinds: Counter = Counter()
    for life in lives:
        if wanted & set((life["reasons"] or "").split("|")):
            kept += 1
            if life["deleted_as"]:
                kinds[life["deleted_as"].split(":", 1)[0]] += 1
            yield life
        else:
            left += 1
    result.summary["lifecycles_kept"] = kept
    # deleted_as counted over the lifecycles kept, the rows given (the MCP server's round r1204: the counts were of
    # every lifecycle gathered, those this filter left out included)
    result.summary.pop("deleted_as", None)
    if kinds:
        result.summary["deleted_as"] = dict(kinds)
    result.notes.append(f"--lifecycle-reason {'|'.join(sorted(wanted))}: {kept} lifecycle(s) holding one of these "
                        f"reasons kept whole, {left} without one left out")


def _lifecycles(records, result, recycled=None):
    """journal --lifecycles: the journal's rows (as filtered) gathered into one row per file (MFT segment and sequence),
    in the order each first appears: its names in order, first and last records, its creation and deletion, how many
    records and closes, the union of its reasons; and where a file took a name another gave up (deleted, or renamed
    away) in the same folder within REPLACE_SECONDS, both rows say so (the cdexp MCP server's round 29: a browser's
    download placeholder deleted and the partial download renamed onto its name)."""
    files: dict = {}
    order: list = []
    left: dict = {}                   # (parent, name in lower case) -> (file that gave it up, when)
    # (parent, name in lower case) -> (file that took it, when, how): a delete whose record comes after the new file's
    # (Windows 10's POSIX deletes free the name at once, and write FILE_DELETE when the last handle closes), at the
    # same instant or just after (the cdexp MCP server's eval round r1104, its W10 run 3)
    taken: dict = {}
    over = 0
    for row in records:
        key, when, reasons = row["file"], row["_seconds"], set(row["reasons"])
        life = files.get(key)
        if life is None:
            if len(files) >= MAX_LIFECYCLES:
                over += 1
                continue
            life = files[key] = {"file": key, "path": None, "names": [], "name_times": [], "first": row["time"],
                                 "last": row["time"],
                                 "created": None, "deleted": None, "records": 0, "closes": 0, "reasons": set(),
                                 "took_name_of": None, "name_taken_by": None, "file_now": None, "hard_links": []}
            order.append(key)
        life["records"] += 1
        life["closes"] += "CLOSE" in reasons
        life["last"] = row["time"]
        life["reasons"] |= reasons
        life["file_now"] = row.get("file_now") or life["file_now"]
        # What the journal's first pass over every record found, before the listing's filters: a lifecycle of the
        # records listed alone misses a replacement whose other file's records were filtered out (the MCP server's
        # round r1110c, item 2: with only the delete records listed, Chrome's placeholders for download.jpg,
        # QCSetup.exe and SDelete.zip read "deleted", though the downloads were renamed onto their names)
        for which in ("took_name_of", "name_taken_by"):         # (`key` is this row's file, below)
            if life[which] is None and row.get(which):
                life[which] = row[which]
        if row["path"] and (not life["names"] or life["names"][-1] != row["path"]) and len(life["names"]) < 64:
            life["names"].append(row["path"])
            # when each name was first seen: a rename's time is its own record's, not the file's creation (agents
            # read the created time as the rename's: the cdexp MCP session's eval runs)
            life["name_times"].append(row["time"])
        life["path"] = row["path"] or life["path"]
        if "HARD_LINK_CHANGE" in reasons and row["path"] and row["path"] not in life["hard_links"] and \
                len(life["hard_links"]) < 64:
            # a name added to or taken from the file as a hard link: one file, more than one name at once
            # (the cdexp MCP server's round 37)
            life["hard_links"].append(row["path"])
        if "FILE_CREATE" in reasons and life["created"] is None:
            life["created"] = row["time"]
        if "FILE_DELETE" in reasons:
            life["deleted"] = row["time"]
        spot = (row["parent"], (row["name"] or "").lower())
        if "FILE_DELETE" in reasons or "RENAME_OLD_NAME" in reasons:
            gone = "deleted" if "FILE_DELETE" in reasons else "renamed away"
            if life["name_taken_by"] is None:            # a name already taken is not free again
                left[spot] = (key, when, gone)
            after = taken.get(spot)
            if after and after[0] != key and 0 <= when - after[1] <= REPLACE_SECONDS and after[0] in files and \
                    files[after[0]]["took_name_of"] is None and life["name_taken_by"] is None:
                # the other file took the name first, in the journal's order: this one's delete was written after
                late = when - after[1]
                files[after[0]]["took_name_of"] = (f"{key}: {after[2]} its name {late} s before its {gone} record "
                                                   f"(written when its last handle closed: the name was already free)")
                life["name_taken_by"] = f"{after[0]}, {late} s before this was {gone} (the journal's order)"
                left.pop(spot, None)
        elif "FILE_CREATE" in reasons or "RENAME_NEW_NAME" in reasons:
            how = "created with" if "FILE_CREATE" in reasons else "renamed to"
            taken[spot] = (key, when, how)
            if len(taken) > MAX_LIFECYCLES:
                taken.pop(next(iter(taken)))
            before = left.pop(spot, None)
            if before and before[0] != key and 0 <= when - before[1] <= REPLACE_SECONDS and \
                    life["took_name_of"] is None:
                how = "created with" if "FILE_CREATE" in reasons else "renamed to"
                life["took_name_of"] = (f"{before[0]}: {how} its name {when - before[1]} s after it was "
                                        f"{before[2]}")
                if before[0] in files and files[before[0]]["name_taken_by"] is None:
                    files[before[0]]["name_taken_by"] = f"{key}, {when - before[1]} s after this was {before[2]}"
    kinds: Counter = Counter()
    recycled = recycled or {}       # filled while the records were read: complete by now
    for key in order:
        life = files[key]
        life["deleted_as"] = _deleted_as(life, recycled.get(key))
        if life["deleted_as"]:
            kinds[life["deleted_as"].split(":", 1)[0]] += 1
        yield dict(life, names=json.dumps(life["names"], ensure_ascii=False), name_times=json.dumps(life["name_times"]),
                   reasons="|".join(sorted(life["reasons"])),
                   hard_links=json.dumps(life["hard_links"], ensure_ascii=False) if life["hard_links"] else None)
    result.summary["lifecycles"] = len(order)
    if kinds:
        result.summary["deleted_as"] = dict(kinds)
    result.notes.append(f"one row per file (MFT segment and sequence) of the records listed: {len(order)} files"
                        + (f"; {over} more files' records past the first {MAX_LIFECYCLES} not gathered" if over
                           else "") + f". took_name_of and name_taken_by mark a name given up (deleted, or renamed "
                        f"away) and taken by another file in the same folder within {REPLACE_SECONDS} s: a "
                        f"replacement, as a browser's download placeholder and the partial file renamed onto it. "
                        f"name_times gives, in the order of names, the time of the record where each name was first "
                        f"seen: a rename's time, where the journal still holds its record. "
                        f"hard_links lists the names its HARD_LINK_CHANGE records give: names added to or taken from "
                        f"the file as hard links, one file under more than one name at once (Windows' component "
                        f"store and driver store make many). deleted_as tells deletions apart: \"download "
                        f"placeholder\" (deleted under a browser's partial-download name, .crdownload, .part, .partial "
                        f"or .download: a download given up, failed or finished under another name, not necessarily "
                        f"deleted by the user as a file), \"replaced\" (its name taken by another file within "
                        f"{REPLACE_SECONDS} s: a download completing onto its placeholder, or a program saving by "
                        f"writing a new file and swapping it in), \"recycled\" (renamed into a Recycle Bin, "
                        f"$Recycle.Bin, RECYCLER or RECYCLED, whether or not it was deleted from it after, and though "
                        f"an exclude of the bin left that record out; also a file deleted where it lay inside a "
                        f"Recycle Bin with no rename of its own, as a recycled folder's files are), "
                        f"\"no delete record\" (gone from the volume "
                        f"by file_now, with no FILE_DELETE among the records listed: deleted stays empty), or "
                        f"\"deleted\". The journal does not record who "
                        f"or what deleted a file: \"deleted\" is not \"deleted by the user\", and the first three "
                        f"rest on the file's name or folder, which any program can choose")


def _deleted_as(life, recycled=None) -> str | None:
    """What a deleted file's lifecycle says its deletion was (see _lifecycles' note), None when it was not deleted.
    `recycled`: [the path in a Recycle Bin it was renamed to, when, when it was deleted from there or None, where it
    was moved out of the bin to or None, when], when it was; seen before any filter, so an exclude of the bin does
    not hide it."""
    if recycled and recycled[3] is None:
        into, when, emptied = recycled[:3]
        others = recycled[5] if len(recycled) > 5 else {}
        also = "" if not others else (
            "; but one name only: the file had another, a hard link outside the bin, while it lay there ("
            + ", ".join(f"{path}, last seen {seen}" for path, seen in others.items())
            + "), so it was not wholly recycled, and that name's own end (renamed, removed) is in its records")
        if emptied:
            return (f"recycled: moved into the Recycle Bin as {into} at {when}, then deleted from it at {emptied} (the "
                    f"bin emptied, or the item deleted there)" + also)
        return (f"recycled: moved into the Recycle Bin as {into} at {when}, and not deleted from it in these records"
                + also)
    if recycled and life["deleted"]:        # moved out of the bin again, then deleted where it was
        return (f"deleted: not from the Recycle Bin; it had been in the bin as {recycled[0]} from {recycled[1]}, and "
                f"was moved out of it to {recycled[3]} at {recycled[4]} (restored, or moved out) before this deletion")
    if not life["deleted"]:
        if str(life.get("file_now") or "").startswith("deleted"):
            # gone from the volume, with no FILE_DELETE among the records listed (the MCP server's round r1110b,
            # item 5: a wiped file's lifecycle had deleted null and nothing said why)
            lay = ""
            path = life.get("path") or ""
            if RECYCLE_BIN.match(path):
                # its last name was in a Recycle Bin (the MCP server's round r1205, item 11: a recycled folder's
                # files read as a plain "no delete record", as if they had gone from where the user kept them)
                parts = [part for part in path.split("/") if part]
                below = parts[1 if parts[0].lower() == "recycled" else 2:]
                lay = (f"; its last name was in a Recycle Bin, at {cli._printable(path)}, "
                       + ("inside a folder there: most likely the folder was recycled and this file with it, and "
                          "then went with the bin's emptying or the folder's deletion there" if len(below) > 1 else
                          "so most likely it went with the bin's emptying or its deletion there")
                       + ". An inference from where it lay")
            return (f"no delete record: the file is gone from the volume (file_now), but no FILE_DELETE of it is "
                    f"among the records listed, so when it was deleted is not known from them; it was after "
                    f"{life['last']}, its last record. The record may be left out by this listing's filters (a "
                    f"time range, under, exclude, reasons), or was never written: the journal was off, deleted or "
                    f"reset then, or the volume was changed outside Windows" + lay)
        return None
    name = (life["path"] or "").rsplit("/", 1)[-1].lower()
    for suffix, browser in DOWNLOAD_SUFFIXES.items():
        if name.endswith(suffix) and len(name) > len(suffix):
            return f"download placeholder: deleted under {browser}'s partial-download name ({suffix})"
    if life["name_taken_by"]:
        return f"replaced: its name was taken by {life['name_taken_by']}"
    path = life["path"] or ""
    if RECYCLE_BIN.match(path):
        # Deleted where it lay in a Recycle Bin, with no rename of its own into the bin among the records: a file
        # inside a folder that was recycled (the folder is renamed, its files are not), or an item whose move into
        # the bin the records listed do not hold. It read as a plain "deleted", as if deleted where the user kept
        # it (suspected by the adversarial review of 2026-11-12).
        parts = [part for part in path.split("/") if part]
        below = parts[1 if parts[0].lower() == "recycled" else 2:]  # under the bin (Windows 9x) or the owner's folder
        inside = ("it lay inside a folder there, so most likely the folder was recycled and this file went with it "
                  "(a folder's files are not renamed when the folder is)" if len(below) > 1 else
                  "its own move into the bin is not among the records listed (before them, or left out by a filter), "
                  "or it was made there (the bin's own $I records and desktop.ini are)")
        return (f"recycled: deleted from inside a Recycle Bin, at {cli._printable(path)} (the bin emptied, or the "
                f"item deleted there); {inside}. An inference from where it lay when it was deleted")
    return "deleted"


# -- index-slack ------------------------------------------------------------------------------------

SLACK_COLUMNS = ["path", "status", "now", "file", "created", "modified", "changed", "accessed", "size", "allocated",
                 "namespace", "directory_ref", "vcn", "offset", "free_block", "copies"]
NAMESPACES = {0: "POSIX", 1: "WIN32", 2: "DOS", 3: "WIN32_AND_DOS"}


MLOG_COLUMNS = ["lsn", "action", "path", "old_path", "file", "kind", "size", "created", "modified", "changed",
                "accessed", "opcodes", "in_checkpoint"]


def run_mlog(session, opts, log) -> Result:
    """ReFS: the metadata log (MLog) as a timeline of name operations (cdexp/refs/mlog.py)."""
    from .refs import RefsVolume
    from .refs.mlog import OPCODES, timeline

    if session.volume.fs_type != "refs":
        raise SystemExit("mlog works on ReFS volumes only")
    if isinstance(session.volume.fs, RefsVolume):
        raise SystemExit(f"mlog: {session.volume.fs.describe()}")
    from .refs import require_log

    require_log(session.volume.fs)
    paths = {0x600: ""}
    for ref, path in session.index.db.execute(
            "SELECT ref, path FROM entries WHERE kind = 'dir' AND deleted = 0 AND ref IS NOT NULL"):
        if path != "/":
            paths[ref >> 32] = path
    log("reading the metadata log")
    events = timeline(session.volume.fs, paths)
    result = Result("mlog", [(c, c.replace("_", " ")) for c in MLOG_COLUMNS], [], {})

    def ns(filetime):
        return (filetime - 116444736000000000) * 100 if filetime else None

    def rows():
        counts: dict[str, int] = {}
        for e in events:
            counts[e.action] = counts.get(e.action, 0) + 1
            times = [ns(t) for t in (e.times or (None, None, None, None))]
            yield {"lsn": f"{e.lsn:#x}", "action": e.action, "path": e.path, "old_path": e.old_path,
                   "file": f"{e.file_id[0]:#x}:{e.file_id[1]:#x}" if e.file_id else None,
                   "kind": "dir" if e.is_dir else "file", "size": e.size, "created": cli._time_full(times[0]),
                   "modified": cli._time_full(times[1]), "changed": cli._time_full(times[2]),
                   "accessed": cli._time_full(times[3]),
                   "opcodes": "|".join(OPCODES.get(c, f"{c:#x}") for c in e.opcodes),
                   "in_checkpoint": "yes" if e.in_checkpoint else "no",
                   "_seconds": [(t or 0) // 1_000_000_000 for t in (times[3], times[1], times[2], times[0])],
                   "_ref": (e.file_id[0] << 32 | e.file_id[1]) if e.file_id else 0}
        result.summary["counts"] = counts
        result.notes.append(f"{len(events)} name operations in the log: "
                            + ", ".join(f"{n} {a}" for a, n in sorted(counts.items())))
        pending = sum(1 for e in events if not e.in_checkpoint)
        result.summary["not_in_checkpoint"] = pending
        if pending:
            result.notes.append(f"{pending} of them were logged after the checkpoint this volume is read from "
                                "(in_checkpoint = no): they are in the log only, so the browsed tree does not show them "
                                "(the index lists the names they leave under /$LogOnly); Windows would replay them "
                                "on the next mount. The log holds their names, times and "
                                "(ReFS 3.14) sizes, not their data: a small file's bytes are not in it")

    def as_csv(rows, _summary):
        yield _csv_line(MLOG_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in MLOG_COLUMNS])

    def as_bodyfile(rows, _summary):
        for r in rows:
            mode = "d/drwxr-xr-x" if r["kind"] == "dir" else "r/rrwxr-xr-x"
            yield "|".join(["0", _body_name(f"{r['path']} (MLog {r['action']} at LSN {r['lsn']})"),
                            str(r["_ref"]), mode, "0", "0", "0", *map(str, r["_seconds"])]) + "\n"

    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl, "bodyfile": as_bodyfile}
    return result


# -- fat-orphans ------------------------------------------------------------------------------------

ORPHAN_COLUMNS = ["directory", "parent", "name", "path", "kind", "size", "file_type", "type_mismatch", "sha256",
                  "first_cluster", "data_offset", "data_runs", "unread_bytes", "contents", "name_from", "created", "modified", "accessed",
                  "entry_offset"]


def _reading_progress(log, total: int, what: str, total_bytes: int | None = None):
    """tick(done, bytes read) for a job's second phase, reading what a scan found: a line at most every 2 s, "read N of
    M WHAT, B bytes", which is the GUI job's progress and where its cancel is taken (the MCP server's round r1110b,
    item 6: fat-orphans and udf-history showed their scan's last line, "1 file entries", for minutes while the files
    found were typed and hashed)."""
    state = {"said": 0.0, "bytes": 0}

    def tick(done: int, more: int = 0, force: bool = False) -> None:
        state["bytes"] += more
        now = time.monotonic()
        if force or now - state["said"] >= 2:
            state["said"] = now
            # with the bytes there are to read, when the caller knows them before it starts: the entries are
            # uneven (one 14 MB file among hundreds of small ones), so a pace by entries misleads, and a client can
            # estimate from the bytes (the cdexp MCP server's estimate of a fat-orphans job, 2026-11-12)
            of = f" of {total_bytes}" if total_bytes is not None else ""
            log(f"read {done} of {total} {what} (phase 2 of 2), {state['bytes']}{of} bytes")
    return tick


def run_fat_orphans(session, opts, log) -> Result:
    """FAT: deleted directories no directory names any more, found by the "." entry at the start of a free cluster
    (fatdeleted.orphan_scan), with what each still lists. Reads the first 64 bytes of every free cluster."""
    import struct

    import hashlib

    from . import fatdeleted, filetype
    from .index import _time

    if session.volume.fs_type != "fat":
        raise SystemExit("fat-orphans works on FAT volumes only")
    hashing = not getattr(opts, "no_hash", False)
    fs = session.volume.fs
    # Directories the index already reaches: the root, the live ones, and the deleted ones a directory still names.
    fat32 = getattr(fs.fat, "bits_per_entry", 0) >= 28
    known = {0: "/", getattr(fs.bpb, "BPB_RootClus", 0) or 0: "/"} if fat32 else {0: "/"}
    for ref, path, deleted, extra in session.index.db.execute(
            "SELECT ref, path, deleted, ntfs FROM entries WHERE kind = 'dir' AND ref IS NOT NULL"):
        if deleted:
            cluster = (json.loads(extra or "{}").get("fat_deleted") or {}).get("cluster")
        else:
            fs.fh.seek(ref)
            raw = fs.fh.read(32)
            # the high word (bytes 20-21) is FAT32's only: on FAT12 and FAT16 it is reserved (OS/2's EA index), and a
            # nonzero value there gave a wrong cluster, so the live folder went unknown (the engineering review's D-713)
            high = struct.unpack_from("<H", raw, 20)[0] if fat32 and len(raw) == 32 else 0
            cluster = high << 16 | struct.unpack_from("<H", raw, 26)[0] if len(raw) == 32 else None
        if cluster:
            known.setdefault(cluster, f"{path} (deleted)" if deleted else path)
    log("reading the FAT for free clusters")
    place = session.volume.offset if session.volume.is_contiguous else None
    stats: dict = {}
    scanned = list(fatdeleted.orphan_scan(fs, place, getattr(session.disk, "prefetch_ranges", None), log, stats))
    found = [(c, parent, entries) for c, parent, entries in scanned if c not in known]
    orphans = {c for c, _, _ in found}
    # An orphan another orphan still lists: its name is in that listing (the parent's own entry for it)
    named_in = {}
    for c, _, entries in found:
        for entry, _ in entries:
            if entry.is_directory() and entry.cluster in orphans and entry.cluster != c:
                named_in.setdefault(entry.cluster, (c, entry.name))
    parents = {c: parent for c, parent, _ in found}

    def folder_path(cluster, depth=0) -> str:
        """The orphan's path as far as it can be told: its name from the orphan that lists it, else a label."""
        if cluster in named_in and depth < 64:
            holder, name = named_in[cluster]
            return f"{folder_path(holder, depth + 1)}/{name}"
        parent = parents.get(cluster, 0)
        if parent in orphans and parent != cluster and depth < 64:
            base = folder_path(parent, depth + 1)
        else:
            base = known.get(parent, f"(cluster {parent}: no directory found there)")
        return f"{base.rstrip('/')}/(orphan@{cluster}: name lost)"
    result = Result("fat-orphans", [(c, c.replace("_", " ")) for c in ORPHAN_COLUMNS], [], {})

    def parent_name(cluster):
        if cluster in known:
            return known[cluster]
        return f"orphan@{cluster}" if cluster in orphans else f"cluster {cluster} (no directory found there)"

    def rows():
        to_hash = None
        if hashing:         # what the files found hold, where their contents are readable: the bytes hashed below
            to_hash = sum(entry.size for _, _, entries in found for entry, _ in entries
                          if entry.cluster and entry.recovery()["contents"] == fatdeleted.READABLE)
        tick = _reading_progress(log, sum(len(entries) for _, _, entries in found), "entries of the directories found",
                                 to_hash)
        done = 0
        tick(0, force=True)
        sizes = {c: len(entries) for c, _, entries in found}

        def dot_entry(cluster):
            """The folder's own "." entry, decoded as any entry is (its times), or None."""
            start = fatdeleted.cluster_offset(fs, cluster)
            try:
                fs.fh.seek(start)
                slot = fs.fh.read(32)
                return fatdeleted.Deleted(fs, slot, {"first_char": ".", "long_name": None}, start) \
                    if len(slot) == 32 else None
            except Exception:
                return None

        for cluster, parent, entries in found:
            here = folder_path(cluster)
            named = named_in.get(cluster)
            if named is None:
                # Its name and times were in its parent's entry for it, which no longer exists (a directory that
                # still named it, even deleted, would have put it in the index): "parent" is where it was. A folder
                # another orphan's entry names gets no row of its own: that entry's row is it, with its name and
                # times (the cdexp MCP server's round 22 counted each such folder twice).
                # Its times: its own "." entry's, which Windows writes when it makes the folder (the MCP server's
                # eval round r1205: they were left empty)
                dot = dot_entry(cluster)
                yield {"directory": f"orphan@{cluster}", "parent": parent_name(parent), "name": "", "path": here,
                       "kind": "dir", "size": None, "file_type": None, "type_mismatch": None, "sha256": None,
                       "data_runs": None, "unread_bytes": None, "first_cluster": cluster,
                       "data_offset": fatdeleted.cluster_offset(fs, cluster),
                       # pointing to its rows, as an entry's row does, with its folders counted (the MCP server's
                       # round r1221: "5 entries" matched to the 5 folder rows only by decoding its bytes)
                       "contents": f"directory of {len(entries)} entr{'y' if len(entries) == 1 else 'ies'}"
                                   + (f" ({sum(e.is_directory() for e, _ in entries)} of them folders)"
                                      if any(e.is_directory() for e, _ in entries) else "")
                                   + f", listed as the rows of orphan@{cluster}",
                       "name_from": "unrecoverable: no entry in its parent names it any more"
                       + ("; times from its own \".\" entry" if dot is not None else ""),
                       "created": cli._time_local(_time(dot, "ctime")) if dot is not None else None,
                       "modified": cli._time_local(_time(dot, "mtime")) if dot is not None else None,
                       "accessed": cli._time_local(_time(dot, "atime")) if dot is not None else None,
                       "entry_offset": fatdeleted.cluster_offset(fs, cluster)}
            for entry, offset in entries:
                done += 1
                tick(done)
                recovery = entry.recovery()
                start = fatdeleted.cluster_offset(fs, entry.cluster) if entry.cluster else None
                runs = [(start, entry.size)] if recovery["contents"] == fatdeleted.READABLE and start else []
                kind, digest = {"file_type": None, "type_mismatch": None}, None
                if runs:   # read where the entry says, as one contiguous run (an assumption: see contents)
                    read, pieces = filetype.runs_reader(fs.fh, runs, entry.size)
                    kind = filetype.describe(entry.name, read, entry.size)
                    if hashing:
                        sha = hashlib.sha256()
                        for data in pieces():
                            sha.update(data)
                            tick(done, len(data))
                        digest = sha.hexdigest()
                yield {"directory": f"orphan@{cluster}", "parent": parent_name(parent), "name": entry.name,
                       "path": f"{here}/{entry.name}",
                       "kind": "dir" if entry.is_directory() else "file", "size": entry.size, **kind, "sha256": digest,
                       "data_runs": ";".join(f"{o}+{n}" for o, n in runs) or None,
                       "unread_bytes": unread_in_runs(session, runs) if runs else None,
                       "first_cluster": entry.cluster if entry.cluster is not None else
                       "|".join(map(str, entry.candidates[:16])),
                       # Where `cdexp read -v LABEL DATA_OFFSET SIZE` finds the contents (as one contiguous run)
                       "data_offset": fatdeleted.cluster_offset(fs, entry.cluster) if entry.cluster else None,
                       "contents": f"directory of {sizes[entry.cluster]} entr"
                                   f"{'y' if sizes[entry.cluster] == 1 else 'ies'}, listed as the rows of "
                                   f"orphan@{entry.cluster}"
                       if entry.is_directory() and entry.cluster in orphans else recovery["contents"],
                       "name_from": recovery["name_from"] + (f"; in {recovery['read_in']}" if entry.continued else ""),
                       # FAT's local times, no zone recorded: no Z, so no timeline reads them as UTC
                       "created": cli._time_local(_time(entry, "ctime")),
                       "modified": cli._time_local(_time(entry, "mtime")),
                       "accessed": cli._time_local(_time(entry, "atime")), "entry_offset": offset}
        fsinfo = fatdeleted.fsinfo_free(fs)
        # A quick format writes new FATs and a new, empty root over the old data area: the old directories stay in
        # free clusters, and the root names nothing, not even deleted entries. Deleting the files instead leaves
        # their entries in the root, marked deleted. (Whether an orphan's own entries are marked deleted tells
        # nothing: Windows 11 left a deleted folder's file entry unmarked, winorph.vhd.) Said where it holds (the
        # cdexp MCP server's round 28), as consistent with a reformat, not proof.
        total_clusters = fatdeleted.data_clusters(fs) - 2
        used = total_clusters - (stats.get("free") or 0) - (stats.get("impossible") or 0)
        live, deleted_names = session.index.db.execute(
            "SELECT SUM(deleted = 0), SUM(deleted != 0) FROM entries WHERE path != '/' AND path NOT LIKE "
            "'/System Volume Information%'").fetchone()
        live, deleted_names = live or 0, deleted_names or 0
        quick_format = bool(found and live <= 2 and not deleted_names and used <= max(16, total_clusters // 1000))
        # as fields, not only words in a note (the MCP server's round r1220: one 1,500-character paragraph mixing the
        # counts, the caveats and how to read on)
        result.summary.update(live_entries=live, deleted_entries=deleted_names, clusters_in_use=used,
                              clusters_total=total_clusters, consistent_with_quick_format=quick_format)
        if quick_format:
            result.notes.append(
                f"{len(found)} directories of earlier files remain in free clusters, while the live file system is "
                f"all but empty ({live} entries, {used} of {total_clusters} clusters in use) and holds no deleted "
                f"entries: what a quick format leaves (new FATs and an empty root over the old data). Deleting the "
                f"files would have left their entries in the root, marked deleted. Consistent with the volume "
                f"reformatted, not proof (a root and FATs rewritten some other way would look alike)")
        if not found and live <= 2 and not deleted_names:
            # Nothing left to recover from by directory: the root names nothing, not even deleted entries, and no
            # free cluster begins a directory (the MCP server's eval round r1205 asked for this said, not inferred
            # from an empty result)
            why = ["the root names nothing, not even deleted entries (zeroed, or a new one written over it)",
                   "no free cluster begins a directory's \".\" entry"]
            if stats.get("impossible"):
                why.append(f"{stats['impossible']} FAT entries are overwritten, so even where clusters were chained "
                           f"the chain is gone")
            # Not a bare "`carve`": it is a command of the CLI only, no analysis of the GUI or its API, and
            # free-search reads ext alone (the MCP server's round r1212: the hint led its agents nowhere on FAT)
            result.notes.append("recovery by directory is unlikely here: " + "; ".join(why) + ". Files may still be "
                                "in the free space with no name or folder, found only by their contents: `cdexp carve` "
                                "(PhotoRec) carves them on the command line; through the GUI's API, which has no "
                                "carver, search the volume's bytes for a file type's signature and export the range "
                                "found")
            result.summary["recovery_unlikely"] = True
        if stats.get("continued"):
            result.notes.append(f"{stats['continued']} orphaned directories fill their first cluster: the free clusters "
                                f"after each that look like a directory's middle (past at most "
                                f"{fatdeleted.MAX_GAP} of something else) were read as its next; its FAT chain was "
                                f"freed, so that is an assumption, and their rows say so in name_from")
        result.summary.update(orphaned_directories=len(found), free_clusters=stats.get("free"),
                              free_clusters_read=stats.get("checked"), directories_found=len(scanned),
                              directories_reachable=len(scanned) - len(found), fsinfo_free_clusters=fsinfo,
                              impossible_fat_entries=stats.get("impossible"),
                              fat_copies_differ=stats.get("copies_differ"))
        impossible = stats.get("impossible") or 0
        result.notes.append(f"searched {stats.get('checked', 0)} clusters (the first 64 bytes of each): the "
                            f"{stats.get('free', 0)} the first FAT marks free"
                            + (f" and the {impossible} whose entries hold impossible values" if impossible else "")
                            + f"; {len(scanned)} begin a directory, {len(scanned) - len(found)} of them still "
                            f"reachable from the tree")
        if impossible:
            result.notes.append(
                f"{impossible} FAT entries (clusters {stats['impossible_first']} to {stats['impossible_last']}) hold "
                f"values no FAT writes (not free, a cluster number, the bad mark or an end mark): that part of the "
                f"FAT appears overwritten by other data (a file system made later over this one, say, or damage), "
                f"so it no longer "
                f"says whether those clusters were in use; they were searched too, and entries there that happen "
                f"to hold a possible value cannot be told apart")
        if fsinfo is not None and fsinfo != stats.get("free"):
            result.notes.append(
                f"FSInfo says {fsinfo} clusters are free, the first FAT {stats.get('free')}: "
                + (f"the FAT has {fsinfo - stats['free']} fewer; the {impossible} overwritten entries account for "
                   f"{min(impossible, fsinfo - stats['free'])} of them"
                   + (f", and the other {fsinfo - stats['free'] - impossible} may be overwritten entries that happen "
                      f"to hold a possible value (or FSInfo may be stale)" if fsinfo - stats["free"] > impossible
                      else "")
                   if impossible and fsinfo > stats["free"] else
                   "FSInfo's count is a hint the writer updates when it can (on a clean unmount), so it can be "
                   "stale; the FAT is what the search goes by"))
        if stats.get("copies_differ"):
            result.notes.append(f"the second FAT differs from the first in {stats['copies_differ']} entries (the "
                                f"search goes by the first)")
        nested = sum(1 for c, _, _ in found if c in named_in)
        result.summary.update(orphans_with_own_row=len(found) - nested, orphans_named_by_another=nested)
        result.notes.append(f"{len(found)} orphaned directories (deleted, and named by no directory still on the "
                            f"volume): {len(found) - nested} with a row each of its own (name empty), {nested} named "
                            f"by one of those, given in its entry's row there (summary.orphans_with_own_row and "
                            f"orphans_named_by_another)")
        result.notes.append(f"how an orphan is read: from its first cluster, and on from it when that is full (its FAT "
                            f"chain was freed: see the note on that). An "
                            f"orphan's own name and times were in its parent's entry for it: another orphan that "
                            f"lists it gives them, in its entry's row there (whose contents names the orphan@CLUSTER its "
                            f"own entries are under; it has no row of its own), else they are lost and `path` says "
                            f"so; `parent` (from its \"..\" entry) is where it was, `directory` (orphan@CLUSTER) "
                            f"only a label")
        result.notes.append("times are the writer's local time, as FAT records them (no zone)")
        result.notes.append("a readable file's sha256 is in its row (unless hashing is off); its data_runs are volume "
                            f"byte OFFSET+LENGTH ranges, read with {rawread.how_to_read()}")

    def as_csv(rows, _summary):
        yield _csv_line(ORPHAN_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in ORPHAN_COLUMNS])

    result.rows = _counting_unread(session, result, rows())
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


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

def run_recycle_bin(session, opts, log) -> Result:
    """The Recycle Bin's records (recyclebin.py): every INFO2 and $I file the index has, live or deleted, with what
    each says was deleted, where from and when, and whether the item itself is still beside it."""
    from . import files, recyclebin

    index = session.index
    missing: list = []
    if getattr(opts, "path", None):
        # Named files and folders: records anywhere (the cdexp MCP server's round 12 asked for loose $I files: ones
        # copied out of the bin, or carved and saved); a file named directly is decoded whatever its name
        found, missing = _artifact_files(session, opts, None, recyclebin.record_name)
        candidates = [row for _, row in sorted(found.items())]
    else:
        candidates = [row for row in index.db.execute(
            "SELECT * FROM entries WHERE kind = 'file' AND (name = 'INFO2' COLLATE NOCASE OR name LIKE '$I%')")
            if recyclebin.INFO2_NAME.match(row["path"]) or recyclebin.I_NAME.match(row["path"])]
    log(f"reading {len(candidates)} Recycle Bin record file(s)")
    problems = []

    def read(row, limit):
        if (row["size"] or 0) > limit:
            raise ValueError(f"{row['size']} bytes: larger than any such file ({limit})")
        return b"".join(files.stream(session.volume, session.disk, row))[:limit]

    def present(path):
        found = index.lookup_all(path, case_insensitive=session.case_insensitive)
        live = [r for r in found if not r["deleted"]]
        chosen = (live or found or [None])[0]
        if chosen is None:
            return None
        return chosen["kind"] + (" (deleted)" if chosen["deleted"] else "")

    shadows: list | None = None

    def shadow_volumes() -> list:
        """(label, volume) of this NTFS volume's shadow copies (none for another file system, or a shadow copy)."""
        nonlocal shadows
        if session.volume.fs_type != "ntfs" or "@vss" in session.volume.label:
            return []
        if shadows is None:
            from .disk import get_volume, shadow_copies

            shadows = []
            try:
                every = shadow_copies(session.volume.fh)
                found = every[:MAX_SHADOW_LOOKUPS]
                if len(every) > MAX_SHADOW_LOOKUPS:     # standards item 6: a cap met is said, not silent
                    journal_notes.append(f"{len(every)} shadow copies: only the first {MAX_SHADOW_LOOKUPS} were "
                                         f"searched for items not on the volume")
            except Exception:              # no shadow copies to look in: the item is just not on the volume
                found = []
            for number, _created, _store in found:
                label = f"{session.volume.label}@vss{number}"
                try:
                    shadows.append((label, get_volume(session.disk, label, getattr(session, "keys", None) or {})))
                except Exception:
                    continue
        return shadows

    def in_shadows(path) -> list[str]:
        """The shadow copies of this NTFS volume holding `path`, each with what it is there: an item gone from the
        volume may still be in one (the cdexp MCP server's agent found the Data Leakage PC's by listing 1@vss1)."""
        found = []
        for label, volume in shadow_volumes():
            try:
                record = volume.fs.mft.get(path.lstrip("/"))
            except Exception:
                continue
            found.append(f"{label}:{path} ({'a folder' if record.is_dir() else 'a file'})")
        return found

    removals: dict | None = None    # (folder segment, contents name) -> (time, how, restored?) from the change journal
    other_names: dict = {}          # the same key -> {a name of the file outside the bin: last seen}, while it lay there
    journal_notes: list = []

    def journal_removals() -> dict:
        """When each item's contents left the bin, from the change journal (NTFS), read once and only when an item's
        contents are gone: its FILE_DELETE (emptied, or deleted from the bin) or a rename out of the bin (restored, or
        moved out). The cdexp MCP server's eval runs of 2026-11-04 asked for the purge time; no record file keeps it."""
        nonlocal removals
        if removals is not None:
            return removals
        removals = {}
        if session.volume.fs_type != "ntfs":
            return removals
        from . import journal

        live = dict(index.db.execute("SELECT ref, path FROM entries WHERE deleted = 0 AND kind = 'dir' "
                                     "AND ref IS NOT NULL"))
        # each record's path from its folders' names at that time (a folder renamed or deleted since keeps the name it
        # had then: on the Data Leakage PC, Desktop/temp was renamed by the wiper before it was deleted)
        paths = journal.Paths(getattr(session.volume, "fs", None), live)
        pending: dict = {}
        in_bin: dict = {}           # file ref -> key, from its first record under a contents name until it leaves
        capped = False
        log("reading the change journal for when the Recycle Bin's items left it")
        try:
            for record in journal.read(session.volume, session.disk, log, Counter()):
                paths.learn(record)
                name = (record.name or "").lower()
                # Another name of a file in the bin, while it lies there: a hard link outside the bin (the MCP
                # server's round r1205, item 11: on the Data Leakage PC, $RKXD1U3.jpg's file also stood as
                # Desktop/temp/Chrysanthemum.jpg, renamed seven to nine times by a wiper before the bin was emptied,
                # and the recycle-bin row said "file (deleted)" alone where the journal's lifecycle said otherwise)
                held = in_bin.get(tuple(record.ref))
                moving_out = bool(record.reason & 0x2000 and record.ref in pending)   # a restore: not another name
                # in the bin or not by the path alone, never the name, which a file can be given (the commit security
                # review of fdb51c4f: a hard link outside the bin named $R... was passed over); an unresolved path is kept
                if held is not None and not moving_out:
                    where = paths.path(record) or f"{record.name} (in folder @{record.parent[0]})"
                    if not where.lower().startswith(("/$recycle.bin/", "/recycler/", "/recycled/")):
                        names = other_names.setdefault(held, {})
                        if where in names or len(names) < MAX_OTHER_NAMES:
                            names[where] = cli._time_full(record.time) if record.time is not None else None
                if record.reason & 0x2000 and record.ref in pending:          # RENAME_NEW_NAME: where it went
                    key, when, usn = pending.pop(record.ref)
                    in_bin.pop(tuple(record.ref), None)
                    folder = live.get(record.parent[0])
                    to = f"{folder.rstrip('/')}/{record.name}" if folder else f"{record.name} (in folder @{record.parent[0]})"
                    if not to.lower().startswith(("/$recycle.bin/", "/recycler/", "/recycled/")):
                        removals[key] = (when, f"renamed out of the bin to {cli._printable(to)} (the change "
                                               f"journal's RENAME records, USN {usn}): restored, or moved out", True)
                    continue
                if not (name.startswith("$r") or re.match(r"d[a-z]\d", name)):
                    continue
                if len(removals) >= MAX_BIN_NAMES:
                    capped = True
                    continue
                key = (record.parent[0], name)
                if not record.reason & 0x200 and len(in_bin) < MAX_BIN_NAMES:
                    in_bin.setdefault(tuple(record.ref), key)
                if record.reason & 0x200:                                     # FILE_DELETE
                    in_bin.pop(tuple(record.ref), None)
                    removals[key] = (record.time, f"purged: the change journal's FILE_DELETE of {cli._printable(record.name)} "
                                                  f"(USN {record.usn}): the bin emptied, or the item deleted from it",
                                     False)
                elif record.reason & 0x1000:                                  # RENAME_OLD_NAME
                    if len(pending) < MAX_BIN_NAMES:
                        pending[record.ref] = (key, record.time, record.usn)
                    else:
                        capped = True
        except Exception as exc:     # no journal (turned off, or deleted), or one cut short: say so, apart
            journal_notes.append(f"the change journal could not be read for when items left the bin, so removed is "
                                 f"empty from where it stopped: {cli._printable(str(exc))[:200]}")
        if capped:
            journal_notes.append(f"more than {MAX_BIN_NAMES} Recycle Bin names in the change journal: the rest were not "
                                 f"followed, so removed may be empty for items that did leave the bin")
        return removals

    def removal_of(contents, kind: str):
        """(time, how, restored) for contents that are gone, or (None, None, None)."""
        if not contents or kind in ("file", "dir"):
            return None, None, None
        folder, name = contents.rsplit("/", 1)
        here = [r for r in index.lookup_all(folder, case_insensitive=session.case_insensitive)
                if r["kind"] == "dir" and not r["deleted"] and r["ref"] is not None]
        if not here:
            return None, None, None
        found = journal_removals().get((here[0]["ref"], name.lower()))
        return found if found else (None, None, None)

    def names_outside(contents, original: str | None = None) -> tuple[list | None, str | None]:
        """(other_names, a note) for contents the journal saw under another name outside the bin while it lay there;
        (None, None) for others. Read in journal_removals' pass, so only where that pass ran."""
        if not contents or removals is None:
            return None, None
        folder, name = contents.rsplit("/", 1)
        here = [r for r in index.lookup_all(folder, case_insensitive=session.case_insensitive)
                if r["kind"] == "dir" and not r["deleted"] and r["ref"] is not None]
        found = other_names.get((here[0]["ref"], name.lower())) if here else None
        if not found:
            return None, None
        listed = [{"path": path, "last_seen": seen} for path, seen in found.items()]
        # a count and the newest few, all of them in other_names (the MCP server's round r1221: eight names a row
        # made a long note)
        newest = sorted(found.items(), key=lambda kv: str(kv[1] or ""), reverse=True)[:OTHER_NAMES_SAID]
        return listed, ("the change journal shows this file had " + (
                            "another name" if len(found) == 1 else f"{len(found)} other names")
                        + " outside the bin while it lay there (a hard link): "
                        + ", ".join(f"{cli._printable(p)}, last seen {s}" for p, s in newest)
                        + (f" (the newest {len(newest)}; every one in other_names)" if len(found) > len(newest) else "")
                        + "; so it was not wholly recycled, and that name's own end (renamed, removed) is in the "
                          "journal's records (journal --lifecycles)"
                        # why a Burn folder's file has such a name (the MCP server's round r1219: pictures in
                        # Burn\Burn as hard links of Desktop\temp files, not explained)
                        + ("; it was binned from a Burn folder, where Windows stages a file added to a disc from the "
                           "same volume as a hard link of it rather than a copy, so the other name is likely the file "
                           "that was added (an inference)" if original and BURN_QUEUE.search(
                               original.replace("\\", "/").split(":", 1)[-1]) else ""))

    def purged_of(item, is_info2: bool, kind: str):
        """INFO2's purged flag as recorded; for a $I record (which keeps none), whether its $R contents are gone from
        the volume (the cdexp MCP server's round 32: null while they were gone), with a note saying it is inferred."""
        if is_info2:
            return item.purged, None
        live = kind in ("file", "dir")
        return (not live, "purged inferred from the $R contents (a $I record keeps no purged flag): "
                          + ("still on the volume" if live else "not on the volume as a live file (emptied, "
                                                                 "restored, or deleted since)"))

    with_info = bool(getattr(opts, "contents_info", False))
    info_counts = {"read": 0, "from_shadow": 0, "unread": 0, "not_asked": 0}

    def contents_info(contents, original_path, kind=None) -> dict:
        """--contents-info: the contents' file type, whether the original name's extension fits it, and SHA-256,
        read from the volume, or else from the first shadow copy that has them (the MCP server's round r1110, carried
        over: the Data Leakage PC's items only in 1@vss1 were named, and typed and hashed by hand)."""
        import hashlib

        from . import filetype

        none = dict.fromkeys(("contents_type", "contents_type_mismatch", "contents_sha256", "contents_read_from"))
        if not with_info or not contents:
            if not with_info and kind == "file":
                info_counts["not_asked"] += 1   # said in a note: its columns are empty because not asked for
            return none
        name = (original_path or contents).replace("\\", "/").rsplit("/", 1)[-1]
        fh = size = where = None
        live = [r for r in index.lookup_all(contents, case_insensitive=session.case_insensitive) if not r["deleted"]]
        if live and live[0]["kind"] == "dir":
            return dict(none, contents_type="folder", contents_read_from="the volume")
        if live and live[0]["kind"] == "file":
            try:
                fh, _, _ = files.open_entry(session.volume, live[0])
                size, where = live[0]["size"] or 0, "the volume"
            except Exception:
                fh = None
        if fh is None:
            for label, volume in shadow_volumes():
                try:
                    record = volume.fs.mft.get(contents.lstrip("/"))
                except Exception:
                    continue
                if record.is_dir():
                    return dict(none, contents_type="folder", contents_read_from=label)
                try:
                    fh = record.open()
                    size = fh.seek(0, 2)
                    fh.seek(0)
                    where = label
                    break
                except Exception:
                    fh = None
        if fh is None:
            info_counts["unread"] += 1
            return none

        def read(offset, length):
            fh.seek(offset)
            return fh.read(length)
        try:
            typed = filetype.describe(name, read, size)
            digest = hashlib.sha256()
            fh.seek(0)
            done = 0
            # The whole of it, whatever its size: a hash of part of a file is not the file's (looked at for the
            # adversarial review of 2026-11-12, which noted no limit). A large one says how far it is, so the job
            # shows it is at work and can be cancelled knowingly.
            while chunk := fh.read(4 << 20):
                digest.update(chunk)
                done += len(chunk)
                if size > (256 << 20) and done % (256 << 20) < len(chunk):
                    log(f"read {done} of {size} bytes of {cli._printable(name)}")
        except Exception as exc:
            problems.append(f"{where}:{cli._printable(contents)}: contents not read: {cli._printable(str(exc))[:200]}")
            info_counts["unread"] += 1
            return none
        info_counts["read"] += 1
        info_counts["from_shadow"] += where != "the volume"         # counted once the read succeeded
        return {"contents_type": typed["file_type"], "contents_type_mismatch": typed["type_mismatch"],
                "contents_sha256": digest.hexdigest(), "contents_read_from": where}

    def members_of(contents, kind) -> tuple[list | None, int | None]:
        """A recycled folder's files on the volume (the folder moved into the bin as $R..., its files with it), as
        their paths within it and sizes, at most MAX_BIN_MEMBERS; and how many there are (the MCP server's round
        r1203, ask 8). None for anything but a folder on the volume."""
        if not contents or not (kind or "").startswith("dir") or "(deleted)" in kind:
            return None, None
        prefix = contents.rstrip("/") + "/"
        # the exact prefix, as the index stores the folder's path (its files' paths are built from it): LIKE would
        # fold ASCII case and match a sibling folder differing only in case on a case-sensitive file system (the
        # commit security review of e095ee8f)
        rows = session.index.db.execute(
            "SELECT path, size FROM entries WHERE kind = 'file' AND deleted = 0 AND substr(path, 1, ?) = ? "
            "ORDER BY path", (len(prefix), prefix)).fetchall()
        return ([{"path": r["path"][len(prefix):], "size": r["size"]} for r in rows[:MAX_BIN_MEMBERS]],
                len(rows))

    def kind_of(contents) -> str:
        here = present(contents) if contents else None
        if here:
            return here
        copies = in_shadows(contents) if contents else []
        if copies:
            return "not on the volume; in shadow copy " + ", ".join(copies) + " (read it with -v LABEL@vssN)"
        return "not on the volume"

    def shadow_records() -> list:
        """(path, [labels], the first copy's MFT) of Recycle Bin records in shadow copies that the volume no longer
        has (the cdexp MCP server's round 16: the Data Leakage PC's $IT12FO0 was only in 1@vss1); read later, one at
        a time."""
        have = {row["path"].lower() for row in candidates}
        found: dict = {}
        for label, volume in shadow_volumes():
            mft = volume.fs.mft
            for top in ("$Recycle.Bin", "RECYCLER", "RECYCLED"):
                try:
                    names = list(mft.get(top).listdir())
                except Exception:
                    continue
                # A folder is listed under its long name and its 8.3 one (S-1-5-~1): one each, the longer
                longest: dict = {}
                for n in names:
                    if n.startswith(("$I", "$R")) or n.upper() == "INFO2":
                        continue
                    try:
                        segment = mft.get(f"{top}/{n}").segment
                    except Exception:
                        continue
                    if len(n) > len(longest.get(segment, "")):
                        longest[segment] = n
                for folder in [""] + sorted(longest.values()):
                    where = f"{top}/{folder}".rstrip("/")
                    try:
                        inside = list(mft.get(where).listdir()) if folder else names
                    except Exception:
                        continue
                    files: dict = {}
                    for name in inside:             # and a file under its long name and its 8.3 one
                        try:
                            segment = mft.get(f"{where}/{name}").segment
                        except Exception:
                            continue
                        if len(name) > len(files.get(segment, "")):
                            files[segment] = name
                    for name in sorted(files.values()):
                        path = f"/{where}/{name}"
                        if not (recyclebin.I_NAME.match(path) or recyclebin.INFO2_NAME.match(path)):
                            continue
                        if path.lower() in have:
                            continue
                        if path.lower() in found:
                            found[path.lower()][1].append(label)
                            continue
                        if len(found) >= MAX_SHADOW_RECORDS:
                            problems.append(f"more than {MAX_SHADOW_RECORDS} record files in shadow copies: the "
                                            f"rest are not read")
                            return list(found.values())
                        found[path.lower()] = (path, [label], mft)
        return list(found.values())

    def rows():
        yield from live_rows()
        if missing or getattr(opts, "path", None):
            return                  # only what was named: the shadow copies' own records are the default's
        budget = MAX_SHADOW_RECORD_BYTES
        for path, labels, mft in shadow_records():
            is_info2 = recyclebin.INFO2_NAME.match(path) is not None
            if budget <= 0:
                problems.append(f"records in shadow copies past {MAX_SHADOW_RECORD_BYTES >> 20} MiB: not read")
                break
            try:
                data = mft.get(path.lstrip("/")).open().read(
                    min(recyclebin.MAX_INFO2 if is_info2 else recyclebin.MAX_I_FILE, budget))
                budget -= len(data)
                items = recyclebin.parse_info2(data) if is_info2 else [recyclebin.parse_i(data)]
            except Exception as exc:
                problems.append(f"{labels[0]}:{cli._printable(path)}: {cli._printable(str(exc))[:200]}")
                continue
            user = path.rsplit("/", 2)[-2]
            user = None if user.lower() in ("$recycle.bin", "recycled", "recycler") else user
            for item in items:
                contents = recyclebin.contents_name(item, path)
                note = f"the record is only in shadow copy {', '.join(labels)}, not on the volume"
                kind = kind_of(contents)
                purged, how = purged_of(item, is_info2, kind)
                when, removed_how, restored = removal_of(contents, kind)
                if removed_how and not is_info2:        # INFO2 keeps its own purged flag
                    purged, how = (not restored), None
                elsewhere, elsewhere_note = names_outside(contents, item.original_path)
                yield {"original_path": item.original_path,
                       "deleted": cli._time_full(item.deleted_ns) if item.deleted_ns is not None else None,
                       "size": item.size, "format": item.format, "user": user, "record": item.record,
                       "drive": item.drive, "purged": purged,
                       "removed": cli._time_full(when) if when is not None else None, "removed_how": removed_how,
                       "contents": contents,
                       "contents_kind": kind, **contents_info(contents, item.original_path, kind),
                       "members": None, "members_total": None, "other_names": elsewhere,
                       "record_file": f"{labels[0]}:{path}",
                       "record_file_deleted": False,
                       "note": "; ".join(filter(None, [note, item.note, how, elsewhere_note]))}

    def live_rows():
        for row in sorted(candidates, key=lambda r: (r["path"], r["deleted"])):
            in_bin = bool(recyclebin.INFO2_NAME.match(row["path"]) or recyclebin.I_NAME.match(row["path"]))
            try:
                data = read(row, recyclebin.MAX_I_FILE if row["name"].upper().startswith("$I") else recyclebin.MAX_INFO2)
                items, is_info2 = recyclebin.parse_record(row["name"], data)
            except Exception as exc:
                problems.append(f"{cli._printable(row['path'])}: {cli._printable(str(exc))[:200]}")
                continue
            folder = row["path"].rsplit("/", 1)[0]
            user = folder.rsplit("/", 1)[-1]
            user = None if not in_bin or user.lower() in ("$recycle.bin", "recycled", "recycler") else user
            loose = None if in_bin else ("the record file is not in a Recycle Bin folder (copied out of one, or "
                                         "carved and saved): user is unknown, and contents is where its item would "
                                         "be beside it")
            if in_bin and user is None and not loose:
                # In the Recycle Bin folder itself, no SID folder: as Windows keeps one on a FAT or exFAT removable
                # drive. Who deleted it is not on this volume (the MCP server's round r1218: user null with only
                # "none on removable drives" to say why, and nowhere to look)
                loose = ("no SID folder (Windows makes none on a removable drive, and XP none on FAT): which account "
                         "deleted it "
                         "is not recorded on this volume. It is on the computer that did: original_path's drive "
                         "letter was the drive's there, and that account's shortcuts, jump lists and shell bags may "
                         "name the path")
            for item in items:
                contents = recyclebin.contents_name(item, row["path"])
                kind = kind_of(contents)
                purged, how = purged_of(item, is_info2, kind)
                when, removed_how, restored = removal_of(contents, kind)
                if removed_how and not is_info2:
                    purged, how = (not restored), None
                elsewhere, elsewhere_note = names_outside(contents, item.original_path)
                yield {"original_path": item.original_path,
                       "deleted": cli._time_full(item.deleted_ns) if item.deleted_ns is not None else None,
                       "size": item.size, "format": item.format, "user": user, "record": item.record,
                       "drive": item.drive, "purged": purged,
                       "removed": cli._time_full(when) if when is not None else None, "removed_how": removed_how,
                       "contents": contents,
                       "contents_kind": kind, **contents_info(contents, item.original_path, kind),
                       **dict(zip(("members", "members_total"), members_of(contents, kind))),
                       "other_names": elsewhere,
                       "record_file": row["path"], "record_file_deleted": bool(row["deleted"]),
                       "note": "; ".join(filter(None, [loose, item.note, how, elsewhere_note])) or None}

    def all_rows():
        yield from rows()
        result.summary.update(record_files=len(candidates), unreadable=len(problems))
        result.notes.append(f"{len(candidates)} Recycle Bin record file(s) (INFO2, $I); deleted times are UTC; "
                            f"user is the folder's SID (none on removable drives, where Windows makes no SID folder: each such row's "
                            f"note says where the account may be found instead); an item not on the volume is "
                            f"looked for in its shadow copies, which contents_kind names (read one as -v LABEL@vssN), "
                            f"and records only in a shadow copy are listed too, record_file naming it; "
                            f"a folder's size is that of everything in it; removed is when an item whose contents "
                            f"are gone left the bin, from the change journal while it still holds the record "
                            f"(NTFS): removed_how says whether it was purged (its contents' FILE_DELETE) or renamed "
                            f"out (restored, or moved), and where to; empty when the journal no longer holds it")
        if not with_info and info_counts["not_asked"]:
            # the columns were empty with no word why, and readers took the contents for unreadable (the MCP server's
            # round r1216)
            result.notes.append(f"{info_counts['not_asked']} item(s) have their contents on the volume (contents_kind "
                                f"file); contents_type and contents_sha256 are empty because they are only worked "
                                f"out when asked: --contents-info types and hashes them")
        if with_info:
            result.summary["contents_read"] = info_counts["read"]
            result.notes.append(f"--contents-info: {info_counts['read']} item(s)' contents typed and hashed "
                                f"({info_counts['from_shadow']} from a shadow copy, contents_read_from naming it), "
                                f"{info_counts['unread']} not found or not readable; a folder's contents_type is "
                                f"\"folder\", not hashed; contents_type_mismatch says when the original name's "
                                f"extension does not fit what the contents are")
        result.notes.extend(f"not read: {p}" for p in problems)
        result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)
        result.notes.extend(journal_notes)

    def as_csv(rows, _summary):
        yield _csv_line(RECYCLE_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in RECYCLE_COLUMNS])

    result = Result("recycle-bin", [(c, c.replace("_", " ")) for c in RECYCLE_COLUMNS], [], {})
    result.rows = all_rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


# -- evtx ------------------------------------------------------------------------------------------------

EVTX_COLUMNS = ["file", "record", "time_created", "event_id", "level", "provider", "channel", "computer", "user_sid",
                "data", "decoded", "account", "logon_type", "logon_address", "chunk", "recovered"]
EVTX_DEFAULT = "/Windows/System32/winevt/Logs"
DHCP_ADAPTER_WINDOW_NS = 300 * 1_000_000_000   # a Tcpip 4201 this long before a Dhcp 1007 is offered as its adapter
MAX_ADAPTERS_KEPT = 16


def _dhcp_adapter(adapters: list, ns: int) -> str:
    """The adapter a Dhcp 1007 (which names its card by MAC address only) most likely was: the Tcpip 4201 connection
    in the same log within DHCP_ADAPTER_WINDOW_NS before it, an inference by time (the MCP server's round r1219; on the
    Hacking Case each 1007 came 1 to 3 minutes after a 4201 of the one adapter). Two adapters in the window: said
    so, neither chosen."""
    near = [(t, d) for t, d in adapters if 0 <= ns - t <= DHCP_ADAPTER_WINDOW_NS]
    if not near:
        return ""
    devices = list(dict.fromkeys(d for _, d in near))
    if len(devices) > 1:
        return (f". Adapters connected in the {DHCP_ADAPTER_WINDOW_NS // 10**9} s before it (Tcpip 4201): "
                f"{', '.join(devices[:4])}: which was this card is not known")
    t, device = near[-1]
    return (f". Likely adapter {device}: it connected (Tcpip 4201) {round((ns - t) / 1e9)} s before, in this log; "
            f"an inference by time, as the event names no adapter")
EVT_DEFAULT = "/Windows/System32/config"        # Windows NT to XP and Server 2003 keep .evt logs with the hives


MAX_EVENT_PAIRS = 100_000       # (provider, event ID) pairs counted for evtx's summary
CLEARING_PROVIDERS = {"microsoft-windows-eventlog", "eventlog"}   # the providers whose 104 and 1102 are log clearings
MAX_SORTED_EVENTS = 1_000_000   # records held to sort by time; past it they are given in record order
MAX_SORTED_BYTES = 512 << 20     # and bytes of them (a record's data can be 64 KiB)


EVTX_CHUNK_SIGNATURE = "456c6643686e6b00"      # "ElfChnk\0", in hex for freesearch


def _carved_evtx(session, told: list, log):
    """evtx --free: the records of event log chunks in the volume's free space (NTFS's $Bitmap, ext's block bitmaps).
    A chunk is 64 KiB at a 4 KiB boundary of its file (after the 4 KiB file header), so on the volume it starts at a
    multiple of 4 KiB, or of the cluster where clusters are smaller: a signature elsewhere is not a chunk's start."""
    from . import evtx, freesearch

    volume = session.volume
    if volume.fs_type == "ntfs":
        runs, unit = freesearch.ntfs_free_runs(volume, told)
        fh = volume.fh
    elif volume.fs_type == "ext":
        fs, layout, notes = _ext_layout(session, "evtx --free")
        runs, unit, fh = freesearch.ext_free_runs(layout, notes), layout.block_size, fs.fh
        told.extend(notes)
    else:
        told.append(f"--free reads NTFS and ext free space; this volume is {volume.fs_type}")
        return
    step = min(unit, 4096)
    regex, names, longest = freesearch.compile_patterns([], [EVTX_CHUNK_SIGNATURE], False)
    place = getattr(volume, "offset", None) if getattr(volume, "is_contiguous", False) else None

    def prefetch(pieces):
        if place is not None and hasattr(session.disk, "prefetch_ranges"):
            session.disk.prefetch_ranges([(place + offset, length) for offset, length in pieces])

    log(f"--free: {sum(c for _, c in runs) * unit >> 20} MiB of free space to search for event log chunks")
    offsets = (hit["offset"] for hit in freesearch.search(fh, runs, unit, regex, names, longest, prefetch, log,
                                                          notes=told) if hit["offset"] % step == 0)

    def read_at(offset, length):
        fh.seek(offset)
        return fh.read(length)
    yield from evtx.carve(read_at, offsets, told)


EVTX_RANGE_COLUMNS = ["file", "format", "oldest_record", "oldest_written", "newest_record", "newest_written",
                      "chunks", "chunks_with_records", "header_chunks", "next_record", "dirty", "read", "doubt",
                      "note"]


def _evtx_ranges(session, found: dict, missing: list, default: bool, log) -> Result:
    """`evtx --ranges`: one row per log, its oldest and newest record's number and written time, and no record
    decoded (the MCP server, 2026-11-12: whether a live log still holds a shadow copy's oldest record could not be
    told without reading both whole). An .evtx is read by its headers alone (evtx.record_range); an .evt, which is
    small and whose header is stale in a log not closed cleanly, is read whole."""
    from . import evt, evtx, files

    def when(ns):
        return cli._time_full(ns) if ns is not None else None

    rows, unread = [], 0
    for count, (path, entry) in enumerate(sorted(found.items())):
        log(f"reading the headers of {count + 1} of {len(found)}: {cli._printable(path)}")
        row = dict.fromkeys(EVTX_RANGE_COLUMNS)
        row["file"] = path
        told: list[str] = []
        size = entry["size"] or 0
        try:
            if size > evtx.MAX_EVTX:
                raise ValueError(f"{size} bytes, larger than {evtx.MAX_EVTX}; not read")
            fh, _runs, _unit = files.open_entry(session.volume, entry)

            def read_at(offset: int, length: int, fh=fh, size=size) -> bytes:
                if offset >= size:
                    return b""
                fh.seek(offset)
                return fh.read(min(length, size - offset))

            start = read_at(0, 128)
            if evt.is_evt(start):
                row["format"], row["read"] = "evt", "whole file"
                data = b"".join(files.stream(session.volume, session.disk, entry))
                first = last = None
                for rec in evt.read(data, told, evt.channel_of(path)):
                    if rec.recovered is not None:
                        continue        # outside the live range: not one of the log's records now
                    if first is None or rec.record < first.record:
                        first = rec
                    if last is None or rec.record > last.record:
                        last = rec
                for key, rec in (("oldest", first), ("newest", last)):
                    if rec is not None:
                        written = datetime.datetime.fromisoformat(rec.data["TimeWritten"])
                        row[key + "_record"] = rec.record
                        row[key + "_written"] = when(int(written.timestamp()) * 1_000_000_000)
                if row["oldest_written"] and row["newest_written"] and row["oldest_written"] > row["newest_written"]:
                    told.append("the oldest record by number was written after the newest: the records are not in "
                                "time order, so these two times do not bound the log's times")
                flags = struct.unpack_from("<I", data, 0x24)[0]
                row["next_record"], row["dirty"] = struct.unpack_from("<I", data, 0x18)[0], bool(flags & evt.DIRTY)
                if row["newest_record"] is not None and row["newest_record"] >= row["next_record"]:
                    told.append(f"next_record ({row['next_record']}) is the file header's and is stale: the log "
                                f"holds records up to {row['newest_record']}")
            else:
                row["format"], row["read"] = "evtx", "headers"
                got = evtx.record_range(read_at, size, told,
                                        lambda done, of: done and log(f"{cli._printable(path)}: {done} of {of} chunks"))
                for key in ("oldest", "newest"):
                    got[key + "_written"] = when(got[key + "_written"])
                row.update(got)
        except Exception as exc:
            unread += 1
            row["read"] = "not read"
            told.append(f"not read: {cli._printable(str(exc))[:200]}")
        row["note"] = "; ".join(cli._printable(t) for t in told if t != evtx.DIRTY_NOTE) or None
        rows.append(row)
    result = Result("evtx", [(c, c.replace("_", " ")) for c in EVTX_RANGE_COLUMNS], rows, {})
    result.summary.update(files=len(rows), with_records=sum(r["oldest_record"] is not None for r in rows),
                          not_read=unread, dirty=sum(bool(r["dirty"]) for r in rows), ranges=True)
    result.notes.append(f"{len(rows)} event log file(s): each one's oldest and newest record, by number, with the "
                        f"time each was written (UTC); read from the logs' headers, no record decoded (.evt logs "
                        f"are read whole). A record number is the log's own count: a cleared log starts again, so "
                        f"the same number in two copies of a log is the same record only when its time is the same "
                        f"too. A log with no record has no numbers. Oldest and newest are by record number, not "
                        f"by time: where the clock was set back, a record between them can be the log's latest, "
                        f"and the row's note says when the oldest was written after the newest")
    backwards = sum(1 for r in rows if r["oldest_written"] and r["newest_written"]
                    and r["oldest_written"] > r["newest_written"])
    result.summary["written_out_of_order"] = backwards
    if default and found:
        missing = []
    result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)

    def as_csv(rows, _summary):
        yield _csv_line(EVTX_RANGE_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in EVTX_RANGE_COLUMNS])

    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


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


def run_evtx(session, opts, log) -> Result:
    """Windows event log records (evtx.py; evt.py for Windows NT to XP and Server 2003's .evt): each file named, or
    under each folder named, record by record, filtered by event ID, provider and time as it is read; damaged chunks
    and records the file header does not account for are reported in the notes."""
    from . import evt, evtx, files

    index = session.index
    ids = {int(i) for i in opts.ids or []}
    providers = {p.lower() for p in opts.providers or []}
    pairs = evtx_pairs(getattr(opts, "events", None))
    after, before = cli._when(opts.after), cli._when(opts.before)
    found, missing = {}, []
    default = not opts.path
    for path in opts.path or [EVTX_DEFAULT, EVT_DEFAULT]:
        entries = index.lookup_all(path, case_insensitive=session.case_insensitive)
        if not entries:
            missing.append(path)
            continue
        entry = entries[0]          # a live entry before a deleted one at the same path
        if entry["kind"] == "dir":
            for row in index.walk(entry["path"]):
                if row["kind"] == "file" and not row["deleted"] and row["name"].lower().endswith((".evtx", ".evt")):
                    found.setdefault(row["path"], row)
        elif entry["kind"] == "file":
            found.setdefault(entry["path"], entry)
    if getattr(opts, "ranges", False):
        if getattr(opts, "clock_corrected", False):
            raise SystemExit("--ranges gives one row per log, from its headers: it takes no --clock-corrected")
        return _evtx_ranges(session, found, missing, default, log)
    corrected = getattr(opts, "clock_corrected", False)
    if corrected and session.volume.fs_type != "ntfs":
        raise SystemExit("--clock-corrected reads the clock changes this Windows volume logged: an NTFS volume's")
    columns = EVTX_COLUMNS + (["time_corrected", "clock_note"] if corrected else [])
    log(f"reading {len(found)} event log file(s)")
    problems, dirty, counts = [], [], {"files": len(found), "records": 0, "shown": 0, "recovered": 0}
    by_event: Counter = Counter()      # (provider, event ID) -> records read
    clearings: Counter = Counter()     # (provider, 104 or 1102) -> records, uncapped by by_event's limit
    counts_over = [0]

    def rows():
        records = in_record_order()
        if getattr(opts, "sort", None) != "time":
            yield from (r for _, r in records)
            return
        held, size = [], 0
        for pair in records:
            held.append(pair)
            size += 256 + sum(len(v) for v in pair[1].values() if isinstance(v, str))
            if len(held) > MAX_SORTED_EVENTS or size > MAX_SORTED_BYTES:
                problems.append(f"more than {MAX_SORTED_EVENTS} records or {MAX_SORTED_BYTES >> 20} MiB of them "
                                f"shown: given in record order, not by time")
                yield from (r for _, r in held)
                yield from (r for _, r in records)
                return
        held.sort(key=lambda pair: (pair[0] is None, pair[0] or 0))
        yield from (r for _, r in held)

    def sources():
        """(name, records, problems told) of each log file, then of free space with --free."""
        for path, row in sorted(found.items()):
            if (row["size"] or 0) > evtx.MAX_EVTX:
                problems.append(f"{cli._printable(path)}: {row['size']} bytes, larger than {evtx.MAX_EVTX}; not read")
                continue
            try:
                data = b"".join(files.stream(session.volume, session.disk, row))
            except Exception as exc:
                problems.append(f"{cli._printable(path)}: not read: {cli._printable(str(exc))[:200]}")
                continue
            told = []
            yield path, (evt.read(data, told, evt.channel_of(path)) if evt.is_evt(data) else evtx.read(data, told)), told
        if getattr(opts, "free", False):
            told = []
            yield "(free space)", _carved_evtx(session, told, log), told

    def in_record_order():
        """(time in ns, row) of each record shown, file by file in record order; the notes at the end."""
        for path, records, told in sources():
            adapters: list = []             # (ns, device) of this log's latest Tcpip 4201s, for Dhcp 1007's adapter
            for rec in records:
                counts["records"] += 1
                counts["recovered"] += rec.recovered is not None
                pair = ((rec.provider or "")[:256], rec.event_id)
                if pair in by_event or len(by_event) < MAX_EVENT_PAIRS:
                    by_event[pair] += 1
                else:
                    counts_over[0] += 1
                # Log clearings in their own count, never crowded out by the pair cap: a log flooded with other
                # providers must not hide a clearing (the commit security review)
                if rec.event_id in (104, 1102):
                    who = pair[0] if pair[0].lower() in CLEARING_PROVIDERS or pair in clearings or \
                        len(clearings) < MAX_EVENT_PAIRS else "(other providers past the count)"
                    clearings[(who, rec.event_id)] += 1
                ns = None
                if getattr(rec.time_created, "ns", None) is not None:      # evtx.FileTime: every 100 ns of it
                    ns = rec.time_created.ns
                elif rec.time_created is not None:
                    delta = rec.time_created - cli._EPOCH
                    ns = (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000
                key = ((rec.provider or "").lower(), rec.event_id)
                if key == ("tcpip", 4201) and ns is not None:        # kept before any filter: 1007 may be asked alone
                    device = evtx.tcpip_device(rec)
                    if device:
                        adapters.append((ns, device))
                        del adapters[:-MAX_ADAPTERS_KEPT]
                if ids and rec.event_id not in ids or providers and (rec.provider or "").lower() not in providers \
                        or pairs and ((rec.provider or "").lower(), rec.event_id) not in pairs:
                    continue
                if after is not None and (ns is None or ns < after) or before is not None and (ns is None or ns >= before):
                    continue
                counts["shown"] += 1
                decoded = evtx.decode(rec)
                if key == ("dhcp", 1007) and decoded and ns is not None:
                    decoded += _dhcp_adapter(adapters, ns)
                yield ns, {"file": path, "record": rec.record,
                           "time_created": cli._time_full(ns) if ns is not None else None,
                           "event_id": rec.event_id, "level": rec.level, "provider": rec.provider,
                           "channel": rec.channel, "computer": rec.computer, "user_sid": rec.user_sid,
                           "data": json.dumps(rec.data, separators=(",", ":"), ensure_ascii=False),
                           "decoded": decoded, **evtx.logon_fields(rec), "chunk": rec.chunk,
                           "recovered": rec.recovered}
            dirty.extend(path for t in told if t == evtx.DIRTY_NOTE)
            problems.extend(f"{cli._printable(path)}: {cli._printable(t)}" for t in told if t != evtx.DIRTY_NOTE)
        result.summary.update(counts, problems=len(problems), dirty=len(dirty))
        # Event IDs mean something only with their provider (the cdexp MCP server's round 30: a Diagnosis-Scripted 104
        # was read as a log cleared, which 104 is only from the Eventlog provider)
        result.summary["events"] = [{"provider": p, "event_id": i, "records": n}
                                    for (p, i), n in by_event.most_common(50)]
        cleared = dict(clearings)
        if counts_over[0]:
            result.notes.append(f"more than {MAX_EVENT_PAIRS} (provider, event ID) pairs: {counts_over[0]} records "
                                f"of later pairs are not in summary.events (log clearings are counted apart)")
        real = sum(n for (p, _), n in cleared.items() if p.lower() in CLEARING_PROVIDERS)
        other = {pair: n for pair, n in cleared.items() if pair[0].lower() not in CLEARING_PROVIDERS}
        # Which records the check saw (the cdexp MCP server's round 31: with a provider filter, was it only those?)
        result.summary["clearings_checked"] = counts["records"]
        filtered = bool(ids or providers or pairs or after is not None or before is not None)
        seen = (f"among all {counts['records']} record(s) read, not only those shown (the clearing check comes before "
                f"--id, --provider, --after and --before)" if filtered else
                f"among the {counts['records']} record(s) read")
        if real:
            result.notes.append(f"{real} log clearing(s) recorded (event 104 or 1102 from the Eventlog provider), "
                                f"{seen}")
        elif filtered and counts["records"]:
            result.notes.append(f"no log clearing (event 104 or 1102 from the Eventlog provider) {seen}")
        if other:
            result.notes.append("event 104 or 1102 from other providers, which is not a log clearing (that is 104 and "
                                "1102 from Microsoft-Windows-Eventlog only): " + "; ".join(
                                    f"{cli._printable(p) or '(no provider)'} {i} x{n}" for (p, i), n in
                                    sorted(other.items())))
        if dirty:       # one note, not one per file: a live system's logs are all open (141 on one Windows 10 image)
            shown = ", ".join(cli._printable(p.rsplit("/", 1)[-1]) for p in dirty[:5])
            result.notes.append(f"{len(dirty)} file header(s) marked dirty: the logs were not closed cleanly (as a "
                                f"running system's are), so they may not count their newest chunks and records: "
                                f"{shown}" + (f" and {len(dirty) - 5} more" if len(dirty) > 5 else ""))
        result.notes.append(f"{counts['files']} event log file(s), {counts['records']} record(s) read, {counts['shown']} "
                            f"shown; times are UTC, to the microsecond (as dissect.eventlog decodes them); level 1 "
                            f"Critical, 2 Error, 3 Warning, 4 Information, 5 Verbose, 0 any (audits)")
        if default and found:      # one of the two places is expected to be missing: XP has no winevt, 10 no .evt
            missing.clear()
        result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)
        result.notes.extend(problems)

    def as_csv(rows, _summary):
        yield _csv_line(columns)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in columns])

    result = Result("evtx", [(c, c.replace("_", " ")) for c in columns], [], {})
    result.rows = clock_corrected(session, rows(), ("time_created",), result, log, "the log") if corrected else rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


# -- pcap --------------------------------------------------------------------------------------------------

PCAP_COLUMNS = ["file", "kind", "first", "last", "protocol", "source", "source_port", "destination",
                "destination_port", "packets", "bytes", "name", "detail", "source_mac", "destination_mac",
                "user_agents", "http", "request", "status", "local_side", "local_from", "mac_known_as"]
MAX_SNIFFED = 2000              # files with no extension whose first bytes are checked for a capture's signature
PCAP_SUFFIXES = (".pcap", ".pcapng", ".cap", ".dmp")     # .cap and .dmp only when their header says so
MAX_PCAP_FILES = 1000


MAX_LOGGED_ADDRESSES = 64      # this machine's addresses pcap keeps from the System log
MAX_LOGGED_TIMES = 4096        # and their times, in all


def _gap_words(ns: int) -> str:
    seconds = ns // 1_000_000_000
    if seconds < 120:
        return f"{seconds} s"
    if seconds < 7200:
        return f"{seconds // 60} min"
    if seconds < 172800:
        return f"{seconds // 3600} h"
    return f"{seconds // 86400} days"


MAX_PCAP_AGENTS = 50            # distinct User-Agents in pcap's summary, by conversations that sent each


def run_pcap(session, opts, log) -> Result:
    """Packet captures (pcap.py): each capture named, or under each folder named, or every one on the volume; one row
    per conversation (flow), then one per name found in it (DNS questions and answers, HTTP requests' Host, TLS
    server names), in packet order."""
    from . import files, pcap

    index = session.index
    found, missing = {}, []

    def add(row):
        if row["kind"] == "file" and not row["deleted"] and row["name"].lower().endswith(PCAP_SUFFIXES):
            found.setdefault(row["path"], row)

    for path in opts.path or []:
        entries = index.lookup_all(path, case_insensitive=session.case_insensitive)
        if not entries:
            missing.append(path)
        elif entries[0]["kind"] == "dir":
            for row in index.walk(entries[0]["path"]):
                add(row)
        elif entries[0]["kind"] == "file":
            found.setdefault(entries[0]["path"], entries[0])
    sniffed = []
    if not opts.path:
        clause = " OR ".join("lower(name) LIKE ?" for _ in PCAP_SUFFIXES)
        for row in index.db.execute(f"SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND ({clause}) "
                                    f"ORDER BY path LIMIT ?", (*[f"%{s}" for s in PCAP_SUFFIXES], MAX_PCAP_FILES + 1)):
            add(row)
        # A capture is often saved with no extension (the CFReDS Hacking Case's "interception"): files with none are
        # few (124 of 11,409 there, 988 of 80,101 on a Windows 7 PC), so their first four bytes are checked against
        # the pcap and pcapng signatures (the cdexp MCP server's round 28)
        candidates = index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND size >= 24 AND "
                                      "instr(name, '.') = 0 ORDER BY path LIMIT ?", (MAX_SNIFFED + 1,)).fetchall()
        log(f"checking the first bytes of {min(len(candidates), MAX_SNIFFED)} file(s) with no extension")
        for row in candidates[:MAX_SNIFFED]:
            try:
                head = next(files.stream(session.volume, session.disk, row, start=0, length=4), b"")[:4]
            except Exception:
                continue
            if head in pcap.SIGNATURES:
                found.setdefault(row["path"], row)
                sniffed.append(row["path"])
        if len(candidates) > MAX_SNIFFED:
            sniffed.append(None)
    named = set(found) if opts.path else set()
    log(f"reading {len(found)} capture file(s)")
    problems, counts = [], {"files": 0, "packets": 0, "flows": 0, "names": 0, "not_captures": 0, "http_exchanges": 0,
                            "requests_with_bodies": 0}
    posted: list = []           # requests that carry a body (a form POST): named in a note
    agents: Counter = Counter()     # each User-Agent, by how many conversations sent it (the MCP server's round r1212:
                                    # one Windows CE agent repeated on every flow row; the capture's own answer wanted)
    by_kind: Counter = Counter()    # the rows given, by kind (the MCP server's round r1205, item 13: the summary said
    #                                 40 names, the rows showed 37 flows, and nothing said which rows the names were)

    def counted(row: dict) -> dict:
        by_kind[row["kind"]] += 1
        return row

    def ns_text(ns):
        return cli._time_full(ns) if ns is not None else None

    own: dict | None = None     # this volume's Windows' adapter addresses -> what records them

    def volume_addresses() -> dict:
        """The addresses this volume's Windows recorded for its own adapters (current and earlier DHCP leases, static
        ones), from every SYSTEM hive: read once, when a capture is read."""
        nonlocal own
        if own is None:
            own = {}
            from . import winsys

            try:
                findings = winsys.find_network(session.volume, session.disk, index)
            except Exception:
                findings = []
            for finding in findings:
                for adapter in finding.get("adapters") or []:
                    named = adapter.get("description") or adapter.get("connection_name") or adapter.get("guid")
                    lists = [("", adapter.get("addresses")), (" (an earlier DHCP lease)",
                                                              adapter.get("earlier_dhcp_address"))]
                    lists += [(" (an earlier network's)", earlier.get("addresses"))
                              for earlier in adapter.get("earlier_networks") or []]
                    for how, addresses in lists:
                        for address in addresses or []:
                            if address and not address.startswith(("0.", "127.")) and address != "0.0.0.0":
                                own.setdefault(address, f"this volume's Windows recorded {address} for its adapter "
                                                        f"{cli._printable(str(named))}{how} ({finding['artifact']})")
        return own

    remembered: dict | None = None    # MAC -> what this volume's Windows remembered it as (a network's BSSID, gateway)

    def network_macs() -> dict:
        """The MAC addresses of the networks this volume's Windows remembered: XP's wireless networks' access points
        (WZC's BSSID) and later Windows' gateways (NetworkList's signatures), read once (the MCP server's round r1221,
        three runs: the capture's gateway MAC and the SpeedStream network's BSSID were matched by hand)."""
        nonlocal remembered
        if remembered is None:
            remembered = {}
            from . import winsys

            try:
                findings = winsys.find_network(session.volume, session.disk, index)
            except Exception:
                findings = []
            for finding in findings:
                for profile in finding.get("profiles") or []:
                    name = cli._printable(str(profile.get("name") or "(no name)"))
                    if profile.get("bssid"):
                        remembered.setdefault(profile["bssid"].lower(), (
                            f"the BSSID of the wireless network {name} this volume's Windows remembered "
                            f"({profile.get('source') or 'WZC'}): a home access point is often the gateway too, so a "
                            f"capture with it was likely made on that network"))
                    for signature in profile.get("signatures") or []:
                        if signature.get("gateway_mac"):
                            remembered.setdefault(signature["gateway_mac"].lower(), (
                                f"the gateway MAC of the network {name} this volume's Windows remembered "
                                f"(NetworkList): a capture with it was likely made on that network"))
        return remembered

    def known_macs(*macs) -> str | None:
        found = [f"{mac}: {network_macs()[mac.lower()]}" for mac in dict.fromkeys(m for m in macs if m)
                 if mac.lower() in network_macs()]
        return "; ".join(found) or None

    logged: dict | None = None  # address -> [time ns] of the System log's W32Time 35 naming it as this machine's

    def log_addresses() -> dict:
        """The addresses this volume's System log records as this machine's own: W32Time 35's local endpoint (XP's
        "time.windows.com (ntp.m|0x1|192.168.1.111:123->...)"), read once (the cdexp MCP server, after cff9188 found
        no adapter address on the Hacking Case laptop)."""
        nonlocal logged
        if logged is None:
            logged = {}
            from . import evt, evtx

            for name in ("/WINDOWS/system32/config/SysEvent.Evt", "/Windows/System32/winevt/Logs/System.evtx"):
                for row in index.lookup_all(name, case_insensitive=True)[:1]:
                    try:
                        if row["kind"] != "file" or row["deleted"] or (row["size"] or 0) > evtx.MAX_EVTX:
                            continue
                        data = b"".join(files.stream(session.volume, session.disk, row))
                        records = evt.read(data, [], "System") if evt.is_evt(data) else evtx.read(data, [])
                        for rec in records:
                            if rec.event_id != 35 or (rec.provider or "").lower() not in (
                                    "w32time", "microsoft-windows-time-service"):
                                continue
                            values = rec.data.get("Data") if isinstance(rec.data, dict) else None
                            values = values if isinstance(values, list) else list((rec.data or {}).values())
                            for value in values:
                                peers = evtx.time_peers(str(value)) if isinstance(value, str) else None
                                if peers is None:
                                    continue
                                local = peers[3]
                                address = local[1:].partition("]")[0] if local.startswith("[") else \
                                    local.rpartition(":")[0] if local.count(":") == 1 else local
                                # capped in all, not per address: a crafted log can name any number of them
                                # (the commit security review)
                                if address and address not in ("0.0.0.0", "::") and rec.time_created is not None \
                                        and (address in logged or len(logged) < MAX_LOGGED_ADDRESSES) \
                                        and sum(map(len, logged.values())) < MAX_LOGGED_TIMES:
                                    logged.setdefault(address, []).append(
                                        int(rec.time_created.timestamp()) * 1_000_000_000)
                    except Exception:
                        continue
            for times in logged.values():
                times.sort()
        return logged

    def nearest(times: list, at: int) -> int:
        """The time in a sorted list closest to `at`."""
        i = bisect.bisect_left(times, at)
        return min(times[max(0, i - 1):i + 1], key=lambda t: abs(t - at))

    def local_of(capture):
        """Address -> why it is the capturing machine's (or this volume's machine's), for one capture."""
        known = {}
        for interface in capture.interfaces:
            what = f"the capture's own record of its interface{' ' + cli._printable(interface['name']) if interface['name'] else ''} (pcapng)"
            for address in interface["addresses"]:
                known.setdefault(address, what)
            if interface["mac"]:
                known.setdefault(interface["mac"], what)
        for address, why in volume_addresses().items():
            known.setdefault(address, why)
        starts = [f.first for f in capture.flows.values() if f.first is not None]
        begins = min(starts) if starts else None
        for address, times in log_addresses().items():
            if address in known:
                continue
            when = nearest(times, begins) if begins is not None else times[0]
            gap = "" if begins is None else (
                f"; the capture begins {_gap_words(abs(begins - when))} {'after' if begins >= when else 'before'} that, "
                f"and an address (a DHCP lease) can change between")
            known[address] = (f"this volume's System log recorded {address} as this machine's address when it reached "
                              f"its time source (W32Time 35, {cli._time_full(when)}){gap}")
        return known

    def sides(known, source, destination, source_mac=None, destination_mac=None):
        """(local_side, local_from) of a row."""
        at_source = known.get(source) or (known.get(source_mac) if source_mac else None)
        at_destination = known.get(destination) or (known.get(destination_mac) if destination_mac else None)
        if at_source and at_destination:
            return "both", at_source
        if at_source:
            return "source", at_source
        if at_destination:
            return "destination", at_destination
        return None, None

    def rows():
        for path, row in sorted(found.items())[:MAX_PCAP_FILES]:
            try:
                capture, names = pcap.read(files.stream(session.volume, session.disk, row))
            except pcap.PcapError as exc:
                if path in named or not path.lower().endswith((".cap", ".dmp")):
                    problems.append(f"{cli._printable(path)}: {exc}")
                counts["not_captures"] += 1
                continue
            except Exception as exc:
                problems.append(f"{cli._printable(path)}: not read: {cli._printable(str(exc))[:200]}")
                continue
            counts["files"] += 1
            counts["packets"] += capture.packets
            counts["flows"] += len(capture.flows)
            counts["names"] += len(names)
            known = local_of(capture)
            marked = 0
            for flow in sorted(capture.flows.values(), key=lambda f: (f.first is None, f.first or 0)):
                side, why = sides(known, flow.a, flow.b, flow.a_mac, flow.b_mac)
                marked += side is not None
                agents.update(flow.user_agents)
                yield counted({"local_side": side, "local_from": why, "file": path, "kind": "flow", "first": ns_text(flow.first), "last": ns_text(flow.last),
                       "protocol": flow.protocol, "source": flow.a, "source_port": flow.a_port, "destination": flow.b,
                       "destination_port": flow.b_port, "packets": flow.packets, "bytes": flow.bytes, "name": None,
                       "detail": None, "source_mac": flow.a_mac, "destination_mac": flow.b_mac,
                       "user_agents": "; ".join(flow.user_agents) or None, "http": None, "request": None,
                       "status": None, "mac_known_as": known_macs(flow.a_mac, flow.b_mac)})
            try:
                exchanges = pcap.http_exchanges(capture)
            except Exception as exc:          # never at the cost of the capture's other rows
                exchanges = []
                problems.append(f"{cli._printable(path)}: HTTP exchanges not read: {type(exc).__name__}")
            # An exchange row carries its request (line, host, agent) and the bodies: the request's own row is left
            # out where one does, so a POST is not listed twice (the cdexp MCP server's round 32)
            covered = Counter((client, server, line.split(" -> ", 1)[0]) for _, client, server, _, line, _, _ in exchanges)
            for when, kind, source, destination, name, detail, agent in names:
                if kind == "http request" and covered[(source, destination, detail)] > 0:
                    covered[(source, destination, detail)] -= 1
                    counts["requests_in_exchanges"] = counts.get("requests_in_exchanges", 0) + 1
                    continue
                (src, _, sport), (dst, _, dport) = source.rpartition(":"), destination.rpartition(":")
                side, why = sides(known, src, dst)
                yield counted({"local_side": side, "local_from": why, "file": path, "kind": kind, "first": ns_text(when), "last": None,
                       "protocol": "UDP" if kind.startswith("dns") else "TCP", "source": src,
                       "source_port": int(sport), "destination": dst, "destination_port": int(dport),
                       "packets": None, "bytes": None, "name": name, "detail": detail, "source_mac": None,
                       "destination_mac": None, "user_agents": agent, "http": None,
                       # an HTTP request's own METHOD path, in a column of its own (the cdexp MCP server's round 31)
                       "request": detail if kind == "http request" else None, "status": None})
            counts["http_exchanges"] = counts.get("http_exchanges", 0) + len(exchanges)
            for when, client, server, host, line, agent, bodies in exchanges:
                if bodies["request"].get("size") and len(posted) < 50:
                    posted.append(f"{cli._printable(host) or server} {cli._printable(line.split(' -> ')[0])} "
                                  f"({bodies['request']['size']} bytes"
                                  + (f", {bodies['request']['type']}" if bodies["request"].get("type") else "") + ")")
                counts["requests_with_bodies"] = counts.get("requests_with_bodies", 0) + bool(
                    bodies["request"].get("size"))
                (src, _, sport), (dst, _, dport) = client.rpartition(":"), server.rpartition(":")
                side, why = sides(known, src, dst)
                yield counted({"local_side": side, "local_from": why, "file": path, "kind": "http exchange", "first": ns_text(when), "last": None,
                       "protocol": "TCP", "source": src, "source_port": int(sport), "destination": dst,
                       "destination_port": int(dport), "packets": None, "bytes": None, "name": host, "detail": line,
                       "source_mac": None, "destination_mac": None, "user_agents": agent,
                       "http": json.dumps(bodies, separators=(",", ":"), ensure_ascii=False),
                       "request": line.split(" -> ", 1)[0],
                       "status": (line.split(" -> ", 1) + [None])[1] if not line.endswith("(no response captured)")
                       else None})
            told = [f"{capture.format}; link types {', '.join(map(str, sorted(capture.link_types)))}"]
            counts["flows_local"] = counts.get("flows_local", 0) + marked
            told.append(f"{marked} of {len(capture.flows)} conversations have an end that is this machine's"
                        if marked else "no conversation has an address the capture or this volume records as its "
                                       "own: the capturing machine's addresses are not known (it may have captured "
                                       "other machines' traffic, or been another machine)")
            if not marked:
                # this machine's own address near the capture, in none of its conversations: said outright (the
                # Hacking Case's interception: 192.168.1.111 11 min before, the capture all 192.168.254.x)
                starts = [f.first for f in capture.flows.values() if f.first is not None]
                begins = min(starts) if starts else None
                near = [(abs(t - begins), t, address) for address, times in log_addresses().items()
                        for t in [nearest(times, begins)]] if starts else []
                if near:
                    gap, when, address = min(near)
                    told.append(f"this volume's System log recorded {address} as this machine's address at "
                                f"{cli._time_full(when)} (W32Time 35), {_gap_words(gap)} "
                                f"{'before' if when <= min(starts) else 'after'} the capture begins, and no "
                                f"conversation in it has that address: the capture holds other machines' traffic, "
                                f"unless the address changed in between")
            if capture.undecoded:
                told.append(f"{capture.undecoded} of {capture.packets} packets not decoded (a link or network "
                            f"layer not read)")
            if capture.flows_left_out:
                told.append(f"{capture.flows_left_out} packets in conversations past the first {pcap.MAX_FLOWS}: "
                            f"counted, not listed")
            if len(names) >= pcap.MAX_NAMES:
                told.append(f"names past the first {pcap.MAX_NAMES} not listed")
            problems.append(f"{cli._printable(path)}: " + "; ".join(told + capture.problems))
        result.summary.update(counts)
        result.summary["rows_by_kind"] = dict(sorted(by_kind.items()))
        result.summary["user_agents"] = [{"agent": agent, "flows": n}
                                         for agent, n in agents.most_common(MAX_PCAP_AGENTS)]
        if len(agents) > MAX_PCAP_AGENTS:
            problems.append(f"{len(agents)} distinct User-Agents: the {MAX_PCAP_AGENTS} sent by most conversations "
                            f"are in the summary")
        if len(found) > MAX_PCAP_FILES:
            problems.append(f"more than {MAX_PCAP_FILES} capture files: the first {MAX_PCAP_FILES} by path read")
        result.notes.append(f"{counts['files']} capture(s), {counts['packets']} packets, {counts['flows']} "
                            f"conversation(s), {counts['names']} name(s), {counts['http_exchanges']} HTTP "
                            f"exchange(s); times are UTC as the capture recorded them; source is the side that sent a "
                            f"conversation's first packet in the capture (usually, not always, the side that opened it); names come from single packets. HTTP exchanges are "
                            f"reassembled from their TCP segments (in sequence order, each byte once, stopping at a "
                            f"gap): `http` gives each body's size, SHA-256 (gzip and deflate undone), type and, for "
                            f"text, its first {pcap.PREVIEW} characters; complete false where the capture lacks part "
                            f"of it. local_side says which end has an address recorded for the capturing machine, or this volume's machine, "
                            f"and local_from why: the capture's own record of its interface (pcapng), or an address "
                            f"this volume's Windows recorded for an adapter (current, or an earlier lease: an address "
                            f"can have been another machine's at another time). It is never guessed from which address "
                            f"is busiest: a capture can hold only other machines' traffic")
        if by_kind:
            result.notes.append("rows by kind: " + ", ".join(f"{n} {kind}" for kind, n in sorted(by_kind.items()))
                                + "; the names are the rows of every kind but flow and http exchange"
                                + (f", less {counts['requests_in_exchanges']} http request(s) kept in their exchange "
                                   f"rows" if counts.get("requests_in_exchanges") else ""))
        if counts.get("requests_in_exchanges"):
            result.notes.append(f"{counts['requests_in_exchanges']} HTTP request row(s) left out: their exchange rows "
                                f"carry them (request, host, agent) with the bodies; an http request row is kept only "
                                f"where no exchange was reassembled for it")
        if posted:
            # The cdexp MCP server's round 30: an agent that left out the http column never saw the Hotmail compose
            # POST; a note names the requests that carry a body, so it is seen whatever columns are shown
            result.notes.append(f"{counts['requests_with_bodies']} request(s) carry a body, which their http "
                                f"exchange row's `http` column gives (request preview): " + "; ".join(posted)
                                + (" ..." if counts["requests_with_bodies"] > len(posted) else ""))
        if sniffed and sniffed[-1] is None:
            result.notes.append(f"more than {MAX_SNIFFED} files with no extension: the first {MAX_SNIFFED} by path "
                                f"were checked for a capture's signature")
        if any(sniffed):
            result.notes.append("found by their contents, with no extension: " + ", ".join(
                cli._printable(p) for p in sniffed if p))
        result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)
        result.notes.extend(problems)

    def as_csv(rows, _summary):
        yield _csv_line(PCAP_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in PCAP_COLUMNS])

    result = Result("pcap", [(c, c.replace("_", " ")) for c in PCAP_COLUMNS], [], {})
    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


# -- browser-history -------------------------------------------------------------------------------------

_MSHIST_DATES = re.compile(r"(?i)MSHist01(\d{8})(\d{8})\b")   # an MSHist container's days: from, to (not held)
IE_SAME_VISIT_NS = 1_000_000_000     # copies of one IE visit in History.IE5's files: their times this close
BROWSER_COLUMNS = ["browser", "user", "profile", "database", "kind", "time", "url", "host", "title", "search_terms",
                   "search_from", "visit_count", "typed", "transition", "visit_id", "from_visit", "download_path", "received_bytes",
                   "total_bytes", "state", "end_time", "referrer", "mime_type", "same_as", "times_seen", "last_time"]


HISTORY_REACH_NS = 86_400 * 1_000_000_000   # a zone the System log names covers a day either side of its events


def _zone_history_of(session) -> list | None:
    """The zones the System log's daily uptime events name, as runs (timezone.zone_history), for converting a
    Windows local time with the zone in force when it was written; None where there is none to read."""
    from . import timezone

    from . import zoneofrecord

    try:
        rows, _ = timezone.system_hives(session.index)
        system = rows[0]["path"] if rows else None
        history = timezone.zone_history(session.volume, session.disk, session.index, system) if system else None
    except Exception:
        return None
    # each zone with its daylight-saving rules, as this installation defines it: the uptime events give only its
    # standard bias, an hour off for a time in summer
    try:
        zones = timezone._zone_list(session.volume, session.disk, session.index, system) if history else None
    except Exception:
        zones = None
    made: dict = {}
    for run in history or ():
        if run["zone"] not in made:
            found = timezone.named_zone(session.volume, session.disk, session.index, system, run["zone"], zones) \
                if zones else None
            made[run["zone"]] = zoneofrecord.from_finding(found, "this installation's definition") if found else None
        run["rules"] = made[run["zone"]]
    return history


def _local_to_utc(local_ns: int, zone, history) -> tuple[int | None, str]:
    """A Windows local time put on UTC, and the words for how: by the zone the System log names for then (its uptime
    events, a day either side), else by the zone of record, saying it is today's where the log names none for then.
    Today's zone alone put a WebCache entry written under Pacific time 7 hours off on a volume set to UTC since (the
    MCP server's round r1218)."""
    from . import browsers, zoneofrecord

    best = None
    for run in history or ():
        if run.get("out_of_order") or run.get("first") is None or run.get("last") is None:
            continue           # stamped by a clock set back since: not where it falls in time
        # by the zone's own rules where the installation defines it (summer time included), else its logged bias
        rules = run.get("rules")
        utc = zoneofrecord.wall_to_utc_ns(local_ns, rules) if rules is not None else None
        utc = local_ns - run["offset"] * 60_000_000_000 if utc is None else utc
        if run["first"] - HISTORY_REACH_NS <= utc <= run["last"] + HISTORY_REACH_NS:
            gap = 0 if run["first"] <= utc <= run["last"] else min(abs(utc - run["first"]), abs(utc - run["last"]))
            if best is None or gap < best[0]:
                best = (gap, run, utc)
    if best is not None:
        _, run, utc = best
        minutes = round((local_ns - utc) / 60e9)
        offset = f"{'+' if minutes >= 0 else '-'}{abs(minutes) // 60:02}:{abs(minutes) % 60:02}"
        return utc, (f"the zone the System log names for then, {run['zone']} (UTC{offset}; its uptime events from "
                     f"{browsers.iso_ns(run['first'])} to {browsers.iso_ns(run['last'])})")
    if zone is None:
        return None, ""
    utc = zoneofrecord.wall_to_utc_ns(local_ns, zone)
    today = "; the System log names no zone for then, so it may not be the one in force" if history else ""
    return utc, f"the zone of record, {zone.label} ({zone.source}{today})"


def _state_in_utc(event, zone, history=None) -> None:
    """A local time inside an event's `state` (WebCache's daily and weekly containers keep ModifiedTime so), beside
    rows whose state is in UTC, read as two events or as noise (the cdexp MCP server's round r1113). Its UTC is said
    with it, by the zone in force then where the System log names one (_local_to_utc), and that it is not where no
    zone is known. Once for an event."""
    from . import browsers

    if getattr(event, "state_local_ns", None) is None or not event.state or "; = " in event.state:
        return
    stated, how = _local_to_utc(event.state_local_ns, zone, history)
    if stated is not None and getattr(event, "modified_ns", None) is None:
        event.modified_ns = stated      # an MSHist container's visit in UTC: matched with History's copy of it
    if stated is None:
        event.state += "; = no UTC given: the volume has no zone of record to put that local time on"
    else:
        event.state += f"; = {browsers.iso_ns(stated)} in UTC, by {how}"


def _ese_logs_beside(session, path: str) -> str:
    """What a WebCache not shut down cleanly may lack: its transaction logs beside it, how many and when the newest
    was written (changes up to then can be in them, not in the database). The note only said its newest changes may
    be missing, and a reader could not tell how much (the MCP server's round r1216)."""
    folder = path.rsplit("/", 1)[0]
    # asked of the index by name, with no cap, deleted ones too: a page of the folder could miss them in a folder of
    # many files, and a deleted log was then called absent (our commit security review)
    found = [r for r in session.index.db.execute(
        "SELECT * FROM entries WHERE parent_path = ? AND kind = 'file' AND name LIKE 'V01%.log'", (folder,))
        if re.fullmatch(r"(?i)V01[0-9A-F]*\.log", r["name"] or "")]
    logs = [r for r in found if not r["deleted"]]
    gone = len(found) - len(logs)
    also = f"; {gone} deleted one(s) listed there too" if gone else ""
    if not logs:
        return (f"no transaction log (V01*.log) beside it in the index{also}: its changes since the last checkpoint "
                f"are not read")
    newest = max(logs, key=lambda r: r["mtime"] or 0)
    size = sum(r["size"] or 0 for r in logs)
    when = cli._time_full(newest["mtime"]) if newest["mtime"] else "no time"
    return (f"its {len(logs)} transaction log(s) beside it (V01*.log, {size} bytes), not read: the changes in them, "
            f"up to the newest's last write ({cli._printable(newest['name'])}, {when}), may be missing from these rows"
            f"{also}")


def run_browser_history(session, opts, log) -> Result:
    """Browser history (browsers.py): the visits, searches and downloads of every Chromium, Firefox and Safari
    history database, Internet Explorer WebCacheV01.dat and IE5 History.IE5 index.dat the index has (or those named, or under the folders
    named), each SQLite database with its write-ahead log applied in memory; filtered by kind and time as read."""
    from . import browsers, files

    index = session.index
    kinds = set(opts.kinds or browsers.KINDS)
    after, before = cli._when(opts.after), cli._when(opts.before)
    found, missing, deleted, other_index = {}, [], 0, 0

    def candidate(row) -> bool:
        return row["kind"] == "file" and row["name"].lower() in {n.lower() for n in browsers.NAMES} and \
            (row["name"].lower() != "index.dat" or browsers.browser_of(row["path"]) is not None)

    if opts.path:
        for path in opts.path:
            entries = index.lookup_all(path, case_insensitive=session.case_insensitive)
            if not entries:
                missing.append(path)
                continue
            entry = entries[0]      # a live entry before a deleted one at the same path
            if entry["kind"] == "dir":
                for row in index.walk(entry["path"]):
                    if candidate(row) and not row["deleted"]:
                        found.setdefault(row["path"], row)
            elif entry["kind"] == "file":
                found.setdefault(entry["path"], entry)
    else:
        for row in index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND name COLLATE NOCASE IN "
                                    "('History', 'places.sqlite', 'History.db', 'WebCacheV01.dat', 'index.dat')"):
            if browsers.browser_of(row["path"]) is None:
                other_index += row["name"].lower() == "index.dat" and not row["deleted"]
                continue
            if row["deleted"]:
                deleted += 1
                continue
            found.setdefault(row["path"], row)
    log(f"reading {len(found)} browser history database(s)")
    problems, counts = [], {"databases": len(found), "events": 0, "shown": 0, "wal_applied": 0}

    def read(path, limit):
        rows = [r for r in index.lookup_all(path, case_insensitive=session.case_insensitive)
                if r["kind"] == "file" and not r["deleted"]]
        if not rows:
            return None
        if (rows[0]["size"] or 0) > limit:
            raise ValueError(f"{rows[0]['size']} bytes, larger than {limit}")
        return b"".join(files.stream(session.volume, session.disk, rows[0]))

    zone, history, local_only = ..., ..., {"converted": 0, "left": 0}
    offsets: Counter = Counter()        # the UTC offsets applied to local-only times, "+HH:MM" -> events

    def localised(events):
        """Visits with only a local time (a weekly MSHist file's) put on UTC with the zone of record, then the events
        sorted again by time."""
        nonlocal zone, history
        if zone is ...:
            try:
                zone = session.zone()
            except Exception:
                zone = None
        if history is ... and any(getattr(e, "state_local_ns", None) is not None or
                                  (e.time_ns is None and e.local_ns is not None) for e in events):
            history = _zone_history_of(session)     # read once, and only where a local time needs it
        for e in events:
            _state_in_utc(e, zone, None if history is ... else history)
            if e.time_ns is not None or e.local_ns is None:
                continue
            utc, how = _local_to_utc(e.local_ns, zone, None if history is ... else history)
            if utc is None:
                local_only["left"] += 1
                continue
            e.time_ns = utc
            # The offset applied, said outright (the cdexp MCP server's round 31): local time less UTC
            minutes = round((e.local_ns - utc) / 60e9)
            offset = f"{'+' if minutes >= 0 else '-'}{abs(minutes) // 60:02}:{abs(minutes) % 60:02}"
            offsets[offset] += 1
            e.state = "; ".join(filter(None, [e.state, f"time: that local time on {how}, UTC{offset} then"]))
            local_only["converted"] += 1
        events.sort(key=lambda e: (e.time_ns is None, e.time_ns or 0))

    once = bool(getattr(opts, "search_once", False))
    # each IE visit once: the copies marked same_as left out, counted (the MCP server's round r1216: no switch for it)
    visits_once = bool(getattr(opts, "visits_once", False))
    merged = {"searches": 0, "kept": 0, "copies": 0, "copies_out": 0}
    ie_seen: dict = {}      # IE5 index.dat events by (user, kind, URL, second): [(time, the database that listed it)]
    duplicates = Counter()

    def rows():
        # XP's History.IE5 keeps a visit in its main index.dat and in a daily (and later a weekly) MSHist file: the main
        # file first, so the copies in the others are the ones marked (the cdexp MCP server's eval runs of 2026-11-04)
        def order(item):
            return (not item[0].lower().endswith("/history.ie5/index.dat"), item[0])

        for path, row in sorted(found.items(), key=order):
            told = []
            try:
                if (row["size"] or 0) > browsers.MAX_DATABASE:
                    raise ValueError(f"{row['size']} bytes, larger than {browsers.MAX_DATABASE}")
                data = b"".join(files.stream(session.volume, session.disk, row))
                wal = read(path + "-wal", browsers.MAX_DATABASE)
            except Exception as exc:
                problems.append(f"{cli._printable(path)}: not read: {cli._printable(str(exc))[:200]}")
                continue
            try:
                kind, events = browsers.read(data, wal, told, kinds)
            except Exception as exc:      # browsers.read notes what it can't read; this is a last resort
                problems.append(f"{cli._printable(path)}: not read: {cli._printable(str(exc))[:200]}")
                continue
            counts["wal_applied"] += any(t.startswith("write-ahead log applied") for t in told)
            if kind == "webcache" and any(t.startswith("ESE database state") for t in told):
                told.append(_ese_logs_beside(session, path))
            browser = browsers.browser_of(path) or {"chromium": "Chromium-based", "firefox": "Firefox",
                                                    "safari": "Safari", "webcache": "Internet Explorer",
                                                    "index.dat": "Internet Explorer"}.get(kind)
            folder = path.rsplit("/", 1)[0]
            # a WebCache container's local ModifiedTime (state_local_ns) needs the zone too, though its visits carry
            # a UTC time: only local-only visits called this, so a WebCacheV01.dat never had its state's UTC said
            # (the engineering review's D-435)
            if any(e.time_ns is None and e.local_ns is not None or getattr(e, "state_local_ns", None) is not None
                   for e in events):
                localised(events)
            counts["events"] += len(events)
            events = [e for e in events if not (after is not None and (e.time_ns is None or e.time_ns < after) or
                                                before is not None and (e.time_ns is None or e.time_ns >= before))]
            if once:
                before_once = sum(e.kind == "search" for e in events)
                events = browsers.searches_once(events)
                merged["searches"] += before_once
                merged["kept"] += sum(e.kind == "search" for e in events)
            # One WebCache keeps a visit in its History container and in its daily and weekly MSHist ones: copies in one
            # file, which the matching below (by file) never saw (the MCP server's round r1216). Marked here, History's
            # taken as the one first listed, the others naming it
            webcache_copies: dict = {}
            if kind == "webcache":
                held: dict = {}
                for e in sorted(events, key=lambda e: (not (e.transition or "").lower().startswith("history "),
                                                       e.time_ns or 0)):
                    # a search decoded from a visit's URL is a copy where its visit is (the MCP server's round r1217:
                    # same_as was never set on kind search rows); matched with searches, as `who` holds the kind
                    if e.time_ns is None or e.kind not in ("visit", "host", "search"):
                        continue
                    container = (e.transition or "?").split(" (", 1)[0]
                    who, second = (e.user, e.kind, e.url), e.time_ns // IE_SAME_VISIT_NS
                    first = next((where for near in (second - 1, second, second + 1)
                                  for when, where in held.get((*who, near), ())
                                  if abs(when - e.time_ns) <= IE_SAME_VISIT_NS and where != container), None)
                    if first is not None:
                        webcache_copies[id(e)] = f"{path} ({first})"
                    else:
                        bucket = held.setdefault((*who, second), [])
                        if len(bucket) < 64:
                            bucket.append((e.time_ns, container))
                # Protected Mode IE keeps two History containers, partition L (Low integrity, History\Low\History.IE5)
                # and M (Medium), and copies a visit from one to the other: both named History, so not told apart
                # above, and their AccessedTime is when the copy was made, seconds apart, alike for many URLs. A weekly
                # MSHist container's AccessedTime is when the week was rolled up. One visit is one ModifiedTime (an
                # MSHist one put on UTC by the zone of record, _state_in_utc; none where no zone is known): matched on
                # it, to within a second, across two containers; History's Low one, where IE wrote the visit, kept,
                # then the Medium one (the MCP server's round r1217, on a Windows 7 PC: 42 History pairs)
                by_modified: dict = {}

                def rank(e):
                    where = (e.transition or "").lower()
                    return (0 if where.startswith("history ") and "partition l)" in where else
                            1 if where.startswith("history ") else 2, e.time_ns or 0)
                # A ModifiedTime is on-disk data a person can change: only the pairs IE itself makes are matched
                # on it (the commit security review of bb0a26cb), by each container's name and kind: History's Low
                # and Medium containers when their AccessedTimes are an hour apart at most (the copy is made in the
                # session), and History with an MSHist container whose name's dates (MSHist01YYYYMMDDYYYYMMDD) hold
                # the copy's own local ModifiedTime. Two MSHist containers are never matched on it.
                def copy_pair(kept_label, kept_time, e) -> bool:
                    kept, this = (kept_label or "").lower(), (e.transition or "").lower()
                    if not kept.startswith("history "):
                        return False
                    if this.startswith("history "):
                        return (kept.rsplit("partition ", 1)[-1] != this.rsplit("partition ", 1)[-1]
                                and e.time_ns is not None and kept_time is not None
                                and abs(e.time_ns - kept_time) <= 3600 * 10**9)
                    dates = _MSHIST_DATES.match(e.transition or "")
                    if not dates or e.state_local_ns is None:
                        return False
                    day = time.strftime("%Y%m%d", time.gmtime(e.state_local_ns // 10**9))
                    return dates[1] <= day < dates[2]

                for e in sorted(events, key=rank):
                    if e.modified_ns is None or e.kind not in ("visit", "host", "search") or id(e) in webcache_copies:
                        continue
                    who, second = (e.user, e.kind, e.url), e.modified_ns // IE_SAME_VISIT_NS
                    first = next((label for near in (second - 1, second, second + 1)
                                  for when, label, at in by_modified.get((*who, near), ())
                                  if abs(when - e.modified_ns) <= IE_SAME_VISIT_NS and label != e.transition
                                  and copy_pair(label, at, e)), None)
                    if first is not None:
                        webcache_copies[id(e)] = f"{path} ({first})"
                    else:
                        bucket = by_modified.setdefault((*who, second), [])
                        if len(bucket) < 64:
                            bucket.append((e.modified_ns, e.transition, e.time_ns))
            for e in events:
                counts["shown"] += 1
                same_as = webcache_copies.get(id(e))
                if same_as is not None:
                    duplicates[e.kind] += 1
                if kind == "index.dat" and e.time_ns is not None:
                    # within a second: XP writes each copy's time apart (10 to 151 ms later in the weekly MSHist files
                    # on the Hacking Case, where 19 copies had been missed by an exact match)
                    # bucketed by second, so a check looks at three short lists only, whatever a crafted file repeats
                    # (the commit security review: one list per URL made it quadratic)
                    who, second = (e.user or browsers.user_of(path), e.kind, e.url), e.time_ns // IE_SAME_VISIT_NS
                    first = next((where for near in (second - 1, second, second + 1)
                                  for when, where in ie_seen.get((*who, near), ())
                                  if abs(when - e.time_ns) <= IE_SAME_VISIT_NS and where != path), None)
                    if first is not None:
                        same_as, duplicates[e.kind] = first, duplicates[e.kind] + 1
                    else:
                        bucket = ie_seen.setdefault((*who, second), [])
                        if len(bucket) < 64:
                            bucket.append((e.time_ns, path))
                if once and same_as and e.kind == "search":
                    counts["shown"] -= 1        # the same visit as a row given already, from another index.dat
                    merged["copies"] += 1
                    continue
                if visits_once and same_as:
                    counts["shown"] -= 1
                    merged["copies_out"] += 1
                    continue
                yield {"browser": browser, "user": e.user or browsers.user_of(path),
                       "profile": folder.rsplit("/", 1)[-1], "database": path, "kind": e.kind,
                       "time": cli._time_full(e.time_ns, nine=True)[:-4] + "Z" if e.time_ns is not None else None,
                       "url": e.url, "host": browsers.host_of(e.url), "title": e.title,
                       "search_terms": e.search_terms, "search_from": e.search_from, "visit_count": e.visit_count,
                       "typed": e.typed, "transition": e.transition, "visit_id": e.visit_id,
                       "from_visit": e.from_visit, "download_path": e.download_path,
                       "received_bytes": e.received_bytes, "total_bytes": e.total_bytes, "state": e.state,
                       "end_time": cli._time_full(e.end_ns, nine=True)[:-4] + "Z" if e.end_ns is not None else None,
                       "referrer": e.referrer, "mime_type": e.mime_type, "same_as": same_as,
                       "times_seen": e.times_seen,
                       "last_time": cli._time_full(e.last_ns, nine=True)[:-4] + "Z" if e.last_ns is not None else None}
            problems.extend(f"{cli._printable(path)}: {cli._printable(t)}" for t in told)
        result.summary.update(counts, problems=len(problems))
        result.notes.append(f"{counts['databases']} history database(s), {counts['events']} event(s) read, "
                            f"{counts['shown']} shown; times are UTC, to the microsecond; records SQLite and ESE "
                            f"have freed are not recovered (index.dat's freed records are listed, marked freed)")
        if once:
            result.summary["searches_merged"] = merged["searches"] - merged["kept"] + merged["copies"]
            result.notes.append(f"search_once: {merged['searches']} search row(s) read as {merged['kept']}, one per "
                                f"terms in each history database (compared casefolded), at the first time, with "
                                f"times_seen and last_time; a search made again later is merged too, so last_time "
                                f"and times_seen are where to look for it"
                                + (f"; {merged['copies']} more left out as copies of a search another index.dat "
                                   f"gave (same_as)" if merged["copies"] else ""))
        if local_only["converted"]:
            result.summary["local_offsets"] = dict(offsets)
            result.notes.append(f"{local_only['converted']} event(s) from weekly MSHist files, which record only the "
                                f"machine's local time, put on UTC with the zone of record, {zone.label} ({zone.source}): "
                                + ", ".join(f"UTC{o} for {n}" for o, n in sorted(offsets.items()))
                                + "; each one's state says which")
        if local_only["left"]:
            result.notes.append(f"{local_only['left']} event(s) from weekly MSHist files have no time: they record "
                                f"only the machine's local time (in state), and no zone of record is known to put it on "
                                f"UTC (set one with `cdexp zone`)")
        if duplicates:
            result.summary["same_as"] = dict(duplicates)
            result.notes.append(f"{sum(duplicates.values())} Internet Explorer event(s) are taken as copies of the same visit (the same "
                                f"user, URL and time, to within a second: XP writes each copy's time apart) another "
                                f"index.dat or WebCache container listed first (Internet Explorer keeps a visit in its "
                                f"History index.dat or container and in its daily and weekly MSHist ones, and in "
                                f"Protected Mode copies one from its Low History container to its Medium one, the same "
                                f"ModifiedTime in both): same_as "
                                f"names that file or container. Keep the rows with no same_as to count each visit once"
                                + (f"; visits_once: {merged['copies_out']} of them left out" if visits_once else
                                   " (visits_once leaves them out)"))
        if deleted:
            result.notes.append(f"{deleted} deleted history database(s) in the index not read")
        if other_index:
            result.notes.append(f"{other_index} other index.dat file(s) not read: Internet Explorer's cache "
                                f"(Content.IE5), cookies and the like, which are not history")
        result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)
        result.notes.extend(problems)

    columns = BROWSER_COLUMNS
    source = rows
    if getattr(opts, "clock_corrected", False):
        # the times a browser wrote while Windows' clock was wrong, as timeline --clock-corrected does them; the
        # recorded time stays in its column, the corrected one beside it (the MCP server's eval round r1204)
        if session.volume.fs_type != "ntfs":
            raise SystemExit("--clock-corrected reads the clock changes this Windows volume logged: an NTFS volume's")
        estimates: list = []
        windows = clock_windows(session, log, estimates)
        unknown = clock_unknown(windows)
        measured = measured_session(session, log)
        columns = BROWSER_COLUMNS + ["time_corrected", "clock_note"]
        tally = collections.Counter()

        def source():
            for r in rows():
                notes = []
                r["time_corrected"] = None
                for key in ("time", "end_time", "last_time"):
                    ns = cli._when(r[key]) if r[key] else None
                    fixed, said = clock_fix(windows, ns)
                    if said:
                        notes.append(f"{key} {said}")
                        tally["ambiguous" if fixed is None else "corrected"] += 1
                    if key == "time" and fixed is not None and said:
                        r["time_corrected"] = cli._time_full(fixed, nine=True)[:-4] + "Z"
                offered = measured_note(measured, cli._when(r["time"]) if r["time"] else None) if not notes else None
                estimated = estimated_note(estimates, cli._when(r["time"]) if r["time"] else None) \
                    if not notes and not offered else None
                if offered:
                    notes.append(f"time: {offered}")
                    tally["measured session"] += 1
                elif estimated:
                    notes.append(f"time: {estimated}")
                    tally["estimated session"] += 1
                elif not notes and unknown and r["time"]:
                    notes.append(f"time: {unknown}")
                    tally["not known"] += 1
                r["clock_note"] = "; ".join(notes) or None
                yield r
            result.summary["clock_corrected"] = dict(tally)
            result.notes.append(
                f"--clock-corrected: {len(windows)} stretch(es) Windows wrote on a wrong clock (clock-changes); "
                f"{tally['corrected']} time(s) corrected, {tally['ambiguous']} left as written where the clock ran "
                f"the same stretch twice, {tally['not known']} outside every such stretch said to be on a clock not "
                f"known; time keeps what the browser recorded, time_corrected the corrected time "
                f"and clock_note each correction. A time the browser took from elsewhere (a visit synced from "
                f"another device) is corrected too: read it against the profile's sync state")

    def as_csv(rows, _summary):
        yield _csv_line(columns)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in columns])

    result = Result("browser-history", [(c, c.replace("_", " ")) for c in columns], [], {})
    result.rows = source()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


# -- exif ------------------------------------------------------------------------------------------------

EXIF_COLUMNS = ["file", "deleted", "media", "make", "model", "software", "datetime_original", "datetime_digitized", "datetime",
                "latitude", "longitude", "altitude", "gps_time", "map_datum", "gps_edit_signs", "orientation", "width",
                "height", "duration", "note", "latitude_dms", "longitude_dms"]
OTHER_VIDEO = ("avi", "mkv", "wmv", "asf", "mpg", "mpeg", "m2v", "vob", "flv", "webm", "ogv", "mts", "m2ts", "ts",
               "divx", "rm", "rmvb")    # video exif does not read: named, not read


def run_exif(session, opts, log) -> Result:
    """EXIF and GPS from photos (exif.py), and the metadata of MP4 and QuickTime videos (mp4meta.py): each file named,
    or every image and video under each folder named (by extension, or by its first bytes for the rest, both capped),
    deleted files too; one row per file. Videos of other formats are named in a note, not read."""
    from . import exif, files, mp4meta

    def wanted(name):
        return exif.is_image_name(name) or mp4meta.is_video_name(name)

    def other_video(name):
        return "." in name and name.rsplit(".", 1)[1].lower() in OTHER_VIDEO

    skipped: list = []          # (path, deleted) of videos in formats not read

    index = session.index
    found, missing, capped = {}, [], []
    checks, walked, sniffed = 0, 0, set()
    from .bounded import Capped
    # read for their type and not images: named with what they were read as (the MCP server's round r1221: a .qce,
    # Quick Crypto's ciphertext, was only counted as "1 file without an image extension … none is an image")
    not_images = Capped(10)
    if not opts.path:       # every file the index has with an image's extension, live and deleted (no content read)
        for row in index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND size > 0 ORDER BY path, deleted"):
            if other_video(row["name"]):
                skipped.append((row["path"], row["deleted"]))
            elif wanted(row["name"]):
                if len(found) >= exif.MAX_EXIF_FILES:
                    capped.append(f"more than {exif.MAX_EXIF_FILES} image files: the rest are not read")
                    break
                found.setdefault((row["path"], row["deleted"], row["ref"]), row)
    for path in opts.path or []:
        entries = index.lookup_all(path, case_insensitive=session.case_insensitive)
        if not entries:
            missing.append(path)
            continue
        entry = entries[0]          # a live entry before a deleted one at the same path
        if entry["kind"] == "file":
            found.setdefault((entry["path"], entry["deleted"], entry["ref"]), entry)
            continue
        if entry["kind"] != "dir":
            continue
        for row in index.walk(entry["path"]):
            walked += 1
            if walked % 200 == 0:       # progress, and where a GUI job's cancel takes effect
                log(f"looking for images: {walked} entries seen, {len(found)} image(s), {checks} read for their type")
            if row["kind"] != "file" or not row["size"] or (row["path"], row["deleted"], row["ref"]) in found:
                continue
            if len(found) >= exif.MAX_EXIF_FILES:
                capped.append(f"more than {exif.MAX_EXIF_FILES} image files: the rest under "
                              f"{cli._printable(entry['path'])} are not read")
                break
            if other_video(row["name"]):
                skipped.append((row["path"], row["deleted"]))
                continue
            if not wanted(row["name"]):
                if checks >= exif.MAX_EXIF_TYPE_CHECKS:
                    continue
                checks += 1
                read_as = files.file_type(session.volume, row)["file_type"]
                if read_as not in exif.IMAGE_TYPES + mp4meta.VIDEO_TYPES:
                    not_images.add(f"{cli._printable(row['path'])}{' (deleted)' if row['deleted'] else ''} "
                                   f"({cli._printable(str(read_as or 'type not known'))})")
                    continue
                sniffed.add((row["path"], row["deleted"], row["ref"]))
            found[(row["path"], row["deleted"], row["ref"])] = row
    log(f"reading EXIF from {len(found)} file(s)")
    counts = {"files": len(found), "with_exif": 0, "with_gps": 0, "unreadable": 0, "videos": 0,
              "videos_not_read": len(skipped)}
    local = set()

    def rows():
        for done, (key, row) in enumerate(sorted(found.items(), key=lambda kv: (kv[0][0], kv[0][1]))):
            if done and done % 25 == 0:
                log(f"read {done} of {len(found)} images")
            try:
                fh, _, _ = files.open_entry(session.volume, row)
            except Exception as exc:
                counts["unreadable"] += 1
                photo = exif.Photo(notes=[f"not read: {str(exc)[:200]}"])
            else:
                try:
                    fh.seek(0)
                    head = fh.read(12)
                except Exception as exc:
                    head, photo = None, exif.Photo(notes=[f"not read: {str(exc)[:200]}"])
                    counts["unreadable"] += 1
                if head is not None:
                    photo = mp4meta.read(fh, row["size"]) if mp4meta.is_video(head) else exif.read(fh, row["size"])
            counts["videos"] += photo.media == "video"
            counts["with_exif"] += photo.exif
            counts["with_gps"] += photo.latitude is not None
            local.update(photo.local_times)
            yield {"file": row["path"], "deleted": bool(row["deleted"]), "media": photo.media, "make": photo.make, "model": photo.model,
                   "software": photo.software, "datetime_original": photo.datetime_original,
                   "datetime_digitized": photo.datetime_digitized, "datetime": photo.datetime,
                   "latitude": photo.latitude, "longitude": photo.longitude, "altitude": photo.altitude,
                   "latitude_dms": photo.latitude_dms, "longitude_dms": photo.longitude_dms,
                   "gps_time": photo.gps_time, "map_datum": photo.map_datum,
                   "gps_edit_signs": "; ".join(photo.gps_edit_signs) or None, "orientation": photo.orientation,
                   "width": photo.width, "height": photo.height, "duration": photo.duration,
                   "note": "; ".join((["found by its contents: its name is not an image's"] if key in sniffed else [])
                                     + photo.notes) or None}
        result.summary.update(counts)
        if skipped:
            result.notes.insert(0, f"not read: {len(skipped)} video file(s) in formats exif does not read (AVI, "
                                   f"Matroska, WMV, MPEG and the like; it reads MP4 and QuickTime): "
                                   + ", ".join(cli._printable(p) + (" (deleted)" if d else "")
                                               for p, d in skipped[:20])
                                   + (f" and {len(skipped) - 20} more" if len(skipped) > 20 else ""))
        result.notes.append(f"{counts['files']} file(s) ({counts['videos']} of them MP4 or QuickTime video), "
                            f"{counts['with_exif']} with EXIF (or a video's movie header), {counts['with_gps']} with "
                            f"a GPS position; latitude and longitude are decimal degrees (south and west negative), "
                            f"altitude metres (below sea level negative), gps_time UTC")
        if local:
            result.notes.append(f"{', '.join(sorted(local))} without an offset (OffsetTime*) are the local "
                                f"clock of the camera or the software that wrote them, in no stated zone: given "
                                f"without Z, not UTC")
        if not opts.path:
            result.notes.append("with no path: every file the index has whose name is an image's, live and deleted; "
                                "name a folder to find images under other names too")
        if checks:
            result.notes.append(f"{checks} file(s) without an image extension were read for their type"
                                + (f"; {len(sniffed)} are images: " + ", ".join(
                                    cli._printable(k[0]) for k in sorted(sniffed)[:10])
                                   + (f" and {len(sniffed) - 10} more" if len(sniffed) > 10 else "")
                                   if sniffed else "; none is an image")
                                + (f"; not images: {not_images.said()}" if len(not_images) else ""))
        if checks >= exif.MAX_EXIF_TYPE_CHECKS:
            result.notes.append(f"only {exif.MAX_EXIF_TYPE_CHECKS} files without an image extension were read for "
                                f"their type; the rest were taken by extension only")
        result.notes.extend(capped)
        result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)

    def as_csv(rows, _summary):
        yield _csv_line(EXIF_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in EXIF_COLUMNS])

    result = Result("exif", [(c, c.replace("_", " ")) for c in EXIF_COLUMNS], [], {})
    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


# -- zipscan ---------------------------------------------------------------------------------------------

ZIPSCAN_OVERLAP = 136 << 10      # a record's most: a 46-byte header, a name and an extra field of 64 KiB each


def run_zipscan(session, opts, log) -> Result:
    """ZIP records found by their signatures (zipscan.py) in a file of the volume or a byte range of it, or with
    disk_offset in a byte range of the disk: one row per member (local header, central entry or both, paired) and one
    per end record. Offsets in the rows are the file's, or the disk's."""
    from . import files, rawread, zipscan

    def number(value, what):
        if value is None or value == "":
            return None
        try:
            return rawread.parse_number(value, what)
        except ValueError as exc:
            raise SystemExit(str(exc))

    path = getattr(opts, "path", None) or None
    volume_start = None             # with --offset and no PATH: where the volume starts on the disk
    offset, length = number(getattr(opts, "offset", None), "the offset"), number(getattr(opts, "length", None),
                                                                                 "the length")
    disk_offset = number(getattr(opts, "disk_offset", None), "the disk offset")
    if path and disk_offset is not None:
        raise SystemExit("give a PATH (with --offset into it), or --disk-offset without one, not both")
    if path:
        entries = session.index.lookup_all(path, case_insensitive=session.case_insensitive)
        if not entries:
            raise SystemExit(f"not found: {cli._printable(path)}")
        entry = entries[0]          # a live entry before a deleted one at the same path
        if entry["kind"] != "file":
            raise SystemExit(f"{cli._printable(path)} is not a file")
        try:
            fh, _, _ = files.open_entry(session.volume, entry)
        except Exception as exc:
            raise SystemExit(f"{cli._printable(path)} could not be read: {str(exc)[:200]}")
        size, start, where = entry["size"], offset or 0, f"{cli._printable(entry['path'])}"
    else:
        if offset is not None and disk_offset is not None:
            raise SystemExit("give --offset (into the volume) or --disk-offset (into the disk), not both")
        if offset is not None:
            # an offset into the volume, as other tools give them (the MCP server's round r1220: the volume's
            # offsets turned into the disk's by hand, +65,536): read on the disk from the volume's start, where
            # the volume lies in one piece there
            volume = session.volume
            if not getattr(volume, "is_contiguous", False) or volume.offset is None:
                raise SystemExit("this volume does not lie in one piece on the disk, so a volume offset has no one "
                                 "disk offset: give --disk-offset")
            if not 0 <= offset < volume.size:
                raise SystemExit(f"the volume has {volume.size} bytes; offset {offset} is past its end")
            disk_offset = volume.offset + offset
            volume_start = volume.offset
            if length is None or offset + length > volume.size:
                length = volume.size - offset          # within the volume, not on past its end
        if disk_offset is None:
            raise SystemExit("give a PATH to scan a file, --offset (and --length) to scan bytes of the volume, or "
                             "--disk-offset to scan bytes of the disk")
        fh, size, start, where = session.disk, session.disk.size, disk_offset, "the disk"
    if start >= size and size:
        raise SystemExit(f"{where} has {size} bytes; offset {start} is past its end")
    asked = (size if length is None else min(size, start + length)) - start
    capped = asked > zipscan.MAX_SCAN_BYTES
    # Said before the read, not only in the notes after it: a caller waiting on a whole disk learns at once that one
    # scan covers 256 MiB (the MCP server's round r1110, item 5)
    log(f"scanning {where} from byte {start} for ZIP signatures" +
        (f": {asked} bytes asked for, the first {zipscan.MAX_SCAN_BYTES} ({zipscan.MAX_SCAN_BYTES >> 20} MiB) only, "
         f"the most one scan reads" if capped else ""))
    data, read_notes = zipscan.read_range(fh, size, start, length)
    found = zipscan.scan(data)
    confirmed, centrals = zipscan.zip64_ends(found.ends), zipscan.central_offsets(found)
    counts = {"bytes": len(data), "members": len(found.members),
              "paired": sum(m.record == "both" for m in found.members),
              "mismatched": sum(bool(m.mismatch) for m in found.members), "end_records": len(found.ends),
              "end_records_implausible": sum(zipscan.end_implausible(e, start, confirmed, centrals) is not None
                                             for e in found.ends),
              # back by the longest a record can be (its header, name and extra field), so one that straddles the
              # cap is whole in the next scan; records in that overlap are then given by both (the adversarial
              # review of 2026-11-12: such a record was in neither)
              "next_offset": max(start, start + len(data) - ZIPSCAN_OVERLAP) if capped else None}
    result = Result("zipscan", [(c, c.replace("_", " ")) for c in zipscan.COLUMNS], [], {}, dict(counts))

    def rows():
        yield from zipscan.rows(found, start)
        result.notes.append(f"{counts['bytes']} bytes of {where} from {start}: {counts['members']} member(s), "
                            f"{counts['paired']} with both a local header and a central entry, "
                            f"{counts['mismatched']} where the two disagree, {counts['end_records']} end record(s); "
                            f"offsets are {'the disk' if not path else 'the file'}'s"
                            + (f" (the volume starts at disk byte {volume_start}: subtract it for the volume's "
                               f"offset; volume offset {start - volume_start} was asked for)"
                               if volume_start is not None else "")
                            + "; dos_time is as written (local, no zone), mtime, atime and ctime from the extra "
                              "fields are UTC")
        if counts["end_records_implausible"]:
            result.notes.append(f"{counts['end_records_implausible']} end record(s) are not confirmed (the "
                                f"implausible column says why): their signature is there, but their fields put "
                                f"the archive's start before byte 0 and no central directory entry is where they "
                                f"say: random bytes hold the signature by chance about once in 4 GiB, and so does "
                                f"an archive whose directory is not in the bytes scanned")
        result.notes.extend(read_notes + found.notes)

    def as_csv(rows, _summary):
        yield _csv_line(zipscan.COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in zipscan.COLUMNS])

    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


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


def run_doc_meta(session, opts, log) -> Result:
    """Document metadata (docmeta.py): the summary properties of OLE documents and the core and app properties of
    OOXML ones, for each document named, or under each folder named, or with none every one the index has, live and
    deleted."""
    import re as _re

    from . import docmeta, mailstore

    from . import files, recyclebin

    def named(name):
        return name.lower().rsplit(".", 1)[-1] in DOC_EXTENSIONS

    by_content = bool(getattr(opts, "by_content", False))
    if by_content and not opts.path:
        raise SystemExit("--by-content reads the first bytes of every file under the folders named: name a folder")
    found, missing = _artifact_files(
        session, opts, _re.compile(r".*\.(?:" + "|".join(DOC_EXTENSIONS) + r")$", _re.IGNORECASE),
        (lambda name: True) if by_content else named)
    found = {key: row for key, row in found.items() if not recyclebin.I_NAME.match(key[0])}   # $I records, not documents
    passed = 0
    if opts.path and not by_content:            # say what a folder held that its names kept out
        every, _ = _artifact_files(session, opts, None, lambda name: True)
        passed = sum(1 for key in every if key not in found and not recyclebin.I_NAME.match(key[0]))
    sniffed = set()
    if by_content:          # files named for something else whose first bytes are an OLE file's, a zip's or a PDF's
        others = [key for key, row in found.items() if not named(row["name"])]
        log(f"reading the first bytes of {len(others)} file(s) without a document's extension")
        for n, key in enumerate(others, 1):
            if n % 500 == 0:
                log(f"  {n} of {len(others)}")
            row = found[key]
            head = b""
            if row["size"]:
                try:
                    fh, _, _ = files.open_entry(session.volume, row)
                    head = fh.read(8)
                except Exception:
                    pass
            if docmeta.is_document_start(head):
                sniffed.add(key)
            else:
                del found[key]
    recovered = recovered_documents(session, opts, log) if getattr(opts, "recovered", False) else None
    log(f"reading {len(found)} document(s)")

    created_after_saved = [0]

    def meta_row(path, deleted, meta, note):
        made, saved = meta.get("created"), meta.get("last_saved")
        if isinstance(made, int) and isinstance(saved, int) and made - saved > 60 * 1_000_000_000:
            # The cdexp MCP server's round 32: times the document keeps that disagree
            created_after_saved[0] += 1
            note = "; ".join(filter(None, [note, f"created {(made - saved) // 1_000_000_000} s after its last save: "
                                                 f"the document's own times disagree (a clock changed, the "
                                                 f"properties edited, or a tool that set one and not the other)"]))
        why = meta.get("text_note")     # why there is no text_preview: always said (the MCP server's round r1110c)
        if not why and not meta.get("text_preview") and meta.get("format"):      # a document that was read
            why = f"no text preview: the text of this {meta['format']} document is not read here"
        note = "; ".join(filter(None, [note, why]))
        return {"file": path, "deleted": bool(deleted), **{c: None for c in DOC_META_COLUMNS[2:-1]},
                **{k: (_ns_text(v) if k in ("created", "last_saved", "last_printed") and isinstance(v, int) else v)
                   for k, v in meta.items() if k in DOC_META_COLUMNS},
                "note": note or None}

    owners: dict = {}

    def reused(row) -> str | None:
        """A deleted FAT or exFAT document whose clusters are in use again: which live files hold them now."""
        extra = cli._ntfs_extra(row)
        state = extra.get("fat_deleted") or extra.get("exfat_deleted") or {}
        if "in use again" not in str(state.get("contents") or ""):
            return None
        if "table" not in owners:                   # built once, for every such document
            from . import owner

            try:
                owners["table"] = owner.build(session.volume, session.index, log)
            except Exception:
                owners["table"] = None
        held = cli._held_now(session, row, state.get("cluster"), owners["table"]) if owners["table"] is not None \
            else None
        return f"its clusters held now by {held}" if held else \
            "its clusters in use again by data no indexed file holds (an orphaned directory's file, or metadata)"

    def rows(result):
        read = zips = 0
        for (path, deleted), row in sorted(found.items()):
            try:
                meta = docmeta.read(_read_capped(session, row, docmeta.MAX_FILE), getattr(opts, "preview", None))
                note = None
                read += 1
            except docmeta.NotOOXML:
                if (path, deleted) in sniffed:      # a zip named for something else: not a document
                    zips += 1
                    continue
                meta, note = {}, "not read: a zip file with no [Content_Types].xml, not an OOXML package"
            except Exception as exc:
                meta, note = {}, f"not read: {str(exc)[:200]}"
            if meta.get("pdf_note"):
                note = "; ".join(filter(None, [note, meta.pop("pdf_note")]))
            if deleted:
                note = "; ".join(filter(None, [note, reused(row)]))
            yield meta_row(path, deleted, meta, note)
        recovered_read = recovered_listed = 0
        from .bounded import Capped
        recovered_zips = Capped(MAX_RECOVERED_NAMED)     # zips that are not OOXML packages: named, not dropped unsaid
        for item in (recovered or {}).get("items", []):
            where = f"recovered by {item['source']} from its data runs ({item['runs_text']})"
            try:
                meta = docmeta.read(item["read"](), getattr(opts, "preview", None))
                recovered_read += 1
                note = where
            except docmeta.NotOOXML:
                recovered_zips.add(item["path"])    # a zip that is not a document
                continue
            except Exception as exc:
                meta, note = {}, f"{where}; not read: {str(exc)[:200]}"
            if meta.get("pdf_note"):
                note = f"{note}; {meta.pop('pdf_note')}"
            recovered_listed += 1
            yield meta_row(item["path"], True, meta, note)
        result.summary.update(documents=len(found) - zips, read=read)
        if created_after_saved[0]:
            result.summary["created_after_last_save"] = created_after_saved[0]
            result.notes.append(f"{created_after_saved[0]} document(s) created after their last save, by their own "
                                f"properties: each one's note says by how much")
        if recovered is not None:
            result.summary.update(recovered=recovered_listed, recovered_read=recovered_read,
                                  recovered_not_documents=recovered.get("not_documents", 0)
                                  + len(recovered_zips) + recovered_zips.dropped,
                                  recovered_unread=recovered.get("unread", 0))
            if "source" in recovered:
                result.notes.append(f"{recovered_listed} document(s) among the files {recovered['source']} recovers "
                                    f"({recovered['checked']} looked at by their first bytes), {recovered_read} read "
                                    f"from their data runs; a recovered file's runs may hold other data since, which "
                                    f"its reading shows")
            result.notes.extend(recovered["notes"])
            if len(recovered_zips) or recovered_zips.dropped:
                result.notes.append(f"{len(recovered_zips) + recovered_zips.dropped} recovered zip file(s) looked at "
                                    f"are not OOXML packages (no [Content_Types].xml): "
                                    + recovered_zips.said(show=cli._printable))
        if by_content:
            result.summary["by_content"] = len(sniffed) - zips
            result.notes.append(f"{len(sniffed) - zips} document(s) found by their contents under names that are not "
                                f"a document's" + (f"; {zips} zip file(s) that are not OOXML packages left out" if zips
                                                   else ""))
        if passed:
            result.notes.append(f"{passed} other file(s) under the folders named were not read: their names are not a "
                                f"document's (--by-content, API by_content, reads a renamed document by its first "
                                f"bytes)")
        result.notes.append(f"{len(found) - zips} document(s) the index has, {read} read; times are UTC, as the "
                            f"application wrote them "
                            f"(OLE FILETIMEs, OOXML W3CDTF); editing_time is the editing time the application "
                            f"counted (Word counts time the document was open, not time spent on it); a deleted "
                            f"document is read where its data is still there; text_preview is the start of a "
                            f"document's text, {getattr(opts, 'preview', None) or mailstore.PREVIEW} characters at "
                            f"most, cut at a word and ended with \u2026 where the text goes on: preview (--preview) "
                            f"asks for up to {docmeta.MAX_PREVIEW} characters, a PDF's pages and a Word document's "
                            f"body read that far")
        result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)

    return _simple_result("doc-meta", DOC_META_COLUMNS, rows)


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


class _OnVolume:
    """search-index's on_volume for file items (the cdexp MCP server's round 31: deleted files the index still knows):
    "live" (a live entry at its path on this volume), "deleted" (only a deleted entry there), "missing" (nothing
    there: deleted, moved or renamed), or None. The words are spotlight's and installs' too, each meaning one thing
    in all three (the cdexp MCP server's eval round r1104: "no" meant nothing at the path here, a deleted inode
    there)
    (not a file item, or on another drive). A drive letter is taken as this volume's once one of its paths is found
    on it; rows wait (in order) until their letter is decided, at most MAX_UNPLACED_ROWS of them, after which the
    letter is taken as another drive's."""

    def __init__(self, session):
        self.session, self.drives, self.waiting = session, {}, []
        self.counts = Counter()
        self.early: dict = {}          # letter: rows given on_volume null because the wait reached its cap

    def _look(self, path: str) -> str:
        rel = "/" + path[3:].replace("\\", "/").strip("/") if len(path) > 2 else "/"
        found = self.session.index.lookup_all(rel, case_insensitive=self.session.case_insensitive)
        return "live" if any(not e["deleted"] for e in found) else "deleted" if found else "missing"

    def feed(self, row: dict):
        """The rows ready to be given, in order (none while some wait for their drive letter)."""
        # The item's URL (file:C:/...) is its path on the volume; `path` is the display path, whose names Windows
        # localizes (desktop.ini: Chess.lnk is shown as "Chess Titans.lnk")
        url = row.get("url") or ""
        path = url[5:].replace("/", "\\") if url.lower().startswith("file:") else ""
        row["on_volume"] = None
        if (row.get("store") or "").lower() == "file" and len(path) >= 2 and path[1] == ":" and path[0].isalpha():
            letter = path[0].upper()
            status = self._look(path)
            if status != "missing":
                self.drives[letter] = True
            row["on_volume"] = status
            row["_letter"] = letter
        self.waiting.append(row)
        return self._release()

    def _release(self, final: bool = False):
        out = []
        while self.waiting:
            row = self.waiting[0]
            letter = row.get("_letter")
            if letter and row["on_volume"] == "missing" and self.drives.get(letter) is None:
                if not final and len(self.waiting) <= MAX_UNPLACED_ROWS:
                    break                       # its letter is not decided yet
                self.drives[letter] = False     # none of its paths found: another drive
                if not final:
                    self.early[letter] = 0
            row = self.waiting.pop(0)
            if letter and self.drives.get(letter) is False:
                row["on_volume"] = None
                if letter in self.early:
                    self.early[letter] += 1
            row.pop("_letter", None)
            if row["on_volume"]:
                self.counts[row["on_volume"]] += 1
            out.append(row)
        return out

    def finish(self):
        return self._release(final=True)


def run_search_index(session, opts, log) -> Result:
    """Windows Search's index (winsearch.py): every item Windows.edb holds (Windows.db on Windows 11), with its
    properties and indexed text."""
    import re as _re

    from . import files, winsearch

    index = session.index
    found, missing = {}, []
    for path in opts.path or [winsearch.DEFAULT, winsearch.DEFAULT_SQLITE]:
        entries = index.lookup_all(path, case_insensitive=session.case_insensitive)
        if not entries:
            missing.append(path)
            continue
        entry = entries[0]          # a live entry before a deleted one at the same path
        if entry["kind"] == "dir":
            for row in index.walk(entry["path"]):
                if row["kind"] == "file" and not row["deleted"] and row["name"].lower() in ("windows.edb",
                                                                                           "windows.db"):
                    found.setdefault(row["path"], row)
        elif entry["kind"] == "file":
            found.setdefault(entry["path"], entry)
    if not opts.path and found:
        missing = []                # one of the two is expected: Windows.edb to Windows 10, Windows.db on 11
    stores = {s.lower() for s in getattr(opts, "stores", None) or []}
    try:
        grep = _re.compile(opts.grep, _re.IGNORECASE) if getattr(opts, "grep", None) else None
    except _re.error as exc:
        raise SystemExit(f"--grep: {exc}")
    whole = bool(getattr(opts, "text", False))
    log(f"reading {len(found)} Windows Search database(s)")
    notes: list = []

    person = _search_person
    placed = _OnVolume(session)

    def rows(result):
        items = shown = 0
        for path, row in sorted(found.items()):
            told: list = []
            try:
                fh, _, _ = files.open_entry(session.volume, row)
                head = fh.read(16)
                fh.seek(0)
                if head == winsearch.SQLITE_MAGIC:
                    wal_rows = [w for w in index.lookup_all(path + "-wal", case_insensitive=True)
                                if not w["deleted"] and w["kind"] == "file" and w["size"]]
                    # The -wal is checked and opened on its own: one that cannot be applied is said and left out,
                    # and the database read without it, never the database left unread for it (the commit
                    # security review of 136dee47)
                    wal = winsearch.open_wal(files, session.volume, wal_rows[0], told) if wal_rows else None

                    def with_fallback(fh=fh, wal=wal, told=told):
                        """Read with the -wal; where that fails before an item is out, again without it."""
                        out = 0
                        try:
                            for item in winsearch.read_sqlite(fh, told, wal=wal):
                                out += 1
                                yield item
                        except Exception as exc:
                            if wal is None or out:
                                raise
                            told.append(f"read with its write-ahead log failed ({str(exc)[:200]}): read again "
                                        f"without it")
                            fh.seek(0)
                            yield from winsearch.read_sqlite(fh, told)
                    reader = with_fallback()
                else:
                    reader = winsearch.read(fh, told)
                for item in reader:
                    items += 1
                    if stores and (item["store"] or "").lower() not in stores:
                        continue
                    if grep and not any(grep.search(item.get(k) or "") for k in ("path", "url", "subject", "text")):
                        continue
                    shown += 1
                    body = item["text"] or ""
                    found_row = {"database": path, "doc_id": item["doc_id"], "store": item["store"], "path": item["path"],
                           "url": item["url"], "item_type": item["item_type"], "size": item["size"],
                           **{k: _ns_text(item[k]) for k in ("created", "modified", "accessed", "indexed", "sent",
                                                             "received")},
                           "owner": item["owner"], "subject": item["subject"],
                           "from": person(item["from_name"], item["from_address"]),
                           "to": person(item["to_name"], item["to_address"]), "cc": item["cc_address"],
                           "attachments": item["attachments"], "ie_title": item["ie_title"],
                           "ie_visit_count": item["ie_visit_count"], "deleted": item["deleted"],
                           "text_length": len(body) if body else None,
                           "text_preview": " ".join(body[:480].split())[:120] or None,
                           "text": body if whole and body else None}
                    for ready in placed.feed(found_row):
                        yield ready
            except Exception as exc:
                # a database Windows took out of the shadow copy as it made it is not a damaged or newer index (the
                # cdexp MCP server's round r1109: "no SystemIndex_0A table" on the Data Leakage PC's 1@vss1)
                from .vssexclude import removed_from_snapshot

                why = removed_from_snapshot(session, row)   # beside every other note: none is dropped on it
                told.append(f"not read: {why} (the reader said: {str(exc)[:200]})" if why else
                            f"not read: {str(exc)[:200]}")
            notes.extend(f"{cli._printable(path)}: {cli._printable(t)}" for t in told)
        yield from placed.finish()
        result.summary.update(databases=len(found), items=items, shown=shown)
        if placed.counts:
            result.summary["on_volume"] = dict(placed.counts)
        if placed.early:          # limit cap-search-unplaced
            result.notes.append(
                "on_volume: " + ", ".join(f"{letter}: ({n} row(s))" for letter, n in sorted(placed.early.items()))
                + f" taken as another drive's after {MAX_UNPLACED_ROWS} rows waited with none of its paths found "
                "here: a path found later would have made it this volume's, so these rows' on_volume null may be "
                "wrong")
        if placed.counts.get("missing") or placed.counts.get("deleted"):
            result.notes.append(
                f"on_volume: of the indexed files on this volume's drive, {placed.counts.get('missing', 0)} are "
                f"missing from their path and {placed.counts.get('deleted', 0)} there only as a deleted entry (the "
                f"rest live): files the index still knows "
                f"after they were deleted, moved or renamed (their path, times and indexed text here)")
        result.notes.append(f"{len(found)} Windows Search database(s), {items} item(s), {shown} shown; times are UTC; "
                            f"the index keeps items deleted from the volume or a mail store until it is updated; "
                            f"store says where an item is from (file, mapi15 for Outlook, iehistory, StickyNotes, csc "
                            f"for offline files)")
        result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)
        result.notes.extend(notes)

    return _simple_result("search-index", SEARCH_INDEX_COLUMNS, rows)


TASK_COLUMNS = ["path", "hidden", "xml_changed", "enabled", "hidden_setting", "author", "registration_date", "stored",
                "last_run", "last_result", "user", "run_level", "triggers", "actions", "tree_written", "xml_file",
                "guid", "software_hive", "note"]


def run_tasks(session, opts, log) -> Result:
    """Scheduled tasks (schedtasks.py): every task's XML file in /Windows/System32/Tasks and the Task Scheduler's
    registry copy (TaskCache in each SOFTWARE hive), with where they disagree: hidden tasks (no SD), removed ones whose
    name is left, files changed after they were registered, and tasks registered without a file or the reverse."""
    from . import registry, schedtasks, timezone

    index = session.index

    def rows(result):
        notes: list = []
        folder = index.lookup_all(schedtasks.TASKS_FOLDER, case_insensitive=True)
        xml_files = {}
        if folder and folder[0]["kind"] == "dir":
            root = folder[0]["path"]
            for row in index.walk(root):
                if row["kind"] != "file" or row["deleted"]:
                    continue
                if len(xml_files) >= schedtasks.MAX_TASKS:
                    notes.append(f"more than {schedtasks.MAX_TASKS} task files: the rest are not read")
                    break
                try:
                    raw = _read_capped(session, row, schedtasks.MAX_XML)
                except Exception as exc:
                    notes.append(f"{cli._printable(row['path'])}: {cli._printable(str(exc))[:200]}")
                    continue
                name = "\\" + row["path"][len(root):].strip("/").replace("/", "\\")
                xml_files[name.lower()] = (name, raw)
        else:
            notes.append(f"no {schedtasks.TASKS_FOLDER} folder")
        hives, _more = timezone.config_hives(index, "software")
        log(f"reading {len(xml_files)} task file(s) and {len(hives)} SOFTWARE hive(s)")
        counts = {"tasks": 0, "hidden": 0, "removed": 0, "xml_changed": 0}
        compared = [0]
        for hive_row in hives or [None]:
            tasks, tree = {}, {}
            if hive_row is not None:
                try:
                    hive, _ = timezone.load_hive(session.volume, session.disk, index, hive_row)[:2]
                    tasks, tree = schedtasks.registry_tasks(hive, notes)
                    registry.add_lookup_notes(notes, hive)
                except Exception as exc:
                    notes.append(f"{cli._printable(hive_row['path'])}: {cli._printable(str(exc))[:200]}")
            for r in schedtasks.combine(xml_files, tasks, tree):
                counts["tasks"] += 1
                counts["hidden"] += bool(r["hidden"])
                counts["removed"] += "task is gone" in (r["note"] or "")
                counts["xml_changed"] += bool(r["xml_changed"])
                compared[0] += r["xml_changed"] is not None
                yield {**r, "stored": _ns_text(r["stored"]), "last_run": _ns_text(r["last_run"]),
                       "last_result": f"0x{r['last_result']:08X}" if r["last_result"] is not None else None,
                       "tree_written": _ns_text(r["tree_written"])
                       if r["tree_written"] else None,
                       "software_hive": hive_row["path"] if hive_row is not None else None}
        result.summary.update(counts)
        if compared[0] >= 3 and counts["xml_changed"] == compared[0]:
            result.notes.append(f"no task's file matches the hash the Task Scheduler stored ({compared[0]} compared): "
                                f"this Windows may hash its task files another way (the SHA-256 of the file without "
                                f"its byte-order mark was checked on Windows 11 only), so xml_changed is not read as "
                                f"a sign of editing here")
        result.notes.append("times are UTC; last_run and last_result are the Task Scheduler's (0x00000000 for a task "
                            "that has not run: Windows shows that as 0x00041303); stored is DynamicInfo's first "
                            "time, read as when this machine first stored the task (an inference, checked on one "
                            "Windows 11 machine; read from the registry, not shown by Windows); registration_date is "
                            "what the task file says, set by whoever wrote it")
        result.notes.extend(notes)

    return _simple_result("tasks", TASK_COLUMNS, rows)


UNIFIED_LOG_COLUMNS = ["time", "kind", "level", "process", "pid", "euid", "subsystem", "category", "message", "sender",
                       "thread", "activity", "parent", "signpost_name", "signpost_type", "signpost_scope",
                       "signpost_id", "format", "boot", "file"]
UNIFIED_LOG_FOLDERS = ("Persist", "Special", "Signpost", "HighVolume")


def run_unified_log(session, opts, log) -> Result:
    """macOS unified logs (unifiedlog.py): every event of the tracev3 files of /private/var/db/diagnostics (with the
    volume's /private/var/db/uuidtext) or of a .logarchive folder, as log show prints them, filtered as read."""
    import re

    from . import files, unifiedlog

    index = session.index
    after, before = cli._when(getattr(opts, "after", None)), cli._when(getattr(opts, "before", None))
    pattern = re.compile(opts.grep, re.IGNORECASE) if getattr(opts, "grep", None) else None
    process_like = (getattr(opts, "process", None) or "").lower() or None
    subsystem = getattr(opts, "subsystem", None)
    kinds = set(getattr(opts, "kinds", None) or [])
    levels = {v.lower() for v in getattr(opts, "levels", None) or []}
    root = (getattr(opts, "path", None) or "/private/var/db/diagnostics").rstrip("/") or "/"

    def entry(path):
        return next((r for r in index.lookup_all(path, case_insensitive=session.case_insensitive)
                     if not r["deleted"]), None)

    def read(row, limit=128 << 20) -> bytes:
        if (row["size"] or 0) > limit:
            raise ValueError(f"{row['size']} bytes, larger than {limit}")
        return b"".join(files.stream(session.volume, session.disk, row))

    found = entry(root)
    if found is None or found["kind"] != "dir":
        raise SystemExit(f"not found: {cli._printable(root)} (macOS keeps its logs in /private/var/db/diagnostics: "
                         "open the Data volume, or macOS as it boots; a .logarchive folder works too)")
    archive = root.endswith(".logarchive")
    strings_root = root if archive else "/private/var/db/uuidtext"

    def strings_read(rel):
        row = entry(f"{strings_root}/{rel}")
        try:
            return read(row, 256 << 20) if row is not None and row["kind"] == "file" else None
        except Exception:
            return None

    strings = unifiedlog.Strings(strings_read)
    boots: dict = {}
    notes: list = []
    timesync = entry(root + "/timesync")
    if timesync is not None:
        for row in index.walk(timesync["path"]):
            if row["kind"] == "file" and not row["deleted"] and row["name"].endswith(".timesync"):
                try:
                    unifiedlog.read_timesync(read(row, 64 << 20), boots)
                except Exception as exc:
                    notes.append(f"{cli._printable(row['path'])}: {cli._printable(str(exc))[:200]}")
    else:
        notes.append("no timesync folder: times cannot be given")
    tracev3 = []
    for folder in UNIFIED_LOG_FOLDERS:
        found_folder = entry(f"{root}/{folder}")
        if found_folder is not None and found_folder["kind"] == "dir":
            tracev3 += sorted((r for r in index.walk(found_folder["path"]) if r["kind"] == "file" and not r["deleted"]
                               and r["name"].endswith(".tracev3")), key=lambda r: r["path"])
    live = entry(root + "/logdata.LiveData.tracev3")
    if live is not None:
        tracev3.append(live)
    log(f"reading {len(tracev3)} tracev3 file(s), {len(boots)} boot(s) in timesync")
    if getattr(opts, "fast", False) and (after is not None or before is not None):
        notes.append("--fast: parts of the logs were skipped by the times their catalogs give, which can be edited; "
                     "each file's note says how many. Without --fast every event is read and filtered by its own time")

    def rows(result):
        counts: Counter = Counter()
        for row in tracev3:
            told: list = []
            try:
                data = read(row)
                window = (after, before) if getattr(opts, "fast", False) and (after is not None or
                                                                              before is not None) else None
                for e in unifiedlog.events(data, boots, strings, told, window=window):
                    counts["events"] += 1
                    if after is not None and (e["time"] is None or e["time"] < after) or \
                            before is not None and (e["time"] is None or e["time"] >= before):
                        continue
                    if kinds and e["kind"] not in kinds or levels and (e["level"] or "").lower() not in levels:
                        continue
                    if process_like and process_like not in (e["process"] or "").lower():
                        continue
                    if subsystem and not (e["subsystem"] or "").startswith(subsystem):
                        continue
                    if pattern and not pattern.search(e["message"] or ""):
                        continue
                    counts["shown"] += 1
                    counts[e["kind"]] += 1
                    yield {**{c: e.get(c) for c in UNIFIED_LOG_COLUMNS}, "time": _ns_text(e["time"]),
                           "file": row["path"]}
            except Exception as exc:
                told.append(f"not read: {str(exc)[:200]}")
            notes.extend(f"{cli._printable(row['path'])}: {cli._printable(t)}" for t in told)
        result.summary.update(files=len(tracev3), **counts)
        result.notes.append("times are UTC (from the boot's timesync records); rows are in each file's order, files "
                            "Persist, Special, Signpost, HighVolume, then the live one: not merged by time as log "
                            "show does; a message is as log show prints it (its decoders as far as cdexp knows "
                            "them: a value no decoder covers is shown as its number)")
        if strings.missing:
            result.notes.append(f"{len(strings.missing)} uuidtext or dsc file(s) not on the volume: those messages "
                                f"have no text (format None); e.g. {', '.join(sorted(strings.missing)[:3])}")
        result.notes.extend(notes)

    return _simple_result("unified-log", UNIFIED_LOG_COLUMNS, rows)


QUARANTINE_COLUMNS = ["kind", "user", "path", "quarantined", "agent", "flags", "event", "where_froms", "downloaded",
                      "event_time", "event_agent", "data_url", "origin_url", "origin_title", "sender", "type",
                      "created", "size", "note"]


def _one_copy(rows) -> list:
    """Index rows less the copies a merged macOS view shows a second time: the Data volume appears both at its
    firmlinked folders and under /System/Volumes/Data, so a query by path found each file twice, and Biome, quarantine
    and TCC listed it twice (the engineering review's D-420). A copy is dropped only when it is provably the same
    entry: its ref carries the merged view's MOUNT_TAG and a row at the path without /System/Volumes/Data carries
    DATA_TAG on the same inode. By path alone, a file on the system volume and a different one on the Data volume
    (outside the firmlinks) would have hidden each other (our commit security review)."""
    from .apple import DATA_TAG, MOUNT_TAG

    rows = list(rows)
    prefix = "/System/Volumes/Data/"
    shown = {(r["path"], r["ref"]) for r in rows if isinstance(r["ref"], int)}

    def twin(r):
        ref = r["ref"]
        return isinstance(ref, int) and ref & MOUNT_TAG and not ref & DATA_TAG and r["path"].startswith(prefix) \
            and (r["path"][len(prefix) - 1:], ref & ~MOUNT_TAG | DATA_TAG) in shown
    return [r for r in rows if not twin(r)]


def run_quarantine(session, opts, log) -> Result:
    """macOS quarantine (quarantine.py): each downloaded file's com.apple.quarantine and where-from attributes, joined
    to its user's quarantine event; events no file names (deleted or moved); with `all`, every marked file."""
    from . import browsers, files, quarantine

    index = session.index
    every = bool(getattr(opts, "all", False))

    def attribute(row, name) -> bytes | None:
        streams = json.loads(row["streams"] or "{}")
        if name not in streams or (streams[name] or 0) > quarantine.MAX_ATTRIBUTE:
            return None
        return b"".join(files.stream(session.volume, session.disk, row, size=streams[name], ads=name))

    def read(row, limit) -> bytes:
        if (row["size"] or 0) > limit:
            raise ValueError(f"{row['size']} bytes, larger than {limit}")
        return b"".join(files.stream(session.volume, session.disk, row))

    notes, by_user = [], {}
    for row in index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND path LIKE ?",
                                ("%" + quarantine.EVENTS_DB,)):
        user = quarantine.user_of(row["path"])
        told: list = []
        try:
            wal = next((r for r in index.lookup_all(row["path"] + "-wal", case_insensitive=session.case_insensitive)
                        if r["kind"] == "file" and not r["deleted"]), None)
            db = browsers.open_database(read(row, browsers.MAX_DATABASE),
                                        read(wal, browsers.MAX_DATABASE) if wal is not None else None, told)
            by_user[user] = quarantine.events(db, told) if db is not None else {}
        except Exception as exc:
            told.append(f"not read: {str(exc)[:200]}")
        notes.extend(f"{cli._printable(row['path'])}: {cli._printable(t)}" for t in told
                     if not t.startswith("write-ahead log applied"))
    marked = _one_copy(index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND streams LIKE ?",
                                        (f'%"{quarantine.ATTRIBUTE}"%',)))
    log(f"reading {len(marked)} marked file(s) and {len(by_user)} quarantine event database(s)")

    def rows(result):
        counts = {"marked": len(marked), "downloads": 0, "events": sum(map(len, by_user.values())),
                  "events_without_file": 0}
        seen = set()
        for row in marked:
            try:
                attr = quarantine.parse_attribute(attribute(row, quarantine.ATTRIBUTE) or b"")
                froms = quarantine.where_froms(attribute(row, quarantine.WHERE_FROMS) or b"")
                when = quarantine.downloaded(attribute(row, quarantine.DOWNLOADED) or b"")
            except Exception as exc:
                notes.append(f"{cli._printable(row['path'])}: {cli._printable(str(exc))[:200]}")
                continue
            if attr is None:
                notes.append(f"{cli._printable(row['path'])}: a {quarantine.ATTRIBUTE} value not in its usual form")
                continue
            download = bool(attr["event"] or froms)
            if not download and not every:
                continue
            user = quarantine.user_of(row["path"])
            event = by_user.get(user, {}).get(attr["event"]) if attr["event"] else None
            if event is None and attr["event"]:
                event = next((e[attr["event"]] for e in by_user.values() if attr["event"] in e), None)
            note = None
            if attr["event"]:
                seen.add(attr["event"])
                if event is None:
                    note = "its quarantine event is not in the user's events database (cleared, or another machine's)"
            counts["downloads"] += download
            yield {"kind": "download" if download else "marked", "user": user, "path": row["path"],
                   "quarantined": _ns_text(attr["time"]), "agent": attr["agent"], "flags": f"{attr['flags']:04x}",
                   "event": attr["event"], "where_froms": " | ".join(froms) or None, "downloaded": _ns_text(when),
                   **_quarantine_event(event), "created": _ns_text(row["btime"]), "size": row["size"], "note": note}
        for user, found in sorted(by_user.items(), key=lambda item: item[0] or ""):
            for uuid, event in sorted(found.items(), key=lambda item: item[1]["event_time"] or 0):
                if uuid in seen:
                    continue
                counts["events_without_file"] += 1
                yield {**{c: None for c in QUARANTINE_COLUMNS}, "kind": "event", "user": user, "event": uuid,
                       **_quarantine_event(event),
                       "note": "no file on this volume carries this event (deleted, moved off it, or renamed "
                               "with its attribute removed)"}
        result.summary.update(counts)
        result.notes.append("times are UTC; quarantined is the attribute's (whole seconds), event_time the user's "
                            "event's; where_froms is the download's URL and the page it was on (kMDItemWhereFroms); "
                            "flags are the attribute's, in hex; without --all only downloads are listed (a file with "
                            "an event or a where-from), not the files sandboxed apps wrote, which macOS marks too")
        result.notes.extend(notes)

    return _simple_result("quarantine", QUARANTINE_COLUMNS, rows)


def _quarantine_event(event) -> dict:
    keys = ("event_time", "event_agent", "data_url", "origin_url", "origin_title", "sender", "type")
    if event is None:
        return {k: None for k in keys}
    return {**{k: event[k] for k in keys}, "event_time": _ns_text(event["event_time"])}


BIOME_COLUMNS = ["stream", "owner", "time", "end", "app", "event", "detail", "state", "written", "crc_ok", "record",
                 "segment", "tombstone", "fields"]


def run_biome(session, opts, log) -> Result:
    """macOS Biome streams (biome.py): each record of every stream's SEGB segments, the machine's and each user's,
    decoded as protobuf, with app focus, web usage, Safari visits and menu items named."""
    from . import biome, files

    index = session.index
    wanted = {s.lower() for s in (getattr(opts, "streams", None) or [])}
    found = []
    for row in _one_copy(index.db.execute(
            "SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND "
            "(path LIKE '%/Biome/streams/%' OR path LIKE '/private/var/db/biome/streams/%')")):
        where = biome.place(row["path"])
        if where is not None and (not wanted or where[0].lower() in wanted):
            found.append((where, row))
    found.sort(key=lambda item: (item[0][1], item[0][0], item[1]["path"]))
    log(f"reading {len(found)} Biome segment(s) of {len({w[:2] for w, _ in found})} stream(s)")

    def rows(result):
        counts: Counter = Counter()
        notes, streams = [], set()
        for (stream, owner, _scope, tombstone), row in found:
            told: list = []
            try:
                if (row["size"] or 0) > biome.MAX_SEGMENT:
                    raise ValueError(f"{row['size']} bytes, larger than {biome.MAX_SEGMENT}")
                data = b"".join(files.stream(session.volume, session.disk, row))
                for e in biome.events(data, stream, told):
                    streams.add((owner, stream))
                    counts["records"] += 1
                    counts["deleted"] += e["state"] == "deleted"
                    cleared = e["fields"] is None and (e["detail"] or "").endswith("cleared: zeros)")
                    counts["cleared"] += cleared
                    counts["crc_failed"] += not e["crc_ok"] and not cleared
                    yield {**e, "stream": stream, "owner": owner, "segment": row["path"], "tombstone": tombstone,
                           "time": _ns_text(e["time"]), "end": _ns_text(e["end"]),
                           "written": _ns_text(e["written"])}
            except Exception as exc:
                told.append(f"not read: {str(exc)[:200]}")
            notes.extend(f"{cli._printable(row['path'])}: {cli._printable(t)}" for t in told)
        result.summary.update(segments=len(found), streams=len(streams), **counts)
        result.notes.append("times are UTC; time, end, app, event and detail are named for App.InFocus, "
                            "_DKEvent.App.InFocus, App.WebUsage, _DKEvent.Safari.History and App.MenuItem (fields read "
                            "against what a macOS 27 VM did); every record's protobuf is in fields, decoded without a "
                            "schema (field: value; a double there is often a Cocoa time, seconds from 2001, and some "
                            "streams keep Unix seconds); written is when Biome wrote the record")
        if not found:
            result.notes.append("no Biome segments found (macOS 14 and later keep them in ~/Library/Biome/streams and "
                                "/private/var/db/biome/streams: open the Data volume, or macOS as it boots)")
        result.notes.extend(notes)

    return _simple_result("biome", BIOME_COLUMNS, rows)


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


def run_xfs_deleted(session, opts, log) -> Result:
    """XFS: deleted files from free inodes that still hold their extent records (xfsdeleted.py), named from the
    entries left in directory blocks; each with its times, old extents, whether those blocks are still free, and for
    free ones the data's type and SHA-256. No file is extracted."""
    import hashlib

    from . import filetype, xfsdeleted as X

    volume = session.volume
    if volume.fs_type != "xfs":
        raise SystemExit("xfs-deleted works on XFS volumes only")
    fs = volume.fs
    geo = X.Geometry(fs.sb)
    hashing = not getattr(opts, "no_hash", False)
    notes: list = []
    log("reading the inode B+trees")
    found = {}
    for number, info in X.scan(fs, geo, notes, log):
        found[number] = info
        if len(found) >= X.MAX_DELETED:
            notes.append(f"more than {X.MAX_DELETED} deleted inodes: the rest not read")
            break
    log(f"{len(found)} deleted inode(s) with extents; reading the free space and directories")
    free = X.FreeMap(X.free_extents(fs, geo, notes))
    names: dict = {}            # inode -> [path]; low 32 bits -> [path] where the high bits were overwritten
    low_names: dict = {}
    loose: list = []
    for row in session.index.db.execute("SELECT path, ref FROM entries WHERE kind = 'dir' AND deleted = 0 AND "
                                        "ref IS NOT NULL"):
        try:
            node = fs.get_inode(row["ref"])
            if node.inode.di_format not in (2, 3):          # short-form directories keep no freed names
                continue
            stream = node.open()
            data = stream.read(X.MAX_DIR_BYTES)
        except Exception:
            continue
        for at in range(0, len(data), geo.dir_block):
            if len(loose) >= X.MAX_NAMES:
                break
            for entry in X.freed_names(data[at:at + geo.dir_block], geo):
                if len(loose) >= X.MAX_NAMES:
                    break
                path = (row["path"].rstrip("/") + "/" + cli._printable(
                    entry["name"].decode("utf-8", "surrogateescape")))
                if entry["inode"] is not None:
                    names.setdefault(entry["inode"], []).append(path)
                else:
                    low_names.setdefault(entry["inode_low32"], []).append(path)
                loose.append((entry, path))
        if len(loose) >= X.MAX_NAMES:
            notes.append(f"more than {X.MAX_NAMES} freed names: the rest of the directories not read")
            break

    def data_reader(extents):
        return lambda offset, length: xfs_file_bytes(fs.fh, geo, extents, offset, length)

    def rows(result):
        counts: Counter = Counter()
        matched = set()
        found_low = {n & 0xFFFFFFFF for n in found}
        for number, info in sorted(found.items()):
            blocks = sum(c for _, _, c, _ in info["extents"])
            span = max((fb + c for fb, _, c, _ in info["extents"]), default=0)    # to its last block, holes in it
            state = X.block_state(info["extents"], geo, free)
            these = names.get(number, []) + low_names.get(number & 0xFFFFFFFF, [])
            matched.add(number)
            file_type = digest = None
            if state == "free":
                read = data_reader(info["extents"])
                try:
                    found_type = filetype.identify(read, span * geo.block_size)
                    file_type = found_type["type"] if found_type else None
                    if hashing and span * geo.block_size <= XFS_HASH_MAX:
                        digest = hashlib.sha256(read(0, span * geo.block_size)).hexdigest()
                except Exception as exc:
                    notes.append(f"inode {number}: its blocks not read ({str(exc)[:120]})")
            counts[state] += 1
            counts["named"] += bool(these)
            yield {"inode": number, "names": " | ".join(these) or None, "deleted": _ns_text(info["changed"]),
                   "modified": _ns_text(info["modified"]), "accessed": _ns_text(info["accessed"]),
                   "created": _ns_text(info["created"]), "blocks": blocks, "size_up_to": span * geo.block_size,
                   "extents": "; ".join(f"{fb}+{c}@{geo.fsb_to_byte(fsb)}{' unwritten' if u else ''}"
                                        for fb, fsb, c, u in info["extents"]),
                   "blocks_state": state, "file_type": file_type, "blocks_sha256": digest,
                   "note": None if state == "free" else "some or all of its blocks were reused: what is there now "
                                                        "may be another file's"}
        for entry, path in loose:
            number = entry["inode"]
            if number in matched or (number is None and entry["inode_low32"] in found_low):
                continue
            counts["names_only"] += 1
            which = number if number is not None else f"low 32 bits {entry['inode_low32']}"
            yield {**{c: None for c in XFS_DELETED_COLUMNS}, "inode": number, "names": path,
                   "note": f"a deleted name whose inode ({which}) is in use again or holds no extents"}
        result.summary.update(deleted_inodes=len(found), **counts)
        result.notes.append(
            "times are UTC; deleted is the inode's change time (XFS records no deletion time: this is the last change it recorded, "
            "near the removal of its last name or the inode's free; which of them is not checked here); the size is gone "
            "(size_up_to is its blocks'); extents are FILE_BLOCK+COUNT@VOLUME_BYTE: read a free one with "
            "export_range or `cdexp read`; blocks_state is the free space B+tree's: free blocks were not reused "
            "since (or were, and freed again); blocks_sha256 is of the file's bytes up to its last block (size_up_to), "
            "its blocks at their own offsets and holes and unwritten extents as zeros, as the file read (the size, and "
            "so the file's own hash, is gone); names come from the entries left in block, leaf and node "
            "directories (a short-form directory keeps none), matched to the inode by number")
        result.notes.extend(notes)

    return _simple_result("xfs-deleted", XFS_DELETED_COLUMNS, rows)


XFS_LOG_COLUMNS = ["lsn", "state", "transaction", "item", "inode", "kind", "mode", "size", "links", "generation",
                   "modified", "accessed", "changed", "created", "extents", "link", "block", "directory", "entries",
                   "entries_json", "names", "inode_now", "blocks_state", "sha256", "extents_from", "attributes",
                   "attributes_json", "attributes_from"]


# a v5 directory entry's file type -> the mode bits of that type, and its name
XFS_FTYPE_MODES = {1: 0o100000, 2: 0o040000, 3: 0o020000, 4: 0o060000, 5: 0o010000, 6: 0o140000, 7: 0o120000}
XFS_FTYPE_NAMES = {1: "file", 2: "folder", 3: "character device", 4: "block device", 5: "FIFO", 6: "socket",
                   7: "symbolic link"}


def run_xfs_log(session, opts, log) -> Result:
    """XFS: the log's inode copies, directory entries and freed extents, oldest first (xfslog.py), each inode copy
    compared with the inode now; for a copy of a file no longer there, whether its blocks are free and, if they are,
    its data's SHA-256 (the size is in the copy). Every record of the ring is read, those before the tail too."""
    import hashlib

    from . import xfsdeleted as X, xfslog as L

    volume = session.volume
    if volume.fs_type != "xfs":
        raise SystemExit("xfs-log works on XFS volumes only")
    fs = volume.fs
    sb = fs.sb
    geo = X.Geometry(sb)
    hashing = not getattr(opts, "no_hash", False)
    notes: list = []
    log_fh, log_at, label = fs.fh, None, getattr(opts, "log_volume", None)
    if sb.sb_logstart:
        if label:
            raise SystemExit("--log-volume: this XFS volume's log is inside it, not on another device")
        log_at = geo.fsb_to_byte(sb.sb_logstart)
    elif not label:
        raise SystemExit("this XFS volume's log is on another device (an external log, mounted with -o logdev=): "
                         "name the volume of this disk that holds it with --log-volume LABEL (API log_volume)")
    else:
        # the log device has no superblock: the log is its first sb_logblocks blocks, and each record says which
        # file system it is of (h_fs_uuid), checked against this one's for every record
        from .disk import get_volume

        try:
            other = get_volume(session.disk, label, getattr(session, "keys", None) or {})
        except Exception as exc:
            raise SystemExit(f"--log-volume {label}: {cli._printable(str(exc))[:200]}")
        # the same volume: the same label, or the same place on the disk. Not equal offsets alone: an LVM, MD or LDM
        # volume and a shadow copy have offset None, so any two of them read as one (the engineering review's D-715)
        if other.label == volume.label or (other.offset is not None and other.offset == volume.offset):
            raise SystemExit(f"--log-volume {label}: that is this volume")
        if other.size < sb.sb_logblocks * sb.sb_blocksize:
            raise SystemExit(f"--log-volume {label}: {other.size} bytes, smaller than the log this file system has "
                             f"({sb.sb_logblocks * sb.sb_blocksize} bytes)")
        log_fh, log_at = other.fh, 0

    def read(offset, length):
        log_fh.seek(log_at + offset)
        return log_fh.read(length)

    xlog = L.Log(read, sb.sb_logblocks * sb.sb_blocksize, bytes(sb.sb_uuid), notes)
    log("finding the log's records")
    recs = list(xlog.records())
    if label:
        if not recs:
            raise SystemExit(f"--log-volume {label}: no log record of this file system there (its UUID "
                             f"{uuid.UUID(bytes=bytes(sb.sb_uuid))})")
        notes.append(f"the log read from volume {cli._printable(label)}, an external log device; each record names "
                     f"this file system's UUID")
    newest = max(recs, key=lambda r: r.lsn, default=None)
    clean = newest is not None and L.unmounted(xlog, newest)
    active_from = newest.tail if newest is not None and not clean else None
    log(f"{len(recs)} record(s); reading their transactions")

    outcome: list = []          # per transaction (by ordinal): (committed, its records' states), from the first pass

    def items_of(first=False):
        """(transaction, kind, parsed) of each item of interest, in log order: the same items in the same order each
        time, so the facts of the first pass index those of the second."""
        for event in L.events(xlog, recs, notes if first else []):
            trans = event[1]
            if event[0] == "start":
                if first:
                    counts["transactions"] += 1
                    outcome.append(None)
                continue
            if event[0] == "end":
                if first:
                    counts["committed" if trans.committed else "not_committed"] += 1
                    counts["start_overwritten"] += trans.header is None
                    outcome[trans.ordinal] = (trans.committed, frozenset(trans.states))
                continue
            regions = event[2]
            order = L.byte_order(trans)
            kind = L.item_type(regions, order)
            if first:
                counts[L.ITEM_NAMES.get(kind, f"item {kind:#x}")] += 1
                if kind in (L.LI_DQUOT, L.LI_QUOTAOFF):
                    unread[L.ITEM_NAMES[kind] + " item"] += 1
            try:
                if kind == L.LI_INODE:
                    found = L.inode_item(regions, order, geo)
                    if found and "mode" in found:
                        yield trans, "inode", found
                elif kind == L.LI_BUF:
                    found = L.buffer_item(regions, order)
                    if first and found and found["type"] in L.NOT_READ_BUFFERS:
                        unread[L.BLFT_NAMES[found["type"]] + " block"] += 1
                    if first and found and not found["cancelled"]:
                        blocks.add(found, trans.ordinal)
                    if found and found["type"] in L.DIR_TYPES and not found["cancelled"]:
                        found["owner"], found["entries"] = L.directory_entries(found["chunks"], geo)
                        del found["chunks"]
                        yield trans, "directory block", found
                elif kind == L.LI_EFI:
                    yield trans, "extents freed", L.efi_extents(regions, order)
            except (struct.error, IndexError, ValueError) as exc:
                if first:
                    notes.append(f"transaction {trans.tid:#x}: an item not read ({str(exc)[:120]})")

    # The first pass keeps only facts: the copies of each inode (to tell which file a name was, an inode number
    # being used again), the blocks the used ones hold, and the directory entries.
    import array
    import bisect

    counts: Counter = Counter(transactions=0, committed=0, not_committed=0, start_overwritten=0)
    unread: Counter = Counter()     # quota and realtime items, logged but not decoded (limit xfslog-quota-realtime)
    blocks = _XfsLogBlocks(fs, geo, notes)
    resolved: dict = {}

    def forks(found, ordinal):
        """The B+tree's extents and the attributes of an inode copy, from the blocks as of its transaction."""
        ino = found["inode"]
        key = (ino, found["generation"], ordinal, found.get("btree_root") and tuple(found["btree_root"][1]),
               found.get("attribute_btree_root") and tuple(found["attribute_btree_root"][1]))
        if key in resolved:
            return resolved[key]
        out: dict = {}
        sources: set = set()

        def block(fsb):
            raw, where = blocks.block(fsb, ordinal, ino)
            if raw is not None:
                sources.add(where)
            return raw, where
        if "btree_root" in found:
            extents, problems = L.btree_extents(found["btree_root"], block, ino, geo, geo.v5)
            out["extents"], out["problems"] = extents, problems
            out["from"] = _xfs_blocks_from("its B+tree", sources)
        elif found.get("btree_fork"):
            out["problems"] = ["its B+tree root not read"]
        attributes = found.get("attributes")
        if "attribute_btree_root" in found:
            sources = set()
            attribute_extents, problems = L.btree_extents(found["attribute_btree_root"], block, ino, geo, geo.v5)
            found = {**found, "attribute_extents": attribute_extents}
            out.setdefault("problems", []).extend(f"its attribute fork's B+tree: {p}" for p in problems)
        if "attribute_extents" in found:
            sources = set() if "attribute_btree_root" not in found else sources
            fork_blocks: dict = {}
            for fb, fsb, count, _u in found["attribute_extents"]:
                for k in range(min(count, L.MAX_ATTRS - len(fork_blocks))):      # MAX_ATTRS blocks in all
                    fork_blocks[fb + k] = fsb + k
            attributes = []
            for fb in sorted(fork_blocks)[:L.MAX_ATTRS]:
                raw, _where = block(fork_blocks[fb])
                leaf = L.attribute_leaf(raw, ino, geo.v5) if raw is not None else None
                for attribute in leaf or ():
                    if "remote" in attribute:
                        valueblk, valuelen = attribute.pop("remote")
                        attribute["value"] = L.remote_value(
                            lambda b: block(fork_blocks[b])[0] if b in fork_blocks else None,
                            valueblk, valuelen, ino, geo.v5, geo.block_size)
                        attribute["size"] = valuelen
                    attributes.append(attribute)
            out["attributes_from"] = _xfs_blocks_from(
                "its attribute blocks" + (" and B+tree" if "attribute_btree_root" in found else ""), sources)
        elif found.get("attribute_btree"):
            out["attributes_from"] = "an attribute fork in B+tree form whose root was not read"
        out["attributes"] = attributes
        resolved[key] = out
        return out

    deferred: list = []         # (item index, ordinal, copy) of copies whose forks need the logged blocks
    # inode -> arrays of (item index, transaction ordinal, generation, type) of its copies: a used copy's own
    # generation and type; a freed copy's generation less one (XFS adds one when it frees an inode, and keeps the
    # number when it gives the inode to a new file) and type 0, so each is the generation of the file it was
    copies: dict = {}
    low_inodes: dict = {}       # low 32 bits -> inode numbers over 32 bits seen (a freed entry keeps the low ones)
    owners: dict = {}           # daddr -> directory inode, from any copy whose header was logged
    entry_facts: list = []      # (item index, transaction ordinal, owner, daddr, inode, name, state, file type)
    claims = _XfsLogClaims(geo)
    n_items = 0
    for i, (trans, kind, found) in enumerate(items_of(first=True)):
        n_items, t_index = i + 1, trans.ordinal
        if kind == "inode":
            seen = copies.get(found["inode"])
            if seen is None:
                seen = copies[found["inode"]] = (array.array("q"), array.array("q"), array.array("Q"),
                                                 array.array("I"))
            seen[0].append(i), seen[1].append(t_index)
            seen[2].append(found["generation"] if found["mode"] else (found["generation"] - 1) & 0xFFFFFFFF)
            seen[3].append(found["mode"] & 0o170000)
            if found["mode"]:
                if found["inode"] > 0xFFFFFFFF:
                    low_inodes.setdefault(found["inode"] & 0xFFFFFFFF, set()).add(found["inode"])
                if "btree_root" in found:
                    deferred.append((i, t_index, found))     # its blocks may be logged later in the transaction
                else:
                    claims.add(i, (found["inode"], found["generation"]), found.get("extents") or ())
            for e in found.get("entries", ())[1:]:
                entry_facts.append((i, t_index, found["inode"], None, e["inode"], e["name"], "live", None))
        elif kind == "directory block":
            if found["owner"] is not None:
                owners[found["daddr"]] = found["owner"]
            for e in found["entries"]:
                if e["name"] not in (b".", b".."):
                    entry_facts.append((i, t_index, found["owner"], found["daddr"], e["inode"], e["name"],
                                        e["state"], e.get("ftype")))
    for i, t_index, found in deferred:
        claims.add(i, (found["inode"], found["generation"]), forks(found, t_index).get("extents") or ())
    del deferred
    claims.done()

    def copy_at(ino, i, t_index):
        """Which of the inode's copies is the one in the same transaction, else the last before item i, else the
        first after."""
        seen = copies.get(ino)
        if not seen:
            return None
        k = bisect.bisect_right(seen[0], i)
        if k < len(seen[0]) and seen[1][k] == t_index:
            return k
        return k - 1 if k else 0

    def generation_at(ino, i, t_index):
        k = copy_at(ino, i, t_index)
        return None if k is None else copies[ino][2][k]

    # (inode, generation) -> (directory inode, its generation, name), or a set of them when more than one. A folder
    # is a generation too: an inode number freed and used again for another folder must not lend it its path.
    names: dict = {}
    other_type: dict = {}       # the same with the entry's type, for freed entries of another type: shown, flagged
    block_owner: dict = {}

    def add(table, key, pair):
        have = table.get(key)
        if have is None:
            table[key] = pair
        elif isinstance(have, set):
            have.add(pair)
        elif have != pair:
            table[key] = {have, pair}

    for i, t_index, owner, daddr, ino, name, state, ftype in entry_facts:
        if owner is None:
            if daddr not in block_owner:
                block_owner[daddr] = owners.get(daddr) or _xfs_block_owner(fs, daddr)
            owner = block_owner[daddr]
        owner_generation = generation_at(owner, i, t_index) if owner is not None else None
        targets = (ino, *low_inodes.get(ino, ())) if state == "freed" else (ino,)
        for target in targets:
            k = copy_at(target, i, t_index)
            # a freed entry can be older than every copy of the inode in the log: the name of a file that had the
            # number before (deleted before the log begins, or within the same checkpoint). The file type it keeps
            # (v5) tells it from a name of this copy's file, as a rename's old name is. The type is on the volume
            # and can be edited, so such a name is still shown, flagged; it only builds no folder's path.
            if k is not None and state == "freed" and ftype in XFS_FTYPE_MODES and copies[target][3][k] \
                    and XFS_FTYPE_MODES[ftype] != copies[target][3][k]:
                add(other_type, (target, copies[target][2][k]), (owner, owner_generation, name, ftype))
                continue
            add(names, (target, None if k is None else copies[target][2][k]), (owner, owner_generation, name))
    del entry_facts

    def pairs_of(table, key):
        have = table.get(key)
        return set() if have is None else have if isinstance(have, set) else {have}
    log(f"{n_items} item(s) of interest; comparing with the volume")

    paths: dict = {}

    def path_of(ino, generation=None, depth=0):
        """A directory's path at a generation: the index's when the inode on the volume is still that generation
        (or no copy in the log says which it was), else from its names in the log, else "(directory inode N)"."""
        key = (ino, generation)
        if key in paths:
            return paths[key]
        row = session.index.db.execute("SELECT path FROM entries WHERE ref = ? AND kind = 'dir' AND deleted = 0",
                                       (ino,)).fetchone() if ino is not None else None
        current = inode_now(ino) if row and generation is not None else None
        logged = pairs_of(names, key) if ino is not None else set()
        if row and (generation is None or isinstance(current, tuple) and current[1] == generation):
            text = row["path"]
        elif logged and depth < 32:
            parent, parent_generation, name = sorted(logged, key=lambda p: (p[0] is None, p[0] or 0, p[1] or 0,
                                                                            p[2]))[0]
            text = path_of(parent, parent_generation, depth + 1).rstrip("/") + "/" + cli._printable(
                name.decode("utf-8", "surrogateescape"))
        elif ino is None:
            text = "(directory not known)"
        elif row:
            text = f"(directory inode {ino}, generation {generation}: another folder has its number now)"
        else:
            text = f"(directory inode {ino})"
        paths[key] = text
        return text

    def joined(pairs):
        return sorted({path_of(d, g).rstrip("/") + "/" + cli._printable(n.decode("utf-8", "surrogateescape"))
                       for d, g, n in pairs})

    def flagged(pairs):
        """Names from freed entries of another type than the copy, each with that type."""
        out = set()
        for d, g, name, ftype in pairs:
            out.add(path_of(d, g).rstrip("/") + "/" + cli._printable(name.decode("utf-8", "surrogateescape"))
                    + f" (a freed entry of a {XFS_FTYPE_NAMES[ftype]}: perhaps an earlier file with this number)")
        return sorted(out)

    now: dict = {}

    def inode_now(ino):
        if ino not in now:
            agno, agino = ino >> (geo.agblklog + geo.inopblog), ino & ((1 << (geo.agblklog + geo.inopblog)) - 1)
            try:
                fs.fh.seek(geo.inode_byte(agno, agino))
                raw = fs.fh.read(geo.inode_size)
                now[ino] = (struct.unpack_from(">H", raw, 2)[0], struct.unpack_from(">I", raw, 92)[0]) \
                    if raw[:2] == b"IN" else "none" if len(raw) == geo.inode_size else None
            except Exception:
                now[ino] = None
        return now[ino]

    holders: dict = {}

    def live_holder(ino):
        """The live file that holds the inode number now, from the volume's index: ": PATH" (the evaluation round of
        2026-12-05: the analysis said only "another file")."""
        if ino not in holders:
            hit = session.index.db.execute("SELECT path FROM entries WHERE ref = ? AND deleted = 0 LIMIT 1",
                                           (ino,)).fetchone()
            holders[ino] = f": {hit[0]}" if hit else ": not in the index"
        return holders[ino]

    free = None
    hashed: dict = {}

    def rows(result):
        nonlocal free
        seen_only_log = set()
        for index, (trans, kind, found) in enumerate(items_of()):
            if kind == "directory block" and found["owner"] is None:
                found["owner"] = block_owner.get(found["daddr"]) or owners.get(found["daddr"])
            committed, states = outcome[trans.ordinal] or (False, frozenset())
            state = ("committed" if committed else "not committed") + "".join(
                f"; {s}" for s in sorted(states - {"checksum good", "no checksum"}))
            if active_from is not None and trans.lsn >= active_from:
                state += "; in the active log: replayed on the next mount"
            row = {**{c: None for c in XFS_LOG_COLUMNS}, "lsn": L.lsn_text(trans.lsn >> 32, trans.lsn & 0xFFFFFFFF),
                   "state": state, "transaction": f"{trans.tid:#010x}", "item": kind}
            if kind == "inode":
                ino = found["inode"]
                fork = forks(found, trans.ordinal) if found["mode"] and (
                    found.get("btree_fork") or "attribute_extents" in found or found.get("attribute_btree")) else {}
                if "extents" in fork:
                    found["extents"] = fork["extents"]
                extents = found.get("extents")
                # freed: XFS added one to the generation, and the names are the file's before
                generation = found["generation"] if found["mode"] else (found["generation"] - 1) & 0xFFFFFFFF
                row.update(inode=ino, kind=L.kind_of(found["mode"]), mode=f"{found['mode']:o}", size=found["size"],
                           links=found["links"], generation=found["generation"],
                           modified=_ns_text(found["modified"]), accessed=_ns_text(found["accessed"]),
                           changed=_ns_text(found["changed"]), created=_ns_text(found["created"]),
                           names=" | ".join(joined(pairs_of(names, (ino, generation)))
                                            + flagged(pairs_of(other_type, (ino, generation)))) or None)
                if extents:
                    row["extents"] = "; ".join(f"{fb}+{c}@{geo.fsb_to_byte(fsb)}{' unwritten' if u else ''}"
                                               for fb, fsb, c, u in extents)
                if found.get("btree_fork"):
                    row["extents_from"] = fork.get("from")
                    if not extents:
                        row["extents"] = "(a B+tree of extents: not read)"
                for problem in fork.get("problems", ())[:4]:
                    notes.append(f"inode {ino} at {row['lsn']}: " + (problem if problem.startswith("its ") else
                                                                       f"its B+tree of extents: {problem}"))
                attributes = fork.get("attributes", found.get("attributes"))
                if attributes is not None:
                    row["attributes"] = " | ".join(f"{cli._printable(a['name'])}={_xfs_value_text(a['value'])}"
                                                   for a in attributes[:64]) or None
                    listed, room = [], XFS_ATTRIBUTE_BYTES       # all of them, values whole, to 1 MiB a row
                    for a in attributes:
                        value = a["value"]
                        shown = None if value is None or len(value) > room else _xfs_value_text(value, len(value))
                        room -= len(value) if shown is not None else 0
                        listed.append({"name": cli._printable(a["name"]), "size": a.get("size", len(value or b"")),
                                       "value": shown})
                    row["attributes_json"] = json.dumps(listed, ensure_ascii=False)
                row["attributes_from"] = fork.get("attributes_from") or (
                    "the inode (short form)" if found.get("attributes") is not None else None)
                if "link" in found:
                    row["link"] = cli._printable(found["link"].decode("utf-8", "surrogateescape"))
                if "entries" in found:
                    row["directory"] = path_of(ino, generation)
                    entries = [{"name": cli._printable(e["name"].decode("utf-8", "surrogateescape")),
                                "inode": e["inode"], "state": e["state"]} for e in found["entries"]]
                    row["entries"] = " | ".join(f"{e['name']} -> {e['inode']}" for e in entries)
                    row["entries_json"] = json.dumps(entries, ensure_ascii=False)
                current = inode_now(ino)
                if current is None:
                    row["inode_now"] = "not read"
                elif current == "none":
                    row["inode_now"] = "no inode there on the volume (its chunk not written in place)"
                elif current[0] == 0:
                    row["inode_now"] = "free"
                elif current[1] == found["generation"]:
                    row["inode_now"] = "in use, the same file"
                else:
                    row["inode_now"] = f"in use by another file (generation {current[1]}{live_holder(ino)})"
                if row["inode_now"] != "in use, the same file" and found["mode"] and extents:
                    seen_only_log.add((ino, found["generation"]))
                    if free is None:
                        free = X.FreeMap(X.free_extents(fs, geo, notes))
                    row["blocks_state"] = X.block_state(extents, geo, free)
                    later = claims.reused(extents, index, (ino, found["generation"]))
                    if later:
                        row["blocks_state"] = f"used again later in the log (inode {later[0]}, generation {later[1]})"
                    key = (tuple(extents), found["size"])
                    if hashing and row["blocks_state"] == "free" and 0 <= found["size"] <= XFS_HASH_MAX:
                        if key not in hashed:
                            try:
                                hashed[key] = hashlib.sha256(L.read_extents(fs.fh, geo, extents,
                                                                            found["size"])).hexdigest()
                            except Exception as exc:
                                hashed[key] = None
                                notes.append(f"inode {ino}: its blocks not read ({str(exc)[:120]})")
                        row["sha256"] = hashed[key]
            elif kind == "directory block":
                row.update(block=found["daddr"] * L.BB,
                           directory=path_of(found["owner"], generation_at(found["owner"], index, trans.ordinal)
                                             if found["owner"] is not None else None),
                           inode=found["owner"])
                entries = [{"name": cli._printable(e["name"].decode("utf-8", "surrogateescape")),
                            "inode": e["inode"], "state": e["state"]} for e in found["entries"]]
                row["entries"] = " | ".join(
                    f"{e['name']} -> {e['inode']}{' (freed: low 32 bits)' if e['state'] == 'freed' else ''}"
                    for e in entries) or None
                row["entries_json"] = json.dumps(entries, ensure_ascii=False)
            else:
                row["extents"] = "; ".join(f"0+{c}@{geo.fsb_to_byte(fsb)}" for fsb, c in found) or None
            yield row
        if claims.exhausted:
            notes.append("too many long extents in the log to compare them all: a blocks_state of free may be "
                         "blocks a later copy in the log used again")
        result.summary.update(records=len(recs), clean=clean, inodes_only_in_log=len(seen_only_log),
                              **{k.replace(" ", "_"): v for k, v in sorted(counts.items())})
        bad = Counter(r.state for r in recs if r.state not in ("checksum good", "no checksum", None))
        if bad:
            result.summary.update({k.replace(" ", "_"): v for k, v in bad.items()})
        result.notes.append(
            "lsn is CYCLE:BLOCK, the log's own order; times are UTC; extents are FILE_BLOCK+COUNT@VOLUME_BYTE; "
            "inode_now compares the copy with the inode on the volume by generation; blocks_state (free space "
            "B+tree) and sha256 (of SIZE bytes, holes as zeros) are given for a copy of a file no longer there; "
            "names come from the directory entries in the log (a freed entry keeps only the low 32 bits of its "
            "inode number); every record is read, those the volume no longer needs too, so a file made and deleted "
            "between two writes of its inode in place can be here and nowhere else")
        if clean:
            result.notes.append("the log ends with an unmount record: the volume was unmounted cleanly")
        elif newest is not None:
            result.notes.append("the log does not end with an unmount record: the transactions from the tail on "
                                "were not all written in place, so the volume may be older than them")
        if unread:
            result.notes.append("quota and realtime items in the log are not read: "
                                + ", ".join(f"{n} {name}(s)" for name, n in sorted(unread.items())))
        result.notes.extend(notes)

    return _simple_result("xfs-log", XFS_LOG_COLUMNS, rows)


XFS_ATTRIBUTE_BYTES = 1 << 20     # attribute values given whole in one row's attributes_json (past it, value null)


def _xfs_value_text(value: bytes | None, limit: int = 256) -> str:
    """An attribute value as text when it is printable UTF-8, else 0x and its hex; past limit bytes, cut and its
    size given."""
    if value is None:
        return "(not read: its blocks are not this file's any more)"
    cut = value[:limit]
    try:
        text = cut.decode("utf-8")
        shown = text if text.isprintable() else "0x" + cut.hex()
    except UnicodeDecodeError:
        shown = "0x" + cut.hex()
    return shown + (f"... ({len(value)} bytes)" if len(value) > limit else "")


def _xfs_blocks_from(what: str, sources: set) -> str | None:
    if not sources:
        return None
    if sources == {"log"}:
        return f"{what} as logged"
    if sources == {"volume"}:
        return f"{what} on the volume (not in the log: as last written in place)"
    return f"{what} as logged, and on the volume where the log has no copy"


class _XfsLogBlocks:
    """The log's copies of the B+tree, attribute leaf and remote value blocks, by disk address, to read a copy's
    B+tree and attribute blocks as they were by its transaction. Kept to MAX_BYTES in all."""

    MAX_BYTES = 256 << 20
    BUDGET = 1 << 26                    # chunks laid over each other in all, across every block read

    def __init__(self, fs, geo, notes):
        self.fs, self.geo, self.notes = fs, geo, notes
        self.copies: dict = {}          # daddr -> [(ordinal, {offset: 128 bytes})], in log order
        self.held = 0
        self.full = False
        self.left = self.BUDGET

    @staticmethod
    def wanted(head: bytes) -> bool:
        from . import xfslog as L

        return head[:4] in L.BMAP_MAGICS or head[:4] == b"XARM" or (
            len(head) >= 10 and struct.unpack_from(">H", head, 8)[0] in L.ATTR_LEAF_MAGICS)

    def add(self, item: dict, ordinal: int) -> None:
        chunks = item["chunks"]
        if not chunks or not (item["daddr"] in self.copies or self.wanted(chunks.get(0, b""))):
            return
        if item["length"] != self.geo.block_size:
            return
        chunks = {k: v for k, v in chunks.items() if 0 <= k < self.geo.block_size}    # none past the block
        size = len(chunks) * 128
        if self.held + size > self.MAX_BYTES:
            if not self.full:
                self.full = True
                self.notes.append(f"more than {self.MAX_BYTES} bytes of logged B+tree and attribute blocks: the rest "
                                  "read from the volume")
            return
        self.held += size
        self.copies.setdefault(item["daddr"], []).append((ordinal, chunks))

    def block(self, fsb: int, ordinal: int, ino: int):
        """(bytes, "log" | "volume" | "both") of a file system block as of transaction `ordinal`: its logged copies
        up to then, laid over each other; what they leave out from the volume when the volume's copy is this
        inode's; (None, why) when there is neither."""
        size = self.geo.block_size
        byte = self.geo.fsb_to_byte(fsb)
        out, covered = bytearray(size), set()
        for when, chunks in self.copies.get(byte // 512, ()):
            if when > ordinal:
                break
            self.left -= len(chunks)
            if self.left < 0:
                if self.left + len(chunks) >= 0:
                    self.notes.append("too many logged copies of B+tree and attribute blocks to lay over each other: "
                                      "the rest of the copies' blocks not read")
                return None, "not read (too many logged copies of blocks)"
            for offset, data in chunks.items():
                out[offset:offset + len(data)] = data
                covered.add(offset)
        if len(covered) * 128 >= size:
            return bytes(out), "log"
        try:
            self.fs.fh.seek(byte)
            disk = self.fs.fh.read(size)
        except Exception:
            disk = b""
        if len(disk) == size and _xfs_owned(disk, ino, self.geo.v5):
            for offset in range(0, size, 128):
                if offset not in covered:
                    out[offset:offset + 128] = disk[offset:offset + 128]
            return bytes(out), "both" if covered else "volume"
        if covered:
            return bytes(out), "log"
        return None, "not in the log, and on the volume not this file's block (another file's, or never written there)"


def _xfs_owned(raw: bytes, ino: int, v5: bool) -> bool:
    """Whether a block is a B+tree, attribute leaf or remote value block of this inode (on v4, by its magic only)."""
    from . import xfslog as L

    if raw[:4] in L.BMAP_MAGICS:
        return not v5 or struct.unpack_from(">Q", raw, 56)[0] == ino
    if raw[:4] == b"XARM":                        # xfs_attr3_rmt_hdr: the owner after the CRC and the UUID
        return struct.unpack_from(">Q", raw, 32)[0] == ino
    if struct.unpack_from(">H", raw, 8)[0] in L.ATTR_LEAF_MAGICS:
        return not v5 or struct.unpack_from(">Q", raw, 48)[0] == ino
    return False


class _XfsLogClaims:
    """The blocks each used inode copy of the log gives its file, to tell which a later copy used again. Lookups
    share a budget of tree nodes visited, so a log of many extents cannot make them quadratic."""

    BUDGET = 1 << 25

    def __init__(self, geo):
        self.geo = geo
        self.claims: list = []
        self.starts: list = []
        self.size = 1
        self.ends: list = [0, 0]
        self.left = self.BUDGET

    def add(self, index: int, who, extents) -> None:
        """Item `index`'s copy of file `who` (inode, generation) holds these extents."""
        for _fb, fsb, count, _u in extents:
            start = self.block(fsb)
            self.claims.append((start, start + count, index, who))

    def done(self) -> None:
        self.claims.sort()
        self.starts = [c[0] for c in self.claims]
        # a segment tree of the claims' ends, in start order: a lookup passes over every subtree whose claims all
        # end before the range, so one long extent does not make each lookup read past every short one (with a
        # window of the longest claim it did: 11,991 one-block extents of one file spent the whole budget)
        size = 1
        while size < len(self.claims):
            size *= 2
        self.size = size
        self.ends = [0] * (2 * size)
        for k, claim in enumerate(self.claims):
            self.ends[size + k] = claim[1]
        for k in range(size - 1, 0, -1):
            self.ends[k] = max(self.ends[2 * k], self.ends[2 * k + 1])

    def block(self, fsb: int) -> int:
        return (fsb >> self.geo.agblklog) * self.geo.agblocks + (fsb & ((1 << self.geo.agblklog) - 1))

    def reused(self, extents, index: int, owner) -> tuple | None:
        """The first other file (inode, generation) a copy after item `index` gives any of these blocks to; None
        if there is none, or the budget is spent (then exhausted is true)."""
        import bisect

        if not self.claims:
            return None
        for _fb, fsb, count, _u in extents:
            lo = self.block(fsb)
            hi = lo + count
            last = bisect.bisect_left(self.starts, hi)      # claims [0, last) start before the range ends
            stack = [(1, 0, self.size)]
            while stack:
                node, a, b = stack.pop()
                self.left -= 1
                if self.left < 0:
                    return None
                if a >= last or self.ends[node] <= lo:
                    continue
                if b - a == 1:
                    _start, _end, i, who = self.claims[a]
                    if i > index and who != owner:
                        return who
                    continue
                mid = (a + b) // 2
                stack.append((2 * node + 1, mid, b))
                stack.append((2 * node, a, mid))
        return None

    @property
    def exhausted(self) -> bool:
        return self.left < 0


def _xfs_block_owner(fs, daddr: int) -> int | None:
    """The owner of the v5 directory block now at `daddr` (512-byte units) of the volume, if it is one."""
    try:
        fs.fh.seek(daddr * 512)
        head = fs.fh.read(48)
    except Exception:
        return None
    if head[:4] in (b"XDB3", b"XDD3"):
        return struct.unpack_from(">Q", head, 40)[0]
    return None


GREP_COLUMNS = ["path", "offset", "pattern", "encoding", "context", "size", "deleted", "ref", "note"]
GREP_MAX_SIZE = 256 << 20


def _selected_files(index, opts) -> list:
    """The index's files that opts' name (a glob on the name, any case), under (a folder), exclude (globs on the
    whole path) and deleted (include, exclude or only) select, in path order."""
    name = (getattr(opts, "name", None) or "*").lower()
    # a folder written without its leading "/" ("Users") is the root's: stored paths all start with "/", so it
    # matched nothing (the engineering review's D-716)
    under = ("/" + (getattr(opts, "under", None) or "/").lstrip("/")).rstrip("/")
    excludes = [e.lower() for e in getattr(opts, "exclude", None) or []]
    deleted = getattr(opts, "deleted", None) or "include"            # include, exclude or only
    query = "SELECT * FROM entries WHERE kind = 'file'"
    if deleted == "exclude":
        query += " AND deleted = 0"
    elif deleted == "only":
        query += " AND deleted = 1"
    params: tuple = ()
    if under:
        query += " AND (path = ? OR path LIKE ? ESCAPE '\\')"
        like = under.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "/%"
        params = (under, like)
    return [r for r in index.db.execute(query + " ORDER BY path", params)
            if fnmatch.fnmatchcase(r["name"].lower(), name)
            and not any(fnmatch.fnmatchcase(r["path"].lower(), e) for e in excludes)]


YARA_COLUMNS = ["path", "rule", "namespace", "tags", "meta", "count", "matches", "matches_json", "size", "deleted",
                "sha256", "ref", "note"]
YARA_MAX_SIZE = 256 << 20


def run_yara(session, opts, log) -> Result:
    """YARA rules over the volume's files (yarascan.py): the files the index selects by name, folder and deleted
    state, each read whole as the file system gives it and scanned once; one row per rule that matched a file."""
    import hashlib

    from . import files, yarascan

    try:
        rules, sources, warnings = yarascan.compile_rules(getattr(opts, "rules", None) or [],
                                                          getattr(opts, "rules_text", None))
    except (yarascan.RulesError, OSError) as exc:
        raise SystemExit(f"yara: {exc}")
    max_size = getattr(opts, "max_size", None) or YARA_MAX_SIZE
    max_bytes = getattr(opts, "max_bytes", None)
    selected = _selected_files(session.index, opts)
    log(f"scanning {len(selected)} file(s), {sum(r['size'] or 0 for r in selected) >> 20} MiB, with {sources} rule "
        "source(s)")
    scanner = yarascan.Scanner(rules, getattr(opts, "timeout", None) or yarascan.TIMEOUT)

    def rows(result):
        counts: Counter = Counter(scanned=0, files_matched=0, matches=0)
        problems: list = []
        read_bytes = 0
        for n, row in enumerate(selected, 1):
            size = row["size"] or 0
            if size > max_size:
                counts["too_big"] += 1
                continue
            if max_bytes is not None and read_bytes + size > max_bytes:
                counts["over_max_bytes"] += 1
                continue
            path = cli._printable(row["path"])
            try:
                pieces, total = [], 0
                for piece in files.stream(session.volume, session.disk, row):
                    total += len(piece)
                    if total > max_size:            # its index size said less: stop before holding the rest
                        raise ValueError(f"it reads as more than {max_size} bytes, though its size is {size}")
                    pieces.append(piece)
                data = b"".join(pieces)
                del pieces
                read_bytes += len(data)
                found = scanner.scan(data, row["path"])
            except TimeoutError:
                counts["timed_out"] += 1
                if len(problems) < 50:
                    problems.append(f"{path}: not scanned to its end in {scanner.timeout} s")
                continue
            except Exception as exc:        # ContentsUnavailable, ShortRead, a damaged file: noted, the rest go on
                counts["unreadable"] += 1
                if len(problems) < 50:
                    problems.append(f"{path}: {cli._printable(str(exc)[:200])}")
                continue
            counts["scanned"] += 1
            if n % 500 == 0:
                log(f"  {n} of {len(selected)} files")
            if not found:
                continue
            counts["files_matched"] += 1
            digest = hashlib.sha256(data).hexdigest()
            for hit in found:
                counts["matches"] += 1
                yield {"path": path, "rule": hit["rule"], "namespace": cli._printable(hit["namespace"]),
                       "tags": " ".join(hit["tags"]) or None,
                       "meta": json.dumps(dict(hit["meta"]), ensure_ascii=False, default=str) if hit["meta"] else None,
                       "count": hit["count"], "matches": yarascan.matches_text(hit["matches"], hit["count"]) or None,
                       "matches_json": yarascan.matches_json(hit["matches"]) if hit["matches"] else None,
                       "size": len(data), "deleted": bool(row["deleted"]), "sha256": digest, "ref": row["ref"],
                       "note": f"a string matched more than {yarascan.MAX_MATCHES_PER_PATTERN} times: the rest not "
                               "counted" if hit["capped"] else None}
        result.summary.update(selected=len(selected), rule_sources=sources, bytes_scanned=read_bytes, **counts)
        result.notes.append(
            "one row per rule that matched a file; matches are PATTERN@OFFSET+LENGTH and up to 32 bytes of each (the "
            f"first {yarascan.MAX_LISTED} listed, count says how many); each file is read whole as the file system "
            "gives it and scanned once (a deleted file where its contents can still be read); sha256 is of the bytes "
            "scanned; no match in a file not scanned (too big, unreadable, timed out) says nothing")
        if counts["too_big"]:
            result.notes.append(f"{counts['too_big']} file(s) larger than {max_size} bytes not scanned (--max-size)")
        if counts["over_max_bytes"]:
            result.notes.append(f"{counts['over_max_bytes']} file(s) not scanned: past --max-bytes")
        result.notes.extend(f"rules: {cli._printable(w[:300])}" for w in warnings[:20])
        result.notes.extend(problems)

    return _simple_result("yara", YARA_COLUMNS, rows)


def run_grep(session, opts, log) -> Result:
    """A content search of the volume's files (grep.py): the files the index selects by name, folder and deleted
    state, each read as the file system gives it, searched for text, hex bytes or regular expressions."""
    from . import files, grep

    index = session.index
    try:
        regex, names, overlap = grep.compile_search(list(getattr(opts, "text", None) or []),
                                                    list(getattr(opts, "hex", None) or []),
                                                    list(getattr(opts, "regex", None) or []),
                                                    bool(getattr(opts, "ignore_case", False)))
    except ValueError as exc:
        raise SystemExit(f"grep: {exc}")
    max_size = getattr(opts, "max_size", None) or GREP_MAX_SIZE
    max_bytes = getattr(opts, "max_bytes", None)
    max_file_hits = getattr(opts, "max_file_hits", None) or grep.MAX_FILE_HITS
    max_hits = getattr(opts, "max_hits", None) or grep.MAX_HITS
    selected = _selected_files(index, opts)
    log(f"searching {len(selected)} file(s), {sum(r['size'] or 0 for r in selected) >> 20} MiB")

    total = len(selected)
    said = {"at": time.monotonic(), "done": 0, "bytes": 0}

    def progress(force: bool = False) -> None:
        # "checked N of M files" at least every PROGRESS_SECONDS, also between a large file's pieces: a GUI job's
        # progress, and where its cancel is taken (the MCP server's round r1215: a grep said nothing for 14 minutes
        # and ran on after its cancel)
        now = time.monotonic()
        if force or now - said["at"] >= PROGRESS_SECONDS:
            said["at"] = now
            log(f"checked {said['done']} of {total} files, {said['bytes']} bytes searched")

    def counted(stream):
        for piece in stream:
            said["bytes"] += len(piece)
            progress()
            yield piece

    def rows(result):
        counts: Counter = Counter()
        unreadable: list = []
        read_bytes, hits = 0, 0
        for row in selected:
            progress()
            said["done"] += 1
            size = row["size"] or 0
            if size > max_size:
                counts["too_big"] += 1
                continue
            if max_bytes is not None and read_bytes + size > max_bytes:
                counts["over_max_bytes"] += 1
                continue
            counts["searched"] += 1
            read_bytes += size
            first = True
            try:
                for hit in grep.search(counted(files.stream(session.volume, session.disk, row)), regex, names, overlap,
                                       min(max_file_hits, max_hits - hits)):
                    hits += 1
                    counts["files_with_hits"] += first
                    first = False
                    yield {"path": cli._printable(row["path"]), "offset": hit["offset"], "pattern": hit["pattern"],
                           "encoding": hit["encoding"], "context": hit["context"], "size": size,
                           "deleted": bool(row["deleted"]), "ref": row["ref"],
                           "note": "more matches in this file not listed" if hit["more"] else None}
            except Exception as exc:        # ContentsUnavailable, ShortRead, a damaged file: noted, the rest go on
                counts["unreadable"] += 1
                if len(unreadable) < 50:
                    unreadable.append(f"{cli._printable(row['path'])}: {cli._printable(str(exc)[:200])}")
            if hits >= max_hits:
                result.notes.append(f"{max_hits} matches: the search stopped at {cli._printable(row['path'])}")
                break
        progress(force=True)
        result.summary.update(selected=len(selected), hits=hits, bytes_searched=read_bytes, **counts)
        result.notes.append(
            "offset is the match's place in the file; context shows the bytes around it as text, the match in "
            "brackets; text is searched as UTF-8 and UTF-16LE, a regular expression over the bytes as UTF-8 "
            f"(matches crossing a 4 MiB piece found up to {grep.SPAN} bytes long); a deleted file is searched where "
            "its contents can still be read; no match in a file not searched (too big, unreadable) says nothing")
        if counts["too_big"]:
            result.notes.append(f"{counts['too_big']} file(s) larger than {max_size} bytes not searched (--max-size)")
        if counts["over_max_bytes"]:
            result.notes.append(f"{counts['over_max_bytes']} file(s) not searched: past --max-bytes")
        result.notes.extend(unreadable)

    return _simple_result("grep", GREP_COLUMNS, rows)


SPOTLIGHT_COLUMNS = ["scope", "path", "name", "on_volume", "id", "parent_id", "kind", "content_type", "app", "url",
                     "created", "modified", "added", "last_used", "use_count", "used_dates", "downloaded",
                     "where_froms", "size", "owner_uid", "updated", "store", "copy", "note", "attributes"]
_VOLUME_STORE = re.compile(r"^(?:/System/Volumes/Data)?/\.Spotlight-V100/Store-V2/[^/]+$")


def _spotlight_scope(folder: str) -> str:
    """What a store indexes, by where it is: this volume (its IDs are this volume's inodes), the boot or Preboot
    volume (macOS 27 keeps their stores in /private/var/db/Spotlight-V100), or an app's content (CoreSpotlight)."""
    if _VOLUME_STORE.match(folder):
        return "this volume"
    for name in ("BootVolume", "Preboot"):
        if f"/Spotlight-V100/{name}/" in folder:
            return f"{name} volume"
    return "app content (CoreSpotlight)" if folder.endswith(".spotlightV3") or "CoreSpotlight" in folder \
        else "another volume or app"


def _one_or_many(value) -> list:
    """A Spotlight property's values as a list: a store gives a list where the property is marked many-valued, else one
    value (or none)."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def run_spotlight(session, opts, log) -> Result:
    """macOS Spotlight (spotlight.py): each item of each store.db (and the items only in its .store.db copy) with
    its path, whether its inode is still on the volume, and the metadata Spotlight kept: kind, dates, last use, use
    count, download source; with `attributes`, every value as JSON."""
    from . import files, spotlight as SP

    index = session.index
    gone_only = bool(getattr(opts, "deleted_only", False))
    every = bool(getattr(opts, "attributes", False))
    grep = (getattr(opts, "grep", None) or "").lower()
    stores = [r for r in index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND "
                                          "name IN ('store.db', '.store.db')")]
    by_folder: dict = {}
    for r in stores:
        by_folder.setdefault(r["parent_path"], {})[r["name"]] = r
    log(f"reading {len(by_folder)} Spotlight store(s)")

    def read(row, limit):
        if (row["size"] or 0) > limit:
            raise ValueError(f"{row['size']} bytes, larger than {limit}")
        return b"".join(files.stream(session.volume, session.disk, row))

    def sibling(folder, name):
        return next((r for r in index.lookup_all(f"{folder}/{name}", case_insensitive=session.case_insensitive)
                     if r["kind"] == "file" and not r["deleted"]), None)

    def text(value):
        if value is None:
            return None
        if isinstance(value, list):
            return " | ".join(str(text(v)) for v in value) or None
        return value.hex() if isinstance(value, bytes) else value

    def plain(value):
        if isinstance(value, bytes):
            return value.hex()
        if isinstance(value, list):
            return [plain(v) for v in value]
        return value

    def rows(result):
        import unicodedata

        counts: Counter = Counter()
        notes: list = []
        from .apple import DATA_TAG, MOUNT_TAG

        tags = DATA_TAG | MOUNT_TAG
        # (the Data volume's?, inode) -> its names (NFC), read once. A merged Mac view (apple.MergedMacFS) keeps a
        # Data volume entry's inode with a tag bit, and a Spotlight store's item IDs are the bare inodes of the volume
        # the store is on, so both are keyed by volume and bare inode (the engineering review's D-419: on a merged
        # view every Data volume item was "missing")
        on_volume: dict = {}
        if by_folder:
            for r in index.db.execute("SELECT ref, name FROM entries WHERE deleted = 0 AND ref IS NOT NULL"):
                ref = r["ref"]
                key = (bool(ref & tags), ref & ~tags) if isinstance(ref, int) else (False, ref)
                on_volume.setdefault(key, set()).add(unicodedata.normalize("NFC", r["name"]))
        for folder, copies in sorted(by_folder.items()):
            if "store.db" not in copies and ".store.db" not in copies:
                continue
            try:
                maps = {}
                for n in (1, 2, 4, 5):
                    data, offs = sibling(folder, f"dbStr-{n}.map.data"), sibling(folder, f"dbStr-{n}.map.offsets")
                    if data is not None and offs is not None:
                        maps[n] = (read(data, SP.MAX_MAP), read(offs, SP.MAX_MAP))
            except Exception as exc:
                notes.append(f"{cli._printable(folder)}: its dbStr files not read: {cli._printable(str(exc)[:200])}")
                continue
            seen: set = set()
            scope = _spotlight_scope(folder)
            here = scope == "this volume"
            for copy in ("store.db", ".store.db"):
                row = copies.get(copy)
                if row is None:
                    continue
                data_side = isinstance(row["ref"], int) and bool(row["ref"] & tags)    # the store on the Data volume
                told: list = []
                try:
                    store = SP.Store(read(row, SP.MAX_STORE))
                    if store.tables_in_maps:
                        if not {1, 2} <= set(maps):
                            raise ValueError("its tables are in dbStr-N.map files, which are not beside it")
                        tables = SP.Tables().from_maps(maps)
                    else:
                        tables = store.tables()

                    def walk(told):
                        """The store's items, read again each pass: the items are not all kept at once."""
                        budget = [SP.MAX_ITEMS]
                        for _page, data in store.metadata(told):
                            yield from SP.items(data, tables, told, budget)

                    named = {}          # pass 1: each item's parent and name, for the paths
                    for it in walk(told):
                        n = it["values"].get("_kMDItemFileName") or it["values"].get("kMDItemDisplayName")
                        named[it["id"]] = (it["parent"], n if isinstance(n, str) else "")
                except Exception as exc:
                    notes.append(f"{cli._printable(row['path'])}: not read: {cli._printable(str(exc)[:200])}")
                    continue
                notes.extend(f"{cli._printable(row['path'])}: {cli._printable(t)}" for t in told)
                counts["stores"] += copy == "store.db"
                places = SP.paths(named)
                del named
                for it in walk([]):     # pass 2: the rows (its notes were given by pass 1)
                    key = (it["id"], it["updated"])
                    if key in seen:
                        continue
                    seen.add(key)
                    counts["items"] += 1
                    v = it["values"]
                    name = v.get("_kMDItemFileName") or v.get("kMDItemDisplayName")
                    name = name if isinstance(name, str) else None
                    path = places.get(it["id"])
                    live = on_volume.get((data_side, it["id"]))
                    if not here or it["id"] == 1:
                        state = None
                    elif not live:
                        state = "missing"
                    elif name is None or unicodedata.normalize("NFC", name) in live:
                        state = "live"
                    else:
                        state = "renamed"
                    if not name:
                        title = v.get("kMDItemTitle") or v.get("kMDItemDisplayName")
                        name = text(title) if isinstance(title, (str, list)) else None
                    if state:
                        counts[f"on_volume_{state}"] += 1
                    if gone_only and state != "missing" and state != "renamed" or \
                            grep and grep not in (path or name or "").lower():
                        continue
                    url = v.get("kMDItemContentURL") or v.get("kMDItemURL")
                    out = {
                        "scope": scope, "path": path if scope != "app content (CoreSpotlight)" else None,
                        "name": name, "on_volume": state, "id": it["id"], "parent_id": it["parent"],
                        "kind": text(v.get("kMDItemKind")), "content_type": text(v.get("kMDItemContentType")),
                        "app": text(v.get("_kMDItemBundleID")), "url": text(url),
                        "created": _ns_text(v.get("_kMDItemCreationDate") or v.get("kMDItemContentCreationDate")),
                        "modified": _ns_text(v.get("kMDItemContentModificationDate")),
                        "added": _ns_text(v.get("kMDItemDateAdded")),
                        "last_used": _ns_text(v.get("kMDItemLastUsedDate")),
                        "use_count": v.get("kMDItemUseCount"),
                        # one date or a list, as the store's property says: one was iterated as a list and raised
                        # TypeError out of the run (the engineering review's D-432)
                        "used_dates": " | ".join(_ns_text(d) for d in _one_or_many(v.get("kMDItemUsedDates"))
                                                 if d) or None,
                        "downloaded": " | ".join(_ns_text(d) for d in _one_or_many(v.get("kMDItemDownloadedDate"))
                                                 if d) or None,
                        "where_froms": text(v.get("kMDItemWhereFroms")),
                        "size": v.get("kMDItemLogicalSize"), "owner_uid": v.get("_kMDItemOwnerUserID"),
                        "updated": _ns_text(it["updated"] * 1000) if it["updated"] else None,
                        "store": folder, "copy": copy, "note": it["note"],
                        "attributes": json.dumps({k: plain(x) for k, x in sorted(v.items())}) if every else None}
                    if it["id"] == 1 and not v.get("_kMDItemFileName"):
                        out["note"] = "the store's own record"
                    elif path is None and it["id"] != 2 and here:
                        out["note"] = "; ".join(filter(None, [out["note"], "its parent is not in the store: no path"]))
                    # The JSON is ASCII, its control characters escaped by json itself.
                    yield {k: cli._printable(x) if isinstance(x, str) and k != "attributes" else x
                           for k, x in out.items()}
        result.summary.update(counts)
        result.notes.append(
            "times are UTC; path is built from the store's own parents and names; scope is what the store indexes "
            "(this volume, the boot or Preboot volume, or an app's content, whose items are not files); on_volume, "
            "for this volume's store, says whether the item's ID (its inode) is on the volume now (live; missing: no "
            "live file has it: deleted, or moved off the volume; renamed: a live file has the ID under another "
            "name); created, modified, added, last_used, use_count and where_froms "
            "are what Spotlight recorded when it last indexed the item (updated); copy .store.db rows are items only "
            "in the store's second copy")
        if not by_folder:
            result.notes.append("no Spotlight stores found (macOS keeps one per volume in "
                                "/.Spotlight-V100/Store-V2: open the Data volume, or an external drive's volume)")
        result.notes.extend(notes)

    return _simple_result("spotlight", SPOTLIGHT_COLUMNS, rows)


DS_STORE_COLUMNS = ["folder", "name", "in_folder", "state", "modified", "physical_size", "logical_size",
                    "icon_location", "comment", "put_back_name", "put_back_folder", "other", "source",
                    "source_modified", "note"]
DS_STORE_RECORD_COLUMNS = ["folder", "name", "in_folder", "state", "code", "meaning", "type", "value", "offset",
                           "source", "source_modified"]


def run_ds_store(session, opts, log) -> Result:
    """macOS .DS_Store (dsstore.py): for each folder's .DS_Store, one row per item the Finder recorded (its recorded
    modification time, sizes, icon position, comment, Trash put-back name and folder), whether it is in the folder
    now, and earlier copies of records found in the file's unused space; with `records`, one row per record."""
    from . import dsstore, files

    index = session.index
    per_record = bool(getattr(opts, "records", False))
    under = (getattr(opts, "under", None) or "/").rstrip("/")
    # as the volume compares names: on a case-insensitive one (HFS+, APFS by default) --under /users found nothing
    # under /Users (the engineering review's D-433)
    fold = str.casefold if session.case_insensitive else (lambda text: text)
    stores = [r for r in index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND name = ?",
                                          (".DS_Store",))
              if not under or fold(r["path"]) == fold(under + "/.DS_Store") or fold(r["path"]).startswith(fold(under + "/"))]
    stores.sort(key=lambda r: r["path"])
    log(f"reading {len(stores)} .DS_Store file(s)")

    def present(folder: str) -> set:
        names = {r["name"] for r in index.db.execute(
            "SELECT name FROM entries WHERE deleted = 0 AND parent_path = ?", (folder or "/",))}
        return {n.lower() for n in names} if session.case_insensitive else names

    def rows(result):
        counts: Counter = Counter()
        notes = []
        for row in stores:
            folder = row["path"].rsplit("/", 1)[0] or "/"
            try:
                if (row["size"] or 0) > dsstore.MAX_FILE:
                    raise ValueError(f"{row['size']} bytes, larger than {dsstore.MAX_FILE}")
                data = b"".join(files.stream(session.volume, session.disk, row))
                store = dsstore.Store(data)
                told: list = []
                live = store.records(told)
                earlier = store.earlier(live)
            except Exception as exc:
                notes.append(f"{cli._printable(row['path'])}: not read: {cli._printable(str(exc)[:200])}")
                continue
            notes.extend(f"{cli._printable(row['path'])}: {cli._printable(t)}" for t in told)
            counts["files"] += 1
            here = present(folder if folder != "/" else "/")
            stamp = _ns_text(row["mtime"])

            def there(name):
                if name == "." or "/" in name:      # the folder itself, or a path rather than a name
                    return None
                return (name.lower() if session.case_insensitive else name) in here

            records = [(r, "live") for r in live] + [(r, "earlier copy") for r in earlier]
            counts["records"] += len(live)
            counts["earlier_copies"] += len(earlier)
            if per_record:
                for r, state in records:
                    yield {k: cli._printable(v) if isinstance(v, str) else v for k, v in {
                        "folder": folder, "name": r["name"], "in_folder": there(r["name"]), "state": state,
                        "code": r["code"], "meaning": dsstore.CODES.get(r["code"]), "type": r["type"],
                        "value": _ns_text(dsstore.time_ns(r)) if dsstore.time_ns(r) is not None
                        else dsstore.describe(r), "offset": r["offset"], "source": row["path"],
                        "source_modified": stamp}.items()}
                continue
            items: dict = {}
            for r, state in records:
                items.setdefault((r["name"], state), []).append(r)
            for (name, state), recs in items.items():
                by = {r["code"]: r for r in recs}

                def value(*codes):
                    found = next((by[c] for c in codes if c in by), None)
                    if found is None:
                        return None
                    ns = dsstore.time_ns(found)
                    return _ns_text(ns) if ns is not None else dsstore.describe(found)

                inside = there(name)
                counts["items"] += 1
                counts["items_not_in_folder"] += inside is False
                named = {"modD", "moDD", "ph1S", "lg1S", "Iloc", "cmmt", "ptbN", "ptbL"}
                yield {k: cli._printable(v) if isinstance(v, str) else v for k, v in {
                    "folder": folder, "name": name, "in_folder": inside, "state": state,
                    "modified": value("moDD", "modD"), "physical_size": value("ph1S"), "logical_size": value("lg1S"),
                    "icon_location": value("Iloc"), "comment": value("cmmt"), "put_back_name": value("ptbN"),
                    "put_back_folder": value("ptbL"),
                    "other": ", ".join(sorted(c for c in by if c not in named)) or None,
                    "source": row["path"], "source_modified": stamp,
                    "note": "the folder's own view settings" if name == "." else
                    "a path, not a name in this folder (on a macOS 27 VM, /Applications/.DS_Store named "
                    "/Calculator.app, with the system volume's time: most likely an app of /System/Applications, "
                    "which the Finder shows in Applications)" if "/" in name else
                    "not in this folder now (deleted, moved or renamed since the Finder recorded it)"
                    if inside is False else None}.items()}
        result.summary.update(counts)
        result.notes.append(
            "times are UTC; a .DS_Store keeps what the Finder recorded about a folder's items, so an item can be "
            "listed that is no longer there (in_folder false); modified is the item's modification time when the "
            "Finder recorded it; put_back_name and put_back_folder (in .Trashes) are a trashed item's original name "
            "and folder; an earlier copy is a record found in the file's unused space, different from the live ones")
        if not stores:
            result.notes.append("no .DS_Store files found")
        result.notes.extend(notes)

    return _simple_result("ds-store", DS_STORE_RECORD_COLUMNS if per_record else DS_STORE_COLUMNS, rows)


RECENT_COLUMNS = ["user", "list", "position", "name", "target", "url", "target_created", "volume_name", "volume_uuid",
                  "file_id", "hidden", "pinned", "list_modified", "source", "note"]


def run_recent(session, opts, log) -> Result:
    """macOS recent items (recent.py): each user's shared file lists (Recent Items, each app's Open Recent, the
    Finder sidebar and tags) and the Finder's recent folders, each item's bookmark read without resolving it."""
    from . import files, recent

    index = session.index
    sources = []
    for home in index.db.execute("SELECT path, name FROM entries WHERE kind = 'dir' AND deleted = 0 AND "
                                 "parent_path IN ('/Users', '/private/var')"):
        if home["path"].startswith("/private/var") and home["name"] != "root":
            continue
        folder = f"{home['path']}/{recent.FOLDER}"
        # its subfolders by an exact prefix: LIKE took a user's "_" as any character and ignored case, so a home
        # a_b took a1b's lists too (the engineering review's D-424)
        for row in index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND "
                                    "(parent_path = ? OR substr(parent_path, 1, ?) = ?)",
                                    (folder, len(folder) + 1, folder + "/")):
            if row["name"].lower().endswith(recent.EXTENSIONS):
                sources.append((home["name"], recent.list_name(row["path"][len(folder) + 1:]), row))
        finder = next((r for r in index.lookup_all(f"{home['path']}/{recent.FINDER}",
                                                   case_insensitive=session.case_insensitive)
                       if r["kind"] == "file" and not r["deleted"]), None)
        if finder is not None:
            sources.append((home["name"], None, finder))
    sources.sort(key=lambda s: (s[0], s[1] is None, s[1] or "", s[2]["path"]))
    log(f"reading {len(sources)} recent item list(s)")

    def rows(result):
        counts: Counter = Counter()
        notes = []
        for user, name, row in sources:
            try:
                if (row["size"] or 0) > recent.MAX_LIST:
                    raise ValueError(f"{row['size']} bytes, larger than {recent.MAX_LIST}")
                raw = b"".join(files.stream(session.volume, session.disk, row))
                items = recent.shared_list(raw) if name is not None else recent.finder(raw)
            except Exception as exc:
                notes.append(f"{cli._printable(row['path'])}: not read: {cli._printable(str(exc)[:200])}")
                continue
            counts["lists"] += 1
            for item in items:
                counts["items"] += 1
                out = {"user": user, "list": name if name is not None else item.get("list"),
                       "position": item["position"],
                       "name": item["name"], "target": item["target"], "url": item["url"],
                       "target_created": _ns_text(item["target_created"]), "volume_name": item["volume_name"],
                       "volume_uuid": item["volume_uuid"], "file_id": item["file_id"], "hidden": item["hidden"],
                       "pinned": item["pinned"], "list_modified": _ns_text(row["mtime"]), "source": row["path"],
                       "note": item["bookmark_note"]}
                yield {k: cli._printable(v) if isinstance(v, str) else v for k, v in out.items()}
        result.summary.update(counts)
        result.notes.append(
            "times are UTC; position 0 is the most recently used; items carry no time of their own: list_modified is "
            "when the list file last changed; target, "
            "target_created, volume and file_id are what the item's bookmark stored when it was added (read without "
            "resolving it: the file may since have moved or gone)")
        if not sources:
            result.notes.append("no recent item lists found (open the Data volume, or macOS as it boots)")
        result.notes.extend(notes)

    return _simple_result("recent", RECENT_COLUMNS, rows)


INSTALLS_COLUMNS = ["time", "kind", "name", "version", "process", "content_type", "packages", "package_file", "prefix",
                    "token", "paths", "path", "note"]
INSTALL_FILES_COLUMNS = ["package", "path", "kind", "mode", "uid", "gid", "size", "mtime", "checksum", "link",
                         "on_volume", "differences", "bom"]


def run_installs(session, opts, log) -> Result:
    """macOS install history (installs.py): each InstallHistory.plist entry and each package receipt, by time, each
    receipt named by the install it came with, and the packages of an install whose receipt is gone."""
    from . import bom, files, installs

    index = session.index

    def live(path):
        return next((r for r in index.lookup_all(path, case_insensitive=session.case_insensitive)
                     if r["kind"] == "file" and not r["deleted"]), None)

    def read(row, limit) -> bytes:
        if (row["size"] or 0) > limit:
            raise ValueError(f"{row['size']} bytes, larger than {limit}")
        return b"".join(files.stream(session.volume, session.disk, row))

    notes, entries, receipts = [], [], []
    row = live(installs.HISTORY)
    if row is not None:
        try:
            entries = installs.history(read(row, installs.MAX_HISTORY))
        except Exception as exc:
            notes.append(f"{installs.HISTORY}: not read: {cli._printable(str(exc)[:200])}")
    for folder in installs.RECEIPTS:
        found = index.lookup_all(folder, case_insensitive=session.case_insensitive)
        if not found or found[0]["kind"] != "dir":
            continue
        for r in index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND parent_path = ?",
                                  (found[0]["path"],)):
            if not r["name"].lower().endswith(".plist"):
                continue
            try:
                got = installs.receipt(read(r, installs.MAX_RECEIPT))
            except Exception as exc:
                got = None
                notes.append(f"{cli._printable(r['path'])}: not read: {cli._printable(str(exc)[:200])}")
            if got is not None:
                receipts.append((got, r))
    log(f"reading {len(entries)} install history entr(ies) and {len(receipts)} package receipt(s)")

    def bom_of(r):
        """The receipt's bill of materials (beside it, .bom for .plist): (its index row, entries), or (row or None,
        a note)."""
        row = live(r["path"][:-len(".plist")] + ".bom")
        if row is None:
            return None, "no .bom beside the receipt"
        try:
            return row, bom.read(read(row, bom.MAX_BOM))
        except Exception as exc:
            return row, f"{cli._printable(row['path'])}: not read: {cli._printable(str(exc)[:200])}"

    patterns = getattr(opts, "files", None)
    if patterns:
        def entry(path):
            if path == "/":
                return {"kind": "dir", "size": None, "mtime": None, "link": None}
            return next((r for r in index.lookup_all(path, case_insensitive=session.case_insensitive)
                         if not r["deleted"]), None)

        return _install_files(session, receipts, patterns, bool(getattr(opts, "check", False)), bom_of, entry, log)
    boms = {}
    for _, r in receipts:       # the path count only: the entries are read again for --files
        bom_row, listed = bom_of(r)
        boms[r["path"]] = (bom_row, listed if isinstance(listed, str) else len(listed))

    def rows(result):
        have = {g["package"] for g, _ in receipts}
        by_package: dict = {}
        for e in entries:
            for p in e["packages"]:
                by_package.setdefault(p, []).append(e)
        out = []
        for e in entries:
            missing = [p for p in e["packages"] if p not in have]
            out.append({"time": e["time"], "kind": "install", "name": e["name"], "version": e["version"],
                        "process": e["process"], "content_type": e["content_type"],
                        "packages": ", ".join(e["packages"]) or None, "package_file": None, "prefix": None,
                        "token": None, "paths": None, "path": installs.HISTORY,
                        "note": f"no receipt on this volume for {', '.join(missing)} (removed, forgotten with "
                                "pkgutil --forget, or on another volume)" if missing else None})
        for g, r in receipts:
            # The install it came with: the history entry naming the package, nearest in time.
            near = min(by_package.get(g["package"], []), default=None,
                       key=lambda e: abs((e["time"] or 0) - (g["time"] or 0)))
            _bom_row, listed = boms[r["path"]]
            note = "; ".join(n for n in (None if near else "not in the install history",
                                         listed if isinstance(listed, str) else None) if n)
            out.append({"time": g["time"], "kind": "receipt", "name": near and near["name"], "version": g["version"],
                        "process": g["process"], "content_type": None, "packages": g["package"],
                        "package_file": g["package_file"], "prefix": g["prefix"], "token": g["token"],
                        "paths": None if isinstance(listed, str) else listed, "path": r["path"],
                        "note": note or None})
        out.sort(key=lambda x: (x["time"] is None, x["time"] or 0, x["kind"]))
        for x in out:
            yield {k: (_ns_text(v) if k == "time" else cli._printable(v) if isinstance(v, str) else v)
                   for k, v in x.items()}
        result.summary.update(installs=len(entries), receipts=len(receipts),
                              packages_without_receipt=len({p for e in entries for p in e["packages"]} - have))
        result.notes.append("times are UTC; an install is an InstallHistory.plist entry (entries stay after a "
                            "package is removed); a receipt is a package pkgutil knows of, named by the install that "
                            "listed it nearest in time; paths: how many its bill of materials lists (--files lists "
                            "them)")
        if not entries and not receipts:
            result.notes.append("no install history or receipts found (open the Data volume, or macOS as it boots)")
        result.notes.extend(notes)

    return _simple_result("installs", INSTALLS_COLUMNS, rows)


def _install_files(session, receipts, patterns, check, bom_of, entry, log) -> Result:
    """`installs --files`: each path the bills of materials of the matching packages list, compared with the volume:
    whether it is there, and how it differs (kind, size, modification time, link target; with `check`, a file's
    checksum, which reads it)."""
    import posixpath

    from . import bom, files

    chosen = [(g, r) for g, r in receipts if any(fnmatch.fnmatchcase(g["package"], p) for p in patterns)]
    notes = [] if chosen else [f"no receipt of a package matching {', '.join(cli._printable(p) for p in patterns)}"]
    log(f"listing the files of {len(chosen)} package(s)" + (", reading each to check its checksum" if check else ""))

    def on_volume(prefix, path):
        """The volume path of a BOM path; None for one outside the package's root (".."; a second top record)."""
        if path != "." and not path.startswith("./") or any(c in ("", ".", "..") for c in path.split("/")[1:]):
            return None
        base = "/" + (prefix or "/").strip("/")
        return posixpath.normpath(posixpath.join(base, path[2:])) if path != "." else posixpath.normpath(base)

    def compare(e, row, sums):
        differs = []
        kind = {"file": "file", "dir": "dir", "symlink": "symlink"}.get(e.kind, "other")
        if row["kind"] != kind:
            return [f"kind {row['kind']}"]
        if kind == "file" and (row["size"] or 0) != e.size:
            differs.append(f"size {row['size']}")
        if kind != "dir" and e.mtime and row["mtime"] is not None and row["mtime"] // 10 ** 9 != e.mtime:
            differs.append(f"mtime {cli._time_full(row['mtime'])}")
        if kind == "symlink" and row["link"] != e.link:
            differs.append(f"target {cli._printable(row['link'] or '')}")
        if check and kind == "file" and (row["size"] or 0) == e.size:      # also when only the time differs
            c = bom.Cksum()
            try:
                for piece in files.stream(session.volume, session.disk, row):
                    c.update(piece)
            except Exception as exc:
                return [f"not read: {cli._printable(str(exc)[:200])}"]
            sums[0] += 1
            if c.digest() != e.checksum:
                differs.append(f"checksum {c.digest()}")
        return differs

    def rows(result):
        counts = Counter()
        sums = [0]
        for g, r in chosen:
            bom_row, listed = bom_of(r)
            if isinstance(listed, str):
                notes.append(f"{cli._printable(g['package'])}: {listed}")
                continue
            for e in listed:
                path = on_volume(g["prefix"], e.path)
                row = entry(path) if path is not None else None
                if path is None:
                    path, state, differs = e.path, "outside the package's root", []
                elif row is None:
                    state, differs = "missing", []
                else:
                    differs = compare(e, row, sums)
                    state = "differs" if differs else "same"
                counts[state] += 1
                yield {"package": cli._printable(g["package"]), "path": cli._printable(path), "kind": e.kind,
                       "mode": f"{e.mode:o}", "uid": e.uid, "gid": e.gid,
                       "size": e.size if e.kind != "dir" else None,
                       "mtime": _ns_text(e.mtime * 10 ** 9) if e.mtime and e.kind != "dir" else None,
                       "checksum": e.checksum if e.kind == "file" else None,
                       "link": cli._printable(e.link) if e.link is not None else None,
                       "on_volume": state, "differences": "; ".join(differs) or None,
                       "bom": cli._printable(bom_row["path"])}
        result.summary.update(packages=len(chosen), same=counts["same"], differs=counts["differs"],
                              missing=counts["missing"], outside_root=counts["outside the package's root"],
                              checksums_compared=sums[0])
        result.notes.append("on_volume compares each path with this volume: same, differs (kind, size, "
                            "modification time to the second, link target" + (", checksum" if check else
                            "; --check also compares each file's checksum, which reads it") + ") or missing "
                            "(removed, or on another volume: open macOS as it boots to see the system and data "
                            "volumes together); a folder's size and time are not compared; a record outside the "
                            "package's root (.) is listed as the bill of materials names it and not compared. The "
                            "bill of materials lists the files as the package held them: a file updated since then "
                            "differs too")
        result.notes.extend(notes)

    return _simple_result("installs", INSTALL_FILES_COLUMNS, rows)


PERSISTENCE_COLUMNS = ["kind", "scope", "user", "label", "program", "run_at_load", "keep_alive", "schedule", "disabled",
                       "btm_user", "btm_state", "btm_type", "btm_flags", "developer", "team_id", "btm_name",
                       "executable", "last_used", "requirement", "path", "created", "modified", "changed", "note"]


def run_persistence(session, opts, log) -> Result:
    """macOS persistence (persistence.py): launchd jobs joined to launchd's overrides and to Background Task
    Management's records of them; BTM records with no plist here (login items, apps, removed jobs); overrides of
    jobs not listed; login and logout hooks."""
    from . import files, macsched, persistence as P, tcc

    index = session.index
    every = bool(getattr(opts, "all", False))
    notes: list = []
    def live(path):
        return next((r for r in index.lookup_all(path, case_insensitive=session.case_insensitive)
                     if not r["deleted"]), None)

    # a live folder, never a deleted one: a deleted /System/Library on a Linux root switched its rows off (the
    # adversarial review of 2026-11-12)
    mac_root = any(live(p) is not None for p in ("/Library/LaunchDaemons", "/System/Library", "/private/var/db"))
    if not mac_root:
        # A Linux root: what it starts by itself, and who may log in without a password (linuxpersist.py; the MCP
        # server's round r1110c, item 3: persistence was macOS only, and said nothing on Linux)
        from . import linuxpersist

        found, linux_notes, is_linux = linuxpersist.find(session.volume, session.disk, index, every)
        if is_linux:
            def linux_rows(result):
                kinds: Counter = Counter()
                for row in found:
                    kinds[row["kind"]] += 1
                    yield {**{c: None for c in PERSISTENCE_COLUMNS},
                           **{k: cli._printable(v) if isinstance(v, str) else v for k, v in row.items()}}
                # `kinds` has each kind as the rows spell it ("cron job"): the summary's own keys are names
                # (cron_job), and a client that filtered rows by a key matched none (the MCP server's round r1112)
                result.summary.update(system="linux", rows=len(found), kinds=dict(sorted(kinds.items())),
                                      **{k.replace(" ", "_").replace(".", "_"): v for k, v in sorted(kinds.items())})
                result.notes.append(
                    "a Linux root: what it starts by itself and who may log in without a password. One row per cron "
                    "job, cron script, systemd unit, init script, upstart job, rc.local command, ld.so.preload "
                    "library, SSH authorized key and web script (the web roots' most recently changed scripts, "
                    "where a web shell lands); schedule is a cron job's time fields, a unit's WantedBy, a "
                    "script's runlevels, or an authorized key's options; disabled says whether a unit or script "
                    "is enabled; created, modified and changed (the inode's change time, which a copy or touch does "
                    "not keep as modified) are the file's own times (UTC): look first at entries written at the time "
                    "of an intrusion. Persistence through accounts (a user added, a shell changed from nologin, a "
                    "sudoers or group grant) is not listed here: `accounts` reads it, beside what the passwd-, "
                    "shadow- and group- backups held before the last change to them"
                    + ("" if every else "; --all adds the packages' units in /lib/systemd/system and "
                                        "/usr/lib/systemd/system"))
                result.notes.extend(cli._printable(n) for n in linux_notes)
            return _simple_result("persistence", PERSISTENCE_COLUMNS, linux_rows)

    def read(row, limit) -> bytes:
        if (row["size"] or 0) > limit:
            raise ValueError(f"{row['size']} bytes, larger than {limit}")
        return b"".join(files.stream(session.volume, session.disk, row))

    def children(folder):
        found = live(folder)
        if found is None or found["kind"] != "dir":
            return []
        return [r for r in index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND parent_path = ?"
                                            + (" COLLATE NOCASE" if session.case_insensitive else ""), (found["path"],))
                if r["kind"] == "file"]

    def told(row, text):
        notes.append(f"{cli._printable(row['path'])}: {cli._printable(text)}")

    users, guids = {}, {}
    for row in children("/private/var/db/dslocal/nodes/Default/users"):
        if row["name"].endswith(".plist"):
            try:
                raw = read(row, P.MAX_BTM)          # an account's record holds its picture
            except Exception as exc:
                told(row, f"not read: {str(exc)[:200]}")
                continue
            record, p = tcc.user_record(raw), P.load_plist(raw)
            if record:
                users[record[0]] = record[1]
                guid = p.get("generateduid", [None])[0] if isinstance(p, dict) else None
                if isinstance(guid, str):
                    guids[guid.upper()] = record[1]

    jobs = []           # (kind, scope, user, row)
    skipped = 0
    for folder, kind, scope in P.FOLDERS:
        rows = children(folder)
        if scope == "Apple" and not every:
            skipped += len(rows)
            continue
        jobs += [(kind, scope, None, r) for r in rows]
    for home in index.db.execute("SELECT path, name FROM entries WHERE kind = 'dir' AND deleted = 0 AND "
                                 "parent_path = '/Users'"):
        jobs += [("launch agent", "user", home["name"], r) for r in children(home["path"] + "/Library/LaunchAgents")]
    jobs += [("launch agent", "user", "root", r) for r in children("/private/var/root/Library/LaunchAgents")]

    system_overrides, user_overrides = {}, {}
    for row in children(P.OVERRIDES):
        name = row["name"]
        if not (name.startswith("disabled.") and name.endswith(".plist")):
            continue
        try:
            found = P.overrides(read(row, P.MAX_PLIST))
        except Exception as exc:
            told(row, f"not read: {str(exc)[:200]}")
            continue
        middle = name[len("disabled."):-len(".plist")]
        if not middle:
            system_overrides = found
        elif middle.lstrip("-").isdigit():
            user_overrides[users.get(int(middle), f"uid {middle}")] = found

    btm = []            # (user, record)
    developers = 0
    btm_cron = None     # (on, the store's path): BTM's cron switch, from uid -2's store (research log 103)
    for row in children(P.BTM_FOLDER):
        if not (row["name"].startswith("BackgroundItems-v") and row["name"].endswith(".btm")) or \
                P.store_uuid(row["name"]) is None:
            continue
        uid = P.store_uid(row["name"])
        uuid = P.store_uuid(row["name"])
        owner = (users.get(uid, f"uid {uid}") if uid is not None else guids.get(uuid, f"account {uuid}"))
        try:
            raw = read(row, P.MAX_BTM)
            cut: list = []
            records = P.btm_records(raw, cut)
            for note in cut:
                told(row, note)
            for r in records:
                if r["type"] == 0x20:
                    developers += 1
                    continue
                btm.append((owner, r))
            cron_on = P.btm_enablement(raw).get("BTMSubsystemCron") if uid == -2 else None
            if cron_on is not None:
                btm_cron = (cron_on, row["path"])
        except Exception as exc:
            told(row, f"not read: {str(exc)[:200]}")
    log(f"reading {len(jobs)} launchd job(s), {len(btm)} background item record(s)")

    def disabled_text(kind, scope, user, job) -> str | None:
        label = job["label"] if job else None
        if label is None:
            return None
        if kind == "launch daemon":
            found = system_overrides.get(label)
            if found is not None:
                return ("disabled" if found else "enabled") + " (launchd override)"
        else:
            parts = [f"{'disabled' if o[label] else 'enabled'} for {u} (launchd override)"
                     for u, o in sorted(user_overrides.items()) if label in o and (scope != "user" or u == user)]
            if parts:
                return "; ".join(parts)
        if job["disabled_key"] is not None:
            return ("disabled" if job["disabled_key"] else "enabled") + " (its Disabled key)"
        return None

    def btm_columns(owner, r) -> dict:
        if r is None:
            return {"btm_user": None, "btm_state": None, "btm_type": None, "btm_flags": None, "developer": None,
                    "team_id": None, "btm_name": None, "executable": None, "last_used": None, "requirement": None}
        return {"btm_user": owner, "btm_state": P.disposition(r["disposition"]), "btm_type": P.type_name(r["type"]),
                "btm_flags": P.flag_names(r["flags"]), "developer": r["developer"] or r["container"],
                "team_id": r["team_id"], "btm_name": r["name"], "executable": r["executable"],
                "last_used": _ns_text(r["last_used"]), "requirement": r["requirement"]}

    def rows(result):
        counts: Counter = Counter()
        by_path: dict = {}
        for owner, r in btm:
            if r["path"]:
                by_path.setdefault(r["path"].lower() if session.case_insensitive else r["path"], []).append((owner, r))
        used, labels = set(), set()
        for kind, scope, user, row in sorted(jobs, key=lambda j: (j[1] != "system", j[1], j[2] or "", j[3]["path"])):
            note = None
            try:
                job = P.job(read(row, P.MAX_PLIST))
                if job is None:
                    note = "not a launchd property list"
            except Exception as exc:
                job, note = None, f"not read: {str(exc)[:200]}"
            if job and job["label"]:
                labels.add(job["label"])
            key = row["path"].lower() if session.case_insensitive else row["path"]
            matched = by_path.get(key) or [(None, None)]
            for owner, r in matched:
                if r is not None:
                    used.add(id(r))
                counts[kind] += 1
                yield {"kind": kind, "scope": scope, "user": user, "label": job and job["label"],
                       "program": (job and job["program"]) or (r and r["executable"]),
                       "run_at_load": job and job["run_at_load"], "keep_alive": job and _cell_text(job["keep_alive"]),
                       "schedule": job and job["schedule"], "disabled": disabled_text(kind, scope, user, job),
                       **btm_columns(owner, r), "path": row["path"], "created": _ns_text(row["btime"]),
                       "modified": _ns_text(row["mtime"]), "note": note}
        system_in_view = live("/System/Library/CoreServices/SystemVersion.plist") is not None
        for owner, r in btm:
            if id(r) in used:
                continue
            gone = bool(r["path"]) and (system_in_view or not r["path"].startswith("/System/")) and \
                live(r["path"]) is None
            if r["path"] and r["path"].startswith("/System/Library/Launch") and not every and not gone:
                continue
            counts["background item"] += 1
            yield {**{c: None for c in PERSISTENCE_COLUMNS}, "kind": "background item",
                   "label": r["bundle_id"] or r["identifier"], "program": r["executable"] or r["arguments"],
                   **btm_columns(owner, r), "path": r["path"], "modified": _ns_text(r["modified"]),
                   "note": "not on this volume (removed, or on another volume: Background Task Management keeps the "
                           "record)" if gone else None}
        for domain, found in [("system", system_overrides)] + sorted(user_overrides.items()):
            for label, off in sorted(found.items()):
                if label in labels:
                    continue
                counts["override"] += 1
                yield {**{c: None for c in PERSISTENCE_COLUMNS}, "kind": "launchd override",
                       "scope": "system" if domain == "system" else "user",
                       "user": None if domain == "system" else domain, "label": label,
                       "disabled": ("disabled" if off else "enabled") + " (launchd override)",
                       "note": "no plist of this label listed here (Apple's are on the system volume)"}
        hooks = live(P.LOGIN_HOOKS)
        if hooks is not None and hooks["kind"] == "file":
            try:
                for name, program in P.login_hooks(read(hooks, P.MAX_PLIST)).items():
                    counts["hook"] += 1
                    yield {**{c: None for c in PERSISTENCE_COLUMNS}, "kind": "login hook" if name == "LoginHook"
                           else "logout hook", "scope": "system", "user": "root", "label": name, "program": program,
                           "path": hooks["path"], "created": _ns_text(hooks["btime"]),
                           "modified": _ns_text(hooks["mtime"])}
            except Exception as exc:
                told(hooks, f"not read: {str(exc)[:200]}")
        # cron, at and periodic (macsched.py: the TODO's "not yet" since persistence was added, 2026-10-31)
        scheduled, scheduled_notes = macsched.find(session.volume, session.disk, index, session.case_insensitive,
                                                   users, system_overrides, btm_cron)
        for row in scheduled:
            counts[row["kind"]] += 1
            yield {**{c: None for c in PERSISTENCE_COLUMNS}, **row}
        result.summary.update(jobs=len(jobs), background_items=len(btm), developer_records=developers,
                              apple_jobs_not_listed=skipped,
                              **{k.replace(" ", "_"): v for k, v in sorted(counts.items())})
        result.notes.append(
            "times are UTC; one row per launchd job and per Background Task Management (BTM) record of it (an agent "
            "in /Library/LaunchAgents has one per user); disabled is launchd's override (launchctl disable/enable) "
            "where there is one, else the plist's Disabled key; btm_state is what Login Items & Extensions shows "
            "(enabled or disabled, allowed or not, notified or not); last_used is BTM's own last-used time (taken "
            "as when it last saw the job run); "
            "BTM records with no plist here are listed as background items (login items, apps, and jobs whose plist "
            "was removed)")
        if skipped:
            result.notes.append(f"{skipped} Apple job(s) in /System/Library not listed (on the sealed system volume; "
                                "--all lists them)")
        if scheduled:
            result.notes.append("cron jobs, at jobs and periodic scripts follow the launchd rows: a cron job's "
                                "schedule is its time fields, an at job's the one time it runs (UTC), a periodic "
                                "script's daily, weekly or monthly; an at job's disabled says whether atrun, which "
                                "runs them, is enabled; a cron or at allow or deny row is a user its file names")
        if not jobs and not btm and not scheduled:
            result.notes.append("no launchd jobs, background items, cron jobs or at jobs found (open the Data volume, "
                                "or macOS as it boots)")
        result.notes.extend(notes)
        result.notes.extend(cli._printable(n) for n in scheduled_notes)

    def printable(result):
        for row in rows(result):
            yield {k: cli._printable(v) if isinstance(v, str) else v for k, v in row.items()}

    return _simple_result("persistence", PERSISTENCE_COLUMNS, printable)


def _cell_text(value):
    return None if value is None else str(value).lower() if isinstance(value, bool) else value


FSEVENTS_COLUMNS = ["event_id", "path", "flags", "kind", "node", "rename_pair", "previous_page_written",
                    "page_written", "page_file", "flags_hex", "version"]


def run_fsevents(session, opts, log) -> Result:
    """macOS FSEvents (fsevents.py): every record of the volume's /.fseventsd page files, in event ID order, each
    dated by the page files around it."""
    from . import files, fsevents

    index = session.index
    folder = (getattr(opts, "path", None) or fsevents.FOLDER).rstrip("/") or "/"
    grep = (getattr(opts, "grep", None) or "").lower()
    wanted = set(getattr(opts, "flags", None) or [])
    unknown = wanted - set(fsevents.FLAG_NAMES)
    if unknown:
        raise ValueError(f"no such flag: {', '.join(sorted(unknown))} (flags: {', '.join(fsevents.FLAG_NAMES)})")
    pages = sorted((r for r in index.db.execute(
        "SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND parent_path = ?"
        + (" COLLATE NOCASE" if session.case_insensitive else ""), (folder,)) if fsevents.NAME.match(r["name"])),
        key=lambda r: int(r["name"], 16))
    none_here = (f"no FSEvents page files in {folder} (each volume macOS mounts keeps its own: open the Data volume "
                 "for the user's files, or an external drive's volume)")
    # said as the run starts, in its first progress message, not only in the result's notes (the MCP server's
    # round r1203: agents ran it to learn the volume had none)
    log(none_here if not pages else f"reading {len(pages)} FSEvents page file(s) in {folder}")

    def rows(result):
        counts: Counter = Counter()
        if not pages:
            result.notes.append(none_here)
        notes, found = [], []
        before = None
        for row in pages:
            told: list = []
            try:
                if (row["size"] or 0) > fsevents.MAX_FILE:
                    raise ValueError(f"{row['size']} bytes, larger than {fsevents.MAX_FILE}")
                data = fsevents.decompress(b"".join(files.stream(session.volume, session.disk, row)), told)
                for r in fsevents.records(data, told):
                    counts[r["version"]] += 1
                    found.append({**r, "page_file": row["name"], "after": before, "written": row["mtime"]})
            except Exception as exc:
                told.append(f"not read: {str(exc)[:200]}")
            notes.extend(f"{cli._printable(row['path'])}: {cli._printable(t)}" for t in told)
            before = row["mtime"]
        found.sort(key=lambda r: r["event_id"])
        pairs = fsevents.renames(found)
        by_id = {r["event_id"]: r for r in found} if pairs else {}
        shown = 0
        for r in found:
            path = cli._printable(fsevents.path_text(r["path"]))
            names = fsevents.flag_names(r["flags"])
            if grep and grep not in path.lower() or wanted and not wanted.intersection(names):
                continue
            shown += 1
            pair = pairs.get(r["event_id"])
            yield {"event_id": r["event_id"], "path": path, "flags": ", ".join(names),
                   "kind": fsevents.kind(r["flags"]), "node": r["node"],
                   "rename_pair": cli._printable(fsevents.path_text(by_id[pair]["path"])) if pair else None,
                   "previous_page_written": _ns_text(r["after"]), "page_written": _ns_text(r["written"]),
                   "page_file": r["page_file"], "flags_hex": f"{r['flags']:08x}", "version": r["version"]}
        uuid = next((r for r in index.lookup_all(folder.rstrip("/") + "/fseventsd-uuid",
                                                 case_insensitive=session.case_insensitive)
                     if r["kind"] == "file" and not r["deleted"]), None)
        result.summary.update(page_files=len(pages), records=len(found), shown=shown, renames_paired=len(pairs) // 2,
                              **{f"pages_{v}": counts[v] for v in sorted(counts)})
        if uuid is not None and (uuid["size"] or 0) <= 4096:
            text = b"".join(files.stream(session.volume, session.disk, uuid)).decode("ascii", "replace").strip()
            result.notes.append(f"fseventsd-uuid: {cli._printable(text)} (names the history these event IDs "
                                "belong to)")
        result.notes.append(
            "a record is one path's changes while its page was open, flags ORed together, under the last change's "
            "event ID; FSEvents keeps no times: page_written is when the record's page file was last written (its "
            "modification time: on a macOS 27 VM, every creation that could be checked came before it), "
            "previous_page_written when the page file before it was (changes came after it, or some seconds "
            "before, while that page was being written: up to 15 on the VM); anyone able to write the volume can "
            "change both; paths are relative to this volume's root; rename_pair is the other name of a rename "
            "whose two records are adjacent (in a macOS 27 VM's test, the lower event ID's was the old name)")
        result.notes.extend(notes)

    return _simple_result("fsevents", FSEVENTS_COLUMNS, rows)


TCC_COLUMNS = ["database", "scope", "user", "table", "service", "what", "client", "client_type", "access", "reason",
               "last_modified", "last_reminded", "expired_at", "indirect_object", "requirement", "policy",
               "auth_version", "flags"]


def run_tcc(session, opts, log) -> Result:
    """macOS privacy grants (tcc.py): every TCC.db's grants and expired grants, the machine's and each user's (in
    the home folder, or on macOS 27 in tccd's container, named by its owner's uid), with the client's code
    requirement decoded."""
    from . import browsers, files, tcc

    index = session.index

    def read(row, limit) -> bytes:
        if (row["size"] or 0) > limit:
            raise ValueError(f"{row['size']} bytes, larger than {limit}")
        return b"".join(files.stream(session.volume, session.disk, row))

    def live(path):
        return next((r for r in index.lookup_all(path, case_insensitive=session.case_insensitive)
                     if r["kind"] == "file" and not r["deleted"]), None)

    found = {row["path"]: row for row in _one_copy(index.db.execute(
        "SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND name = 'TCC.db'")) if tcc.is_tcc_db(row["path"])}
    users, notes = {}, []
    folder = index.lookup_all("/private/var/db/dslocal/nodes/Default/users", case_insensitive=session.case_insensitive)
    if folder and folder[0]["kind"] == "dir":
        for row in index.walk(folder[0]["path"]):
            if row["kind"] == "file" and not row["deleted"] and row["name"].endswith(".plist"):
                try:
                    record = tcc.user_record(read(row, 1 << 20))
                except Exception:
                    record = None
                if record:
                    users[record[0]] = record[1]
    log(f"reading {len(found)} TCC database(s)")

    def owner(path) -> tuple[str, str | None]:
        """(scope, user) of a database by where it is."""
        if path in (tcc.SYSTEM_DB, "/System/Volumes/Data" + tcc.SYSTEM_DB):
            return "system", None
        container = tcc.container_of(path.removeprefix("/System/Volumes/Data"))
        if container is not None:
            meta = live(path[:path.index(container) + len(container)] + "/.com.apple.containermanagerd.metadata.plist")
            uid = None
            if meta is not None:
                try:
                    uid = tcc.container_uid(read(meta, 1 << 20))
                except Exception:
                    uid = None
            if uid is None:
                return "user", None
            return "user", users.get(uid, f"uid {uid}") + (f" (uid {uid})" if uid in users else "")
        home = path.removeprefix("/System/Volumes/Data").removesuffix(tcc.SUFFIX).split("/")
        if len(home) == 3 and home[:2] == ["", "Users"]:       # /Users/NAME
            return "user", home[2]
        return "other", None

    def rows(result):
        counts = {"databases": len(found), "grants": 0, "allowed": 0, "denied": 0, "expired": 0}
        for path, row in sorted(found.items()):
            told: list = []
            try:
                wal = live(path + "-wal")
                db = browsers.open_database(read(row, tcc.MAX_DATABASE),
                                            read(wal, tcc.MAX_DATABASE) if wal is not None else None, told)
                scope, user = owner(path)
                grants = list(tcc.read(db, told)) if db is not None else []
            except Exception as exc:
                told.append(f"not read: {str(exc)[:200]}")
                grants = []
            for g in grants:
                counts["grants" if g["table"] == "access" else "expired"] += 1
                counts["allowed"] += g["access"] == "allowed"
                counts["denied"] += g["access"] == "denied"
                yield {**g, "database": path, "scope": scope, "user": user,
                       **{k: _seconds_text(g[k]) for k in ("last_modified", "last_reminded", "expired_at")}}
            notes.extend(f"{cli._printable(path)}: {cli._printable(t)}" for t in told
                         if not t.startswith("write-ahead log applied"))
        result.summary.update(counts)
        result.notes.append("times are UTC; access and reason are TCC's auth_value and auth_reason (reason names as "
                            "public research reads them: Apple does not document them); requirement is the code "
                            "requirement the grant was given to, as csreq prints it; a user's database on macOS 27 is "
                            "in a tccd container, named by its owner's uid")
        if not found:
            result.notes.append("no TCC.db found (macOS keeps them in /Library/Application Support/com.apple.TCC and "
                                "each user's Library, or a tccd container on macOS 27: open the Data volume, or "
                                "macOS as it boots)")
        result.notes.extend(notes)

    return _simple_result("tcc", TCC_COLUMNS, rows)


def _seconds_text(seconds):
    # finite and within datetime's years: int(inf) raised inside tcc's row generator and ended the analysis (D-423);
    # NaN fails both comparisons
    return _ns_text(int(seconds) * 1_000_000_000) if isinstance(seconds, (int, float)) and 0 < seconds < 3e11 \
        else None


SRUM_COLUMNS = ["database", "table", "time", "app", "app_kind", "user", "bytes_sent", "bytes_received", "interface",
                "profile_id", "connected_seconds", "connected_since", "foreground_cycles", "background_cycles",
                "foreground_bytes_read", "foreground_bytes_written", "background_bytes_read",
                "background_bytes_written"]


def run_srum(session, opts, log) -> Result:
    """SRUM (srum.py): per program and user, about hourly, the bytes each sent and received on each network
    interface, its CPU cycles and bytes read and written, and the network connections, from SRUDB.dat."""
    from . import files, srum

    index = session.index
    found, missing = {}, []
    for path in opts.path or [srum.DEFAULT]:
        entries = index.lookup_all(path, case_insensitive=session.case_insensitive)
        if not entries:
            missing.append(path)
            continue
        entry = entries[0]
        if entry["kind"] == "dir":
            for row in index.walk(entry["path"]):
                if row["kind"] == "file" and not row["deleted"] and row["name"].lower() == "srudb.dat":
                    found.setdefault(row["path"], row)
        elif entry["kind"] == "file":
            found.setdefault(entry["path"], entry)
    wanted = [t for t in srum.TABLES if t in (getattr(opts, "tables", None) or srum.TABLES)]
    log(f"reading {len(found)} SRUM database(s)")
    notes: list = []

    def rows(result):
        counts = {t: 0 for t in wanted}
        for path, row in sorted(found.items()):
            told: list = []
            try:
                fh, _, _ = files.open_entry(session.volume, row)
                for item in srum.read(fh, wanted, told):
                    counts[item["table"]] += 1
                    yield {**{c: item.get(c) for c in SRUM_COLUMNS}, "database": path, "time": _ns_text(item["time"]),
                           "connected_since": _ns_text(item["connected_since"])}
            except Exception as exc:
                # a database Windows took out of the shadow copy as it made it is not a damaged or newer index (the
                # cdexp MCP server's round r1109: "no SystemIndex_0A table" on the Data Leakage PC's 1@vss1)
                from .vssexclude import removed_from_snapshot

                why = removed_from_snapshot(session, row)   # beside every other note: none is dropped on it
                told.append(f"not read: {why} (the reader said: {str(exc)[:200]})" if why else
                            f"not read: {str(exc)[:200]}")
            notes.extend(f"{cli._printable(path)}: {cli._printable(t)}" for t in told)
        result.summary.update(databases=len(found), **counts)
        result.notes.append("times are UTC, each a row's hour as SRUM wrote it; an app is a program's path (its volume "
                            "as Windows numbered it, \\Device\\HarddiskVolumeN), a service or a packaged app, #N where "
                            "SRUM's ID table has no name for it; a user is a SID (cdexp accounts names local ones); "
                            "profile_id is a Wi-Fi profile's number (0: none); the connectivity table's app and user "
                            "are not a program's")
        result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)
        result.notes.extend(notes)

    return _simple_result("srum", SRUM_COLUMNS, rows)


TEXT_LOG_COLUMNS = ["file", "line", "time", "time_local", "time_from", "time_after", "time_before", "year_from", "kind",
                    "host",
                    "program", "pid", "address", "user", "request", "status", "size", "referrer", "agent", "message",
                    "repeated", "collapsed", "last_time", "note"]
def _continuation_note(ln) -> str:
    """A continuation line's note: whose time it has, and the interval it was written in."""
    said = f"no time of its own: written after line {ln.continued_from} ({cli._time_full(ln.time_ns)})"
    before = getattr(ln, "before", None)
    if before is None:
        return said + ", no later bound in this file"
    said += f" and before line {before.number} ({cli._time_full(before.time_ns)})"
    if getattr(ln, "after_kind", None) == "apache-error":
        said += (": in an Apache error log a line with no time is either the rest of the entry before it (a PHP "
                 "stack trace) or a CGI script's or child process's own output, written when it ran")
    return said


TEXT_LOG_NAMES = __import__("re").compile(r"(?i)^(?:auth\.log|syslog|messages|secure|kern\.log|mail\.log|mail\.err|"
                                          r"daemon\.log|cron|user\.log|.*access\.log|.*error\.log|access_log|"
                                          r"error_log)(?:[.-]\d+(?:\.gz)?|\.gz|-\d{8}(?:\.gz)?)?$")
TEXT_LOG_FOLDERS = ("/var/log", "/var/log/apache2", "/var/log/httpd", "/var/log/nginx")
MAX_MIRC_LOGS = 10_000          # mIRC log files read with no PATH, at most


def _mirc_log(path: str) -> bool:
    """A file mIRC logs to: a .log in a folder named logs under one named mIRC (any case)."""
    parts = path.lower().split("/")
    return len(parts) >= 3 and parts[-1].endswith(".log") and parts[-2] == "logs" and parts[-3] == "mirc"

MAX_GREP = 500


MAX_MIRC_SESSIONS = 2000      # mIRC sessions summed up in a logs result's summary
MIRC_TOP_SPEAKERS = 10


def run_text_logs(session, opts, log) -> Result:
    """Linux text logs (textlogs.py): syslog-style files and Apache's access and error logs, one row per line, with
    its time in UTC: a syslog line's year from the boots wtmp records (or the file's last-write time) and its zone the
    volume's."""
    import re as _re
    import zoneinfo

    from . import files, linuxlogs, textlogs, timezone

    index = session.index
    after, before = cli._when(getattr(opts, "after", None)), cli._when(getattr(opts, "before", None))
    pattern = getattr(opts, "grep", None)
    if pattern and len(pattern) > MAX_GREP:
        raise SystemExit(f"--grep: at most {MAX_GREP} characters")
    try:
        grep = _re.compile(pattern, _re.IGNORECASE) if pattern else None
    except _re.error as exc:
        raise SystemExit(f"--grep: {exc}")
    found, missing = {}, []
    mirc_capped = [False]
    if getattr(opts, "path", None):
        for path in opts.path:
            entries = index.lookup_all(path, case_insensitive=session.case_insensitive)
            if not entries:
                missing.append(path)
                continue
            entry = entries[0]
            rows_in = index.walk(entry["path"]) if entry["kind"] == "dir" else [entry]
            for row in rows_in:
                if row["kind"] == "file" and not row["deleted"] and (entry["kind"] == "file" or
                                                                     TEXT_LOG_NAMES.match(row["name"]) or
                                                                     _mirc_log(row["path"])):
                    found.setdefault(row["path"], row)
    else:
        for folder in TEXT_LOG_FOLDERS:
            for row in index.children(folder, include_deleted=False):
                if row["kind"] == "file" and TEXT_LOG_NAMES.match(row["name"]):
                    found.setdefault(row["path"], row)
        # mIRC's logs, wherever mIRC keeps them (its program folder on XP, the user's Application Data later)
        # the cap counts mIRC logs only (the commit review of 4c0134b7: other files under the folder used it up)
        mirc_found = 0
        for row in index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND path LIKE ? "
                                    "AND lower(name) LIKE '%.log'", ("%/mirc/logs/%",)):
            if not _mirc_log(row["path"]):
                continue
            if mirc_found >= MAX_MIRC_LOGS:
                mirc_capped[0] = True
                break
            mirc_found += 1
            found.setdefault(row["path"], row)
    notes_set: set = set()
    zone_name = None
    try:
        finding = timezone.unix(session.volume, session.disk, index)
        zone_name = finding.get("name") if finding else None
        zone = zoneinfo.ZoneInfo(zone_name) if zone_name else None
    except Exception:
        zone = None
    boots = []
    for row in index.children("/var/log", include_deleted=False):
        if row["kind"] == "file" and row["name"].lower().startswith("wtmp") and \
                (row["size"] or 0) <= linuxlogs.MAX_LOGIN_FILE:
            try:
                data = textlogs.decompress(b"".join(files.stream(session.volume, session.disk, row)), row["name"])
            except Exception:
                continue
            for rec in linuxlogs.read("utmp", data, []):
                if rec.type == "BOOT_TIME" and rec.time_ns is not None and zone is not None:
                    utc = datetime.datetime.fromtimestamp(rec.time_ns / 1e9, datetime.timezone.utc)
                    boots.append((utc.astimezone(zone).replace(tzinfo=None), cli._time_full(rec.time_ns)))
    log(f"reading {len(found)} text log(s); time zone {zone_name or 'unknown'}; {len(boots)} boot(s) in wtmp")
    counts = {"files": len(found), "lines": 0, "shown": 0, "without_time": 0, "continued": 0}
    problems = []
    record_zone = [...]

    def mirc_utc(lines):
        """mIRC's times are the Windows machine's local clock: put on UTC with the volume's zone of record (its
        registry's, or the examiner's), which a Linux zone (above) is not for a Windows volume."""
        from . import zoneofrecord

        if record_zone[0] is ...:
            try:
                record_zone[0] = session.zone()
            except Exception:
                record_zone[0] = None
        rz = record_zone[0]
        for ln in lines:
            if ln.kind != "mirc" or ln.time_ns is not None or ln.local is None or ln.year is None:
                continue
            month, day, h, m, sec, _ = ln.local
            try:
                naive = datetime.datetime(ln.year, month, day, h, m, sec)
            except ValueError:
                continue
            ln.time_local = naive.isoformat()
            if rz is not None:
                try:            # a crafted year near 1 or 9999 has no UTC (the commit review of 4c0134b7)
                    ln.time_ns = zoneofrecord.wall_to_utc_ns(calendar.timegm(naive.timetuple()) * 1_000_000_000, rz)
                except (OverflowError, ValueError, OSError):
                    ln.time_ns = None
                if ln.time_ns is None:
                    # wall_to_utc_ns gives None there now, not an error (the engineering review's D-207): the note
                    # was set only on an error, and went missing (the Mac's whole CI run at 98245149)
                    ln.note = "its date has no UTC time (outside the years a clock can show)"
        if rz is None:
            notes_set.add("mIRC lines: no zone of record for this volume (set one with `cdexp zone`), so their times "
                          "are left local (time_local), with no UTC time")
            return
        notes_set.add(f"mIRC lines: the machine's local clock, put on UTC with the zone of record {rz.label} "
                      f"({rz.source}); a line's [HH:MM] stamp is to the minute, its date its session's start line's "
                      f"(a day added where the clock passes midnight)")

    sessions: list = []
    sessions_cut = [0]

    MAX_MIRC_NICKS = 50             # nicks listed per log, the most lines first

    def mirc_sessions(path, lines):
        """One summary per mIRC session (the MCP server's round r1218: a per-session IRC summary): its file, start
        and close lines' times, ident (the channel or query), line count, its lines' first and last times and the
        most frequent speakers. From every line of the file, whatever the filters show."""
        current = None
        for ln in lines:
            if ln.kind != "mirc":
                continue
            opened = textlogs.MIRC_SESSION.match(ln.text)
            if opened and opened["what"] == "Start":
                if len(sessions) >= MAX_MIRC_SESSIONS:
                    sessions_cut[0] += 1
                    current = None
                    continue
                current = {"file": path, "start": cli._time_full(ln.time_ns), "start_line": ln.number,
                           "close": None, "ident": None, "lines": 0, "first": None, "last": None,
                           "_speakers": collections.Counter()}
                sessions.append(current)
                continue
            if current is None:
                continue
            if opened:                                  # Session Close
                current["close"] = cli._time_full(ln.time_ns)
                current = None
                continue
            if textlogs.MIRC_IDENT.match(ln.text):
                current["ident"] = ln.fields.get("host")
                continue
            current["lines"] += 1
            when = cli._time_full(ln.time_ns)
            current["first"] = current["first"] or when
            current["last"] = when or current["last"]
            if ln.fields.get("user"):
                current["_speakers"][ln.fields["user"]] += 1

    def rows(result):
        for path, row in sorted(found.items()):
            if (row["size"] or 0) > textlogs.MAX_FILE:
                problems.append(f"{cli._printable(path)}: {row['size']} bytes, larger than {textlogs.MAX_FILE}")
                continue
            try:
                data = textlogs.decompress(b"".join(files.stream(session.volume, session.disk, row)), row["name"])
            except Exception as exc:
                problems.append(f"{cli._printable(path)}: not read: {cli._printable(str(exc))[:200]}")
                continue
            lines = textlogs.parse(data.decode("utf-8", "replace"))
            mtime = row["mtime"]
            mtime_local, basis = None, "the file's last-write time"

            def local_of(ns, what):
                """A file's time on the volume's clock, or None where the evidence's value is out of range: said, never
                an end to the run (the commit security review of 5dfae38a: a forged creation time raised out of it)."""
                from .bounded import local_time

                at, why = local_time(ns, zone)
                if at is None:
                    problems.append(f"{cli._printable(path)}: its {what} is {why}: not used for its lines' years")
                return at
            if mtime is not None:
                mtime_local = local_of(mtime, "last-write time")
            if mtime_local is not None:
                if zone is None:
                    # the year still rests on the file's last write, in UTC (the cdexp MCP server's round r1109: no
                    # zone gave every syslog line a null time, "Oct 5 13:06:38" and all)
                    basis = "the file's last-write time in UTC (the volume's zone is not known)"
                    if any(ln.kind == "syslog" for ln in lines):
                        notes_set.add("the volume's time zone is not known: syslog lines' years rest on the file's "
                                      "last-write time in UTC, which can be a year off for lines within a day of the "
                                      "new year")
                mtime_local = mtime_local.replace(tzinfo=None)
            created_local = None
            if row["btime"] is not None:    # the file's making, ext4's crtime: lines cannot be older than it
                created_local = local_of(row["btime"], "creation time")
                created_local = created_local.replace(tzinfo=None) if created_local is not None else None
            textlogs.assign_years(lines, boots, mtime_local, notes_set, basis, created_local)
            textlogs.resolve(lines, zone, notes_set)
            if any(ln.kind == "mirc" and ln.time_ns is None for ln in lines):
                mirc_utc(lines)
            mirc_sessions(path, lines)
            last = None                 # the last line with a time of its own, in this file
            following: dict[int, object] = {}   # a line's index -> the next line after it with a time of its own
            upcoming = None
            for i in range(len(lines) - 1, -1, -1):
                following[i] = upcoming
                if lines[i].time_ns is not None:
                    upcoming = lines[i]
            for i, ln in enumerate(lines):
                counts["lines"] += 1
                if ln.time_ns is None:
                    counts["without_time"] += 1
                    if ln.kind is None and last is not None:
                        # A line of no known form after one with a time: the rest of that entry (a stack trace,
                        # a wrapped message), so it takes that line's time (the cdexp MCP server's round 31)
                        ln.kind, ln.time_ns, ln.time_local = "continuation", last.time_ns, last.time_local
                        ln.year_from = f"line {last.number}'s time (this line has none of its own)"
                        ln.continued_from = last.number
                        # ... no later than the next line with a time: the interval it was written in (the MCP
                        # server's round r1203: an Apache error log's untimed lines held a CGI script's output written
                        # 80 minutes after the line before)
                        ln.before = following.get(i)
                        ln.after_kind = last.kind
                        counts["continued"] = counts.get("continued", 0) + 1
                else:
                    last = ln
                if grep is not None and not grep.search(ln.text):
                    continue
                if (after is not None or before is not None) and ln.time_ns is None:
                    continue
                if after is not None and ln.time_ns < after or before is not None and ln.time_ns >= before:
                    continue
                counts["shown"] += 1
                f = ln.fields
                if f.get("repeated"):
                    counts["repeated_lines"] = counts.get("repeated_lines", 0) + 1
                    counts["repeated_events"] = counts.get("repeated_events", 0) + f["repeated"]
                # A continuation has no time of its own: it is given none, only the bounds it was written between
                # (the MCP server's round r1216: the line before's time in its time column misdated it). It keeps
                # that time inside, so a time window still finds it
                own = ln.time_ns is not None and ln.kind != "continuation"
                yield {"file": path, "line": ln.number,
                       "time": cli._time_full(ln.time_ns) if own else None,
                       "time_local": ln.time_local if ln.kind != "continuation" else None,
                       # whose time it is (the cdexp MCP server's round 33)
                       "time_from": None if ln.time_ns is None else "none of its own" if ln.kind == "continuation"
                       else "this line",
                       "time_after": cli._time_full(ln.time_ns) if ln.kind == "continuation" else None,
                       "time_before": cli._time_full(ln.before.time_ns)
                       if ln.kind == "continuation" and getattr(ln, "before", None) is not None else None,
                       "year_from": ln.year_from, "kind": ln.kind,
                       "host": f.get("host"), "program": f.get("program"), "pid": f.get("pid"),
                       "address": f.get("address"), "user": f.get("user"), "request": f.get("request"),
                       "status": f.get("status"), "size": f.get("size"), "referrer": f.get("referrer"),
                       "agent": f.get("agent"),
                       "message": f.get("message") if ln.kind not in (None, "apache-access", "continuation") else
                       (ln.text if ln.kind in (None, "continuation") else None),
                       "repeated": f.get("repeated"), "collapsed": None, "last_time": None,
                       # said in words too, where a reader of the row looks (the cdexp MCP server's round 37)
                       "note": "; ".join(filter(None, [
                           _continuation_note(ln) if ln.kind == "continuation" else None, ln.note])) or None}
        result.summary.update(counts, problems=len(problems))
        if sessions:
            by_log: dict = {}           # file -> every nick seen speaking in it, with its lines
            for s in sessions:
                speakers = s.pop("_speakers")
                s["speakers"] = len(speakers)
                s["top_speakers"] = [f"{nick} ({n})" for nick, n in speakers.most_common(MIRC_TOP_SPEAKERS)]
                by_log.setdefault(s["file"], collections.Counter()).update(speakers)
            result.summary["mirc_sessions"] = sessions
            if by_log:
                # every nick seen speaking, by log (the MCP server's round r1220: mirc.ini's nick "Mr" in the summary,
                # while the logs show "mrevilrulez" and "mrevil" speaking, found only by filtering rows), and the
                # nicks speaking in more than one log: the user's own, most likely, as the one who is in every channel
                # it logged (an inference: two people can share channels)
                result.summary["mirc_nicks_by_log"] = {
                    path: [f"{nick} ({n})" for nick, n in counted.most_common(MAX_MIRC_NICKS)]
                    for path, counted in sorted(by_log.items())}
                logs_of = collections.Counter(nick for counted in by_log.values() for nick in counted)
                across = [f"{nick} ({n} logs)" for nick, n in logs_of.most_common() if n > 1][:MIRC_TOP_SPEAKERS]
                result.summary["mirc_nicks_across_logs"] = across
                if across:
                    result.notes.append(
                        "mirc_nicks_by_log (in the summary): every nick seen speaking, by log; speaking in more than "
                        "one log: " + ", ".join(across) + ". The user's own nick most likely among these, as the one "
                        "in every channel it logged (an inference: two people can share channels); mirc.ini's nick is "
                        "the one set, not necessarily the one used")
            result.notes.append(
                f"mirc_sessions (in the summary): {len(sessions)} mIRC session(s), each with its file, start and close "
                f"(UTC, as the lines' times), ident (the channel or query it logged), its lines and their first and "
                f"last times, and its most frequent speakers (up to {MIRC_TOP_SPEAKERS}), from every line whatever "
                f"the filters show" + (f"; {sessions_cut[0]} more past the first {MAX_MIRC_SESSIONS} not summed up"
                                       if sessions_cut[0] else ""))
        result.notes.append(f"{counts['files']} text log(s), {counts['lines']} line(s), {counts['shown']} shown; "
                            f"time is UTC, time_local as the line has it (syslog lines: with the year worked out, "
                            f"in the volume's zone, {zone_name or 'unknown'}); year_from says what the year rests on")
        if counts.get("continued"):
            result.notes.append(f"{counts['continued']} line(s) with no time of their own (the rest of the entry "
                                f"before, or output written while it ran) have none in time: time_after and "
                                f"time_before give the times they were written between")
        if counts.get("repeated_lines"):
            result.notes.append(f"{counts['repeated_lines']} line(s) shown are syslog's \"last message repeated N "
                                f"times\" (the line before it, whose program and names such a row is given) or "
                                f"\"message repeated N times: "
                                f"[...]\", which stand for {counts['repeated_events']} more of the message inside, "
                                f"written once and not each with its time: repeated gives each one's N, and address "
                                f"and user are the repeated message's. To count events, count such a line as its "
                                f"repeated, and every other line as 1")
        # The identity mIRC was set up with, from each mirc.ini on the volume, when mIRC's logs were read (the MCP
        # server's round r1212: the agent rebuilt the nicknames from the logs' free text)
        if any(_mirc_log(p) for p in found):
            identities = []
            for row in index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND "
                                        "lower(name) = 'mirc.ini' ORDER BY path LIMIT 20"):
                try:
                    ident = textlogs.mirc_ini(_read_capped(session, row, textlogs.MAX_MIRC_INI).decode("cp1252",
                                                                                                       "replace"))
                except Exception as exc:
                    problems.append(f"{cli._printable(row['path'])}: not read: {cli._printable(str(exc))[:200]}")
                    continue
                if ident:
                    identities.append({"client": "mIRC", "file": row["path"], **ident})
            result.summary["chat_identities"] = identities
            for ident in identities:
                result.notes.append(
                    f"mIRC set up in {cli._printable(ident['file'])}: nick {cli._printable(ident.get('nick') or '-')}"
                    f", alternate {cli._printable(ident.get('alternate_nick') or '-')}, full name "
                    f"{cli._printable(ident.get('full_name') or '-')}, email {cli._printable(ident.get('email') or '-')}"
                    f", server {cli._printable(ident.get('server') or ident.get('server_line') or '-')}"
                    + (f" ({cli._printable(ident['network'])})" if ident.get("network") else "")
                    + " (summary.chat_identities; the logs' own lines say which nick each session used)")
        if mirc_capped[0]:
            result.notes.append(f"mIRC logs: the first {MAX_MIRC_LOGS} found were read and the rest were not: give a "
                                f"mIRC/logs folder as PATH to read its logs")
        result.notes.extend(sorted(notes_set))
        result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)
        result.notes.extend(problems)

    if getattr(opts, "collapse", False) and getattr(opts, "group", False):
        raise SystemExit("give --collapse (runs of lines one after another) or --group (alike lines anywhere in a "
                         "file), not both")
    return _simple_result("text-logs", TEXT_LOG_COLUMNS,
                          _collapsed(rows) if getattr(opts, "collapse", False) else
                          _grouped(rows) if getattr(opts, "group", False) else rows)


# the client port of a connection ("from 10.0.0.5 port 51234"), the one number --collapse masks when it compares
# two messages: any other number may be evidence (uid=0 against uid=1000, a status, a count), so it is never masked
# (the commit security review of 4b189472: every free-standing number was, after '=' included)
COLLAPSE_NUMBER = __import__("re").compile(r"(?<=\bport )\d{1,5}\b")
MAX_COLLAPSED_PORTS = 50


MAX_TEXT_GROUPS = 100_000      # distinct messages --group keeps; lines past them are given as they are, counted


def _grouped(rows):
    """--group: the lines of one file with the same kind, host, program and message (a connection's port masked, as
    --collapse does) as one row wherever they are in it, in the order each first appears: `collapsed` the lines folded
    in, `last_time` the last one's time, and a note with how many processes (pids) wrote them and the ports folded.
    The MCP server's round r1221: 103 near-identical sshd "maximum authentication attempts" lines, each in a block of
    four with its own pid and port, none of them one after another, so --collapse folded none. Access-log requests
    and continuation lines are rows of their own, as in --collapse."""
    def wrapped(result):
        folded, past, groups_total = [0], [0], [0]
        state = {"file": None, "order": [], "groups": {}, "held": 0, "full": False}

        def flush():
            """One file's rows, in order: each group as its first line with what it folded in. Grouped per file and
            given out at its end, so no more than MAX_TEXT_GROUPS rows of one file are ever held back (the commit
            security review of 7bb51b40: every row of every file was held to the end)."""
            for item in state["order"]:
                if item[0] == "row":
                    yield item[1]
                    continue
                held = state["groups"][item]
                row = held["row"]
                if row["collapsed"]:
                    said = [f"{1 + row['collapsed']} lines alike in this file, wherever they are"]
                    if len(held["pids"]) > 1:
                        said.append(f"written by {len(held['pids'])}{'+' if held['pids_more'] else ''} processes "
                                    f"(pids)")
                    ports = list(held["ports"])
                    if len(ports) > 1:
                        said.append("their ports: " + ", ".join(ports)
                                    + (f" and {held['ports_more']} more" if held["ports_more"] else ""))
                    row["note"] = "; ".join(filter(None, [row.get("note"), "; ".join(said)]))
                    row["pid"] = None if len(held["pids"]) > 1 else row.get("pid")
                yield row
            state.update(order=[], groups={}, held=0, full=False)

        for row in rows(result):
            if row["file"] != state["file"]:
                yield from flush()
                state["file"] = row["file"]
            message = row["message"]
            groupable = row["kind"] not in (None, "continuation", "apache-access") and isinstance(message, str) \
                and not row["repeated"]
            key = (row["kind"], row["host"], row["program"], COLLAPSE_NUMBER.sub("#", message)) if groupable else None
            held = state["groups"].get(key) if groupable else None
            # the cap on every row that would be held back, groupable or not (the commit security review of 3101bbfe:
            # rows of no group were held with no check)
            if not state["full"] and held is None and state["held"] >= MAX_TEXT_GROUPS:
                yield from flush()          # what is held so far, then the rest of the file as it comes
                state["file"], state["full"] = row["file"], True
            if state["full"]:
                past[0] += 1
                yield row                   # past this file's cap: given as it comes, nothing held back
                continue
            if not groupable:
                state["order"].append(("row", row))
                state["held"] += 1
                continue
            if held is None:
                state["groups"][key] = held = {"row": dict(row), "pids": set(), "pids_more": False, "ports": {},
                                               "ports_more": 0}
                state["order"].append(key)
                state["held"] += 1
                groups_total[0] += 1
            else:
                held["row"]["collapsed"] = (held["row"]["collapsed"] or 0) + 1
                held["row"]["last_time"] = row["time"]
                folded[0] += 1
            if row.get("pid") is not None:
                if len(held["pids"]) < MAX_COLLAPSED_PORTS + 1:
                    held["pids"].add(row["pid"])
                elif row["pid"] not in held["pids"]:
                    held["pids_more"] = True
            for port in COLLAPSE_NUMBER.findall(message):     # distinct ports, capped by their count, the rest counted
                if port in held["ports"]:
                    continue
                if len(held["ports"]) < MAX_COLLAPSED_PORTS:
                    held["ports"][port] = None
                else:
                    held["ports_more"] += 1
        yield from flush()
        result.summary["grouped_lines"] = folded[0]
        result.summary["groups"] = groups_total[0]
        result.notes.append(f"--group: {folded[0]} line(s) folded into the first line alike in their file (the same "
                            f"kind, host, program and message, a connection's port aside), wherever they are: "
                            f"collapsed counts them, last_time is the last; pid is empty where several processes "
                            f"wrote them, the note says how many")
        if past[0]:
            result.summary["grouped_past_cap"] = past[0]
            result.notes.append(f"--group: {past[0]} line(s) given as they are, past the first {MAX_TEXT_GROUPS} rows "
                                f"a file holds back (summary.grouped_past_cap)")
    return wrapped


def _collapsed(rows):
    """--collapse: consecutive lines of one file with the same host, program and message (a service's message
    logged over and over) as one row, `collapsed` the lines folded into it and `last_time` the last one's time (the
    MCP server's round r1203). Access-log lines are never collapsed: each is a request of its own; nor are lines
    with no form of their own. Every folded line is counted (collapsed_lines). Messages that differ only in a
    connection's port ("port 51234": sshd's, the MCP server's round r1214) fold too; such a row's note lists every
    port folded, so no value is lost. A syslog "message repeated N times" line (rsyslog's, holding the message, or
    sysklogd's "last message repeated N times") folds into the row it repeats: `repeated` adds its N, `collapsed`
    counts it as a line, and the row's note says how many such lines it took, so the events it stands for are
    1 + collapsed - those lines + repeated (the MCP server's round r1215: 216 rows stood for 1,064 events)."""
    import re as _re

    from .textlogs import REPEATED

    # what parse() leaves in a repeat line's message: rsyslog's whole "message repeated N times: [MSG]", and
    # sysklogd's "last message repeated N times" with " [the line before, of HOST: ...]" after it (the engineering
    # review's D-436: matched against the bare forms, neither ever folded)
    # sysklogd's form names the line it repeats only through the note parse() adds (its message, cut at 300
    # characters): it folds only into a row with that message, never into whatever row is held when a filter
    # (--grep, --after) left the line it repeats out (the commit security review of c24ae209)
    last_repeated = _re.compile(r"^last message repeated \d{1,9} times? \[the line before, of [^:\]]*: (?P<msg>.*)\]$",
                                _re.S)

    def repeated_message(message):
        found = REPEATED.match(message) if isinstance(message, str) else None
        return found["inner"] if found else message

    def repeats_held(message, held_message) -> bool:
        found = last_repeated.match(message.strip()) if isinstance(message, str) else None
        return found is not None and isinstance(held_message, str) and held_message[:300] == found["msg"]

    def wrapped(result):
        held, folded, numbered, repeats = None, 0, [0], [0]

        def done(row):
            row.pop("_was_repeat", None)
            took = row.pop("_repeat_lines", 0)
            if took:
                row["note"] = "; ".join(filter(None, [row.get("note"), (
                    f"{took} \"message repeated\" line(s) folded in: repeated is the more events they stood for; the "
                    f"row stands for {1 + row['collapsed'] - took + row['repeated']} event(s)")]))
            ports = row.pop("_ports", None)
            if ports:
                distinct = list(dict.fromkeys(ports))
                row["note"] = "; ".join(filter(None, [row.get("note"), "folded lines differ in their port alone; "
                                                       f"the ports, in order: {', '.join(distinct[:MAX_COLLAPSED_PORTS])}"
                                                       + (f" and {len(distinct) - MAX_COLLAPSED_PORTS} more"
                                                          if len(distinct) > MAX_COLLAPSED_PORTS else "")]))
            return row
        for row in rows(result):
            alike = held is not None and row["kind"] not in (None, "continuation", "apache-access") and all(
                row[k] == held[k] for k in ("file", "kind", "host", "program"))
            if alike and row["repeated"] and not held["_was_repeat"] and (
                    repeated_message(row["message"]) == held["message"]
                    or repeats_held(row["message"], held["message"])):
                # N more of the row before: its count joins that row's, never lost
                held["repeated"] = (held["repeated"] or 0) + row["repeated"]
                held["collapsed"] = (held["collapsed"] or 0) + 1
                held["last_time"] = row["time"]
                held["_repeat_lines"] = held.get("_repeat_lines", 0) + 1
                folded += 1
                repeats[0] += 1
                continue
            same = held is not None and row["kind"] not in (None, "continuation", "apache-access") \
                and not row["repeated"] and not held["_was_repeat"] and all(
                    row[k] == held[k] for k in ("file", "kind", "host", "program")) \
                and (row["message"] == held["message"] or (
                    isinstance(row["message"], str) and isinstance(held["message"], str)
                    and COLLAPSE_NUMBER.sub("#", row["message"]) == COLLAPSE_NUMBER.sub("#", held["message"])))
            if same:
                held["collapsed"] = (held["collapsed"] or 0) + 1
                held["last_time"] = row["time"]
                if row["message"] != held["message"] or held.get("_ports"):
                    if not held.get("_ports"):
                        held["_ports"] = COLLAPSE_NUMBER.findall(held["message"])
                    held["_ports"] += COLLAPSE_NUMBER.findall(row["message"])
                    numbered[0] += 1
                folded += 1
                continue
            if held is not None:
                yield done(held)
            held = dict(row, _was_repeat=bool(row["repeated"]))
        if held is not None:
            yield done(held)
        result.summary["collapsed_lines"] = folded
        result.summary["collapsed_numbers_only"] = numbered[0]
        result.summary["collapsed_repeat_lines"] = repeats[0]
        result.notes.append(f"--collapse: {folded} line(s) folded into the row before them (the same host, "
                            "program and message, one after another): collapsed counts them, last_time is the last"
                            + (f"; {numbered[0]} of them differ from it in a connection's port alone (no other "
                               f"number is ever set aside): each such row's note lists the ports"
                               if numbered[0] else "")
                            + (f"; {repeats[0]} of them are \"message repeated N times\" lines, whose N joins the row's "
                               f"repeated" if repeats[0] else ""))
    return wrapped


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


def run_burns(session, opts, log) -> Result:
    """Disc burns that left staging files: the DAT#####.tmp, FIL#####.tmp and POST#####.tmp files (one number for a
    FIL/POST pair) a burn writes and deletes, from the change journal, grouped into burns by time, with the cdrom
    driver's events (133, and 113) from System.evtx at the same time (the cdexp MCP server's round 17). The burn type
    is not inferred from them: on the CFReDS Data Leakage PC they are the four burns NIST's key calls mastered ("with
    a CD/DVD player"), but whether a Live File System ("like a USB flash drive") write leaves such files has not been
    tested, so it is said neither way."""
    import datetime as _dt
    import types as _types

    from .gui.analysis import KINDS

    def seconds(text):
        if not text:
            return None
        try:
            return _dt.datetime.fromisoformat(text[:19]).replace(tzinfo=_dt.timezone.utc).timestamp()
        except ValueError:
            return None

    result = Result("burns", [(c, c.replace("_", " ")) for c in BURN_COLUMNS], [], {})
    notes, staged = [], {}
    log("reading the change journal for burn staging files")
    try:
        journal_opts = _types.SimpleNamespace(**{**KINDS["journal"][1], "name": ["DAT?????.tmp", "FIL?????.tmp",
                                                                                 "POST?????.tmp"]})
        for row in run_journal(session, journal_opts, lambda m: None).rows:
            if not BURN_STAGING.match(row["name"] or ""):
                continue
            when = seconds(row["time"])
            got = staged.setdefault((row["file"], row["name"]), {"name": row["name"], "path": row["path"],
                                                                 "first": when, "last": when, "deleted": False})
            if when is not None:
                got["first"] = min(t for t in (got["first"], when) if t is not None)
                got["last"] = max(t for t in (got["last"], when) if t is not None)
            got["deleted"] |= "FILE_DELETE" in row["reasons"]
    except SystemExit as exc:
        notes.append(f"no change journal read ({exc}): staging files not looked for")
    burns = []
    for item in sorted(staged.values(), key=lambda i: i["first"] or 0):
        if burns and item["first"] is not None and burns[-1]["ended"] is not None and \
                item["first"] <= burns[-1]["ended"] + BURN_GAP_SECONDS:
            burns[-1]["files"].append(item)
            burns[-1]["ended"] = max(burns[-1]["ended"], item["last"] or item["first"])
        else:
            burns.append({"started": item["first"], "ended": item["last"] or item["first"], "files": [item],
                          "events": []})
    log("reading the change journal for files deleted from the Burn folders")
    queued = []                     # (time, name, folder) of files deleted from a Burn folder during a burn
    dropped = 0

    def in_a_burn(when) -> bool:
        return when is not None and any(b["started"] is not None and b["started"] - BURN_GAP_SECONDS <= when
                                        <= (b["ended"] or b["started"]) + BURN_GAP_SECONDS for b in burns)
    # When each file in a Burn folder was created there, and which were moved from it to the Recycle Bin (a rename
    # into $Recycle.Bin): a name burned after a copy of it was binned is a second copy, staged again (the MCP server's
    # round r1218: burn 4's 20:43:20 against the Recycle Bin's 19:51:47 for the same names, left unexplained)
    created: dict = {}              # file -> time of its FILE_CREATE in a Burn folder
    leaving: dict = {}              # file -> (time, name in the Burn folder) of its last rename away from a name there
    binned: list = []               # (time, name in the Burn folder, file) moved to the Recycle Bin
    # each item at a Burn folder's top: its name there (renames followed), when it came, and when and how it left,
    # for what the folder held as each burn began: staged items a user recycled after the burn are never "deleted
    # during it" (the MCP server's round r1220: burn 1's five folders, recycled at 19:51:47, two minutes after it)
    tops: dict = {}                 # file -> its stays there: [{"name", "came", "left", "how", "folder"}], oldest first
    stays_dropped = [0]
    stays_kept = [0]                # a running count: a sum over every stay on each arrival was quadratic
    last_start = max((b["started"] for b in burns if b["started"] is not None), default=None)
    try:
        journal_opts = _types.SimpleNamespace(**KINDS["journal"][1])
        for row in run_journal(session, journal_opts, lambda m: None).rows if burns else ():
            path, reasons = row.get("path") or "", row.get("reasons") or []
            found = BURN_QUEUE.search(path)
            if row.get("time") and row.get("file"):     # one with neither says nothing of when or which
                if found and "FILE_CREATE" in reasons and row["file"] not in created:
                    created[row["file"]] = row["time"]
                top = found and "/" not in found.group(1)
                stays = tops.get(row["file"])
                held = stays[-1] if stays else None
                # made there, or moved in (a rename whose new name is there: how Explorer stages a file it moves); a
                # file that left and came back opens a new stay (the commit security review: tracking stopped at its
                # first leaving). Only an arrival before the last burn began can be in a burn's folder
                arrived = top and ("FILE_CREATE" in reasons or "RENAME_NEW_NAME" in reasons) and \
                    (held is None or held["left"] is not None)
                when_came = seconds(row["time"])
                if arrived and last_start is not None and when_came is not None and when_came <= last_start:
                    if stays_kept[0] >= MAX_BURN_QUEUED:
                        stays_dropped[0] += 1           # counted and said, never dropped in silence
                    else:
                        stays_kept[0] += 1
                        tops.setdefault(row["file"], []).append(
                            {"name": found.group(1), "came": row["time"], "left": None, "how": None,
                             "folder": bool(row.get("_directory"))})
                elif held is not None and held["left"] is None:
                    if top and "RENAME_NEW_NAME" in reasons:
                        held["name"] = found.group(1)           # renamed within the folder (design -> de)
                    elif "RENAME_NEW_NAME" in reasons and not found:
                        held["left"], held["how"] = row["time"], (
                            "recycled" if "/$recycle.bin/" in path.lower() else "moved out")
                    elif found and "FILE_DELETE" in reasons:
                        held["left"], held["how"] = row["time"], "deleted"
                if found and "RENAME_OLD_NAME" in reasons:
                    leaving[row["file"]] = (row["time"], found.group(1))
                elif "RENAME_NEW_NAME" in reasons and "/$recycle.bin/" in path.lower() and row["file"] in leaving:
                    when_left, name_left = leaving.pop(row["file"])
                    binned.append((when_left, name_left, row["file"]))
            if not found or "FILE_DELETE" not in reasons:
                continue
            when = seconds(row["time"])
            if not in_a_burn(when):     # only deletions near a burn are kept, so others cannot crowd them out
                continue
            if len(queued) >= MAX_BURN_QUEUED:
                dropped += 1            # counted and said, never dropped in silence
                continue
            queued.append((when, found.group(1), row["path"][:found.start(1) - 1],
                           {"name": found.group(1), "deleted": row["time"], "file": row["file"],
                            "folder": bool(row.get("_directory"))}))
    except SystemExit:
        pass                        # said once, by the staging files' pass
    for _when, name, _folder, detail in queued:
        detail["staged"] = created.get(detail["file"])
        before = [b for b in binned if b[1] == name and b[2] != detail["file"]
                  and (detail["staged"] is None or b[0] <= detail["staged"])]
        if before:
            when_binned, _, file_binned = max(before)
            detail["earlier_copy_binned"] = {"at": when_binned, "file": file_binned}
    if dropped:
        notes.append(f"{dropped} more deletion(s) from the Burn folders during burns past the first "
                     f"{MAX_BURN_QUEUED}: not in queued_files")
    log("reading System.evtx for the cdrom driver's events")
    events = []
    try:
        evtx_opts = _types.SimpleNamespace(**{**KINDS["evtx"][1], "path": ["/Windows/System32/winevt/Logs/System.evtx"],
                                              "ids": ["133", "113"], "providers": ["cdrom"]})
        events = [r for r in run_evtx(session, evtx_opts, lambda m: None).rows]
    except SystemExit as exc:
        notes.append(f"System.evtx not read ({exc}): no drive events")
    loose = []
    for event in events:
        when = seconds(event["time_created"])
        home = next((b for b in burns if when is not None and b["started"] is not None
                     and b["started"] - BURN_GAP_SECONDS <= when <= b["ended"] + BURN_GAP_SECONDS), None)
        (home["events"] if home else loose).append(event)

    def stamp(value):
        return _dt.datetime.fromtimestamp(value, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if value else None

    def at_start(b) -> str | None:
        """What the Burn folder held as the burn began (at its top: a folder counts once), each with when and how it
        left: deleted (as Windows clears what it wrote), recycled or moved out by someone, or still there."""
        if b["started"] is None:
            return None
        held = []
        for item in (stay for stays in tops.values() for stay in stays):
            came, left = seconds(item["came"]), seconds(item["left"])
            if came is None or came > b["started"] or (left is not None and left < b["started"]):
                continue
            gone = f"{item['how']} {item['left'][:19]}Z" if item["left"] else "still there, or gone with no record"
            held.append((item["came"], f"{item['name']}{'/' if item['folder'] else ''} ({gone})"))
        held.sort()
        shown = [text for _, text in held[:MAX_BURN_AT_START]]
        return (" | ".join(shown) + (f" | and {len(held) - MAX_BURN_AT_START} more" if len(held) > MAX_BURN_AT_START
                                    else "")) if shown else None

    def rows():
        for n, b in enumerate(burns, 1):
            names = [f["name"] for f in b["files"]]
            numbers = sorted({m.group(2) for f in b["files"] if (m := BURN_STAGING.match(f["name"]))
                              and m.group(1).upper() in ("FIL", "POST")})
            folders = sorted({f["path"].rsplit("/", 1)[0] for f in b["files"]})
            mastered = any(n_.upper().startswith("FIL") for n_ in names) and \
                any(n_.upper().startswith("POST") for n_ in names)
            note = [] if mastered else ["no FIL/POST pair among its staging files"]
            if b["files"] and all(f["deleted"] for f in b["files"]):
                note.append("every staging file deleted by its end")
            # files deleted from a Burn folder while the burn ran (or within the gap of it): what Windows removes
            # once written, so likely what this burn wrote (the MCP server's round r1203: the staged files named)
            near = [(name, detail) for when, name, folder, detail in queued if when is not None and b["started"] is not None
                    and b["started"] - BURN_GAP_SECONDS <= when <= (b["ended"] or b["started"]) + BURN_GAP_SECONDS]
            yield {"session": n, "started": stamp(b["started"]), "ended": stamp(b["ended"]),
                   "staging_files": " ".join(names), "folder": " | ".join(folders),
                   "burn_numbers": " ".join(numbers) or None,
                   "queued_files": " | ".join(name for name, _ in near) or None,
                   # each one's deletion record: its time and file (MFT segment and sequence), and whether it was a
                   # folder, so a name used again tells which file it was (the MCP server's round r1204, ask 2: burn 4's
                   # folders read as ones recycled 50 minutes earlier, which were other files of the same names)
                   "queued_detail": json.dumps([detail for _, detail in near], ensure_ascii=False) if near else None,
                   "in_folder_at_start": at_start(b),
                   "drive_events": " | ".join(f"{e['time_created']} event {e['event_id']} (record {e['record']})"
                                              for e in b["events"]) or None,
                   "note": "; ".join(note) or None}
        for e in loose:
            yield {"session": None, "started": e["time_created"], "ended": None, "staging_files": None,
                   "folder": None, "burn_numbers": None, "queued_files": None, "queued_detail": None,
                   "in_folder_at_start": None,
                   "drive_events": f"{e['time_created']} event {e['event_id']} (record {e['record']})",
                   "note": "a cdrom event with no staging files near it: a burn the journal no longer holds, or "
                           "another program's exclusive use of the drive"}
        result.summary.update(burns=len(burns), drive_events=len(events), events_without_staging=len(loose),
                              staging_files=len(staged), **({"queued_dropped": dropped} if dropped else {}),
                              **({"in_folder_dropped": stays_dropped[0]} if stays_dropped[0] else {}))
        if stays_dropped[0]:
            result.notes.append(f"{stays_dropped[0]} arrival(s) in a Burn folder past the first {MAX_BURN_QUEUED} not "
                                f"followed: in_folder_at_start can miss them (summary.in_folder_dropped)")
        result.notes.append(f"{len(burns)} likely burn(s): {len(staged)} staging file(s) in the change journal, "
                            f"grouped by their names and times (an inference, not a record of a burn); "
                            f"{len(events)} cdrom event(s) (133, 113) in System.evtx, {len(loose)} with no staging "
                            f"files near them. Event 133 is the drive taken for exclusive use; evtx's decoded column "
                            f"names the caller that asked (\"Windows\" suggests Windows' own burning: an inference). "
                            f"Times are UTC. The burn type is not inferred: these are burns that left staging files; "
                            f"whether a Live File System ('like a USB flash drive') write leaves them is not tested, "
                            f"and udf-history reads such a disc itself. queued_files: files deleted from a "
                            f"user's Burn folder ('Files Ready to Be Written to the Disc') during the burn or within "
                            f"{BURN_GAP_SECONDS} s of it, which Windows removes once written: likely what it "
                            f"wrote, an inference by time. queued_detail gives each one's file (MFT record), when "
                            f"that file was created in the Burn folder (staged, when the journal still holds it), "
                            f"and earlier_copy_binned when another file of the same name had been moved from the "
                            f"Burn folder to the Recycle Bin before it was staged: a second copy, staged again, so "
                            f"the Recycle Bin's time for that name is the first copy's")
        result.notes.extend(notes)

    result.rows = rows()
    result.renderers = {"csv": lambda rows, _s: (_csv_line(r) for r in [BURN_COLUMNS] + [
        [x[c] if x[c] is not None else "" for c in BURN_COLUMNS] for x in rows]), "json": _jsonl}
    return result


def _remote_login(rec) -> bool:
    """A login record from another machine: an address, or a host that is not a local X display (":0"); a boot's or
    run level's host field holds the kernel's release, not a host."""
    if rec.type in ("BOOT_TIME", "RUN_LVL", "NEW_TIME", "OLD_TIME"):
        return False
    host = (rec.host or "").strip()
    return bool(rec.address) or bool(host) and not host.startswith(":")


def run_logins(session, opts, log) -> Result:
    """Linux login records (linuxlogs.py): utmp, wtmp and btmp records (logins, logouts, boots, failed logins), and
    lastlog and lastlog2 (each account's last login), from the files named or the usual places."""
    import gzip

    from . import files, linuxlogs

    index = session.index
    found, missing = {}, []

    def add(row):
        if row["kind"] == "file" and not row["deleted"]:
            name = row["name"][:-3] if row["name"].lower().endswith(".gz") else row["name"]
            kind = linuxlogs.kind_of(name)
            if kind:
                found.setdefault(row["path"], (row, kind))

    if opts.path:
        for path in opts.path:
            entries = index.lookup_all(path, case_insensitive=session.case_insensitive)
            if not entries:
                missing.append(path)
                continue
            entry = entries[0]
            if entry["kind"] == "dir":
                for row in index.children(entry["path"], include_deleted=False):
                    add(row)
            elif entry["kind"] == "file":
                name = entry["name"][:-3] if entry["name"].lower().endswith(".gz") else entry["name"]
                found.setdefault(entry["path"], (entry, linuxlogs.kind_of(name) or "utmp"))
    else:
        for folder in LOGIN_FOLDERS:
            for row in index.children(folder, include_deleted=False):
                if row["name"].lower().startswith(("wtmp", "btmp")):
                    add(row)
        for path in LOGIN_DEFAULT:
            row = index.lookup(path)
            if row is not None:
                add(row)
    log(f"reading {len(found)} login record file(s)")
    problems, counts = [], {"files": len(found), "records": 0, "uid_from_passwd": 0, "user_from_passwd": 0}
    uids: dict | None = None
    names: dict = {}

    def passwd():
        """/etc/passwd's accounts, read once: {user name: uid}, and `names` {uid: user name}."""
        nonlocal uids
        if uids is None:
            from . import linuxusers

            try:
                by_uid, _ = linuxusers.names(session.volume, session.disk, index)
            except Exception:
                by_uid = {}
            uids = {}
            for number, name in by_uid.items():
                uids.setdefault(name, number)
                names.setdefault(number, name)
        return uids

    def uid_of(user):
        """A record with no uid of its own (utmp, wtmp, btmp): the uid /etc/passwd gives its user name, if one."""
        return passwd().get(user) if user else None

    def user_of(uid):
        """A lastlog record, which holds a uid and no name: the name /etc/passwd gives that uid, if one."""
        passwd()
        return names.get(uid)

    remote = bool(getattr(opts, "remote", False))
    failed: dict = {}       # (user, host) -> [attempts, first ns, last ns], from btmp
    succeeded: dict = {}    # (user, host) -> [logins, first ns, last ns], from wtmp's sessions (USER_PROCESS)

    def rows():
        for path, (row, kind) in sorted(found.items()):
            if (row["size"] or 0) > linuxlogs.MAX_LOGIN_FILE:
                problems.append(f"{cli._printable(path)}: {row['size']} bytes, larger than "
                                f"{linuxlogs.MAX_LOGIN_FILE}; not read")
                continue
            try:
                data = b"".join(files.stream(session.volume, session.disk, row))
                if path.lower().endswith(".gz"):
                    with gzip.GzipFile(fileobj=io.BytesIO(data)) as fh:
                        data = fh.read(linuxlogs.MAX_LOGIN_FILE + 1)
                    if len(data) > linuxlogs.MAX_LOGIN_FILE:
                        raise ValueError(f"more than {linuxlogs.MAX_LOGIN_FILE} bytes uncompressed")
            except Exception as exc:
                problems.append(f"{cli._printable(path)}: not read: {cli._printable(str(exc))[:200]}")
                continue
            told = []
            failing = kind == "btmp" or path.lower().rsplit("/", 1)[-1].startswith("btmp")
            for rec in linuxlogs.read(kind, data, told):
                counts["records"] += 1
                where = rec.host or rec.address or (f"{rec.line} (local)" if rec.line else None)
                # each user's logins by where from, as btmp's failures are (the MCP server's round r1217: a summary
                # of successful logins per address); wtmp alone, as utmp holds the sessions open now again
                is_wtmp = kind == "wtmp" or path.lower().rsplit("/", 1)[-1].startswith("wtmp")
                if not failing and is_wtmp and rec.type == "USER_PROCESS" and (
                        len(succeeded) < MAX_FAILED_PAIRS or (rec.user, where) in succeeded):
                    got = succeeded.setdefault((rec.user, where), [0, rec.time_ns, rec.time_ns])
                    got[0] += 1
                    if rec.time_ns is not None:
                        got[1] = min(t for t in (got[1], rec.time_ns) if t is not None)
                        got[2] = max(t for t in (got[2], rec.time_ns) if t is not None)
                if failing and (len(failed) < MAX_FAILED_PAIRS or (rec.user, where) in failed):
                    if failing:
                        key = (rec.user, where)
                        got = failed.setdefault(key, [0, rec.time_ns, rec.time_ns])
                        got[0] += 1
                        if rec.time_ns is not None:
                            got[1] = min(t for t in (got[1], rec.time_ns) if t is not None)
                            got[2] = max(t for t in (got[2], rec.time_ns) if t is not None)
                uid = rec.uid
                if uid is None and rec.user and rec.type in ("USER_PROCESS", "LOGIN_PROCESS", "DEAD_PROCESS"):
                    uid = uid_of(rec.user)
                    counts["uid_from_passwd"] += uid is not None
                user = rec.user
                if user is None and rec.type == "LASTLOG" and uid is not None:
                    user = user_of(uid)
                    counts["user_from_passwd"] += user is not None
                # --remote: only records naming a remote host or address (the MCP server's round r1218: 2016's tty
                # records buried 2019's SSH sessions); a boot's host is its kernel and ":0" a local display, neither
                # remote. The summaries above still count every record
                if remote and not _remote_login(rec):
                    counts["local_left_out"] = counts.get("local_left_out", 0) + 1
                    continue
                yield {"file": path, "record": rec.record, "type": rec.type,
                       "event": "failed login" if failing else LOGIN_EVENTS.get(rec.type),
                       "time": cli._time_full(rec.time_ns) if rec.time_ns is not None else None, "user": user,
                       "uid": uid, "line": rec.line, "host": rec.host, "address": rec.address, "id": rec.id,
                       "pid": rec.pid, "session": rec.session, "exit": rec.exit, "service": rec.service,
                       "note": rec.note}
            problems.extend(f"{cli._printable(path)}: {cli._printable(t)}" for t in told)
        result.summary.update(counts, problems=len(problems))
        if remote:
            result.notes.append(f"--remote: {counts.get('local_left_out', 0)} record(s) with no remote host or address "
                                f"left out (local lines, boots, run levels); the summaries count every record")
        if failed:
            # btmp's failed logins per user and host (the cdexp MCP server's round 32)
            ranked = sorted(failed.items(), key=lambda kv: -kv[1][0])
            result.summary["failed_logins"] = [
                {"user": u, "from": h, "attempts": n, "first": cli._time_full(a) if a is not None else None,
                 "last": cli._time_full(b) if b is not None else None} for (u, h), (n, a, b) in ranked[:50]]
            result.notes.append(f"btmp: {sum(v[0] for v in failed.values())} failed login(s), {len(failed)} user and "
                                f"host pair(s); the most: " + "; ".join(
                                    f"{cli._printable(u or '?')} from {cli._printable(h or '?')} x{n}"
                                    for (u, h), (n, _, _) in ranked[:10])
                                + " (summary.failed_logins: the first 50, with their first and last times)")
        if succeeded:
            ranked = sorted(succeeded.items(), key=lambda kv: -kv[1][0])
            result.summary["logins_from"] = [
                {"user": u, "from": h, "logins": n, "first": cli._time_full(a) if a is not None else None,
                 "last": cli._time_full(b) if b is not None else None} for (u, h), (n, a, b) in ranked[:50]]
            result.notes.append(f"wtmp: {sum(v[0] for v in succeeded.values())} login(s), {len(succeeded)} user and "
                                f"where-from pair(s); the most: " + "; ".join(
                                    f"{cli._printable(u or '?')} from {cli._printable(h or '?')} x{n}"
                                    for (u, h), (n, _, _) in ranked[:10])
                                + " (summary.logins_from: the first 50, with their first and last times)")
        result.notes.append(f"{counts['files']} login record file(s), {counts['records']} record(s); times are UTC; "
                            f"btmp holds failed logins (event says so, whatever type its writer gave a record: "
                            f"sshd's are LOGIN_PROCESS, login's USER_PROCESS); lastlog's record number is the uid, and its user the name "
                            f"/etc/passwd gives that uid now; for utmp, wtmp and btmp records, which hold no uid, uid "
                            f"is the one /etc/passwd gives the user name now")
        result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)
        result.notes.extend(problems)

    def as_csv(rows, _summary):
        yield _csv_line(LOGIN_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in LOGIN_COLUMNS])

    result = Result("logins", [(c, c.replace("_", " ")) for c in LOGIN_COLUMNS], [], {})
    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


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


def _json_cells(row: dict, columns: list[str]) -> list:
    """CSV cells of a row whose lists are written as compact JSON."""
    return ["" if row[c] is None else json.dumps(row[c], separators=(",", ":"), ensure_ascii=False)
            if isinstance(row[c], (list, dict)) else row[c] for c in columns]


def run_prefetch(session, opts, log) -> Result:
    """Windows Prefetch files (prefetch.py): each .pf file named, or under each folder named, with the executable,
    its run count, up to eight last run times, the volumes and the files it loaded."""
    from . import files, prefetch

    index = session.index
    try:
        from . import volmeta

        this_serial = volmeta.read(session.volume).get("serial")       # "XXXX-XXXX", as a prefetch file gives it
    except Exception:
        this_serial = None
    found, missing = {}, []
    for path in opts.path or [PREFETCH_DEFAULT]:
        entries = index.lookup_all(path, case_insensitive=session.case_insensitive)
        if not entries:
            missing.append(path)
            continue
        entry = entries[0]          # a live entry before a deleted one at the same path
        if entry["kind"] == "dir":
            for row in index.walk(entry["path"]):
                if row["kind"] == "file" and not row["deleted"] and row["name"].lower().endswith(".pf"):
                    found.setdefault(row["path"], row)
        elif entry["kind"] == "file":
            found.setdefault(entry["path"], entry)
    wanted = [n.lower() for n in getattr(opts, "names", None) or []]
    skipped = 0
    if wanted:          # by the executable's name in the file's (NAME.EXE-HASH.pf): nothing else is read
        import fnmatch

        def executable_of(path):
            stem = path.rsplit("/", 1)[-1]
            stem = stem[:-3] if stem.lower().endswith(".pf") else stem
            return stem.rsplit("-", 1)[0] if "-" in stem else stem
        kept = {p: r for p, r in found.items() if any(fnmatch.fnmatchcase(executable_of(p).lower(), w) for w in wanted)}
        skipped, found = len(found) - len(kept), kept
    corrected = getattr(opts, "clock_corrected", False)
    if corrected and getattr(opts, "list_only", False):
        raise SystemExit("--list reads no prefetch file: it takes no --clock-corrected")
    if corrected and session.volume.fs_type != "ntfs":
        raise SystemExit("--clock-corrected reads the clock changes this Windows volume logged: an NTFS volume's")
    columns = PREFETCH_COLUMNS + (["time_corrected", "clock_note"] if corrected else [])
    if getattr(opts, "list_only", False):
        # --list: which programs have a prefetch file, from the files' own names and times in the index, with no
        # file read (the cdexp MCP server's rounds to r1113: a whole read of Windows 10's Prefetch was refused for
        # its cost, and the runs guessed --name patterns, missing ARP, NETSH and others on the first try)
        counted = bool(getattr(opts, "run_counts", False))

        def run_count_of(path, row):
            """--run-counts: (run count, last run, note) read from the file itself; the row stays a list's row (the
            MCP server's round r1203: a prefetch list with run counts, without every file's volumes and loaded
            files)."""
            if (row["size"] or 0) > prefetch.MAX_PF:
                return None, None, f"{row['size']} bytes, larger than {prefetch.MAX_PF}: not read"
            try:
                pf = prefetch.parse(b"".join(files.stream(session.volume, session.disk, row)))
            except Exception as exc:     # PrefetchError, or the file's contents unavailable
                return None, None, f"not read: {cli._printable(str(exc))[:200]}"
            last = cli._time_full(pf.run_times_ns[0]) if pf.run_times_ns else None
            return pf.run_count, last, "; ".join(pf.notes) or None

        def listed(result):
            unread = 0
            for done, (path, row) in enumerate(sorted(found.items())):
                stem = row["name"][:-3] if row["name"].lower().endswith(".pf") else row["name"]
                name, _, digest = stem.rpartition("-")
                known = bool(name) and re.fullmatch(r"[0-9A-Fa-f]{8}", digest) is not None
                runs, last, note = None, None, None
                if counted:
                    if done:
                        log(f"read {done} of {len(found)} prefetch files")
                    runs, last, note = run_count_of(path, row)
                    unread += runs is None
                yield {"executable": name if known else stem, "prefetch_hash": digest.upper() if known else None,
                       "file": path, "size": row["size"], "file_created": cli._time_full(row["btime"]),
                       "file_modified": cli._time_full(row["mtime"]), "run_count": runs, "last_run": last,
                       "note": note}
            result.summary.update(files=len(found), listed_only=not counted,
                                  **({"unreadable": unread} if counted else {}),
                                  **({"skipped_by_name": skipped} if wanted else {}))
            if counted:
                result.notes.append(f"--run-counts: each file read for its run count and last run (UTC); "
                                    f"{unread} not read, each with its reason in note")
            result.notes.append(
                f"{len(found)} prefetch file(s) listed by their names" + ("" if counted else ", none read") +
                f": executable and prefetch_hash are "
                f"the file name's two parts (NAME-HASH.pf; the name is cut at 29 characters), and file_created and "
                f"file_modified are the .pf file's own times, which Windows sets when the program is first run and "
                f"when it is last run (as a rule: copying or restoring the file changes them). Run counts and "
                f"the last run are read with --run-counts (API run_counts); all run times and loaded files with "
                f"--name (API name), without --list")
            result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)
        return _simple_result("prefetch", PREFETCH_LIST_COLUMNS, listed)
    log(f"reading {len(found)} prefetch file(s)")
    problems = []

    with_files = bool(getattr(opts, "files", False))
    # files_matching: a filter on each element of a run's loaded files (the MCP server's round r1218: files could only
    # be taken whole, so "which programs loaded a file from E:" meant reading every list)
    loaded_globs = [g.lower() for g in getattr(opts, "files_matching", None) or []]
    unmatched = [0]

    def matching(pf) -> list | None:
        if not loaded_globs:
            return None
        import fnmatch

        return [f for f in pf.files if any(fnmatch.fnmatchcase(f.lower(), g) for g in loaded_globs)]

    def candidates(name: str | None) -> list | None:
        """Files on this volume with the executable's name, any case, live or deleted (a name cut at the format's 29
        characters matched as a start), when the prefetch file holds no path for it: candidates, not its path (the
        MCP server's round r1218: WHOIS.EXE's own path was not in its list, while /Program Files/Whois/whois.exe
        was on the volume)."""
        if not name:
            return None
        pattern = name.replace("*", "?") + ("*" if len(name) >= prefetch.NAME_CHARS else "")
        found = []
        for row in index.find(pattern):
            if row["kind"] == "file":
                found.append(row["path"] + (" (deleted)" if row["deleted"] else ""))
                if len(found) >= PREFETCH_CANDIDATES:
                    break
        return found

    def rows():
        # Every file is parsed before the first row is given: loaded_only_here compares each with the others of its
        # executable. A cancel still gives the rows parsed so far (feature analysis-partial).
        parsed = []
        try:
            for item in parsed_files():
                parsed.append(item)
        except BaseException as exc:
            if isinstance(exc, GeneratorExit):
                raise
            yield from made(parsed)
            raise
        yield from made(parsed)
        summary_and_notes()

    def made(parsed):
        # What a run loaded that no other prefetch file of the same executable loaded: one program that hosts others
        # (rundll32.exe, one prefetch file per command line) is told apart by the DLL or applet it ran (the MCP
        # server's round r1110, item 6: 15 RUNDLL32.EXE rows on the Hacking Case, one path among them)
        groups = {}
        for _, pf, _, _ in parsed:
            groups.setdefault((pf.executable or "").upper(), []).append(pf)     # by name: a path can be missing
        seen = {key: collections.Counter(f.upper() for pf in members for f in set(pf.files))
                for key, members in groups.items() if len(members) > 1}
        for path, pf, exe_path, exe_note in parsed:
            hits = matching(pf)
            if hits is not None and not hits:
                unmatched[0] += 1
                continue
            counts = seen.get((pf.executable or "").upper())
            only = None
            if counts is not None:
                only = list(dict.fromkeys(f for f in pf.files if counts[f.upper()] == 1))[:PREFETCH_ONLY_HERE]
            times = [cli._time_full(ns) for ns in pf.run_times_ns]
            # the path split from its device, and the device's serial from the file's own volume list, so it can be
            # matched to a volume (the MCP server's round r1203: \VOLUME{...} prefixes read as paths)
            device, relative = prefetch.split_device(exe_path)
            serial = next((v.serial for v in pf.volumes if device and v.device_path
                           and v.device_path.upper() == device.upper()), None)
            # Whether that is this volume (the same serial), and the path on it as the index has it: a filter on the
            # \VOLUME{...} text matches nothing across files, its first half (the volume's creation time) differing
            # (the MCP server's round r1212: FILEZILLA.EXE's \VOLUME{01d73a10b8b64f80-92b8d553} against 01d74ccc...)
            here = None if serial is None or this_serial is None else serial.upper() == this_serial.upper()
            path_here = None
            if here and relative:
                hit = index.lookup_all("/" + relative.replace("\\", "/").lstrip("/"), case_insensitive=True)
                path_here = hit[0]["path"] if hit else None
            yield {"executable": pf.executable, "executable_path": exe_path,
                   "executable_candidates_here": candidates(pf.executable) if exe_path is None else None,
                   "executable_volume": device,
                   "executable_volume_serial": serial, "executable_relative": relative if exe_path else None,
                   "executable_on_this_volume": here, "executable_path_here": path_here,
                   "prefetch_hash": pf.prefetch_hash,
                   "version": pf.version,
                   "run_count": pf.run_count, "last_run": times[0] if times else None, "run_times": times,
                   "volumes": [{"serial": v.serial, "created": cli._time_full(v.created_ns)
                                if v.created_ns is not None else None, "device_path": v.device_path,
                                # what a volume with no creation time is, said rather than left bare (the MCP
                                # server's round r1212: FILEZILLA.EXE's 712D-AD43 had none, and no explanation)
                                **({"note": PREFETCH_NO_CREATED} if v.created_ns is None else {})}
                               for v in pf.volumes],
                   "loaded_only_here": only,
                   "files": pf.files if with_files else None, "files_total": pf.files_total,
                   "files_matching": hits, "file": path,
                   "compressed": pf.compressed,
                   "note": "; ".join(pf.notes + ([exe_note] if exe_note else [])) or None}

    def parsed_files():
        for done, (path, row) in enumerate(sorted(found.items())):
            if done:            # every file: over HTTPS each is slow, and a GUI job's cancel takes effect here
                log(f"read {done} of {len(found)} prefetch files")
            if (row["size"] or 0) > prefetch.MAX_PF:
                problems.append(f"{cli._printable(path)}: {row['size']} bytes, larger than {prefetch.MAX_PF}; not read")
                continue
            try:
                pf = prefetch.parse(b"".join(files.stream(session.volume, session.disk, row)))
            except Exception as exc:     # PrefetchError, or the file's contents unavailable
                problems.append(f"{cli._printable(path)}: not read: {cli._printable(str(exc))[:200]}")
                continue
            # The full path, from the files it loaded: the header has only the name
            yield (path, pf, *prefetch.executable_path(pf))

    def summary_and_notes():
        result.summary.update(files=len(found), unreadable=len(problems))
        if loaded_globs:
            result.summary.update(without_a_match=unmatched[0])
            result.notes.append(f"files_matching: only prefetch files that loaded a file matching "
                                f"{', '.join(loaded_globs)} (any case, on the whole path as the file holds it, "
                                f"device prefix included (\\VOLUME{{...}}, or \\DEVICE\\HARDDISKVOLUMEn on XP), so "
                                f"begin a pattern with *); {unmatched[0]} "
                                f"read had none and are not listed. A prefetch file holds at most "
                                f"{prefetch.MAX_FILES} loaded files")
        result.notes.append(f"{len(found)} prefetch file(s); times are UTC; run_times holds up to 8 (Windows 8 on), "
                            f"most recent first; executable is as the file holds it, at most 29 characters (the "
                            f"format's limit, so a longer name is cut short there too), executable_path its full "
                            f"path as recorded among the files it loaded; rows of one executable differ by "
                            f"prefetch_hash and file (Windows keeps one prefetch file per path, and for programs that "
                            f"host others, such as rundll32.exe, per command line), and loaded_only_here gives up to "
                            f"{PREFETCH_ONLY_HERE} files a run loaded that no other prefetch file of the same executable name "
                            f"read here did (null when it has no other): for rundll32.exe, the DLL or applet it ran; "
                            + (f"files lists at most {prefetch.MAX_FILES} per prefetch file" if with_files else
                               "files_total counts the files each run loaded (--files lists them)"))
        if wanted:
            result.notes.append(f"only executables named {', '.join(cli._printable(n) for n in wanted)} (by the "
                                f"prefetch file's name, before reading it): {skipped} other file(s) not read")
        result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)
        result.notes.extend(problems)

    def as_csv(rows, _summary):
        yield _csv_line(columns)
        for r in rows:
            yield _csv_line(_json_cells(r, columns))

    result = Result("prefetch", [(c, c.replace("_", " ")) for c in columns], [], {})
    result.rows = (clock_corrected(session, rows(), ("last_run", "run_times"), result, log, "the prefetch file")
                   if corrected else rows())
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


# -- execution -------------------------------------------------------------------------------------------

EXECUTION_COLUMNS = ["source", "path", "time", "time_is", "run_count", "focus_count", "focus_time_ms", "position",
                     "sha1", "size", "link_date", "user", "artifact", "key", "note"]
EXECUTION_SOURCES = ("userassist", "shimcache", "amcache", "bam", "recentfilecache")


def _userassist_count_note(entry: dict) -> str | None:
    """How a version 3 (XP, 2003) run count was read, with the stored value (the MCP server's round r1218: whether the
    5 had been taken off could not be told from the row). Windows starts that count at 5."""
    if entry["format"] != "version 3":
        return None
    stored = entry.get("stored_count")
    if stored is not None and stored < 5:
        return (f"version 3: the stored count is {stored}, under the 5 Windows starts a program's count at, so no "
                f"run count is given (such values are common on XP, often 2, many of them Start menu shortcuts and "
                f"UEME_CTL entries: what they count is not established)")
    return f"version 3: run_count is the stored count, {stored}, less the 5 Windows starts it at"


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


def run_execution(session, opts, log) -> Result:
    """Program execution evidence in the registry (execution.py): UserAssist from every NTUSER.DAT, the Shimcache
    from every SYSTEM hive (in its order), Amcache.hve's files, and the BAM and DAM of every SYSTEM hive; hives are read
    with their logs replayed."""
    from . import execution, timezone

    index, volume, disk = session.index, session.volume, session.disk
    sources = [s for s in EXECUTION_SOURCES if s in (opts.sources or EXECUTION_SOURCES)]
    problems, counts = [], {s: 0 for s in sources}

    def row(source, path, **fields):
        counts[source] += 1
        out = dict.fromkeys(EXECUTION_COLUMNS)
        out.update(source=source, path=path, **fields)
        return out

    def when(ns):
        return cli._time_full(ns) if ns is not None else None

    def hive_of(hive_row, read):
        """read(hive) for one hive file, or None with the reason in the notes."""
        try:
            hive, _ = execution.load(volume, disk, index, hive_row)
            found, notes = read(hive)
            notes = registry.add_lookup_notes(list(notes), hive)
        except Exception as exc:     # a crafted hive can fail anywhere in the parser
            problems.append(f"{cli._printable(hive_row['path'])}: {cli._printable(str(exc))[:200]}")
            return None
        problems.extend(f"{cli._printable(hive_row['path'])}: {cli._printable(n)}" for n in notes)
        return found

    informed: list = []

    def rows():
        if "userassist" in sources:
            hives, more = execution.user_hives(index)
            log(f"reading UserAssist from {len(hives)} NTUSER.DAT hive(s)")
            if more:
                problems.append(f"more than {execution.MAX_USER_HIVES} NTUSER.DAT files: only the first ones read")
            for hive_row in hives:
                parts = hive_row["path"].rsplit("/", 2)
                user = parts[-2] if len(parts) == 3 and parts[-2] else None
                for e in hive_of(hive_row, execution.userassist) or ():
                    yield row("userassist", e["path"], time=when(e["last_run"]), time_is="last run",
                              run_count=e["run_count"], focus_count=e["focus_count"], focus_time_ms=e["focus_time_ms"],
                              user=user, artifact=hive_row["path"], key=e["key"],
                              note=_userassist_count_note(e))
        if "shimcache" in sources:
            hives, more = timezone.config_hives(index, "system")
            log(f"reading the Shimcache from {len(hives)} SYSTEM hive(s)")
            for hive_row in hives:
                for key, data in hive_of(hive_row, execution.shimcache_values) or ():
                    try:
                        what, entries = execution.shimcache(data)
                    except Exception as exc:
                        problems.append(f"{cli._printable(hive_row['path'])} {key}: {cli._printable(str(exc))[:200]}")
                        continue
                    for e in entries:
                        yield row("shimcache", e["path"], time=when(e["last_modified"]), time_is="file last modified",
                                  position=e["position"], size=e["size"], artifact=hive_row["path"],
                                  key=f"{key}\\AppCompatCache", note="; ".join(p for p in (what, e["note"]) if p))
        if "amcache" in sources:
            hives, more = execution.amcache_hives(index)
            log(f"reading {len(hives)} Amcache.hve hive(s)")
            if not hives:
                recent = index.db.execute("SELECT path FROM entries WHERE deleted = 0 AND kind = 'file' AND "
                                          "lower(name) = 'recentfilecache.bcf' LIMIT 1").fetchone()
                informed.append("no Amcache.hve on this volume: Windows 8 and later keep one (Windows 7 only with "
                                "later compatibility updates), so none is usual on Windows 7 and earlier"
                                + (f"; Windows 7's RecentFileCache.bcf is here ({cli._printable(recent['path'])}), "
                                   f"read as source recentfilecache" if recent else ""))
            for hive_row in hives:
                for e in hive_of(hive_row, execution.amcache) or ():
                    yield row("amcache", e["path"], time=when(e["written"]), time_is="key written", sha1=e["sha1"],
                              size=e["size"], link_date=e["link_date"], artifact=hive_row["path"], key=e["key"],
                              note=f"product {e['product']}" if e["product"] else None)
        if "recentfilecache" in sources:
            # Windows 7's list of programs the Application Experience service saw start since its last inventory
            # run (the MCP server's round r1221: named and left unread). Its entries carry no time: the file's own
            # last write is given, and said to be the file's
            for cache in execution.recentfilecache_files(index):
                try:
                    paths, notes = execution.recentfilecache(_read_capped(session, cache, execution.MAX_RFC_FILE))
                except Exception as exc:
                    problems.append(f"{cli._printable(cache['path'])}: not read: {cli._printable(str(exc))[:200]}")
                    continue
                problems.extend(f"{cli._printable(cache['path'])}: {n}" for n in notes)
                for position, path in enumerate(paths):
                    yield row("recentfilecache", path, time=when(cache["mtime"]),
                              time_is="the cache file's last write (its entries carry no time)", position=position,
                              artifact=cache["path"],
                              note="started since the Application Experience service's last inventory run, which "
                                   "empties the list (Windows 7): a program started, not when")
        if "bam" in sources:
            hives, more = timezone.config_hives(index, "system")
            log(f"reading BAM and DAM from {len(hives)} SYSTEM hive(s)")
            for hive_row in hives:
                for e in hive_of(hive_row, execution.bam) or ():
                    note = "DAM (Desktop Activity Moderator)" if e["service"] == "DAM" else None
                    note = "; ".join(filter(None, [note, "a packaged app" if e["packaged"] else None])) or None
                    yield row("bam", e["path"], time=when(e["last_run"]), time_is="last run", user=e["sid"],
                              artifact=hive_row["path"], key=e["key"], note=note)
        result.summary.update(counts, problems=len(problems))
        result.notes.append("times are UTC; a Shimcache time is the file's last-modified time, not a run time, and "
                            "position 0 is the most recent entry; UserAssist counts what Explorer started; a BAM "
                            "path names a volume as Windows numbered it (\\Device\\HarddiskVolumeN), and its user is "
                            "a SID (cdexp accounts names them)")
        result.notes.extend(informed)
        result.notes.extend(problems)

    def as_csv(rows, _summary):
        yield _csv_line(EXECUTION_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in EXECUTION_COLUMNS])

    result = Result("execution", [(c, c.replace("_", " ")) for c in EXECUTION_COLUMNS], [], {})
    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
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


def _link_row(link) -> dict:
    if link is None:
        return {c: None for c in LINK_COLUMNS}
    return {"target_path": link.target_path, "arguments": link.arguments, "working_dir": link.working_dir,
            "target_created": _ns_text(link.target_created), "target_modified": _ns_text(link.target_modified),
            "target_accessed": _ns_text(link.target_accessed), "target_size": link.target_size,
            "drive_type": link.drive_type, "volume_serial": link.volume_serial, "volume_label": link.volume_label,
            "network_share": link.network_share, "machine_id": link.machine_id, "droid_mac": link.droid_mac,
            "description": link.description, "relative_path": link.relative_path, "id_list_path": link.id_list_path}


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


def run_forte_agent(session, opts, log) -> Result:
    """Forté Agent's news (the newsreader on the CFReDS Hacking Case laptop): for each Data folder (AGENT.INI with
    GROUPS.DAT beside it), its account, the newsgroups subscribed to with their article stores, and the full articles
    kept (forteagent.py; the MCP server's round r1204, ask 3). Agent's formats are not published: the subscribed flag is
    an inference, said in the notes."""
    from . import forteagent

    index = session.index
    notes: list = []

    accounts: list = []

    def rows(result):
        folders = [r["parent_path"] or "/" for r in index.db.execute(
            "SELECT parent_path FROM entries WHERE kind = 'file' AND deleted = 0 AND lower(name) = 'agent.ini' "
            "LIMIT 1000")]
        counts = Counter()
        for folder in folders:
            here = {r["name"].upper(): r for r in index.db.execute(
                "SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND parent_path = ?", (folder,))}

            def read(name):
                row = here.get(name)
                if row is None:
                    return None
                try:
                    return _read_capped(session, row, MAX_FORTE_FILE)
                except Exception as exc:    # unreadable or too large: said, never taken as empty
                    notes.append(f"{cli._printable(row['path'])}: not read ({cli._printable(str(exc))[:200]})")
                    return None
            log(f"reading Forté Agent's files in {folder}")
            ini = read("AGENT.INI")
            who = forteagent.account(ini.decode("latin-1")) if ini else {}
            if who:
                counts["accounts"] += 1
                # in the summary and a note too, not only a row among the articles (the MCP server's round r1220:
                # the default page mixed 38 article rows with it, found only by filtering kind != article)
                accounts.append({"folder": folder, "name": who["name"], "address": who["address"],
                                 "news_server": who["news_server"], "mail_server": who["mail_server"]})
                yield dict.fromkeys(FORTE_COLUMNS) | {
                    "folder": folder, "kind": "account", "name": who["name"], "address": who["address"],
                    "server": ", ".join(f"{k} {v}" for k, v in (("news", who["news_server"]),
                                                               ("port", who["news_port"]),
                                                               ("mail", who["mail_server"]),
                                                               ("pop", who["pop_server"])) if v) or None,
                    "note": (f"saved: {who['passwords_saved']} (Agent keeps a saved password obfuscated; its "
                             f"value is not given)" if who["passwords_saved"] else None)}
            own = (who.get("address") or "").lower()
            idx, dat = read("GROUPS.IDX"), read("GROUPS.DAT")
            if not idx or not dat:
                notes.append(f"{cli._printable(folder)}: no GROUPS.IDX and GROUPS.DAT read: no groups")
                continue
            listed = forteagent.groups(idx, dat)
            counts["groups_listed"] += len(listed)
            # Each store read and parsed once, its articles given with the first group naming it and dropped after;
            # a later group naming it says which (the commit security reviews of baf5fc53 and e4ca3056: many records
            # naming one ID re-read it, and then a cache of every parsed list held them all). No store is read once
            # MAX_FORTE_ARTICLES are given, and the cut is said once.
            first_named: dict = {}
            given, capped = 0, False
            for group in listed:
                if not group["subscribed"] and not group["folder"]:
                    continue
                seen = first_named.get(group["store"])
                if seen is None and given >= MAX_FORTE_ARTICLES:
                    if not capped:
                        notes.append(f"{cli._printable(folder)}: {MAX_FORTE_ARTICLES} articles given: later groups' "
                                     f"stores not read")
                        capped = True
                    had, stored_bytes, found = None, 0, []
                elif seen is None:
                    data = read(f"{group['store']}.DAT")
                    had, stored_bytes = data is not None, len(data or b"")
                    found = forteagent.articles(data, MAX_FORTE_ARTICLES - given) if data else []
                    del data
                    first_named[group["store"]] = (group["name"], had, stored_bytes, len(found))
                else:
                    had, stored_bytes, found = seen[1], seen[2], []
                given += len(found)
                counts["subscribed" if group["subscribed"] else "agent_folders"] += 1
                note = None
                if seen is not None:
                    note = f"the same store as {seen[0]}: its {seen[3]} article(s) are given there"
                elif had is None:
                    note = "its store not read: the folder's article cap was reached"
                elif not had:
                    note = "no article store"
                elif not found:
                    note = (f"its store ({stored_bytes} bytes) holds no full article: overview records only, "
                            f"which are not read")
                yield dict.fromkeys(FORTE_COLUMNS) | {
                    "folder": folder, "kind": "folder" if group["folder"] else "group", "group": group["name"],
                    "subscribed": group["subscribed"], "store": f"{group['store']}.DAT" if had else None,
                    "articles": len(found) if seen is None else seen[3], "note": note}
                for article in found:
                    counts["articles"] += 1
                    mine = bool(own) and own in (article["from"] or "").lower()
                    counts["from_this_account"] += mine
                    yield dict.fromkeys(FORTE_COLUMNS) | {
                        "folder": folder, "kind": "article", "group": article["group"] or group["name"],
                        "subscribed": group["subscribed"], "store": f"{group['store']}.DAT",
                        "name": article["from"], "subject": article["subject"], "date": article["date"],
                        "message_id": article["message_id"], "newsgroups": article["newsgroups"],
                        "newsreader": article["newsreader"], "body": article["body"],
                        "from_this_account": mine}
        result.summary.update(folders=len(folders), account_details=accounts, **counts)
        for one in accounts:
            result.notes.append(
                f"account in {cli._printable(one['folder'])}: {cli._printable(one['name'] or '-')} "
                f"<{cli._printable(one['address'] or '-')}>, news server {cli._printable(one['news_server'] or '-')}, "
                f"mail server {cli._printable(one['mail_server'] or '-')} (summary.account_details; its row is "
                f"kind account)")
        result.notes.append(
            f"{len(folders)} Forté Agent Data folder(s): {counts['subscribed']} subscribed group(s) of "
            f"{counts['groups_listed']} listed, {counts['articles']} full article(s) kept, "
            f"{counts['from_this_account']} from the account's own address. Agent's formats are not published "
            f"(forteagent.py says what was worked out, from one real Agent 1.93 Data folder): subscribed is GROUPS.IDX's "
            f"flag 0x80, an inference (in that folder the flagged groups include every group with an article store); "
            f"a store of overview records only is counted, not read; posted articles are kept only "
            f"where Agent kept them (a Sent or Outbox folder, or a group's own store), and from_this_account marks "
            f"those whose From is the account's address. Dates are as each article's Date header gives them")
        result.notes.extend(notes)

    return _simple_result("forte-agent", FORTE_COLUMNS, rows)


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


def _oe_accounts(session, user: str | None, cache: dict, problems: list) -> tuple[set, str | None]:
    """(the addresses of the user's Outlook Express mail and news accounts, the hive they are from): its NTUSER.DAT's
    Internet Account Manager (the MCP server's round r1212: from_owner was null on every OE store of the Hacking
    Case laptop, whose news posts are in no Sent folder)."""
    from . import registry, timezone, winsys

    if not user:
        return set(), None
    if user in cache:
        return cache[user]
    cache[user] = (set(), None)
    for base in ("/Documents and Settings", "/Users"):
        rows = [r for r in session.index.lookup_all(f"{base}/{user}/NTUSER.DAT", case_insensitive=True)
                if not r["deleted"] and r["kind"] == "file"]
        if not rows:
            continue
        path = rows[0]["path"]
        try:
            hive, _replayed, _logs = timezone.load_hive(session.volume, session.disk, session.index, rows[0])
            try:
                root = registry.open_path(hive, OE_ACCOUNTS)
            except KeyError:            # no Outlook Express accounts set up: none to match, not a problem
                root = None
            found = set()
            for sub in list(root.subkeys())[:MAX_OE_ACCOUNTS] if root is not None else []:
                for name in OE_ADDRESS_VALUES:
                    try:
                        value = registry.value(sub, name)
                    except Exception:
                        continue
                    if isinstance(value, str) and "@" in value:
                        found.add(value.strip()[:MAX_ADDRESS_TEXT].casefold())
            cache[user] = (found, path)
        except Exception as exc:
            problems.append(f"{cli._printable(path)}: Outlook Express's accounts not read: "
                            f"{cli._printable(winsys._hive_error(path, exc))}")
        break
    return cache[user]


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


def _indexed_messages(session, log) -> dict:
    """Outlook's messages in Windows Search's index on this volume (winsearch.DEFAULT; mapi15 items), each with the
    attachment items under it: {"path": the database, "messages": [...]}, or no messages when there is none."""
    from . import files, winsearch

    row = next((e for e in session.index.lookup_all(winsearch.DEFAULT, case_insensitive=session.case_insensitive)
                if e["kind"] == "file" and not e["deleted"]), None)
    if row is None:
        return {"path": None, "messages": []}
    log("reading Windows Search's index to cross-reference recovered messages")
    messages, attached, other = [], {}, Counter()
    try:
        fh, _, _ = files.open_entry(session.volume, row)
        for item in winsearch.read(fh, []):
            url = item["url"] or ""
            if (item["store"] or "").lower() != "mapi15":
                continue
            if "/at=" in url:
                attached.setdefault(url.split("/at=", 1)[0], []).append(item)
            elif item["sent"] is not None or item["received"] is not None:
                messages.append(item)
            elif (item["item_type"] or "") != "Outlook Folder":
                # Outlook items of other kinds (appointments, contacts, tasks, notes): counted, as `mail` lists
                # messages only (the cdexp MCP server's round 31)
                other[cli._printable(item["item_type"] or "(no type)")[:80]] += 1
    except Exception as exc:
        log(f"Windows Search's index could not be read: {cli._printable(str(exc))[:200]}")
        return {"path": row["path"], "messages": [], "other": {}}
    for item in messages:
        item["attached"] = attached.get(item["url"] or "", [])
    return {"path": row["path"], "messages": messages, "other": dict(other.most_common(20))}


def _indexed_only(session, outlook: dict, indexed: dict, log) -> list | None:
    """The Outlook messages Windows Search's index holds that match none of `outlook` ({subject: [(submitted,
    delivered)]}, every Outlook message listed), or None when there is no index to ask."""
    if not indexed:
        try:
            indexed.update(_indexed_messages(session, log))
        except Exception as exc:           # never at the cost of the messages
            log(f"Windows Search's index not compared: {cli._printable(str(exc))[:200]}")
            return None
    if not indexed.get("path"):
        return None
    window = MATCH_SECONDS * 1_000_000_000

    def near(a, b):
        return a is not None and b is not None and abs(a - b) <= window
    only = []
    for item in indexed["messages"]:
        times = outlook.get((item["subject"] or "").casefold(), [])
        if not any(near(sent, item["sent"]) or near(got, item["received"]) for sent, got in times):
            only.append(item)
    return only


def _indexed_only_row(index_path: str, item: dict) -> dict:
    """A message only Windows Search's index holds, as a mail row: what the index says of it, the store named as the
    index, and a note saying so (the cdexp MCP server's round 28: the count alone left the gap unseen)."""
    files_named = [f"{a['path'].rsplit(' : ', 1)[-1] if ' : ' in (a['path'] or '') else a['subject']} "
                   f"({a['size']} bytes)" for a in item["attached"]] or ([item["attachments"]] if item["attachments"]
                                                                         else [])
    folder = item["path"].rsplit("/", 1)[0] or "/" if item["path"] else None
    text = " ".join((item["text"] or "")[:480].split())[:200] if item.get("text") else None
    return {"store": index_path, "store_index": None, "user": None, "deleted": None, "folder": folder,
            "orphan": None,
            "orphan_basis": None, "kind": "mail",
            "newsgroups": None, "subject": item["subject"],
            "sender": _search_person(item["from_name"], item["from_address"]),
            "from": _search_person(item["from_name"], item["from_address"]),
            "to": _search_person(item["to_name"], item["to_address"]), "cc": item["cc_address"] or None,
            "date": None, "recipients": None, "delivered": _ns_text(item["received"]),
            "submitted": _ns_text(item["sent"]), "created": None, "modified": None, "conversation_topic": None,
            "attachments": "; ".join(files_named) or None, "attachment_count": len(item["attached"]) or None,
            "attachment_sha256": None,
            "attachment_mentioned": None,      # not known: the index holds no body or attachments
            "attachments_removed": None,
            "body_format": None, "body_length": None, "body_preview": text, "identifier": item["url"],
            "from_owner": None, "message_id": None, "filled_from_index": "every field (only in the index)",
            "note": "only in Windows Search's index: no store listed here holds it (indexed from a store since gone, "
                    "or from a part of these stores not read); its fields are the index's",
            "body": None}


def _mail_preview(text):
    from .mailstore import preview

    return preview(text)


def _cross_reference_search_index(session, carved: list, indexed: dict, log) -> None:
    """For each message recovered from a store's unused space, the message Windows Search indexed with the same
    subject and sent (or received) time, named in its note with what the index says of it: where it was, its
    recipients and attachments, and its text where the recovered body is gone. The recovered columns stay the
    recovered message's own."""
    if not indexed:
        try:
            indexed.update(_indexed_messages(session, log))
        except Exception as exc:           # never at the cost of the messages: they are listed without it
            log(f"Windows Search's index not cross-referenced: {cli._printable(str(exc))[:200]}")
            indexed.update(path=None, messages=[])
    window = MATCH_SECONDS * 1_000_000_000

    def near(a, b):
        return a is not None and b is not None and abs(a - b) <= window
    for m in carved:
        subject = (m.get("subject") or "").casefold()
        if not subject:
            continue
        for item in indexed["messages"]:
            sent = near(m.get("submitted"), item["sent"])
            if (item["subject"] or "").casefold() != subject or not (sent or near(m.get("delivered"), item["received"])):
                continue
            said = [f"in {item['path'].rsplit('/', 1)[0] or '/'} when indexed" if item["path"] else None,
                    f"from {_search_person(item['from_name'], item['from_address'])}"
                    if item["from_name"] or item["from_address"] else None,
                    f"to {_search_person(item['to_name'], item['to_address'])}"
                    if item["to_name"] or item["to_address"] else None,
                    f"cc {item['cc_address']}" if item["cc_address"] else None]
            files_named = [f"{a['path'].rsplit(' : ', 1)[-1] if ' : ' in (a['path'] or '') else a['subject']} "
                           f"({a['size']} bytes)" for a in item["attached"]] or (
                [item["attachments"]] if item["attachments"] else [])
            if files_named:
                said.append("attachments " + "; ".join(files_named))
            if m.get("body") is None and m.get("body_preview") is None and item["text"]:
                said.append(f'its indexed text: "{" ".join(item["text"][:480].split())[:200]}"')
            # Fields the recovered message lost, filled from the item, and named as filled (round 26: rows with
            # null to and attachments though the note had them)
            filled = []
            to = _search_person(item["to_name"], item["to_address"]) if item["to_name"] or item["to_address"] else None
            current = (m.get("display_to") or "").strip("; ")
            # with no recipient rows: when the store kept no To line, or only a bare name the index gives an address for
            if to and not m.get("recipients") and "@" not in current and ("@" in to or not current):
                m["display_to"] = to
                filled.append("to")
            if item["cc_address"] and not m.get("display_cc"):
                m["display_cc"] = item["cc_address"]
                filled.append("cc")
            if m.get("attachments_unknown") and item["attached"]:
                m["attachments"] = [{"name": a["path"].rsplit(" : ", 1)[-1] if " : " in (a["path"] or "")
                                     else a["subject"], "size": a["size"]} for a in item["attached"]]
                m["attachments_unknown"] = False
                filled.append("attachments")
            if m.get("body") is None and m.get("body_preview") is None and item["text"]:
                text = item["text"]
                m.update(body_format="text (Windows Search's index)", body_length=len(text),
                         body_preview=_mail_preview(text))
                filled.append("body_preview")
            # the fields taken from the index, as a column of their own (the MCP server's round r1221: an attachment
            # named from the index read as the store's, the note saying so only at its end)
            if filled:
                m["filled_from_index"] = filled
            m["note"] = (m.get("note") or "") + (
                f"; Windows Search's index ({indexed['path']}, item {item['doc_id']}, indexed "
                f"{_ns_text(item['indexed'])}) holds a message with this subject and the same "
                f"{'sent' if sent else 'received'} time (within {MATCH_SECONDS} s): "
                + ", ".join(filter(None, said))
                + (f"; {', '.join(filled)} filled from that item, not from the store" if filled else ""))


MAX_STORES_SUMMARISED = 500       # stores the mail summary lists one by one


def _number_ranges(numbers: list[int]) -> str:
    """Store numbers as ranges: 1-13, 15, 17-18."""
    out, run = [], []
    for n in sorted(numbers):
        if run and n == run[-1] + 1:
            run.append(n)
            continue
        if run:
            out.append(f"{run[0]}-{run[-1]}" if len(run) > 1 else str(run[0]))
        run = [n]
    if run:
        out.append(f"{run[0]}-{run[-1]}" if len(run) > 1 else str(run[0]))
    return ", ".join(out)


def run_mail(session, opts, log) -> Result:
    """Mail stores: Outlook's .pst and .ost (mailstore.py, libpff in a separate process), Outlook Express's .dbx
    folders (dbx.py), and mbox files such as
    Thunderbird's folders (mbox.py), each named, or under each folder named, or with none every one the index has,
    live and deleted: one row per message. An mbox is a file with a Thunderbird index (.msf) beside it, or any file
    named that starts with a "From " line."""
    import re as _re

    from . import dbx, mailstore, mbox, pstcarve, shortcuts

    index = session.index
    # --message IDENTIFIER: one message's whole body without every other message's text (the MCP server's eval round
    # r1203: the body was wanted for the rows shown, and --bodies gives all of a store's)
    wanted = {str(i).strip() for i in getattr(opts, "message", None) or () if str(i).strip()}
    matched: set = set()
    found, missing = _artifact_files(session, opts, _re.compile(r".*\.(pst|ost|dbx)$", _re.IGNORECASE),
                                     lambda name: name.lower().endswith((".pst", ".ost", ".dbx")))
    found = {key: row for key, row in found.items() if not key[0].lower().endswith("/folders.dbx")}   # the folder list
    folders = None
    if opts.path:
        folders = [e[0]["path"].rstrip("/") + "/" for e in (index.lookup_all(p, case_insensitive=session.case_insensitive)
                                                             for p in opts.path) if e and e[0]["kind"] == "dir"]
    if folders is None or folders:          # with no path, or folders named: the mbox files beside a .msf in them
        for row in index.db.execute("SELECT path FROM entries WHERE kind = 'file' AND name LIKE '%.msf'"):
            box = row["path"][:-4]
            if folders is not None and not any(box.lower().startswith(f.lower()) for f in folders):
                continue
            entry = next((e for e in index.lookup_all(box, case_insensitive=session.case_insensitive)
                          if e["kind"] == "file"), None)
            if entry is not None:
                found.setdefault((entry["path"], entry["deleted"]), entry)
    log(f"reading {len(found)} mail store(s); libpff runs in a separate process")
    problems = []
    not_read, no_reader = [], []    # stores whose messages are missing; of them, Outlook's with no libpff here
    empty, owners = [], []          # stores read that hold no message; each store's own address and its basis
    oe_cache: dict = {}             # user -> (Outlook Express account addresses, NTUSER.DAT read)
    indexed: dict = {}          # Windows Search's messages on this volume, read once when a message is recovered

    def rows(result):
        messages = 0
        per_store: list[dict] = []  # the summary's stores: one line each (the MCP server's round r1205, item 9)
        outlook: dict = {}          # subject (casefolded) -> [(submitted, delivered)] of every Outlook message listed
        # Each store numbered, in this order (sorted, so the same run numbers them alike): per_store gives the number,
        # a message can be named N#IDENTIFIER, and the per-store notes name "store N" rather than its whole path, which
        # filled a job's message (the MCP server's round r1216: 12 KB of a 13 KB status was paths)
        numbered: list = []
        kinds, from_owner = Counter(), Counter()
        unjudged = [0]
        for (path, deleted), row in sorted(found.items()):
            numbered.append(path)
            number = len(numbered)
            bodies = bool(getattr(opts, "bodies", False)) or bool(wanted)
            is_outlook = False
            try:
                data = _read_capped(session, row, mailstore.MAX_STORE)
                if not data:
                    empty.append(path)      # an empty mbox: a folder with nothing in it
                    continue
                if mbox.is_mbox(data):
                    items, notes = mbox.read(data, "/".join(path.rsplit("/", 2)[-2:]), bodies)
                elif data.startswith(dbx.MAGIC):
                    items, notes = dbx.read(data, path.rsplit("/", 1)[-1][:-4], bodies)
                else:
                    is_outlook = True
                    store, items, notes = mailstore.read(data, bodies=bodies)
                    carved = pstcarve.as_messages(pstcarve.unaccounted(pstcarve.read(data, notes), items), bodies,
                                                  store.get("folders"))
                    if carved:
                        _cross_reference_search_index(session, carved, indexed, log)
                        mailstore.resolve_exchange(items + carved, notes)
                        notes.append(f"{len(carved)} message(s) recovered from the store's unused space, folder "
                                     f"(unused space): their property blocks, which no folder points to")
                        items = items + carved
            except Exception as exc:
                # a store Windows took out of the shadow copy as it made it (FilesNotToSnapshot's OutlookOST) is not a
                # damaged file (the cdexp MCP server's round r1109: libpff's "unsupported index node type: 0x00")
                from .vssexclude import removed_from_snapshot

                why = removed_from_snapshot(session, row)
                problems.append(f"{cli._printable(path)}: not read: " + (
                    f"{why} (the reader said: {cli._printable(str(exc))[:300]})" if why else
                    cli._printable(str(exc))[:300]))
                not_read.append(path)
                if isinstance(exc, mailstore.ReaderMissing):
                    no_reader.append(path)
                continue
            problems.extend(f"store {number}: {cli._printable(n)}" for n in notes)
            if not items:
                empty.append(path)
            owner, basis = _store_owner(items, path) if items else (None, None)
            owned = {owner} if owner else set()
            if items and path.lower().endswith((".dbx", ".mbx")):
                # Outlook Express: the accounts its user set up, mail and news, in place of the inference
                accounts, hive_path = _oe_accounts(session, shortcuts.user_of(path), oe_cache, problems)
                if accounts:
                    owned, owner = accounts, ", ".join(sorted(accounts))
                    basis = f"Outlook Express's accounts in {hive_path} (Internet Account Manager)"
            if owner:
                owners.append((number, owner, basis))
            if len(per_store) < MAX_STORES_SUMMARISED:
                times = [t for m in items for t in (m.get("delivered") or m.get("submitted"),)
                         if isinstance(t, int)]
                per_store.append({
                    "index": number, "store": path, "deleted": bool(deleted), "messages": len(items),
                    "folders": len({m.get("folder") for m in items}),
                    "orphans": sum(1 for m in items if m.get("orphan")),
                    "news": sum(1 for m in items if m.get("newsgroups")),
                    "first": _ns_text(min(times)) if times else None, "last": _ns_text(max(times)) if times else None,
                    "owner": owner})
            for m in items:
                messages += 1
                kinds["news" if m.get("newsgroups") else "mail"] += 1
                address = _mail_address(m) if owned else None
                from_owner["unknown" if address is None else "yes" if address in owned else "no"] += 1
                if not owned:
                    unjudged[0] += 1            # a store whose account is not known: none of its told either way
                # every message of the store goes to the index cross-check, asked for or not: compared with the
                # asked-for rows alone, every other message read as "only in Windows Search's index" (the MCP
                # server's round r1214: 13 such rows with `message` on the Data Leakage PC)
                if is_outlook:
                    outlook.setdefault((m.get("subject") or "").casefold(), []).append(
                        (m.get("submitted"), m.get("delivered")))
                if wanted:
                    # an identifier is a store's own (an mbox message's number restarts in each store): asked for
                    # alone it names that number in every store, and as STORE#ID in that store only (the MCP
                    # server's round r1214)
                    key = next((k for k in (f"{path}#{m.get('identifier')}", f"{number}#{m.get('identifier')}",
                                            str(m.get("identifier"))) if k in wanted), None)
                    if key is None:
                        continue        # --message: only the messages asked for, and no other message's text
                    matched.add(key)
                recipients = "; ".join(
                    f"{r.get('name') or ''} <{r.get('address') or ''}>" + (f" ({r['type']})" if r.get("type") else "")
                    for r in m.get("recipients") or [])

                def person(name, address):
                    return f"{name or ''} <{address}>".strip() if address else name

                def addressed(kind, m=m):     # sent mail has no headers: its own recipient rows, else Outlook's line
                    rows = [r for r in m.get("recipients") or [] if r.get("type") == kind]
                    if rows:
                        return "; ".join(filter(None, (person(r.get("name"), r.get("address")) for r in rows))) or None
                    return m.get(f"display_{kind}")
                header_from = m.get("header_from") or person(m.get("sender"), m.get("sender_address"))
                attachments = m.get("attachments") or []
                # the store's number, as summary.per_store's `index` and a message's N#IDENTIFIER give it (the MCP
                # server's round r1218: rows matched to per_store by their whole path only)
                yield {"store": path, "store_index": number, "user": shortcuts.user_of(path),
                       "deleted": bool(deleted),
                       "folder": m.get("folder"), "orphan": m.get("orphan"),
                       # why it is an orphan, in each store's terms (the MCP server's round r1217)
                       "orphan_basis": m.get("orphan_basis") if m.get("orphan") else None,
                       "kind": "news" if m.get("newsgroups") else "mail", "newsgroups": m.get("newsgroups"),
                       "subject": m.get("subject"),
                       "sender": m.get("sender"), "from": header_from,
                       "to": m.get("header_to") or addressed("to"), "cc": m.get("header_cc") or addressed("cc"),
                       "date": m.get("header_date_utc"), "recipients": recipients or None,
                       "delivered": _ns_text(m.get("delivered")), "submitted": _ns_text(m.get("submitted")),
                       "created": _ns_text(m.get("created")), "modified": _ns_text(m.get("modified")),
                       "conversation_topic": m.get("conversation_topic"),
                       "attachments": "; ".join(f"{a.get('name')} ({a.get('size')} bytes)" for a in attachments)
                       or None, "attachment_count": None if m.get("attachments_unknown") else len(attachments),
                       # in the order of attachments; "-" for one not hashed (detached, deleted, or too large)
                       "attachment_sha256": "; ".join(a.get("sha256") or "-" for a in attachments) or None,
                       "attachment_mentioned": mailstore.attachment_mentioned(
                           m.get("note"), None if m.get("attachments_unknown") else len(attachments)),
                       # mbox only: attachments Thunderbird marks as deleted or detached here (the MCP server's
                       # round r1217: a Sent copy with none, stripped or sent without?)
                       "attachments_removed": m.get("attachments_removed"),
                       "body_format": m.get("body_format"),
                       "body_length": m.get("body_length"), "body_preview": m.get("body_preview"),
                       "identifier": m.get("identifier"), "message_id": mailstore.message_id(m),
                       "from_owner": None if not owned or (address := _mail_address(m)) is None
                       else address in owned,
                       "filled_from_index": ", ".join(m.get("filled_from_index") or ()) or None,
                       "note": m.get("note"), "body": m.get("body")}
        # The folder the stores share, given once, each store named from it: Outlook Express keeps every folder of an
        # identity as a store of its own under one long path, which the note gave in full for each (the MCP server's
        # round r1217: 27 times on the Hacking Case). per_store and the rows keep the whole paths (a caller matches a
        # row's store to per_store's), with per_store_folder beside them for a shorter display
        import posixpath

        shared = None
        if len(numbered) > 1:
            try:
                shared = posixpath.commonpath([posixpath.dirname(p) for p in numbered])
            except ValueError:
                shared = None
            shared = shared if shared and shared != "/" else None

        def named(path: str) -> str:
            return posixpath.relpath(path, shared) if shared and path.startswith(shared + "/") else path
        result.summary.update(stores=len(found), messages=messages, problems=len(problems),
                              stores_not_read=len(not_read), empty_stores=len(empty), per_store=per_store,
                              **({"per_store_folder": shared} if shared else {}),
                              kinds=dict(kinds), from_owner=dict(from_owner))
        if owners:
            # the headline first: how many the owner sent, of how many (the MCP server's round r1220: 2,035 rows,
            # mostly news headers, to see whether the user posted anything; from_owner's counts helped, a line saying
            # it outright would be clearer)
            result.summary["sent_by_owner"] = from_owner.get("yes", 0)
            judged = sum(from_owner.values()) - unjudged[0]
            result.notes.insert(0, f"sent by the stores' own account: {from_owner.get('yes', 0)} of {judged} "
                                   f"message(s) in stores whose account is known ({from_owner.get('no', 0)} from "
                                   f"others, {from_owner.get('unknown', 0) - unjudged[0]} with no sender to tell"
                                   + (f"; {messages - judged} more in stores whose account is not" if messages > judged
                                      else "") + "; from_owner, inferred per store)")
        if numbered:
            # the numbers as a field, the note short: a client cut the list out of the note's words to keep its status
            # message short (the MCP server's list of notes it matched by their words, 2026-12-19); the command line
            # prints the list from the field (cli.cmd_mail)
            result.summary["store_numbers"] = [{"number": n, "store": named(p)}
                                               for n, p in enumerate(numbered[:MAX_STORES_SUMMARISED], 1)]
            result.notes.append(f"{len(numbered)} store(s) numbered (summary.store_numbers, as per_store's index; name a "
                                f"message N#IDENTIFIER)"
                                + (f", in {cli._printable(shared)} (per_store_folder)" if shared else ""))
        if len(found) > MAX_STORES_SUMMARISED:
            result.notes.append(f"per_store lists the first {MAX_STORES_SUMMARISED} stores read of {len(found)}")
        unread_clients = {}
        if not opts.path:           # the whole volume searched: say what other mail programs left, which is not read
            for what, patterns in UNREAD_MAIL:
                where = " OR ".join("name LIKE ?" for _ in patterns)
                hits = [r["path"] for r in index.db.execute(
                    f"SELECT path FROM entries WHERE kind = 'file' AND ({where}) LIMIT 100001", patterns)]
                if hits:
                    unread_clients[what] = len(hits)
                    folders = list(dict.fromkeys(h.rsplit("/", 1)[0] or "/" for h in hits))
                    result.notes.append(f"not read: {what}, {len(hits) if len(hits) <= 100000 else 'more than 100000'} "
                                        f"file(s), in {cli._printable(', '.join(folders[:3]))}"
                                        + (f" and {len(folders) - 3} other folder(s)" if len(folders) > 3 else "")
                                        + ": mail does not parse them")
            # Forté Agent (news and mail; the Hacking Case laptop's newsreader): AGENT.INI with GROUPS.DAT in its Data
            # folder, and numbered .DAT and .IDX files there (the MCP server's eval round r1104: two runs saw it in
            # the files, and clients_not_read said nothing)
            agent_dirs = []
            for found_ini in index.db.execute("SELECT parent_path FROM entries WHERE kind = 'file' AND deleted = 0 AND "
                                              "lower(name) = 'agent.ini' LIMIT 1000"):
                folder_path = found_ini["parent_path"] or "/"
                stored = index.db.execute("SELECT count(*) AS n FROM entries WHERE kind = 'file' AND deleted = 0 AND "
                                          "parent_path = ? AND lower(name) LIKE '%.dat'", (folder_path,)).fetchone()
                groups = index.db.execute("SELECT 1 FROM entries WHERE kind = 'file' AND parent_path = ? AND "
                                          "lower(name) = 'groups.dat' LIMIT 1", (folder_path,)).fetchone()
                if groups is not None:
                    agent_dirs.append((folder_path, stored["n"] if stored else 0))
            if agent_dirs:
                what = "Forté Agent (news and mail: AGENT.INI, GROUPS.DAT and numbered .DAT and .IDX files)"
                unread_clients[what] = sum(n for _, n in agent_dirs)
                result.notes.append(f"not read here: {what}, {unread_clients[what]} .DAT file(s), in "
                                    + ", ".join(cli._printable(p) for p, _ in agent_dirs[:3])
                                    + ": its news (account, subscribed groups, articles) is read by forte-agent")
        result.summary["clients_not_read"] = unread_clients
        if no_reader:
            result.summary["missing_readers"] = ["libpff-python"]
        if outlook:
            only = _indexed_only(session, outlook, indexed, log)
            if only is not None:
                result.summary["indexed_only"] = len(only)
                for item in only:
                    if wanted and str(item.get("url")) not in wanted:
                        continue        # --message: an index-only row is listed only when it is the one asked for
                    if wanted:
                        matched.add(str(item.get("url")))
                    yield _indexed_only_row(indexed["path"], item)
                if only:
                    result.notes.append(
                        f"Windows Search's index ({cli._printable(indexed['path'])}) holds {len(only)} Outlook "
                        f"message(s) that match none in the stores (by subject and sent or received time, within "
                        f"{MATCH_SECONDS} s): listed last, their store the index and their note \"only in Windows "
                        f"Search's index\". `cdexp search-index` gives all the index holds of them")
                other = indexed.get("other") or {}
                result.summary["indexed_other"] = other
                if other:
                    result.notes.append(
                        f"Windows Search's index also holds {sum(other.values())} Outlook item(s) of other kinds, "
                        f"which mail does not list and so cannot compare with the stores: "
                        + ", ".join(f"{kind} {n}" for kind, n in other.items())
                        + ". `cdexp search-index --store mapi15` lists them")
        if wanted:     # after the index's rows, which can be asked for too
            result.summary["messages_asked"] = sorted(wanted)
            result.notes.append(f"--message: only the rows whose identifier is {', '.join(sorted(wanted))}, each with "
                                f"its whole body; an identifier is a store's own (a PST node, an mbox message's "
                                f"number), so name one message as STORE#IDENTIFIER or N#IDENTIFIER (N its store's "
                                f"number in per_store), or give the store as PATH"
                                + (f"; not found: {', '.join(sorted(wanted - matched))}" if wanted - matched else ""))
        result.notes.append(f"{len(found)} mail store(s), {messages} message(s); times are UTC (delivered, "
                            f"submitted, created, modified from the store; date from the transport headers); "
                            f"from, to and cc are the transport headers' where a message has them (received mail), "
                            f"else the message's own sender and recipients (sent and draft mail have no headers); "
                            f"orphan items are messages libpff found outside every folder (deleted), or messages "
                            f"an mbox file marks deleted (Thunderbird's X-Mozilla-Status) but still holds")
        result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)
        if empty:
            result.notes.append(f"{len(empty)} mail store(s) read that hold no message: "
                                + ", ".join(cli._printable(p) for p in empty[:50])
                                + (f" and {len(empty) - 50} more" if len(empty) > 50 else ""))
        if owners:
            # stores of one owner and basis in one line, by their numbers: each store's line repeated the basis's
            # whole path (13 times on the Hacking Case: the MCP server's round r1218)
            grouped: dict = {}
            for number, owner, basis in owners:
                grouped.setdefault((owner, basis), []).append(number)
            result.notes.append("from_owner: whether a message's sender is the store's own account, inferred per "
                                "store (null where none could be): " + "; ".join(
                                    f"{'stores' if len(numbers) > 1 else 'store'} {_number_ranges(numbers)}: "
                                    f"{cli._printable(owner)}, from {basis}"
                                    for (owner, basis), numbers in list(grouped.items())[:50]))
        result.notes.extend(problems)
        if not_read:      # evidence left out is said first, not as one note among many
            result.notes.insert(0, f"{len(not_read)} of {len(found)} mail store(s) not read: their messages are "
                                   f"missing from these results (the notes below name each store and why)"
                                   + (f"; {len(no_reader)} of them Outlook stores, because libpff-python is not "
                                      f'installed: pip install -e ".[mail]" in the checkout and run it again'
                                      if no_reader else ""))

    return _simple_result("mail", MAIL_COLUMNS, rows)


MAIL_DIFF_COLUMNS = ["change", "message_id", "matched_by", "subject", "from", "date", "in_a", "in_b", "detail"]
MAX_MAIL_DIFF_MESSAGES = 2_000_000      # messages a side gives mail diff, at most


def run_mail_diff(a, b, opts, log) -> Result:
    """Two volumes' mail (run_mail on each: Outlook, Outlook Express, mbox), compared message by message: by
    Message-ID, else by subject, sender and time. Each message added, removed, moved (its stores or folders differ) or
    deleted (live in A, only an orphaned or deleted copy in B); the unchanged counted (the cdexp MCP server's
    carried-over ask: mail diff by Message-ID)."""
    import argparse

    side_opts = argparse.Namespace(**{**vars(opts), "bodies": False})
    sides, said = [], []
    for name, session in (("A", a), ("B", b)):
        log(f"reading side {name}'s mail")
        result = run_mail(session, side_opts, log)
        messages: dict = {}
        for count, row in enumerate(result.rows):
            if count >= MAX_MAIL_DIFF_MESSAGES:
                said.append(f"{name}: more than {MAX_MAIL_DIFF_MESSAGES} messages: the rest are not compared")
                break
            if row.get("kind") not in ("mail", "news") or row.get("store") is None:
                continue
            ident = row.get("message_id")
            key = ("id", ident) if ident else ("guess", ((row.get("subject") or "").strip().casefold(),
                                                         (row.get("from") or row.get("sender") or "").casefold(),
                                                         row.get("date") or row.get("submitted") or row.get("delivered")))
            messages.setdefault(key, []).append(row)
        sides.append(messages)
        said += [f"{name}: {n}" for n in result.notes]
        if result.summary.get("stores_not_read"):
            said.insert(0, f"{name}: {result.summary['stores_not_read']} mail store(s) not read: their messages are "
                           f"missing from this comparison (the notes from {name} below say which and why)")

    def where(rows) -> str:
        # which "deleted": the mail analysis's `deleted` is the store file's, and a message deleted in its folder
        # (or left outside every folder) is its `orphan`; one word for both read as a disagreement with the mail
        # rows (the MCP server's round r1112: a Drafts copy "(deleted)" beside `deleted: false`)
        def mark(r) -> str:
            if r.get("orphan"):
                return " (deleted: the message is marked deleted in its folder or is outside every folder; " \
                       "`orphan` in the mail rows)"
            return " (deleted: the store file is a deleted one)" if r.get("deleted") else ""
        return "; ".join(sorted({f"{r['store']} :: {r.get('folder') or ''}" + mark(r) for r in rows}))

    def live(rows) -> bool:
        return any(not r.get("deleted") and not r.get("orphan") for r in rows)

    counts = {c: 0 for c in ("added", "removed", "moved", "deleted", "unchanged")}

    def rows(result):
        old, new = sides
        for key in sorted(set(old) | set(new), key=lambda k: (k[0], str(k[1]))):
            in_a, in_b = old.get(key, []), new.get(key, [])
            first = (in_a or in_b)[0]
            if in_a and not in_b:
                change, detail = "removed", "in A, not in B"
            elif in_b and not in_a:
                change, detail = "added", "in B, not in A"
            elif live(in_a) and not live(in_b):
                change, detail = "deleted", "live in A; in B only as a deleted or orphaned copy"
            elif where(in_a) != where(in_b):
                change, detail = "moved", "in both, in other stores or folders"
            else:
                counts["unchanged"] += 1
                continue
            counts[change] += 1
            yield {"change": change, "message_id": key[1] if key[0] == "id" else None,
                   "matched_by": "Message-ID" if key[0] == "id" else "subject, sender and time (no Message-ID)",
                   "subject": first.get("subject"), "from": first.get("from") or first.get("sender"),
                   "date": first.get("date") or first.get("submitted") or first.get("delivered"),
                   "in_a": where(in_a) or None, "in_b": where(in_b) or None, "detail": detail}
        result.summary.update(counts, a=len(old), b=len(new))
        result.notes.append(f"messages compared: {len(old)} in A, {len(new)} in B; {counts['added']} added, "
                            f"{counts['removed']} removed, {counts['moved']} moved, {counts['deleted']} deleted, "
                            f"{counts['unchanged']} unchanged (not listed). Matched by Message-ID (Outlook's own "
                            f"property, else the transport headers'); a message with none by subject, sender and "
                            f"time, which matched_by says. in_a and in_b give each copy's store :: folder")
        result.notes.extend(said)

    return _simple_result("mail-diff", MAIL_DIFF_COLUMNS, rows)


LNK_ANYWHERE = re.compile(r"(?i).*\.lnk$", re.S)
LNK_FOLDERS_SHOWN = 20         # folders named in the note on the shortcuts the default leaves out


def _what_the_bytes_are(data: bytes, deleted: bool) -> str:
    """What a file that is not what its name says holds instead, for a note: empty, all zeros, a known type, or
    its first bytes; and for a deleted file, that its space may have been used again (the MCP server's eval round
    r1205: "not a shortcut", with no type, left the agent to infer that the deleted file had been overwritten)."""
    from . import filetype

    if not data:
        what = "the file is empty"
    elif not any(data):
        what = f"its {len(data)} bytes are all zero"
    else:
        found = filetype.identify(lambda offset, length: data[offset:offset + length], len(data))
        what = (f"its bytes are {found['type']}" if found else
                f"its {len(data)} bytes are no type cdexp knows; they begin {data[:16].hex()}")
    return what + ("; a deleted file, whose space may have been used again since: these may not be the "
                   "shortcut's own bytes" if deleted else "")


def _usb_volume_matcher(session, problems: list):
    """A function from a shortcut's volume serial to what `usb` knows of that volume (ReadyBoost's EMDMgmt): its
    label and the device it is paired with, and how (the evaluation round r1203: shortcuts' volume serials were
    matched against `usb` by hand); and a Counter of the shortcuts matched. The registry is read at the first need.
    EMDMgmt lists fixed volumes too: the examined volume's own serial is said to be that, and not counted."""
    usb_volumes: dict | None = None         # volume serial -> the volumes `usb` gives with it
    by_label: dict = {}                     # a Windows Portable Devices volume label -> its devices
    usb_matched = Counter()
    own = [None]
    # How each pairing was made, as its own short field (the MCP server's round r1221: "paired by label only,
    # likely, not proven" came at the end of usb_volume's text, cut off where the text was): the strongest of a
    # serial's records. "by serial" is EMDMgmt's record of the volume serial; its device pairing's own grounds are
    # in usb_volume ("paired by ...")
    levels: dict = {}

    def pairing(serial, label=None):
        if (serial, label) not in levels:
            usb_volume(serial, label)
        return levels.get((serial, label))

    def usb_volume(serial, label=None):
        nonlocal usb_volumes
        if not serial:
            return None
        if usb_volumes is None:
            usb_volumes = {}
            try:
                from . import volmeta
                own[0] = (volmeta.read(session.volume).get("fields") or {}).get("serial")
            except Exception:
                pass
            try:
                from . import winsys
                for finding in winsys.find_usb(session.volume, session.disk, session.index):
                    devices = {d["serial"].upper(): d for d in finding.get("devices") or () if d.get("serial")}
                    for v in finding.get("volume_names") or ():
                        if v.get("volume_serial"):
                            usb_volumes.setdefault(v["volume_serial"], []).append((v, devices))
                    for p in finding.get("portable_devices") or ():
                        if p.get("kind") == "volume" and p.get("friendly_name") and p.get("device_serial"):
                            by_label.setdefault(p["friendly_name"], set()).add(p["device_serial"])
            except Exception as exc:
                problems.append(f"usb_volume: the registry's USB records were not read: {str(exc)[:200]}")
        said, level = [], None
        mine = own[0] is not None and serial.upper() == own[0].upper()
        rank = {"by serial, with a device": 3, "by serial, no device": 2, "by label only: likely, not proven": 1,
                "this volume's own serial": 0}

        def better(new):
            nonlocal level
            if level is None or rank[new] > rank[level]:
                level = new
        for v, devices in usb_volumes.get(serial, ()):
            text = "EMDMgmt" + (f": label {v['label']!r}" if v.get("label") else "")
            device = devices.get((v.get("device_serial") or "").upper())
            if v.get("device_serial"):
                name = device and (device.get("friendly_name") or " ".join(
                    x for x in (device.get("vendor"), device.get("product")) if x))
                text += f"; device {v['device_serial']}" + (f" ({name})" if name else "")
                text += f", paired by {v['paired_by']}" if v.get("paired_by") else ""
                if mine:            # both said: a USB volume can carry any serial, the examined one's too
                    text += "; the volume examined has this serial too"
                better("by serial, with a device")
            elif mine:
                text += "; the volume examined has this serial: this is that volume's own entry, no USB device's"
                better("this volume's own serial")
            else:
                better("by serial, no device")
                text += "; no device paired" + (f" ({v['unpaired']})" if v.get("unpaired") else "") \
                    + (f"; which it was: {v['would_decide']}" if v.get("would_decide") else "")
            if text not in said:
                said.append(text)
        # No EMDMgmt record of the serial (Windows 10 on an SSD keeps none): the shortcut's volume label against
        # Windows Portable Devices' volume names, where exactly one device has it (the MCP server's round r1218: the
        # HACKPLANET volume, 658A-AEFC, matched to its LGE USB Drive by hand). Likely, not proven: a label is anyone's
        if not said and not mine and label and len(by_label.get(label, ())) == 1:
            (device,) = by_label[label]
            said.append(f"Windows Portable Devices: a volume labelled {label!r} on device {device}, paired by label "
                        f"only, likely, not proven (a volume label is anyone's to set; EMDMgmt has no record of "
                        f"serial {serial})")
            better("by label only: likely, not proven")
        levels[(serial, label)] = level
        if said and not mine:
            usb_matched["shortcuts"] += 1
        return " | ".join(said) or None

    return usb_volume, usb_matched, pairing


def _usb_volume_note(result, usb_matched, what="shortcut(s)"):
    result.summary.update(usb_volume=usb_matched["shortcuts"])
    if usb_matched["shortcuts"]:
        result.notes.append(f"usb_volume: {usb_matched['shortcuts']} {what} name, by serial, a volume other than "
                            f"this one that ReadyBoost's EMDMgmt recorded (as `usb` gives it), with its label and the "
                            f"device `usb` pairs it with, and how sure that pairing is; where EMDMgmt has no record "
                            f"of the serial, the one Windows Portable Devices volume with the shortcut's label, if "
                            f"exactly one, said as by label only")


def run_lnk(session, opts, log) -> Result:
    """Shortcut files (shortcuts.py): each .lnk named, or under each folder named, or with --all every .lnk on the
    volume, or with neither every .lnk in the users' Recent folders (Windows' and Office's; XP's too), Desktops and
    network shortcuts (NetHood), live and deleted: the target, its times and size, the volume or share, and the machine it was on; with the .lnk file's own
    times from the index. The default's summary says how many other .lnk files the volume holds, and where
    (`elsewhere`, and `elsewhere_by_folder` the busiest folders)."""
    from . import shortcuts

    is_lnk = lambda name: name.lower().endswith(".lnk")
    every = bool(getattr(opts, "all", False))
    if every and opts.path:
        raise SystemExit("lnk: give PATHs or --all, not both")
    found, missing = _artifact_files(session, opts, LNK_ANYWHERE if every else shortcuts.USER_SHORTCUTS, is_lnk)
    # What was covered, and with the default how many shortcuts lie elsewhere (Desktop, Start Menu, NetHood, ...),
    # by folder, so a reader knows what was left out (the MCP server's round r1110: the Hacking Case's 13 elsewhere)
    elsewhere: Counter = Counter()
    if not opts.path and not every:
        for row in session.index.db.execute("SELECT path FROM entries WHERE kind = 'file'"):
            if is_lnk(row["path"].rsplit("/", 1)[-1]) and not shortcuts.USER_SHORTCUTS.match(row["path"]):
                elsewhere[row["path"].rsplit("/", 1)[0] or "/"] += 1
    log(f"reading {len(found)} shortcut file(s)")
    problems = []
    usb_volume, usb_matched, usb_pairing = _usb_volume_matcher(session, problems)

    def rows(result):
        for (path, _deleted), row in sorted(found.items()):
            data = None
            try:
                data = _read_capped(session, row, shortcuts.MAX_LNK)
                link = shortcuts.parse_lnk(data)
                note = "; ".join(link.problems) or None
            except Exception as exc:
                link, note = None, f"not read: {str(exc)[:200]}"
                if data is not None:
                    note += "; " + _what_the_bytes_are(data, bool(row["deleted"]))
                problems.append(f"{cli._printable(path)}: {cli._printable(note)}")
            yield {"lnk": path, "user": shortcuts.user_of(path), "deleted": bool(row["deleted"]),
                   "lnk_created": _ns_text(row["btime"]), "lnk_modified": _ns_text(row["mtime"]),
                   "lnk_accessed": _ns_text(row["atime"]), **_link_row(link),
                   "usb_volume": usb_volume(link.volume_serial if link else None,
                                            link.volume_label if link else None),
                   "usb_pairing": usb_pairing(link.volume_serial if link else None,
                                              link.volume_label if link else None), "note": note}
        covered = ("the PATHs given" if opts.path else "every .lnk on the volume" if every
                   else "the users' Recent folders (Windows' and Office's, XP's too), Desktops (their subfolders too) and "
                        "network shortcuts "
                        "(NetHood)")
        by_folder = sorted(elsewhere.items(), key=lambda item: (-item[1], item[0]))
        _usb_volume_note(result, usb_matched)
        result.summary.update(files=len(found), unreadable=len(problems), covered=covered,
                              elsewhere=None if opts.path or every else sum(elsewhere.values()),
                              elsewhere_by_folder=None if opts.path or every else
                              {folder: n for folder, n in by_folder[:LNK_FOLDERS_SHOWN]})
        result.notes.append(f"read: {covered}")
        if elsewhere:
            shown = "; ".join(f"{cli._printable(folder)} ({n})" for folder, n in
                              sorted(elsewhere.items(), key=lambda item: (-item[1], item[0]))[:LNK_FOLDERS_SHOWN])
            more = len(elsewhere) - LNK_FOLDERS_SHOWN
            result.notes.append(f"not read: {sum(elsewhere.values())} other .lnk file(s) on the volume, live and deleted, "
                                f"outside Recent, the Desktops and NetHood (Start Menu, program folders and the like): "
                                f"{shown}"
                                + (f"; and {more} more folder(s)" if more > 0 else "")
                                + "; give a folder as PATH, or --all, to read them")
        result.notes.append(f"{len(found)} shortcut file(s); times are UTC: target_* from the shortcut's header (the "
                            f"target's times when the shortcut was last written), lnk_* the .lnk file's own (from "
                            f"the index); ANSI strings read as Windows-1252; drive_type, volume_serial and "
                            f"volume_label are the shortcut's own record of the target's volume (its LinkInfo "
                            f"VolumeID), as Windows saw it when it wrote the shortcut: a USB drive that does not "
                            f"report itself as removable is \"fixed\"; "
                            f"usb lists the volume serials and labels Windows recorded (EMDMgmt), to match them against")
        result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)
        result.notes.extend(problems)

    return _simple_result("lnk", LNK_COLUMNS, rows)


def run_jumplists(session, opts, log) -> Result:
    """Jump lists (shortcuts.py): each automaticDestinations-ms and customDestinations-ms named, or under each folder
    named, or with none every one in the users' Recent folders, live and deleted: one row per entry, with its
    DestList record (entry number, MRU position, last access, pin, access count) and its shortcut."""
    from . import shortcuts

    found, missing = _artifact_files(session, opts, shortcuts.JUMPLISTS,
                                     lambda name: shortcuts.jumplist_kind(name) is not None)
    log(f"reading {len(found)} jump list file(s)")
    problems = []
    usb_volume, usb_matched, usb_pairing = _usb_volume_matcher(session, problems)
    repeated = [0]

    def rows(result):
        for (path, _deleted), row in sorted(found.items()):
            name = path.rsplit("/", 1)[1]
            kind = shortcuts.jumplist_kind(name)
            app_id = name.split(".", 1)[0].lower()
            told = []
            try:
                data = _read_capped(session, row, shortcuts.MAX_JUMPLIST)
                if kind == "automatic":
                    version, items = shortcuts.read_automatic(data, told)
                else:
                    version, items = None, shortcuts.read_custom(data, told)
            except Exception as exc:
                problems.append(f"{cli._printable(path)}: not read: {cli._printable(str(exc))[:200]}")
                continue
            problems.extend(f"{cli._printable(path)}: {cli._printable(t)}" for t in told)
            made: dict = {}         # a file's rows, the same ones once: a custom list repeats its tasks
            for item in items:
                dest = item.dest
                notes = ([item.problem] if item.problem else []) + (item.link.problems if item.link else [])
                one = {"jumplist": path, "user": shortcuts.user_of(path), "app_id": app_id,
                       "application": shortcuts.app_name(app_id),
                       "kind": kind if version is None else f"{kind} (DestList v{version})", "stream": item.stream,
                       "entry": dest.entry if dest else None, "mru_position": dest.position if dest else None,
                       "last_access": _ns_text(dest.last_access) if dest else None,
                       "pinned": (dest.pin is not None) if dest else None,
                       "access_count": dest.access_count if dest else None,
                       "netbios_name": dest.netbios if dest else None, "destlist_path": dest.path if dest else None,
                       **_link_row(item.link), "times": 1,
                       "usb_volume": usb_volume(item.link.volume_serial if item.link else None,
                                                item.link.volume_label if item.link else None),
                       "usb_pairing": usb_pairing(item.link.volume_serial if item.link else None,
                                                  item.link.volume_label if item.link else None),
                       "note": "; ".join(notes) or None}
                # A customDestinations-ms file holds the same shortcut many times over (a browser's tasks, Getting
                # Started's: the MCP server's eval round r1205, where they filled the page). Rows of one file that
                # are the same in every column are one row, and `times` says how many the file holds.
                key = json.dumps(one, sort_keys=True, default=str)
                if key in made:
                    made[key]["times"] += 1
                    repeated[0] += 1
                else:
                    made[key] = one
            yield from made.values()
        _usb_volume_note(result, usb_matched, "entry(ies)")
        result.summary.update(files=len(found), problems=len(problems), repeated=repeated[0])
        if repeated[0]:
            result.notes.append(f"{repeated[0]} entry(ies) the same in every column as an earlier one of the same "
                                f"file are not rows of their own: `times` says how many of each the file holds")
        result.notes.append(f"{len(found)} jump list file(s); times are UTC; mru_position is the entry's place in "
                            f"DestList (0 first); access_count is recorded from DestList version 2 (Windows 10) on; "
                            f"application is from a short table of common AppIDs")
        result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)
        result.notes.extend(problems)

    return _simple_result("jumplists", JUMPLIST_COLUMNS, rows)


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


def run_shellbags(session, opts, log) -> Result:
    """Shellbags (shortcuts.py): the BagMRU keys of each NTUSER.DAT and UsrClass.dat named (or under each folder
    named), or with none of every user's, with their transaction logs replayed: one row per folder, with its shell
    item's type and times, its MRU position and the keys' last-written times."""
    from . import shortcuts, timezone, winsys

    def hive_kind(name):
        lower = name.lower()
        return "ntuser" if lower == "ntuser.dat" else "usrclass" if lower == "usrclass.dat" else None

    found, missing = _artifact_files(session, opts, shortcuts.USER_HIVES, lambda name: hive_kind(name) is not None)
    found = {k: v for k, v in found.items() if not v["deleted"]}
    log(f"reading {len(found)} user hive(s)")
    problems = []

    def rows(result):
        for (path, _deleted), row in sorted(found.items()):
            kind = hive_kind(path.rsplit("/", 1)[1])
            try:
                hive, _replayed, _logs = timezone.load_hive(session.volume, session.disk, session.index, row)
            except Exception as exc:
                problems.append(f"{cli._printable(path)}: {cli._printable(winsys._hive_error(path, exc))}")
                continue
            told = []
            for root in shortcuts.USRCLASS_BAGS if kind == "usrclass" else shortcuts.NTUSER_BAGS:
                for bag in shortcuts.walk_bags(hive, root, told):
                    ref = bag.file_reference
                    note = bag.problem
                    if bag.item_type == "ZIP_CONTENT":
                        # The cdexp MCP server's round 29: an agent took a zip folder's folder_written (19:54) for the
                        # time the zip was opened (20:44:18)
                        said = ("folder_written is when this folder's own subkey was last written, as something inside "
                                "it was opened or reordered: not when the zip was opened"
                                + ("; key_written, with this at MRU position 0, is when it was last the one opened in "
                                   "its parent" if bag.mru_position == 0 else
                                   "; it was not the last opened in its parent, so no time here dates its opening"))
                        note = "; ".join(filter(None, [note, said]))
                    yield {"hive": path, "user": shortcuts.user_of(path), "key": bag.key, "slot": bag.slot,
                           "mru_position": bag.mru_position, "path": bag.path, "item_type": bag.item_type,
                           "key_written": _ns_text(bag.written), "folder_written": _ns_text(bag.folder_written),
                           "item_modified": _ns_text(bag.modified), "item_created": _ns_text(bag.created),
                           "item_accessed": _ns_text(bag.accessed),
                           "mft_entry": ref & 0xFFFFFFFFFFFF if ref else None,
                           "mft_sequence": ref >> 48 if ref else None, "device": bag.device, "note": note}
            problems.extend(f"{cli._printable(path)}: {cli._printable(t)}" for t in registry.add_lookup_notes(told, hive))
        result.summary.update(hives=len(found), problems=len(problems))
        result.notes.append(f"{len(found)} user hive(s), transaction logs replayed; times are UTC; key_written is the "
                            f"key holding the value (its last write; on the row at mru_position 0 that is "
                            f"probably when the item was last opened, the last change the key records), folder_written the folder's own subkey "
                            f"(written when something inside it was opened or reordered, not when the folder itself "
                            f"was opened); item_* are the shell item's own copy of the folder's times, as Explorer "
                            f"saw them then: MS-DOS date-times in UTC (libfwsi's format documents it, and a "
                            f"folder's NTFS created time read against its shell item's agrees), rounded up to 2 "
                            f"seconds. On a FAT or exFAT volume, which records its writer's local clock, Windows "
                            f"converted that to UTC by the machine's zone when it read it. A modified time before the "
                            f"created time is a copy's: a copy keeps the modified time and gets a new created time")
        result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)
        result.notes.extend(problems)

    return _simple_result("shellbags", SHELLBAG_COLUMNS, rows)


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


WEBAPP_COLUMNS = ["application", "version", "folder", "root", "named_by", "marker", "marker_modified", "note", "url",
                  "requests", "first_request", "last_request", "clients"]
ZFS_HISTORY_COLUMNS = ["time", "txg", "kind", "command", "event", "detail", "dataset", "hostname", "uid", "zone"]


def run_zfs_history(session, opts, log) -> Result:
    """A ZFS pool's history (zfs/history.py), as `zpool history -il` shows it: every zpool and zfs command run on the
    pool, with its time (UTC), host and uid, and ZFS's own internal events (the dataset, txg and detail of each)."""
    from datetime import datetime, timezone

    from .zfs import history

    fs = getattr(session.volume, "fs", None)
    if session.volume.fs_type != "zfs" or getattr(fs, "pool", None) is None:
        raise SystemExit("zfs-history reads a ZFS dataset's volume (PART:zfsID): its pool's history")
    log(f"reading the history of {fs.pool.describe()}")
    problems: list[str] = []
    found = history.records(fs.pool.mos, problems)

    def when(seconds):
        return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") \
            if isinstance(seconds, int) and 0 <= seconds < 1 << 40 else None

    rows = []
    for r in found:
        command = r.get("history command")
        rows.append({"time": when(r.get("history time")), "txg": r.get("history txg"),
                     "kind": "command" if command is not None else "internal", "command": command,
                     "event": r.get("internal_name") or r.get("history internal name"),
                     "detail": r.get("history internal str"), "dataset": r.get("dsname") or r.get("history dsname"),
                     "hostname": r.get("history hostname"), "uid": r.get("history who"), "zone": r.get("history zone")})
    result = _simple_result("zfs-history", ZFS_HISTORY_COLUMNS, lambda result: iter(rows))
    commands = sum(1 for row in rows if row["kind"] == "command")
    result.summary.update(records=len(rows), commands=commands, internal=len(rows) - commands,
                          hosts=sorted({row["hostname"] for row in rows if row["hostname"]}))
    result.notes.extend(problems)
    result.notes.append(f"{len(rows)} record(s) of pool {fs.pool.name!r}: {commands} command(s) as typed, the rest "
                        f"ZFS's own events; times are UTC (the pool records seconds since 1970)")
    return result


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


def run_webapps(session, opts, log) -> Result:
    """The web applications a Linux server serves (webapps.py): each document root and alias its Apache or nginx
    configuration names, and the usual roots; under them each known application with its version from its own file,
    and every folder that holds none (the MCP server's eval round r1204)."""
    from . import webapps

    log("reading the web server's configuration and its roots")
    rows, notes = webapps.find(session.volume, session.disk, session.index)
    servers = [r for r in rows if r["named_by"] == webapps.SERVER_SOURCE]
    removed = [r for r in rows if r["application"] and (r["note"] or "").endswith(webapps.REMOVED_NOTE)]
    found = [r for r in rows if r["application"] and r["named_by"] != webapps.SERVER_SOURCE and r not in removed]
    result = _simple_result("webapps", WEBAPP_COLUMNS, lambda result: iter(rows))
    result.summary.update(applications=len(found), folders_without=len(rows) - len(found) - len(servers) - len(removed),
                          roots=len({r["root"] for r in rows if r["root"]}), server_packages=len(servers),
                          removed_packages=len(removed))
    result.notes.extend(notes)
    result.notes.append(f"{len(found)} known application(s) by their own files, "
                        f"{result.summary['folders_without']} folder(s) "
                        f"under a root holding none (read them: an application the table does not know, or files "
                        f"put there by hand); packaged ones are in `packages` too"
                        + (f"; {len(servers)} row(s) are the web server's and PHP's packages installed now, with "
                           f"their versions (dpkg's status)" if servers else "")
                        + (f"; {len(removed)} packaged application(s) removed, not served now" if removed else ""))
    return result


PACKAGE_COLUMNS = ["source", "time", "time_local", "action", "package", "arch", "version", "old_version", "status",
                   "installed_now", "commandline", "requested_by", "by_hand", "note"]
PACKAGE_LOGS = __import__("re").compile(r"(?i)^/var/log/(?:dpkg\.log|apt/history\.log)(?:\.\d+)?(?:\.gz)?$")


def run_packages(session, opts, log) -> Result:
    """Linux packages (packages.py): dpkg's status, dpkg.log and apt's history (rotated copies too), and rpmdb.sqlite;
    local times converted with the volume's zone."""
    import zoneinfo

    from . import packages, timezone

    index = session.index
    zone_name = None
    try:
        finding = timezone.unix(session.volume, session.disk, index)
        zone_name = finding.get("name") if finding else None
        zone = zoneinfo.ZoneInfo(zone_name) if zone_name else None
    except Exception:
        zone = None
    sources = []
    for path in ("/var/lib/dpkg/status", "/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages"):
        # a live one first; a deleted one only where there is none, and read as what it is: index.lookup gave a
        # deleted dpkg status where no live one was, and its packages were listed "installed now" (the engineering
        # review's D-433)
        found = [r for r in index.lookup_all(path) if r["kind"] == "file"]
        row = next((r for r in found if not r["deleted"]), found[0] if found else None)
        if row is not None:
            sources.append((path, row))
    for row in index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND "
                                "(parent_path = '/var/log' OR parent_path = '/var/log/apt') ORDER BY path"):
        if PACKAGE_LOGS.match(row["path"]):
            sources.append((row["path"], row))
    log(f"reading {len(sources)} package record file(s)")
    problems: list = []

    # apt's history keeps each run's command line. The installer runs apt with -o APT::Status-Fd=N (its progress
    # pipe); one a person or a script ran has none: the installs run outside the installer, after the system was installed, are what an
    # examiner looks for (the cdexp MCP server's round 29: the webserver's last, `apt-get install eggdrop`, a month
    # after the installer, was missed among 2,066 rows two rounds running)
    typed: dict = {}            # command line -> [first time, requested_by, packages]
    installer_end = [None]

    def by_hand(commandline: str | None) -> bool:
        return bool(commandline) and "APT::Status-Fd" not in commandline and \
            not commandline.startswith(("/usr/bin/unattended-upgrade", "/usr/sbin/unattended-upgrade"))

    def rows(result):
        listed, times_seen, capped = 0, set(), False
        in_status: dict = {}            # package -> dpkg's Status, when dpkg's status was read
        live_dpkg = any(p == "/var/lib/dpkg/status" and not r["deleted"] for p, r in sources)
        last_seen: dict = {}            # package -> (UTC ns, action, log, version) of the logs' latest record of it
        for path, row in sources:
            name = path.rsplit("/", 1)[1]
            try:
                if path.endswith("/Packages"):
                    problems.append(f"{path}: rpm's Berkeley DB package database is not read (rpmdb.sqlite is)")
                    continue
                data = _read_capped(session, row, packages.MAX_LOG)
                if name == "status":
                    was = bool(row["deleted"])          # a deleted status: what it said, never what is installed now
                    found = ({"action": ("installed when this deleted status was written" if was else "installed now")
                              if (status or "").endswith(" installed") else f"listed ({status})",
                              "package": pkg, "arch": arch, "version": version, "status": status,
                              **({"note": "from a deleted dpkg status (no live one is on the volume)"} if was else {})}
                             for pkg, arch, version, status in packages.dpkg_status(data.decode("utf-8", "replace")))
                elif name == "rpmdb.sqlite":
                    found = packages.rpm_sqlite(data, problems)
                elif name.startswith("dpkg.log"):
                    found = packages.dpkg_log(packages.decompress(data, name).decode("utf-8", "replace"), zone,
                                              times_seen)
                else:
                    found = packages.apt_history(packages.decompress(data, name).decode("utf-8", "replace"), zone,
                                                 times_seen)
                for item in found:
                    commandline, when = item.get("commandline"), item.get("time")
                    if name == "status" and item.get("package"):
                        in_status[item["package"]] = item.get("status") or ""
                    elif item.get("package") and when is not None and name != "rpmdb.sqlite":
                        held = last_seen.get(item["package"])
                        if held is None or when >= held[0]:
                            last_seen[item["package"]] = (when, item.get("action"), path, item.get("version"))
                    if commandline and not by_hand(commandline) and when is not None and \
                            (installer_end[0] is None or when > installer_end[0]):
                        installer_end[0] = when
                    if by_hand(commandline) and item.get("action") in ("install", "reinstall"):
                        seen = typed.setdefault(commandline, [when, item.get("requested_by"), []])
                        if when is not None and (seen[0] is None or when < seen[0]):
                            seen[0] = when
                        if item.get("package") and len(seen[2]) < 50:
                            seen[2].append(item["package"])
                        item = dict(item, note="; ".join(filter(None, [
                            item.get("note"), "by a command run outside the installer (apt's command line: typed "
                            "by hand, or run by a script)"])))
                    # as a field too, where apt recorded the command line (the MCP server matched the note's words;
                    # its list of 2026-12-19): true for a command run outside the installer, false for the installer's
                    # own, empty where no command line was recorded (dpkg.log keeps none)
                    item = dict(item, by_hand=by_hand(commandline) if commandline else None)
                    listed += 1
                    if listed > packages.MAX_ROWS:
                        # stopped here, and the summary and notes below still filled in (a return skipped them:
                        # the engineering review's D-433)
                        problems.append(f"more than {packages.MAX_ROWS} rows: the rest are not listed")
                        capped = True
                        break
                    # whether the package is installed now, on every row (the MCP server's round r1218: the logs'
                    # rows had to be matched to the status by hand): by the live dpkg status, read first; an rpm
                    # database lists only installed ones; null where neither was read
                    pkg = item.get("package")
                    now = (True if name == "rpmdb.sqlite" or path.endswith("/rpm/Packages") else
                           (in_status.get(pkg) or "").endswith(" installed") if live_dpkg and pkg else None)
                    yield {"source": path, "time": packages.utc_text(item.get("time")),
                           "time_local": item.get("time_local"), "action": item.get("action"),
                           "package": pkg, "arch": item.get("arch"), "version": item.get("version"),
                           "old_version": item.get("old_version"), "status": item.get("status"),
                           "installed_now": now,
                           "commandline": item.get("commandline"), "requested_by": item.get("requested_by"),
                           "by_hand": item.get("by_hand"), "note": item.get("note")}
            except Exception as exc:
                problems.append(f"{cli._printable(path)}: not read: {cli._printable(str(exc))[:200]}")
            if capped:
                break
        # Each package the logs show that dpkg's status does not list as installed: its state now and the logs'
        # last record of it, so installed-then-removed is one row (the MCP server's round r1212: phpMyAdmin in apt's
        # history, absent from the status, read as a lookup that failed)
        gone = 0
        if not capped and any(p == "/var/lib/dpkg/status" and not r["deleted"] for p, r in sources) and in_status:
            for package in sorted(last_seen):
                status = in_status.get(package)
                if status is not None and status.endswith(" installed"):
                    continue
                when, action, where, version = last_seen[package]
                state = ("not in dpkg's status (purged, or its record lost)" if status is None else
                         "removed, its configuration files kept" if status.endswith(" config-files") else
                         "purged" if status.endswith(" not-installed") else status)
                gone += 1
                listed += 1
                if listed > packages.MAX_ROWS:
                    problems.append(f"more than {packages.MAX_ROWS} rows: the rest are not listed")
                    break
                yield {"source": "(dpkg's status and the logs)", "time": packages.utc_text(when), "time_local": None,
                       "action": f"state now: {state}", "package": package, "arch": None, "version": version,
                       "old_version": None, "status": status, "installed_now": False, "commandline": None,
                       "requested_by": None, "note": f"the logs' last record of it: {action} ({where})"}
        result.summary.update(files=len(sources), rows=listed, problems=len(problems), installs_by_hand=len(typed),
                              not_installed_now=gone)
        if gone:
            result.notes.append(f"{gone} package(s) the logs show are not installed now (action \"state now: ...\", "
                                f"source \"(dpkg's status and the logs)\"): removed, purged, or gone from dpkg's "
                                f"status; time is the logs' last record of each")
        if typed:
            ordered = sorted(typed.items(), key=lambda kv: (kv[1][0] is None, kv[1][0] or 0))
            end = installer_end[0]

            def after(when):
                if end is None or when is None or when <= end:
                    return ""
                days = (when - end) / 86_400e9
                return f", {days:.0f} days after the installer" if days >= 1 else f", {days * 24:.1f} h after the installer"
            said = "; ".join(f"{packages.utc_text(when) or '?'} `{cli._printable(command)}`"
                             + (f" (by {cli._printable(who)})" if who else "") + after(when)
                             + f": {', '.join(sorted(set(pkgs))[:8])}" + (" ..." if len(set(pkgs)) > 8 else "")
                             for command, (when, who, pkgs) in ordered[-30:])
            result.notes.append(
                f"{len(typed)} install command(s) run outside the installer, by hand or by a script (apt's history: "
                f"without the installer's progress pipe, "
                f"APT::Status-Fd)" + (f"; the installer's last ran {packages.utc_text(end)}" if end else "")
                + (f"; the last 30 of them" if len(typed) > 30 else "") + ", oldest first: " + said)
        result.notes.append(f"{len(sources)} file(s), {listed} row(s); dpkg.log and apt's history record local "
                            f"time: converted with the volume's zone ({zone_name or 'not found: times are left out'}); "
                            f"time_local is as the log has it")
        result.notes.extend(sorted(times_seen))
        result.notes.extend(problems)

    return _simple_result("packages", PACKAGE_COLUMNS, rows)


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


def run_nonzero_map(session, opts, log) -> Result:
    """A map of the volume's non-zero ranges (nonzero.py): runs of at least min_run bytes, joined across shorter
    zero gaps, as offsets into the volume; any volume, with or without a file system, and no index needed (the MCP
    server's round r1109, carried over)."""
    from . import nonzero, rawread

    def number(name, default):
        value = getattr(opts, name, None)
        if value is None or value == "":
            return default
        try:
            return rawread.parse_number(value, name)
        except ValueError as exc:
            raise SystemExit(str(exc))

    volume, disk = session.volume, session.disk
    start, min_run = number("start", 0), number("min_run", 1 << 20)
    granularity, max_runs = number("granularity", 4096), number("max_runs", 1000)
    place = volume.offset if volume.is_contiguous else None
    # --live: how much of each run is in live files' extents, so what is left is what no live file accounts for
    # (asked by the MCP server, 2026-11-12: its "bytes nothing accounts for" took the recovery jobs' runs off the
    # map, and had nothing to take live files off with). From the owner analysis's extent table, built here if
    # it is not there; it needs the volume's index, which the map alone does not.
    table, no_extents = None, False
    if getattr(opts, "live", False):
        from . import owner

        table = owner.build(volume, session.index, log)
        import sqlite3

        db = sqlite3.connect(sqlite_path(table))
        try:
            located = db.execute("SELECT count(*) FROM extents").fetchone()[0]
        finally:
            db.close()
        if not located:
            # A reader that gives no file's place on the volume (APFS, here): every run would read "0 live", which
            # says the opposite of what is known (found 2026-11-12 on the APFS test image). Not given, and said.
            table, no_extents = None, True

    def prefetch(pieces):
        if place is not None and hasattr(disk, "prefetch_ranges"):
            disk.prefetch_ranges([(place + offset, length) for offset, length in pieces])

    try:
        found = nonzero.scan(volume.fh, volume.size, start, min_run, granularity, max_runs, log, prefetch)
        head = next(found)              # the options are checked before anything is read
    except ValueError as exc:
        raise SystemExit(f"nonzero-map: {exc}")

    live_total, cut_ranges = [0], [0]
    from . import filetype

    def first_bytes(at: int, length: int) -> str | None:
        """What the bytes at `at` begin with, by the formats file-types knows (the MCP server's round r1218: the
        unplaced runs were untyped): a format's signature, "text", or None when nothing matches. A run starts at a
        non-zero block, which can begin with zero sectors (a volume that does not start on a block of the scan):
        those are skipped, and the match is said with where it is, "PNG image (at +3584)"."""
        try:
            volume.fh.seek(at)
            block = volume.fh.read(min(length, granularity))
        except (OSError, ValueError):
            return None
        skip = next((o for o in range(0, len(block), 512) if any(block[o:o + 512])), None)
        if skip is None:
            return None
        start, left = at + skip, length - skip

        def read(offset, n):
            n = max(0, min(n, left - offset))
            volume.fh.seek(start + offset)
            return volume.fh.read(n)
        try:
            found = filetype.identify(read, left)
        except (OSError, ValueError):
            return None
        if not found:
            return None
        return found["type"] + (f" (at +{skip})" if skip else "")

    def rows(result):
        item = head
        while True:
            if isinstance(item, dict):
                totals = item
                break
            offset, length = item
            in_live = gaps = gap_count = typed = None
            if table is not None:
                # where, not only how much: the parts of the run in no live file, as OFFSET+LENGTH of the volume
                # (asked by the MCP server, 2026-11-12: with the total alone its "not recovered and not live" was
                # a bound)
                spans = owner.live_spans(session.index, table, offset, offset + length)
                in_live = sum(end - begin for begin, end in spans)
                live_total[0] += in_live
                holes, at = [], offset
                for begin, end in spans + [(offset + length, offset + length)]:
                    if begin > at:
                        holes.append((at, begin - at))
                    at = max(at, end)
                gap_count = len(holes)
                cut_ranges[0] += max(0, gap_count - MAX_NOT_LIVE_RANGES)
                gaps = ";".join(f"{o}+{n}" for o, n in holes[:MAX_NOT_LIVE_RANGES])
                typed = ";".join(f"{o}+{n}: {kind}" for o, n in holes[:MAX_NOT_LIVE_TYPED]
                                 if (kind := first_bytes(o, n))) or None
            yield {"offset": offset, "length": length, "end": offset + length,
                   "disk_offset": place + offset if place is not None else None,
                   "first_bytes_type": first_bytes(offset, length), "live_bytes": in_live,
                   "not_live": gaps, "not_live_ranges": gap_count, "not_live_first_bytes": typed}
            item = next(found)
        result.summary.update(volume_size=volume.size, volume_disk_offset=place, scanned_from=start,
                              min_run=min_run, granularity=granularity, **totals)
        result.notes.append(
            f"bytes {start} to {totals['scanned_to']} of the volume's {volume.size}: {totals['runs']} non-zero "
            f"run(s) of at least {min_run} bytes, {totals['run_bytes']} bytes in all; a run joins non-zero "
            f"{granularity}-byte blocks across zero gaps shorter than {min_run} bytes, so it can hold zeros; "
            f"{totals['small_runs']} shorter run(s) ({totals['small_bytes']} bytes) are not listed. Offsets are the "
            f"volume's" + (f"; disk_offset adds its place on the disk, {place}" if place is not None else
                           " (it is not one range of the disk: no disk_offset)")
            + ". A zero block says only that its bytes are zero: unwritten, wiped, and a file's own zeros read "
              "alike. first_bytes_type is what a run's first bytes match among the formats file-types knows (a "
              "signature, or text), empty when none: it says what begins there, not what the whole run is"
            + (f"; not_live_first_bytes does the same for each of a run's first {MAX_NOT_LIVE_TYPED} not-live ranges "
               f"that match one, as OFFSET+LENGTH: TYPE" if table is not None else ""))
        if no_extents:
            result.summary.update(live=False, live_not_available=volume.fs_type or "no file system")
            result.notes.append(
                f"live_bytes is not given: no file of this volume could be located on it"
                + (f" (the {volume.fs_type} reader gives no file's place on the volume)" if volume.fs_type else
                   " (no file system was recognized)")
                + ", so which of a run's bytes are a live file's is not known. It is not that none are")
        if table is not None:
            import sqlite3

            db = sqlite3.connect(sqlite_path(table))
            try:
                unknown = int(dict(db.execute("SELECT key, value FROM meta")).get("unknown") or 0)
            finally:
                db.close()
            result.summary.update(live=True, live_bytes=live_total[0],
                                  not_live_bytes=totals["run_bytes"] - live_total[0], files_not_located=unknown,
                                  not_live_ranges_not_listed=cut_ranges[0])
            result.notes.append(
                f"live_bytes is how much of each run lies in the extents of live files (not deleted, by "
                f"the index): {live_total[0]} of the runs' {totals['run_bytes']} bytes, so "
                f"{totals['run_bytes'] - live_total[0]} are in no live file. Those are not all remnants: the file "
                f"system's own structures that are not files (boot sectors, bitmaps, inode tables, journals), "
                f"deleted files' data, the zero gaps a run joins across, and (except on NTFS, UDF, ext and XFS, where "
                f"they count as live) folders' own blocks are among them. A file's blocks count whole, so the "
                f"slack after its end is in the live figure, and so are zeros a file holds"
                + ". not_live lists each run's parts in no live file as OFFSET+LENGTH of the volume, joined by ;"
                + (f" (the first {MAX_NOT_LIVE_RANGES} of a run: {cut_ranges[0]} more are counted in "
                   f"not_live_ranges and not listed; a narrower scan lists them)" if cut_ranges[0] else "")
                + (f". {unknown} file(s) of the index, deleted ones among them, could not be located (resident, "
                   f"compressed or damaged): a live one's bytes count as in no live file" if unknown else ""))
        if totals.get("bytes_not_stored"):
            result.notes.append(f"{totals['bytes_not_stored']} bytes were not read: the image never stored them (its "
                                f"own block map says so, or they are holes of a sparse file), so they read as zeros")
        if totals["truncated"]:
            result.notes.append(f"stopped at {totals['max_runs']} runs: scan on with start {totals['next_offset']} "
                                f"(--start, API start)")
        if totals["read_ended_early"]:
            result.notes.append(f"warning: the read ended early, at byte {totals['scanned_to']} of the volume's "
                                f"{volume.size}: the rest was not looked at, and is not shown to be zero")

    return _simple_result("nonzero-map", NONZERO_COLUMNS, rows)


FREE_SEARCH_COLUMNS = ["offset", "disk_offset", "block", "pattern", "encoding", "context"]


def run_free_search(session, opts, log) -> Result:
    """A keyword search of an ext volume's free blocks only (freesearch.py)."""
    from . import freesearch

    fs, layout, notes = _ext_layout(session, "free-search")
    try:
        regex, names, longest = freesearch.compile_patterns(list(getattr(opts, "text", None) or []),
                                                            list(getattr(opts, "hex", None) or []),
                                                            bool(getattr(opts, "ignore_case", False)))
    except ValueError as exc:
        raise SystemExit(f"free-search: {exc}")
    log("reading the block bitmaps")
    runs = freesearch.ext_free_runs(layout, notes)
    free = sum(count for _, count in runs) * layout.block_size
    limit = getattr(opts, "max_bytes", None)
    log(f"{free >> 20} MiB of free space in {len(runs)} runs (of {layout.block_count * layout.block_size >> 20} MiB); "
        f"reading {min(free, limit) >> 20 if limit else free >> 20} MiB")
    volume, disk = session.volume, session.disk
    place = getattr(volume, "offset", None) if getattr(volume, "is_contiguous", False) else None

    def prefetch(pieces):
        if place is not None and hasattr(disk, "prefetch_ranges"):
            disk.prefetch_ranges([(place + offset, length) for offset, length in pieces])

    def rows(result):
        count = 0
        for hit in freesearch.search(fs.fh, runs, layout.block_size, regex, names, longest, prefetch, log,
                                     max_bytes=limit, notes=notes):
            count += 1
            yield {**hit, "disk_offset": place + hit["offset"] if place is not None else None}
        result.summary.update(hits=count, free_bytes=free, runs=len(runs))
        result.notes.append(f"{count} hit(s) in the free blocks the block bitmaps give; offset is the volume's, "
                            f"disk_offset the disk's; context shows the bytes around each hit as text, the hit in "
                            f"brackets. What the free space held is not always a deleted file's: ext-deleted names "
                            f"deleted files and their blocks, and owner says what holds an offset now")
        result.notes.extend(notes)

    return _simple_result("free-search", FREE_SEARCH_COLUMNS, rows)


GDRIVE_COLUMNS = ["user", "folder", "source", "time", "event", "name", "path", "doc_id", "ino", "mft_entry",
                  "mft_sequence", "file_now", "size", "modified", "created", "checksum", "shared", "value", "state", "where", "line",
                  "note"]
GDRIVE_FILES = re.compile(r"(?i)^(?P<folder>/(?:users|documents and settings)/[^/]+/(?:appdata/local|local settings/"
                          r"application data|library/application support)/google/drive/[^/]+)/"
                          r"(?P<name>snapshot\.db|sync_config\.db|sync_log\.log)(?P<wal>-wal)?$")
MAX_GDRIVE_FILE = 256 << 20


MAX_GDRIVE_SHADOWS = 64        # shadow copies listed in google-drive's summary


def run_google_drive(session, opts, log) -> Result:
    """Google Drive's desktop client (gdrive.py): each account folder's sync_log.log, snapshot.db and sync_config.db
    with their -wal files, live or deleted (signing out deletes the databases), in every user's AppData (or under
    each folder named)."""
    from . import gdrive, shortcuts

    found, missing = _artifact_files(session, opts, GDRIVE_FILES,
                                     lambda name: name.lower().rstrip("-wal") in ("snapshot.db", "sync_config.db",
                                                                                  "sync_log.log")
                                     or name.lower() in ("snapshot.db-wal", "sync_config.db-wal"))
    folders: dict = {}
    for (path, deleted), row in sorted(found.items(), key=lambda kv: kv[0][1]):     # a live file before a deleted one
        match = GDRIVE_FILES.match(path)
        if match:
            key = (match["name"].lower() + (match["wal"] or ""))
            folders.setdefault(match["folder"], {}).setdefault(key, (row, bool(deleted)))
        else:
            # under a folder named with --path, outside a user's AppData: its own folder is the account folder (they
            # were dropped, with no word, against "or under each folder named": the engineering review's D-425)
            parent, _, name = path.rpartition("/")
            folders.setdefault(parent or "/", {}).setdefault(name.lower(), (row, bool(deleted)))
    log(f"reading {len(folders)} Google Drive account folder(s)")
    problems = []
    ntfs = session.volume.fs_type == "ntfs"
    if ntfs:
        from . import journal

        now = journal.Paths(getattr(session.volume, "fs", None), {})   # whether a file ID's MFT record holds it now

    def read(row):
        return _read_capped(session, row, MAX_GDRIVE_FILE) if row is not None else None

    shadows_found: dict = {}

    def shadows_hint() -> str:
        """Where the databases may still be live: this volume's shadow copies (NTFS), by label and date; kept as the
        summary's shadows too ([{label, made}]: the MCP server matched the hint's words, its list of 2026-12-19)."""
        label = str(getattr(session.volume, "label", ""))
        if not ntfs or "@vss" in label or not hasattr(session.volume, "fh"):
            return ""
        if "found" not in shadows_found:
            try:
                from .disk import shadow_copies

                shadows_found["found"] = shadow_copies(session.volume.fh)
            except Exception:
                shadows_found["found"] = []
        found = shadows_found["found"]
        if not found:
            return ""
        named = ", ".join(f"{label}@vss{index} (made {cli._time(created)})" for index, created, _ in found[:8])
        return (f"; the volume's shadow copies may hold them live: run google-drive on {named}"
                + (f" and {len(found) - 8} more" if len(found) > 8 else ""))

    states: dict = {}

    def rows(result):
        from . import sqlitecarve

        listed = 0
        for folder, files in sorted(folders.items()):
            notes: list = []
            user = shortcuts.user_of(folder + "/")
            gone = [name for name, (_, deleted) in files.items() if deleted]
            events = []
            try:
                if "sync_log.log" in files:
                    text = read(files["sync_log.log"][0]).decode("utf-8", "replace")
                    events += list(gdrive.log_events(text, notes))
                for name in ("snapshot.db", "sync_config.db"):
                    held = files.get(name)
                    # each database's state, as fields: present, deleted (read where its data still is), and sqlite
                    # (whether its first bytes are SQLite's header; null where none was read). A deleted file whose
                    # clusters were used again is both deleted and not SQLite (the MCP server matched the note's
                    # words; its list of 2026-12-19, item 4)
                    state = states.setdefault(folder, {})[name] = {
                        "present": held is not None, "deleted": bool(held and held[1]), "sqlite": None}
                    if name in files or name + "-wal" in files:
                        data = read(files.get(name, (None, False))[0])
                        if data is not None and held is not None:
                            state["sqlite"] = data.startswith(sqlitecarve.HEADER)
                        wal = read(files.get(name + "-wal", (None, False))[0])
                        events += list(gdrive.database_rows(name, data, wal, notes))
                gdrive.match_lost_inos(events)
            except Exception as exc:
                problems.append(f"{cli._printable(folder)}: {cli._printable(str(exc))[:300]}")
                continue
            for event in events:
                listed += 1
                ino = event.get("ino")
                yield {"user": user, "folder": folder, "source": event.get("source"), "time": _ns_text(event.get("time")),
                       "event": event.get("event"), "name": event.get("name"), "path": event.get("path"),
                       "doc_id": event.get("doc_id"), "ino": ino,
                       "mft_entry": ino & 0xFFFFFFFFFFFF if ntfs and isinstance(ino, int) else None,
                       "mft_sequence": ino >> 48 if ntfs and isinstance(ino, int) else None,
                       "file_now": now.file_now((ino & 0xFFFFFFFFFFFF, ino >> 48))
                       if ntfs and isinstance(ino, int) else None,
                       "size": event.get("size"), "modified": _ns_text(event.get("modified")),
                       "created": _ns_text(event.get("created")), "checksum": event.get("checksum"),
                       "shared": event.get("shared"), "value": event.get("value"), "state": event.get("state"),
                       "where": event.get("where"), "line": event.get("line"), "note": event.get("note")}
            if gone:
                problems.append(f"{cli._printable(folder)}: deleted, read where their data still is: "
                                + ", ".join(sorted(gone)) + shadows_hint())
            problems.extend(f"{cli._printable(folder)}: {cli._printable(n)}" for n in notes)
        label = str(getattr(session.volume, "label", ""))
        result.summary.update(folders=len(folders), rows=listed, problems=len(problems), databases_state=states,
                              shadows=[{"label": f"{label}@vss{index}", "made": cli._time(created)}
                                       for index, created, _ in shadows_found.get("found", [])[:MAX_GDRIVE_SHADOWS]])
        result.notes.append(f"{len(folders)} Google Drive account folder(s), {listed} row(s); times UTC (the log's "
                            f"lines carry their offset); state: a database row live, in an older copy of its page, "
                            f"or deleted (read from free space: a deleted row, or one an update left behind); "
                            f"doc_id is the item's ID in its drive.google.com link"
                            + ("; ino is the NTFS file reference: mft_entry and mft_sequence, and file_now says "
                               "whether that MFT record holds the file now" if ntfs else ""))
        result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)
        result.notes.extend(problems)
        drivefs = [r["path"] for r in session.index.db.execute(
            "SELECT path FROM entries WHERE kind = 'dir' AND name = 'DriveFS' COLLATE NOCASE ORDER BY deleted, path "
            "LIMIT 11")]
        if drivefs:          # limit gdrive-drivefs
            result.summary["drivefs_folders"] = len(drivefs)
            result.notes.append("Drive for desktop (DriveFS) is not read, and its folder is here: "
                                + ", ".join(cli._printable(p) for p in drivefs[:10])
                                + (" and more" if len(drivefs) > 10 else ""))

    return _simple_result("google-drive", GDRIVE_COLUMNS, rows)


STICKY_COLUMNS = ["path", "user", "file_deleted", "source", "note_id", "id_time", "created", "modified", "text",
                  "rtf", "note"]
STICKY_FILES = re.compile(r"(?i)^/(?:users|documents and settings)/[^/]+/(?:appdata/roaming|application data)"
                          r"/microsoft/sticky notes/stickynotes\.snt$")


def run_sticky_notes(session, opts, log) -> Result:
    """Sticky Notes (stickynotes.py): each note of each StickyNotes.snt named (or under each folder named), or with
    none of every user's, live and deleted files; a note's deleted copies from the Metafile and free space."""
    from . import shortcuts, stickynotes

    found, missing = _artifact_files(session, opts, STICKY_FILES, lambda name: name.lower() == "stickynotes.snt")
    log(f"reading {len(found)} Sticky Notes file(s)")
    problems = []

    def rows(result):
        listed = 0
        for (path, deleted), row in sorted(found.items()):
            notes = []
            try:
                data = _read_capped(session, row, stickynotes.MAX_FILE)
                for note in stickynotes.read_snt(data, notes):
                    listed += 1
                    yield {"path": path, "user": shortcuts.user_of(path), "file_deleted": bool(deleted), **note,
                           **{k: _ns_text(note[k]) for k in ("id_time", "created", "modified")}}
            except Exception as exc:
                problems.append(f"{cli._printable(path)}: {cli._printable(str(exc) or type(exc).__name__)}")
            problems.extend(f"{cli._printable(path)}: {cli._printable(n)}" for n in notes)
        result.summary.update(files=len(found), notes=listed, problems=len(problems))
        result.notes.append(f"{len(found)} file(s), {listed} note(s); times UTC: created and modified are the note's "
                            f"storage's, id_time the note ID's own (a version 1 UUID: when Sticky Notes made the ID); "
                            f"source storage is a live note; Metafile is a deleted note's ID, free space the text "
                            f"of a deleted note or an older copy of a live one")
        result.notes.extend(f"not found: {cli._printable(p)}" for p in missing)
        result.notes.extend(problems)

    return _simple_result("sticky-notes", STICKY_COLUMNS, rows)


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


def _pieces_reader(fs, pieces, size: int):
    """read(offset, length) over F2FS pieces (holes as zeros), for filetype.describe."""
    def read(offset: int, length: int) -> bytes:
        end = min(offset + length, size)
        if offset >= end:
            return b""
        out = bytearray(end - offset)
        for start, run, at, inline in pieces:
            lo, hi = max(offset, start), min(end, start + run)
            if lo >= hi:
                continue
            if inline is not None:
                out[lo - offset:hi - offset] = inline[lo - start:hi - start].ljust(hi - lo, b"\0")
            elif at is not None:
                fs.fh.seek(at + lo - start)
                out[lo - offset:hi - offset] = fs.fh.read(hi - lo).ljust(hi - lo, b"\0")
        return bytes(out)
    return read


def _live_overlap(entries):
    """overlaps(offset, length): whether a live file's data runs hold any of those volume bytes now."""
    import bisect

    spans = sorted((at, at + n) for e in entries for at, n in (e.runs or []) if at is not None)
    starts = [a for a, _ in spans]
    widest = max((b - a for a, b in spans), default=0)

    def overlaps(at: int, n: int) -> bool:
        i = bisect.bisect_left(starts, at - widest)
        while i < len(spans) and spans[i][0] < at + n:
            if spans[i][1] > at:
                return True
            i += 1
        return False
    return overlaps


def _read_pieces(fh, pieces, size: int, chunk: int = 1 << 20):
    """The bytes of (file offset, length, volume offset or None, inline bytes or None) pieces, holes as zeros."""
    def zeros(n: int):                  # a hole, in chunks: never one allocation of its whole length
        for here in range(0, n, chunk):
            yield bytes(min(chunk, n - here))

    position = 0
    for start, length, at, inline in pieces:
        if start >= size:
            break
        if start > position:
            yield from zeros(start - position)
        length = min(length, size - start)
        if inline is not None:
            yield inline[:length].ljust(length, b"\0")
        else:
            for here in range(0, length, chunk):
                n = min(chunk, length - here)
                if at is None:
                    yield bytes(n)
                else:
                    fh.seek(at + here)
                    yield fh.read(n).ljust(n, b"\0")
        position = start + length
    if position < size:
        yield from zeros(size - position)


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


def run_reiserfs_deleted(session, opts, log) -> Result:
    """ReiserFS: files and folders the journal's copies of leaves still hold and the live tree does not (cdexp/
    reiserfs.py history): their stat data, the name a logged directory entry gave them, and the data their logged
    items name."""
    import hashlib
    import stat as statmod

    from . import filetype
    from .reiserfs import ReiserFS

    if session.volume.fs_type != "reiserfs" or not isinstance(session.volume.fs, ReiserFS):
        raise SystemExit("reiserfs-deleted works on ReiserFS volumes only")
    fs = session.volume.fs
    found = fs.history(log)
    hashing = not getattr(opts, "no_hash", False)
    overlaps = _live_overlap(fs.entries())
    result = Result("reiserfs-deleted", [(c, c.replace("_", " ")) for c in REISERFS_DELETED_COLUMNS], [], {})
    budget = {"bytes": MAX_TOTAL_HASHED}

    def rows():
        for item in found:
            info = item["stat"]
            mode = info.get("mode")
            kind = ("dir" if statmod.S_ISDIR(mode) else "file" if statmod.S_ISREG(mode) else "symlink"
                    if statmod.S_ISLNK(mode) else "other") if mode is not None else "other"
            size = info.get("size", 0) if kind in ("file", "symlink") else 0
            pieces = fs._pieces(item["object"], size, item["items"]) if size else []
            runs, data_map, complete = _run_columns(pieces, size)
            held = sum(n for _, n, at, inline in pieces if at is not None or inline is not None)
            data = None if kind not in ("file", "symlink") else "empty" if not size else (
                f"{held} of {size} bytes named by the logged items" + ("" if held >= size else
                                                                      " (the rest: no logged item names it)"))
            kinds, digest = {"file_type": None, "type_mismatch": None}, None
            name = item["name"] or f"(object {item['object'][0]}/{item['object'][1]})"
            if kind == "file" and size and held:
                kinds = filetype.describe(name, _pieces_reader(fs, pieces, size), size)
                if hashing and size <= budget["bytes"]:
                    budget["bytes"] -= size
                    sha = hashlib.sha256()
                    for chunk in _read_pieces(fs.fh, pieces, size):
                        sha.update(chunk)
                    digest = sha.hexdigest()
            parent = item["parent_path"]
            path = (f"{parent.rstrip('/')}/{name}" if parent is not None else
                    f"(folder {item['parent'][0]}/{item['parent'][1]})/{name}" if item["parent"] else f"?/{name}")
            yield {"path": path, "name": item["name"], "kind": kind, "size": size if kind != "dir" else None,
                   "object": f"{item['object'][0]}/{item['object'][1]}",
                   "parent_object": f"{item['parent'][0]}/{item['parent'][1]}" if item["parent"] else None,
                   "transaction": item["transaction"], "journal_block": item["journal_block"],
                   "leaf_block": item["leaf"],
                   "modified": cli._time_full(_ns_or_none(info.get("mtime"))),
                   "changed": cli._time_full(_ns_or_none(info.get("ctime"))),
                   "accessed": cli._time_full(_ns_or_none(info.get("atime"))), "data": data,
                   "data_runs": ";".join(f"{a}+{n}" for a, n in runs) or None,
                   "unread_bytes": unread_in_runs(session, runs) if runs else None,
                   "data_map": data_map, "runs_complete": complete,
                   "live_overlap": any(overlaps(a, n) for a, n in runs) if runs else None, **kinds,
                   "sha256": digest, "found_in": item["found_in"]}
        result.summary.update(found=len(found), free_space=sum(i["found_in"] == "free space" for i in found))
        result.notes.append(f"{len(found)} file(s) and folder(s) the journal's copies of leaves, or leaves left in "
                            f"free space, hold and the live tree does not (deleted, or made and removed between "
                            f"commits). ReiserFS logs whole leaves; the journal is a ring, so only its latest "
                            f"transactions are there; a leaf the tree let go when it shrank stays in free space until "
                            f"written over (found_in says which; a free-space find has no transaction, and the "
                            f"journal's copy wins where both hold one). A direct "
                            f"item's bytes are read from that copy; an indirect item's blocks may have "
                            f"been reused since (live_overlap: a live file holds some now). data_runs are volume "
                            f"byte OFFSET+LENGTH ranges, read with {rawread.how_to_read()}; data_map gives each "
                            f"run's place in the file (FILEOFF@VOLOFF+LEN), and runs_complete is false when part of "
                            f"the file has no run")

    def as_csv(rows, _summary):
        yield _csv_line(REISERFS_DELETED_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in REISERFS_DELETED_COLUMNS])

    result.rows = _counting_unread(session, result, rows())
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


def _ns_or_none(seconds):
    return seconds * 1_000_000_000 if seconds else None


def run_f2fs_deleted(session, opts, log) -> Result:
    """F2FS: files whose inodes' older copies are left in the log's node segments (cdexp/f2fs.py history): deleted
    files, with their own name, folder, times and data where it is still named; --earlier adds earlier versions of
    live files. Reads the segment summary area and every node segment."""
    import hashlib
    import stat as statmod

    from . import filetype
    from .f2fs import F2fsFS

    if session.volume.fs_type != "f2fs" or not isinstance(session.volume.fs, F2fsFS):
        raise SystemExit("f2fs-deleted works on F2FS volumes only")
    fs = session.volume.fs
    found = fs.history(log, earlier=bool(getattr(opts, "earlier", False)))
    hashing = not getattr(opts, "no_hash", False)
    overlaps = _live_overlap(fs.entries())
    result = Result("f2fs-deleted", [(c, c.replace("_", " ")) for c in F2FS_DELETED_COLUMNS], [], {})
    budget = {"bytes": MAX_TOTAL_HASHED}

    def rows():
        unknown = 0
        for item in found:
            ino = item["inode"]
            mode = ino["mode"]
            kind = ("dir" if statmod.S_ISDIR(mode) else "file" if statmod.S_ISREG(mode) else "symlink"
                    if statmod.S_ISLNK(mode) else "other")
            pieces, notes = fs.history_pieces(item)
            size = ino["size"] if kind in ("file", "symlink") else 0
            runs, data_map, complete = _run_columns(pieces, size)
            if kind not in ("file", "symlink"):
                data = None
            elif pieces and pieces[0][3] is not None:
                data = "inline: held in the inode copy"
            elif not size:
                data = "empty"
            else:
                held = sum(n for _, n in runs)
                data = (f"{held} of {size} bytes named by the inode copy and the nodes still its own"
                        + (f" ({len(notes)} node(s) freed or reused: their part is unknown)" if notes else ""))
                unknown += bool(notes)
            kinds = {"file_type": None, "type_mismatch": None}
            digest = None
            if kind == "file" and size and pieces:
                read = _pieces_reader(fs, pieces, size)
                kinds = filetype.describe(item["name"], read, size)
                if hashing and size <= budget["bytes"]:
                    budget["bytes"] -= size
                    sha = hashlib.sha256()
                    for chunk in fs.read_pieces(pieces, size):
                        sha.update(chunk)
                    digest = sha.hexdigest()
            parent = item["parent_path"]
            path = (f"{parent.rstrip('/')}/{item['name']}" if parent is not None
                    else f"(folder inode {ino['parent']})/{item['name']}")
            yield {"path": path, "name": item["name"], "kind": kind, "size": size if kind != "dir" else None,
                   "state": item["state"], "node_id": item["nid"], "parent_inode": ino["parent"],
                   "copies": item["copies"], "inode_block": item["block"],
                   "modified": cli._time_full(ino["mtime"]), "changed": cli._time_full(ino["ctime"]),
                   "accessed": cli._time_full(ino["atime"]), "created": cli._time_full(ino["btime"]),
                   "data": data, "data_runs": ";".join(f"{a}+{n}" for a, n in runs) or None,
                   "unread_bytes": unread_in_runs(session, runs) if runs else None,
                   "data_map": data_map, "runs_complete": complete,
                   "live_overlap": any(overlaps(a, n) for a, n in runs) if runs else None, **kinds,
                   "sha256": digest}
        deleted = sum(1 for f in found if f["state"].startswith("deleted"))
        result.summary.update(found=len(found), deleted=deleted)
        result.notes.append(f"{len(found)} file(s) found in older inode copies ({deleted} deleted). F2FS writes "
                            f"every change of a node to a new block, so a deleted file's inode stays in a node "
                            f"segment, with its own name and folder, until the segment is cleaned. Its data is "
                            f"what that copy names: inline bytes, the inode's own addresses, and nodes still its "
                            f"own; live_overlap says a live file holds some of those blocks now (its data was "
                            f"written over); data_runs are volume byte OFFSET+LENGTH ranges, read with "
                            f"{rawread.how_to_read()}; data_map gives each run's place in the file "
                            f"(FILEOFF@VOLOFF+LEN), and runs_complete is false when part of the file has no run")
        if unknown:
            result.notes.append(f"{unknown} file(s) have part of their data in nodes since freed or reused")

    def as_csv(rows, _summary):
        yield _csv_line(F2FS_DELETED_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in F2FS_DELETED_COLUMNS])

    result.rows = _counting_unread(session, result, rows())
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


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


def _udf_removal(item) -> dict:
    """When an entry left the tree: `last_named` is the modified time of its parent's latest version that still named
    it, `removed` that of the next version, the first that does not (both with the version's offset). Writing that
    version is the removal, so `removed` is when it was recorded; `last_named` is the bound before it. Both null when
    the parent's versions do not show it (a folder deleted with its parent has no removal of its own)."""
    def when(version, missing):
        mtime = version.times.get("mtime")      # _time_full gives "-" for none: said in words instead
        return missing if mtime is None else cli._time_full(mtime)

    def said(version):
        if version is None:
            return None
        return f"{when(version, 'not recorded')} (@{version.offset})"
    removed = said(item.removed_by)
    if item.last_named is not None and item.removed_by is None:
        removed = "not in a later version of its folder found: with its folder, or the scan found no later one"
    # the same in plain words, with the name the folder last gave it (the MCP server's round r1220: two timestamps and
    # offsets, read only with the column notes)
    removal = None
    if item.last_named is not None:
        uid = item.unique_id & 0xFFFFFFFF
        name = next((n for n, child, deleted, _ in item.last_named.names if child == uid and not deleted), None)
        shown = f"as {cli._printable(name)!r}" if name else "under a name not read"
        before = when(item.last_named, "a time not recorded")
        if item.removed_by is not None:
            after = when(item.removed_by, "a time not recorded")
            removal = (f"removed from its folder when the folder was written at {after}; the version before, "
                       f"written at {before}, still listed it {shown}")
        else:
            removal = (f"last listed {shown} by its folder's version written at {before}; no later version of the "
                       f"folder was found")
    return {"last_named": said(item.last_named), "removed": removed, "removal": removal}


def _udf_version_times(item) -> str | None:
    """Every File Entry found for an entry, in the order scanned: its byte offset, its size (a file's) and its
    modified time, the one the row describes marked (the MCP server's eval round r1205: the row gave one version's
    times, and `versions` only a count)."""
    if len(item.all_versions) < 2:
        return None
    said = []
    for v in item.all_versions[:MAX_UDF_VERSIONS_SAID]:
        text = f"@{v.offset}: " + ("" if v.is_dir else f"{v.size} bytes, ") + \
            f"modified {cli._time_full(v.times.get('mtime')) or 'not recorded'}"
        said.append(text + (" (this row)" if v is item.version else ""))
    more = len(item.all_versions) - MAX_UDF_VERSIONS_SAID
    return " | ".join(said) + (f" | and {more} more" if more > 0 else "")


MAX_UDF_VERSIONS_SAID = 32


def run_udf_history(session, opts, log) -> Result:
    """UDF: files and folders earlier directory versions name that the current tree no longer reaches
    (cdexp/udfhistory.py). Reads every block of the volume. --extract writes the files whose data is recorded."""
    import hashlib

    from . import udfhistory
    from .udf import UdfFS

    if session.volume.fs_type != "udf" or not isinstance(session.volume.fs, UdfFS):
        raise SystemExit("udf-history works on UDF volumes only")
    fs = session.volume.fs
    found = udfhistory.history(fs, log)
    extract = Path(opts.extract) if getattr(opts, "extract", None) else None
    written, taken, manifest = [], set(), None
    if extract is not None:
        private.make_dirs(extract)
        n = 1
        while True:   # chosen before any file is written: a found file named so never overwrites it, nor it one
            manifest = extract.resolve() / ("cdexp-recovered.csv" if n == 1 else f"cdexp-recovered-{n}.csv")
            if not manifest.exists() and not manifest.is_symlink():
                break
            n += 1
        taken.add(manifest)
    result = Result("udf-history", [(c, c.replace("_", " ")) for c in UDF_HISTORY_COLUMNS], [], {})

    from . import filetype

    hashing = not getattr(opts, "no_hash", False)

    # A deleted folder's row says what of it was found, the rows under its path (round 20: a pointer per folder)
    under: dict = {}
    for item in found:
        parts = item.path.rstrip("/").split("/")
        for i in range(1, len(parts)):
            counts = under.setdefault("/".join(parts[:i]) or "/", [0, 0, 0])
            counts[0 if item.version.is_dir else 1] += 1
            counts[2] += not item.version.is_dir and item.contents.startswith("recorded")

    def inside(item):
        if not item.version.is_dir:
            return None
        folders, files, recorded = under.get(item.path.rstrip("/") or "/", (0, 0, 0))
        if not folders and not files:
            return "nothing under it found"
        return (f"{files} file(s) ({recorded} with data recorded) and {folders} folder(s) under it: the rows whose "
                f"path starts with {item.path.rstrip('/')}/")

    unread_rows = [0]       # rows whose runs hold sectors the image's acquisition could not read

    def rows():
        to_read = None
        if hashing or extract is not None:      # what is read below: the files whose data the disc still records
            to_read = sum(item.version.size for item in found
                          if not item.version.is_dir and item.contents.startswith("recorded"))
        tick = _reading_progress(log, len(found), "file entries found", to_read)
        tick(0, force=True)
        for done, item in enumerate(found, 1):
            tick(done)
            version = item.version
            digest = target = None
            kind = {"file_type": None, "type_mismatch": None}
            readable = not version.is_dir and item.contents.startswith("recorded")
            if readable:
                if version.embedded is not None:
                    data = version.embedded[:version.size]
                    kind = filetype.describe(item.path, lambda o, n: data[o:o + n], version.size)
                else:
                    read, _ = filetype.runs_reader(fs.fh, version.runs, version.size)
                    kind = filetype.describe(item.path, read, version.size)
            if readable and (hashing or extract is not None):
                sha = hashlib.sha256()
                out = None
                if extract is not None:
                    from .files import safe_destination

                    target = safe_destination(extract, {"path": item.path, "deleted": 1, "ref": item.unique_id}, taken)
                    private.make_dirs(target.parent)
                    out = private.create(target)        # private on Windows too (D-301)
                try:
                    for data in udfhistory.chunks(fs, version):
                        sha.update(data)
                        tick(done, len(data))
                        if out is not None:
                            out.write(data)
                finally:
                    if out is not None:
                        out.close()
                digest = sha.hexdigest()
                if target is not None:
                    written.append((item.path, str(target), version.size, digest))
            times = version.times
            pieces, at = [], 0      # each extent at its place in the file: an unrecorded one moves no later run
            for offset, length in version.runs:
                pieces.append((at, length, offset, None))
                at += length
            if version.embedded is not None:
                pieces = [(0, version.size, None, version.embedded)]
            _, data_map, complete = _run_columns(pieces, version.size or 0)

            def unread_counted(runs):
                found_unread = unread_in_runs(session, [(o, n) for o, n in runs if o is not None])
                if found_unread:
                    unread_rows[0] += 1
                return found_unread
            yield {"path": item.path, "kind": "dir" if version.is_dir else "file",
                   "size": None if version.is_dir else version.size, **kind,
                   "earlier_names": " | ".join(item.names[:-1]) or None,
                   "earlier_names_json": json.dumps(item.names[:-1], ensure_ascii=False) if item.names[:-1] else None,
                   "unique_id": item.unique_id, "entry_offset": version.offset,
                   "versions": item.versions, "version_times": _udf_version_times(item),
                   **_udf_removal(item),
                   "contents": item.contents, "inside": inside(item),
                   "data_runs": ";".join(f"{o}+{n}" for o, n in version.runs if o is not None) or None,
                   "data_map": data_map, "runs_complete": complete,
                   "unread_bytes": None if version.is_dir else unread_counted(version.runs),
                   "modified": cli._time_full(times.get("mtime")), "created": cli._time_full(times.get("btime")),
                   "changed": cli._time_full(times.get("ctime")), "accessed": cli._time_full(times.get("atime")),
                   "sha256": digest, "extracted": str(target) if target else None}
        files_found = sum(1 for f in found if not f.version.is_dir)
        result.summary.update(entries=len(found), files=files_found)
        result.notes.append(f"{len(found)} entries ({files_found} files, {len(found) - files_found} folders) found in "
                            f"earlier versions of the directories and no longer in the current tree. A recorded "
                            f"file's sha256 is in its row (unless hashing is off), and extract (--extract) writes "
                            f"the files with a manifest; its data_runs are volume byte OFFSET+LENGTH ranges, read with "
                            f"{rawread.how_to_read()}; they leave out unrecorded extents, so data_map gives each run "
                            f"its place in the file (FILEOFF@VOLOFF+LEN) and runs_complete whether they cover it. "
                            f"A row's file opens as @at:ENTRY_OFFSET (its File Entry, by entry_offset) in cat, stat, "
                            f"cp and the API's entry, download-ticket and download")
        if unread_in_runs(session, []) is None:
            result.notes.append("unread_bytes is empty: this image keeps no record of sectors its acquisition could "
                                "not read (or the volume is not one range of the disk), so whether a row's runs "
                                "hold such sectors is not known from it")
        else:
            result.summary["rows_with_unread_bytes"] = unread_rows[0]
            result.notes.append(f"unread_bytes is how many bytes of a row's runs lie in sectors the image says its "
                                f"acquisition could not read: zeros in the image, not the disc's bytes, so such a "
                                f"row's contents and sha256 are of the image, with those zeros in them, whatever "
                                f"runs_complete says. {unread_rows[0]} row(s) have some")
        if extract is not None:
            with io.TextIOWrapper(private.create(manifest), encoding="utf-8", newline="") as f:
                f.write("path,file,size,sha256\n")
                for path, file, size, digest in written:
                    f.write(f"{_csv_line([path, file, size, digest]).rstrip()}\n")
            result.notes.append(f"{len(written)} file(s) written to {extract} (manifest: {manifest})")

    def as_csv(rows, _summary):
        yield _csv_line(UDF_HISTORY_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in UDF_HISTORY_COLUMNS])

    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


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


def _ext_time(ns) -> str | None:
    return cli._time_full(ns, nine=True) if ns is not None else None


def _ext_dtime(seconds) -> str | None:
    return _ext_time(seconds * 1_000_000_000) if seconds else None


def _ext_layout(session, what):
    from . import extdeleted

    if session.volume.fs_type != "ext":
        raise SystemExit(f"{what} works on ext2, ext3 and ext4 volumes only")
    notes: list[str] = []
    return session.volume.fs, extdeleted.Layout(session.volume.fs, notes), notes


JOURNAL_DEV = 0x8                # ext incompat: this volume is an external journal device
COMPAT_HAS_JOURNAL = 0x4


def _external_journal(session, opts, fs, notes):
    """The jbd2 journal's bytes on another volume of the same disk, named with --journal-volume (an external journal:
    mke2fs -O journal_dev, its own ext superblock, the jbd2 superblock in the block after it), checked to be the one
    this file system names (s_journal_uuid); or None. With no volume named, an external journal gets a note saying where
    it is (the round 14 item: external journals)."""
    import uuid as _uuid

    from .disk import SubFile, get_volume

    sb = fs.sb
    wanted = bytes(sb.s_journal_uuid)
    external = bool(sb.s_feature_compat & COMPAT_HAS_JOURNAL) and not sb.s_journal_inum
    label = getattr(opts, "journal_volume", None)
    if not label:
        if external:
            notes.append(f"the journal is on another device (an external journal, UUID {_uuid.UUID(bytes=wanted)}), "
                         f"not read: name its volume with --journal-volume LABEL (API journal_volume)")
        return None
    if not external:
        raise SystemExit("--journal-volume: this volume's journal is inside it, not on another device")
    try:
        other = get_volume(session.disk, label, getattr(session, "keys", None) or {})
    except Exception as exc:
        raise SystemExit(f"--journal-volume {label}: {cli._printable(str(exc))[:200]}")
    other.fh.seek(1024)
    head = other.fh.read(1024)
    if len(head) < 1024 or struct.unpack_from("<H", head, 0x38)[0] != 0xEF53 or \
            not struct.unpack_from("<I", head, 0x60)[0] & JOURNAL_DEV:
        raise SystemExit(f"--journal-volume {label}: not an ext external journal device (no journal_dev superblock)")
    if head[0x68:0x78] != wanted:
        raise SystemExit(f"--journal-volume {label}: its UUID {_uuid.UUID(bytes=head[0x68:0x78])} is not the one "
                         f"this file system's journal has ({_uuid.UUID(bytes=wanted)})")
    block = 1024 << min(struct.unpack_from("<I", head, 0x18)[0], 6)
    # the jbd2 superblock is in the block after the ext superblock's; the journal's block numbers (s_first, s_maxlen)
    # count from the device's start, as the kernel's do (ext4_get_dev_journal)
    start = (1024 // block + 1) * block
    notes.append(f"the journal read from volume {cli._printable(label)}, an external journal device (UUID "
                 f"{_uuid.UUID(bytes=wanted)})")
    return SubFile(other.fh, 0, other.size), start


def _ext_journal(fs, notes, log, external=None):
    """(journal, its transactions oldest first), or (None, []) with a note. `external`: the journal's bytes on another
    device (_external_journal)."""
    from . import jbd2

    if external is not None:
        try:
            journal = jbd2.Journal(external[0], notes, superblock_at=external[1])
        except (ValueError, OSError, EOFError) as exc:
            notes.append(f"no journal read: {exc}")
            journal = None
    elif fs.sb.s_feature_compat & COMPAT_HAS_JOURNAL and not fs.sb.s_journal_inum:
        return None, []                             # an external journal not named: _external_journal noted it
    else:
        journal = jbd2.Journal.open(fs, notes)
    if journal is None:
        return None, []
    log("reading the journal")
    txs = journal.transactions(log)
    notes.append(f"journal: {journal.last - journal.first} blocks of {journal.block_size} bytes, {len(txs)} "
                 f"transactions ({sum(t.intact for t in txs)} intact), sequence {journal.sequence} at the log start; "
                 + ("the log is not empty (the volume was not unmounted cleanly): the transactions from there on "
                    "are replayed on the next mount, and their blocks may not all be on the volume yet"
                    if journal.start
                    else "the log is empty (unmounted cleanly)"))
    return journal, txs


def _tx_text(tx) -> str:
    return f"sequence {tx.sequence}, committed {_ext_time(tx.commit_ns) or '(no commit block)'}"


def _earlier_name(heard, created: int):
    """(name, when, basis) of an inode's earlier file, the one before the file made at `created`: the name live in
    the last journal copy committed before then (live-before-reuse), or with none live, the deleted entry first seen
    latest before then, a deleted entry appearing as its file is unlinked (latest-deleted-entry-before-reuse; a tie
    names no one file). `heard`: (transaction, block, entry) of the names the journal's directory copies hold."""
    name, when = None, None
    for tx, _, entry in heard:
        if entry["state"] == "live" and tx.commit_ns is not None and tx.commit_ns < created and \
                (when is None or tx.commit_ns >= when):
            name, when = entry["name"], tx.commit_ns
    if name is not None:
        return name, when, "live-before-reuse"
    first_seen: dict = {}
    for tx, _, entry in heard:
        if tx.commit_ns is not None and tx.commit_ns < created:
            first_seen[entry["name"]] = min(tx.commit_ns, first_seen.get(entry["name"], tx.commit_ns))
    if not first_seen:
        return None, None, None
    latest = max(first_seen.values())
    if list(first_seen.values()).count(latest) != 1:
        return None, None, None
    return next(n for n, t in first_seen.items() if t == latest), latest, "latest-deleted-entry-before-reuse"


def run_ext_deleted(session, opts, log) -> Result:
    """ext: deleted inodes from every group's inode table (cdexp/extdeleted.py), with the names and earlier extents
    the journal's copies of inode-table and directory blocks still hold (cdexp/jbd2.py). No file is extracted."""
    import hashlib
    import stat as statmod

    from . import extdeleted, filetype, jbd2

    fs, layout, notes = _ext_layout(session, "ext-deleted")
    hashing = not getattr(opts, "no_hash", False)
    since, until = cli._when(getattr(opts, "after", None)), cli._when(getattr(opts, "before", None))
    excludes = [g.lower() for g in getattr(opts, "exclude", None) or ()]
    no_earlier = bool(getattr(opts, "no_earlier_files", False))
    excluded, left_out = {"count": 0}, {"count": 0}
    outside = {"count": 0}
    # --uid N: only inodes whose last owner is one of these (the MCP server's round r1217: 17 generations of
    # PostgreSQL's stats files buried the web server user's files)
    uids = {int(u) for u in getattr(opts, "uids", None) or ()}
    other_owner = {"count": 0}
    churn: list = []                # (earlier files, inode, likely path) of inodes with earlier files
    log("reading the inode tables")
    found = dict(extdeleted.scan(layout, log, notes))
    copies: dict = collections.defaultdict(list)
    names: dict = collections.defaultdict(list)
    capped: dict = {"copies": set(), "names": set(), "names_now": set(), "names_listed": set()}   # inodes cut short
    block_dir: dict = {}            # a directory's first block, as the journal logged it: its own inode (".")
    dir_parent: dict = {}           # a directory inode's parent ("..")
    dir_name: dict = {}             # a directory inode's name, and the block that named it
    txs = []
    if found:
        journal, txs = _ext_journal(fs, notes, log, _external_journal(session, opts, fs, notes))
        if journal is not None:
            for tx, tag, kind, _, decoded in jbd2.logged_blocks(journal, layout, txs, log):
                if kind == "inode table":
                    for number, inode in decoded:
                        if number in found and inode and len(copies[number]) < MAX_COPIES_PER_INODE:
                            copies[number].append((tx, inode))
                        elif number in found and inode:
                            capped["copies"].add(number)
                elif kind == "directory":
                    for entry in decoded:
                        if entry["inode"] in found and len(names[entry["inode"]]) < MAX_COPIES_PER_INODE:
                            names[entry["inode"]].append((tx, tag.fs_block, entry))
                        elif entry["inode"] in found:
                            capped["names"].add(entry["inode"])
                    if len(block_dir) < MAX_PARENT_DIRS:
                        own = next((e["inode"] for e in decoded[:2] if e["name"] == b"." and e["state"] == "live"), None)
                        up = next((e["inode"] for e in decoded[:2] if e["name"] == b".." and e["state"] == "live"),
                                  None)
                        if own:
                            block_dir[tag.fs_block] = own
                            if up:
                                dir_parent[own] = up
                        for e in decoded:
                            if e["type"] == "directory" and e["state"] == "live" and e["name"] not in (b".", b"..") \
                                    and len(dir_name) < MAX_PARENT_DIRS:
                                dir_name[e["inode"]] = (e["name"], tag.fs_block)
    bs = layout.block_size
    # Names on the volume now: deleted entries left in the slack of the live directories' blocks, naming a deleted
    # inode (the cdexp MCP server's round 14). Read through the index's directories, whose blocks indexing read.
    now_names: dict = collections.defaultdict(list)
    index = getattr(session, "index", None)
    if found and index is not None:
        log("reading the live directories' blocks for deleted names")
        read_bytes = 0
        for count, row in enumerate(index.db.execute(
                "SELECT path, ref FROM entries WHERE kind = 'dir' AND deleted = 0 AND ref IS NOT NULL")):
            if count >= MAX_PARENT_DIRS or read_bytes >= MAX_NOW_NAME_BYTES:
                notes.append(f"names in the live directories' slack: read in the first {count} directories only")
                break
            try:
                data = fs.get_inode(row["ref"]).open().read(MAX_DIR_READ)
            except Exception:
                continue
            read_bytes += len(data)
            for at in range(0, len(data) - bs + 1, bs):
                for entry in extdeleted.dir_entries(data[at:at + bs], layout.inodes_count, layout.filetype) or ():
                    if entry["state"] == "slack" and entry["inode"] in found and \
                            len(now_names[entry["inode"]]) < MAX_NAMES_PER_INODE:
                        now_names[entry["inode"]].append(row["path"].rstrip("/") + "/" + extdeleted.name_text(
                            entry["name"]))
                    elif entry["state"] == "slack" and entry["inode"] in found:
                        capped["names_now"].add(entry["inode"])
    result = Result("ext-deleted", [(c, c.replace("_", " ")) for c in EXT_DELETED_COLUMNS], [], {})
    owners: list | None = None
    owner_starts: list = []
    live_dirs: dict = {}

    def directory_of(block):
        """The directory whose data held file system block `block`: the one the journal's copy of it names (its "."
        entry), else the live directory whose extents hold it now; its path from the live index, or rebuilt from the
        journal's ".." entries and names, a part it cannot place given as "(deleted directory, inode N)"."""
        if block is None:
            return None
        if block in block_dir:
            return directory_path(block_dir[block])
        return live_owner(block)

    def live_owner(block):
        import bisect

        live_owners()
        at = bisect.bisect_right(owner_starts, block) - 1
        if at >= 0 and block < owners[at][1]:
            return owners[at][2]
        return None

    def directory_path(inode, depth=0):
        live_owners()
        if inode in live_dirs:
            return live_dirs[inode]
        if inode == 2:
            return "/"
        if depth > 64 or inode not in dir_name:
            return f"(deleted directory, inode {inode})"
        name, block = dir_name[inode]
        parent = dir_parent.get(inode) or block_dir.get(block)
        above = directory_path(parent, depth + 1) if parent and parent != inode else \
            (live_owner(block) or "(deleted directory)")
        return f"{above.rstrip('/')}/{extdeleted.name_text(name)}"

    def live_owners():
        """The live directories' extents as (first block, end block, path) ranges, sorted: one entry per run, not
        per block, and MAX_PARENT_RANGES in all."""
        nonlocal owners, owner_starts
        if owners is None:
            owners = []
            if getattr(session, "index", None) is None:
                return
            rows_ = session.index.db.execute("SELECT path, ref FROM entries WHERE kind = 'dir' AND deleted = 0 AND "
                                             "ref IS NOT NULL LIMIT ?", (MAX_PARENT_DIRS + 1,)).fetchall()
            if len(rows_) > MAX_PARENT_DIRS:
                notes.append(f"more than {MAX_PARENT_DIRS} directories: parent_dir is looked for in the first only")
            for row_ in rows_[:MAX_PARENT_DIRS]:
                live_dirs[row_["ref"]] = row_["path"]
                try:
                    runs = fs.get_inode(row_["ref"]).dataruns()
                except Exception:
                    continue
                for start, count in runs[:MAX_PARENT_RUNS]:
                    if start is not None and count:
                        owners.append((start, start + count, row_["path"]))
                if len(owners) >= MAX_PARENT_RANGES:
                    notes.append(f"more than {MAX_PARENT_RANGES} directory extents: parent_dir is looked for in "
                                 f"the first only")
                    break
            owners.sort()
            owner_starts = [start for start, _, _ in owners]

    def earlier(number, now):
        """The latest intact journal copy of the same file (same generation and type) that still gives its data."""
        for tx, inode in reversed(copies.get(number, [])):
            if (tx.intact and inode["generation"] == now["generation"]
                    and statmod.S_IFMT(inode["mode"]) == statmod.S_IFMT(now["mode"])
                    and inode["size"] and (extdeleted.inline_data(inode) or extdeleted.extents(inode))):
                return tx, inode
        return None, None

    budget = {"checks": MAX_TOTAL_BITMAP_CHECKS, "bytes": MAX_TOTAL_HASHED}
    other_files = {"rows": 0, "omitted": 0}

    def earlier_files(number, now):
        """A row for each other file the journal's copies show held this inode number before its last file (another
        generation, or another creation time): its own times, size, data and likely name, from its latest intact
        copy (the cdexp MCP server's round 14). Not hashed or typed: read data_runs where wanted."""
        others: dict = {}
        for tx, inode in copies.get(number, []):
            if not tx.intact or not inode.get("mode") or (inode["generation"] == now["generation"]
                                                           and inode.get("crtime") == now.get("crtime")):
                continue
            others[(inode["generation"], inode.get("crtime"))] = (tx, inode)     # the latest copy of each
        # the newest by the journal's own order (not by crtime, which is the inode's: an edit could move it), and
        # what the cap leaves out counted and said (the commit security review)
        by_order = sorted(others.items(), key=lambda kv: kv[1][0].order)
        newest = by_order[max(0, len(by_order) - MAX_EARLIER_FILES):]      # ([-0:] would keep them all)
        other_files["omitted"] += len(others) - len(newest)
        ordered = sorted(newest, key=lambda kv: kv[1][0].order)
        for i, ((generation, made), (tx, inode)) in enumerate(ordered):
            other_files["rows"] += 1
            # i_dtime is a link in the orphan list, not a time, when it is no more than the inode count and the inode
            # has no links: as for the last file, so an earlier file's is not taken as a moment in 1970 (its name
            # then lost, no commit falling before it) (the engineering review's D-717)
            orphan = bool(inode["dtime"]) and inode["dtime"] <= layout.inodes_count and not inode["links"]
            dtime = None if orphan else inode["dtime"]
            # its name: live in a copy committed while it held the inode, from its making to its deletion (with a
            # second's grace, as the deletion time is whole seconds), and before the next file of the number was made
            ends = [t for t in (ordered[i + 1][0][1] if i + 1 < len(ordered) else now.get("crtime"),
                                dtime * 1_000_000_000 + 1_000_000_000 if dtime else None)
                    if t is not None]
            until = min(ends) if ends else None
            live = [(t.commit_ns, entry["name"], block) for t, block, entry in names.get(number, [])
                    if entry["state"] == "live" and t.commit_ns is not None and (made is None or t.commit_ns >= made)
                    and (until is None or t.commit_ns < until)]
            name, name_block = max(live, key=lambda x: (x[0], x[1]))[1:] if live else (None, None)
            inline = extdeleted.inline_data(inode)
            runs, recovery = None, None
            if inline:
                recovery = f"inline data: held in the journal's copy of the inode ({_tx_text(tx)})"
            elif inode["size"] and extdeleted.extents(inode):
                recovery, runs, _ = recover(inode, [])
            size = inode["size"]
            if size == 0 and not inline and statmod.S_ISREG(inode["mode"]) and not extdeleted.extents(inode):
                # the journal's copy is of the inode after it was cleared: 0 is not "an empty file" here either
                # (the cdexp MCP server's round r1113: 37292.c still read as size 0 in an earlier file's row)
                size = None
                recovery = ("its size is not known: this copy of the inode has 0, cleared with its blocks when "
                            "the file was deleted (a file that was empty reads the same)")
            yield {**{c: None for c in EXT_DELETED_COLUMNS}, "inode": number, "kind": inode["kind"],
                   # the folder whose block named it: an earlier file's row had none, so 37292.c's /tmp was
                   # inferred from the inode's other row (the MCP server's round r1218)
                   "parent_dir": directory_of(name_block) if name is not None else None,
                   "permissions": inode["permissions"], "uid": inode["uid"], "gid": inode["gid"],
                   "size": size, "links": inode["links"], "deleted": _ext_dtime(dtime) if dtime else None,
                   "orphan_next_inode": inode["dtime"] if orphan else None,
                   "modified": _ext_time(inode["mtime"]), "changed": _ext_time(inode["ctime"]),
                   "accessed": _ext_time(inode["atime"]), "created": _ext_time(inode["crtime"]),
                   "likely_name": extdeleted.name_text(name) if name is not None else None,
                   "likely_from": ("live in the last directory copy committed while it held this inode"
                                   if name is not None else None),
                   "likely_basis": "live-while-held" if name is not None else None,
                   "earlier_from": _tx_text(tx), "recovery": recovery,
                   "inline_data": (extdeleted.name_text(inline) if inline.isascii() else "hex:" + inline.hex())
                   if inline else None,
                   "data_runs": ";".join(f"{o}+{n}" for o, n in runs) if runs else None,
                   "unread_bytes": unread_in_runs(session, runs) if runs else None,
                   "earlier_file": (f"an earlier file of inode {number} (generation {generation}), from the "
                                    f"journal's copy of its inode; the row before is the inode's last file")}

    holders = {"table": None, "looked": 0}

    def holder_text(block):
        """Which live file holds `block` now, by owner's extent table (built once, when first needed; the MCP
        server's round r1219: a data run's block in use now, with no word whose), at most MAX_HOLDER_LOOKUPS."""
        from . import owner

        index = getattr(session, "index", None)
        if index is None:               # no index to name a holder by
            return ""
        if holders["looked"] >= MAX_HOLDER_LOOKUPS:
            holders["cut"] = holders.get("cut", 0) + 1
            return ""
        holders["looked"] += 1
        try:
            if holders["table"] is None:
                holders["table"] = owner.build(session.volume, index, lambda m: None)
            found = owner.lookup(session.volume, index, holders["table"], block * bs)
        except Exception:      # noqa: BLE001 - a name is an aside: the counts stand without it
            return ""
        live = [o for o in found["owners"] if not o["deleted"]]
        if live:
            what = "a live folder" if live[0]["kind"] == "dir" else "a live file"
            return f"; block {block}, its first in use, is {cli._printable(live[0]['path'])}'s now ({what})"
        return (f"; block {block}, its first in use, is no live file's the index has (the file system's own "
                f"structures, a directory, or an unindexed file)")

    def recover(inode, tree_notes):
        """(recovery text, data runs [(volume offset, length)] covering the size, or None when not contiguous)."""
        extents = extdeleted.extents(inode, layout.read_block, tree_notes)
        size = inode["size"]
        runs, position, whole = [], 0, True
        in_use = checked = total = 0
        first_used = None               # the first block in use now: whose it is, named below
        for logical, block, count, uninit in extents:
            if logical * bs != position or uninit:
                whole = False
            for b in range(block, block + count):
                if checked >= MAX_BITMAP_CHECKS or budget["checks"] <= 0:
                    break
                checked += 1
                budget["checks"] -= 1
                if layout.block_in_use(b) is not False:
                    in_use += 1
                    if first_used is None:
                        first_used = b
            total += count
            length = min(count * bs, max(0, size - logical * bs))
            if length:
                if runs and runs[-1][0] + runs[-1][1] == block * bs:
                    runs[-1] = (runs[-1][0], runs[-1][1] + length)
                else:
                    runs.append((block * bs, length))
            position = (logical + count) * bs
        if position < size:
            whole = False
        if checked < total:
            text = f"{total} blocks: only the first {checked} checked against the block bitmap"
        elif in_use == 0:
            text = "recoverable: the journal gives its blocks and none is in use now (they may still have been " \
                   "overwritten while free)"
        elif in_use < total:
            text = f"partly reallocated: {in_use} of {total} blocks are in use now"
        else:
            text = f"reallocated: all {total} blocks are in use now"
        if first_used is not None:
            text += holder_text(first_used)
        if not whole:
            text += "; sparse, uninitialized or cut short, so data_runs do not give the file byte for byte"
        if tree_notes:
            text += "; " + "; ".join(dict.fromkeys(tree_notes))
        return text, runs if whole else None, extents

    def rows():
        for number, now in found.items():
            inline = extdeleted.inline_data(now)
            current = extdeleted.extents(now)
            # One inode number can have named several files over time (it is reused): the names in journal order,
            # and the likely one at deletion: live in the last directory copy committed before the inode's dtime.
            dtime = now["dtime"]
            orphan = bool(dtime) and dtime <= layout.inodes_count and not now["links"]   # i_dtime is a link then
            deleted_ns = dtime * 1_000_000_000 if dtime and not orphan else None
            if (since is not None or until is not None) and (
                    deleted_ns is None or (since is not None and deleted_ns < since)
                    or (until is not None and deleted_ns >= until)):
                outside["count"] += 1       # filtered before any of its data is read
                continue
            if uids and now["uid"] not in uids:
                other_owner["count"] += 1   # and so is this
                continue
            heard: dict = {}
            likely, likely_ns, likely_block = None, None, None
            earlier_name, earlier_ns, earlier_basis = None, None, None
            created = now.get("crtime")
            for tx, block, entry in sorted(names.get(number, []), key=lambda n: n[0].order):
                heard.setdefault((entry["name"], block, entry["state"]), []).append(tx)
                before = tx.commit_ns is not None and deleted_ns is not None and tx.commit_ns <= deleted_ns + 1_000_000_000
                # and not before this inode's last file was made, where the inode records when (a name live in a copy
                # committed before it is an earlier file's of the same inode number: the OSDFCon webserver's 1177364,
                # 37292.c live until 11:23:45, its file made at 11:24:03; the MCP server's eval round r1104)
                own = not created or tx.commit_ns is None or tx.commit_ns >= created
                if entry["state"] == "live" and before and own and (likely_ns is None or tx.commit_ns >= likely_ns):
                    likely, likely_ns, likely_block = entry["name"], tx.commit_ns, block
            likely_from = "live in the last directory copy before its deletion" if likely is not None else None
            likely_basis = "live-before-deletion" if likely is not None else None
            if likely is None and deleted_ns is not None and names.get(number):
                # Made and removed between two commits (dpkg's .dpkg-tmp files, session files), a file is never live
                # in a copy: its name, when it is the only one ever heard for the inode and every copy holding it was
                # committed after the deletion (a deleted entry appears once the file is unlinked; one already
                # deleted before was an earlier file's). An inode reused by files of other names, as gcc's
                # temporaries are, keeps none: they disagree. The journal is a ring: "after" can be years after.
                only = {entry["name"] for _, _, entry in names[number]}
                seen = [tx.commit_ns for tx, _, _ in names[number]]
                if len(only) == 1 and seen and None not in seen and min(seen) >= deleted_ns:
                    likely = next(iter(only))
                    likely_block = next(block for _, block, _ in names[number])
                    likely_from = ("the only name heard for this inode, in deleted directory entries, all in copies "
                                   "committed after its deletion (an earlier file of the same inode could have had it)")
                    likely_basis = "only-name-after-deletion"
            if likely is None and created and names.get(number):
                # The inode's times are its last file's: a name already in a copy committed before that file was
                # made is an earlier file's of the same inode number (the webserver's ofs-lib.c and ofs-lib.so, whose
                # inodes gcc's temporaries reused a minute later). One name first seen after it was made is its own.
                first: dict = {}
                for tx, block, entry in names[number]:
                    if tx.commit_ns is not None:
                        first[entry["name"]] = min(tx.commit_ns, first.get(entry["name"], tx.commit_ns))
                own = [n for n, seen in first.items() if seen >= created]
                if len(own) == 1:
                    likely = own[0]
                    likely_block = next(block for _, block, entry in names[number] if entry["name"] == likely)
                    likely_from = (f"the only name first seen after this inode's file was made ({_ext_time(created)});"
                                   f" the others were in copies committed before: earlier files of the same inode")
                    likely_basis = "only-name-after-creation"
                elif not own and first:
                    likely_from = (f"none: every name heard was in a copy committed before this inode's file was "
                                   f"made ({_ext_time(created)}), so they are earlier files' of the same inode "
                                   f"number (see names); this file's own name is not in the journal")
                    # the earlier file's own name, by the same rule as likely_name, its end being this file's making:
                    # live in the last copy committed before it (the MCP server's round r1204: on the OSDFCon
                    # webserver, inodes 1177372 and 1177379 held gcc's temporaries, made a second after the
                    # exploit's ofs-lib.so, whose name the agents dug out of names by hand)
                    earlier_name, earlier_ns, earlier_basis = _earlier_name(names[number], created)
            if likely is None and likely_from is None and names.get(number):
                # names heard, none chosen: say why, so an empty likely_name beside a list of names is not read as an
                # oversight (the cdexp MCP server's eval runs of 2026-11-04)
                only = {entry["name"] for _, _, entry in names[number]}
                why = ["no name was live in a directory copy committed before its deletion" if deleted_ns is not None
                       else "its deletion time is not recorded (on the orphan list, or zero), so no copy can be "
                            "placed before the deletion"]
                if len(only) > 1:
                    why.append(f"the {len(only)} names heard differ, and nothing tells which was this file's (an "
                               f"inode number is reused by files of other names)")
                elif deleted_ns is not None:
                    why.append("its one name was in a copy committed before its deletion as a deleted entry: an "
                               "earlier file's of the same inode number")
                if not created:
                    why.append("the inode has no creation time (ext3, or 128-byte inodes) to tell this file's names "
                               "from an earlier file's")
                else:
                    after_made = {entry["name"] for tx, _, entry in names[number]
                                  if tx.commit_ns is not None and tx.commit_ns >= created}
                    if len(after_made) > 1:
                        why.append(f"{len(after_made)} names were first seen after this file was made "
                                   f"({_ext_time(created)})")
                likely_from = "none: " + "; ".join(why) + " (see names)"
            # No name heard in the journal at all, and one name for it in a live directory's slack, which ls shows
            # (the MCP server's round r1203: likely_name null where ls showed the name). Such an entry keeps no time,
            # so it could be an earlier file's of the same inode number: given with its own basis, never over a
            # journal name and never where the slack holds several
            slack_name = None
            slack_paths = list(dict.fromkeys(now_names.get(number, ())))
            if likely is None and likely_from is None and not names.get(number) and len(slack_paths) == 1:
                slack_name = slack_paths[0]
                likely_from = ("the only name for this inode, in a deleted entry in a live directory's slack (as ls "
                               "shows it); the journal heard none, and such an entry keeps no time, so an earlier "
                               "file of the same inode number could have had it")
                likely_basis = "only-name-in-slack-now"
            # names past the cap are left out, but never the likely one: likely_name is always among names
            if len(heard) > MAX_NAMES_PER_INODE:
                capped["names_listed"].add(number)
            heard = {key: txs for i, (key, txs) in enumerate(heard.items())
                     if i < MAX_NAMES_PER_INODE or (likely is not None and key[0] == likely)}
            # when the likely name was seen: its copies' first and last commits, beside the inode's own times (the MCP
            # server's eval round r1104: agents rebuilt a file's lifetime from the journal's sequences by hand)
            seen = sorted(tx.commit_ns for tx, _, entry in names.get(number, [])
                          if likely is not None and entry["name"] == likely and tx.commit_ns is not None)
            likely_seen = (None if not seen else _ext_time(seen[0]) if seen[0] == seen[-1]
                           else f"{_ext_time(seen[0])} to {_ext_time(seen[-1])}")
            # the folder: the live directory whose data block held the likely name, else the one all its names were in
            blocks_heard = {block for _, block, _ in names.get(number, [])}
            parent = directory_of(likely_block) if likely_block is not None else (
                directory_of(next(iter(blocks_heard))) if len({directory_of(b) for b in blocks_heard}) == 1 else None)
            # --exclude GLOB: an inode whose folder, or likely path, matches is left out with its earlier files,
            # before any of its data is read (the MCP server's round r1212: PostgreSQL's pg_stat_tmp churn filled
            # pages, and its agents dropped those inodes by hand)
            if excludes:
                folder_of = parent if parent is not None or not slack_name else slack_name.rsplit("/", 1)[0] or "/"
                path_of = None
                if folder_of is not None and likely is not None:
                    path_of = folder_of.rstrip("/") + "/" + extdeleted.name_text(likely)
                elif slack_name:
                    path_of = slack_name
                if any(fnmatch.fnmatch(x.lower(), g) for g in excludes for x in (folder_of, path_of) if x):
                    excluded["count"] += 1
                    continue
            # (A file made and removed between two commits is never live in a copy: no name is marked for it. Picking
            # the name first seen near the deletion was tried on the OSDFCon webserver and chose wrongly among the
            # gcc temporaries that reused the same inodes.)
            # each name with the copies holding it: their sequences and commit times (round 20: times per earlier name)
            def seen_in(txs):
                times = [t.commit_ns for t in txs if t.commit_ns is not None]
                when = "" if not times else f", committed {_ext_time(min(times))}" + (
                    f" to {_ext_time(max(times))}" if max(times) != min(times) else "")
                return ("sequence " + (f"{txs[0].sequence}" if len(txs) == 1 else
                                       f"{txs[0].sequence} to {txs[-1].sequence} in {len(txs)} copies") + when)
            # The same names as a JSON list of objects: a name can hold " | " and "(...)", which in the joined text
            # could pass for another entry or its detail (the cdexp MCP server's review)
            names_json = json.dumps([{"name": extdeleted.name_text(name), "dir_block": block, "state": how,
                                      "sequences": [t.sequence for t in txs], "likely": name == likely}
                                     for (name, block, how), txs in heard.items()],
                                    separators=(",", ":"), ensure_ascii=False) if heard else None
            heard = [f"{extdeleted.name_text(name)}{' [likely its name when deleted]' if name == likely else ''} "
                     f"(dir block {block}, {how}, {seen_in(txs)})"
                     for (name, block, how), txs in heard.items()]
            tx, then = earlier(number, now)
            recovery, runs, digest, earlier_extents = None, None, None, None
            kind = {"file_type": None, "type_mismatch": None}
            # the name a file type is judged against: the likely one, where there is one (not the first heard)
            name = (likely if likely is not None else names[number][0][2]["name"] if names.get(number) else b""
                    ).decode("utf-8", "surrogateescape")
            data = inline if inline else (extdeleted.inline_data(then) if then else None)
            if data:
                recovery = "inline data: held in the inode" if inline else \
                    f"inline data: held in the journal's copy of the inode ({_tx_text(tx)})"
                kind = filetype.describe(name, lambda o, n: data[o:o + n], len(data))
                digest = hashlib.sha256(data).hexdigest() if hashing else None
            elif current:
                recovery, runs, _ = recover(now, [])
                recovery = recovery.replace("the journal gives its blocks", "its inode still gives its blocks")
            elif then is not None:
                recovery, runs, found_extents = recover(then, [])
                earlier_extents = extdeleted.extents_text(found_extents)
            elif now["kind"] == "symlink":
                recovery = ("no target left: the inode holds none (zeroed) and the journal holds no copy of it"
                            if not copies.get(number) else
                            "no target left: the inode holds none (zeroed), and no intact journal copy gives it")
            elif not statmod.S_ISREG(now["mode"]) and not statmod.S_ISDIR(now["mode"]):
                recovery = "no data (not a file or directory)"
            elif copies.get(number):
                recovery = "not recoverable from the journal: no intact copy of the same file gives its blocks"
            else:
                recovery = "not recoverable: the inode's extents are zeroed and the journal holds no copy of it"
            size = then["size"] if then is not None and not current else now["size"]
            if size == 0 and not data and not current and then is None and statmod.S_ISREG(now["mode"]):
                # ext3 and ext4 clear a deleted inode's size with its block map: 0 here is not "an empty file" (the
                # MCP server's round r1112: 37292.c read as empty). Unknown, and said
                size = None
                recovery += "; its size is not known: the inode's is 0, cleared with its blocks when it was " \
                            "deleted (a file that was empty reads the same)"
            target = extdeleted.name_text(data) if data and now["kind"] == "symlink" else None
            if runs and not data and size > budget["bytes"]:
                recovery += f"; not hashed or typed: the scan's {MAX_TOTAL_HASHED >> 30} GiB for that is used up"
            elif runs and not data:
                budget["bytes"] -= size
                read, pieces = filetype.runs_reader(layout.fh, runs, size)
                kind = filetype.describe(name, read, size)
                if now["kind"] == "symlink" and 0 < size <= 4096 and recovery.startswith("recoverable"):
                    # a slow symlink: its target is its one block's bytes, where no block is in use again
                    target = extdeleted.name_text(read(0, size))
                if hashing:
                    sha = hashlib.sha256()
                    for chunk in pieces():
                        sha.update(chunk)
                    digest = sha.hexdigest()
            # the inode's earlier files, read first so its row can count them (--no-earlier-files leaves them out: the
            # MCP server's round r1212, up to 16 rows of one inode's history, the 20-second .stat churn among them)
            others = list(earlier_files(number, now))
            orphaned = bool(now["dtime"] and now["dtime"] <= layout.inodes_count and not now["links"])
            main = {"inode": number, "kind": now["kind"], "permissions": now["permissions"], "uid": now["uid"],
                   "gid": now["gid"], "size": None if size is None else now["size"], "links": now["links"],
                   # a file deleted while still open is put on the orphan list, whose links are kept in i_dtime:
                   # then `deleted` is empty and orphan_next_inode has the link, never text in a time column (the
                   # MCP server's round r1217: ext-deleted mixed times and text)
                   "deleted": None if orphaned else _ext_dtime(now["dtime"]),
                   "orphan_next_inode": now["dtime"] if orphaned else None,
                   "modified": _ext_time(now["mtime"]), "changed": _ext_time(now["ctime"]),
                   "accessed": _ext_time(now["atime"]), "created": _ext_time(now["crtime"]),
                   "inode_in_use": layout.inode_in_use(number),
                   "extents_zeroed": not current and inline is None,
                   "inline_data": (extdeleted.name_text(data) if data.isascii() else "hex:" + data.hex())
                   if data else None,
                   # a fast symlink's target (in the inode, or the journal's copy of it), named as one (the cdexp MCP
                   # server's round 31)
                   "link_target": target,
                   "names": " | ".join(heard) or None, "names_json": names_json,
                   "likely_name": extdeleted.name_text(likely) if likely is not None else
                   slack_name.rsplit("/", 1)[-1] if slack_name else None,
                   "likely_from": likely_from, "likely_basis": likely_basis, "likely_seen": likely_seen,
                   "earlier_name": extdeleted.name_text(earlier_name) if earlier_name is not None else None,
                   "earlier_name_seen": _ext_time(earlier_ns) if earlier_ns is not None else None,
                   "earlier_name_basis": earlier_basis,
                   "parent_dir": parent if parent is not None or not slack_name else
                   slack_name.rsplit("/", 1)[0] or "/", "journal_copies": len(copies.get(number, [])),
                   "earlier_size": then["size"] if then is not None else None,
                   "earlier_extents": earlier_extents,
                   "earlier_from": _tx_text(tx) if then is not None else None, "recovery": recovery,
                   "data_runs": ";".join(f"{o}+{n}" for o, n in runs) if runs else None,
                   "unread_bytes": unread_in_runs(session, runs) if runs else None, **kind, "sha256": digest,
                   "earlier_file": None,
                   "names_now": json.dumps(list(dict.fromkeys(now_names[number])), ensure_ascii=False)
                   if now_names.get(number) else None, "earlier_files_count": len(others)}
            if others:      # the inodes with most earlier files, named in a note, so a churning path can be left out
                churn.append((len(others), number, main.get("likely_name") or main.get("folder")))
            yield main
            if no_earlier:
                left_out["count"] += len(others)
            else:
                yield from others
        recoverable = sum(1 for n, now in found.items() if earlier(n, now)[1] is not None)
        result.summary.update(deleted=len(found), with_journal_copy=recoverable, transactions=len(txs),
                              earlier_files=other_files["rows"], earlier_files_omitted=other_files["omitted"],
                              named_now=len(now_names))
        if holders.get("cut"):
            result.notes.append(f"{holders['cut']} reallocated row(s) past the first {MAX_HOLDER_LOOKUPS} do not name "
                                f"whose their first block in use is (owner OFFSET does, for any one)")
        if excluded["count"]:
            result.notes.append(f"{excluded['count']} deleted inode(s) left out by --exclude (their folder or likely "
                                f"path matched), with their earlier files")
        result.summary["excluded"] = excluded["count"]
        if uids:
            result.notes.append(f"--uid {', '.join(str(u) for u in sorted(uids))}: {other_owner['count']} deleted "
                                f"inode(s) of other owners left out, with their earlier files (an earlier file of a "
                                f"kept inode is listed whoever owned it)")
            result.summary["other_owner"] = other_owner["count"]
        if left_out["count"]:
            result.notes.append(f"{left_out['count']} earlier file(s) left out by --no-earlier-files: each inode's row "
                                f"counts its own in earlier_files_count")
        if other_files["omitted"]:
            result.notes.append(f"{other_files['omitted']} earlier file(s) not listed: more than {MAX_EARLIER_FILES} "
                                f"of one inode number; the newest by the journal's order are listed")
        if now_names:
            result.notes.append(f"{len(now_names)} deleted inode(s) are named by deleted entries left in the slack of "
                                f"the live directories' blocks, on the volume now (names_now, a JSON list of paths): "
                                f"such an entry keeps no time, so it may be an earlier file's of the same inode "
                                f"number; it sets likely_name (likely_basis only-name-in-slack-now) only where "
                                f"the journal heard no name for the inode and the slack holds one")
        if other_files["rows"]:
            result.notes.append(f"{other_files['rows']} earlier file(s) of the same inode numbers, from the journal's "
                                f"copies of their inodes (another generation or creation time): listed after the "
                                f"inode's own row, earlier_file saying so; their likely_name is live in a copy "
                                f"committed while they held the inode")
        if churn and not no_earlier:
            # where they come from, and how to see one row per inode (the MCP server's round r1219: 15,835 rows, one
            # inode 16 times, PostgreSQL's stats churn; the options to narrow them were not found)
            top = sorted(churn, reverse=True)[:3]
            result.notes.append(
                "most earlier files: " + "; ".join(f"inode {n} ({k}, likely {cli._printable(str(name))})" if name
                                                    else f"inode {n} ({k})" for k, n, name in top)
                + ". --no-earlier-files (API no_earlier_files) gives one row per inode, the newest, with "
                  "earlier_files_count; --exclude GLOB leaves a path out and --uid N keeps one owner's")
        # why deleted has no fraction where the other times do (the MCP server's round r1221: "deleted holds whole
        # seconds while created has nanoseconds", read as a loss)
        result.notes.append("times are UTC: created, modified, changed and accessed to the nanosecond where ext4 keeps "
                            "them (its extra fields); deleted in whole seconds, as ext keeps a deletion time (i_dtime) "
                            "to the second, with no fraction: --after and --before (API after, before) take the "
                            "deletion time")
        for key, text in (("copies", f"more than {MAX_COPIES_PER_INODE} journal copies of the inode: the first "
                                     f"{MAX_COPIES_PER_INODE} in the journal's order were read"),
                          ("names", f"more than {MAX_COPIES_PER_INODE} logged directory entries naming it: the "
                                    f"first {MAX_COPIES_PER_INODE} were read"),
                          ("names_now", f"more than {MAX_NAMES_PER_INODE} names in the live directories' slack: "
                                        f"names_now holds the first {MAX_NAMES_PER_INODE}"),
                          ("names_listed", f"more than {MAX_NAMES_PER_INODE} names heard: names lists "
                                           f"{MAX_NAMES_PER_INODE} of them, and always the likely one")):
            if capped[key]:
                shown = ", ".join(str(n) for n in sorted(capped[key])[:10])
                more = f" and {len(capped[key]) - 10} more" if len(capped[key]) > 10 else ""
                result.notes.append(f"{len(capped[key])} inode(s) cut short ({shown}{more}): {text}")
        result.summary["inodes_cut_short"] = len(set().union(*capped.values()))
        result.notes.extend(dict.fromkeys(layout.notes + notes))
        if since is not None or until is not None:
            result.summary["outside_times"] = outside["count"]
            result.notes.append(f"--after/--before: {outside['count']} deleted inodes deleted outside those times, or "
                                f"with no deletion time (on the orphan list), are left out")
        result.notes.append(f"{len(found)} deleted inodes; the journal holds an earlier copy giving the data of "
                            f"{recoverable}. ext4 zeroes a deleted file's extents, the journal is a ring that keeps "
                            f"only its last transactions, and freed blocks may have been reused: parent_dir is the "
                            f"directory whose block held the name, as the journal's copy of that block names it (its "
                            f"\".\" entry) or else the live directory that holds the block now, its path rebuilt "
                            f"from the journal where the directory is gone; data_runs are "
                            f"volume byte OFFSET+LENGTH ranges, read with {rawread.how_to_read()}; likely_from says "
                            f"what gave likely_name: an entry live before the deletion, the inode's only name "
                            f"heard, in deleted entries all seen after it, or the only name first seen after the "
                            f"inode's file was made; or why none was given")

    def as_csv(rows, _summary):
        yield _csv_line(EXT_DELETED_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in EXT_DELETED_COLUMNS])

    wanted = [w.lower() for w in getattr(opts, "names", None) or []]

    def named(given):
        """--name GLOB: only inodes one of whose names matches, any case: likely_name, a name the journal heard
        (names_json) or one in a live directory's slack (names_now) (the MCP server's round r1203: names not
        searchable). The scan is the same; only the rows given change."""
        skipped = 0
        for r in given:
            known = [r["likely_name"]] if r["likely_name"] else []
            try:
                known += [n["name"] for n in json.loads(r["names_json"] or "[]")]
                known += [p.rsplit("/", 1)[-1] for p in json.loads(r["names_now"] or "[]")]
            except (ValueError, TypeError, KeyError):
                pass
            if any(fnmatch.fnmatchcase(k.lower(), w) for k in known for w in wanted):
                yield r
            else:
                skipped += 1
        result.summary["skipped_by_name"] = skipped
        result.notes.append(f"--name: {skipped} row(s) none of whose names (likely_name, names, names_now) matched "
                            f"are left out")

    result.rows = _counting_unread(session, result, named(rows()) if wanted else rows())
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


def run_ext_journal(session, opts, log) -> Result:
    """ext: every transaction the jbd2 journal still holds, with the blocks it logged, what each is, and what the
    journal's copy says against the volume now: inode fields and extents that differ, directory entries (with the
    deleted ones in rec_len slack). See cdexp/jbd2.py."""
    from . import extdeleted, jbd2

    fs, layout, notes = _ext_layout(session, "ext-journal")
    journal, txs = _ext_journal(fs, notes, log, _external_journal(session, opts, fs, notes))
    result = Result("ext-journal", [(c, c.replace("_", " ")) for c in EXT_JOURNAL_COLUMNS], [], {})
    counts: Counter = Counter()

    def state(tx):
        text = "intact" if tx.intact else "incomplete or partly overwritten"
        return text + (", in the log: replayed on the next mount" if tx.pending else "")

    def rows():
        if journal is None:
            result.notes.extend(dict.fromkeys(layout.notes + notes))
            return
        listed = set()
        for tx, tag, kind, group, decoded in jbd2.logged_blocks(journal, layout, txs, log):
            listed.add(tx.sequence)
            counts[kind] += 1
            row = {"sequence": tx.sequence, "committed": _ext_time(tx.commit_ns), "state": state(tx),
                   "journal_block": tag.journal_block, "block": tag.fs_block, "block_type": kind, "group": group,
                   "inodes": None, "changes": None, "entries": None, "entries_changed": None, "changes_json": None, "entries_json": None}
            if kind == "inode table" and decoded is not None:
                per = layout.per_block
                first = layout.classify(tag.fs_block)[2]
                row["inodes"] = f"{first}-{first + per - 1}"
                changes, listed_changes = [], []
                for number, then in decoded:
                    if then is None:
                        continue
                    diff = jbd2.inode_diff(then, layout.read_inode(number), _ext_time)
                    if diff:
                        changes.append(f"inode {number}: " + "; ".join(diff))
                        listed_changes.append({"inode": number, "changes": diff})
                row["changes"] = " | ".join(changes) or None
                row["changes_json"] = json.dumps(listed_changes, separators=(",", ":"),
                                                 ensure_ascii=False) if listed_changes else None
            elif kind == "directory":
                now = extdeleted.dir_entries(layout.read_block(tag.fs_block), layout.inodes_count,
                                             layout.filetype) or []
                live_now = {(e["inode"], e["name"]) for e in now if e["state"] == "live"}
                parts, named = [], []
                for e in decoded:
                    if e["state"] == "slack":
                        how = "deleted (in slack)"
                    elif (e["inode"], e["name"]) in live_now:
                        how = "live, still"
                    else:
                        how = "live then, gone now"
                    parts.append(f"{extdeleted.name_text(e['name'])} -> {e['inode']} ({how})")
                    named.append({"name": extdeleted.name_text(e["name"]), "inode": e["inode"], "state": how})
                row["entries"] = " | ".join(parts) or None
                # only those that differ from the volume now: a whole directory block (/etc's) was one cell, and a
                # search for a name in it matched every name holding it (the MCP server's round r1218: "php" in php5)
                row["entries_changed"] = " | ".join(p for p, e in zip(parts, named) if e["state"] != "live, still") \
                    or None
                row["entries_json"] = json.dumps(named, separators=(",", ":"), ensure_ascii=False) if named else None
            if tag.flags & jbd2.FLAG_ESCAPE:
                row["changes"] = "; ".join(filter(None, [row["changes"], "escaped (starts with the jbd2 magic)"]))
            yield row
        for tx in txs:
            for block in tx.revoked:
                counts["revoked"] += 1
                yield {"sequence": tx.sequence, "committed": _ext_time(tx.commit_ns), "state": state(tx),
                       "journal_block": None, "block": block, "block_type": "revoked", "group": None, "inodes": None,
                       "changes": "earlier copies of this block are not replayed", "entries": None, "entries_changed": None,
                       "changes_json": None, "entries_json": None}
            if tx.sequence not in listed and not tx.revoked:
                yield {"sequence": tx.sequence, "committed": _ext_time(tx.commit_ns), "state": state(tx),
                       "journal_block": tx.commit_block, "block": None, "block_type": "(no blocks logged)",
                       "group": None, "inodes": None, "changes": None, "entries": None, "entries_changed": None, "changes_json": None,
                       "entries_json": None}
        result.summary.update(transactions=len(txs), intact=sum(t.intact for t in txs), **{
            k.replace(" ", "_"): v for k, v in counts.items() if k in ("inode table", "directory", "revoked")})
        result.notes.extend(dict.fromkeys(layout.notes + notes))
        result.notes.append("logged blocks: " + (", ".join(f"{n} {k}" for k, n in counts.most_common()) or "none")
                            + ". The journal is a ring: it holds only the last transactions, and a copy shows the "
                              "block as that transaction left it")

    def as_csv(rows, _summary):
        yield _csv_line(EXT_JOURNAL_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in EXT_JOURNAL_COLUMNS])

    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


# -- logfile ----------------------------------------------------------------------------------------

LOGFILE_COLUMNS = ["lsn", "transaction", "redo", "undo", "record", "attribute", "path", "now", "created",
                   "modified", "changed", "accessed", "file_attributes", "details", "in_copy"]


def run_logfile(session, opts, log) -> Result:
    """NTFS: the $LogFile's records as operations on MFT records and indexes (cdexp/logfile.py)."""
    from . import journal, logfile

    _require_ntfs(session, "logfile")
    fs = session.volume.fs
    try:
        record = fs.mft.get("$LogFile")
        if session.volume.is_contiguous:
            ranges = [(session.volume.offset + lcn * fs.cluster_size, count * fs.cluster_size)
                      for lcn, count in record.dataruns() if lcn is not None]
            log(f"prefetching $LogFile ({sum(length for _, length in ranges) / 2**20:.0f} MiB)")
            session.disk.prefetch_ranges(ranges)
        lfs = logfile.read(record.open().read())
        ops = logfile.operations(lfs, fs.cluster_size, fs._record_size)
    except Exception as exc:
        raise SystemExit(f"the $LogFile is not readable: {type(exc).__name__}: {exc}")
    live = dict(session.index.db.execute("SELECT ref, path FROM entries WHERE deleted = 0 AND ref IS NOT NULL"))
    live_dirs = dict(session.index.db.execute(
        "SELECT ref, path FROM entries WHERE deleted = 0 AND kind = 'dir' AND ref IS NOT NULL"))
    # What the log says each MFT record is called: (parent, name), learned in LSN order. A deallocated record
    # forgets its name, so a record used again later is never shown with the earlier file's path.
    names: dict[int, tuple[int, str]] = {}

    def directory(segment: int, depth: int = 0) -> str | None:
        if segment == 5:
            return ""
        if segment in names and depth < 64:
            parent, name = names[segment]
            above = directory(parent, depth + 1)
            if above is not None:
                return f"{above}/{name}"
        path = live_dirs.get(segment)
        return None if path is None else ("" if path == "/" else path)

    result = Result("logfile", [(c, c.replace("_", " ")) for c in LOGFILE_COLUMNS], [], {})

    def rows():
        counts: Counter = Counter()
        listed = 0
        for op in ops:
            counts[op.redo] += 1
            if op.record is not None and op.name and op.parent is not None:
                names[op.record] = (op.parent, op.name)
            path = ""
            if op.record is not None and op.record in names:
                parent, name = names[op.record]
                above = directory(parent)
                path = f"{above}/{name}" if above is not None else f"@{parent}/{name}"
            if op.redo == "DeallocateFileRecordSegment" and op.record is not None:
                names.pop(op.record, None)
            if opts.record is not None and op.record != opts.record:
                continue
            listed += 1
            yield {"lsn": op.lsn, "transaction": op.transaction, "redo": op.redo, "undo": op.undo,
                   "record": op.record, "attribute": op.attribute, "path": path,
                   "now": live.get(op.record, "") if op.record is not None else "",
                   **{k: cli._time_full(op.times.get(k)) if k in op.times else ""
                      for k in ("created", "modified", "changed", "accessed")},
                   "file_attributes": "|".join(journal.flag_names(op.file_attributes, journal.ATTRIBUTES))
                   if op.file_attributes is not None else "",
                   "details": "; ".join(op.details), "in_copy": "yes" if op.in_copy else "no",
                   "_seconds": [op.times[k] // 1_000_000_000 if k in op.times else 0
                                for k in ("accessed", "modified", "changed", "created")]}
        result.summary["operations"] = dict(counts)
        first, last = (lfs.records[0].lsn, lfs.records[-1].lsn) if lfs.records else (0, 0)
        result.notes.append(f"{listed} of {len(ops)} log records listed (LFS {lfs.version[0]}.{lfs.version[1]}, "
                            f"LSN {first} to {last}; current LSN {lfs.current_lsn})")
        result.notes.append("the log is circular: it holds the most recent changes only; the times are the ones "
                            "the logged bytes write, not when the records were written")
        copied = sum(r.in_copy for r in lfs.records)
        if copied:
            result.notes.append(f"{copied} records are only in copies of their log pages (in_copy = yes): the "
                                "log's tail or, in LFS 2.0, its fast pages; on a volume taken while mounted, "
                                "these are the newest")
        if lfs.unjoined:
            shown = ", ".join(map(str, lfs.unjoined[:5])) + (", ..." if len(lfs.unjoined) > 5 else "")
            result.notes.append(f"{len(lfs.unjoined)} records not listed: they run onto pages a newer record "
                                f"continues on, or onto missing pages, so only their start is in the log (LSN {shown})")

    def as_csv(rows, _summary):
        yield _csv_line(LOGFILE_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in LOGFILE_COLUMNS])

    def as_bodyfile(rows, _summary):
        for r in rows:
            if any(r["_seconds"]):
                name = r["path"] or (f"@{r['record']}" if r["record"] is not None else "")
                yield "|".join(["0", _body_name(f"{name} ($LogFile {r['redo']} at LSN {r['lsn']})"),
                                str(r["record"] or 0), "r/rrwxr-xr-x", "0", "0", "0",
                                *map(str, r["_seconds"])]) + "\n"

    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl, "bodyfile": as_bodyfile}
    return result


DEDUP_COLUMNS = ["store", "container", "sequence", "size", "chunks", "status", "files", "recovered", "sha256"]


def run_dedup(session, opts, log) -> Result:
    """NTFS Data Deduplication: every stream map in the volume's chunk stores, with the files whose reparse points
    name it. A stream no file names holds a deleted or rewritten file's contents, kept until garbage collection
    runs ("deleted" when Windows' delete log lists it, "unused" otherwise): it is rebuilt from its chunks (each
    checked against its digest), and with --extract written out."""
    import contextlib
    import hashlib
    from collections import defaultdict

    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    from . import dedup

    _require_ntfs(session, "dedup")
    fs = session.volume.fs
    stores = dedup.chunk_stores(fs)
    if not stores:
        raise SystemExit("dedup: no Data Deduplication chunk store on this volume")
    # Which files name which stream, by (store, stream ID, sequence number, digest). Deleted files too, while their
    # MFT record is free and its reparse point still readable: a stream nothing else names can then be put to a name.
    named = defaultdict(list)
    candidates = session.index.db.execute(
        "SELECT ref, path, deleted FROM entries WHERE kind = 'file' AND ref IS NOT NULL AND (reparse_tag = ? "
        "OR deleted = 1)", (dedup.TAG,)).fetchall()
    for ref, path, deleted in candidates:
        try:
            record = fs.mft.get(ref)
            if deleted and record.header.Flags & 1:
                continue   # the record holds another file now
            reparse = dedup.parse_reparse(record.open("", ATTRIBUTE_TYPE_CODE.REPARSE_POINT).read(dedup.REPARSE_MAX + 1))
        except Exception:
            continue
        for ref_ in reparse.refs:
            named[(reparse.store, ref_.stream_id, ref_.sequence, ref_.digest)].append((path, bool(deleted)))
    extract = Path(opts.extract) if getattr(opts, "extract", None) else None
    written, manifest = [], None
    if extract is not None:
        private.make_dirs(extract)
        n = 1
        while True:
            manifest = extract.resolve() / ("cdexp-recovered.csv" if n == 1 else f"cdexp-recovered-{n}.csv")
            if not manifest.exists() and not manifest.is_symlink():
                break
            n += 1
    result = Result("dedup", [(c, c) for c in DEDUP_COLUMNS], [], {})

    def rebuild(store, stored, target):
        """(sha256, None) after reading every chunk (writing to target if given), or (None, reason)."""
        if opts.max_size and stored.size > opts.max_size:
            # A stream map can name one chunk over and over: a few MB of evidence could describe terabytes.
            return None, f"{stored.size} bytes, over the --max-size limit of {opts.max_size}"
        sha = hashlib.sha256()
        try:
            with private.create(target) if target is not None else contextlib.nullcontext() as out:
                fh = store.open_stream(stored)
                while data := fh.read(4 << 20):
                    sha.update(data)
                    if out is not None:
                        out.write(data)
        except (dedup.DedupError, OSError) as exc:
            if target is not None and not isinstance(exc, FileExistsError):
                io_path(target).unlink(missing_ok=True)
            return None, str(exc)
        return sha.hexdigest(), None

    def rows():
        counts: Counter = Counter()
        for store in stores:
            try:
                streams = store.stored_streams()
            except dedup.DedupError as exc:
                result.notes.append(f"chunk store {store.guid}: {exc}")
                continue
            logged = store.deleted_streams()
            for stored in streams:
                files = named.get((store.guid, stored.stream_id, stored.sequence, stored.digest), [])
                live = [path for path, deleted in files if not deleted]
                row = {"store": store.guid, "container": stored.container, "sequence": stored.sequence,
                       "size": stored.size, "chunks": stored.chunks,
                       # what is recorded, not what happened: Windows' delete log lists a stream whose file was
                       # deleted, or rewritten (its new data in another stream); "deleted" until 2026-11-25
                       "status": "in use" if live else "in delete log" if (stored.stream_id, stored.sequence,
                                                                           stored.digest) in logged else "unused",
                       "files": "; ".join(path + (" (deleted)" if deleted else "") for path, deleted in files),
                       "recovered": None, "sha256": None}
                if row["status"] != "in use":
                    target = None
                    if extract is not None:
                        # Names from numbers and the store's GUID (checked when listed): the container's name is
                        # rebuilt from its parsed ID and generation, so nothing comes from the evidence as text.
                        target = extract / f"{store.guid}-{stored.container[:-4]}-{stored.sequence}.bin"
                    digest, problem = rebuild(store, stored, target)
                    row["recovered"] = "yes" if digest else f"no: {problem}"
                    row["sha256"] = digest
                    if digest and target is not None:
                        written.append((row, str(target)))
                counts[row["status"]] += 1
                yield row
        result.summary["counts"] = dict(counts)
        result.notes.append(f"{counts['in use']} stream(s) in use, {counts['in delete log']} in Windows' delete log "
                            f"(files deleted or rewritten since, kept until garbage collection runs), "
                            f"{counts['unused']} that no file names and the log does not list")
        if extract is not None:
            with io.TextIOWrapper(private.create(manifest), encoding="utf-8", newline="") as f:
                f.write("store,container,sequence,size,sha256,files,file\n")
                for row, file in written:
                    f.write(_csv_line([row["store"], row["container"], row["sequence"], row["size"], row["sha256"],
                                       row["files"], file]).rstrip() + "\n")
            result.notes.append(f"{len(written)} stream(s) no file names written to {extract} (manifest: {manifest})")

    def as_csv(rows, _summary):
        yield _csv_line(DEDUP_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in DEDUP_COLUMNS])

    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


REFS_SLACK_COLUMNS = ["path", "status", "now", "file", "created", "modified", "changed", "accessed", "size",
                      "source", "page_cluster", "page_clock", "copies", "recovered", "sha256", "data_runs"]


def _refs_index_slack(session, opts, log) -> Result:
    """index-slack on ReFS: deleted, renamed and moved entries from node slack, and with --old-pages from old copies
    of directory tables anywhere on the volume (cdexp/refs/history.py). --extract writes recovered deleted files."""
    import contextlib
    import hashlib
    import struct

    from .refs import RefsVolume
    from .refs.history import chunks, scan
    from .refs.minstore import RefsError

    if isinstance(session.volume.fs, RefsVolume):
        raise SystemExit(f"index-slack: {session.volume.fs.describe()}")
    fs = session.volume.fs
    root = session.entry(opts.path)["path"]
    history = scan(fs, old_pages=bool(getattr(opts, "old_pages", False)), log=log)
    under = (lambda p: True) if root == "/" else (lambda p: p == root or p.startswith(root + "/"))
    result = Result("index-slack", [(c, c.replace("_", " ")) for c in REFS_SLACK_COLUMNS], [], {})
    extract = Path(opts.extract) if getattr(opts, "extract", None) else None
    written, taken = [], set()
    manifest = None
    if extract is not None:
        # Chosen before any recovered file is written, and reserved: a deleted file named cdexp-recovered.csv must
        # not be overwritten by the manifest, nor an earlier run's manifest by this one.
        n = 1
        while True:
            manifest = extract.resolve() / ("cdexp-recovered.csv" if n == 1 else f"cdexp-recovered-{n}.csv")
            if not manifest.exists() and not manifest.is_symlink():
                break
            n += 1
        taken.add(manifest)

    def recover(hit, target):
        """Hash the recovered data in chunks, writing it to target if given ("xb": never over an existing file or
        through a symlink). (sha256, size), or (None, None) if its clusters cannot be read."""
        sha, size = hashlib.sha256(), 0
        try:
            with private.create(target) if target is not None else contextlib.nullcontext() as out:
                for chunk in chunks(fs, hit):
                    sha.update(chunk)
                    size += len(chunk)
                    if out is not None:
                        out.write(chunk)
        except (RefsError, struct.error, ValueError):
            if target is not None:
                io_path(target).unlink(missing_ok=True)
            return None, None
        return sha.hexdigest(), size

    def rows():
        counts: dict[str, int] = {}
        for hit in history.hits:
            if not under(hit.path):
                continue
            counts[hit.status] = counts.get(hit.status, 0) + 1
            if hit.status == "stale copy" and not opts.all:
                continue
            e = hit.entry
            digest = target = None
            recovered = hit.stream is not None
            if recovered and extract is not None and hit.status == "deleted":
                # Names come from the evidence ("..", slashes, control characters): files.safe_destination
                # sanitizes each component, never overwrites, and refuses anything outside the folder.
                from .files import safe_destination

                target = safe_destination(extract, {"path": hit.path, "deleted": 1, "ref": fs.pack_id(e.file_id)},
                                          taken)
                private.make_dirs(target.parent)
            if recovered:
                digest, size = recover(hit, target)
                recovered = digest is not None
                if recovered and target is not None:
                    written.append((hit.path, str(target), size, digest))
            ns = [(t - 116444736000000000) * 100 if t else None for t in (e.created, e.modified, e.changed, e.accessed)]
            b, m, c, a = (cli._time_full(t) for t in ns)
            yield {"path": hit.path, "status": hit.status, "now": hit.now, "file": f"{e.file_id[0]:#x}:{e.file_id[1]:#x}",
                   "created": b, "modified": m, "changed": c, "accessed": a, "size": 0 if e.is_dir else e.size,
                   "source": hit.source, "page_cluster": hit.page_cluster, "page_clock": hit.page_clock,
                   "copies": hit.copies, "recovered": None if e.is_dir or hit.status != "deleted" else recovered,
                   "sha256": digest,
                   # Where the recovered data's runs came from: the record ("record"), or, for a file truncated
                   # before the delete, ReFS 1.x's slack of its data attribute, or 3.x's extents its record still
                   # holds, with the size from the directory entry.
                   "data_runs": (None if not recovered else ("rebuilt from slack" if fs.version.startswith("1.")
                                                             else "rebuilt from the record's extents")
                                 if hit.stream.rebuilt else "record"),
                   "_seconds": [(t or 0) // 1_000_000_000 for t in (ns[3], ns[1], ns[2], ns[0])], "_ref": fs.pack_id(e.file_id)}
        shown = ", ".join(f"{n} {s}" for s, n in sorted(counts.items()))
        result.summary["counts"] = counts
        result.notes.append(f"{history.directories} directories, {history.pages_scanned} pages scanned "
                            f"({'node slack and old copies of directory tables' if getattr(opts, 'old_pages', False) else 'node slack only; --old-pages also reads old copies of directory tables (reads the whole volume)'}): "
                            f"{shown or 'nothing found'}" + ("" if opts.all else "; stale copies of live entries not listed (--all)"))
        if history.inside_live_data:
            result.notes.append(f"{history.inside_live_data} page(s) that look like directory tables were skipped: "
                                f"they lie inside a live file's data (that file's content, not an old copy)")
        if extract is not None:
            private.make_dirs(manifest.parent)
            with io.TextIOWrapper(private.create(manifest), encoding="utf-8", newline="") as f:
                f.write("path,file,size,sha256\n")
                for path, file, size, digest in written:
                    f.write(f"{_csv_line([path, file, size, digest]).rstrip()}\n")
            result.notes.append(f"{len(written)} recovered file(s) written to {extract} (manifest: {manifest})")

    def as_csv(rows, _summary):
        yield _csv_line(REFS_SLACK_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in REFS_SLACK_COLUMNS])

    def as_bodyfile(rows, _summary):
        for r in rows:
            yield "|".join(["0", _body_name(f"{r['path']} (ReFS {r['source']}: {r['status']})"),
                            str(r["_ref"]), "r/rrwxr-xr-x", "0", "0", str(r["size"]), *map(str, r["_seconds"])]) + "\n"

    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl, "bodyfile": as_bodyfile}
    return result


def run_index_slack(session, opts, log) -> Result:
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    from . import indexslack

    if session.volume.fs_type == "refs":
        return _refs_index_slack(session, opts, log)
    _require_ntfs(session, "index-slack")
    volume, fs, db = session.volume, session.volume.fs, session.index.db
    root = session.entry(opts.path)["path"]
    directories = dict(_directories_under(db, root))
    result = Result("index-slack", [(c, c.replace("_", " ")) for c in SLACK_COLUMNS], [], {})

    def rows():
        if volume.is_contiguous:
            ranges = []
            for segment in directories:
                try:
                    runs = fs.mft.get(segment).dataruns("$I30", ATTRIBUTE_TYPE_CODE.INDEX_ALLOCATION)
                except Exception:
                    continue
                ranges += [(volume.offset + lcn * fs.cluster_size, count * fs.cluster_size)
                           for lcn, count in runs if lcn is not None]
            if ranges:
                log(f"prefetching the $I30 indexes of {len(directories)} directories "
                    f"({sum(length for _, length in ranges) / 2**20:.0f} MiB)")
                session.disk.prefetch_ranges(ranges)
        segments = fs.mft.get(0).size() // fs._record_size

        def current_path(segment):
            row = db.execute("SELECT path FROM entries WHERE ref = ? AND deleted = 0 LIMIT 1", (segment,)).fetchone()
            return row[0] if row else None

        records: dict = {}
        counts: dict[str, int] = {}
        unreadable = 0
        for number, (segment, directory) in enumerate(sorted(directories.items(), key=lambda item: item[1])):
            if number and number % 5000 == 0:
                log(f"{number} of {len(directories)} directories")
            try:
                hits = indexslack.scan_directory(fs, segment, segments)
                live = indexslack.live_entries(fs, segment) if hits else set()
            except Exception:
                unreadable += 1
                continue
            for hit in hits:
                indexslack.classify(fs, hit, live, current_path, records)
                counts[hit.status] = counts.get(hit.status, 0) + 1
                if hit.status in indexslack.HIDDEN and not opts.all:
                    continue
                b, m, c, a = (cli._time_full(t) for t in hit.times)
                yield {"path": f"{'' if directory == '/' else directory}/{hit.name}", "status": hit.status,
                       "now": hit.now or None, "file": f"{hit.ref[0]}-{hit.ref[1]}" if hit.ref else None,
                       "created": b, "modified": m, "changed": c, "accessed": a, "size": hit.size,
                       "allocated": hit.allocated, "namespace": NAMESPACES[hit.namespace], "directory_ref": segment,
                       "vcn": hit.vcn, "offset": hit.offset, "free_block": hit.free_block, "copies": hit.copies,
                       "_seconds": [t // 1_000_000_000 for t in (hit.times[3], hit.times[1], hit.times[2], hit.times[0])],
                       "_segment": hit.ref[0] if hit.ref else 0}
        shown = ", ".join(f"{count} {status}" for status, count in sorted(counts.items()))
        result.summary["counts"] = counts
        result.notes.append(f"{len(directories)} directories scanned ({unreadable} unreadable): "
                            f"{shown or 'no entries in slack'}"
                            + ("" if opts.all else "; stale copies of live entries not listed (--all)"))

    def as_csv(rows, _summary):
        yield _csv_line(SLACK_COLUMNS)
        for r in rows:
            yield _csv_line([r["path"], r["status"], r["now"] or "", r["file"] or "", r["created"], r["modified"],
                             r["changed"], r["accessed"], r["size"], r["allocated"], r["namespace"],
                             r["directory_ref"], r["vcn"], r["offset"], int(r["free_block"]), r["copies"]])

    def as_bodyfile(rows, _summary):
        for r in rows:
            yield "|".join(["0", _body_name(f"{r['path']} ($I30 slack: {r['status']})"),
                            str(r["_segment"]), "r/rrwxr-xr-x", "0", "0", str(r["size"]),
                            *map(str, r["_seconds"])]) + "\n"

    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl, "bodyfile": as_bodyfile}
    return result


# -- check-archive ----------------------------------------------------------------------------------

ARCHIVE_COLUMNS = [("status", "status"), ("archive", "archive"), ("path", "path"), ("method", "compression"), ("size", "size"),
                   ("modified", "modified"), ("time_basis", "time basis"),
                   ("stored_crc", "stored CRC-32"), ("read_crc", "read CRC-32"), ("detail", "detail")]


MAX_FOLDER_FILES = 10_000      # files under a folder check-archive tries to open as archives
MAX_FOLDER_ARCHIVES = 200      # and archives it checks there


def run_check_archive(session, opts, log) -> Result:
    """Every member read and checked against what the archive recorded (see cdexp/archive/check.py)."""
    from .archive.check import check

    path = getattr(opts, "path", None)
    entry = None
    if path:
        here = session.index.lookup_all(path, case_insensitive=session.case_insensitive)
        entry = ([r for r in here if not r["deleted"]] or here or [None])[0]
    if entry is not None and entry["kind"] == "dir":
        return _check_archive_folder(session, entry, opts, log, check)
    if path:
        # An archive stored as a file inside the volume (a zip in a user's Downloads): opened through the index and
        # read where it lies, its members checked as an archive opened as a disk is (the cdexp MCP server's round 19)
        from . import files
        from .archive import ArchiveError, open_archive

        found = [r for r in session.index.lookup_all(path, case_insensitive=session.case_insensitive)
                 if not r["deleted"]] or session.index.lookup_all(path, case_insensitive=session.case_insensitive)
        row = found[0] if found else None
        if row is None:
            raise SystemExit(f"not found: {cli._printable(path)}")
        if row["kind"] != "file":
            raise SystemExit(f"{cli._printable(path)} is a {row['kind']}, not an archive file")
        log(f"opening {cli._printable(path)} where it lies, as an archive")
        try:
            fh, _, _ = files.open_entry(session.volume, row)
            fs = open_archive(fh, name_hint=row["name"])
        except ArchiveError as exc:
            raise SystemExit(f"{cli._printable(path)}: not an archive this reads ({exc})")
        except (files.ContentsUnavailable, OSError, ValueError) as exc:
            raise SystemExit(f"{cli._printable(path)}: not read ({exc})")
        where = f"{cli._printable(path)} in volume {session.volume.label}: "
    elif session.volume.fs_type != "archive":
        raise SystemExit("check-archive works on archives only (a zip, tar, 7z, cab, RAR, .gz, ... opened as a disk), "
                         "or on an archive file inside a volume named with --path")
    else:
        fs, where = session.volume.fs, ""
    summary = {"archive": where + fs.describe(), "counts": {}, **_archive_folders(fs)}
    show_all = bool(getattr(opts, "all", False))

    def rows():
        counts = summary["counts"]
        for row in check(fs, log=log):
            counts[row["status"]] = counts.get(row["status"], 0) + 1
            yield {"archive": path or None, **row}

    def as_text(rows, summary):
        rows = list(rows)
        counts = summary["counts"]
        yield f"{cli._printable(summary['archive'])}\n"
        yield (f"{sum(counts.values())} checked: " + ", ".join(f"{counts.get(k, 0)} {k}" for k in
               ("ok", "bad", "warning", "unchecked")) + "\n")
        for r in rows:
            if show_all or r["status"] != "ok":
                when = f" (modified {r['modified']})" if show_all and r.get("modified") else ""
                yield f"[{r['status']}] {cli._printable(r['path'])}{when}" + (f": {cli._printable(r['detail'])}" if r["detail"] else "") + "\n"

    def as_json(rows, summary):
        yield json.dumps({"archive": summary["archive"], "members": list(rows), "counts": summary["counts"],
                          **({"folders": summary["folders"]} if "folders" in summary else {})},
                         indent=2) + "\n"

    return Result("check-archive", ARCHIVE_COLUMNS, rows(), {"txt": as_text, "json": as_json, "csv": _archive_csv},
                  summary)


def _archive_folders(fs) -> dict:
    """{"folders": N}: the archive's members that are folders, which have no contents to check and so no row. The
    archive's own description counts every member ("zip archive, 9 members"), and 9 beside 6 rows read as rows
    missing (the cdexp MCP server's round r1112)."""
    try:
        return {"folders": sum(1 for member in fs.members() if member.kind == "dir")}
    except Exception:
        return {}


def _check_archive_folder(session, folder, opts, log, check) -> Result:
    """check-archive on a folder: every file under it that opens as an archive (tried by its first bytes, up to
    MAX_FOLDER_FILES files and MAX_FOLDER_ARCHIVES archives), each member checked, its row naming its archive (the cdexp
    MCP server's eval runs of 2026-11-04)."""
    from . import files
    from .archive import ArchiveError, open_archive

    show_all = bool(getattr(opts, "all", False))
    summary = {"archive": f"folder {cli._printable(folder['path'])} in volume {session.volume.label}", "counts": {},
               "archives": []}
    notes: list = []

    def rows():
        counts, tried = summary["counts"], 0
        for row in session.index.walk(folder["path"]):
            if row["kind"] != "file" or row["deleted"] or not row["size"]:
                continue
            if tried >= MAX_FOLDER_FILES or len(summary["archives"]) >= MAX_FOLDER_ARCHIVES:
                notes.append(f"more than {MAX_FOLDER_FILES} files or {MAX_FOLDER_ARCHIVES} archives under the "
                             f"folder: the rest are not checked (name a folder further down)")
                break
            tried += 1
            if tried % 200 == 0:
                log(f"checked {tried} of up to {MAX_FOLDER_FILES} files for archives")
            try:
                fh, _, _ = files.open_entry(session.volume, row)
                fs = open_archive(fh, name_hint=row["name"])
                fs.members()
            except (ArchiveError, files.ContentsUnavailable, OSError, ValueError):
                continue                                  # not an archive this reads (most files): passed over
            own: dict = {}
            for found in check(fs, log=log):
                counts[found["status"]] = counts.get(found["status"], 0) + 1
                own[found["status"]] = own.get(found["status"], 0) + 1
                yield {"archive": row["path"], **found}
            summary["archives"].append({"path": row["path"], "archive": fs.describe(), "counts": own,
                                        **_archive_folders(fs)})
        summary["files_tried"] = tried

    def as_text(rows, summary):
        rows = list(rows)
        counts = summary["counts"]
        yield f"{cli._printable(summary['archive'])}: {len(summary['archives'])} archive(s)\n"
        yield (f"{sum(counts.values())} checked: " + ", ".join(f"{counts.get(k, 0)} {k}" for k in
               ("ok", "bad", "warning", "unchecked")) + "\n")
        for r in rows:
            if show_all or r["status"] != "ok":
                yield (f"[{r['status']}] {cli._printable(r['archive'])} :: {cli._printable(r['path'])}"
                       + (f": {cli._printable(r['detail'])}" if r["detail"] else "") + "\n")

    def as_json(rows, summary):
        yield json.dumps({"archive": summary["archive"], "members": list(rows), "counts": summary["counts"],
                          "archives": summary["archives"]}, indent=2) + "\n"

    result = Result("check-archive", ARCHIVE_COLUMNS, rows(), {"txt": as_text, "json": as_json, "csv": _archive_csv},
                    summary, notes)
    return result


def _archive_csv(rows, _summary):
    yield _csv_line([k for k, _ in ARCHIVE_COLUMNS])
    for r in rows:
        yield _csv_line([r.get(k) if r.get(k) is not None else "" for k, _ in ARCHIVE_COLUMNS])


# -- check-volume -----------------------------------------------------------------------------------

FINDING_COLUMNS = [("check", "check"), ("severity", "severity"), ("path", "path"), ("ref", "ref"),
                   ("detail", "detail")]


def _check_refs_volume(session, opts, log) -> Result:
    from .refs import RefsVolume
    from .refs.check import run

    if isinstance(session.volume.fs, RefsVolume):
        raise SystemExit(f"check-volume: {session.volume.fs.describe()}")
    coverage, findings = run(session.volume.fs, integrity=bool(getattr(opts, "integrity", False)), log=log)
    summary = {"volume": session.volume.label, "coverage": coverage, "extracted": []}

    def as_text(rows, summary):
        rows = list(rows)
        for name, value in summary["coverage"].items():
            yield f"{name}: {value}\n"
        yield f"{len(rows)} finding(s)" + (":" if rows else "") + "\n"
        for f in rows:
            yield f"[{f['check']}] {f['severity']}: {cli._printable(f['detail'])}\n"

    def as_json(rows, summary):
        yield json.dumps({"volume": summary["volume"], "coverage": summary["coverage"], "findings": list(rows),
                          "extracted": []}, indent=2) + "\n"

    return Result("check-volume", FINDING_COLUMNS, findings, {"txt": as_text, "json": as_json}, summary)


def _check_fat_volume(session, opts, log) -> Result:
    """check-volume on FAT12, FAT16 and FAT32 (fatcheck.py): the FAT copies, the boot sector's backup, FSInfo, the dirty
    flags, each live file's cluster chain, and lost chains; on exFAT (exfatcheck.py): the boot region's checksums and
    backup, VolumeFlags, PercentInUse, every live entry set (SetChecksum, NameHash), each file's clusters against the
    FAT and the allocation bitmap, cross-links and lost clusters; on UDF (udfcheck.py): the anchors, the main and
    reserve volume descriptor sequences, every descriptor's CRC, and the logical volume integrity descriptor."""
    from . import exfatcheck, fatcheck, udfcheck
    from .udf import UdfError

    kind = {"fat": "FAT", "exfat": "exFAT"}.get(session.volume.fs_type, "UDF")
    if any(getattr(opts, k, None) for k in ("extract_bad", "extract_slack", "extract_unowned", "ram_slack",
                                             "integrity")):
        raise SystemExit(f"check-volume on {kind} takes none of the NTFS and ReFS options")
    try:
        if kind == "FAT":
            findings, coverage = fatcheck.check(session.volume.fh, log)
        elif kind == "exFAT":
            findings, coverage = exfatcheck.check(session.volume.fh, log)
        else:
            findings, coverage = udfcheck.check(session.volume.fh, session.volume.size, log)
    except (fatcheck.FatCheckError, exfatcheck.ExfatCheckError, UdfError) as exc:
        raise SystemExit(f"check-volume: {exc}")
    for f in findings:
        f.setdefault("ref", None)
    summary = {"volume": session.volume.label, "coverage": coverage, "extracted": []}

    def as_text(rows, summary):
        rows = list(rows)
        for name, value in summary["coverage"].items():
            yield f"{name}: {value}\n"
        yield f"{len(rows)} finding(s)" + (":" if rows else "") + "\n"
        for f in rows:
            where = f" {cli._shown(f['path'], path=True)}" if f.get("path") else ""
            yield f"[{f['check']}] {f['severity']}:{where}\n    {cli._printable(f['detail'])}\n"

    def as_json(rows, summary):
        yield json.dumps({"volume": summary["volume"], "coverage": summary["coverage"], "findings": list(rows),
                          "extracted": []}, indent=2) + "\n"

    return Result("check-volume", FINDING_COLUMNS, findings, {"txt": as_text, "json": as_json}, summary)


def run_check_volume(session, opts, log) -> Result:
    from . import extendcheck, mftmirror, volcheck

    if session.volume.fs_type == "refs":
        return _check_refs_volume(session, opts, log)
    if session.volume.fs_type in ("fat", "exfat", "udf"):
        return _check_fat_volume(session, opts, log)
    _require_ntfs(session, "check-volume")
    volume = session.volume
    paths = dict(session.index.db.execute(
        "SELECT ref, path FROM entries WHERE deleted = 0 AND ref IS NOT NULL ORDER BY path DESC"))
    mirror = mftmirror.compare(volume.fh)
    boot = volcheck.check_boot(volume, session.disk)
    bad = volcheck.bad_clusters(volume)
    findings = []
    if mftmirror.describe(mirror):
        findings.append({"check": "mftmirr", "severity": "inconsistent", "detail": mftmirror.describe(mirror)})
    if getattr(volume.fs, "cdexp_mirrored", None):
        findings.append({"check": "mftmirr", "severity": "inconsistent",
                         "detail": f"$MFT records {volume.fs.cdexp_mirrored} are broken; the volume was opened "
                                   f"through $MFTMirr's copies"})
    if boot["status"] == "differs":
        findings.append({"check": "boot", "severity": "inconsistent",
                         "detail": f"the backup boot sector ({boot['where']}, byte {boot['offset']}) differs from "
                                   f"the boot sector in: {', '.join(boot['regions'])}. One of them was changed "
                                   f"after formatting (bootkits and wipers change the boot sector)"})
    elif boot["status"] == "no size":
        findings.append({"check": "boot", "severity": "inconsistent",
                         "detail": f"the boot sector gives {boot['total']} sectors of {boot['sector']} bytes: its "
                                   f"backup cannot be placed, and NTFS formats write neither as 0 (the boot sector "
                                   f"was changed after formatting, or this is not one NTFS wrote)"})
    elif boot["status"] == "not found":
        findings.append({"check": "boot", "severity": "note",
                         "detail": "no backup boot sector found in the volume's last sector or just after the "
                                   "partition"})
    if bad:
        clusters = sum(count for _, count in bad)
        findings.append({"check": "badclus", "severity": "inconsistent",
                         "detail": f"$BadClus marks {clusters} cluster(s) bad in {len(bad)} run(s) (LCN "
                                   + ", ".join(f"{lcn}+{count}" for lcn, count in bad[:10])
                                   + "). A virtual disk has no bad sectors: data may be hidden there. Export "
                                     "them with --extract-bad"})
    hidden_dirs = [(row["ref"], row["path"], json.loads(row["ntfs"])["dir_data"]) for row in session.index.db.execute(
        "SELECT ref, path, ntfs FROM entries WHERE kind = 'dir' AND ntfs LIKE '%\"dir_data\"%'")]
    for ref, path, size in hidden_dirs:
        findings.append({"check": "dirdata", "severity": "inconsistent", "path": path, "ref": ref,
                         "detail": f"the directory has an unnamed $DATA attribute ({size} bytes). NTFS never "
                                   f"creates one and Windows never shows it: data was hidden there by editing the "
                                   f"MFT. Read it with `cat '{path}::$DATA'`; exports include it as [$DATA]"})
    extend_coverage, extend_findings = extendcheck.check(volume, paths, log)
    findings += [{"check": f.check, "severity": "inconsistent", "path": f.path, "ref": f.ref, "detail": f.detail}
                 for f in extend_findings]
    from . import allocation

    log("decoding every attribute's clusters")
    alloc = allocation.survey(volume, want_tails=bool(getattr(opts, "ram_slack", False)))
    unowned = allocation.unowned_runs(volume, alloc)
    if unowned:
        findings.append({"check": "unowned", "severity": "inconsistent",
                         "detail": f"$Bitmap marks {sum(c for _, c in unowned)} cluster(s) in use that no file owns, in "
                                   f"{len(unowned)} run(s) (LCN " + ", ".join(f"{a}+{c}" for a, c in unowned[:10])
                                   + "). NTFS never leaves clusters like that (0 on four Windows volumes): data may "
                                     "be hidden there. Export them with --extract-unowned"})
    for segment, stream, real, allocated in alloc.over:
        extra = (allocated - (real + volume.fs.cluster_size - 1) // volume.fs.cluster_size * volume.fs.cluster_size)
        findings.append({"check": "overalloc", "severity": "note", "path": paths.get(segment, f"@{segment}")
                         + (f":{stream}" if stream else ""), "ref": segment,
                         "detail": f"{extra // volume.fs.cluster_size} whole cluster(s) allocated beyond the stream's "
                                   f"size ({real} bytes, {allocated} allocated). Applications that preallocate do this "
                                   f"(0-3 files per clean volume, all logs and databases); a disk editor can too. "
                                   f"`cat --slack` reads them"})
    if alloc.boot_allocated is not None and alloc.boot_allocated != 8192:
        findings.append({"check": "boot", "severity": "inconsistent",
                         "detail": f"$Boot has {alloc.boot_allocated} bytes allocated; Windows gives it 8192 "
                                   f"(16 sectors). Extra clusters given to $Boot can hide data: read them with "
                                   f"`cat /$Boot`"})
    expected = allocation.default_cluster_size(volume.size)
    if volume.fs.cluster_size != expected:
        findings.append({"check": "clustersize", "severity": "note",
                         "detail": f"the cluster size is {volume.fs.cluster_size} bytes; Windows' default for a "
                                   f"volume this size is {expected}. Chosen at format time: some workloads ask for "
                                   f"larger clusters, and larger clusters leave more file slack to hide data in"})
    slack_files = allocation.ram_slack(volume, session.disk, alloc, log) if getattr(opts, "ram_slack", False) else []
    for segment, size, nonzero in slack_files:
        findings.append({"check": "ramslack", "severity": "inconsistent", "path": paths.get(segment, f"@{segment}"),
                         "ref": segment,
                         "detail": f"{nonzero} non-zero byte(s) between the end of the file ({size} bytes) and the end "
                                   f"of its last sector. Windows writes zeros there, also when a file is truncated "
                                   f"(0 of 165,000 files on four Windows volumes): data hidden in the file's slack, "
                                   f"or a file last written by another NTFS driver (ntfs-3g keeps old bytes after a "
                                   f"truncation). `cat --slack` reads it"})
    slack = volcheck.slack_regions(volume)
    for r in slack:
        if r["nonzero"]:
            findings.append({"check": "slack", "severity": "inconsistent",
                             "detail": f"{r['nonzero']} non-zero bytes in the {r['kind']} ({r['length']} bytes at "
                                       f"byte {r['offset']} of the volume; first bytes {r['head']}). Windows leaves "
                                       f"it empty: data may be hidden there. Export it with --extract-slack"})
    extracted = (volcheck.extract_bad(volume, session.disk, bad, Path(opts.extract_bad))
                 if opts.extract_bad and bad else [])
    if getattr(opts, "extract_unowned", None) and unowned:
        extracted += allocation.extract_clusters(volume, unowned, opts.extract_unowned, "unowned")
    if getattr(opts, "extract_slack", None):
        extracted += volcheck.extract_slack(volume, slack, Path(opts.extract_slack))
    coverage = {"mftmirr": f"{mirror.get('records', 0)} records compared",
                "boot": boot["status"] + (f" ({boot['where']})" if "where" in boot else ""),
                "badclus": f"{sum(c for _, c in bad)} bad cluster(s)",
                "dirdata": f"{len(hidden_dirs)} directories with an unnamed $DATA attribute",
                "allocation": f"{alloc.records} records; {sum(c for _, c in unowned)} used cluster(s) no file owns; "
                              f"{len(alloc.over)} stream(s) allocated whole clusters beyond their size; $Boot "
                              f"{alloc.boot_allocated} bytes; cluster size {volume.fs.cluster_size} "
                              f"({'default' if volume.fs.cluster_size == expected else 'not the default'})",
                "ram slack": (f"{len(alloc.tails)} files checked, {len(slack_files)} with data (only files whose "
                              f"main stream is non-resident, not sparse, compressed or encrypted, and ends inside "
                              f"a sector; resident files have no slack)"
                              if getattr(opts, "ram_slack", False) else "not checked (--ram-slack)"),
                "slack": "; ".join(f"{r['kind']} {r['length']} B, {r['nonzero']} non-zero" for r in slack) or "none",
                **extend_coverage}
    summary = {"volume": volume.label, "coverage": coverage, "extracted": extracted}

    def as_text(rows, summary):
        rows = list(rows)
        for name, value in summary["coverage"].items():
            yield f"{name}: {value}\n"
        yield f"{len(rows)} finding(s)" + (":" if rows else "") + "\n"
        for f in rows:
            where = f"{cli._printable(f['path'])}  @{f['ref']}: " if "path" in f else ""
            yield f"[{f['check']}] {f['severity']}: {where}{cli._printable(f['detail'])}\n"
        for item in summary["extracted"]:
            what = (f"{item.get('kind', 'bad clusters')} LCN {item['lcn']}+{item['clusters']}" if "lcn" in item
                    else f"{item['kind']} at {item['offset']}")
            yield f"extracted {what} to {item['file']}  sha256={item['sha256']}\n"

    def as_json(rows, summary):
        yield json.dumps({"volume": summary["volume"], "coverage": summary["coverage"], "findings": list(rows),
                          "extracted": summary["extracted"]}, indent=2) + "\n"

    return Result("check-volume", FINDING_COLUMNS, findings, {"txt": as_text, "json": as_json}, summary)


# -- check-times ------------------------------------------------------------------------------------

def run_check_times(session, opts, log) -> Result:
    import time

    from . import timecheck

    if session.volume.fs_type == "apfs":
        return _check_times_apfs(session, opts)
    if session.volume.fs_type in ("fat", "exfat"):
        return _check_times_fat(session, opts)
    _require_ntfs(session, "check-times")
    root = session.entry(opts.path)["path"]
    db = session.index.db
    rows = _directories_under(db, root, "ref, path, kind", kind_dir=False)
    paths: dict[int, str] = {}
    for ref, path, _ in rows:
        paths.setdefault(ref, path)
    directories = sorted({ref for ref, _, kind in rows if kind == "dir"})
    wanted = None if root == "/" else set(paths)
    checks = opts.only or ["mftmirr", "i30", "records", "usn", "logfile"] + (["history"] if opts.history else [])
    started = time.perf_counter()
    opened = []  # disks opened for --also, closed when the check is done (the GUI server is long-lived)
    try:
        return _check_times(session, opts, log, root, db, paths, directories, wanted, checks, started, opened)
    finally:
        for disk in opened:
            disk.close()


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


def _check_times(session, opts, log, root, db, paths, directories, wanted, checks, started, opened) -> Result:
    import time

    from . import timecheck
    from .blob import redact

    reports = {}
    stitched = log_records = log_from = None
    history_lines: list[str] = []
    copies = None
    if opts.history or opts.also:
        from . import history

        others = []
        for also_index, spec in enumerate(opts.also or []):
            checked = getattr(opts, "also_pairs", None)      # split once where a request was checked (the GUI)
            name, label = checked[also_index] if checked else split_also(spec)
            other = cli.open_any(cli.resolve_source(name), cli.load_keys(name))
            opened.append(other)
            # The name labels the copy in the report: never a SAS token.
            shown = redact(name) if name.startswith(("http:", "https:")) else name
            others.append((shown, other, label or session.volume.label, cli.load_keys(name)))
        try:
            copies = history.gather(session.disk, session.volume.label, session.keys, others, log)
        except ValueError as exc:
            raise SystemExit(str(exc))
        log(f"history: {len(copies) - 1} older cop{'y' if len(copies) == 2 else 'ies'} of volume {session.volume.label}")
        journals = history.read_journals(copies, log)
        stitched = history.stitch_journals(journals)
        log_records, log_from, log_lines = history.stitch_logs(copies, log)
        history_lines = stitched.windows + log_lines
    if "mftmirr" in checks:
        from .mftmirror import NAMES, compare, describe

        mirror = compare(session.volume.fh)
        report = timecheck.Report(coverage={"records compared": mirror.get("records", 0)})
        if describe(mirror):
            for item in mirror["differ"]:
                report.findings.append(timecheck.Finding(
                    "mftmirr", item["record"], f"/{NAMES[item['record']]}", describe({"differ": [item]})))
        if getattr(session.volume.fs, "cdexp_mirrored", None):
            report.coverage["opened through the mirror"] = session.volume.fs.cdexp_mirrored
        reports["mftmirr"] = report
    if "i30" in checks:
        log("check 1/3: $I30 index entries")
        reports["i30"] = timecheck.check_i30(session.volume, session.disk, db, directories, paths, log)
    if "records" in checks:
        reports["records"] = timecheck.check_records(db, wanted, paths)
    if "usn" in checks:
        log("check 2/3: $UsnJrnl change journal")
        if stitched is not None:
            window = (f"stitched from {len(copies)} copies, continuous since {timecheck._fmt(stitched.continuous_since)}"
                      if stitched.continuous_since else "empty")
            reports["usn"] = timecheck.check_usn(session.volume, session.disk, wanted, paths, log,
                                                 records=stitched.records, window=window)
        else:
            reports["usn"] = timecheck.check_usn(session.volume, session.disk, wanted, paths, log)
    if "logfile" in checks:
        log("check 3/3: $LogFile")
        # Time changes made through the API are in the change journal; the $LogFile check needs them.
        journal = reports.get("usn") or timecheck.check_usn(
            session.volume, session.disk, wanted, paths, log, records=stitched.records if stitched else None)
        reports["logfile"] = timecheck.check_logfile(
            session.volume, session.disk, wanted, paths, log, api_changed=journal.api_changed,
            tunneled=journal.tunneled, records=log_records, continuous_from=log_from,
            journal_from=stitched.continuous_since if stitched else None)
    if "history" in checks and copies is not None:
        log("check 4/4: older copies of the MFT")
        journal = reports.get("usn") or timecheck.check_usn(
            session.volume, session.disk, wanted, paths, log, records=stitched.records)
        reports["history"] = history.check_history(copies, wanted, paths, journal.api_changed,
                                                   stitched.continuous_since, log)
        for gap in stitched.gaps:
            reports["history"].findings.append(timecheck.Finding(
                "history", 0, "/$Extend/$UsnJrnl",
                f"the stitched change journals have a gap between USN {gap[0]} and {gap[1]}: records were "
                f"lost between the copies, so older ones are reported but not relied on", "note"))
        for before, after in stitched.id_changes:
            reports["history"].findings.append(timecheck.Finding(
                "history", 0, "/$Extend/$UsnJrnl",
                f"the change journal has a different ID in {after} than in {before}: it was deleted and "
                f"recreated in between (fsutil usn deletejournal is an anti-forensic step; some backup and "
                f"indexing software also does it)", "note"))
    # A file with an 8.3 name has two index entries: report each finding once.
    findings = list({(f.check, f.ref, f.detail.split(" in its directory")[0]): f
                     for report in reports.values() for f in report.findings}.values())
    summary = {"volume": session.volume.label, "path": root, "copies": history_lines,
               "coverage": {name: report.coverage for name, report in reports.items()}}

    def as_text(rows, summary):
        rows = list(rows)
        for line in summary["copies"]:
            yield f"copy {line}\n"
        for name, coverage in summary["coverage"].items():
            yield f"{name}: " + "; ".join(f"{k} {v}" for k, v in coverage.items()) + "\n"
        yield f"{len(rows)} finding(s)" + (":" if rows else "") + "\n"
        for f in sorted(rows, key=lambda f: (f["path"], f["check"])):
            yield (f"[{f['check']}] {f['severity']}: {cli._shown(f['path'], path=True)}  @{f['ref']}\n"
                   f"    {cli._printable(f['detail'])}\n")

    def as_json(rows, summary):
        yield json.dumps({"volume": summary["volume"], "path": summary["path"], "copies": summary["copies"],
                          "coverage": summary["coverage"], "findings": list(rows)}, indent=2) + "\n"

    result = Result("check-times", FINDING_COLUMNS, [vars(f) for f in findings],
                    {"txt": as_text, "json": as_json}, summary)
    if ("usn" in reports or "logfile" in reports) and not timecheck.independent(reports):
        result.notes.append(
            "nothing independent to compare the times with: no change journal records and no $LogFile record of "
            "a file's creation (see the coverage lines). Times changed through SetFileTime then leave only their "
            "own form: `find --with truncated-times` lists the files whose created, modified and accessed times "
            "are whole seconds or milliseconds while changed is not")
    result.notes.append(f"{time.perf_counter() - started:.1f} s; {session.disk.stats}")
    return result


# Baselines on a macOS 27 Data volume in ordinary use (a virtual Mac, 59,061 entries; docs/research-log.md 34): no
# entry was modified or changed before it was born; one, a system cleanup file, was changed 28 s before it was added
# to its folder; 10,407 files had a whole-second birth over a minute before they were added (installers and archives
# keep their files' times), 69 of them under /Users. Times forged with touch -t or Foundation's NSFileCreationDate
# gave that last pattern, all three tested.
APFS_ADDED_SLACK_NS = 60 * 1_000_000_000


def _check_times_fat(session, opts) -> Result:
    """check-times on FAT and exFAT: each entry whose accessed time is earlier than its created time (a copy sets the
    access time, so it was carried over by a tool, set by hand, or a clock changed), at the access time's resolution
    (a day on FAT, 2 s on exFAT) and on the same clock (exFAT times with and without a UTC offset are not compared):
    the flag `times` gives each entry, listed for the volume (the cdexp MCP server's carried-over ask). From the
    index alone, deleted entries too."""
    import time

    from . import timecheck, zoneofrecord

    started = time.perf_counter()
    fs_type = session.volume.fs_type
    if opts.only or getattr(opts, "history", False) or getattr(opts, "also", None):
        raise SystemExit(f"--only, --history and --also are NTFS checks; on {fs_type.upper()} check-times compares "
                         f"each entry's accessed time with its created time")
    root = session.entry(opts.path)["path"]
    query = "SELECT * FROM entries WHERE btime IS NOT NULL AND atime IS NOT NULL"
    params: tuple = ()
    if root != "/":
        query += " AND (path = ? OR substr(path, 1, ?) = ?)"
        params = (root, len(root) + 1, root + "/")
    findings, checked = [], 0
    for row in session.index.db.execute(query, params):
        checked += 1
        said = zoneofrecord.times(row, fs_type, None)
        for key, value in said.items():
            if isinstance(value, dict) and value.get("flag"):
                shown = lambda ns: cli._time_full(int(ns), True)  # noqa: E731
                findings.append(timecheck.Finding(
                    f"{fs_type}-order", row["ref"], row["path"] + (" (deleted)" if row["deleted"] else ""),
                    f"{value['flag']} (accessed {shown(row['atime'])}, created {shown(row['btime'])}, both as "
                    f"written)"))
    summary = {"volume": session.volume.label, "path": root, "copies": [],
               "coverage": {fs_type: {"entries checked": checked, "accessed before created": len(findings)}}}

    def as_text(rows, summary):
        rows = list(rows)
        yield f"{fs_type}: " + "; ".join(f"{k} {v}" for k, v in summary["coverage"][fs_type].items()) + "\n"
        yield f"{len(rows)} finding(s)" + (":" if rows else "") + "\n"
        for f in sorted(rows, key=lambda f: f["path"]):
            yield (f"[{f['check']}] {f['severity']}: {cli._shown(f['path'], path=True)}  @{f['ref']}\n"
                   f"    {cli._printable(f['detail'])}\n")

    def as_json(rows, summary):
        yield json.dumps({"volume": summary["volume"], "path": summary["path"], "coverage": summary["coverage"],
                          "findings": list(rows)}, indent=2) + "\n"

    result = Result("check-times", FINDING_COLUMNS, [vars(f) for f in findings],
                    {"txt": as_text, "json": as_json}, summary)
    result.notes.append(f"{checked} entries with both times; {len(findings)} accessed before created; "
                        f"{time.perf_counter() - started:.1f} s")
    return result


def _check_times_apfs(session, opts) -> Result:
    """check-times on APFS: each entry's four times against each other and against its date_added, which no API
    sets. From the index alone."""
    import time

    from . import timecheck

    started = time.perf_counter()
    if opts.only or getattr(opts, "history", False) or getattr(opts, "also", None):
        raise SystemExit("--only, --history and --also are NTFS checks; on APFS check-times compares each entry's "
                         "times with each other and with when it was added to its folder")
    root = session.entry(opts.path)["path"]
    query = "SELECT path, ref, kind, btime, mtime, ctime, added FROM entries WHERE deleted = 0"
    params: tuple = ()
    if root != "/":
        query += " AND (path = ? OR substr(path, 1, ?) = ?)"
        params = (root, len(root) + 1, root + "/")
    findings, checked, without_added = [], 0, 0
    for path, ref, kind, b, m, c, added in session.index.db.execute(query, params):
        b, m, c, added = (None if v is None else int(v) for v in (b, m, c, added))
        if b is None:
            continue
        checked += 1
        shown = lambda ns: cli._time_full(ns, True)  # noqa: E731
        if m is not None and m < b:
            findings.append(timecheck.Finding("apfs-order", ref, path, f"modified {shown(m)} before it was created "
                                              f"{shown(b)}: macOS never writes this (its birth time follows an "
                                              f"earlier modified time), so the times were set another way"))
        if c is not None and c < b:
            findings.append(timecheck.Finding("apfs-order", ref, path, f"changed {shown(c)} before it was created "
                                              f"{shown(b)}: the change time cannot be set through macOS"))
        if added is None:
            without_added += 1
            continue
        if c is not None and c < added - 1_000_000_000:
            findings.append(timecheck.Finding("apfs-added", ref, path, f"changed {shown(c)} before it was added to "
                                              f"its folder {shown(added)}: creating, copying or moving it there "
                                              f"changes it, so its change time was set back, or it came by another "
                                              f"way (seen once on a clean Mac: a system cleanup file)", "note"))
        if kind != "dir" and b % 1_000_000_000 == 0 and b < added - APFS_ADDED_SLACK_NS:
            findings.append(timecheck.Finding(
                "apfs-added", ref, path, f"created {shown(b)} (a whole second) but added to its folder {shown(added)}: "
                f"a forged creation time looks like this, and so does a file an installer or archive put here",
                "note"))
    summary = {"volume": session.volume.label, "path": root, "copies": [],
               "coverage": {"apfs": {"entries checked": checked, "without date_added": without_added}}}

    def as_text(rows, summary):
        rows = list(rows)
        yield "apfs: " + "; ".join(f"{k} {v}" for k, v in summary["coverage"]["apfs"].items()) + "\n"
        yield f"{len(rows)} finding(s)" + (":" if rows else "") + "\n"
        for f in sorted(rows, key=lambda f: (f["path"], f["check"])):
            yield (f"[{f['check']}] {f['severity']}: {cli._shown(f['path'], path=True)}  @{f['ref']}\n"
                   f"    {cli._printable(f['detail'])}\n")

    def as_json(rows, summary):
        yield json.dumps({"volume": summary["volume"], "path": summary["path"], "coverage": summary["coverage"],
                          "findings": list(rows)}, indent=2) + "\n"

    result = Result("check-times", FINDING_COLUMNS, [vars(f) for f in findings],
                    {"txt": as_text, "json": as_json}, summary)
    result.notes.append(f"{time.perf_counter() - started:.1f} s")
    return result


# -- diff, timeline, pageranges, collect ------------------------------------------------------------

# The folder a Time Machine backup keeps at the root of its snapshot on the backup disk (the live backup
# volume has the latest one as .previous, or .inprogress during a backup).
TM_BACKUP_FOLDER = re.compile(r"^/\d{4}-\d{2}-\d{2}-\d{6}\.(backup|previous|inprogress)$")
TM_XATTRS = {"com.apple.system.Security", "com.apple.timemachine.private.directorycompletiondate",
             "com.apple.finder.copy.clone.extents#N"}
TM_TIME_SLACK = 2000   # ns


def _diff_root(session, given: str | None) -> str:
    """Where one side of a diff is compared from: the folder given, or a Time Machine backup's own folder."""
    if given:
        root = "/" + given.strip("/")
        if root == "/":
            return root
        # by the volume's own case rule, as every other path is looked up: on NTFS, FAT or APFS --root-a /users is
        # /Users, given back as stored so the comparison's paths are the volume's (the engineering review's D-719)
        found = [r for r in session.index.lookup_all(root, case_insensitive=getattr(session, "case_insensitive", False))
                 if not r["deleted"] and r["kind"] == "dir"]
        if not found:
            raise SystemExit(f"not a folder on {session.volume.label}: {given}")
        # one folder only: an exact match first; several that differ only in case (a case-sensitive folder on NTFS,
        # or a crafted image) and none exact are refused by name, never one picked silently (the commit security
        # review of 8dfaa016)
        exact = [r for r in found if r["path"] == root]
        paths = sorted({r["path"] for r in found})
        if exact:
            return exact[0]["path"]
        if len(paths) > 1:
            raise SystemExit(f"{len(paths)} folders on {session.volume.label} match {given} but for case: "
                             + ", ".join(cli._printable(p) for p in paths[:10])
                             + (f" and {len(paths) - 10} more" if len(paths) > 10 else "") + "; give one exactly")
        return paths[0]
    top = [row["path"] for row in session.index.db.execute(
        "SELECT path FROM entries WHERE parent_path = '/' AND kind = 'dir' AND deleted = 0")]
    backups = [path for path in top if TM_BACKUP_FOLDER.match(path)]
    return backups[0] if len(backups) == 1 else "/"


DIFF_CHANGES = ("added", "removed", "modified", "moved", "deleted")
DIFF_FOLDER_DEPTH = 3       # levels below the root compared that diff's by-folder summary groups changes at
MAX_DIFF_FOLDERS = 100      # folders the summary lists, those with the most changes first


def _diff_by_folder(rows, roots, case_insensitive: bool, depth: int) -> dict:
    """The changes listed, counted by the folder they are in, cut to `depth` levels below the root compared (a change
    to /Users/alice/AppData/Local/x is /Users/alice/AppData's at 3): each folder's total, each kind of change, and
    how many are noise; the folders with the most changes first (the cdexp MCP server's eval runs of 2026-11-04)."""
    depth = max(1, min(int(depth), 64))
    folders: dict = {}
    for row in rows:
        root = roots[0] if row["change"] == "removed" else roots[1]
        path = row["path"]
        inside = path[len(root.rstrip("/")):] if root != "/" and path.lower().startswith(root.rstrip("/").lower() + "/") \
            else path
        parts = inside.strip("/").split("/")[:-1][:depth]       # the folders it is in, not its own name
        shown = "/" + "/".join(parts)
        key = shown.lower() if case_insensitive else shown
        entry = folders.get(key)
        if entry is None:
            entry = folders[key] = {"folder": shown, "total": 0, **{c: 0 for c in DIFF_CHANGES}, "noise": 0}
        entry["total"] += 1
        entry[row["change"]] += 1
        entry["noise"] += bool(row.get("noise"))
    ordered = sorted(folders.values(), key=lambda f: (-f["total"], f["folder"]))
    return {"folders": ordered[:MAX_DIFF_FOLDERS], "count": len(ordered), "depth": depth}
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


def _diff_category(path: str) -> str | None:
    return next((name for name, pattern in DIFF_CATEGORIES if pattern.search(path)), None)


DIFF_OFFSET_FILES = 3        # matching files sharing one modified-time offset before diff names it


MAX_INNER_DIFFS = 8          # changed disk images diff --into-images looks inside, at most


def _diff_into_images(a, b, images, opts, inside: dict, log) -> list:
    """The changes inside each changed disk image (`images`: (row in A, row in B)), one level deep: each side's
    image opened where it lies (inner:SOURCE#VOLUME:PATH), its largest file system's index built in the cache, and the
    two compared as diff compares volumes; their rows' paths IMAGE#PATH (the cdexp MCP server's carried-over ask:
    diff into nested images). Counted per image in `inside`; an image that cannot be opened says why."""
    import argparse

    rows = []
    # older_first off: the outer sides are already in order (swapped by it, if asked), and an image inside them is
    # compared in that order. Passed on, an inner image whose own times (an EnCase header, or "likely" from its
    # contents) ran the other way was swapped again, its added and removed read backwards against the outer diff
    # (the engineering review's D-720)
    nested = argparse.Namespace(**{**vars(opts), "into_images": False, "root_a": None, "root_b": None,
                                   "under": None, "exclude": None, "label_a": None, "label_b": None,
                                   "older_first": False})
    looked = images[:MAX_INNER_DIFFS]
    for number, (before, after) in enumerate(looked, 1):
        sides = []

        def inner_log(message: str, number=number) -> None:
            # An inner comparison's own "checked N of M" lines are of that image alone: at a line's start they
            # set the whole job's progress, which went back to 0 for each image (suspected by the adversarial
            # review of 2026-11-12, and so). Behind this prefix they are said and move nothing.
            log(f"inside image {number} of {len(looked)}: {message}")
        try:
            from . import inner as inner_mod

            for session, row in ((a, before), (b, after)):
                source = f"inner:{session.source}#{session.volume.label}:{row['path']}"
                # the path is the evidence's: a name holding "#/" or ":/" would split elsewhere when the source is
                # parsed again, so the parse must give back exactly these parts (the commit security review)
                if inner_mod.split(source) != (session.source, session.volume.label, row["path"]):
                    raise ValueError("its path holds \"#/\" or \":/\", which an inner: source cannot name "
                                     "unambiguously: compare it by hand")
                log(f"opening the image {cli._printable(row['path'])} on side {'A' if session is a else 'B'}")
                sides.append(cli.Session(argparse.Namespace(disk=source, volume="auto", rebuild=False)))
            result = run_diff(*sides, nested, inner_log)
            found = list(result.rows)
        except (SystemExit, Exception) as exc:   # a damaged or locked image: said, the rest of the diff kept
            message = exc.code if isinstance(exc, SystemExit) else f"{type(exc).__name__}: {exc}"
            # a side's source can be a URL with a SAS token, which an error can quote (the commit security review)
            inside[after["path"]] = {"error": cli._printable(cli.scrub(str(message)))[:300]}
            continue
        finally:
            for session in sides:
                session.close()
        # with the inner comparison's own side order, which images were acquired first and what the contents
        # suggest (the MCP server's round r1221: the inner disks' order left to infer, though the outer images
        # are ordered)
        order = result.summary.get("sides_order") or {}
        inside[after["path"]] = dict(result.summary.get("counts", {}), volume_a=sides[0].volume.label,
                                     volume_b=sides[1].volume.label,
                                     sides_order={k: order.get(k) for k in ("older", "images_older", "likely_older",
                                                                             "basis") if k in order} or None)
        for row in found:
            rows.append({**row, "path": f"{after['path']}#{row['path']}",
                         # an added file's `from` is where it was made in B (made and moved between them)
                         **({"from": f"{(after if row['change'] == 'added' else before)['path']}#{row['from']}"}
                            if row.get("from") else {}),
                         "detail": "inside the image" + (f"; {row['detail']}" if row.get("detail") else "")})
    if len(images) > MAX_INNER_DIFFS:
        inside["(more)"] = {"error": f"{len(images) - MAX_INNER_DIFFS} more changed images not looked inside: the "
                                     f"first {MAX_INNER_DIFFS} were"}
    return rows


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


def _inner_source(session, path: str, placeholder: str) -> str | None:
    """The inner: source naming a file of a session's volume, quoted for a shell: inner:DISK#VOLUME:PATH, or None
    when it cannot be written safely. DISK is the session's saved name; a disk given as a path or URL is not repeated
    (a URL can hold a SAS token: the commit security review of d7b392bc), the placeholder standing for it. A "#" in
    any part could split the selector elsewhere (the path comes from the evidence): no source is made then."""
    import shlex

    disk = getattr(session, "disk_name", None)
    try:
        saved = disk is not None and disk in cli._load_sources()
    except Exception:          # noqa: BLE001 - no sources file: no saved name
        saved = False
    disk = disk if saved else placeholder
    volume = getattr(getattr(session, "volume", None), "label", None) or "0"
    if "#" in disk or "#" in volume or "#" in path:
        return None
    return shlex.quote(f"inner:{disk}#{volume}:{path}")


def run_diff(a, b, opts, log=lambda message: None) -> Result:
    order = diff_order(a, b)
    swapped = False
    likely = getattr(opts, "older_first", False) == "likely"
    by_inference = likely and order["older"] is None and order.get("likely_older") == "B"
    if getattr(opts, "older_first", False) and (order["older"] == "B" or by_inference):
        # --older-first: the earlier side as A, so "added" is what appeared and "removed" what went. With "likely"
        # (--older-first-likely) the sides' own contents may decide it too, when nothing certain does (the MCP
        # server's round r1203: two inner disks, both images' acquisitions known, sides_order's older null)
        a, b, swapped = b, a, True
        opts = argparse.Namespace(**{**vars(opts), "root_a": getattr(opts, "root_b", None),
                                     "root_b": getattr(opts, "root_a", None),
                                     "label_a": getattr(opts, "label_b", None),
                                     "label_b": getattr(opts, "label_a", None)})
        order = {"older": None, "likely_older": "A", "basis": order["basis"]} if by_inference else \
            {"older": "A", "basis": order["basis"]}
    case_insensitive = a.case_insensitive and b.case_insensitive
    into_images = bool(getattr(opts, "into_images", False))
    images: list = []               # changed disk images, (row in A, row in B)
    same_fs =a.volume.fs_type == b.volume.fs_type
    # Each Time Machine backup is in a folder named for its own time, so two backups are compared from inside
    # those folders (or from folders the caller names, e.g. a backup's /<time>.backup/Data against a live volume).
    roots = (_diff_root(a, getattr(opts, "root_a", None)), _diff_root(b, getattr(opts, "root_b", None)))
    # A folder against a whole volume is a copy kept on another volume (a backup against the Mac): its record
    # numbers are that volume's own, so only their paths are matched.
    compare_refs = same_fs and (roots[0] == "/") == (roots[1] == "/")
    # What Time Machine changes in every copy it makes, which with a backup on either side would mark every file:
    # an ACL so backups cannot be changed by hand, xattrs of its own, and times through a lossier conversion (up
    # to 1280 ns off, seen on macOS 27).
    in_backup = any(TM_BACKUP_FOLDER.match("/" + root.split("/")[1]) for root in roots if root != "/")
    ignored = TM_XATTRS if in_backup else set()
    slack = TM_TIME_SLACK if in_backup else 0
    with_deleted = bool(getattr(opts, "deleted", False))
    hashing = bool(getattr(opts, "hash", False))
    # --hash-max-size: files larger than this are not read for --hash (the MCP server's round r1205, item 1: a hashed
    # diff of two large images spent its time on a few big files); each says so in its hash column
    hash_cap = getattr(opts, "hash_max_size", None)
    over_cap = f"not hashed: larger than {hash_cap} bytes (--hash-max-size)"

    def too_big(row) -> bool:
        return hash_cap is not None and (row["size"] or 0) > hash_cap
    # --under and --exclude, on paths as compared (relative to the roots), as find's filters are.
    keep_inside = cli.find_filter(getattr(opts, "under", None), None, getattr(opts, "exclude", None) or (),
                                  case_insensitive)
    # --under naming a file compares that file: find's filter keeps only what is inside a folder, so a file named
    # gave 0 rows and no word (the MCP server's round r1217). The named entry itself kept too (--exclude still
    # applied to it)
    under = getattr(opts, "under", None)
    named = "/" + under.strip("/") if under and under.strip("/") else None
    leave = cli.find_filter(None, None, getattr(opts, "exclude", None) or (), case_insensitive)

    def keep(row) -> bool:
        if named is not None and key_of(row["path"]) == key_of(named):
            return leave(row)
        return keep_inside(row)
    labels = (getattr(opts, "label_a", None) or f"A (volume {getattr(a.volume, 'label', '?')})",
              getattr(opts, "label_b", None) or f"B (volume {getattr(b.volume, 'label', '?')})")

    def same_time(x, y) -> bool:
        return x == y or (x is not None and y is not None and abs(x - y) <= slack)

    def streams(row) -> dict:
        found = json.loads(row["streams"] or "{}")
        return {name: size for name, size in found.items() if name not in ignored}

    def relative(path: str, root: str) -> str:
        return path if root == "/" else path[len(root):] or "/"

    def entries(session, root):
        # Several live entries can share a path (a second record planted under a name already in use, or a
        # case-only twin in a case-sensitive NTFS directory): keep them all, never just the last one.
        rows = {}
        query, params = "SELECT * FROM entries" + ("" if with_deleted else " WHERE deleted = 0"), ()
        if root != "/":
            query += (" WHERE" if with_deleted else " AND") + " (path = ? OR substr(path, 1, ?) = ?)"
            params = (root, len(root) + 1, root + "/")
        for row in session.index.db.execute(query, params):
            path = relative(row["path"], root)
            if path != "/" and not keep({"path": path, "kind": row["kind"]}):
                continue
            rows.setdefault(path.lower() if case_insensitive else path, []).append(row)
        return rows

    def key_of(path: str) -> str:
        return path.lower() if case_insensitive else path

    def same_clusters(session, old_row, new_row) -> bool:
        """exFAT: a deleted entry and a live one that name one first cluster and size (a move leaves the old entry
        naming the clusters the new one holds). False where either cannot be told."""
        if session.volume.fs_type != "exfat" or old_row["size"] != new_row["size"]:
            return False
        try:
            old_cluster = (cli._ntfs_extra(old_row).get("exfat_deleted") or {}).get("cluster")
            new_cluster = session.volume.fs.entry_at(int(new_row["ref"])).first_cluster
        except Exception:
            return False
        return isinstance(old_cluster, int) and old_cluster >= 2 and old_cluster == new_cluster

    def born_alike(x, y) -> bool | None:
        """Whether two entries of one record number were created at the same moment: a move or rename keeps a
        record's created time, a record used again for another file or folder has that one's (the cdexp MCP server's
        round r1109: a Recycle Bin folder in a shadow copy and Eraser's Logs folder, made after it in the same MFT
        record, were called one directory moved). None when either side has none."""
        if x["btime"] is None or y["btime"] is None:
            return None
        return x["btime"] == y["btime"]

    def same_path(x, y):
        return shift(key_of(relative(x["path"], roots[0]))) == key_of(relative(y["path"], roots[1]))

    def pair(befores, afters):
        """(before, after) pairs for one path; an entry left without a partner was removed or added. Live entries
        pair with live ones first, and deleted with deleted (with --deleted), each by record number first."""
        if len(befores) == 1 and len(afters) == 1:
            return [(befores[0], afters[0])]
        befores, afters, pairs = list(befores), list(afters), []

        def alike(x, y):
            return x["deleted"] == y["deleted"]
        tests = ([lambda x, y: same_path(x, y) and alike(x, y) and x["ref"] == y["ref"]] if compare_refs else []) + \
            [lambda x, y: same_path(x, y) and alike(x, y)] + \
            ([lambda x, y: same_path(x, y) and x["ref"] == y["ref"]] if compare_refs else []) + [same_path]
        for same in tests:
            for before in list(befores):
                after = next((y for y in afters if same(before, y)), None)
                if after is not None:
                    pairs.append((before, after))
                    befores.remove(before)
                    afters.remove(after)
        return pairs + [(before, None) for before in befores] + [(None, after) for after in afters]

    progress = {"done": 0, "total": 0, "hashed": 0, "said": 0.0}

    def tell(force: bool = False) -> None:
        """A progress line at most every 2 s: paths compared of the total, and bytes hashed. It is the GUI job's
        progress and where its cancel takes effect (the MCP server's round r1110b, item 1: a hashed diff of two 8 GB
        images said nothing for 23 minutes, and its cancel did not stop it)."""
        now = time.monotonic()
        if force or now - progress["said"] >= 2:
            progress["said"] = now
            log(f"read {progress['done']} of {progress['total']} paths compared"
                + (f", {progress['hashed']} bytes hashed" if hashing else ""))

    def digest(session, row) -> str | None:
        """SHA-256 of a file's contents (--hash), or None when they cannot be read."""
        import hashlib

        from . import files

        found = hashlib.sha256()
        try:
            for data in files.stream(session.volume, session.disk, row):
                found.update(data)
                progress["hashed"] += len(data)
                tell()          # inside a large file too: a cancel need not wait for its end
        except Exception:       # a cancel (jobs.Cancelled, a BaseException) goes through
            return None
        return found.hexdigest()

    old, new = entries(a, roots[0]), entries(b, roots[1])
    # A directory either index could not read (a remote read that kept failing, damage) holds entries one side does
    # not list: they would show as removed or added. They are left out, counted, and named in a note.
    unread = {}
    for side, session, root in (("A", a, roots[0]), ("B", b, roots[1])):
        for path in session.index.unreadable():
            if path == root or path.startswith(root.rstrip("/") + "/") or root == "/":
                unread.setdefault(key_of(relative(path, root)), []).append(side)
            elif root.startswith(path.rstrip("/") + "/"):
                unread.setdefault("/", []).append(side)       # the root compared is under it: nothing below is known

    def under_unread(key: str) -> bool:
        return any(key != gap and (gap == "/" or key.startswith(gap + "/")) for gap in unread)

    not_compared = 0
    if unread:
        for side in (old, new):
            for key in [k for k in side if under_unread(k)]:
                not_compared += len(side.pop(key))
    stable = compare_refs and a.volume.fs_type in STABLE_REFS
    shift = lambda key: key   # noqa: E731 (an old path's key at its place in B, once directory moves are known)
    # A directory moved on a volume whose record numbers survive a move (NTFS, ext, APFS, ...): matched by its
    # record, then its whole subtree compared at the new place, so a move is one line, not one per file.
    moved_dirs: dict[str, str] = {}
    moved_from: dict[str, str] = {}   # each moved directory's path in A as stored (keys are lowercase where case is not
    moved_how: dict[str, str] = {}
    reused: list[tuple[str, str]] = []    # (path in A, path in B) of records another file or folder took up
    if stable:                        # told apart, and must not be shown)
        new_dirs = {row["ref"]: (key, row) for key, rows in new.items() for row in rows
                    if row["kind"] == "dir" and not row["deleted"] and row["ref"] is not None}
        for key, rows in sorted(old.items()):
            for row in rows:
                target, there = new_dirs.get(row["ref"], (None, None)) if row["kind"] == "dir" and not row["deleted"] \
                    else (None, None)
                if target is not None and target != key and key not in new and \
                        not any(key.startswith(moved + "/") for moved in moved_dirs):
                    born = born_alike(row, there)
                    if born is False:     # the record number freed and used again by another folder: not a move
                        reused.append((row["path"], there["path"]))
                        continue
                    moved_dirs[key] = target
                    moved_from[key] = row["path"]
                    moved_how[key] = "directory, same record" + (
                        " and created time" if born else " (no created time on both sides to check it by)")
    if moved_dirs:
        def moved_key(key):
            for source, target in moved_dirs.items():
                if key == source or key.startswith(source + "/"):
                    return target + key[len(source):]
            return key
        shifted: dict = {}
        for key, rows in old.items():
            shifted.setdefault(moved_key(key), []).extend(rows)
        old, shift = shifted, moved_key

    changes = []
    offsets: Counter = Counter()    # B's modified time less A's, in whole minutes, for each matching file that differs
    in_a: dict = {}                 # id() of a B row deleted in B -> the live row A had at that path
    accessed_only, list_atime = [0], bool(getattr(opts, "atime", False))
    added_then_moved = [0]
    hashed: dict[int, str] = {}   # --hash: what became of each compared file pair, by id() of its B row
    every = sorted(set(old) | set(new))
    progress["total"] = len(every)
    tell(True)
    for key in every:
        progress["done"] += 1
        tell()
        shared = max(len(old.get(key, ())), len(new.get(key, ())))
        note = f"{shared} entries share this path" if shared > 1 else None
        for before, after in pair(old.get(key, []), new.get(key, [])):
            if before is not None and after is not None and before["deleted"] and after["deleted"]:
                continue           # deleted on both sides: no change between them
            if before is None:
                if after["deleted"]:
                    changes.append(("deleted", after, "; ".join(filter(None, ["not in A: made and deleted between "
                                                                              "them", note]))))
                else:
                    changes.append(("added", after, note))
            elif after is None:
                if not before["deleted"]:
                    changes.append(("removed", before, note))
            elif not before["deleted"] and after["deleted"]:
                changes.append(("deleted", after, "; ".join(filter(None, ["live in A, deleted in B", note]))))
                in_a[id(after)] = before            # its live copy in A, for --hash on a move
            elif before["deleted"] and not after["deleted"]:
                changes.append(("added", after, "; ".join(filter(None, ["a deleted entry of this path in A", note]))))
            elif before["kind"] != "dir" or after["kind"] != "dir":
                what = []
                if before["kind"] != after["kind"]:
                    what.append(f"kind {before['kind']} -> {after['kind']}")
                if before["size"] != after["size"]:
                    what.append(f"size {before['size']} -> {after['size']}")
                if not same_time(before["mtime"], after["mtime"]):
                    what.append(f"modified {cli._time(before['mtime'])} -> {cli._time(after['mtime'])}")
                    if before["mtime"] is not None and after["mtime"] is not None:
                        offsets[round((after["mtime"] - before["mtime"]) / 60e9)] += 1
                if before["ref"] != after["ref"] and compare_refs:
                    what.append(f"record {before['ref']} -> {after['ref']}")
                if streams(before) != streams(after):
                    what.append("streams changed")
                if not what and before["atime"] is not None and after["atime"] is not None \
                        and not same_time(before["atime"], after["atime"]):
                    # its accessed time alone (the MCP server's round r1220: $I8FAFWF.doc read 07-03 -> 07-05,
                    # found only by comparing find by hand): counted always, listed with --atime, as reading a
                    # file sets it and they are many
                    accessed_only[0] += 1
                    if list_atime:
                        what.append(f"accessed only: {cli._time(before['atime'])} -> {cli._time(after['atime'])}")
                if hashing and before["kind"] == after["kind"] == "file" and before["size"] != after["size"]:
                    hashed[id(after)] = "not hashed: sizes differ"
                elif hashing and before["kind"] == after["kind"] == "file" and too_big(after):
                    hashed[id(after)] = over_cap
                elif hashing and before["kind"] == after["kind"] == "file":
                    # The same size and times can hide new contents (a forged timestamp): compare them.
                    first, second = digest(a, before), digest(b, after)
                    if first is None or second is None:
                        side = "both sides" if first == second else "side A" if first is None else "side B"
                        what.append("contents not readable on " + side)
                        hashed[id(after)] = "unreadable on " + side
                    elif first != second:
                        what.append("contents differ (SHA-256)")
                        hashed[id(after)] = "differs"
                    else:
                        hashed[id(after)] = "same"
                if what and after["kind"] == "file" and after["name"].lower().endswith(INNER_IMAGES):
                    images.append((before, after))
                    if not into_images:
                        # ready to use, not a pattern to fill in (the MCP server's round r1218: "inner:DISK_A#..."
                        # left the agent to open, index and diff both images by hand, five calls)
                        first, second = _inner_source(a, before["path"], "DISK_A"), \
                            _inner_source(b, after["path"], "DISK_B")
                        what.append("a disk image: diff what is inside it in the same call with --into-images (API "
                                    "into_images: true)" + (f", or on its own: cdexp diff {first} {second}"
                                                            if first and second else ""))
                    else:
                        what.append("a disk image: its contents are compared below, as IMAGE#PATH")
                if what:
                    changes.append(("modified", after, "; ".join(what + ([note] if note else []))))
                    in_a[id(after)] = before        # its row in A, for modified_a

    # Files that left one path and appeared at another: the same record (where record numbers survive), or the same
    # creation time and size, or with --hash the same contents. Only a one-to-one match counts.
    # A file that left one path: removed, or (with --deleted) left there as a deleted entry, as copying it elsewhere
    # and deleting it does, or as moving it does on FAT and exFAT. A deleted entry A does not have is a file made
    # and moved between them (usb-0716's PDFs: made in the root after A, then moved into a folder).
    removed = [c for c in changes if c[1]["kind"] == "file" and (c[0] == "removed" or (
        c[0] == "deleted" and c[2].startswith(("live in A", "not in A"))))]
    added = [c for c in changes if c[0] == "added" and c[1]["kind"] == "file" and not c[2]]
    # by size, in their order: each removed file looked only at those of its size (the whole added list was scanned for
    # each removed file, O(removed x added): a diff of many changes all but hung; the engineering review's D-602)
    added_by_size: dict = {}
    for c in added:
        added_by_size.setdefault(c[1]["size"], []).append(c)
    moves = []
    used = set()
    for gone in removed:
        row = gone[1]
        candidates = [c for c in added_by_size.get(row["size"], ()) if id(c) not in used]
        how, found = None, []
        if stable and row["ref"] is not None:
            same = [c for c in candidates if c[1]["ref"] == row["ref"]]
            found = [c for c in same if born_alike(row, c[1]) is not False]
            reused.extend((row["path"], c[1]["path"]) for c in same if born_alike(row, c[1]) is False)
            how = "same record" + (" and created time" if found and born_alike(row, found[0][1]) else
                                   " (no created time on both sides to check it by)" if found else "")
        if not found and row["btime"] is not None:
            found, how = [c for c in candidates if c[1]["btime"] == row["btime"]], "same created time and size"
        if not found and hashing and candidates and len(candidates) <= 16 and not too_big(row):
            mine = digest(b if gone[0] == "deleted" else a, row)   # a deleted row is B's
            found = [c for c in candidates if mine is not None and digest(b, c[1]) == mine]
            how = "same contents (SHA-256) and size"
        if len(found) == 1:
            used.add(id(found[0]))
            moves.append((gone, found[0], how))
            if how.startswith("same contents"):
                hashed[id(found[0][1])] = "same"
    moved_ids, moved_rows = set(), []
    for gone, arrived, how in moves:
        if hashing and id(arrived[1]) not in hashed:
            # Matched by record or by created time and size: its contents compared too, as a modified file's are
            # (a file moved and then changed keeps its record and size)
            # Side A's copy: the removed row itself, or, for a file deleted in B, the live row A had (B's deleted
            # entry is often unreadable). A file made after A and moved before B has no copy on side A at all.
            source = gone[1] if gone[0] == "removed" else in_a.get(id(gone[1]))
            first = digest(a, source) if source is not None and not too_big(arrived[1]) else None
            second = digest(b, arrived[1]) if not too_big(arrived[1]) else None
            if too_big(arrived[1]):
                hashed[id(arrived[1])] = over_cap
            elif source is None and gone[0] == "deleted":
                # Made after A and moved before B: no copy on side A, but B keeps the old (deleted) entry where it
                # was, often still readable (the MCP server's round r1218: two moved PDFs said only "not on side A",
                # so "the same before and after the move" had to be shown another way). Its clusters may have been
                # reused since, so a difference says that, not that the file changed
                old = digest(b, gone[1])
                if old is None and same_clusters(b, gone[1], arrived[1]):
                    # its clusters are in use again, held by the moved file: the two entries name one first cluster
                    # and size, as a move leaves them (the MCP server's round r1221: "unreadable", though the old
                    # entry's clusters were the new file's). Said as what the entries name: directory entries are
                    # the evidence's own and can be edited, and the contents are not compared (the commit security
                    # review of dac3c3cc)
                    hashed[id(arrived[1])] = ("not on side A: made after A; its old deleted entry in B names the same "
                                              "first cluster and size as the moved file, as a move leaves it (from the "
                                              "directory entries; contents not compared)")
                elif old is None:
                    hashed[id(arrived[1])] = "not on side A: made after A; its old deleted entry in B unreadable"
                elif second is None:
                    hashed[id(arrived[1])] = "not on side A: made after A; unreadable on side B"
                elif old == second:
                    hashed[id(arrived[1])] = "not on side A: made after A; the same as its old deleted entry in B"
                else:
                    hashed[id(arrived[1])] = ("not on side A: made after A; differs from its old deleted entry in B, "
                                              "whose clusters may have been used again since")
            elif source is None:
                hashed[id(arrived[1])] = "not on side A: made after A"
            elif first is None or second is None:
                hashed[id(arrived[1])] = "unreadable on " + (
                    "both sides" if first == second else "side A" if first is None else "side B")
            else:
                hashed[id(arrived[1])] = "same" if first == second else "differs"
                if first != second:
                    how += "; contents differ (SHA-256)"
        moved_ids.update((id(gone), id(arrived)))         # taken out once, below (each remove() was O(n))
        if gone[0] == "deleted":
            how += "; the old one is a deleted entry in B" + (
                ", not in A: made and moved between them" if gone[2].startswith("not in A") else "")
        if b.volume.fs_type in ("fat", "exfat"):
            # a move there writes a new entry carrying the file's own times; nothing keeps when (the cdexp MCP
            # server's round 14: an agent read the move's time from the file's modified time)
            how += (f"; when it moved is not recorded: {'exFAT' if b.volume.fs_type == 'exfat' else 'FAT'} keeps no "
                    f"change time, and the moved entry carries the file's own times")
        if gone[0] == "deleted" and gone[2].startswith("not in A"):
            # not in A at all: added, and moved before B (the MCP server's rounds r1220 and r1221: counted as
            # "moved", which reads as a file A had). An added row that keeps where it was made, in `from`
            moved_rows.append(("added", arrived[1], "made and moved between them: " + how, gone[1]["path"]))
            added_then_moved[0] += 1
        else:
            moved_rows.append(("moved", arrived[1], how, gone[1]["path"]))
            in_a.setdefault(id(arrived[1]), in_a.get(id(gone[1]), gone[1]))   # A's row (a deleted one's live copy)
    if moved_ids:
        changes[:] = [c for c in changes if id(c) not in moved_ids] + moved_rows
    for source, target in sorted(moved_dirs.items()):
        row = next(r for r in new[target] if r["kind"] == "dir")
        changes.append(("moved", row, moved_how[source], moved_from[source]))
    changes.sort(key=lambda c: (c[1]["path"].lower() if case_insensitive else c[1]["path"], c[0]))

    if opts.only:
        changes = [change for change in changes if change[0] in opts.only]
    rows, noise_mode = [], getattr(opts, "noise", None) or "include"
    noise_counts: Counter = Counter()
    category_counts: Counter = Counter()
    for change in changes:
        kind, row, detail = change[:3]
        found = {"change": kind, "path": row["path"], "kind": row["kind"], "size": row["size"], "detail": detail}
        # the row's own times (B's; A's for a removed one) and, where A had it, A's modified time: an added file
        # dated without an ls of its own (the MCP server's rounds r1220 and r1221: docs.zip's added files undated,
        # and mtime_a and mtime_b asked for). FAT's are its writer's local clock, with no zone
        earlier = in_a.get(id(row))
        found.update(created=_ns_text(row["btime"]), modified=_ns_text(row["mtime"]),
                     modified_a=_ns_text(earlier["mtime"]) if earlier is not None else None)
        if len(change) > 3:          # a move's source; an added file's, where it was made and moved from
            found["from"] = change[3]
        found["noise"] = bool(DIFF_NOISE.search(relative(row["path"], roots[1] if kind != "removed" else roots[0]))
                              or (len(change) > 3 and DIFF_NOISE.search(change[3] or "")))
        found["category"] = _diff_category(relative(row["path"], roots[1] if kind != "removed" else roots[0]))
        if found["category"]:
            category_counts[found["category"]] += 1
        if found["noise"]:
            noise_counts[kind] += 1
        if (noise_mode == "exclude" and found["noise"]) or (noise_mode == "only" and not found["noise"]):
            continue
        if hashing:    # what --hash did with this row: compared files only; null for the rest
            found["hash"] = hashed.get(id(row))
        rows.append(found)
    inside: dict = {}
    if into_images and images:
        rows += _diff_into_images(a, b, images, opts, inside, log)
    counts = {c: sum(1 for x in rows if x["change"] == c) for c in DIFF_CHANGES}
    by_folder = _diff_by_folder(rows, roots, case_insensitive, getattr(opts, "folder_depth", None) or DIFF_FOLDER_DEPTH)
    marks = {"added": "+", "removed": "-", "modified": "M", "moved": "R", "deleted": "D"}

    def as_text(rows, _summary):
        for row in rows:
            source = f"{cli._printable(row['from'])} -> " if row.get("from") else ""
            yield f"{marks[row['change']]} {source}{cli._printable(row['path'])}" + (
                f"   ({row['detail']})" if row["detail"] else "") + (
                f"   [hash: {row['hash']}]" if row.get("hash") else "") + ("   [noise]" if row.get("noise") else "") + "\n"

    def as_json(rows, _summary):
        yield json.dumps(list(rows), indent=1) + "\n"

    result = Result("diff", [("change", "change"), ("path", "path"), ("kind", "kind"), ("size", "size"),
                             ("created", "created"), ("modified", "modified"), ("modified_a", "modified_a"),
                             ("detail", "detail"), ("from", "from")] + ([("hash", "hash")] if hashing else [])
                    + [("noise", "noise"), ("category", "category")], rows, {"txt": as_text, "json": as_json},
                    {"counts": counts, "a": labels[0], "b": labels[1], "accessed_only": accessed_only[0],
                     "added_then_moved": added_then_moved[0],
                     "noise": {c: noise_counts.get(c, 0) for c in DIFF_CHANGES}, "by_folder": by_folder["folders"],
                     "categories": dict(category_counts.most_common())})
    if accessed_only[0] and not list_atime:
        result.notes.append(f"{accessed_only[0]} file(s) changed only their accessed time (summary accessed_only): not "
                            f"listed, as reading a file sets it; --atime (API atime: true) lists them as modified")
    if category_counts:
        result.notes.append("category names what kind of file a row is, to filter by: " + ", ".join(
            f"{n} {name}" for name, n in category_counts.most_common()) + " (summary.categories). A category is not "
            "noise: cookies name the sites visited and stay in every view, while caches and the certificate cache are "
            "also marked noise")
    if inside:
        result.summary["inside_images"] = inside
        for image, said in inside.items():
            result.notes.append(f"inside {cli._printable(image)}: " + (said["error"] if "error" in said else
                                f"volume {said['volume_a']} against {said['volume_b']}, " + ", ".join(
                                    f"{said.get(c, 0)} {c}" for c in DIFF_CHANGES if said.get(c)) or "no changes")
                                + (" (its rows' paths are IMAGE#PATH)" if "error" not in said else ""))
    if by_folder["folders"]:
        top = by_folder["folders"][:10]
        result.notes.append(
            f"by folder ({by_folder['depth']} levels below the root compared; summary.by_folder lists the "
            f"{len(by_folder['folders'])} with the most changes of {by_folder['count']}): "
            + "; ".join(f"{cli._printable(f['folder'])} {f['total']}"
                        + " (" + ", ".join(f"{f[c]} {c}" for c in DIFF_CHANGES if f[c])
                        + (f", {f['noise']} noise" if f["noise"] else "") + ")" for f in top))
    if sum(noise_counts.values()):
        result.notes.append(
            f"noise (what the system changes on its own: Spotlight, fseventsd, ._ and .DS_Store files, the search "
            f"index's data, browser caches, paging files), of the changes found: "
            + ", ".join(f"{noise_counts[c]} of {sum(1 for ch in changes if ch[0] == c)} {c}" for c in DIFF_CHANGES
                        if noise_counts.get(c)) + ("; left out (--noise exclude)" if noise_mode == "exclude" else
                                                   "; only these listed (--noise only)" if noise_mode == "only" else
                                                   "; marked noise, --noise exclude leaves them out"))
    if offsets:
        # The cdexp MCP server's round 30: FAT keeps local time and UDF UTC, so a copy of the same files on each
        # differs by the time zone in every modified time, which reads as every file changed
        minutes, n = offsets.most_common(1)[0]
        if minutes and n >= DIFF_OFFSET_FILES and n >= 0.8 * sum(offsets.values()):
            sign, whole = "+" if minutes > 0 else "-", abs(minutes)
            result.summary["time_offset_minutes"] = minutes
            result.notes.append(f"{n} of the {sum(offsets.values())} matching files whose modified times differ are "
                                f"B = A {sign}{whole // 60}:{whole % 60:02} (to the minute): one offset for them all "
                                f"is a time zone or clock between the sides (FAT keeps local time; NTFS and HFS+ keep "
                                f"UTC), not that many edits; compare sizes or use --hash")
    added_files = sum(1 for c in changes if c[0] == "added" and c[1]["kind"] == "file")
    if not with_deleted and added_files and b.volume.fs_type in ("fat", "exfat"):
        # On FAT and exFAT a move leaves the file's old entry deleted, and without --deleted no deleted entry is read,
        # so a moved file reads as added (the MCP server's round r1212: usb-0716's four PDFs moved into a folder).
        # How many of them have a deleted entry of the same size and created time in B, said too: round r1217 still
        # read them as added
        arrived = {(c[1]["size"], c[1]["btime"]) for c in changes
                   if c[0] == "added" and c[1]["kind"] == "file" and c[1]["btime"] is not None}
        twins = sum(1 for _ in {(r["size"], r["btime"]) for r in b.index.db.execute(
            "SELECT size, btime FROM entries WHERE deleted = 1 AND kind = 'file' AND btime IS NOT NULL")} & arrived)
        result.notes.append(f"{added_files} file(s) added on {'exFAT' if b.volume.fs_type == 'exfat' else 'FAT'}"
                            + (f", {twins} of them with a deleted entry in B of the same size and created time (most "
                               f"likely moved there after A)" if twins else "")
                            + ": a move there leaves the old entry deleted, which this diff did not read; run it with "
                              "--deleted to pair a moved file with the entry it left")
    if getattr(opts, "label_a", None) or getattr(opts, "label_b", None):
        result.notes.append(f"A is {cli._printable(labels[0])}, B is {cli._printable(labels[1])}")
    # .fseventsd is noise as files, but a change in it is macOS writing its file-system event log: a Mac mounted the
    # volume between the sides (the MCP server's round r1217: counted as noise, it was not seen)
    mac_writes = sum(1 for change in changes if _FSEVENTSD.search(change[1]["path"] or ""))
    if mac_writes:
        result.notes.append(f"{mac_writes} change(s) in /.fseventsd: macOS keeps its file-system event log there, so a "
                            f"Mac mounted this volume between the sides (listed as noise; the fsevents analysis reads "
                            f"what it recorded)")
    if named is not None and not any(key_of(p) == key_of(named) or key_of(p).startswith(key_of(named) + "/")
                                     for side in (old, new) for p in side):
        # said, not a silent 0 rows (the MCP server's round r1217)
        result.notes.append(f"--under {cli._printable(named)}: nothing at or inside that path on either side "
                            f"(relative to each side's root)" + ("" if with_deleted else "; deleted entries were "
                                                                  "not compared (--deleted compares them)"))
    if unread:
        result.summary["not_compared"] = not_compared
        result.summary["unread_directories"] = {p: sides for p, sides in sorted(unread.items())}
        named = "; ".join(f"{cli._printable(p)} (not read in {' and '.join(sides)})" for p, sides in sorted(unread.items())[:10])
        result.notes.append(f"warning: {len(unread)} directories could not be read when an index was built ({named}"
                            f"{'; ...' if len(unread) > 10 else ''}): the {not_compared} entries under them are not "
                            f"compared, as one side does not list them; index that volume again to try them again")
    # Where each side was compared from, and whether diff chose it (a Time Machine side's backup folder, with no
    # root given): paths in the rows, and under and exclude, are relative to these (asked by the MCP server,
    # 2026-11-11: an absolute-path exclude does not match a side compared from inside a folder)
    result.summary["roots"] = {
        "a": roots[0], "b": roots[1],
        "a_chosen": roots[0] != "/" and not getattr(opts, "root_a", None),
        "b_chosen": roots[1] != "/" and not getattr(opts, "root_b", None)}
    if roots != ("/", "/"):
        result.notes.append(f"compared {a.volume.label} from {cli._printable(roots[0])} with {b.volume.label} from "
                            f"{cli._printable(roots[1])}: under and exclude, and the matching of one side's paths "
                            f"with the other's, are relative to those folders; a row's path is the whole path on "
                            f"its volume, the folder included")
    if ignored:
        result.notes.append("a Time Machine backup is compared without what Time Machine changes in every copy: its "
                            "ACL and xattrs (" + ", ".join(sorted(ignored)) + "), and times within 2 microseconds"
                            + ("" if compare_refs else "; nor are record numbers, which are each volume's own"))
    elif not compare_refs and same_fs:
        result.notes.append("record numbers are not compared: a folder against a whole volume is a copy on another volume")
    if getattr(opts, "under", None) or getattr(opts, "exclude", None):
        result.notes.append("only paths " + " and ".join(filter(None, [
            f"under {cli._printable(opts.under)}" if getattr(opts, "under", None) else None,
            ("not matching " + ", ".join(cli._printable(x) for x in opts.exclude)) if getattr(opts, "exclude", None)
            else None])) + " (relative to the folders compared)")
    found = [_acquired(session, outer=True) for session in (a, b)]
    if all(value for value, _ in found):
        result.summary["acquired"] = {"a": found[0][0], "b": found[1][0]}
        if any(depth for _, depth in found):     # an inner disk's: the image it is a file in
            result.summary["acquired_from"] = {side: "its own image" if not depth else
                                               "the image it is a file in" if depth == 1 else f"{depth} images out"
                                               for side, (_, depth) in zip("ab", found)}
    result.summary["sides_order"] = {**order, "swapped": swapped,
                                     **({"swapped_on": "likely_older, an inference"} if swapped and
                                        order.get("older") is None else {})}
    if swapped and order.get("older") is None:
        result.notes.append(f"--older-first-likely: the sides were swapped on an inference, so A is likely the "
                            f"earlier ({order['basis']}): \"added\" is what appeared after it, \"removed\" what went, "
                            f"if that inference holds")
    elif swapped:
        result.notes.append(f"--older-first: the sides were swapped, so A is the earlier ({order['basis']}): "
                            f"\"added\" is what appeared after it, \"removed\" what went")
    elif order["older"] == "B":
        result.notes.append(f"B is the earlier side ({order['basis']}): \"added\" means it was in the earlier one "
                            f"and is gone from the later; \"removed\" that it appeared later. --older-first "
                            f"(older_first) swaps them to read the changes forward in time")
    elif order["older"] is None and (order.get("likely_older") or order.get("images_older")):
        # said in a note, which the command line prints: its rows carry no summary, so the inference reached only
        # the API (the cdexp MCP server, 2026-11-12)
        result.notes.append(f"which side shows the earlier moment: {order['basis']}")
    if reused:
        result.summary["records_reused"] = len(reused)
        result.notes.append(f"{len(reused)} record number(s) held another file or folder on each side (the created "
                            f"times differ: freed and used again), so they are not taken for moves, e.g. "
                            + "; ".join(f"{cli._printable(x)} in A, {cli._printable(y)} in B" for x, y in reused[:3]))
    if hashing:
        tally = collections.Counter(r["hash"] for r in rows if r.get("hash"))
        result.summary["hash"] = dict(tally)
        result.notes.append("--hash: " + (", ".join(f"{n} {what}" for what, n in sorted(tally.items())) or
                                          "no file pair of the same size changed in another way")
                            + "; a file with the same size and times is hashed too, and listed only if it differs")
    shown = [f"{counts[c]} {c}" for c in ("added", "removed", "modified")] + \
        [f"{counts[c]} {c}" for c in ("moved", "deleted") if counts[c] or (c == "deleted" and with_deleted)]
    result.notes.append(", ".join(shown))
    return result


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


def run_timeline(session, opts, log=lambda message: None) -> Result:
    from . import zoneofrecord

    fs_type = session.volume.fs_type
    if getattr(opts, "clock_corrected", False) and fs_type != "ntfs":
        raise SystemExit("--clock-corrected reads the clock changes this Windows volume logged: an NTFS volume's")
    # FAT (and exFAT without an offset) recorded the writer's wall clock: put on UTC with the zone of record, or, with
    # none, left as that clock (and said so), as a bodyfile has no field for a zone.
    zone = session.zone() if fs_type in ("fat", "exfat") else None
    wall_seen = [0]
    fractions = bool(getattr(opts, "fractions", False))
    windows = None
    corrected, ambiguous = collections.Counter(), collections.Counter()
    if getattr(opts, "clock_corrected", False):
        windows = clock_windows(session, log)

    def correct(ns, said: list, key: str):
        """The time, less its clock's error where it falls in a wrong clock's stretch (noted in `said`)."""
        if not windows or ns is None:
            return ns
        for w in windows:
            if w["since"] <= ns <= w["old"]:
                if w["both"][0] <= ns <= w["both"][1]:
                    ambiguous[w["record"]] += 1
                    said.append(f"{key} may be on a clock {w['error'] / 1e9:+.0f} s off, then "
                                f"{_ns_text(ns - w['error'])}")
                    return ns
                corrected[w["record"]] += 1
                said.append(f"{key} {-w['error'] / 1e9:+.0f} s")
                return ns - w["error"]
        return ns

    def seconds(ns, wall=False):
        if ns is None:
            return 0
        if wall:
            wall_seen[0] += 1
            if zone is not None:
                ns = zoneofrecord.wall_to_utc_ns(ns, zone)
                if ns is None:
                    return 0
        if fractions:       # whole seconds and a decimal part, to the 100 ns NTFS and FAT's 10 ms keep (no float error)
            return seconds_with_fraction(ns)
        return int(ns) // 1_000_000_000

    def times(row, keys, wall):
        said: list = []
        out = {out: seconds(correct(row[key], said, out), key in wall) for out, key in keys}
        return out, (f" (clock-corrected estimate: {', '.join(said)})" if said else "")

    def rows():
        for row in session.index.timeline(include_deleted=not opts.no_deleted):
            name = cli._printable(row["path"]) + (" (deleted)" if row["deleted"] else "")
            mode = TIMELINE_MODES.get(row["kind"], "-/----------")
            wall = zoneofrecord.wall_keys(row, fs_type) if fs_type in ("fat", "exfat") else set()
            found, said = times(row, (("atime", "atime"), ("mtime", "mtime"), ("ctime", "ctime"), ("crtime", "btime")),
                                wall)
            yield {"name": name + said, "inode": row["ref"] or 0, "mode": mode, "size": row["size"] or 0, **found}
            if row["fn_btime"] is not None:  # NTFS $FILE_NAME times, useful for spotting timestomping
                found, said = times(row, (("atime", "fn_atime"), ("mtime", "fn_mtime"), ("ctime", "fn_ctime"),
                                          ("crtime", "fn_btime")), set())
                yield {"name": name + " ($FILE_NAME)" + said, "inode": row["ref"] or 0, "mode": mode,
                       "size": row["size"] or 0, **found}

    def as_bodyfile(rows, _summary):
        for r in rows:
            yield "|".join(["0", _body_name(r["name"]), str(r["inode"]), r["mode"], "0", "0", str(r["size"]),
                            str(r["atime"]), str(r["mtime"]), str(r["ctime"]), str(r["crtime"])]) + "\n"

    result = Result("timeline", [("name", "name"), ("inode", "inode"), ("mode", "mode"), ("size", "size"),
                                 ("atime", "accessed (s)"), ("mtime", "modified (s)"), ("ctime", "changed (s)"),
                                 ("crtime", "created (s)")], [], {"bodyfile": as_bodyfile})

    def noted():
        yield from rows()
        if windows is not None:
            shown = "; ".join(f"{_ns_text(w['since'])} to {_ns_text(w['old'])}, {w['error'] / 1e9:+.0f} s "
                              f"(record {w['record']}): {corrected[w['record']]} corrected, "
                              f"{ambiguous[w['record']]} left as written, their names giving the corrected time (the clock ran "
                              f"those times twice: written before the change or after it)" for w in windows)
            result.notes.append(
                "--clock-corrected: " + (f"times written on a wrong clock corrected, on the inference that each "
                                         f"large clock change set the clock right, and the clock had been wrong since "
                                         f"the boot or change before it (clock-changes' wrong_since); a corrected "
                                         f"entry's name says which times and by how much: {shown}"
                                         if windows else "no large clock change with a known start: nothing corrected"))
        if wall_seen[0]:
            result.notes.append(
                f"{wall_seen[0]} times are the writer's wall clock: put on UTC with {zone.label} ({zone.source})"
                if zone else f"{wall_seen[0]} times are the writer's wall clock with no zone of record: written as "
                             f"if UTC (set one with `cdexp zone`)")
    result.rows = noted()
    return result


def run_pageranges(disk) -> Result:
    if disk.allocated is None:
        raise SystemExit("this source does not support Get Page Ranges")
    rows = [{"start": start, "end": end, "length": end - start} for start, end in disk.allocated]
    used = sum(r["length"] for r in rows)

    def as_text(rows, _summary):
        for r in rows:
            yield f"{r['start']}\t{r['end']}\t{r['length']}\n"

    result = Result("pageranges", [("start", "start"), ("end", "end"), ("length", "length")], rows,
                    {"txt": as_text}, {"written": used, "size": disk.size})
    result.notes.append(f"{len(rows)} ranges, {used / 2**30:.2f} GiB written of {disk.size / 2**30:.2f} GiB")
    return result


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


def run_collect_dry(session, opts) -> Result:
    names, selected, total, warning = select_collect(session, opts)
    rows = [{"path": entry["path"] + (f":{stream}" if stream else ""),
             "size": (json.loads(entry["streams"] or "{}").get(stream, 0) if stream else entry["size"]),
             "deleted": bool(entry["deleted"])} for entry, stream in selected]

    def as_text(rows, _summary):
        for r in rows:
            yield cli._printable(r["path"]) + "\n"

    return Result("collect", [("path", "path"), ("size", "size"), ("deleted", "deleted")], rows, {"txt": as_text},
                  {"targets": names, "files": len(rows), "bytes": total},
                  [f"targets {', '.join(names)}: {len(rows)} files, {cli._size(total)}"]
                  + ([f"warning: {warning}"] if warning else []))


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


def _duration(seconds: float) -> str:
    """A rough duration for a progress line: 40 s, 12 min, 2.5 h."""
    if seconds < 90:
        return f"{max(1, round(seconds))} s"
    if seconds < 5400:
        return f"{round(seconds / 60)} min"
    return f"{seconds / 3600:.1f} h"


def _check_aff(image, log, volumes=None) -> Result:
    """An AFF image checked whole: every page decompressed, and the MD5, SHA-1 and SHA-256 of the media against the
    ones aimage stored (see cdexp/aff.py)."""
    import hashlib

    from .aff import AffReadError

    hashes = {"md5": hashlib.md5(usedforsecurity=False), "sha1": hashlib.sha1(usedforsecurity=False), "sha256": hashlib.sha256(), "sha384": hashlib.sha384()}
    rows, damaged = [], 0
    total = -(-image.size // image.page_size)
    step = max(1, total // 20)
    for n in range(total):
        if n % step == 0:
            log(f"checking page {n} of {total} ({100 * n // total}%)")
        try:
            data = image.page(n)
        except AffReadError as exc:
            damaged += 1
            data = bytes(min(image.page_size, image.size - n * image.page_size))
            rows.append({"offset": n * image.page_size, "length": len(data), "what": f"damaged page: {exc}",
                         "finding": True})
        for h in hashes.values():
            h.update(data)
    for first, count in image.missing:
        start = first * image.page_size
        rows.append({"offset": start, "length": min(count * image.page_size, image.size - start), "finding": True,
                     "what": (f"page {first}" if count == 1 else f"pages {first}-{first + count - 1}")
                             + " not in the file (read as zeros)"})
    evidence = image.aff_evidence
    verdicts, computed = {}, {k: h.hexdigest() for k, h in hashes.items()}
    for name, value in computed.items():
        stored = evidence.get(name)
        verdicts[name] = ("not stored in the image" if not stored else
                          "matches" if stored == value else f"DIFFERS (stored {stored})")
        if stored and stored != value:
            rows.append({"offset": 0, "length": image.size, "finding": True, "whole": True,
                         "what": f"the {name.upper()} of the media differs from the one stored at acquisition"})
    rows.sort(key=lambda r: r["offset"])
    if volumes is not None and any(r["length"] and not r.get("whole") for r in rows):
        log("naming the files in the damaged ranges")
        place_findings(rows, volumes, log)
    summary = {"image": image.describe(), "pages checked": total, "damaged pages": damaged,
               "pages not in the file": image.missing_pages,
               **{k: v for k, v in computed.items()}, **{f"{k} check": v for k, v in verdicts.items()},
               "verified": damaged == 0 and not image.missing and "DIFFERS" not in str(verdicts)
                           and any(evidence.get(k) for k in computed)}

    def as_text(rows, summary):
        for key, value in summary.items():
            if value not in (None, ""):
                yield f"{key}: {cli._printable(str(value))}\n"
        for r in rows:
            yield f"! {r['offset']:>16} +{r['length']:<12} {cli._printable(r['what'])}\n"
            if r.get("files"):
                yield f"  {'':>16}  {'':<12} files: {cli._printable(r['files'])}\n"

    def as_json(rows, summary):
        yield json.dumps({**summary, "findings": [{k: v for k, v in r.items() if k != "whole"} for r in rows]},
                         indent=2) + "\n"

    return Result("check-image", [("offset", "offset"), ("length", "length"), ("what", "what"), ("files", "files")],
                  rows, {"txt": as_text, "json": as_json}, summary)


def _check_aff4(image, log, volumes) -> Result:
    """An AFF4 image checked whole: every chunk of every image stream read (a damaged one is a finding), and each
    stream's hashes (aff4:hash: MD5, SHA-1, SHA-256, SHA-512, BLAKE2b, whichever it stores) computed from them; and
    the map's ranges of aff4:UnreadableData, which the acquisition could not read, named. Where the image was made
    with AFF4's hash-based imaging, each chunk against the hashes stored for it, each stream's hash of those block
    hashes, the map's own hashes, the block-map hash built from them, and the image's hash (one container's block-map
    hash, or over a striped set's, ordered by map), as pyaff4's validator builds them."""
    import hashlib
    import time

    from .aff4 import (AFF4, BLOCK_HASH_ORDER, MAP_ENTRY, MAX_IDX, MAX_MAP_ENTRIES, MAX_MAP_PATH, Aff4ReadError, Literal,
                       _ImageStream, _Map, _types)

    rows, verdicts, computed, damaged, chunks = [], {}, {}, 0, 0
    names = {"md5": "md5", "sha1": "sha1", "sha256": "sha256", "sha384": "sha384", "sha512": "sha512",
             "blake2b": "blake2b"}

    def kind(value) -> str | None:
        """A stored hash's algorithm, from its datatype (aff4:SHA512, aff4:blockMapHashSHA512, aff4:Blake2b, ...)."""
        name = str(getattr(value, "datatype", "") or "").rpartition("#")[2].lower().replace("blockmaphash", "")
        return name if name in names else None

    def block_map_hash(local, node, algorithm: str):
        """A container's block-map hash in one algorithm: its stream's block hashes' digests, in BLOCK_HASH_ORDER,
        then its map's point, index and path hashes as stored (as pyaff4's validator builds it)."""
        h = hashlib.new(algorithm, usedforsecurity=False)
        for algo in BLOCK_HASH_ORDER:
            if algo in block_hashes_hash[local]:
                h.update(block_hashes_hash[local][algo][0].digest())
        for predicate in ("mapPointHash", "mapIdxHash", "mapPathHash"):
            for value in stored_values(node, predicate):
                h.update(bytes.fromhex(str(value)))
        return h

    def stored_values(node, predicate):
        return [v for v in node.get(AFF4 + predicate, []) if isinstance(v, Literal) and kind(v)]

    block_hashes_hash: dict = {}        # stream URN -> {algo: hashlib object over that algo's chunk digests}
    bad_blocks: dict = {}               # stream URN -> chunks whose stored block hash differs
    began = last_said = time.monotonic()
    for stream in [s for s in image._all_streams() if isinstance(s, _ImageStream)]:
        hashes = {k: hashlib.new(names[k], usedforsecurity=False) for k in stream.hashes if k in names}
        algos = stream.block_hash_algos()
        stream_node = image.graph.get(stream.urn, {})
        outer = {}
        for algo in algos:              # the hash each algorithm's chunk digests are hashed with, from what is stored
            node = image.graph.get(f"{stream.urn}/blockhash.{algo}", {})
            stored = stored_values(node, "hash") or [v for v in stored_values(stream_node, "blockHashesHash")
                                                     if kind(v) == algo]
            if stored:
                outer[algo] = (hashlib.new(names[kind(stored[0])], usedforsecurity=False), str(stored[0]).lower())
        block_hashes_hash[stream.urn] = outer
        total = -(-stream.size // stream.chunk)
        for n in range(total):
            now = time.monotonic()
            if n == 0 or now - last_said >= PROGRESS_SECONDS:
                log(f"checking {stream.urn}: chunk {n} of {total}")
                last_said = now
            try:
                data = stream.chunk_data(n)
            except Aff4ReadError as exc:
                damaged += 1
                data = bytes(min(stream.chunk, stream.size - n * stream.chunk))
                rows.append({"offset": None, "length": len(data), "what": f"damaged chunk: {exc}", "finding": True,
                             "whole": True})
            for h in hashes.values():
                h.update(data)
            for algo, pattern in algos.items():
                digest = hashlib.new(names[algo], data, usedforsecurity=False).digest()
                if algo in outer:
                    outer[algo][0].update(digest)
                stored = stream.stored_block_hash(n, algo, pattern)
                if stored is not None and stored != digest:
                    bad = bad_blocks.setdefault(stream.urn, [])
                    if not bad or bad[-1] != n:             # one chunk, whichever of its algorithms differ
                        bad.append(n)
                        if len(bad) <= 20:
                            rows.append({"offset": None, "length": len(data), "finding": True, "whole": True,
                                         "what": f"chunk {n} of stream {stream.urn}: its stored {algo.upper()} "
                                                 f"block hash differs from its data"})
            chunks += 1
        for name, h in hashes.items():
            value, stored = h.hexdigest(), stream.hashes[name].lower()
            computed[f"{stream.urn} {name}"] = value
            verdicts[f"{stream.urn} {name}"] = "matches" if value == stored else f"DIFFERS (stored {stored})"
            if value != stored:
                rows.append({"offset": None, "length": stream.size, "finding": True, "whole": True,
                             "what": f"the {name.upper()} of stream {stream.urn} differs from the one stored"})
        for name in sorted(set(stream.hashes) - set(names)):
            verdicts[f"{stream.urn} {name}"] = "not checked (a hash this does not compute)"
        if algos:
            verdicts[f"{stream.urn} block hashes"] = (
                f"{len(bad_blocks.get(stream.urn, []))} of {total} chunk(s) differ from their stored hashes"
                if bad_blocks.get(stream.urn) else f"matches ({total} chunk(s) x {len(algos)} algorithm(s))")
        for algo, (h, stored) in outer.items():
            verdicts[f"{stream.urn} {algo} block hashes hash"] = "matches" if h.hexdigest() == stored else \
                f"DIFFERS (stored {stored})"
    # The maps' hashes and the block-map hash (AFF4's hash-based imaging; pyaff4's block_hasher): mapPointHash over the
    # map member, mapIdxHash over idx, mapPathHash over mapPath, mapHash over the three together; the block-map hash
    # over each block hashes hash (MD5, SHA-1, SHA-256, SHA-512, BLAKE2b, in that order) and the point, idx and path
    # hashes as stored. Evimetry 2.x stores the block-map hash as the map's blockHashesHash.
    block_maps = {}
    for urn, node in sorted(image.graph.items()):
        if AFF4 + "Map" not in _types(node) or urn not in image.where:
            continue
        wanted = stored_values(node, "blockMapHash") or (stored_values(node, "blockHashesHash") if image.prestd
                                                         else [])
        container = image.where[urn]
        # each part hashed in pieces, within the sizes the reader takes (the commit security review: they were read
        # whole, up to 1 GiB each)
        limits = {"map": MAX_MAP_ENTRIES * MAP_ENTRY.size, "idx": MAX_IDX, "mapPath": MAX_MAP_PATH}
        members = {part: container.member_for(urn, "/" + part) for part in limits}
        for predicate, which in (("mapPointHash", ("map",)), ("mapIdxHash", ("idx",)), ("mapPathHash", ("mapPath",)),
                                 ("mapHash", ("map", "idx", "mapPath"))):
            for value in stored_values(node, predicate):
                if any(members[w] is None for w in which if w != "mapPath") or \
                        (predicate == "mapPathHash" and members["mapPath"] is None):
                    continue
                h = hashlib.new(names[kind(value)], usedforsecurity=False)
                try:
                    for w in which:
                        if members[w] is not None:
                            container.hash_member(members[w], limits[w], [h])
                except Aff4ReadError as exc:
                    verdicts[f"{urn} {predicate}"] = f"not checked ({exc})"
                    continue
                verdicts[f"{urn} {predicate}"] = "matches" if h.hexdigest() == str(value).lower() else \
                    f"DIFFERS (stored {str(value).lower()})"
        if not wanted:
            continue
        streams = [str(t) for t in node.get(AFF4 + "dependentStream", []) + node.get(AFF4 + "contains", [])]
        local = next((t for t in streams if image.where.get(t) is container and t in block_hashes_hash), None)
        if local is None:
            verdicts[f"{urn} block-map hash"] = "not checked (no image stream of its own with block hashes)"
            continue
        block_maps[urn] = (local, node)     # its parts: hashed again in whatever algorithm a value asks (D-721)
        h = block_map_hash(local, node, names[kind(wanted[0])])
        verdicts[f"{urn} block-map hash"] = "matches" if h.hexdigest() == str(wanted[0]).lower() else \
            f"DIFFERS (stored {str(wanted[0]).lower()})"
    # Each image-level block-map hash in its own algorithm, under its own verdict: an unknown algorithm raised
    # KeyError and ended the check, and a second value in another algorithm was compared with the first one's hash,
    # a false DIFFERS overwriting the shared verdict (the engineering review's D-721)
    # Each key its own (a running number): a later value under a shared key overwrote an earlier verdict, a "matches"
    # able to hide a DIFFERS; each algorithm's hash made once and reused; at most MAX_IMAGE_HASHES values checked
    # (our commit security review of d355197b)
    computed_by_algo: dict = {}
    values = [v for v in image.image.get(AFF4 + "hash", []) if isinstance(v, Literal)
              and "blockmaphash" in str(v.datatype or "").lower()] if block_maps else []
    for number, value in enumerate(values[:MAX_IMAGE_HASHES]):
        algo = kind(value)
        key = "image hash (block-map)" if number == 0 else f"image hash (block-map, {algo or 'unknown'}, {number + 1})"
        if algo is None:
            verdicts[key] = (f"not checked (its algorithm, "
                             f"{cli._printable(str(getattr(value, 'datatype', '')).rpartition('#')[2])[:40]}, is not one "
                             f"cdexp computes)")
            continue
        if algo not in computed_by_algo:
            parts = [block_map_hash(local, node, names[algo]) for _, (local, node) in sorted(block_maps.items())]
            if len(parts) == 1:
                computed_by_algo[algo] = parts[0].hexdigest()
            else:                       # a striped set: over each container's, ordered by map URN (as pyaff4)
                top = hashlib.new(names[algo], usedforsecurity=False)
                for part in parts:
                    top.update(part.digest())
                computed_by_algo[algo] = top.hexdigest()
        got = computed_by_algo[algo]
        verdicts[key] = "matches" if got == str(value).lower() else f"DIFFERS (stored {str(value).lower()})"
    if len(values) > MAX_IMAGE_HASHES:
        verdicts["image hash (block-map), the rest"] = (f"not checked: {len(values) - MAX_IMAGE_HASHES} more value(s) "
                                                        f"past the first {MAX_IMAGE_HASHES}")
    unreadable = 0
    if isinstance(image.data, _Map):
        for start, n, _, target in image.data.entries:
            if getattr(image.data.targets[target], "urn", "") == AFF4 + "UnreadableData":
                unreadable += n
                last = rows[-1] if rows and rows[-1]["offset"] is not None else None
                if last and last["what"].startswith("not read at") and last["offset"] + last["length"] == start:
                    last["length"] += n                 # one row for adjacent ranges
                else:
                    rows.append({"offset": start, "length": n, "finding": True,
                                 "what": "not read at acquisition (aff4:UnreadableData)"})
    rows.sort(key=lambda r: (r["offset"] is None, r["offset"] or 0))
    if volumes is not None and any(r["offset"] is not None for r in rows):
        log("naming the files in the unreadable ranges")
        place_findings([r for r in rows if r["offset"] is not None], volumes, log)
    summary = {"image": image.describe(), "chunks checked": chunks, "damaged chunks": damaged,
               "bytes not read at acquisition": unreadable, **computed,
               **{f"{k} check": v for k, v in verdicts.items()},
               "stored hashes": len(verdicts) or "none (nothing to verify against)",
               "seconds": round(time.monotonic() - began, 1),
               "verified": damaged == 0 and bool(verdicts) and all(v.startswith("matches") for v in verdicts.values())}

    def as_text(rows, summary):
        for key, value in summary.items():
            if value not in (None, ""):
                yield f"{key}: {cli._printable(str(value))}\n"
        for r in rows:
            where = f"{r['offset']:>16}" if r["offset"] is not None else f"{'(stream)':>16}"
            yield f"! {where} +{r['length']:<12} {cli._printable(r['what'])}\n"
            if r.get("files"):
                yield f"  {'':>16}  {'':<12} files: {cli._printable(r['files'])}\n"

    def as_json(rows, summary):
        yield json.dumps({**summary, "findings": [{k: v for k, v in r.items() if k != "whole"} for r in rows]},
                         indent=2) + "\n"

    return Result("check-image", [("offset", "offset"), ("length", "length"), ("what", "what"), ("files", "files")],
                  rows, {"txt": as_text, "json": as_json}, summary)


PROGRESS_SECONDS = 5           # check-image's progress (and a GUI job's cancel) at least this often
CHECK_BATCH = 1024             # chunks fetched ahead at once by check-image


MAX_IMAGE_HASHES = 32        # an AFF4 image's image-level block-map hash values checked (a crafted one can hold many)


def run_check_image(disk, opts, log, volumes=None) -> Result:
    """An EnCase (E01) image checked whole: every chunk against its Adler-32, and the media's MD5 and SHA-1, as
    computed from the chunks, against the ones the acquisition stored (see cdexp/ewf.py). With `volumes` (see
    place_findings), each damaged range also names the files whose data is there."""
    import hashlib

    from .ewf import EwfReadError

    image = getattr(disk, "disk", disk)          # the GUI passes a view of the shared disk
    if getattr(image, "aff_evidence", None) is not None:
        return _check_aff(image, log, volumes)
    if getattr(image, "aff4_evidence", None) is not None:
        return _check_aff4(image, log, volumes)
    evidence = getattr(image, "evidence", None)
    if evidence is None or not hasattr(image, "chunk_data"):
        raise SystemExit("check-image checks EnCase (E01), AFF and AFF4 images; this source is not one")
    import time

    # SHA-256 and SHA-384 of the media too, from the same read: E01 stores only MD5 and SHA-1 (collision-broken), so
    # a legacy image gains modern hashes the first time it is checked (the post-quantum evidence review, 2026-12-11)
    md5, sha1, sha256, sha384 = hashlib.md5(usedforsecurity=False), hashlib.sha1(usedforsecurity=False), hashlib.sha256(), hashlib.sha384()
    rows, damaged = [], 0
    total = len(image.chunks)
    step = max(1, total // 20)
    sector = evidence.media.bytes_per_sector
    began = last_said = time.monotonic()
    prefetch = getattr(image, "prefetch_ranges", None)

    def fetching(_done, _of):
        # called as each run of a batch comes in: the progress line, and so a GUI job's cancel, every 5 s while a
        # batch is fetched too (the cdexp MCP server's round r1109: a cancel at 1% had no effect, and the job held
        # the disk until every later call timed out)
        nonlocal last_said
        if time.monotonic() - last_said >= PROGRESS_SECONDS:
            log(f"checking chunk {i} of {total} ({100 * i // total}%), fetching the next {CHECK_BATCH} chunks")
            last_said = time.monotonic()

    for i in range(total):
        # Progress every 5% and at least every 5 s, which is also where a GUI job's cancel takes effect: on a remote
        # image 5% can take many minutes (the cdexp MCP server's round 30: "chunk 0 of 1,638,400" for 9.6 min, and a
        # cancel that waited for the next 5%)
        now = time.monotonic()
        if i % step == 0 or now - last_said >= PROGRESS_SECONDS:
            elapsed = now - began
            left = f", about {_duration(elapsed * (total - i) / i)} left" if i and elapsed > 1 else ""
            log(f"checking chunk {i} of {total} ({100 * i // total}%{left})")
            last_said = now
        if prefetch is not None and i % CHECK_BATCH == 0:     # the next chunks in one batch per segment (remote)
            prefetch([(i * image.chunk_size, CHECK_BATCH * image.chunk_size)], fetching)
        try:
            data = image.chunk_data(i)
        except EwfReadError as exc:
            damaged += 1
            data = bytes(min(image.chunk_size, image.size - i * image.chunk_size))   # hashed as zeros; reported
            rows.append({"offset": i * image.chunk_size, "length": len(data), "what": f"damaged chunk: {exc}",
                         "finding": True})
        for digest in (md5, sha1, sha256, sha384):
            digest.update(data)
    for first, count in evidence.errors:
        rows.append({"offset": first * sector, "length": count * sector, "finding": True,
                     "what": f"sectors {first}-{first + count - 1} could not be read when the image was made "
                             "(stored as zeros)"})
    computed = {"md5": md5.hexdigest(), "sha1": sha1.hexdigest()}
    verdicts = {}
    for name in ("md5", "sha1"):
        stored = getattr(evidence, name)
        verdicts[name] = ("not stored in the image" if not stored else
                          "matches" if stored == computed[name] else f"DIFFERS (stored {stored})")
        if stored and stored != computed[name]:
            rows.append({"offset": 0, "length": image.size, "finding": True, "whole": True,
                         "what": f"the {name.upper()} of the media differs from the one stored at acquisition"})
    if evidence.table_repairs:
        rows.append({"offset": 0, "length": 0, "finding": True,
                     "what": f"{evidence.table_repairs} chunk table(s) failed their checksum; their table2 copy "
                             "was used"})
    rows.sort(key=lambda r: r["offset"])
    if volumes is not None and any(r["length"] and not r.get("whole") for r in rows):
        log("naming the files in the damaged ranges")
        place_findings(rows, volumes, log)
    media = evidence.media
    summary = {"image": image.describe(), "segments": evidence.segments,
               "media": f"{image.size} bytes, {media.sector_count} sectors of {sector} bytes, "
                        f"{total} chunks of {image.chunk_size} bytes",
               "set GUID": media.guid, **{k: v for k, v in evidence.details.items()},
               "chunks checked": total, "damaged chunks": damaged,
               "md5": computed["md5"], "md5 check": verdicts["md5"],
               "sha1": computed["sha1"], "sha1 check": verdicts["sha1"],
               "sha256": sha256.hexdigest(), "sha384": sha384.hexdigest(),
               "modern hashes": "SHA-256 and SHA-384 computed now, from the chunks as read (E01 stores none to check "
                                "them against): keep them with the case; verified below rests on the MD5 and SHA-1 "
                                "stored at acquisition",
               "verified": damaged == 0 and not evidence.table_repairs and "DIFFERS" not in str(verdicts)
                           and bool(evidence.md5 or evidence.sha1)}

    def as_text(rows, summary):
        for key, value in summary.items():
            if value not in (None, ""):
                yield f"{key}: {cli._printable(str(value))}\n"
        for r in rows:
            yield f"! {r['offset']:>16} +{r['length']:<12} {cli._printable(r['what'])}\n"
            if r.get("files"):
                yield f"  {'':>16}  {'':<12} files: {cli._printable(r['files'])}\n"

    def as_json(rows, summary):
        yield json.dumps({**summary, "findings": [{k: v for k, v in r.items() if k != "whole"} for r in rows]},
                         indent=2) + "\n"

    return Result("check-image", [("offset", "offset"), ("length", "length"), ("what", "what"), ("files", "files")],
                  rows,
                  {"txt": as_text, "json": as_json}, summary)


# -- check-disk --------------------------------------------------------------------------------------

def run_check_disk(disk, opts, log, volumes=None) -> Result:
    """Space outside every partition: what was written there and what explains it (see cdexp/diskcheck.py). A Storage
    Spaces space's mirror copies that differ and stripes that do not match their parity lie inside its volumes: with
    `volumes` (see place_findings), each such range also names the files whose data is there."""
    from . import diskcheck

    log("surveying the space outside the partitions")
    report = diskcheck.survey(disk)
    rows = [{"offset": r.start, "length": r.end - r.start, "nonzero": r.nonzero, "what": r.kind,
             "first_bytes": r.head[:16].hex(), "finding": diskcheck.unexplained_kind(r.kind) and r.nonzero > 0,
             "fill_pattern": diskcheck.fill_pattern(r.head) if "repeated" in r.kind else None}
            for r in report["regions"]]
    mirror = None
    if getattr(disk, "copies", 1) > 1 and hasattr(disk, "compare_copies"):
        # A mirror (a Storage Spaces space, every slab's copies interleave by interleave; a Windows dynamic mirror,
        # its sides in 64 KiB units): where its copies differ.
        log(f"comparing the {disk.copies} copies of the mirror")
        mirror = disk.compare_copies()
        note = getattr(disk, "copies_note", "Storage Spaces; reads use the lowest-numbered copy")
        for offset, length in mirror:
            rows.append({"offset": offset, "length": length, "nonzero": None, "first_bytes": "",
                         "what": f"mirror copies differ ({note})", "finding": True})
    parity = None
    if getattr(disk, "parity", False) and hasattr(disk, "compare_parity"):
        # A Storage Spaces parity space: every stripe on the members against its parity.
        log("checking every stripe of the parity space against its parity")
        parity = disk.compare_parity()
        for (offset, length), (cell, column, guid) in zip(parity.ranges if parity else (),
                                                           parity.culprits if parity else ()):
            who = (f"; the cell that does not fit: member disk {guid.hex()}, column {column} ({cell})"
                   if guid is not None else f"; {cell}")
            rows.append({"offset": offset, "length": length, "nonzero": None, "first_bytes": "",
                         "what": "stripe does not match its parity (Storage Spaces: a member holds older data than "
                                 "the others, or a write was cut off; what reads return there depends on which "
                                 "members are given)" + who, "finding": True})
    inside = rows[len(report["regions"]):]          # the mirror and parity rows: ranges of the space itself
    if inside and volumes:
        log(f"naming the files in {len(inside)} range(s) of the space")
        place_findings(inside, volumes, log)
    chosen = [r for r in report["regions"] if r.nonzero and (opts.extract_all or diskcheck.unexplained_kind(r.kind))]
    extracted = diskcheck.extract(disk, chosen, Path(opts.extract)) if opts.extract and chosen else []
    summary = {"size": report["size"], "gpt": report["gpt"], "partitions": len(report["partitions"]),
               "written ranges from": report["written_from"],
               "unpartitioned bytes": report["unpartitioned"],
               # the regions' rows only: the mirror and parity rows after them are ranges inside the space's volumes,
               # and were counted as written outside partitions too (the engineering review's D-722)
               "written outside partitions": sum(r["length"] for r in rows[:len(report["regions"])]
                                                 if r["what"] != "written, all zeros"),
               "unexplained": f"{len(report['unexplained'])} region(s), "
                              f"{sum(r.end - r.start for r in report['unexplained'])} bytes",
               "file systems not listed": report["file_systems"], "extracted": extracted}
    # the rest of the space outside partitions, said, not left to be inferred (the MCP server's round r1218: on rm#2
    # the ~2.9 GB beside the 1 MiB found was taken to be zeros by a search of its own)
    if isinstance(report["unpartitioned"], int):
        rest = max(0, report["unpartitioned"] - summary["written outside partitions"])
        summary["outside partitions, the rest"] = (f"{rest} bytes read as zeros (or were never written)" if rest
                                                   else "none: every byte outside partitions is in a region above")
    if mirror is not None:
        summary["mirror copies"] = (f"{len(mirror)} range(s) differ, {sum(n for _, n in mirror)} bytes" if mirror
                                    else f"all {disk.copies} copies agree")
    if parity is not None:
        if parity.ranges:
            named = {}
            for _cell, _column, guid in parity.culprits:
                if guid is not None:
                    named[guid] = named.get(guid, 0) + 1
            text = (f"{len(parity.ranges)} of {parity.checked} stripe(s) do not match their parity: a member may hold "
                    "data older than the others (Windows records nothing on disk that says which)")
            if named:
                text += "; the cell that does not fit is on " + ", ".join(
                    f"member disk {guid.hex()} in {n}" for guid, n in sorted(named.items(), key=lambda kv: -kv[1]))
                if sum(named.values()) < len(parity.ranges):
                    text += f", and on no one member in {len(parity.ranges) - sum(named.values())}"
                text += "; read without that member to see what the others hold"
                # the source to read it by, for each member named (the first, in the most stripes, the likeliest)
                without = [(guid, disk.without(guid)) for guid in sorted(named, key=lambda g: -named[g])] if hasattr(disk, "without") else []
                without = [(guid, source) for guid, source in without if source]
                if len(without) == 1:
                    summary["read without"] = without[0][1]
                elif without:
                    summary["read without"] = "; ".join(f"member disk {guid.hex()}: {source}"
                                                        for guid, source in without)
            elif parity.global_parity is None:
                text += ("; single parity cannot say which member (any one, rebuilt from the others, fits): read "
                         "without each in turn to compare")
            else:
                text += "; no one member's cell explains them"
        else:
            text = f"all {parity.checked} stripe(s) match their parity"
        if parity.global_parity is not None:
            text += f"; global (Reed-Solomon) parity {parity.global_parity}"
        summary["parity"] = text
    elif getattr(disk, "parity", False):
        summary["parity"] = ("not checked: a member is missing and its column is rebuilt from parity, so every stripe "
                             "matches by construction")

    def as_text(rows, summary):
        rows = list(rows)
        for key in ("partitions", "gpt", "written ranges from", "unpartitioned bytes", "written outside partitions",
                    "unexplained", "mirror copies", "parity", "read without"):
            if key in summary:
                yield f"{key}: {summary[key]}\n"
        for r in rows:
            if r["what"] == "written, all zeros":
                continue
            mark = "!" if r["finding"] else " "
            nonzero = " " * 17 if r["nonzero"] is None else f"{r['nonzero']:>8} non-zero"
            yield f"{mark} {r['offset']:>16} +{r['length']:<10} {nonzero}  {r['what']}" + \
                  (f"  [{r['first_bytes']}]" if r["finding"] and r["first_bytes"] else "") + \
                  (f"  files: {r['files']}" if r.get("files") else "") + "\n"
        for item in summary["extracted"]:
            yield f"extracted {item['offset']}+{item['length']} to {item['file']}  sha256={item['sha256']}\n"

    def as_json(rows, summary):
        yield json.dumps({**summary, "regions": list(rows)}, indent=2) + "\n"

    result = Result("check-disk", [("offset", "offset"), ("length", "length"), ("nonzero", "non-zero"),
                                   ("what", "what"), ("first_bytes", "first bytes"), ("finding", "finding")]
                    + ([("files", "files")] if any("files" in r for r in rows) else []),
                    rows, {"txt": as_text, "json": as_json}, summary)
    if report["unexplained"]:
        result.notes.append(f"{len(report['unexplained'])} unexplained region(s) with data outside the partitions "
                            f"(marked !); export them with --extract")
    for found in report["file_systems"]:
        result.notes.append(f"a {found['fs']} file system the partition table does not list is at {found['offset']}"
                            + (" (only its backup boot sector is left)" if found["boot_sector_found"] != "yes" else "")
                            + (f", over partition {', '.join(found['overlaps'])}" if found["overlaps"] else "")
                            + (f" ({diskcheck.later_text(found['later'])})" if found.get("later") else "")
                            + f": open it with -v {found['volume']}")
    if mirror:
        how = getattr(disk, "copies_hint", "spaces:...#NAME,copy=N")
        result.notes.append(f"the copies of this mirror differ in {len(mirror)} range(s) (marked !): one copy has "
                            f"writes the other lacks; read each copy with {how}")
    return result


# -- hashset ---------------------------------------------------------------------------------------------

HASHSET_COLUMNS = ["path", "deleted", "size", "md5", "sha1", "sha256", "sha384", "verdict", "sets", "note"]
HASHSET_SHOW = ("matches", "known-bad", "not-known-good", "all")
HASHSET_LOG_EVERY = 1000        # files hashed between progress lines


HASHSET_RANK = {"none": 0, "conflict": 1, "md5-only": 2, "match": 3}
HASHSET_SAID = {"match": "by {by}", "md5-only": "by md5 alone: a lead, not set aside",
                "conflict": "conflict: {by}"}


def _hashset_row(row: dict, item: dict) -> tuple[str, str]:
    """How a set's row (its {algorithm: hex}) stands to a hashed file: ("match", its strongest algorithm) when every
    hash the row has equals the file's and it has a SHA-384, SHA-256 or SHA-1; ("md5-only", "md5") when it has an MD5 alone and
    that equals; ("conflict", what differs) when one hash equals and another does not: another file's row."""
    order = ("sha384", "sha256", "sha1", "md5")
    equal = [a for a in order if a in row and item.get(a) == row[a]]
    differ = [a for a in order if a in row and item.get(a) and item.get(a) != row[a]]
    if differ:
        return "conflict", f"{' and '.join(equal)} equal, {' and '.join(differ)} differ"
    if any(a in equal for a in ("sha384", "sha256", "sha1")):
        return "match", equal[0]
    return ("md5-only", "md5") if equal else ("none", "")


def run_hashset(session, opts, log) -> Result:
    """The volume's files (or those under opts.path) hashed (MD5, SHA-1, SHA-256, SHA-384) and looked up in hash sets
    (hashset.py): registered sets by name (opts.sets), and on the CLI set files given directly (opts.set_files, as
    (kind, path)). Rows by opts.show: matches (in any set, the default), known-bad, not-known-good (every file no
    known-good set holds: what is left to look at once known software is set aside) or all. Deleted files only with
    opts.deleted: their clusters may have been reused, so their hashes may not be the file's."""
    import hashlib
    import re as _re

    from . import cli as _cli, files, hashset

    show = getattr(opts, "show", None) or "matches"
    if show not in HASHSET_SHOW:
        raise SystemExit(f"--show is one of {', '.join(HASHSET_SHOW)}")
    sets = []
    try:
        for name in getattr(opts, "sets", None) or []:
            sets.append(hashset.named(_cli.CONFIG, name))
        for kind, path in getattr(opts, "set_files", None) or []:
            sets.append(hashset.load(Path(path).stem, kind, path))
    except hashset.HashSetError as exc:
        raise SystemExit(str(exc))
    if not sets:
        raise SystemExit("name a hash set: --set NAME (see `cdexp hashsets list`), or --known-good PATH or "
                         "--known-bad PATH")
    max_size = getattr(opts, "max_size", None)
    found, missing = _artifact_files(session, opts, _re.compile(r".*"), lambda name: True)
    if missing:
        raise SystemExit("not found: " + ", ".join(_cli._printable(p) for p in missing))
    deleted = bool(getattr(opts, "deleted", False))
    entries = [row for (_, gone), row in found.items() if deleted or not gone]
    total = sum(row["size"] or 0 for row in entries if max_size is None or (row["size"] or 0) <= max_size)
    log(f"hashing {len(entries)} file(s), {total} bytes, against {len(sets)} hash set(s)")
    hashed: list[dict] = []
    done = 0
    for n, row in enumerate(entries, 1):
        item = {"path": row["path"], "deleted": bool(row["deleted"]), "size": row["size"], "md5": None,
                "sha1": None, "sha256": None, "sha384": None, "note": None}
        if max_size is not None and (row["size"] or 0) > max_size:
            item["note"] = f"not hashed: {row['size']} bytes, over --max-size {max_size}"
        else:
            digests = (hashlib.md5(usedforsecurity=False), hashlib.sha1(usedforsecurity=False), hashlib.sha256(), hashlib.sha384())
            try:
                for chunk in files.stream(session.volume, session.disk, row):
                    for digest in digests:
                        digest.update(chunk)
                    done += len(chunk)
                item["md5"], item["sha1"], item["sha256"], item["sha384"] = (d.hexdigest() for d in digests)
                if row["deleted"]:
                    item["note"] = "deleted: its clusters may have been reused, so this may not be the file's hash"
            except Exception as exc:
                item["note"] = f"not read: {_cli._printable(str(exc))[:200]}"
        hashed.append(item)
        if n % HASHSET_LOG_EVERY == 0:
            log(f"hashed {n} of {len(entries)} file(s), {done} of {total} bytes")
    wanted = {a: {h[a] for h in hashed if h[a]} for a in ("md5", "sha1", "sha256", "sha384")}
    matched: dict = {}                   # (algorithm, digest) -> [(set, [(name in it, {algorithm: hex of its row})])]
    notes = []
    for hash_set in sets:
        try:
            for key, held in hash_set.rows_for(wanted).items():
                matched.setdefault(key, []).append((hash_set, held))
        except hashset.HashSetError as exc:
            raise SystemExit(str(exc))
        notes += hash_set.notes
    counts = {"files": len(hashed), "hashed": sum(1 for h in hashed if h["md5"]), "known_good": 0, "known_bad": 0,
              "conflicts": 0, "md5_only": 0, "unmatched": 0}
    result = Result("hashset", [(c, c.replace("_", " ")) for c in HASHSET_COLUMNS], [], {}, counts)

    def rows():
        for item in hashed:
            hits = {}                    # set name -> (set, how, algorithm, name): the set's best row for this file
            for algorithm in ("sha384", "sha256", "sha1", "md5"):
                for hash_set, held in matched.get((algorithm, item[algorithm]), ()) if item[algorithm] else ():
                    for name, row in held:
                        how, by = _hashset_row(row, item)
                        if HASHSET_RANK[how] > HASHSET_RANK[hits.get(hash_set.name, (None, "none"))[1]]:
                            hits[hash_set.name] = (hash_set, how, by, name)
            bad = any(s.kind == "known-bad" and how in ("match", "md5-only") for s, how, _, _ in hits.values())
            good = any(s.kind == "known-good" and how == "match" for s, how, _, _ in hits.values())
            conflict = any(how == "conflict" for _, how, _, _ in hits.values())
            weak = any(how == "md5-only" for _, how, _, _ in hits.values())
            verdict = "known-bad" if bad else "known-good" if good else "conflict" if conflict else \
                "md5-only" if weak else None
            counts[{"known-bad": "known_bad", "known-good": "known_good", "conflict": "conflicts",
                    "md5-only": "md5_only"}.get(verdict, "unmatched")] += 1
            if show == "matches" and not hits or show == "known-bad" and not bad or \
                    show == "not-known-good" and good and not bad:
                continue
            said = "; ".join(f"{s.name} ({s.kind}, {HASHSET_SAID[how].format(by=by)}"
                             + (f": {_cli._printable(n)}" if n else "") + ")" for s, how, by, n in hits.values())
            yield dict(item, verdict=verdict, sets=said or None)
        result.notes.append(f"{counts['files']} file(s), {counts['hashed']} hashed: {counts['known_bad']} known-bad, "
                            f"{counts['known_good']} known-good, {counts['conflicts']} conflict(s), "
                            f"{counts['md5_only']} matched by MD5 alone, {counts['unmatched']} in no set; "
                            f"shown: {show}. Sets: " + "; ".join(s.describe() for s in sets) + ". A file matches a "
                            f"set's row when every hash the row has equals the file's; known-good (set aside) needs "
                            f"the row to have a SHA-384, SHA-256 or SHA-1. A row whose MD5 or SHA-1 equals the file's while "
                            f"another of its hashes does not is another file's: a conflict, shown (a planted "
                            f"collision looks like this). A row with an MD5 alone is a lead, never set aside. A file "
                            f"a known-bad set holds is known-bad even if a known-good set holds it too")
        if counts["conflicts"]:
            result.notes.append(f"{counts['conflicts']} file(s) share a weak hash (MD5 or SHA-1) with a set's row whose "
                                f"other hashes differ: not the file the set names; look at them (verdict conflict)")
        result.notes.extend(notes)

    result.rows = rows()

    def as_csv(rows, _summary):
        yield _csv_line(HASHSET_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in HASHSET_COLUMNS])

    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result
