"""NTFS and ReFS analyses, moved from ops.py with no change of behaviour (the owner's lifecycle choice of 2026-12-19: ops.py split into a module per analysis, a group at a time): journal, mlog, logfile, index-slack and dedup. ops re-exports their names."""

from __future__ import annotations

from .. import bulkhash
from .. import ops as _ops
from .. import bounded
from .. import cli
from .. import norows
from .. import private
from ..account import MAX_NAMED, NO_ANSWER
from .. import unread
from ..unread import answered, needed, unanswered
from ..winpath import io_path
from collections import Counter
from pathlib import Path
import dataclasses
import io
import json
import functools
import struct
from ..ops import (CORRECTED_COLUMNS, DEDUP_COLUMNS, DOWNLOAD_SUFFIXES, JOURNAL_COLUMNS, LIFECYCLE_COLUMNS, LOGFILE_COLUMNS, MAX_LIFECYCLES, MAX_NAMED_FILES, MAX_OTHER_NAMES, MAX_PENDING_RENAMES, MAX_REPLACEMENTS, MLOG_COLUMNS, NAMESPACES, RECYCLE_BIN, REFS_SLACK_COLUMNS, REPLACE_SECONDS, Result, SLACK_COLUMNS, _body_name, _csv_line, _directories_under, _jsonl, _require_ntfs, lifecycle_reasons, WIPE_RENAMES, WIPE_SECONDS)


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
    from .. import files, journal, journalbin, recyclebin

    refs = session.volume.fs_type == "refs"
    if not refs:
        _require_ntfs(session, "journal")
    corrected = getattr(opts, "clock_corrected", False)
    if corrected and refs:
        raise SystemExit("--clock-corrected reads the clock changes this Windows volume logged: an NTFS volume's")
    if corrected and (opts.summary or getattr(opts, "lifecycles", False)):
        raise SystemExit("--clock-corrected corrects each record's time: not with --summary or --lifecycles")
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
    found = None
    try:
        if refs:
            with needed():
                if journal.refs_journal(session.volume.fs) is None:
                    raise journal.NoJournal
        else:
            found = journal.locate(session.volume.fs, session.index.db)
    except journal.NoJournal as exc:
        raise SystemExit("this volume has no change journal: it was never turned on (Windows turns it on for "
                         "system volumes, not always for data volumes) or it was deleted (fsutil usn "
                         f"deletejournal); `journal` on an older snapshot or shadow copy may still find one{exc}")
    except Exception as exc:
        if unanswered(exc) is not None:
            raise
        raise SystemExit(f"whether this volume has a change journal is not known: it could not be looked up "
                         f"({unread.failed_because(exc)}); `journal` on an older snapshot or shadow copy may find it")
    from ..index import ref_paths

    # ReFS, exact refs: a folder whose ID is past 2^63 was a float key here, so its records lost their paths (an MFT
    # segment never passes 2^48)
    where = "deleted = 0 AND kind = 'dir' AND ref IS NOT NULL"
    live = ref_paths(session.index.db, where) if refs else dict(session.index.db.execute(
        f"SELECT ref, path FROM entries WHERE {where}"))
    paths = journal.RefsPaths(live) if refs else journal.Paths(session.volume.fs, live)
    reader = journal.read_refs if refs else journal.read
    show = (lambda ref: f"{ref[0]:#x}:{ref[1]:#x}") if refs else (lambda ref: f"{ref[0]}-{ref[1]}")
    versions: Counter = Counter()
    tally = journal.Summary()
    result = Result("journal", [], [], {})
    if found:
        result.notes.append(found)
    result.notes += _ops.change_journal_lost(session)
    under = (getattr(opts, "under", None) or "").strip("/")
    inside = ("/" + under + "/").casefold() if under else None   # NTFS and ReFS names ignore case
    keep_unresolved = bool(getattr(opts, "keep_unresolved", False))
    if inside:
        result.notes.append(f"only records whose path is under /{cli._printable(under)}: a record whose folder the "
                            f"journal and the volume no longer place (a path starting with {journal.UNRESOLVED}...) "
                            + ("is kept too, as it may be there (--keep-unresolved)" if keep_unresolved else
                               "is left out (--keep-unresolved keeps them)"))
    excludes = [bounded.wildcard(pattern) for pattern in (getattr(opts, "exclude", None) or ())]
    if excludes:
        result.notes.append("leaving out records whose path matches " + ", ".join(
            cli._printable(p) for p in opts.exclude) + " (a rename's path is its new one: a file renamed or moved out "
            "of an excluded folder is kept, its old path in renamed_from)")
    closes_only = bool(getattr(opts, "closes_only", False))
    if closes_only:
        result.notes.append("only CLOSE records: one row per change, its reasons all those of the change "
                            "(RENAME_NEW_NAME rows still name the old path in renamed_from); a change still open "
                            "when the disk was copied has no CLOSE record and is not listed")
    excluded_deletes = [0]         # records left out for where their file was before its delete
    posix = [0, 0]                 # rows listed whose path is in $Extend\$Deleted, and those traced back

    @functools.lru_cache(maxsize=100_000)
    def held_at(number) -> list:
        """The paths the volume's index has for an MFT segment now: more than one for hard links."""
        return [path for (path,) in session.index.db.execute(
            "SELECT DISTINCT path FROM entries WHERE ref = ? AND deleted = 0 ORDER BY path LIMIT 64", (number,))]

    def bin_records():
        """The Recycle Bin's record files the index has, live and deleted (journalbin)."""
        return (row for row in session.index.db.execute(
            "SELECT * FROM entries WHERE kind = 'file' AND (name = 'INFO2' COLLATE NOCASE OR name LIKE '$I%') "
            "ORDER BY deleted, path")
            if recyclebin.INFO2_NAME.match(row["path"]) or recyclebin.I_NAME.match(row["path"]))

    def bin_folders():
        """(ID, path, sequences) of each folder the index has that holds a bin's items: a bin, the owners' folders in it,
        and any folder a record file lies in. The ID is its MFT segment (on ReFS its object ID),
        and the sequences are those its own records can have: its number now, or, for a deleted folder, that and the one
        before, as freeing the record adds one. None where they are not known: the record is unreadable, or another
        file's now."""
        def sequences(ref, deleted):
            now, in_use = paths._live(ref)
            if now is None or deleted and in_use:
                return None
            return {now, (now - 2) % 0xFFFF + 1} if deleted else {now}      # it counts from 1 to 0xFFFF, never 0
        db = session.index.db
        found = bounded.Distinct(journalbin.MAX_FOLDERS)
        tops = [p for (p,) in db.execute("SELECT path FROM entries WHERE parent_path = '/' AND kind = 'dir'")
                if RECYCLE_BIN.match(p + "/")]
        for top in tops:
            found.add(top)
            for (path,) in db.execute("SELECT path FROM entries WHERE parent_path = ? AND kind = 'dir'", (top,)):
                found.add(path)
        for row in bin_records():
            found.add(row["path"].rsplit("/", 1)[0])
        for path in found:
            for ref, deleted in db.execute("SELECT ref, deleted FROM entries WHERE path = ? AND kind = 'dir' AND "
                                           "ref IS NOT NULL LIMIT 64", (path,)):
                yield (ref >> 32, path, {ref & 0xFFFFFFFF}) if refs else (ref, path, sequences(ref, deleted))

    bins = journalbin.Moves(bin_records, bin_folders, recyclebin.Reader(
        lambda row: files.stream(session.volume, session.disk, row)).read, _bin_item, show)
    moved_in = [0]                 # files and folders renamed into a bin, before any filter

    def path_now(record, file_now):
        if refs or file_now != "on the volume":
            return None
        held = held_at(record.ref[0])
        return record.path if record.path in held else held[0] if held else None
    unheld = [0]                   # renames past the most held: what they moved into a bin is not in deleted_as
    pending_renames: dict = {}     # file ref -> the path its RENAME_OLD_NAME record gave, until its RENAME_NEW_NAME
    # A name filter also keeps a RENAME_NEW_NAME row whose old name it matches: the file's new name, by its old one.
    unnamed = dataclasses.replace(wanted, name=None) if wanted.name else None
    windowed, without_time = wanted.since is not None or wanted.until is not None, [0]
    any_time, any_time_unnamed = (dataclasses.replace(f, since=None, until=None) if f else None for f in (wanted, unnamed))
    if unnamed is not None:
        result.notes.append(f"names matching {cli._printable(' or '.join(wanted.names()))}, and every record of a file that had "
                            f"such a name at any time, under its other names too (renamed to or from one, then "
                            f"written or deleted under the other)")

    # --lifecycles --under: a file that was in the folder is followed out of it, and one whose folder was recycled
    # into the bin (the MCP server's round r1224: a file moved out, or gone with its recycled folder, had a lifecycle
    # that stopped there, its deletion left out as a record outside the folder)
    follow = bool(inside and getattr(opts, "lifecycles", False) and not opts.summary)
    followed: set = set()           # (segment, sequence) of files seen in the folder, before any filter
    origins: dict = {}              # an item's path in a bin, any case -> [the path it was renamed from, when]
    unfollowed = [0]
    if follow:
        result.notes.append("a file that was in the folder is followed from then on, wherever it was moved, and the "
                            "files of a folder that was recycled are followed into the bin (names shows each path); "
                            "its records from before it came to the folder are not listed")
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
                bins.learn(record)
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
                    else:
                        unheld[0] += 1
                elif record.reason & 0x2000:        # RENAME_NEW_NAME: the old name it pairs with, by file ref
                    renamed_from = pending_renames.pop(tuple(record.ref), None) if record.reason & 0x80000000 \
                        else pending_renames.get(tuple(record.ref))
                    into = paths.path(record) or ""
                    when = cli._time_full(record.time) if record.time is not None else "an unknown time"
                    from_bin = bool(renamed_from and RECYCLE_BIN.match(renamed_from))
                    if renamed_from and not from_bin and RECYCLE_BIN.match(into) and (
                            len(origins) < MAX_LIFECYCLES or into.casefold() in origins):
                        origins[into.casefold()] = [renamed_from, when]
                    if RECYCLE_BIN.match(into) and not from_bin and \
                            (len(recycled) < MAX_LIFECYCLES or show(record.ref) in recycled):
                        # [its path in the bin, when, when deleted from it, where it was moved out to, when]: a
                        # file recycled again after a restore starts afresh
                        previous = recycled.get(show(record.ref))
                        moved_in[0] += previous is None or previous[0] != into
                        recycled[show(record.ref)] = [into, when, None, None, None, {}]
                    elif RECYCLE_BIN.match(into) and not from_bin:
                        unheld[0] += 1
                    elif from_bin and not RECYCLE_BIN.match(into) and \
                            not into.startswith(journal.DELETED_FOLDER + "/"):      # that is its deletion there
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
                    if elsewhere and not RECYCLE_BIN.match(paths.before_delete(record) or elsewhere) and \
                            (elsewhere in held[5] or len(held[5]) < MAX_OTHER_NAMES):
                        held[5][elsewhere] = cli._time_full(record.time) if record.time is not None else None
                if record.reason & 0x200 and recycled:      # FILE_DELETE: one of those deleted from the bin after
                    gone = recycled.get(show(record.ref))
                    if gone is not None and gone[2] is None and gone[3] is None and \
                            RECYCLE_BIN.match(paths.before_delete(record) or paths.path(record) or ""):
                        gone[2] = cli._time_full(record.time) if record.time is not None else "an unknown time"
                if follow and tuple(record.ref) not in followed and \
                        _before_bin(paths.path(record) or "", origins).casefold().startswith(inside):
                    if len(followed) < MAX_LIFECYCLES:
                        followed.add(tuple(record.ref))
                    else:
                        unfollowed[0] += 1
                if segment is not None and record.ref[0] == segment and (sequence is None or
                                                                         record.ref[1] == sequence):
                    # the file's own records as the journal has them, before any filter: what was listed is
                    # compared with this, and its renames counted here, by RENAME_OLD_NAME, which (unlike
                    # RENAME_NEW_NAME) is not carried onto the file's later records until it closes (the commit
                    # security review)
                    by_ref["seen"] += 1
                    if record.reason & 0x1000:
                        by_ref["renames"] += 1
                no_time = windowed and record.time is None      # it can be from the time asked for: counted, if as asked for otherwise
                if not (any_time if no_time else wanted).match(record) and not (
                        unnamed is not None and (any_time_unnamed if no_time else unnamed).match(record) and (
                            tuple(record.ref) in named_files
                            or (renamed_from and wanted.name_matches(renamed_from.rsplit("/", 1)[-1])))):
                    continue
                if closes_only and not record.reason & 0x80000000:
                    continue
                record.path = paths.path(record)
                before = paths.before_delete(record)
                if inside and not (record.path or "").casefold().startswith(inside) and \
                        not (before or "").casefold().startswith(inside) and \
                        tuple(record.ref) not in followed and not (
                        keep_unresolved and (record.path or "").startswith(journal.UNRESOLVED)):
                    continue
                if any(rx.fullmatch(record.path or "") for rx in excludes):
                    continue
                if before and any(rx.fullmatch(before) for rx in excludes):     # as --under finds it there
                    excluded_deletes[0] += 1
                    continue
                record.rules = [rule.id for rule in rules if rule.match(record)]
                if rules and not record.rules:
                    continue
                if no_time:
                    without_time[0] += 1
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
                if not refs and (record.path or "").startswith(journal.DELETED_FOLDER + "/"):
                    posix[0] += 1
                    posix[1] += before is not None
                file_now = paths.file_now(tuple(record.ref))
                yield {"usn": record.usn, "time": cli._time_full(record.time),
                       "reasons": journal.flag_names(record.reason, journal.REASONS),
                       "file": show(record.ref), "parent": show(record.parent),
                       "name": record.name, "path": record.path,
                       "attributes": journal.flag_names(record.attributes, journal.ATTRIBUTES),
                       "source": journal.flag_names(record.source, journal.SOURCES),
                       "security_id": record.security_id, "version": record.version, "renamed_from": renamed_from,
                       "file_now": file_now, "path_before_delete": before, "path_now": path_now(record, file_now),
                       "recycled": bins.said(record, before or record.path, renamed_from, origins),
                       "took_name_of": replacements.get((tuple(record.ref), (tuple(record.parent), (
                           record.name or "").lower()), "took")) if record.reason & (0x100 | 0x2000) else None,
                       "name_taken_by": replacements.get((tuple(record.ref), (tuple(record.parent), (
                           record.name or "").lower()), "gave")) if record.reason & (0x200 | 0x1000) else None,
                       **({"rules": record.rules} if rules else {}),
                       "_seconds": 0 if record.time is None else record.time // 1_000_000_000,
                       "_segment": (record.ref[0] << 32 | record.ref[1]) if refs else record.ref[0],
                       "_directory": bool(record.attributes & journal.DIRECTORY),
                       "_parent": tuple(record.parent)}
        except Exception as exc:
            if isinstance(exc, (SystemExit, KeyboardInterrupt)):
                raise
            raise SystemExit(f"the change journal is not readable: {type(exc).__name__}: {exc}")
        if unfollowed[0]:
            result.notes.append(f"more than {MAX_LIFECYCLES} files were in the folder: {unfollowed[0]} records of later "
                                f"ones are listed only where their path is in it")
        result.summary["report"] = tally.as_dict(cli._time_full)
        result.notes.extend(bins.notes)
        if unheld[0]:
            result.notes.append(f"{unheld[0]} rename records are past the most held at once ({MAX_PENDING_RENAMES} files being "
                                f"renamed, {MAX_LIFECYCLES} in a Recycle Bin): renamed_from, recycled and moved_to_bin leave "
                                "out what they did, and a file they moved into the bin does not read as recycled")
        if moved_in[0]:
            result.summary["moved_to_bin"] = moved_in[0]
            if wanted.reasons & 0x200 and not wanted.reasons & 0x2000:
                result.notes.append(f"{moved_in[0]} file(s) or folder(s) were moved into a Recycle Bin in this journal "
                                    f"(before any filter): how Explorer deletes, a rename with no FILE_DELETE, so this "
                                    f"filter by reason does not list the moves. List them with RENAME_NEW_NAME too: "
                                    f"recycled says which they are")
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
        if excluded_deletes[0]:
            result.notes.append(f"{excluded_deletes[0]} record(s) with a path in /$Extend/$Deleted left out, as the path "
                                f"their file had before its delete matches an exclude pattern")
        if posix[0]:
            # the MCP server's round r1225: such rows named no file an examiner would know
            result.summary["deleted_folder_rows"] = {"rows": posix[0], "path_before_delete": posix[1]}
            result.notes.append(f"{posix[0]} row(s) have a path in /$Extend/$Deleted: Windows 10 and later delete a "
                                f"file by renaming it there first, under a name of digits. path_before_delete gives "
                                f"where the file was"
                                + (f", for {posix[1]} of them; for the others the journal no longer has that rename, "
                                   f"or its folder's" if posix[1] < posix[0] else ""))
        # as fields, not only words (the MCP server's list of notes it matched by their words, 2026-12-19, item 5)
        result.summary["journal_records"] = sum(versions[v] for v in (2, 3))
        norows.no_time(result, without_time[0], "record(s)", "--since and --until")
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
        yield _csv_line(JOURNAL_COLUMNS + (["rules"] if rules else []) + (CORRECTED_COLUMNS if corrected else []))
        for row in rows:
            yield _csv_line([row["usn"], row["time"], "|".join(row["reasons"]), row["file"], row["parent"],
                             row["name"], row["path"], "|".join(row["attributes"]), "|".join(row["source"]),
                             row["security_id"], row["version"], row["renamed_from"], row["file_now"],
                             row["took_name_of"], row["name_taken_by"], row["path_before_delete"], row["path_now"],
                             row["recycled"]]
                            + (["|".join(row["rules"])] if rules else [])
                            + ([row[c] or "" for c in CORRECTED_COLUMNS] if corrected else []))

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
        result.rows = _lifecycles(result.rows, result, recycled, getattr(paths, "directory", None), origins)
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
        if corrected:
            result.rows = _ops.clock_corrected(session, result.rows, ("time",), result, log, "the journal")
            result.columns += [(c, c.replace("_", " ")) for c in CORRECTED_COLUMNS]
            del result.renderers["bodyfile"]        # its one time is the recorded one
            result.notes.append("--clock-corrected: --since and --until go by the recorded times. The journal's records "
                                "are in the order they were made: where the clock ran a stretch twice, a record's place "
                                "(usn) against the step back shows which time round it is from")
    return result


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


def _bin_item(path) -> str | None:
    """The part of a path in a Recycle Bin that names the item recycled (/$Recycle.Bin/SID/$RABCDEF), None elsewhere."""
    if not RECYCLE_BIN.match(path or ""):
        return None
    parts = path.split("/")
    depth = 3 if parts[1].lower() == "recycled" else 4      # Windows 9x has no owner's folder in between
    return "/".join(parts[:depth]) if len(parts) >= depth else None


def _before_bin(path, origins) -> str:
    """A path in a Recycle Bin as it was before its item was recycled, where the journal has that rename."""
    item = _bin_item(path)
    origin = origins.get(item.casefold()) if item else None
    return origin[0] + path[len(item):] if origin else path


def _with_its_folder(life, folder, origins) -> str | None:
    """What to say of a file whose last record is outside the bin and whose folder is in one now: the folder was
    recycled after it, and a folder's files get no record of that."""
    item = _bin_item(folder)
    if item is None or _bin_item(life["path"]):
        return None
    origin = origins.get(item.casefold())
    name = (life["path"] or "").rsplit("/", 1)[-1]
    return (f"recycled with its folder: " + (f"{cli._printable(origin[0])} was moved into the Recycle Bin at "
                                             f"{origin[1]}" if origin else "a folder above it is in the Recycle Bin")
            + f", which puts this file at {cli._printable(folder)}/{cli._printable(name)}; an inference from its "
            f"folder, as a folder's files get no record of their own then. "
            + ("Gone from the volume since, with no delete record among those listed"
               if str(life.get("file_now") or "").startswith("deleted") else
               "No record listed deletes it from there"))


MAX_WIPE_NAMES = 1000


def _note_rename(life, row) -> None:
    """Follow a file's renames for the marks a wiping tool leaves before it deletes the file (SDelete: 26 names, AAAA.AAA
    to ZZZZ.ZZZ; Eraser 6.2: 7 names of random characters): WIPE_RENAMES or more in one folder, each within WIPE_SECONDS
    of the one before and each to a name not had before, all of one length. On the CFReDS Data Leakage PC that is the 10
    files Eraser wiped and no other; on the DFIR CTF 2021 Windows 10 image, no file."""
    name, when, run = row["name"] or "", row["_seconds"], life["_run"]
    if run and name == run["names"][-1]:            # the same rename's next record (its CLOSE)
        return
    if not (run and row["parent"] == run["parent"] and len(name) == len(run["names"][0]) and name not in run["names"]
            and 0 <= when - run["last"] <= WIPE_SECONDS):
        run = life["_run"] = {"parent": row["parent"], "names": [], "first": when, "last": when}
    if len(run["names"]) < MAX_WIPE_NAMES:
        run["names"].append(name)
    run["last"] = when
    if len(run["names"]) >= WIPE_RENAMES and (not life["_wiped"] or len(run["names"]) >= len(life["_wiped"]["names"])):
        life["_wiped"] = run


def _note_overwrite(life: dict, when: float, reasons: set) -> None:
    """A change that only wrote over what the file held (DATA_OVERWRITE, no growth, no cut), and the file's delete as its
    very next record, within WIPE_SECONDS: what SDelete leaves where it does not rename. On the DFIR CTF 2021 Windows 10
    image that is 31 files of 65,023, the one SDelete wiped among them; on the CFReDS Data Leakage PC 24 of 62,624. The
    others are databases and logs that Windows, Defender, Office and Google Drive close and delete, and installers'
    files: a mark to look at, no verdict. How long the overwrite took is not asked: a large file's takes minutes."""
    if "FILE_DELETE" in reasons:
        if reasons <= {"FILE_DELETE", "CLOSE"} and life["_over"] is not None and 0 <= when - life["_over"] <= WIPE_SECONDS:
            life["overwritten_before_delete"] = (
                f"its contents were written over in place, and its next record is its delete, {when - life['_over']} s later: "
                "as SDelete does where it does not rename; Windows and other programs do it to some of their own files too")
    life["_over"] = when if reasons == {"DATA_OVERWRITE", "CLOSE"} else None


def _wipe_renames(run) -> str | None:
    if not run:
        return None
    names = run["names"]
    return (f"{len(names)} renames in {run['last'] - run['first']} s, each to a new name of the same length "
            f"({cli._printable(names[0])} to {cli._printable(names[-1])}): as SDelete, Eraser and similar tools do to "
            f"wipe a file's name before deleting it")


def _lifecycles(records, result, recycled=None, directory=None, origins=None):
    """journal --lifecycles: the journal's rows (as filtered) gathered into one row per file (MFT segment and sequence),
    in the order each first appears: its names in order, first and last records, its creation and deletion, how many
    records and closes, the union of its reasons; and where a file took a name another gave up (deleted, or renamed
    away) in the same folder within REPLACE_SECONDS, both rows say so (the cdexp MCP server's round 29: a browser's
    download placeholder deleted and the partial download renamed onto its name)."""
    files: dict = {}
    order: list = []
    parents: dict = {}                # file -> its last record's folder, by reference
    left: dict = {}                   # (parent, name in lower case) -> (file that gave it up, when)
    # (parent, name in lower case) -> (file that took it, when, how): a delete whose record comes after the new file's
    # (Windows 10's POSIX deletes free the name at once, and write FILE_DELETE when the last handle closes), at the
    # same instant or just after (the cdexp MCP server's eval round r1104, its W10 run 3)
    taken: dict = {}
    over = renames = overwrites = 0
    span = None                       # the times of the first and the last record listed
    unseen = False                    # whether a file past the most gathered was renamed: whether it was wiped is not known
    for row in records:
        key, when, reasons = row["file"], row["_seconds"], set(row["reasons"])
        span = (span[0] if span else row["time"], row["time"])
        life = files.get(key)
        if life is None:
            if len(files) >= MAX_LIFECYCLES:
                over += 1
                unseen = unseen or "RENAME_NEW_NAME" in reasons
                continue
            life = files[key] = {"file": key, "path": None, "names": [], "name_times": [], "first": row["time"],
                                 "last": row["time"],
                                 "created": None, "deleted": None, "records": 0, "closes": 0, "reasons": set(),
                                 "took_name_of": None, "name_taken_by": None, "file_now": None, "hard_links": [],
                                 "path_before_delete": None, "path_now": None, "_run": None, "_wiped": None, "_bin": None,
                                 "overwritten_before_delete": None, "_over": None}
            order.append(key)
        life["records"] += 1
        overwrites += reasons == {"DATA_OVERWRITE", "CLOSE"}
        _note_overwrite(life, when, reasons)
        parents[key] = row.get("_parent")
        life["closes"] += "CLOSE" in reasons
        life["last"] = row["time"]
        life["reasons"] |= reasons
        life["file_now"] = row.get("file_now") or life["file_now"]
        life["path_before_delete"] = row.get("path_before_delete") or life["path_before_delete"]
        life["path_now"] = row.get("path_now") or life["path_now"]
        if "FILE_DELETE" in reasons:
            life["_bin"] = row.get("recycled") or life["_bin"]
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
        if "RENAME_NEW_NAME" in reasons:
            renames += 1
            _note_rename(life, row)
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
    wiped = written_over = 0
    for key in order:
        life = files[key]
        life.pop("_run")
        life.pop("_over")
        written_over += life["overwritten_before_delete"] is not None
        life["wipe_renames"] = _wipe_renames(life.pop("_wiped"))
        wiped += life["wipe_renames"] is not None
        held = recycled.get(key)
        life["deleted_as"] = _deleted_as(life, held)
        from_bin = life.pop("_bin")
        if from_bin and life["deleted_as"] and life["deleted_as"].startswith(("deleted", "recycled: deleted from inside")):
            life["deleted_as"] += f"; {from_bin}"       # what its delete's own row says of the bin (journalbin)
        if directory is not None and not life["deleted"] and not (held and held[3] is None) and parents.get(key):
            # every record has been read: this is where the folder is at the journal's end
            life["deleted_as"] = _with_its_folder(life, directory(parents[key]), origins or {}) or life["deleted_as"]
        # the names of a file one name of which was recycled, in a column and not in deleted_as's sentence (the MCP
        # server's round r1224); none once it was moved out of the bin, as deleted_as says none then
        outside = held[5] if held and held[3] is None and len(held) > 5 else {}
        life["names_outside_bin"] = json.dumps([{"path": path, "last_seen": seen} for path, seen in outside.items()],
                                               ensure_ascii=False) if outside else None
        if life["deleted_as"]:
            kinds[life["deleted_as"].split(":", 1)[0]] += 1
        yield dict(life, names=json.dumps(life["names"], ensure_ascii=False), name_times=json.dumps(life["name_times"]),
                   reasons="|".join(sorted(life["reasons"])),
                   hard_links=json.dumps(life["hard_links"], ensure_ascii=False) if life["hard_links"] else None)
    result.summary["lifecycles"] = len(order)
    if kinds:
        result.summary["deleted_as"] = dict(kinds)
    # A count of 0 and an empty column were the same as "not looked for" (the MCP server's evaluation, 2026-12-24)
    # Nor is it a 0 where some files' renames were not gathered (the Daybreak review, 2026-12-25)
    result.summary["wipe_renames"] = wiped if wiped or renames and not unseen else None
    past = (f"more than {MAX_LIFECYCLES} files have records listed, and files past those were renamed too: whether a wiping tool "
            "did it was not looked at. Narrow the listing (--since, --until, --name) to look at them") if unseen else ""
    if past and not wiped:
        result.notes.append(f"wipe_renames: none among the files gathered, but {past}")
    elif not wiped:
        result.notes.append(
            f"no file was renamed as a wiping tool does before it deletes one (wipe_renames: {WIPE_RENAMES} times or more in "
            f"quick succession, each time to a new name of the same length), among the {renames} new-name records listed; "
            f"the records listed go from {span[0]} to {span[1]}. A tool that wipes without renaming leaves no such mark (SDelete itself, at "
            "times: see overwritten_before_delete), so this does not say that no file was wiped" if renames else
            "no new-name record (RENAME_NEW_NAME) is among those listed, so whether a wiping tool renamed files was not looked "
            "for: wipe_renames is empty for all")
    # none seen says something only where such records are listed, and every file's were gathered
    result.summary["overwritten_before_delete"] = written_over if written_over or overwrites and not over else None
    if written_over:
        result.notes.append(
            f"{written_over} file(s) were written over in place and deleted by their next record, within {WIPE_SECONDS} s "
            "(overwritten_before_delete): what SDelete leaves where it does not rename. Windows, installers and other programs do "
            "it to files of their own too (databases, logs, the search index), so look at which files they are")
    if wiped:
        result.notes.append(f"{wiped} file(s) were renamed {WIPE_RENAMES} times or more in quick succession, each time "
                            f"to a new name of the same length (wipe_renames): the mark of a tool that wipes a file's "
                            f"name before deleting it (SDelete: 26 names, AAAA to ZZZZ; Eraser: names of random "
                            f"characters). names gives the name it had before. The "
                            f"journal does not name the program, and a tool that wipes without renaming leaves no such "
                            f"mark: an empty wipe_renames does not say that a file was not wiped"
                            + (f". This is the least there are: {past}" if past else ""))
    result.notes.append(f"one row per file (MFT segment and sequence) of the records listed: {len(order)} files"
                        + (f"; {over} records of files past the first {MAX_LIFECYCLES} not gathered" if over
                           else "") + f". took_name_of and name_taken_by mark a name given up (deleted, or renamed "
                        f"away) and taken by another file in the same folder within {REPLACE_SECONDS} s: a "
                        f"replacement, as a browser's download placeholder and the partial file renamed onto it. "
                        f"name_times gives, in the order of names, the time of the record where each name was first "
                        f"seen: a rename's time, where the journal still holds its record. "
                        f"hard_links lists the names its HARD_LINK_CHANGE records give: names added to or taken from "
                        f"the file as hard links, one file under more than one name at once (Windows' component "
                        f"store and driver store make many). names_outside_bin lists, for a file one name of which was recycled, "
                        f"the names it kept outside the bin meanwhile, each with when it was last seen (a JSON list, "
                        f"at most {MAX_OTHER_NAMES}). deleted_as tells deletions apart: \"download "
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
            f"; but one name only: the file had another, a hard link outside the bin, while it lay there "
            f"(names_outside_bin: {len(others)} path(s){', the most kept' if len(others) >= MAX_OTHER_NAMES else ''}), "
            f"so it was not wholly recycled, and that name's own end (renamed, removed) is in its records")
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
    path = life.get("path_before_delete") or life["path"] or ""     # not the $Extend\$Deleted name of a POSIX delete
    name = path.rsplit("/", 1)[-1].lower()
    for suffix, browser in DOWNLOAD_SUFFIXES.items():
        if name.endswith(suffix) and len(name) > len(suffix):
            return f"download placeholder: deleted under {browser}'s partial-download name ({suffix})"
    if life["name_taken_by"]:
        return f"replaced: its name was taken by {life['name_taken_by']}"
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


def run_mlog(session, opts, log) -> Result:
    """ReFS: the metadata log (MLog) as a timeline of name operations (cdexp/refs/mlog.py)."""
    from ..refs import RefsVolume
    from ..refs.mlog import OPCODES, timeline

    if session.volume.fs_type != "refs":
        raise SystemExit("mlog works on ReFS volumes only")
    if isinstance(session.volume.fs, RefsVolume):
        raise SystemExit(f"mlog: {session.volume.fs.describe()}")
    from ..refs import require_log

    require_log(session.volume.fs)
    from ..index import ref_paths

    paths = {0x600: ""}
    # exact refs: one crafted folder ID past 2^63 was a float here, and `ref >> 32` ended the whole analysis
    for ref, path in ref_paths(session.index.db, "kind = 'dir' AND deleted = 0 AND ref IS NOT NULL").items():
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


def run_logfile(session, opts, log) -> Result:
    """NTFS: the $LogFile's records as operations on MFT records and indexes (cdexp/logfile.py)."""
    from .. import journal, logfile

    _require_ntfs(session, "logfile")
    fs = session.volume.fs
    try:
        record = fs.mft.get("$LogFile")
        logfile.prefetch(session.volume, session.disk, record, log)
        lfs = logfile.read(record.open())
        ops = logfile.operations(lfs, fs.cluster_size, fs._record_size)
    except Exception as exc:
        raise SystemExit(f"the $LogFile is not readable: {type(exc).__name__}: {exc}")
    live = dict(session.index.db.execute("SELECT ref, path FROM entries WHERE deleted = 0 AND ref IS NOT NULL"))
    live_dirs = dict(session.index.db.execute(
        "SELECT ref, path FROM entries WHERE deleted = 0 AND kind = 'dir' AND ref IS NOT NULL"))
    # What the log says each MFT record is called: (parent, name), learned in LSN order. A deallocated record
    # forgets its name, so a record used again later is never shown with the earlier file's path.
    names: dict[int, tuple[int, str]] = {}
    # The LSN from which each record's present folder can be the one an operation acts in: the record's last
    # initialization in the log (from the start of its transaction, as Windows logs a new file's index entry just
    # before its record's initialization) or its last deallocation, where the initialization is no longer in the
    # log. Before it, the record held another file, and the folder that has it now is not that file's.
    started: dict[int, int] = {}
    present_from: dict[int, int] = {}
    for op in ops:
        started.setdefault(op.transaction, op.lsn)
        if op.record is not None and op.redo == "InitializeFileRecordSegment":
            present_from[op.record] = started[op.transaction]
        elif op.record is not None and op.redo == "DeallocateFileRecordSegment":
            present_from[op.record] = op.lsn + 1
        if op.redo == "ForgetTransaction":
            started.pop(op.transaction, None)

    def directory(segment: int, lsn: int, depth: int = 0) -> str | None:
        if segment == 5:
            return ""
        if segment in names and depth < 64:
            parent, name = names[segment]
            above = directory(parent, lsn, depth + 1)
            if above is not None:
                return f"{above}/{name}"
        if lsn < present_from.get(segment, lsn):
            return None                                  # another file had the record then: @SEGMENT/...
        path = live_dirs.get(segment)
        return None if path is None else ("" if path == "/" else path)

    result = Result("logfile", [(c, c.replace("_", " ")) for c in LOGFILE_COLUMNS], [], {})
    result.notes += _ops.journal_file_lost(session, "$LogFile", "ref", 2)

    def rows():
        counts: Counter = Counter()
        listed = 0
        for op in ops:
            counts[op.redo] += 1
            if op.record is not None and op.name and op.parent is not None and (
                    op.namespace != logfile.DOS_NAMESPACE or op.record not in names):
                # Windows logs a file's 8.3 index entry after its long one: the long name stays the folder's in
                # the paths below it (they were /COMPRE~1/... for /compressed/...)
                names[op.record] = (op.parent, op.name)
            path = ""
            if op.record is not None and op.record in names:
                parent, name = names[op.record]
                above = directory(parent, op.lsn)
                if op.namespace == logfile.DOS_NAMESPACE and op.name and op.parent is not None:
                    parent, name, above = op.parent, op.name, directory(op.parent, op.lsn)   # this row's own 8.3 entry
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
        result.summary["log_damage"] = lfs.damage()
        if lfs.partly():
            result.notes.append(lfs.partly())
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


def run_dedup(session, opts, log) -> Result:
    """NTFS Data Deduplication: every stream map in the volume's chunk stores, with the files whose reparse points
    name it. A stream no file names holds a deleted or rewritten file's contents, kept until garbage collection
    runs ("deleted" when Windows' delete log lists it, "unused" otherwise): it is rebuilt from its chunks (each
    checked against its digest), and with --extract written out."""
    import contextlib
    from collections import defaultdict

    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    from .. import dedup

    _require_ntfs(session, "dedup")
    fs = session.volume.fs
    with needed():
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
            with needed():      # a stream is in use, or no file's, by all of these
                record = fs.mft.get(ref)
                if deleted and record.header.Flags & 1:
                    continue   # the record holds another file now
                reparse = dedup.parse_reparse(
                    record.open("", ATTRIBUTE_TYPE_CODE.REPARSE_POINT).read(dedup.REPARSE_MAX + 1))
        except Exception as exc:
            if unanswered(exc) is not None:
                raise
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
        sha = bulkhash.sha256()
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
                with needed():
                    streams, logged = store.stored_streams(), store.deleted_streams()
            except dedup.DedupError as exc:
                result.notes.append(f"chunk store {store.guid}: {exc}")
                continue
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


def _refs_index_slack(session, opts, log) -> Result:
    """index-slack on ReFS: deleted, renamed and moved entries from node slack, and with --old-pages from old copies
    of directory tables anywhere on the volume (cdexp/refs/history.py). --extract writes recovered deleted files."""
    import contextlib
    import struct

    from ..refs import RefsVolume
    from ..refs.history import chunks, scan
    from ..refs.minstore import RefsError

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
        sha, size = bulkhash.sha256(), 0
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
                from ..files import safe_destination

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

    from .. import indexslack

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
        unreadable, not_read = 0, []
        for number, (segment, directory) in enumerate(sorted(directories.items(), key=lambda item: item[1])):
            if number and number % 5000 == 0:
                log(f"{number} of {len(directories)} directories")
            try:
                with answered():        # an entry is stale, or deleted, by all of the directory's index
                    hits = indexslack.scan_directory(fs, segment, segments)
                    live = indexslack.live_entries(fs, segment) if hits else set()
            except Exception as exc:
                if unanswered(exc) is not None:
                    not_read.append(directory)
                else:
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
        if not_read:
            result.notes.append(f"{len(not_read)} of them not scanned, as {NO_ANSWER}: "
                                + ", ".join(cli._printable(path) for path in not_read[:MAX_NAMED])
                                + (f" and {len(not_read) - MAX_NAMED} more" if len(not_read) > MAX_NAMED else ""))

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
