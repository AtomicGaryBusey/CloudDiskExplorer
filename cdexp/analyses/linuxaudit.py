"""The `linuxaudit` analysis: the events of the Linux audit log (../linuxaudit.py reads it). ops re-exports the name."""

from __future__ import annotations

import re
from collections import Counter

from .. import bounded, cli, norows
from ..norows import Looked
from ..ops import MAX_GREP, Result, _simple_result
from ..unread import failed_because

GONE = ("The audit daemon renames its files and deletes the oldest when it starts a new one, so this can be usual. What can be recovered of them: "
        "ext-deleted or xfs-deleted")


def run_linuxaudit(session, opts, log) -> Result:
    """The audit log's events, one row each, or with opts.records its records: from the files and folders in opts.path, else
    /var/log/audit. Events of the kinds `file` and `other` are left out, and counted, unless opts.all or opts.kinds asks."""
    from .. import files, linuxaudit as A

    index, want = session.index, getattr(opts, "kinds", None) or []
    by_record, every = bool(getattr(opts, "records", False)), bool(getattr(opts, "all", False))
    after, before = cli._when(getattr(opts, "after", None)), cli._when(getattr(opts, "before", None))
    pattern = getattr(opts, "grep", None)
    if pattern and len(pattern) > MAX_GREP:
        raise SystemExit(f"--grep: at most {MAX_GREP} characters")
    try:
        grep = session.matcher(re.compile(pattern, re.IGNORECASE)) if pattern else None
    except re.error as exc:
        raise SystemExit(f"--grep: {exc}")
    for name in want:
        if name not in A.KIND_NAMES:
            raise SystemExit(f"--kind is one of: {', '.join(A.KIND_NAMES)} (given: {cli._printable(name)[:100]})")
    found, missing, gone, unread = {}, [], {}, []

    def left_in(folder, wanted):
        """ext and XFS: the deleted names that a folder's own blocks still hold, which the index has not."""
        names, note = cli.slack_entries(session.volume, folder)
        gone.update({r["path"]: r for r in names if wanted(r["name"]) and r["path"] not in gone})
        if note:
            unread.append(f"{folder['path']}: {note}")

    for path in getattr(opts, "path", None) or [A.FOLDER]:
        entries = index.lookup_all(path, case_insensitive=session.case_insensitive)
        entry = entries[0] if entries else None         # a live one before a deleted one
        if entry is not None and entry["kind"] == "file":
            (gone if entry["deleted"] else found).setdefault(entry["path"], entry)
        elif entry is not None and entry["kind"] == "dir":
            for row in index.children(entry["path"]):
                if row["kind"] == "file" and A.NAME.match(row["name"]):
                    (gone if row["deleted"] else found).setdefault(row["path"], row)
            left_in(entry, A.NAME.match)
        elif getattr(opts, "path", None):
            there = cli.slack_name_folder(index, path)
            if there is not None:
                left_in(there[0], lambda name, asked=there[1]: name == asked)
            if path not in gone:
                missing.append(path)
    folders: dict[str, list] = {}
    for path in sorted(found, key=lambda p: (p.rpartition("/")[0], A.order(p.rpartition("/")[2]))):
        folders.setdefault(path.rpartition("/")[0], []).append(path)
    log(f"reading {len(found)} audit log file(s)")
    counts, left, kinds, problems = Counter(files=len(found)), Counter(), Counter(), [cli._printable(note) for note in unread]

    def passes(at: int, text) -> bool:
        return not (after is not None and at < after or before is not None and at >= before) and (grep is None or bool(grep.search(text())))

    def given(item):
        """An event or a gap as the rows that were asked for."""
        event = isinstance(item, A.Event)
        what = A.kind(item) if event else A.LOST
        counts[A.LOST] += 0 if event else item[1] - item[0] + 1
        kinds[what] += 1
        if want and what not in want:
            counts["not asked for"] += 1
            return
        if event and by_record:
            out = [{"time": item.ns, "serial": item.key[3], "node": item.key[0], "type": r.type, "fields": A.shown(r), "source": r.source,
                    "line": r.line, "note": None} for r in item.records]
            out[0]["note"] = "; ".join(item.notes + ([f"{item.dropped} more record(s) of this event are in the log"] if item.dropped else [])) or None
        else:
            row = A.row_or_note(item) if event else A.gap_row(item, cli._time_full)
            out = [row] if not by_record else [{"time": row["time"], "serial": row["serial"], "node": row["node"], "type": None, "fields": row["message"],
                                                "source": row["source"], "line": row["line"], "note": row["note"]}]
        out = [r for r in out if passes(r["time"], lambda r=r: " ".join(str(v) for k, v in r.items() if v is not None and k not in
                                                                        ("source", "line", "note", "records")))]
        if not out:
            counts["not asked for"] += 1
            return
        if what in A.ASIDE and not every and not want:
            left[what] += 1
            return
        for r in out:
            r["time"] = cli._time_full(r["time"])
            yield {k: cli._printable(v) if isinstance(v, str) else v for k, v in r.items()}

    def rows(result):
        for folder in sorted(folders):
            told = bounded.Notes()
            reader = A.Reader(told)
            for path in folders[folder]:
                said: list = []
                try:
                    for number, line in A.lines(files.stream(session.volume, session.disk, found[path]), path, said):
                        for item in reader.add(line, number, path):
                            yield from given(item)
                except Exception as exc:
                    said.append(f"not read, or not whole: {failed_because(exc)}")
                problems.extend(cli._printable(f"{path}: {what}") for what in said)
            for item in reader.finish():
                yield from given(item)
            problems.extend(cli._printable(t) for t in told)
            counts.update({k: reader.counts[k] for k in ("lines", "events", "not records", "again")}, restarts=reader.restarts)
        result.summary.update({k.replace(" ", "_"): counts[k] for k in ("files", "lines", "events", "not records", "again", "restarts", A.LOST)},
                              deleted_not_read=len(gone),
                              kinds=dict(kinds.most_common()), left_out=dict(left), problems=len(problems))
        if left:
            result.notes.append("left out: " + " and ".join(f"{n} event(s) of the kind {k!r}" for k, n in left.items()) +
                                "; --all brings them in, and --kind NAME one kind alone")
        if counts[A.LOST]:
            result.notes.append(f"{counts[A.LOST]} serial number(s) are not in the log, in {kinds[A.LOST]} gap(s), each a row of the kind '{A.LOST}': why is not "
                                "known from the log (the kernel can have dropped them, a rule can leave events out, or lines were removed)")
        if gone:
            names = ", ".join(cli._printable(p) for p in sorted(gone)[:20]) + (f" and {len(gone) - 20} more" if len(gone) > 20 else "")
            result.notes.append(f"{len(gone)} deleted audit log file(s), not read: {names}. {GONE}")
        elif session.volume.fs_type in cli.SLACK_FS and counts["events"]:
            result.notes.append("no deleted audit log is named in the folder, which does not mean that none was deleted: recent Linux kernels clear the name "
                                f"on ext, and a small XFS folder keeps none. {session.volume.fs_type}-deleted looks for them in the file system's journal")
        if counts["again"]:
            result.notes.append(f"{counts['again']} event(s) have the time and serial number of one before: see their notes")
        if counts["events"]:
            result.notes.append("auid is the account that signed in, which sudo and su do not change. 'not set' does not mean that nobody signed in: "
                                "it is also so for services, and for every sign-in where PAM's pam_loginuid is not used")
            result.notes.append("commands can hold passwords, as shell history can; whoever had root could write, change or remove any line of this log")
        result.notes.extend(problems)

    result = _simple_result("linuxaudit", A.RECORD_COLUMNS if by_record else A.COLUMNS, rows)
    return norows.explained(session, result, lambda: [
        Looked("audit log file(s)", len(found), problems, aside=len(gone), passed=counts["not asked for"] + sum(left.values()), asked="live files, with --kind, --grep, --after, --before or --all",
               missing=missing, places=norows.asked_places(getattr(opts, "path", None) or A.FOLDER),
               hint="the audit daemon's own log: without auditd the kernel's audit lines are in the kernel log and the journal (text-logs, "
                    "systemd-journal)")])
