"""Windows application analyses, moved from ops.py with no change of behaviour (the owner's lifecycle choice of 2026-12-19: ops.py split into a module per analysis, a group at a time): srum, tasks, sticky-notes, google-drive, forte-agent and search-index. ops re-exports their names."""

from __future__ import annotations

from .. import ops as _ops
from ..unread import failed_because

from .. import cli, codepages
from .. import norows
from ..norows import Looked
from .. import registry
from collections import Counter
from ..ops import (FORTE_COLUMNS, GDRIVE_COLUMNS, GDRIVE_FILES, MAX_FORTE_FILE, MAX_GDRIVE_FILE, MAX_GDRIVE_SHADOWS, Result, SEARCH_INDEX_COLUMNS, SRUM_COLUMNS, STICKY_COLUMNS, STICKY_FILES, TASK_COLUMNS, _ns_text, _search_person, _simple_result)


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
                if not final and len(self.waiting) <= _ops.MAX_UNPLACED_ROWS:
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

    from .. import files, winsearch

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
                if row["kind"] == "file" and not row["deleted"] and winsearch.is_index(row):
                    found.setdefault(row["path"], row)
        elif entry["kind"] == "file":
            found.setdefault(entry["path"], entry)
        else:
            missing.append(path)
    more = False
    if not opts.path:
        accounts, more = winsearch.of_accounts(index)
        found.update((row["path"], row) for row in accounts)
    if not opts.path and found:
        missing = []                # one of the two is expected: Windows.edb to Windows 10, Windows.db on 11
    stores = {s.lower() for s in getattr(opts, "stores", None) or []}
    try:
        grep = session.matcher(_re.compile(opts.grep, _re.IGNORECASE)) if getattr(opts, "grep", None) else None
    except _re.error as exc:
        raise SystemExit(f"--grep: {exc}")
    whole = bool(getattr(opts, "text", False))
    log(f"reading {len(found)} Windows Search database(s)")
    notes, unread = [], []      # unread: of the notes, those that leave something unread
    if more:
        notes.append(f"more than {winsearch.MAX_ACCOUNTS} accounts have an index of their own: the rest are not read")
        unread.append(notes[0])

    person = _search_person
    placed = _OnVolume(session)

    def rows(result):
        items = shown = 0
        for path, row in sorted(found.items()):
            told: list = []
            try:
                for item in winsearch.read_entry(files, session.volume, index, row, told):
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
                from ..vssexclude import removed_from_snapshot

                why = removed_from_snapshot(session, row)   # beside every other note: none is dropped on it
                told.append(f"not read: {why} (the reader said: {failed_because(exc)})" if why else
                            f"not read: {failed_because(exc)}")
            notes.extend(f"{cli._printable(path)}: {cli._printable(t)}" for t in told)
            unread.extend(f"{cli._printable(path)}: {cli._printable(t)}" for t in norows.trouble_of(told))
        yield from placed.finish()
        result.summary.update(databases=len(found), items=items, shown=shown)
        if placed.counts:
            result.summary["on_volume"] = dict(placed.counts)
        if placed.early:          # limit cap-search-unplaced
            result.notes.append(
                "on_volume: " + ", ".join(f"{letter}: ({n} row(s))" for letter, n in sorted(placed.early.items()))
                + f" taken as another drive's after {_ops.MAX_UNPLACED_ROWS} rows waited with none of its paths found "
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
        result.notes.extend(_ops.not_read_paths(session, missing))
        result.notes.extend(notes)

    result = _simple_result("search-index", SEARCH_INDEX_COLUMNS, rows)
    return norows.explained(session, result, lambda: [
        Looked("Windows Search databases", len(found), unread, result.summary.get("items", 0), missing=missing,
               places=opts.path or [winsearch.DEFAULT, winsearch.DEFAULT_SQLITE], asked="the stores or the text given")],
        beside=lambda: norows.elsewhere(session, opts, 'Windows Search databases', [winsearch.DEFAULT, winsearch.DEFAULT_SQLITE], found))


def run_tasks(session, opts, log) -> Result:
    """Scheduled tasks (schedtasks.py): every task's XML file in /Windows/System32/Tasks and the Task Scheduler's
    registry copy (TaskCache in each SOFTWARE hive), with where they disagree: hidden tasks (no SD), removed ones whose
    name is left, files changed after they were registered, and tasks registered without a file or the reverse."""
    from .. import registry, schedtasks, timezone

    index = session.index
    notes, hives, read, jobs = [], [], [0], {}

    def live_folder(path):
        return next((r for r in index.lookup_all(path, case_insensitive=True) if r["kind"] == "dir" and not r["deleted"]), None)

    def files_of(windows: str) -> dict | None:
        """The task files of one installation, by their task's name; None where it has no Tasks folder."""
        folder, xml_files = live_folder(windows + schedtasks.TASKS_UNDER), {}
        if folder is not None:
            root = folder["path"]
            for row in index.walk(root):
                if row["kind"] != "file" or row["deleted"]:
                    continue
                if read[0] >= schedtasks.MAX_TASKS:
                    notes.append(f"more than {schedtasks.MAX_TASKS} task files: the rest are not read")
                    break
                try:
                    raw = _ops._read_capped(session, row, schedtasks.MAX_XML)
                except Exception as exc:
                    notes.append(f"{cli._printable(row['path'])}: {cli._printable(failed_because(exc))}")
                    continue
                name = "\\" + row["path"][len(root):].strip("/").replace("/", "\\")
                xml_files[name.lower()] = (name, raw)
                read[0] += 1
        return xml_files if folder is not None else None

    def rows(result):
        hives.extend(timezone.config_hives(index, "software")[0])
        # each hive with the task files of its own installation: those of Windows.old were compared with today's until 2027-01-01,
        # and called changed or without a file
        pairs = [(row["path"].rsplit("/", 3)[0], row) for row in hives]
        known = {windows.lower() for windows, _ in pairs}
        pairs += [(windows, None) for windows in schedtasks.WINDOWS_FOLDERS
                  if windows.lower() not in known and live_folder(windows + schedtasks.TASKS_UNDER) is not None]
        if not pairs:
            notes.append(f"no {schedtasks.TASKS_FOLDER} folder")
        for windows in dict.fromkeys([*(w for w, _ in pairs), *schedtasks.WINDOWS_FOLDERS]):
            if (folder := live_folder(windows + schedtasks.JOBS_UNDER)) is not None:
                jobs.update((r["path"], bool(r["deleted"])) for r in index.walk(folder["path"])
                            if len(jobs) < schedtasks.MAX_TASKS and r["kind"] == "file" and r["name"].lower().endswith(".job"))
        if jobs:
            gone = sum(jobs.values())
            notes.append(f"{len(jobs)}{' or more' if len(jobs) >= schedtasks.MAX_TASKS else ''} .job file(s){f', {gone} of them deleted,' if gone else ''} are not read: tasks of Task Scheduler 1.0 (Windows XP, Server 2003, `at` jobs, and what older programs make on a later Windows), which have no "
                         f"row here: {', '.join(cli._printable(p) for p in list(jobs)[:10])}{' and more' if len(jobs) > 10 else ''}")
        log(f"reading the task files and {len(hives)} SOFTWARE hive(s)")
        counts = {"tasks": 0, "hidden": 0, "removed": 0, "xml_changed": 0}
        compared = [0]
        for windows, hive_row in pairs:
            tasks, tree = {}, {}
            xml_files = files_of(windows)
            if xml_files is None:
                notes.append(f"no {cli._printable(windows)}/System32/Tasks folder")
                xml_files = {}
            if hive_row is not None:
                try:
                    hive, _ = timezone.load_hive(session.volume, session.disk, index, hive_row)[:2]
                    tasks, tree = schedtasks.registry_tasks(hive, notes)
                    registry.add_lookup_notes(notes, hive)
                except Exception as exc:
                    notes.append(f"{cli._printable(hive_row['path'])}: {cli._printable(failed_because(exc))}")
            for r in schedtasks.combine(xml_files, tasks, tree):
                counts["tasks"] += 1
                counts["hidden"] += bool(r["hidden"])
                counts["removed"] += r.pop("removed")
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

    result = _ops.with_clock(session, opts, log, _simple_result("tasks", TASK_COLUMNS, rows),
                             ("last_run", "stored", "tree_written"), "the Task Scheduler", _ops.REGISTRY_ELSEWHERE,
                             "registration_date and the triggers' times are the task's own text, as its author gave them")
    return norows.explained(session, result, lambda: [
        Looked(f"task files in {schedtasks.TASKS_FOLDER} and SOFTWARE hives", read[0] + len(hives),
               norows.trouble_of(notes), places=[*(w + part for w in schedtasks.WINDOWS_FOLDERS for part in (
                   schedtasks.TASKS_UNDER, schedtasks.JOBS_UNDER)), *timezone.CONFIG_FOLDERS])])


def run_srum(session, opts, log) -> Result:
    """SRUM (srum.py): per program and user, about hourly, the bytes each sent and received on each network
    interface, its CPU cycles and bytes read and written, and the network connections, from SRUDB.dat."""
    from .. import files, srum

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
        else:
            missing.append(path)
    wanted = [t for t in srum.TABLES if t in (getattr(opts, "tables", None) or srum.TABLES)]
    log(f"reading {len(found)} SRUM database(s)")
    notes, unread = [], []      # unread: of the notes, those that leave something unread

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
                from ..vssexclude import removed_from_snapshot

                why = removed_from_snapshot(session, row)   # beside every other note: none is dropped on it
                told.append(f"not read: {why} (the reader said: {failed_because(exc)})" if why else
                            f"not read: {failed_because(exc)}")
            notes.extend(f"{cli._printable(path)}: {cli._printable(t)}" for t in told)
            unread.extend(f"{cli._printable(path)}: {cli._printable(t)}" for t in norows.trouble_of(told))
        result.summary.update(databases=len(found), **counts)
        result.notes.append("times are UTC, each a row's hour as SRUM wrote it; an app is a program's path (its volume "
                            "as Windows numbered it, \\Device\\HarddiskVolumeN), a service or a packaged app, #N where "
                            "SRUM's ID table has no name for it; a user is a SID (cdexp accounts names local ones); "
                            "profile_id is a Wi-Fi profile's number (0: none); the connectivity table's app and user "
                            "are not a program's")
        result.notes.extend(_ops.not_read_paths(session, missing))
        result.notes.extend(notes)

    result = _ops.with_clock(session, opts, log, _simple_result("srum", SRUM_COLUMNS, rows), ("time", "connected_since"), "SRUM",
                             "a row adds up what was used before its time, so where the clock was changed within that hour, "
                             "part of it was used on the other clock")
    return norows.explained(session, result, lambda: [
        Looked("SRUM databases", len(found), unread, missing=missing, places=opts.path or [srum.DEFAULT],
               asked=f"only {', '.join(wanted)}", uncounted=len(wanted) < len(srum.TABLES))],
        beside=lambda: norows.elsewhere(session, opts, 'SRUM databases', [srum.DEFAULT], found))


def run_forte_agent(session, opts, log) -> Result:
    """Forté Agent's news (the newsreader on the CFReDS Hacking Case laptop): for each Data folder (AGENT.INI with
    GROUPS.DAT beside it), its account, the newsgroups subscribed to with their article stores, and the full articles
    kept (forteagent.py; the MCP server's round r1204, ask 3). Agent's formats are not published: the subscribed flag is
    an inference, said in the notes."""
    from .. import ansi, forteagent

    index = session.index
    notes, unread = [], []      # unread: of the notes, those that leave something unread

    accounts: list = []
    folders: list = []
    counts: Counter = Counter()

    def rows(result):
        folders.extend([r["parent_path"] or "/" for r in index.db.execute(
            "SELECT parent_path FROM entries WHERE kind = 'file' AND deleted = 0 AND name = 'agent.ini' COLLATE NOCASE "
            "LIMIT 1000")])
        for folder in folders:
            here = {r["name"].upper(): r for r in index.db.execute(
                "SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND parent_path = ?", (folder,))}

            def read(name):
                row = here.get(name)
                if row is None:
                    return None
                try:
                    return _ops._read_capped(session, row, MAX_FORTE_FILE)
                except Exception as exc:    # unreadable or too large: said, never taken as empty
                    notes.append(f"{cli._printable(row['path'])}: not read ({cli._printable(failed_because(exc))})")
                    unread.append(notes[-1])
                    return None
            log(f"reading Forté Agent's files in {folder}")
            ini = read("AGENT.INI")
            who = forteagent.account(ansi.text(ini)) if ini else {}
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
                if seen is None and given >= _ops.MAX_FORTE_ARTICLES:
                    if not capped:
                        notes.append(f"{cli._printable(folder)}: {_ops.MAX_FORTE_ARTICLES} articles given: later groups' "
                                     f"stores not read")
                        capped = True
                    had, stored_bytes, found = None, 0, []
                elif seen is None:
                    data = read(f"{group['store']}.DAT")
                    had, stored_bytes = data is not None, len(data or b"")
                    found = forteagent.articles(data, _ops.MAX_FORTE_ARTICLES - given) if data else []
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
                    mine = bool(own) and own == article["address"].lower()
                    counts["from_this_account"] += mine
                    yield dict.fromkeys(FORTE_COLUMNS) | {
                        "folder": folder, "kind": "article", "group": article["group"] or group["name"],
                        "subscribed": group["subscribed"], "store": f"{group['store']}.DAT",
                        "name": article["from"], "subject": article["subject"], "date": article["date"],
                        "message_id": article["message_id"], "newsgroups": article["newsgroups"],
                        "newsreader": article["newsreader"], "body": article["body"], "note": article["note"],
                        "from_this_account": mine, **{k: article[k] for k in codepages.GUESS if k in article}}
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

    return norows.explained(session, _simple_result("forte-agent", FORTE_COLUMNS, rows), lambda: [
        Looked("Forté Agent Data folders (AGENT.INI)", len(folders), unread, counts["groups_listed"],
               asked="groups subscribed to")])


def run_google_drive(session, opts, log) -> Result:
    """Google Drive's desktop client (gdrive.py): each account folder's sync_log.log, snapshot.db and sync_config.db
    with their -wal files, live or deleted (signing out deletes the databases), in every user's AppData (or under
    each folder named)."""
    from .. import gdrive, shortcuts

    found, missing = _ops._artifact_files(session, opts, GDRIVE_FILES,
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
    problems, unread = [], []       # unread: of the problems, those that leave something unread
    ntfs = session.volume.fs_type == "ntfs"
    if ntfs:
        from .. import journal

        now = journal.Paths(getattr(session.volume, "fs", None), {})   # whether a file ID's MFT record holds it now

    def read(row):
        return _ops._read_capped(session, row, MAX_GDRIVE_FILE) if row is not None else None

    shadows_found: dict = {}

    def shadows_hint() -> str:
        """Where the databases may still be live: this volume's shadow copies (NTFS), by label and date; kept as the
        summary's shadows too ([{label, made}]: the MCP server matched the hint's words, its list of 2026-12-19)."""
        label = str(getattr(session.volume, "label", ""))
        if not ntfs or "@vss" in label or not hasattr(session.volume, "fh"):
            return ""
        if "found" not in shadows_found:
            try:
                from ..disk import shadow_copies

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
        from .. import sqlitecarve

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
                        try:            # one database's trouble does not lose the log's events or the other's rows
                            events += list(gdrive.database_rows(name, data, wal, notes))
                        except Exception as exc:
                            notes.append(f"{name} not read: {failed_because(exc)}")
                gdrive.match_lost_inos(events)
            except Exception as exc:
                problems.append(f"{cli._printable(folder)}: {cli._printable(failed_because(exc))}")
                unread.append(problems[-1])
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
            unread.extend(f"{cli._printable(folder)}: {cli._printable(n)}" for n in notes)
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
        result.notes.extend(_ops.not_read_paths(session, missing))
        result.notes.extend(problems)
        drivefs = [r["path"] for r in session.index.db.execute(
            "SELECT path FROM entries WHERE kind = 'dir' AND name = 'DriveFS' COLLATE NOCASE ORDER BY deleted, path "
            "LIMIT 11")]
        if drivefs:          # limit gdrive-drivefs
            result.summary["drivefs_folders"] = len(drivefs)
            result.notes.append("Drive for desktop (DriveFS) is not read, and its folder is here: "
                                + ", ".join(cli._printable(p) for p in drivefs[:10])
                                + (" and more" if len(drivefs) > 10 else ""))

    result = _simple_result("google-drive", GDRIVE_COLUMNS, rows)
    return norows.explained(session, result, lambda: [
        Looked("Google Drive account folders", len(folders), unread, missing=missing, places=opts.path or None),
        *([Looked("Drive for desktop (DriveFS) folders", n, ["google-drive does not read them"])]
          if (n := result.summary.get("drivefs_folders")) else [])],
        beside=lambda: norows.elsewhere(session, opts, 'Google Drive account files', GDRIVE_FILES, (key[0] for key in found)))


def run_sticky_notes(session, opts, log) -> Result:
    """Sticky Notes (stickynotes.py): each note of each StickyNotes.snt named (or under each folder named), or with
    none of every user's, live and deleted files; a note's deleted copies from the Metafile and free space."""
    from .. import shortcuts, stickynotes

    found, missing = _ops._artifact_files(session, opts, STICKY_FILES, lambda name: name.lower() == "stickynotes.snt")
    log(f"reading {len(found)} Sticky Notes file(s)")
    problems = []

    def rows(result):
        listed = 0
        for (path, deleted), row in sorted(found.items()):
            notes = []
            try:
                data = _ops._read_capped(session, row, stickynotes.MAX_FILE)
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
        result.notes.extend(_ops.not_read_paths(session, missing))
        result.notes.extend(problems)

    return norows.explained(session, _simple_result("sticky-notes", STICKY_COLUMNS, rows), lambda: [
        Looked("StickyNotes.snt files", len(found), problems, missing=missing, places=opts.path or None)],
        beside=lambda: norows.elsewhere(session, opts, 'StickyNotes.snt files', STICKY_FILES, (key[0] for key in found)))
