"""Linux system analyses, moved from ops.py with no change of behaviour (the owner's lifecycle choice of 2026-12-19: ops.py split into a module per analysis, a group at a time): text-logs, logins, installs and persistence; systemd-journal was added here. ops re-exports their names."""

from __future__ import annotations

import re as _re

PRINTK_STAMP = _re.compile(r"^\[\s*\d{1,10}\.\d{1,9}\]")     # the kernel's own time since boot, as printk writes it

from .. import bounded
from .. import ops as _ops

from .. import cli
from .. import norows
from ..norows import Looked
from ..unread import failed_because, unread_because
from collections import Counter
import calendar
import collections
import datetime
import fnmatch
import io
import json
import types
import uuid
from ..ops import (COLLAPSE_NUMBER, INSTALLS_COLUMNS, INSTALL_FILES_COLUMNS, LOGIN_COLUMNS, LOGIN_DEFAULT, LOGIN_EVENTS, LOGIN_FOLDERS, MAX_FAILED_PAIRS, MAX_GREP, MAX_MIRC_SESSIONS, MIRC_TOP_SPEAKERS, PERSISTENCE_COLUMNS, Result, SYSTEMD_JOURNAL_COLUMNS, TEXT_LOG_COLUMNS, TEXT_LOG_FOLDERS, TEXT_LOG_NAMES, _csv_line, _jsonl, _ns_text, _simple_result)


INSTALLS_ELSEWHERE = "open the Data volume, or macOS as it boots"
INSTALL_PLACES = ("/Library/Receipts", "/private/var/db/receipts", "/Library/Apple/System/Library/Receipts")


def run_installs(session, opts, log) -> Result:
    """macOS install history (installs.py): each InstallHistory.plist entry and each package receipt, by time, each
    receipt named by the install it came with, and the packages of an install whose receipt is gone."""
    from .. import bom, files, installs

    index = session.index

    def live(path):
        return next((r for r in index.lookup_all(path, case_insensitive=session.case_insensitive)
                     if r["kind"] == "file" and not r["deleted"]), None)

    def read(row, limit) -> bytes:
        if (row["size"] or 0) > limit:
            raise ValueError(f"{row['size']} bytes, larger than {limit}")
        return b"".join(files.stream(session.volume, session.disk, row))

    notes, entries, receipts = [], [], []
    failed: set[str] = set()            # packages whose receipt is there and was not read
    strange, looked_at = [], 0          # property lists beside the receipts that are none; how many were read
    row = live(installs.HISTORY)
    if row is not None:
        try:
            entries = installs.history(read(row, installs.MAX_HISTORY))
        except Exception as exc:
            notes.append(f"{installs.HISTORY}: not read: {cli._printable(failed_because(exc))}")
    for folder in installs.RECEIPTS:
        found = index.lookup_all(folder, case_insensitive=session.case_insensitive)
        if not found or found[0]["kind"] != "dir":
            continue
        for r in index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND parent_path = ?",
                                  (found[0]["path"],)):
            if not r["name"].lower().endswith(".plist"):
                continue
            looked_at += 1
            notes_before = len(notes)
            try:
                got = installs.receipt(read(r, installs.MAX_RECEIPT))
            except Exception as exc:
                got = None
                notes.append(f"{cli._printable(r['path'])}: {cli._printable(unread_because(exc))}")
                failed.add(r["name"][:-len(".plist")])      # a receipt is named by its package
            if got is not None:
                receipts.append((got, r))
            elif len(notes) == notes_before:
                strange.append(f"{cli._printable(r['path'])}: no receipt in it")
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
            return row, f"{cli._printable(row['path'])}: not read: {cli._printable(failed_because(exc))}"

    patterns = getattr(opts, "files", None)
    if patterns:
        def entry(path):
            if path == "/":
                return {"kind": "dir", "size": None, "mtime": None, "link": None}
            return next((r for r in index.lookup_all(path, case_insensitive=session.case_insensitive)
                         if not r["deleted"]), None)

        return _install_files(session, receipts, patterns, bool(getattr(opts, "check", False)), bom_of, entry, log, notes)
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
            missing = [p for p in e["packages"] if p not in have | failed]
            unread_ones = [p for p in e["packages"] if p in failed - have]
            said = [f"no receipt on this volume for {', '.join(missing)} (removed, forgotten with pkgutil --forget, or on "
                    "another volume)"] if missing else []
            said += [f"the receipt of {', '.join(unread_ones)} is there and was not read"] if unread_ones else []
            out.append({"time": e["time"], "kind": "install", "name": e["name"], "version": e["version"],
                        "process": e["process"], "content_type": e["content_type"],
                        "packages": ", ".join(e["packages"]) or None, "package_file": None, "prefix": None,
                        "token": None, "paths": None, "path": installs.HISTORY,
                        "note": "; ".join(said) or None})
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
                              packages_without_receipt=len({p for e in entries for p in e["packages"]} - have - failed))
        result.notes.append("times are UTC; an install is an InstallHistory.plist entry (entries stay after a "
                            "package is removed); a receipt is a package pkgutil knows of, named by the install that "
                            "listed it nearest in time; paths: how many its bill of materials lists (--files lists "
                            "them)")
        if not entries and not receipts:
            result.notes.append("no install history or receipts found (open the Data volume, or macOS as it boots)")
        result.notes.extend(notes)

    return norows.explained(session, _simple_result("installs", INSTALLS_COLUMNS, rows), lambda: [
        Looked("install history and package receipts", (row is not None) + looked_at, notes + strange,
               hint=INSTALLS_ELSEWHERE, places=INSTALL_PLACES)])


def _install_files(session, receipts, patterns, check, bom_of, entry, log, unread) -> Result:
    """`installs --files`: each path the bills of materials of the matching packages list, compared with the volume:
    whether it is there, and how it differs (kind, size, modification time, link target; with `check`, a file's
    checksum, which reads it)."""
    import posixpath

    from .. import bom, files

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
                return [f"not read: {cli._printable(failed_because(exc))}"]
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

    return norows.explained(session, _simple_result("installs", INSTALL_FILES_COLUMNS, rows), lambda: [
        Looked("package receipts", len(receipts), [*unread, *(notes if chosen else ())],
               0 if chosen else len(receipts), hint=INSTALLS_ELSEWHERE, places=INSTALL_PLACES)])


def _windows_persistence(session, every: bool, others: list, log) -> Result:
    """What starts by itself on Windows (winpersist.py), for the machine and for each account. `others`: the systems that are not
    Windows, in folders of the same volume."""
    from .. import winpersist

    log("reading the registry hives, the Startup folders and the PowerShell profiles")
    found, told, on_request, disabled, not_whole, more = winpersist.find(session.volume, session.disk, session.index, every)

    def rows(result):
        kinds = Counter(row["kind"] for row in found)
        for row in found:
            row = {**row, "key_written": _ns_text(row.get("key_written"))}
            yield {**{c: None for c in PERSISTENCE_COLUMNS}, **{k: cli._printable(v) if isinstance(v, str) else v for k, v in row.items()}}
        result.summary.update(system="windows", rows=len(found), kinds=dict(sorted(kinds.items())),
                              not_there=sum(row.get("target_state") in ("not there", "deleted") for row in found),
                              left_out_on_request=on_request, left_out_disabled=disabled, not_read_here=winpersist.NOT_READ, not_whole=not_whole, more_hives=more)
        result.notes.append(
            "a Windows: what it starts by itself, for the machine and for each account. `schedule` says when, `target` which file it is, "
            "and `target_state` whether that file is on the volume. `key_written` is when anything in the registry key was last changed, not "
            "this value alone. windows_value marks a value that is as Windows sets it: that says nothing of the file it names")
        if on_request or disabled:
            result.notes.append(f"not listed: {on_request} services and drivers that start only when something asks for them, and {disabled} that "
                                "are disabled: --all lists them")
        result.notes.append(f"`tasks` lists the scheduled tasks. Not read here: {winpersist.NOT_READ}: that none is listed says nothing of them")
        if others:
            result.notes.append(f"{norows.said_below(others).replace('only, and', 'only for Linux and macOS, and', 1)}: not read")
        result.notes.extend(cli._printable(text) for text in told)

    return norows.explained(session, _simple_result("persistence", PERSISTENCE_COLUMNS, rows), lambda: [
        Looked("programs that Windows starts by itself", trouble=told.troubles(), aside=on_request + disabled)])


def _joined(readers: list) -> Result:
    """The rows of each system on a volume, as one result. `readers`: (the system's name, what gives its Result). One whose files
    cannot be read is said, and does not take the others' rows with it."""
    found, failed = [], []
    for name, read in readers:
        try:
            result = read()
            found.append((name, result, list(result.rows)))
        except Exception as exc:            # a crafted file can fail anywhere
            failed.append(f"{name}: not read: {failed_because(exc)}")
    every = [row for _, _, rows in found for row in rows]
    joined = _simple_result("persistence", PERSISTENCE_COLUMNS, lambda _: iter(every))
    for _, result, _ in reversed(found):
        joined.summary.update(result.summary)
    joined.summary.update(system=" and ".join(name.lower() for name, _ in readers), rows=len(every),
                          kinds=dict(sorted(Counter(row["kind"] for row in every).items())))
    if failed:
        joined.summary["systems_not_read"] = [text.split(":", 1)[0].lower() for text in failed]
    joined.summary.pop("no_rows", None)
    if not every:
        joined.summary["no_rows"] = "not read" if failed else min((result.summary["no_rows"] for _, result, _ in found), key=norows.NO_ROWS.index)
    joined.notes.extend(failed)
    joined.notes.extend(f"{name}: {note}" for name, result, _ in found for note in result.notes)
    return joined


def run_persistence(session, opts, log) -> Result:
    """What starts by itself: on Windows (winpersist.py), on Linux (linuxpersist.py), and on macOS (_mac_persistence).

    Each system that has files here is read. One that is found must not end the search: a folder that anybody can make would
    take the other systems' rows away (the commit security review of 2027-01-01)."""
    from .. import execution, linuxpersist

    index, every = session.index, bool(getattr(opts, "all", False))

    # a live folder, never a deleted one: a deleted /System/Library on a Linux root switched its rows off (the
    # adversarial review of 2026-11-12)
    mac_root = any(not row["deleted"] for path in ("/Library/LaunchDaemons", "/System/Library", "/private/var/db")
                   for row in index.lookup_all(path, case_insensitive=session.case_insensitive))
    below = norows.systems_below(index, mac_root)
    others = [b for b in below if b[0] != "Windows"]
    readers = []
    # Windows, at the root or in a folder (Windows.old, a collection's zip). Until 2027-01-01 nothing was read there
    if len(others) < len(below) or execution.user_hives(index)[0] or any(
            not row["deleted"] and row["kind"] == "dir" for folder in ("/Windows/System32/config", "/WINNT/System32/config")
            for row in index.lookup_all(folder, case_insensitive=True)):
        readers.append(("Windows", lambda: _windows_persistence(session, every, others, log)))
    told = bool(readers)            # that `others` are not read: once is enough
    # A Linux root: what it starts by itself, and who may log in without a password (the MCP server's round r1110c, item 3:
    # persistence was macOS only, and said nothing on Linux). A Mac's /etc is a link, and none of these files are in it
    found, notes, is_linux = linuxpersist.find(session.volume, session.disk, index, every)
    if is_linux:
        readers.append(("Linux", lambda: _linux_persistence(session, every, found, notes)))
    if not readers or mac_root or index.db.execute("SELECT 1 FROM entries WHERE deleted = 0 AND name COLLATE NOCASE = 'LaunchAgents' AND "
                                                   "path LIKE '/Users/%/Library/LaunchAgents' LIMIT 1").fetchone():
        readers.append(("macOS", lambda: _mac_persistence(session, every, mac_root, [] if told else others, log)))
    return readers[0][1]() if len(readers) == 1 else _joined(readers)


def _linux_persistence(session, every: bool, found: list, linux_notes) -> Result:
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
            "library, SSH authorized key, setuid or setgid file, program with file capabilities and web script (the web "
            "roots' most recently changed scripts, where a web shell lands); schedule is a cron job's time fields, a unit's WantedBy, a "
            "script's runlevels, or an authorized key's options; disabled says whether a unit or script "
            "is enabled; created, modified and changed (the inode's change time, which a copy or touch does "
            "not keep as modified) are the file's own times (UTC): look first at entries written at the time "
            "of an intrusion. Persistence through accounts (a user added, a shell changed from nologin, a "
            "sudoers or group grant) is not listed here: `accounts` reads it, beside what the passwd-, "
            "shadow- and group- backups held before the last change to them"
            + ("" if every else "; --all adds the packages' units in /lib/systemd/system and "
                                "/usr/lib/systemd/system"))
        result.notes.extend(cli._printable(n) for n in linux_notes)
    return norows.explained(session, _simple_result("persistence", PERSISTENCE_COLUMNS, linux_rows), lambda: [
        Looked("jobs, units, scripts and keys a Linux system starts or lets in by", trouble=linux_notes.troubles())])


def _mac_persistence(session, every: bool, mac_root: bool, below: list, log) -> Result:
    """macOS persistence (persistence.py): launchd jobs joined to launchd's overrides and to Background Task
    Management's records of them; BTM records with no plist here (login items, apps, removed jobs); overrides of
    jobs not listed; login and logout hooks. `below`: the systems in folders of the volume, which are not read."""
    from .. import files, macsched, persistence as P, tcc

    index = session.index
    notes: list = []

    def live(path):
        return next((r for r in index.lookup_all(path, case_insensitive=session.case_insensitive)
                     if not r["deleted"]), None)

    # in a folder, as in a collection's zip: nothing was looked at there, and the answer was "none found" (2027-01-01)
    not_looked = []
    if below:
        not_looked.append(("not read", f"{norows.said_below(below)}: what starts by itself there was not looked for"))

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
                told(row, f"not read: {failed_because(exc)}")
                continue
            record, p = tcc.user_record(raw), P.load_plist(raw)
            if record:
                users[record[0]] = record[1]
                guid = p.get("generateduid") if isinstance(p, dict) else None
                if isinstance(guid, list) and guid and isinstance(guid[0], str):
                    guids[guid[0].upper()] = record[1]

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
            told(row, f"not read: {failed_because(exc)}")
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
            told(row, f"not read: {failed_because(exc)}")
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
                job, note = None, f"not read: {failed_because(exc)}"
            if job and job["label"]:
                labels.add(job["label"])
            key = row["path"].lower() if session.case_insensitive else row["path"]
            matched = by_path.get(key) or [(None, None)]
            for owner, r in matched:
                if r is not None:
                    used.add(id(r))
                counts[kind] += 1
                yield {**{c: None for c in PERSISTENCE_COLUMNS}, "kind": kind, "scope": scope, "user": user, "label": job and job["label"],
                       "program": (job and job["program"]) or (r and r["executable"]),
                       "run_at_load": job and job["run_at_load"], "keep_alive": job and _cell_text(job["keep_alive"]),
                       "schedule": job and job["schedule"], "disabled": disabled_text(kind, scope, user, job),
                       **btm_columns(owner, r), "path": row["path"], "created": _ns_text(row["btime"]),
                       "modified": _ns_text(row["mtime"]), "changed": _ns_text(row["ctime"]), "note": note}
        system_in_view = live("/System/Library/CoreServices/SystemVersion.plist") is not None
        for owner, r in btm:
            if id(r) in used:
                continue
            gone = bool(r["path"]) and (system_in_view or not r["path"].startswith("/System/")) and \
                live(r["path"]) is None
            if r["path"] and r["path"].startswith("/System/Library/Launch") and not every and not gone:
                apples[0] += 1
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
                           "modified": _ns_text(hooks["mtime"]), "changed": _ns_text(hooks["ctime"])}
            except Exception as exc:
                told(hooks, f"not read: {failed_because(exc)}")
        # cron, at and periodic (macsched.py: the TODO's "not yet" since persistence was added, 2026-10-31)
        scheduled, scheduled_notes = macsched.find(session.volume, session.disk, index, session.case_insensitive,
                                                   users, system_overrides, btm_cron)
        for row in scheduled:
            counts[row["kind"]] += 1
            yield {**{c: None for c in PERSISTENCE_COLUMNS}, **row}
        result.summary.update(jobs=len(jobs), background_items=len(btm), developer_records=developers,
                              apple_jobs_not_listed=skipped,
                              **{k.replace(" ", "_"): v for k, v in sorted(counts.items())})
        if counts:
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
        if not jobs and not btm and not scheduled and mac_root:
            result.notes.append("no launchd jobs, background items, cron jobs or at jobs found (open the Data volume, "
                                "or macOS as it boots)")
        if counts:                      # with no row, it is the reason why there is none
            result.notes.extend(words for _, words in not_looked)
        result.notes.extend(notes)
        result.notes.extend(cli._printable(n) for n in scheduled_notes)
        trouble.extend([*notes, *(cli._printable(n) for n in scheduled_notes.troubles())])

    apples = [0]                # Background Task Management's records of Apple's own jobs, not listed
    trouble: list[str] = []

    def printable(result):
        for row in rows(result):
            yield {k: cli._printable(v) if isinstance(v, str) else v for k, v in row.items()}

    return norows.explained(session, _simple_result("persistence", PERSISTENCE_COLUMNS, printable), lambda: [] if below and not mac_root else [
        Looked("launchd jobs, background items, cron, at and periodic jobs", trouble=trouble, aside=skipped + apples[0],
               asked="Apple's own jobs are listed with --all", hint="macOS keeps them on its Data volume") if mac_root else
        Looked("what starts by itself on Windows, Linux or macOS", trouble=trouble,
               hint="no folder of Windows, Linux or macOS is at the root of this volume; of macOS, the system's own volume has none of them: open its Data volume")],
        said=not_looked)


def _cell_text(value):
    return None if value is None else str(value).lower() if isinstance(value, bool) else value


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


def _mirc_log(path: str) -> bool:
    """A file mIRC logs to: a .log in a folder named logs under one named mIRC (any case)."""
    parts = path.lower().split("/")
    return len(parts) >= 3 and parts[-1].endswith(".log") and parts[-2] == "logs" and parts[-3] == "mirc"


def run_text_logs(session, opts, log) -> Result:
    """Linux text logs (textlogs.py): syslog-style files and Apache's access and error logs, one row per line, with
    its time in UTC: a syslog line's year from the boots wtmp records (or the file's last-write time) and its zone the
    volume's."""
    import re as _re
    import zoneinfo

    from .. import accountlog, files, textlogs, timezone

    index = session.index
    after, before = cli._when(getattr(opts, "after", None)), cli._when(getattr(opts, "before", None))
    pattern = getattr(opts, "grep", None)
    no_kernel = bool(getattr(opts, "no_kernel", False))
    wanted = getattr(opts, "address", None)
    try:
        wanted, names_it = textlogs.address_matcher(wanted) if wanted is not None else (None, None)
    except ValueError as exc:
        raise SystemExit(f"--address: {exc}")
    if pattern and len(pattern) > MAX_GREP:
        raise SystemExit(f"--grep: at most {MAX_GREP} characters")
    try:
        grep = session.matcher(_re.compile(pattern, _re.IGNORECASE)) if pattern else None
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
            if entry["kind"] not in ("dir", "file") or entry["kind"] == "file" and entry["deleted"]:
                missing.append(path)
                continue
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
            if mirc_found >= _ops.MAX_MIRC_LOGS:
                mirc_capped[0] = True
                break
            mirc_found += 1
            found.setdefault(row["path"], row)
    notes_set: set = set()
    zone_name, zone_unknown = None, "unknown"
    try:
        finding = timezone.unix(session.volume, session.disk, index)
        zone_name = finding.get("name") if finding else None
        zone = zoneinfo.ZoneInfo(zone_name) if zone_name else None
    except Exception as exc:
        zone, zone_unknown = None, unread_because(exc, zone_unknown)
    problems, unread_logs, said_logins = [], [], []
    boots = accountlog.boots_local(session.volume, session.disk, index, zone, problems)
    log(f"reading {len(found)} text log(s); time zone {zone_name or zone_unknown}; {len(boots)} boot(s) in wtmp")
    counts = {"files": len(found), "lines": 0, "shown": 0, "without_time": 0, "continued": 0}
    no_time = [0]                   # as asked for, but for --after and --before: no time is known for them
    record_zone = [...]

    def mirc_utc(lines):
        """mIRC's times are the Windows machine's local clock: put on UTC with the volume's zone of record (its
        registry's, or the examiner's), which a Linux zone (above) is not for a Windows volume."""
        from .. import zoneofrecord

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
                unread_logs.append(f"{cli._printable(path)}: {row['size']} bytes, larger than {textlogs.MAX_FILE}")
                problems.append(unread_logs[-1])
                continue
            try:
                data = textlogs.decompress(b"".join(files.stream(session.volume, session.disk, row)), row["name"])
            except Exception as exc:
                unread_logs.append(f"{cli._printable(path)}: not read: {cli._printable(failed_because(exc))}")
                problems.append(unread_logs[-1])
                continue
            cut: list[str] = []
            lines = textlogs.parse(data.decode("utf-8", "replace"), cut)
            if cut:
                unread_logs.append(f"{cli._printable(path)}: not read whole: {'; '.join(cut)}")
                problems.append(unread_logs[-1])
            mtime = row["mtime"]
            mtime_local, basis = None, "the file's last-write time"

            def local_of(ns, what):
                """A file's time on the volume's clock, or None where the evidence's value is out of range: said, never
                an end to the run (the commit security review of 5dfae38a: a forged creation time raised out of it)."""
                from ..bounded import local_time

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
                how = names_it((ln.fields or {}).get("address"), ln.text) if names_it else None
                if names_it and how is None:
                    continue
                if grep is not None and not grep.search(ln.text):
                    continue
                if (after is not None or before is not None) and ln.time_ns is None:
                    no_time[0] += 1
                    continue
                if after is not None and ln.time_ns < after or before is not None and ln.time_ns >= before:
                    continue
                # the kernel's own lines (a boot's hundreds of hardware lines) left out when asked, and counted, never
                # dropped unsaid (the MCP server's round r1224). Only by their shape: any program can write a line
                # tagged "kernel" (logger -t kernel), so the tag alone never hides one (the commit security review of
                # 94516e98). A line the kernel writes has no pid and starts with its printk stamp ("[    0.120000]");
                # one tagged "kernel" without that shape is kept, and flagged
                kernel_note = None
                if no_kernel and (ln.fields or {}).get("program") == "kernel":
                    if not (ln.fields or {}).get("pid") and PRINTK_STAMP.match((ln.fields or {}).get("message") or ""):
                        counts["kernel_left_out"] = counts.get("kernel_left_out", 0) + 1
                        continue
                    counts["kernel_tagged_kept"] = counts.get("kernel_tagged_kept", 0) + 1
                    kernel_note = ("tagged kernel but not shaped as the kernel's own line (a pid, or no printk "
                                   "stamp): kept, as any program can write that tag")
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
                           _continuation_note(ln) if ln.kind == "continuation" else None, ln.note, kernel_note,
                           f"names {wanted} in its text, not as its remote host" if how == "text" else None])) or None}
        result.summary.update(counts, problems=len(problems))
        norows.no_time(result, no_time[0], "line(s)")
        if counts.get("kernel_left_out") or counts.get("kernel_tagged_kept"):
            result.notes.append(
                f"--no-kernel: {counts.get('kernel_left_out', 0)} line(s) left out as the kernel's own (tagged kernel, "
                f"no pid, a printk stamp); {counts.get('kernel_tagged_kept', 0)} tagged kernel without that shape kept "
                f"and flagged. The tag and the stamp are text any program can write: a line forged in the kernel's "
                f"exact shape is left out too, so run without --no-kernel for the whole log")
        by_log: dict = {}
        if sessions:
            by_log = {}                 # file -> every nick seen speaking in it, with its lines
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
                            f"in the volume's zone, {zone_name or zone_unknown}); year_from says what the year rests on")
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
            identities, settings = [], 0        # every mirc.ini met, one not read or empty too
            for row in index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND "
                                        "name = 'mirc.ini' COLLATE NOCASE ORDER BY path LIMIT 20"):
                settings += 1
                try:
                    ident = textlogs.mirc_ini(_ops._read_capped(session, row, textlogs.MAX_MIRC_INI).decode("cp1252",
                                                                                                       "replace"))
                except Exception as exc:
                    problems.append(f"{cli._printable(row['path'])}: not read: {cli._printable(failed_because(exc))}")
                    continue
                if ident:
                    identities.append({"client": "mIRC", "file": row["path"], **ident})
            result.summary["chat_identities"] = identities
            for ident in identities:
                # the nicks its logs show, beside the one it is set to (the MCP server's round r1224: "Mr" set, while
                # mrevilrulez and mrevil speak, was read from another part of the summary)
                ident["nicks_in_logs"], more = textlogs.nicks_in_logs(
                    ident, ident["file"].rsplit("/", 1)[0], by_log, settings == 1, MIRC_TOP_SPEAKERS)
                result.notes.append(
                    f"mIRC set up in {cli._printable(ident['file'])}: nick {cli._printable(ident.get('nick') or '-')}"
                    f", alternate {cli._printable(ident.get('alternate_nick') or '-')}, full name "
                    f"{cli._printable(ident.get('full_name') or '-')}, email {cli._printable(ident.get('email') or '-')}"
                    f", server {cli._printable(ident.get('server') or ident.get('server_line') or '-')}"
                    + (f" ({cli._printable(ident['network'])})" if ident.get("network") else "")
                    + "; likely its user's in its logs: " + (", ".join(
                        f"{cli._printable(n['nick'])} ({n['lines']} line(s); {cli._printable(n['why'])})"
                        for n in ident["nicks_in_logs"]) + (f" and {more} more" if more else "")
                        or "none told by its settings or by speaking in two logs (mirc_nicks_by_log lists every one)")
                    + " (summary.chat_identities; mIRC's logs never say which nick is its user's)")
        if mirc_capped[0]:
            result.notes.append(f"mIRC logs: the first {_ops.MAX_MIRC_LOGS} found were read and the rest were not: give a "
                                f"mIRC/logs folder as PATH to read its logs")
        result.notes.extend(sorted(notes_set))
        result.notes.extend(_ops.not_read_paths(session, missing))
        result.notes.extend(problems)

    if wanted is not None and (getattr(opts, "collapse", False) or getattr(opts, "group", False)):
        raise SystemExit("--address gives every line in time order: not with --collapse or --group")
    if getattr(opts, "collapse", False) and getattr(opts, "group", False):
        raise SystemExit("give --collapse (runs of lines one after another) or --group (alike lines anywhere in a "
                         "file), not both")
    if wanted is not None:
        rows = _one_address(rows, session, wanted, names_it, (after, before, grep), bool(getattr(opts, "path", None)), log,
                            said_logins)
    result = _simple_result("text-logs", TEXT_LOG_COLUMNS,
                            _collapsed(rows) if getattr(opts, "collapse", False) else
                            _grouped(rows) if getattr(opts, "group", False) else rows)

    def looked():
        more = [f"more than {_ops.MAX_MIRC_LOGS} mIRC logs: the rest were not read"] if mirc_capped[0] else []
        return [Looked("text log(s)", len(found), unread_logs + more, passed=counts["lines"],
                       asked="--grep, --after, --before, --address or --no-kernel", missing=missing,
                       places=norows.asked_places(getattr(opts, "path", None)),
                       hint="live files with a log's name" + ("" if getattr(opts, "path", None) else
                                                              ", in the usual folders: name a file or a folder for others"))]
    return norows.explained(session, result, looked, said_logins)


def _one_address(rows, session, wanted: str, names_it, kept_by: tuple, paths_given: bool, log, said: list):
    """text-logs --address: the text logs' lines naming one address and the login records (wtmp, btmp, utmp, lastlog,
    lastlog2) from it, as one list in time order, and summary.address. `said` is given why no login record is shown (the MCP server's round r1224: one attacker's
    events took three jobs and a merge by hand)."""
    after, before, grep = kept_by
    untimed = [0]

    def real(when):
        """A time as printed, or None where the evidence's value is past what a clock can show: a crafted login record
        is still a row, and never ends the run (the commit security review of 587a3326)."""
        return when if when and when[0].isdigit() else None

    def logins(result):
        told = _ops.run_logins(session, types.SimpleNamespace(path=None, remote=False), log)
        read = shown = 0
        for r in told.rows:
            read += 1
            if names_it(r["host"], "") is None and names_it(r["address"], "") is None:
                continue
            message = f"{r['event'] or r['type']}: user {r['user'] or '?'} on {r['line'] or '?'}"
            if grep is not None and not grep.search(message):
                continue
            if after is not None or before is not None:
                try:
                    ns = cli._when(real(r["time"]))
                except SystemExit:
                    ns = None
                if ns is None:
                    untimed[0] += 1
                    continue
                if after is not None and ns < after or before is not None and ns >= before:
                    continue
            row = dict.fromkeys(TEXT_LOG_COLUMNS)
            row.update(file=r["file"], line=r["record"], time=r["time"], time_from="this line" if r["time"] else None,
                       year_from="the record's own time" if r["time"] else None, kind="login-record", pid=r["pid"],
                       address=r["address"] or r["host"], user=r["user"], message=message, note=r["note"])
            shown += 1
            yield row
        if not shown:
            said.extend(norows.of_result("login records", told) or
                        [("left out", f"login records: {read} read, none of them what was asked for")])
        failed = told.summary.get("problems") or 0
        result.notes.extend(told.notes[-failed:] if failed else [])

    def wrapped(result):
        files_seen: dict = {}           # file -> [rows, events, first, last]
        users: collections.Counter = collections.Counter()
        text_only = [0]

        def counted():
            for row in rows(result):
                yield row
            if not paths_given:
                yield from logins(result)

        def tallied():
            for row in counted():
                n = row["repeated"] or 1
                got = files_seen.setdefault(row["file"], [0, 0, None, None])
                got[0] += 1
                got[1] += n
                if real(row["time"]):
                    got[2] = min(filter(None, (got[2], row["time"])))
                    got[3] = max(filter(None, (got[3], row["time"])))
                if "in its text, not as its remote host" in (row["note"] or ""):
                    text_only[0] += 1           # its user is not known to have come from the address
                elif row["user"] and (len(users) < MAX_FAILED_PAIRS or row["user"] in users):
                    users[row["user"]] += n
                yield row

        def in_order(held):
            return sorted(held, key=lambda r: (real(r["time"]) or r["time_after"] or "~", r["file"], r["line"]))

        held, past, size = [], 0, 0
        for row in tallied():
            if held is None:
                past += 1
                yield row
                continue
            held.append(row)
            size += sum(len(v) for v in row.values() if isinstance(v, str))
            if len(held) >= _ops.MAX_ADDRESS_ROWS or size >= _ops.MAX_ADDRESS_CHARS:
                yield from in_order(held)
                held = None
        yield from in_order(held or [])
        times = [t for got in files_seen.values() for t in got[2:] if t]
        result.summary["address"] = {
            "address": wanted, "rows": sum(g[0] for g in files_seen.values()),
            "first": min(times, default=None), "last": max(times, default=None),
            "text_only": text_only[0],
            "by_file": [{"file": path, "rows": g[0], "events": g[1], "first": g[2], "last": g[3]}
                        for path, g in sorted(files_seen.items())],
            "users": [{"user": u, "events": n} for u, n in users.most_common(50)]}
        said = [f"--address {cli._printable(wanted)}: " + ("; ".join(
            f"{cli._printable(path)} {g[1]} event(s) in {g[0]} row(s), {g[2] or 'no time'} to {g[3] or 'no time'}"
            for path, g in sorted(files_seen.items())) or "in none of the logs read")
            + ", in time order (summary.address). Files overlap: sshd's failed login is a line of auth.log and a record "
              "of btmp, so never add their counts together. A logout record names no address, so none is here (logins "
              "lists them)"]
        if paths_given:
            said.append("--address: only the PATHs given were read, not the login records (wtmp, btmp): give no PATH "
                        "for both")
        if text_only[0]:
            said.append(f"--address: {text_only[0]} row(s) only name it in their text (each one's note says so): what "
                        f"they say of it is to be read, not that it connected")
        if past:
            result.summary["address"]["past_cap"] = past
            said.append(f"--address: past the first {sum(g[0] for g in files_seen.values()) - past} rows (as many as are "
                        f"held back to sort), {past} more are given as they come, not in time order")
        if untimed[0]:
            said.append(f"--address: {untimed[0]} login record(s) from it with no time, or one no clock can show, are "
                        f"left out by --after or --before: run without them to see those")
        result.notes[:0] = said
    return wrapped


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
            if not state["full"] and held is None and state["held"] >= _ops.MAX_TEXT_GROUPS:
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
                if len(held["pids"]) < _ops.MAX_COLLAPSED_PORTS + 1:
                    held["pids"].add(row["pid"])
                elif row["pid"] not in held["pids"]:
                    held["pids_more"] = True
            for port in COLLAPSE_NUMBER.findall(message):     # distinct ports, capped by their count, the rest counted
                if port in held["ports"]:
                    continue
                if len(held["ports"]) < _ops.MAX_COLLAPSED_PORTS:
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
            result.notes.append(f"--group: {past[0]} line(s) given as they are, past the first {_ops.MAX_TEXT_GROUPS} rows "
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

    from ..textlogs import REPEATED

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
                                                       f"the ports, in order: {', '.join(distinct[:_ops.MAX_COLLAPSED_PORTS])}"
                                                       + (f" and {len(distinct) - _ops.MAX_COLLAPSED_PORTS} more"
                                                          if len(distinct) > _ops.MAX_COLLAPSED_PORTS else "")]))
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

    from .. import files, linuxlogs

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
                missing.append(path)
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
            from .. import linuxusers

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
                problems.append(f"{cli._printable(path)}: not read: {cli._printable(failed_because(exc))}")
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
            for t in told:          # which record size a file has is no problem of it
                (result.notes if t.endswith(linuxlogs.WIDE_RECORDS) else problems).append(
                    f"{cli._printable(path)}: {cli._printable(t)}")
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
        result.notes.extend(_ops.not_read_paths(session, missing))
        result.notes.extend(problems)

    def as_csv(rows, _summary):
        yield _csv_line(LOGIN_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in LOGIN_COLUMNS])

    result = Result("logins", [(c, c.replace("_", " ")) for c in LOGIN_COLUMNS], [], {})
    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return norows.explained(session, result, lambda: [
        Looked("login record files (utmp, wtmp, btmp, lastlog, lastlog2)", len(found), problems,
               passed=counts.get("local_left_out", 0), asked="--remote: records with a remote host or address", missing=missing,
               places=opts.path or (*LOGIN_FOLDERS, *(p.rsplit("/", 1)[0] for p in LOGIN_DEFAULT)))])


def run_systemd_journal(session, opts, log) -> Result:
    """systemd's journal files (systemdjournal.py): one row per entry, file by file, each file's entries as journald
    listed them and then those no list leads to."""
    from .. import files, systemdjournal

    index = session.index
    after, before = cli._when(getattr(opts, "after", None)), cli._when(getattr(opts, "before", None))
    pattern = getattr(opts, "grep", None)
    if pattern and len(pattern) > MAX_GREP:
        raise SystemExit(f"--grep: at most {MAX_GREP} characters")
    try:
        grep = session.matcher(_re.compile(pattern, _re.IGNORECASE)) if pattern else None
    except _re.error as exc:
        raise SystemExit(f"--grep: {exc}")
    limit = getattr(opts, "limit", None)
    if limit is not None and limit < 1:
        raise SystemExit("--limit: a number of entries, 1 or more")
    # a name with no type is a service's, as journalctl -u takes it
    units = [bounded.wildcard(u if "." in u or "*" in u or "?" in u else u + ".service")
             for u in getattr(opts, "units", None) or []]
    every = bool(getattr(opts, "fields", False))
    chosen, missing = _ops._artifact_files(session, opts, _ops.SYSTEMD_JOURNAL_FILES,
                                           lambda name: name.endswith((".journal", ".journal~")))
    deleted = sum(1 for _, gone in chosen if gone)
    found = {path: row for (path, gone), row in chosen.items() if not gone}
    log(f"reading {len(found)} systemd journal file(s)")

    def text(value):
        return value.decode("utf-8", "backslashreplace") if value is not None else None

    def number(value):
        """A field journald writes as a number, as one; anything else as the text it is."""
        shown = text(value)
        return int(shown) if shown and len(shown) <= 20 and shown.isascii() and shown.isdigit() else shown

    def rows(result):
        counts = {"files": len(found), "entries": 0, "shown": 0, "unlisted": 0, "entries_with_problems": 0}
        told, problems, open_notes = bounded.Capped(_ops.MAX_JOURNAL_FILES_TOLD), [], []
        stopped, unsure = False, 0
        for path, row in sorted(found.items()):
            if stopped:
                break
            fh, seen, first, last = None, 0, None, None
            shown_path = cli._printable(path)
            try:
                files.prefetch_entries(session.volume, session.disk, [row])
                fh = files.open_entry(session.volume, row)[0]
                journal = systemdjournal.JournalFile(fh, row["size"] or 0)
                for entry in journal.entries():
                    seen += 1
                    counts["entries"] += 1
                    counts["unlisted"] += not entry.listed
                    ns = entry.realtime * 1000
                    first = ns if first is None else min(first, ns)
                    last = ns if last is None else max(last, ns)
                    if after is not None and ns < after or before is not None and ns >= before:
                        continue
                    pairs = journal.fields(entry)
                    counts["entries_with_problems"] += bool(entry.problems)
                    values: dict = {}
                    for name, value in pairs:
                        values.setdefault(name, []).append(value)

                    def one(*names):
                        return next((values[n][0] for n in names if n in values), None)

                    message = text(one("MESSAGE"))
                    if units and not any(u.fullmatch(text(v)) for name in _ops.SYSTEMD_UNIT_FIELDS
                                         for v in values.get(name, ()) for u in units) \
                            or grep is not None and not grep.search(message or ""):
                        unsure += bool(entry.problems)
                        continue
                    if limit is not None and counts["shown"] >= limit:
                        stopped = True
                        break
                    counts["shown"] += 1
                    priority = number(one("PRIORITY"))
                    source = number(one("_SOURCE_REALTIME_TIMESTAMP"))
                    notes = [] if entry.listed else [
                        "in the file, but no list of its entries leads here (not linked yet when writing stopped, or the "
                        "list is damaged)"]
                    if len(values.get("MESSAGE", ())) > 1:
                        notes.append(f"{len(values['MESSAGE'])} MESSAGE fields: the first shown (--fields gives all)")
                    yield {"file": path, "offset": entry.offset, "sequence": entry.sequence,
                           "time": cli._time_full(ns),
                           "monotonic": f"{entry.monotonic // 1_000_000}.{entry.monotonic % 1_000_000:06d}",
                           "boot_id": entry.boot_id,
                           "source_time": cli._time_full(source * 1000) if isinstance(source, int) else None,
                           "host": text(one("_HOSTNAME")), "unit": text(one("_SYSTEMD_UNIT")),
                           "user_unit": text(one("_SYSTEMD_USER_UNIT")),
                           "about_unit": text(one(*_ops.SYSTEMD_ABOUT_UNIT)),
                           "transport": text(one("_TRANSPORT")), "identifier": text(one("SYSLOG_IDENTIFIER")),
                           "command": text(one("_COMM")), "pid": number(one("_PID")), "uid": number(one("_UID")),
                           "priority": priority,
                           "level": _ops.SYSLOG_LEVELS[priority] if isinstance(priority, int) and priority < 8 else None,
                           "message": message, "listed": entry.listed,
                           "fields": json.dumps({n: text(v[0]) if len(v) == 1 else [text(x) for x in v]
                                                 for n, v in values.items()}) if every else None,
                           "note": "; ".join(notes + entry.problems) or None}
                state = journal.state
                notes, unclosed = list(journal.notes), []
                if stopped:
                    notes.append("not read to its end: --limit")
                if state != "offline" and state != "archived":      # said, and no problem: any running system's
                    unclosed.append(f"its state is {state}: not closed (the system stopped, or this copy was taken, while "
                                 f"journald had it open), so its last entries may be missing")
                told.add({"file": path, "state": state, "flags": journal.flags, "file_id": journal.file_id,
                          "machine_id": journal.machine_id, "sequence_id": journal.sequence_id, "entries": seen,
                          "header_entries": journal.n_entries,
                          "first": cli._time_full(first) if first is not None else None,
                          "last": cli._time_full(last) if last is not None else None, "notes": notes + unclosed})
                problems.extend(f"{shown_path}: {n}" for n in notes)
                open_notes.extend(f"{shown_path}: {n}" for n in unclosed)
            except Exception as exc:
                problems.append(f"{shown_path}: not read" + (f" past {seen} entr(ies)" if seen else "")
                                + f": {cli._printable(failed_because(exc))}")
            finally:
                if fh is not None and getattr(session.volume, "fs_type", None) == "archive":
                    fh.close()
        result.summary.update(counts, problems=len(problems), journal_files=list(told))
        result.notes.extend(open_notes)
        result.notes.append(
            f"{counts['files']} systemd journal file(s), {counts['entries']} entr(ies) read, {counts['shown']} shown; "
            f"time is UTC by the system's clock when journald received the entry, monotonic the seconds since that "
            f"boot (boot_id) started, which a change of the clock does not move; file by file, so not one list in time "
            f"order; unit, user_unit, command, pid, uid, host and transport are journald's own record of the sender, "
            f"message, identifier, priority and about_unit what the sender wrote (any program can write any of those). "
            f"The entries' hashes and a sealed journal's seals are not checked (journalctl --verify does)")
        if stopped:
            result.notes.append(f"--limit: stopped at {limit} entr(ies); more match, and the rest was not read")
        if counts["unlisted"]:
            result.notes.append(f"{counts['unlisted']} entr(ies) that no list in their file leads to (listed false): "
                                f"journalctl does not show them; that is all that is known of why")
        if unsure:
            result.notes.append(f"{unsure} entr(ies) left out by --unit or --grep have a field that could not be read, "
                                f"which might have matched: run without them to see these")
        if deleted:
            result.notes.append(f"{deleted} deleted journal file(s) not read: only live ones are")
        if told.dropped:
            result.notes.append(f"summary.journal_files: the first {told.limit} files, and {told.dropped} more not in it")
        result.notes.extend(_ops.not_read_paths(session, missing))
        result.notes.extend(problems)
        trouble.extend(problems)
        if unsure:
            trouble.append(f"{unsure} entr(ies) have a field that could not be read, which might have matched")

    trouble: list[str] = []
    result = _simple_result("systemd-journal", SYSTEMD_JOURNAL_COLUMNS, rows)
    return norows.explained(session, result, lambda: [
        Looked("systemd journal file(s)", len(found), trouble, passed=result.summary["entries"], aside=deleted,
               asked="live files, with --unit, --grep, --after and --before", missing=missing,
               places=norows.asked_places(getattr(opts, "path", None)))])
