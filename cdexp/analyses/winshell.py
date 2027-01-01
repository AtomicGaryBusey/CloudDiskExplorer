"""Windows shell-artifact analyses, moved from ops.py with no change of behaviour (the owner's lifecycle choice of 2026-12-19: ops.py split into a module per analysis, a group at a time): lnk, jumplists, shellbags and recent. ops re-exports their names."""

from __future__ import annotations

from .. import ops as _ops
from ..unread import failed_because

from .. import cli
from .. import norows
from ..norows import Looked
from .. import registry
from collections import Counter
import json
from ..ops import (CORRECTED_COLUMNS, JUMPLIST_COLUMNS, LINK_COLUMNS, LNK_ANYWHERE, LNK_COLUMNS, LNK_FOLDERS_SHOWN, RECENT_COLUMNS, Result, SHELLBAG_COLUMNS, _ns_text, _simple_result)


def run_recent(session, opts, log) -> Result:
    """macOS recent items (recent.py): each user's shared file lists (Recent Items, each app's Open Recent, the
    Finder sidebar and tags) and the Finder's recent folders, each item's bookmark read without resolving it."""
    from .. import files, recent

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
    notes: list = []

    def rows(result):
        counts: Counter = Counter()
        for user, name, row in sources:
            try:
                if (row["size"] or 0) > recent.MAX_LIST:
                    raise ValueError(f"{row['size']} bytes, larger than {recent.MAX_LIST}")
                raw = b"".join(files.stream(session.volume, session.disk, row))
                items = recent.shared_list(raw) if name is not None else recent.finder(raw)
            except Exception as exc:
                notes.append(f"{cli._printable(row['path'])}: not read: {cli._printable(failed_because(exc))}")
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

    return norows.explained(session, _simple_result("recent", RECENT_COLUMNS, rows), lambda: [
        Looked("macOS recent item lists", len(sources), notes, places=["/Users", "/private/var/root"],
               hint="open the Data volume, or macOS as it boots")])


def _link_row(link) -> dict:
    if link is None:
        return {c: None for c in LINK_COLUMNS}
    return {"target_path": link.target_path, "arguments": link.arguments, "working_dir": link.working_dir,
            "target_created": _ns_text(link.target_created), "target_modified": _ns_text(link.target_modified),
            "target_accessed": _ns_text(link.target_accessed), "target_size": link.target_size,
            "drive_type": link.drive_type, "volume_serial": link.volume_serial, "volume_label": link.volume_label,
            "network_share": link.network_share, "machine_id": link.machine_id, "droid_mac": link.droid_mac,
            "description": link.description, "relative_path": link.relative_path, "id_list_path": link.id_list_path}


def _what_the_bytes_are(data: bytes, deleted: bool) -> str:
    """What a file that is not what its name says holds instead, for a note: empty, all zeros, a known type, or
    its first bytes; and for a deleted file, that its space may have been used again (the MCP server's eval round
    r1205: "not a shortcut", with no type, left the agent to infer that the deleted file had been overwritten)."""
    from .. import filetype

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
                from .. import volmeta
                own[0] = (volmeta.read(session.volume).get("fields") or {}).get("serial")
            except Exception:
                pass
            try:
                from .. import winsys
                for finding in winsys.find_usb(session.volume, session.disk, session.index):
                    devices = {d["key"]: d for d in finding.get("devices") or ()}
                    for v in finding.get("volume_names") or ():
                        if v.get("volume_serial"):
                            usb_volumes.setdefault(v["volume_serial"], []).append((v, devices))
                    for p in finding.get("portable_devices") or ():
                        if p.get("kind") == "volume" and p.get("friendly_name") and p.get("device_serial"):
                            by_label.setdefault(p["friendly_name"], set()).add(p["device_serial"])
            except Exception as exc:
                problems.append(f"usb_volume: the registry's USB records were not read: {failed_because(exc)}")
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
            device = devices.get(v.get("device_key"))
            if v.get("device_serial"):
                name = device and (device.get("friendly_name") or " ".join(
                    x for x in (device.get("vendor"), device.get("product")) if x))
                text += f"; device {v['device_serial']}" + (f" ({name})" if name else "")
                if v.get("device_candidates"):
                    text += (f" ({len(v['device_candidates']) + (v.get('device_candidates_more') or 0)} listed device(s) have this serial: which it was is not "
                             f"known)")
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


def _moved_desktops(session) -> list[str]:
    """Notes: the accounts whose Desktop is at a place that run_lnk's default does not read, and those of which that is not known."""
    from .. import execution, shortcuts, timezone

    hives, more = execution.user_hives(session.index)
    notes, unread = [], []
    for row in hives:
        if not shortcuts.USER_HIVES.match(row["path"]):       # a copy in some folder says nothing of the account
            continue
        user = shortcuts.user_of(row["path"])
        try:
            hive, _, _ = timezone.load_hive(session.volume, session.disk, session.index, row)
            place = shortcuts.moved_desktop(hive, row["path"])
        except Exception:           # a crafted hive can fail anywhere in the parser
            unread.append(user)
            continue
        if place:
            notes.append(f"not read: the Desktop of {cli._printable(user)}, which its registry says is at {cli._printable(place[:1000])}: give that "
                         "folder as PATH if it is on this volume")
    if unread:
        notes.append(f"whether the Desktop of {len(unread)} account(s) was moved is not known ({cli._printable(', '.join(unread[:5]))}): NTUSER.DAT was not read")
    if more:
        notes.append("more NTUSER.DAT files than are read: whether the Desktops of some accounts were moved is not known")
    if len(notes) > 20:
        notes[20:] = [f"and {len(notes) - 20} more notes on Desktops"]
    return notes


def run_lnk(session, opts, log) -> Result:
    """Shortcut files (shortcuts.py): each .lnk named, or under each folder named, or with --all every .lnk on the
    volume, or with neither every .lnk in the users' Recent folders (Windows' and Office's; XP's too), Desktops and
    network shortcuts (NetHood), live and deleted: the target, its times and size, the volume or share, and the machine it was on; with the .lnk file's own
    times from the index. The default's summary says how many other .lnk files the volume holds, and where
    (`elsewhere`, and `elsewhere_by_folder` the busiest folders)."""
    from .. import shortcuts

    is_lnk = lambda name: name.lower().endswith(".lnk")
    every = bool(getattr(opts, "all", False))
    if every and opts.path:
        raise SystemExit("lnk: give PATHs or --all, not both")
    corrected = getattr(opts, "clock_corrected", False)
    if corrected and session.volume.fs_type != "ntfs":
        raise SystemExit("--clock-corrected reads the clock changes this Windows volume logged: an NTFS volume's")
    found, missing = _ops._artifact_files(session, opts, LNK_ANYWHERE if every else shortcuts.USER_SHORTCUTS, is_lnk)
    # What was covered, and with the default how many shortcuts lie elsewhere (Desktop, Start Menu, NetHood, ...),
    # by folder, so a reader knows what was left out (the MCP server's round r1110: the Hacking Case's 13 elsewhere)
    elsewhere: Counter = Counter()
    if not opts.path and not every:
        for row in session.index.db.execute("SELECT path FROM entries WHERE kind = 'file'"):
            if is_lnk(row["path"].rsplit("/", 1)[-1]) and not shortcuts.USER_SHORTCUTS.match(row["path"]):
                elsewhere[row["path"].rsplit("/", 1)[0] or "/"] += 1
    moved = _moved_desktops(session) if not opts.path and not every else []
    log(f"reading {len(found)} shortcut file(s)")
    problems = []
    usb_volume, usb_matched, usb_pairing = _usb_volume_matcher(session, problems)

    def rows(result):
        for (path, _deleted), row in sorted(found.items()):
            data = None
            try:
                data = _ops._read_capped(session, row, shortcuts.MAX_LNK)
                link = shortcuts.parse_lnk(data)
                note = "; ".join(link.problems) or None
            except Exception as exc:
                link, note = None, f"not read: {failed_because(exc)}"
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
        result.notes.extend(moved)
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
        result.notes.extend(_ops.not_read_paths(session, missing))
        result.notes.extend(problems)

    def looked():
        return [Looked("shortcut files", len(found), problems, aside=sum(elsewhere.values()), missing=missing,
                       places=opts.path or None, asked="the users' Recent folders, Desktops and NetHood; --all reads every one")]

    if not corrected:
        return norows.explained(session, _simple_result("lnk", LNK_COLUMNS, rows), looked)

    def corrected_rows(result):
        yield from _ops.clock_corrected(session, rows(result), ("lnk_modified", "lnk_created", "lnk_accessed"), result,
                                        log, "the volume")
        result.notes.append("--clock-corrected: a file copied to this volume can keep a time another computer wrote, "
                            "which this correction does not fit; target_* times are left as the shortcut holds them, "
                            "with no note: they are the target's, which another computer can have written")
    return norows.explained(session, _simple_result("lnk", LNK_COLUMNS + CORRECTED_COLUMNS, corrected_rows), looked)


def run_jumplists(session, opts, log) -> Result:
    """Jump lists (shortcuts.py): each automaticDestinations-ms and customDestinations-ms named, or under each folder
    named, or with none every one in the users' Recent folders, live and deleted: one row per entry, with its
    DestList record (entry number, MRU position, last access, pin, access count) and its shortcut."""
    from .. import shortcuts

    found, missing = _ops._artifact_files(session, opts, shortcuts.JUMPLISTS,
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
                data = _ops._read_capped(session, row, shortcuts.MAX_JUMPLIST)
                if kind == "automatic":
                    version, items = shortcuts.read_automatic(data, told)
                else:
                    version, items = None, shortcuts.read_custom(data, told)
            except Exception as exc:
                problems.append(f"{cli._printable(path)}: not read: {cli._printable(failed_because(exc))}")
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
                            f"application is from a short table of common AppIDs; ANSI strings read as Windows-1252")
        result.notes.extend(_ops.not_read_paths(session, missing))
        result.notes.extend(problems)

    result = _ops.with_clock(session, opts, log, _simple_result("jumplists", JUMPLIST_COLUMNS, rows), ("last_access",),
                             "the jump list", "target_* times are left as the entry's shortcut holds them, with no note: "
                                              "they are the target's, which another computer can have written")
    return norows.explained(session, result, lambda: [
        Looked("jump list files", len(found), problems, missing=missing, places=opts.path or None)],
        beside=lambda: norows.elsewhere(session, opts, 'jump list files', shortcuts.JUMPLISTS, (key[0] for key in found)))


def run_shellbags(session, opts, log) -> Result:
    """Shellbags (shortcuts.py): the BagMRU keys of each NTUSER.DAT and UsrClass.dat named (or under each folder
    named), or with none of every user's, with their transaction logs replayed: one row per folder, with its shell
    item's type and times, its MRU position and the keys' last-written times."""
    from .. import shortcuts, timezone, winsys

    def hive_kind(name):
        lower = name.lower()
        return "ntuser" if lower == "ntuser.dat" else "usrclass" if lower == "usrclass.dat" else None

    found, missing = _ops._artifact_files(session, opts, shortcuts.USER_HIVES, lambda name: hive_kind(name) is not None)
    found = {k: v for k, v in found.items() if not v["deleted"]}
    log(f"reading {len(found)} user hive(s)")
    problems, unread = [], []       # unread: of the problems, those that leave something unread

    def rows(result):
        for (path, _deleted), row in sorted(found.items()):
            kind = hive_kind(path.rsplit("/", 1)[1])
            try:
                hive, _replayed, _logs = timezone.load_hive(session.volume, session.disk, session.index, row)
            except Exception as exc:
                problems.append(f"{cli._printable(path)}: {cli._printable(winsys._hive_error(path, exc))}")
                unread.append(problems[-1])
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
            unread.extend(f"{cli._printable(path)}: {cli._printable(t)}" for t in norows.trouble_of(told))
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
                            f"created time is a copy's: a copy keeps the modified time and gets a new created time. "
                            f"A name kept only in ANSI (a share's, a drive's, an item with no long name) is read as "
                            f"Windows-1252: the code page it was written in is not recorded")
        result.notes.extend(_ops.not_read_paths(session, missing))
        result.notes.extend(problems)

    result = _ops.with_clock(session, opts, log, _simple_result("shellbags", SHELLBAG_COLUMNS, rows),
                             ("key_written", "folder_written"), "the hive", _ops.REGISTRY_ELSEWHERE,
                             "item_* times are left as the shell item holds them, with no note: they are the folder's, "
                             "which another computer can have written")
    return norows.explained(session, result, lambda: [
        Looked("users' NTUSER.DAT and UsrClass.dat hives, live", len(found), unread, missing=missing,
               places=opts.path or None)],
        beside=lambda: norows.elsewhere(session, opts, "users' hives", shortcuts.USER_HIVES, (key[0] for key in found)))
