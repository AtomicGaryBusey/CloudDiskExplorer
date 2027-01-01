"""Scheduled tasks: each task's XML file (/Windows/System32/Tasks/...) and the Task Scheduler's registry copy of it
(SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache), compared.

- TaskCache\\Tasks\\{GUID}: Path, Hash, Author, Date, Actions, Triggers and DynamicInfo. DynamicInfo (36 bytes,
  version 3) holds, at offset 12, the task's last run (FILETIME) and at 24 its last result: both as Windows' own
  Get-ScheduledTaskInfo reports them for 260 of 262 tasks of a Windows 11 (build 26200) VM (the other two Windows shows
  as never run, its 1999-11-30 placeholder). Offset 4 is a time Windows does not show; on that VM it is the same
  moment for every built-in task, so read as when this machine first stored the task (not checked further). Hash is
  the SHA-256 of the XML file without its byte-order mark (all 276 tasks there): a file changed outside the Task
  Scheduler no longer matches it.
- TaskCache\\Tree\\<path>: Id (the Tasks GUID), Index and SD. A Tree entry without SD is hidden from schtasks and the
  Task Scheduler (the "Tarrask" technique deletes it); on that VM none was. 34 Tree entries named a GUID with no
  Tasks key, all with Index 0, none listed by Windows and none with an XML file: tasks removed (by updates there),
  their names left.
"""

from __future__ import annotations

import hashlib
import struct

from defusedxml import ElementTree as ET

from . import registry
from .bounded import Capped

TASKS_FOLDER = "/Windows/System32/Tasks"
TASKS_UNDER = "/system32/tasks"                 # of a Windows folder, as its SOFTWARE hive is under /system32/config
JOBS_UNDER = "/tasks"                           # *.job, Task Scheduler 1.0's: Windows XP, Server 2003, and `at`
WINDOWS_FOLDERS = ("/Windows", "/WINNT", "/Windows.old/Windows", "/Windows.old/WINNT")
TASK_CACHE = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache"
NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
MAX_XML = 1 << 20
MAX_TASKS = 100_000
MAX_TREE_KEYS = 200_000         # keys of the Tree looked at: a Windows 10 had 228 with a task
MAX_TREE_TEXT = 32 << 20        # characters of the paths kept from it
MAX_TREE_DEPTH = 32
MAX_NAME = 1000                 # characters kept of a Tasks key's name: more than an Id that is read can have (256 bytes)
SHOWN = 100                     # and those given in a note: a GUID has 38
# Of the values: each key may look at KEY_LOOKS and read KEY_PATH bytes of path whatever the others took, and more from
# what is common to all, so that no key, however it is filled, costs another its reading.
MAX_LOOKS, KEY_LOOKS = 500_000, 20      # a Tasks key of Windows 11 has 13 values at most
MAX_PATHS, KEY_PATH = 32 << 20, 512
# the types and the most bytes of the values read: a Path of up to 8,000 characters
WANTED = {"Path": ((1, 2), 16000), "Hash": ((3,), 64), "DynamicInfo": ((3,), 64), "Id": ((1, 2), 256), "Index": ((4,), 4)}
FILETIME_EPOCH = 116_444_736_000_000_000


def filetime(value: int) -> int | None:
    if not value or value < FILETIME_EPOCH // 2 or value >= 0x7FFFFFFFFFFFFFFF:
        return None
    return (value - FILETIME_EPOCH) * 100


def dynamic_info(raw) -> dict:
    """{stored, last_run, last_result} of a DynamicInfo value; empty where it is not the 36-byte layout."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 28:
        return {}
    _version, stored, last_run, _state, result = struct.unpack_from("<IQQII", raw)
    return {"stored": filetime(stored), "last_run": filetime(last_run), "last_result": result}


def xml_hash(raw: bytes) -> str:
    """The SHA-256 the Task Scheduler keeps of a task file: of its bytes after the UTF-16 byte-order mark."""
    return hashlib.sha256(raw[2:] if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw).hexdigest()


def _text(root, path: str) -> str | None:
    found = root.find("/".join(NS + p for p in path.split("/")))
    return found.text.strip() if found is not None and found.text else None


def parse_xml(raw: bytes) -> dict:
    """The task's fields from its XML: author, registration date, description, its user, run level, whether it is
    enabled and hidden, its triggers (by kind) and actions (a program and its arguments, or a COM handler)."""
    root = ET.fromstring(raw[:MAX_XML])
    actions = []
    for action in root.findall(f"{NS}Actions/*"):
        kind = action.tag.replace(NS, "")
        if kind == "Exec":
            command = " ".join(filter(None, [_text(action, "Command"), _text(action, "Arguments")]))
            actions.append(command or "Exec (no command)")
        elif kind == "ComHandler":
            actions.append(f"COM {_text(action, 'ClassId') or '?'}" + (f" {_text(action, 'Data')}" if _text(action, "Data") else ""))
        else:
            actions.append(kind)
    triggers = [t.tag.replace(NS, "") for t in root.findall(f"{NS}Triggers/*")]
    return {"author": _text(root, "RegistrationInfo/Author"), "date": _text(root, "RegistrationInfo/Date"),
            "description": _text(root, "RegistrationInfo/Description"),
            "user": _text(root, "Principals/Principal/UserId") or _text(root, "Principals/Principal/GroupId"),
            "run_level": _text(root, "Principals/Principal/RunLevel"),
            "enabled": (_text(root, "Settings/Enabled") or "true").lower() != "false",
            "hidden_setting": (_text(root, "Settings/Hidden") or "false").lower() == "true",
            "triggers": triggers, "actions": actions}


class Entries(dict):
    """{path (lower case): what the registry holds}. `whole` is False where some of the keys were not seen, so that a path
    or GUID which is not here may still be in the registry. Of Tasks also `named`, {GUID (as Windows compares names): its path, or None
    where the key names none that could be read}: every key seen."""

    def __init__(self):
        super().__init__()
        self.whole, self.named = True, {}


class Unread:
    """In place of the data of a value that is there and was not read."""


class _Reader:
    """The values asked for by name of a hive's task keys. The names are looked through first and only the values wanted
    are read, of the type and size they can have. Values can share one cell, so their sum is not bounded by the hive's
    size: MAX_LOOKS and MAX_PATHS bound it."""

    def __init__(self):
        self.looks, self.paths = MAX_LOOKS, MAX_PATHS
        self.cut, self.odd, self.twice = Capped(8), Capped(8), Capped(8)

    def values(self, key, names) -> tuple[dict, bool]:
        """({name: data} of those of `names` the key has, the first of each as Windows' search goes, and Unread for one that
        was not read, as SD never is; whether all the key's values were seen, so that one not given is not there)."""
        wanted, found, whole = {registry.fold(name): name for name in names}, {}, True
        entries, looks = key.value_entries(), self.looks + KEY_LOOKS
        if entries // 256 >= looks:                     # its list is read at once: this one is not, and costs nothing
            whole = False
        else:
            looks -= entries // 256
            seen = min(entries, looks)
            whole = seen == entries
            looks -= seen                               # each entry, also one that leads to no value
            for value in key.values(most=seen):
                looks -= len(value.name or "") // 256
                if looks < 0:
                    whole = False
                    break
                name = wanted.get(registry.fold(value.name or ""))
                if name in found:
                    self.twice.add(f"{name} of {key.name[:SHOWN]!r}")
                elif name is not None:
                    found[name] = value
            self.looks = max(0, min(self.looks, looks))
        if not whole:
            self.cut.add(repr(key.name[:SHOWN]))
        for name, value in found.items():
            found[name] = Unread
            if name == "SD":
                continue
            types, most = WANTED[name]
            if value.type not in types or value.size > most or name == "Path" and value.size > self.paths + KEY_PATH:
                self.odd.add(f"{name} of {key.name[:SHOWN]!r}, type {value.type}, {value.size} bytes")
                continue
            if name == "Path":                          # only what is read is charged
                self.paths = max(0, self.paths - value.size)
            try:
                found[name] = value.value
            except Exception:           # why is among the hive's notes
                pass
        return found, whole and not _problems(key)

    def say(self, what: str, notes: list) -> None:
        """What was met in the keys of `what`, added to `notes`."""
        if self.cut.items:
            notes.append(f"{_count(self.cut)} key(s) in {what} have more values than are looked through ({self.cut.said()}): what "
                         f"those hold is not all known")
        if self.odd.items:
            notes.append(f"{_count(self.odd)} value(s) in {what} not read, as Windows writes none of such a type or size "
                         f"({self.odd.said()})")
        if self.twice.items:
            notes.append(f"{_count(self.twice)} value(s) in {what} have the name of one before them ({self.twice.said()}): the first "
                         f"is read, as Windows does")


def _count(capped: Capped) -> int:
    return len(capped) + capped.dropped


def _problems(key) -> int:
    """How much of a key could not be read, or is not as Windows writes it (hivecells.KeyNode.lost)."""
    said = getattr(key, "problems", None)
    return 0 if said is None else len(said) + said.dropped


def _walk_tree(top, tree: Entries, notes: list) -> None:
    """Fills `tree` with the entries below TaskCache\\Tree. A key that lists itself, or a key above it, is not followed
    again. A list that two keys name is read under each: a crafted key named earlier would else take the entries of the
    real one from the path they belong to. The keys and their paths are counted; what is left out is said."""
    reader = _Reader()
    looked = held = loops = deep = 0
    twice, lost = Capped(8), Capped(8)

    def walk(key, path, above) -> bool:
        """False once a limit is met: nothing more is looked at. `above`: the places of the lists this key lies in."""
        nonlocal looked, held, loops, deep
        at, before = key.cell.SubKeyLists[0], _problems(key)
        if not key.cell.SubKeyCounts[0]:
            next(iter(key.subkeys()), None)             # says so where the record names a list all the same
            tree.whole = tree.whole and _problems(key) == before
            return True
        if at in above:
            loops += 1
            return True
        if len(above) > MAX_TREE_DEPTH:
            deep += 1
            return True
        above = above | {at}
        try:
            for sub in key.subkeys():
                looked += 1
                here = f"{path}\\{sub.name}"
                held += len(here)
                if looked > MAX_TREE_KEYS or held > MAX_TREE_TEXT:
                    return False
                values, whole = reader.values(sub, ("Id", "Index", "SD"))
                if "Id" in values or not whole:         # else a folder
                    own, index = values.get("Id", Unread), values.get("Index")
                    entry = {"path": here, "id": own if isinstance(own, str) else None,
                             "index": index if isinstance(index, int) else None,
                             # an SD that is there and was not read: the task is not hidden
                             "sd": True if "SD" in values else False if whole else None,
                             "written": registry.key_written_ns(sub)}
                    if here.lower() in tree:            # Windows opens the first of its parent's list
                        tree[here.lower()].setdefault("others", []).append(entry)
                        twice.add(repr(here[:200]))
                    else:
                        tree[here.lower()] = entry
                if not walk(sub, here, above):
                    return False
        except Exception as exc:
            tree.whole = False
            lost.add(f"{(path or 'its own')[:200]!r} ({type(exc).__name__})")
        tree.whole = tree.whole and _problems(key) == before
        return True

    if not walk(top, "", frozenset()):
        tree.whole = False
        notes.append(f"TaskCache\\Tree holds more than is read ({MAX_TREE_KEYS} keys, {MAX_TREE_TEXT} characters of paths): the "
                     f"rest is not looked at, so tasks can be missing here")
    if lost.items:
        notes.append(f"the subkeys of {_count(lost)} key(s) under TaskCache\\Tree cannot all be read ({lost.said()}), so tasks can "
                     f"be missing here")
    if loops:
        notes.append(f"{loops} key(s) under TaskCache\\Tree list themselves or a key above them: Windows writes no such hive; "
                     f"they are not followed again")
    if deep:
        tree.whole = False
        notes.append(f"{deep} key(s) under TaskCache\\Tree lie more than {MAX_TREE_DEPTH} deep: the keys below them are not read")
    if twice.items:
        notes.append(f"{_count(twice)} key(s) under TaskCache\\Tree have the path of one before them ({twice.said()}): Windows "
                     f"writes no such hive, and opens the first")
    reader.say("TaskCache\\Tree", notes)


def registry_tasks(software, notes: list) -> tuple[Entries, Entries]:
    """({path (lower case): Tasks key fields}, {path (lower case): Tree entry}) of a SOFTWARE hive."""
    tasks, tree, reader, lost = Entries(), Entries(), _Reader(), Capped(8)
    try:
        top = registry.open_path(software, f"{TASK_CACHE}\\Tasks", notes)
    except Exception:
        notes.append("no TaskCache\\Tasks key in the SOFTWARE hive")
    else:
        before = _problems(top)
        try:
            for i, key in enumerate(top.subkeys()):
                if i >= MAX_TASKS:
                    tasks.whole = False
                    notes.append(f"more than {MAX_TASKS} keys in TaskCache\\Tasks: the rest are not read")
                    break
                guid = key.name[:MAX_NAME]
                tasks.named.setdefault(registry.fold(guid), None)
                try:
                    values, whole = reader.values(key, ("Path", "Hash", "DynamicInfo"))
                except Exception:
                    values, whole = {}, False
                path = values.get("Path")
                if not isinstance(path, str) or not path:
                    lost.add(repr(guid[:SHOWN]))
                    continue
                tasks.named[registry.fold(guid)] = path
                found = {"guid": guid, "path": path, "hash": values.get("Hash"),
                         "partly": not whole or Unread in values.values(), **dynamic_info(values.get("DynamicInfo"))}
                if path.lower() in tasks:
                    # a second Tasks key naming the same path: kept beside the first, never in its place (the engineering
                    # review's D-418: one replaced the other, the registry trick these rows exist to show)
                    tasks[path.lower()].setdefault("others", []).append(found)
                else:
                    tasks[path.lower()] = found
        except Exception as exc:
            tasks.whole = False
            notes.append(f"TaskCache\\Tasks: its keys cannot all be read ({type(exc).__name__}), so tasks can be missing here")
        tasks.whole = tasks.whole and _problems(top) == before
    if lost.items:
        notes.append(f"{_count(lost)} key(s) in TaskCache\\Tasks name no path that can be read ({lost.said()}): which tasks they "
                     f"are is told only by a Tree entry with their GUID")
    reader.say("TaskCache\\Tasks", notes)
    try:
        top = registry.open_path(software, f"{TASK_CACHE}\\Tree", notes)
    except Exception:
        notes.append("no TaskCache\\Tree key in the SOFTWARE hive")
    else:
        _walk_tree(top, tree, notes)
    return tasks, tree


def combine(xml_files: dict, tasks: dict, tree: dict) -> list[dict]:
    """One row per task the files, the Tasks keys or the Tree entries know, with what they say and disagree on.
    `xml_files`: {path in the Tasks folder, as \\A\\B (lower case): (path, raw bytes)}."""
    tasks_whole, tree_whole = getattr(tasks, "whole", True), getattr(tree, "whole", True)
    named = {registry.fold(t["guid"]): t["path"] for first in tasks.values() for t in [first, *first.get("others", [])]}
    named = {**getattr(tasks, "named", {}), **named}
    pathless = sum(path is None for path in named.values())
    rows = []
    for key in sorted(set(xml_files) | set(tasks) | set(tree)):
        xml_path, raw = xml_files.get(key, (None, None))
        task, entry = tasks.get(key), tree.get(key)
        others = (task or {}).get("others", [])
        notes = []
        if others:
            notes.append(f"{len(others) + 1} TaskCache\\Tasks keys name this path ({', '.join(t['guid'][:SHOWN] for t in [task, *others][:8])}"
                         f"{', ...' if len(others) > 7 else ''}): "
                         "a task registered twice, which can hide one behind the other; each has a row")
        fields = {}
        if raw is not None:
            try:
                fields = parse_xml(raw)
            except Exception as exc:
                notes.append(f"its XML cannot be read: {str(exc)[:120]}")
        # not known where the task has no Tree entry that was read, though the Tree was not read whole
        hidden = (None if entry["sd"] is None else not entry["sd"]) if entry is not None else \
            None if task is not None and not tree_whole else False
        if hidden:
            notes.append("hidden: its Tree entry has no SD value, so schtasks and the Task Scheduler do not list it")
        elif hidden is None and entry is not None:
            notes.append("whether it is hidden is not known: its Tree entry shows no SD value, but not all of its values could be "
                         "read")
        elif hidden is None:
            notes.append("whether it is hidden is not known: no Tree entry of it was read, and the Tree could not be read whole")
        elif task is not None and entry is None:
            notes.append("registered, but it has no Tree entry, as every task of a sound registry has: the entry was removed, or the "
                         "task was put there by hand")
        if same := (entry or {}).get("others"):
            notes.append(f"{len(same) + 1} Tree entries have this path (Ids {', '.join((e['id'] or 'not read')[:SHOWN] for e in [entry, *same][:8])}), "
                         f"{sum(e['sd'] is False for e in [entry, *same])} of them with no SD value: the first is read, as Windows does")
        # each said on its own: one never hides another (D-418)
        if (task or {}).get("partly"):
            notes.append("not all the values of its Tasks key could be read, so what it stores is not all here")
        own, removed = (entry or {}).get("id"), False
        if entry is not None and own is None:
            notes.append("its Tree entry's Id cannot be read, so which task it names is not known, nor whether it is a task's or a "
                         "folder's")
        elif entry is not None and registry.fold(own) not in named:
            removed = tasks_whole
            notes.append("a Tree entry whose task is gone: a task removed, its name left" if tasks_whole else
                         f"a Tree entry whose task ({own[:SHOWN]}) is not among those read: removed, or one of the Tasks keys that could "
                         f"not be read")
        elif entry is not None and task is None:
            path = named[registry.fold(own)]
            notes.append(f"its Tree entry names a Tasks key ({own[:SHOWN]}) that " +
                         ("has no path that can be read: a task all the same, altered or damaged" if path is None else
                          f"names another path ({path[:200]})"))
        elif entry is not None and registry.fold(own) not in {registry.fold(t["guid"]) for t in [task, *others]}:
            notes.append(f"its Tree entry's Id ({own[:SHOWN]}) is another task's, not this path's ({task['guid'][:SHOWN]})")
        if raw is None and task is not None:
            notes.append("registered, but its XML file is not in the Tasks folder")
        if raw is not None and task is None:
            doubt = [*(["the Tasks keys could not all be read"] if not tasks_whole else []),
                     *([f"{pathless} of the Tasks keys name no path that can be read"] if pathless else [])]
            notes.append("an XML file the Task Scheduler has not registered" +
                         (f", as far as can be told: {' and '.join(doubt)}" if doubt else ""))
        changed = None
        if raw is not None and task is not None and isinstance(task.get("hash"), (bytes, bytearray)):
            changed = bytes(task["hash"]).hex() != xml_hash(raw)
            if changed:
                notes.append("its XML file was changed after the Task Scheduler stored it (its hash differs)")
        path = (task or {}).get("path") or (entry or {}).get("path") or xml_path
        rows.append({"path": path, "hidden": hidden, "xml_changed": changed, "enabled": fields.get("enabled"),
                     "hidden_setting": fields.get("hidden_setting"), "author": fields.get("author"),
                     "registration_date": fields.get("date"), "stored": (task or {}).get("stored"),
                     "last_run": (task or {}).get("last_run"), "last_result": (task or {}).get("last_result"),
                     "user": fields.get("user"), "run_level": fields.get("run_level"),
                     "triggers": " | ".join(fields.get("triggers") or []) or None,
                     "actions": " | ".join(fields.get("actions") or []) or None,
                     "tree_written": (entry or {}).get("written"), "xml_file": xml_path, "guid": (task or {}).get("guid"),
                     "note": "; ".join(notes) or None, "removed": removed})
        for other in others:            # each other Tasks key of the path: a row of its own, what it stores
            rows.append({"path": other["path"], "hidden": hidden, "xml_changed": None, "enabled": None,
                         "hidden_setting": None, "author": None, "registration_date": None,
                         "stored": other.get("stored"), "last_run": other.get("last_run"),
                         "last_result": other.get("last_result"), "user": None, "run_level": None, "triggers": None,
                         "actions": None, "tree_written": (entry or {}).get("written"), "xml_file": None,
                         "guid": other["guid"],
                         "note": f"another TaskCache\\Tasks key naming this path (the first is {task['guid'][:SHOWN]})",
                         "removed": False})
    return rows
