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
import itertools
import struct

from defusedxml import ElementTree as ET

from . import registry
from .bounded import Capped

TASKS_FOLDER = "/Windows/System32/Tasks"
TASK_CACHE = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache"
NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
MAX_XML = 1 << 20
MAX_TASKS = 100_000
MAX_TREE_KEYS = 200_000         # keys of the Tree looked at: a Windows 10 had 228 with a task
MAX_TREE_TEXT = 32 << 20        # characters of the paths kept from it
MAX_TREE_DEPTH = 32
MAX_VALUE_BYTES = 64 << 20      # of the values looked at, in Tasks and again in Tree
MAX_VALUE = 128 << 10           # of one of them: a path has 32,767 characters at most
MAX_ID = 100                    # characters kept of a Tree entry's Id: a GUID has 38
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
    """{path (lower case): what the registry holds}; `whole` is False where something of it was not read, so that a
    path which is not here may still be in the registry. `guids`: every Tasks key's name (lower case)."""

    def __init__(self):
        super().__init__()
        self.whole, self.guids = True, set()


class _Reader:
    """The values asked for by name of a hive's task keys, within MAX_VALUE_BYTES for all that is looked at: values can
    share one cell, so their sum is not bounded by the hive's size. The names are looked through first and only the
    values wanted are read, so no other value, however large or many, can take their place."""

    def __init__(self, notes: list):
        self.notes, self.left = notes, MAX_VALUE_BYTES

    def values(self, key, names, present: str = "") -> dict | None:
        """{name: data} of those of `names` the key has, the first of each as Windows' search goes; Unread for one that is
        there and was not read, as `present` never is: only that it is there is asked. None once the budget is spent."""
        wanted, found, twice = {registry.fold(name): name for name in [*names, *filter(None, [present])]}, {}, set()
        for value in key.values():
            self.left -= registry.HELD_EACH + 2 * len(value.name or "")
            if self.left < 0:
                return None
            name = wanted.get(registry.fold(value.name or ""))
            if name in found:
                twice.add(name)
            elif name is not None:
                found[name] = value
        for name in sorted(twice):
            self.notes.append(f"key {key.name[:100]!r}: several values {name!r}, whose names differ only in case or not at "
                              f"all; the first is read, as Windows reads it")
        for name, value in found.items():
            found[name] = Unread
            if name == present:
                continue
            if value.size > MAX_VALUE:
                self.notes.append(f"key {key.name[:100]!r}: its value {name!r} is not read: {value.size} bytes")
                continue
            self.left -= value.size
            if self.left < 0:
                return None
            try:
                found[name] = value.value
            except Exception:           # why is among the hive's notes
                pass
        return found


class Unread:
    """In place of the data of a value that is there and could not be read."""


def _damaged(key) -> bool:
    """Whether something of a key could not be read, or is not as Windows writes it (hivecells.KeyNode.lost)."""
    return bool(getattr(getattr(key, "problems", None), "values", None))


def _walk_tree(top, tree: Entries, reader: _Reader) -> None:
    """Fills `tree` with the entries below TaskCache\\Tree. A key that lists itself, or a key above it, is not followed
    again. A list that two keys name is read under each: a crafted key named earlier would else take the entries of the
    real one from the path they belong to. The keys, their paths and their values are counted; what is left out is said."""
    notes = reader.notes
    looked = held = loops = deep = 0
    twice = Capped(8)

    def walk(key, path, above) -> bool:
        """False once a limit is met: nothing more is looked at. `above`: the places of the lists this key lies in."""
        nonlocal looked, held, loops, deep
        at = key.cell.SubKeyLists[0]
        if not key.cell.SubKeyCounts[0]:
            next(iter(key.subkeys()), None)             # says so where the record names a list all the same
            tree.whole = tree.whole and not _damaged(key)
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
                values = reader.values(sub, ("Id", "Index"), "SD")
                if values is None:
                    return False
                damaged = _damaged(sub)                 # one of its values may be lost with its name
                tree.whole = tree.whole and not damaged
                if "Id" in values:
                    index, own = values.get("Index"), values["Id"]
                    # an SD that cannot be read is there all the same: the task is not hidden
                    entry = {"path": here, "id": None if own is Unread else str(own)[:MAX_ID],
                             "index": index if isinstance(index, int) else None,
                             "sd": True if "SD" in values else None if damaged else False,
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
            notes.append(f"TaskCache\\Tree{path[:200]}: its subkeys cannot all be read ({type(exc).__name__}), so tasks can be "
                         f"missing here")
        tree.whole = tree.whole and not _damaged(key)
        return True

    if not walk(top, "", frozenset()):
        tree.whole = False
        notes.append(f"TaskCache\\Tree holds more than is read ({MAX_TREE_KEYS} keys, {MAX_TREE_TEXT} characters of paths, "
                     f"{MAX_VALUE_BYTES} bytes of values): the rest is not looked at, so tasks can be missing here")
    if loops:
        notes.append(f"{loops} key(s) under TaskCache\\Tree list themselves or a key above them: Windows writes no such hive; "
                     f"they are not followed again")
    if deep:
        tree.whole = False
        notes.append(f"{deep} key(s) under TaskCache\\Tree lie more than {MAX_TREE_DEPTH} deep: the keys below them are not read")
    if twice.items:
        notes.append(f"{len(twice) + twice.dropped} key(s) under TaskCache\\Tree have the path of one before them ({twice.said()}): "
                     f"Windows writes no such hive, and opens the first")


def registry_tasks(software, notes: list) -> tuple[Entries, Entries]:
    """({path (lower case): Tasks key fields}, {path (lower case): Tree entry}) of a SOFTWARE hive."""
    tasks, tree, reader = Entries(), Entries(), _Reader(notes)
    try:
        top = registry.open_path(software, f"{TASK_CACHE}\\Tasks", notes)
        keys = list(itertools.islice(top.subkeys(), MAX_TASKS + 1))
        tasks.whole = not _damaged(top)
    except Exception:
        notes.append("no TaskCache\\Tasks key in the SOFTWARE hive")
        keys = []
    if len(keys) > MAX_TASKS:
        tasks.whole = False
        notes.append(f"more than {MAX_TASKS} keys in TaskCache\\Tasks: the rest are not read")
    lost = Capped(8)
    for key in keys[:MAX_TASKS]:
        tasks.guids.add(key.name.lower())
        try:
            values = reader.values(key, ("Path", "Hash", "DynamicInfo"))
        except Exception:
            tasks.whole = False
            notes.append(f"TaskCache\\Tasks\\{key.name}: its values cannot be read")
            continue
        if values is None:
            tasks.whole = False
            notes.append(f"the keys in TaskCache\\Tasks hold more than the {MAX_VALUE_BYTES} bytes of values read: the rest are "
                         f"not read")
            break
        path = values.get("Path")
        if not isinstance(path, str) or not path:
            tasks.whole = False
            lost.add(repr(key.name[:100]))
        else:
            found = {"guid": key.name, "path": path, "hash": values.get("Hash"),
                     "partly": _damaged(key) or Unread in values.values(),
                     **dynamic_info(values.get("DynamicInfo"))}
            if path.lower() in tasks:
                # a second Tasks key naming the same path: kept beside the first, never in its place (the engineering
                # review's D-418: one replaced the other, the registry trick these rows exist to show)
                tasks[path.lower()].setdefault("others", []).append(found)
            else:
                tasks[path.lower()] = found
    if lost.items:
        notes.append(f"{len(lost) + lost.dropped} key(s) in TaskCache\\Tasks name no path that can be read ({lost.said()}): "
                     f"which tasks they are is not known")
    try:
        top = registry.open_path(software, f"{TASK_CACHE}\\Tree", notes)
    except Exception:
        notes.append("no TaskCache\\Tree key in the SOFTWARE hive")
    else:
        reader.left = MAX_VALUE_BYTES           # of its own: what Tasks holds costs the Tree nothing
        _walk_tree(top, tree, reader)
    return tasks, tree


def combine(xml_files: dict, tasks: dict, tree: dict) -> list[dict]:
    """One row per task the files, the Tasks keys or the Tree entries know, with what they say and disagree on.
    `xml_files`: {path in the Tasks folder, as \\A\\B (lower case): (path, raw bytes)}."""
    tasks_whole, tree_whole = getattr(tasks, "whole", True), getattr(tree, "whole", True)
    guids = {t["guid"].lower() for first in tasks.values() for t in [first, *first.get("others", [])]} | \
        getattr(tasks, "guids", set())
    rows = []
    for key in sorted(set(xml_files) | set(tasks) | set(tree)):
        xml_path, raw = xml_files.get(key, (None, None))
        task, entry = tasks.get(key), tree.get(key)
        others = (task or {}).get("others", [])
        notes = []
        if others:
            notes.append(f"{len(others) + 1} TaskCache\\Tasks keys name this path ({', '.join(t['guid'] for t in [task, *others])}): "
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
            notes.append(f"{len(same) + 1} Tree entries have this path (Ids {', '.join(e['id'] or 'not read' for e in [entry, *same][:8])}), "
                         f"{sum(e['sd'] is False for e in [entry, *same])} of them with no SD value: the first is read, as Windows does")
        # each said on its own: one never hides another (D-418)
        if (task or {}).get("partly"):
            notes.append("not all the values of its Tasks key could be read, so what it stores is not all here")
        if entry is not None and entry["id"] is None:
            notes.append("its Tree entry's Id cannot be read, so which task it names is not known")
        elif entry is not None and entry["id"].lower() not in guids:
            notes.append("a Tree entry whose task is gone: a task removed, its name left" if tasks_whole else
                         "a Tree entry whose task is not among those read: the Tasks keys could not be read whole")
        elif entry is not None and task is not None and entry["id"].lower() not in {
                t["guid"].lower() for t in [task, *others]}:
            notes.append(f"its Tree entry's Id ({entry['id']}) is another task's, not this path's ({task['guid']})")
        if raw is None and task is not None:
            notes.append("registered, but its XML file is not in the Tasks folder")
        if raw is not None and task is None:
            notes.append("an XML file the Task Scheduler has not registered" if tasks_whole else
                         "an XML file whose task is not among those read: the Tasks keys could not be read whole")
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
                     "note": "; ".join(notes) or None})
        for other in others:            # each other Tasks key of the path: a row of its own, what it stores
            rows.append({"path": other["path"], "hidden": hidden, "xml_changed": None, "enabled": None,
                         "hidden_setting": None, "author": None, "registration_date": None,
                         "stored": other.get("stored"), "last_run": other.get("last_run"),
                         "last_result": other.get("last_result"), "user": None, "run_level": None, "triggers": None,
                         "actions": None, "tree_written": (entry or {}).get("written"), "xml_file": None,
                         "guid": other["guid"],
                         "note": f"another TaskCache\\Tasks key naming this path (the first is {task['guid']})"})
    return rows
