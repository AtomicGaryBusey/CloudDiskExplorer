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

TASKS_FOLDER = "/Windows/System32/Tasks"
TASK_CACHE = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache"
NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
MAX_XML = 1 << 20
MAX_TASKS = 100_000
MAX_TREE_KEYS = 200_000         # keys of the Tree looked at: a Windows 10 had 228 with a task
MAX_TREE_TEXT = 32 << 20        # characters of the paths kept from it
MAX_TREE_DEPTH = 32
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


def _walk_tree(top, tree: dict, notes: list) -> None:
    """Fills `tree` with the entries below TaskCache\\Tree. A crafted key can list itself, or a list be named again and
    again, so each subkey list is walked once, and the keys and the paths are counted; what is left out is said."""
    walked: set[int] = set()        # the places of the subkey lists walked: a sound hive has one for each key
    looked = held = again = deep = 0

    def walk(key, path, depth) -> bool:
        """False once a limit is met: nothing more is looked at."""
        nonlocal looked, held, again, deep
        if not key.cell.SubKeyCounts[0]:
            return True
        if depth > MAX_TREE_DEPTH:
            deep += 1
            return True
        at = key.cell.SubKeyLists[0]
        if at in walked:
            again += 1
            return True
        walked.add(at)
        try:
            for sub in key.subkeys():
                looked += 1
                here = f"{path}\\{sub.name}"
                held += len(here)
                if looked > MAX_TREE_KEYS or held > MAX_TREE_TEXT or len(tree) >= MAX_TASKS:
                    return False
                try:
                    values = registry.values(sub, notes)
                except Exception:
                    values = {}
                if "Id" in values:
                    tree[here.lower()] = {"path": here, "id": str(values["Id"]), "index": values.get("Index"),
                                          "sd": "SD" in values, "written": registry.key_written_ns(sub)}
                if not walk(sub, here, depth + 1):
                    return False
        except Exception as exc:
            notes.append(f"TaskCache\\Tree{path[:200]}: its subkeys cannot all be read ({type(exc).__name__}), so tasks can be "
                         f"missing here")
        return True

    if not walk(top, "", 0):
        notes.append(f"TaskCache\\Tree holds more than is read ({MAX_TREE_KEYS} keys, {MAX_TASKS} tasks): the rest is not looked "
                     f"at, so tasks can be missing here")
    if again:
        notes.append(f"{again} key(s) under TaskCache\\Tree name a list of subkeys that another key has (a key that lists itself, "
                     f"for one): Windows writes no such hive; each list is read once")
    if deep:
        notes.append(f"{deep} key(s) under TaskCache\\Tree lie more than {MAX_TREE_DEPTH} deep: the keys below them are not read")


def registry_tasks(software, notes: list) -> tuple[dict, dict]:
    """({path (lower case): Tasks key fields}, {path (lower case): Tree entry}) of a SOFTWARE hive."""
    tasks, tree = {}, {}
    try:
        keys = list(itertools.islice(registry.open_path(software, f"{TASK_CACHE}\\Tasks", notes).subkeys(), MAX_TASKS + 1))
    except Exception:
        notes.append("no TaskCache\\Tasks key in the SOFTWARE hive")
        keys = []
    if len(keys) > MAX_TASKS:
        notes.append(f"more than {MAX_TASKS} keys in TaskCache\\Tasks: the rest are not read")
    for key in keys[:MAX_TASKS]:
        try:
            values = registry.values(key, notes)
        except Exception:
            notes.append(f"TaskCache\\Tasks\\{key.name}: its values cannot be read")
            continue
        path = values.get("Path")
        if isinstance(path, str) and path:
            found = {"guid": key.name, "path": path, "hash": values.get("Hash"),
                     **dynamic_info(values.get("DynamicInfo"))}
            if path.lower() in tasks:
                # a second Tasks key naming the same path: kept beside the first, never in its place (the engineering
                # review's D-418: one replaced the other, the registry trick these rows exist to show)
                tasks[path.lower()].setdefault("others", []).append(found)
            else:
                tasks[path.lower()] = found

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
    guids = {t["guid"].lower() for first in tasks.values() for t in [first, *first.get("others", [])]}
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
        hidden = entry is not None and not entry["sd"]
        if hidden:
            notes.append("hidden: its Tree entry has no SD value, so schtasks and the Task Scheduler do not list it")
        # each said on its own: one never hides another (D-418)
        if entry is not None and entry["id"].lower() not in guids:
            notes.append("a Tree entry whose task is gone: a task removed, its name left")
        elif entry is not None and task is not None and entry["id"].lower() not in {
                t["guid"].lower() for t in [task, *others]}:
            notes.append(f"its Tree entry's Id ({entry['id']}) is another task's, not this path's ({task['guid']})")
        if raw is None and task is not None:
            notes.append("registered, but its XML file is not in the Tasks folder")
        if raw is not None and task is None:
            notes.append("an XML file the Task Scheduler has not registered")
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
