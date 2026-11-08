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

TASKS_FOLDER = "/Windows/System32/Tasks"
TASK_CACHE = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache"
NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
MAX_XML = 1 << 20
MAX_TASKS = 100_000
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


def registry_tasks(software, notes: list) -> tuple[dict, dict]:
    """({path (lower case): Tasks key fields}, {path (lower case): Tree entry}) of a SOFTWARE hive."""
    tasks, tree = {}, {}
    try:
        keys = list(registry.open_path(software, f"{TASK_CACHE}\\Tasks", notes).subkeys())
    except Exception:
        notes.append("no TaskCache\\Tasks key in the SOFTWARE hive")
        keys = []
    for key in keys[:MAX_TASKS]:
        try:
            values = {v.name: v.value for v in key.values()}
        except Exception:
            notes.append(f"TaskCache\\Tasks\\{key.name}: its values cannot be read")
            continue
        path = values.get("Path")
        if isinstance(path, str) and path:
            tasks[path.lower()] = {"guid": key.name, "path": path, "hash": values.get("Hash"),
                                   **dynamic_info(values.get("DynamicInfo"))}

    def walk(key, path, depth):
        if depth > 32 or len(tree) >= MAX_TASKS:
            return
        for sub in key.subkeys():
            here = f"{path}\\{sub.name}"
            try:
                values = {v.name: v.value for v in sub.values()}
            except Exception:
                values = {}
            if "Id" in values:
                tree[here.lower()] = {"path": here, "id": str(values["Id"]), "index": values.get("Index"),
                                      "sd": "SD" in values, "written": sub.timestamp}
            walk(sub, here, depth + 1)

    try:
        walk(registry.open_path(software, f"{TASK_CACHE}\\Tree", notes), "", 0)
    except Exception:
        notes.append("no TaskCache\\Tree key in the SOFTWARE hive")
    return tasks, tree


def combine(xml_files: dict, tasks: dict, tree: dict) -> list[dict]:
    """One row per task the files, the Tasks keys or the Tree entries know, with what they say and disagree on.
    `xml_files`: {path in the Tasks folder, as \\A\\B (lower case): (path, raw bytes)}."""
    guids = {t["guid"].lower() for t in tasks.values()}
    rows = []
    for key in sorted(set(xml_files) | set(tasks) | set(tree)):
        xml_path, raw = xml_files.get(key, (None, None))
        task, entry = tasks.get(key), tree.get(key)
        notes = []
        fields = {}
        if raw is not None:
            try:
                fields = parse_xml(raw)
            except Exception as exc:
                notes.append(f"its XML cannot be read: {str(exc)[:120]}")
        hidden = entry is not None and not entry["sd"]
        if hidden:
            notes.append("hidden: its Tree entry has no SD value, so schtasks and the Task Scheduler do not list it")
        if entry is not None and entry["id"].lower() not in guids:
            notes.append("a Tree entry whose task is gone: a task removed, its name left")
        elif raw is None and task is not None:
            notes.append("registered, but its XML file is not in the Tasks folder")
        elif raw is not None and task is None:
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
    return rows
