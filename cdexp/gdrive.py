"""Google Drive's desktop client before Drive for desktop: Google Drive 1.x and Backup and Sync 2.x and 3.x, which keep
an account's state in AppData/Local/Google/Drive/<account folder> (user_default for the first; Library/Application
Support/Google/Drive on a Mac):

- sync_log.log: what the client did, a line each with its local time and offset. Read here: the client's start
  (its build), the account it signed in with, the local file system's events (RawEvent: CREATE, DELETE, MODIFY,
  MOVE, each with the file's own time and its file ID, `ino`), each change a worker completed (UPLOAD: a local
  change sent to Drive; DOWNLOAD: Drive's applied here; Action CREATE, DELETE, MOVE, CHANGE_ACL, ...), what was
  shared from the context menu, the entries written to snapshot.db, and the sign-out with the files it deletes.
- snapshot.db (SQLite): cloud_entry (each Drive item: its doc_id, the ID in its drive.google.com link, name, times,
  size, MD5, shared), local_entry (each synced file: its file ID, name, time, MD5, size), and how they are tied
  (mapping, local_relations, cloud_relations).
- sync_config.db (SQLite): the client's settings (the sync folder, its version).

Signing out deletes both databases; their -wal files often outlive them, and sqlitecarve.py reads the rows left in
them and in the databases, live and deleted. On Windows `ino` is the NTFS file reference: MFT entry (low 48 bits) and
sequence (high 16). Drive for desktop (2017 on, DriveFS) keeps another format, not read here. Values the client
stores its credentials or switches in (tango_storage, feature_switch) are never shown.
"""

from __future__ import annotations

import ast
import datetime
import re

from . import sqlitecarve

MAX_LOG = 256 << 20
MAX_EVENTS = 1_000_000
SECRET_KEYS = {"tango_storage", "feature_switch"}
LINE = re.compile(r"^(?P<when>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),(?P<ms>\d{3}) (?P<offset>[+-]\d{4}) (?P<level>[A-Z]+) "
                  r"pid=(?P<pid>\d+) (?P<thread>\S+)\s+(?P<where>\S+) (?P<text>.*)$")
PYSTR = r"(?:u?'(?:[^'\\]|\\.)*'|u?\"(?:[^\"\\]|\\.)*\")"
RAW = re.compile(rf"Received event RawEvent\((?P<kind>[A-Z_]+), path=(?P<path>{PYSTR})(?:, dest_path=(?P<dest>{PYSTR}))?"
                 rf"(?:, time=(?P<time>[\d.]+))?(?P<rest>.*)$")
RAW_INO = re.compile(r"^[^()]*?, ino=(?P<ino>\d+)L?\b")       # the event's own ino, not a parent's (parent_ino=)
CHANGE = re.compile(r"ImmutableChange\(Direction\.(?P<direction>[A-Z]+), Action\.(?P<action>[A-Z_]+)")
FIELD = {key: re.compile(rf"\b{key}=(?P<v>{PYSTR}|[^,)\]]+)") for key in ("ino", "name", "path", "rid", "doc_id")}
CLOUD_ENTRY = re.compile(r"Updating cloud entry doc_id=(?P<doc_id>[\w-]+), filename=(?P<name>.*)$")
LOCAL_ENTRY = re.compile(r"Updating local entry inode=(?P<ino>\d+), filename=(?P<name>.*?), modified=(?P<modified>[\d.]+)"
                         r", checksum=(?P<checksum>[0-9a-f]*), size=(?P<size>\d+)")
EMAIL = re.compile(r"Initializing User instance with new credentials\. (?P<email>\S+@\S+)$")


def _text(raw: str | None) -> str | None:
    """A Python literal the client logged (u'\\\\?\\C:\\...'), as the text it stands for."""
    if raw is None:
        return None
    raw = raw.strip()
    if raw[:1] in "u'\"" and len(raw) <= 8192:
        try:
            value = ast.literal_eval(raw)
            return value if isinstance(value, str) else str(value)
        except (ValueError, SyntaxError):
            pass
    return raw


def _ns(seconds) -> int | None:
    try:
        value = float(seconds)
    except (TypeError, ValueError):
        return None
    return int(value * 1_000_000_000) if 0 < value < 1e11 else None


def _line_ns(found) -> int | None:
    try:
        when = datetime.datetime.strptime(f"{found['when']}.{found['ms']} {found['offset']}", "%Y-%m-%d %H:%M:%S.%f %z")
    except ValueError:
        return None
    return int(when.timestamp()) * 1_000_000_000 + when.microsecond * 1000


def _event(time_ns, line_no, event, **fields) -> dict:
    return {"source": "sync_log.log", "time": time_ns, "event": event, "line": line_no, **fields}


def log_events(text: str, notes: list):
    """The events of a sync_log.log, in the order logged."""
    count = 0
    for line_no, line in enumerate(text.splitlines(), 1):
        found = LINE.match(line)
        if not found:
            continue
        body, when = found["text"], _line_ns(found)
        out = []
        if body.startswith("Google Drive (build "):
            out.append(_event(when, line_no, "client started", name=body[len("Google Drive (build "):].rstrip(")")))
        elif m := EMAIL.search(body):
            out.append(_event(when, line_no, "signed in", name=m["email"]))
        elif m := RAW.search(body):
            ino = RAW_INO.search(m["rest"])
            out.append(_event(_ns(m["time"]) or when, line_no, f"local {m['kind'].lower()}", path=_text(m["path"]),
                              dest=_text(m["dest"]), ino=int(ino["ino"]) if ino else None,
                              note="the file system's event, at its own time"))
        elif "Worker successfully completed [" in body:
            for part in body.split("ImmutableChange(")[1:]:
                head = CHANGE.match("ImmutableChange(" + part)
                if not head:
                    continue
                got = {k: (p.search(part)["v"] if p.search(part) else None) for k, p in FIELD.items()}
                folder, name = _text(got["path"]), _text(got["name"])
                doc_id = (got["rid"] or got["doc_id"] or "").strip() or None
                out.append(_event(when, line_no, f"{head['direction'].lower()} {head['action'].lower()}",
                                  path=(folder.rstrip("\\/") + ("\\" if "\\" in folder else "/") + name)
                                  if folder and name else (folder or None),
                                  name=name, ino=int(got["ino"]) if (got["ino"] or "").strip().isdigit() else None,
                                  doc_id=doc_id, note="upload: a local change sent to Drive" if head["direction"] ==
                                  "UPLOAD" else "download: Drive's change applied here"))
        elif body.startswith("Share Google document: "):
            out.append(_event(when, line_no, "shared", path=body[len("Share Google document: "):],
                              note="the client logged a share (its share dialog, which Explorer's context menu opens)"))
        elif m := CLOUD_ENTRY.search(body):
            out.append(_event(when, line_no, "snapshot: cloud entry", name=None if m["name"] == "None" else m["name"],
                              doc_id=m["doc_id"]))
        elif m := LOCAL_ENTRY.search(body):
            out.append(_event(when, line_no, "snapshot: local entry", name=m["name"], ino=int(m["ino"]),
                              modified=_ns(m["modified"]), checksum=m["checksum"], size=int(m["size"])))
        elif body.startswith("Sign out remove token success"):
            out.append(_event(when, line_no, "signed out", note=body))
        elif body.startswith("Deleting file: "):
            out.append(_event(when, line_no, "client deleted its file", path=body[len("Deleting file: "):]))
        for event in out:
            count += 1
            if count > MAX_EVENTS:
                notes.append(f"more than {MAX_EVENTS} events: the rest are not listed")
                return
            yield event


NUMBERS = {"inode_number", "child_inode_number", "parent_inode_number", "size", "shared", "removed"}
TIMES = {"modified", "created"}         # seconds, whole or with a fraction: the client writes both
TEXTS = {"filename", "doc_id", "checksum", "resource_type", "entry_key", "data_key", "data_value"}


def _as_expected(record) -> None:
    """SQLite keeps any type in any column: a value of another type than the client writes is made text, or (where a
    number is meant) left out, and the record's note says so. One such row ended the whole folder's listing."""
    for column, value in record.values.items():
        if value is None:
            continue
        if column in TIMES:
            if isinstance(value, bytes) or (not isinstance(value, (int, float)) and _ns(value) is None):
                record.values[column] = None
                record.notes.append(f"{column} is not a time here: {str(value)[:80]!r}")
        elif column in NUMBERS and isinstance(value, float) and value.is_integer() and abs(value) < 2**63:
            record.values[column] = int(value)
        elif column in NUMBERS and not isinstance(value, int):
            record.values[column] = None
            record.notes.append(f"{column} is not a whole number here: {str(value)[:80]!r}")
        elif column in TEXTS and not isinstance(value, str):
            record.values[column] = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
            record.notes.append(f"{column} is not text here (a {type(value).__name__})")
        elif isinstance(value, bytes):          # any other column: no bytes reach the output
            record.values[column] = value.hex()
            record.notes.append(f"{column} is bytes here, given in hex")


def database_rows(name: str, data: bytes | None, wal: bytes | None, notes: list):
    """The rows of snapshot.db or sync_config.db (live and deleted), as this command lists them."""
    _, records = sqlitecarve.read(data, wal, name, notes)
    for r in records:
        _as_expected(r)
    doc_of, parent_of, local = {}, {}, {}
    for r in records:
        v = r.values
        if r.table == "mapping" and v.get("inode_number") is not None:
            doc_of.setdefault(v["inode_number"], v.get("doc_id"))
        elif r.table == "local_relations" and v.get("child_inode_number") is not None:
            parent_of.setdefault(v["child_inode_number"], v.get("parent_inode_number"))
        elif r.table == "local_entry" and v.get("inode_number") is not None:
            local.setdefault(v["inode_number"], v.get("filename"))

    def local_path(ino):
        parts, seen = [], set()
        while ino is not None and ino in local and ino not in seen and len(parts) < 256:
            seen.add(ino)
            parts.append(local[ino] or "")
            ino = parent_of.get(ino)
        if not parts:
            return None
        sep = "\\" if any("\\" in p for p in parts) else "/"
        return sep.join(reversed(parts))

    for r in records:
        v, base = r.values, {"source": name, "state": r.state, "where": r.where,
                             "note": "; ".join(r.notes) or None}
        if r.table == "cloud_entry":
            yield {**base, "event": "cloud entry", "name": v.get("filename"), "doc_id": v.get("doc_id"),
                   "modified": _ns(v.get("modified")), "created": _ns(v.get("created")), "size": v.get("size"),
                   "checksum": v.get("checksum"), "shared": v.get("shared"), "removed": v.get("removed"),
                   "kind": v.get("resource_type")}
        elif r.table == "local_entry":
            ino = v.get("inode_number")
            yield {**base, "event": "local entry", "name": v.get("filename"), "ino": ino,
                   "path": local_path(ino), "doc_id": doc_of.get(ino), "modified": _ns(v.get("modified")),
                   "size": v.get("size"), "checksum": v.get("checksum")}
        elif r.table == "data" and v.get("data_key") == "value":
            key, value = v.get("entry_key"), v.get("data_value")
            if key in SECRET_KEYS:
                value = f"(not shown: {len(str(value or ''))} characters the client keeps its credentials or switches in)"
            yield {**base, "event": "setting", "name": key, "value": value}


def match_lost_inos(events: list) -> None:
    """A deleted local_entry record whose rowid (its inode_number) is lost, the bytes before its header written over:
    given the ino of the other rows (the log's, or the databases') with the same name, checksum and size, where
    exactly one ino has them, and the doc_id logged for that ino; said in its note as a match, not a reading. (The
    MCP server's round r1204, ask 1: on the Data Leakage PC's 1@vss1, happy_holiday.jpg's deleted record read as a
    local entry with no ino and no doc ID; its header is local_entry's five columns, so it is not a cloud_entry
    record, and the log names its file, 4313-16, and doc ID.)"""
    by_content: dict = {}
    doc_of: dict = {}
    for e in events:
        ino = e.get("ino")
        if ino is None:
            continue
        if e.get("doc_id"):
            doc_of.setdefault(ino, e["doc_id"])
        if e.get("name") and e.get("checksum") and e.get("size") is not None:
            by_content.setdefault((e["name"], str(e["checksum"]).lower(), e["size"]), set()).add(ino)
    for e in events:
        if e.get("event") != "local entry" or e.get("ino") is not None or not e.get("checksum"):
            continue
        inos = by_content.get((e.get("name"), str(e["checksum"]).lower(), e.get("size")), set())
        if len(inos) != 1:
            if len(inos) > 1:
                e["note"] = "; ".join(filter(None, [e.get("note"), f"its ino is lost; {len(inos)} files have its "
                                                                     f"name, checksum and size: not matched"]))
            continue
        ino = next(iter(inos))
        e["ino"], e["doc_id"] = ino, e.get("doc_id") or doc_of.get(ino)
        e["note"] = "; ".join(filter(None, [e.get("note"), "ino" + (" and doc_id" if e["doc_id"] else "")
                                            + " matched, not read: its own ino (the record's rowid) is lost, and the "
                                              "one file with its name, checksum and size elsewhere in these rows "
                                              "has them"]))
