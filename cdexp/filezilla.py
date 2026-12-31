"""FileZilla's client profile (Windows: Users/NAME/AppData/Roaming/FileZilla; macOS and Linux: ~/.config/filezilla):
the servers it connected to (recentservers.xml) and saved (sitemanager.xml), and the last folders it showed
(filezilla.xml). The MCP server's round r1219 asked for them: FileZilla ran on the Windows 10 image, and only its
last remote path was read, by hand.

Each server: host, port, protocol (0 FTP, 1 SFTP, 3 FTPS, 4 FTPES: FileZilla's own numbering), the user, the logon
type in words, and whether a password is stored. A stored password's value is never decoded or given: FileZilla
keeps it base64-encoded (or encrypted with a master password), and cdexp says only that it is there. The files are
parsed with defusedxml (no DTD, no entities), each read only up to MAX_XML bytes, each list cut at MAX_SERVERS.

queue.sqlite3 holds the transfers still waiting (tables files, servers, local_paths and remote_paths): an empty one is
said, as nothing shown reads as not looked at (the MCP server's round r1224)."""

from __future__ import annotations

MAX_XML = 4 << 20          # bytes of one FileZilla XML file read
MAX_QUEUE = 64 << 20        # bytes of queue.sqlite3, and of its log, read
MAX_SERVERS = 1000          # servers listed from one file
MAX_TEXT = 512              # characters of one field kept

PROTOCOLS = {"0": "FTP", "1": "SFTP", "2": "HTTP", "3": "FTPS (implicit TLS)", "4": "FTPES (explicit TLS)",
             "5": "HTTPS", "6": "FTP over TLS if available"}
LOGON_TYPES = {"0": "anonymous", "1": "normal (password stored)", "2": "ask for password", "3": "interactive",
               "4": "account", "5": "key file", "6": "profile"}
QUEUE = "queue.sqlite3"
FILES = ("recentservers.xml", "sitemanager.xml", "filezilla.xml", QUEUE)


def _text(element, name: str) -> str | None:
    found = element.find(name)
    if found is None or found.text is None:
        return None
    value = found.text.strip()
    return value[:MAX_TEXT] or None


def servers(data: bytes, source: str) -> list[dict]:
    """The <Server> elements of recentservers.xml or sitemanager.xml, in document order (a Site Manager folder's
    name given as folder). `source` is "recent" or "saved". Raises ValueError for XML that cannot be parsed."""
    from defusedxml import ElementTree

    try:
        root = ElementTree.fromstring(data[:MAX_XML])
    except Exception as exc:        # defusedxml's refusals and expat's errors alike
        raise ValueError(f"not readable XML: {exc}") from None
    out: list[dict] = []

    def walk(node, folder: str | None):
        for child in node:
            if len(out) >= MAX_SERVERS:
                return
            if child.tag == "Folder":
                name = (child.text or "").strip()[:MAX_TEXT] or None
                walk(child, f"{folder}/{name}" if folder and name else name or folder)
            elif child.tag == "Server":
                pass_node = child.find("Pass")
                logon = _text(child, "Logontype")
                protocol = _text(child, "Protocol")
                out.append({"source": source, "host": _text(child, "Host"), "port": _text(child, "Port"),
                            "protocol": PROTOCOLS.get(protocol or "", protocol),
                            "user": _text(child, "User"),
                            "logon_type": LOGON_TYPES.get(logon or "", logon),
                            "password_stored": pass_node is not None and bool((pass_node.text or "").strip()),
                            "name": _text(child, "Name"),
                            "folder": folder,
                            "remote_dir": _text(child, "RemoteDir"), "local_dir": _text(child, "LocalDir")})
            else:
                walk(child, folder)
    walk(root, None)
    return out


def remote_path(text: str | None) -> str | None:
    """FileZilla's serialized server path ("1 0 4 home 4 kali 9 Documents": the server type, then each segment as
    its length and its characters, the first an empty prefix) as a path, "/home/kali/Documents"; None where it does
    not parse. Segments are taken by their lengths, so a space inside one is kept."""
    if not text:
        return None
    kind, _, rest = text[:MAX_TEXT].partition(" ")
    segments, pos = [], 0
    while pos < len(rest):
        space = rest.find(" ", pos)
        if space < 0:
            if rest[pos:] != "0":               # only an empty last segment ends without a space ("1 0": the root)
                return None
            segments.append("")
            break
        count = rest[pos:space]
        if not (count.isascii() and count.isdigit()):       # isdigit alone takes digits int() refuses
            return None
        size = int(count)
        segment = rest[space + 1:space + 1 + size]
        if len(segment) != size:
            return None
        segments.append(segment)
        pos = space + 1 + size + (1 if size else 0)     # an empty segment has no space of its own after it
    if not segments:
        return None
    prefix, parts = segments[0], segments[1:]
    if kind == "1":                         # a Unix-style server
        return prefix + "/" + "/".join(parts)
    return prefix + "\\".join(parts) if prefix else "/".join(parts)


def last_tabs(data: bytes) -> list[dict]:
    """filezilla.xml's open tabs when it last closed: each one's host, port, user, whether it was connected, and its
    remote and local folders (remote_path decoded, remote_path_raw as written). Raises ValueError for XML that cannot
    be parsed."""
    from defusedxml import ElementTree

    try:
        root = ElementTree.fromstring(data[:MAX_XML])
    except Exception as exc:
        raise ValueError(f"not readable XML: {exc}") from None
    out = []
    for tab in root.iter("Tab"):
        if len(out) >= MAX_SERVERS:
            break
        raw = _text(tab, "RemotePath")
        out.append({"host": _text(tab, "Host"), "port": _text(tab, "Port"), "user": _text(tab, "User"),
                    "connected": tab.get("connected") == "1", "remote_path": remote_path(raw),
                    "remote_path_raw": raw, "local_path": _text(tab, "LocalPath")})
    return out


def queue(data: bytes, wal: bytes | None = None) -> dict:
    """queue.sqlite3: {"transfers": the files waiting, "count": how many, "whole": whether that table was read whole,
    "ever": how many rows it was ever given (SQLite's own count, None where there is none), "ever_read": whether that count
    could be read, "notes"}. Raises ValueError where it is no such database.
    A password it holds is not given, only that one is there."""
    from . import browsers, sqlitefix

    notes: list[str] = []
    db = browsers.open_database(data, wal, notes)
    tables, failed = sqlitefix.table_names(db) if db is not None else (set(), None)
    if "files" not in tables:
        if failed is not None:
            raise ValueError(f"not readable as SQLite: {str(failed)[:200]}")
        raise ValueError("; ".join(notes) or "no table of files: not a FileZilla queue")
    rows, whole = {}, {}
    for name, only in (("files", ("server", "remote_path", "source_file", "target_file", "local_path", "size", "error_count", "flags")),
                       ("servers", ("id", "host", "port", "protocol", "user", "password")), ("local_paths", ("id", "path")),
                       ("remote_paths", ("id", "path")), ("sqlite_sequence", ("name", "seq"))):
        told: list[str] = []            # _rows says why a table was not read to its end
        rows[name] = browsers._rows(db, name, told, only)
        whole[name] = not told
        notes += told
    hosts, local, remote = ({r.get("id"): r for r in rows[name]} for name in ("servers", "local_paths", "remote_paths"))

    def text(value) -> str | None:
        return str(value)[:MAX_TEXT] if value not in (None, "") else None

    bad = {"numbers": 0, "paths": 0}

    def whole_number(value) -> int | None:
        """SQLite keeps any type in any column: a BLOB for a size would break the JSON of the whole result."""
        if value is None or isinstance(value, int):
            return value
        bad["numbers"] += 1
        return None

    def decoded(path: str | None) -> str | None:
        try:
            return remote_path(path)
        except Exception:
            bad["paths"] += 1
            return None
    transfers = []
    for r in rows["files"][:MAX_SERVERS]:
        server = hosts.get(r.get("server")) or {}
        path = text((remote.get(r.get("remote_path")) or {}).get("path"))
        protocol = str(server.get("protocol"))
        transfers.append({"host": text(server.get("host")), "port": text(server.get("port")),
                          "protocol": PROTOCOLS.get(protocol, protocol) if server else None,
                          "user": text(server.get("user")), "password_stored": bool(server.get("password")),
                          "source_file": text(r.get("source_file")), "target_file": text(r.get("target_file")),
                          "local_path": text((local.get(r.get("local_path")) or {}).get("path")),
                          "remote_path": decoded(path), "remote_path_raw": path,
                          "size": whole_number(r.get("size")), "errors": whole_number(r.get("error_count")),
                          "flags": whole_number(r.get("flags"))})
    if bad["numbers"]:
        notes.append(f"{bad['numbers']} size(s), error count(s) or flags that are not a whole number are not given")
    if bad["paths"]:
        notes.append(f"{bad['paths']} remote path(s) not decoded: remote_path_raw has them as written")
    if len(rows["files"]) > MAX_SERVERS:
        notes.append(f"only the first {MAX_SERVERS} of {len(rows['files'])} waiting transfers are listed")
    ever = next((r.get("seq") for r in rows["sqlite_sequence"] if r.get("name") == "files"), None)
    return {"transfers": transfers, "count": len(rows["files"]), "whole": whole["files"],
            "ever": ever if isinstance(ever, int) else None, "ever_read": whole["sqlite_sequence"], "notes": notes}


def queue_said(found: dict) -> str:
    """What a queue says, in words: empty, or how many wait; and whether it ever held any."""
    ever = found["ever"]
    if not found["whole"]:
        return (f"not read whole (see the notes): {found['count']} transfer(s) read, and whether more were waiting is not "
                f"known")
    if found["count"]:
        return f"{found['count']} transfer(s) waiting"
    return ("empty: no transfer waiting" + (
        f", though it has held {ever} (SQLite's count of its rows)" if ever else
        ". SQLite has no count of the rows ever put in it, as where there were none (such a count can be deleted)"
        if ever is None and found["ever_read"] else
        "; the count of the rows ever put in it could not be read" if ever is None else
        " (SQLite's count of the rows ever put in it is 0)")
        + ". It keeps only what still waits: it says nothing of the transfers done")
