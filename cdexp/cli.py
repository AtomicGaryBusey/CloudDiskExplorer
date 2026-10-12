"""cdexp command line: browse and extract files from a remote (or local) disk image."""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import json
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import files
from .blob import redact, scrub
from .disk import (UnlockError, detect_encryption, detect_filesystem, encryption_of, find_detached_header, get_volume,
                   open_source, read_footer, resolve_key, unlock, volumes)
from .index import build_index, open_index

APP_DIR = "clouddiskexplorer"
LEGACY_DIR = "azvhd"  # the folder name before the rename to Cloud Disk Explorer (2026-10-12)


def _app_dir(kind: str, env: str) -> Path:
    """~/.config or ~/.cache folder, unless CDEXP_<env> (or the older AZVHD_<env>) names one."""
    for name in (f"CDEXP_{env}", f"AZVHD_{env}"):
        if os.environ.get(name):
            return Path(os.environ[name])
    return Path.home() / f".{kind}" / APP_DIR


CACHE = _app_dir("cache", "CACHE")
CONFIG = _app_dir("config", "CONFIG")


def log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


# -- sources ---------------------------------------------------------------------------------

def _sources_file() -> Path:
    return CONFIG / "sources.json"


def _load_sources() -> dict:
    path = _sources_file()
    return json.loads(path.read_text()) if path.exists() else {}


def _save_sources(sources: dict) -> None:
    CONFIG.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = _sources_file()
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(sources, f, indent=2)
    os.replace(tmp, path)


def _created_by_us(entry: dict) -> bool:
    """Whether a recorded snapshot was made by this tool (records from before the rename say azvhd)."""
    return bool(entry.get("created_by_cdexp") or entry.get("created_by_azvhd"))


def migrate_legacy_dirs() -> None:
    """Move ~/.config/azvhd and ~/.cache/azvhd (the tool's earlier name) to the current folders, once.

    Saved sources that point at a SAS file ("@path") name the old folder, so they are rewritten too.
    Nothing happens when a folder was chosen with an environment variable or the new one exists.
    """
    home = Path.home()
    for kind, current in (("config", CONFIG), ("cache", CACHE)):
        legacy = home / f".{kind}" / LEGACY_DIR
        if current == home / f".{kind}" / APP_DIR and not current.exists() and legacy.is_dir():
            legacy.rename(current)
            log(f"moved {legacy} to {current} (Cloud Disk Explorer's folder; the tool was called azvhd before)")
    if CONFIG != home / ".config" / APP_DIR:
        return
    old_prefix = f"@{home / '.config' / LEGACY_DIR}{os.sep}"
    sources = _load_sources()
    renamed = {name: f"@{CONFIG}{os.sep}{value[len(old_prefix):]}"
               for name, value in sources.items() if isinstance(value, str) and value.startswith(old_prefix)}
    if renamed:
        _save_sources({**sources, **renamed})


def _keys_file(disk: str) -> Path:
    return CONFIG / "keys" / f"{hashlib.sha256(disk.encode()).hexdigest()[:16]}.json"


def load_keys(disk: str) -> dict:
    """Unlock keys saved for a disk: {volume label: key} (see disk.unlock)."""
    path = _keys_file(disk)
    if not path.exists():
        return {}
    saved = json.loads(path.read_text())
    keys = {}
    for label, spec in saved.get("volumes", {}).items():
        key = {}
        for name, value in spec.items():
            if isinstance(value, dict) and "base64" in value:
                key[name] = base64.b64decode(value["base64"])
            elif name in ("bek", "keyfile") and isinstance(value, str):
                key[name] = base64.b64decode(value)  # files saved before typed values
            else:
                key[name] = value
        keys[label] = key
    return keys


def save_key(disk: str, label: str, key: dict) -> Path:
    """Save a verified key (mode 0600). Bytes values are stored as {"base64": ...} so they round-trip."""
    from .azure import write_secret

    path = _keys_file(disk)
    saved = json.loads(path.read_text()) if path.exists() else {"volumes": {}}
    saved["disk"] = _describe(disk)  # never a raw SAS URL
    saved["volumes"][label] = {name: {"base64": base64.b64encode(value).decode()} if isinstance(value, bytes) else value
                               for name, value in key.items()}
    write_secret(path, json.dumps(saved, indent=2))
    return path


def resolve_source(name: str) -> str:
    """A saved name, "-" (read the URL from $CDEXP_URL), a URL, or a local path."""
    if name == "-":
        url = os.environ.get("CDEXP_URL")
        if not url:
            raise SystemExit("CDEXP_URL is not set")
        return url
    sources = _load_sources()
    if name in sources:
        value = sources[name]
        # "@/path" entries point at a file holding the URL, so a renewed SAS is picked up automatically.
        return Path(value[1:]).read_text().strip() if value.startswith("@") else value
    if name.startswith(("http://", "https://")) or Path(name).exists() or name.startswith("spaces:"):
        return name
    raise SystemExit(f"unknown disk {name!r}; add it with `cdexp add {name} URL` or pass a URL/path")


def open_any(source: str):
    """Open a disk source: URL, image path, or "spaces:A+B[#Space]" (a Storage Spaces virtual disk)."""
    if source.startswith("spaces:"):
        from . import spaces

        try:
            return spaces.open_space(source, resolve_source, open_source, cache_dir=CACHE)
        except spaces.SpacesError as exc:
            raise SystemExit(f"storage spaces: {exc}")
    return open_source(source, cache_dir=CACHE)


class Session:
    """An opened disk plus a selected volume and its index."""

    def __init__(self, args, need_volume=True):
        self.source = resolve_source(args.disk)
        self.disk = open_any(self.source)
        self.keys = load_keys(args.disk)
        self.volume = None
        if need_volume:
            try:
                self.volume = get_volume(self.disk, args.volume, keys=self.keys)
            except (UnlockError, KeyError) as exc:
                raise SystemExit(str(exc).strip("'\""))
            if self.volume.encryption and not self.volume.unlocked:
                raise SystemExit(f"volume {self.volume.label} is {self.volume.encryption}-encrypted; "
                                 f"unlock it first with `cdexp unlock {args.disk} -v {self.volume.label} ...`")
        self._index = None
        self.rebuild = getattr(args, "rebuild", False)

    @property
    def index_path(self) -> Path:
        if self.disk.cache_path is not None:
            base = self.disk.cache_path
        else:
            stat = os.stat(self.source)
            key = hashlib.sha256(f"{os.path.abspath(self.source)}|{stat.st_size}|{stat.st_mtime_ns}".encode())
            base = CACHE / f"local-{key.hexdigest()[:24]}"
            base.mkdir(parents=True, exist_ok=True)
        return base / f"index-{self.volume.label.replace('/', '_').replace(':', '_')}.sqlite"

    @property
    def index(self):
        if self._index is None:
            path = self.index_path
            if path.exists() and not self.rebuild:
                index = open_index(path)
                if index.complete:
                    self._index = index
                    return index
                index.db.close()
            if not self.volume.fs_type:
                raise SystemExit(f"volume {self.volume.label} has no recognized filesystem")
            log(f"building index for volume {self.volume.label} ({self.volume.fs_type}); this is a one-time cost")
            start = time.perf_counter()
            self._index = build_index(self.volume, self.disk, path, log=log)
            log(f"index built in {time.perf_counter() - start:.1f}s; {self.disk.stats}")
        return self._index

    @property
    def case_insensitive(self) -> bool:
        return self.volume is not None and self.volume.fs_type in ("ntfs", "fat", "exfat")

    def entry(self, path: str):
        """Resolve a path, or @N for MFT segment / inode number N.

        Several entries can share a path (e.g. a deleted file and its live replacement). The live
        one is used, with a warning listing the others so they can be addressed as @N.
        """
        if re.fullmatch(r"@\d+", path):
            row = self.index.lookup_ref(int(path[1:]))
            if row is None:
                raise SystemExit(f"no entry with reference {path[1:]}")
            return row
        rows = self.index.lookup_all(path, case_insensitive=self.case_insensitive)
        if not rows and _unescape(path) != path:
            rows = self.index.lookup_all(_unescape(path), case_insensitive=self.case_insensitive)
        if not rows:
            raise SystemExit(f"not found: {_printable(path)}")
        if len(rows) > 1:
            others = ", ".join(f"@{r['ref']}{' (deleted)' if r['deleted'] else ''}" for r in rows[1:])
            log(f"note: {len(rows)} entries share this path; using @{rows[0]['ref']}"
                f"{' (deleted)' if rows[0]['deleted'] else ''}. Others: {others}")
        return rows[0]

    def entry_and_stream(self, path: str):
        """Resolve PATH, or on NTFS the Windows stream syntax NAME:STREAM[:$TYPE].

        Returns (entry, stream name, attribute type or None). Examples: "f::$DATA" (main stream),
        "f:Zone.Identifier", "f:Zone.Identifier:$DATA", "dir:$I30:$INDEX_ALLOCATION" (raw directory
        index). The full path is tried first, so a POSIX-namespace file whose name contains ":"
        still resolves as a file.
        """
        if re.fullmatch(r"@\d+", path) or self.index.lookup_all(_unescape(path), case_insensitive=self.case_insensitive):
            return self.entry(path), "", None
        if self.volume.fs_type == "ntfs":
            prefix, _, last = path.rpartition("/")
            prefix = prefix + "/" if path.startswith("/") or prefix else ""
            for i, ch in enumerate(last):
                if ch != ":":
                    continue
                base = prefix + last[:i]
                if not (re.fullmatch(r"@\d+", base) or self.index.lookup_all(_unescape(base), case_insensitive=self.case_insensitive)):
                    continue
                row = self.entry(base)
                rest = _unescape(last[i + 1 :])
                stream, attr = rest, "$DATA"
                match = re.fullmatch(r"(.*):(\$[A-Za-z_]+)", rest)
                if match and match[2].upper() in NTFS_ATTRIBUTE_TYPES:
                    stream, attr = match[1], match[2].upper()
                if attr != "$DATA":
                    return row, stream, NTFS_ATTRIBUTE_TYPES[attr]
                streams = json.loads(row["streams"] or "{}")
                if stream == "" or stream in streams:
                    return row, stream, None
                raise SystemExit(f"{_printable(base)} has no stream {_printable(stream)!r}"
                                 + (f"; streams: {', '.join(map(_printable, streams))}" if streams else ""))
        raise SystemExit(f"not found: {_printable(path)}")

    def close(self):
        if self._index is not None:
            self._index.db.close()
        self.disk.close()


# -- formatting ------------------------------------------------------------------------------

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _time(ns) -> str:
    """UTC time for ns since 1970 (int, or decimal text for values outside 64 bits)."""
    if ns is None:
        return "-"
    try:
        return (_EPOCH + timedelta(microseconds=int(ns) // 1000)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError):
        return f"(out of range: {int(ns)} ns since 1970)"


def _ns(value) -> int | None:
    """An index time (int, or decimal text outside 64 bits) as int ns since 1970."""
    return None if value is None else int(value)


def _time_full(ns) -> str:
    """UTC time with all seven fractional digits NTFS stores (100 ns), for `stat`."""
    if ns is None:
        return "-"
    ns = int(ns)
    seconds, rest = divmod(ns, 1_000_000_000)
    try:
        whole = (_EPOCH + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S")
    except (ValueError, OverflowError):
        return f"(out of range: {ns} ns since 1970)"
    return f"{whole}.{rest // 100:07d}Z"


def _size(n) -> str:
    if n is None:
        return "?"
    for unit in ("B", "K", "M", "G", "T"):
        if n < 1024 or unit == "T":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024
    return str(n)


# NTFS attribute types addressable as NAME:STREAM:$TYPE (Windows stream syntax).
NTFS_ATTRIBUTE_TYPES = {
    "$STANDARD_INFORMATION": 0x10, "$ATTRIBUTE_LIST": 0x20, "$FILE_NAME": 0x30, "$OBJECT_ID": 0x40,
    "$SECURITY_DESCRIPTOR": 0x50, "$VOLUME_NAME": 0x60, "$VOLUME_INFORMATION": 0x70, "$DATA": 0x80,
    "$INDEX_ROOT": 0x90, "$INDEX_ALLOCATION": 0xA0, "$BITMAP": 0xB0, "$REPARSE_POINT": 0xC0,
    "$EA_INFORMATION": 0xD0, "$EA": 0xE0, "$LOGGED_UTILITY_STREAM": 0x100,
}


def _printable(name: str) -> str:
    """Escape non-printable characters (\\xNN, \\uNNNN, \\UNNNNNNNN) so names can be typed back exactly."""
    out = []
    for c in name:
        if c.isprintable():
            out.append(c)
        else:
            n = ord(c)
            out.append(f"\\x{n:02x}" if n <= 0xFF else f"\\u{n:04x}" if n <= 0xFFFF else f"\\U{n:08x}")
    return "".join(out)


def _ambiguous(name: str) -> bool:
    """A name that reads like something else: a leading space, or a trailing dot or space ("...",
    ". ", "b ", "file. ."). Windows strips trailing dots and spaces, so its tools see another name."""
    return name[:1] == " " or name[-1:] in (".", " ")


def _shown(text: str, path: bool = False, stream: str | None = None) -> str:
    """_printable, quoted shell-style when a name (or, for a path, any component) is ambiguous.

    With `stream`, the result is PATH:STREAM; only the path's components decide the quoting.
    """
    parts = text.split("/") if path else [text]
    if stream is not None:
        text = f"{text}:{stream}"
    shown = _printable(text)
    if any(_ambiguous(p) for p in parts):
        shown = "'" + shown.replace("'", "'\\''") + "'"
    return shown


def _unescape(name: str) -> str:
    return re.sub(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))",
                  lambda m: chr(int(m[1] or m[2] or m[3], 16)), name)


def _ref_hint(row) -> str:
    return f"  @{row['ref']}" if row["deleted"] and row["ref"] is not None else ""


_ATTRIBUTE_FLAGS = [(0x1, "read-only"), (0x2, "hidden"), (0x4, "system"), (0x20, "archive"), (0x100, "temporary"),
                    (0x200, "sparse"), (0x400, "reparse point"), (0x800, "compressed"), (0x1000, "offline"),
                    (0x2000, "not content indexed"), (0x4000, "encrypted (EFS)"), (0x40000, "recall on open"),
                    (0x400000, "recall on data access")]


def _attribute_names(value: int) -> list[str]:
    return [name for bit, name in _ATTRIBUTE_FLAGS if value & bit]


def _flag(row) -> str:
    return {"dir": "d", "file": "-", "symlink": "l", "junction": "j"}.get(row["kind"], "?") + ("x" if row["deleted"] else " ")


# -- commands --------------------------------------------------------------------------------

def cmd_add(args):
    url = args.url
    if url == "-":
        url = sys.stdin.readline().strip()
    elif url.startswith("@"):
        path = Path(url[1:]).expanduser().resolve()
        path.read_text()  # fail now if unreadable
        url = f"@{path}"
    elif not url.startswith(("http://", "https://", "spaces:")):
        url = str(Path(url).expanduser().resolve())
    sources = _load_sources()
    sources[args.name] = url
    _save_sources(sources)
    log(f"saved {args.name} -> {_describe(url)}")


def _describe(value: str) -> str:
    if value.startswith("@"):
        return f"URL in {value[1:]}"
    return redact(value) if value.startswith(("http://", "https://")) else value


def cmd_sources(args):
    for name, value in sorted(_load_sources().items()):
        print(f"{name}\t{_describe(value)}")


def cmd_info(args):
    session = Session(args, need_volume=False)
    disk = session.disk
    print(f"source:   {redact(session.source) if session.source.startswith('http') else session.source}")
    print(f"size:     {disk.size} ({disk.size / 2**30:.2f} GiB)")
    footer = read_footer(disk)
    print(f"vhd:      {footer.disk_type} VHD, {footer.current_size / 2**30:.2f} GiB" if footer else "vhd:      no footer (raw image)")
    if disk.allocated is not None:
        used = sum(end - start for start, end in disk.allocated)
        print(f"written:  {used / 2**30:.2f} GiB ({100 * used / disk.size:.1f}%) in {len(disk.allocated)} page ranges")
    if disk.cache_path is not None:
        print(f"cache:    {disk.cache_path}")
    print("volumes:")
    keys = load_keys(args.disk)
    all_vols = volumes(disk)
    detached = ...  # looked up at most once, only if needed
    for vol in all_vols:
        where = f"@{vol.offset}" if vol.offset is not None else ""
        kind = vol.fs_type or "-"
        encryption = detect_encryption(vol.fh) if not vol.fs_type else None
        if not vol.fs_type and not encryption and vol.size > 2 << 30:
            if detached is ...:
                detached = find_detached_header(all_vols)
            if detached:
                encryption = f"luks, header {detached}"
        if not vol.fs_type and not encryption:
            from . import spaces

            if spaces.is_member(vol.fh):
                try:
                    member = spaces.parse_member(vol.fh)
                    names = [sp.name for sp in member.spaces.values() if sp.name]
                    kind = f"storage-spaces member (spaces: {', '.join(names) or 'none'}; " \
                           f"open with spaces:DISK1+DISK2...)"
                except spaces.SpacesError as exc:
                    kind = f"storage-spaces member ({exc})"
        if encryption:
            kind = f"{encryption} ({'key saved' if vol.label in keys else 'locked'})"
        if getattr(vol.fs, "cdexp_mirrored", None):
            where += f"  ($MFT records {vol.fs.cdexp_mirrored} broken: opened through $MFTMirr)"
        print(f"  [{_printable(vol.label)}] {_size(vol.size):>8} {kind:6} {_printable(vol.description)} {where}")
    # Volume Shadow Copies on volumes cdexp can read (encrypted ones need a saved key).
    for vol in all_vols:
        try:
            if vol.label in keys or vol.fs_type == "ntfs":
                opened = get_volume(disk, vol.label, keys=keys)
                if opened.fs_type != "ntfs":
                    continue
                from .disk import shadow_copies

                for index, created, _store in shadow_copies(opened.fh):
                    print(f"  [{_printable(vol.label)}@vss{index}] Volume Shadow Copy {index} of volume "
                          f"{_printable(vol.label)}, created {_time(created)}")
        except (UnlockError, KeyError, SystemExit):
            continue
    log(str(disk.stats))
    session.close()


def cmd_index(args):
    args.rebuild = True
    session = Session(args)
    meta = session.index.meta()
    print(json.dumps(meta, indent=2))
    session.close()


def cmd_ls(args):
    session = Session(args)
    entry = session.entry(args.path)
    rows = session.index.children(entry["path"], include_deleted=not args.no_deleted) if entry["kind"] == "dir" else [entry]
    for row in rows:
        if args.long:
            streams = json.loads(row["streams"] or "{}")
            print(f"{_flag(row)} {_size(row['size']):>8}  {_time(row['mtime'])}  {_time(row['btime'])}  {_shown(row['name'])}"
                  + (f" -> {_printable(row['link'])}" if row["link"] else "")
                  + (f"  [+{len(streams)} stream{'s' if len(streams) > 1 else ''}: {', '.join(map(_printable, streams))}]" if streams else "")
                  + _markers(row))
        else:
            print(_shown(row["name"]) + ("/" if row["kind"] == "dir" else ""))
    own = json.loads(entry["streams"] or "{}") if entry["kind"] == "dir" else {}
    if own:  # a directory's own streams never show up as a child (the root's especially)
        log(f"note: {_shown(entry['path'], path=True)} itself has {len(own)} alternate data stream"
            f"{'s' if len(own) > 1 else ''}: {', '.join(map(_printable, own))} (read with cat PATH:STREAM)")
    session.close()


def cmd_tree(args):
    session = Session(args)
    root = session.entry(args.path)["path"]

    def show(path, prefix, depth):
        children = session.index.children(path, include_deleted=not args.no_deleted)
        for i, row in enumerate(children):
            last = i == len(children) - 1
            mark = " (deleted)" if row["deleted"] else ""
            streams = json.loads(row["streams"] or "{}")
            extra = f"  [+{len(streams)} stream{'s' if len(streams) > 1 else ''}]" if streams else ""
            print(f"{prefix}{'└── ' if last else '├── '}{_shown(row['name'])}{'/' if row['kind'] == 'dir' else ''}{mark}{extra}")
            if row["kind"] == "dir" and (args.depth is None or depth < args.depth):
                show(row["path"], prefix + ("    " if last else "│   "), depth + 1)

    print(_printable(root))
    show(root, "", 1)
    session.close()


def cmd_stat(args):
    session = Session(args)
    row = session.entry(args.path)
    fields = [("path", row["path"]), ("kind", row["kind"]), ("size", row["size"]),
              ("ref", row["ref"]), ("deleted", bool(row["deleted"]))]
    if row["link"]:
        fields.append(("link", row["link"]))
    labels = {"btime": "created", "mtime": "modified", "ctime": "changed (metadata)", "atime": "accessed",
              "fn_btime": "$FILE_NAME created", "fn_mtime": "$FILE_NAME modified",
              "fn_ctime": "$FILE_NAME changed", "fn_atime": "$FILE_NAME accessed"}
    from . import timestamps

    keys = row.keys()
    for key, label in labels.items():
        if key in keys and row[key] is not None:
            mark = timestamps.precision(_ns(row[key]))
            fields.append((label, _time_full(row[key]) + (f"  ({mark})" if mark else "")))
    if session.volume.fs_type == "ntfs" and "fn_ctime" in keys:
        si = tuple(_ns(row[k]) for k in ("btime", "mtime", "ctime", "atime"))
        fn = tuple(_ns(row[k]) for k in ("fn_btime", "fn_mtime", "fn_ctime", "fn_atime"))
        shown = timestamps.pattern(si, fn)
        if shown:
            fields.append(("time pattern", shown))
        dos = _ntfs_extra(row).get("fn_dos")
        if dos:
            for name, value in zip(("created", "modified", "changed", "accessed"), dos):
                fields.append((f"$FILE_NAME (8.3) {name}", _time_full(value)))
    if row["ref"] is not None:
        names = session.index.db.execute("SELECT COUNT(*) FROM entries WHERE ref = ? AND deleted = ?",
                                         (row["ref"], row["deleted"])).fetchone()[0]
        if names > 1:
            fields.append(("hard links", f"{names} names for this {'MFT record' if session.volume.fs_type == 'ntfs' else 'inode'}"))
    attributes = row["attributes"] if "attributes" in row.keys() else None
    if attributes:
        fields.append(("attributes", f"{attributes:#x} ({', '.join(_attribute_names(attributes)) or 'none'})"))
    if session.volume.fs_type == "ntfs" and row["ref"] is not None and row["kind"] == "file":
        try:
            valid = files.valid_data_length(session.volume.fs.mft.get(row["ref"]))
        except Exception:
            valid = None
        if valid is not None and row["size"] and valid < row["size"]:
            fields.append(("valid data length", f"{valid} (bytes past it read as zeros; `cat --raw` shows the disk)"))
    tag = row["reparse_tag"] if "reparse_tag" in row.keys() else None
    if tag is not None:
        from .mftfast import REPARSE_NAMES

        fields.append(("reparse", "interix symlink" if tag == 0 else f"{REPARSE_NAMES.get(tag, 'unknown')} ({tag:#010x})"))
    for name, size in json.loads(row["streams"] or "{}").items():
        fields.append((f"stream :{_printable(name)}", size))
    if session.volume.fs_type == "ntfs":
        from . import ntfsmeta

        info = ntfsmeta.details(session.volume.fs, row)
        if "owner" in info:
            fields.append(("owner", info["owner"]))
        if info.get("group"):
            fields.append(("group", info["group"]))
        if "short_name" in info:
            note = "" if info["short_name_generated"] else \
                "  (not derived from the long name: left by a rename, or set with SetFileShortName)"
            fields.append(("8.3 short name", info["short_name"] + note))
        for name, guid in info.get("object_id", {}).items():
            extra = f"  (made {guid['time']} on node {guid['node']})" if "time" in guid else ""
            fields.append((name.replace("_", " "), guid["guid"] + extra))
        if "eas" in info:
            fields.append(("extended attributes", f"{len(info['eas'])} in {info['ea_size']} bytes"
                           + (f"; {info['ea_problem']}" if "ea_problem" in info else "")
                           + "  (export with cp; raw: cat PATH::$EA)"))
            for ea in info["eas"]:
                need = " NEED_EA" if ea["flags"] & ntfsmeta.FILE_NEED_EA else ""
                known = f" ({ea['known']})" if ea["known"] else ""
                fields.append((f"  EA {ea['name']}", f"{ea['size']} bytes{need}{known}: {ea['preview']}"))
        if info.get("txf"):
            fields.append(("TxF", "$TXF_DATA present: changed in an NTFS transaction (TxF)"))
        if "sequence" in info:
            note = "" if info["in_use"] else " (the record is free; NTFS raised the sequence number when it was freed)"
            if row["deleted"] and info["in_use"]:
                note = " (the record now holds another file)"
            fields.append(("sequence", f"{info['sequence']}{note}"))
        if "record_slack" in info:
            slack = info["record_slack"]
            names = f"; names: {', '.join(map(_printable, slack['names']))}" if slack["names"] else ""
            fields.append(("record slack", f"{slack['nonzero']} of {slack['size']} bytes not zero{names}  "
                                           f"(cat --record-slack)"))
    width = max(len(k) for k, _ in fields)
    for key, value in fields:
        print(f"{key:<{width}}  {_printable(str(value))}")
    session.close()


def _ntfs_extra(row) -> dict:
    return json.loads(row["ntfs"]) if "ntfs" in row.keys() and row["ntfs"] else {}


def _odd_short_name(row) -> bool:
    from .ntfsmeta import generated_short_name

    short = _ntfs_extra(row).get("short")
    return bool(short) and not generated_short_name(row["name"], short)


def _unusual_eas(row) -> list[str]:
    """EA names Windows doesn't write itself; all of them when the names are unknown (non-resident $EA)."""
    from .ntfsmeta import unusual_eas

    extra = _ntfs_extra(row)
    if "ea" not in extra:
        return []
    return unusual_eas(extra["ea_names"]) if "ea_names" in extra else ["?"]


WITH_FILTERS = {
    "ea": lambda row: "ea" in _ntfs_extra(row),
    "unusual-ea": lambda row: bool(_unusual_eas(row)),
    "txf": lambda row: bool(_ntfs_extra(row).get("txf")),
    "object-id": lambda row: "object_id" in _ntfs_extra(row),
    "short-name": lambda row: "short" in _ntfs_extra(row),
    "odd-short-name": _odd_short_name,
    "truncated-times": lambda row: _truncated(row),
}


def _truncated(row) -> bool:
    from .timestamps import truncated_si

    return truncated_si(tuple(_ns(row[k]) for k in ("btime", "mtime", "ctime", "atime")))


def _markers(row) -> str:
    """ls -l markers for NTFS metadata that Explorer never shows."""
    extra = _ntfs_extra(row)
    marks = []
    unusual = _unusual_eas(row)
    if unusual:  # Windows' own code integrity and kernel cache EAs are on thousands of files: not marked
        marks.append(f"EA {', '.join(map(_printable, unusual))}")
    if extra.get("txf"):
        marks.append("TxF")
    if _odd_short_name(row):
        marks.append(f"8.3 {_printable(extra['short'])}?")
    return f"  [{', '.join(marks)}]" if marks else ""


def cmd_find(args):
    session = Session(args)
    found = [(row["path"], row, None) for row in session.index.find(args.pattern, include_deleted=not args.no_deleted)]
    # Alternate data stream names match too: *.dll finds C:\Windows\Tracing:x.dll.
    found += [(row["path"], row, name) for row, name in session.index.find_streams(args.pattern, not args.no_deleted)]
    for name in args.with_ or []:
        found = [item for item in found if item[2] is None and WITH_FILTERS[name](item[1])]
    for _, row, stream in sorted(found, key=lambda item: (item[0], item[2] or "")):
        size = row["size"] if stream is None else json.loads(row["streams"])[stream]
        shown = _shown(row["path"], path=True, stream=stream)
        print(f"{_flag(row)} {_size(size):>8}  {shown}{_ref_hint(row)}")
    session.close()


def cmd_cat(args):
    session = Session(args)
    entry, ads, attr_type = session.entry_and_stream(args.path)
    if args.record_slack:
        if session.volume.fs_type != "ntfs" or entry["ref"] is None:
            raise SystemExit("--record-slack reads NTFS MFT records only")
        from .ntfsmeta import record_slack

        data = record_slack(session.volume.fs, entry["ref"])
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        log(f"{len(data)} bytes of MFT record slack ({sum(1 for b in data if b)} not zero)")
        session.close()
        return
    if args.slack:
        if attr_type is not None:
            raise SystemExit("--slack reads a file or PATH:STREAM, not another attribute")
        try:
            data = files.slack(session.volume, entry, ads)
        except ValueError as exc:
            raise SystemExit(f"{_printable(args.path)}: {exc}")
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        log(f"{len(data)} bytes of file slack ({sum(1 for b in data if b)} not zero)")
        session.close()
        return
    if entry["kind"] in ("dir", "junction") and not ads and attr_type is None:
        raise SystemExit(f"{_printable(args.path)} is a directory")
    size = json.loads(entry["streams"])[ads] if ads and attr_type is None else None
    out = sys.stdout.buffer
    for data in files.stream(session.volume, session.disk, entry, size=size, ads=ads, attr_type=attr_type,
                             raw=args.raw):
        out.write(data)
    out.flush()
    log(str(session.disk.stats))
    session.close()


def _with_streams(rows, streams: bool = True) -> list:
    """(entry, stream) export targets: each file's contents, then every row's alternate data streams."""
    targets = []
    for row in rows:
        if row["kind"] == "file":
            targets.append((row, ""))
        if streams:
            targets.extend((row, name) for name in files.exportable_streams(row))
            targets.extend((row, name) for name in files.exportable_extras(row))
    return targets


def cmd_cp(args):
    session = Session(args)
    targets = []
    for path in args.paths:
        entry, stream, attr_type = session.entry_and_stream(path)
        if attr_type is not None:
            raise SystemExit("cp copies files and data streams; use cat for other NTFS attributes")
        if entry["kind"] in ("dir", "junction") and not stream:
            if not args.recursive:
                raise SystemExit(f"{path} is a directory (use -r)")
            # Directories are not files, but their alternate data streams are (C:\Windows\Tracing:x.dll).
            rows = [entry, *session.index.walk(entry["path"])]
            targets.extend(_with_streams(rows, streams=not args.no_streams))
        elif stream:
            targets.append((entry, stream))
        else:
            targets.extend(_with_streams([entry], streams=not args.no_streams))
    if not args.deleted:
        # Deleted entries are skipped in recursive copies unless --deleted, but an entry named
        # explicitly (a path or @N) is always copied.
        named = {session.entry_and_stream(path)[0]["id"] for path in args.paths}
        targets = [(e, st) for e, st in targets if not e["deleted"] or e["id"] in named]
    failed = _export(session, targets, Path(args.output), note="cp")
    session.close()
    if failed:
        sys.exit(1)


def _export(session, targets, out_dir: Path, note: str) -> int:
    """Copy (entry, stream) pairs under out_dir with hashes, appending to cdexp-manifest.csv.

    Returns the number of files that could not be copied.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = out_dir / "cdexp-manifest.csv"
    manifest, write_row = files.open_manifest(manifest_path)

    source = redact(session.source) if session.source.startswith("http") else session.source
    total = 0
    start = time.perf_counter()
    taken: set = set()
    entries = [entry for entry, stream in targets if not stream]
    if len(entries) > 1:
        log(f"prefetching {len(entries)} files")
        files.prefetch_entries(session.volume, session.disk, entries)
    copied = 0
    for n, (entry, stream) in enumerate(targets, 1):
        shown = entry["path"] + (stream if stream == files.EA_TARGET else f":{stream}" if stream else "")
        try:
            target = dict(entry)
            if stream == files.EA_TARGET:
                target["path"] = f"{entry['path']}[$EA]"
            elif stream:
                # Streams are written next to their file as "name[stream]".
                target["path"] = f"{entry['path']}[{stream}]"
            destination = files.safe_destination(out_dir, target, taken)
            destination.parent.mkdir(parents=True, exist_ok=True)
            size = json.loads(entry["streams"])[stream] if stream and stream != files.EA_TARGET else None
            with open(destination, "xb") as out:  # never overwrite
                result = files.extract(session.volume, session.disk, entry, out, size=size, ads=stream)
        except Exception as exc:
            log(f"  ! {_printable(shown)}: {_printable(str(exc))}")
            continue
        copied += 1
        total += result["size"]
        write_row([source, session.volume.label, shown, result["size"], result["md5"], result["sha1"],
                         result["sha256"], entry["deleted"], _time(entry["btime"]), _time(entry["mtime"]),
                         _time(entry["ctime"]), _time(entry["atime"]),
                         datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), str(destination), entry["ref"],
                         note, result.get("notes", "")])
        if result.get("notes"):
            log(f"  note: {_printable(shown)}: {result['notes']}")
        if not stream:
            try:
                efs = files.export_efs_metadata(session.volume, entry, out_dir, taken)
            except Exception as exc:
                log(f"  ! {_printable(shown)}:$EFS: {_printable(str(exc))}")
                efs = None
            if efs:
                efs_path, efs_size, hashes = efs
                write_row([source, session.volume.label, f"{entry['path']}:$EFS:$LOGGED_UTILITY_STREAM", efs_size,
                           hashes["md5"], hashes["sha1"], hashes["sha256"], entry["deleted"], _time(entry["btime"]),
                           _time(entry["mtime"]), _time(entry["ctime"]), _time(entry["atime"]),
                           datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), str(efs_path), entry["ref"],
                           note, "EFS metadata: the file's encrypted key blobs (DDF/DRF)"])
        log(f"  [{n}/{len(targets)}] {_printable(shown)} ({_size(result['size'])}) sha256={result['sha256'][:16]}…")
    manifest.close()
    seconds = time.perf_counter() - start
    log(f"copied {copied} of {len(targets)} file(s), {_size(total)} in {seconds:.1f}s; manifest: {manifest_path}")
    if copied < len(targets):
        log(f"warning: {len(targets) - copied} file(s) failed; see the messages above")
    log(str(session.disk.stats))
    return len(targets) - copied

def cmd_unlock(args):
    """Verify and save a key for an encrypted volume (BitLocker or LUKS)."""
    source = resolve_source(args.disk)
    disk = open_any(source)
    vols = {v.label: v for v in volumes(disk, detect=False)}
    vol = vols.get(args.volume)
    if vol is None:
        raise SystemExit(f"no volume {args.volume!r}; available: {', '.join(vols)}")
    vol.encryption = detect_encryption(vol.fh)
    header_ref = None
    if vol.encryption == "bitlocker":
        if args.header:
            raise SystemExit("--header applies to LUKS; this volume is BitLocker")
    elif args.header:
        header_ref, vol.encryption = args.header, "luks"
    elif not vol.encryption:
        # Azure Disk Encryption on Linux OS disks: LUKS with a detached header on the boot partition.
        vol.encryption, extra = encryption_of(vol, list(vols.values()))
        header_ref = extra.get("detached_header")
        if header_ref:
            log(f"volume {args.volume} has no LUKS header of its own; using the detached header {header_ref}")
    if not vol.encryption:
        raise SystemExit(f"volume {args.volume} is not BitLocker or LUKS encrypted")

    if args.bek:
        key = {"bek": Path(args.bek).read_bytes()}
    elif args.recovery_password:
        key = {"recovery_password": args.recovery_password}
    elif args.passphrase:
        key = {"passphrase": args.passphrase}
    elif args.keyfile:
        key = {"keyfile": Path(args.keyfile).read_bytes()}
    elif args.vault or args.keyvault:
        key = None
        if args.keyvault and not args.vault:
            try:
                key = keyvault_key(args.disk, vol.encryption, args.snapshot)
            except KeyVaultError as exc:
                if exc.code != "no_ade":
                    raise SystemExit(str(exc))
                snapshot = args.snapshot or _azure_state().get(args.disk, {}).get("snapshot")
                args.vault = infer_vault(snapshot) if snapshot else None
                if not args.vault:
                    raise SystemExit(f"{exc}; pass --vault NAME to try every ADE key in a vault")
                log(f"this snapshot has no ADE settings (a data disk added after encryption); "
                    f"trying the keys in vault {args.vault}")
        if key is None:
            from .disk import volumes as list_volumes

            for secret, tags, candidate in vault_candidates(args.vault, vol.encryption):
                trial = {v.label: v for v in list_volumes(disk, detect=False)}[args.volume]
                trial.encryption = vol.encryption
                try:
                    unlock(trial, resolve_key(list(vols.values()), {**candidate, **({"detached_header": header_ref} if header_ref else {})}))
                except UnlockError:
                    continue
                log(f"key found: secret {secret}" + (f" (volume {tags.get('VolumeLetter')} on {tags.get('MachineName')})"
                                                     if tags.get("VolumeLetter") else ""))
                key = candidate
                break
            else:
                raise SystemExit(f"no ADE key in vault {args.vault} unlocks volume {args.volume}")
    else:
        raise SystemExit("give one of --bek, --recovery-password, --passphrase, --keyfile, --keyvault or --vault")

    if header_ref:
        key["detached_header"] = header_ref  # saved as a reference; the header is read from the disk
    try:
        unlock(vol, resolve_key(list(vols.values()), key))
    except UnlockError as exc:
        raise SystemExit(str(exc))

    fs_type, _ = detect_filesystem(vol.fh)
    path = save_key(args.disk, args.volume, key)
    layout = disk.cache_path / "volumes.json" if disk.cache_path else None
    if layout is not None:
        known = json.loads(layout.read_text()) if layout.exists() else {}
        known[args.volume] = f"{vol.encryption}:{fs_type}"
        layout.write_text(json.dumps(known))
    log(f"unlocked {vol.encryption} volume {args.volume}: {fs_type or 'no recognized filesystem'} inside")
    log(f"key saved to {path} (mode 0600)")
    disk.close()


def _keyvault_key(args, encryption: str) -> dict:
    """Fetch the Azure Disk Encryption key for this disk's snapshot from Key Vault."""
    try:
        return keyvault_key(args.disk, encryption, args.snapshot)
    except KeyVaultError as exc:
        raise SystemExit(str(exc))


class KeyVaultError(Exception):
    """Fetching an Azure Disk Encryption key failed. `code` says why, for callers other than the CLI."""

    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.code = code


def keyvault_key(disk: str, encryption: str, snapshot: str | None = None) -> dict:
    """The Azure Disk Encryption key for a saved disk, as an unlock key (see disk.unlock).

    `snapshot` is a snapshot name or ID; by default, the one recorded by `cdexp azure open`.
    Raises KeyVaultError with code "no_snapshot", "no_ade", "kek_unsupported" or "azure".
    """
    from . import azure

    snapshot = snapshot or _azure_state().get(disk, {}).get("snapshot")
    if not snapshot:
        raise KeyVaultError("--keyvault needs the snapshot: open the disk with `cdexp azure open`, or pass --snapshot",
                            "no_snapshot")
    try:
        target = azure.find(snapshot, None)
        settings = azure.az("snapshot", "show", "--ids", target["id"], "--query", "encryptionSettingsCollection")
        secret_urls = [s["diskEncryptionKey"]["secretUrl"] for s in (settings or {}).get("encryptionSettings") or []
                       if s.get("diskEncryptionKey")]
        if not secret_urls:
            raise KeyVaultError("this snapshot has no Azure Disk Encryption settings", "no_ade")
        if any(s.get("keyEncryptionKey") for s in settings["encryptionSettings"]):
            raise KeyVaultError("this disk uses a key-encryption key (KEK); unwrapping it isn't supported yet",
                                "kek_unsupported")
        value = azure.az("keyvault", "secret", "show", "--id", secret_urls[0], "--query", "value")
    except azure.AzureError as exc:
        raise KeyVaultError(f"azure: {exc}", "azure") from None
    raw = base64.b64decode(value)
    # ADE stores the BitLocker external key (.BEK) for Windows and the LUKS passphrase for Linux.
    return {"bek": raw} if encryption == "bitlocker" else {"passphrase": raw}


def infer_vault(snapshot: str) -> str | None:
    """Find the Key Vault holding ADE keys for a snapshot whose own metadata has none.

    Azure records ADE settings only on the disks present when encryption was enabled. Data disks
    added later still get BitLocker (each volume with its own key in the vault) but no settings,
    so follow snapshot -> source disk -> VM -> the VM's OS disk settings to find the vault.
    """
    from . import azure

    try:
        snap = azure.find(snapshot, None)
        source = azure.az("snapshot", "show", "--ids", snap["id"], "--query", "creationData.sourceResourceId")
        vm = azure.az("disk", "show", "--ids", source, "--query", "managedBy") if source else None
        if not vm:
            return None
        os_disk = azure.az("vm", "show", "--ids", vm, "--query", "storageProfile.osDisk.managedDisk.id")
        settings = azure.az("disk", "show", "--ids", os_disk, "--query", "encryptionSettingsCollection")
        for item in (settings or {}).get("encryptionSettings") or []:
            vault_id = item.get("diskEncryptionKey", {}).get("sourceVault", {}).get("id")
            if vault_id:
                return vault_id.rsplit("/", 1)[-1]
    except azure.AzureError:
        return None
    return None


def vault_candidates(vault: str, encryption: str):
    """Yield (secret name, tags, unlock key) for every Azure Disk Encryption secret in a vault."""
    from . import azure

    try:
        secrets = azure.az("keyvault", "secret", "list", "--vault-name", vault,
                           "--query", "[?tags.DiskEncryptionKeyFileName].{id:id, tags:tags}") or []
        for secret in secrets:
            value = azure.az("keyvault", "secret", "show", "--id", secret["id"], "--query", "value")
            raw = base64.b64decode(value)
            key = {"bek": raw} if encryption == "bitlocker" else {"passphrase": raw}
            yield secret["id"].rsplit("/", 1)[-1], secret.get("tags") or {}, key
    except azure.AzureError as exc:
        raise KeyVaultError(f"azure: {exc}", "azure") from None


def cmd_collect(args):
    """Collect a built-in artifact set (see `cdexp collect --list`)."""
    from . import targets

    if args.list:
        for name, target in targets.TARGETS.items():
            print(f"{name:<15} {target['description']}")
            if args.verbose:
                for pattern in target["patterns"]:
                    print(f"    {pattern}")
        return
    if not args.disk or not args.output:
        raise SystemExit("usage: cdexp collect DISK -o OUTPUT [-t TARGET ...]")
    session = Session(args)
    names = args.target or targets.DEFAULTS.get(session.volume.fs_type)
    if not names:
        raise SystemExit(f"no default targets for {session.volume.fs_type}; pass -t (see --list)")
    case_insensitive = session.volume.fs_type in ("ntfs", "fat", "exfat")
    try:
        selected = list(targets.select(session.index, names, case_insensitive, include_deleted=args.deleted))
        if not args.no_streams:  # e.g. Zone.Identifier on downloads, or data hidden in a stream
            expanded, seen = [], set()
            for entry, stream in selected:
                for item in [(entry, stream)] if stream else _with_streams([entry]):
                    if (item[0]["id"], item[1]) not in seen:
                        seen.add((item[0]["id"], item[1]))
                        expanded.append(item)
            selected = expanded
    except KeyError as exc:
        raise SystemExit(str(exc).strip("'\""))
    total = sum((json.loads(e["streams"] or "{}").get(st, 0) if st else (e["size"] or 0)) for e, st in selected)
    log(f"targets {', '.join(names)}: {len(selected)} files, {_size(total)}")
    if args.dry_run:
        for entry, stream in selected:
            print(_printable(entry["path"] + (f":{stream}" if stream else "")))
        session.close()
        return
    failed = _export(session, selected, Path(args.output), note=f"collect {','.join(names)}")
    session.close()
    if failed:
        sys.exit(1)


def cmd_diff(args):
    """Compare two volumes' indexes: files added, removed and modified (live entries only)."""
    import argparse as _argparse

    a = Session(_argparse.Namespace(disk=args.disk_a, volume=args.volume_a, rebuild=False))
    b = Session(_argparse.Namespace(disk=args.disk_b, volume=args.volume_b, rebuild=False))
    case_insensitive = a.case_insensitive and b.case_insensitive

    def entries(session):
        rows = {}
        for row in session.index.db.execute("SELECT * FROM entries WHERE deleted = 0"):
            key = row["path"].lower() if case_insensitive else row["path"]
            rows[key] = row
        return rows

    old, new = entries(a), entries(b)
    changes = []
    for key in sorted(set(old) | set(new)):
        before, after = old.get(key), new.get(key)
        if before is None:
            changes.append(("added", after, None))
        elif after is None:
            changes.append(("removed", before, None))
        elif before["kind"] != "dir" or after["kind"] != "dir":
            what = []
            if before["kind"] != after["kind"]:
                what.append(f"kind {before['kind']} -> {after['kind']}")
            if before["size"] != after["size"]:
                what.append(f"size {before['size']} -> {after['size']}")
            if before["mtime"] != after["mtime"]:
                what.append(f"modified {_time(before['mtime'])} -> {_time(after['mtime'])}")
            if before["ref"] != after["ref"] and a.volume.fs_type == b.volume.fs_type:
                what.append(f"record {before['ref']} -> {after['ref']}")
            if (before["streams"] or "{}") != (after["streams"] or "{}"):
                what.append("streams changed")
            if what:
                changes.append(("modified", after, "; ".join(what)))
    if args.only:
        changes = [change for change in changes if change[0] in args.only]
    if args.json:
        print(json.dumps([{"change": c, "path": r["path"], "kind": r["kind"], "size": r["size"], "detail": d}
                          for c, r, d in changes], indent=1))
    else:
        marks = {"added": "+", "removed": "-", "modified": "M"}
        for change, row, detail in changes:
            print(f"{marks[change]} {_printable(row['path'])}" + (f"   ({detail})" if detail else ""))
    counts = {c: sum(1 for x in changes if x[0] == c) for c in ("added", "removed", "modified")}
    log(f"{counts['added']} added, {counts['removed']} removed, {counts['modified']} modified")
    a.close()
    b.close()


def _when(text: str | None) -> int | None:
    """An ISO 8601 time (UTC unless it says otherwise) as ns since 1970."""
    if text is None:
        return None
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        raise SystemExit(f"not an ISO 8601 time: {text!r} (for example 2026-10-12T21:19:43Z)")
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    delta = moment - _EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000


def cmd_journal(args):
    """List the NTFS change journal ($UsnJrnl:$J) with reasons and reconstructed paths (see cdexp/journal.py)."""
    import csv
    from collections import Counter

    from . import journal

    session = Session(args)
    if session.volume.fs_type != "ntfs":
        raise SystemExit("journal works on NTFS volumes only")
    try:
        rules = journal.load_rules(args.rules) if args.rules else []
        wanted = journal.Filter(journal.reason_mask(args.reason or []), _when(args.since), _when(args.until),
                                args.name, args.ref)
    except (ValueError, OSError) as exc:
        raise SystemExit(str(exc))
    try:
        session.volume.fs.mft.get("$Extend/$UsnJrnl")
    except Exception:
        raise SystemExit("this volume has no change journal: it was never turned on (Windows turns it on for "
                         "system volumes, not always for data volumes) or it was deleted (fsutil usn "
                         "deletejournal); `journal` on an older snapshot or shadow copy may still find one")
    live = dict(session.index.db.execute(
        "SELECT ref, path FROM entries WHERE deleted = 0 AND kind = 'dir' AND ref IS NOT NULL"))
    paths = journal.Paths(session.volume.fs, live)
    versions: Counter = Counter()
    summary = journal.Summary()
    out = open(args.output, "w", newline="") if args.output else sys.stdout
    writer = csv.writer(out) if args.format == "csv" else None
    if writer and not args.summary:
        writer.writerow(["usn", "time", "reasons", "file", "parent", "name", "path", "attributes", "source",
                         "security_id", "version"] + (["rules"] if rules else []))
    listed = 0
    try:
        for record in journal.read(session.volume, session.disk, log, Counter()):
            paths.learn_ahead(record)
        for record in journal.read(session.volume, session.disk, lambda *_: None, versions):
            paths.learn(record)
            if not wanted.match(record):
                continue
            record.path = paths.path(record)
            record.rules = [rule.id for rule in rules if rule.match(record)]
            if rules and not record.rules:
                continue
            summary.add(record)
            if args.summary:
                continue
            listed += 1
            reasons = "|".join(journal.flag_names(record.reason, journal.REASONS))
            if args.format == "bodyfile":
                out.write(journal.bodyfile_line(record, _printable) + "\n")
            elif args.format == "json":
                out.write(json.dumps({
                    "usn": record.usn, "time": _time_full(record.time), "reasons": reasons.split("|"),
                    "file": f"{record.ref[0]}-{record.ref[1]}", "parent": f"{record.parent[0]}-{record.parent[1]}",
                    "name": record.name, "path": record.path,
                    "attributes": journal.flag_names(record.attributes, journal.ATTRIBUTES),
                    "source": journal.flag_names(record.source, journal.SOURCES),
                    "security_id": record.security_id, "version": record.version,
                    **({"rules": record.rules} if rules else {})}) + "\n")
            else:
                writer.writerow([record.usn, _time_full(record.time), reasons, f"{record.ref[0]}-{record.ref[1]}",
                                 f"{record.parent[0]}-{record.parent[1]}", record.name, record.path,
                                 "|".join(journal.flag_names(record.attributes, journal.ATTRIBUTES)),
                                 "|".join(journal.flag_names(record.source, journal.SOURCES)), record.security_id,
                                 record.version] + (["|".join(record.rules)] if rules else []))
    except Exception as exc:
        if isinstance(exc, (SystemExit, KeyboardInterrupt)):
            raise
        raise SystemExit(f"the change journal is not readable: {type(exc).__name__}: {exc}")
    finally:
        if args.output:
            out.close()
    if args.summary:
        report = summary.as_dict(_time_full)
        if args.format == "json":
            print(json.dumps(report, indent=2))
        else:
            for key, value in report.items():
                if isinstance(value, dict):
                    print(f"{key}:")
                    for k, v in value.items():
                        print(f"  {v:>9}  {_printable(k)}")
                elif isinstance(value, list):
                    print(f"{key}:")
                    for item in value:
                        print(f"  {item['deletions']:>9}  {item['minute']}  {_printable(item['directory'])}")
                else:
                    print(f"{key}: {value}")
    if versions[4]:
        log(f"{versions[4]} range-tracking records (version 4) not listed")
    if not args.summary:
        log(f"{listed} of {sum(versions[v] for v in (2, 3))} records listed"
            + (f" ({len([r for r in rules])} rules)" if rules else ""))
    session.close()


def cmd_index_slack(args):
    """Recover entries from the slack of directory indexes ($I30), see cdexp/indexslack.py."""
    import csv

    from . import indexslack
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    session = Session(args)
    if session.volume.fs_type != "ntfs":
        raise SystemExit("index-slack works on NTFS volumes only")
    volume, fs, db = session.volume, session.volume.fs, session.index.db
    root = session.entry(args.path)["path"]
    if root == "/":
        rows = db.execute("SELECT ref, path FROM entries WHERE deleted = 0 AND kind = 'dir' AND ref IS NOT NULL")
    else:
        like = root.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "/%"
        rows = db.execute("SELECT ref, path FROM entries WHERE deleted = 0 AND kind = 'dir' AND ref IS NOT NULL "
                          "AND (path = ? OR path LIKE ? ESCAPE '\\')", (root, like))
    directories = dict(rows.fetchall())
    if volume.is_contiguous:
        ranges = []
        for segment in directories:
            try:
                runs = fs.mft.get(segment).dataruns("$I30", ATTRIBUTE_TYPE_CODE.INDEX_ALLOCATION)
            except Exception:
                continue
            ranges += [(volume.offset + lcn * fs.cluster_size, count * fs.cluster_size)
                       for lcn, count in runs if lcn is not None]
        if ranges:
            log(f"prefetching the $I30 indexes of {len(directories)} directories "
                f"({sum(length for _, length in ranges) / 2**20:.0f} MiB)")
            session.disk.prefetch_ranges(ranges)
    segments = fs.mft.get(0).size() // fs._record_size

    def current_path(segment):
        row = db.execute("SELECT path FROM entries WHERE ref = ? AND deleted = 0 LIMIT 1", (segment,)).fetchone()
        return row[0] if row else None

    out = open(args.output, "w", newline="") if args.output else sys.stdout
    writer = csv.writer(out) if args.format == "csv" else None
    if writer:
        writer.writerow(["path", "status", "now", "file", "created", "modified", "changed", "accessed", "size",
                         "allocated", "namespace", "directory_ref", "vcn", "offset", "free_block", "copies"])
    records: dict = {}
    counts: dict[str, int] = {}
    unreadable = 0
    namespaces = {0: "POSIX", 1: "WIN32", 2: "DOS", 3: "WIN32_AND_DOS"}
    for number, (segment, directory) in enumerate(sorted(directories.items(), key=lambda item: item[1])):
        if number and number % 5000 == 0:
            log(f"{number} of {len(directories)} directories")
        try:
            hits = indexslack.scan_directory(fs, segment, segments)
            live = indexslack.live_entries(fs, segment) if hits else set()
        except Exception:
            unreadable += 1
            continue
        for hit in hits:
            indexslack.classify(fs, hit, live, current_path, records)
            counts[hit.status] = counts.get(hit.status, 0) + 1
            if hit.status in indexslack.HIDDEN and not args.all:
                continue
            path = f"{'' if directory == '/' else directory}/{hit.name}"
            ref = f"{hit.ref[0]}-{hit.ref[1]}" if hit.ref else ""
            b, m, c, a = (_time_full(t) for t in hit.times)
            if args.format == "bodyfile":
                seconds = [str(t // 1_000_000_000) for t in (hit.times[3], hit.times[1], hit.times[2], hit.times[0])]
                out.write("|".join(["0", f"{_printable(path)} ($I30 slack: {hit.status})".replace("|", "\\|"),
                                    str(hit.ref[0] if hit.ref else 0), "r/rrwxr-xr-x", "0", "0", str(hit.size),
                                    *seconds]) + "\n")
            elif args.format == "json":
                out.write(json.dumps({
                    "path": path, "status": hit.status, "now": hit.now or None, "file": ref or None,
                    "created": b, "modified": m, "changed": c, "accessed": a, "size": hit.size,
                    "allocated": hit.allocated, "namespace": namespaces[hit.namespace], "directory_ref": segment,
                    "vcn": hit.vcn, "offset": hit.offset, "free_block": hit.free_block, "copies": hit.copies}) + "\n")
            else:
                writer.writerow([path, hit.status, hit.now, ref, b, m, c, a, hit.size, hit.allocated,
                                 namespaces[hit.namespace], segment, hit.vcn, hit.offset, int(hit.free_block),
                                 hit.copies])
    if args.output:
        out.close()
    shown = ", ".join(f"{count} {status}" for status, count in sorted(counts.items()))
    log(f"{len(directories)} directories scanned ({unreadable} unreadable): {shown or 'no entries in slack'}"
        + ("" if args.all else "; stale copies of live entries not listed (--all)"))
    session.close()


def cmd_check_volume(args):
    """Structural NTFS checks: $MFTMirr, the backup boot sector and $BadClus (see cdexp/volcheck.py)."""
    from . import extendcheck, mftmirror, volcheck

    session = Session(args)
    if session.volume.fs_type != "ntfs":
        raise SystemExit("check-volume works on NTFS volumes only")
    volume = session.volume
    paths = dict(session.index.db.execute(
        "SELECT ref, path FROM entries WHERE deleted = 0 AND ref IS NOT NULL ORDER BY path DESC"))
    mirror = mftmirror.compare(volume.fh)
    boot = volcheck.check_boot(volume, session.disk)
    bad = volcheck.bad_clusters(volume)
    findings = []
    if mftmirror.describe(mirror):
        findings.append({"check": "mftmirr", "severity": "inconsistent", "detail": mftmirror.describe(mirror)})
    if getattr(volume.fs, "cdexp_mirrored", None):
        findings.append({"check": "mftmirr", "severity": "inconsistent",
                         "detail": f"$MFT records {volume.fs.cdexp_mirrored} are broken; the volume was opened "
                                   f"through $MFTMirr's copies"})
    if boot["status"] == "differs":
        findings.append({"check": "boot", "severity": "inconsistent",
                         "detail": f"the backup boot sector ({boot['where']}, byte {boot['offset']}) differs from "
                                   f"the boot sector in: {', '.join(boot['regions'])}. One of them was changed "
                                   f"after formatting (bootkits and wipers change the boot sector)"})
    elif boot["status"] == "not found":
        findings.append({"check": "boot", "severity": "note",
                         "detail": "no backup boot sector found in the volume's last sector or just after the "
                                   "partition"})
    if bad:
        clusters = sum(count for _, count in bad)
        findings.append({"check": "badclus", "severity": "inconsistent",
                         "detail": f"$BadClus marks {clusters} cluster(s) bad in {len(bad)} run(s) (LCN "
                                   + ", ".join(f"{lcn}+{count}" for lcn, count in bad[:10])
                                   + "). A virtual disk has no bad sectors: data may be hidden there. Export "
                                     "them with --extract-bad"})
    extend_coverage, extend_findings = extendcheck.check(volume, paths, log)
    findings += [{"check": f.check, "severity": "inconsistent", "path": f.path, "ref": f.ref, "detail": f.detail}
                 for f in extend_findings]
    extracted = volcheck.extract_bad(volume, session.disk, bad, Path(args.extract_bad)) if args.extract_bad and bad else []
    coverage = {"mftmirr": f"{mirror.get('records', 0)} records compared",
                "boot": boot["status"] + (f" ({boot['where']})" if "where" in boot else ""),
                "badclus": f"{sum(c for _, c in bad)} bad cluster(s)", **extend_coverage}
    if args.json:
        print(json.dumps({"volume": volume.label, "coverage": coverage, "findings": findings,
                          "extracted": extracted}, indent=2))
    else:
        for name, value in coverage.items():
            print(f"{name}: {value}")
        print(f"{len(findings)} finding(s)" + (":" if findings else ""))
        for f in findings:
            where = f"{_printable(f['path'])}  @{f['ref']}: " if "path" in f else ""
            print(f"[{f['check']}] {f['severity']}: {where}{_printable(f['detail'])}")
        for item in extracted:
            print(f"extracted LCN {item['lcn']}+{item['clusters']} to {item['file']}  sha256={item['sha256']}")
    session.close()


def cmd_check_times(args):
    """Cross-check NTFS timestamps against $I30, $UsnJrnl and $LogFile (see cdexp/timecheck.py)."""
    from . import timecheck

    session = Session(args)
    if session.volume.fs_type != "ntfs":
        raise SystemExit("check-times works on NTFS volumes only")
    root = session.entry(args.path)["path"]
    db = session.index.db
    if root == "/":
        rows = db.execute("SELECT ref, path, kind FROM entries WHERE deleted = 0 AND ref IS NOT NULL").fetchall()
    else:
        like = root.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "/%"
        rows = db.execute("SELECT ref, path, kind FROM entries WHERE deleted = 0 AND ref IS NOT NULL AND "
                          "(path = ? OR path LIKE ? ESCAPE '\\')", (root, like)).fetchall()
    paths: dict[int, str] = {}
    for ref, path, _ in rows:
        paths.setdefault(ref, path)
    directories = sorted({ref for ref, _, kind in rows if kind == "dir"})
    wanted = None if root == "/" else set(paths)
    checks = args.only or ["mftmirr", "i30", "usn", "logfile"] + (["history"] if args.history else [])
    started = time.perf_counter()
    reports = {}
    stitched = log_records = log_from = None
    history_lines: list[str] = []
    copies = None
    if args.history or args.also:
        from . import history

        others = []
        for spec in args.also:
            name, _, label = spec.rpartition(":") if ":" in spec and not spec.startswith(("http:", "https:")) \
                else (spec, "", "")
            name = name or spec
            other = open_any(resolve_source(name))
            others.append((name, other, label or session.volume.label, load_keys(name)))
        try:
            copies = history.gather(session.disk, session.volume.label, session.keys, others, log)
        except ValueError as exc:
            raise SystemExit(str(exc))
        log(f"history: {len(copies) - 1} older cop{'y' if len(copies) == 2 else 'ies'} of volume {session.volume.label}")
        journals = history.read_journals(copies, log)
        stitched = history.stitch_journals(journals)
        log_records, log_from, log_lines = history.stitch_logs(copies, log)
        history_lines = stitched.windows + log_lines
    if "mftmirr" in checks:
        from .mftmirror import NAMES, compare, describe

        mirror = compare(session.volume.fh)
        report = timecheck.Report(coverage={"records compared": mirror.get("records", 0)})
        if describe(mirror):
            for item in mirror["differ"]:
                report.findings.append(timecheck.Finding(
                    "mftmirr", item["record"], f"/{NAMES[item['record']]}", describe({"differ": [item]})))
        if getattr(session.volume.fs, "cdexp_mirrored", None):
            report.coverage["opened through the mirror"] = session.volume.fs.cdexp_mirrored
        reports["mftmirr"] = report
    if "i30" in checks:
        log("check 1/3: $I30 index entries")
        reports["i30"] = timecheck.check_i30(session.volume, session.disk, db, directories, paths, log)
    if "usn" in checks:
        log("check 2/3: $UsnJrnl change journal")
        if stitched is not None:
            window = (f"stitched from {len(copies)} copies, continuous since {timecheck._fmt(stitched.continuous_since)}"
                      if stitched.continuous_since else "empty")
            reports["usn"] = timecheck.check_usn(session.volume, session.disk, wanted, paths, log,
                                                 records=stitched.records, window=window)
        else:
            reports["usn"] = timecheck.check_usn(session.volume, session.disk, wanted, paths, log)
    if "logfile" in checks:
        log("check 3/3: $LogFile")
        # Time changes made through the API are in the change journal; the $LogFile check needs them.
        journal = reports.get("usn") or timecheck.check_usn(
            session.volume, session.disk, wanted, paths, log, records=stitched.records if stitched else None)
        reports["logfile"] = timecheck.check_logfile(
            session.volume, session.disk, wanted, paths, log, api_changed=journal.api_changed,
            tunneled=journal.tunneled, records=log_records, continuous_from=log_from,
            journal_from=stitched.continuous_since if stitched else None)
    if "history" in checks and copies is not None:
        log("check 4/4: older copies of the MFT")
        journal = reports.get("usn") or timecheck.check_usn(
            session.volume, session.disk, wanted, paths, log, records=stitched.records)
        reports["history"] = history.check_history(copies, wanted, paths, journal.api_changed,
                                                   stitched.continuous_since, log)
        for gap in stitched.gaps:
            reports["history"].findings.append(timecheck.Finding(
                "history", 0, "/$Extend/$UsnJrnl",
                f"the stitched change journals have a gap between USN {gap[0]} and {gap[1]}: records were "
                f"lost between the copies, so older ones are reported but not relied on", "note"))
        for before, after in stitched.id_changes:
            reports["history"].findings.append(timecheck.Finding(
                "history", 0, "/$Extend/$UsnJrnl",
                f"the change journal has a different ID in {after} than in {before}: it was deleted and "
                f"recreated in between (fsutil usn deletejournal is an anti-forensic step; some backup and "
                f"indexing software also does it)", "note"))
    # A file with an 8.3 name has two index entries: report each finding once.
    findings = list({(f.check, f.ref, f.detail.split(" in its directory")[0]): f
                     for report in reports.values() for f in report.findings}.values())
    if args.json:
        print(json.dumps({"volume": session.volume.label, "path": root, "copies": history_lines,
                          "coverage": {name: report.coverage for name, report in reports.items()},
                          "findings": [vars(f) for f in findings]}, indent=2))
    else:
        for line in history_lines:
            print(f"copy {line}")
        for name, report in reports.items():
            print(f"{name}: " + "; ".join(f"{k} {v}" for k, v in report.coverage.items()))
        print(f"{len(findings)} finding(s)" + (":" if findings else ""))
        for f in sorted(findings, key=lambda f: (f.path, f.check)):
            print(f"[{f.check}] {f.severity}: {_shown(f.path, path=True)}  @{f.ref}\n    {_printable(f.detail)}")
    log(f"{time.perf_counter() - started:.1f} s; {session.disk.stats}")
    session.close()


def cmd_timeline(args):
    """Write a Sleuth Kit bodyfile (mactime-compatible) of every indexed entry."""
    session = Session(args)
    out = open(args.output, "w") if args.output else sys.stdout

    def seconds(ns):
        return 0 if ns is None else int(ns) // 1_000_000_000

    for row in session.index.timeline(include_deleted=not args.no_deleted):
        name = _printable(row["path"]) + (" (deleted)" if row["deleted"] else "")
        mode = {"dir": "d/drwxr-xr-x", "file": "r/rrwxr-xr-x", "symlink": "l/lrwxrwxrwx"}.get(row["kind"], "-/----------")
        fields = ["0", name.replace("|", "\\|"), str(row["ref"] or 0), mode, "0", "0", str(row["size"] or 0),
                  str(seconds(row["atime"])), str(seconds(row["mtime"])), str(seconds(row["ctime"])),
                  str(seconds(row["btime"]))]
        out.write("|".join(fields) + "\n")
        if row["fn_btime"] is not None:  # NTFS $FILE_NAME times, useful for spotting timestomping
            out.write("|".join(["0", name.replace("|", "\\|") + " ($FILE_NAME)", str(row["ref"] or 0), mode, "0", "0",
                                str(row["size"] or 0), str(seconds(row["fn_atime"])), str(seconds(row["fn_mtime"])),
                                str(seconds(row["fn_ctime"])), str(seconds(row["fn_btime"]))]) + "\n")
    if args.output:
        out.close()
    session.close()


def cmd_pageranges(args):
    session = Session(args, need_volume=False)
    disk = session.disk
    if disk.allocated is None:
        raise SystemExit("this source does not support Get Page Ranges")
    for start, end in disk.allocated:
        print(f"{start}\t{end}\t{end - start}")
    used = sum(end - start for start, end in disk.allocated)
    log(f"{len(disk.allocated)} ranges, {used / 2**30:.2f} GiB written of {disk.size / 2**30:.2f} GiB")
    session.close()



# -- azure -----------------------------------------------------------------------------------

def _azure_state_file() -> Path:
    return CONFIG / "azure.json"


def _azure_state() -> dict:
    path = _azure_state_file()
    return json.loads(path.read_text()) if path.exists() else {}


def _save_azure_state(state: dict) -> None:
    from .azure import write_secret

    write_secret(_azure_state_file(), json.dumps(state, indent=2))


def _parse_duration(text: str) -> int:
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    if text[-1:].lower() in units:
        return int(float(text[:-1]) * units[text[-1].lower()])
    return int(text)


def _azure(func):
    def wrapper(args):
        from .azure import AzureError

        try:
            func(args)
        except AzureError as exc:
            raise SystemExit(f"azure: {exc}")
    return wrapper


@_azure
def cmd_azure_disks(args):
    from . import azure

    subs = [{"id": args.subscription, "name": args.subscription}] if args.subscription else azure.subscriptions()
    if not args.all_subscriptions and not args.subscription:
        subs = [s for s in subs if s.get("isDefault")] or subs[:1]
    for sub in subs:
        print(f"# subscription {sub['name']} ({sub['id']})")
        for kind in ("disk", "snapshot"):
            for r in azure.list_resources(kind, sub["id"]):
                state = r.get("state") or "-"
                extra = f"vm={r['managedBy'].rsplit('/', 1)[-1]}" if r.get("managedBy") else ""
                if kind == "snapshot" and r.get("source"):
                    extra = f"from={r['source'].rsplit('/', 1)[-1]}"
                print(f"{kind:8} {r['name']:<55} {r['resourceGroup']:<16} {r['location']:<14} "
                      f"{(r.get('osType') or '-'):<8} {r.get('sizeGb') or '?':>5}G {state:<11} {extra}")
                warning = azure.readability_warning(r)
                if warning:
                    print(f"         ! {warning}")


@_azure
def cmd_azure_open(args):
    from . import azure

    target = azure.find(args.target, args.subscription)
    warning = azure.readability_warning(target) if "ade" in target else None
    if warning:
        log(f"warning: {warning}")
    created = False
    if target["kind"] == "disk":
        if not args.snapshot:
            raise SystemExit(
                f"{target['name']} is a disk. Cloud Disk Explorer reads snapshots so the disk itself is never touched.\n"
                f"Re-run with --snapshot to create an incremental snapshot of it (this writes to your subscription)."
            )
        log(f"creating incremental snapshot of {target['name']}")
        snapshot_id = azure.create_snapshot(target["id"])
        created = True
        log(f"created {snapshot_id}")
    else:
        snapshot_id = target["id"]

    seconds = _parse_duration(args.duration)
    log(f"granting read-only access for {args.duration}")
    url = azure.grant_read(snapshot_id, seconds)
    sas_file = CONFIG / "sas" / args.name
    azure.write_secret(sas_file, url)

    sources = _load_sources()
    sources[args.name] = f"@{sas_file}"
    _save_sources(sources)
    state = _azure_state()
    previous = state.get(args.name, {})
    state[args.name] = {
        "snapshot": snapshot_id,
        "created_by_cdexp": created or (_created_by_us(previous) and previous.get("snapshot") == snapshot_id),
        "expires": int(time.time()) + seconds,
    }
    _save_azure_state(state)
    log(f"saved as {args.name!r}; try: cdexp info {args.name}")


@_azure
def cmd_azure_renew(args):
    from . import azure

    state = _azure_state()
    if args.name not in state:
        raise SystemExit(f"{args.name!r} was not opened with `cdexp azure open`")
    seconds = _parse_duration(args.duration)
    url = azure.grant_read(state[args.name]["snapshot"], seconds)
    azure.write_secret(CONFIG / "sas" / args.name, url)
    state[args.name]["expires"] = int(time.time()) + seconds
    _save_azure_state(state)
    log(f"renewed {args.name} for {args.duration}")


@_azure
def cmd_azure_close(args):
    from . import azure

    state = _azure_state()
    entry = state.get(args.name)
    if entry is None:
        raise SystemExit(f"{args.name!r} was not opened with `cdexp azure open`")
    if args.delete_snapshot and not _created_by_us(entry):
        raise SystemExit("refusing to delete a snapshot Cloud Disk Explorer did not create (nothing was changed)")
    azure.revoke(entry["snapshot"])
    log(f"revoked access to {entry['snapshot'].rsplit('/', 1)[-1]}")
    if args.delete_snapshot:
        azure.delete_snapshot(entry["snapshot"])
        log("deleted snapshot")
    (CONFIG / "sas" / args.name).unlink(missing_ok=True)
    sources = _load_sources()
    sources.pop(args.name, None)
    _save_sources(sources)
    del state[args.name]
    _save_azure_state(state)
    log("the local cache is kept; delete it with `rm -r` on the path from `cdexp info` if no longer needed")


# -- argument parsing ------------------------------------------------------------------------

def build_parser(prog: str = "cdexp") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Cloud Disk Explorer: browse and extract files from Azure disk VHDs over a SAS URL, without downloading the disk.",
    )
    from . import __version__

    parser.add_argument("--version", action="version", version=f"Cloud Disk Explorer {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def disk_command(name, func, help, volume=True):
        p = sub.add_parser(name, help=help)
        p.add_argument("disk", help="saved name, '-' for $CDEXP_URL, a SAS URL, or a local image path")
        if volume:
            p.add_argument("-v", "--volume", default="auto", help="volume label from `info` (default: largest)")
        p.set_defaults(func=func)
        return p

    p = sub.add_parser("add", help="save a SAS URL under a short name (stored with 0600 permissions)")
    p.add_argument("name")
    p.add_argument("url", help="the URL, '-' to read it from stdin, or @FILE to read it from a file")
    p.set_defaults(func=cmd_add)

    p = sub.add_parser("sources", help="list saved disks")
    p.set_defaults(func=cmd_sources)

    disk_command("info", cmd_info, "show disk layout, volumes and filesystems", volume=False)
    disk_command("index", cmd_index, "(re)build the file index for a volume")
    disk_command("pageranges", cmd_pageranges, "list the ranges of the disk that were ever written", volume=False)

    p = disk_command("ls", cmd_ls, "list a directory")
    p.add_argument("path", nargs="?", default="/")
    p.add_argument("-l", "--long", action="store_true", help="show size, modified and created times")
    p.add_argument("--no-deleted", action="store_true", help="hide deleted entries")

    p = disk_command("tree", cmd_tree, "show a directory tree")
    p.add_argument("path", nargs="?", default="/")
    p.add_argument("-d", "--depth", type=int)
    p.add_argument("--no-deleted", action="store_true")

    p = disk_command("find", cmd_find, "find entries by name (wildcards * and ?)")
    p.add_argument("pattern")
    p.add_argument("--no-deleted", action="store_true")
    p.add_argument("--with", dest="with_", action="append", choices=sorted(WITH_FILTERS),
                   help="only entries that have this (repeatable; all must match). NTFS: extended attributes, "
                        "a TxF marker, an object ID, an 8.3 short name, or one not derived from the long name; "
                        "truncated-times: created, modified and accessed at whole seconds or milliseconds, but "
                        "changed not (what SetFileTime-based forgery tools leave, and package extractors too)")

    p = disk_command("cat", cmd_cat, "write a file (or NTFS PATH:STREAM) to stdout")
    p.add_argument("path")
    p.add_argument("--record-slack", action="store_true",
                   help="NTFS: the bytes after the end of the file's MFT record (often earlier file names)")
    p.add_argument("--slack", action="store_true",
                   help="NTFS: only the file slack, from the end of the file to the end of its last cluster")
    p.add_argument("--raw", action="store_true",
                   help="NTFS: read past the valid data length as stored on disk (Windows reads zeros there)")

    p = disk_command("stat", cmd_stat, "show all metadata for one entry")
    p.add_argument("path")

    p = disk_command("cp", cmd_cp, "extract files with hashes and a CSV manifest")
    p.add_argument("paths", nargs="+")
    p.add_argument("-o", "--output", required=True, help="output directory")
    p.add_argument("-r", "--recursive", action="store_true")
    p.add_argument("--deleted", action="store_true", help="also extract deleted files (best effort)")
    p.add_argument("--no-streams", action="store_true",
                   help="NTFS: skip alternate data streams (exported by default as NAME[STREAM])")

    p = sub.add_parser("unlock", help="verify and save a key for a BitLocker or LUKS volume")
    p.add_argument("disk")
    p.add_argument("-v", "--volume", required=True, help="volume label from `info`")
    p.add_argument("--bek", help="BitLocker external key file (.BEK)")
    p.add_argument("--recovery-password", help="BitLocker 48-digit recovery password")
    p.add_argument("--passphrase", help="LUKS passphrase")
    p.add_argument("--keyfile", help="LUKS key file")
    p.add_argument("--keyvault", action="store_true", help="fetch the Azure Disk Encryption key from Key Vault")
    p.add_argument("--snapshot", help="with --keyvault: snapshot name or ID (default: from `azure open`)")
    p.add_argument("--vault", help="try every Azure Disk Encryption key in this Key Vault")
    p.add_argument("--header", metavar="LABEL:PATH",
                   help="detached LUKS header in a file on another volume (found automatically for Azure Disk Encryption)")
    p.set_defaults(func=cmd_unlock)

    p = sub.add_parser("collect", help="collect a built-in artifact set (Windows/Linux triage, Azure agent)")
    p.add_argument("disk", nargs="?", help="saved name, '-' for $CDEXP_URL, a SAS URL, or a local image path")
    p.add_argument("-v", "--volume", default="auto", help="volume label from `info` (default: largest)")
    p.add_argument("-o", "--output", help="output directory")
    p.add_argument("-t", "--target", action="append", help="target name (repeatable; default by filesystem)")
    p.add_argument("--list", action="store_true", help="list targets")
    p.add_argument("--verbose", action="store_true", help="with --list, show patterns")
    p.add_argument("--dry-run", action="store_true", help="list matching files without copying")
    p.add_argument("--deleted", action="store_true", help="include deleted files")
    p.add_argument("--no-streams", action="store_true", help="NTFS: skip alternate data streams of collected files")
    p.set_defaults(func=cmd_collect)

    p = sub.add_parser("diff", help="compare two volumes (e.g. a shadow copy and the live volume, or two snapshots)")
    p.add_argument("disk_a")
    p.add_argument("disk_b", help="may be the same disk as disk_a, with another volume")
    p.add_argument("--volume-a", "-a", default="auto", help="volume of disk_a (e.g. 1@vss1)")
    p.add_argument("--volume-b", "-b", default="auto")
    p.add_argument("--only", action="append", choices=["added", "removed", "modified"])
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_diff)

    p = disk_command("index-slack", cmd_index_slack,
                     "NTFS: recover deleted, renamed and moved entries from the slack of directory indexes ($I30)")
    p.add_argument("path", nargs="?", default="/", help="directory to scan, with all below it (default: /)")
    p.add_argument("--all", action="store_true", help="also list stale copies of entries the directory still has")
    p.add_argument("--format", choices=["csv", "json", "bodyfile"], default="csv",
                   help="csv (default), json (one entry per line) or bodyfile ($FILE_NAME times, for mactime)")
    p.add_argument("-o", "--output", help="write to this file instead of stdout")

    p = disk_command("journal", cmd_journal,
                     "NTFS: list the change journal ($UsnJrnl:$J): every change with its reasons and a path "
                     "reconstructed from the journal")
    p.add_argument("--format", choices=["csv", "json", "bodyfile"], default="csv",
                   help="csv (default), json (one record per line) or bodyfile (for mactime)")
    p.add_argument("-o", "--output", help="write to this file instead of stdout")
    p.add_argument("--reason", action="append", metavar="NAME[,NAME]",
                   help="only records with any of these reasons (FILE_CREATE, FILE_DELETE, RENAME_NEW_NAME, "
                        "BASIC_INFO_CHANGE, ...); repeatable")
    p.add_argument("--since", metavar="TIME", help="only records at or after this ISO 8601 time (UTC by default)")
    p.add_argument("--until", metavar="TIME", help="only records at or before this time")
    p.add_argument("--name", metavar="GLOB", help="only records whose name matches (wildcards * and ?; any case)")
    p.add_argument("--ref", type=int, metavar="SEGMENT", help="only records of this MFT segment or its children")
    p.add_argument("--rules", metavar="FILE|default",
                   help="only records that match a rule; ntfstool usn.analyze format, or 'default' for the "
                        "built-in set (credential theft, log deletion, web shells, staging)")
    p.add_argument("--summary", action="store_true",
                   help="totals instead of records: changes by reason, deletions and renames by directory, "
                        "the busiest minutes for deletion, rule matches")

    p = disk_command("check-volume", cmd_check_volume,
                     "NTFS: check the volume's structures: $MFTMirr against $MFT, the boot sector against its "
                     "backup, clusters $BadClus marks bad, and $Extend/$Reparse and $ObjId against the files")
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    p.add_argument("--extract-bad", metavar="DIR", help="write the clusters marked bad to DIR, with hashes")

    p = disk_command("check-times", cmd_check_times,
                     "NTFS: cross-check timestamps against $I30, $UsnJrnl and $LogFile (finds direct MFT writes "
                     "such as SetMace; reads about as much as indexing)")
    p.add_argument("path", nargs="?", default="/", help="check this directory and everything under it (default /)")
    p.add_argument("--only", action="append", choices=["mftmirr", "i30", "usn", "logfile", "history"],
                   help="run only these checks")
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    p.add_argument("--history", action="store_true",
                   help="also use older copies of the volume: its shadow copies and --also sources. Their "
                        "change journals and logs are stitched to the live ones, and each file's created time is "
                        "compared with every older copy's (reads each copy's MFT, journal and log too)")
    p.add_argument("--also", action="append", default=[], metavar="SOURCE[:VOLUME]",
                   help="with --history: an older snapshot of the same disk (saved name, URL or image), "
                        "its volume label defaulting to this one's; repeatable")

    p = disk_command("timeline", cmd_timeline, "write a bodyfile timeline (for mactime, Timesketch, etc.)")
    p.add_argument("-o", "--output")
    p.add_argument("--no-deleted", action="store_true")

    azure = sub.add_parser("azure", help="list Azure disks/snapshots and open them (uses your `az login`)")
    azure_sub = azure.add_subparsers(dest="azure_command", required=True)
    p = azure_sub.add_parser("disks", help="list managed disks and snapshots")
    p.add_argument("--subscription")
    p.add_argument("--all-subscriptions", action="store_true")
    p.set_defaults(func=cmd_azure_disks)
    p = azure_sub.add_parser("open", help="grant read-only SAS on a snapshot and save it under a name")
    p.add_argument("target", help="snapshot or disk name, or full resource ID")
    p.add_argument("--name", required=True, help="short name to use with other cdexp commands")
    p.add_argument("--snapshot", action="store_true", help="target is a disk: snapshot it first (writes to Azure)")
    p.add_argument("--duration", default="4h", help="SAS lifetime, e.g. 30m, 4h, 1d (default 4h)")
    p.add_argument("--subscription")
    p.set_defaults(func=cmd_azure_open)
    p = azure_sub.add_parser("renew", help="renew the SAS for a disk opened with `azure open`")
    p.add_argument("name")
    p.add_argument("--duration", default="4h")
    p.set_defaults(func=cmd_azure_renew)
    p = azure_sub.add_parser("close", help="revoke the SAS (and optionally delete a snapshot cdexp created)")
    p.add_argument("name")
    p.add_argument("--delete-snapshot", action="store_true")
    p.set_defaults(func=cmd_azure_close)
    from . import gui; gui.register(sub)  # noqa: E702
    return parser


def main(argv=None, prog: str = "cdexp"):
    # Caches, indexes, audit logs, keys and extracted evidence are private to this user.
    os.umask(0o077)
    migrate_legacy_dirs()
    args = build_parser(prog).parse_args(argv)
    try:
        args.func(args)
    except KeyboardInterrupt:
        sys.exit(130)
    except BrokenPipeError:
        sys.exit(0)
    except SystemExit:
        raise
    except Exception as exc:
        # Never print a raw traceback by default: exception text can carry SAS URLs or evidence data.
        if os.environ.get("CDEXP_DEBUG"):
            import traceback

            print(scrub("".join(traceback.format_exc())), file=sys.stderr)
        print(f"{prog}: error: {_printable(scrub(f'{type(exc).__name__}: {exc}'))}", file=sys.stderr)
        print("(set CDEXP_DEBUG=1 for details)", file=sys.stderr)
        sys.exit(2)


def launcher():
    """`CloudDiskExplorer`: the full-name command. With no arguments it opens the GUI; otherwise it is `cdexp`."""
    main(sys.argv[1:] or ["gui"], prog="CloudDiskExplorer")


if __name__ == "__main__":
    main()
