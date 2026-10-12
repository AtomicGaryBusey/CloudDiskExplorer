"""Server-side state for the GUI: open disks, volumes and indexes, shared safely between threads.

One disk object is kept per saved disk name. RemoteDisk's chunk access is thread-safe but its file
position is not, so every volume reads through its own DiskView (an independent position over the
shared disk). dissect parsers are not thread-safe either, so each volume has a lock around its
parser (`fs_lock`) and a separate lock around its SQLite index (`index_lock`), which lets browsing
continue while a long download holds the parser.
"""

from __future__ import annotations

import io
import json
import os
import re
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

from .. import cli
from ..blob import RemoteDisk
from ..disk import UnlockError, detect_encryption, detect_filesystem, open_source, read_footer, unlock, volumes
from ..index import SCHEMA, Index


class ApiError(Exception):
    """An error with an HTTP status and a short machine-readable code for the frontend."""

    def __init__(self, status: int, message: str, code: str = "error", **extra):
        super().__init__(message)
        self.status, self.message, self.code, self.extra = status, message, code, extra


_URL_QUERY = re.compile(r"""(https?://[^\s?#'"<>]+)\?[^\s'"<>)]*""")
# requests also reports bare paths ("with url: /disk.vhd?sv=...&sig=..."), so catch SAS-looking queries too.
_SAS_QUERY = re.compile(r"""\?[^\s'"<>)]*\b(?:sig|sv|se|sp|sr|st|spr|skoid|sktid|ske|sks|skv)=[^\s'"<>)]*""", re.I)


def scrub(text, secret: str | None = None) -> str:
    """Remove query strings (SAS tokens) from any URLs in a message."""
    text = str(text)
    if secret:
        text = text.replace(secret, "<redacted>")
    return _SAS_QUERY.sub("?<redacted>", _URL_QUERY.sub(r"\1?<redacted>", text))


def iso_time(ns) -> str | None:
    """Nanoseconds since the epoch as an RFC 3339 UTC string, keeping sub-second precision.

    Sent as a string because nanosecond integers exceed JavaScript's exact integer range.
    """
    if ns is None:
        return None
    seconds, fraction = divmod(int(ns), 1_000_000_000)
    try:
        text = datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    except (ValueError, OverflowError, OSError):
        return None
    if fraction:
        text += "." + f"{fraction:09d}".rstrip("0")
    return text + "Z"


def entry_json(row) -> dict:
    return {
        "path": row["path"],
        "parent_path": row["parent_path"],
        "name": row["name"],
        "kind": row["kind"],
        "size": row["size"],
        "ref": row["ref"],
        "deleted": bool(row["deleted"]),
        "btime": iso_time(row["btime"]),
        "mtime": iso_time(row["mtime"]),
        "ctime": iso_time(row["ctime"]),
        "atime": iso_time(row["atime"]),
        "fn_btime": iso_time(row["fn_btime"]),
        "fn_mtime": iso_time(row["fn_mtime"]),
        "link": row["link"],
        "streams": _streams(row),  # NTFS alternate data streams: {name: size}
    }


def _streams(row) -> dict:
    try:
        value = row["streams"]
    except (IndexError, KeyError):
        return {}
    try:
        streams = json.loads(value or "{}")
    except ValueError:
        return {}
    return streams if isinstance(streams, dict) else {}


class DiskView(io.RawIOBase):
    """An independent read position over a shared disk object."""

    def __init__(self, disk):
        super().__init__()
        self.disk = disk
        self.size = disk.size
        self._pos = 0

    def __getattr__(self, name):
        # cache_path, allocated, stats, prefetch_ranges, ... come from the shared disk.
        return getattr(self.__dict__["disk"], name)

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=io.SEEK_SET):
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self._pos, io.SEEK_END: self.size}[whence]
        self._pos = base + offset
        return self._pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self._pos
        n = max(0, min(n, self.size - self._pos))
        out = bytearray()
        disk = self.disk
        while n:
            if isinstance(disk, RemoteDisk):  # get_page is thread-safe; only the position isn't
                page, offset = divmod(self._pos, disk.page)
                piece = disk.get_page(page)[offset: offset + n]
            else:
                piece = os.pread(disk.fileno(), n, self._pos)
            if not piece:
                break
            out += piece
            self._pos += len(piece)
            n -= len(piece)
        return bytes(out)

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)

    def close(self):
        pass  # the shared disk is closed by its DiskState


class SharedIndex(Index):
    """An Index whose SQLite connection may be used from any thread (callers hold index_lock)."""

    def __init__(self, path: Path):
        self.path = path
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript(SCHEMA)
        self.db.row_factory = sqlite3.Row


def index_path(source: str, disk, label: str) -> Path:
    """Where the CLI keeps this volume's index, so the GUI and CLI share it."""
    fake = SimpleNamespace(source=source, disk=disk, volume=SimpleNamespace(label=label))
    return cli.Session.index_path.fget(fake)


def index_is_complete(path: Path) -> bool:
    if not path.exists():
        return False
    try:
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            return Index.complete.fget(SimpleNamespace(db=db))  # same rule (incl. schema) as the CLI
        finally:
            db.close()
    except sqlite3.Error:
        return False


def resolve_entry(index: Index, path: str, ref=None):
    """The entry at `path`; with `ref`, the one with that MFT segment / inode number.

    Several entries can share a path (a deleted file and its live replacement, same-named orphans),
    so the GUI always sends the ref of the row the user picked. "@N" paths work like the CLI's.
    """
    if ref is None and re.fullmatch(r"@\d+", path or ""):
        return index.lookup_ref(int(path[1:]))
    if ref is None:
        return index.lookup(path)
    try:
        ref = int(ref)
    except (TypeError, ValueError):
        raise ApiError(400, "ref must be an integer", "bad_ref") from None
    return next((row for row in index.lookup_all(path) if row["ref"] == ref), None)


class VolumeState:
    def __init__(self, disk_state: "DiskState", label: str):
        self.disk_state = disk_state
        self.label = label
        self.fs_lock = threading.RLock()
        self.index_lock = threading.Lock()
        self.volume = None
        self.index: SharedIndex | None = None
        self.index_job: str | None = None  # id of a running index build

    @property
    def index_path(self) -> Path:
        return index_path(self.disk_state.source, self.disk_state.disk, self.label)

    def open_volume(self):
        """The parsed volume (call with fs_lock held)."""
        if self.volume is None:
            view = DiskView(self.disk_state.disk)
            for vol in volumes(view, detect=False):
                if vol.label == self.label:
                    vol.encryption = detect_encryption(vol.fh)
                    if vol.encryption:
                        from .. import cli

                        key = cli.load_keys(self.disk_state.name).get(self.label)
                        if key is None:
                            raise ApiError(423, f"volume {self.label} is {vol.encryption}-encrypted; unlock it with "
                                                f"`azvhd unlock {self.disk_state.name} -v {self.label} ...`", "locked")
                        try:
                            unlock(vol, key)
                        except UnlockError as exc:
                            raise ApiError(423, str(exc), "locked") from None
                    vol.fs_type, vol.fs = detect_filesystem(vol.fh)
                    self.volume = vol
                    break
            else:
                raise ApiError(404, f"no volume {self.label!r}", "no_volume")
        return self.volume

    def get_index(self) -> SharedIndex | None:
        """The completed index, or None if it has not been built (call with index_lock held)."""
        if self.index is None:
            path = self.index_path
            if index_is_complete(path):
                self.index = SharedIndex(path)
        return self.index

    def is_indexed(self) -> bool:
        return self.index is not None or index_is_complete(self.index_path)

    def require_index(self) -> SharedIndex:
        index = self.get_index()
        if index is None:
            raise ApiError(409, f"volume {self.label} is not indexed yet", "not_indexed", job=self.index_job)
        return index

    def reset_index(self):
        with self.index_lock:
            if self.index is not None:
                self.index.db.close()
                self.index = None

    def close(self):
        self.reset_index()


class DiskState:
    def __init__(self, name: str, source: str, disk):
        self.name, self.source, self.disk = name, source, disk
        self.lock = threading.Lock()
        self._layout: dict | None = None
        self._volumes: dict[str, VolumeState] = {}

    def layout(self) -> dict:
        """Disk summary and volume list (filesystem detection is cached after the first call)."""
        with self.lock:
            if self._layout is None:
                disk = self.disk
                view = DiskView(disk)
                footer = read_footer(view)
                written = sum(end - start for start, end in disk.allocated) if disk.allocated is not None else None
                vols = []
                from .. import cli

                keys = cli.load_keys(self.name)
                # Filesystems inside encrypted volumes, as detected by earlier unlocks ("bitlocker:ntfs").
                cache = disk.cache_path / "volumes.json" if getattr(disk, "cache_path", None) else None
                known = json.loads(cache.read_text()) if cache and cache.exists() else {}
                for vol in volumes(view):
                    encryption = detect_encryption(vol.fh) if not vol.fs_type else None
                    fs_type, description = vol.fs_type, vol.description
                    if encryption:
                        inner = (known.get(vol.label) or "").partition(":")[2]
                        if vol.label in keys and inner and inner != "locked":
                            fs_type = inner
                            description = f"{encryption.capitalize()} (unlocked with saved key) · {description}"
                        else:
                            description = (f"{encryption.capitalize()}-encrypted, locked: run "
                                           f"`azvhd unlock {self.name} -v {vol.label} ...` · {description}")
                    vols.append({"label": vol.label, "size": vol.size, "fs_type": fs_type,
                                 "description": description, "offset": vol.offset,
                                 "encryption": encryption, "key_saved": bool(encryption and vol.label in keys)})
                self._layout = {
                    "size": disk.size,
                    "vhd": {"type": footer.disk_type, "size": footer.current_size} if footer else None,
                    "written_bytes": written,
                    "page_ranges": len(disk.allocated) if disk.allocated is not None else None,
                    "volumes": vols,
                }
            layout = dict(self._layout)
        layout["volumes"] = [dict(v, indexed=self.volume(v["label"]).is_indexed())
                             for v in layout["volumes"]]
        return layout

    def labels(self) -> list[str]:
        return [v["label"] for v in self.layout()["volumes"]]

    def volume(self, label: str) -> VolumeState:
        with self.lock:
            state = self._volumes.get(label)
            if state is None:
                state = self._volumes[label] = VolumeState(self, label)
            return state

    def secret(self) -> str | None:
        """The SAS query string, so responses can be checked for it."""
        if self.source.startswith(("http://", "https://")):
            return urlsplit(self.source).query or None
        return None

    def close(self):
        with self.lock:
            for state in self._volumes.values():
                state.close()
            self._volumes.clear()
        self.disk.close()


class Library:
    """Saved disks opened on demand and kept open for the life of the server."""

    def __init__(self):
        self.lock = threading.Lock()
        self._disks: dict[str, DiskState] = {}
        self._opening: dict[str, threading.Lock] = {}

    def disk(self, name: str) -> DiskState:
        with self.lock:
            state = self._disks.get(name)
            if state is not None:
                return state
            opening = self._opening.setdefault(name, threading.Lock())
        with opening:  # opening a remote disk takes a round trip or two; don't block other disks
            with self.lock:
                state = self._disks.get(name)
                if state is not None:
                    return state
            sources = cli._load_sources()
            if name not in sources:
                raise ApiError(404, f"unknown disk {name!r}", "no_disk")
            source = ""
            try:
                source = cli.resolve_source(name)
            except SystemExit as exc:
                raise ApiError(404, scrub(exc), "no_disk") from None
            except Exception:
                # Never include the exception text: it could quote the referenced file.
                raise ApiError(502, f"cannot read the URL file saved for {name!r}", "open_failed") from None
            if sources[name].startswith("@") and not source.startswith(("http://", "https://")):
                # The file did not hold a URL. Don't treat its contents as a path (or echo them).
                raise ApiError(502, f"the file saved for {name!r} does not contain an http(s) URL", "open_failed")
            try:
                disk = open_source(source, cache_dir=cli.CACHE)
            except SystemExit as exc:
                raise ApiError(404, scrub(exc), "no_disk") from None
            except Exception as exc:
                secret = urlsplit(source).query or None if source.startswith(("http://", "https://")) else None
                raise ApiError(502, f"cannot open disk {name!r}: {scrub(exc, secret)}", "open_failed") from None
            state = DiskState(name, source, disk)
            with self.lock:
                self._disks[name] = state
            return state

    def forget(self, name: str) -> None:
        """Close a disk so the next request reopens it (e.g. after its SAS URL was replaced)."""
        with self.lock:
            state = self._disks.pop(name, None)
        if state is not None:
            try:
                state.close()
            except Exception:
                pass

    def secrets(self) -> list[str]:
        with self.lock:
            return [s for s in (d.secret() for d in self._disks.values()) if s]

    def close(self):
        with self.lock:
            names = list(self._disks)
        for name in names:
            self.forget(name)
