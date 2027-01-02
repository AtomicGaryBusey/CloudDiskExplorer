"""The containers a Linux volume holds: what Docker, Podman and containerd wrote of their containers, pods, images and volumes, and
what they left that nothing names any more.

Where it looks. Docker: `/var/lib/docker`, a home's `.local/share/docker` (rootless), the snap's, and what `data-root` in a
daemon.json or `--data-root` in the service's unit names; with user namespaces remapped, the folder UID.GID in it. Podman, and what
shares its storage (Buildah, CRI-O): `/var/lib/containers/storage`, a home's `.local/share/containers/storage`, and what storage.conf
names. containerd, and Kubernetes on it: `/var/lib/containerd`, what `root` in its config.toml names, and the one a Docker daemon
runs itself. Both of Docker's stores are read wherever they are: its own (`overlay2`), and since Engine 29 on new installations containerd's; after
a change from one to the other the older one's data stays on the disk, where `docker ps` does not show it.

What it goes by. Docker: each container's `config.v2.json` and `hostconfig.json`, the image and layer folders, and `volumes/metadata.db`.
Podman: `db.sql` (SQLite) and the older `bolt_state.db`, which stays after a migration, and the storage's own containers.json, images.json and
layers.json. containerd: `meta.db` and each snapshotter's `metadata.db`. The layouts are those of the projects' own sources (Docker 29,
Podman 6.0 and 5.4, containerd 2).

What the rows say is what those files say, and whoever controls the machine can write them. The words are the engines'; nothing
here judges a setting. An environment variable is given by its name, and never its value: any can be a secret, and no list of names
tells which. A command is shown by its program and plain paths, by the rule of linuxnet.hook_shown; a label whose name or value names a
secret has its value left out by the same list of words, which is not complete.

`leftover` is what was found and nothing names: a layer, a container's folder with no settings, a volume. It says no more than
that. A removal leaves it, and so do a crash, a pull cut off, and another program with the same store. Where a list that could name it was
not read whole, nothing is called a leftover."""

from __future__ import annotations

import base64
import hashlib
import json
import posixpath
import re
import shlex
import tomllib
from collections import deque
from itertools import chain, islice

from . import bolt, bounded, files
from .bounded import Distinct, short
from .linuxnet import hook_shown, names_a_secret
from .unread import Notes, failed_because, unanswered

COLUMNS = ["engine", "store", "record", "id", "name", "image", "image_id", "state", "created", "started", "finished",
           "exit_code", "command", "mounts", "ports", "network", "namespaces", "restart", "privileged", "cap_add",
           "env_names", "labels", "log_path", "upper_path", "named_by", "source", "note"]

MAX_SETTINGS = 16 << 20         # bytes of one settings file (JSON, TOML, a unit) read
# Of one TOML file, of one line in it, and of all of them: Python's reader takes the square of a name's parts (a.a.a...), and of the
# parts of a [header] for each line below it. Real ones are a few KB
MAX_TOML, MAX_TOML_LINE, MAX_TOML_ALL = 256 << 10, 1024, 4 << 20
MAX_SQLITE = 256 << 20          # bytes of Podman's database read
MAX_OBJECTS = 100_000           # containers, images, volumes and layers of one store, of each
MAX_SHOWN = 200                 # labels, mounts, ports or variables of one row given
MAX_LINKS = 16                  # links followed to a place
MAX_WILD = 16                   # signs (* ? [) in one folder's part of a pattern
MAX_NAME = 255                  # bytes of a name in a folder, on Linux
MAX_PATH = 4096                 # characters of a path that is looked up (Linux's PATH_MAX is as many bytes)
MAX_STORES = 256                # stores, those that are named and not there too
MAX_HOMES = 10_000
MAX_PLACES = 10_000             # places that units and their drop-ins name, in all
MAX_ROWS = 1_000_000            # rows in all, those of the stores themselves apart
MAX_STEPS = 1_000_000           # names looked up in paths of more than LONG_WAY of them, links followed: in all
LONG_WAY = 100
MAX_TEXT = 256 << 20            # characters of all rows: a list can name one image with much to say a hundred thousand times
MAX_LISTED = 5_000_000          # entries of folders gone through, a folder as often as it is asked for; a link is LONG_WAY of them
MAX_NAMES = 128 << 20            # bytes of the snapshots' and layers' names of all bolt databases kept, with NAME_COSTS for each
NAME_COSTS = 300
MAX_DRIVERS = 16                # storage drivers of one store
# Bytes read, a file as often as it is asked for: a list can name one large file a million times, or links lead to it
MAX_READ = {"the configuration": 256 << 20, "a store": 1 << 30, "all": 8 << 30}

ENGINES = ("docker", "podman", "containerd")
RECORDS = ("store", "container", "pod", "image", "volume", "login", "leftover")

HEX = re.compile(r"[0-9a-f]{64}")
REMAPPED = re.compile(r"\d{1,10}\.\d{1,10}")
OVERLAYS = ("overlay2", "overlay", "fuse-overlayfs")     # Docker's drivers with an upper folder ID/diff
DRIVERS = (*OVERLAYS, "vfs", "btrfs", "zfs", "aufs", "devicemapper")
USUAL = "a usual place"
UNITS = ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")


class Store:
    def __init__(self, engine: str, path: str, named_by: str):
        self.engine, self.path, self.named_by = engine, path, Distinct(MAX_SHOWN)
        self.named_by.add(named_by)
        self.whole = True           # every list that names layers, containers or volumes was read whole
        self.said: list[str] = []
        self.loose: list[tuple] = []        # (what, its folder, the rows) that nothing names, until all is read


class _Disk:
    """The live files of the volume, by the paths a program on it would use: links in any part of one are followed."""

    def __init__(self, volume, disk, index, notes):
        self.volume, self.disk, self.index, self.notes = volume, disk, index, notes
        self.spent: dict[str | None, int] = {}         # {a store's engine and path, None for the configuration: bytes read}
        self.refused: set = set()
        self.steps = self.toml_read = self.listed = self.placed = self.names = 0

    def row(self, path: str):
        return next((row for row in self.index.lookup_all(path) if not row["deleted"]), None)

    def resolve(self, path: str):
        """The entry `path` leads to, or None."""
        if len(path) > MAX_PATH:
            return None
        left, here, links, steps = deque(p for p in path.split("/") if p), self.row("/"), 0, 0
        while left:
            steps += 1
            if steps > LONG_WAY:            # links to `a/../a/../a`, a hundred thousand of them, sixteen deep
                self.steps += 1
                if self.lost:
                    if self.steps == MAX_STEPS + 1:
                        self.notes.append(f"more than {MAX_STEPS} steps along paths made long: the rest of such paths are NOT FOLLOWED, and nothing is called a leftover")
                    return None
            part = left.popleft()
            if part == ".":
                continue
            if part == "..":
                here = self.row(posixpath.dirname(here["path"]))
                continue
            found = self.row(posixpath.join(here["path"], part))
            if found is not None and found["kind"] == "symlink" and found["link"]:
                links += 1
                if links > MAX_LINKS or len(found["link"]) > MAX_PATH:
                    return None
                left.extendleft(reversed([p for p in found["link"].split("/") if p]))
                if found["link"].startswith("/"):
                    here = self.row("/")
                continue
            if found is None or left and found["kind"] != "dir":
                return None
            here = found
        return here

    @property
    def lost(self) -> bool:
        """Whether a path was given up, so that something that is there may be told as not there."""
        return self.steps > MAX_STEPS

    def folder(self, path: str):
        row = self.resolve(path)
        return row if row is not None and row["kind"] == "dir" else None

    def children(self, path: str, store: Store | None = None, kind: str = "dir") -> list:
        """What is of `kind` in a folder, and the links that lead to such: the engines and systemd follow them. A link's row is its
        own, as its name is what counts (a container's id)."""
        row = self.folder(path)
        if row is None:
            return []
        if self.listed > MAX_LISTED:
            self.lacks(store, f"{row['path']}: not listed: more than {MAX_LISTED} entries were gone through before it")
            return []
        found = self.index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND parent_path = ? AND kind IN (?, 'symlink') ORDER BY name LIMIT ?",
                                      (row["path"], kind, MAX_OBJECTS + 1)).fetchall()
        if len(found) > MAX_OBJECTS:
            self.lacks(store, f"{row['path']}: more than {MAX_OBJECTS} entries, the rest are not read")
        out = []
        self.listed += len(found)
        for one in found[:MAX_OBJECTS]:
            if one["kind"] == "symlink":
                self.listed += LONG_WAY
                if kind == "file" and one["link"] == "/dev/null":           # systemd's way to turn a file off
                    continue
                target = self.resolve(one["path"])
                if target is None:
                    self.lacks(store, f"{one['path']}: a link that leads to nothing on this volume: not read")
                if target is None or target["kind"] != kind:
                    continue
            out.append(one)
        return out

    def most(self, store: Store, things, what: str, limit: int | None = None) -> list:
        """The first MAX_OBJECTS (or `limit`) of a list that the evidence gives; that there are more is said."""
        things, limit = list(things), limit or MAX_OBJECTS
        if len(things) > limit:
            self.lacks(store, f"{store.path}: more than {limit} {what}: the rest are not read")
        return things[:limit]

    def keeps(self, store: Store, path: str, name: bytes) -> bool:
        """Whether one more name of the bolt database at `path` may be kept: if so, it is counted. That the rest are not is said."""
        if self.names + len(name) + NAME_COSTS > MAX_NAMES:
            if ("names", path) not in self.refused:
                self.refused.add(("names", path))
                self.lacks(store, f"{path}: more than {MAX_NAMES} bytes of names of snapshots and layers in all: the rest are not read")
            return False
        self.names += len(name) + NAME_COSTS
        return True

    def drivers(self, store: Store, names) -> list:
        """The storage drivers of a store, those that are known first: folders made to look like more do not take their place."""
        return self.most(store, sorted(names, key=lambda name: (name not in DRIVERS, name)), "storage drivers", MAX_DRIVERS)

    def affords(self, size: int, store: Store | None) -> bool:
        """Whether `size` more bytes may be read for a store (or for the configuration), and for all of them: if so, they are counted."""
        key = (store.engine, store.path) if store is not None else None
        spent = self.spent.get(key, 0) + size
        if spent > MAX_READ["a store" if store is not None else "the configuration"] or sum(self.spent.values()) + size > MAX_READ["all"]:
            if key not in self.refused:
                self.refused.add(key)
                self.lacks(store, f"{store.path if store is not None else 'the configuration'}: more is named to read than is read for one place: "
                                  f"the rest is NOT READ")
            return False
        self.spent[key] = spent
        return True

    def lacks(self, store: Store | None, text: str) -> None:
        """Something that could not be read: a note, and where it is a store's, no leftover is told in it."""
        self.notes.append(text)
        if store is not None:
            store.whole = False
            store.said.append(text)

    def read(self, path: str, most: int = MAX_SETTINGS, store: Store | None = None) -> bytes | None:
        row = self.resolve(path)
        if row is None or row["kind"] != "file":
            return None
        if (row["size"] or 0) > most:
            self.lacks(store, f"{row['path']}: {row['size']} bytes, over the {most} read of such a file: not read")
            return None
        if not self.affords(row["size"] or 0, store):
            return None
        try:
            pieces, got, counted = [], 0, row["size"] or 0
            for piece in files.stream(self.volume, self.disk, row):         # (what comes can be more than the size recorded)
                pieces.append(piece)
                got += len(piece)
                if got > most:
                    self.lacks(store, f"{row['path']}: more than the {most} bytes read of such a file, though it is recorded as {counted}: not read")
                    return None
                if got > counted and not self.affords(got - counted, store):
                    return None
                counted = max(counted, got)
            return b"".join(pieces)
        except Exception as exc:
            if unanswered(exc) is not None:
                raise
            self.lacks(store, f"{row['path']}: not read: {failed_because(exc)}"[:400])
            return None

    def json(self, path: str, store: Store | None = None, kind=dict):
        """The JSON in a file: a dict (or a list, as `kind` asks), None where there is no such file, or not that."""
        raw = self.read(path, store=store)
        return None if raw is None else self.parsed(raw, path, store, kind)

    def parsed(self, raw: bytes, path: str, store: Store | None = None, kind=dict):
        found = _loads(raw, kind)
        if found is None:
            self.lacks(store, f"{path}: not whole JSON ({len(raw)} bytes)" if raw else f"{path}: empty")
        return found

    def toml(self, path: str) -> dict:
        raw = self.read(path, MAX_TOML)
        if not raw:
            return {}
        self.toml_read += len(raw)
        if self.toml_read > MAX_TOML_ALL or max(map(len, raw.splitlines()), default=0) > MAX_TOML_LINE:
            why = f"a line of over {MAX_TOML_LINE} bytes" if self.toml_read <= MAX_TOML_ALL else f"over {MAX_TOML_ALL} bytes of such files"
            self.notes.append(f"{path}: not read as TOML ({why}): a store that it names is not looked in")
            return {}
        try:
            return tomllib.loads(raw.decode("utf-8", "replace"))
        except (ValueError, RecursionError) as exc:       # ValueError: a number of thousands of digits, besides what is not TOML
            self.notes.append(f"{path}: not read as TOML ({str(exc)[:120]}): a store that it names is not looked in")
            return {}

    def bolt(self, path: str, store: Store) -> bolt.Bolt | None:
        row = self.resolve(path)
        if row is None or row["kind"] != "file":
            return None
        if not self.affords(row["size"] or 0, store):
            return None
        try:
            return bolt.Bolt(files.open_entry(self.volume, row)[0], row["size"] or 0)
        except Exception as exc:
            if unanswered(exc) is not None:
                raise
            why = str(exc) if isinstance(exc, bolt.NotBolt) else failed_because(exc)
            self.lacks(store, f"{row['path']}: not read as a bolt database: {why}"[:400])
            return None

    def judge(self, db: bolt.Bolt | None, path: str, store: Store) -> None:
        """What a bolt database's reader has to say, once all that is wanted of it was read."""
        if db is None:
            return
        for text in db.problems:
            self.lacks(store, f"{path}: NOT READ WHOLE: {text}")
        self.notes.extend(f"{path}: {text}" for text in db.said)
        if db.freed:
            store.said.append(f"{posixpath.basename(path)} has {db.freed} freed page(s), which can hold what was removed: they are not read")


# -- values of the evidence: any of them can be of any type --------------------------------------------------------------

LONE = re.compile("[\ud800-\udfff]")


def _loads(raw, kind=dict):
    """The JSON in `raw`, None for what is not whole or not of the kind. Half a surrogate pair, which JSON can name and no
    output can hold, is given as the text that names it."""
    try:
        if len(raw) > MAX_SETTINGS or bounded.too_many_values(raw, bounded.MAX_JSON):         # (a value of a database, which no file's limit holds)
            return None
        found = json.loads(raw)
        if LONE.search(text := json.dumps(found, ensure_ascii=False)):
            found = json.loads(LONE.sub(lambda m: f"\\\\u{ord(m[0]):04x}", text))
    except (ValueError, RecursionError, TypeError, AttributeError):         # the last two: a number, where a database should hold text
        return None
    return found if isinstance(found, kind) else None


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value) -> list:
    return value if isinstance(value, list) else []


def _str(value) -> str | None:
    return value if isinstance(value, str) and value else None


def _dicts(value) -> list[dict]:
    return [v for v in _list(value) if isinstance(v, dict)]


def _joined(parts) -> str | None:
    shown, more = [], 0
    for part in parts:
        if len(shown) < MAX_SHOWN:
            shown.append(short(part))
        else:
            more += 1
    return ("; ".join(shown) + (f"; and {more} more" if more else "")) or None


TIME = re.compile(r"(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.(\d{1,9})\d*)?(Z|[+-]\d\d:\d\d)")


def when(ns: int | None) -> str | None:
    """Nanoseconds since 1970 as UTC text, with what there is below a second."""
    from .bounded import utc_text

    if ns is None:
        return None
    seconds, below = divmod(ns, 10 ** 9)
    try:
        return utc_text(seconds, "%Y-%m-%dT%H:%M:%S") + (f".{below:09}".rstrip("0") if below else "") + "Z"
    except (ValueError, OverflowError, OSError):
        return None


def parsed_time(text) -> int | None:
    """A time as Go writes it in JSON (RFC 3339, any offset) in nanoseconds since 1970; None for Go's zero time, the year 1, and for what
    is not a time."""
    import datetime

    found = TIME.fullmatch(text) if isinstance(text, str) else None
    if found is None:
        return None
    *whole, below, offset = found.groups()
    try:
        at = datetime.datetime(*map(int, whole), tzinfo=datetime.timezone.utc)
    except ValueError:
        return None
    if at.year == 1:
        return None
    seconds = (at - datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)) // datetime.timedelta(seconds=1)
    if offset != "Z":
        minutes = int(offset[1:3]) * 60 + int(offset[4:6])
        seconds -= minutes * 60 * (1 if offset[0] == "+" else -1)
    return seconds * 10 ** 9 + int((below or "").ljust(9, "0"))


def _time(text) -> str | None:
    return when(parsed_time(text))


def variables(env) -> str | None:
    """Environment variables by name, and whether each has a value: never the value."""
    said = []
    for item in _list(env):
        if isinstance(item, str):
            name, given, value = item.partition("=")
            said.append(f"{name} ({'has a value' if value else 'empty' if given else 'no value recorded'})")
    return _joined(said)


def command(words) -> str | None:
    """A command by its program and plain paths; its other words are counted (linuxnet.hook_shown)."""
    words = [words] if isinstance(words, str) else [w for w in _list(words) if isinstance(w, str)]
    if not words:
        return None
    return hook_shown(shlex.join(words)).removesuffix(" (0 argument(s) not shown: they may name a key or password; read the file with cat)")


def labels(found) -> str | None:
    return _joined(f"{k}=(not shown)" if names_a_secret(f"{k}={v}") else f"{k}={v}" for k, v in _dict(found).items())


def _mount(kind, source, target, writable=None) -> str:
    return f"{kind or 'mount'} {source or '(no source recorded)'} -> {target or '(no place recorded)'}" + (" (read-only)" if writable is False else "")


def _spec(row: dict, spec: dict) -> None:
    """What an OCI runtime specification (config.json of runc) says of a container, into its row."""
    process, linux = _dict(spec.get("process")), _dict(spec.get("linux"))
    row["command"] = row["command"] or command(process.get("args"))
    row["env_names"] = variables(process.get("env"))
    row["mounts"] = _joined(_mount(m.get("type"), m.get("source"), m.get("destination"), "ro" not in _list(m.get("options")))
                            for m in _dicts(spec.get("mounts")) if m.get("type") == "bind" or "bind" in _list(m.get("options"))
                            or "rbind" in _list(m.get("options")))
    held = [_str(n.get("type")) or "" for n in _dicts(linux.get("namespaces"))]
    if held:
        row["namespaces"] = _joined(f"{shown}=host" for name, shown in (("pid", "pid"), ("network", "network"), ("ipc", "ipc"),
                                                                       ("uts", "uts")) if name not in held)


class Found:
    """The rows, and the stores they are of."""

    def __init__(self, disk: _Disk):
        self.disk, self.rows, self.stores, self.places = disk, [], {}, Distinct(MAX_STORES)
        self.counts: dict[tuple, int] = {}
        self.full = False           # MAX_STORES are found
        self.beside = 0             # rows that are not a store's own
        self.text, self.last, self.cut = 0, {}, False           # characters of the rows before the last one, which is still being filled in
        self.snapshots: dict[str, set] = {}         # a container's snapshot key -> its upper folder(s), for Docker on containerd

    def add(self, store: Store, record: str, **values) -> dict:
        row = {**dict.fromkeys(COLUMNS), "engine": store.engine, "store": store.path, "record": record, **values}
        for name, value in row.items():
            if value is not None and not isinstance(value, int) and name != "note":
                row[name] = value if isinstance(value, str) else json.dumps(value)[:2000]
        kind = store.engine, store.path, record
        self.counts[kind] = self.counts.get(kind, 0) + 1
        self.beside += record != "store"
        self.text += sum(len(value) for value in self.last.values() if isinstance(value, str))
        self.last = {}
        if record != "store" and (self.cut or self.beside > MAX_ROWS or self.text > MAX_TEXT):
            if not self.cut:
                self.disk.notes.append(f"more than {MAX_ROWS} rows, or {MAX_TEXT} characters in them: the rest are NOT GIVEN")
            self.cut, store.whole = True, False
        elif self.counts[kind] <= MAX_OBJECTS:
            self.rows.append(row)
            self.last = row
        elif self.counts[kind] == MAX_OBJECTS + 1:
            self.disk.lacks(store, f"{store.path}: more than {MAX_OBJECTS} rows of {record}: the rest are not given")
        return row

    def store(self, engine: str, path: str, named_by: str) -> Store | None:
        """The store at `path`: None where there is none, or where it is known already."""
        if self.full:
            return None
        if len(path) > MAX_PATH:
            self.disk.notes.append(f"{short(path, 300)}: a store's path of {len(path)} characters, over the {MAX_PATH} that Linux takes: not looked for")
            return None
        top = self.disk.folder(path)
        if top is None:
            if named_by != USUAL and self.room(engine, path):
                self.add(Store(engine, path, named_by), "store", named_by=named_by, source=path,
                         note="not on this volume: if it was a mount, look in the volume that was mounted there with --root")
            return None
        known = self.stores.get((engine, top["path"]))
        if known is not None:
            known.named_by.add(named_by)
            return None
        if not self.room(engine, top["path"]):
            return None
        store = self.stores[engine, top["path"]] = Store(engine, top["path"], named_by)
        return store

    def room(self, engine: str, path: str) -> bool:
        """Whether one more store is taken; the first that is not is named, and no more are looked for."""
        if self.places.add((engine, path)):
            return True
        self.full = True
        self.disk.notes.append(f"more than {MAX_STORES} stores: {short(path, 300)}, and any named after it, is NOT READ")
        return False

    def leftover(self, store: Store, what: str, path: str, **values) -> None:
        self.add(store, "leftover", source=path, note=f"{what}: found, nothing names it", **values)

    def unnamed(self, store: Store, what: str, folder: str, named: set, aside=()) -> None:
        """The folders in `folder` that `named` does not hold: judged when all of the store has been read (`judged`)."""
        store.loose.append((what, folder, [row for row in self.disk.children(folder, store) if row["name"] not in named and row["name"] not in aside]))

    def judged(self, store: Store) -> None:
        """What nothing names is a leftover, if every list of the store was read whole: one that was not may be the one that names it."""
        for what, folder, lost in store.loose:
            if lost and (not store.whole or self.disk.lost):
                text = (f"{folder}: {len(lost)} folder(s) that no list read here names; as one of the lists was not read whole, they are not "
                        f"called leftovers")
                self.disk.notes.append(text)
                store.said.append(text)
                continue
            for row in lost:
                if OWN_CHECK.fullmatch(row["name"]):
                    self.leftover(store, "by its name a folder of the storage driver's own check of the kernel", row["path"], id=row["name"])
                    continue
                upper = posixpath.join(row["path"], "diff")
                self.leftover(store, what, row["path"], id=row["name"], upper_path=upper if self.disk.folder(upper) else None)
        store.loose.clear()



# -- Docker -------------------------------------------------------------------------------------------------------------

def _docker_state(state: dict) -> str | None:
    if not state:
        return None
    if state.get("Running"):
        return "paused" if state.get("Paused") else "restarting" if state.get("Restarting") else "running"
    if state.get("Dead"):
        return "dead"
    return "exited" if parsed_time(state.get("StartedAt")) is not None else "created"


def _docker_container(found: Found, store: Store, folder, networks_said: set) -> str | None:
    """A container's row from its folder, and the name of its layer."""
    disk, at, ident = found.disk, folder["path"], folder["name"]
    source = next((p for p in (f"{at}/config.v2.json", f"{at}/config.json") if disk.resolve(p) is not None), None)
    config = disk.json(source, store) if source else None
    if config is None:
        if source:
            found.add(store, "container", id=ident, source=source, named_by=at,
                      note="NOT READ: its settings are not whole JSON or could not be read; its id is the folder's name")
        elif not disk.lost:
            found.leftover(store, "a container's folder with no settings", at, id=ident)
        return None
    host = disk.json(f"{at}/hostconfig.json", store) or {}
    own, state, said = _dict(config.get("Config")), _dict(config.get("State")), []
    if (inside := _str(config.get("ID"))) and inside != ident:
        said.append(f"its settings give another id than its folder: {short(inside, 100)}")
    if not host:
        said.append("no hostconfig.json read: what it says of ports, privileges and restarts is not known")
    mounts = [_mount(_str(m.get("Type")), _str(m.get("Source")) or _str(m.get("Name")), _str(m.get("Destination")), m.get("RW"))
              for m in map(_dict, _dict(config.get("MountPoints")).values())]
    mounts += [_mount("bind (as asked for)", *(b.split(":") + [None, None])[:2]) for b in _list(host.get("Binds"))
               if isinstance(b, str) and not mounts]
    mounts += [_mount("device", _str(d.get("PathOnHost")), _str(d.get("PathInContainer"))) for d in _dicts(host.get("Devices"))]
    ports = (f"{_str(b.get('HostIp')) or '*'}:{_str(b.get('HostPort')) or '(any)'} -> {inner}"           # (one at a time: a long name can have many)
             for inner, given in ((short(name, 100), given) for name, given in _dict(host.get("PortBindings")).items()) for b in _dicts(given))
    nets = [f"{name}" + (f" {ip}" if (ip := _str(_dict(net).get("IPAddress"))) else "")
            for name, net in _dict(_dict(config.get("NetworkSettings")).get("Networks")).items()]
    modes = [f"{shown}={mode}" for key, shown in (("NetworkMode", "network"), ("PidMode", "pid"), ("IpcMode", "ipc"), ("UTSMode", "uts"),
                                                 ("UsernsMode", "user"), ("CgroupnsMode", "cgroup"))
             if (mode := _str(host.get(key))) and (mode == "host" or mode.startswith("container:"))]
    policy = _dict(host.get("RestartPolicy"))
    driver, log = _str(config.get("Driver")), _str(config.get("LogPath"))
    kind = _str(_dict(host.get("LogConfig")).get("Type"))
    for path in (log, f"{at}/{ident}-json.log", f"{at}/local-logs/container.log"):
        if path and path.startswith("/") and disk.resolve(path) is not None:
            log = path
            break
    else:
        if log:
            said.append(f"its log {short(log, 300)} is not there")
        log = None
        if kind and kind not in ("json-file", "local"):
            said.append(f"its log went to the log driver {short(kind, 60)}, which keeps no file here")
    layer = upper = None
    if driver in OVERLAYS:
        raw = disk.read(f"{store.path}/image/{driver}/layerdb/mounts/{ident}/mount-id", 4096, store)
        layer = (raw or b"").decode("ascii", "replace").strip()
        if HEX.fullmatch(layer) and disk.folder(f"{store.path}/{driver}/{layer}/diff"):
            upper = f"{store.path}/{driver}/{layer}/diff"
    elif len(places := found.snapshots.get(ident, ())) == 1:
        upper, = places
    if upper is None:
        said.append(f"its writable layer was not found (storage driver {short(driver or 'not recorded', 60)})")
    if state.get("Running"):
        said.append("recorded as running: no stop was written")
    if state.get("OOMKilled"):
        said.append("ended for want of memory, by its record")
    if _str(state.get("Error")):        # it can quote an argument or a value (`exec: "hunter2": not found`), which no column gives
        said.append("an error is recorded, not shown as it can hold a password: State.Error in its settings")
    args = [_str(config.get("Path")), *_list(config.get("Args"))]
    found.add(store, "container", id=ident, name=(_str(config.get("Name")) or "").removeprefix("/") or None, image=_str(own.get("Image")),
              image_id=_str(config.get("Image")), state=_docker_state(state), created=_time(config.get("Created")),
              started=_time(state.get("StartedAt")), finished=_time(state.get("FinishedAt")),
              exit_code=state["ExitCode"] if type(state.get("ExitCode")) is int and (state["ExitCode"] or parsed_time(state.get("FinishedAt"))) else None,
              command=command([a for a in args if a]), mounts=_joined(mounts), ports=_joined(ports), network=_joined(nets),
              namespaces=_joined(modes), restart=_restart(policy.get("Name"), policy.get("MaximumRetryCount")), privileged=_yes(host.get("Privileged")),
              cap_add=_joined(c for c in _list(host.get("CapAdd")) if isinstance(c, str)), env_names=variables(own.get("Env")),
              labels=labels(own.get("Labels")), log_path=log, upper_path=upper, named_by=at, source=source, note="; ".join(said) or None)
    return layer


def _yes(value) -> str | None:
    return {True: "yes", False: "no"}.get(value) if isinstance(value, bool) else None


def _restart(name, most) -> str | None:
    name = _str(name)
    return f"{name}, {most} times at most" if name and type(most) is int and most else name


def _image(row: dict, config: dict) -> None:
    """What an image's configuration says, into its row."""
    own = _dict(config.get("config"))
    row["created"] = _time(config.get("created"))
    row["command"] = command([*_list(own.get("Entrypoint")), *_list(own.get("Cmd"))])
    row["env_names"], row["labels"] = variables(own.get("Env")), labels(own.get("Labels"))
    row["ports"] = _joined(k for k in _dict(own.get("ExposedPorts")))
    row["mounts"] = _joined(f"volume at {k}" for k in _dict(own.get("Volumes")))
    row["note"] = "; ".join([*filter(None, [row["note"]]), "`created` is what its builder wrote, not when it came here"])


def _docker_images(found: Found, store: Store, driver: str, kept: set) -> set:
    """The images of one driver, and the layers they and the layer database name. `kept`: the ids that have a container's folder."""
    disk, top = found.disk, f"{store.path}/image/{driver}"
    names: dict[str, list] = {}
    tags = disk.json(f"{top}/repositories.json", store)
    for refs in _dict(_dict(tags).get("Repositories")).values():
        for ref, ident in _dict(refs).items():
            if isinstance(ident, str):
                names.setdefault(ident.removeprefix("sha256:"), []).append(ref)
    for content in disk.children(f"{top}/imagedb/content/sha256", store, "file"):
        ident = content["name"]
        raw = disk.read(content["path"], store=store)
        config = None if raw is None else disk.parsed(raw, content["path"], store)
        given = names.pop(ident, [])
        row = found.add(store, "image", id=ident, name=_joined(given), named_by=f"{top}/repositories.json" if given else None,
                        source=content["path"], note=None if given else "no name: another image has taken it, or it never had one")
        if config is None:
            row["note"] = "NOT READ: its configuration is not whole JSON or could not be read"
            continue
        _image(row, config)
        if hashlib.sha256(raw).hexdigest() != ident:
            row["note"] += "; its configuration does not have the SHA-256 that its name says: changed since it was stored, or damaged"
    for ident, given in disk.most(store, names.items(), "named images"):
        found.add(store, "image", id=ident, name=_joined(given), named_by=f"{top}/repositories.json", source=f"{top}/repositories.json",
                  note="named, and its configuration is not here")
    named = set()

    def read(path: str) -> None:
        raw = disk.read(path, 4096, store)
        if raw is not None:
            named.add(raw.decode("ascii", "replace").strip())
    if disk.folder(f"{top}/layerdb") is None and any(r["name"] != "l" for r in disk.children(f"{store.path}/{driver}", store)):
        disk.lacks(store, f"{top}/layerdb: not there, though there are layers: which are in use is not known")
    for layer in disk.children(f"{top}/layerdb/sha256", store):
        read(f"{layer['path']}/cache-id")
    for mount in disk.children(f"{top}/layerdb/mounts", store):
        read(f"{mount['path']}/mount-id")
        read(f"{mount['path']}/init-id")
        if mount["name"] not in kept:
            found.add(store, "leftover", id=mount["name"], source=mount["path"],
                      note="a container's entry in the layer database: found, no container's folder has its id")
    return named


def _short_names(root):
    """The keys, and the keys and values one bucket down, that can be a folder's name."""
    for key, value in root.items():
        yield from (key,) if len(key) <= MAX_NAME else ()
        for pair in value.items() if isinstance(value, bolt.Bucket) else ():
            yield from (x for x in pair if isinstance(x, bytes) and len(x) <= MAX_NAME)


def _build_cache(disk: _Disk, store: Store, own: bool) -> set:
    """The layers that the build cache names (buildkit/snapshots.db)."""
    path = f"{store.path}/buildkit/snapshots.db"
    if disk.folder(f"{store.path}/buildkit") is None:
        return set()
    db = disk.bolt(path, store)
    if db is None:
        if store.whole and own:         # (with containerd's store the build cache's layers are in containerd, and there is no such file)
            disk.lacks(store, f"{path}: not there, though there is a build cache: what layers it names is not known")
        return set()
    named = set()
    for name in _short_names(db.root):
        if name not in named:
            if not disk.keeps(store, path, name):
                break
            named.add(name)
    named = {name.decode("utf-8", "replace") for name in named}
    disk.judge(db, path, store)
    return named


def _docker_volumes(found: Found, store: Store) -> None:
    disk, top = found.disk, f"{store.path}/volumes"
    if disk.folder(top) is None:
        return
    path, held, strange = f"{top}/metadata.db", {}, set()
    db = disk.bolt(path, store)
    if db is not None:
        bucket = db.root.bucket(b"volumes")
        for key, raw in (bucket.values() if bucket else {}).items():
            held[key.decode("utf-8", "replace")] = raw          # (read as JSON one at a time: all of them at once can be many times the file)
        disk.judge(db, path, store)
    elif store.whole:
        disk.lacks(store, f"{path}: not there: which volumes are Docker's is not known")
    for folder in disk.children(top, store):
        name, known = folder["name"], held.pop(folder["name"], None)
        options = _dict(disk.json(f"{folder['path']}/opts.json", store) if disk.resolve(f"{folder['path']}/opts.json") else None)
        if known is None and store.whole:
            strange.add(name)
            continue
        record = _loads(known) or {}
        given = _dict(record.get("Options")) or options
        found.add(store, "volume", id=name, name=name, labels=labels(record.get("Labels")), named_by=path if known is not None else None,
                  mounts=_joined(f"option {k} ({'has a value' if v else 'empty'})" for k, v in given.items()),
                  source=f"{folder['path']}/_data" if disk.folder(f"{folder['path']}/_data") else folder["path"],
                  note=None if known is not None else f"its database was not read whole, so whether it names this one is not known")
    for name, known in disk.most(store, held.items(), "named volumes"):
        known = _loads(known) or {}
        found.add(store, "volume", id=name, name=name, labels=labels(known.get("Labels")), named_by=path, source=path,
                  note=f"no folder here: its driver is {short(_str(known.get('Driver')) or 'not recorded', 60)}")
    found.unnamed(store, "a volume's folder", top, {row["name"] for row in disk.children(top, store)} - strange)


def _docker_store(found: Found, store: Store, wants: bool | None) -> None:
    disk, top = found.disk, store.path
    said = []
    if not any(disk.folder(f"{top}/{n}") for n in ("containers", "image", "volumes")):
        said.append("none of the folders of Docker's data is in it")
    drivers = disk.drivers(store, [row["name"] for row in disk.children(f"{top}/image", store)])
    if drivers:
        said.append("images of Docker's own store, by the storage driver " + ", ".join(short(d, 60) for d in drivers))
    elif disk.folder(f"{top}/containers"):
        said.append("no images of Docker's own store: with containerd's image store, Docker's images are rows of the engine containerd, in its namespace moby")
    if wants is not None:
        said.append(f"daemon.json turns containerd's image store {'on' if wants else 'off'}")
    named, kept = set(), disk.children(f"{top}/containers", store)
    for folder in kept:
        if layer := _docker_container(found, store, folder, set()):
            named.add(layer)
    for driver in drivers:
        named |= _docker_images(found, store, driver, {row["name"] for row in kept})
    _docker_volumes(found, store)
    named |= _build_cache(disk, store, any(d in OVERLAYS for d in drivers))
    for driver in OVERLAYS:
        if driver in drivers:
            found.unnamed(store, "a layer", f"{top}/{driver}", named, ("l",))
        elif any(row["name"] != "l" for row in disk.children(f"{top}/{driver}", store)):
            disk.lacks(store, f"{top}/{driver}: layers, and no {top}/image/{driver} that would name them: they are not called leftovers")
    for driver in drivers:
        if driver not in OVERLAYS:
            said.append(f"the storage driver {short(driver, 60)} has no upper folder that is read here")
    _store_row(found, store, said)


def _store_row(found: Found, store: Store, said=()) -> None:
    found.judged(store)
    said = [*said, *store.said[:20]]
    if len(store.said) > 20:
        said.append(f"and {len(store.said) - 20} more, in the notes")
    if store.whole and not any(count for (engine, path, _), count in found.counts.items() if (engine, path) == (store.engine, store.path)):
        said.append("empty: no container, image or volume is in it")
    if not store.whole:
        said.insert(0, "NOT READ WHOLE: more can be in it than the rows here say")
    found.add(store, "store", named_by=store.named_by.said("; "), source=store.path, note="; ".join(said) or None)


FLAG = {"docker": re.compile(r"(?:--data-root|--graph|(?<!\S)-g)(?:=|\s+)\"?(/[^\s\"']+)"),
        "containerd": re.compile(r"--root(?:=|\s+)\"?(/[^\s\"']+)"),
        "containerd config": re.compile(r"(?:--config|(?<!\S)-c)(?:=|\s+)\"?(/[^\s\"']+)")}


def _places(disk: _Disk, found, source: str) -> list[str]:
    """The different paths a file names, MAX_STORES of them, and MAX_PLACES of all files: that there are more is said."""
    paths = list(dict.fromkeys(p for p in found if _str(p)))
    room = min(MAX_STORES, MAX_PLACES - disk.placed)
    if len(paths) > room:
        disk.notes.append(f"{source}: names {len(paths)} places, of which the first {room} are looked in: the rest are NOT READ")
    disk.placed += len(paths[:room])
    return paths[:room]


def _unit_files(disk: _Disk, service: str) -> list[tuple[str, str]]:
    """(path, text) of a service's unit, its drop-ins and the usual files of its options."""
    paths = []
    for folder in UNITS:
        paths.append(f"{folder}/{service}.service")
        paths += [row["path"] for row in disk.children(f"{folder}/{service}.service.d", kind="file")]
    paths += [f"/etc/default/{service}", f"/etc/sysconfig/{service}", f"/etc/sysconfig/{service}-storage", f"/etc/conf.d/{service}"]
    out = []
    for path in dict.fromkeys(paths):
        if raw := disk.read(path):
            out.append((path, "\n".join(line for line in raw.decode("utf-8", "replace").replace("\\\n", " ").splitlines()
                                        if not line.lstrip().startswith(("#", ";")))))
    return out


def _daemon(disk: _Disk, path: str) -> tuple[str | None, bool | None]:
    """What is used of a daemon.json: where the data is, and whether containerd's image store is on. (There is one in each home, and each is
    let go before the next is read.)"""
    settings = disk.json(path) or {} if disk.resolve(path) else {}
    wants = _dict(settings.get("features")).get("containerd-snapshotter")
    return _str(settings.get("data-root")) or _str(settings.get("graph")), wants if isinstance(wants, bool) else None


def _docker(found: Found, homes: list, given: list) -> None:
    disk, waiting = found.disk, []
    root, settings = _daemon(disk, "/etc/docker/daemon.json")
    # the usual places and the examiner's own first: a file can name so many that what comes after them is not read
    waiting += [("/var/lib/docker", USUAL, settings), ("/var/snap/docker/common/var-lib-docker", USUAL, None)]
    waiting += [(path, "--root", None) for path in given]
    if root:
        waiting.append((root, "data-root in /etc/docker/daemon.json", settings))
    for path, text in _unit_files(disk, "docker"):
        waiting += [(m, f"the daemon's options in {path}", settings) for m in _places(disk, FLAG["docker"].findall(text), path)]
    for home in homes:
        path = f"{home}/.config/docker/daemon.json"
        root, own = _daemon(disk, path)
        if root:
            waiting.append((root, f"data-root in {path}", own))
        waiting.append((f"{home}/.local/share/docker", USUAL, own))
    ready = []
    for path, named_by, own in waiting:
        if (store := found.store("docker", path, named_by)) is not None:
            ready.append((store, own))
            for row in disk.children(store.path):
                if REMAPPED.fullmatch(row["name"]) and (one := found.store("docker", row["path"], "userns-remap: the ids its root was given")):
                    ready.append((one, own))
    for store, own in ready:
        _docker_store(found, store, own)


# -- Podman, Buildah and CRI-O: containers/storage ----------------------------------------------------------------------

OWN_FOLDERS = ("l", "staging", "tempdirs")      # what containers/storage keeps beside the layers
# what it makes there to see what the kernel can do, and removes at once (os.MkdirTemp): one that stayed is no layer
OWN_CHECK = re.compile(r"(?:compat|opaque-bug-check|metacopy-check|volatile-check)\d+")
PODMAN_STATES = {0: "unknown", 1: "created", 2: "initialized", 3: "running", 4: "stopped", 5: "paused", 6: "exited", 7: "removing", 8: "stopping"}


def _sqlite(disk: _Disk, path: str, store: Store, tables: dict) -> dict | None:
    """{table: its rows} of Podman's SQLite database, None where there is none. `tables`: {table: the columns to keep of it}."""
    from . import browsers

    raw = disk.read(path, MAX_SQLITE, store)
    if raw is None:
        return None
    told: list[str] = []
    wal = disk.read(f"{path}-wal", MAX_SQLITE, store)
    db = browsers.open_database(raw, wal, told)
    journal = disk.resolve(f"{path}-journal")
    if journal is not None and journal["size"]:
        disk.lacks(store, f"{path}-journal is there ({journal['size']} bytes): the database may have been in the middle of a change, which is not undone here")
    try:
        out = {name: browsers._rows(db, name, told, only, MAX_OBJECTS) for name, only in tables.items()} if db is not None else {}
    finally:
        if db is not None:
            db.close()
    for text in told:
        if text.startswith("write-ahead log applied"):
            disk.notes.append(f"{path}: {text}")
        else:
            disk.lacks(store, f"{path}: {text}")
    return out


def _podman_databases(disk: _Disk, store: Store) -> dict[str, dict]:
    """{"container" | "pod" | "volume": {id: (config, state, [source])}} of the databases in a store: SQLite's, then the older one's; and
    "any": whether there is one that could be opened. The JSON is as it was kept: read (`_record`), all of it at once can be many times the file."""
    held: dict[str, dict] = {"container": {}, "pod": {}, "volume": {}, "any": False}

    def add(kind, ident, config, state, source):
        if ident not in held[kind]:
            held[kind][ident] = (config, state, [source])
        elif source not in held[kind][ident][2]:
            held[kind][ident][2].append(source)
    wanted = {"container": ("ContainerConfig", "ContainerState", "ID"), "pod": ("PodConfig", "PodState", "ID"), "volume": ("VolumeConfig", "VolumeState", "Name")}
    for path in dict.fromkeys((f"{store.path}/libpod/db.sql", f"{store.path}/db.sql")):
        tables = _sqlite(disk, path, store, {t: (key, "JSON") for config, state, key in wanted.values() for t in (config, state)})
        held["any"] = held["any"] or tables is not None
        for kind, (config, state, key) in wanted.items() if tables else ():
            states = {row.get(key): row.get("JSON") for row in tables[state]}
            for row in tables[config]:
                add(kind, str(row.get(key)), row.get("JSON"), states.get(row.get(key)), path)
    path = f"{store.path}/libpod/bolt_state.db"
    db = disk.bolt(path, store)
    if db is not None:
        held["any"] = True
        for kind, top in (("container", b"ctr"), ("pod", b"pod"), ("volume", b"vol")):
            for key, one in (bucket.buckets() if (bucket := db.root.bucket(top)) else ()):
                values = one.values()
                add(kind, key.decode("utf-8", "replace"), values.get(b"config"), values.get(b"state"), path)
        disk.judge(db, path, store)
    return held


def _record(disk: _Disk, store: Store, kind: str, ident: str, held: tuple) -> tuple[dict | None, dict, list]:
    """What a database of Podman's keeps of one container, pod or volume: its JSON read, None where it is not whole."""
    config, state, sources = held
    if (config := _loads(config)) is None:
        disk.lacks(store, f"{sources[0]}: {kind} {short(ident, 100)}: its record is not whole JSON, or is over {MAX_SETTINGS} bytes: not read")
    return config, _loads(state) or {}, sources


def _podman_container(found: Found, store: Store, ident: str, config: dict | None, state: dict, sources: list, kept: dict | None, driver) -> None:
    disk, said = found.disk, []
    row = found.add(store, "container", id=ident, named_by="; ".join(sources), source=sources[0] if sources else None)
    kept = kept or {}
    layer = kept.get("layer")
    if layer and driver and HEX.fullmatch(layer) and disk.folder(f"{store.path}/{driver}/{layer}/diff"):
        row["upper_path"] = f"{store.path}/{driver}/{layer}/diff"
    else:
        said.append("its writable layer was not found")
    if config is None:
        if sources and any(s.endswith((".sql", ".db")) for s in sources):
            row["note"] = "; ".join(["NOT READ: its record in the database is not whole", *said])
            return
        row.update(name=kept["name"], image_id=kept["image"], created=kept["created"])
        said.append("in the storage's list only, not in Podman's database: Buildah's and CRI-O's are so, and one that Podman did not finish making or removing")
        row["note"] = "; ".join(said)
        return
    _spec(row, _dict(config.get("spec")))
    asked = [w for w in _list(config.get("CreateCommand")) if isinstance(w, str)]
    caps = [w.partition("=")[2] or (asked[i + 1] if i + 1 < len(asked) else "") for i, w in enumerate(asked) if w == "--cap-add" or w.startswith("--cap-add=")]
    if row["command"] is None:
        row["command"] = command([*_list(config.get("entrypoint")), *_list(config.get("command"))])
    named = [_mount("volume", _str(v.get("volumeName")), _str(v.get("dest")), "ro" not in _list(v.get("options"))) for v in _dicts(config.get("namedVolumes"))]
    row["mounts"] = _joined([*filter(None, [row["mounts"]]), *named])
    nets = [_str(n.get("name")) or _str(n.get("Name")) or "" for n in _dicts(config.get("orderedNetworks"))] or \
        [*_dict(config.get("newNetworks"))] or [n for n in _list(config.get("networks")) if isinstance(n, str)]
    status = state.get("state")
    log = _str(config.get("logPath"))
    if log and (not log.startswith("/") or disk.resolve(log) is None):
        said.append(f"its log {short(log, 300)} is not there" + (f" (log driver {short(_str(config.get('logDriver')) or 'not recorded', 60)})"))
        log = None
    if status == 3:
        said.append("recorded as running: no stop was written")
    if state.get("oomKilled"):
        said.append("ended for want of memory, by its record")
    if secrets := [_str(s.get("name")) or "?" for s in _dicts(config.get("secrets"))] + [*_dict(config.get("secret_env"))]:
        said.append("uses the secrets " + ", ".join(short(s, 60) for s in secrets[:20]))
    if pod := _str(config.get("pod")):
        said.append(f"in pod {short(pod, 80)}")
    if config.get("pause") is True:
        said.append("the pod's own (infra) container")
    started, finished = parsed_time(state.get("startedTime")), parsed_time(state.get("finishedTime"))
    row.update(name=_str(config.get("name")), image=_str(config.get("rootfsImageName")) or _str(config.get("RawImageName")), image_id=_str(config.get("rootfsImageID")),
               state=PODMAN_STATES.get(status, f"{status} (not known)" if status is not None else None) if type(status) in (int, type(None)) else None,
               created=_time(config.get("createdTime")), started=when(started), finished=when(finished),
               exit_code=state.get("exitCode", 0) if finished and type(state.get("exitCode", 0)) is int else None,
               ports=_joined(f"{_str(p.get('host_ip')) or '*'}:{p.get('host_port')} -> {p.get('container_port')}/{p.get('protocol')}"
                             + (f" and the {p['range'] - 1} after" if type(p.get("range")) is int and p["range"] > 1 else "") for p in _dicts(config.get("newPortMappings"))),
               network=_joined(nets) or _str(config.get("networkMode")), restart=_restart(config.get("restart_policy"), config.get("restart_retries")),
               privileged=_yes(config.get("privileged")), cap_add=_joined(caps), labels=labels(config.get("labels")), log_path=log,
               note="; ".join(said) or None)


def _podman_store(found: Found, store: Store, only_images: bool = False) -> None:
    disk, top, said = found.disk, store.path, []
    drivers = disk.drivers(store, [row["name"].removesuffix("-layers") for row in disk.children(top, store) if row["name"].endswith("-layers")])
    held = _podman_databases(disk, store)
    kept: dict[str, tuple] = {}
    overlay = None
    for driver in drivers:
        layers = set()
        if disk.resolve(f"{top}/{driver}-layers/layers.json") is None and any(r["name"] not in OWN_FOLDERS for r in disk.children(f"{top}/{driver}", store)):
            disk.lacks(store, f"{top}/{driver}-layers/layers.json: not there, though there are layers: which are in use is not known")
        for name in ("layers.json", "volatile-layers.json"):
            if disk.resolve(f"{top}/{driver}-layers/{name}"):
                layers |= {_str(one.get("id")) or "" for one in _dicts(disk.json(f"{top}/{driver}-layers/{name}", store, list))}
        for name in ("containers.json", "volatile-containers.json"):
            path = f"{top}/{driver}-containers/{name}"
            for one in disk.most(store, _dicts(disk.json(path, store, list)), "containers in a list") if disk.resolve(path) else ():
                if ident := _str(one.get("id")):
                    kept[ident] = ({"name": _joined(n for n in _list(one.get("names")) if isinstance(n, str)), "image": _str(one.get("image")),
                                    "layer": _str(one.get("layer")), "created": _time(one.get("created"))}, driver, path)
        path = f"{top}/{driver}-images/images.json"
        for one in disk.most(store, _dicts(disk.json(path, store, list)), "images in a list") if disk.resolve(path) else ():
            ident = _str(one.get("id")) or ""
            names = [n for n in _list(one.get("names")) if isinstance(n, str)]
            row = found.add(store, "image", id=ident, name=_joined(names), created=_time(one.get("created")), named_by=path, source=path,
                            note=None if names else "no name: another image has taken it, or it never had one")
            if HEX.fullmatch(ident):
                # the configuration is kept by its digest, in base64 after "=" (containers/storage, makeBigDataBaseName)
                own = f"{top}/{driver}-images/{ident}/=" + base64.b64encode(f"sha256:{ident}".encode()).decode()
                if disk.resolve(own) and (config := disk.json(own, store)) is not None:
                    _image(row, config)
                    row["source"] = own
        if driver == "overlay":
            overlay = layers
        else:
            said.append(f"the storage driver {short(driver, 60)} has no upper folder that is read here")
    if not drivers and not held["any"]:
        said.append("none of the lists of containers/storage is in it")
    for ident, record in disk.most(store, held["container"].items(), "containers in a database"):
        config, state, sources = _record(disk, store, "container", ident, record)
        one, driver, path = kept.pop(ident, (None, None, None))
        _podman_container(found, store, ident, config, state, sources + ([path] if path else []), one, driver)
    for ident, (one, driver, path) in kept.items():
        _podman_container(found, store, ident, None, {}, [path], one, driver)
    for ident, record in disk.most(store, held["pod"].items(), "pods in a database"):
        config, state, sources = _record(disk, store, "pod", ident, record)
        config = config or {}
        found.add(store, "pod", id=ident, name=_str(config.get("name")), created=_time(config.get("created")), labels=labels(config.get("labels")),
                  command=command(config.get("CreateCommand")), restart=_restart(config.get("RestartPolicy"), config.get("RestartRetries")),
                  named_by="; ".join(sources), source=sources[0], note=None if config else "NOT READ: its record in the database is not whole")
    for name, record in disk.most(store, held["volume"].items(), "volumes in a database"):
        config, state, sources = _record(disk, store, "volume", name, record)
        config = config or {}
        place = _str(config.get("mountPoint")) or f"{top}/volumes/{name}/_data"
        there = disk.folder(place)
        found.add(store, "volume", id=name, name=name, created=_time(config.get("createdAt")), labels=labels(config.get("labels")),
                  mounts=_joined(f"option {k} ({'has a value' if v else 'empty'})" for k, v in _dict(config.get("volumeOptions")).items()),
                  named_by="; ".join(sources), source=there["path"] if there is not None else sources[0], note=None if there is not None else f"its folder {short(place, 300)} is not here")
    if not held["any"] and disk.children(f"{top}/volumes", store):
        disk.lacks(store, f"{top}: no database of Podman's in it, though there are volumes: which are in use is not known")
    if overlay is not None:
        found.unnamed(store, "a layer", f"{top}/overlay", overlay, OWN_FOLDERS)
    if disk.folder(f"{top}/volumes") and disk.folder(f"{top}/volumes")["path"] == f"{top}/volumes":
        found.unnamed(store, "a volume's folder", f"{top}/volumes", set(held["volume"]))
    _store_row(found, store, said)


def _podman(found: Found, homes: list, given: list) -> None:
    disk, waiting = found.disk, [[("/var/lib/containers/storage", USUAL), *((path, "--root") for path in given)]]
    for path, home in [("/usr/share/containers/storage.conf", None), ("/etc/containers/storage.conf", None),
                       *((f"{home}/.config/containers/storage.conf", home) for home in homes)]:
        own = _dict(disk.toml(path).get("storage")) if disk.resolve(path) else {}
        options = _dict(own.get("options"))
        for key in ("graphroot", "imagestore"):
            if place := _str(own.get(key)):
                waiting.append(_expanded(disk, place, [home] if home else homes[:1], f"{key} in {path}"))
        if place := _str(own.get("rootless_storage_path")):
            waiting.append(_expanded(disk, place, [home] if home else homes, f"rootless_storage_path in {path}"))
        for place in _places(disk, [*_list(options.get("additionalimagestores")), *_list(own.get("additionalimagestores"))], path):
            waiting.append(_expanded(disk, place, [home] if home else homes[:1], f"additionalimagestores in {path}"))
    waiting.append((f"{home}/.local/share/containers/storage", USUAL) for home in homes)
    ready = [store for path, named_by in chain.from_iterable(waiting) if (store := found.store("podman", path, named_by)) is not None]
    for store in ready:
        _podman_store(found, store)


def _expanded(disk: _Disk, path: str, homes: list, named_by: str):
    """A path of storage.conf for each home it can mean, one at a time; none for one with a variable that the volume does not give."""
    if "$" not in path or len(path) > MAX_PATH:         # (one too long is told so by Found.store)
        yield path, named_by
        return
    long = 0
    for home in homes:
        place = re.sub(r"\$(?:HOME\b|\{HOME\})", lambda _: home, path)
        if len(place) > MAX_PATH:
            long += 1
        elif "$" not in place:
            yield place, named_by
    if long:
        disk.notes.append(f"{named_by}: with {long} home folder(s) in it the path is over the {MAX_PATH} characters that Linux takes: not looked for")


# -- containerd ---------------------------------------------------------------------------------------------------------

MAX_FIELDS = 100                # an Any has two


def _proto(raw: bytes) -> dict[int, list]:
    """The first MAX_FIELDS fields of a protobuf message, those of bytes and numbers; what follows damage is left out."""
    out: dict[int, list] = {}
    at = 0

    def number() -> int:
        nonlocal at
        value = shift = 0
        while True:
            byte = raw[at]
            at += 1
            value |= (byte & 0x7F) << shift
            shift += 7
            if byte < 0x80:
                return value
            if shift > 63:
                raise IndexError
    try:
        for _ in range(MAX_FIELDS):
            if at >= len(raw):
                break
            key = number()
            if key & 7 == 0:
                value = number()
            elif key & 7 == 2:
                size = number()
                if at + size > len(raw):
                    break
                value, at = raw[at:at + size], at + size
            else:
                break
            out.setdefault(key >> 3, []).append(value)
    except IndexError:
        pass
    return out


def _any_json(raw: bytes | None) -> dict | None:
    """The JSON in a protobuf Any, as containerd keeps an OCI specification."""
    if raw is None or len(raw) > MAX_SETTINGS + 4096:       # (with room for the name of its type)
        return None
    value = _proto(raw).get(2, [b""])[0]
    return _loads(value) if isinstance(value, bytes) else None


def _text(values: dict, key: bytes) -> str | None:
    return values[key].decode("utf-8", "backslashreplace") or None if key in values else None


def _go(disk: _Disk, store: Store, values: dict, key: bytes) -> str | None:
    try:
        return when(bolt.go_time(values.get(key)))
    except ValueError:
        store.said.append(f"a {key.decode()} that is not a time")
        return None


def _bucket_labels(bucket: bolt.Bucket) -> dict:
    held = bucket.bucket(b"labels")
    return {k.decode("utf-8", "backslashreplace"): v.decode("utf-8", "backslashreplace") for k, v in (held.values() if held else {}).items()}


def _snapshots(found: Found, store: Store) -> dict[str, dict[str, str]]:
    """{snapshotter: {a snapshot's name in it: its upper folder}}; and the folders that no snapshot has."""
    disk, out, taken = found.disk, {}, 0
    for row in disk.children(store.path, store):
        if not row["name"].startswith("io.containerd.snapshotter.v1."):
            continue
        name, path = row["name"].removeprefix("io.containerd.snapshotter.v1."), f"{row['path']}/metadata.db"
        if disk.resolve(path) is None:
            if disk.children(f"{row['path']}/snapshots", store):
                disk.lacks(store, f"{path}: not there, though there are snapshots: which are in use is not known")
            continue
        db = disk.bolt(path, store)
        if db is None:
            continue
        ids, held = set(), out.setdefault(name, {})
        bucket = db.root.bucket(b"v1", b"snapshots")
        for key, one in bucket.buckets() if bucket else ():
            if taken >= MAX_OBJECTS:
                disk.lacks(store, f"{path}: more than {MAX_OBJECTS} snapshots in the store: the rest are not read")
                break
            if not disk.keeps(store, path, key):
                break
            taken += 1
            try:
                ident = str(bolt.uvarint(one.values().get(b"id", b"")))
            except ValueError:
                disk.lacks(store, f"{path}: a snapshot with no number: {short(key.decode('utf-8', 'replace'), 200)}")
                continue
            ids.add(ident)
            held[key.decode("utf-8", "replace")] = f"{row['path']}/snapshots/{ident}/fs"
        disk.judge(db, path, store)
        if disk.folder(f"{row['path']}/snapshots"):
            found.unnamed(store, "a snapshot's folder", f"{row['path']}/snapshots", ids)
    return out


def _containerd_container(found: Found, store: Store, space: str, ident: str, one: bolt.Bucket, places: dict, path: str) -> None:
    values, said = one.values(), []
    runtime = one.bucket(b"runtime")
    kind, key = _text(values, b"snapshotter"), _text(values, b"snapshotKey")
    upper = places.get((kind, space, key))
    given = _bucket_labels(one)
    row = found.add(store, "container", id=ident, image=_text(values, b"image"), created=_go(found.disk, store, values, b"createdat"), named_by=path, source=path,
                    labels=labels(given), upper_path=upper if upper and found.disk.folder(upper) else None)
    spec = _any_json(values.get(b"spec"))
    if spec is None:
        said.append("NOT READ: its specification is not whole JSON")
    else:
        _spec(row, spec)
    row["name"] = given.get("nerdctl/name") or given.get("io.kubernetes.container.name")
    said.append(f"namespace {short(space, 80)}")
    if pod := given.get("io.kubernetes.pod.name"):
        said.append(f"pod {short(given.get('io.kubernetes.pod.namespace', '?'), 80)}/{short(pod, 100)}")
    if runtime is not None and (name := _text(runtime.values(), b"name")):
        said.append(f"runtime {short(name, 80)}")
    if row["upper_path"] is None:
        said.append("its writable layer was not found")
    said.append("whether it ran is not kept here")
    row["note"] = "; ".join(said)


def _containerd_store(found: Found, store: Store) -> None:
    disk, said = found.disk, []
    path = f"{store.path}/io.containerd.metadata.v1.bolt/meta.db"
    folders = _snapshots(found, store)
    db = disk.bolt(path, store)
    top = db.root.bucket(b"v1") if db is not None else None
    if db is None and store.whole:
        said.append("no meta.db in it: its containers and images are not known")
        store.whole = False
    for space, held in top.buckets() if top else ():
        space = space.decode("utf-8", "backslashreplace")
        places = {}
        snapshots = held.bucket(b"snapshots")
        for kind, keys in snapshots.buckets() if snapshots else ():
            kind = kind.decode("utf-8", "backslashreplace")
            for key, one in keys.buckets():
                if (place := folders.get(kind, {}).get(_text(one.values(), b"name") or "")) is not None:
                    if not disk.keeps(store, path, key):
                        break
                    key = key.decode("utf-8", "backslashreplace")
                    places[kind, space, key] = place
                    found.snapshots.setdefault(key, set()).add(place)
        for name, record in ((b"containers", _containerd_container), (b"images", _containerd_image), (b"sandboxes", _containerd_sandbox)):
            bucket = held.bucket(name)
            for number, (key, one) in enumerate(bucket.buckets() if bucket else ()):
                if number >= MAX_OBJECTS:
                    disk.lacks(store, f"{path}: more than {MAX_OBJECTS} {name.decode()} in {short(space, 80)}: the rest are not read")
                    break
                record(found, store, space, key.decode("utf-8", "backslashreplace"), one, places, path)
    disk.judge(db, path, store)
    _store_row(found, store, said)


def _containerd_image(found: Found, store: Store, space: str, name: str, one: bolt.Bucket, places: dict, path: str) -> None:
    target = one.bucket(b"target")
    values = one.values()
    digest = _text(target.values(), b"digest") if target else None
    found.add(store, "image", id=digest, name=name, created=_go(found.disk, store, values, b"createdat"), labels=labels(_bucket_labels(one)), named_by=path, source=path,
              note=f"namespace {short(space, 80)}; `created` is when containerd recorded it here")


def _containerd_sandbox(found: Found, store: Store, space: str, ident: str, one: bolt.Bucket, places: dict, path: str) -> None:
    given = _bucket_labels(one)
    row = found.add(store, "pod", id=ident, name=given.get("io.kubernetes.pod.name"), created=_go(found.disk, store, one.values(), b"createdat"), labels=labels(given),
                    named_by=path, source=path, note=f"namespace {short(space, 80)}: a sandbox")
    if spec := _any_json(one.values().get(b"spec")):
        _spec(row, spec)


def _go_match(part: str) -> re.Pattern | None:
    """One folder's part of a pattern by the rules of Go's filepath.Match, or None where Go refuses it: `[^` and not `[!` is none of these,
    and a backslash takes the next sign as it is. (Python's fnmatch has other rules: a store could be hidden between the two.)"""
    signs, at, chunks = part, 0, [""]

    def one() -> str:
        nonlocal at
        if signs[at] == "\\":
            at += 1
        at += 1
        return signs[at - 1]                # past the end: IndexError, as a pattern cut short
    try:
        while at < len(signs):
            if signs[at] == "*":
                at += 1
                chunks.append("")
            elif signs[at] == "?":
                at += 1
                chunks[-1] += "."
            elif signs[at] == "[":
                at += 1
                if none := signs[at] == "^":
                    at += 1
                held: list[str] = []
                while True:
                    if signs[at] == "]" and held:
                        at += 1
                        break
                    if signs[at] in "-]":
                        return None
                    low = high = one()
                    if signs[at] == "-":
                        at += 1
                        if signs[at] in "-]":
                            return None
                        high = one()
                    held.append(f"{re.escape(low)}-{re.escape(high)}" if low <= high else "")       # (c-a is of no sign)
                # one class, and no choice between several: each sign fits in one way only, so there is nothing to try again
                ranges = "".join(held)
                chunks[-1] += f"[{'^' * none}{ranges}]" if ranges else "." if none else "(?!)"
            else:
                chunks[-1] += re.escape(one())
    except IndexError:
        return None
    if len(chunks) == 1:
        return re.compile(chunks[0], re.DOTALL)
    # each piece at the first place where it fits, for good: no way back, which could take for ever
    return re.compile(chunks[0] + "".join(f"(?>.*?{piece})" for piece in chunks[1:-1] if piece) + ".*" + chunks[-1], re.DOTALL)


def _matching(disk: _Disk, pattern: str) -> list[str]:
    """The files that a pattern of containerd's `imports` names (Go's filepath.Glob), in order: a * is of one folder's names."""
    heads, parts, plain = [""], [part for part in pattern.split("/") if part], ""
    if len(pattern) > MAX_PATH or any(len(re.findall(r"[*?[]", part)) > MAX_WILD for part in parts):
        disk.notes.append(f"{short(pattern, 300)}: a pattern of over {MAX_PATH} characters, or {MAX_WILD} signs in one part: the files it names are NOT READ")
        return []
    for number, part in enumerate(parts, 1):
        if not re.search(r"[*?[\\]", part):
            plain += f"/{part}"
            continue
        kind, rule = "file" if number == len(parts) else "dir", _go_match(part)
        if rule is None:
            disk.notes.append(f"{short(pattern, 300)}: no pattern that containerd takes: it does not start with it, and no file is looked for")
            return []
        heads, plain = [head + plain for head in heads], ""
        found = (f"{head}/{name}" for head in heads for name in (posixpath.basename(row["path"]) for row in disk.children(head or "/", kind=kind))
                 if rule.fullmatch(name))
        heads = _places(disk, islice(found, MAX_PLACES), pattern)
    return [head + plain for head in heads]


def _containerd_configs(disk: _Disk, paths: list) -> list[tuple[str, dict]]:
    """(path, settings) of containerd's configuration files and of those that they import, each once. An imported file's root takes the
    place of the other's, for containerd; here each is a place to look in, as a store that was used before is still evidence."""
    waiting, seen, out = deque(paths), set(), []
    while waiting:
        path = waiting.popleft()
        if path in seen:
            continue
        seen.add(path)
        if not disk.resolve(path) or not (held := disk.toml(path)):
            continue
        out.append((path, held))
        named = held.get("imports")
        named = [posixpath.normpath(posixpath.join(posixpath.dirname(path), one)) for one in named if _str(one)] if isinstance(named, list) else []
        for one in _places(disk, named, f"imports in {path}"):       # (containerd too takes one for a pattern only where it has a *)
            waiting += _matching(disk, one) if "*" in one else [one]
    return out


def _containerd(found: Found, homes: list, given: list) -> None:
    disk, configs = found.disk, ["/etc/containerd/config.toml"]
    waiting = [("/var/lib/containerd", USUAL), ("/var/lib/rancher/k3s/agent/containerd", USUAL), ("/var/lib/docker/containerd/daemon", USUAL)]
    waiting += [(path, "--root") for path in given]
    for path, text in _unit_files(disk, "containerd"):
        waiting += [(m, f"the daemon's options in {path}") for m in _places(disk, FLAG["containerd"].findall(text), path)]
        configs += _places(disk, FLAG["containerd config"].findall(text), path)
    configs += [f"{home}/.config/containerd/config.toml" for home in homes]
    configs += _matching(disk, "/etc/containerd/conf.d/*.toml")          # read with no word of it in newer versions
    for path, held in _containerd_configs(disk, configs):
        if root := _str(held.get("root")):
            waiting.append((root, f"root in {path}"))
    waiting += [(f"{store}/containerd/daemon", USUAL) for engine, store in [*found.stores] if engine == "docker"]
    waiting += [(f"{home}/.local/share/{name}", USUAL) for home in homes for name in ("containerd", "docker/containerd/daemon")]
    ready = [store for path, named_by in waiting if (store := found.store("containerd", path, named_by)) is not None]
    for store in ready:
        _containerd_store(found, store)


# -- logins kept for registries -------------------------------------------------------------------------------------------

def _logins(found: Found, homes: list) -> None:
    disk, given = found.disk, 0
    for home in homes:
        for engine, path in (("docker", f"{home}/.docker/config.json"), ("podman", f"{home}/.config/containers/auth.json")):
            held = disk.json(path) if disk.resolve(path) else None
            for registry, one in _dict(_dict(held).get("auths")).items():
                given += 1
                if given > MAX_OBJECTS:
                    disk.notes.append(f"more than {MAX_OBJECTS} logins kept: the rest are not given")
                    return
                kept = any(_dict(one).values())
                found.add(Store(engine, home, path), "login", name=registry, named_by=path, source=path,
                          note="a login for this registry is stored in the file (not shown)" if kept else
                          "a login was made; what it is, is kept elsewhere (a credential store)")


def _homes(disk: _Disk) -> list[str]:
    raw, homes = disk.read("/etc/passwd"), ["/root"]
    for line in (raw or b"").decode("utf-8", "replace").splitlines()[:100_000]:
        parts = line.split(":")
        if len(parts) >= 6 and parts[5].startswith("/") and parts[5] != "/":
            homes.append(posixpath.normpath(parts[5]))
    homes += [row["path"] for row in disk.children("/home")]
    there: dict = {}
    for home in dict.fromkeys(homes):
        if (folder := disk.folder(home)) is not None:
            there.setdefault(folder["path"], home)          # (one, where several are links to it)
    homes = list(there.values())
    if len(homes) > MAX_HOMES:
        disk.notes.append(f"more than {MAX_HOMES} home folders: the rest are not looked in")
    return homes[:MAX_HOMES]


def find(volume, disk, index, roots=()) -> tuple[list[dict], list[str]]:
    """(rows, notes). `roots`: (engine, path) of stores in no place that the volume itself names."""
    notes = Notes()
    found = Found(_Disk(volume, disk, index, notes))
    homes = _homes(found.disk)
    given = {engine: [path for one, path in roots if one == engine] for engine in ENGINES}
    _containerd(found, homes, given["containerd"])          # first: Docker's containers can have their layers in it
    _docker(found, homes, given["docker"])
    _podman(found, homes, given["podman"])
    _logins(found, homes)
    found.rows.sort(key=lambda row: (row["engine"], row["store"], RECORDS.index(row["record"])))        # (stable: each kind stays as it was read)
    return found.rows, notes
