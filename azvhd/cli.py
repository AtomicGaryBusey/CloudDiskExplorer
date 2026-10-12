"""azvhd command line: browse and extract files from a remote (or local) disk image."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import files
from .blob import redact
from .disk import get_volume, open_source, read_footer, volumes
from .index import build_index, open_index

CACHE = Path(os.environ.get("AZVHD_CACHE", Path.home() / ".cache" / "azvhd"))
CONFIG = Path(os.environ.get("AZVHD_CONFIG", Path.home() / ".config" / "azvhd"))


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


def resolve_source(name: str) -> str:
    """A saved name, "-" (read the URL from $AZVHD_URL), a URL, or a local path."""
    if name == "-":
        url = os.environ.get("AZVHD_URL")
        if not url:
            raise SystemExit("AZVHD_URL is not set")
        return url
    sources = _load_sources()
    if name in sources:
        value = sources[name]
        # "@/path" entries point at a file holding the URL, so a renewed SAS is picked up automatically.
        return Path(value[1:]).read_text().strip() if value.startswith("@") else value
    if name.startswith(("http://", "https://")) or Path(name).exists():
        return name
    raise SystemExit(f"unknown disk {name!r}; add it with `azvhd add {name} URL` or pass a URL/path")


class Session:
    """An opened disk plus a selected volume and its index."""

    def __init__(self, args, need_volume=True):
        self.source = resolve_source(args.disk)
        self.disk = open_source(self.source, cache_dir=CACHE)
        self.volume = get_volume(self.disk, args.volume) if need_volume else None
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

    def entry(self, path: str):
        row = self.index.lookup(path)
        if row is None:
            raise SystemExit(f"not found: {path}")
        return row

    def close(self):
        if self._index is not None:
            self._index.db.close()
        self.disk.close()


# -- formatting ------------------------------------------------------------------------------

def _time(ns) -> str:
    if ns is None:
        return "-"
    try:
        return datetime.fromtimestamp(ns / 1e9, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError, OSError):
        return "?"


def _size(n) -> str:
    if n is None:
        return "?"
    for unit in ("B", "K", "M", "G", "T"):
        if n < 1024 or unit == "T":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024
    return str(n)


def _flag(row) -> str:
    return {"dir": "d", "file": "-", "symlink": "l"}.get(row["kind"], "?") + ("x" if row["deleted"] else " ")


# -- commands --------------------------------------------------------------------------------

def cmd_add(args):
    url = args.url
    if url == "-":
        url = sys.stdin.readline().strip()
    elif url.startswith("@"):
        path = Path(url[1:]).expanduser().resolve()
        path.read_text()  # fail now if unreadable
        url = f"@{path}"
    elif not url.startswith(("http://", "https://")):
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
    for vol in volumes(disk):
        where = f"@{vol.offset}" if vol.offset is not None else ""
        print(f"  [{vol.label}] {_size(vol.size):>8} {vol.fs_type or '-':6} {vol.description} {where}")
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
            print(f"{_flag(row)} {_size(row['size']):>8}  {_time(row['mtime'])}  {_time(row['btime'])}  {row['name']}"
                  + (f" -> {row['link']}" if row["link"] else ""))
        else:
            print(row["name"] + ("/" if row["kind"] == "dir" else ""))
    session.close()


def cmd_tree(args):
    session = Session(args)
    root = session.entry(args.path)["path"]

    def show(path, prefix, depth):
        children = session.index.children(path, include_deleted=not args.no_deleted)
        for i, row in enumerate(children):
            last = i == len(children) - 1
            mark = " (deleted)" if row["deleted"] else ""
            print(f"{prefix}{'└── ' if last else '├── '}{row['name']}{'/' if row['kind'] == 'dir' else ''}{mark}")
            if row["kind"] == "dir" and (args.depth is None or depth < args.depth):
                show(row["path"], prefix + ("    " if last else "│   "), depth + 1)

    print(root)
    show(root, "", 1)
    session.close()


def cmd_find(args):
    session = Session(args)
    for row in session.index.find(args.pattern, include_deleted=not args.no_deleted):
        print(f"{_flag(row)} {_size(row['size']):>8}  {row['path']}")
    session.close()


def cmd_cat(args):
    session = Session(args)
    entry = session.entry(args.path)
    if entry["kind"] == "dir":
        raise SystemExit(f"{args.path} is a directory")
    out = sys.stdout.buffer
    for data in files.stream(session.volume, session.disk, entry):
        out.write(data)
    out.flush()
    log(str(session.disk.stats))
    session.close()


def cmd_cp(args):
    session = Session(args)
    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = out_dir / "azvhd-manifest.csv"
    new_manifest = not manifest_path.exists()
    manifest = open(manifest_path, "a", newline="")
    writer = csv.writer(manifest)
    if new_manifest:
        writer.writerow(["source", "volume", "path", "size", "md5", "sha1", "sha256", "deleted",
                         "btime", "mtime", "ctime", "atime", "extracted_at", "output"])

    targets = []
    for path in args.paths:
        entry = session.entry(path)
        if entry["kind"] == "dir":
            if not args.recursive:
                raise SystemExit(f"{path} is a directory (use -r)")
            targets.extend(row for row in session.index.walk(entry["path"]) if row["kind"] == "file")
        else:
            targets.append(entry)

    source = redact(session.source) if session.source.startswith("http") else session.source
    total = 0
    start = time.perf_counter()
    for n, entry in enumerate(targets, 1):
        if entry["deleted"] and not args.deleted:
            continue
        relative = entry["path"].lstrip("/")
        destination = out_dir / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        try:
            with open(destination, "wb") as out:
                result = files.extract(session.volume, session.disk, entry, out)
        except Exception as exc:
            log(f"  ! {entry['path']}: {exc}")
            continue
        total += result["size"]
        writer.writerow([source, session.volume.label, entry["path"], result["size"], result["md5"], result["sha1"],
                         result["sha256"], entry["deleted"], _time(entry["btime"]), _time(entry["mtime"]),
                         _time(entry["ctime"]), _time(entry["atime"]),
                         datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), str(destination)])
        log(f"  [{n}/{len(targets)}] {entry['path']} ({_size(result['size'])}) sha256={result['sha256'][:16]}…")
    manifest.close()
    seconds = time.perf_counter() - start
    log(f"copied {len(targets)} file(s), {_size(total)} in {seconds:.1f}s; manifest: {manifest_path}")
    log(str(session.disk.stats))
    session.close()


def cmd_timeline(args):
    """Write a Sleuth Kit bodyfile (mactime-compatible) of every indexed entry."""
    session = Session(args)
    out = open(args.output, "w") if args.output else sys.stdout

    def seconds(ns):
        return 0 if ns is None else ns // 1_000_000_000

    for row in session.index.timeline(include_deleted=not args.no_deleted):
        name = row["path"] + (" (deleted)" if row["deleted"] else "")
        mode = {"dir": "d/drwxr-xr-x", "file": "r/rrwxr-xr-x", "symlink": "l/lrwxrwxrwx"}.get(row["kind"], "-/----------")
        fields = ["0", name.replace("|", "\\|"), str(row["ref"] or 0), mode, "0", "0", str(row["size"] or 0),
                  str(seconds(row["atime"])), str(seconds(row["mtime"])), str(seconds(row["ctime"])),
                  str(seconds(row["btime"]))]
        out.write("|".join(fields) + "\n")
        if row["fn_btime"] is not None:  # NTFS $FILE_NAME times, useful for spotting timestomping
            out.write("|".join(["0", name.replace("|", "\\|") + " ($FILE_NAME)", str(row["ref"] or 0), mode, "0", "0",
                                str(row["size"] or 0), "0", str(seconds(row["fn_mtime"])), "0",
                                str(seconds(row["fn_btime"]))]) + "\n")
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


# -- argument parsing ------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="azvhd",
        description="Browse and extract files from Azure disk VHDs over a SAS URL, without downloading the disk.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def disk_command(name, func, help, volume=True):
        p = sub.add_parser(name, help=help)
        p.add_argument("disk", help="saved name, '-' for $AZVHD_URL, a SAS URL, or a local image path")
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

    p = disk_command("cat", cmd_cat, "write a file to stdout")
    p.add_argument("path")

    p = disk_command("cp", cmd_cp, "extract files with hashes and a CSV manifest")
    p.add_argument("paths", nargs="+")
    p.add_argument("-o", "--output", required=True, help="output directory")
    p.add_argument("-r", "--recursive", action="store_true")
    p.add_argument("--deleted", action="store_true", help="also extract deleted files (best effort)")

    p = disk_command("timeline", cmd_timeline, "write a bodyfile timeline (for mactime, Timesketch, etc.)")
    p.add_argument("-o", "--output")
    p.add_argument("--no-deleted", action="store_true")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        args.func(args)
    except KeyboardInterrupt:
        sys.exit(130)
    except BrokenPipeError:
        sys.exit(0)


if __name__ == "__main__":
    main()
