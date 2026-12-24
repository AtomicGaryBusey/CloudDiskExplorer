#!/usr/bin/env python3
"""What one damaged place costs a file system's listing: run from the repository with PYTHONPATH=.

    tools/damage_sweep.py [NAME...] [--seed N] [--seconds S] [--size BYTES] [--worst N] [--json FILE]
    tools/damage_sweep.py NAME --at MODE:OFFSET       one case again, with everything it said

For each test image (IMAGES; NAME is one of them, or a file system's) the volume is indexed whole, and what was read
for that is noted. Then one range of it, on a sector boundary, is damaged and the volume detected and indexed again, in
a process of its own with a time and a memory limit: `error` (reading it fails, as a bad sector does), `zeros`, `random`.
The listing and the files' contents are compared with the undamaged ones. The principle this measures: one damaged area
costs only what lies in it, and what was lost is said.

Not on Windows (os.fork)."""

import argparse
import collections
import errno
import gzip
import hashlib
import io
import json
import lzma
import os
import pickle
import random
import resource
import select
import shutil
import signal
import sys
import tarfile
import tempfile
import threading
import time
from pathlib import Path

from cdexp import cli, disk as disks, files
from cdexp.blob import Stats
from cdexp.index import build_index

FIXTURES = Path(__file__).resolve().parents[1] / "tests" / "fixtures"
# name: (the file system, its test image); of several such volumes, the first of the largest
IMAGES = {
    "ntfs-meta": ("ntfs", "ntfs-meta.img.gz"), "ntfs-traps": ("ntfs", "ntfs-traps.img.gz"),
    "fat32-names": ("fat", "fat32-names.img.gz"), "fat12": ("fat", "floppy-1440.img.gz"),
    "exfat": ("exfat", "exfat.img.gz"), "exfat-windows": ("exfat", "exfat-windows.vhd.gz"),
    "hfs": ("hfs", "dmg-hfs-zlib.dmg"), "apfs": ("apfs", "dmg-apfs-lzfse.dmg"),
    "iso": ("iso9660", "optical-xorriso.iso.gz"), "iso-mac": ("iso9660", "optical-mac.iso.gz"),
    "udf": ("udf", "optical-udf.img.gz"), "udf-250": ("udf", "udf-streams-win11-250.vhd.xz"),
    "squashfs": ("squashfs", "squashfs-gzip.img.gz"), "squashfs-4k": ("squashfs", "squashfs-4k-zstd.img.gz"),
    "cramfs": ("cramfs", "cramfs.img.xz"),
    "ufs1": ("ufs", "ufs1-groups.img.gz"), "ufs2": ("ufs", "ufs2-groups.img.gz"),
    "qnx4": ("qnx", "qnx4.bin.gz"), "qnx6": ("qnx", "qnx6-le.bin.gz"),
    "jffs2": ("jffs2", "jffs2.img.xz"),
    "reiserfs": ("reiserfs", "reiserfs-3.6.img.gz"), "reiserfs-busy": ("reiserfs", "reiserfs-busy.img.gz"),
    "erofs": ("erofs", "erofs-plain.img.gz"), "erofs-lz4": ("erofs", "erofs-lz4hc.img.gz"),
    "f2fs": ("f2fs", "f2fs-default.img.gz"),
    "refs-2022": ("refs", "refs-2022.vhd.xz"), "refs-2012r2": ("refs", "refs-2012r2.vhd.xz"),
    "ext4": ("ext", "linux-ext4.img.gz"), "btrfs": ("btrfs", "btrfs-plain.img.gz"),
    "zfs": ("zfs", "zfs/tank2.img.xz"), "xfs": ("xfs", "kernel-xfs-v5.img.xz"),
}
MODES = ("error", "zeros", "random")
CHUNK = 1 << 16
MAX_CONTENTS, MAX_FILES = 1 << 20, 120      # bytes compared of one file, files compared of one volume
MAX_MEMORY = 1536 << 20                     # a case's own growth
ROW = "kind, size, btime, mtime, ctime, atime, link, streams, attributes"


class Chunks:
    """A volume's bytes with its zero chunks left out: fixtures are mostly holes, and each case is a fork."""

    def __init__(self, fh, size: int):
        self.size, self.held = size, {}
        for at in range(0, size, CHUNK):
            fh.seek(at)
            data = fh.read(min(CHUNK, size - at))
            if data.strip(b"\0"):
                self.held[at // CHUNK] = data.ljust(CHUNK, b"\0")

    def read(self, at: int, n: int) -> bytes:
        n = max(0, min(n, self.size - at))
        first, zeros = at // CHUNK, bytes(CHUNK)
        joined = b"".join(self.held.get(i, zeros) for i in range(first, (at + n + CHUNK - 1) // CHUNK))
        return joined[at - first * CHUNK:at - first * CHUNK + n]


class Damaged(io.RawIOBase):
    """A disk that holds one volume from its first byte, with one range of it damaged."""

    cache_path = allocated = None

    def __init__(self, chunks: Chunks, mode: str = "", at: int = 0, fill: bytes = b""):
        self.chunks, self.size, self.pos, self.stats, self.name = chunks, chunks.size, 0, Stats(), "damaged"
        self.mode, self.at, self.fill, self.reads = mode, at, fill, []

    def readable(self):
        return True

    seekable = readable

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = {io.SEEK_SET: 0, io.SEEK_CUR: self.pos, io.SEEK_END: self.size}[whence] + offset
        if self.pos < 0:
            raise OSError(errno.EINVAL, "negative seek position")
        return self.pos

    def read(self, n=-1):
        n = max(0, self.size - self.pos if n is None or n < 0 else min(n, self.size - self.pos))
        at, end = self.pos, self.pos + n
        if not n:
            return b""
        self.reads.append((at, end))
        data = self.chunks.read(at, n)
        low, high = max(at, self.at), min(end, self.at + len(self.fill))
        if low < high:
            if self.mode == "error":
                raise OSError(errno.EIO, f"Input/output error at byte {low}")
            data = data[:low - at] + self.fill[low - self.at:high - self.at] + data[high - at:]
        self.pos = end
        return data

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)

    def prefetch_ranges(self, ranges, progress=None):
        return 0

    def data_ranges(self, offset, length):
        return [(offset, length)] if length > 0 else []


def load(name: str, work: Path):
    """(the volume's file system, its tree, its bytes) of a test image."""
    wanted, file = IMAGES[name]
    source = FIXTURES / file
    path = work / f"{name}{'.vhd' if '.vhd' in file else source.suffix if source.suffix == '.dmg' else '.img'}"
    opener = {".gz": gzip.open, ".xz": lzma.open}.get(source.suffix, open)
    with opener(source, "rb") as src, open(path, "wb") as out:
        while data := src.read(CHUNK * 16):
            if data.strip(b"\0"):
                out.write(data)
            else:
                out.seek(len(data), 1)
        out.truncate()
    disk = cli.open_any(str(path))
    try:
        volume = max((v for v in disks.volumes(disk) if v.fs_type == wanted and v.size), key=lambda v: v.size)
        return volume.fs_type, volume.tree, Chunks(volume.fh, volume.size)
    finally:
        disk.close()
        path.unlink()


def listing(disk: Damaged, tree, folder: Path) -> dict:
    """What cdexp gives of the volume: its rows, what it said, and the files' contents."""
    log = []
    volume = disks.Volume("0", 0, disk.size, "", disks.SubFile(disk, 0, disk.size), tree=tree)
    volume.fs_type, volume.fs = disks.detect_filesystem(volume.fh, tree)
    said = [str(getattr(volume.fh, name)) for name in ("cdexp_unreadable", "cdexp_note", "cdexp_encrypted")
            if getattr(volume.fh, name, None)]
    if volume.fs is None:
        return {"fs": None, "said": said, "rows": {}, "contents": {}, "log": log}
    path = folder / "index.sqlite"
    index = build_index(volume, disk, path, log=log.append)
    opened = len(disk.reads)
    rows = {}
    for row in index.db.execute(f"SELECT path, deleted, {ROW} FROM entries"):
        rows.setdefault((row["path"], row["deleted"]), tuple(row)[2:])
    meta = {k: v for k, v in index.meta().items() if k in ("problems", "unreadable", "sizes_unknown")
            or "unread" in k or "error" in k or "problem" in k or "damage" in k or "loop" in k}
    contents = {}
    for row in index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 ORDER BY path").fetchall():
        if len(contents) >= MAX_FILES:
            break
        try:
            opened_entry = files.open_entry(volume, row)
            fh = opened_entry[0] if isinstance(opened_entry, tuple) else opened_entry
            contents[row["path"]] = fh.read(MAX_CONTENTS)
        except Exception as exc:
            contents[row["path"]] = f"{type(exc).__name__}: {exc}"
    index.db.close()
    return {"fs": volume.fs_type, "said": said, "rows": rows, "contents": contents, "log": log, "meta": meta,
            "opened": opened}


COUNTS = ("indexed ", "reading ", "  ", "parsed ", "prefetching ", "no prefetch ")


def own_bytes(data: bytes, other: bytes, fill: bytes, mode: str) -> bool:
    """Whether the damage lies in the file's own bytes: what differs is the damage itself, in its place."""
    if mode == "random" and any(fill[i:i + 16] in other for i in range(0, len(fill) - 16, 16)):
        return True
    if len(data) != len(other):
        return False
    apart = [i for i, (a, b) in enumerate(zip(data, other)) if a != b]
    return apart[-1] - apart[0] < len(fill) and mode == "zeros" and not any(other[i] for i in apart)


def judged(whole: dict, got: dict, fill: bytes, mode: str) -> dict:
    """How the damaged volume's listing differs from the whole one's."""
    plain = set(whole["log"]) | set(whole["said"])
    said = [line for line in got["log"] + got["said"] if line not in plain and not line.startswith(COUNTS)]
    said += [f"{k}: {v}" for k, v in got.get("meta", {}).items() if whole["meta"].get(k) != v]
    rows, now = whole["rows"], got["rows"]
    live = {k for k in rows if not k[1]}
    lost = sorted(k[0] for k in live if k not in now)
    changed = sorted(k[0] for k in live if k in now and now[k] != rows[k])
    wrong, refused, inside = [], [], []
    for path, data in whole["contents"].items():
        other = got["contents"].get(path)
        if other is None or other == data or isinstance(data, str):
            continue
        if isinstance(other, str):
            refused.append(path)
        elif own_bytes(data, other, fill, mode):
            inside.append(path)
        else:
            wrong.append(path)
    return {"fs": got["fs"], "said": said, "lost": lost, "changed": changed, "added": len(now.keys() - rows.keys()),
            "wrong": wrong, "inside": inside, "refused": refused, "of": len(live)}


def case(chunks, tree, whole, mode, at, size, seed, work: Path, limit: float) -> dict:
    """One damaged volume, in a process of its own."""
    fill = random.Random(f"{seed}/{at}").randbytes(size) if mode == "random" else bytes(size)
    folder = Path(tempfile.mkdtemp(dir=work))
    reader, writer = os.pipe()
    child = os.fork()
    if not child:
        os.close(reader)
        base = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss

        def watch():
            unit = 1 if sys.platform == "darwin" else 1024
            while True:
                if (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - base) * unit > MAX_MEMORY:
                    os._exit(77)
                time.sleep(0.05)

        threading.Thread(target=watch, daemon=True).start()
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), 2)
            result = judged(whole, listing(Damaged(chunks, mode, at, fill), tree, folder), fill, mode)
        except BaseException as exc:
            import traceback

            frames = [f for f in traceback.extract_tb(exc.__traceback__) if "cdexp" in Path(f.filename).parts
                      and f.name not in ("read", "readinto", "seek")]
            where = " < ".join(f"{Path(f.filename).name}:{f.lineno}" for f in reversed(frames[-3:]))
            result = {"raised": f"{type(exc).__name__}: {exc}"[:300], "where": where}
        with os.fdopen(writer, "wb") as out:
            out.write(pickle.dumps(result))
        os._exit(0)
    os.close(writer)
    began, data = time.monotonic(), b""
    with os.fdopen(reader, "rb", buffering=0) as pipe:
        while True:
            left = began + limit - time.monotonic()
            if left <= 0 or not select.select([pipe], [], [], left)[0]:
                os.kill(child, signal.SIGKILL)
                data = b""
                break
            part = pipe.read(CHUNK)
            if not part:
                break
            data += part
    _, status = os.waitpid(child, 0)
    shutil.rmtree(folder, ignore_errors=True)
    seconds = time.monotonic() - began
    if not data:
        code = os.waitstatus_to_exitcode(status)
        return {"stopped": "memory" if code == 77 else "time" if seconds >= limit else f"exit {code}", "seconds": seconds}
    return {**pickle.loads(data), "seconds": seconds}


def symptom(r: dict) -> tuple[int, str]:
    """(rank, words): the lower the rank the worse."""
    if "stopped" in r:
        return 0, f"stopped by the {r['stopped']} limit"
    if "raised" in r:
        return 1, "no listing: raised"
    if r["fs"] is None:
        return (2, "volume not opened, said") if r["said"] else (1, "volume not opened, not a word")
    quiet = not r["said"]
    lost = len(r["lost"])
    if lost and lost >= max(2, r["of"] // 2):
        return (1, "half or more lost, not a word") if quiet else (2, "half or more lost, said")
    if r["wrong"] and quiet:
        return 3, "wrong contents, not a word"
    if lost and quiet:
        return 4, "entries lost, not a word"
    if r["changed"] and quiet:
        return 5, "entries changed, not a word"
    if r["wrong"]:
        return 6, "wrong contents, something said"
    if lost:
        return 7, "entries lost, said"
    if r["changed"] or r["refused"] or r["inside"]:
        return 8, "little lost"
    return 9, "nothing lost"


def sweep(name: str, args, work: Path) -> dict:
    fs, tree, chunks = load(name, work)
    folder = Path(tempfile.mkdtemp(dir=work))
    disk = Damaged(chunks)
    began = time.monotonic()
    whole = listing(disk, tree, folder)
    took = time.monotonic() - began
    limit = max(10.0, took * 10)
    if args.at:
        mode, at = args.at.split(":")
        r = case(chunks, tree, whole, mode, int(at, 0), args.size, args.seed, work, limit)
        print(json.dumps(r, indent=1, default=str)[:20000])
        return {}
    size, wanted = args.size, set()
    for start, end in disk.reads[:whole["opened"]]:
        wanted.update(range(start // size, (end + size - 1) // size))
    # sectors that hold something: zeros over zeros is no damage, and dense tables are mostly unused
    spots = sorted(s * size for s in wanted if chunks.read(s * size, size).strip(b"\0"))
    order = random.Random(f"{args.seed}/{name}")
    cases = [(mode, at) for at in spots for mode in MODES]
    order.shuffle(cases)
    cases.sort(key=lambda c: c[1] not in spots[:4])           # the first sectors always
    found, stop = [], time.monotonic() + args.seconds
    for mode, at in cases:
        if time.monotonic() > stop:
            break
        r = case(chunks, tree, whole, mode, at, size, args.seed, work, limit)
        rank, words = symptom(r)
        found.append({"mode": mode, "at": at, "rank": rank, "words": words, **r})
    groups = collections.defaultdict(list)
    for f in found:
        groups[f["rank"], f["words"], f["mode"]].append(f)
    print(f"\n== {name} ({fs}{'/' + tree if tree else ''}): {len(whole['rows'])} entries, {took * 1000:.0f} ms whole, "
          f"{len(spots)} sectors of {size} read and in use; {len(found)} of {len(cases)} cases")
    for (rank, words, mode), cases_ in sorted(groups.items()):
        print(f"  {rank} {mode:6} {words}: {len(cases_)}")
        if rank > args.rank:
            continue
        seen = set()
        for f in sorted(cases_, key=lambda f: -len(f.get("lost", ()))):
            why = f.get("raised") or "; ".join(f.get("said", ()))[:160]
            key = f.get("where") or (len(f.get("lost", ())), why[:40])
            if key in seen:
                continue
            seen.add(key)
            if len(seen) > args.worst:
                break
            print(f"      {mode}:{f['at']:#x} lost {len(f.get('lost', ()))}/{f.get('of', '?')} changed "
                  f"{len(f.get('changed', ()))} wrong {f.get('wrong', [])[:2]} {f.get('where', '')} | {why}")
    sys.stdout.flush()
    return {"name": name, "fs": fs, "sectors": len(spots), "cases": found}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("names", nargs="*", help="test images or file systems (default: all): " + ", ".join(IMAGES))
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--seconds", type=float, default=30, help="for each image")
    p.add_argument("--size", type=int, default=512)
    p.add_argument("--worst", type=int, default=3, help="examples shown of each symptom")
    p.add_argument("--rank", type=int, default=5, help="show examples down to this rank")
    p.add_argument("--at", metavar="MODE:OFFSET")
    p.add_argument("--json", metavar="FILE")
    args = p.parse_args(argv)
    names = [n for n in IMAGES if not args.names or n in args.names or IMAGES[n][0] in args.names]
    work = Path(tempfile.mkdtemp(prefix="cdexp-damage-"))
    out = []
    try:
        for name in names:
            out.append(sweep(name, args, work))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if args.json:
        Path(args.json).write_text(json.dumps(out, default=str), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
