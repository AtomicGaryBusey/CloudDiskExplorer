#!/usr/bin/env python3
"""Shows that the comparison sees a fault: breaks a reader on purpose, one line at a time, in a copy of the package,
and compares the same images again. Each fault must add differences of the class named for it.

    mutants.py BUILD WORK [--seeds 0-11] [--only TYPE ...]"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
# (file system, file, the line's text, found once, what it becomes, the class that must grow)
MUTANTS = [
    ("ext4", "cdexp/index.py", 'ref, 1 if deleted else 0,\n                _time(child, "ctime") if _is_fat(child) else '
     '_time(child, "crtime"), _time(child, "mtime"),',
     'ref, 1 if deleted else 0,\n                _time(child, "ctime") if _is_fat(child) else _time(child, "crtime"), '
     '_time(child, "atime"),', "SILENT mtime"),
    ("ext4", "cdexp/extfix.py", "add(pointer, 1)", "add(pointer + 1, 1)", "SILENT contents"),
    ("ext4", "cdexp/analyses/linuxfs.py", "pieces = [(block * bs, length)] if not places",
     "pieces = [(block * bs + bs, length)] if not places", "SILENT deleted: content"),
    ("xfs", "cdexp/xfsfix.py", "            if unwritten:\n", "            if False:\n", "SILENT contents"),
    ("xfs", "cdexp/analyses/linuxfs.py", '"extents": text_of(info["extents"]),',
     '"extents": text_of([(at, block + 1, n, u) for at, block, n, u in info["extents"]]),',
     "SILENT xfs-deleted: content"),
    ("btrfs", "cdexp/btrfs.py", "attributes=child.mode, uid=child.uid", "attributes=child.mode, uid=child.gid",
     "SILENT owner"),
    ("squashfs", "cdexp/squashfs.py", "attributes=child.mode, uid=child.uid", "attributes=child.mode, uid=child.gid",
     "SILENT owner"),
    ("squashfs", "cdexp/squashfs.py", "return self._inner.read(size)", 'return self._inner.read(size).replace(b"a", b"b")',
     "SILENT contents"),
    ("f2fs", "cdexp/f2fs.py", '"mtime": _ns(mtime, mtime_ns)', '"mtime": _ns(mtime, mtime_ns + 1)', "SILENT mtime"),
    ("f2fs", "cdexp/f2fs.py", '"mtime": _ns(mtime, mtime_ns)', '"mtime": _ns(mtime + 1, mtime_ns)',
     "SILENT deleted: mtime"),
    ("erofs", "cdexp/erofs.py", "mtime * 1_000_000_000 + mtime_ns", "mtime * 1_000_000_000 + mtime_ns + 1", "SILENT mtime"),
    ("reiserfs", "cdexp/reiserfs.py", '"mtime": mtime, "ctime": ctime}', '"mtime": mtime + 1, "ctime": ctime}',
     "SILENT mtime"),
    ("reiserfs", "cdexp/reiserfs.py", '"mtime": mtime, "ctime": ctime}', '"mtime": mtime + 1, "ctime": ctime}',
     "SILENT deleted: mtime"),
    ("jffs2", "cdexp/jffs2.py", "for node in sorted(self.data.get(ino, ()), key=lambda n: n.version):",
     "for node in sorted(self.data.get(ino, ()), key=lambda n: -n.version):", "SILENT contents"),
    ("jffs2-nand", "cdexp/jffs2.py", "raw = self.image[node.at:node.at + node.csize]",
     "raw = self.image[node.at + 1:node.at + 1 + node.csize]", "SILENT deleted: content"),
    ("cramfs", "cdexp/cramfs.py", "return io.BytesIO(self._contents(entry))",
     "return io.BytesIO(self._contents(entry)[::-1])", "SILENT contents"),
    ("cramfs-direct", "cdexp/cramfs.py", "return at + 2, at + 2 + struct", "return at + 2, at + 1 + struct",
     "LOUD contents not read"),
    ("ufs", "cdexp/ufs.py", 'mtime=_time(child, "mtime")', 'mtime=_time(child, "mtime") + 1', "SILENT mtime"),
    ("qnx4", "cdexp/qnxfs.py", "mtime=_ns(child.mtime)", "mtime=_ns(child.mtime) + 1", "SILENT mtime"),
    ("qnx6", "cdexp/qnxfs.py", "mtime=_ns(child.mtime)", "mtime=_ns(child.mtime) + 1", "SILENT mtime"),
]


def classes(args, fs, code=None):
    out = args.work / "mutants.jsonl"
    env = {**os.environ, **({"CDEXP_VM_CODE": str(code), "PYTHONPATH": str(code)} if code else {})}
    subprocess.run([sys.executable, str(HERE / "run.py"), str(args.build), str(args.work), fs, "--seeds", args.seeds,
                    "--again", "--out", str(out)], env=env, check=True, stdout=subprocess.DEVNULL)
    counts: dict = {}
    for line in out.read_text(encoding="utf-8").splitlines():
        outcome = json.loads(line)
        for what, _, _ in outcome.get("differences", ()):
            counts[what] = counts.get(what, 0) + 1
        counts["failed"] = counts.get("failed", 0) + ("failed" in outcome)
    out.unlink()
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("build", type=Path)
    parser.add_argument("work", type=Path)
    parser.add_argument("--seeds", default="0-11")
    parser.add_argument("--only", nargs="+", metavar="TYPE", help="only these file systems' faults")
    args = parser.parse_args()
    args.work = args.work / "mutants"
    shutil.rmtree(args.work, ignore_errors=True)
    mutants = [m for m in MUTANTS if not args.only or m[0] in args.only]
    names = sorted({m[0] for m in mutants})
    subprocess.run([sys.executable, str(HERE / "run.py"), str(args.build), str(args.work), *names, "--seeds", args.seeds,
                    "--keep", "all"], check=True, stdout=subprocess.DEVNULL)
    base = {fs: classes(args, fs) for fs in names}
    missed = 0
    for fs, name, old, new, expected in mutants:
        code = args.work / "code"
        shutil.rmtree(code, ignore_errors=True)
        shutil.copytree(HERE.parents[1] / "cdexp", code / "cdexp", ignore=shutil.ignore_patterns("__pycache__", "static"))
        text = (code / name).read_text(encoding="utf-8")
        if text.count(old) != 1:
            raise SystemExit(f"{name}: the text to change is there {text.count(old)} times: {old[:60]!r}")
        (code / name).write_text(text.replace(old, new), encoding="utf-8")
        got = classes(args, fs, code)
        before, after = base[fs].get(expected, 0), got.get(expected, 0)
        seen = after > before
        missed += not seen
        print(f"{'seen  ' if seen else 'MISSED'} {name}: {new.strip().splitlines()[0][:60]!r}: {expected}: "
              f"{before} -> {after}", flush=True)
    shutil.rmtree(args.work, ignore_errors=True)
    raise SystemExit(1 if missed else 0)


if __name__ == "__main__":
    main()
