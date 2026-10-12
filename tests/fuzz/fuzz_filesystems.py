"""Fuzz the volume/filesystem/planner/index pipeline with corrupted metadata.

Usage: python tests/fuzz/fuzz_filesystems.py [ITERATIONS] [SEED] [TARGETS, e.g. ext,xfs,ntfs,gpt]

Each iteration flips random bytes in the metadata area of one volume of the multi-fs fixture
(superblocks, group descriptors, inode tables, AG headers, inode B+trees, the MFT) and runs
get_volume + build_index in a subprocess with a time limit. Acceptable outcomes: indexed, or a
clean "corrupt" error. Failures: timeout (hang), crash of the process, or an exception type that
escapes as an internal error in the CLI.
"""

import gzip
import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests" / "fixtures" / "multi-fs.img.gz"
# (label, volume offset, bytes of metadata to target)
TARGETS = {"ext": ("0", 1 << 20, 8 << 20), "xfs": ("1", 33 << 20, 8 << 20), "ntfs": ("2", 353 << 20, 4 << 20),
           "gpt": ("2", 0, 34 * 512),  # the partition table itself; then open the NTFS volume
           "exfat": ("0", 0, 2 << 20, "exfat.img.gz")}  # boot region, FAT, directories, early files

CHILD = r'''
import sys, json
from pathlib import Path
from cdexp.blob import LocalDisk
from cdexp.disk import get_volume
from cdexp import files, index
disk = LocalDisk(sys.argv[1])
try:
    vol = get_volume(disk, sys.argv[2])
except KeyError as exc:
    print(json.dumps({"outcome": "rejected", "detail": str(exc)[:200]})); sys.exit(0)
if not vol.fs:
    print(json.dumps({"outcome": "rejected", "detail": "no filesystem"})); sys.exit(0)
try:
    idx = index.build_index(vol, disk, Path(sys.argv[3]), log=lambda *a: None)
    # Read every file too: content readers parse metadata of their own (runs, FAT chains, VDL).
    unreadable = 0
    for row in idx.db.execute("SELECT * FROM entries WHERE kind = 'file'").fetchall()[:400]:
        try:
            for _ in files.stream(vol, disk, row):
                pass
        except (files.ContentsUnavailable, ValueError, OSError, EOFError):
            unreadable += 1
    print(json.dumps({"outcome": "indexed", "names": idx.meta().get("names"), "unreadable": unreadable}))
except Exception as exc:
    print(json.dumps({"outcome": "error", "type": type(exc).__name__, "detail": str(exc)[:200]}))
'''


def main():
    iterations = int(sys.argv[1]) if len(sys.argv) > 1 else 60
    rng = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
    images = {}
    results = {"indexed": 0, "rejected": 0, "error": 0, "timeout": 0, "crash": 0}
    errors = {}
    with tempfile.TemporaryDirectory() as work:
        image = Path(work) / "fuzz.img"
        for i in range(iterations):
            fs = rng.choice([t for t in TARGETS if len(sys.argv) < 4 or t in sys.argv[3].split(",")])
            label, offset, span, *fixture = TARGETS[fs]
            name = fixture[0] if fixture else FIXTURE.name
            if name not in images:
                images[name] = gzip.open(FIXTURE.parent / name).read()
            data = bytearray(images[name])
            for _ in range(rng.choice([1, 4, 16, 64])):
                at = offset + (rng.randrange(min(65536, span)) if rng.random() < 0.5 else rng.randrange(span))
                data[at] = rng.randrange(256)
            image.write_bytes(data)
            try:
                out = subprocess.run([sys.executable, "-c", CHILD, str(image), label, str(Path(work) / f"i{i}.sqlite")],
                                     capture_output=True, text=True, timeout=60, cwd=ROOT)
            except subprocess.TimeoutExpired:
                results["timeout"] += 1
                print(f"[{i}] {fs}: TIMEOUT", flush=True)
                continue
            if out.returncode != 0 or not out.stdout.strip():
                results["crash"] += 1
                print(f"[{i}] {fs}: CRASH rc={out.returncode} {out.stderr.strip().splitlines()[-1:] }", flush=True)
                continue
            result = json.loads(out.stdout.strip().splitlines()[-1])
            results[result["outcome"]] += 1
            if result["outcome"] == "error":
                key = f"{fs}:{result['type']}"
                errors[key] = errors.get(key, 0) + 1
    print(json.dumps({"results": results, "error_types": errors}, indent=1))
    return 1 if results["timeout"] or results["crash"] else 0


if __name__ == "__main__":
    sys.exit(main())
