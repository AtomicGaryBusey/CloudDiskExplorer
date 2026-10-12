"""Fuzz LVM metadata parsing: corrupt the PV label, metadata header and text metadata, then list volumes.

Usage: python tests/fuzz/fuzz_lvm.py IMAGE PV_OFFSET WORK_DIR SEED ITERATIONS

IMAGE is a disk image (it may be sparse: only the partition table and the first MiB of the LVM
physical volume are needed). PV_OFFSET is the byte offset of the PV partition (from `cdexp info`).
No LVM fixture ships with the repo: the test disk's metadata names a real VM. The run on
2026-10-12 used the RHEL 9 test disk: 200 runs, every one listed all 5 logical volumes or cleanly
none; no exceptions, hangs or crashes.
"""

import json, os, random, shutil, subprocess, sys
src, PV, work = sys.argv[1], int(sys.argv[2]), sys.argv[3]
rng = random.Random(int(sys.argv[4]))
CHILD = r'''
import json, sys
from cdexp.blob import LocalDisk
from cdexp.disk import volumes
try:
    vols = volumes(LocalDisk(sys.argv[1]), detect=False)
    print(json.dumps({"outcome": "ok", "lvs": sum(1 for v in vols if v.label.startswith("lvm:"))}))
except Exception as exc:
    print(json.dumps({"outcome": "error", "type": type(exc).__name__, "detail": str(exc)[:150]}))
'''
counts, failures = {}, []
orig = open(src, "rb")
orig.seek(PV); region = orig.read(1 << 20)
shutil.copyfile(src, os.path.join(work, "fz.img"))
for i in range(int(sys.argv[5])):
    data = bytearray(region)
    # label sector, metadata header, or the text metadata itself
    for _ in range(rng.choice([1, 2, 4, 16])):
        zone = rng.random()
        at = rng.randrange(512, 1024) if zone < 0.2 else rng.randrange(4096, 4608) if zone < 0.4 else rng.randrange(4608, 12288)
        data[at] = rng.randrange(256) if rng.random() < 0.6 else rng.choice(b'{}[]="\n0123456789abc')
    target = os.path.join(work, "fz.img")
    with open(target, "r+b") as f:
        f.seek(PV); f.write(data)
    try:
        out = subprocess.run([sys.executable, "-c", CHILD, target], capture_output=True, text=True, timeout=60)
        r = json.loads(out.stdout.strip().splitlines()[-1]) if out.stdout.strip() else {"outcome": "crash", "detail": out.stderr[-200:]}
    except subprocess.TimeoutExpired:
        r = {"outcome": "timeout"}
    key = r["outcome"] + (f":{r.get('lvs')}" if r["outcome"] == "ok" else f":{r.get('type','')}")
    counts[key] = counts.get(key, 0) + 1
    if r["outcome"] != "ok":
        failures.append(r)
print(counts)
for f in failures[:8]:
    print(" ", f)
