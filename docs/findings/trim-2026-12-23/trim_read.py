"""Read the TRIM images back: for each file of the measurement, each of its clusters as it lies in the image after the
delete and after ReTrim: the file's own block, zeros, or something else. Unelevated.

  python -I trim_read.py CDEXP_CHECKOUT TRIM_DIR NAME
"""
import json
import os
import sys

sys.path.insert(0, sys.argv[1])
from cdexp import cli  # noqa: E402

TRIM, NAME = sys.argv[2], sys.argv[3]
REC = os.path.join(TRIM, NAME)
files = json.load(open(os.path.join(REC, "files.json"), encoding="utf-8"))
deleted = set(json.load(open(os.path.join(REC, "deleted.json"), encoding="utf-8")))
vol = json.load(open(os.path.join(REC, "volume.json"), encoding="utf-8"))
offset, cluster = int(vol["offset"]), int(vol["cluster"])
assert cluster == 4096, cluster                 # the blocks are 4 KiB: one per cluster


def classify(data: bytes, n: int, i: int) -> str:
    if not data.strip(b"\0"):
        return "zeros"
    if data[:8] == b"TRIMTEST" and int.from_bytes(data[8:12], "little") == n and \
            int.from_bytes(data[12:16], "little") == i:
        return "own"
    return "other"


report = {}
for stage in ("after-delete", "after-retrim"):
    disk = cli.open_any(os.path.join(TRIM, f"{NAME}-{stage}.vhdx"))
    read = (lambda at, n: disk.read_at(at, n)) if hasattr(disk, "read_at") else (lambda at, n: (disk.seek(at), disk.read(n))[1])
    base = offset
    boot = read(offset, 512)
    if boot[3:11] == b"EXFAT   ":
        # fsutil's LCN on exFAT counts from the cluster heap, where cluster 2 begins (boot sector +88: its sector)
        base = offset + int.from_bytes(boot[88:92], "little") * (1 << boot[108])
    rows = []
    for f in files:
        counts = {"own": 0, "zeros": 0, "other": 0}
        runs = [e for e in f["extents"] if isinstance(e, list) and e[2] is not None]
        for vcn, count, lcn in runs:
            for k in range(count):
                block = vcn + k                     # 4 KiB clusters: block number = cluster number in the file
                if block * cluster >= f["size"]:
                    break
                at = base + (lcn + k) * cluster
                data = read(at, cluster)
                counts[classify(data, f["n"], block)] += 1
        total = sum(counts.values())
        rows.append({"file": f["path"], "deleted": f["n"] in deleted, "clusters": total, **counts,
                     "extents": len(runs), "resident_or_unknown": not runs})
    disk.close()
    report[stage] = rows
json.dump(report, open(os.path.join(REC, "readback.json"), "w", encoding="utf-8"), indent=1)
for stage, rows in report.items():
    print(f"== {NAME} {stage}")
    for r in rows:
        print(f"  {'DEL ' if r['deleted'] else 'live'} {r['file']:12} clusters {r['clusters']:5} own {r['own']:5} "
              f"zeros {r['zeros']:5} other {r['other']:5}" + ("  (no extents)" if r["resident_or_unknown"] else ""))
