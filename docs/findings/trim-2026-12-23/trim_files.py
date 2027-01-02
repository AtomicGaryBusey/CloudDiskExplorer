"""Files for the TRIM measurement. Run elevated by trim-images.ps1:  python -I trim_files.py ROOT REC write|delete

write:  files whose every 4 KiB block is tagged (b"TRIMTEST", file number, block number, then a fixed pattern), so that
        a raw read of any cluster later says whose block it was, or zeros, or something else; their extents from
        fsutil file queryextents (cluster numbers on the volume) go to REC/files.json.
delete: the even-numbered files are deleted (REC/deleted.json); the odd ones stay as a control.
Nothing outside ROOT and REC is written.
"""
import json
import os
import re
import subprocess
import sys

ROOT, REC, PHASE = sys.argv[1], sys.argv[2], sys.argv[3]
LONG = "\\\\?\\" + ROOT
SIZES = [4096, 65536, 1 << 20, 8 << 20, 3 * 4096 + 100, 256 << 10, 2 << 20, 16 << 10, 1 << 20, 4 << 20]


def block(n: int, i: int) -> bytes:
    head = b"TRIMTEST" + n.to_bytes(4, "little") + i.to_bytes(4, "little")
    return head + bytes((n * 31 + i * 7 + k) % 251 + 1 for k in range(4096 - len(head)))


def extents(path: str) -> list:
    r = subprocess.run(["fsutil", "file", "queryextents", path], capture_output=True, text=True, errors="replace")
    out = []
    for line in r.stdout.splitlines():
        m = re.search(r"VCN:\s*(0x[0-9a-fA-F]+)\s+Clusters:\s*(0x[0-9a-fA-F]+)\s+LCN:\s*(0x[0-9a-fA-F]+|-1)", line)
        if m:
            out.append([int(m[1], 16), int(m[2], 16), None if m[3] == "-1" else int(m[3], 16)])
    return out if out else [{"raw": (r.stdout + r.stderr)[-500:]}]


if PHASE == "write":
    os.makedirs(LONG + "t", exist_ok=True)
    files = []
    for n, size in enumerate(SIZES):
        rel = f"t\\f{n:02}.bin"
        data = b"".join(block(n, i) for i in range(-(-size // 4096)))[:size]
        with open(LONG + rel, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        files.append({"n": n, "path": rel, "size": size})
    # a fragmented one: two files written a block at a time, interleaved
    with open(LONG + "t\\f10.bin", "wb") as a, open(LONG + "t\\f11.bin", "wb") as b:
        for i in range(64):
            for f, n in ((a, 10), (b, 11)):
                f.write(block(n, i))
                f.flush()
                os.fsync(f.fileno())
    files += [{"n": 10, "path": "t\\f10.bin", "size": 64 * 4096}, {"n": 11, "path": "t\\f11.bin", "size": 64 * 4096}]
    for f in files:
        f["extents"] = extents(ROOT + f["path"])
    json.dump(files, open(os.path.join(REC, "files.json"), "w", encoding="utf-8"), indent=1)
elif PHASE == "delete":
    files = json.load(open(os.path.join(REC, "files.json"), encoding="utf-8"))
    gone = []
    for f in files:
        if f["n"] % 2 == 0:
            os.remove(LONG + f["path"])
            gone.append(f["n"])
    json.dump(gone, open(os.path.join(REC, "deleted.json"), "w", encoding="utf-8"))
