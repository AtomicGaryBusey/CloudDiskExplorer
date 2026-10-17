#!/bin/bash
# Build tests/fixtures/xfs-btree-dirs.img.xz: XFS with directories in B+tree format (their extent lists in a B+tree
# rooted in the inode), and xfs-btree-dirs.json: each directory's entry count, a SHA-256 of its sorted names, and
# its data fork's format, extent count and B+tree level as xfs_db prints them. For the XFS prefetch planner
# (cdexp/index.py).
#
# A directory takes B+tree format when its extents no longer fit in the inode. Here each directory block is its own
# extent, far from the next: after every directory block's worth of names (about 19 long names fill a 4 KiB block),
# a 1.25 MiB file is preallocated in the same directory, so the directory's next block goes after it. That spreads
# a directory, and its B+tree blocks, over the volume as years of growth do on a real one, more than a reader's
# 1 MiB read-ahead covers. The file system has 1 KiB blocks so the trees fill up sooner (59 extents per leaf).
# /wide gets a one-level tree, /deep a two-level one; /small stays in extent format. Entries are hard links to one
# file (no inode each); the preallocated files are never written, so the 2 GiB image is nearly all zeros.
# Needs Docker (privileged, for a loop mount); run from the repo root:
#   docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-xfs-btree-dirs.sh
set -euo pipefail
apt-get update -qq && apt-get install -y -qq xfsprogs python3 xz-utils >/dev/null
W=$(mktemp -d); cd $W
truncate -s 2G xfs.img
mkfs.xfs -q -f -L btreedirs -b size=1024 xfs.img
mkdir mnt && mount -o loop xfs.img mnt
mkdir mnt/small mnt/wide mnt/deep
echo "the one file every entry links to" > mnt/target
for i in $(seq 0 9); do echo "small $i" > mnt/small/small-$i.txt; done
python3 - <<'PY'
import ctypes, os
libc = ctypes.CDLL("libc.so.6", use_errno=True)
PAD = "-" + "x" * 180           # long names: about 19 to a 4 KiB directory block
for directory, count in (("wide", 3000), ("deep", 26000)):
    for i in range(count):
        os.link("mnt/target", f"mnt/{directory}/{directory}-entry-{i:06d}{PAD}")
        if i % 19 == 18:
            fd = os.open(f"mnt/{directory}/gap-{i // 19:05d}", os.O_CREAT | os.O_WRONLY, 0o644)
            if libc.fallocate(fd, 0, ctypes.c_long(0), ctypes.c_long(1280 << 10)):
                raise OSError(ctypes.get_errno(), "fallocate")
            os.close(fd)
PY
sync
umount mnt
python3 - <<'PY'
import json, re, subprocess
manifest = {}
for directory in ("small", "wide", "deep"):
    out = subprocess.run(["xfs_db", "-r", "-c", f"path /{directory}", "-c", "inode", "-c", "p core.format",
                          "-c", "p core.nextents", "-c", "p u3.bmbt.level", "xfs.img"],
                         capture_output=True, text=True).stdout
    fields = dict(re.findall(r"^(\S+) = (.*)$", out, re.M))
    manifest[f"/{directory}"] = {"format": fields.get("core.format"), "extents": fields.get("core.nextents"),
                                 "bmbt_level": fields.get("u3.bmbt.level")}
json.dump(manifest, open("/tmp/levels.json", "w"))
PY
mount -o loop,ro xfs.img mnt
python3 - <<'PY'
import hashlib, json, os
manifest = json.load(open("/tmp/levels.json"))
for directory in ("small", "wide", "deep"):
    names = sorted(os.listdir(f"mnt/{directory}"))
    manifest[f"/{directory}"].update(count=len(names), names_sha256=hashlib.sha256("\n".join(names).encode()).hexdigest())
json.dump(manifest, open("/out/xfs-btree-dirs.json", "w"), indent=1)
print(json.dumps(manifest, indent=1))
PY
umount mnt
xz -9 -T0 -c xfs.img > /out/xfs-btree-dirs.img.xz
ls -l /out/xfs-btree-dirs.img.xz
