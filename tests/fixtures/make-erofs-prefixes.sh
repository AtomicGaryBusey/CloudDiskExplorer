#!/bin/bash
# Build tests/fixtures/xattrs-prefixes.img.xz: EROFS with a table of long prefixes of attribute names (mkfs.erofs
# --xattr-prefix; in the packed inode, as erofs-utils 1.7 writes it), and xattrs-prefixes.json: {path: {attribute: its value,
# hex}} as Linux's own listxattr and getxattr give them on the mounted image.
# Needs root on Linux (made on Ubuntu 24.04, kernel 6.8). Run: sudo bash make-erofs-prefixes.sh OUTPUT_FOLDER
set -euo pipefail; OUT=$1; W=$(mktemp -d); mkdir $W/tree $W/tree/etc $W/m
python3 - $W/tree/etc <<'PY'
import os, sys
top = sys.argv[1]
for n in ("a", "b"):
    p = f"{top}/{n}.txt"
    open(p, "w").write(n + "\n")
    os.setxattr(p, "user.company.shared", b"both")                  # in the area that files share
    os.setxattr(p, f"user.company.{n}", n.encode() * 9)             # after the inode
os.setxattr(f"{top}/a.txt", "user.company.", b"nothing after it")
os.setxattr(f"{top}/a.txt", "trusted.overlay.origin", b"origin")
os.setxattr(f"{top}/b.txt", "user.colour", b"blue")                 # no long prefix
open(f"{top}/plain.txt", "w").write("none\n")
PY
mkfs.erofs -x1 -L prefixes --all-root -T 1700000000 -U 6b1a3f0e-54a5-4c1c-9a55-0d5f0f3a7c11 \
    --xattr-prefix=trusted.overlay. --xattr-prefix=user.company. $W/p.img $W/tree >/dev/null
mount -o loop,ro $W/p.img $W/m
python3 - $W/m $OUT/xattrs-prefixes.json <<'PY'
import json, os, sys
top, out = sys.argv[1], {}
for folder, dirs, files in os.walk(top):
    for n in dirs + files:
        p = os.path.join(folder, n)
        out[p[len(top):]] = {a: os.getxattr(p, a).hex() for a in sorted(os.listxattr(p))}
json.dump(out, open(sys.argv[2], "w"), indent=0)
PY
umount $W/m; xz -9e -c $W/p.img > $OUT/xattrs-prefixes.img.xz; rm -r $W
