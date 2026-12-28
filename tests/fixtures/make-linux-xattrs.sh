#!/bin/bash
# Build tests/fixtures/xattrs-{ext4,ext2,xfs5,xfs4}.img.xz: extended attributes of every form ext and XFS keep them in,
# for `cdexp stat` (cdexp/xattrs.py), and xattrs-linux.json: {image: {path: {attribute: its value, hex}}} as Linux's own
# listxattr and getxattr give them.
#   ext4 (256-byte inodes, ea_inode): in the inode, in a block, and a value in an inode of its own. ext2 (128-byte inodes):
#   all in a block, two files with one block. XFS v5 and v4: in the inode, in a block, values in blocks of their own, and
#   enough for a tree of blocks.
# On each: a program with a capability, access and default ACLs, a security.selinux label, an empty value, a folder's.
# Needs root on a Linux whose kernel has ACLs on XFS (Ubuntu 24.04's has; Docker Desktop's has not). Run: sudo bash make-linux-xattrs.sh OUTPUT_FOLDER
set -euo pipefail; OUT=$1
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -yqq e2fsprogs xfsprogs acl libcap2-bin python3 xz-utils >/dev/null
W=$(mktemp -d); mkdir -p /mnt/x
fill() {            # what every image gets, then what it lists
    cd /mnt/x; mkdir etc bin
    cat > /tmp/fill.py <<'PY'
import json, os, sys
kind = sys.argv[1]
def put(path, name, value): os.setxattr(path, name, value)
for n in ("short", "same-a", "same-b", "block", "long", "acl", "none", "labelled"):
    open(f"etc/{n}.txt", "w").write(n + "\n")
open("bin/tool", "wb").write(b"\x7fELF" + b"t" * 300)
put("etc/short.txt", "user.colour", b"blue"); put("etc/short.txt", "user.empty", b""); put("etc/short.txt", "trusted.tag", b"t1")
for n in "ab": put(f"etc/same-{n}.txt", "user.shared", b"one value " * 30)
for n in ("one", "two", "three"): put("etc/block.txt", f"user.{n}", (n + "-").encode() * (30 if kind == "ext2" else 250 if kind != "ext4" else 40))
put("etc/block.txt", "user.bytes", bytes(range(256)))
if kind != "ext2": put("etc/long.txt", "user.long", b"0123456789" * 900)
if kind.startswith("xfs"):
    for i in range(300): put("etc/long.txt", f"user.n{i:03}", b"%03d-" % i * 12)
put("etc/labelled.txt", "security.selinux", b"system_u:object_r:shadow_t:s0\0")
put("etc", "user.folder", b"yes")
PY
    python3 /tmp/fill.py $1
    setcap cap_net_raw,cap_setuid+ep bin/tool
    setfacl -m u:1000:rw,g:2000:r etc/acl.txt; setfacl -d -m u:1000:rwx etc
    sync
    python3 - $1 <<'PY'
import json, os, sys
out = {}
for top, dirs, files in os.walk("."):
    for n in dirs + files:
        p = os.path.join(top, n)
        if n != "lost+found": out[p[1:]] = {a: os.getxattr(p, a).hex() for a in sorted(os.listxattr(p))}
json.dump(out, open(f"/tmp/{sys.argv[1]}.json", "w"))
PY
    cd /; umount /mnt/x
}
make() {            # name, size, mkfs ...
    local n=$1; truncate -s $2 $W/$n.img; shift 2
    "$@" $W/$n.img >/dev/null 2>&1; mount -o loop $W/$n.img /mnt/x; fill $n
    xz -9e -T0 -c $W/$n.img > $OUT/xattrs-$n.img.xz
}
make ext4 8M mke2fs -q -t ext4 -b 1024 -I 256 -O ea_inode -L xattrs
make ext2 4M mke2fs -q -t ext2 -b 1024 -I 128 -L xattrs
make xfs5 320M mkfs.xfs -q -f -L xattrs
make xfs4 320M mkfs.xfs -q -f -m crc=0 -L xattrs
python3 - "$OUT" <<'PY'
import json, sys
json.dump({n: json.load(open(f"/tmp/{n}.json")) for n in ("ext4", "ext2", "xfs5", "xfs4")}, open(sys.argv[1] + "/xattrs-linux.json", "w"), indent=0)
PY
