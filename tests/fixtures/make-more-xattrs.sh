#!/bin/bash
# Build tests/fixtures/xattrs-{btrfs,f2fs,erofs}.img.xz: extended attributes on Btrfs, F2FS and EROFS, for `cdexp stat`
# (cdexp/xattrs.py), and xattrs-more.json: {image: {path: {attribute: its value, hex}}} as Linux's own listxattr and
# getxattr give them on the mounted image.
#   Btrfs: items of the inode; two names with one hash in one item; a file in a snapshot whose attribute changed after it.
#   F2FS: in the inode and in a node of its own. EROFS: in the inode's own area, and shared ones in the shared area.
# On each: a program with a capability, access and default ACLs, a security.selinux label, an empty value, a folder's.
# Needs root on Linux (made on Ubuntu 24.04, kernel 6.8). Run: sudo bash make-more-xattrs.sh OUTPUT_FOLDER
set -euo pipefail; OUT=$1
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -yqq btrfs-progs f2fs-tools erofs-utils acl libcap2-bin python3 xz-utils "linux-modules-extra-$(uname -r)" >/dev/null
W=$(mktemp -d); mkdir -p /mnt/x
fill() {            # what every image gets, in the current folder
    mkdir etc bin
    python3 - $1 <<'PY'
import hashlib, os, sys
kind = sys.argv[1]
put = os.setxattr
for n in ("short", "same-a", "same-b", "block", "long", "acl", "none", "labelled"):
    open(f"etc/{n}.txt", "w").write(n + "\n")
open("bin/tool", "wb").write(b"\x7fELF" + b"t" * 300)
put("etc/short.txt", "user.colour", b"blue"); put("etc/short.txt", "user.empty", b""); put("etc/short.txt", "trusted.tag", b"t1")
for n in "ab": put(f"etc/same-{n}.txt", "user.shared", b"one value " * 30)
for n in ("one", "two", "three"): put("etc/block.txt", f"user.{n}", (n + "-").encode() * 40)
put("etc/block.txt", "user.bytes", bytes(range(256)))
put("etc/long.txt", "user.long", b"0123456789" * (900 if kind == "btrfs" else 300))
put("etc/labelled.txt", "security.selinux", b"system_u:object_r:shadow_t:s0\0")
put("etc", "user.folder", b"yes")
if kind == "btrfs":                 # two names with one CRC-32C: Btrfs keeps both in one item
    table = []
    for i in range(256):
        c = i
        for _ in range(8): c = c >> 1 ^ (0x82F63B78 if c & 1 else 0)
        table.append(c)
    seen = {}
    for i in range(1 << 19):
        name = "user." + hashlib.sha1(b"%d" % i).hexdigest()[:12]
        c = 0xFFFFFFFE
        for b in name.encode(): c = c >> 8 ^ table[(c ^ b) & 255]
        if c in seen:
            put("etc/none.txt", seen[c], b"first"); put("etc/none.txt", name, b"second"); break
        seen[c] = name
    else: sys.exit("no two names with one hash")
    open("etc/plain.txt", "w").write("no attributes\n")
PY
    setcap cap_net_raw,cap_setuid+ep bin/tool
    setfacl -m u:1000:rw,g:2000:r etc/acl.txt; setfacl -d -m u:1000:rwx etc
}
listed() {          # name: what Linux lists on the mounted image
    python3 - $1 <<'PY'
import json, os, sys
out, top = {}, "/mnt/x"
for folder, dirs, files in os.walk(top):
    for n in dirs + files:
        p = os.path.join(folder, n)
        if n != "lost+found": out[p[len(top):]] = {a: os.getxattr(p, a).hex() for a in sorted(os.listxattr(p))}
json.dump(out, open(f"/tmp/{sys.argv[1]}.json", "w"))
PY
    umount /mnt/x; xz -9e -T0 -c $W/$1.img > $OUT/xattrs-$1.img.xz
}
truncate -s 128M $W/btrfs.img; mkfs.btrfs -q -f -L xattrs $W/btrfs.img; mount -o loop $W/btrfs.img /mnt/x
btrfs -q subvolume create /mnt/x/home; (cd /mnt/x/home; fill btrfs); btrfs -q subvolume snapshot -r /mnt/x/home /mnt/x/before
setfattr -n user.colour -v red /mnt/x/home/etc/short.txt 2>/dev/null || python3 -c 'import os; os.setxattr("/mnt/x/home/etc/short.txt", "user.colour", b"red")'
sync; umount /mnt/x; mount -o loop,ro $W/btrfs.img /mnt/x; listed btrfs
truncate -s 64M $W/f2fs.img; mkfs.f2fs -q -f -l xattrs $W/f2fs.img >/dev/null; mount -o loop $W/f2fs.img /mnt/x
(cd /mnt/x; fill f2fs); sync; umount /mnt/x; mount -o loop,ro $W/f2fs.img /mnt/x; listed f2fs
mkdir $W/tree; (cd $W/tree; fill erofs); mkfs.erofs -x2 -L xattrs $W/erofs.img $W/tree >/dev/null; mount -o loop,ro $W/erofs.img /mnt/x; listed erofs
python3 - "$OUT" <<'PY'
import json, sys
json.dump({n: json.load(open(f"/tmp/{n}.json")) for n in ("btrfs", "f2fs", "erofs")}, open(sys.argv[1] + "/xattrs-more.json", "w"), indent=0)
PY
rm -r $W /tmp/btrfs.json /tmp/f2fs.json /tmp/erofs.json
