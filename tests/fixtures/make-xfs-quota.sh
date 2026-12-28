#!/bin/bash
# Build tests/fixtures/xfs-quota.img.xz: XFS (v5, as mkfs.xfs makes it) with user, group and project quotas on, for
# cdexp check-volume (cdexp/xfscheck.py), and xfs-quota.json: the quota inodes, and each quota's owner, limits and use as
# xfs_quota reports them.
#   users 0, 1000 (with limits), 1001 and 70000 (a record in a later block than the first); groups 0 and 2000;
#   project 42, set on /projects. big/attrs.txt: extended attributes in blocks of their own, one value kept in its own block.
# Needs root on a Linux whose kernel has XFS quotas (Ubuntu 24.04's has; Docker Desktop's has not), and xfsprogs, attr,
# python3 and xz-utils. Run: sudo bash make-xfs-quota.sh OUTPUT_FOLDER
set -euo pipefail
OUT=$1
W=$(mktemp -d); cd $W
truncate -s 320M xfs.img                      # xfsprogs 6.1 makes no XFS under 300 MB
mkfs.xfs -q -f -L xfsquota xfs.img
mkdir -p /mnt/x && mount -o loop,uquota,gquota,pquota xfs.img /mnt/x
cd /mnt/x
mkdir users projects big
for who in 0:0 1000:2000 1001:2000 70000:2000; do
    head -c 20000 /dev/zero | tr '\0' x > users/${who%:*}.bin; chown $who users/${who%:*}.bin
done
xfs_quota -x -c 'project -s -p /mnt/x/projects 42' -c 'limit -p bhard=5m 42' /mnt/x >/dev/null
head -c 9000 /dev/zero | tr '\0' p > projects/p.bin
xfs_quota -x -c 'limit -u bsoft=1m bhard=2m isoft=10 ihard=20 1000' -c 'limit -g bhard=9m 2000' /mnt/x
echo attrs > big/attrs.txt
for i in $(seq 1 60); do setfattr -n user.name$i -v "$(printf 'v%.0s' $(seq 1 80))" big/attrs.txt; done
setfattr -n user.long -v "$(printf 'long %.0s' $(seq 1 2000))" big/attrs.txt
sync
{ for t in u g p; do echo "== $t"; xfs_quota -x -c "report -$t -n -N -b -i" /mnt/x; done; } > /tmp/report
stat -c %i big/attrs.txt > /tmp/ino
cd /; umount /mnt/x
xfs_db -r -c 'sb 0' -c 'print uquotino gquotino pquotino qflags' $W/xfs.img > /tmp/sb
python3 - "$OUT/xfs-quota.json" <<'PY'
import json, re, sys
sb = dict(re.findall(r"(\w+) = (\w+)", open("/tmp/sb").read()))
out = {"inodes": {k: int(sb[k + "quotino"]) for k in "ugp"}, "attributes_of": int(open("/tmp/ino").read()), "report": {}}
for line in open("/tmp/report"):
    if line.startswith("=="):
        kind = out["report"].setdefault(line.split()[1], {})
    elif m := re.match(r"#(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s", line):
        kind[m[1]] = [int(m[2]), int(m[3]), int(m[4])]        # KiB used, soft limit, hard limit
json.dump(out, open(sys.argv[1], "w"), indent=1)
PY
xfs_repair -n $W/xfs.img >/dev/null 2>&1 && echo "xfs_repair: clean"
xz -9e -T0 -c $W/xfs.img > $OUT/xfs-quota.img.xz
