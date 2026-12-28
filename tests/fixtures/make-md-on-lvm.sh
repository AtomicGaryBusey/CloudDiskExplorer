#!/bin/sh
# Makes md/md-on-lvm.img.gz: one disk with one LVM partition, whose logical volumes are the members of two Linux MD arrays:
# vg0/a and vg0/b of a RAID1 (/dev/md/mirror), vg0/c, vg0/d and vg0/e of a RAID5 (/dev/md/five). Each array holds an
# ext4 file system with /hello.txt and /numbers.txt. Run as root on Linux with lvm2, mdadm and e2fsprogs
# (made 2026-12-28 on Ubuntu 24.04, Linux 6.8): sh make-md-on-lvm.sh OUT.img
set -eu
OUT=$1
rm -f "$OUT"; truncate -s 40M "$OUT"
printf 'label: dos\nstart=2048, type=8e\n' | sfdisk -q "$OUT"
LOOP=$(losetup -fP --show "$OUT"); PART=${LOOP}p1
ONLY="--devices $PART"
pvcreate -q $ONLY "$PART"; vgcreate -q $ONLY -s 1m vg0 "$PART"
for lv in a b c d e; do lvcreate -q $ONLY -W n -Z n -L 6m -n $lv vg0; done
mdadm --create /dev/md/mirror --run --homehost=any --metadata=1.2 --level=1 --raid-devices=2 --bitmap=none /dev/vg0/a /dev/vg0/b
mdadm --create /dev/md/five --run --homehost=any --metadata=1.2 --level=5 --chunk=64 --raid-devices=3 --bitmap=none /dev/vg0/c /dev/vg0/d /dev/vg0/e
for name in mirror five; do
  mdadm --wait /dev/md/$name || true
  mkfs.ext4 -q -O ^has_journal -L $name /dev/md/$name
  mkdir -p /tmp/mdl; mount /dev/md/$name /tmp/mdl
  echo "hello from $name" > /tmp/mdl/hello.txt
  seq 1 60000 > /tmp/mdl/numbers.txt
  sync; umount /tmp/mdl
  mdadm --stop /dev/md/$name
done
vgchange -q $ONLY -an vg0
losetup -d "$LOOP"
