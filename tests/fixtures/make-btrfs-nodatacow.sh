#!/bin/sh
# btrfs-nodatacow.img.gz: files that Btrfs keeps no checksums of. Run as root on Linux (made with 6.8, btrfs-progs 6.6.3).
# usage: make-btrfs-nodatacow.sh OUT.img
set -e
img=$1; mnt=$(mktemp -d)
truncate -s 120M "$img"
mkfs.btrfs -q -f -U 6b6f6f6b-0000-4000-8000-00006e6f6477 -L nodatacow "$img"
mount -o loop "$img" "$mnt"
mkdir "$mnt/vm"
chattr +C "$mnt/vm"                                 # as systemd does for its journal, and libvirt for its images
seq 1 20000 > "$mnt/vm/disk.txt"                    # no checksums
echo small > "$mnt/vm/small.txt"                    # on the disk too: Linux keeps no such file inside the tree
: > "$mnt/vm/empty.txt"
truncate -s 1M "$mnt/vm/hole.txt"                   # nothing written
seq 1 20000 > "$mnt/plain.txt"
sync
umount "$mnt"; rmdir "$mnt"
gzip -9n "$img"
