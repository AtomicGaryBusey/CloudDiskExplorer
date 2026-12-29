#!/bin/sh
# btrfs-two-copies.img.xz: a Btrfs volume with two copies of all data and metadata on one device (the DUP profile), as
# `mkfs.btrfs -d dup` makes it for a disk that is not trusted. Run as root on Linux (made with 6.8, btrfs-progs 6.6.3).
# usage: make-btrfs-two-copies.sh OUT.img
set -e
img=$1; mnt=$(mktemp -d)
truncate -s 256M "$img"
mkfs.btrfs -q -f -m dup -d dup -U 6b6f6f6b-0000-4000-8000-000000002c2c -L two-copies "$img"
mount -o loop "$img" "$mnt"
seq 1 6000 > "$mnt/plain.txt"
mkdir "$mnt/packed" "$mnt/unsummed"
btrfs property set "$mnt/packed" compression zstd
seq 1 40000 > "$mnt/packed/numbers.txt"
chattr +C "$mnt/unsummed"
seq 1 6000 > "$mnt/unsummed/plain.txt"
umount "$mnt"; rmdir "$mnt"
xz -9e -k "$img"
