#!/bin/sh
# btrfs-check.img.xz: a Btrfs volume with trees of several levels, a snapshot, and a log tree still to be replayed, as a
# machine that lost its power leaves it. Run as root on Linux (made with 6.8, btrfs-progs 6.6.3).
# usage: make-btrfs-check.sh OUT.img     (also leaves OUT-big.img, of the same kind with SHA-256 and 16 KiB tree blocks)
set -e
make() {    # image, size, files, mkfs options
    img=$1; mnt=$(mktemp -d); size=$2; files=$3; shift 3
    truncate -s "$size" "$img"
    mkfs.btrfs -q -f -U 6b6f6f6b-0000-4000-8000-0000636865636b -L check "$@" "$img"
    mount -o loop,commit=300 "$img" "$mnt"
    btrfs -q subvolume create "$mnt/home"
    mkdir "$mnt/home/many"
    for n in $(seq 1 "$files"); do seq "$n" $((n + 40)) > "$mnt/home/many/a file of some length, number $n"; done
    seq 1 20000 > "$mnt/numbers.txt"
    seq 1 60000 > "$mnt/home/more.txt"
    sync
    btrfs -q subvolume snapshot -r "$mnt/home" "$mnt/before"
    rm "$mnt/home/many/a file of some length, number 7"
    sync
    seq 5 9000 > "$mnt/home/synced.txt"
    sync "$mnt/home/synced.txt"                 # fsync: into the log tree, not yet the others
    cp --sparse=always "$img" "$img.live"       # as it lies on the disk now
    umount "$mnt"; rmdir "$mnt"
    mv "$img.live" "$img"
}
make "$1" 120M 400 -n 4096 -m dup -d single
make "${1%.img}-big.img" 400M 12000 --csum sha256 -m dup -d single
xz -9e -k "$1"
