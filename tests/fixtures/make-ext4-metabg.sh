#!/bin/bash
# Build tests/fixtures/ext4-metabg.img.gz: an ext4 with meta_bg (as resize2fs leaves a volume grown past its reserved
# descriptor blocks), small enough that its files reach past the first metadata group: 1 KiB blocks and 64-byte
# descriptors (16 block groups per metadata group), 32 inodes per group, 38 groups. 700 files /f1.txt ... /f700.txt
# holding "file N\n" (f700.txt is in block group 21, the second metadata group) and /deep/inner/last.txt ("hidden").
# Made with e2fsprogs' mke2fs (1.47.2, 2026-11-04; mke2fs -d needs no mount). Run from the repo root.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/tree/deep/inner"
for i in $(seq 1 700); do printf 'file %d\n' "$i" > "$work/tree/f$i.txt"; done
echo hidden > "$work/tree/deep/inner/last.txt"
truncate -s 300M "$work/img"
mke2fs -q -t ext4 -b 1024 -O meta_bg,^resize_inode -N 1100 -E root_owner=0:0 -U 6e0d4c7a-1d2b-4c3e-9f50-0123456789ab \
    -d "$work/tree" -F "$work/img"
gzip -9 -c "$work/img" > tests/fixtures/ext4-metabg.img.gz
ls -l tests/fixtures/ext4-metabg.img.gz
