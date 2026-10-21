#!/bin/bash
# Build tests/fixtures/apfs-clones.tar.xz (tests/test_apfsfix.py): a 20 MB APFS disk image whose volume "CloneFix"
# holds clones (cp -c) and sparse files, which dissect.apfs 1.1 cannot read: a clone's extents are keyed by the
# original's private_id, not the clone's own inode number, and a hole is an extent at physical block 0, which dissect
# read as the container's superblock. Writes the SHA-256 macOS reads for each file to apfs-clones.json.
# Runs as an ordinary user on any Mac:   bash tests/fixtures/make-apfs-clones.sh
# The committed fixture was made with these same steps, run by hand on macOS 27.0 (Apple silicon), 2026-10-20.
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
W=$(mktemp -d)
cd "$W"
hdiutil create -quiet -size 20m -fs APFS -volname CloneFix -type UDIF apfs-clones.dmg
hdiutil attach -nobrowse -quiet apfs-clones.dmg
V=/Volumes/CloneFix
head -c 200000 /dev/urandom > $V/orig.bin
cp -c $V/orig.bin $V/clone.bin                                  # shares all of orig.bin's extents
cp -c $V/orig.bin $V/clone-changed.bin                          # shares all but the block written next
printf 'CHANGED IN THE CLONE ONLY' | dd of=$V/clone-changed.bin bs=1 seek=8192 conv=notrunc 2>/dev/null
dd if=/dev/urandom of=$V/sparse.bin bs=4096 count=2 seek=100 2>/dev/null   # a hole of 100 blocks, then data
python3 -I -c "f = open('$V/sparse.bin', 'r+b'); f.write(b'head'); f.truncate(1048576)"  # and a hole to 1 MiB
cp -c $V/sparse.bin $V/sparse-clone.bin
sync
(cd $V && python3 -I -c "
import hashlib, json, sys
names = ['orig.bin', 'clone.bin', 'clone-changed.bin', 'sparse.bin', 'sparse-clone.bin']
json.dump({n: hashlib.sha256(open(n, 'rb').read()).hexdigest() for n in names}, sys.stdout, indent=1)") \
    > "$out/apfs-clones.json"
hdiutil detach -quiet $V
tar -cJf "$out/apfs-clones.tar.xz" apfs-clones.dmg
rm -rf "$W"
