#!/bin/bash
# Build tests/fixtures/parallels-bundle.tar.xz (tests/test_parallels.py): a Parallels .hdd bundle that Parallels
# Desktop made itself, of a 64 MB HFS+ disk with two files, expanding, with two snapshots on top. A plain image is
# filled with the disk (a raw read-write DMG is the disk), converted to expanding with prl_disk_tool, then a VM with no
# operating system is made only to snapshot it twice (prlctl snapshot) and removed: the disk's data moves into the
# image of the first snapshot, and the later two are empty deltas ("Empty Image" set). Parallels' .cache files beside
# the images (not named by the descriptor) are left out. parallels-bundle.json has the disk's and the files' SHA-256,
# as the DMG gave them and macOS read them, and the snapshot tree.
# Needs Parallels Desktop (prl_disk_tool, prlctl); prl_disk_tool will not create a disk under 64 MB.
# The committed fixture was made this way with Parallels Desktop 27.0.3 on macOS 27.0.1, 2026-10-20.
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
W=$(mktemp -d)
cd "$W"
hdiutil create -quiet -size 64m -fs HFS+ -volname PRLFIX src.dmg
V=$(hdiutil attach -nobrowse src.dmg | awk -F'\t' '/PRLFIX/ {print $NF}')
head -c 200000 /dev/urandom > "$V/random.bin"; mkdir "$V/docs"; echo "read from a Parallels bundle" > "$V/docs/hello.txt"
(cd "$V" && shasum -a 256 random.bin docs/hello.txt)
hdiutil detach -quiet "$V"
shasum -a 256 src.dmg
prl_disk_tool create --hdd "$W/prl-fixture.hdd" --size 64M
cp src.dmg "$(ls "$W"/prl-fixture.hdd/*.hds)"
prl_disk_tool convert --hdd "$W/prl-fixture.hdd" --expanding
prlctl create cdexp-hddfix --ostype linux --no-hdd
prlctl set cdexp-hddfix --device-add hdd --image "$W/prl-fixture.hdd"
prlctl snapshot cdexp-hddfix -n first
prlctl snapshot cdexp-hddfix -n second
prlctl delete cdexp-hddfix
rm -f prl-fixture.hdd/*.cache
tar -cJf "$out/parallels-bundle.tar.xz" prl-fixture.hdd
echo "update parallels-bundle.json with the hashes and the DiskDescriptor.xml's snapshot GUIDs printed above"
