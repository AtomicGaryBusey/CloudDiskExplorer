#!/bin/bash
# Build tests/fixtures/apfs-snapshots.tar.xz (tests/test_dmg.py): a 40 MB APFS disk image whose volume "SnapFix" has
# two Time Machine local snapshots macOS took, with changes in between and after. apfs-snapshots.json has what macOS
# read in each snapshot and in the live volume.
#
# Creating an APFS snapshot needs an Apple-private entitlement, even as root, so this asks Time Machine for them:
# `tmutil localsnapshot` snapshots every local APFS volume Time Machine would back up, a disk image's volume included
# once its default exclusion is removed. Run as root from a Terminal with Full Disk Access (System Settings > Privacy &
# Security), on a Mac you can spare: a throwaway virtual Mac is best, since it changes Time Machine's settings and
# snapshots the Data volume too.   sudo bash tests/fixtures/make-apfs-snapshots.sh
#
# The committed fixture was made this way in a macOS 27.0.1 virtual Mac (Parallels). There `tmutil setdestination`
# on a disk image failed ("Operation not supported (error 45)") and the snapshots were taken anyway. The script then
# took snapshot names from `diskutil apfs listSnapshots` with a bug that skipped the first, so for snapshot 1 the
# JSON has the contents written before it (a.txt, gone.txt, kept.txt) and, for big.bin, the bytes cdexp read: they
# differ from snapshot 2's only in the 20 KiB overwritten between the two (big_bin_changed). Fixed below.
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
W=$(mktemp -d)
cd "$W"
hdiutil create -quiet -size 40m -fs APFS -volname SnapFix -type UDIF apfs-snapshots.dmg
hdiutil create -quiet -size 200m -fs APFS -volname TMDest -type UDIF tmdest.dmg
V=/Volumes/SnapFix
dev=$(hdiutil attach -nobrowse apfs-snapshots.dmg | awk '/SnapFix/ {print $1}')
hdiutil attach -nobrowse -quiet tmdest.dmg
report="$W/report.txt"
hashes() { (cd "$1" && find . -type f ! -path './.fseventsd/*' | sort | while read -r f; do
    printf '%s  %s\n' "$(shasum -a 256 "$f" | cut -d' ' -f1)" "${f#.}"; done) >> "$report"; }

mkdir -p $V/docs
echo "version one" > $V/a.txt
echo "will be deleted" > $V/gone.txt
head -c 300000 /dev/urandom > $V/docs/big.bin
echo "kept" > $V/docs/kept.txt
xattr -w com.example.note "first" $V/a.txt
tmutil setdestination /Volumes/TMDest || echo "no Time Machine destination; snapshotting anyway"
tmutil disable                                   # no automatic backups: only the snapshots asked for here
tmutil removeexclusion -v $V
sync; sleep 2; tmutil localsnapshot; sleep 3     # snapshot 1
echo "version two, longer" > $V/a.txt
rm $V/gone.txt
echo "new after one" > $V/new.txt
dd if=/dev/urandom of=$V/docs/big.bin bs=4096 seek=10 count=5 conv=notrunc 2>/dev/null
sync; sleep 2; tmutil localsnapshot; sleep 3     # snapshot 2
echo "version three" > $V/a.txt
rm -r $V/docs
sync

M=$(mktemp -d /Volumes/snap.XXXX)
diskutil apfs listSnapshots $V | sed -n 's/^[| ]*Name: *//p' | while read -r s; do
    echo "== $s" >> "$report"
    mount_apfs -o ro -s "$s" "$dev" "$M" && hashes "$M" && umount "$M"
done
echo "== live" >> "$report"; hashes $V
hdiutil detach -quiet "$dev"
hdiutil detach -quiet /Volumes/TMDest
tar -cf - apfs-snapshots.dmg | xz -9e > "$out/apfs-snapshots.tar.xz"
cat "$report"
echo "Put these in $out/apfs-snapshots.json. Time Machine's own snapshots of the Data volume stay until macOS purges"
echo "them (or: tmutil deletelocalsnapshots /); re-enable automatic backups with tmutil enable if they were on."
