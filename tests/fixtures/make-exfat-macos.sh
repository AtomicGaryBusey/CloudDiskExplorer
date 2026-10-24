#!/bin/zsh
# Makes tests/fixtures/exfat-macos.img.gz: a 16 MiB exFAT volume macOS formatted (hdiutil -fs ExFAT, newfs_exfat) and
# wrote, for check-volume to report clean: folders three deep, a non-ASCII name, an empty file, files deleted, and a
# directory macOS keeps in a FAT chain. Copied from the attached raw device, not `hdiutil convert` (which can return
# stale bytes). Run on a Mac:   zsh tests/fixtures/make-exfat-macos.sh
set -eu
work=$(mktemp -d)
hdiutil create -quiet -size 16m -fs ExFAT -volname MACEX -layout NONE "$work/mac.dmg"
dev=$(hdiutil attach -nobrowse -noverify "$work/mac.dmg" | awk '/MACEX/{print $1; exit}')
vol=/Volumes/MACEX
mkdir -p $vol/docs/deep/er
head -c 300000 /dev/urandom > $vol/docs/big.bin
yes "mac exfat line" | head -c 200000 > $vol/docs/deep/er/text.txt
echo hi > "$vol/naïve café.txt"
touch $vol/empty.txt
for i in $(seq 1 40); do echo $i > $vol/docs/f$i.txt; done
rm $vol/docs/f1*.txt
sync
hdiutil detach -quiet "$dev"
dev=$(hdiutil attach -nomount -noverify "$work/mac.dmg" | awk 'NR==1{print $1}')
dd if=/dev/r${dev#/dev/} of="$work/mac.img" bs=1m 2>/dev/null
hdiutil detach -quiet "$dev"
gzip -9 -c "$work/mac.img" > "${0:a:h}/exfat-macos.img.gz"
echo "made; the working copies are in $work (not deleted by this script)"
