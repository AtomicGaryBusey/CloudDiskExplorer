#!/bin/bash
# Build tests/fixtures/exfat-deleted-dirs.img.gz with macOS's own exFAT driver: a directory moved into another (exFAT
# writes a new entry set and leaves the old one deleted, naming the same first cluster, as moving a folder to the
# Recycle Bin does), then a directory tree deleted with nothing written after it, so its entry sets and clusters stay.
# The driver also writes AppleDouble ._ files. Run from the repo root on macOS: bash tests/fixtures/make-exfat-deleted-dirs.sh
set -euo pipefail
W=$(mktemp -d); f="$W/exfat-deleted.img"
mkfile -n 32m "$f"
dev=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$f" | awk 'NR==1{print $1}')
newfs_exfat -v EXDEL "/dev/r${dev#/dev/}" >/dev/null
hdiutil detach -quiet "$dev"
m=$(hdiutil attach -imagekey diskimage-class=CRawDiskImage -nobrowse "$f" | grep /Volumes | awk -F'\t' '{print $NF}')
mkdir -p "$m/gone dir/inner" "$m/moving dir" "$m/target"
printf 'gone file contents\n' > "$m/gone dir/a gone file.txt"
printf 'inner\n' > "$m/gone dir/inner/deep.txt"
printf 'moved\n' > "$m/moving dir/m.txt"
printf 'after\n' > "$m/after.txt"
sync
mv "$m/moving dir" "$m/target/moving dir"; sync
rm -rf "$m/gone dir"; sync
hdiutil detach -quiet "$m"
gzip -9 -c "$f" > tests/fixtures/exfat-deleted-dirs.img.gz
rm -f "$f"; rmdir "$W"
