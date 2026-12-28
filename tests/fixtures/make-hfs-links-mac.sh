#!/bin/bash
# Build tests/fixtures/hfs-links-mac.img.gz (tests/test_hfslinks.py). macOS only (hdiutil, cc; no administrator rights
# needed); from the repo root:  bash tests/fixtures/make-hfs-links-mac.sh
# A 5 MB journaled HFS+ volume with a file and a folder of two names each, the folder's made as Time Machine makes them:
#   /a.txt, /b.txt               one file, "two names\n"
#   /first/shared, /second/deep/again   one folder, with inside.txt ("inside\n")
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"; work="$(mktemp -d)"
cat > "$work/link.c" <<'C'
#include <stdio.h>
#include <unistd.h>
int main(int n, char **v) { if (n != 3 || link(v[1], v[2])) { perror("link"); return 1; } return 0; }
C
cc -o "$work/link" "$work/link.c"
hdiutil create -quiet -size 5m -fs HFS+J -volname LINKS -layout NONE "$work/v.dmg"
mkdir "$work/mnt"
device="$(hdiutil attach -nobrowse -mountpoint "$work/mnt" "$work/v.dmg" 2>/dev/null | awk 'NR == 1 {print $1}')"
printf 'two names\n' > "$work/mnt/a.txt"; ln "$work/mnt/a.txt" "$work/mnt/b.txt"
mkdir -p "$work/mnt/first/shared" "$work/mnt/second/deep"
printf 'inside\n' > "$work/mnt/first/shared/inside.txt"
"$work/link" "$work/mnt/first/shared" "$work/mnt/second/deep/again"
hdiutil detach -quiet "$device"
hdiutil convert -quiet "$work/v.dmg" -format UDTO -o "$work/v"
gzip -9nc "$work/v.cdr" > "$out/hfs-links-mac.img.gz"
rm -r "$work"
