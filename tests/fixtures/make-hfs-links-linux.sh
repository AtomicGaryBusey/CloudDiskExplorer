#!/bin/bash
# Build tests/fixtures/hfs-links-linux.img.gz (tests/test_hfslinks.py). Linux, as root (hfsprogs, the hfsplus module of
# linux-modules-extra):  sudo bash make-hfs-links-linux.sh OUTPUT_FOLDER
# An 8 MB HFS+ volume whose hard links Linux made. It names the file they share by a number it draws, not by its catalog
# ID, and does not mark the links as macOS 10.5 and later do (macOS before 10.5 wrote them so too):
#   /one.txt, /folder/two.txt, /folder/three.txt   one file, "shared by three names\n", mode 0640, with a user attribute
#   /big.bin, /folder/big-too.bin                  one file, 100,000 bytes ("0123456789" repeated)
#   /alone.txt                                     "one name only\n"
set -euo pipefail
out="$1"; mnt="$(mktemp -d)"; image="$out/hfs-links-linux.img"
truncate -s 8M "$image"
mkfs.hfsplus -v LINKS "$image" >/dev/null
mount -t hfsplus -o loop "$image" "$mnt"
mkdir "$mnt/folder"
printf 'shared by three names\n' > "$mnt/one.txt"; chmod 640 "$mnt/one.txt"; setfattr -n user.k -v value "$mnt/one.txt"
ln "$mnt/one.txt" "$mnt/folder/two.txt"; ln "$mnt/one.txt" "$mnt/folder/three.txt"
printf '0123456789%.0s' $(seq 10000) > "$mnt/big.bin"; ln "$mnt/big.bin" "$mnt/folder/big-too.bin"
printf 'one name only\n' > "$mnt/alone.txt"
umount "$mnt"; rmdir "$mnt"
gzip -9nf "$image"
