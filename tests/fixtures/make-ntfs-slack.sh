#!/bin/bash
# Build tests/fixtures/ntfs-slack.img.gz: an NTFS volume (written by ntfs-3g) whose directory /big held
# 300 files, then had 40 deleted, 10 renamed and 5 moved to /other, leaving their old entries in the
# slack of /big's $I30 index blocks. A new file made afterwards reuses a deleted file's MFT record.
# /other/junction is a junction (reparse point) made through ntfs-3g, which also lists it in
# $Extend/$Reparse, and /other/new.txt gets an object ID. ntfs-slack.json records what was done to each name.
# Needs Docker with FUSE; run from the repo root:
#   docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-ntfs-slack.sh
set -euo pipefail
apt-get update -qq && apt-get install -y -qq ntfs-3g python3 attr >/dev/null
W=$(mktemp -d); cd $W
truncate -s 8M ntfs.img
mkntfs -q -F -f -L slack ntfs.img >/dev/null 2>&1
mkdir m && ntfs-3g ntfs.img m
mkdir m/big m/other
for i in $(seq -w 1 300); do printf 'file %s' $i > "m/big/file-$i.txt"; done
sync
for i in $(seq -w 101 140); do rm "m/big/file-$i.txt"; done                        # deleted
for i in $(seq -w 201 210); do mv "m/big/file-$i.txt" "m/big/renamed-$i.txt"; done  # renamed
for i in $(seq -w 251 255); do mv "m/big/file-$i.txt" "m/other/"; done              # moved
printf 'new' > m/other/new.txt                                                        # reuses a free record
# A junction to \??\C:\Windows: IO_REPARSE_TAG_MOUNT_POINT with substitute and print names.
mkdir m/other/junction
setfattr -n system.ntfs_reparse_data -v "0x$(python3 -c '
import struct
sub, prn = "\\??\\C:\\Windows".encode("utf-16-le"), "C:\\Windows".encode("utf-16-le")
body = struct.pack("<HHHH", 0, len(sub), len(sub) + 2, len(prn)) + sub + b"\0\0" + prn + b"\0\0"
print((struct.pack("<IHH", 0xA0000003, len(body), 0) + body).hex())')" m/other/junction
setfattr -n system.ntfs_object_id -v 0x00112233445566778899aabbccddeeff m/other/new.txt
sync
umount m
python3 - <<'EOF'
import json
fmt = "file-{:03d}.txt".format
json.dump({"deleted": [fmt(i) for i in range(101, 141)],
           "renamed": {fmt(i): f"renamed-{i:03d}.txt" for i in range(201, 211)},
           "moved": [fmt(i) for i in range(251, 256)]}, open("/out/ntfs-slack.json", "w"), indent=1)
EOF
gzip -9 -c ntfs.img > /out/ntfs-slack.img.gz
