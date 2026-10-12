#!/bin/bash
# Build tests/fixtures/multi-fs.img.gz: a GPT disk with ext4, XFS and NTFS partitions holding known
# files (see manifest.json). Needs Docker; run from the repo root:
#   docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-images.sh
set -euo pipefail
apt-get update -qq && apt-get install -y -qq e2fsprogs xfsprogs ntfs-3g fdisk python3 >/dev/null
W=$(mktemp -d); cd $W
mkdir -p tree/dir1/dir2 tree/empty
printf 'azvhd fixture known content\n' > tree/known.txt
python3 -c "import random; random.seed(7); open('tree/random-1M.bin','wb').write(random.randbytes(1024*1024+17))"
printf 'nested\n' > tree/dir1/dir2/nested.txt
printf 'unicode\n' > "tree/ünïcødé-名前.txt"
for i in $(seq 1 300); do printf "file $i\n" > tree/dir1/many-$i.txt; done   # multi-block directory
printf 'to be deleted\n' > tree/deleted.txt

MB=$((1024*1024))
# ext4 (populated without mounting), then delete one file with debugfs
truncate -s $((32*MB)) ext4.img
mkfs.ext4 -q -F -b 4096 -L azvhd-ext4 -d tree ext4.img
debugfs -w -R "rm /deleted.txt" ext4.img >/dev/null 2>&1

# XFS populated with a proto file (no mount); small AGs so there are several allocation groups
python3 - <<'PY'
import os
lines = ["/dev/null", "0 0", "d--755 0 0"]
def walk(path, depth):
    for name in sorted(os.listdir(path)):
        full = os.path.join(path, name)
        if name == "deleted.txt":
            continue
        if os.path.isdir(full):
            lines.append(f"{' ' * depth}{name} d--755 0 0"); walk(full, depth + 1); lines.append(f"{' ' * depth}$")
        else:
            lines.append(f"{' ' * depth}{name} ---644 0 0 {os.path.abspath(full)}")
walk("tree", 1)
lines.append("$")
open("proto.txt", "w").write("\n".join(lines) + "\n")
PY
truncate -s $((320*MB)) xfs.img
mkfs.xfs -q -f -L azvhdxfs -d agsize=$((80*MB)) -p proto.txt xfs.img

# NTFS via ntfs-3g (FUSE), with an alternate data stream and a deleted file
truncate -s $((32*MB)) ntfs.img
mkntfs -q -F -f -L azvhd-ntfs ntfs.img >/dev/null
mkdir mnt && ntfs-3g -o streams_interface=windows ntfs.img mnt
cp -r tree/. mnt/
printf '[ZoneTransfer]\r\nZoneId=3\r\n' > "mnt/known.txt:Zone.Identifier"
rm mnt/deleted.txt
sync; umount mnt

# GPT disk: 1 MiB alignment, the three filesystems back to back
SIZE=$(( (1 + 32 + 320 + 32 + 1) * MB ))
truncate -s $SIZE disk.img
sfdisk -q disk.img <<SF
label: gpt
start=2048, size=$((32*MB/512)), type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=ext4
size=$((320*MB/512)), type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=xfs
size=$((32*MB/512)), type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, name=ntfs
SF
dd if=ext4.img of=disk.img bs=1M seek=1 conv=notrunc status=none
dd if=xfs.img of=disk.img bs=1M seek=33 conv=notrunc status=none
dd if=ntfs.img of=disk.img bs=1M seek=353 conv=notrunc status=none

python3 - <<'PY'
import hashlib, json, os
files = {}
for root, dirs, names in os.walk("tree"):
    for n in names:
        p = os.path.join(root, n)
        rel = "/" + os.path.relpath(p, "tree")
        if rel != "/deleted.txt":
            files[rel] = hashlib.sha256(open(p, "rb").read()).hexdigest()
json.dump({"files": files, "deleted": "/deleted.txt", "ads": {"/known.txt": "Zone.Identifier"}}, open("manifest.json", "w"), indent=1, ensure_ascii=False)
PY
gzip -9 -c disk.img > /out/multi-fs.img.gz
cp manifest.json /out/manifest.json
ls -l /out
