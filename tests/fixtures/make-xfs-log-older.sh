#!/bin/bash
# Build two XFS images whose logs cdexp xfs-log reads (cdexp/xfslog.py), each with a JSON of what every file was
# before its deletion (inode, size, extents as xfs_bmap gave them, SHA-256, getfattr's attributes, the attribute
# fork's extents and format) and xfs_logprint's transactional view of the whole log (-s 0) as the reference:
#   xfs-log-v4.img.xz: a version 4 XFS (mkfs.xfs -m crc=0: no CRCs, no file types in directories, 256-byte
#     inodes), as RHEL 7 and older made them. Files made and deleted within one mount (synced between), one of 120
#     extents (a B+tree), one with attributes in the inode and one with attributes in a block; then a clean unmount.
#   xfs-log-extlog.img.xz: a disk of two partitions: a version 5 XFS whose log is on the second (mkfs.xfs -l
#     logdev=), as a mount with -o logdev= uses it. A file made and deleted, and one with 400 attributes whose
#     values are each a block of their own, given out between another file's blocks, so its attribute fork's
#     extents are a B+tree; then a clean unmount.
# Needs Docker, privileged (the images are mounted to make and delete files as the kernel does); downloads xfsprogs,
# attr, fdisk, python3 and xz-utils from Debian. Run from the repo root:
#   docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-xfs-log-older.sh
set -euo pipefail
apt-get update -qq && apt-get install -y -qq xfsprogs attr fdisk python3 xz-utils >/dev/null
W=$(mktemp -d); cd $W
mkdir -p /mnt/x
sparse() {        # sparse PATH COUNT: COUNT 4 KiB blocks, each with a hole after it, so each is its own extent
    python3 - "$1" "$2" <<'PY'
import os, sys
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT, 0o644)
for i in range(int(sys.argv[2])):
    os.pwrite(fd, (f"{sys.argv[1]} block {i:05d} ".encode() * 200)[:4096], i * 8192)
os.fsync(fd)
os.close(fd)
PY
}
record() {        # record JSON PATH...: their state now
    local json=$1; shift
    python3 - "$json" "$@" <<'PY'
import hashlib, json, os, subprocess, sys
out = json.load(open(sys.argv[1])) if os.path.exists(sys.argv[1]) else {}

def bmap(path, attr=False):
    lines = subprocess.run(["xfs_bmap", "-v"] + (["-a"] if attr else []) + [path], capture_output=True,
                           text=True).stdout.splitlines()[2:]
    extents = []
    for line in lines:                        # "0: [0..7]: 88..95 0 (88..95) 8": file and disk 512-byte units
        fields = line.split()
        if len(fields) < 3 or fields[2] == "hole":
            continue
        lo, hi = (int(x) for x in fields[2].rstrip(":").split(".."))
        extents.append([int(fields[1].strip("[]").split("..")[0]) // 8, lo // 8, (hi - lo + 1) // 8])
    return extents

for path in sys.argv[2:]:
    st = os.stat(path)
    attrs = {}
    for line in subprocess.run(["getfattr", "-d", "-m", "-", "-e", "hex", "--absolute-names", path],
                               capture_output=True, text=True).stdout.splitlines():
        if "=" in line and not line.startswith("#"):
            name, value = line.split("=", 1)
            attrs[name] = value[2:] if value.startswith("0x") else value.strip('"').encode().hex()
            if len(attrs[name]) > 256:            # a long value as its SHA-256: 400 of them would be megabytes
                attrs[name] = "sha256:" + hashlib.sha256(bytes.fromhex(attrs[name])).hexdigest()
    out["/" + path] = {"inode": st.st_ino, "size": st.st_size, "extents": bmap(path),
                       "sha256": hashlib.sha256(open(path, "rb").read()).hexdigest(),
                       "attributes": attrs, "attribute_extents": bmap(path, attr=True)}
json.dump(out, open(sys.argv[1], "w"), indent=1)
PY
}

# -- A: version 4, its log inside -------------------------------------------------------------------------------
truncate -s 320M v4.img
mkfs.xfs -q -f -m crc=0 -n ftype=0 -i size=256 -L xfsv4 v4.img
mount -o loop v4.img /mnt/x && cd /mnt/x
mkdir keep fresh
echo "kept" > keep/kept.txt
cd / && umount /mnt/x && mount -o loop $W/v4.img /mnt/x && cd /mnt/x
python3 -c "import sys; sys.stdout.write('V4-FRESH-' * 500)" > fresh/f1.txt
sparse fresh/tree.bin 120
echo 'attributes in the inode' > fresh/short.txt
setfattr -n user.colour -v blue fresh/short.txt
setfattr -n trusted.tag -v t1 fresh/short.txt
echo 'attributes in a block' > fresh/leaf.txt
for n in one two three; do setfattr -n user.$n -v "$(python3 -c "print('$n-' * 400)")" fresh/leaf.txt; done
sync
record /tmp/v4.json fresh/f1.txt fresh/tree.bin fresh/short.txt fresh/leaf.txt
rm fresh/f1.txt fresh/tree.bin fresh/short.txt fresh/leaf.txt
sync
cd / && umount /mnt/x
xfs_logprint -t -i -b -o -s 0 $W/v4.img > /out/xfs-log-v4.logprint.txt 2>&1 || true
python3 - /tmp/v4.json <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print({k: (v["inode"], len(v["extents"]), len(v["attributes"]), len(v["attribute_extents"])) for k, v in d.items()})
PY
cp /tmp/v4.json /out/xfs-log-v4.json
xz -9 -c $W/v4.img > /out/xfs-log-v4.img.xz

# -- B: version 5, its log on a partition of its own ------------------------------------------------------------
truncate -s 320M data.img
truncate -s 72M log.img
DATA=$(losetup -f --show data.img)
LOG=$(losetup -f --show log.img)
mkfs.xfs -q -f -L xfsext -l logdev=$LOG,size=64m $DATA
mount -o logdev=$LOG $DATA /mnt/x && cd /mnt/x
mkdir keep work
echo "kept" > keep/kept.txt
sync
python3 -c "import sys; sys.stdout.write('EXTLOG-' * 700)" > work/gone.txt
echo 'many attributes' > work/many.txt
touch work/filler
for i in $(seq 1 400); do                        # each value a block of its own, between the filler's blocks
    setfattr -n user.a$(printf %03d $i) -v "$(python3 -c "print('v$i-' * 700)")" work/many.txt
    xfs_io -c "falloc $(( (i - 1) * 4096 )) 4096" work/filler
done
sync
INO=$(stat -c %i work/many.txt)
record /tmp/ext.json work/gone.txt work/many.txt
rm work/gone.txt
sync
cd / && umount /mnt/x
AFORMAT=$(xfs_db -r -l $LOG -c "inode $INO" -c "print core.aformat" $DATA)
echo "many.txt: $AFORMAT"
python3 - /tmp/ext.json "$AFORMAT" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
d["/work/many.txt"]["attribute_format"] = sys.argv[2].split("=")[-1].strip()
json.dump(d, open(sys.argv[1], "w"), indent=1)
PY
xfs_logprint -t -i -b -o -s 0 -l $LOG $DATA > /out/xfs-log-extlog.logprint.txt 2>&1 || true
losetup -d $DATA $LOG
# one disk: the data volume, then the log, each a GPT partition
truncate -s 408M disk.img
printf 'label: gpt\nstart=2048, size=655360, type=linux, name=data\nstart=657408, size=147456, type=linux, name=log\n' \
    | sfdisk -q disk.img
dd if=data.img of=disk.img bs=512 seek=2048 conv=notrunc status=none
dd if=log.img of=disk.img bs=512 seek=657408 conv=notrunc status=none
cp /tmp/ext.json /out/xfs-log-extlog.json
xz -9 -c disk.img > /out/xfs-log-extlog.img.xz
xz -9 -f /out/xfs-log-v4.logprint.txt /out/xfs-log-extlog.logprint.txt
echo "made /out/xfs-log-v4.img.xz and /out/xfs-log-extlog.img.xz"
