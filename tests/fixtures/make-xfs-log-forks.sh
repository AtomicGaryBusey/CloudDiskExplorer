#!/bin/bash
# Build tests/fixtures/xfs-log-forks.img.xz: XFS (v5, as mkfs.xfs makes it) whose log holds inodes with a B+tree of
# extents and inodes with an attribute fork, for cdexp xfs-log (cdexp/xfslog.py); xfs-log-forks.json, what each was
# before its deletion (inode, size, extents as xfs_bmap gave them, SHA-256; for attributes, getfattr's names and
# values, and the attribute fork's extents), and xfs_logprint's transactional view of the whole log, from its first
# block (-s 0), as the reference (xfs-log-forks.logprint.txt.xz).
#   first mount: tree/inplace.bin, 120 extents (a one-level B+tree), and attrs/short.txt (attributes in the inode)
#     and attrs/leaf.txt (attributes in a block of their own), synced; then a remount, so their blocks are written in
#     place, and they are deleted.
#   second mount: tree/logonly.bin (120 extents) and tree/deep.bin (6,000 extents: a two-level B+tree), synced and
#     deleted at once, so their B+tree blocks may never have been written in place: the log holds them.
#   kept: tree/live.bin (120 extents) and attrs/live.txt (attributes in the inode). Then a clean unmount.
# Needs Docker, privileged (the image is mounted to make and delete files as the kernel does); downloads xfsprogs,
# attr, python3 and xz-utils from Debian. Run from the repo root:
#   docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-xfs-log-forks.sh
set -euo pipefail
apt-get update -qq && apt-get install -y -qq xfsprogs attr python3 xz-utils >/dev/null
W=$(mktemp -d); cd $W
truncate -s 320M xfs.img                      # xfsprogs 6.1 makes no XFS under 300 MB
mkfs.xfs -q -f -L xfsforks xfs.img
mkdir -p /mnt/x && mount -o loop xfs.img /mnt/x
cd /mnt/x
mkdir tree attrs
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
record() {        # record PATH...: their state now, into /tmp/xfs-log-forks.json
    python3 - "$@" <<'PY'
import hashlib, json, os, subprocess, sys
out = json.load(open("/tmp/xfs-log-forks.json")) if os.path.exists("/tmp/xfs-log-forks.json") else {}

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

for path in sys.argv[1:]:
    st = os.stat(path)
    attrs = {}
    for line in subprocess.run(["getfattr", "-d", "-m", "-", "-e", "hex", "--absolute-names", path],
                               capture_output=True, text=True).stdout.splitlines():
        if "=" in line and not line.startswith("#"):
            name, value = line.split("=", 1)
            attrs[name] = value[2:] if value.startswith("0x") else value.strip('"').encode().hex()
    out["/" + path] = {"inode": st.st_ino, "size": st.st_size, "extents": bmap(path),
                       "sha256": hashlib.sha256(open(path, "rb").read()).hexdigest(),
                       "attributes": attrs, "attribute_extents": bmap(path, attr=True)}
json.dump(out, open("/tmp/xfs-log-forks.json", "w"), indent=1)
PY
}
sparse tree/inplace.bin 120
sparse tree/live.bin 120
echo 'attributes in the inode' > attrs/short.txt
setfattr -n user.colour -v blue attrs/short.txt
setfattr -n user.empty attrs/short.txt
setfattr -n trusted.tag -v t1 attrs/short.txt
echo 'attributes in a block' > attrs/leaf.txt
for n in one two three; do setfattr -n user.$n -v "$(python3 -c "print('$n-' * 400)")" attrs/leaf.txt; done
echo 'attributes kept' > attrs/live.txt
setfattr -n user.kept -v yes attrs/live.txt
sync
record tree/inplace.bin tree/live.bin attrs/short.txt attrs/leaf.txt attrs/live.txt
cd / && umount /mnt/x && mount -o loop $W/xfs.img /mnt/x && cd /mnt/x
rm tree/inplace.bin attrs/short.txt attrs/leaf.txt
sync
sparse tree/logonly.bin 120
sparse tree/deep.bin 6000
sync
record tree/logonly.bin tree/deep.bin
rm tree/logonly.bin tree/deep.bin
sync
cd / && umount /mnt/x
xfs_logprint -t -i -b -o -s 0 $W/xfs.img > /out/xfs-log-forks.logprint.txt 2>&1 || true
cp /tmp/xfs-log-forks.json /out/xfs-log-forks.json
xz -9 -c $W/xfs.img > /out/xfs-log-forks.img.xz
xz -9 -f /out/xfs-log-forks.logprint.txt
echo "made /out/xfs-log-forks.img.xz"
