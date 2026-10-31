#!/bin/bash
# Build tests/fixtures/xfs-deleted.img.xz: XFS (v5, as mkfs.xfs makes it) where Linux deleted known files, and
# xfs-deleted.json, what each was before the deletion (inode, size, extents as xfs_bmap gave them, SHA-256), for
# cdexp xfs-deleted (cdexp/xfsdeleted.py). Files in a short-form, a block and a leaf directory, and at the root,
# deleted after a remount (so XFS had written their inodes in place, as for any file that lived a while), and
# fresh.txt, made and deleted within one mount: its inode was never written with its extents, so it leaves none.
# Needs Docker, privileged (the image is mounted to delete files as the kernel does); run from the repo root:
#   docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-xfs-deleted.sh
set -euo pipefail
apt-get update -qq && apt-get install -y -qq xfsprogs python3 xz-utils >/dev/null
W=$(mktemp -d); cd $W
truncate -s 320M xfs.img                      # xfsprogs 6.1 makes no XFS under 300 MB
mkfs.xfs -q -f -L deleted xfs.img
mkdir -p /mnt/x && mount -o loop xfs.img /mnt/x
cd /mnt/x
mkdir short block leaf
for i in 1 2 3; do echo "short file $i" > short/s$i.txt; done
for i in $(seq 1 60); do printf 'block file %03d\n' $i > block/b$i.txt; done
for i in $(seq 1 600); do printf 'leaf file %04d\n' $i > "leaf/leaf-entry-number-$i.txt"; done
python3 -c "import sys; sys.stdout.write('BIGFILE-MARKER-' * 40000)" > big.txt
echo "a note for the examiner" > note.txt
sync
DELETED="short/s2.txt block/b7.txt block/b30.txt leaf/leaf-entry-number-17.txt leaf/leaf-entry-number-400.txt big.txt note.txt"
python3 - $DELETED <<'PY' > /out/xfs-deleted.json
import hashlib, json, os, subprocess, sys
out = {}
for path in sys.argv[1:]:
    st = os.stat(path)
    bmap = subprocess.run(["xfs_bmap", "-v", path], capture_output=True, text=True).stdout.splitlines()[2:]
    extents = []
    for line in bmap:                         # "0: [0..7]: 88..95 0 (88..95) 8": file and disk 512-byte units
        fields = line.split()
        lo, hi = (int(x) for x in fields[2].rstrip(":").split(".."))
        extents.append([int(fields[1].strip("[]").split("..")[0]) // 8, lo // 8, (hi - lo + 1) // 8])
    out["/" + path] = {"inode": st.st_ino, "size": st.st_size, "extents": extents,
                       "sha256": hashlib.sha256(open(path, "rb").read()).hexdigest()}
json.dump(out, sys.stdout, indent=1)
PY
cd / && umount /mnt/x && mount -o loop $W/xfs.img /mnt/x && cd /mnt/x
rm $DELETED
echo "made and deleted in one mount" > fresh.txt && sync && stat -c '%i' fresh.txt > /out/xfs-deleted-fresh.txt
rm fresh.txt
cd / && umount /mnt/x
xz -9 -c $W/xfs.img > /out/xfs-deleted.img.xz
echo "made /out/xfs-deleted.img.xz"
