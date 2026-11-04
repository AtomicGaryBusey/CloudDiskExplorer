#!/bin/bash
# Build tests/fixtures/xfs-log-clean.img.xz and xfs-log-dirty.img.xz: XFS (v5, as mkfs.xfs makes it) whose log holds
# files that were never written in place, for cdexp xfs-log (cdexp/xfslog.py); xfs-log.json, what each was before
# its deletion (inode, size, extents as xfs_bmap gave them, SHA-256), and xfs_logprint's transactional view of each
# whole log, from its first block (-s 0: the records before the tail too), as the reference (xfs-log-*.logprint.txt.xz).
#   clean: after a remount, made and deleted within one mount (synced between, so their inodes were logged with
#          their extents): fresh/f1.txt in a new short-form directory, block/gone.txt in a block directory;
#          keep/grow.txt, a file written before the remount, grown; olddir/sub/inner.txt, deleted with its
#          folders, whose inode number a new folder (keep/dN) then took; block/wasfile.txt, deleted in the same
#          checkpoint as a symbolic link took its inode; block/renamed.txt, written under a temporary name and
#          renamed; then a clean unmount.
#   dirty: the clean image mounted again, dirty.txt made and synced, then the file system shut down (xfs_io's
#          shutdown -f: the log is written, nothing more), so the log holds what the volume does not.
# Needs Docker, privileged (the image is mounted to make and delete files as the kernel does); run from the repo root:
#   docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-xfs-log.sh
set -euo pipefail
apt-get update -qq && apt-get install -y -qq xfsprogs python3 xz-utils >/dev/null
W=$(mktemp -d); cd $W
truncate -s 320M xfs.img                      # xfsprogs 6.1 makes no XFS under 300 MB
mkfs.xfs -q -f -L xfslog xfs.img
mkdir -p /mnt/x && mount -o loop xfs.img /mnt/x
cd /mnt/x
mkdir keep block
for i in $(seq 1 60); do printf 'block file %03d\n' $i > block/b$i.txt; done
echo "grows later" > keep/grow.txt
cd / && umount /mnt/x && mount -o loop $W/xfs.img /mnt/x && cd /mnt/x
record() {        # record PATH...: their state now, into $W/PATH's record
    python3 - "$@" <<'PY'
import hashlib, json, os, subprocess, sys
out = json.load(open("/tmp/xfs-log.json")) if os.path.exists("/tmp/xfs-log.json") else {}
for path in sys.argv[1:]:
    st = os.stat(path)
    bmap = subprocess.run(["xfs_bmap", "-v", path], capture_output=True, text=True).stdout.splitlines()[2:]
    extents = []
    for line in bmap:                         # "0: [0..7]: 88..95 0 (88..95) 8": file and disk 512-byte units
        fields = line.split()
        lo, hi = (int(x) for x in fields[2].rstrip(":").split(".."))
        extents.append([int(fields[1].strip("[]").split("..")[0]) // 8, lo // 8, (hi - lo + 1) // 8])
    key = "/" + path
    out.setdefault(key, []).append({"inode": st.st_ino, "size": st.st_size, "extents": extents,
                                     "sha256": hashlib.sha256(open(path, "rb").read()).hexdigest()})
json.dump(out, open("/tmp/xfs-log.json", "w"), indent=1)
PY
}
mkdir fresh
python3 -c "import sys; sys.stdout.write('FRESH-ONE-' * 500)" > fresh/f1.txt
printf 'made and deleted in one mount\n' > block/gone.txt
echo "more of it" >> keep/grow.txt
sync
record fresh/f1.txt block/gone.txt keep/grow.txt
rm fresh/f1.txt block/gone.txt
sync
# a folder deleted with a file in it, then new folders: XFS gives the first of them the deleted folder's inode number
mkdir -p olddir/sub && echo "inside a deleted folder" > olddir/sub/inner.txt && sync
record olddir/sub/inner.txt
OLD=$(stat -c %i olddir)
rm -rf olddir && sync
for i in $(seq 1 20); do mkdir keep/d$i; done
sync
python3 - "$OLD" <<'PY'
import json, os, sys
out = json.load(open("/tmp/xfs-log.json"))
out["reuse"] = {"olddir": int(sys.argv[1]),
                "now": {f"/keep/{n}": os.stat(f"/mnt/x/keep/{n}").st_ino for n in os.listdir("/mnt/x/keep")
                        if n.startswith("d")}}
json.dump(out, open("/tmp/xfs-log.json", "w"), indent=1)
PY
# within one checkpoint (no sync between): a file deleted and a symbolic link given its inode number, so the folder
# block holds the file's freed entry while the log's only copy of the inode is the link's; and a file written under
# a temporary name and renamed, whose freed entry is the same file's earlier name
: > block/wasfile.txt && : > block/after-wasfile.txt && sync   # empty: no blocks; one after it, so its freed
                                                                   # entry is not merged with the free space
WAS=$(stat -c %i block/wasfile.txt)
rm block/wasfile.txt && sleep 2 && ln -s grow.txt block/a-symbolic-link-with-a-long-name   # the kernel frees it in the background
: > block/.tmp-rename-XYZ123 && : > block/after-tmp.txt && mv block/.tmp-rename-XYZ123 block/renamed.txt
sync
python3 - "$WAS" <<'PY'
import json, os, sys
out = json.load(open("/tmp/xfs-log.json"))
out["retyped"] = {"inode": int(sys.argv[1]), "link": os.lstat("/mnt/x/block/a-symbolic-link-with-a-long-name").st_ino,
                  "renamed": os.stat("/mnt/x/block/renamed.txt").st_ino}
json.dump(out, open("/tmp/xfs-log.json", "w"), indent=1)
PY
cd / && umount /mnt/x
xfs_logprint -t -i -b -o -s 0 $W/xfs.img > /out/xfs-log-clean.logprint.txt 2>&1 || true
cp $W/xfs.img $W/clean.img
mount -o loop $W/xfs.img /mnt/x && cd /mnt/x
python3 -c "import sys; sys.stdout.write('DIRTY-' * 1000)" > dirty.txt
sync
record dirty.txt
xfs_io -x -c "shutdown -f" /mnt/x
cd / && umount /mnt/x
xfs_logprint -t -i -b -o -s 0 $W/xfs.img > /out/xfs-log-dirty.logprint.txt 2>&1 || true
cp /tmp/xfs-log.json /out/xfs-log.json
xz -9 -c $W/clean.img > /out/xfs-log-clean.img.xz
xz -9 -c $W/xfs.img > /out/xfs-log-dirty.img.xz
xz -9 -f /out/xfs-log-clean.logprint.txt /out/xfs-log-dirty.logprint.txt
echo "made /out/xfs-log-clean.img.xz and /out/xfs-log-dirty.img.xz"
