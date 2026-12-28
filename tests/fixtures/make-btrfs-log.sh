#!/bin/sh
# btrfs-log.img.xz, btrfs-log.json: a Btrfs volume with a log tree still to be replayed, as a machine that lost its power
# leaves it, and what Linux lists before (nologreplay) and after its replay. Run as root on Linux (made with 6.8,
# btrfs-progs 6.6.3, Python 3).
# usage: make-btrfs-log.sh OUT.img
set -e
img=$1; mnt=$(mktemp -d)
truncate -s 120M "$img"
mkfs.btrfs -q -f -U 6b6f6f6b-0000-4000-8000-00000000106c -L log "$img"
mount -o loop,commit=300 "$img" "$mnt"
btrfs -q subvolume create "$mnt/home"
mkdir "$mnt/home/letters" "$mnt/etc"
for n in one two three four five; do echo "letter $n" > "$mnt/home/letters/$n.txt"; done
echo setting=1 > "$mnt/etc/app.conf"
seq 1 100 > "$mnt/etc/untouched.txt"
sync
python3 - "$mnt" <<'PY'
import os, sys
top = sys.argv[1]
def synced(path, flags=os.O_RDONLY, data=None):
    fd = os.open(path, flags, 0o644)
    if data is not None:
        os.write(fd, data)
    os.fsync(fd)
    os.close(fd)
synced(f"{top}/home/letters/new.txt", os.O_CREAT | os.O_WRONLY, b"a new letter\n" * 1000)
os.mkdir(f"{top}/home/drafts")
synced(f"{top}/home/drafts/first.txt", os.O_CREAT | os.O_WRONLY, b"a draft\n")
synced(f"{top}/etc/app.conf", os.O_WRONLY | os.O_APPEND, b"setting=2\n")
os.unlink(f"{top}/home/letters/two.txt")
os.rename(f"{top}/home/letters/three.txt", f"{top}/home/letters/third.txt")
synced(f"{top}/home/letters/third.txt")
synced(f"{top}/home/letters")
PY
cp --sparse=always "$img" "$img.live"           # as it lies on the disk now
umount "$mnt"
mv "$img.live" "$img"
xz -9e -k "$img"
list() {
    (cd "$mnt" && find . -mindepth 1 -printf '%P\t%y\t%s\t%T@\n' | sort)
}
mount -o loop,ro,rescue=nologreplay "$img" "$mnt"; list > "$img.before"; umount "$mnt"
mount -o loop "$img" "$mnt"; list > "$img.after"; umount "$mnt"; rmdir "$mnt"
python3 - "$img" "${img%.img}.json" <<'PY'
import json, sys
rows = lambda name: [line.rstrip("\n").split("\t") for line in open(name)]
json.dump({"before": rows(sys.argv[1] + ".before"), "after": rows(sys.argv[1] + ".after")}, open(sys.argv[2], "w"), indent=1)
PY
rm "$img.before" "$img.after"
