#!/bin/bash
# Build tests/fixtures/exfat.img.gz and exfat.json (Linux's own view: sizes and SHA-256). Needs
# Docker and a kernel with exFAT support; run from the repo root:
#   docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-exfat.sh
set -euo pipefail
apt-get update -qq && apt-get install -y -qq exfatprogs python3 >/dev/null
W=$(mktemp -d); cd $W
truncate -s 64M exfat.img
mkfs.exfat -c 4K -L AZVHDEXF exfat.img >/dev/null
mkdir mnt; mount -o loop exfat.img mnt
printf 'azvhd exfat known content\n' > mnt/known.txt
mkdir -p mnt/a/b/c; printf 'nested\n' > mnt/a/b/c/nested.txt
printf 'long name\n' > "mnt/a file name that needs three name entries.txt"
printf 'unicode\n' > "mnt/ünïcødé-名前.txt"
mkdir mnt/many; for i in $(seq 1 300); do printf "file $i\n" > "mnt/many/file-number-$i.txt"; done   # multi-cluster directory
# A fragmented file: two files grow in turns, so their clusters interleave (FAT chain needed).
python3 - <<'PY'
import os
a, b = open("mnt/frag-a.bin", "wb"), open("mnt/frag-b.bin", "wb")
for i in range(16):
    a.write(bytes([65 + i % 26]) * 4096); a.flush(); os.fsync(a.fileno())
    b.write(bytes([97 + i % 26]) * 4096); b.flush(); os.fsync(b.fileno())
a.close(); b.close()
PY
# Stale data, then a file extended without writing (its valid data length stays below its size).
mkdir mnt/staging; python3 -c "open('mnt/staging/stale.bin','wb').write(b'stale data ' * 100000)"; STALE_SHA=$(sha256sum mnt/staging/stale.bin | cut -c1-64); sync; rm mnt/staging/stale.bin; sync
python3 -c "f = open('mnt/extended.bin','wb'); f.write(b'W' * 5000); f.truncate(1 << 20)"
# A deleted file (contiguous, so recoverable), in a folder where nothing is created afterwards, so
# its directory entry set is not reused. Deleted last, so its clusters are not reused either.
mkdir mnt/trash; printf 'kept\n' > mnt/trash/kept.txt
python3 -c "open('mnt/trash/deleted.bin','wb').write(b'recover me ' * 1000)"
DELETED_SHA=$(sha256sum mnt/trash/deleted.bin | cut -c1-64)
sync; rm mnt/trash/deleted.bin
sync
python3 - "$DELETED_SHA" "$STALE_SHA" > /out/exfat.json <<'PY'
import hashlib, json, os, sys
out = {"files": {}, "deleted": {"/trash/deleted.bin": {"size": 11000, "sha256": sys.argv[1]},
                                "/staging/stale.bin": {"size": 1100000, "sha256": sys.argv[2], "overwritten": True}}}
for root, dirs, files in os.walk("mnt"):
    for name in files:
        path = os.path.join(root, name)
        data = open(path, "rb").read()
        out["files"][path[3:]] = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    for name in dirs:
        out["files"].setdefault(os.path.join(root, name)[3:] + "/", {"dir": True})
print(json.dumps(out, indent=1, ensure_ascii=False, sort_keys=True))
PY
umount mnt
gzip -9 -c exfat.img > /out/exfat.img.gz
ls -la /out/exfat.img.gz; grep -c sha256 /out/exfat.json
