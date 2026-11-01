#!/bin/bash
# Build tests/fixtures/jffs2.img.xz, jffs2-be.img.xz (big-endian), cramfs.img.xz, cramfs-be.img.xz (big-endian) and
# cramfs-padded.img.xz (512 bytes for a boot loader before the superblock) from one tree, and flashfs.json, what each file is (path,
# kind, size, mode, uid, gid, SHA-256, link target), for cdexp's JFFS2 and CramFS readers (cdexp/jffs2.py,
# cdexp/cramfs.py, through dissect.jffs and dissect.cramfs). mkfs.jffs2 (mtd-utils) and mkfs.cramfs (util-linux)
# read the tree offline, so nothing is mounted. Run from the repo root:
#   docker run --rm -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-flashfs.sh
set -euo pipefail
apt-get update -qq && apt-get install -y -qq mtd-utils util-linux python3 xz-utils >/dev/null
T=$(mktemp -d)/root
mkdir -p $T/etc/init.d $T/bin $T/var/log $T/empty "$T/deep/a/b/c/d"
printf 'root:x:0:0:root:/root:/bin/sh\n' > $T/etc/passwd
printf '#!/bin/sh\necho start\n' > $T/etc/init.d/rcS && chmod 755 $T/etc/init.d/rcS
python3 -c "import sys; sys.stdout.write(''.join(f'line {i} of a large compressible log\n' for i in range(60000)))" > $T/var/log/messages
python3 -c "import os, sys; sys.stdout.buffer.write(os.urandom(20000))" > $T/bin/random.bin
printf 'deep\n' > "$T/deep/a/b/c/d/leaf.txt"
ln -s ../etc/passwd $T/bin/passwd-link
ln $T/etc/passwd $T/etc/passwd-hardlink
printf 'odd name\n' > "$T/etc/$(printf 'caf\xe9.txt')"
: > $T/empty/zero.txt
chown 1000:100 $T/var/log/messages && chmod 640 $T/var/log/messages
python3 - "$T" <<'PY' > /out/flashfs.json
import hashlib, json, os, stat, sys
root = sys.argv[1].encode()
out = {}
for dirpath, dirnames, filenames in os.walk(root):
    for name in sorted(dirnames + filenames):
        full = os.path.join(dirpath, name)
        rel = full[len(root):].decode("utf-8", "surrogateescape")
        st = os.lstat(full)
        kind = "dir" if stat.S_ISDIR(st.st_mode) else "symlink" if stat.S_ISLNK(st.st_mode) else "file"
        item = {"kind": kind, "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid,
                "mtime": int(st.st_mtime)}
        if kind == "file":
            data = open(full, "rb").read()
            item.update(size=len(data), sha256=hashlib.sha256(data).hexdigest())
        if kind == "symlink":
            item["link"] = os.readlink(full).decode()
        out[rel.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")] = item
json.dump(out, sys.stdout, indent=1, sort_keys=True)
PY
mkfs.jffs2 -r $T -o /tmp/jffs2.img -e 0x10000 -p 0x100000 -l
mkfs.jffs2 -r $T -o /tmp/jffs2-be.img -e 0x10000 -p 0x100000 -b
mkfs.cramfs -n flashfs $T /tmp/cramfs.img
mkfs.cramfs -n flashfs -N big $T /tmp/cramfs-be.img
mkfs.cramfs -n flashfs -p $T /tmp/cramfs-padded.img
for f in jffs2 jffs2-be cramfs cramfs-be cramfs-padded; do xz -9 -c /tmp/$f.img > /out/$f.img.xz; done
ls -l /tmp/*.img
