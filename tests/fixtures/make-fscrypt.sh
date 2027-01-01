#!/bin/bash
# Small volumes with an encrypted folder (fscrypt, as Android uses it), made by Linux itself: ext4 and F2FS.
# Run as root on Linux with Python 3, e2fsprogs and f2fs-tools: make-fscrypt.sh OUTDIR
# The key is made up and is in this script. NAME.json has what Linux shows with the key and without it.
set -eu
out=$1; mkdir -p "$out"; cd "$out"; at=$(mktemp -d)
for fs in ext4 f2fs; do
  img=fscrypt-$fs.img; rm -f $img
  if [ $fs = ext4 ]; then truncate -s 4M $img; mke2fs -q -t ext4 -O encrypt,inline_data,casefold -E encoding=utf8 -U 11111111-2222-3333-4444-555555555555 -L fscrypt $img
  else command -v mkfs.f2fs >/dev/null || continue; truncate -s 48M $img; mkfs.f2fs -q -O encrypt,extra_attr -l fscrypt $img; fi
  mount -o loop $img "$at"
  python3 - "$at" $fs <<'PY'
import fcntl, json, os, struct, sys
root = sys.argv[1]
fd = os.open(root, os.O_RDONLY)
arg = bytearray(struct.pack("<II32sII32s", 2, 0, b"", 64, 0, b"") + bytes(range(64)))
fcntl.ioctl(fd, 0xC0506617, arg)                            # FS_IOC_ADD_ENCRYPTION_KEY
folder = os.path.join(root, "secret"); os.mkdir(folder)
fcntl.ioctl(os.open(folder, os.O_RDONLY), 0x800C6613, struct.pack("<BBBBB3s", 2, 1, 4, 3, 0, b"") + bytes(arg[8:24]))     # SET_ENCRYPTION_POLICY
open(os.path.join(root, "plain.txt"), "w").write("plain text\n")
for name, data in (("note.txt", b"the secret text\n" * 300), ("empty", b""), ("small", b"x"), ("n" * 200, b"a long name\n")):
    open(os.path.join(folder, name), "wb").write(data)
os.mkdir(os.path.join(folder, "sub")); open(os.path.join(folder, "sub", "deep.txt"), "wb").write(b"deep\n")
os.symlink("note.txt", os.path.join(folder, "link"))
if "ext4" in sys.argv[2]:                                   # a folder with an index, and one that ignores case too (Android's user data)
    for name, flags in (("many", 0), ("folded", 0x40000000)):
        folder = os.path.join(root, name); os.mkdir(folder)
        fd = os.open(folder, os.O_RDONLY)
        if flags:
            have = bytearray(8); fcntl.ioctl(fd, 0x80086601, have)
            fcntl.ioctl(fd, 0x40086602, struct.pack("<Q", struct.unpack("<Q", have)[0] & ~0x10000000 | flags))
        fcntl.ioctl(fd, 0x800C6613, struct.pack("<BBBBB3s", 2, 1, 4, 3, 0, b"") + bytes(arg[8:24]))
        for n in range(120 if name == "many" else 9):
            open(os.path.join(folder, f"File number {n}"), "wb").close()
PY
  cat > look.py <<'PY'
import json, os, sys
out = {}
for where, dirs, names in os.walk(sys.argv[1]):
    for n in dirs + names:
        p = os.path.join(where, n); s = os.lstat(p)
        out[os.path.relpath(p, sys.argv[1])] = {"inode": s.st_ino, "size": s.st_size, "target": os.readlink(p) if os.path.islink(p) else None}
print(json.dumps(out))
PY
  sync; with=$(python3 look.py "$at"); umount "$at"; mount -o loop,ro $img "$at"; without=$(python3 look.py "$at"); umount "$at"
  python3 -c 'import json,sys; json.dump({"kernel": sys.argv[3], "with_key": json.loads(sys.argv[1]), "without_key": json.loads(sys.argv[2])}, open(sys.argv[4],"w"), indent=1, sort_keys=True)' "$with" "$without" "$(uname -r)" fscrypt-$fs.json
done
rm -f look.py; rmdir "$at"; chmod a+r ./*
