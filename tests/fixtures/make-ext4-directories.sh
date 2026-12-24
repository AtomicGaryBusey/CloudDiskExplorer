#!/bin/bash
# Build tests/fixtures/ext-directories.json, ext4-inline.img.gz and ext2-full-directory.img.gz
# (tests/test_ext_directories.py), with e2fsprogs only (made with 1.47.4 on macOS, 2026-12-23):
#   ext4-inline.img           ext4 with inline_data and 512-byte inodes: folders and files kept in their own inode, in its
#                             i_block (60 bytes) and on into its system.data attribute, and one of each too large for it
#   ext2-full-directory.img   ext2: a folder whose one 1 KiB block is full, its last entry of 12 bytes (a name of up to 4
#                             characters), and a file in the volume's last inode
# The JSON has each volume's files as debugfs (e2fsprogs) lists and reads them: path to size and SHA-256.
#   E2=/opt/homebrew/opt/e2fsprogs/sbin bash tests/fixtures/make-ext4-directories.sh
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
E2="${E2:-/sbin}"
W=$(mktemp -d)
cd "$W"
mkdir -p t/small/deeper t/empty t/several t/large
printf 'in a small folder\n' > t/small/f
printf 'deeper\n' > t/small/deeper/a-longer-name.txt
python3 -I -c '
for n in (0, 1, 59, 60, 61, 150, 3000):
    open(f"t/bytes-{n}", "w").write(("0123456789abcdef" * 200)[:n])
'
for n in 1 2 3 4 5 6 7 8; do printf '%s\n' "$n" > "t/several/file-$n.txt"; done
for n in $(seq 100 199); do printf '%s\n' "$n" > "t/large/file-$n.txt"; done
ln -s a/short/target t/short-link
ln -s "$(printf 'long/%.0s' $(seq 1 20))target" t/long-link
dd if=/dev/zero of=ext4-inline.img bs=1024 count=4096 2>/dev/null
"$E2/mke2fs" -q -F -t ext4 -b 1024 -I 512 -N 256 -O inline_data,^has_journal,^resize_inode -E root_owner=0:0 -d t ext4-inline.img

dd if=/dev/zero of=ext2-full-directory.img bs=1024 count=1024 2>/dev/null
"$E2/mke2fs" -q -F -t ext2 -b 1024 -N 128 -O ^resize_inode ext2-full-directory.img
{
  echo "mkdir d"; echo "cd d"; echo "write t/several/file-1.txt longer5"
  for n in $(seq 1 82); do printf 'write t/several/file-2.txt %04d\n' "$n"; done
  echo "cd /"; echo "mkdir rest"; echo "cd rest"
  for n in $(seq 1 60); do printf 'write t/several/file-3.txt rest-%02d\n' "$n"; done      # until no inode is left
} > commands
"$E2/debugfs" -w -f commands ext2-full-directory.img > /dev/null 2>&1

E2="$E2" python3 -I - <<'PY' > "$out/ext-directories.json"
import hashlib, json, os, subprocess
def debugfs(image, command):
    return subprocess.run([os.environ["E2"] + "/debugfs", "-R", command, image], capture_output=True, check=True).stdout
def files(image, path=""):
    for line in debugfs(image, f"ls -p {path or '/'}").decode().splitlines():
        if not line.startswith("/"):
            continue
        _, inode, mode, _, _, name, size, _ = line.split("/")
        if name in (".", "..") or not int(inode):
            continue
        where = f"{path}/{name}"
        if mode.startswith("04"):
            yield where, {"inode": int(inode)}
            yield from files(image, where)
        elif mode.startswith("10"):
            data = debugfs(image, f"cat {where}")[:int(size)]       # (it writes a file kept inline as a whole block)
            if image.startswith("ext4"):
                with open("t" + where, "rb") as source:
                    assert source.read() == data, where
            yield where, {"inode": int(inode), "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        else:
            yield where, {"inode": int(inode), "link": os.readlink("t" + where)}
print(json.dumps({i: dict(files(f"{i}.img")) for i in ("ext4-inline", "ext2-full-directory")}, indent=0, sort_keys=True))
PY
for i in ext4-inline ext2-full-directory; do
  "$E2/e2fsck" -fn "$i.img" > /dev/null
  gzip -9nc "$i.img" > "$out/$i.img.gz"
done
cd / && rm -rf "$W"
