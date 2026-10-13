#!/bin/bash
# Build tests/fixtures/emoji.img.gz: a GPT disk with ext4, XFS, NTFS, exFAT and FAT32 partitions whose file
# and folder names are emoji (single, ZWJ sequences, skin tones, variation selectors, flags, long names), plus
# the odd names each file system allows: a lone UTF-16 surrogate on NTFS, invalid UTF-8 bytes on ext4/XFS.
# Each file holds its own name, so a reader can be checked end to end. Needs Docker; from the repo root:
#   docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-emoji.sh
set -euo pipefail
apt-get update -qq && apt-get install -y -qq e2fsprogs xfsprogs ntfs-3g exfatprogs dosfstools fdisk python3 >/dev/null
W=$(mktemp -d); cd $W
MB=$((1024*1024))

python3 - <<'PY'
import json, os
names = {
    "single": "\U0001F642 smile.txt",
    "zwj": "family \U0001F468‍\U0001F469‍\U0001F467‍\U0001F466.txt",
    "skin": "thumbs \U0001F44D\U0001F3FD.txt",
    "vs16": "heart ❤️.txt",
    "flag": "flag \U0001F1EF\U0001F1F5.txt",
    "long": "\U0001F600" * 60 + ".txt",          # 244 bytes in UTF-8, 124 UTF-16 code units
    "plain": "plain.txt",
}
folder = "\U0001F4C1 folder"
nested = "nested \U0001F680.txt"
os.makedirs(f"tree/{folder}")
files = {}
for key, name in names.items():
    open(f"tree/{name}", "w", encoding="utf-8").write(f"{key}: {name}\n")
    files[f"/{name}"] = f"{key}: {name}\n"
open(f"tree/{folder}/{nested}", "w", encoding="utf-8").write(f"nested: {nested}\n")
files[f"/{folder}/{nested}"] = f"nested: {nested}\n"
# ext4 and XFS take any bytes but '/' and NUL: a name that is not UTF-8 at all
open(b"tree-bytes-bad-\xff\xfe.txt", "wb").write(b"invalid utf-8 name\n")
json.dump({"files": files, "folder": f"/{folder}", "bad_utf8_name": "bad-\\xff\\xfe.txt",
           "lone_surrogate_ntfs": "lone-\\ud83dSURRX.txt"}, open("manifest.json", "w"), ensure_ascii=True, indent=1)
PY

# ext4 (populated without mounting) and XFS (proto file), both with the invalid-UTF-8 name too
mkdir -p tree-ext && cp -a tree/. tree-ext/ && python3 -c "import os; os.rename(b'tree-bytes-bad-\xff\xfe.txt', b'tree-ext/bad-\xff\xfe.txt')"
truncate -s $((32*MB)) ext4.img
mkfs.ext4 -q -F -b 4096 -L emoji-ext4 -d tree-ext ext4.img
truncate -s $((320*MB)) xfs.img
mkfs.xfs -q -f -L emojixfs xfs.img
mkdir m && mount -o loop xfs.img m && cp -a tree-ext/. m/ && sync && umount m

# NTFS via ntfs-3g; then one name's emoji is cut to a lone high surrogate (allowed by NTFS, not by UTF-8)
truncate -s $((32*MB)) ntfs.img
mkntfs -q -F -f -L emoji-ntfs ntfs.img >/dev/null
ntfs-3g ntfs.img m && cp -r tree/. m/ && printf 'lone surrogate\n' > m/lone-LSURRX.txt && sync && umount m
python3 - <<'PY'
# Change the name's "L" (one UTF-16 unit) into a lone high surrogate U+D83D, keeping the length: in the
# file's $FILE_NAME (MFT) and in the root directory's index ($I30). The name becomes "lone-\ud83dSURRX.txt".
data = bytearray(open("ntfs.img", "rb").read())
old = "lone-LSURRX.txt".encode("utf-16-le")
new = ("lone-".encode("utf-16-le") + b"\x3d\xd8" + "SURRX.txt".encode("utf-16-le"))
assert len(old) == len(new)
count = 0
start = 0
while (i := data.find(old, start)) != -1:
    # never touch the last two bytes of a 512-byte sector: update-sequence fixups live there
    assert all((i + k) % 512 not in (510, 511) for k in range(len(old))), "marker crosses a fixup"
    data[i:i + len(old)] = new
    count += 1
    start = i + len(old)
open("ntfs.img", "wb").write(data)
print("patched", count, "copies of the name")
PY

# exFAT and FAT32 through the kernel drivers (UTF-8 names to UTF-16 / VFAT long names)
truncate -s $((32*MB)) exfat.img && mkfs.exfat -L EMOJIEXFAT exfat.img >/dev/null
mount -o loop,iocharset=utf8 exfat.img m && cp -r tree/. m/ && sync && umount m
truncate -s $((40*MB)) fat.img && mkfs.vfat -F 32 -n EMOJIFAT fat.img >/dev/null
mount -o loop,utf8=1 fat.img m && cp -r tree/. m/ && sync && umount m

SIZE=$(( (1 + 32 + 320 + 32 + 32 + 40 + 1) * MB ))
truncate -s $SIZE disk.img
sfdisk -q disk.img <<SF
label: gpt
start=2048, size=$((32*MB/512)), type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=ext4
size=$((320*MB/512)), type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=xfs
size=$((32*MB/512)), type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, name=ntfs
size=$((32*MB/512)), type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, name=exfat
size=$((40*MB/512)), type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, name=fat32
SF
off=1
for f in ext4 xfs ntfs exfat fat; do
  dd if=$f.img of=disk.img bs=1M seek=$off conv=notrunc status=none
  off=$((off + $(stat -c %s $f.img) / MB))
done
gzip -9 -c disk.img > /out/emoji.img.gz
cp manifest.json /out/emoji.json
echo "built emoji.img.gz ($(stat -c %s /out/emoji.img.gz) bytes)"
