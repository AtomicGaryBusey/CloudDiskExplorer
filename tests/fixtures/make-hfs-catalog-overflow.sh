#!/bin/bash
# Build tests/fixtures/hfs-catalog-overflow.tar.xz and hfs-catalog-overflow.json (tests/test_dmg.py). macOS only
# (hdiutil; no administrator rights needed); from the repo root:  bash tests/fixtures/make-hfs-catalog-overflow.sh
#   hfs-catalog-overflow.dmg  a 16 MB HFS+ volume (GPT, not journaled) whose catalog file has more extents than the
#                             eight the volume header holds, so the rest of it is in the extents overflow file
#                             (file ID 4). Made as macOS would leave a full, fragmented volume: filled with 4 KiB
#                             files, every other one deleted, then 6,000 empty files with long names created, so
#                             the catalog grows a block at a time into the holes.
#     /fillNNNNN                the kept 4 KiB files, each numbered lines naming the file (a block read from the
#                               wrong place cannot match)
#     /name-NNNNN-padding...    the empty files
# hfs-catalog-overflow.json: what macOS lists in the root and reads from each file: the number of names, the
# SHA-256 of the sorted names (one per line), and of the sorted "name SHA-256-of-contents" lines; and how many of
# the catalog's blocks the volume header holds against its total, as written.
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
W=$(mktemp -d); cd "$W"
hdiutil create -quiet -size 16m -fs HFS+ -volname Xcat -layout GPTSPUD -type UDIF hfs-catalog-overflow
a=$(hdiutil attach -nobrowse hfs-catalog-overflow.dmg 2>/dev/null)
mnt=$(echo "$a" | awk -F'\t' '/\/Volumes\//{print $NF}' | sed 's/ *$//')
dev=$(echo "$a" | awk '/Apple_HFS/{print $1}')
[[ "$mnt" == /Volumes/Xcat* && -n "$dev" ]] || { echo "not mounted: $a" >&2; exit 1; }
python3 - "$mnt" <<'EOF'
import errno, os, sys
root = sys.argv[1]
made = 0
while True:
    name = f"{root}/fill{made:05d}"
    try:
        with open(name, "wb") as f:
            f.write(b"".join(b"fill%05d line %04d\n" % (made, n) for n in range(205))[:4096])
    except OSError as exc:
        if exc.errno != errno.ENOSPC:
            raise
        if os.path.exists(name):
            os.unlink(name)
        break
    made += 1
for n in range(0, made, 2):
    os.unlink(f"{root}/fill{n:05d}")
for n in range(1, 6001):
    open(f"{root}/name-{n:05d}-padding-padding-padding-padding-padding-padding-padding", "wb").close()
EOF
python3 - "$mnt" > listing.json <<'EOF'
import hashlib, json, os, sys
root = sys.argv[1]
names = sorted(n for n in os.listdir(root) if n.startswith(("fill", "name-")))
contents = [f"{n} {hashlib.sha256(open(f'{root}/{n}', 'rb').read()).hexdigest()}" for n in names]
digest = lambda lines: hashlib.sha256("\n".join(lines).encode()).hexdigest()
print(json.dumps({"names": len(names), "listing": digest(names), "contents": digest(contents)}))
EOF
hdiutil detach -quiet "$dev"
python3 - hfs-catalog-overflow.dmg listing.json > "$out/hfs-catalog-overflow.json" <<'EOF'
import json, struct, sys
image = open(sys.argv[1], "rb").read()
first_lba, = struct.unpack_from("<Q", image, 1024 + 32)   # the first GPT entry's first LBA
header = image[first_lba * 512 + 1024:][:512]
total, = struct.unpack_from(">I", header, 0x110 + 12)
held = sum(struct.unpack_from(">I", header, 0x110 + 16 + 8 * n + 4)[0] for n in range(8))
if held >= total:
    raise SystemExit(f"the catalog did not spill into the extents overflow file ({held} of {total} blocks)")
facts = json.load(open(sys.argv[2]))
facts["catalog_blocks"] = {"in_header": held, "total": total}
print(json.dumps(facts, indent=1))
EOF
COPYFILE_DISABLE=1 tar --no-xattrs -C "$W" -cf - hfs-catalog-overflow.dmg | xz -9 -T0 > "$out/hfs-catalog-overflow.tar.xz"
rm -rf "${W:?}"
ls -la "$out/hfs-catalog-overflow.tar.xz" "$out/hfs-catalog-overflow.json"
