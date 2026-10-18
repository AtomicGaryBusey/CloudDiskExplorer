#!/bin/bash
# Build tests/fixtures/dmg-sparse.tar.xz and dmg-sparse.json (tests/test_dmg.py). macOS only (hdiutil); from the repo
# root:  bash tests/fixtures/make-dmg-sparse.sh
#   sparse-hfs-4k.sparseimage   HFS+ in 4 KiB bands (-imagekey sparse-band-size=8): about 9 MiB written, so the band
#                               table runs over four headers
#   sparse-apfs.sparseimage     APFS, hdiutil's default 1 MiB bands
#   bundle-apfs.sparsebundle/   APFS in 1 MiB bands (sparse-band-size=2048): most band files never written
#   segmented.dmg + segmented.002.dmgpart ...   a UDZO image of the tree cut by `hdiutil segment` into parts of
#                               200 KiB (the tree compresses to about 640 KB: four parts)
# Each image's files are written through macOS (hdiutil attach, cp); dmg-sparse.json has the tree's SHA-256s and,
# per image, the SHA-256 of the whole disk as macOS reads it: attached without mounting, its raw device read whole.
# Not `hdiutil convert -format UDTO`: it fills the trailing Apple_Free partition's "ignored" chunk with stale bytes
# (here 4 sectors copied from 4 MiB earlier, the same on every run), where the attached disk reads zeros
# (docs/findings/hdiutil-convert-ignored-chunks.md). macOS 27 calls `hdiutil attach` deprecated; if it goes, use
# `diskutil image attach --noMount --readOnly`.
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
W=$(mktemp -d); mkdir -p "$W/src/sub" "$W/img"
printf 'hello sparse\n' > "$W/src/hello.txt"
python3 -c "import random; random.seed(41); open('$W/src/random.bin','wb').write(random.randbytes(200*1024+7))"
python3 -c "open('$W/src/lines.txt','w').write(''.join(f'line {i:09d} of a file long enough to fill many bands\n' for i in range(160000)))"
printf 'nested\n' > "$W/src/sub/nested.txt"
fill() {  # copy the tree into an image through macOS
  local m; m=$(mktemp -d)
  hdiutil attach -quiet -nobrowse -mountpoint "$m" "$1"
  cp -R "$W/src/" "$m/"
  sync
  hdiutil detach -quiet "$m"
  rmdir "$m"
}
cd "$W/img"
hdiutil create -quiet -size 24m -type SPARSE -fs HFS+ -volname SPARSEHFS -imagekey sparse-band-size=8 sparse-hfs-4k 2>/dev/null
hdiutil create -quiet -size 24m -type SPARSE -fs APFS -volname SPARSEAPFS sparse-apfs 2>/dev/null
hdiutil create -quiet -size 32m -type SPARSEBUNDLE -fs APFS -volname BUNDLEAPFS -imagekey sparse-band-size=2048 \
  bundle-apfs 2>/dev/null
for f in sparse-hfs-4k.sparseimage sparse-apfs.sparseimage bundle-apfs.sparsebundle; do fill "$f"; done
hdiutil create -quiet -srcfolder "$W/src" -fs HFS+ -format UDZO -volname SEGMENTED "$W/whole.dmg"
hdiutil segment -quiet -segmentSize 200k -o segmented "$W/whole.dmg"
rm -f bundle-apfs.sparsebundle/lock   # an empty lock file hdiutil leaves; not part of the image
python3 - "$W" > "$out/dmg-sparse.json" <<'EOF'
import hashlib, json, os, subprocess, sys
w = sys.argv[1]
def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()
files = {}
for root, _, names in os.walk(f"{w}/src"):
    for name in names:
        path = os.path.join(root, name)
        files["/" + os.path.relpath(path, f"{w}/src")] = sha(path)
images = {}
for name in ("sparse-hfs-4k.sparseimage", "sparse-apfs.sparseimage", "bundle-apfs.sparsebundle", "segmented.dmg"):
    out = subprocess.run(["hdiutil", "attach", "-nomount", "-readonly", "-noverify", f"{w}/img/{name}"], check=True,
                         capture_output=True, text=True).stdout
    device = out.split()[0]   # the whole disk: its partitions follow
    try:
        digest, size = hashlib.sha256(), 0
        with open(device.replace("/dev/disk", "/dev/rdisk"), "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                digest.update(block)
                size += len(block)
    finally:
        subprocess.run(["hdiutil", "detach", "-quiet", device], check=True)
    images[name] = {"raw_size": size, "raw_sha256": digest.hexdigest()}
print(json.dumps({"files": dict(sorted(files.items())), "images": images}, indent=2))
EOF
COPYFILE_DISABLE=1 tar --no-xattrs -C "$W/img" -cf - . | xz -9 -T0 > "$out/dmg-sparse.tar.xz"   # no ._ files
ls -la "$out/dmg-sparse.tar.xz" "$out/dmg-sparse.json"
