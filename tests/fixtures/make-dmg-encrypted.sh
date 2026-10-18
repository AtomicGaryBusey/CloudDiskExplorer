#!/bin/bash
# Build tests/fixtures/dmg-encrypted.tar.xz and dmg-encrypted.json (tests/test_dmg.py). macOS only (hdiutil); from
# the repo root:  bash tests/fixtures/make-dmg-encrypted.sh
# Every image is encrypted with the test-only password "cdexp-test-only" (hdiutil create -encryption -stdinpass):
#   e256-udzo.dmg              AES-256, a compressed (UDZO) HFS+ image of the tree
#   e128-udrw.dmg              AES-128, a 1 MiB read-write image (the encrypted data is the disk itself), tree copied in
#   e256-hfs.sparseimage       AES-256, a 2 MiB HFS+ sparse image in 4 KiB bands (sparse-band-size=8), tree copied in
#   e256-hfs.sparsebundle/     AES-256, a 4 MiB HFS+ sparse bundle in 1 MiB bands (sparse-band-size=2048; hdiutil
#                              refuses less), tree copied in; then band 2 deleted and band 1 cut to 64 KiB, as a band
#                              never written or written only in part (macOS reads both as zeros past what is there)
# dmg-encrypted.json has the tree's SHA-256s and, per image, the SHA-256 of the whole disk as macOS reads it: attached
# with the password on standard input (no dialog), without mounting, its raw device read whole. (Not `hdiutil
# convert`: for an encrypted source it asks for the password in a dialog, and it writes stale bytes in places;
# docs/findings/hdiutil-convert-ignored-chunks.md.) The older tests/fixtures/dmg-encrypted.dmg (AES-128 UDZO, password
# "test", make-dmg.sh) is checked too.
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
P=cdexp-test-only
W=$(mktemp -d); mkdir -p "$W/src/sub" "$W/img"
printf 'hello encrypted\n' > "$W/src/hello.txt"
python3 -c "import random; random.seed(43); open('$W/src/random.bin','wb').write(random.randbytes(64*1024+5))"
printf 'nested\n' > "$W/src/sub/nested.txt"
make() { printf '%s\0' "$P" | hdiutil create -quiet -encryption "$1" -stdinpass "${@:2}"; }
fill() {  # copy the tree into an image through macOS
  local m; m=$(mktemp -d)
  printf '%s\0' "$P" | hdiutil attach -quiet -stdinpass -nobrowse -mountpoint "$m" "$1"
  cp -R "$W/src/" "$m/"
  sync
  hdiutil detach -quiet "$m"
  rmdir "$m"
}
cd "$W/img"
make AES-256 -srcfolder "$W/src" -fs HFS+ -format UDZO -volname E256 e256-udzo.dmg
make AES-128 -size 1m -fs HFS+ -volname E128RW e128-udrw.dmg
make AES-256 -size 2m -type SPARSE -fs HFS+ -volname ESPARSE -imagekey sparse-band-size=8 e256-hfs
make AES-256 -size 4m -type SPARSEBUNDLE -fs HFS+ -volname EBUNDLE -imagekey sparse-band-size=2048 e256-hfs
for f in e128-udrw.dmg e256-hfs.sparseimage e256-hfs.sparsebundle; do fill "$f"; done
rm -f e256-hfs.sparsebundle/lock   # an empty lock file hdiutil leaves; not part of the image
rm e256-hfs.sparsebundle/bands/2
python3 -c "import os; os.truncate('e256-hfs.sparsebundle/bands/1', 65536)"
python3 - "$W" "$P" "$out/dmg-encrypted.dmg" > "$out/dmg-encrypted.json" <<'EOF'
import hashlib, json, os, subprocess, sys
w, password, older = sys.argv[1:]
def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()
def attached(path, pw):
    out = subprocess.run(["hdiutil", "attach", "-stdinpass", "-nomount", "-readonly", "-noverify", path], check=True,
                         input=pw.encode() + b"\0", capture_output=True).stdout.decode()
    device = out.split()[0]   # the whole disk: its partitions follow
    try:
        digest, size = hashlib.sha256(), 0
        with open(device.replace("/dev/disk", "/dev/rdisk"), "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                digest.update(block)
                size += len(block)
    finally:
        subprocess.run(["hdiutil", "detach", "-quiet", device], check=True)
    return {"raw_size": size, "raw_sha256": digest.hexdigest()}
files = {}
for root, _, names in os.walk(f"{w}/src"):
    for name in names:
        path = os.path.join(root, name)
        files["/" + os.path.relpath(path, f"{w}/src")] = sha(path)
images = {name: attached(f"{w}/img/{name}", password)
          for name in ("e256-udzo.dmg", "e128-udrw.dmg", "e256-hfs.sparseimage", "e256-hfs.sparsebundle")}
images["dmg-encrypted.dmg"] = {**attached(older, "test"), "password": "test"}
print(json.dumps({"password": password, "files": dict(sorted(files.items())), "images": images}, indent=2))
EOF
COPYFILE_DISABLE=1 tar --no-xattrs -C "$W/img" -cf - . | xz -9 -T0 > "$out/dmg-encrypted.tar.xz"   # no ._ files
ls -la "$out/dmg-encrypted.tar.xz" "$out/dmg-encrypted.json"
