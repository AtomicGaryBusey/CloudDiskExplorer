#!/bin/bash
# Build tests/fixtures/apfs-encrypted.tar.xz and apfs-encrypted.json (tests/test_dmg.py). macOS only (hdiutil,
# diskutil; no administrator rights needed); from the repo root:  bash tests/fixtures/make-apfs-encrypted.sh
#   apfs-encrypted.sparseimage  a 1.2 GB APFS container (sparse: only what is written is stored; APFS allows a second
#                               volume only in a container that large) with two volumes:
#     PLAIN  not encrypted
#     ENC    encrypted by macOS (FileVault, software encryption: `diskutil apfs addVolume ... -stdinpassphrase`), with
#            the test-only password "cdexp-test-only" and the hint "test hint"
# The same small tree is copied into each through macOS. apfs-encrypted.json has the tree's SHA-256s, the password
# and the hint.
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
P=cdexp-test-only
W=$(mktemp -d); mkdir -p "$W/src/sub"
printf 'hello filevault\n' > "$W/src/hello.txt"
python3 -c "import random; random.seed(47); open('$W/src/random.bin','wb').write(random.randbytes(64*1024+3))"
printf 'nested\n' > "$W/src/sub/nested.txt"
printf 'emoji\n' > "$W/src/sub/rocket 🚀.txt"
cd "$W"
hdiutil create -quiet -size 1200m -type SPARSE -fs APFS -volname PLAIN -imagekey sparse-band-size=8 apfs-encrypted
attached=$(hdiutil attach -nobrowse apfs-encrypted.sparseimage)
container=$(echo "$attached" | awk '/EF57347C/{print $1}' | sed 's|/dev/||')
printf '%s' "$P" | diskutil apfs addVolume "$container" APFS ENC -stdinpassphrase -passphraseHint "test hint" >/dev/null
for name in PLAIN ENC; do
  cp -R "$W/src/" "/Volumes/$name/"
done
sync
hdiutil detach -quiet "$(echo "$attached" | awk 'NR==1{print $1}')"
python3 - "$W" "$P" > "$out/apfs-encrypted.json" <<'EOF'
import hashlib, json, os, sys
w, password = sys.argv[1:]
files = {}
for root, _, names in os.walk(f"{w}/src"):
    for name in names:
        path = os.path.join(root, name)
        files["/" + os.path.relpath(path, f"{w}/src")] = hashlib.sha256(open(path, "rb").read()).hexdigest()
print(json.dumps({"password": password, "hint": "test hint", "files": dict(sorted(files.items()))}, indent=2,
                 ensure_ascii=False))
EOF
COPYFILE_DISABLE=1 tar --no-xattrs -C "$W" -cf - apfs-encrypted.sparseimage | xz -9 -T0 > "$out/apfs-encrypted.tar.xz"
ls -la "$out/apfs-encrypted.tar.xz" "$out/apfs-encrypted.json"
