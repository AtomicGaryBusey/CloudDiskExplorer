#!/bin/bash
# Build tests/fixtures/mac-xattrs.tar.xz and mac-xattrs.json (tests/test_dmg.py). macOS only (hdiutil, xattr, ditto; no
# administrator rights needed); from the repo root:  bash tests/fixtures/make-mac-xattrs.sh
#   hfs.dmg, apfs.dmg   40 MB read-write DMGs (GPT), one HFS+ (journaled) and one APFS volume, the same tree copied
#                       into each through macOS (cp -Rp, which keeps extended attributes and resource forks):
#     /dl.txt             com.apple.quarantine and com.apple.metadata:kMDItemWhereFroms, as a browser download has
#     /forked.txt         a 5 KiB resource fork (written through ..namedfork/rsrc)
#     /big.txt            a 20,000-byte attribute (APFS: in its own data stream; HFS+: in attribute extents)
#     /dir                a directory with an attribute whose name holds an emoji
#     /link               a symlink with its own attribute (xattr -s)
#     /small.z, /large.z  compressed by macOS (ditto --hfsCompression): the first's data inside its decmpfs
#                         attribute, the second's in its resource fork; macOS lists neither
#     /collide.txt        two attributes whose names escape alike unless '\' is escaped too: "a/b" and a literal "a\x2fb"
#     /fake.txt           empty, not compressed, but with a com.apple.decmpfs attribute (inline data "hello") and a
#                         3,000-byte resource fork: macOS lists both and reads the file as empty
#     /refused.txt        the same with data in its data fork ("plain data"), which libfshfs refuses to read; macOS
#                         reads the data fork
#   and the root directory carries an attribute too. (Written in place, after the copy: cp would not keep these.)
#   hfs-fragmented.dmg  an 8 MB HFS+ volume (not journaled) filled with 8 KiB files, every other one then deleted, so
#                       that what is written next is scattered over the holes, past the eight extents a catalog record
#                       holds, into the extents overflow file:
#     /plain.bin          300 KiB of data and a 200 KiB resource fork (numbered lines), so scattered
#     /refused.bin        the same, with a com.apple.decmpfs attribute and not marked compressed: libfshfs refuses it,
#                         and cdexp reads both forks through the catalog and the extents overflow file itself
# mac-xattrs.json: for each image, every path's extended attributes as macOS lists them (`xattr -s`: name, size,
# SHA-256), and the SHA-256s of the compressed files' (and fake.txt's) data as macOS reads it. macOS may add attributes of its own while copying
# (com.apple.provenance); they are recorded like the others.
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
W=$(mktemp -d); mkdir -p "$W/src/dir"; cd "$W/src"
printf 'downloaded\n' > dl.txt
xattr -w com.apple.quarantine "0083;6712a3f0;Safari;8C1E2F4A-1111-2222-3333-444455556666" dl.txt
xattr -wx com.apple.metadata:kMDItemWhereFroms "$(printf '<?xml version="1.0"?><plist version="1.0"><array><string>https://example.com/dl.txt</string></array></plist>' \
  | plutil -convert binary1 -o - - | xxd -p | tr -d '\n')" dl.txt
printf 'data fork\n' > forked.txt
python3 -c "open('forked.txt/..namedfork/rsrc', 'wb').write(bytes(range(256)) * 20)"
printf 'big\n' > big.txt
xattr -w user.big "$(python3 -c 'print("x" * 20000, end="")')" big.txt
xattr -w "user.emoji-🚀" rocket dir
ln -s dl.txt link
xattr -s -w user.onlink "on the link" link
cd "$W"
python3 -c "open('small', 'w').write('compress me ' * 5000)"
python3 -c "import random; random.seed(5); w = 'alpha beta gamma delta epsilon zeta eta theta'.split(); open('large', 'w').write(' '.join(random.choice(w) for _ in range(60000)))"
for n in hfs apfs; do
  fs=$([ $n = hfs ] && echo HFS+J || echo APFS)
  hdiutil create -quiet -size 40m -fs "$fs" -volname "X$n" -layout GPTSPUD -type UDIF "$n"
  a=$(hdiutil attach -nobrowse "$n.dmg" 2>/dev/null)
  mnt=$(echo "$a" | awk -F'\t' '/\/Volumes\//{print $NF}' | sed 's/ *$//')
  dev=$(echo "$a" | head -1 | awk '{print $1}')
  [[ "$mnt" == /Volumes/X* ]] || { echo "not mounted: $a" >&2; exit 1; }
  cp -Rp src/ "$mnt/"
  xattr -w user.on-root "the root directory" "$mnt"
  for f in small large; do
    ditto --hfsCompression "$f" "$mnt/$f.z"
    ls -lO "$mnt/$f.z" | grep -q compressed || { echo "$f.z was not compressed" >&2; exit 1; }
  done
  : > "$mnt/collide.txt"; : > "$mnt/fake.txt"; printf 'plain data\n' > "$mnt/refused.txt"
  python3 - "$mnt" <<'EOF'
import ctypes, struct, sys
libc = ctypes.CDLL(None, use_errno=True)

def setx(path, name, value):
    if libc.setxattr(f"{sys.argv[1]}/{path}".encode(), name, value, len(value), 0, 0):
        raise SystemExit(f"setxattr {name!r} on {path}: errno {ctypes.get_errno()}")

setx("collide.txt", b"a/b", b"SLASH-VALUE-LONGER")
setx("collide.txt", b"a\\x2fb", b"BACKSLASH")
for name in ("fake.txt", "refused.txt"):
    setx(name, b"com.apple.decmpfs", b"fpmc" + struct.pack("<IQ", 3, 5) + b"\xffhello")
EOF
  for f in fake.txt refused.txt; do
    python3 -c "open('$mnt/$f/..namedfork/rsrc', 'wb').write(b'R' * 3000)"
    if ls -lO "$mnt/$f" | grep -q compressed; then echo "$f is marked compressed" >&2; exit 1; fi
  done
  python3 - "$mnt" > "$n.json" <<'EOF'
import hashlib, json, os, subprocess, sys
root = sys.argv[1]

def xattr(*args):
    return subprocess.run(["xattr", "-s", *args], capture_output=True, check=True).stdout

def listed(path):
    out = {}
    for name in xattr(path).decode().splitlines():
        value = bytes.fromhex(xattr("-px", name, path).decode().replace(" ", "").replace("\n", ""))
        out[name] = [len(value), hashlib.sha256(value).hexdigest()]
    return out

paths = {"/": listed(root)}
for top, dirs, files in os.walk(root):
    for name in dirs + files:
        path = os.path.join(top, name)
        rel = "/" + os.path.relpath(path, root)
        if not rel.startswith(("/.fseventsd", "/.Trashes", "/.Spotlight", "/.TemporaryItems", "/.HFS+", "/.journal")):
            paths[rel] = listed(path)
data = {f"/{f}": hashlib.sha256(open(os.path.join(root, f), "rb").read()).hexdigest() for f in ("small.z", "large.z", "fake.txt", "refused.txt")}
print(json.dumps({"xattrs": paths, "data": data}, ensure_ascii=False))
EOF
  hdiutil detach -quiet "$dev"
done
hdiutil create -quiet -size 8m -fs HFS+ -volname Xfrag -layout GPTSPUD -type UDIF hfs-fragmented
a=$(hdiutil attach -nobrowse hfs-fragmented.dmg 2>/dev/null)
mnt=$(echo "$a" | awk -F'\t' '/\/Volumes\//{print $NF}' | sed 's/ *$//')
dev=$(echo "$a" | head -1 | awk '{print $1}')
[[ "$mnt" == /Volumes/Xfrag* ]] || { echo "not mounted: $a" >&2; exit 1; }
mkdir "$mnt/fill"
i=0
while [ $i -lt 5000 ] && dd if=/dev/zero of="$mnt/fill/$i" bs=8192 count=1 2>/dev/null; do i=$((i + 1)); done
for ((j = 0; j < i; j += 2)); do rm "$mnt/fill/$j"; done
for f in plain refused; do
  # numbered lines: they compress well, and a block read out of order or from the wrong place cannot match
  python3 -c "open('$mnt/$f.bin', 'wb').write(b''.join(b'$f data %08d\\n' % n for n in range(16000))[:300 * 1024 + 5])"
  python3 -c "open('$mnt/$f.bin/..namedfork/rsrc', 'wb').write(b''.join(b'$f fork %08d\\n' % n for n in range(11000))[:200 * 1024 + 9])"
done
python3 - "$mnt/refused.bin" <<'EOF'
import ctypes, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
value = b"fpmc" + struct.pack("<IQ", 3, 5) + b"\xffhello"
if libc.setxattr(sys.argv[1].encode(), b"com.apple.decmpfs", value, len(value), 0, 0):
    raise SystemExit(f"setxattr: errno {ctypes.get_errno()}")
EOF
if ls -lO "$mnt/refused.bin" | grep -q compressed; then echo "refused.bin is marked compressed" >&2; exit 1; fi
python3 - "$mnt" > fragmented.json <<'EOF'
import hashlib, json, sys
root = sys.argv[1]
digest = lambda path: hashlib.sha256(open(f"{root}/{path}", "rb").read()).hexdigest()
print(json.dumps({f"/{f}": {"data": digest(f), "rsrc": digest(f"{f}/..namedfork/rsrc")} for f in ("plain.bin", "refused.bin")}))
EOF
hdiutil detach -quiet "$dev"
python3 - "$W" > "$out/mac-xattrs.json" <<'EOF'
import json, sys
w = sys.argv[1]
out = {n: json.load(open(f"{w}/{n}.json")) for n in ("hfs", "apfs")}
out["hfs-fragmented"] = json.load(open(f"{w}/fragmented.json"))
print(json.dumps(out, indent=1, ensure_ascii=False))
EOF
COPYFILE_DISABLE=1 tar --no-xattrs -C "$W" -cf - hfs.dmg apfs.dmg hfs-fragmented.dmg | xz -9 -T0 > "$out/mac-xattrs.tar.xz"
rm -rf "${W:?}"
ls -la "$out/mac-xattrs.tar.xz" "$out/mac-xattrs.json"
