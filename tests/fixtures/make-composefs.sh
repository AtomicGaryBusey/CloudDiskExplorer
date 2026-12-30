#!/bin/bash
# composefs.img.xz and composefs.json: an image of composefs, whose files are metadata only by design (the contents are in a
# store beside it), and what Linux shows of it, mounted as the EROFS that it is.
#   sudo ./make-composefs.sh MKCOMPOSEFS OUT      made on an Ubuntu 24.04 VM (kernel 7.0), composefs 1.0.8 built from its source
set -euo pipefail
tool=$1 out=$(realpath "$2") work=$(mktemp -d)
trap 'mountpoint -q "$work/mnt" && umount "$work/mnt"; rm -r "$work"' EXIT
mkdir -p "$work"/{tree/etc,tree/usr/lib,store,mnt}
python3 - "$work/tree" <<'P'
import os, sys
top = sys.argv[1]
def write(name, data):
    with open(f"{top}/{name}", "wb") as f:
        f.write(data)
write("etc/inline.conf", b"up to 64 bytes are in the image\n")
write("etc/large.conf", b"these are in the store\n" * 100)
write("usr/lib/library.so", b"\x7fELF" + b"not a real one\n" * 20_000)
write("usr/lib/twice.so", b"\x7fELF" + b"not a real one\n" * 20_000)
write("empty", b"")
write("zeros.bin", bytes(9000))
write("marked", b"a file of a container's upper layer, in an image of its own\n" * 5)
os.setxattr(f"{top}/marked", "trusted.overlay.metacopy", b"")
for folder, _, names in os.walk(top):
    for name in names:
        os.utime(f"{folder}/{name}", (1_700_000_000, 1_700_000_000))
P
find "$work/tree" -type d -exec touch -d @1700000000 {} +
"$tool" --digest-store="$work/store" "$work/tree" "$work/composefs.img"
mount -t erofs -o ro,loop "$work/composefs.img" "$work/mnt"
python3 - "$work/mnt" "$work/tree" > "$out/composefs.json" <<'P'
import hashlib, json, os, sys
top, tree = sys.argv[1:]
seen = {}
for folder, _, names in os.walk(top):
    for name in sorted(names):
        path = f"{folder}/{name}"
        if os.path.isfile(path) and not os.path.islink(path):
            data = open(path, "rb").read()
            inside = path[len(top):]
            own = os.path.join(tree, inside[1:])
            seen[inside] = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "zeros": not any(data),
                            "xattrs": {n: os.getxattr(path, n).hex() for n in os.listxattr(path)},
                            "sha256 of its contents": hashlib.sha256(open(own, "rb").read()).hexdigest() if os.path.isfile(own) else None}
json.dump(seen, sys.stdout, indent=1, sort_keys=True)
P
xz -9e -c "$work/composefs.img" > "$out/composefs.img.xz"
