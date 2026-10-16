#!/bin/bash
# Build tests/fixtures/xfs-dirblocks.img.gz: XFS with 16 KiB directory blocks on 4 KiB file system blocks
# (mkfs.xfs -n size=16384, as Amazon Linux 2023 is made), and xfs-dirblocks.json, the names in each directory.
# dissect.xfs read such directories in 4 KiB steps and listed a one-block directory as empty (cdexp/xfsfix.py).
# Needs Docker; run from the repo root:
#   docker run --rm -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-xfs-dirblocks.sh
set -euo pipefail
apt-get update -qq && apt-get install -y -qq xfsprogs python3 >/dev/null
W=$(mktemp -d); cd $W
python3 - <<'PY'
import json, os
tree = {"one-block": 150, "multi-block": 3000, "short": 3}   # one 16 KiB block; several blocks; in the inode
lines, manifest = ["/dev/null", "0 0", "d--755 0 0"], {}
os.makedirs("files")
for directory, count in tree.items():
    lines.append(f" {directory} d--755 0 0")
    names = [f"{directory}-entry-{i:05d}.conf" for i in range(count)]
    for name in names:
        path = os.path.abspath(f"files/{name}")
        with open(path, "w") as f:
            f.write(f"{directory}/{name}\n")
        lines.append(f"  {name} ---644 0 0 {path}")
    lines.append(" $")
    manifest[f"/{directory}"] = names
lines.append("$")
open("proto.txt", "w").write("\n".join(lines) + "\n")
json.dump(manifest, open("/out/xfs-dirblocks.json", "w"), indent=1)
PY
truncate -s 512M xfs.img
mkfs.xfs -q -f -L dirblocks -b size=4096 -n size=16384 -p proto.txt xfs.img
xfs_db -r -c "sb 0" -c "p blocksize dirblklog" xfs.img
gzip -9 -c xfs.img > /out/xfs-dirblocks.img.gz
ls -l /out/xfs-dirblocks.img.gz
