#!/bin/bash
# Build the UFS/FFS test fixtures (cdexp/ufs.py, read through dissect.ffs). Uses NetBSD's portable makefs, which
# Debian packages, to build a UFS image offline from a directory tree (no mount, no root). Run in a container:
#   docker run --rm -v "$PWD/tests/fixtures:/out" debian:12 bash /out/make-ufs.sh
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get -qq update >/dev/null 2>&1
apt-get -qq install -y makefs python3 gzip >/dev/null 2>&1
tree=$(mktemp -d)
mkdir -p "$tree/dir/sub"
printf 'hello ufs\n' > "$tree/hello.txt"
: > "$tree/empty"
python3 -c "open('$tree/big.bin','wb').write(bytes(range(256))*4096)"
printf 'nested\n' > "$tree/dir/nested.txt"
printf 'deep\n' > "$tree/dir/sub/deep.txt"
ln -s hello.txt "$tree/link"
makefs -t ffs -o version=1 /out/ufs1.img "$tree"
makefs -t ffs -o version=2 /out/ufs2.img "$tree"
# Several cylinder groups, with folders and inodes in each (the prefetch planner, planners.ufs_metadata): small
# blocks make small groups; the files' contents are short, so the images compress to little.
groups=$(mktemp -d)
python3 - "$groups" <<'PY'
import os, sys
for d in range(40):
    path = os.path.join(sys.argv[1], f"d{d:02}", "sub")
    os.makedirs(path)
    for f in range(30):
        with open(os.path.join(path if f % 2 else os.path.dirname(path), f"f{f:02}.txt"), "w") as out:
            out.write(f"folder {d} file {f}\n" * (1 + f * 40))
PY
makefs -t ffs -o version=1,bsize=4096,fsize=512 -s 24m /out/ufs1-groups.img "$groups"
makefs -t ffs -o version=2,bsize=4096,fsize=512 -s 24m /out/ufs2-groups.img "$groups"
gzip -9 -n -f /out/ufs1.img /out/ufs2.img /out/ufs1-groups.img /out/ufs2-groups.img
echo "built ufs1.img.gz, ufs2.img.gz, ufs1-groups.img.gz and ufs2-groups.img.gz"
