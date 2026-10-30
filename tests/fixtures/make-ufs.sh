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
gzip -9 -n -f /out/ufs1.img /out/ufs2.img
echo "built ufs1.img.gz and ufs2.img.gz"
