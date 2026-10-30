#!/bin/bash
# Build the Btrfs test fixture (cdexp/btrfs.py, read through dissect.btrfs). Needs Linux with btrfs-progs; run in a
# Debian container, e.g.:
#   docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:12 bash /out/make-btrfs.sh
# mkfs.btrfs --rootdir populates the image offline (no mount, no kernel btrfs), so it is a single, uncompressed
# default subvolume. Compressed extents and extra subvolumes/snapshots need a mounted btrfs (a btrfs-capable kernel,
# e.g. the QEMU route make-erofs.sh uses) and are a follow-up.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get -qq update >/dev/null 2>&1
apt-get -qq install -y btrfs-progs python3 gzip >/dev/null 2>&1
tree=$(mktemp -d); img=$(mktemp)
mkdir -p "$tree/dir/sub"
printf 'hello btrfs\n' > "$tree/hello.txt"
: > "$tree/empty"
python3 -c "open('$tree/big.bin','wb').write(bytes(range(256))*4096)"
printf 'nested\n' > "$tree/dir/nested.txt"
printf 'deep\n' > "$tree/dir/sub/deep.txt"
ln -s hello.txt "$tree/link"
mkfs.btrfs -f --rootdir "$tree" "$img" >/dev/null
gzip -9 -n -c "$img" > /out/btrfs-plain.img.gz
echo "built btrfs-plain.img.gz"
