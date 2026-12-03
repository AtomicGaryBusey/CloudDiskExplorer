#!/bin/bash
# Build the Btrfs test fixture (cdexp/btrfs.py, read through dissect.btrfs). Needs Linux with btrfs-progs; run in a
# Debian container, e.g.:
#   docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:12 bash /out/make-btrfs.sh
# mkfs.btrfs --rootdir populates the image offline (no mount, no kernel btrfs). btrfs-progs 6.14 (Debian 13) also
# compresses the files it copies (--compress), so the compressed fixtures are built here too: debian:trixie, e.g.
#   docker run --rm -v "$PWD/tests/fixtures:/out" debian:trixie bash /out/make-btrfs.sh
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
# The same tree with every file compressed, one image per algorithm: big.bin in compressed extents of up to
# 128 KiB, repeat.txt inline and compressed in its metadata leaf.
python3 -c "open('$tree/repeat.txt','w').write('the quick brown fox jumps over the lazy dog\\n' * 60)"
for algo in zlib lzo zstd; do
    mkfs.btrfs -f --rootdir "$tree" --compress "$algo" "$img" >/dev/null
    gzip -9 -n -c "$img" > "/out/btrfs-$algo.img.gz"
done
# Subvolumes (mkfs.btrfs --subvol, offline too): /home a read-write one, /archive a read-only one, as a snapshot is.
# Each numbers its own inodes, so its root is inode 256 like the top level's.
sv=$(mktemp -d)
printf 'top\n' > "$sv/top.txt"
mkdir -p "$sv/home/docs" "$sv/archive"
printf 'in home\n' > "$sv/home/a.txt"
printf 'home doc\n' > "$sv/home/docs/b.txt"
printf 'archived\n' > "$sv/archive/old.txt"
mkfs.btrfs -f --rootdir "$sv" --subvol rw:home --subvol ro:archive "$img" >/dev/null
gzip -9 -n -c "$img" > /out/btrfs-subvols.img.gz
# As openSUSE's snapper lays a disk out: the default subvolume is @ (not the top level, 5), and an earlier state
# of it is a read-only snapshot under .snapshots, which no folder of @ leads to.
sn=$(mktemp -d)
mkdir -p "$sn/@/etc" "$sn/.snapshots/1/snapshot/etc"
printf 'now\n' > "$sn/@/etc/hostname"
printf 'before\n' > "$sn/.snapshots/1/snapshot/etc/hostname"
printf 'top level\n' > "$sn/top.txt"
# a folder of @ named as cdexp names a subvolume no folder leads to: it must not merge with the real one
mkdir -p "$sn/@/(subvolume 5)"
printf 'planted\n' > "$sn/@/(subvolume 5)/planted.txt"
mkfs.btrfs -f --rootdir "$sn" --subvol default:@ --subvol ro:.snapshots/1/snapshot "$img" >/dev/null
gzip -9 -n -c "$img" > /out/btrfs-snapper.img.gz
echo "built btrfs-plain.img.gz, btrfs-zlib.img.gz, btrfs-lzo.img.gz, btrfs-zstd.img.gz, btrfs-subvols.img.gz and btrfs-snapper.img.gz"
