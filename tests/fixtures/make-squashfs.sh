#!/bin/bash
# Build the SquashFS test fixtures (cdexp/squashfs.py, read through dissect.squashfs). Needs squashfs-tools
# (mksquashfs); runs on Linux or macOS. One tree, five compressors (gzip, xz, zstd, lz4, lzo; the last three added
# 2026-12-03 with mksquashfs 4.7.5), timestamps pinned so the
# images are reproducible. Produces squashfs-<comp>.img.gz beside this script, and squashfs-files.txt.
set -euo pipefail
cd "$(dirname "$0")"
WHEN=1700000000          # fixed mtime for every inode, so the images are byte-reproducible
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tree="$work/tree"
mkdir -p "$tree/dir/sub"
printf 'hello squashfs\n' > "$tree/hello.txt"
: > "$tree/empty"
# 1 MiB of deterministic bytes (many 128 KiB blocks)
python3 -c "import sys; sys.stdout.buffer.write(bytes(range(256))*4096)" > "$tree/big.bin"
printf 'nested\n' > "$tree/dir/nested.txt"
printf 'deep\n' > "$tree/dir/sub/deep.txt"
ln -s hello.txt "$tree/link"

for comp in ${COMPRESSORS:-gzip xz zstd lz4 lzo}; do
    img="$work/squashfs-$comp.img"
    mksquashfs "$tree" "$img" -comp "$comp" -noappend -no-progress -all-root -no-xattrs \
        -mkfs-time "$WHEN" -all-time "$WHEN" >/dev/null
    gzip -9 -n -c "$img" > "squashfs-$comp.img.gz"
    echo "built squashfs-$comp.img.gz ($(wc -c < "$img") bytes uncompressed)"
done

# Data blocks of 4 KiB, smaller than a metadata block (8 KiB), and enough files to fill one: added 2026-12-23, made with
# mksquashfs 4.6.1.
many="$work/many/dir"
mkdir -p "$many"
for i in $(seq -w 0 249); do echo "file $i" > "$many/f$i.txt"; done
for comp in zstd lz4; do
    mksquashfs "$work/many" "$work/4k.img" -comp "$comp" -b 4096 -noappend -no-progress -all-root -no-xattrs \
        -mkfs-time "$WHEN" -all-time "$WHEN" >/dev/null
    gzip -9 -n -c "$work/4k.img" > "squashfs-4k-$comp.img.gz"
done

{
    echo "# SquashFS fixture contents (tests/fixtures/make-squashfs.sh). path | size | sha256(contents)"
    cd "$tree"
    for f in hello.txt empty big.bin dir/nested.txt dir/sub/deep.txt; do
        printf '/%s | %s | %s\n' "$f" "$(wc -c < "$f" | tr -d ' ')" "$(shasum -a 256 "$f" | cut -d' ' -f1)"
    done
    printf '/link -> %s (symlink)\n' "$(readlink hello.txt 2>/dev/null || echo hello.txt)"
} > squashfs-files.txt
echo "wrote squashfs-files.txt"
