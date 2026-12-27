#!/bin/bash
# qcow2 images whose data is in an external file, for tests/test_qcow_datafile.py, and what qemu-img reads of each
# (qcow-datafile.txt: SHA-256, size, image). Needs qemu-img and qemu-io.
#   bash tests/fixtures/make-qcow-datafile.sh
set -euo pipefail
OUT=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
cd "$WORK"
io() { qemu-io -f qcow2 "$@" >/dev/null; }

yes 'what lies below' | head -c 1500000 > below.raw || true
truncate -s 2M below.raw
qemu-img convert -f raw -O qcow2 below.raw below.qcow2

# the disk's first cluster at byte 0 of the data file; one written, one zeros, the others never written
qemu-img create -q -f qcow2 -o data_file=plain.data plain.qcow2 2M
io -c "write -P 0x11 0 64k" -c "write -P 0x12 200k 5k" -c "write -z 256k 64k" plain.qcow2
# the data file is the disk itself, byte for byte
qemu-img create -q -f qcow2 -o data_file=raw.data,data_file_raw=on raw.qcow2 2M
io -c "write -P 0x21 0 64k" -c "write -P 0x22 1M 100k" raw.qcow2
# over a backing file, written out of order so that a cluster is not at its own place, with subclusters
qemu-img create -q -f qcow2 -b below.qcow2 -F qcow2 -o data_file=over.data,extended_l2=on over.qcow2
io -c "write -P 0x31 4k 2k" -c "write -P 0x32 1M 64k" -c "write -z 70k 6k" over.qcow2
# and one over that
qemu-img create -q -f qcow2 -b over.qcow2 -F qcow2 child.qcow2
io -c "write -P 0x41 30k 9k" child.qcow2

for image in plain raw over child; do
  qemu-img convert -O raw "$image.qcow2" out.raw
  echo "$(shasum -a 256 out.raw | cut -d' ' -f1) $(wc -c < out.raw | tr -d ' ') $image"
done > "$OUT/qcow-datafile.txt"
tar --uid 0 --gid 0 --uname "" --gname "" -czf "$OUT/qcow-datafile.tar.gz" \
  below.qcow2 plain.qcow2 plain.data raw.qcow2 raw.data over.qcow2 over.data child.qcow2
rm -r "$WORK"
