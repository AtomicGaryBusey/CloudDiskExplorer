#!/bin/bash
# qcow2 images with extended L2 entries (subclusters), for tests/test_qcow_subclusters.py, and what qemu-img reads of
# each (qcow-subclusters.txt: SHA-256, size, image). Needs qemu-img and qemu-io 5.2 or later.
#   bash tests/fixtures/make-qcow-subclusters.sh
set -euo pipefail
OUT=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
cd "$WORK"
io() { qemu-io -f qcow2 "$@" >/dev/null; }
new() { qemu-img create -q -f qcow2 -o extended_l2=on,cluster_size="$1" "${@:2}"; }

yes 'what lies below' | head -c 4000000 > base.raw || true
truncate -s 4M base.raw
qemu-img convert -f raw -O qcow2 base.raw base.qcow2

# alone: parts stored, parts zero, parts never written, in one cluster; a compressed cluster; the disk's last part
new 128k alone.qcow2 5000192
io -c "write -P 0x11 4k 4k" -c "write -P 0x12 20k 9k" -c "write -z 8k 4k" -c "write -P 0x13 200k 100k" \
   -c "write -c -P 0x14 1M 128k" -c "write -P 0x15 4999680 512" -c "write -z 256k 128k" alone.qcow2
# over a backing file, where a part never written is the backing file's
new 64k -b base.qcow2 -F qcow2 over.qcow2 6M
io -c "write -P 0x21 6k 2k" -c "write -z 10k 6k" -c "write -P 0x22 1000k 70k" -c "write -P 0x23 4190k 10k" \
   -c "discard 2M 64k" over.qcow2
# the smallest clusters it can have, over the last one
new 16k -b over.qcow2 -F qcow2 small.qcow2
io -c "write -P 0x31 7k 512" -c "write -z 1M 1k" small.qcow2

for image in alone over small; do
  qemu-img convert -O raw "$image.qcow2" out.raw
  echo "$(shasum -a 256 out.raw | cut -d' ' -f1) $(wc -c < out.raw | tr -d ' ') $image"
done > "$OUT/qcow-subclusters.txt"
tar --uid 0 --gid 0 --uname "" --gname "" -czf "$OUT/qcow-subclusters.tar.gz" base.qcow2 alone.qcow2 over.qcow2 small.qcow2
rm -r "$WORK"
