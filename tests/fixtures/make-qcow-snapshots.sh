#!/bin/bash
# qcow2 images with internal snapshots, for tests/test_qcow_snapshots.py, and what qemu-img reads of each snapshot
# (qcow-snapshots.txt: SHA-256, size, image, snapshot ID; "-" for the current state). Needs qemu-img and qemu-io.
#   bash tests/fixtures/make-qcow-snapshots.sh
set -euo pipefail
OUT=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
cd "$WORK"
io() { qemu-io -f qcow2 "$@" >/dev/null; }

# three snapshots, two of one name, the disk made larger after the first; compressed clusters below them
yes 'the disk as it was first' | head -c 3000000 > src.raw || true
truncate -s 8M src.raw
qemu-img convert -c -f raw -O qcow2 src.raw many.qcow2
qemu-img snapshot -c first many.qcow2
qemu-img resize -q many.qcow2 12M
io -c "write -P 0x21 0 65536" -c "write -P 0x22 9M 100000" many.qcow2
qemu-img snapshot -c later many.qcow2
io -c "write -P 0x31 0 65536" -c "write -z 1M 1M" many.qcow2
qemu-img snapshot -c later many.qcow2
io -c "write -P 0x41 0 65536" many.qcow2

# over a backing file, and version 2 with small clusters
qemu-img create -q -f qcow2 -b many.qcow2 -F qcow2 over.qcow2
io -c "write -P 0x51 128k 64k" over.qcow2
qemu-img snapshot -c one over.qcow2
io -c "write -P 0x52 128k 64k" over.qcow2
qemu-img convert -f raw -O qcow2 -o compat=0.10,cluster_size=4096 src.raw old.qcow2
qemu-img snapshot -c one old.qcow2
io -c "write -P 0x61 0 1M" old.qcow2

read_as() {  # image, snapshot ID or -: a copy taken back to it (convert -l gives the disk its size of today)
  cp "$1.qcow2" copy.qcow2
  [ "$2" = - ] || qemu-img snapshot -a "$2" copy.qcow2
  qemu-img convert -O raw copy.qcow2 out.raw
  echo "$(shasum -a 256 out.raw | cut -d' ' -f1) $(wc -c < out.raw | tr -d ' ') $1 $2"
}
{ for s in 1 2 3 -; do read_as many $s; done
  for s in 1 -; do read_as over $s; read_as old $s; done; } > "$OUT/qcow-snapshots.txt"
tar --uid 0 --gid 0 --uname "" --gname "" -czf "$OUT/qcow-snapshots.tar.gz" many.qcow2 over.qcow2 old.qcow2
rm -r "$WORK"
