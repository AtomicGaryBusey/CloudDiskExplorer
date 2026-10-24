#!/bin/sh
# Makes tests/fixtures/qcow1-sets.tar.gz: QEMU's first qcow format (version 1) as qemu-img 7.2 still writes it: plain,
# with compressed clusters (qemu-io write -c), and a child over a backing file (both version 1, the child written with qemu-io); and
# qcow1-sets.txt: the SHA-256 and size of each disk as `qemu-img convert -O raw` reads it.
#
#   docker run --rm -v "$PWD/tests/fixtures:/out" debian:bookworm sh /out/make-qcow1.sh
set -eu
command -v qemu-img >/dev/null || {
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends qemu-utils >/dev/null; }
WORK=$(mktemp -d)
cd "$WORK"
mkdir sets
qemu-img create -q -f raw src.raw 6M
yes 'the first sectors of a qcow version 1 disk' | head -c 90000 | dd of=src.raw conv=notrunc 2>/dev/null
head -c 70000 /dev/urandom | dd of=src.raw bs=1 seek=2097152 conv=notrunc 2>/dev/null
yes 'near the end' | head -c 5000 | dd of=src.raw bs=1 seek=6000000 conv=notrunc 2>/dev/null
cd sets
qemu-img convert -q -f raw -O qcow ../src.raw plain.qcow
# Compressed clusters: qemu-io's compressed writes (whole 4 KiB clusters; qemu-img convert -c fails for this format),
# with one plain write beside them
qemu-img create -q -f qcow packed.qcow 6M
qemu-io -f qcow -c "write -c -P 0x41 0 4096" -c "write -c -P 0x42 8192 4096" -c "write -c -P 0x43 1M 4096" \
  -c "write -P 0x44 2M 10000" packed.qcow >/dev/null
qemu-img convert -q -f raw -O qcow ../src.raw base.qcow
qemu-img create -q -f qcow -b base.qcow -F qcow child.qcow
qemu-io -f qcow -c "write -P 0xab 1M 64k" -c "write -P 0xcd 2100000 100000" child.qcow >/dev/null
for f in plain packed base child; do
  qemu-img convert -q -f qcow -O raw $f.qcow ../$f.raw
  echo "$(sha256sum ../$f.raw | cut -d' ' -f1) $(stat -c %s ../$f.raw) $f.qcow"
done > /out/qcow1-sets.txt
tar -czf /out/qcow1-sets.tar.gz plain.qcow packed.qcow base.qcow child.qcow
qemu-img info packed.qcow | head -3
cat /out/qcow1-sets.txt
