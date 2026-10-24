#!/bin/sh
# Makes tests/fixtures/qcow-sets.tar.gz: QEMU disk images (qcow2) made by qemu-img and qemu-io 7.2 in a Debian
# container, and qcow-sets.txt: the SHA-256 and size of each disk as `qemu-img convert -O raw` reads it.
#
#   v3.qcow2           version 3, 64 KiB clusters, written clusters and zero clusters (write -z)
#   v2.qcow2           version 2 (compat=0.10), 4 KiB clusters
#   packed.qcow2       zlib-compressed clusters (qemu-img convert -c), 2 MiB clusters
#   base.qcow2, child.qcow2, grandchild.qcow2    a backing chain: each child's unwritten clusters are its backing
#                      file's; grandchild zeroes clusters its backing files hold
#   onraw.qcow2        a qcow2 over a raw backing file (raw.img, its format named raw)
#   snap.qcow2         an internal snapshot taken, then the disk written again: the current state is read
#   zstd.qcow2         zstd-compressed clusters (refused by name)
#
#   docker run --rm -v "$PWD/tests/fixtures:/out" debian:bookworm sh /out/make-qcow.sh
set -eu
command -v qemu-img >/dev/null || {
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends qemu-utils >/dev/null; }
WORK=$(mktemp -d)
cd "$WORK"
mkdir sets

dd if=/dev/zero of=src.raw bs=1M count=0 seek=40 2>/dev/null
yes 'the first sectors of the disk' | head -c 90000 | dd of=src.raw conv=notrunc 2>/dev/null
yes 'across a cluster boundary' | head -c 300000 | dd of=src.raw bs=1 seek=4100000 conv=notrunc 2>/dev/null
head -c 20000 /dev/urandom | dd of=src.raw bs=1 seek=20000000 conv=notrunc 2>/dev/null
yes 'near the end' | head -c 5000 | dd of=src.raw bs=1 seek=41900000 conv=notrunc 2>/dev/null

cd sets
qemu-img convert -f raw -O qcow2 ../src.raw v3.qcow2
qemu-io -c "write -z 0 65536" -c "write -P 0x5a 8M 70000" v3.qcow2 >/dev/null
qemu-img convert -f raw -O qcow2 -o compat=0.10,cluster_size=4096 ../src.raw v2.qcow2
qemu-img convert -c -f raw -O qcow2 -o cluster_size=2M ../src.raw packed.qcow2
qemu-img convert -f raw -O qcow2 ../src.raw base.qcow2
qemu-img create -q -f qcow2 -b base.qcow2 -F qcow2 child.qcow2
qemu-io -c "write -P 0xab 1M 64k" -c "write -P 0xcd 4150000 100000" child.qcow2 >/dev/null
qemu-img create -q -f qcow2 -b child.qcow2 -F qcow2 grandchild.qcow2
qemu-io -c "write -P 0xef 1060000 10000" -c "write -z 0 131072" grandchild.qcow2 >/dev/null
cp ../src.raw raw.img
qemu-img create -q -f qcow2 -b raw.img -F raw onraw.qcow2
qemu-io -c "write -P 0x11 2M 4096" onraw.qcow2 >/dev/null
qemu-img convert -f raw -O qcow2 ../src.raw snap.qcow2
qemu-img snapshot -c before snap.qcow2
qemu-io -c "write -P 0x77 0 65536" snap.qcow2 >/dev/null
qemu-img convert -c -f raw -O qcow2 -o compression_type=zstd ../src.raw zstd.qcow2
cd ..

: > qcow-sets.txt
for d in v3 v2 packed base child grandchild onraw snap zstd; do
  qemu-img convert -O raw "sets/$d.qcow2" out.raw
  echo "$(sha256sum out.raw | cut -d' ' -f1) $(stat -c %s out.raw) $d.qcow2" >> qcow-sets.txt
  rm out.raw
done
tar -C sets -czf /out/qcow-sets.tar.gz .
cp qcow-sets.txt /out/qcow-sets.txt
cat qcow-sets.txt
ls -la sets
