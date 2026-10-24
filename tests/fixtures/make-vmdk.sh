#!/bin/sh
# Makes tests/fixtures/vmdk-sets.tar.gz: VMDK disks whose descriptor and extents are separate files, and snapshot
# chains, made by qemu-img and qemu-io 7.2 (qemu-utils) in a Debian container, and vmdk-sets.txt: the SHA-256 of
# each disk's contents as `qemu-img convert -O raw` reads them.
#
#   flat.vmdk + flat-flat.vmdk                     monolithicFlat: a descriptor and one raw extent
#   split.vmdk + split-s001 ... -s003.vmdk         twoGbMaxExtentSparse: a 4.2 GiB disk in three sparse extents
#   base.vmdk, child.vmdk, grandchild.vmdk         monolithicSparse snapshots: each child's unwritten grains are
#                                                  its parent's (parentFileNameHint, parentCID)
#
#   docker run --rm -v "$PWD/tests/fixtures:/out" debian:bookworm sh /out/make-vmdk.sh
set -eu
command -v qemu-img >/dev/null || {
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends qemu-utils >/dev/null; }
WORK=$(mktemp -d)
cd "$WORK"
mkdir sets

# 48 MiB with data at the start, across a grain boundary, and near the end
dd if=/dev/zero of=small.raw bs=1M count=0 seek=48 2>/dev/null
yes 'the first sectors of the small disk' | head -c 70000 | dd of=small.raw conv=notrunc 2>/dev/null
yes 'across a 64 KiB grain boundary' | head -c 200000 | dd of=small.raw bs=1 seek=3000000 conv=notrunc 2>/dev/null
yes 'near the end' | head -c 5000 | dd of=small.raw bs=1 seek=50000000 conv=notrunc 2>/dev/null

# 4.2 GiB, data in each 2 GiB extent
dd if=/dev/zero of=big.raw bs=1M count=0 seek=4300 2>/dev/null
for at in 0 2147480000 4400000000; do
  yes "data at byte $at" | head -c 100000 | dd of=big.raw bs=1 seek=$at conv=notrunc 2>/dev/null
done

cd sets
qemu-img convert -f raw -O vmdk -o subformat=monolithicFlat ../small.raw flat.vmdk
qemu-img convert -f raw -O vmdk -o subformat=twoGbMaxExtentSparse ../big.raw split.vmdk
qemu-img convert -f raw -O vmdk -o subformat=monolithicSparse ../small.raw base.vmdk
qemu-img create -q -f vmdk -b base.vmdk -F vmdk child.vmdk
qemu-io -c "write -P 0xab 1M 64k" -c "write -P 0xcd 3100000 100000" child.vmdk >/dev/null
qemu-img create -q -f vmdk -b child.vmdk -F vmdk grandchild.vmdk
qemu-io -c "write -P 0xef 1060000 10000" -c "write -z 0 4096" grandchild.vmdk >/dev/null
cd ..

: > vmdk-sets.txt
for d in flat split base child grandchild; do
  qemu-img convert -O raw "sets/$d.vmdk" out.raw
  echo "$(sha256sum out.raw | cut -d' ' -f1) $(stat -c %s out.raw) $d.vmdk" >> vmdk-sets.txt
  rm out.raw
done
tar -C sets -czf /out/vmdk-sets.tar.gz .
cp vmdk-sets.txt /out/vmdk-sets.txt
cat vmdk-sets.txt
ls -la sets
