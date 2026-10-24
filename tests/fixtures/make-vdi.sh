#!/bin/sh
# Makes tests/fixtures/vdi-sets.tar.gz: VirtualBox VDI images made by qemu-img 7.2 (qemu-utils) in a Debian
# container, a dynamic one written again with qemu-io (a zeroed and a patterned range) and a fixed one, and
# vdi-sets.txt: the SHA-256 and size of each disk as `qemu-img convert -O raw` reads it.
#
#   docker run --rm -v "$PWD/tests/fixtures:/out" debian:bookworm sh /out/make-vdi.sh
set -eu
command -v qemu-img >/dev/null || {
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends qemu-utils >/dev/null; }
cd "$(mktemp -d)"
dd if=/dev/zero of=src.raw bs=1M count=0 seek=24 2>/dev/null
yes "vdi data at the start" | head -c 90000 | dd of=src.raw conv=notrunc 2>/dev/null
yes "across a block boundary" | head -c 300000 | dd of=src.raw bs=1 seek=1000000 conv=notrunc 2>/dev/null
yes "near the end" | head -c 5000 | dd of=src.raw bs=1 seek=24000000 conv=notrunc 2>/dev/null
mkdir sets && cd sets
qemu-img convert -f raw -O vdi ../src.raw dynamic.vdi
qemu-img convert -f raw -O vdi -o static=on ../src.raw static.vdi
qemu-io -c "write -z 0 1M" -c "write -P 0x42 3M 4096" dynamic.vdi >/dev/null
: > ../vdi-sets.txt
for d in dynamic static; do
  qemu-img convert -O raw $d.vdi out.raw
  echo "$(sha256sum out.raw | cut -d' ' -f1) $(stat -c %s out.raw) $d.vdi" >> ../vdi-sets.txt
  rm out.raw
done
tar -czf /out/vdi-sets.tar.gz .
cp ../vdi-sets.txt /out/vdi-sets.txt
