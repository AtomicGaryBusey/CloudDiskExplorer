#!/bin/sh
# Makes tests/fixtures/qcow-luks.qcow2.gz: a LUKS-encrypted qcow2 image qemu-img 7.2 made (encrypt.format=luks, its
# defaults: LUKS1, aes-256-xts-plain64) of a disk of text, a pattern, random bytes and clusters never written, and
# qcow-luks.json: its test password (made here; not a secret) and the SHA-256 and size of the disk as `qemu-img
# convert -O raw` decrypts it.
#
#   docker run --rm -v "$PWD/tests/fixtures:/out" debian:bookworm sh /out/make-qcow-luks.sh
set -eu
command -v qemu-img >/dev/null || {
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends qemu-utils >/dev/null; }
PASSWORD=cdexp-test-qcow-luks
WORK=$(mktemp -d)
cd "$WORK"
SECRET="--object secret,id=sec0,data=$PASSWORD"
OPTS="driver=qcow2,file.filename=luks.qcow2,encrypt.key-secret=sec0"
# The disk, plain first: text at the start, a qemu-io pattern at 1 MiB, random bytes at 2 MiB, the rest never written;
# then converted into a LUKS-encrypted qcow2 (unwritten clusters stay unallocated), and decrypted back by qemu-img
qemu-img create -q -f raw plain.raw 4M
yes 'the first sectors of the encrypted disk' | head -c 90000 | dd of=plain.raw conv=notrunc 2>/dev/null
qemu-io -f raw -c "write -P 0x5a 1M 70000" plain.raw >/dev/null
head -c 70000 /dev/urandom | dd of=plain.raw bs=1 seek=2097152 conv=notrunc 2>/dev/null
qemu-img convert -q $SECRET -f raw -O qcow2 -o encrypt.format=luks,encrypt.key-secret=sec0,cluster_size=65536 \
  plain.raw luks.qcow2
qemu-img convert -q $SECRET --image-opts "$OPTS" -O raw back.raw
cmp plain.raw back.raw
SHA=$(sha256sum back.raw | cut -d' ' -f1)
gzip -9 -c luks.qcow2 > /out/qcow-luks.qcow2.gz
printf '{"password": "%s", "sha256": "%s", "size": %s}\n' "$PASSWORD" "$SHA" "$(stat -c %s back.raw)" > /out/qcow-luks.json
qemu-img info luks.qcow2 | grep -i "encrypt\|format\|cluster" | head -5
cat /out/qcow-luks.json
