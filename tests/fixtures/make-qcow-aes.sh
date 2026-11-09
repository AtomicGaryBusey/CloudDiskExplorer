#!/bin/sh
# Makes tests/fixtures/qcow-aes.tar.gz (research backlog V-3): a qcow2 image and a qcow version 1 image in qcow's old
# AES encryption (encrypt.format=aes: deprecated by QEMU, still written by qemu-img 7.2), each of the same disk of
# text, a pattern, random bytes and clusters never written, plus qcow-aes.json: their test password (made here; not
# a secret, and longer than the 16 bytes the format keeps) and the SHA-256 and size of the disk as `qemu-img convert
# -O raw` decrypts each image.
#
#   docker run --rm -v "$PWD/tests/fixtures:/out" debian:bookworm sh /out/make-qcow-aes.sh
set -eu
command -v qemu-img >/dev/null || {
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends qemu-utils >/dev/null; }
qemu-img --version | head -1
PASSWORD=cdexp-test-qcow-old-aes
WORK=$(mktemp -d)
cd "$WORK"
SECRET="--object secret,id=sec0,data=$PASSWORD"
# The disk, plain first: text at the start, a qemu-io pattern at 1 MiB, random bytes at 2 MiB (not on a sector
# boundary), the rest never written
qemu-img create -q -f raw plain.raw 4M
yes 'the first sectors of the old AES disk' | head -c 90000 | dd of=plain.raw conv=notrunc 2>/dev/null
qemu-io -f raw -c "write -P 0x5a 1M 70000" plain.raw >/dev/null
head -c 70000 /dev/urandom | dd of=plain.raw bs=1 seek=2097300 conv=notrunc 2>/dev/null
qemu-img convert -q $SECRET -f raw -O qcow2 -o encrypt.format=aes,encrypt.key-secret=sec0 plain.raw aes.qcow2
qemu-img convert -q $SECRET -f raw -O qcow -o encrypt.format=aes,encrypt.key-secret=sec0 plain.raw aes-v1.qcow
for image in aes.qcow2:qcow2 aes-v1.qcow:qcow; do
  file=${image%%:*}; driver=${image##*:}
  qemu-img convert -q $SECRET --image-opts "driver=$driver,file.filename=$file,encrypt.key-secret=sec0" -O raw back.raw
  cmp plain.raw back.raw
  qemu-img info "$file" | grep -i "format\|encrypt\|cluster" | head -4
done
SHA=$(sha256sum back.raw | cut -d' ' -f1)
tar -czf /out/qcow-aes.tar.gz aes.qcow2 aes-v1.qcow
printf '{"password": "%s", "sha256": "%s", "size": %s}\n' "$PASSWORD" "$SHA" "$(stat -c %s back.raw)" > /out/qcow-aes.json
cat /out/qcow-aes.json
