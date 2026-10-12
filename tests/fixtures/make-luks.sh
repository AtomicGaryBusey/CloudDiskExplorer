#!/bin/bash
# Build tests/fixtures/luks2.img.gz: a LUKS2 volume (passphrase "azvhd-test-passphrase") holding a
# small ext4 filesystem with known files. Needs Docker with dm-crypt; run from the repo root:
#   docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-luks.sh
set -euo pipefail
apt-get update -qq && apt-get install -y -qq cryptsetup e2fsprogs >/dev/null
W=$(mktemp -d); cd $W
mkdir -p tree/sub
printf 'azvhd luks known content\n' > tree/luks-known.txt
head -c 300000 /dev/urandom > tree/sub/random.bin
truncate -s 6M luks.img
echo -n "azvhd-test-passphrase" | cryptsetup luksFormat -q --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 \
    --luks2-metadata-size 16k --luks2-keyslots-size 256k --offset 2048 luks.img -
NAME=azvhd-$$-$RANDOM
LOOP=$(losetup -f --show luks.img)
echo -n "azvhd-test-passphrase" | cryptsetup open "$LOOP" "$NAME" -
mkfs.ext4 -q -b 1024 -L luks-ext4 -d tree "/dev/mapper/$NAME"
sync; cryptsetup close "$NAME"; losetup -d "$LOOP"
(cd tree && sha256sum luks-known.txt sub/random.bin) > /out/luks2.sha256
gzip -9 -c luks.img > /out/luks2.img.gz
ls -l /out/luks2*
