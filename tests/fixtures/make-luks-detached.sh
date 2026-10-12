#!/bin/bash
# Build tests/fixtures/luks-detached.img.gz: an MBR disk whose partition 1 (FAT) holds /luks/header.img,
# the detached LUKS2 header of partition 2 (passphrase "azvhd-test-passphrase"; an ext4 filesystem with
# luks-known.txt inside). Partition 2 has no LUKS header of its own, as on Azure Disk Encryption's Linux
# OS disks, so it can only be opened with `unlock --header 0:/luks/header.img`.
# Needs Docker with dm-crypt; run from the repo root:
#   docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-luks-detached.sh
set -euo pipefail
apt-get update -qq && apt-get install -y -qq cryptsetup e2fsprogs dosfstools mtools fdisk >/dev/null
W=$(mktemp -d); cd $W
mkdir -p tree
printf 'detached header known content\n' > tree/luks-known.txt
truncate -s 12M disk.img
printf 'label: dos\nstart=2048, size=4096, type=c\nstart=6144, size=16384, type=83\n' | sfdisk -q disk.img
truncate -s 8M data.img
truncate -s 1M header.img
echo -n "azvhd-test-passphrase" | cryptsetup luksFormat -q --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 \
    --sector-size 512 --luks2-metadata-size 16k --luks2-keyslots-size 256k --header header.img data.img -
NAME=azvhd-$$-$RANDOM
LOOP=$(losetup -f --show data.img)
echo -n "azvhd-test-passphrase" | cryptsetup open --header header.img "$LOOP" "$NAME" -
mkfs.ext4 -q -b 1024 -L detached -d tree "/dev/mapper/$NAME"
sync; cryptsetup close "$NAME"; losetup -d "$LOOP"
truncate -s 2M fat.img
mkfs.fat -n BOOT fat.img >/dev/null
mmd -i fat.img ::/luks
mcopy -i fat.img header.img ::/luks/header.img
dd if=fat.img of=disk.img bs=512 seek=2048 conv=notrunc status=none
dd if=data.img of=disk.img bs=512 seek=6144 conv=notrunc status=none
gzip -9 -c disk.img > /out/luks-detached.img.gz
ls -l /out/luks-detached.img.gz
