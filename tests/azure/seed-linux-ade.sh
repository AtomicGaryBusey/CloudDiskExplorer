#!/bin/bash
# Prepare an Ubuntu VM for Azure Disk Encryption tests (run as root via `az vm run-command invoke`):
# format the data disk (LUN 0) as ext4, mount it by UUID as ADE requires, and seed known
# artifacts on both the OS volume and the data volume. Then run seed-linux.sh for the OS volume.
set -e
DEV=/dev/disk/azure/scsi1/lun0
if ! blkid "${DEV}-part1" >/dev/null 2>&1; then
  parted -s "$DEV" mklabel gpt mkpart data ext4 1MiB 100%
  partprobe "$DEV"; sleep 2
  mkfs.ext4 -q -L azvhd-data "${DEV}-part1"
fi
UUID=$(blkid -s UUID -o value "${DEV}-part1")
mkdir -p /data
grep -q "$UUID" /etc/fstab || echo "UUID=$UUID /data ext4 defaults,nofail 0 2" >> /etc/fstab
mount -a
D=/data/evidence-data
mkdir -p $D
echo "azvhd data volume content" > $D/data-known.txt
head -c 20971520 /dev/urandom > $D/random-20M.bin
(cd $D && sha256sum data-known.txt random-20M.bin > SHA256SUMS)
sync
echo "data disk ready: UUID=$UUID"
