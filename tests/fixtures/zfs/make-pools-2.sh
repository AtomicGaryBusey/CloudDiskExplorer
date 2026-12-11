#!/bin/bash
# Z-4 fixtures (2026-12-10), run as root in the cdexp-zfs VM (Ubuntu 24.04.5, zfsutils 2.2.2) after make-pools.sh,
# one phase at a time, each pool's disks copied out (dd | xz) before the next phase reuses them:
#   raidz:  tank4, RAID-Z1 over three disks (sdb, sdc, sdd)
#   mirror: tank3, a two-way mirror (sdc, sdd)
# /root/src is the set of files make-pools.sh wrote (seed 2026). Each pool's files are hashed, and zdb -C and
# zdb -dddd taken, before export; then each disk's SHA-256.
set -eux
phase=$1
test -f /root/src/pattern.bin
for p in tank1 tank2 tank3 tank4; do zpool export $p 2>/dev/null || true; done
mkdir -p /root/out2
case $phase in
  raidz)  pool=tank4; vdev="raidz1 /dev/sdb /dev/sdc /dev/sdd"; disks="sdb sdc sdd" ;;
  mirror) pool=tank3; vdev="mirror /dev/sdc /dev/sdd"; disks="sdc sdd" ;;
  *) echo "phase: raidz or mirror"; exit 2 ;;
esac
zpool create -f -o ashift=12 -O compression=lz4 -O atime=off $pool $vdev
mkdir -p /$pool/dir/sub
cp /root/src/* /$pool/
cp /root/src/hello.txt /$pool/dir/sub/deep.txt
sync
{ zpool get all $pool; zfs list -t all -r -o name,used,refer,compression,recordsize,copies $pool; zpool status $pool; } > /root/out2/$pool.props
(cd /$pool && find . -type f -exec sha256sum {} + | sort -k2) > /root/out2/$pool.sha256
zdb -C $pool > /root/out2/$pool.zdb-config
zdb -dddd $pool > /root/out2/$pool.zdb-objects 2>&1 || true
zpool export $pool
for d in $disks; do echo "$(sha256sum < /dev/$d | cut -d' ' -f1)  $pool-$d.img"; done > /root/out2/$pool.disks.sha256
