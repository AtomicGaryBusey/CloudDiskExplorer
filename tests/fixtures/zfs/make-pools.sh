#!/bin/sh
# Single-disk ZFS pools with known files for cdexp's ZFS reader (research backlog Z-0), made 2026-12-06 on Ubuntu
# 24.04.5 ARM64 with zfsutils-linux 2.2.2 in a Parallels VM (the owner's choice: a Linux VM in Parallels, no cloud
# cost). sdb: tank1; sdc: tank2. Run as root. Writes /root/out/*.manifest.
set -eux
python3 - <<'PY'
import random, os
random.seed(2026)
os.makedirs("/root/src", exist_ok=True)
open("/root/src/hello.txt", "w").write("Hello from a ZFS dataset.\n")                       # tiny: embedded data
open("/root/src/text.txt", "w").write("".join(f"line {i}: the quick brown fox\n" for i in range(20000)))
open("/root/src/random.bin", "wb").write(random.randbytes(300_000))
open("/root/src/pattern.bin", "wb").write(bytes(range(256)) * 12_000)                          # 3 MB, indirect blocks
PY
zpool create -f -o ashift=12 -O compression=off -O atime=off tank1 /dev/sdb
for ds in plain:off lz4:lz4 zstd:zstd gzip:gzip-6; do
  name=${ds%%:*}; comp=${ds#*:}
  zfs create -o compression=$comp tank1/$name
  mkdir -p /tank1/$name/dir/sub
  cp /root/src/* /tank1/$name/
  cp /root/src/hello.txt /tank1/$name/dir/sub/deep.txt
  ln -s ../text.txt /tank1/$name/dir/link-to-text
done
sync
zfs snapshot tank1/lz4@snap1
echo "changed after snap1" >> /tank1/lz4/text.txt
rm /tank1/lz4/random.bin
sync
zpool create -f -o ashift=9 -O compression=lz4 -O recordsize=16K -O copies=2 tank2 /dev/sdc
cp /root/src/* /tank2/
printf 'cdexp-zfs-test\n' | zfs create -o encryption=aes-256-gcm -o keyformat=passphrase -o keylocation=prompt tank2/enc
cp /root/src/hello.txt /root/src/text.txt /tank2/enc/
sync
mkdir -p /root/out
for p in tank1 tank2; do
  { zpool get all $p; zfs list -t all -r -o name,used,refer,compression,recordsize,copies,encryption $p; } > /root/out/$p.props
  (cd /$p && find . -type f -exec sha256sum {} + | sort -k2) > /root/out/$p.sha256 || true
  zdb -C $p > /root/out/$p.zdb-config
  zdb -dddd $p > /root/out/$p.zdb-objects 2>&1 || true
done
(cd /tank1/lz4/.zfs/snapshot/snap1 && find . -type f -exec sha256sum {} + | sort -k2) > /root/out/tank1-lz4-snap1.sha256
zpool export tank1
zpool export tank2
