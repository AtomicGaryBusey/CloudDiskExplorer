#!/bin/bash
# Z-4 fixtures (2026-12-10), run as root in the cdexp-zfs VM (Ubuntu 24.04.5, zfsutils 2.2.2) after make-pools.sh,
# one phase at a time, each pool's disks copied out (dd | xz) before the next phase reuses them:
#   raidz:  tank4, RAID-Z1 over three disks (sdb, sdc, sdd)
#   mirror: tank3, a two-way mirror (sdc, sdd)
#   stripe: tank5, two top-level disks, blocks spread over both (sdb, sdc)
#   raidz2: tank6, RAID-Z2 over three disks (sdb, sdc, sdd)
#   clone:  tank7, one disk (sdd): a snapshot, a clone of it, and the clone then changed
#   extras: tank9, one disk (sdb): gang blocks (metaslab_force_ganging 32 KiB at 100% while gang.bin is written), and
#           datasets with native encryption by AES-256-CCM (passphrase), a raw key file and a hex key file (the keys
#           are the fixture's own, kept beside it: tank9-raw.key, tank9-hex.key)
#   xattr:  tank10, one disk (sdc): datasets xattr=sa and xattr=dir, files with user. and trusted. extended attributes
#           (an empty one, a binary one with NULs, a 40 KB one), and a folder's; every value recorded in the VM as hex
#           (tank10.xattrs.json, from os.listxattr and os.getxattr)
#   checksums: tank11, one disk (sdd): datasets with checksum=sha512 (SHA-512/256), skein, edonr and blake3 (the last
#           three salted by the pool's checksum salt), each holding the same files
#   raidz3: tank12, RAID-Z3 over six 64 MB files (/root/z/e1..e6): rows of three data columns and three parity (P, Q,
#           R), so three lost columns can be rebuilt
#   dedup:  tank13, one disk (sdd): dedup=on, the same files written three times (their blocks shared through the
#           dedup table), and a file of repeated 128 KiB pieces (its own blocks shared); zdb -D's table kept
#   raidz2wide: tank8, RAID-Z2 over five 64 MB files (/root/z/d1..d5): rows of three data columns, so Q's weights
#           and the two-column solve are exercised (a three-disk RAID-Z2 has one data column a row)
#   draid: tank14, dRAID2 (draid2:3d:7c:1s) over seven 128 MB files (/root/z/f1..f7): groups of three data and two
#           parity columns, one distributed spare; its permutation maps are OpenZFS's (docs/design/zfs-draid.md)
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
  stripe) pool=tank5; vdev="/dev/sdb /dev/sdc"; disks="sdb sdc" ;;
  raidz2) pool=tank6; vdev="raidz2 /dev/sdb /dev/sdc /dev/sdd"; disks="sdb sdc sdd" ;;
  clone)  pool=tank7; vdev="/dev/sdd"; disks="sdd" ;;
  extras) pool=tank9; vdev="/dev/sdb"; disks="sdb" ;;
  xattr)  pool=tank10; vdev="/dev/sdc"; disks="sdc" ;;
  checksums) pool=tank11; vdev="/dev/sdd"; disks="sdd" ;;
  dedup)  pool=tank13; vdev="/dev/sdd"; disks="sdd" ;;
  raidz3) pool=tank12; mkdir -p /root/z; for i in 1 2 3 4 5 6; do rm -f /root/z/e$i; truncate -s 64M /root/z/e$i; done
          vdev="raidz3 /root/z/e1 /root/z/e2 /root/z/e3 /root/z/e4 /root/z/e5 /root/z/e6"; disks="" ;;
  raidz2wide) pool=tank8; mkdir -p /root/z; for i in 1 2 3 4 5; do rm -f /root/z/d$i; truncate -s 64M /root/z/d$i; done
          vdev="raidz2 /root/z/d1 /root/z/d2 /root/z/d3 /root/z/d4 /root/z/d5"; disks="" ;;
  draid) pool=tank14; mkdir -p /root/z; for i in 1 2 3 4 5 6 7; do rm -f /root/z/f$i; truncate -s 128M /root/z/f$i; done
          vdev="draid2:3d:7c:1s /root/z/f1 /root/z/f2 /root/z/f3 /root/z/f4 /root/z/f5 /root/z/f6 /root/z/f7"; disks="" ;;
  *) echo "phase: raidz, mirror, stripe, raidz2 or clone"; exit 2 ;;
esac
zpool create -f -o ashift=12 -O compression=lz4 -O atime=off $pool $vdev
mkdir -p /$pool/dir/sub
cp /root/src/* /$pool/
cp /root/src/hello.txt /$pool/dir/sub/deep.txt
sync
if [ $phase = extras ]; then
  python3 -c "import random; random.seed(2027); open('/root/src/gang.bin','wb').write(random.randbytes(400_000))"
  P=/sys/module/zfs/parameters
  old=$(cat $P/metaslab_force_ganging); oldpct=$(cat $P/metaslab_force_ganging_pct)
  echo 32768 > $P/metaslab_force_ganging       # blocks over 32 KiB may gang ...
  echo 100 > $P/metaslab_force_ganging_pct     # ... and every one of them does (2.2's default is 3%)
  cp /root/src/gang.bin /$pool/gang.bin
  sync; zpool sync $pool
  echo $old > $P/metaslab_force_ganging; echo $oldpct > $P/metaslab_force_ganging_pct
  mkdir -p /root/out2/keys
  python3 -c "import random; random.seed(2028); open('/root/out2/keys/tank9-raw.key','wb').write(random.randbytes(32)); random.seed(2029); open('/root/out2/keys/tank9-hex.key','w').write(random.randbytes(32).hex())"
  printf 'cdexp-zfs-test\n' | zfs create -o encryption=aes-256-ccm -o keyformat=passphrase -o keylocation=prompt $pool/ccm
  zfs create -o encryption=aes-256-gcm -o keyformat=raw -o keylocation=file:///root/out2/keys/tank9-raw.key $pool/raw
  zfs create -o encryption=aes-256-gcm -o keyformat=hex -o keylocation=file:///root/out2/keys/tank9-hex.key $pool/hex
  for ds in ccm raw hex; do cp /root/src/hello.txt /root/src/text.txt /root/src/random.bin /$pool/$ds/; done
  sync
fi
if [ $phase = xattr ]; then
  zfs create -o xattr=sa $pool/xsa
  zfs create -o xattr=dir $pool/xdir
  python3 - "$pool" <<'XPY'
import json, os, random, sys
pool = sys.argv[1]
random.seed(2030)
values = {"user.colour": b"blue", "user.empty": b"", "user.binary": b"a\0b\0\xff\xfe", "trusted.note": b"root only",
          "user.big": random.randbytes(40_000)}
dump = {}
for ds in ("xsa", "xdir"):
    base = f"/{pool}/{ds}"
    os.makedirs(f"{base}/folder", exist_ok=True)
    with open(f"{base}/tagged.txt", "w") as f:
        f.write("a file with extended attributes\n")
    with open(f"{base}/plain.txt", "w") as f:
        f.write("a file without\n")
    for name, value in values.items():
        os.setxattr(f"{base}/tagged.txt", name, value)
    os.setxattr(f"{base}/folder", "user.folder", b"on a folder")
    for path in ("tagged.txt", "plain.txt", "folder"):
        full = f"{base}/{path}"
        dump[f"{ds}/{path}"] = {n: os.getxattr(full, n).hex() for n in sorted(os.listxattr(full))}
json.dump(dump, open(f"/root/out2/{pool}.xattrs.json", "w"), indent=1, sort_keys=True)
XPY
  sync
fi
if [ $phase = checksums ]; then
  for c in sha512 skein edonr blake3; do
    zfs create -o checksum=$c $pool/$c
    cp /root/src/hello.txt /root/src/text.txt /root/src/random.bin /$pool/$c/
  done
  sync
fi
if [ $phase = dedup ]; then
  zfs create -o dedup=on -o compression=off $pool/dd
  for n in 1 2 3; do mkdir -p /$pool/dd/copy$n; cp /root/src/random.bin /root/src/text.txt /$pool/dd/copy$n/; done
  python3 -c "import random; random.seed(2031); b = random.randbytes(131072); open('/$pool/dd/repeat.bin', 'wb').write(b * 6)"
  sync; zpool sync $pool
  zdb -DD $pool > /root/out2/$pool.zdb-ddt 2>&1 || true
fi
if [ $phase = clone ]; then
  zfs snapshot $pool@before
  zfs clone $pool@before $pool/copy
  echo "written in the clone only" > /$pool/copy/clone-only.txt
  rm /$pool/copy/random.bin
  sync
fi
{ zpool get all $pool; zfs list -t all -r -o name,used,refer,compression,recordsize,copies $pool; zpool status $pool; } > /root/out2/$pool.props
(cd /$pool && find . -type f -exec sha256sum {} + | sort -k2) > /root/out2/$pool.sha256
if [ $phase = clone ]; then (cd /$pool/copy && find . -type f -exec sha256sum {} + | sort -k2) > /root/out2/$pool-copy.sha256; fi
zdb -C $pool > /root/out2/$pool.zdb-config
zdb -dddd $pool > /root/out2/$pool.zdb-objects 2>&1 || true
zpool export $pool
for d in $disks; do echo "$(sha256sum < /dev/$d | cut -d' ' -f1)  $pool-$d.img"; done > /root/out2/$pool.disks.sha256
if [ $phase = raidz3 ]; then
  for i in 1 2 3 4 5 6; do echo "$(sha256sum < /root/z/e$i | cut -d' ' -f1)  $pool-e$i.img"; done > /root/out2/$pool.disks.sha256
fi
if [ $phase = raidz2wide ]; then
  for i in 1 2 3 4 5; do echo "$(sha256sum < /root/z/d$i | cut -d' ' -f1)  $pool-d$i.img"; done > /root/out2/$pool.disks.sha256
fi
if [ $phase = draid ]; then
  for i in 1 2 3 4 5 6 7; do echo "$(sha256sum < /root/z/f$i | cut -d' ' -f1)  $pool-f$i.img"; done > /root/out2/$pool.disks.sha256
fi
