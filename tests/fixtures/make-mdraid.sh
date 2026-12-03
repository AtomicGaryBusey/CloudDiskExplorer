#!/bin/sh
# Makes tests/fixtures/md/fs-raid5-{0,1,2}.img.gz, fs-raid1-{0,1}.img.gz, fs-raid0-{0,1}.img.gz,
# fs-raid6-{0,1,2,3}.img.gz and fs-raid10-{0,1,2,3}.img.gz (near 2 copies): Linux MD
# arrays (mdadm, metadata 1.2) made by Linux 6.1's md driver, each holding the same ext4 file system, and
# md-fs-files.txt, what Linux's ext4 reads back from each array (every file's SHA-256). Docker Desktop's kernel has
# no md driver, so the arrays are made under QEMU in a Debian container, as make-erofs.sh does:
#
#   docker run --rm -v "$PWD/tests/fixtures:/out" debian:bookworm sh /out/make-mdraid.sh
set -eu
case "$(uname -m)" in
  aarch64) KPKG=linux-image-arm64; QPKG=qemu-system-arm; QEMU="qemu-system-aarch64 -M virt -cpu max"; CON=ttyAMA0 ;;
  *) KPKG=linux-image-amd64; QPKG=qemu-system-x86; QEMU=qemu-system-x86_64; CON=ttyS0 ;;
esac
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends mdadm e2fsprogs $QPKG $KPKG \
  busybox-static cpio kmod gzip xz-utils >/dev/null
KVER=$(ls /lib/modules | head -1)
WORK=$(mktemp -d)
cd "$WORK"

# The file system every array holds: ext4 made offline from a folder (no mount), 12 MiB
mkdir -p src/docs/deep src/many
printf 'hello from md\n' > src/hello.txt
head -c 700000 /dev/urandom > src/docs/random.bin           # spans many chunks: parity is used to read it back
i=0; : > src/docs/lines.txt
while [ $i -lt 4000 ]; do printf 'line %05d of lines.txt\n' $i >> src/docs/lines.txt; i=$((i+1)); done
printf 'deep\n' > src/docs/deep/file.txt
n=0; while [ $n -lt 100 ]; do printf 'n%d\n' $n > src/many/file-$n.txt; n=$((n+1)); done
mkfs.ext4 -q -F -L mdtest -U 6d64666c-6578-7470-6c6f-726572303031 -E root_owner=0:0 -d src fs.img 12M

# The members: RAID5 of 3 and RAID0 of 2 members of 8 MiB give about 16 MiB, less metadata; a RAID1 is as large
# as one member, so its 2 members are 14 MiB. The 12 MiB file system is copied block for block onto each.
for n in 0 1 2; do truncate -s 8M r5-$n; done
for n in 0 1; do truncate -s 14M r1-$n; truncate -s 8M r0-$n; done
for n in 0 1 2 3; do truncate -s 8M r6-$n; truncate -s 8M r10-$n; done

# The initramfs: busybox, mdadm with its libraries, the modules, and /init making each array, copying the file
# system onto it, then mounting it read-only and listing it
mkdir -p root/bin root/proc root/sys root/dev root/mnt root/tmp root/lib/modules root/etc root/run
cp /bin/busybox root/bin/busybox
cp /sbin/mdadm root/bin/mdadm
for lib in $(ldd /sbin/mdadm | awk '/=>/ {print $3} /ld-linux/ {print $1}'); do
  mkdir -p "root$(dirname "$lib")"; cp -L "$lib" "root$lib"
done
cp fs.img root/fs.img
: > root/lib/modules/order
for m in virtio_mmio virtio_pci virtio_blk md_mod raid0 raid1 raid10 raid456 ext4; do
  modprobe -S "$KVER" --show-depends "$m" 2>/dev/null | awk '$1 == "insmod" {print $2}' | while read f; do
    b=$(basename "$f")
    grep -qx "$b" root/lib/modules/order || { cp "$f" root/lib/modules/; echo "$b" >> root/lib/modules/order; }
  done
done
cat > root/init <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
while read m; do
  case "$m" in *.xz) xz -dc "/lib/modules/$m" > /tmp/m.ko && insmod /tmp/m.ko;; *) insmod "/lib/modules/$m";; esac
done < /lib/modules/order
sleep 1
make() {   # NAME LEVEL DEVICES...
  name=$1; level=$2; shift 2
  chunk=--chunk=64; [ "$level" = 1 ] && chunk=     # a mirror has no chunks
  mdadm --create /dev/md/$name --run --metadata=1.2 --level=$level $chunk --raid-devices=$# \
    --assume-clean --homehost=cdexp-fixture "$@" || { echo CREATE-FAILED $name; poweroff -f; }
  dd if=/fs.img of=/dev/md/$name bs=1M conv=fsync 2>/dev/null || { echo COPY-FAILED $name; poweroff -f; }
  sync
  mount -t ext4 -o ro /dev/md/$name /mnt || { echo MOUNT-FAILED $name; poweroff -f; }
  echo FILES-BEGIN $name
  (cd /mnt && find . -type f | grep -v '^./lost+found' | sort | while read p; do
     echo "$(sha256sum "$p" | cut -d' ' -f1) $p"; done)
  echo FILES-END
  umount /mnt
  mdadm --stop /dev/md/$name
}
make raid5 5 /dev/vda /dev/vdb /dev/vdc
make raid1 1 /dev/vdd /dev/vde
make raid0 0 /dev/vdf /dev/vdg
make raid6 6 /dev/vdh /dev/vdi /dev/vdj /dev/vdk
make raid10 10 /dev/vdl /dev/vdm /dev/vdn /dev/vdo
sync
echo WRITTEN
poweroff -f
INIT
chmod +x root/init
(cd root && find . | cpio -o -H newc 2>/dev/null | gzip -9) > initrd.gz

drives=""
for f in r5-0 r5-1 r5-2 r1-0 r1-1 r0-0 r0-1 r6-0 r6-1 r6-2 r6-3 r10-0 r10-1 r10-2 r10-3; do drives="$drives -drive file=$f,format=raw,if=virtio"; done
timeout 2400 $QEMU -m 512 -nographic -no-reboot -nic none -kernel /boot/vmlinuz-$KVER -initrd initrd.gz \
  -append "console=$CON panic=1 quiet" $drives > boot.log 2>&1 || true
grep -q WRITTEN boot.log || { tail -40 boot.log; exit 1; }
tr -d '\r' < boot.log > clean.log
for a in raid5 raid1 raid0 raid6 raid10; do sed -n "/^FILES-BEGIN $a\$/,/^FILES-END\$/p" clean.log | sed '1d;$d' > files-$a.txt; done
for a in raid1 raid0 raid6 raid10; do cmp -s files-raid5.txt files-$a.txt || { echo "$a reads differently"; exit 1; }; done
[ -s files-raid5.txt ] || { echo "no files listed"; exit 1; }
cp files-raid5.txt /out/md/md-fs-files.txt
for n in 0 1 2; do gzip -9 -n -c r5-$n > /out/md/fs-raid5-$n.img.gz; done
for n in 0 1; do gzip -9 -n -c r1-$n > /out/md/fs-raid1-$n.img.gz; gzip -9 -n -c r0-$n > /out/md/fs-raid0-$n.img.gz; done
for n in 0 1 2 3; do gzip -9 -n -c r6-$n > /out/md/fs-raid6-$n.img.gz; gzip -9 -n -c r10-$n > /out/md/fs-raid10-$n.img.gz; done
echo "made fs-raid5 (3 members), fs-raid1 (2), fs-raid0 (2), fs-raid6 (4) and fs-raid10 (4): $(wc -l < /out/md/md-fs-files.txt) files each, read the same by Linux"
