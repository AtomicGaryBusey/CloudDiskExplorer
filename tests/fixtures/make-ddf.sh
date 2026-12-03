#!/bin/sh
# Makes tests/fixtures/md/ddf-raid5-{0,1,2}.img.gz: a SNIA DDF container (the on-disk RAID format of hardware RAID
# controllers, as mdadm --metadata=ddf writes it) over 3 members holding one RAID5 virtual disk, which holds the
# same ext4 file system as make-mdraid.sh's arrays; and ddf-fs-files.txt, what Linux's ext4 read back from it. DDF's
# metadata is kept by mdmon, so it runs in the VM too. Under QEMU in a Debian container, as make-mdraid.sh:
#
#   docker run --rm -v "$PWD/tests/fixtures:/out" debian:bookworm sh /out/make-ddf.sh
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

# The members: 3 of 64 MiB (DDF keeps its metadata, 32 MiB of room, at the end of each)
for n in 0 1 2; do truncate -s 64M d-$n; done

# The initramfs: busybox, mdadm with its libraries, the modules, and /init making each array, copying the file
# system onto it, then mounting it read-only and listing it
mkdir -p root/bin root/proc root/sys root/dev root/mnt root/tmp root/lib/modules root/etc root/run
cp /bin/busybox root/bin/busybox
cp /sbin/mdadm root/bin/mdadm
cp /sbin/mdmon root/bin/mdmon
for lib in $(ldd /sbin/mdadm /sbin/mdmon | awk '/=>/ {print $3} /ld-linux/ {print $1}'); do
  mkdir -p "root$(dirname "$lib")"; cp -L "$lib" "root$lib"
done
cp fs.img root/fs.img
: > root/lib/modules/order
for m in virtio_mmio virtio_pci virtio_blk md_mod raid456 ext4; do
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
mkdir -p /run/mdadm
mdadm --create /dev/md/ddf0 --run --metadata=ddf --raid-devices=3 /dev/vda /dev/vdb /dev/vdc \
  || { echo CREATE-FAILED container; poweroff -f; }
mdadm --create /dev/md/vol5 --run --level=5 --chunk=64 --raid-devices=3 --assume-clean /dev/md/ddf0 \
  || { echo CREATE-FAILED vol5; poweroff -f; }
sleep 2
dd if=/fs.img of=/dev/md/vol5 bs=1M conv=fsync 2>/dev/null || { echo COPY-FAILED; poweroff -f; }
sync
mount -t ext4 -o ro /dev/md/vol5 /mnt || { echo MOUNT-FAILED; poweroff -f; }
echo FILES-BEGIN ddf
(cd /mnt && find . -type f | grep -v '^./lost+found' | sort | while read p; do
   echo "$(sha256sum "$p" | cut -d' ' -f1) $p"; done)
echo FILES-END
umount /mnt
mdadm --wait-clean --scan 2>/dev/null; sync
mdadm --stop /dev/md/vol5; mdadm --stop /dev/md/ddf0
sync
echo WRITTEN
poweroff -f
INIT
chmod +x root/init
(cd root && find . | cpio -o -H newc 2>/dev/null | gzip -9) > initrd.gz

drives=""
for f in d-0 d-1 d-2; do drives="$drives -drive file=$f,format=raw,if=virtio"; done
timeout 2400 $QEMU -m 512 -nographic -no-reboot -nic none -kernel /boot/vmlinuz-$KVER -initrd initrd.gz \
  -append "console=$CON panic=1 quiet" $drives > boot.log 2>&1 || true
grep -q WRITTEN boot.log || { tail -40 boot.log; exit 1; }
tr -d '\r' < boot.log > clean.log
sed -n "/^FILES-BEGIN ddf\$/,/^FILES-END\$/p" clean.log | sed '1d;$d' > files-ddf.txt
[ -s files-ddf.txt ] || { echo "no files listed"; tail -40 boot.log; exit 1; }
cp files-ddf.txt /out/md/ddf-fs-files.txt
for n in 0 1 2; do gzip -9 -n -c d-$n > /out/md/ddf-raid5-$n.img.gz; done
echo "made ddf-raid5 (3 members): $(wc -l < /out/md/ddf-fs-files.txt) files, read by Linux"
