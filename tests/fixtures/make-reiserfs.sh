#!/bin/sh
# Makes tests/fixtures/reiserfs-3.6.img.gz and reiserfs-3.5.img.gz: ReiserFS images that Linux itself wrote. Linux
# dropped ReiserFS in 6.13, so this boots Debian 12's 6.1 kernel (its reiserfs module) under QEMU, without KVM,
# inside a Debian container: mkreiserfs makes each image, and a small initramfs mounts it as ReiserFS and writes the
# files the tests check (reiserfs-files.txt lists them with their SHA-256), then deletes one.
#
#   docker run --rm -v "$PWD/tests/fixtures:/out" debian:bookworm sh /out/make-reiserfs.sh
set -eu
case "$(uname -m)" in
  aarch64) KPKG=linux-image-arm64; QPKG=qemu-system-arm; QEMU="qemu-system-aarch64 -M virt -cpu max"; CON=ttyAMA0 ;;
  *) KPKG=linux-image-amd64; QPKG=qemu-system-x86; QEMU=qemu-system-x86_64; CON=ttyS0 ;;
esac
# (skipped when the tools are there already: a container image made from a first run, to rerun in minutes)
command -v mkreiserfs >/dev/null && ls /boot/vmlinuz-* >/dev/null 2>&1 || {
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends reiserfsprogs $QPKG $KPKG \
    busybox-static cpio kmod gzip xz-utils >/dev/null; }
KVER=$(ls /lib/modules | head -1)
WORK=$(mktemp -d)
cd "$WORK"

# The initramfs: busybox, the modules a virtio disk and ReiserFS need, and /init writing the files
mkdir -p root/bin root/proc root/sys root/dev root/mnt root/tmp root/lib/modules
cp /bin/busybox root/bin/busybox
for m in virtio virtio_ring virtio_pci_modern_dev virtio_pci_legacy_dev virtio_pci virtio_mmio virtio_blk reiserfs; do
  f=$(find /lib/modules/$KVER -name "$m.ko*" | head -1)
  [ -n "$f" ] && cp "$f" root/lib/modules/ || echo "no module $m (built in?)"
done
cat > root/init <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
for m in virtio virtio_ring virtio_pci_modern_dev virtio_pci_legacy_dev virtio_pci virtio_mmio virtio_blk reiserfs; do
  for f in /lib/modules/$m.ko*; do [ -e "$f" ] && { case "$f" in *.xz) xz -dc "$f" > /tmp/m.ko && insmod /tmp/m.ko;; *.zst) zstd -dc "$f" > /tmp/m.ko && insmod /tmp/m.ko;; *) insmod "$f";; esac; }; done
done
sleep 1
mount -t reiserfs /dev/vda /mnt || { echo MOUNT-FAILED; poweroff -f; }
mkdir -p /mnt/docs/deep/er
printf 'hello from a.txt\n' > /mnt/a.txt
i=0; : > /mnt/docs/big.bin
while [ $i -lt 3000 ]; do printf 'line %05d of big.bin, enough to need indirect blocks\n' $i >> /mnt/docs/big.bin; i=$((i+1)); done
dd if=/dev/zero of=/mnt/docs/sparse.bin bs=1 count=0 seek=1048576 2>/dev/null
printf 'after the hole\n' >> /mnt/docs/sparse.bin
ln -s ../a.txt /mnt/docs/link-to-a
printf 'deep\n' > /mnt/docs/deep/er/file.txt
n=0; while [ $n -lt 300 ]; do printf 'n%d\n' $n > /mnt/docs/many-$n.txt; n=$((n+1)); done
printf 'this file is deleted\n' > /mnt/gone.txt
touch -d '2016-05-04 17:44:59' /mnt/a.txt
sync; rm /mnt/gone.txt; sync
(cd /mnt && find . -type f -o -type l | sort | while read p; do
   if [ -L "$p" ]; then echo "link $p -> $(readlink "$p")"; else echo "$(sha256sum "$p" | cut -d' ' -f1) $p"; fi
 done) > /tmp/files.txt
echo FILES-BEGIN; cat /tmp/files.txt; echo FILES-END
umount /mnt; sync
echo WRITTEN
poweroff -f
INIT
chmod +x root/init
(cd root && find . | cpio -o -H newc 2>/dev/null | gzip -9) > initrd.gz

make() {   # $1 format (3.5 or 3.6), $2 output name
  dd if=/dev/zero of=img bs=1M count=64 2>/dev/null
  mkreiserfs -q -f -f --format "$1" -b 4096 -l tests img >/dev/null
  timeout 1500 $QEMU -m 512 -nographic -no-reboot -nic none -kernel /boot/vmlinuz-$KVER -initrd initrd.gz \
    -append "console=$CON panic=1 quiet" -drive file=img,format=raw,if=virtio > boot.log 2>&1 || true
  grep -q WRITTEN boot.log || { tail -30 boot.log; return 1; }
  gzip -9 -c img > "/out/$2.img.gz"
  tr -d '\r' < boot.log | sed -n '/^FILES-BEGIN$/,/^FILES-END$/p' | sed '1d;$d' > "/out/$2-files.txt"
  echo "made $2: $(wc -l < /out/$2-files.txt) files"
}
make 3.6 reiserfs-3.6
# Linux 6.1 does not mount the 3.5 format mkreiserfs makes ("invalid format found in block"; its directory item
# check seems to want 24 bytes per entry, which 3.5's unpadded "." and ".." do not have): an older kernel is needed
make 3.5 reiserfs-3.5 || echo "reiserfs-3.5 not made: this kernel does not mount it"
