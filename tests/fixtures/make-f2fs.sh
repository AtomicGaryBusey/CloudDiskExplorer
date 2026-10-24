#!/bin/sh
# Makes tests/fixtures/f2fs-default.img.gz and f2fs-android.img.gz: F2FS images that Linux itself wrote, as
# make-reiserfs.sh does: mkfs.f2fs makes each image (the second with the features Android's userdata uses: extra
# attributes, creation times, flexible inline xattrs, inode and superblock checksums), and Debian 12's 6.1 kernel,
# under QEMU in a Debian container, mounts it and writes the files the tests check (NAME-files.txt lists them with
# their SHA-256), then deletes one.
#
#   docker run --rm -v "$PWD/tests/fixtures:/out" debian:bookworm sh /out/make-f2fs.sh
set -eu
case "$(uname -m)" in
  aarch64) KPKG=linux-image-arm64; QPKG=qemu-system-arm; QEMU="qemu-system-aarch64 -M virt -cpu max"; CON=ttyAMA0 ;;
  *) KPKG=linux-image-amd64; QPKG=qemu-system-x86; QEMU=qemu-system-x86_64; CON=ttyS0 ;;
esac
# (skipped when the tools are there already: a container image made from a first run, to rerun in minutes)
command -v mkfs.f2fs >/dev/null && ls /boot/vmlinuz-* >/dev/null 2>&1 || {
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends f2fs-tools $QPKG $KPKG \
    busybox-static cpio kmod gzip xz-utils >/dev/null; }
KVER=$(ls /lib/modules | head -1)
WORK=$(mktemp -d)
cd "$WORK"

# The initramfs: busybox, the modules (in the order modprobe would load them), and /init writing the files
mkdir -p root/bin root/proc root/sys root/dev root/mnt root/tmp root/lib/modules
cp /bin/busybox root/bin/busybox
: > root/lib/modules/order
for m in virtio_mmio virtio_pci virtio_blk f2fs; do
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
mount -t f2fs /dev/vda /mnt || { echo MOUNT-FAILED; poweroff -f; }
mkdir -p /mnt/docs/deep/er
printf 'hello from a.txt\n' > /mnt/a.txt
i=0; : > /mnt/docs/big.bin
while [ $i -lt 3000 ]; do printf 'line %05d of big.bin, enough to need more than the inode\n' $i >> /mnt/docs/big.bin; i=$((i+1)); done
yes 'large.bin: past the inode and its two direct nodes, into an indirect node' | head -c 16777216 > /mnt/docs/large.bin
dd if=/dev/zero of=/mnt/docs/sparse.bin bs=1 count=0 seek=104857600 2>/dev/null
printf 'after the hole\n' >> /mnt/docs/sparse.bin
ln -s ../a.txt /mnt/docs/link-to-a
printf 'deep\n' > /mnt/docs/deep/er/file.txt
mkdir -p /mnt/many
n=0; while [ $n -lt 300 ]; do printf 'n%d\n' $n > /mnt/many/a-rather-long-file-name-$n.txt; n=$((n+1)); done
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

make() {   # $1 mkfs.f2fs options, $2 output name
  dd if=/dev/zero of=img bs=1M count=128 2>/dev/null
  mkfs.f2fs -q -f -l tests $1 img
  timeout 1500 $QEMU -m 512 -nographic -no-reboot -nic none -kernel /boot/vmlinuz-$KVER -initrd initrd.gz \
    -append "console=$CON panic=1 quiet" -drive file=img,format=raw,if=virtio > boot.log 2>&1 || true
  grep -q WRITTEN boot.log || { tail -30 boot.log; return 1; }
  gzip -9 -c img > "/out/$2.img.gz"
  tr -d '\r' < boot.log | sed -n '/^FILES-BEGIN$/,/^FILES-END$/p' | sed '1d;$d' > "/out/$2-files.txt"
  echo "made $2: $(wc -l < /out/$2-files.txt) files"
}
make "" f2fs-default
make "-O extra_attr,inode_crtime,flexible_inline_xattr,inode_checksum,sb_checksum" f2fs-android
