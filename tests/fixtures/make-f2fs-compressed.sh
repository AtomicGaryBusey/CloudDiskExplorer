#!/bin/sh
# Makes tests/fixtures/f2fs-compressed-ALGORITHM.img.gz: F2FS images with compressed files that Linux itself wrote,
# as make-f2fs.sh does (mkfs.f2fs, then Debian 12's 6.1 kernel under QEMU mounts the image and writes the files),
# one per compression algorithm F2FS has: lzo, lz4, zstd and lzo-rle. Files named *.txt and *.bin are compressed
# (compress_extension); plain.dat is not. Each image's NAME-files.txt lists the files with their SHA-256.
# The lz4 image also has checksums on its clusters (compress_chksum); the zstd one 16-block clusters.
#
#   docker run --rm -v "$PWD/tests/fixtures:/out" cdexp-linuxfs sh /out/make-f2fs-compressed.sh
#   (or debian:bookworm: the tools are installed first)
set -eu
case "$(uname -m)" in
  aarch64) KPKG=linux-image-arm64; QPKG=qemu-system-arm; QEMU="qemu-system-aarch64 -M virt -cpu max"; CON=ttyAMA0 ;;
  *) KPKG=linux-image-amd64; QPKG=qemu-system-x86; QEMU=qemu-system-x86_64; CON=ttyS0 ;;
esac
command -v mkfs.f2fs >/dev/null && ls /boot/vmlinuz-* >/dev/null 2>&1 && command -v ${QEMU%% *} >/dev/null || {
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends f2fs-tools $QPKG $KPKG \
    busybox-static cpio kmod gzip xz-utils >/dev/null; }
KVER=$(ls /lib/modules | head -1)
WORK=$(mktemp -d)
cd "$WORK"

mkdir -p root/bin root/proc root/sys root/dev root/mnt root/tmp root/lib/modules
cp /bin/busybox root/bin/busybox
: > root/lib/modules/order
for m in virtio_mmio virtio_pci virtio_blk lzo lzo-rle lz4 lz4hc zstd f2fs; do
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
  case "$m" in *.xz) xz -dc "/lib/modules/$m" > /tmp/m.ko && insmod /tmp/m.ko 2>/dev/null;; *) insmod "/lib/modules/$m" 2>/dev/null;; esac
done < /lib/modules/order
sleep 1
OPTS=$(sed -n 's/.*cdexp_opts=\([^ ]*\).*/\1/p' /proc/cmdline)
mount -t f2fs -o "$OPTS" /dev/vda /mnt || { echo MOUNT-FAILED; poweroff -f; }
mkdir -p /mnt/c
# text.txt: 300 KiB of lines that compress well; odd.txt: a size that ends inside a cluster
i=0; : > /mnt/c/text.txt
while [ $i -lt 4000 ]; do printf 'line %05d of text.txt: the quick brown fox jumps over the lazy dog\n' $i >> /mnt/c/text.txt; i=$((i+1)); done
head -c 30001 /mnt/c/text.txt > /mnt/c/odd.txt
# random.bin: does not compress (its clusters are kept as they are); mixed.bin: text, then random, then text
head -c 65536 /dev/urandom > /mnt/c/random.bin
{ head -c 40000 /mnt/c/text.txt; head -c 20000 /dev/urandom; tail -c 50000 /mnt/c/text.txt; } > /mnt/c/mixed.bin
dd if=/dev/zero of=/mnt/c/zeros.bin bs=4096 count=64 2>/dev/null
printf 'small\n' > /mnt/c/small.txt
cp /mnt/c/text.txt /mnt/plain.dat
sync
(cd /mnt && find . -type f | sort | while read p; do echo "$(sha256sum "$p" | cut -d' ' -f1) $p"; done) > /tmp/files.txt
echo FILES-BEGIN; cat /tmp/files.txt; echo FILES-END
echo COMPRESSED-BEGIN; for p in /mnt/c/*; do echo "$p $(cat /sys/fs/f2fs/vda/compr_saved_blocks 2>/dev/null)"; done; echo COMPRESSED-END
umount /mnt; sync
echo WRITTEN
poweroff -f
INIT
chmod +x root/init
(cd root && find . | cpio -o -H newc 2>/dev/null | gzip -9) > initrd.gz

make() {   # $1 mount options, $2 output name
  dd if=/dev/zero of=img bs=1M count=64 2>/dev/null
  mkfs.f2fs -q -f -l tests -O extra_attr,compression img
  timeout 1500 $QEMU -m 512 -nographic -no-reboot -nic none -kernel /boot/vmlinuz-$KVER -initrd initrd.gz \
    -append "console=$CON panic=1 quiet cdexp_opts=$1" -drive file=img,format=raw,if=virtio > boot.log 2>&1 || true
  grep -q WRITTEN boot.log || { tail -30 boot.log; return 1; }
  gzip -9 -c img > "/out/$2.img.gz"
  tr -d '\r' < boot.log | sed -n '/^FILES-BEGIN$/,/^FILES-END$/p' | sed '1d;$d' > "/out/$2-files.txt"
  echo "made $2: $(wc -l < /out/$2-files.txt) files; $(tr -d '\r' < boot.log | grep '^/mnt/c/text.txt')"
}
EXT=compress_extension=txt,compress_extension=bin
make "compress_algorithm=lzo,$EXT" f2fs-compressed-lzo
make "compress_algorithm=lz4,compress_chksum,$EXT" f2fs-compressed-lz4
make "compress_algorithm=zstd,compress_log_size=4,$EXT" f2fs-compressed-zstd
make "compress_algorithm=lzo-rle,$EXT" f2fs-compressed-lzorle
