#!/bin/sh
# Makes tests/fixtures/erofs-plain.img.gz, -lz4hc, -chunked and -legacy: EROFS images (Android 10 and later system
# partitions) that mkfs.erofs (erofs-utils 1.5) builds from one folder, uncompressed with tail packing,
# LZ4HC-compressed (compact indexes), chunk-based, and LZ4-compressed with full (legacy) indexes; and erofs-files.txt, what Linux 6.1's erofs module reads back from each (every
# file's SHA-256 and every link's target), under QEMU in a Debian container, as make-f2fs.sh does.
#
#   docker run --rm -v "$PWD/tests/fixtures:/out" debian:bookworm sh /out/make-erofs.sh
set -eu
case "$(uname -m)" in
  aarch64) KPKG=linux-image-arm64; QPKG=qemu-system-arm; QEMU="qemu-system-aarch64 -M virt -cpu max"; CON=ttyAMA0 ;;
  *) KPKG=linux-image-amd64; QPKG=qemu-system-x86; QEMU=qemu-system-x86_64; CON=ttyS0 ;;
esac
command -v mkfs.erofs >/dev/null && ls /boot/vmlinuz-* >/dev/null 2>&1 || {
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends erofs-utils $QPKG $KPKG \
    busybox-static cpio kmod gzip xz-utils >/dev/null; }
KVER=$(ls /lib/modules | head -1)
WORK=$(mktemp -d)
cd "$WORK"

# The folder every image is made from
mkdir -p src/docs/deep/er src/many src/app
printf 'hello from a.txt\n' > src/a.txt
i=0; : > src/docs/big.bin
while [ $i -lt 3000 ]; do printf 'line %05d of big.bin, over several blocks and a tail\n' $i >> src/docs/big.bin; i=$((i+1)); done
yes 'large.bin: several megabytes of text, compressed into many clusters' | head -c 6000000 > src/docs/large.bin
head -c 300000 /dev/urandom > src/docs/random.bin
dd if=/dev/zero of=src/docs/sparse.bin bs=1 count=0 seek=3000000 2>/dev/null
printf 'after the hole\n' >> src/docs/sparse.bin
: > src/docs/empty.txt
ln -s ../a.txt src/docs/link-to-a
ln -s "$(printf 'x%.0s' $(seq 1 300))" src/docs/long-link
printf 'deep\n' > src/docs/deep/er/file.txt
n=0; while [ $n -lt 400 ]; do printf 'n%d\n' $n > src/many/a-rather-long-file-name-$n.txt; n=$((n+1)); done
printf '<settings/>\n' > src/app/settings.xml
touch -d '2016-05-04 17:44:59' src/a.txt

mkfs.erofs --quiet --preserve-mtime img-plain src
mkfs.erofs --quiet --preserve-mtime -zlz4hc img-lz4hc src
mkfs.erofs --quiet --preserve-mtime --chunksize=65536 img-chunked src
mkfs.erofs --quiet --preserve-mtime -zlz4 -Elegacy-compress img-legacy src

# The initramfs: busybox, the modules modprobe names, and /init mounting each image read-only and listing it
mkdir -p root/bin root/proc root/sys root/dev root/mnt root/tmp root/lib/modules
cp /bin/busybox root/bin/busybox
: > root/lib/modules/order
for m in virtio_mmio virtio_pci virtio_blk erofs; do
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
for d in vda vdb vdc vdd; do
  mount -t erofs -o ro /dev/$d /mnt || { echo MOUNT-FAILED $d; poweroff -f; }
  echo FILES-BEGIN $d
  (cd /mnt && find . -type f -o -type l | sort | while read p; do
     if [ -L "$p" ]; then echo "link $p -> $(readlink "$p")"; else echo "$(sha256sum "$p" | cut -d' ' -f1) $p"; fi
   done)
  echo FILES-END
  umount /mnt
done
echo WRITTEN
poweroff -f
INIT
chmod +x root/init
(cd root && find . | cpio -o -H newc 2>/dev/null | gzip -9) > initrd.gz

timeout 1500 $QEMU -m 512 -nographic -no-reboot -nic none -kernel /boot/vmlinuz-$KVER -initrd initrd.gz \
  -append "console=$CON panic=1 quiet" -drive file=img-plain,format=raw,if=virtio,readonly=on \
  -drive file=img-lz4hc,format=raw,if=virtio,readonly=on -drive file=img-chunked,format=raw,if=virtio,readonly=on \
  -drive file=img-legacy,format=raw,if=virtio,readonly=on > boot.log 2>&1 || true
grep -q WRITTEN boot.log || { tail -30 boot.log; exit 1; }
tr -d '\r' < boot.log > clean.log
for d in vda vdb vdc vdd; do sed -n "/^FILES-BEGIN $d\$/,/^FILES-END\$/p" clean.log | sed '1d;$d' > files-$d.txt; done
cmp -s files-vda.txt files-vdb.txt && cmp -s files-vda.txt files-vdc.txt && cmp -s files-vda.txt files-vdd.txt || { echo "the images read differently"; exit 1; }
cp files-vda.txt /out/erofs-files.txt
for n in plain lz4hc chunked legacy; do gzip -9 -c img-$n > "/out/erofs-$n.img.gz"; done
echo "made erofs-plain, -lz4hc, -chunked, -legacy: $(wc -l < /out/erofs-files.txt) files each, read the same by Linux"
