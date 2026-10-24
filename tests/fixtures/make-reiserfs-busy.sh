#!/bin/sh
# Makes tests/fixtures/reiserfs-busy.img.gz: a ReiserFS 3.6 volume Linux 6.1 wrote (as make-reiserfs.sh does, under
# QEMU) whose tree shrank: 1,200 small files written in /drop and the folder deleted, so the leaves that held their
# names, stat data and bodies are freed, then 600 small transactions. (The journal still holds every deleted file's
# leaves after them, so the tests read free space alone too: it gives back 1,200 objects and 1,127 names.) reiserfs-busy-dropped.txt lists the deleted files with their SHA-256; reiserfs-busy-
# files.txt the live ones.
#
#   docker run --rm -v "$PWD/tests/fixtures:/out" debian:bookworm sh /out/make-reiserfs-busy.sh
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
mkdir -p /mnt/keep /mnt/drop
n=0; while [ $n -lt 200 ]; do printf 'kept %d\n' $n > /mnt/keep/kept-file-number-$n.txt; n=$((n+1)); done
n=0; while [ $n -lt 1200 ]; do printf 'dropped file %d, deleted with its folder\n' $n > /mnt/drop/dropped-file-number-$n.txt; n=$((n+1)); done
sync
(cd /mnt/drop && for p in *; do echo "$(sha256sum "$p" | cut -d' ' -f1) ./drop/$p"; done) > /tmp/dropped.txt
rm -r /mnt/drop; sync
# Many small transactions after (not enough to wrap the journal's 8,193 blocks)
i=0; while [ $i -lt 600 ]; do printf 'churn %d\n' $i > /mnt/keep/churn.txt; sync; i=$((i+1)); done
rm /mnt/keep/churn.txt; sync
(cd /mnt && find . -type f | sort | while read p; do echo "$(sha256sum "$p" | cut -d' ' -f1) $p"; done) > /tmp/files.txt
echo FILES-BEGIN; cat /tmp/files.txt; echo FILES-END
echo DROPPED-BEGIN; cat /tmp/dropped.txt; echo DROPPED-END
umount /mnt; sync
echo WRITTEN
poweroff -f
INIT
chmod +x root/init
(cd root && find . | cpio -o -H newc 2>/dev/null | gzip -9) > initrd.gz

dd if=/dev/zero of=img bs=1M count=64 2>/dev/null
mkreiserfs -q -f -f --format 3.6 -b 4096 -l tests img >/dev/null
timeout 2500 $QEMU -m 512 -nographic -no-reboot -nic none -kernel /boot/vmlinuz-$KVER -initrd initrd.gz \
  -append "console=$CON panic=1 quiet" -drive file=img,format=raw,if=virtio > boot.log 2>&1 || true
grep -q WRITTEN boot.log || { tail -30 boot.log; exit 1; }
gzip -9 -c img > /out/reiserfs-busy.img.gz
tr -d '\r' < boot.log | sed -n '/^FILES-BEGIN$/,/^FILES-END$/p' | sed '1d;$d' > /out/reiserfs-busy-files.txt
tr -d '\r' < boot.log | sed -n '/^DROPPED-BEGIN$/,/^DROPPED-END$/p' | sed '1d;$d' > /out/reiserfs-busy-dropped.txt
echo "made reiserfs-busy: $(wc -l < /out/reiserfs-busy-files.txt) live, $(wc -l < /out/reiserfs-busy-dropped.txt) deleted"
