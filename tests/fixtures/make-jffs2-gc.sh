#!/bin/bash
# Build tests/fixtures/jffs2-gc.img.xz: a JFFS2 on which Linux deleted a file and then collected garbage until some,
# not all, of the deleted file's nodes were erased; and jffs2-gc.json: the deleted file's path, inode, size, SHA-256
# and the SHA-256 of each of its 4 KiB pages, read by the kernel just before the deletion, how many of its inode
# nodes the flash held after the deletion and how many the image kept holds. The VM copies the flash to a second disk
# after every ten rewrites of another file (1 MiB of flash: the kernel collects garbage soon), and the first copy
# with part of the deleted file's nodes left is kept. Same machine as make-jffs2-kernel.sh (Alpine 3.20's
# linux-lts arm64 in QEMU, block2mtd, 64 KiB erase blocks); needs Docker and downloads the same packages (about
# 118 MB). Run from the repo root:
#   docker run --rm -v "$PWD/tests/fixtures:/out" alpine:3.20 sh -c 'apk add -q bash && bash /out/make-jffs2-gc.sh'
set -euo pipefail
apk add -q linux-firmware-none linux-lts qemu-system-aarch64 busybox-static kmod cpio xz python3 >/dev/null
W=$(mktemp -d); cd $W
KV=$(ls /lib/modules | head -1)
mkdir -p root/bin root/mod root/mnt root/proc root/sys root/dev
cp /bin/busybox.static root/bin/busybox && for a in sh mount umount mkdir rmdir echo printf cat rm mv ln dd truncate sync find \
    stat sha256sum cut readlink insmod sleep mknod seq head yes ls poweroff chmod chown touch tr date; do ln -s busybox root/bin/$a; done
# the modules, in the order their dependencies need: virtio's block device (if not built in), MTD, block2mtd, JFFS2
order=()
want() {
    local m=$1 d
    [[ " ${order[*]-} " == *" $m "* ]] && return
    local f=$(modinfo -k "$KV" -n "$m" 2>/dev/null) || return 0
    [[ $f == /* ]] || return 0                          # built in
    for d in $(modinfo -k "$KV" -F depends "$m" | tr , ' '); do want "$d"; done
    order+=("$m")
    case $f in *.xz) xz -dc "$f";; *.gz) gzip -dc "$f";; *.zst) zstd -dc "$f";; *) cat "$f";; esac > root/mod/$m.ko
}
for m in virtio_mmio virtio_blk mtd block2mtd jffs2; do want $m; done
echo "modules: ${order[*]}"
ROUNDS=40
cat > root/init <<EOF
#!/bin/sh
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t devtmpfs dev /dev
date -s "@\$now" >/dev/null           # the VM has no clock driver loaded: the build's time, from the command line
for m in ${order[*]}; do [ \$m = block2mtd ] || insmod /mod/\$m.ko; done
for i in 1 2 3 4 5; do [ -b /dev/vda ] && [ -b /dev/vdb ] && break; sleep 1; done
FLASH=; SNAPS=                       # by size: the order virtio gives the two disks is not the command line's
for d in vda vdb; do [ "\$(cat /sys/block/\$d/size)" = 2048 ] && FLASH=/dev/\$d || SNAPS=/dev/\$d; done
insmod /mod/block2mtd.ko block2mtd=\$FLASH,65536
sleep 1
cat /proc/mtd
mount -t jffs2 mtd0 /mnt || { echo MOUNT-FAILED; poweroff -f; }
cd /mnt
mkdir -p etc
printf 'line one\nline two\n' > etc/hosts
dd if=/dev/urandom of=gone.bin bs=4096 count=60 2>/dev/null; sync
echo "GONE|/gone.bin|\$(stat -c %i gone.bin)|\$(stat -c %s gone.bin)|\$(sha256sum gone.bin | cut -d' ' -f1)"
for i in \$(seq 0 59); do echo "PAGE|\$i|\$(dd if=gone.bin bs=4096 skip=\$i count=1 2>/dev/null | sha256sum | cut -d' ' -f1)"; done
rm gone.bin; sync
dd if=\$FLASH of=\$SNAPS bs=65536 count=16 2>/dev/null
for r in \$(seq 1 $ROUNDS); do
    for j in \$(seq 1 10); do dd if=/dev/urandom of=churn.bin bs=3000 count=1 2>/dev/null; done
    sync
    dd if=\$FLASH of=\$SNAPS bs=65536 seek=\$((r * 16)) count=16 2>/dev/null
done
echo '=====END====='
cd /; umount /mnt
poweroff -f
EOF
chmod +x root/init
(cd root && find . | cpio -o -H newc 2>/dev/null | gzip -9) > initrd.gz
python3 -c "import sys; sys.stdout.buffer.write(b'\xff' * (1 << 20))" > flash.img
truncate -s $(( (ROUNDS + 1) << 20 )) snaps.img
timeout 1800 qemu-system-aarch64 -M virt -cpu cortex-a57 -m 512 -nographic -no-reboot -nic none \
    -kernel /boot/vmlinuz-lts -initrd initrd.gz -append "console=ttyAMA0 quiet now=$(date +%s)" \
    -drive file=flash.img,if=none,format=raw,id=d -device virtio-blk-device,drive=d \
    -drive file=snaps.img,if=none,format=raw,id=s -device virtio-blk-device,drive=s > console.txt 2>&1 || true
grep -q '=====END=====' console.txt || { tail -40 console.txt; echo "the VM did not finish"; exit 1; }
python3 - console.txt snaps.img /out/jffs2-gc.json chosen.img "$KV" <<'PY'
import json, struct, sys, zlib
lines = open(sys.argv[1], errors="replace").read().replace("\r", "").split("\n")
gone = next(l for l in lines if l.startswith("GONE|")).split("|")
pages = [l.split("|")[2] for l in lines if l.startswith("PAGE|")]
ino = int(gone[2])
crc = lambda b: zlib.crc32(b, 0xFFFFFFFF) ^ 0xFFFFFFFF

def nodes(image):
    """The deleted inode's inode nodes whose header and node CRCs hold (this flash is little-endian)."""
    found, at = 0, image.find(b"\x85\x19")
    while 0 <= at <= len(image) - 68:
        if at % 4 == 0:
            magic, kind, total, hcrc = struct.unpack_from("<HHII", image, at)
            if crc(image[at:at + 8]) == hcrc and kind | 0x2000 == 0xE002 \
                    and struct.unpack_from("<I", image, at + 12)[0] == ino \
                    and crc(image[at:at + 60]) == struct.unpack_from("<I", image, at + 64)[0]:
                found += 1
        at = image.find(b"\x85\x19", at + 1)
    return found

snaps = open(sys.argv[2], "rb").read()
counts = [nodes(snaps[k << 20:(k + 1) << 20]) for k in range(len(snaps) >> 20)]
print("deleted file's nodes left, by copy:", counts)
first = counts[0]
pick = next((k for k, n in enumerate(counts) if 0 < n < first), None)
if pick is None:
    sys.exit("no copy holds part of the deleted file's nodes")
open(sys.argv[4], "wb").write(snaps[pick << 20:(pick + 1) << 20])
json.dump({"kernel": sys.argv[5], "deleted": {"path": gone[1], "inode": ino, "size": int(gone[3]),
           "sha256": gone[4], "pages": pages}, "nodes_after_deletion": first, "nodes_left": counts[pick],
           "rewrites": pick * 10}, open(sys.argv[3], "w"), indent=1)
PY
xz -9 -c chosen.img > /out/jffs2-gc.img.xz
echo "made /out/jffs2-gc.img.xz"
