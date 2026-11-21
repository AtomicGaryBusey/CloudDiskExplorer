#!/bin/bash
# Build tests/fixtures/jffs2-nand.img.xz: a JFFS2 Linux wrote on NAND flash, dumped as a chip-off read gives it:
# each 2,048-byte page followed by its 64 bytes of out-of-band data (nanddump --oob), and jffs2-nand.json: the
# kernel's own view after a remount (as make-jffs2-kernel.sh records it), a deleted file's SHA-256 read just before
# its deletion, and the chip's page, out-of-band and erase block sizes. The NAND is nandsim, Linux's NAND
# simulator, as a Samsung K9F1G08 (128 MiB, 2 KiB pages, 64 bytes out of band, 128 KiB erase blocks), erased with
# flash_erase -j (JFFS2's cleanmarkers in the out-of-band areas). Alpine's kernels have no NAND support: this is
# Ubuntu 24.04's arm64 kernel (linux-modules-extra has nandsim) in QEMU, with BusyBox and mtd-utils as its userland.
# Needs Docker; downloads Ubuntu's kernel and module packages, QEMU, BusyBox and mtd-utils (about 300-400 MB) into
# the container. Run from the repo root:
#   docker run --rm -v "$PWD/tests/fixtures:/out" ubuntu:24.04 bash /out/make-jffs2-nand.sh
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
KPKG=$(apt-cache depends linux-image-generic | awk '/Depends: linux-image-[0-9]/ {print $2; exit}')
KV=${KPKG#linux-image-}
apt-get install -y -qq --no-install-recommends "$KPKG" "linux-modules-$KV" "linux-modules-extra-$KV" \
    qemu-system-arm busybox-static mtd-utils kmod cpio xz-utils zstd python3 >/dev/null
W=$(mktemp -d); cd $W
mkdir -p root/bin root/mod root/mnt root/proc root/sys root/dev root/lib
cp /bin/busybox root/bin/busybox && for a in sh mount umount mkdir rmdir echo printf cat rm mv ln dd truncate sync find \
    stat sha256sum cut grep readlink insmod sleep mknod seq head yes ls poweroff chmod chown touch tr date; do \
    ln -s busybox root/bin/$a; done
for tool in flash_erase nanddump; do
    cp "$(command -v $tool)" root/bin/
    for lib in $(ldd "$(command -v $tool)" | awk '$3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' | sort -u); do
        mkdir -p root$(dirname $lib) && cp -L $lib root$lib
    done
done
order=()
want() {
    local m=$1 d
    [[ " ${order[*]-} " == *" $m "* ]] && return
    local f=$(modinfo -k "$KV" -n "$m" 2>/dev/null) || return 0
    [[ $f == /* ]] || return 0                          # built in
    for d in $(modinfo -k "$KV" -F depends "$m" | tr , ' '); do want "$d"; done
    order+=("$m")
    case $f in *.xz) xz -dc "$f";; *.gz) gzip -dc "$f";; *.zst) zstd -qdc "$f";; *) cat "$f";; esac > root/mod/$m.ko
}
for m in virtio_mmio virtio_blk mtd nandsim jffs2; do want $m; done
echo "kernel $KV, modules: ${order[*]}"
modinfo -k "$KV" -F parm nandsim | grep -E '^(id_bytes|first_id_byte)' || true
cat > root/init <<EOF
#!/bin/sh
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t devtmpfs dev /dev
date -s "@\$now" >/dev/null
for m in ${order[*]}; do
    case \$m in nandsim) insmod /mod/\$m.ko id_bytes=0xec,0xf1,0x00,0x95;; *) insmod /mod/\$m.ko;; esac
done
for i in 1 2 3 4 5; do [ -b /dev/vda ] && break; sleep 1; done
cat /proc/mtd
echo "GEOMETRY|\$(cat /sys/class/mtd/mtd0/writesize)|\$(cat /sys/class/mtd/mtd0/oobsize)|\$(cat /sys/class/mtd/mtd0/erasesize)|\$(cat /sys/class/mtd/mtd0/size)"
flash_erase -q -j /dev/mtd0 0 0
mount -t jffs2 mtd0 /mnt || { echo MOUNT-FAILED; poweroff -f; }
cd /mnt
mkdir -p etc var/log
printf 'line one\nline two\n' > etc/hosts
yes 'a compressible line of text for zlib' | head -c 50000 > var/log/big.log
dd if=/dev/urandom of=etc/random.bin bs=1000 count=30 2>/dev/null
yes 0123456789 | head -c 20000 > etc/middle.txt; sync
printf 'REWRITTEN' | dd of=etc/middle.txt bs=1 seek=10000 conv=notrunc 2>/dev/null
dd if=/dev/urandom of=etc/gone.bin bs=1000 count=12 2>/dev/null; sync
echo "DELETED|etc/gone.bin|\$(stat -c %s etc/gone.bin)|\$(sha256sum etc/gone.bin | cut -d' ' -f1)"
rm etc/gone.bin
sync; cd /; umount /mnt
mount -t jffs2 mtd0 /mnt
echo '=====MANIFEST====='
cd /mnt; find . | while read p; do
    t=\$(stat -c '%F|%a|%u|%g|%s|%Y' "\$p")
    case "\$t" in
        regular*) echo "\$p|\$t|\$(sha256sum "\$p")";;
        symbolic*) echo "\$p|\$t|\$(readlink "\$p")";;
        *) echo "\$p|\$t|";;
    esac
done
echo '=====END====='
cd /; umount /mnt
nanddump -q --oob -f /dev/vda /dev/mtd0 && echo DUMPED
poweroff -f
EOF
chmod +x root/init
(cd root && find . | cpio -o -H newc 2>/dev/null | gzip -9) > initrd.gz
truncate -s 160M dump.img
timeout 1800 qemu-system-aarch64 -M virt -cpu cortex-a57 -m 1024 -nographic -no-reboot -nic none \
    -kernel /boot/vmlinuz-$KV -initrd initrd.gz -append "console=ttyAMA0 quiet now=$(date +%s)" \
    -drive file=dump.img,if=none,format=raw,id=d -device virtio-blk-device,drive=d > console.txt 2>&1 || true
grep -q '^DUMPED' <(tr -d '\r' < console.txt) || { tail -40 console.txt; echo "the VM did not finish"; exit 1; }
python3 - console.txt dump.img /out/jffs2-nand.json chip.img "$KV" <<'PY'
import json, sys
lines = open(sys.argv[1], errors="replace").read().replace("\r", "").split("\n")
_, page, oob, erase, size = next(l for l in lines if l.startswith("GEOMETRY|")).split("|")
page, oob, erase, size = int(page), int(oob), int(erase), int(size)
body = lines[lines.index("=====MANIFEST=====") + 1:lines.index("=====END=====")]
out = {"kernel": sys.argv[5], "page": page, "oob": oob, "erase_block": erase, "size": size, "entries": {}, "deleted": {}}
for line in body:
    path, kind, mode, uid, gid, fsize, mtime, rest = line.split("|", 7)
    entry = {"kind": kind, "mode": int(mode, 8), "uid": int(uid), "gid": int(gid), "size": int(fsize), "mtime": int(mtime)}
    if kind.startswith("regular"):
        entry["sha256"] = rest.split()[0]
    out["entries"][path[1:] or "/"] = entry
for line in lines:
    if line.startswith("DELETED|"):
        _, path, fsize, sha = line.split("|")
        out["deleted"]["/" + path] = {"size": int(fsize), "sha256": sha}
dump = size // page * (page + oob)
open(sys.argv[4], "wb").write(open(sys.argv[2], "rb").read(dump))
json.dump(out, open(sys.argv[3], "w"), indent=1, sort_keys=True)
print(len(out["entries"]), "entries;", f"{page}+{oob} bytes a page, {dump} bytes dumped")
PY
xz -9 -T0 -c chip.img > /out/jffs2-nand.img.xz
echo "made /out/jffs2-nand.img.xz"
