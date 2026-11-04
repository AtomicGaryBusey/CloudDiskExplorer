#!/bin/bash
# Build tests/fixtures/jffs2-kernel.img.xz: a JFFS2 that Linux wrote and used (Alpine 3.20's linux-lts arm64 kernel
# in QEMU, the image given to it as flash through block2mtd: 64 KiB erase blocks, 1 MiB; Debian's kernel has no
# block2mtd, mtdram or phram), and jffs2-kernel.json, the
# kernel's own view of it after a remount (each path's type, mode, owner, size, mtime, link target and SHA-256), as
# the reference for cdexp/jffs2.py. The workload rewrites a file in its middle, truncates one and writes past the
# end (the case dissect.jffs reads wrong), writes one file 300 times so the kernel collects garbage, deletes,
# renames, hard-links, and makes a symbolic link, a device node and a FIFO.
# Needs Docker (no privileges: QEMU emulates the machine); downloads Alpine's linux-lts, qemu-system-aarch64,
# busybox-static and their dependencies (about 118 MB; linux-firmware-none keeps the kernel's firmware out) into the
# container. Run from the repo root:
#   docker run --rm -v "$PWD/tests/fixtures:/out" alpine:3.20 sh -c 'apk add -q bash && bash /out/make-jffs2-kernel.sh'
set -euo pipefail
apk add -q linux-firmware-none linux-lts qemu-system-aarch64 busybox-static kmod cpio xz python3 >/dev/null
W=$(mktemp -d); cd $W
KV=$(ls /lib/modules | head -1)
mkdir -p root/bin root/mod root/mnt root/proc root/sys root/dev
cp /bin/busybox.static root/bin/busybox && for a in sh mount umount mkdir rmdir echo printf cat rm mv ln dd truncate sync find \
    stat sha256sum readlink insmod sleep mknod seq head yes ls poweroff chmod chown touch tr date; do ln -s busybox root/bin/$a; done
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
cat > root/init <<EOF
#!/bin/sh
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t devtmpfs dev /dev
date -s "@\$now" >/dev/null           # the VM has no clock driver loaded: the build's time, from the command line
for m in ${order[*]}; do [ \$m = block2mtd ] || insmod /mod/\$m.ko; done
for i in 1 2 3 4 5; do [ -b /dev/vda ] && break; sleep 1; done
insmod /mod/block2mtd.ko block2mtd=/dev/vda,65536
sleep 1
cat /proc/mtd
mount -t jffs2 mtd0 /mnt || { echo MOUNT-FAILED; poweroff -f; }
cd /mnt
mkdir -p etc/sub var/log
printf 'line one\nline two\n' > etc/hosts
yes 'a compressible line of text for zlib' | head -c 200000 > var/log/big.log
dd if=/dev/urandom of=etc/random.bin bs=1000 count=30 2>/dev/null
# a rewrite in the middle
yes 0123456789 | head -c 20000 > etc/middle.txt; sync
printf 'REWRITTEN' | dd of=etc/middle.txt bs=1 seek=10000 conv=notrunc 2>/dev/null
# written, overwritten, cut to 5 bytes, written at 8: hello, three zeros, X
printf 'hello world, longer than five' > etc/trunc.txt; sync
printf 'HELLO' | dd of=etc/trunc.txt bs=1 seek=0 conv=notrunc 2>/dev/null
printf 'hello' | dd of=etc/trunc.txt bs=1 seek=0 conv=notrunc 2>/dev/null; sync
truncate -s 5 etc/trunc.txt; sync
printf 'X' | dd of=etc/trunc.txt bs=1 seek=8 conv=notrunc 2>/dev/null
# a sparse file: a hole in its middle
printf 'start' > etc/sparse.bin; printf 'end' | dd of=etc/sparse.bin bs=1 seek=100000 conv=notrunc 2>/dev/null
# deleted, renamed, linked
echo 'soon gone' > etc/gone.txt; sync; rm etc/gone.txt
echo 'renamed' > etc/old-name.txt; sync; mv etc/old-name.txt etc/sub/new-name.txt
ln etc/hosts etc/hosts.hardlink
ln -s ../etc/hosts var/hosts-link
mknod etc/sub/null c 1 3; mknod etc/sub/fifo p
chmod 640 etc/hosts; chown 1000:100 etc/sub/new-name.txt
mkdir gone-dir; echo inner > gone-dir/f; sync; rm -r gone-dir
# one file written 300 times on 1 MiB of flash: the kernel collects garbage
# (random, so it does not compress: 300 times 3,000 bytes is most of the flash)
for i in \$(seq 1 300); do dd if=/dev/urandom of=counter.txt bs=3000 count=1 2>/dev/null; done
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
poweroff -f
EOF
chmod +x root/init
(cd root && find . | cpio -o -H newc 2>/dev/null | gzip -9) > initrd.gz
python3 -c "import sys; sys.stdout.buffer.write(b'\xff' * (1 << 20))" > flash.img
timeout 900 qemu-system-aarch64 -M virt -cpu cortex-a57 -m 512 -nographic -no-reboot -nic none \
    -kernel /boot/vmlinuz-lts -initrd initrd.gz -append "console=ttyAMA0 quiet now=$(date +%s)" \
    -drive file=flash.img,if=none,format=raw,id=d -device virtio-blk-device,drive=d > console.txt 2>&1 || true
grep -q '=====END=====' console.txt || { tail -40 console.txt; echo "the VM did not finish"; exit 1; }
python3 - console.txt /out/jffs2-kernel.json "$KV" <<'PY'
import json, sys
lines = open(sys.argv[1], errors="replace").read().replace("\r", "").split("\n")
body = lines[lines.index("=====MANIFEST=====") + 1:lines.index("=====END=====")]
out = {"kernel": sys.argv[3], "entries": {}}
for line in body:
    path, kind, mode, uid, gid, size, mtime, rest = line.split("|", 7)
    entry = {"kind": kind, "mode": int(mode, 8), "uid": int(uid), "gid": int(gid), "size": int(size),
             "mtime": int(mtime)}
    if kind.startswith("regular"):
        entry["sha256"] = rest.split()[0]
    elif kind.startswith("symbolic"):
        entry["link"] = rest
    out["entries"][path[1:] or "/"] = entry
json.dump(out, open(sys.argv[2], "w"), indent=1, sort_keys=True)
print(len(out["entries"]), "entries")
PY
grep -E "^mtd|^dev:" console.txt || true
xz -9 -c flash.img > /out/jffs2-kernel.img.xz
echo "made /out/jffs2-kernel.img.xz"
