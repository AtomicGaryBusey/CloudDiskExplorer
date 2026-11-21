#!/bin/bash
# Build tests/fixtures/jffs2-deleted.img.xz: a JFFS2 on which Linux deleted files, with no garbage collection after
# (4 MiB of flash for well under 1 MiB of data), and jffs2-deleted.json: the kernel's own view after a remount (as
# make-jffs2-kernel.sh records it) and, under "deleted", each deleted file's path, size and SHA-256, read by the
# kernel just before it was deleted: the reference for cdexp/jffs2.py's deleted files. The workload deletes a small
# file, a file of several nodes, a folder of two files, a file rewritten and one truncated before deletion, a name
# then reused by a new file, one name of a hard-linked file, and renames a file (whose old name is not a deleted
# file). Same machine as make-jffs2-kernel.sh (Alpine 3.20's linux-lts arm64 in QEMU, block2mtd, 64 KiB erase
# blocks); needs Docker and downloads the same packages (about 118 MB). Run from the repo root:
#   docker run --rm -v "$PWD/tests/fixtures:/out" alpine:3.20 sh -c 'apk add -q bash && bash /out/make-jffs2-deleted.sh'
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
gone() { for p in "\$@"; do echo "DELETED|\$p|\$(stat -c %s "\$p")|\$(sha256sum "\$p" | cut -d' ' -f1)"; done; }
mkdir -p etc keep
printf 'line one\nline two\n' > etc/hosts
# a small file
echo 'soon gone' > etc/gone.txt; sync; gone etc/gone.txt; rm etc/gone.txt
# a file of several nodes (one node holds at most 4 KiB)
dd if=/dev/urandom of=etc/big.bin bs=1000 count=40 2>/dev/null; sync; gone etc/big.bin; rm etc/big.bin
# a folder of two files
mkdir gone-dir; echo first > gone-dir/a.txt; yes 'b line' | head -c 9000 > gone-dir/b.txt; sync
gone gone-dir/a.txt gone-dir/b.txt; rm -r gone-dir
# rewritten in its middle, then deleted: its last contents
yes 0123456789 | head -c 20000 > etc/rewritten.txt; sync
printf 'REWRITTEN' | dd of=etc/rewritten.txt bs=1 seek=10000 conv=notrunc 2>/dev/null; sync
gone etc/rewritten.txt; rm etc/rewritten.txt
# truncated, then deleted
yes 'truncated line' | head -c 10000 > etc/truncated.txt; sync; truncate -s 100 etc/truncated.txt; sync
gone etc/truncated.txt; rm etc/truncated.txt
# a name deleted, then reused by a new file
echo 'the first file of this name' > etc/reused.txt; sync; gone etc/reused.txt; rm etc/reused.txt; sync
echo 'the second' > etc/reused.txt
# one name of a hard-linked file: the file lives on under the other
echo 'linked twice' > keep/linked.txt; ln keep/linked.txt etc/link.txt; sync; rm etc/link.txt
# renamed: the old name is no deleted file
echo 'renamed' > etc/old-name.txt; sync; mv etc/old-name.txt keep/new-name.txt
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
python3 -c "import sys; sys.stdout.buffer.write(b'\xff' * (4 << 20))" > flash.img
timeout 900 qemu-system-aarch64 -M virt -cpu cortex-a57 -m 512 -nographic -no-reboot -nic none \
    -kernel /boot/vmlinuz-lts -initrd initrd.gz -append "console=ttyAMA0 quiet now=$(date +%s)" \
    -drive file=flash.img,if=none,format=raw,id=d -device virtio-blk-device,drive=d > console.txt 2>&1 || true
grep -q '=====END=====' console.txt || { tail -40 console.txt; echo "the VM did not finish"; exit 1; }
python3 - console.txt /out/jffs2-deleted.json "$KV" <<'PY'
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
out["deleted"] = {}
for line in lines:
    if line.startswith("DELETED|"):
        _, path, size, sha = line.split("|")
        out["deleted"]["/" + path] = {"size": int(size), "sha256": sha}
json.dump(out, open(sys.argv[2], "w"), indent=1, sort_keys=True)
print(len(out["entries"]), "entries")
PY
grep -E "^mtd|^dev:" console.txt || true
xz -9 -c flash.img > /out/jffs2-deleted.img.xz
echo "made /out/jffs2-deleted.img.xz"
