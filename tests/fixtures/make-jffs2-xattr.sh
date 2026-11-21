#!/bin/bash
# Build tests/fixtures/jffs2-xattr.img.xz: a JFFS2 on which Linux set extended attributes (CONFIG_JFFS2_FS_XATTR: its
# attribute nodes, 0xE008, and the references tying them to inodes, 0xE009), and jffs2-xattr.json: the kernel's own
# view after a remount (as make-jffs2-kernel.sh records it) and, under "attributes", getfattr's names and values (hex)
# of each path, read after the remount, and under "deleted", those of a file read just before it was deleted. The
# workload sets user, trusted and security attributes and an empty one, gives two files the same attribute (the
# kernel shares one attribute node between them), changes a value, removes an attribute, sets one on a folder, and
# deletes a file that had attributes. Same machine as make-jffs2-kernel.sh (Alpine 3.20's linux-lts arm64 in QEMU,
# block2mtd, 64 KiB erase blocks, here 4 MiB), with getfattr and setfattr from Alpine's attr package; needs Docker
# and downloads the same packages and attr (about 118 MB). Run from the repo root:
#   docker run --rm -v "$PWD/tests/fixtures:/out" alpine:3.20 sh -c 'apk add -q bash && bash /out/make-jffs2-xattr.sh'
set -euo pipefail
apk add -q linux-firmware-none linux-lts qemu-system-aarch64 busybox-static kmod cpio xz python3 attr >/dev/null
grep -hq '^CONFIG_JFFS2_FS_XATTR=y' /boot/config* || { echo 'this kernel has no JFFS2 xattr support'; exit 1; }
W=$(mktemp -d); cd $W
KV=$(ls /lib/modules | head -1)
mkdir -p root/bin root/mod root/mnt root/proc root/sys root/dev root/lib root/usr/lib
cp /usr/bin/getfattr /usr/bin/setfattr root/bin/ && cp /lib/ld-musl-*.so.1 root/lib/
for lib in $(ldd /usr/bin/getfattr /usr/bin/setfattr 2>/dev/null | awk '$3 ~ /^\// {print $3}' | sort -u); do
    mkdir -p root$(dirname $lib) && cp -L $lib root$lib                   # what the two need beside musl
done
cp /bin/busybox.static root/bin/busybox && for a in sh mount umount mkdir rmdir echo printf cat rm mv ln dd truncate sync find \
    stat sha256sum cut grep readlink insmod sleep mknod seq head yes ls poweroff chmod chown touch tr date; do ln -s busybox root/bin/$a; done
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
mkdir -p etc keep
echo 'attributes' > etc/attrs.txt
setfattr -n user.colour -v blue etc/attrs.txt
setfattr -n user.empty etc/attrs.txt
setfattr -n trusted.tag -v t1 etc/attrs.txt
setfattr -n security.label -v secret etc/attrs.txt || echo 'security attribute not set'
echo 'same attribute' > etc/same-a.txt; echo 'same attribute' > etc/same-b.txt
setfattr -n user.shared -v one-value etc/same-a.txt; setfattr -n user.shared -v one-value etc/same-b.txt
echo 'changed' > etc/changed.txt; setfattr -n user.v -v first etc/changed.txt; sync
setfattr -n user.v -v second etc/changed.txt
echo 'removed' > etc/removed.txt; setfattr -n user.gone -v was-here etc/removed.txt
setfattr -n user.stays -v here etc/removed.txt; sync; setfattr -x user.gone etc/removed.txt
setfattr -n user.folder -v yes keep
echo 'deleted with its attributes' > etc/deleted.txt; setfattr -n user.secret -v hidden etc/deleted.txt
setfattr -n trusted.t -v 0x00ff10 etc/deleted.txt; sync
echo "DELETED|etc/deleted.txt|\$(getfattr -d -m - -e hex etc/deleted.txt 2>/dev/null | grep = | tr '\n' ' ')"
rm etc/deleted.txt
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
    echo "ATTRS|\$p|\$(getfattr -h -d -m - -e hex "\$p" 2>/dev/null | grep = | tr '\n' ' ')"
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
python3 - console.txt /out/jffs2-xattr.json "$KV" <<'PY'
import json, sys
lines = open(sys.argv[1], errors="replace").read().replace("\r", "").split("\n")
body = lines[lines.index("=====MANIFEST=====") + 1:lines.index("=====END=====")]
out = {"kernel": sys.argv[3], "entries": {}}
for line in body:
    if line.startswith("ATTRS|"):
        continue
    path, kind, mode, uid, gid, size, mtime, rest = line.split("|", 7)
    entry = {"kind": kind, "mode": int(mode, 8), "uid": int(uid), "gid": int(gid), "size": int(size),
             "mtime": int(mtime)}
    if kind.startswith("regular"):
        entry["sha256"] = rest.split()[0]
    elif kind.startswith("symbolic"):
        entry["link"] = rest
    out["entries"][path[1:] or "/"] = entry
def attrs(text):
    found = {}
    for pair in text.split():
        name, value = pair.split("=", 1)
        found[name] = value[2:] if value.startswith("0x") else value.strip('"').encode().hex()
    return found
out["attributes"], out["deleted"] = {}, {}
for line in lines:
    if line.startswith("DELETED|"):
        _, path, text = line.split("|", 2)
        out["deleted"]["/" + path] = attrs(text)
    elif line.startswith("ATTRS|"):
        _, path, text = line.split("|", 2)
        out["attributes"][path[1:] or "/"] = attrs(text)
json.dump(out, open(sys.argv[2], "w"), indent=1, sort_keys=True)
print(len(out["entries"]), "entries")
PY
grep -E "^mtd|^dev:" console.txt || true
xz -9 -c flash.img > /out/jffs2-xattr.img.xz
echo "made /out/jffs2-xattr.img.xz"
