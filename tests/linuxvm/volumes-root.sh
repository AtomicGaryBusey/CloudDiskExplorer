#!/usr/bin/env bash
# The throwaway VM's root file system for the volume layers: python:3.12-slim, Ubuntu's kernel modules, and this
# machine's own lvm, mdadm, cryptsetup, dmsetup and thin tools with their libraries, copied in (never run here).
#   volumes-root.sh DEBS WORK    DEBS: linux-image, linux-modules, kmod, libkmod2; WORK: root.img and vmlinuz go there
# Needs no root and no network: `docker create` and `export` only (no container is run), dpkg-deb -x and mkfs.ext4 -d.
set -euo pipefail
debs=$(realpath "$1"); work=$2; mkdir -p "$work"; work=$(realpath "$work")
image=${CDEXP_VM_IMAGE:-python:3.12-slim}
root=$work/rootfs; un=$work/debroot
rm -rf "$root" "$un"; mkdir -p "$root" "$un"
id=$(docker create --pull never --network none "$image" true)
docker export "$id" | tar -x -C "$root" --exclude='dev/*'
docker rm "$id" >/dev/null
for d in "$debs"/linux-image-*.deb "$debs"/linux-modules-[0-9]*.deb "$debs"/kmod_*.deb "$debs"/libkmod2_*.deb; do
    dpkg-deb -x "$d" "$un"
done
kernel=$(cd "$un/lib/modules" && echo *)
cp "$un/boot/vmlinuz-$kernel" "$work/vmlinuz"
cp -a "$un/usr/bin/." "$root/usr/bin/" 2>/dev/null || true
for d in bin sbin; do [ -d "$un/$d" ] && cp -a "$un/$d/." "$root/usr/$d/"; done
for d in "$un/usr/sbin" ; do [ -d "$d" ] && cp -a "$d/." "$root/usr/sbin/"; done
for d in "$un/lib/aarch64-linux-gnu" "$un/usr/lib/aarch64-linux-gnu"; do
    [ -d "$d" ] && cp -a "$d/." "$root/usr/lib/aarch64-linux-gnu/"
done
m=$root/usr/lib/modules/$kernel; mkdir -p "$m/kernel"
cp -a "$un/lib/modules/$kernel/"modules.* "$m/"
for d in crypto lib fs/ext4 fs/jbd2 fs/mbcache.ko.zst drivers/md drivers/block arch; do
    [ -e "$un/lib/modules/$kernel/kernel/$d" ] || continue
    mkdir -p "$(dirname "$m/kernel/$d")"; cp -a "$un/lib/modules/$kernel/kernel/$d" "$m/kernel/$d"
done
/sbin/depmod -b "$root/usr" "$kernel" 2>/dev/null || /sbin/depmod -b "$root" "$kernel"
# This machine's tools run with this machine's own C library, beside the image's: a wrapper for each.
host=$root/opt/host; mkdir -p "$host/bin" "$host/lib"
for tool in lvm mdadm cryptsetup integritysetup dmsetup pdata_tools sfdisk mkfs.ext4 losetup; do
    path=$(realpath "$(command -v "$tool" || echo "/usr/sbin/$tool")")
    cp -L "$path" "$host/bin/$tool"
    ldd "$path" | awk '$3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' | while read -r so; do
        [ -e "$host/lib/$(basename "$so")" ] || cp -L "$so" "$host/lib/"
    done
done
wrap() {        # wrap NAME TOOL: /usr/sbin/NAME runs /opt/host/bin/TOOL as NAME
    printf '#!/bin/sh\nexec /opt/host/lib/ld-linux-aarch64.so.1 --library-path /opt/host/lib --argv0 %s /opt/host/bin/%s "$@"\n' \
        "$1" "$2" > "$root/usr/sbin/$1"; chmod 755 "$root/usr/sbin/$1"
}
rm -f "$root/usr/sbin/losetup" "$root/usr/sbin/mkfs.ext4" "$root/usr/sbin/sfdisk"
for t in mdadm cryptsetup integritysetup dmsetup sfdisk mkfs.ext4 losetup lvm; do wrap $t $t; done
for t in pvcreate vgcreate lvcreate lvs vgs pvs lvchange vgchange lvremove lvextend lvreduce lvrename lvconvert \
         pvmove vgextend vgreduce vgrename pvchange vgcfgbackup vgck vgsplit vgmerge vgimportclone pvresize pvck; do
    wrap $t lvm
done
for t in thin_check thin_dump thin_repair thin_restore cache_check cache_dump cache_writeback cache_repair; do
    printf '#!/bin/sh\nexec /opt/host/lib/ld-linux-aarch64.so.1 --library-path /opt/host/lib /opt/host/bin/pdata_tools %s "$@"\n' \
        "$t" > "$root/usr/sbin/$t"; chmod 755 "$root/usr/sbin/$t"
done
mkdir -p "$root/etc/lvm"
cat > "$root/etc/lvm/lvm.conf" <<'C'
devices { use_devicesfile=0 obtain_device_list_from_udev=0 external_device_info_source="none" scan=["/dev"]
          md_component_detection=1 issue_discards=0 }
activation { udev_sync=0 udev_rules=0 verify_udev_operations=0 monitoring=0 raid_fault_policy="warn" }
global { use_lvmpolld=0 locking_dir="/run/lvm" event_activation=0 }
backup { backup=0 archive=0 }
C
mkdir -p "$root/proc" "$root/sys" "$root/dev" "$root/run" "$root/tmp"
cat > "$root/usr/sbin/cdexp-init" <<'I'
#!/bin/sh
# PID 1: run the guest program from the job disk (/dev/vdb, a tar), its results go to /dev/vdc, power off.
export PATH=/usr/local/bin:/usr/sbin:/usr/bin LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t tmpfs -o size=2800m tmp /tmp; mount -t tmpfs run /run
[ -e /dev/vdb ] || mount -t devtmpfs dev /dev
echo 3 > /proc/sys/kernel/printk
mkdir -p /tmp/job /run/lvm /run/lock /run/cryptsetup; cd /tmp
tar -x -C /tmp/job -f /dev/vdb
python3 -I /tmp/job/volguest.py /tmp/job/job.json /dev/vdc
echo "guest exit $?"
sync; echo o > /proc/sysrq-trigger; sleep 5
I
chmod 755 "$root/usr/sbin/cdexp-init"
rm -f "$work/root.img"
mkfs.ext4 -q -d "$root" -E root_owner=0:0 -O ^has_journal "$work/root.img" 700M
echo "$work/root.img: kernel $kernel"
