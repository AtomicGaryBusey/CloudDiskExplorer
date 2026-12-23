#!/usr/bin/env bash
# The throwaway VM's root file system: python:3.12-slim with Ubuntu's file system tools and kernel modules put in it.
#   build-root.sh DEBS WORK      DEBS: the .deb files (README.md lists them); WORK: root.img and vmlinuz are made there
# Needs no root and no network: `docker create` and `export` only (no container is run), dpkg-deb -x and mkfs.ext4 -d.
set -euo pipefail
debs=$(realpath "$1"); work=$2; mkdir -p "$work"; work=$(realpath "$work")
image=${CDEXP_VM_IMAGE:-python:3.12-slim}
root=$work/rootfs; un=$work/debroot
rm -rf "$root" "$un"; mkdir -p "$root" "$un"
id=$(docker create --pull never --network none "$image" true)
docker export "$id" | tar -x -C "$root" --exclude='dev/*'
docker rm "$id" >/dev/null
for d in "$debs"/*.deb; do dpkg-deb -x "$d" "$un"; done
kernel=$(cd "$un/lib/modules" && echo *)
[ -f "$un/boot/vmlinuz-$kernel" ] && cp "$un/boot/vmlinuz-$kernel" "$work/vmlinuz"
# The image has /bin, /sbin and /lib as links into /usr: the packages' go there. Only the modules a file system needs.
for d in bin sbin lib; do
    [ -d "$un/$d" ] && [ "$d" != lib ] && cp -a "$un/$d/." "$root/usr/$d/"
    [ -d "$un/usr/$d" ] && cp -a "$un/usr/$d/." "$root/usr/$d/"
done
cp -a "$un/lib/aarch64-linux-gnu/." "$root/usr/lib/aarch64-linux-gnu/" 2>/dev/null || true
m=$root/usr/lib/modules/$kernel; mkdir -p "$m/kernel"
cp -a "$un/lib/modules/$kernel/"modules.* "$m/"
for d in fs crypto lib drivers/mtd drivers/block arch; do
    [ -d "$un/lib/modules/$kernel/kernel/$d" ] || continue
    mkdir -p "$m/kernel/$d"; cp -a "$un/lib/modules/$kernel/kernel/$d/." "$m/kernel/$d/"
done
# Libraries of the packages that are not among them (e2fsprogs's own, xfs_io's libdevmapper): this machine's copies.
for so in libext2fs.so.2 libcom_err.so.2 libe2p.so.2 libss.so.2 libdevmapper.so.1.02.1; do
    [ -e "$root/usr/lib/aarch64-linux-gnu/$so" ] || cp -L "/lib/aarch64-linux-gnu/$so" "$root/usr/lib/aarch64-linux-gnu/"
done
# util-linux's mkfs.cramfs, which the image leaves out: this machine's, where it has one (the cramfs cases need it).
[ -e "$root/usr/sbin/mkfs.cramfs" ] || cp -L "$(command -v mkfs.cramfs || echo /usr/sbin/mkfs.cramfs)" "$root/usr/sbin/" || true
/sbin/depmod -b "$root/usr" "$kernel" 2>/dev/null || /sbin/depmod -b "$root" "$kernel"
mkdir -p "$root/mnt/t" "$root/mnt/s" "$root/proc" "$root/sys" "$root/dev" "$root/run" "$root/tmp"
here=$(dirname "$(realpath "$0")")
# init mounts /proc, /sys and tmpfs, then runs the guest's program from the job disk (never from this image, so a
# change of guest.py needs no rebuild)
install -m 755 "$here/init.sh" "$root/usr/sbin/cdexp-init"
rm -f "$work/root.img"
mkfs.ext4 -q -d "$root" -E root_owner=0:0 -O ^has_journal "$work/root.img" 700M
echo "$work/root.img: kernel $kernel"
