#!/bin/sh
# Makes tests/fixtures/f2fs-encrypted.img.gz: an F2FS image with an fscrypt-encrypted folder (v2 policy, AES-256-XTS
# contents, AES-256-CTS names, Android's file-based encryption's defaults) that Linux itself wrote, as make-f2fs.sh
# does: Debian 12's 6.1 kernel under QEMU, with a small helper compiled here (fsc: the three ioctls of
# <linux/fscrypt.h>; Debian has no fscryptctl) to add a test key (64 bytes, made here; not secret) and set the
# policy. f2fs-encrypted-names.txt lists each inode's name as Linux shows it with the key and, after the key
# is removed, without it (the no-key name: base64url of the dentry hash and the encrypted name, or of its first 149
# bytes and a SHA-256 of the rest for a long one), with the symlink's target both ways; and gone.txt, deleted after,
# with its no-key name ("deleted INODE PATH").
#
#   docker run --rm -v "$PWD/tests/fixtures:/out" cdexp-linuxfs sh /out/make-f2fs-encrypted.sh
set -eu
case "$(uname -m)" in
  aarch64) KPKG=linux-image-arm64; QPKG=qemu-system-arm; QEMU="qemu-system-aarch64 -M virt -cpu max"; CON=ttyAMA0 ;;
  *) KPKG=linux-image-amd64; QPKG=qemu-system-x86; QEMU=qemu-system-x86_64; CON=ttyS0 ;;
esac
command -v mkfs.f2fs >/dev/null && command -v gcc >/dev/null && ls /boot/vmlinuz-* >/dev/null 2>&1 || {
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends f2fs-tools gcc libc6-dev \
    linux-libc-dev $QPKG $KPKG busybox-static cpio kmod gzip xz-utils >/dev/null; }
KVER=$(ls /lib/modules | head -1)
WORK=$(mktemp -d)
cd "$WORK"

mkdir -p root/bin root/proc root/sys root/dev root/mnt root/tmp root/lib/modules
cp /bin/busybox root/bin/busybox
cat > fsc.c <<'C'
/* fsc add MOUNT < key (prints the key identifier) | fsc policy IDENTIFIER DIR | fsc remove IDENTIFIER MOUNT */
#include <fcntl.h>
#include <linux/fscrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
static void id(const char *hex, unsigned char *out) {
  for (int i = 0; i < FSCRYPT_KEY_IDENTIFIER_SIZE; i++) sscanf(hex + 2 * i, "%2hhx", &out[i]);
}
int main(int argc, char **argv) {
  if (argc < 3) return 2;
  if (!strcmp(argv[1], "add")) {
    struct fscrypt_add_key_arg *arg = calloc(1, sizeof(*arg) + 64);
    arg->key_spec.type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
    arg->raw_size = read(0, arg->raw, 64);
    int fd = open(argv[2], O_RDONLY);
    if (arg->raw_size != 64) { fprintf(stderr, "add: the key is %u bytes, not 64\n", arg->raw_size); return 1; }
    if (fd < 0 || ioctl(fd, FS_IOC_ADD_ENCRYPTION_KEY, arg)) { perror("add"); return 1; }
    for (int i = 0; i < FSCRYPT_KEY_IDENTIFIER_SIZE; i++) printf("%02x", arg->key_spec.u.identifier[i]);
    printf("\n");
  } else if (!strcmp(argv[1], "policy") && argc == 4) {
    struct fscrypt_policy_v2 p = {.version = FSCRYPT_POLICY_V2,
      .contents_encryption_mode = FSCRYPT_MODE_AES_256_XTS, .filenames_encryption_mode = FSCRYPT_MODE_AES_256_CTS,
      .flags = FSCRYPT_POLICY_FLAGS_PAD_32};
    id(argv[2], p.master_key_identifier);
    int fd = open(argv[3], O_RDONLY);
    if (ioctl(fd, FS_IOC_SET_ENCRYPTION_POLICY, &p)) { perror("policy"); return 1; }
  } else if (!strcmp(argv[1], "remove") && argc == 4) {
    struct fscrypt_remove_key_arg r = {.key_spec.type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER};
    id(argv[2], r.key_spec.u.identifier);
    int fd = open(argv[3], O_RDONLY);
    if (ioctl(fd, FS_IOC_REMOVE_ENCRYPTION_KEY, &r)) { perror("remove"); return 1; }
  } else return 2;
  return 0;
}
C
gcc -static -O2 -o root/bin/fsc fsc.c
: > root/lib/modules/order
# (fscrypt's own crypto: HKDF-SHA512 for a v2 key, AES-256-XTS for contents, AES-256-CTS-CBC for names; a module the
# kernel has built in is simply not listed)
for m in virtio_mmio virtio_pci virtio_blk f2fs hmac sha512_generic sha512-arm64 sha256_generic aes_generic \
         aes-arm64 aes-ce-blk aes-neon-blk aesni-intel xts cts cbc ecb; do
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
mount -t f2fs /dev/vda /mnt || { echo MOUNT-FAILED; poweroff -f; }
# The test key: 64 bytes of "K" (a v2 policy's master key)
head -c 64 /dev/zero | tr '\0' K > /tmp/key
KEY=$(fsc add /mnt < /tmp/key)
mkdir /mnt/secret
fsc policy "$KEY" /mnt/secret || { echo POLICY-FAILED; poweroff -f; }
mkdir -p /mnt/secret/photos/2024
printf 'a secret note\n' > /mnt/secret/note.txt
printf 'a picture\n' > /mnt/secret/photos/2024/IMG_0001.jpg
i=0; while [ $i -lt 2000 ]; do printf 'line %05d of a larger encrypted file\n' $i; i=$((i+1)); done > /mnt/secret/big.txt
LONG=a-file-name-long-enough-that-its-encrypted-form-is-past-149-bytes-and-so-linux-shows-a-hash-of-it-instead-of-the-whole-name-without-the-key.txt
printf 'long\n' > "/mnt/secret/$LONG"
ln -s note.txt /mnt/secret/link-to-note
printf 'this file is deleted without the key\n' > /mnt/secret/gone.txt
printf 'not encrypted\n' > /mnt/plain.txt
sync
echo WITHKEY-BEGIN; (cd /mnt && find . | sort | while read p; do
  if [ -L "$p" ]; then echo "$(stat -c %i "$p") $p -> $(readlink "$p")"; else echo "$(stat -c %i "$p") $p"; fi; done); echo WITHKEY-END
GONE=$(stat -c %i /mnt/secret/gone.txt)       # its inode, while its name can still be read
fsc remove "$KEY" /mnt
echo 3 > /proc/sys/vm/drop_caches
echo NOKEY-BEGIN; (cd /mnt && find . | sort | while read p; do
  if [ -L "$p" ]; then echo "$(stat -c %i "$p") $p -> $(readlink "$p")"; else echo "$(stat -c %i "$p") $p"; fi; done); echo NOKEY-END
# gone.txt deleted by its no-key name (Linux lets a file be unlinked without the key): f2fs-deleted must name it so
(cd /mnt/secret && for p in *; do [ "$(stat -c %i "$p")" = "$GONE" ] && rm "$p" && echo "DELETED $GONE ./secret/$p"; done)
sync
umount /mnt; sync
echo WRITTEN
poweroff -f
INIT
chmod +x root/init
(cd root && find . | cpio -o -H newc 2>/dev/null | gzip -9) > initrd.gz

dd if=/dev/zero of=img bs=1M count=64 2>/dev/null
mkfs.f2fs -q -f -l tests -O encrypt,extra_attr,inode_checksum img
timeout 1500 $QEMU -m 512 -nographic -no-reboot -nic none -kernel /boot/vmlinuz-$KVER -initrd initrd.gz \
  -append "console=$CON panic=1 quiet" -drive file=img,format=raw,if=virtio > boot.log 2>&1 || true
grep -q WRITTEN boot.log || { tail -40 boot.log; exit 1; }
gzip -9 -c img > /out/f2fs-encrypted.img.gz
tr -d '\r' < boot.log | awk '/^WITHKEY-BEGIN$/{k="with";next} /^NOKEY-BEGIN$/{k="nokey";next} /-END$/{k="";next}
  /^DELETED /{print "deleted", $2, $3; next} k {print k, $0}' > /out/f2fs-encrypted-names.txt
echo "made f2fs-encrypted: $(wc -l < /out/f2fs-encrypted-names.txt) names"
