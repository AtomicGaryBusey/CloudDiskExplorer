#!/bin/bash
# Build tests/fixtures/udf-grown.img.gz (tests/test_udftail.py). Linux, as root (udftools):
#   sudo bash make-udf-grown.sh OUTPUT_FOLDER
# A 2 MB UDF 2.01 volume of 2,048-byte blocks with files that grew inside their last block, written by Linux 6.8, which
# leaves the length of the last extent as it was (while the volume stays mounted):
#   /grown.txt       "first part, ", and then "and what was added later\n" by another program
#   /two-blocks.bin  3,000 bytes "a", and then 500 bytes "b"
#   /truncated.bin   3,000 bytes "a", made 3,500 bytes long (zeros)
#   /whole.txt       "written at once\n"
set -euo pipefail
out="$1"; mnt="$(mktemp -d)"; image="$out/udf-grown.img"
truncate -s 2M "$image"
mkudffs --media-type=hd -b 2048 --udfrev=2.01 --label=GROWN "$image" >/dev/null
on() { mount -t udf -o loop,noadinicb,bs=2048 "$image" "$mnt"; }
on
printf 'first part, ' > "$mnt/grown.txt"
head -c 3000 /dev/zero | tr '\0' a | tee "$mnt/two-blocks.bin" > "$mnt/truncated.bin"
printf 'written at once\n' > "$mnt/whole.txt"
printf 'and what was added later\n' >> "$mnt/grown.txt"
head -c 500 /dev/zero | tr '\0' b >> "$mnt/two-blocks.bin"
truncate -s 3500 "$mnt/truncated.bin"
umount "$mnt"; on
sha256sum "$mnt"/*.txt "$mnt"/*.bin
umount "$mnt"; rmdir "$mnt"
gzip -9nf "$image"
