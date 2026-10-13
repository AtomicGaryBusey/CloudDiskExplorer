#!/bin/bash
# Build the optical fixtures (tests/test_optical.py). Two parts:
#  1. On macOS (hdiutil): optical-mac.iso.gz, a UDF + Joliet + ISO 9660 hybrid (emoji stored as UTF-16
#     surrogate pairs, as Windows and macOS write them):  bash tests/fixtures/make-optical.sh mac
#  2. In Docker (xorriso, the Linux UDF driver, mkudffs):
#     docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-optical.sh linux
#     optical-xorriso.iso.gz (Rock Ridge + Joliet + ISO 9660), optical-udf.img.gz (UDF only, written by the
#     kernel: small files embedded in their file entries, a deleted file), optical-vat.img.gz (an empty
#     DVD-R file system: a virtual partition with a Virtual Allocation Table).
set -euo pipefail
tree() {  # the same small tree for every image; each file holds known content
  mkdir -p "$1/sub"
  printf 'hello optical\n' > "$1/hello.txt"
  python3 -c "import random; random.seed(11); open('$1/random.bin','wb').write(random.randbytes(200*1024+3))"
  printf 'nested\n' > "$1/sub/nested.txt"
  printf 'emoji\n' > "$1/sub/rocket 🚀.txt"
}
case "${1:-}" in
mac)
  W=$(mktemp -d); tree "$W/src"
  hdiutil makehybrid -quiet -iso -joliet -udf -default-volume-name OPTICALMAC -o "$W/mac.iso" "$W/src"
  gzip -9 -c "$W/mac.iso" > "$(dirname "$0")/optical-mac.iso.gz" ;;
linux)
  apt-get update -qq && apt-get install -y -qq xorriso udftools python3 >/dev/null
  W=$(mktemp -d); tree "$W/src"
  LANG=C.UTF-8 xorriso -as mkisofs -quiet -input-charset utf-8 -J -joliet-long -R -V XORRISO -o "$W/x.iso" "$W/src"
  gzip -9 -c "$W/x.iso" > /out/optical-xorriso.iso.gz
  truncate -s 8M "$W/u.img"
  mkudffs --media-type=hd --blocksize=2048 --label=KUDF "$W/u.img" >/dev/null
  mkdir "$W/m" && mount -o loop "$W/u.img" "$W/m"
  cp -r "$W/src/." "$W/m/"
  printf 'this file is deleted\n' > "$W/m/deleted.txt" && sync && rm "$W/m/deleted.txt"
  sync && umount "$W/m"
  gzip -9 -c "$W/u.img" > /out/optical-udf.img.gz
  truncate -s 8M "$W/v.img"
  mkudffs --media-type=dvdr --udfrev=2.01 --label=VATDVDR "$W/v.img" >/dev/null
  gzip -9 -c "$W/v.img" > /out/optical-vat.img.gz ;;
*) echo "usage: $0 mac|linux" >&2; exit 2 ;;
esac
