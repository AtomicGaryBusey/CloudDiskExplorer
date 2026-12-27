#!/bin/bash
# Build the optical fixtures (tests/test_optical.py). Four parts:
#  1. On macOS (hdiutil): optical-mac.iso.gz, a UDF + Joliet + ISO 9660 hybrid (emoji stored as UTF-16
#     surrogate pairs, as Windows and macOS write them):  bash tests/fixtures/make-optical.sh mac
#  2. In Docker (xorriso, the Linux UDF driver, mkudffs):
#     docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-optical.sh linux
#     optical-xorriso.iso.gz (Rock Ridge + Joliet + ISO 9660), optical-udf.img.gz (UDF only, written by the
#     kernel: small files embedded in their file entries, a deleted file), optical-vat.img.gz (an empty
#     DVD-R file system: a virtual partition with a Virtual Allocation Table).
#  3. In Docker, as 2 with `sparable`: optical-sparable.img.gz, a CD-RW file system (a sparable partition) written
#     by the kernel, then two packets remapped to the spare area by udf-spare-packets.py (the one holding the file
#     set descriptor and root directory, and one in the middle of random.bin); the kernel must read every file the
#     same through the sparing table, or the build fails.
#  4. On macOS with `macfork`: optical-macfork.iso.gz, UDF 2.01 from hdiutil with Macintosh resource forks (kept as
#     "*UDF Mac ResourceFork" extended attributes): an 11-byte one, a 300 KiB one (random, seeded), and a file with
#     Finder information but no fork.
#  5. On macOS with `macjoliet`: optical-macjoliet.iso.gz, ISO 9660 and Joliet from hdiutil, which writes the Rock Ridge
#     mark but no Rock Ridge names.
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
sparable)
  apt-get update -qq && apt-get install -y -qq udftools python3 >/dev/null
  W=$(mktemp -d); tree "$W/src"
  truncate -s 16M "$W/s.img"
  mkudffs --media-type=cdrw --label=SPARCDRW "$W/s.img" >/dev/null
  mkdir "$W/m" && mount -o loop "$W/s.img" "$W/m"
  cp -r "$W/src/." "$W/m/"
  sync && umount "$W/m"
  # The packet of random.bin's 100 KiB mark: its first block in the partition, from where its bytes are.
  packet=$(python3 - "$W/s.img" "$W/src/random.bin" <<'PY'
import struct, sys
image, data = open(sys.argv[1], "rb").read(), open(sys.argv[2], "rb").read()
avdp = image[256 * 2048:257 * 2048]
length, location = struct.unpack_from("<II", avdp, 16)
start = next(struct.unpack_from("<I", image, (location + i) * 2048 + 188)[0] for i in range(length // 2048)
             if struct.unpack_from("<H", image, (location + i) * 2048)[0] == 5)
at = image.index(data[100 << 10:(100 << 10) + 2048])
print((at // 2048 - start) // 32 * 32)
PY
)
  python3 /out/udf-spare-packets.py "$W/s.img" 0 "$packet"
  mount -o loop,ro "$W/s.img" "$W/m"
  (cd "$W/src" && find . -type f -print0 | sort -z | xargs -0 sha256sum) > "$W/want"
  (cd "$W/m" && find . -type f -print0 | sort -z | xargs -0 sha256sum) > "$W/got"
  umount "$W/m"
  diff "$W/want" "$W/got" && echo "the kernel reads every file the same through the sparing table"
  gzip -9 -c "$W/s.img" > /out/optical-sparable.img.gz ;;
macfork)
  W=$(mktemp -d); mkdir "$W/src"
  printf 'small fork data\n' > "$W/src/small.txt" && printf 'small fork\n' > "$W/src/small.txt/..namedfork/rsrc"
  printf 'big\n' > "$W/src/big.txt"
  python3 -c "import random; random.seed(5); open('$W/src/big.txt/..namedfork/rsrc','wb').write(random.randbytes(300*1024+7))"
  printf 'finder info only\n' > "$W/src/finder.txt"
  xattr -wx com.apple.FinderInfo "5445585474747874000000000000000000000000000000000000000000000000" "$W/src/finder.txt"
  hdiutil makehybrid -quiet -udf -udf-version 2.01 -default-volume-name MACFORK -o "$W/f.iso" "$W/src"
  gzip -9 -c "$W/f.iso" > "$(dirname "$0")/optical-macfork.iso.gz" ;;
macjoliet)
  W=$(mktemp -d); D="$W/SRC/A folder with a long name"; mkdir -p "$D"
  printf 'one\n' > "$D/a long file name, 1.txt"
  printf 'two\n' > "$W/SRC/résumé final.docx"
  hdiutil makehybrid -quiet -iso -joliet -default-volume-name SRC -o "$W/j.iso" "$W/SRC"
  gzip -9 -n -c "$W/j.iso" > "$(dirname "$0")/optical-macjoliet.iso.gz" ;;
*) echo "usage: $0 mac|linux|sparable|macfork|macjoliet" >&2; exit 2 ;;
esac
