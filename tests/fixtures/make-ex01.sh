#!/bin/sh
# Makes tests/fixtures/ex01-sets.tar.gz: EWF2 (Ex01) images libewf 20260924's ewfacquire writes (-f encase7-v2), and
# ex01-sets.txt: each disk's SHA-256 and size as made here, with ewfverify's verdict on the set.
#
#   docker run --rm -v "$PWD/tests/fixtures:/out" cdexp-libewf sh /out/make-ex01.sh
#   (cdexp-libewf: debian:bookworm with libewf experimental 20260924 built from its release tarball, the tarball's
#   SHA-256 as GitHub lists it and its signature good from Joachim Metz's key; see TODO.md's EnCase section)
#
# The disk: text, 256 KiB of zeros (chunks libewf writes as pattern fills), 1.2 MB of random bytes (chunks that do not
# compress), more text and a short last sector. The sets:
#   deflate   compressed, 1 MiB segments: two segment files (.Ex01, .Ex02), MD5 and SHA-1 stored; the whole disk
#   stored    -c none: chunks stored, each with its Adler-32 (zeros as pattern fills); its first 640 KiB (-B)
#   sector4k  4096-byte sectors, 32 to a chunk (128 KiB); its first 640 KiB
# Every chunk kind libewf writes is in them: compressed, stored with an Adler-32, and pattern fill.
set -eu
WORK=$(mktemp -d)
cd "$WORK"
i=0
while [ $i -lt 20000 ]; do echo "line $i of the disk, text that compresses"; i=$((i + 1)); done > text
head -c 300000 text > disk.raw
head -c 262144 /dev/zero >> disk.raw
head -c 1200000 /dev/urandom >> disk.raw
tail -c 300000 text >> disk.raw
printf 'the end, short of a chunk\n' >> disk.raw
SIZE=$(stat -c %s disk.raw)
PAD=$(( (4096 - SIZE % 4096) % 4096 ))
head -c $PAD /dev/zero >> disk.raw         # whole 4096-byte sectors, for the 4k set too
head -c 655360 disk.raw > first.raw
mkdir out
acquire() {   # NAME BYTES OPTIONS...: BYTES of the disk (all, or the first 640 KiB)
  name=$1; source=$2; shift 2
  ewfacquire -u -f encase7-v2 -t "out/$name" -C "CASE-7" -D "an Ex01 test disk" -E "EV-$name" -e "cdexp tests" \
    -N "made by make-ex01.sh" "$@" "$source" >"acquire-$name.log" 2>&1 || { cat "acquire-$name.log"; exit 1; }
  first=$(ls out/"$name".Ex01)
  verdict=$(ewfverify -q "$first" 2>&1 | tail -1)
  echo "$(sha256sum "$source" | cut -d' ' -f1) $(stat -c %s "$source") $name $(ls out/"$name".E* | wc -l) $verdict"
}
{
  acquire deflate disk.raw -c deflate:best -S 1048576 -d sha1
  acquire stored first.raw -c none
  acquire sector4k first.raw -P 4096 -b 32
} > /out/ex01-sets.txt
tar -C out -czf /out/ex01-sets.tar.gz .
cat /out/ex01-sets.txt
ls -l out
