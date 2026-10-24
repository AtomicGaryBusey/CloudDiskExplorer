#!/bin/sh
# Makes tests/fixtures/iso-deep-relocated.iso.gz: an ISO 9660 image with Rock Ridge whose directories nest deeper than
# ISO 9660's eight levels, so genisoimage moves the deeper ones into /rr_moved and links them back (Rock Ridge CL in
# the place they belong, RE on the moved directory, PL back to the parent), and iso-deep-relocated-files.txt: the tree
# as xorriso reads it (relocation undone), which cdexp must list the same.
#
#   docker run --rm -v "$PWD/tests/fixtures:/out" debian:bookworm sh /out/make-iso-deep.sh
set -eu
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends genisoimage xorriso gzip >/dev/null
mkdir -p /src/a/b/c/d/e/f/g/h/i/j/k
echo deep > /src/a/b/c/d/e/f/g/h/i/j/k/deep.txt
echo nine > /src/a/b/c/d/e/f/g/h/i/nine.txt
echo top > /src/top.txt
genisoimage -quiet -R -o /tmp/deep.iso /src
xorriso -indev /tmp/deep.iso -find / 2>/dev/null | tr -d "'" | sort > /out/iso-deep-relocated-files.txt
gzip -9 -c /tmp/deep.iso > /out/iso-deep-relocated.iso.gz
echo "made: $(wc -l < /out/iso-deep-relocated-files.txt) paths"
