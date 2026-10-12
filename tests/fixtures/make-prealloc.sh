#!/bin/bash
# Build tests/fixtures/prealloc-{xfs,ext4}.img.gz: filesystems holding preallocated (fallocate)
# files whose unwritten extents sit on blocks that still contain a deleted file's random data.
# Linux reads unwritten extents as zeros; prealloc.json records Linux's own hashes. Needs Docker:
#   docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-prealloc.sh
set -euo pipefail
apt-get update -qq && apt-get install -y -qq e2fsprogs xfsprogs util-linux python3 >/dev/null
W=$(mktemp -d); cd $W
MB=$((1024*1024))
echo "{" > /out/prealloc.json
first=1
for fs in xfs ext4; do
    truncate -s $((320*MB)) $fs.img
    if [ $fs = xfs ]; then mkfs.xfs -q -f -L prealloc $fs.img; else mkfs.ext4 -q -F -b 4096 -L prealloc $fs.img; fi
    mkdir -p mnt; mount -o loop $fs.img mnt
    # Stale data: files of non-zero text (compressible, to keep the fixture small), written to disk, then deleted.
    for i in 1 2 3 4; do
        python3 -c "import sys; line = b'stale data from deleted file $i\\n'; sys.stdout.buffer.write((line * (8 << 20))[: 8 << 20])" > mnt/stale$i.bin
    done
    sync; rm mnt/stale*.bin; sync
    fallocate -l $((8*MB)) mnt/prealloc.bin                     # all unwritten
    head -c $MB /dev/zero | tr '\0' 'A' > mnt/partial.bin        # 1 MiB written ...
    fallocate -o $MB -l $((5*MB)) mnt/partial.bin                # ... then 5 MiB unwritten
    fallocate -o $((2*MB)) -l $MB mnt/holey.bin                  # 2 MiB hole, 1 MiB unwritten ...
    printf 'B%.0s' $(seq 1 4096) | dd of=mnt/holey.bin bs=4096 seek=768 conv=notrunc status=none  # ... then data
    sync
    [ $first = 1 ] || echo "," >> /out/prealloc.json; first=0
    printf '  "%s": {' $fs >> /out/prealloc.json
    sep=""
    for f in prealloc.bin partial.bin holey.bin; do
        printf '%s"/%s": {"size": %d, "sha256": "%s"}' "$sep" $f $(stat -c %s mnt/$f) $(sha256sum mnt/$f | cut -c1-64) >> /out/prealloc.json
        sep=", "
    done
    printf '}' >> /out/prealloc.json
    umount mnt
    gzip -9 -c $fs.img > /out/prealloc-$fs.img.gz
done
echo "}" >> /out/prealloc.json
cat /out/prealloc.json
