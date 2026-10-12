#!/bin/bash
# Build tests/fixtures/ntfs-tricks.img.gz: an NTFS volume (written by ntfs-3g) holding the on-disk
# results of the tricks in SEC Consult's "Pentester's Windows NTFS tricks collection"
# (https://sec-consult.com/blog/detail/pentesters-windows-ntfs-tricks-collection/):
# dot-only and trailing-dot/space directory names, streams on directories and on the root
# directory, streams on "..." and "test. .", stream names with characters Windows forbids in file
# names, a link named "..." that hides its target, chained links, and "file" / "file. ." twins.
# ntfs-tricks.json records what Linux (ntfs-3g) reads for every file and stream.
# Needs Docker with FUSE; run from the repo root:
#   docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-ntfs-tricks.sh
set -euo pipefail
apt-get update -qq && apt-get install -y -qq ntfs-3g python3 >/dev/null
W=$(mktemp -d); cd $W
truncate -s 32M ntfs.img
mkntfs -q -F -f -L tricks ntfs.img >/dev/null 2>&1
mkdir m && ntfs-3g -o streams_interface=windows ntfs.img m
cd m
# 1 and 3: directories that Windows makes only with ::$INDEX_ALLOCATION (or "....\....\").
for d in '...' '....' '. .' '.. ' '. ' 'b '; do
  mkdir "$d"; printf 'inside [%s]' "$d" > "$d/inside.txt"
done
mkdir '.../...'; printf 'nested dots' > '.../.../deeper.txt'
# 2: streams on a directory (C:\Windows\Tracing:test.dll) and an upload-filter bypass (uploadedData:foo.ps1).
mkdir -p Windows/Tracing uploadedData
printf 'MZ payload in a directory stream' > 'Windows/Tracing:test.dll'
printf 'Write-Host owned' > 'uploadedData:foo.ps1'
printf 'zone' > plain.txt; printf '[ZoneTransfer]\r\nZoneId=3\r\n' > 'plain.txt:Zone.Identifier'
# 2: stream names with characters that Windows forbids in file names (native API only).
printf 'html stream' > 'plain.txt:<b>x"y*z?|<i>'
printf 'dotdot stream' > 'plain.txt:..'
# 5: a stream on the root directory (echo 123 > C:\:abc.txt), on "...", and on "test. ." plus a "test" twin.
printf 'root stream' > ':abc.txt'
printf 'stream on dots' > '...:hidden.txt'
printf 'test main' > 'test'
printf 'test-dot-space main' > 'test. .'; printf 'hidden foobar' > 'test. .:foobar.txt'
# 6: the binary-hiding names: "file" (signed), "file. ." (payload), "filex x".
printf 'signed binary' > 'file'; printf 'payload binary' > 'file. .'; printf 'decoy binary' > 'filex x'
# 4: a link named "..." that hides its target, and a chain of links.
mkdir -p links; ln -s /Windows/System32 'links/...'
ln -s chain2 links/chain1; ln -s chain3 links/chain2; ln -s /Windows/System32 links/chain3
cd ..
python3 - <<'PY'
import hashlib, json, os
root = "m"
files, streams = {}, {}
for dirpath, dirs, names in os.walk(root):
    for n in names:
        p = os.path.join(dirpath, n)
        if os.path.islink(p):
            continue
        files["/" + os.path.relpath(p, root)] = hashlib.sha256(open(p, "rb").read()).hexdigest()
for owner, stream in [("/Windows/Tracing", "test.dll"), ("/uploadedData", "foo.ps1"), ("/plain.txt", "Zone.Identifier"),
                      ("/plain.txt", '<b>x"y*z?|<i>'), ("/plain.txt", ".."), ("/", "abc.txt"), ("/...", "hidden.txt"),
                      ("/test. .", "foobar.txt")]:
    p = os.path.join(root, owner.lstrip("/")) + ":" + stream
    streams[f"{owner}:{stream}"] = hashlib.sha256(open(p, "rb").read()).hexdigest()
links = {"/links/" + n: os.readlink(os.path.join(root, "links", n)) for n in os.listdir(os.path.join(root, "links"))}
json.dump({"files": files, "streams": streams, "links": links}, open("/tmp/tricks.json", "w"), indent=1, ensure_ascii=False)
PY
sync; umount m
gzip -9 -c ntfs.img > /out/ntfs-tricks.img.gz
cp /tmp/tricks.json /out/ntfs-tricks.json
python3 -c "import json; d=json.load(open('/tmp/tricks.json')); print(len(d['files']), 'files,', len(d['streams']), 'streams,', len(d['links']), 'links')"
