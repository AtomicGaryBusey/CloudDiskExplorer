#!/bin/bash
# Build tests/fixtures/ntfs-traps.img.gz: an NTFS volume (written by ntfs-3g) holding POSIX-namespace
# traps Windows itself refuses to create. Needs Docker with FUSE; run from the repo root:
#   docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-ntfs-traps.sh
set -euo pipefail
apt-get update -qq && apt-get install -y -qq ntfs-3g python3 attr >/dev/null
W=$(mktemp -d); cd $W
truncate -s 64M ntfs.img
mkntfs -q -F -f -L azvhd-traps ntfs.img >/dev/null 2>&1
mkdir m && ntfs-3g -o streams_interface=windows ntfs.img m
cd m
mkdir case names deep links hard
printf lower > case/a.txt; printf UPPER > case/A.TXT; printf Mixed > case/A.txt          # case twins
for n in 'a:b' 'star*' 'q?' 'quote"' 'lt<' 'gt>' 'pipe|' 'back\slash' 'trailing.' 'trailing ' 'CON' 'nul.txt'; do
  printf "name [%s]" "$n" > "names/$n"
done
printf 'stream on a:b' > 'names/a:b:realstream' 2>/dev/null || true                       # ADS named on a colon-name
printf main > names/plain.txt; printf 'the stream' > 'names/plain.txt:s1'
d=deep; for i in $(seq 1 300); do d="$d/d$i"; done; mkdir -p "$d"; printf bottom > "$d/bottom.txt"
printf target > links/target.txt; ln -s target.txt links/sym-rel; ln -s /nowhere links/dangling; ln -s loop2 links/loop1; ln -s loop1 links/loop2
printf base > hard/base.txt
made=0; for i in $(seq 1 1100); do ln hard/base.txt hard/l$i 2>/dev/null || break; made=$i; done
cd ..
python3 - "$made" <<'PY'
import hashlib, json, os, sys
root = "m"
files = {}
for dirpath, dirs, names in os.walk(root):
    if "deep" in dirpath and dirpath.count("/") > 5 and not names:
        continue
    for n in names:
        p = os.path.join(dirpath, n)
        if os.path.islink(p):
            continue
        files["/" + os.path.relpath(p, root)] = hashlib.sha256(open(p, "rb").read()).hexdigest()
json.dump({"files": files, "hardlinks_created": int(sys.argv[1]),
           "links": {"/links/sym-rel": "target.txt", "/links/dangling": "/nowhere", "/links/loop1": "loop2", "/links/loop2": "loop1"}},
          open("/tmp/manifest.json", "w"), indent=1, ensure_ascii=False)
PY
sync; umount m
gzip -9 -c ntfs.img > /out/ntfs-traps.img.gz
cp /tmp/manifest.json /out/ntfs-traps.json
echo "hardlinks: $made"; ls -l /out/ntfs-traps*
