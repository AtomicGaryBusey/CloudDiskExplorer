#!/bin/bash
# Build tests/fixtures/apfs-times.tar.xz (tests/test_apfs_times.py): a 10 MB APFS disk image whose volume "TimeFix"
# holds files given each common treatment (written, read, chmod, renamed, moved, copied by cp, cp -p, cp -c, ditto
# and tar) and three with forged times: mtime set back with touch -t, the creation date set through Foundation
# (NSFileCreationDate, as anti-forensics tools do), and both. apfs-times.json has the times macOS reported for each:
# stat's atime, mtime, ctime and birth to the nanosecond, and Foundation's date added to its folder.
# Runs as an ordinary user on any Mac:   bash tests/fixtures/make-apfs-times.sh
# The committed fixture was made this way on macOS 27.0 (Apple silicon), 2026-10-20; research log 34 has the same
# steps on a virtual Mac's Data volume.
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
W=$(mktemp -d)
cd "$W"
hdiutil create -quiet -size 10m -fs APFS -volname TimeFix -type UDIF apfs-times.dmg
hdiutil attach -nobrowse -quiet apfs-times.dmg
T=/Volumes/TimeFix
fake_birth() {  # $1 file, $2 seconds since 1970
  osascript -l JavaScript -e "ObjC.import('Foundation');
    \$.NSFileManager.defaultManager.setAttributesOfItemAtPathError(
      \$.NSDictionary.dictionaryWithObjectForKey(\$.NSDate.dateWithTimeIntervalSince1970($2), \$.NSFileCreationDate),
      '$1', null)" >/dev/null
}
mkdir -p "$T/sub1" "$T/sub2" "$T/tarx"
for n in create write read chmod rename move-src touch fakebirth fakeall source; do echo "file $n" > "$T/t-$n"; done
mv "$T/t-move-src" "$T/sub1/t-move"
sleep 3
echo "more" >> "$T/t-write"
cat "$T/t-read" > /dev/null
chmod 600 "$T/t-chmod"
mv "$T/t-rename" "$T/t-renamed"
mv "$T/sub1/t-move" "$T/sub2/t-move"
cp "$T/t-source" "$T/t-cp"
cp -p "$T/t-source" "$T/t-cpp"
cp -c "$T/t-source" "$T/t-cpc"
ditto "$T/t-source" "$T/t-ditto"
(cd "$T" && tar -cf "$W/ts.tar" t-source && cd "$T/tarx" && tar -xf "$W/ts.tar")
touch -t 202001011200 "$T/t-touch"
fake_birth "$T/t-fakebirth" 1559390400              # 2019-06-01T12:00:00Z
touch -t 202001011200 "$T/t-fakeall"; fake_birth "$T/t-fakeall" 1577880000
sync
(cd "$T" && for f in t-* sub2/t-move tarx/t-source; do
  added=$(osascript -l JavaScript -e "ObjC.import('Foundation'); var v = Ref();
    \$.NSURL.fileURLWithPath('$T/$f').getResourceValueForKeyError(v, \$.NSURLAddedToDirectoryDateKey, null);
    v[0].timeIntervalSince1970")
  printf '%s|%s|%s\n' "$f" "$(stat -f '%Fa|%Fm|%Fc|%FB' "$f")" "$added"
done) | python3 -I -c "
import json, sys
rows = {}
for line in sys.stdin:
    name, a, m, c, b, added = line.strip().split('|')
    ns = lambda t: int(t.split('.')[0]) * 10**9 + int(t.split('.')[1].ljust(9, '0'))
    rows['/' + name] = {'atime': ns(a), 'mtime': ns(m), 'ctime': ns(c), 'btime': ns(b), 'added': float(added)}
json.dump({'volume': 'TimeFix', 'forged': ['/t-touch', '/t-fakebirth', '/t-fakeall'], 'files': rows},
          sys.stdout, indent=1)" > "$out/apfs-times.json"
hdiutil detach -quiet $T
tar -cJf "$out/apfs-times.tar.xz" apfs-times.dmg
rm -rf "$W"
