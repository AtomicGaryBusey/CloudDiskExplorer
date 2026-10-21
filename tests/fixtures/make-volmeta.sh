#!/bin/bash
# Build tests/fixtures/volmeta.tar.xz and volmeta.json: one small volume per file system, each made by its own
# formatter with a known label and serial or UUID, and what the writers and macOS say about them (the expected
# values for tests/test_volmeta.py). Needs macOS (hdiutil, diskutil, newfs_msdos, newfs_exfat, newfs_udf), a mke2fs
# and xorriso; run from the repo root: bash tests/fixtures/make-volmeta.sh
set -euo pipefail
OUT="$PWD/tests/fixtures"
W=$(mktemp -d); cd "$W"
MKE2FS=${MKE2FS:-mke2fs}

fmt() {   # FILE SIZE-MB COMMAND...: an empty raw image, attached without mounting, formatted by COMMAND
  local file=$1 mb=$2; shift 2
  mkfile -n "${mb}m" "$file"
  local dev; dev=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$file" 2>/dev/null | awk 'NR==1{print $1}')
  "$@" "/dev/r${dev#/dev/}" >/dev/null
  hdiutil detach -quiet "$dev"
}
fmt fat12.img 2 newfs_msdos -F 12 -I 0x1a2b3c4d -v FLOPPYLBL
fmt fat16.img 20 newfs_msdos -F 16 -I 0x0badf00d -v SIXTEEN
fmt fat32.img 64 newfs_msdos -F 32 -I 0xcafe1234 -v THIRTYTWO
fmt exfat.img 64 newfs_exfat -I 0x5eed1234 -v ExLabel
fmt udf.img 32 newfs_udf -v UdfVolName
"$MKE2FS" -q -t ext4 -U 11111111-2222-3333-4444-555555555555 -L extlabel -M /mnt/evidence -F ext4.img 16M
mkdir isosrc && echo hi > isosrc/a.txt
xorriso -as mkisofs -quiet -J -V ISOVOL -publisher "Pub Co" -p "Prep Person" -A "App Name" -sysid SYSID -o test.iso isosrc

# HFS+ and APFS through hdiutil, and the UUIDs diskutil reports for them while attached.
uuid_of() {   # DMG: the Volume UUID diskutil shows, the image mounted read-write long enough to ask
  local out mount
  out=$(hdiutil attach -nobrowse "$1")
  mount=$(echo "$out" | grep /Volumes | awk -F'\t' '{print $NF}')
  diskutil info "$mount" | awk -F': *' '/Volume UUID/{print $2}'
  hdiutil detach -quiet "$mount"
}
hdiutil create -quiet -size 20m -fs HFS+J -volname HfsVol -layout NONE hfs.dmg
hdiutil create -quiet -size 40m -fs APFS -volname ApfsVol -layout GPTSPUD apfs.dmg
HFS_UUID=$(uuid_of hfs.dmg); APFS_UUID=$(uuid_of apfs.dmg)
hdiutil convert -quiet hfs.dmg -format UDTO -o hfs && mv hfs.cdr hfs.img
hdiutil convert -quiet apfs.dmg -format UDTO -o apfs && mv apfs.cdr apfs.img

tar -cJf "$OUT/volmeta.tar.xz" fat12.img fat16.img fat32.img exfat.img udf.img ext4.img test.iso hfs.img apfs.img
cat > "$OUT/volmeta.json" <<JSON
{
 "fat12.img": {"subtype": "FAT12", "serial": "1A2B-3C4D", "label": "FLOPPYLBL", "boot_sector_label": "FLOPPYLBL"},
 "fat16.img": {"subtype": "FAT16", "serial": "0BAD-F00D", "label": "SIXTEEN"},
 "fat32.img": {"subtype": "FAT32", "serial": "CAFE-1234", "label": "THIRTYTWO", "backup_boot_sector": 6},
 "exfat.img": {"serial": "5EED-1234", "label": "ExLabel", "boot_checksum_ok": true, "dirty": false},
 "udf.img": {"label": "UdfVolName", "implementation": "*Apple macOS UDF FS (Mac OS)", "integrity": "closed",
             "recorded_utc_offset": "$(date +%z | sed 's/\(..\)$/:\1/')"},
 "ext4.img": {"label": "extlabel", "uuid": "11111111-2222-3333-4444-555555555555", "last_mounted_on": "/mnt/evidence",
              "kind": "ext4"},
 "test.iso": {"volume_identifier": "ISOVOL", "system_identifier": "SYSID", "publisher": "PUB CO",
              "data_preparer": "PREP PERSON", "application": "APP NAME", "joliet_publisher": "Pub Co"},
 "hfs.img": {"label": "HfsVol", "uuid": "$HFS_UUID"},
 "apfs.img": {"label": "ApfsVol", "uuid": "$APFS_UUID"}
}
JSON
rm -rf "$W"
echo "wrote $OUT/volmeta.tar.xz and volmeta.json"
