#!/bin/sh
# The FAT test images, made by macOS (hdiutil) and committed, so the tests that read them run on every platform:
#   fat32-test.img.gz    MBR, one FAT32 partition "TEST": /Windows/System32/hello.txt, /big.bin (3 MiB + 123 bytes,
#                        seeded random)                                              (conftest.py fat_image)
#   fat16-zip.img.gz     no partition table, FAT16 "CASE": /loot.zip (tests/fixtures/archives/basic.zip)
#                                                                                    (test_archives.py)
#   fat32-cloud.img.gz   MBR, FAT32 "CLOUD": cloud tools' credential files under /Users/alice and /etc
#                                                                                    (test_cloud_targets.py ON_IMAGE)
#   fat32-pcap.img.gz    MBR, FAT32 "PCAP": two loopback captures in /captures, one with no extension, and a .cap
#                        and a .dmp that are not captures                            (test_pcap.py)
#   fat32-names.img.gz   MBR, FAT32 "CASE": /config/<names> whose short names keep their case through NT's
#                        lowercase bits                                              (test_fat_names.py NAMES)
# Run from the repository root on macOS: sh tests/fixtures/make-fat-images.sh
set -eu
cd "$(dirname "$0")/../.."
python=${PYTHON:-.venv/bin/python}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

build() {   # NAME SIZE FS LAYOUT VOLNAME FILLER...: create, attach, fill (FILLER gets the mount), detach, convert
    name=$1 size=$2 fs=$3 layout=$4 vol=$5
    shift 5
    hdiutil create -quiet -size "$size" -fs "$fs" -volname "$vol" -layout "$layout" -type UDIF "$work/$name.dmg"
    mount=$(hdiutil attach -nobrowse "$work/$name.dmg" | awk -F'\t' '/\/Volumes\// {print $NF}')
    "$@" "$mount"
    find "$mount" -name '._*' -delete
    # macOS's AppleDouble files (._NAME, with com.apple.provenance) are gone, but not what they held: the free
    # space is filled with zeros and freed again, so nothing of this Mac's is left in the image
    dd if=/dev/zero of="$mount/zeros" bs=1048576 2>/dev/null || true
    rm -f "$mount/zeros"
    find "$mount" -name '._*' -delete
    hdiutil detach -quiet "$mount"
    hdiutil convert -quiet "$work/$name.dmg" -format UDTO -o "$work/$name"
    "$python" -I tests/fixtures/fat-images.py scrub "$work/$name.cdr"
    gzip -9n < "$work/$name.cdr" > "tests/fixtures/$name.img.gz"
}

fill() {    # MOUNT: the files of one image, from tests/fixtures/fat-images.py (KIND is the image's name)
    "$python" -I tests/fixtures/fat-images.py "$kind" "$1"
}

for kind in fat32-test fat16-zip fat32-cloud fat32-names fat32-pcap; do
    case $kind in
        fat16-zip) build "$kind" 8m "MS-DOS FAT16" NONE CASE fill ;;
        fat32-test) build "$kind" 40m "MS-DOS FAT32" MBRSPUD TEST fill ;;
        fat32-cloud) build "$kind" 40m "MS-DOS FAT32" MBRSPUD CLOUD fill ;;
        fat32-names) build "$kind" 40m "MS-DOS FAT32" MBRSPUD CASE fill ;;
        fat32-pcap) build "$kind" 40m "MS-DOS FAT32" MBRSPUD PCAP fill ;;
    esac
done
ls -l tests/fixtures/fat*.img.gz
