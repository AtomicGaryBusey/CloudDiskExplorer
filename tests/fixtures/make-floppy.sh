#!/bin/bash
# Build the floppy fixtures (tests/test_floppy.py). macOS only (hdiutil, whose newfs_msdos writes real FAT12
# floppy geometry); from the repo root:
#   bash tests/fixtures/make-floppy.sh
# floppy-1440.img.gz and floppy-720.img.gz: raw sector dumps (as .img/.ima/.vfd/.flp files are) of a 1.44 MB
# and a 720 KB FAT12 floppy with no partition table, label FLOPPY, holding the same small tree with long names.
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
W=$(mktemp -d); mkdir -p "$W/src/DOCS"
printf 'hello from a floppy\r\n' > "$W/src/README.TXT"
python3 -c "open('$W/src/DOCS/NOTES.TXT','w').write(''.join(f'line {i:05d} of the notes\r\n' for i in range(9000)))"
printf 'long name\r\n' > "$W/src/A long file name.txt"
printf 'gruesse\r\n' > "$W/src/DOCS/Grüße.txt"
for size in 1440 720; do
  hdiutil create -quiet -ov -size ${size}k -fs "MS-DOS FAT12" -layout NONE -volname FLOPPY "$W/f$size.dmg"
  M=$(hdiutil attach -nobrowse "$W/f$size.dmg" | awk -F'\t' '/Volumes/{print $NF}')
  mkdir -p "$M/.fseventsd" && touch "$M/.fseventsd/no_log" "$M/.metadata_never_index"
  cp -X "$W/src/README.TXT" "$W/src/A long file name.txt" "$M/"
  mkdir "$M/DOCS" && cp -X "$W/src/DOCS/NOTES.TXT" "$W/src/DOCS/Grüße.txt" "$M/DOCS/"
  find "$M" -name '._*' -delete
  hdiutil detach -quiet "$M"
  hdiutil convert -quiet -ov "$W/f$size.dmg" -format UDTO -o "$W/f$size"
  gzip -9 -n -c "$W/f$size.cdr" > "$out/floppy-$size.img.gz"
done
ls -la "$out"/floppy-*.img.gz
