#!/bin/bash
# Build the DMG fixtures (tests/test_dmg.py). macOS only (hdiutil); from the repo root:
#   bash tests/fixtures/make-dmg.sh
# dmg-hfs-zlib/adc/bzip2.dmg (HFS+: UDZO, UDCO, UDBZ), dmg-apfs-lzfse/lzma.dmg (APFS: ULFO, ULMO), and
# dmg-encrypted.dmg (AES-128, password "test"), each holding the same small tree.
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
W=$(mktemp -d); mkdir -p "$W/src/sub"
printf 'hello dmg\n' > "$W/src/hello.txt"
python3 -c "import random; random.seed(5); open('$W/src/random.bin','wb').write(random.randbytes(64*1024+7))"
python3 -c "open('$W/src/text.txt','w').write('compressible text line\n' * 5000)"
printf 'nested\n' > "$W/src/sub/nested.txt"
printf 'emoji\n' > "$W/src/sub/rocket 🚀.txt"
for spec in "HFS+ UDZO hfs-zlib" "HFS+ UDCO hfs-adc" "HFS+ UDBZ hfs-bzip2" "APFS ULFO apfs-lzfse" "APFS ULMO apfs-lzma"; do
  set -- $spec
  hdiutil create -quiet -ov -srcfolder "$W/src" -fs "$1" -format "$2" -volname "T$2" "$out/dmg-$3.dmg"
done
printf 'test' | hdiutil create -quiet -ov -srcfolder "$W/src" -fs HFS+ -format UDZO -encryption AES-128 -stdinpass \
  -volname ENC "$out/dmg-encrypted.dmg"
ls -la "$out"/dmg-*.dmg
