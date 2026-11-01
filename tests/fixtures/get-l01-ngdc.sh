#!/bin/bash
# Fetch the two EnCase L01s tests/test_l01.py::test_the_real_l01s checks (Digital Corpora's 2012 National Gallery DC
# scenario, extra/tracy-phone-encase: 6.8 MB and 30 MB, public) into .cache/l01-ngdc, and libewf's export of their
# files beside them as the reference: ewfexport -f files from the cdexp-libewf container (libewf experimental
# 20260924, built as TODO.md describes), run with no network. Run from the repo root. Remove .cache/l01-ngdc after.
set -euo pipefail
D=.cache/l01-ngdc
B=https://digitalcorpora.s3.amazonaws.com/corpora/scenarios/2012-ngdc/extra/tracy-phone-encase
mkdir -p "$D/oracle"
for f in tracy-phone-2012-07-05-1640.L01 Tracy-phone-2012-07-15-1316.L01; do
    [ -s "$D/$f" ] || curl -sS -f -o "$D/$f" "$B/$f"
    rm -rf "$D/oracle/$f.files"
    docker run --rm --network none -v "$PWD/$D:/d" cdexp-libewf ewfexport -q -f files -t "/d/oracle/$f.files" "/d/$f" \
        > "$D/oracle/$f.export.log" 2>&1
done
echo "made $D; run: python -m pytest tests/test_l01.py"
