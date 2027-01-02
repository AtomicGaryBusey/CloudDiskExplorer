"""Packs cases of volumes.py as fixtures of tests/test_volume_layers.py: the member images (xz) and what Linux read.

    python tests/linuxvm/volfixtures.py WORK CASE ...        into tests/fixtures/volumes (run volumes.py --keep first)
"""

import hashlib
import json
import lzma
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "fixtures" / "volumes"


def main() -> None:
    work, names = Path(sys.argv[1]), sys.argv[2:]
    OUT.mkdir(exist_ok=True)
    listing = OUT / "linux.json"
    known = json.loads(listing.read_text(encoding="utf-8")) if listing.exists() else {}
    for name in names:
        case = json.loads((work / name / "case.json").read_text(encoding="utf-8"))
        packed = OUT / f"{name}.xz"         # the members one after another, their sizes in linux.json
        with lzma.open(packed, "wb", preset=9 | lzma.PRESET_EXTREME) as f:
            for disk in case["disks"]:
                f.write((work / name / disk).read_bytes())
        known[name] = {
            "disks": case["sizes"],
            "volumes": [{k: v for k, v in dict(volume, sha256=hashlib.sha256(
                (work / name / volume["file"]).read_bytes()).hexdigest()).items() if k != "file"}
                for volume in case["volumes"]],
            **({"header": case["info"]["header"]} if "header" in case["info"] else {})}
        print(name, packed.stat().st_size)
    listing.write_text(json.dumps(known, indent=1, sort_keys=True) + "\n", encoding="utf-8")


main()
