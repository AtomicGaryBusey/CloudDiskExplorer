#!/usr/bin/env python3
"""Makes tests/fixtures/kernel-NAME.img.xz and Linux's own view of each (kernel-NAME.json.xz) from recipes.py, in the VM.

    fixtures.py BUILD WORK [NAME ...]"""

from __future__ import annotations

import hashlib
import json
import lzma
import sys
import tempfile
from pathlib import Path

import recipes
import vm


def main():
    build, work, *names = sys.argv[1:]
    out = Path(__file__).resolve().parents[1] / "fixtures"
    Path(work).mkdir(parents=True, exist_ok=True)
    cases = [{"fs": recipes.RECIPES[n][0], "seed": n, "recipe": n, "ending": "unmounted",
              "size": recipes.RECIPES[n][1] << 20} for n in names or recipes.RECIPES]
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        for case, result in vm.boot(Path(build), Path(tmp), cases).items():
            if "error" in result:
                raise SystemExit(f"{case}: {result['error']}")
            name = result["seed"]
            image = Path(tmp, f"{result['fs']}-{name}.img").read_bytes()
            result["sha256"] = hashlib.sha256(image).hexdigest()
            for ending, data in (("img", image), ("json", json.dumps(result, indent=1).encode())):
                packed = lzma.compress(data, preset=9 | lzma.PRESET_EXTREME)
                (out / f"kernel-{name}.{ending}.xz").write_bytes(packed)
                print(f"kernel-{name}.{ending}.xz: {len(packed)} bytes ({len(data)} unpacked)")


if __name__ == "__main__":
    main()
