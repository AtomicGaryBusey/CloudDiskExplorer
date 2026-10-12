"""Fuzz the Storage Spaces metadata parser and reassembly with corrupted pool metadata.

Usage: python tests/fuzz/fuzz_spaces.py [ITERATIONS] [SEED]

Builds the synthetic two-member pool from tests/test_spaces.py, then corrupts bytes in one member's
SDBB records (or its header) and runs parse_member + assemble + a read, each in a subprocess with a
time limit. Acceptable: a SpacesError, or a space that reads. Failures: any other exception, a
hang, or a crash.
"""

import json
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))

CHILD = r'''
import json, sys
from azvhd import spaces
from azvhd.disk import SubFile
paths = sys.argv[1:]
try:
    members = []
    for p in paths:
        f = open(p, "rb"); f.seek(0, 2)
        members.append(spaces.parse_member(SubFile(f, 0, f.tell())))
    vdisk = spaces.assemble(members, "TestStripe")
    vdisk.seek(0); vdisk.read(1 << 20)
    print(json.dumps({"outcome": "ok"}))
except spaces.SpacesError as exc:
    print(json.dumps({"outcome": "SpacesError"}))
except Exception as exc:
    print(json.dumps({"outcome": "error", "type": type(exc).__name__, "detail": str(exc)[:200]}))
'''


def main():
    from test_spaces import build_pool

    iterations = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    rng = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
    counts, failures = {}, []
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        members, _ = build_pool(work)
        originals = {d: p.read_bytes()[: 1 << 20] for d, p in members.items()}
        for i in range(iterations):
            victim = rng.choice(list(members))
            meta = bytearray(originals[victim])
            records_end = 4608 + 64 * 40
            for _ in range(rng.choice([1, 2, 4, 16])):
                at = rng.randrange(0x30, 0x40) if rng.random() < 0.1 else rng.randrange(4608, records_end)
                meta[at] = rng.randrange(256)
            fuzzed = work / f"fuzzed{victim}.bin"
            shutil.copyfile(members[victim], fuzzed)
            with open(fuzzed, "r+b") as f:
                f.write(meta)
            paths = [str(fuzzed if d == victim else p) for d, p in members.items()]
            try:
                out = subprocess.run([sys.executable, "-c", CHILD, *paths], capture_output=True, text=True,
                                     timeout=60, cwd=ROOT)
            except subprocess.TimeoutExpired:
                failures.append((i, "timeout"))
                continue
            if out.returncode or not out.stdout.strip():
                failures.append((i, f"crash rc={out.returncode}: {out.stderr.strip().splitlines()[-1:]}"))
                continue
            result = json.loads(out.stdout.strip().splitlines()[-1])
            counts[result["outcome"]] = counts.get(result["outcome"], 0) + 1
            if result["outcome"] == "error":
                failures.append((i, f"{result['type']}: {result['detail']}"))
    print(counts, f"{len(failures)} failures")
    for failure in failures[:20]:
        print("  ", failure)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
