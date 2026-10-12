"""Fuzz the WOF decoders (XPRESS Huffman, LZX) with mutated WofCompressedData streams.

Usage: python tests/fuzz/fuzz_wof.py [ITERATIONS] [SEED]

Acceptable outcomes: the full, correctly sized output, or a WofError. Anything else (another
exception type, a short or long result, or a run over the time limit) is a failure.
"""

import io
import random
import sys
import time
from pathlib import Path

from azvhd import wof

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "wof"
CASES = {"xpress": 64893, "lzx": 55893}


def main():
    iterations = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
    rng = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
    counts, failures = {"ok": 0, "WofError": 0}, []
    for i in range(iterations):
        name = rng.choice(list(CASES))
        size = CASES[name]
        algorithm, chunk = wof.algorithm_of((FIXTURES / f"{name}.reparse").read_bytes())
        data = bytearray((FIXTURES / f"{name}.WofCompressedData").read_bytes())
        mode = rng.random()
        if mode < 0.7:
            for _ in range(rng.choice([1, 2, 8, 32])):
                data[rng.randrange(len(data))] = rng.randrange(256)
        elif mode < 0.9:
            del data[rng.randrange(len(data)):]
        else:
            data += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 4096)))
        start = time.perf_counter()
        try:
            out = wof.WofStream(io.BytesIO(bytes(data)), size, algorithm, chunk).read()
            if len(out) != size:
                failures.append((i, name, f"returned {len(out)} bytes"))
            else:
                counts["ok"] += 1
        except wof.WofError:
            counts["WofError"] += 1
        except Exception as exc:  # noqa: BLE001 - the point is to catch anything unexpected
            failures.append((i, name, f"{type(exc).__name__}: {exc}"))
        if time.perf_counter() - start > 10:
            failures.append((i, name, "slow"))
    print(counts, f"{len(failures)} failures")
    for failure in failures[:20]:
        print("  ", failure)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
