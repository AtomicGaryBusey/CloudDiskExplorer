"""Reproducible cdexp benchmark: latency, throughput, cold index and extraction per disk.

Usage (sources are saved cdexp names; keys for encrypted volumes must already be saved):
    python bench/cdexp_bench.py --out results.json \\
        --index win2019:3 --index ubuntu2004:0 --index rhel9:lvm:rootvg/usrlv \\
        --throughput win2019 --extract win2019:3:/Windows/System32/config/SOFTWARE

Every measurement uses a fresh, empty cache directory, so results are cold-start numbers. The
results file records the environment (host, CPU count, Python, cdexp commit) next to each number.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cdexp import cli, files, index  # noqa: E402
from cdexp.blob import RemoteDisk  # noqa: E402
from cdexp.disk import get_volume  # noqa: E402

MiB = 1 << 20


def fresh_cache() -> Path:
    return Path(tempfile.mkdtemp(prefix="cdexp-bench-"))


def environment() -> dict:
    try:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True,
                                cwd=Path(__file__).parent).stdout.strip()
    except OSError:
        commit = None
    return {"host": platform.node(), "platform": platform.platform(), "python": platform.python_version(),
            "cpus": os.cpu_count(), "commit": commit or os.environ.get("CDEXP_COMMIT"), "time": time.time()}


def latency(name: str, samples: int = 20) -> dict:
    """Time to first byte for small cold reads at spread-out offsets (no cache)."""
    disk = RemoteDisk(cli.resolve_source(name), use_page_ranges=False)
    session = disk._session
    times = []
    for i in range(samples):
        offset = (disk.size // samples) * i
        start = time.perf_counter()
        r = session.get(disk.url, headers={"Range": f"bytes={offset}-{offset + 4095}"}, stream=True, timeout=30)
        next(r.iter_content(1))
        times.append(time.perf_counter() - start)
        r.close()
    return {"samples": samples, "ttfb_ms_median": round(statistics.median(times) * 1000, 1),
            "ttfb_ms_p90": round(sorted(times)[int(samples * 0.9) - 1] * 1000, 1)}


def throughput(name: str, total: int = 1024 * MiB) -> list:
    """Download `total` bytes of written data with different request sizes and concurrency."""
    results = []
    probe = RemoteDisk(cli.resolve_source(name))
    written = probe.allocated or [(0, probe.size)]
    probe.close()
    # Pick a contiguous written region big enough for every run.
    region = max(written, key=lambda r: r[1] - r[0])
    start = region[0]
    span = min(total, region[1] - region[0])
    for request, workers in [(1 * MiB, 1), (4 * MiB, 1), (4 * MiB, 8), (4 * MiB, 16), (4 * MiB, 32),
                             (8 * MiB, 32), (16 * MiB, 32), (4 * MiB, 64)]:
        disk = RemoteDisk(cli.resolve_source(name), cache_dir=fresh_cache(), max_request=request, workers=workers)
        t = time.perf_counter()
        disk.prefetch_ranges([(start, span)])
        seconds = time.perf_counter() - t
        results.append({"request_mib": request // MiB, "workers": workers, "mib": round(span / MiB),
                        "seconds": round(seconds, 2), "mib_s": round(span / MiB / seconds, 1),
                        "requests": disk.stats.requests})
        disk.close()
        shutil.rmtree(disk.cache_path.parent, ignore_errors=True)
        print(f"  throughput {name}: {request // MiB} MiB x {workers}: {span / MiB / seconds:.1f} MiB/s", flush=True)
    return results


def cold_index(name: str, label: str) -> dict:
    cache = fresh_cache()
    t0 = time.perf_counter()
    disk = RemoteDisk(cli.resolve_source(name), cache_dir=cache)
    t_open = time.perf_counter() - t0
    vol = get_volume(disk, label, keys=cli.load_keys(name))
    t_volume = time.perf_counter() - t0 - t_open
    t = time.perf_counter()
    idx = index.build_index(vol, disk, cache / "index.sqlite", log=lambda *_: None)
    seconds = time.perf_counter() - t
    meta = idx.meta()
    result = {"disk": name, "volume": label, "fs": vol.fs_type, "encryption": vol.encryption,
              "open_s": round(t_open, 2), "volume_s": round(t_volume, 2), "index_s": round(seconds, 2),
              "total_s": round(time.perf_counter() - t0, 2), "entries": int(meta.get("names", 0)),
              "requests": disk.stats.requests, "mib": round(disk.stats.bytes / MiB, 1)}
    print(f"  index {name}:{label}: {result['total_s']}s, {result['entries']} entries, {result['mib']} MiB", flush=True)
    idx.db.close()
    disk.close()
    shutil.rmtree(cache, ignore_errors=True)
    return result


def extract(name: str, label: str, paths: list[str]) -> dict:
    cache = fresh_cache()
    disk = RemoteDisk(cli.resolve_source(name), cache_dir=cache)
    vol = get_volume(disk, label, keys=cli.load_keys(name))
    idx = index.build_index(vol, disk, cache / "index.sqlite", log=lambda *_: None)
    idx = index.open_index(cache / "index.sqlite")
    before_req, before_bytes = disk.stats.requests, disk.stats.bytes
    entries = [idx.lookup(p) for p in paths]
    t = time.perf_counter()
    if len(entries) > 1:
        files.prefetch_entries(vol, disk, entries)
    size = 0
    for entry in entries:
        size += files.extract(vol, disk, entry, io.BytesIO())["size"]
    seconds = time.perf_counter() - t
    result = {"disk": name, "volume": label, "files": len(entries), "mib": round(size / MiB, 1),
              "seconds": round(seconds, 2), "mib_s": round(size / MiB / seconds, 1) if seconds else None,
              "requests": disk.stats.requests - before_req,
              "downloaded_mib": round((disk.stats.bytes - before_bytes) / MiB, 1)}
    print(f"  extract {name}:{label}: {result['mib']} MiB in {result['seconds']}s", flush=True)
    idx.db.close()
    disk.close()
    shutil.rmtree(cache, ignore_errors=True)
    return result


def split_target(text: str, parts: int) -> list[str]:
    """NAME:LABEL[:PATH] where LABEL may itself contain ':' (lvm:VG/LV)."""
    name, rest = text.split(":", 1)
    if rest.startswith("lvm:"):
        vg_lv, _, path = rest[4:].partition(":")
        label = "lvm:" + vg_lv
    else:
        label, _, path = rest.partition(":")
    return [name, label, path][:parts]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", required=True)
    parser.add_argument("--latency", action="append", default=[], metavar="NAME")
    parser.add_argument("--throughput", action="append", default=[], metavar="NAME")
    parser.add_argument("--index", action="append", default=[], metavar="NAME:LABEL")
    parser.add_argument("--extract", action="append", default=[], metavar="NAME:LABEL:PATH[,PATH...]")
    args = parser.parse_args()

    results = {"environment": environment(), "latency": {}, "throughput": {}, "index": [], "extract": []}
    for name in args.latency:
        results["latency"][name] = latency(name)
        print(f"  latency {name}: {results['latency'][name]}", flush=True)
    for name in args.throughput:
        results["throughput"][name] = throughput(name)
    for target in args.index:
        name, label = split_target(target, 2)
        results["index"].append(cold_index(name, label))
    for target in args.extract:
        name, label, paths = split_target(target, 3)
        results["extract"].append(extract(name, label, paths.split(",")))
    Path(args.out).write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
