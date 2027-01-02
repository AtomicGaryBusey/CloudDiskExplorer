#!/usr/bin/env python3
"""cdexp's Linux file system readers against Linux itself: random file systems made and read by a real kernel in a
throwaway VM, then read by cdexp, and every difference counted by class. README.md says how to set it up.

    run.py BUILD WORK ext4 xfs --seeds 0-99       cases ext4:0 ... xfs:99, 24 to a boot
    run.py BUILD WORK ext4 --seeds 17 --keep all  one case, its image and Linux's view kept
    run.py BUILD WORK --again                     compare the kept images again (after a fix), without the VM
"""

from __future__ import annotations

import argparse
import collections
import json
import multiprocessing
import os
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
# mutants.py compares with a copy of the package that has a fault put in
CODE = os.environ.get("CDEXP_VM_CODE") or str(HERE.parents[1])
sys.path[:0] = [str(HERE), CODE]
sys.dont_write_bytecode = True


def judge(job):
    """In a process of its own: one case compared. (case, outcome or the exception's text)"""
    result, image = job
    folder = tempfile.mkdtemp(prefix="cdexp-", dir=Path(image).parent)
    os.environ.update(CDEXP_CACHE=folder + "/cache", CDEXP_CONFIG=folder + "/config")
    try:
        import cdexp.cli
        from cdexp import blob  # noqa: F401
        cdexp.cli.CACHE = Path(folder) / "cache"
        import compare

        return result["case"], compare.compare(result, image)
    except BaseException as exc:        # noqa: BLE001 - the harness's own failure is reported, not hidden
        import traceback

        return result["case"], {"failed": traceback.format_exc(), "why": str(exc)}
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def seeds_of(text):
    out = []
    for part in text.split(","):
        first, _, last = part.partition("-")
        out.extend(range(int(first), int(last or first) + 1))
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("build", type=Path)
    parser.add_argument("work", type=Path)
    parser.add_argument("fs", nargs="*")
    parser.add_argument("--seeds", default="0-23")
    parser.add_argument("--per-boot", type=int, default=24)
    parser.add_argument("--keep", choices=("silent", "all", "none"), default="none",
                        help="images kept in WORK/kept with Linux's view: those with a silent difference, all, none")
    parser.add_argument("--again", action="store_true", help="compare WORK/kept again")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--show", type=int, default=3, help="examples shown of each class")
    parser.add_argument("--ending", choices=("unmounted", "cut"), help="every case ends so")
    parser.add_argument("--cases", type=Path, help="cases written by hand, a JSON list: fs and seed, and any of mkfs "
                        "(a shell command, DISK and SOURCE put in), mount (options), script (shell commands run in the "
                        "mounted file system, no random operations), steps, size, ending")
    parser.add_argument("--out", type=Path, help="every case's outcome, as JSON lines")
    args = parser.parse_args()
    import vm

    args.work.mkdir(parents=True, exist_ok=True)
    kept = args.work / "kept"
    kept.mkdir(exist_ok=True)
    totals: dict = collections.defaultdict(lambda: {"cases": 0, "live": collections.Counter(),
                                                    "deleted": collections.Counter(), "classes": {}, "failed": []})
    sink = open(args.out, "w", encoding="utf-8") if args.out else None

    def take(results, folder):
        jobs = [(r, str(folder / f"{r['fs']}-{r['seed']}.img")) for r in results.values() if "error" not in r]
        for r in results.values():
            if "error" in r:
                totals[r["fs"]]["failed"].append((r["case"], r["error"].strip().splitlines()[-1]))
        with multiprocessing.get_context("spawn").Pool(args.jobs, maxtasksperchild=8) as pool:
            for case, outcome in pool.imap_unordered(judge, jobs):
                fs = case.split(":")[0]
                total = totals[fs]
                if "failed" in outcome:
                    total["failed"].append((case, outcome["failed"][-600:]))
                else:
                    total["cases"] += 1
                    total["live"].update(outcome["live"])
                    total["deleted"].update(outcome["deleted"])
                    for what, path, detail in outcome["differences"]:
                        total["classes"].setdefault(what, []).append((case, path, detail))
                if sink:
                    sink.write(json.dumps({"case": case, **outcome}) + "\n")
                name = case.replace(":", "-")
                silent = "failed" in outcome or any(d[0].startswith("SILENT") for d in outcome["differences"])
                if not args.again and (args.keep == "all" or args.keep == "silent" and silent):
                    shutil.move(folder / f"{name}.img", kept / f"{name}.img")
                    (kept / f"{name}.json").write_text(json.dumps(results[case]), encoding="utf-8")

    if args.again:
        wanted = {f"{f}-{s}" for f in args.fs for s in seeds_of(args.seeds)} if args.fs else None
        results = {}
        for path in sorted(kept.glob("*.json")):
            if wanted is None or path.stem in wanted:
                r = json.loads(path.read_text(encoding="utf-8"))
                results[r["case"]] = r
        take(results, kept)
    else:
        cases = [{"fs": f, "seed": s, **({"ending": args.ending} if args.ending else {})}
                 for f in args.fs for s in seeds_of(args.seeds)]
        if args.cases:
            cases += json.loads(args.cases.read_text(encoding="utf-8"))
        for at in range(0, len(cases), args.per_boot):
            with tempfile.TemporaryDirectory(dir=args.work, prefix="batch-") as tmp:
                batch = cases[at:at + args.per_boot]
                take(vm.boot(args.build, Path(tmp), batch), Path(tmp))
    if sink:
        sink.close()
    for fs, total in totals.items():
        print(f"\n== {fs}: {total['cases']} cases compared, {len(total['failed'])} not")
        for case, why in total["failed"][:args.show + 2]:
            print(f"   {case}: {why}")
        for what in ("live", "deleted"):
            for key, n in sorted(total[what].items()):
                print(f"   {what}: {n:7} {key}")
        order = {"SILENT": 0, "LOUD": 1, "NOTE": 2}
        for what, found in sorted(total["classes"].items(), key=lambda kv: (order[kv[0].split()[0]], -len(kv[1]))):
            print(f"   {len(found):6} in {len({f[0] for f in found}):4} cases  {what}")
            for case, path, detail in found[:args.show]:
                print(f"            {case} {path[:80]!r}: {detail}")


if __name__ == "__main__":
    main()
