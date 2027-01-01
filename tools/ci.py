#!/usr/bin/env python3
"""Local continuous integration: every check a change should pass, run on this machine, with a dated record of
each run (the owner's decision, 2026-11-25: a local CI process, not GitHub's).

    .venv/bin/python tools/ci.py run [--skip suite,validation,sweep,docs] [--runs DIR] [--keep N]
    .venv/bin/python tools/ci.py last [--runs DIR]

On Windows: `.venv/Scripts/python tools/ci.py run` (either slash). Every step runs under the interpreter that runs this file
(the one with the test tools installed, wherever its environment is), so start it with that one.

`run` does, in order, stopping no step for another's failure:

1. the suite, in four parts (test files dealt round-robin, the heavy ones apart; tests/blackbox and the file in ALONE after them), each with its own temporary
   folder deleted after it; a file or connection a test leaves open fails that test (pyproject.toml); a part is stopped when the disk's free
   space falls under 30 GiB (docs/testing.md, "Disk and memory");
2. every validation report (`cdexp validation --run`), compared with the last run's (`--compare`): repeatability
   when the build is the same, a list of what changed otherwise;
3. the GUI sweep (tests/gui/sweep.py) at both window sizes, its screenshots kept with the run;
4. the documentation site (docs/design/docs-site-plan.md): staged, its packages installed from the lockfile, and
   built, a broken link or anchor failing it. It needs Node 20.19 or later;
5. every Python pyproject.toml allows (`pythons`): a fresh venv from both locks on each, then the black-box tests and
   test_cli; a version with no interpreter here fails it (`uv python install X.Y`);
6. the README's locked install (`install`): a fresh venv on this Python with `requirements.lock` alone, then
   `--version`, `doctor` (what it reports), and an image opened, listed and checked; then the README's unpinned
   install with the same checks, reported as a warning only.

Each run is a folder RUNS/YYYYMMDD-HHMMSS-COMMIT[-dirty] holding the logs, the validation reports, the sweep's
sheets and summary.json (the commit, whether the tree had changes, each step's outcome and counts, the free disk
at its lowest). The last N runs are kept (default 20). Exit status 0 only when every step ran and passed.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from cdexp.winpath import remove_tree     # folders removed by their long-path form on Windows

ROOT = Path(__file__).resolve().parent.parent
# The interpreter running this file: the environment with the test tools. Not ROOT/.venv/bin/python, which is not
# where a Windows venv keeps it (Scripts/python.exe), nor where a release's test environment is (the first Windows
# run died there in its first step, 2026-12-03).
PYTHON = Path(sys.executable)
RUNS = Path.home() / ".local" / "share" / "cdexp-ci"
MIN_FREE = 30 << 30                 # bytes kept free on the disk a run writes to; a suite part is stopped under it
MIN_FREE_ELSEWHERE = 10 << 30       # on the checkout's disk, when the run is written to another (--runs on a drive)
SWEEP_STALL = 20 * 60               # seconds a sweep's log may go without a line before the sweep is stopped as hung
STALL_POLL = 15.0                   # seconds between looks at the log
PARTS = 4
# files that unpack the most: each in a part of its own place in the deal, so no part gets two
HEAVY = ("test_dedup.py", "test_refs_reader.py", "test_vhdx.py", "test_history.py", "test_spaces.py",
         "test_spaces_cache.py", "test_spaces_parity.py", "test_refs_efs.py")
ALONE = ("test_rar7_unpack.py",)    # takes about 4 GB of memory: the last part, with no other beside it whatever `jobs` is


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True, encoding="utf-8", errors="replace").stdout.strip()


def deal(files: list[str], parts: int = PARTS, weights: dict | None = None) -> list[list[str]]:
    """The test files in `parts` groups. The heavy ones go first, spread so no part has more than its share of them,
    which keeps each part's disk peak at about one heavy file's. Without `weights`, in turn and the rest round-robin
    by name. With `weights` ({file: seconds}, from an earlier run), each heaviest-first to the part with the least time
    so far, so the parts take about as long as each other (the owner's choice, 2026-12-03: alphabetically, part 1
    always drew test_dedup and test_spaces, the two slowest, 59% of its time on Linux). A file with no time of its
    own counts as the mean."""
    heavy = [f for f in files if Path(f).name in HEAVY]
    rest = [f for f in files if Path(f).name not in HEAVY]
    groups: list[list[str]] = [[] for _ in range(parts)]
    if not weights:
        for i, name in enumerate(heavy + rest):
            groups[i % parts].append(name)
        return [g for g in groups if g]
    known = [weights[f] for f in files if f in weights]
    mean = sum(known) / len(known) if known else 1.0
    cost = {f: weights.get(f, mean) for f in files}
    totals = [0.0] * parts
    heavy_in = [0] * parts
    share = -(-len(heavy) // parts)                     # at most this many heavy files in one part
    for name in sorted(heavy, key=lambda f: (-cost[f], f)):
        part = min((p for p in range(parts) if heavy_in[p] < share), key=lambda p: (totals[p], p))
        groups[part].append(name)
        totals[part] += cost[name]
        heavy_in[part] += 1
    for name in sorted(rest, key=lambda f: (-cost[f], f)):
        part = min(range(parts), key=lambda p: (totals[p], p))
        groups[part].append(name)
        totals[part] += cost[name]
    return [g for g in groups if g]


def weights_from(runs: Path, this: Path | None = None) -> tuple[dict, str | None]:
    """({test file: seconds}, the run they came from) from the latest earlier run's suite-N.xml (JUnit), or ({}, None)
    where none has them. A test's time is its file's: the module of its classname."""
    from xml.etree.ElementTree import ParseError

    from defusedxml.ElementTree import parse

    if not runs.is_dir():
        return {}, None
    for folder in sorted((p for p in runs.iterdir() if p.is_dir() and p != this), reverse=True):
        xmls = sorted(folder.glob("suite-*.xml"))
        if not xmls:
            continue
        found: dict = {}
        for path in xmls:
            try:
                root = parse(path).getroot()
            except (ParseError, OSError):
                continue
            for case in root.iter("testcase"):
                pieces = (case.get("classname") or "").split(".")
                module = next((p for p in pieces if p.startswith("test_")), None)
                if module:
                    key = f"tests/{module}.py"
                    found[key] = found.get(key, 0.0) + float(case.get("time") or 0)
        if found:
            return found, folder.name
    return {}, None


def counts(log: str) -> dict:
    """pytest's last summary line as numbers: {"passed": N, "failed": N, ...}, and the ResourceWarnings."""
    found = {}
    lines = [line for line in log.splitlines() if re.search(r"\b(passed|failed|error)\b.* in [\d.]+s", line)]
    if lines:
        for number, word in re.findall(r"(\d+) (passed|failed|skipped|errors?|warnings?|deselected)", lines[-1]):
            found[word.rstrip("s") if word in ("errors", "warnings") else word] = int(number)
    found["resource_warnings"] = log.count("ResourceWarning")
    return found


def floors(where: Path) -> list[tuple[Path, int]]:
    """(disk, bytes to keep free) for a run written to `where`: MIN_FREE there, and where that is not the checkout's
    disk (a run on an external drive, 2026-12-14, when the Mac's own disk was too full), MIN_FREE_ELSEWHERE on the
    checkout's, which some tests still write to (the system's temporary folder, caches)."""
    import os

    out = [(where, MIN_FREE)]
    try:
        if os.stat(where).st_dev != os.stat(ROOT).st_dev:
            out.append((ROOT, MIN_FREE_ELSEWHERE))
    except OSError:
        pass
    return out


class FreeWatch:
    """The run's disk's lowest free space while a process runs, and a stop when a disk falls under its floor."""

    def __init__(self, proc: subprocess.Popen, where: Path):
        self.proc, self.floors, self.stopped = proc, floors(where), False
        self.lowest = shutil.disk_usage(where).free
        self.thread = threading.Thread(target=self._watch, daemon=True)
        self.thread.start()

    def _watch(self):
        while self.proc.poll() is None:
            for n, (disk, floor) in enumerate(self.floors):
                free = shutil.disk_usage(disk).free
                if n == 0:
                    self.lowest = min(self.lowest, free)
                if free < floor:
                    self.stopped = True
                    self.proc.terminate()
                    return
            time.sleep(10)


class StallWatch:
    """A stop when a process's log has not grown for `limit` seconds: the process and everything it started (a
    sweep's Playwright driver and its browsers) ended. The Mac's sweep of 2026-12-13 waited seven hours on idle
    browsers, Playwright's own timeouts never firing, and the run with it."""

    def __init__(self, proc: subprocess.Popen, log: Path, limit: float):
        self.proc, self.log, self.limit, self.poll, self.stalled = proc, log, limit, STALL_POLL, False
        self.thread = threading.Thread(target=self._watch, daemon=True)
        self.thread.start()

    def _watch(self):
        size, since = -1, time.monotonic()
        while self.proc.poll() is None:
            now = self.log.stat().st_size if self.log.exists() else 0
            if now != size:
                size, since = now, time.monotonic()
            elif time.monotonic() - since > self.limit:
                self.stalled = True
                kill_tree(self.proc)
                return
            time.sleep(self.poll)


def kill_tree(proc: subprocess.Popen) -> None:
    """End a process started in its own group (or session), and every process it started."""
    import os
    import signal

    try:
        if sys.platform == "win32":
            done = subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True, check=False, timeout=30)
            if done.returncode:
                proc.kill()
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, subprocess.TimeoutExpired):       # taskkill can wait for ever in a sandbox
        proc.kill()


def step(command: list, log: Path, cwd: Path = ROOT, watch: bool = False, stall: float | None = None) -> dict:
    started = time.time()
    with open(log, "w", encoding="utf-8") as out:
        # its own process group (session on POSIX), so a stalled one can be ended with everything it started
        group = ({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if sys.platform == "win32" else
                 {"start_new_session": True}) if stall else {}
        proc = subprocess.Popen([str(c) for c in command], cwd=cwd, stdout=out, stderr=subprocess.STDOUT, **group)
        watcher = FreeWatch(proc, log.parent) if watch else None
        staller = StallWatch(proc, log, stall) if stall else None
        code = proc.wait()
    result = {"exit": code, "seconds": round(time.time() - started, 1), "log": log.name}
    if staller is not None and staller.stalled:
        result["stalled"] = f"no line for {stall / 60:.0f} min: stopped as hung, with every process it started"
    if watcher is not None:
        result["lowest_free_gib"] = round(watcher.lowest / (1 << 30), 1)
        if watcher.stopped:
            result["stopped"] = "free disk under its floor (" + ", ".join(f"{d}: {f >> 30} GiB" for d, f in floors(log.parent)) + ")"
    return result


def with_datasets() -> None:
    """The public datasets this machine keeps, named for the tests that use them, unless already set."""
    import os

    carving = Path.home() / ".local" / "share" / "cdexp-research" / "cfreds-carving" / "images-all"
    if (carving / "images").is_dir() and (carving / "graphic-src").is_dir():
        os.environ.setdefault("CDEXP_CARVING_IMAGES", str(carving))


def run_suite(run: Path, jobs: int = 1, runs: Path | None = None) -> dict:
    """The suite in its parts, dealt by the latest earlier run's test times where there are some, and `jobs` parts at
    a time (1, the default: one after the other; each machine opts in to more, the owner's choice of 2026-12-03). The
    files in ALONE come after them all, in a part of their own."""
    files = sorted(str(p.relative_to(ROOT)).replace("\\", "/") for p in (ROOT / "tests").glob("test_*.py"))
    weights, source = weights_from(runs, run) if runs is not None else ({}, None)
    alone = [f for f in files if Path(f).name in ALONE]
    groups = deal([f for f in files if f not in alone], weights=weights) + [["tests/blackbox"]]
    if jobs <= 1:
        parts = [run_part(run, n, group) for n, group in enumerate(groups, 1)]
    else:
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=jobs) as pool:
            parts = list(pool.map(lambda item: run_part(run, *item), enumerate(groups, 1)))
    if alone:
        parts.append(run_part(run, len(groups) + 1, alone))
    total = {k: sum(p.get(k, 0) for p in parts) for k in ("passed", "failed", "skipped", "error", "resource_warnings")}
    return {"ok": all(p["exit"] == 0 for p in parts), "parts": parts, "jobs": max(1, jobs),
            "dealt_by": f"test times of {source}" if source else "name (no earlier run's test times)", **total}


def run_part(run: Path, n: int, group: list) -> dict:
    """One part of the suite: its own temp folder, log and JUnit file. Every test's time is kept in the run
    (suite-N.xml) and the slowest are listed in the log, so where a part's time goes is seen on every platform (asked
    by the Windows ARM64 and x64 sessions, 2026-12-03: part 1 took 27 minutes there, the others 5 to 11)."""
    temp = run / f"suite-temp-{n}"
    result = step([PYTHON, "-m", "pytest", "-q", "-rs", "-p", "no:cacheprovider",    # -rs: why each skip
                   "--durations=30", "--durations-min=1.0", f"--junitxml={run / f'suite-{n}.xml'}",
                   # xunit1 keeps a test's recorded properties in the XML; the default (xunit2) drops them and
                   # warns for each such test (9 a run; the Windows x64 session, 2026-12-04)
                   "-o", "junit_family=xunit1",
                   f"--basetemp={temp}", *group], run / f"suite-{n}.log", watch=True)
    remove_tree(temp)
    result.update(files=len(group), **counts((run / f"suite-{n}.log").read_text(encoding="utf-8", errors="replace")))
    print(f"  suite part {n}: exit {result['exit']}, {result.get('passed', 0)} passed, "
          f"{result.get('failed', 0)} failed", flush=True)
    return result


RUN_NAME = re.compile(r"\d{8}-\d{6}-[0-9a-f]{7,40}(?:-dirty)?")


def old_runs(runs: Path, this: Path, keep: int) -> list[Path]:
    """The run folders past the newest `keep` to remove: only folders this tool made (named as run() names them:
    DATE-TIME-COMMIT, and holding its summary.json), never `this` run's, never anything else under `runs` (the x64
    session's run of b3f0a4d4, 2026-12-12: every subfolder was pruned by name, so its other folders sorting after the
    dated ones pushed every run out, the one just made included, before its verdict was printed)."""
    made = sorted(p for p in runs.iterdir()
                  if p.is_dir() and RUN_NAME.fullmatch(p.name) and (p / "summary.json").is_file() and p != this)
    return made[:max(0, len(made) - (keep - 1))] if keep > 0 else []


def previous_run(runs: Path, this: Path) -> Path | None:
    """The latest earlier run whose validation step finished (its summary.json records the step, and it ran): a run
    stopped partway leaves a folder, perhaps a part-written validation folder, and is no result to compare with (the
    x64 session's cancelled run of 5436751b, 2026-12-11). Nor is a step that gave no report."""
    def finished(folder: Path) -> bool:
        try:
            step = json.loads((folder / "summary.json").read_text(encoding="utf-8"))["steps"]["validation"]
        except (OSError, ValueError, KeyError, TypeError):
            return False
        return (isinstance(step, dict) and "exit" in step and step.get("verdicts") != {}    # {}: it gave no report
                and (folder / "validation").is_dir())

    earlier = sorted(p for p in runs.iterdir() if p.is_dir() and p.name < this.name and finished(p))
    return earlier[-1] if earlier else None


def run_validation(run: Path, runs: Path) -> dict:
    out, temp = run / "validation", run / "validation-temp"
    result = step([PYTHON, "-m", "cdexp", "validation", "--run", "--output-dir", out, "--temp", temp],
                  run / "validation.log")
    remove_tree(temp)
    verdicts = {}
    for report in sorted(out.glob("validation-*.json")):
        data = json.loads(report.read_text(encoding="utf-8"))
        verdicts[data.get("function", report.stem)] = data.get("verdict", "")
    result.update(verdicts=verdicts, ok=validated(result["exit"], verdicts))
    before = previous_run(runs, run)
    if before is not None:
        compared = step([PYTHON, "-m", "cdexp", "validation", "--compare", before / "validation", out],
                        run / "validation-compare.log")
        result["compared_with"] = before.name
        result["same_as_before"] = compared["exit"] == 0
    return result


def _npm_cli() -> Path | None:
    """npm's own script, run with node: on Windows npm is a batch file, which cdexp's tools never run with
    arguments (81cce82f); node itself is a program, and npm-cli.js sits in its installation."""
    node, npm = shutil.which("node"), shutil.which("npm")
    if node is None:
        return None
    if npm and Path(npm).resolve().suffix == ".js":       # POSIX: npm is a link to npm-cli.js (Homebrew's too)
        return Path(npm).resolve()
    for home in {Path(node).parent, Path(node).resolve().parent}:     # Windows' installer, or a node beside its lib
        for candidate in (home / "node_modules" / "npm" / "bin" / "npm-cli.js",
                          home.parent / "lib" / "node_modules" / "npm" / "bin" / "npm-cli.js"):
            if candidate.is_file():
                return candidate
    return None


def run_docs(run: Path) -> dict:
    """The documentation site (docs/design/docs-site-plan.md): the pages staged by tools/docs_site.py, the packages
    installed from the lockfile (npm ci), and the site built; a broken link or anchor fails the build."""
    node, npm = shutil.which("node"), _npm_cli()
    if node is None or npm is None:
        return {"ok": False, "did_not_run": "Node.js (with npm) not found: the site needs Node 20.19 or later"}
    site = ROOT / "website"
    staged = step([PYTHON, "tools/docs_site.py"], run / "docs-stage.log")
    if staged["exit"]:
        return {"ok": False, "stage": staged}
    installed = step([node, npm, "ci", "--no-audit", "--no-fund"], run / "docs-install.log", cwd=site)
    if installed["exit"]:
        return {"ok": False, "stage": staged, "install": installed}
    built = step([node, site / "node_modules" / "@docusaurus" / "core" / "bin" / "docusaurus.mjs", "build"],
                 run / "docs-build.log", cwd=site)
    log = (run / "docs-build.log").read_text(encoding="utf-8", errors="replace")
    pages = len(list((site / "build-input" / "docs").rglob("*.md")))
    result = {"exit": built["exit"], "seconds": round(staged["seconds"] + installed["seconds"] + built["seconds"], 1),
              "pages": pages, "broken": "Broken" in log}
    result["ok"] = built["exit"] == 0 and not result["broken"]
    return result


def python_range() -> list[str]:
    """Every minor version pyproject.toml allows: `>=3.11,<3.15` is 3.11 to 3.14."""
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    spec = re.search(r'^requires-python = "([^"]+)"', text, re.M).group(1)
    low = re.search(r">=\s*3\.(\d+)", spec)
    high = re.search(r"<\s*3\.(\d+)", spec)
    if not low or not high:
        raise ValueError(f"requires-python {spec!r} names no lowest and no first refused minor version")
    return [f"3.{minor}" for minor in range(int(low.group(1)), int(high.group(1)))]


def find_python(version: str) -> str | None:
    """pythonX.Y on the PATH, else uv's (never downloaded here: `uv python install X.Y` does that)."""
    found = shutil.which(f"python{version}")
    if found:
        return found
    if shutil.which("uv"):
        run = subprocess.run(["uv", "python", "find", "--no-python-downloads", version], capture_output=True,
                             text=True, encoding="utf-8", errors="replace", timeout=60)
        if run.returncode == 0 and run.stdout.strip():
            return run.stdout.strip()
    return None


def venv_bin(venv: Path, name: str) -> Path:
    return venv / ("Scripts" if sys.platform == "win32" else "bin") / (name + (".exe" if sys.platform == "win32" else ""))


def fresh_venv(python: str, venv: Path, locks: list[str], log: Path) -> dict:
    """A new venv from `python`, the locks installed as the README says (wheels only, every hash checked), then this
    checkout without its dependencies. The log has every command's output."""
    commands = [[python, "-m", "venv", str(venv)]]
    pip = [str(venv_bin(venv, "python")), "-m", "pip", "install", "--disable-pip-version-check", "-q"]
    commands.append(pip + ["--only-binary", ":all:", "--require-hashes"] + [x for lock in locks for x in ("-r", lock)])
    commands.append(pip + ["--no-deps", "-e", "."])
    started = time.time()
    with open(log, "a", encoding="utf-8") as out:
        for command in commands:
            out.write(f"$ {' '.join(command)}\n")
            out.flush()
            code = subprocess.run(command, cwd=ROOT, stdout=out, stderr=subprocess.STDOUT).returncode
            if code:
                return {"exit": code, "failed": " ".join(command[-4:]), "seconds": round(time.time() - started, 1)}
    return {"exit": 0, "seconds": round(time.time() - started, 1)}


PYTHONS_TESTS = ["tests/blackbox", "tests/test_cli.py"]


def run_pythons(run: Path) -> dict:
    """Every Python pyproject.toml allows (the owner's choice, 2026-12-14, after a work Mac found 3.11 broken in a
    build every fleet machine passed on 3.13 and 3.14): a fresh venv from both locks on each, then the black-box tests
    and test_cli (its guard parses every file with the lowest of them; its option-order test). Each venv is deleted
    after. A version with no interpreter here fails the step: `uv python install X.Y` gives one."""
    versions = {}
    for version in python_range():
        python = find_python(version)
        if python is None:
            versions[version] = {"ok": False, "missing": f"no Python {version}: `uv python install {version}`"}
            continue
        venv = run / f"venv-{version}"
        log = run / f"python-{version}.log"
        made = fresh_venv(python, venv, ["requirements.lock", "requirements-test.lock"], log)
        result = {"python": python, "install": made}
        if made["exit"] == 0:
            temp = run / f"python-{version}-temp"
            tested = subprocess.run([str(venv_bin(venv, "python")), "-m", "pytest", "-q", "-rs", "-p", "no:cacheprovider",
                                     "--basetemp", str(temp), *PYTHONS_TESTS], cwd=ROOT, capture_output=True,
                                    text=True, encoding="utf-8", errors="replace")
            with open(log, "a", encoding="utf-8") as out:
                out.write(tested.stdout + tested.stderr)
            version_line = subprocess.run([str(venv_bin(venv, "python")), "-c", "import sys; print(sys.version.split()[0])"],
                                          capture_output=True, text=True, encoding="utf-8", errors="replace").stdout.strip()
            result.update({"exit": tested.returncode, "version": version_line, **counts(tested.stdout)})
            remove_tree(temp)
        remove_tree(venv)
        result["ok"] = made["exit"] == 0 and result.get("exit") == 0 and result.get("failed", 0) == 0
        versions[version] = result
    return {"ok": bool(versions) and all(v["ok"] for v in versions.values()), "versions": versions}


INSTALL_IMAGE = "tests/fixtures/floppies/dos1-160k.img"
INSTALL_E01 = "tests/fixtures/ewf/encase6-best.E01"


def doctor_problems(text: str) -> tuple[list[str], list[str]]:
    """From `doctor --format json`: what fails the install (cdexp cannot work, or a required library is not ok), and
    the extras it reports missing (listed, not failing: some have no build for a platform, docs/platforms.md)."""
    try:
        found = json.loads(text)
    except ValueError:
        return ["doctor's JSON could not be read"], []
    problems = ["doctor: cdexp cannot work"] if found.get("cannot_work") else []
    problems += [f"doctor: {f['item']} {f['status']}" for f in found.get("findings", [])
                 if f.get("area") == "libraries" and f.get("status") != "ok"]
    missing = [f["item"] for f in found.get("findings", []) if f.get("area") == "extras" and f.get("status") == "missing"]
    return problems, missing


def _install_checks(run: Path, venv: Path, log: Path, result: dict) -> None:
    """--version (this build), doctor, and an image opened, listed and checked, with cdexp's folders in the run."""
    import os

    env = {**os.environ, "CDEXP_CONFIG": str(run / "install-config"), "CDEXP_CACHE": str(run / "install-cache")}
    cdexp = str(venv_bin(venv, "cdexp"))
    commit = git("rev-parse", "--short=8", "HEAD")
    checks = {"version": [cdexp, "--version"], "doctor": [cdexp, "doctor", "--format", "json"],
              "info": [cdexp, "info", INSTALL_IMAGE], "ls": [cdexp, "ls", INSTALL_IMAGE, "/"],
              "check-image": [cdexp, "check-image", INSTALL_E01]}
    with open(log, "a", encoding="utf-8") as out:
        for name, command in checks.items():
            done = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8",
                                  errors="replace")
            out.write(f"$ {' '.join(command)}\n{done.stdout}{done.stderr}exit {done.returncode}\n")
            ok = done.returncode == 0
            if name == "version":
                ok = ok and f"g{commit}" in done.stdout
            if name == "doctor":
                problems, missing = doctor_problems(done.stdout)
                result["doctor_problems"], result["extras_missing"] = problems, missing
                ok = ok and not problems
            if name == "check-image":
                ok = ok and "verified: True" in done.stdout + done.stderr
            result["checks"][name] = ok
    for folder in ("install-config", "install-cache"):
        remove_tree(run / folder)


def run_install(run: Path) -> dict:
    """The README's locked install, exactly, on this Python: a fresh venv, `requirements.lock` alone (what a user
    installs: no test tools, which could hide a missing dependency), this checkout; then `--version` (this build),
    `doctor` (what it reports, not only its exit status), and an image opened, listed and checked. Then the README's
    unpinned install (`pip install -e .`, the newest of every dependency) with the same checks: reported, never
    failing the step, since what it installs changes under us (the owner's choice, 2026-12-14)."""
    venv = run / "venv-install"
    log = run / "install.log"
    made = fresh_venv(sys.executable, venv, ["requirements.lock"], log)
    result = {"install": made, "checks": {}}
    if made["exit"] == 0:
        _install_checks(run, venv, log, result)
    remove_tree(venv)
    result["ok"] = made["exit"] == 0 and bool(result["checks"]) and all(result["checks"].values())
    unpinned = {"checks": {}}
    venv = run / "venv-unpinned"
    log = run / "install-unpinned.log"
    commands = [[sys.executable, "-m", "venv", str(venv)],
                [str(venv_bin(venv, "python")), "-m", "pip", "install", "--disable-pip-version-check", "-q", "-e", "."]]
    with open(log, "a", encoding="utf-8") as out:
        for command in commands:
            out.write(f"$ {' '.join(command)}\n")
            out.flush()
            code = subprocess.run(command, cwd=ROOT, stdout=out, stderr=subprocess.STDOUT).returncode
            if code:
                unpinned["install"] = {"exit": code, "failed": " ".join(command[-3:])}
                break
        else:
            unpinned["install"] = {"exit": 0}
    if unpinned["install"]["exit"] == 0:
        _install_checks(run, venv, log, unpinned)
    remove_tree(venv)
    unpinned["ok"] = unpinned["install"]["exit"] == 0 and bool(unpinned["checks"]) and all(unpinned["checks"].values())
    result["unpinned"] = unpinned
    return result


SWEEP_SIZES = ("1400x900", "1100x750")


def run_sweep(run: Path) -> dict:
    """The GUI sweep, one whole sweep per window size, both at once (the owner's choice, 2026-12-03: the sweep was 37%
    of a whole run, its sizes one after the other). Each sweep has its own test disks, GUI server, configuration,
    cache and output folder (sweep.py makes them), so they share nothing; the checks are the same. CDEXP_SWEEP_SERIAL=1
    runs them one after the other, for a machine short of memory."""
    import os

    def one(size: str) -> dict:
        log = run / f"sweep-{size}.log"
        # -u: each line written as it happens, so a log's lines carry their own times (the Linux ARM64 profile,
        # 2026-12-03: block-buffered, every line came at the end and the sweep's steps could not be timed)
        result = step([PYTHON, "-u", "tests/gui/sweep.py", "--sizes", size, "--out", run / "sweep" / size], log,
                      stall=SWEEP_STALL)
        found = re.findall(r"(\d+) of (\d+) checks passed", log.read_text(encoding="utf-8", errors="replace"))
        if found:
            result["passed"], result["checks"] = int(found[-1][0]), int(found[-1][1])
        remove_tree(run / "sweep" / size / "shots")     # the sheets show every shot, smaller
        result["ok"] = result["exit"] == 0 and bool(found) and found[-1][0] == found[-1][1]
        return result

    started = time.time()
    if os.environ.get("CDEXP_SWEEP_SERIAL") == "1":
        sizes = {size: one(size) for size in SWEEP_SIZES}
    else:
        results: dict = {}
        threads = [threading.Thread(target=lambda size=size: results.__setitem__(size, one(size))) for size in SWEEP_SIZES]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        sizes = {size: results.get(size, {"exit": None, "ok": False}) for size in SWEEP_SIZES}
    exits = [r.get("exit") for r in sizes.values()]
    return {"exit": next((1 if e is None else e for e in exits if e != 0), 0),
            "seconds": round(time.time() - started, 1),
            "passed": sum(r.get("passed", 0) for r in sizes.values()),
            "checks": sum(r.get("checks", 0) for r in sizes.values()),
            "ok": all(r.get("ok") for r in sizes.values()), "sizes": sizes,
            **({"stalled": [size for size, r in sizes.items() if r.get("stalled")]}
               if any(r.get("stalled") for r in sizes.values()) else {})}


def private_runs(runs: Path) -> None:
    """The runs folder made private, or the run refused with why. The suite's temp and caches are under it, and carve
    refuses to stage under a folder its group or others can write: under Ubuntu's umask 0002, `mkdir` made it 0775 and
    12 carve tests failed tier 2 on Linux ARM64 (stable-20261217). Missing folders are made 0700 (on Windows with the
    private access list); the runs folder itself, if this user's, is set to 0700; then every folder from the root
    down to it is checked as carve checks it."""
    from cdexp import private, privateroot

    private.make_dirs(runs)
    problem = private.private_folder_problem(runs)
    if problem is not None:
        raise SystemExit(f"{runs}: not private, so the suite's carve tests would fail: {problem}")
    try:
        privateroot.check(runs.resolve())
    except privateroot.NotPrivate as exc:
        raise SystemExit(f"{runs}: a folder above it is not private, so the suite's carve tests would fail: {exc}")


def run(runs: Path, skip: set[str], keep: int, jobs: int = 1) -> int:
    commit = git("rev-parse", "--short=8", "HEAD")
    dirty = bool(git("status", "--porcelain", "--untracked-files=no"))
    private_runs(runs)
    for disk, floor in floors(runs):
        if shutil.disk_usage(disk).free < floor:
            raise SystemExit(f"under {floor >> 30} GiB free on {disk}: not started (docs/testing.md)")
    with_datasets()
    folder = runs / (dt.datetime.now().strftime("%Y%m%d-%H%M%S") + f"-{commit}" + ("-dirty" if dirty else ""))
    folder.mkdir(mode=0o700)
    summary = {"commit": git("rev-parse", "HEAD"), "dirty": dirty, "started": dt.datetime.now().isoformat(timespec="seconds"),
               "platform": sys.platform, "steps": {}}
    for name, function in (("suite", lambda: run_suite(folder, jobs, runs)), ("validation", lambda: run_validation(folder, runs)),
                           ("sweep", lambda: run_sweep(folder)), ("docs", lambda: run_docs(folder)),
                           ("pythons", lambda: run_pythons(folder)), ("install", lambda: run_install(folder))):
        if name in skip:
            summary["steps"][name] = {"left_out": True}
            continue
        print(f"{name}...", flush=True)
        try:
            summary["steps"][name] = function()
        except Exception as exc:        # a step that could not even start: said in the record, and the rest still run
            summary["steps"][name] = {"ok": False, "did_not_run": f"{type(exc).__name__}: {exc}"}
            print(f"  {name} did not run: {type(exc).__name__}: {exc}", flush=True)
        (folder / "summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    summary["finished"] = dt.datetime.now().isoformat(timespec="seconds")
    summary["ok"] = all(s.get("ok", False) for s in summary["steps"].values() if not s.get("left_out"))
    (folder / "summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    for old in old_runs(runs, folder, keep):
        remove_tree(old)
    print(describe(folder))
    return 0 if summary["ok"] else 1


def validated(status: int, verdicts: dict) -> bool:
    """Whether the validation step passed: it ended well, and gave reports (none is no pass), each met or partly met."""
    return status == 0 and bool(verdicts) and all(v.startswith(("met", "partly met")) for v in verdicts.values())


def _validation_line(r: dict) -> str:
    verdicts = r.get("verdicts", {})
    if not verdicts:
        return f"  validation: NO REPORTS: nothing was validated (exit {r.get('exit', '?')}; see validation.log)"
    bad = [f for f, v in verdicts.items() if not v.startswith(("met", "partly met"))]
    return (f"  validation: {len(verdicts)} report{'s' if len(verdicts) != 1 else ''}" + (f", not met: {', '.join(bad)}" if bad else ", all met or partly met")
            + (f", but the step FAILED (exit {r['exit']})" if r.get("exit") else "")
            + (f"; the same as {r['compared_with']}" if r.get("same_as_before") else
               f"; differs from {r['compared_with']} (validation-compare.log)" if r.get("compared_with")
               else "; nothing earlier to compare with"))


def describe(folder: Path) -> str:
    s = json.loads((folder / "summary.json").read_text(encoding="utf-8"))
    lines = [f"{folder}: {'passed' if s.get('ok') else 'NOT passed'} (commit {s['commit'][:8]}"
             + (", uncommitted changes" if s["dirty"] else "") + ")"]
    for name, r in s["steps"].items():
        if r.get("left_out"):
            lines.append(f"  {name}: left out (--skip)")
        elif r.get("did_not_run"):
            lines.append(f"  {name}: DID NOT RUN ({r['did_not_run']})")
        elif name == "suite":
            lines.append(f"  suite: {r.get('passed', 0)} passed, {r.get('failed', 0)} failed, {r.get('error', 0)} "
                         f"errors, {r.get('resource_warnings', 0)} ResourceWarnings; lowest free "
                         f"{min(p.get('lowest_free_gib', 0) for p in r['parts'])} GiB")
        elif name == "validation":
            lines.append(_validation_line(r))
        elif name == "sweep":
            lines.append(f"  sweep: {r.get('passed', '?')} of {r.get('checks', '?')} checks passed"
                         + (f"; stopped as hung at {', '.join(r['stalled'])} (no line for "
                            f"{SWEEP_STALL // 60} min)" if r.get("stalled") else ""))
        elif name == "docs":
            lines.append(f"  docs: {r.get('pages', '?')} pages built" + (", broken links or anchors" if r.get("broken")
                                                                        else "") + f" ({r.get('seconds', '?')} s)")
        elif name == "pythons":
            each = [f"{v}: " + (p["missing"] if p.get("missing") else
                                f"install failed ({p['install'].get('failed')})" if p["install"]["exit"] else
                                f"{p.get('version', v)} {p.get('passed', 0)} passed, {p.get('failed', 0)} failed")
                    for v, p in r.get("versions", {}).items()]
            lines.append("  pythons: " + ("; ".join(each) or "none in pyproject's range"))
        elif name == "install":
            if r["install"]["exit"]:
                lines.append(f"  install: the locked install failed ({r['install'].get('failed')}); install.log")
            else:
                bad = [k for k, ok in r.get("checks", {}).items() if not ok]
                lines.append("  install: requirements.lock alone, then " + ", ".join(r.get("checks", {}))
                             + (f": FAILED {', '.join(bad)} (install.log)" if bad else ": all passed")
                             + (f"; doctor: {'; '.join(r['doctor_problems'])}" if r.get("doctor_problems") else "")
                             + (f"; extras missing: {', '.join(r['extras_missing'])}" if r.get("extras_missing")
                                else ""))
            u = r.get("unpinned")
            if u:
                lines.append("  install, unpinned (a warning only; no extras, so doctor lists them missing): " + (
                    "passed" if u.get("ok") else f"install failed ({u['install'].get('failed')})"
                    if u["install"]["exit"] else
                    "FAILED " + ", ".join(k for k, ok in u.get("checks", {}).items() if not ok)
                    + " (install-unpinned.log)"))
    return "\n".join(lines)


def other_cdexp(root: Path = ROOT, python: Path = PYTHON) -> str | None:
    """Why the programs that tests start would not be this checkout's cdexp; None where they are. The tests themselves import it from the
    current folder, but the black-box tests start `python -m cdexp` in another one: in a second worktree they tested the code of the first
    one, which the environment has installed (found 2026-12-31, by a new option that it did not know)."""
    asked = subprocess.run([str(python), "-I", "-c", "import cdexp; print(cdexp.__file__)"], capture_output=True, text=True, encoding="utf-8",
                           errors="replace", cwd=tempfile.gettempdir())
    if asked.returncode:
        return f"{python} has no cdexp installed, and tests start it in other folders: install this checkout (pip install -e .)"
    found = Path(asked.stdout.strip())
    if found.parent.is_dir() and os.path.samefile(found.parent, root / "cdexp"):
        return None
    return f"{python} has another cdexp installed, {found.parent}, and tests would start that one: use an environment with this checkout ({root})"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run")
    r.add_argument("--skip", default="", help="steps to leave out: suite, validation, sweep, docs, pythons, install "
                                              "(comma-separated)")
    r.add_argument("--runs", type=Path, default=RUNS)
    r.add_argument("--keep", type=int, default=20, help="how many runs to keep (default 20)")
    r.add_argument("--jobs", type=int, default=1, help="suite parts run at once (default 1: one after another); "
                                                       "the parts are dealt by the last run's test times")
    last = sub.add_parser("last")
    last.add_argument("--runs", type=Path, default=RUNS)
    args = parser.parse_args()
    if args.command == "run":
        unknown = {s for s in args.skip.split(",") if s} - {"suite", "validation", "sweep", "docs", "pythons", "install"}
        if unknown:
            raise SystemExit(f"no step {', '.join(sorted(unknown))}")
        if wrong := other_cdexp():
            raise SystemExit(f"not started: {wrong}")
        return run(args.runs, {s for s in args.skip.split(",") if s}, max(1, args.keep), max(1, args.jobs))
    done = sorted(p for p in args.runs.iterdir() if (p / "summary.json").is_file()) if args.runs.is_dir() else []
    if not done:
        raise SystemExit(f"no run in {args.runs}")
    print(describe(done[-1]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
