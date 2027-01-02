"""tools/ci.py: the local CI process (the owner's decision, 2026-11-25): how the suite is split, and what is read
from pytest's and the sweep's output."""

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("ci_tool", Path(__file__).parents[1] / "tools" / "ci.py")
ci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci)


def test_the_heavy_files_go_one_to_a_part_and_every_file_once():
    files = [f"tests/test_{n}.py" for n in ("a", "b", "c", "d", "e", "f")] + [f"tests/{h}" for h in ci.HEAVY[:4]]
    parts = ci.deal(sorted(files))
    assert sorted(f for p in parts for f in p) == sorted(files) and len(parts) == ci.PARTS
    assert [sum(Path(f).name in ci.HEAVY for f in p) for p in parts] == [1, 1, 1, 1]


def test_counts_are_read_from_the_last_summary_line():
    log = ("tests/test_x.py::t\n  ResourceWarning: unclosed file\n"
           "=== 2 failed, 3859 passed, 27 skipped, 22 warnings in 1415.53s (0:23:35) ===\n")
    assert ci.counts(log) == {"failed": 2, "passed": 3859, "skipped": 27, "warning": 22, "resource_warnings": 1}
    assert ci.counts("no summary here") == {"resource_warnings": 0}


def test_a_suite_with_skipped_tests_is_judged_not_left_out(tmp_path):
    """The first CI run said "suite: skipped" (its skipped tests' count used the key a step left out by --skip
    had), and the overall verdict passed over the suite: a failing suite would not have failed the run."""
    import json

    run = tmp_path / "20261125-000000-abcdef12"
    run.mkdir()
    summary = {"commit": "abcdef12" * 5, "dirty": False, "steps": {
        "suite": {"ok": False, "skipped": 27, "passed": 10, "failed": 1, "error": 0, "resource_warnings": 0,
                  "parts": [{"lowest_free_gib": 50}]},
        "sweep": {"left_out": True}}}
    (run / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    text = ci.describe(run)
    assert "suite: 10 passed, 1 failed" in text and "sweep: left out" in text
    steps = summary["steps"]
    assert not all(s.get("ok", False) for s in steps.values() if not s.get("left_out"))


def test_steps_run_under_this_interpreter_and_one_that_cannot_start_is_recorded(tmp_path, monkeypatch):
    """The first Windows run died in its first step: ci.py named ROOT/.venv/bin/python, which a Windows venv does not
    have (Scripts\\python.exe), and left an empty run folder. Steps run under the interpreter running ci.py; a step
    that raises is in summary.json as did_not_run, the other steps still run, and the run does not pass."""
    import json
    import sys

    assert ci.PYTHON == Path(sys.executable)
    monkeypatch.setattr(ci, "git", lambda *a: "abcdef12" * 5 if a[:1] == ("rev-parse",) else "")
    monkeypatch.setattr(ci, "with_datasets", lambda: None)
    monkeypatch.setattr(ci, "MIN_FREE", 0)     # this machine's free disk is not what is tested here
    monkeypatch.setattr(ci, "run_suite", lambda folder, *a: (_ for _ in ()).throw(FileNotFoundError("no interpreter")))
    monkeypatch.setattr(ci, "run_validation", lambda folder, runs: {"ok": True, "verdicts": {}})
    monkeypatch.setattr(ci, "run_sweep", lambda folder: {"ok": True, "passed": 1, "checks": 1})
    monkeypatch.setattr(ci, "run_docs", lambda folder: {"ok": True, "pages": 1, "seconds": 1})
    monkeypatch.setattr(ci, "run_pythons", lambda folder: {"ok": True, "versions": {"3.11": {
        "ok": True, "install": {"exit": 0}, "version": "3.11.16", "passed": 1, "failed": 0}}})
    monkeypatch.setattr(ci, "run_install", lambda folder: {"ok": True, "install": {"exit": 0}, "checks": {"doctor": True}})
    assert ci.run(tmp_path, set(), 5) == 1
    (folder,) = [p for p in tmp_path.iterdir() if p.is_dir()]
    steps = json.loads((folder / "summary.json").read_text(encoding="utf-8"))["steps"]
    assert steps["suite"] == {"ok": False, "did_not_run": "FileNotFoundError: no interpreter"}
    assert steps["validation"]["ok"] and steps["sweep"]["ok"]
    assert "suite: DID NOT RUN (FileNotFoundError: no interpreter)" in ci.describe(folder)
    assert "pythons: 3.11: 3.11.16 1 passed, 0 failed" in ci.describe(folder)
    assert "install: requirements.lock alone, then doctor: all passed" in ci.describe(folder)


def test_each_suite_part_keeps_its_test_times(tmp_path, monkeypatch):
    """Asked by the Windows ARM64 and x64 sessions (2026-12-03): part 1 took 27 minutes there and nothing said why.
    Each part's pytest writes every test's time (suite-N.xml) and lists the slowest in its log; the counts still come
    from the summary line after that list."""
    commands = []

    def step(command, log, watch=False):
        commands.append(command)
        log.write_text("============ slowest 30 durations ============\n12.30s call tests/test_x.py::test_a_failed_case\n"
                       "== 5 passed in 14.00s ==\n", encoding="utf-8")
        return {"exit": 0, "seconds": 1.0}
    monkeypatch.setattr(ci, "step", step)
    monkeypatch.setattr(ci, "deal", lambda files, **kw: [files[:1]])
    found = ci.run_suite(tmp_path)
    assert found["passed"] == 15 and found["failed"] == 0
    commands = [[str(a) for a in c] for c in commands]
    assert all("--durations=30" in c and "--durations-min=1.0" in c for c in commands)
    assert [next(a for a in c if a.startswith("--junitxml=")) for c in commands] == [
        f"--junitxml={tmp_path / f'suite-{n}.xml'}" for n in (1, 2, 3)]


def test_the_sweep_runs_one_whole_sweep_per_size_at_once(tmp_path, monkeypatch):
    """The owner's choice (2026-12-03): the sweep's two window sizes as two whole sweeps at once, each with its own
    output folder (and, inside sweep.py, its own disks, GUI server, config and cache); the counts summed, the run
    failed if either fails. CDEXP_SWEEP_SERIAL=1 runs them one after the other."""
    import threading
    import time

    running, peak, commands = [0], [0], []
    lock = threading.Lock()

    def step(command, log, watch=False, stall=None):
        assert stall == ci.SWEEP_STALL                                  # every sweep is watched for a stall
        command = [str(c) for c in command]
        commands.append(command)
        with lock:
            running[0] += 1
            peak[0] = max(peak[0], running[0])
        time.sleep(0.3)
        with lock:
            running[0] -= 1
        size = command[command.index("--sizes") + 1]
        passed = 228 if size == "1400x900" else 227
        log.write_text(f"\n{passed} of 229 checks passed; sheets in x\n", encoding="utf-8")
        return {"exit": 0 if passed == 229 else 1, "seconds": 0.3}
    monkeypatch.setattr(ci, "step", step)
    found = ci.run_sweep(tmp_path)
    assert peak[0] == 2 and sorted(c[c.index("--sizes") + 1] for c in commands) == ["1100x750", "1400x900"]
    assert all(c[c.index("--out") + 1].endswith(c[c.index("--sizes") + 1]) for c in commands)   # an own folder each
    assert all(c[1] == "-u" for c in commands)                          # unbuffered: its lines timed as they come
    assert (found["passed"], found["checks"], found["ok"], found["exit"]) == (455, 458, False, 1)
    assert set(found["sizes"]) == {"1400x900", "1100x750"}
    peak[0] = 0
    monkeypatch.setenv("CDEXP_SWEEP_SERIAL", "1")
    ci.run_sweep(tmp_path)
    assert peak[0] == 1                                                 # one after the other


def test_a_deal_by_test_times_balances_the_parts_and_keeps_the_heavy_share():
    """The owner's choice (2026-12-03): alphabetically, part 1 always drew test_dedup and test_spaces, 59% of its
    time on Linux. Dealt by an earlier run's times, heaviest first onto the least loaded part, with no part over its
    share of heavy files; a file with no time counts as the mean; without times, the old deal."""
    heavy = [f"tests/{h}" for h in ci.HEAVY]
    light = [f"tests/test_l{n}.py" for n in range(12)]
    weights = {"tests/test_dedup.py": 171, "tests/test_spaces.py": 269, "tests/test_refs_reader.py": 144,
               "tests/test_refs_efs.py": 21, "tests/test_vhdx.py": 20, "tests/test_spaces_parity.py": 5,
               "tests/test_history.py": 4, "tests/test_spaces_cache.py": 1}
    weights.update({f: 40.0 for f in light[:11]})                       # the last light file has no time
    parts = ci.deal(sorted(heavy + light), weights=weights)
    assert sorted(f for p in parts for f in p) == sorted(heavy + light) and len(parts) == ci.PARTS
    assert [sum(f in heavy for f in p) for p in parts] == [2, 2, 2, 2]  # the heavy share, as before
    big = [next(i for i, p in enumerate(parts) if f"tests/{n}" in p) for n in
           ("test_dedup.py", "test_spaces.py", "test_refs_reader.py")]
    assert len(set(big)) == 3                                           # the three slowest in three parts
    mean = sum(weights.values()) / len(weights)
    totals = [sum(weights.get(f, mean) for f in p) for p in parts]
    assert max(totals) - min(totals) < 100, totals                      # alphabetically: 469 against 87
    assert ci.deal(sorted(heavy + light)) == ci.deal(sorted(heavy + light), weights={})   # no times: by name


def test_test_times_come_from_the_latest_earlier_runs_junit(tmp_path):
    runs = tmp_path / "runs"
    for name, seconds in (("20261203-100000-aaaa", 5.0), ("20261203-110000-bbbb", 7.5)):
        (runs / name).mkdir(parents=True)
        (runs / name / "suite-1.xml").write_text(
            f'<testsuites><testsuite><testcase classname="tests.test_x" name="a" time="{seconds}"/>'
            f'<testcase classname="tests.test_x.TestThing" name="b" time="1.0"/>'
            f'<testcase classname="tests.test_y" name="c" time="2"/></testsuite></testsuites>', encoding="utf-8")
    (runs / "20261203-120000-cccc").mkdir()                             # this run: no XML yet
    found, source = ci.weights_from(runs, runs / "20261203-120000-cccc")
    assert source == "20261203-110000-bbbb" and found == {"tests/test_x.py": 8.5, "tests/test_y.py": 2.0}
    assert ci.weights_from(tmp_path / "none") == ({}, None)


def test_jobs_run_parts_at_once_and_the_default_one_after_another(tmp_path, monkeypatch):
    import threading
    import time

    running, peak = [0], [0]
    beside = []             # how many ran while the part with the file that needs much memory did
    lock = threading.Lock()

    def step(command, log, watch=False):
        with lock:
            running[0] += 1
            peak[0] = max(peak[0], running[0])
            if any(str(a).endswith("test_rar7_unpack.py") for a in command):
                beside.append((running[0], log.name, len([a for a in command if str(a).startswith("tests/")])))
        time.sleep(0.2)
        with lock:
            running[0] -= 1
        log.write_text("== 3 passed in 0.20s ==\n", encoding="utf-8")
        return {"exit": 0, "seconds": 0.2, "log": log.name}
    monkeypatch.setattr(ci, "step", step)
    serial = ci.run_suite(tmp_path)
    assert peak[0] == 1 and serial["jobs"] == 1 and serial["dealt_by"].startswith("name")
    peak[0] = 0
    both = ci.run_suite(tmp_path, jobs=4)
    assert peak[0] == 4 and both["passed"] == serial["passed"] == 18 and both["ok"]
    assert [p["log"] for p in both["parts"]] == [f"suite-{n}.log" for n in range(1, 7)]      # in their order
    assert beside == [(1, "suite-6.log", 1)] * 2                       # alone in its part, and no part beside it


def test_the_docs_step_runs_npm_through_node_and_says_when_node_is_missing(tmp_path, monkeypatch):
    """The docs step (docs/design/docs-site-plan.md): npm is a batch file on Windows, which cdexp's tools never run
    with arguments, so npm-cli.js is found and run by node; with no node the step says so and does not pass."""
    cli = tmp_path / "lib" / "node_modules" / "npm" / "bin" / "npm-cli.js"
    cli.parent.mkdir(parents=True)
    cli.write_text("", encoding="utf-8")
    node = tmp_path / "bin" / "node"
    node.parent.mkdir()
    node.write_text("", encoding="utf-8")
    monkeypatch.setattr(ci.shutil, "which", lambda name: str(node) if name == "node" else None)
    assert ci._npm_cli() == cli                                   # beside node's own folder, POSIX layout
    windows = tmp_path / "win"
    (windows / "node_modules" / "npm" / "bin").mkdir(parents=True)
    (windows / "node_modules" / "npm" / "bin" / "npm-cli.js").write_text("", encoding="utf-8")
    (windows / "node.exe").write_text("", encoding="utf-8")
    monkeypatch.setattr(ci.shutil, "which", lambda name: str(windows / "node.exe") if name == "node" else None)
    assert ci._npm_cli() == windows / "node_modules" / "npm" / "bin" / "npm-cli.js"   # the Windows installer's
    monkeypatch.setattr(ci.shutil, "which", lambda name: None)
    assert ci._npm_cli() is None
    said = ci.run_docs(tmp_path)
    assert said["ok"] is False and "Node.js" in said["did_not_run"]


def test_the_validation_compare_takes_only_a_finished_earlier_run(tmp_path):
    """The x64 session, 2026-12-11: a run stopped partway leaves its folder, and the compare took the latest folder
    with a validation folder, even a dead one. Only a run whose summary records its validation step counts."""
    import json

    runs = tmp_path / "runs"
    good, dead, empty, this = (runs / n for n in ("20261211-1", "20261211-2", "20261211-3", "20261211-4"))
    for folder in (good, dead, empty, this):
        (folder / "validation").mkdir(parents=True)
    (good / "summary.json").write_text(json.dumps({"steps": {"validation": {"exit": 0, "ok": True}}}), encoding="utf-8")
    (dead / "summary.json").write_text(json.dumps({"steps": {"suite": {"exit": 1}}}), encoding="utf-8")   # stopped before validation
    assert ci.previous_run(runs, this) == good
    (empty / "summary.json").write_text(json.dumps({"steps": {"validation": {"ok": False, "did_not_run": "OSError"}}}), encoding="utf-8")
    assert ci.previous_run(runs, this) == good                   # recorded, but it never ran: no output to compare
    (dead / "summary.json").write_text(json.dumps({"steps": {"validation": {"exit": 1, "ok": False}}}), encoding="utf-8")
    assert ci.previous_run(runs, this) == dead                   # finished, failing: still a result to compare
    (empty / "summary.json").write_text("{not json", encoding="utf-8")
    assert ci.previous_run(runs, this) == dead                   # a summary cut off as it was written


def test_a_validation_that_gave_no_report_is_no_pass_and_says_so(tmp_path):
    """The Windows x64 run of 34c25d09 (2026-12-31): the step was ended by a memory watcher, and its line said
    "0 reports, all met or partly met"."""
    import json

    def line(**step):
        (tmp_path / "summary.json").write_text(json.dumps({"ok": False, "commit": "0" * 40, "dirty": False,
                                                           "steps": {"validation": step}}), encoding="utf-8")
        return ci.describe(tmp_path).splitlines()[1].strip()

    said = line(exit=1, ok=False, verdicts={}, compared_with="20261230-1", same_as_before=False)
    assert said == "validation: NO REPORTS: nothing was validated (exit 1; see validation.log)"
    assert line(exit=0, ok=True, verdicts={"a": "met", "b": "partly met: c"}, compared_with="20261230-1", same_as_before=True
                ) == "validation: 2 reports, all met or partly met; the same as 20261230-1"
    assert line(exit=1, ok=False, verdicts={"a": "met"}
                ) == "validation: 1 report, all met or partly met, but the step FAILED (exit 1); nothing earlier to compare with"
    assert line(exit=0, ok=False, verdicts={"a": "met", "b": "not met"}
                ) == "validation: 2 reports, not met: b; nothing earlier to compare with"
    assert ci.validated(0, {"a": "met", "b": "partly met: c"})
    assert not ci.validated(0, {}) and not ci.validated(1, {"a": "met"}) and not ci.validated(0, {"a": "met", "b": "not met"})

    runs = tmp_path / "runs"
    for name, verdicts in (("20261230-1", {"a": "met"}), ("20261230-2", {})):
        (runs / name / "validation").mkdir(parents=True)
        (runs / name / "summary.json").write_text(json.dumps({"steps": {"validation": {"exit": 1, "verdicts": verdicts}}}), encoding="utf-8")
    assert ci.previous_run(runs, runs / "20261231-1").name == "20261230-1"      # not the one with nothing to compare


def test_pruning_takes_only_this_tools_old_runs_never_the_current_or_other_folders(tmp_path):
    """The x64 session's run of b3f0a4d4 (2026-12-12): every subfolder of --runs was pruned by name, and its own
    folders (bt-*, skip-lists, ...) sorted after the dated runs, so the run just made was removed before its verdict.
    Only folders named as runs and holding a summary.json are pruned, the newest kept, the current one never."""
    runs = tmp_path / "runs"
    names = [f"2026121{d}-100000-b3f0a4d4" for d in range(5)]
    for n in names:
        (runs / n).mkdir(parents=True)
        (runs / n / "summary.json").write_text("{}", encoding="utf-8")
    for other in ("bt-1", "skip-lists", "zz-mine", "deploy-20261210"):
        (runs / other).mkdir()
    (runs / "20261209-100000-deadbee").mkdir()                      # named like a run, but no summary: not touched
    this = runs / names[2]
    old = ci.old_runs(runs, this, keep=3)
    assert old == [runs / names[0], runs / names[1]]                # the current run and two others kept
    assert this not in ci.old_runs(runs, this, keep=1)
    assert ci.old_runs(runs, this, keep=0) == []


def test_a_step_that_stops_writing_is_ended_with_everything_it_started(tmp_path, monkeypatch):
    """The Mac's sweep of 2026-12-13 waited seven hours on idle browsers, and the CI run with it. A step watched for a
    stall is ended when its log has not grown for the time allowed: it, and the processes it started."""
    import os
    import sys
    import time

    monkeypatch.setattr(ci, "STALL_POLL", 0.2)
    pid_file = tmp_path / "child.pid"
    script = ("import subprocess, sys, time\n"
              "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
              f"open({str(pid_file)!r}, 'w').write(str(child.pid))\n"
              "print('one line', flush=True)\n"
              "time.sleep(120)\n")
    # a clock: real processes are ended by a real silence timeout; 30 s is wide of the few it takes
    began = time.monotonic()
    result = ci.step([sys.executable, "-c", script], tmp_path / "log.txt", stall=1.5)
    assert time.monotonic() - began < 30
    assert result["exit"] != 0 and result["stalled"].startswith("no line for 0 min: stopped as hung")
    child = int(pid_file.read_text(encoding="utf-8"))
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            os.kill(child, 0) if sys.platform != "win32" else None
        except ProcessLookupError:
            break
        if sys.platform == "win32":
            break
        time.sleep(0.2)
    else:
        raise AssertionError("the child the step started was left running")
    # a step that keeps writing is not stopped
    quiet = ci.step([sys.executable, "-c", "import time\nfor i in range(6): print(i, flush=True); time.sleep(0.5)"],
                    tmp_path / "log2.txt", stall=1.5)
    assert quiet["exit"] == 0 and "stalled" not in quiet


def test_the_python_range_is_pyprojects_and_the_workflow_matrix_is_the_same():
    # 2026-12-14: pyproject said >=3.10, then >=3.11, while GitHub's matrix still listed 3.10 and no run anywhere used
    # the lowest; a work Mac found 3.11 broken. ci.py's `pythons` step and the workflow both take pyproject's range.
    import re

    text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    spec = re.search(r'^requires-python = "([^"]+)"', text, re.M).group(1)
    low, high = int(re.search(r">=\s*3\.(\d+)", spec).group(1)), int(re.search(r"<\s*3\.(\d+)", spec).group(1))
    assert ci.python_range() == [f"3.{m}" for m in range(low, high)]
    workflow = (Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    matrix = re.search(r"^\s*python: \[([^\]]*)\]", workflow, re.M).group(1)
    assert [v.strip().strip('"') for v in matrix.split(",")] == ci.python_range()


def test_the_python_range_needs_both_ends(tmp_path, monkeypatch):
    (tmp_path / "pyproject.toml").write_text('[project]\nrequires-python = ">=3.11"\n', encoding="utf-8")
    monkeypatch.setattr(ci, "ROOT", tmp_path)
    with pytest.raises(ValueError):
        ci.python_range()


def test_the_install_step_reads_what_doctor_reports():
    # The claims audit (2026-12-14): the step checked only doctor's exit status. A required library not ok, or cdexp
    # unable to work, fails it; a missing extra is listed (some have no build for a platform).
    import json

    def report(**kw):
        found = [{"area": "libraries", "item": "22 required libraries", "status": kw.get("libs", "ok")},
                 {"area": "extras", "item": "mail", "status": kw.get("mail", "ok")},
                 {"area": "programs", "item": "unrar", "status": "missing"}]
        return json.dumps({"findings": found, "cannot_work": kw.get("cannot", False)})

    assert ci.doctor_problems(report()) == ([], [])
    assert ci.doctor_problems(report(mail="missing")) == ([], ["mail"])
    assert ci.doctor_problems(report(libs="missing")) == (["doctor: 22 required libraries missing"], [])
    assert ci.doctor_problems(report(cannot=True))[0] == ["doctor: cdexp cannot work"]
    assert ci.doctor_problems("not json")[0] == ["doctor's JSON could not be read"]


def test_the_free_space_floor_is_the_run_disks_and_the_checkouts_keeps_a_smaller_one(tmp_path, monkeypatch):
    # 2026-12-14: the Mac's disk was under 30 GiB, so a run with --runs on an external drive could not even start:
    # the floor was read on the checkout's disk, not the one the suite's files go to. The run's disk keeps MIN_FREE;
    # the checkout's, when it is another, MIN_FREE_ELSEWHERE (some files still go there).
    import os
    import types

    assert ci.floors(tmp_path) in ([(tmp_path, ci.MIN_FREE)], [(tmp_path, ci.MIN_FREE), (ci.ROOT, ci.MIN_FREE_ELSEWHERE)])
    real = os.stat
    monkeypatch.setattr(os, "stat", lambda p, *a, **k: types.SimpleNamespace(st_dev=1 if Path(p) == tmp_path else 2)
                        if Path(p) in (tmp_path, ci.ROOT) else real(p, *a, **k))
    assert ci.floors(tmp_path) == [(tmp_path, ci.MIN_FREE), (ci.ROOT, ci.MIN_FREE_ELSEWHERE)]
    monkeypatch.setattr(os, "stat", lambda p, *a, **k: types.SimpleNamespace(st_dev=1))
    assert ci.floors(tmp_path) == [(tmp_path, ci.MIN_FREE)]


@pytest.mark.skipif(__import__("sys").platform == "win32", reason="POSIX modes")
def test_the_runs_folder_is_made_private_and_a_group_writable_one_is_set_private(tmp_path):
    """Linux ARM64's tier 2 of stable-20261217: under Ubuntu's umask 0002 ci.py made its runs folder 0775, and carve
    refused to stage under it (12 failures). A new runs folder is 0700; an existing one of this user's at 0775 is set
    to 0700; one under a folder others can write is refused before the run, saying why."""
    import os
    import stat

    fresh = tmp_path / "a" / "runs"
    old = os.umask(0o002)
    try:
        ci.private_runs(fresh)
    finally:
        os.umask(old)
    assert stat.S_IMODE(fresh.stat().st_mode) == 0o700 and stat.S_IMODE((tmp_path / "a").stat().st_mode) == 0o700
    loose = tmp_path / "loose"
    loose.mkdir()
    loose.chmod(0o775)
    ci.private_runs(loose)
    assert stat.S_IMODE(loose.stat().st_mode) == 0o700
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    with pytest.raises(SystemExit, match="a folder above it is not private"):
        ci.private_runs(shared / "runs")


def test_a_run_makes_its_runs_folder_private_before_anything_else(tmp_path, monkeypatch):
    """run() goes through private_runs before it checks disks or starts a step (the lane of c39e19e8: the direct test
    alone let run() go back to a plain mkdir)."""
    seen = []

    def refuse(runs):
        seen.append(runs)
        raise SystemExit("refused")
    monkeypatch.setattr(ci, "private_runs", refuse)
    monkeypatch.setattr(ci, "floors", lambda runs: pytest.fail("disks checked before the folder"))
    with pytest.raises(SystemExit, match="refused"):
        ci.run(tmp_path / "runs", set(), 1)
    assert seen == [tmp_path / "runs"] and not (tmp_path / "runs").exists()


def test_no_workflow_line_is_one_github_cannot_read():
    """`run: pip install --only-binary :all: -r x` is not YAML (a colon and a space in a plain value): ci.yml could not
    be read, and GitHub recorded a failed run at every push, until 2026-12-22."""
    import re

    folder = Path(__file__).resolve().parents[1] / ".github" / "workflows"
    found = [f"{path.name}:{n}" for path in sorted(folder.glob("*.yml"))
             for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
             if (value := re.match(r"\s*(?:- )?[\w-]+: (?!['\"|>#])(.*)", line)) and ": " in value.group(1).split(" #")[0]]
    assert found == []


def test_a_run_is_not_started_where_tests_would_start_another_checkouts_cdexp(tmp_path, monkeypatch):
    """A whole run in a second worktree: its black-box tests ran the first one's code, which the environment had installed."""
    def python(said, code=0):
        monkeypatch.setattr(ci.subprocess, "run", lambda args, **how: asked.append((args, how)) or subprocess.CompletedProcess(args, code, said, ""))
    asked = []
    for name in ("this", "other"):
        (tmp_path / name / "cdexp").mkdir(parents=True)
    python(f"{tmp_path / 'this' / 'cdexp' / '__init__.py'}\n")
    assert ci.other_cdexp(tmp_path / "this") is None
    assert "-I" in asked[0][0] and not Path(asked[0][1]["cwd"]).samefile(ci.ROOT)        # as a test's program would find it
    python(f"{tmp_path / 'other' / 'cdexp' / '__init__.py'}\n")
    assert "another cdexp installed" in ci.other_cdexp(tmp_path / "this") and str(tmp_path / "other") in ci.other_cdexp(tmp_path / "this")
    monkeypatch.setattr(ci, "ROOT", tmp_path / "this")
    monkeypatch.setattr(ci, "run", lambda *_: pytest.fail("started"))
    monkeypatch.setattr(ci, "other_cdexp", lambda: "another one")
    monkeypatch.setattr(sys, "argv", ["ci.py", "run"])
    with pytest.raises(SystemExit, match="not started: another one"):
        ci.main()


@pytest.mark.parametrize("how, killed", [("waits for ever", 1), ("refused", 1), ("done", 0)])
def test_a_process_that_taskkill_does_not_end_is_ended_all_the_same(monkeypatch, how, killed):
    """taskkill waited for ever in a sandbox of Windows, and the run with it (the engineering review, 2027-01-01)."""
    def run(command, **options):
        assert command[0] == "taskkill" and options["timeout"] <= 60
        if how == "waits for ever":
            raise subprocess.TimeoutExpired(command, options["timeout"])
        return subprocess.CompletedProcess(command, 1 if how == "refused" else 0)

    class Process:
        pid, kills = 1, 0
        def kill(self):
            self.kills += 1
    process = Process()
    with monkeypatch.context() as patch:
        patch.setattr(sys, "platform", "win32")
        patch.setattr(subprocess, "run", run)
        ci.kill_tree(process)
    assert process.kills == killed
