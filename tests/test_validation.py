"""cdexp/validation.py: validation reports generated from the suite (standards item 7, ISO/IEC 27041 5.8.3)."""

import ast
import hashlib
import json
from pathlib import Path

import pytest

from cdexp import build, cli, limits, validation

ROOT = Path(__file__).resolve().parent.parent


def _test_exists(node: str) -> bool:
    path, _, name = node.partition("::")
    file = ROOT / path
    if not file.is_file() or not name:
        return False
    tree = ast.parse(file.read_text(encoding="utf-8"))
    return any(isinstance(n, ast.FunctionDef) and n.name == name for n in tree.body)


def test_every_function_is_complete_and_cites_tests_that_exist():
    ids = [f.id for f in validation.FUNCTIONS]
    requirement_ids = [r.id for f in validation.FUNCTIONS for r in f.requirements]
    assert len(ids) == len(set(ids)) and len(requirement_ids) == len(set(requirement_ids))
    registered = {item.id for item in limits.KNOWN}
    for f in validation.FUNCTIONS:
        assert f.name and f.scope and f.not_validated and f.datasets and f.requirements, f.id
        assert set(f.characteristics) <= set(validation.CHARACTERISTICS), f.id
        assert set(f.limits) <= registered, f.id
        for r in f.requirements:
            assert r.requirement and r.expected and r.tests and r.output in ("fact", "interpretation"), r.id
            for t in r.tests:
                assert _test_exists(t), f"{r.id}: {t} is not a test"


def _result(node, outcome, when="call", message="", properties=None):
    return {"node": node, "when": when, "outcome": outcome, "duration": 0.1, "message": message,
            "properties": properties or {}}


def test_a_requirement_is_met_only_when_every_case_of_its_tests_passed():
    a, b = "tests/x.py::test_a", "tests/x.py::test_b"
    status = validation._test_status
    assert status(a, [_result(a + "[1]", "passed"), _result(a + "[2]", "passed")])["status"] == "passed"
    partly = status(a, [_result(a + "[1]", "passed"), _result(a + "[2]", "skipped", "setup", "no fixture")])
    assert partly["status"] == "partly skipped" and partly["messages"] == [f"{a}[2]: skipped (setup): no fixture"]
    assert status(a, [_result(a, "passed"), _result(a, "failed", "teardown", "boom")])["status"] == "failed"
    assert status(a, [_result(b, "passed")])["status"] == "not run"       # a cited test that did not run fails
    assert status("tests/x.py::test_a", [_result("tests/x.py::test_ab", "passed")])["status"] == "not run"
    requirement = validation._requirement_status
    assert requirement([{"status": "passed"}, {"status": "passed"}]) == "passed"
    assert requirement([{"status": "passed"}, {"status": "partly skipped"}]) == "partly tested"
    assert requirement([{"status": "skipped"}]) == "not tested"
    assert requirement([{"status": "passed"}, {"status": "not run"}]) == "failed"
    verdict = validation._verdict
    assert verdict([{"id": "r1", "status": "passed"}]).startswith("met:")
    assert verdict([{"id": "r1", "status": "passed"}, {"id": "r2", "status": "not tested"}]).startswith(
        "partly met: r2")
    assert verdict([{"id": "r1", "status": "failed"}, {"id": "r2", "status": "not tested"}]) == "not met: r1 failed"


def test_ground_truth_counts_give_rates_and_an_uncountable_false_positive_is_not_zero():
    recorded = []
    validation.record(lambda key, value: recorded.append((key, value)), "names", {"a", "b", "c", "d"}, {"a", "b", "x"})
    (key, measure), = recorded
    assert key == validation.GROUND_TRUTH
    assert measure == {"what": "names", "expected": 4, "found": 3, "false_positives": 1, "false_negatives": 2}
    rates = validation._rates(measure)
    assert rates["false_positive_rate"] == round(1 / 3, 4) and rates["false_negative_rate"] == 0.5
    recorded.clear()
    validation.record(lambda key, value: recorded.append(value), "subset", {"a", "b"}, {"a"}, false_positives=False)
    assert recorded[0]["false_positives"] is None and validation._rates(recorded[0])["false_positive_rate"] is None


def test_the_report_states_what_a_lab_needs_and_escapes_its_table():
    function = validation.Function(
        "demo", "Demo", "demo", "the demo", "nothing else", "made up",
        (validation.Requirement("demo-1", "Splits a|b", "a|b", ("tests/x.py::test_a",)),),
        {"accuracy": "demo-1"}, ("efs-ciphertext", "no-such-limit"))
    context = {"build": build.stamp(), "platform": validation._platform(), "started": "S", "finished": "F",
               "procedure": {"rerun": "cdexp validation --run", "pytest": "python -m pytest", "tests": [],
                             "pytest_exit_status": 1, "source": "."}}
    report = validation._report(function, [_result("tests/x.py::test_a", "failed", message="assert 1 == 2")], context)
    assert report["verdict"] == "not met: demo-1 failed" and report["statement"] == validation.DEVELOPERS_OWN
    assert report["anomalies"] == ["tests/x.py::test_a: failed (call): assert 1 == 2"]
    assert report["error_rates"].startswith("not measured")
    assert report["characteristics"]["robustness"] == "not assessed"
    assert report["characteristics"]["reproducibility"].startswith("not assessed: the same tests on Linux")
    assert [item["id"] for item in report["limits"]] == ["efs-ciphertext", "no-such-limit"]
    assert report["limits"][1]["limit"] == "not in this build's register"
    text = validation.markdown(report)
    assert "| demo-1 | Splits a\\|b | fact | a\\|b |" in text and "**Verdict:** not met: demo-1 failed" in text
    assert "ISO/IEC 27041 7.2" in text and "pytest exit status 1" in text


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_the_command_publishes_the_requirements(capsys, fmt):
    cli.main(["validation", "--format", fmt, "--function", "sqlite"])
    out = capsys.readouterr().out
    if fmt == "json":
        data = json.loads(out)
        assert [f["id"] for f in data["functions"]] == ["sqlite"] and data["not_covered"]
        assert data["build"]["version"] == build.version()
    else:
        assert out.startswith(f"Cloud Disk Explorer {build.version()}: requirements and their tests")
        assert "sqlite-3" in out and "ewf-1" not in out and "No report yet" in out


def test_the_command_refuses_what_does_not_fit():
    with pytest.raises(SystemExit, match="unknown function"):
        cli.main(["validation", "--function", "nope"])
    with pytest.raises(SystemExit, match="--run needs --output-dir"):
        cli.main(["validation", "--run"])
    with pytest.raises(SystemExit, match="go with --run"):
        cli.main(["validation", "--output-dir", "x"])


def test_a_run_writes_each_report_and_an_index_of_their_hashes(tmp_path):
    """The real thing, on the fastest function: the cited tests run in a separate pytest, with this module as its
    plugin, and the reports come out of what that run recorded."""
    out = tmp_path / "reports"
    index = validation.run(["grep"], out, tmp_path, log=lambda *_: None)
    assert index["pytest_exit_status"] == 0 and index["build"]["version"] == build.version()
    assert [r["file"] for r in index["reports"]] == ["validation-grep.json", "validation-grep.md"]
    for entry in index["reports"]:
        assert hashlib.sha256((out / entry["file"]).read_bytes()).hexdigest() == entry["sha256"]
    report = json.loads((out / "validation-grep.json").read_text(encoding="utf-8"))
    assert report["verdict"].startswith("met:") and all(r["status"] == "passed" for r in report["requirements"])
    assert report["procedure"]["rerun"] == "cdexp validation --run --output-dir DIR --function grep"
    cited = {t["test"] for r in report["requirements"] for t in r["tests"] + r["independent_tests"]}
    assert set(report["procedure"]["tests"]) == cited
    assert any(r["independent_tests"] and all(t["status"] == "passed" for t in r["independent_tests"])
               for r in report["requirements"])                      # the black-box tests ran beside them
    assert json.loads((out / "index.json").read_text(encoding="utf-8"))["reports"] == index["reports"]
    assert "passed" in (out / "pytest.log").read_text(encoding="utf-8")
    assert not [p for p in tmp_path.iterdir() if p.name.startswith("cdexp-validation-")]   # its temp is removed


def test_the_independent_tests_are_mapped_by_the_requirements_they_name():
    """tests/blackbox names each requirement it checks in a test's docstring; the reports run and cite them beside
    the developers' tests (standards item 9)."""
    found = validation.independent()
    ids = {r.id for f in validation.FUNCTIONS for r in f.requirements}
    assert set(found) <= ids and len(found) >= 40
    for rid, nodes in found.items():
        assert all(_test_exists(node) and node.startswith("tests/blackbox/") for node in nodes), rid
    published = validation.published()
    sqlite = next(f for f in published["functions"] if f["id"] == "sqlite")
    assert all(r["independent_tests"] for r in sqlite["requirements"])
    assert "independent test: tests/blackbox/" in validation.text({"sqlite"})


def _run_folder(folder: Path, found: int = 5, build_version: str = "1.0", status: str = "passed") -> Path:
    folder.mkdir()
    report = {"function": "deleted", "build": {"version": build_version}, "platform": {"system": "Darwin"},
              "requirements": [{"id": "deleted-1", "status": status, "tests": [
                  {"test": "tests/t.py::test_a", "status": status, "cases": 1, "passed": int(status == "passed"),
                   "failed": int(status == "failed"), "skipped": 0,
                   "ground_truth": [{"what": "names", "case": "tests/t.py::test_a", "expected": 5, "found": found,
                                     "false_positives": 0, "false_negatives": 5 - found}]}]}]}
    (folder / "validation-deleted.json").write_text(json.dumps(report), encoding="utf-8")
    return folder


def test_two_runs_are_compared_for_repeatability_or_reproducibility(tmp_path, capsys):
    """ILAC G19 3.10's repeatability: the same reports run twice on one build and platform give the same outcomes
    and ground-truth counts (cdexp validation --compare). Another build makes it a reproducibility comparison."""
    a, b = _run_folder(tmp_path / "a"), _run_folder(tmp_path / "b")
    same = validation.compare([a, b])
    assert same["same"] and same["kind"] == ["repeatability"] and same["compared"] == 2
    c = _run_folder(tmp_path / "c", found=4)
    differ = validation.compare([a, c])
    assert not differ["same"] and [d["test"] for d in differ["differences"]] == ["tests/t.py::test_a"]
    assert differ["differences"][0]["first"]["ground_truth"][0][3] == 5
    assert differ["differences"][0]["this"]["ground_truth"][0][3] == 4
    assert validation.compare([a, _run_folder(tmp_path / "d", build_version="1.1")])["kind"] == ["reproducibility"]
    failed = validation.compare([a, _run_folder(tmp_path / "e", status="failed")])
    assert {d["requirement"] for d in failed["differences"]} == {"deleted-1"} and len(failed["differences"]) == 2
    cli.main(["validation", "--compare", str(a), str(b)])
    assert "the same in every run" in capsys.readouterr().out
    with pytest.raises(SystemExit) as stopped:
        cli.main(["validation", "--compare", str(a), str(c)])
    assert stopped.value.code == 1 and "1 difference(s)" in capsys.readouterr().out
    with pytest.raises(SystemExit, match="two or more runs"):
        cli.main(["validation", "--compare", str(a)])
    with pytest.raises(SystemExit, match="no validation-"):
        cli.main(["validation", "--compare", str(a), str(tmp_path)])


def test_a_test_that_cannot_be_collected_costs_its_requirement_not_the_run(tmp_path, monkeypatch):
    """pytest runs nothing (exit status 4) when one test named on its command line has no collector: a test file
    skipped as a whole because an optional package is missing. On Windows on Arm that ended `validation --run` for
    all 15 functions (test_dmg.py and lzfse, 2026-12-03). The run now takes such tests out, says why in the report,
    and judges the rest."""
    from cdexp.validation import Function, Requirement

    skipped_file = Path(validation.source_root()) / "tests" / "test_zz_uncollectable_for_validation.py"
    skipped_file.write_text('import pytest\n\npytest.importorskip("no_such_package_for_cdexp_tests")\n\n\n'
                            'def test_never_collected():\n    pass\n', encoding="utf-8")
    try:
        function = Function("fake", "A function for this test", "none", "scope", "not validated", "datasets", (
            Requirement("fake-1", "runs", "passes", ("tests/test_ci.py::test_counts_are_read_from_the_last_summary_line",)),
            Requirement("fake-2", "needs a package", "skips", (f"tests/{skipped_file.name}::test_never_collected",)),
        ))
        monkeypatch.setattr(validation, "select", lambda ids: [function])
        said = []
        index = validation.run(["fake"], tmp_path / "out", temp=tmp_path / "temp", log=said.append)
    finally:
        skipped_file.unlink()
    assert index["pytest_exit_status"] == 0
    (entry,) = [r for r in index["reports"] if r["file"].endswith(".json")]
    assert entry["verdict"].startswith("partly met: fake-2")
    report = json.loads((tmp_path / "out" / entry["file"]).read_text(encoding="utf-8"))
    by_id = {r["id"]: r for r in report["requirements"]}
    assert by_id["fake-1"]["status"] == "passed" and by_id["fake-2"]["status"] == "not tested"
    assert any("not collected on this platform" in a and "no collectors" in a for a in report["anomalies"])
    assert list(report["procedure"]["not_collected"]) == [f"tests/{skipped_file.name}::test_never_collected"]
    assert any("could not be collected" in line for line in said)


def test_an_uncollectable_node_is_matched_whole():
    """The engineering review's D-214 (2026-12-15): _uncollectable matched with a plain substring, so pytest saying it
    could not find test_x_2 marked test_x uncollectable too. A node matches only whole, at the end of the path pytest
    shows (either separator), with or without a note after it."""
    output = "\n".join([
        "ERROR: not found: /repo/tests/test_a.py::test_x_2",
        "(no match in any of [<Module test_a.py>])",
        "ERROR: found no collectors for C:\\repo\\tests\\test_b.py::test_y (the module is not there)",
    ])
    nodes = ["tests/test_a.py::test_x", "tests/test_a.py::test_x_2", "tests/test_b.py::test_y",
             "tests/test_b.py::test_y_extra"]
    found = validation._uncollectable(output, nodes)
    assert set(found) == {"tests/test_a.py::test_x_2", "tests/test_b.py::test_y"}, found
