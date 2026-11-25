"""tools/ci.py: the local CI process (the owner's decision, 2026-11-25): how the suite is split, and what is read
from pytest's and the sweep's output."""

import importlib.util
from pathlib import Path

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
