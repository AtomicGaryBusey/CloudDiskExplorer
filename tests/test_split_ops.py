"""The ops.py split (tools/split_ops.py; the owner's lifecycle choice of 2026-12-19): analyses moved to cdexp/analyses
keep working with the tests that replace names on ops (monkeypatch.setattr(ops, "NAME", ...)). A moved module that
imported such a name by value would run the real one while the test believes it replaced it: the test would pass
without testing what it says (found 2026-12-21: _read_capped and _artifact_files, imported so by three groups)."""

import ast
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _tool():
    spec = importlib.util.spec_from_file_location("split_ops", ROOT / "tools" / "split_ops.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_no_moved_module_takes_a_patched_name_from_ops_by_value():
    tool = _tool()
    patched = tool.patched_names()
    assert {"_read_capped", "_artifact_files", "run_prefetch"} <= patched          # the scan finds them
    wrong = []
    for path in sorted((ROOT / "cdexp" / "analyses").glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            # from ops, or from another moved module (ops re-exports its names, and tests patch them on ops)
            if isinstance(node, ast.ImportFrom) and node.level == 2 and (node.module == "ops"
                                                                          or (node.module or "").startswith("analyses.")):
                wrong += [f"{path.name}: {a.name}" for a in node.names if a.name in patched]
    assert not wrong, f"imported by value, so a test's patch on ops cannot reach them: {wrong}"
    # a patched name the module defines itself is called through ops there too (run_mail_diff's run_mail)
    for path in sorted((ROOT / "cdexp" / "analyses").glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        defined = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)} & patched
        for node in tree.body:
            calls = {c.func.id for c in ast.walk(node) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)}
            assert not calls & defined, f"{path.name}: {sorted(calls & defined)} called directly, past a test's patch"


def test_every_moved_run_function_is_still_reached_through_ops():
    from cdexp import ops

    for path in sorted((ROOT / "cdexp" / "analyses").glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name.startswith("run_"):
                assert getattr(ops, node.name).__module__ == f"cdexp.analyses.{path.stem}", node.name
