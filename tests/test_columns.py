"""Every analysis's columns stay as recorded in tests/columns.json: they are the CSV headers, the JSON keys and the MCP
server's field names, which people's scripts read. Emptying logfile's list passed its own tests (found 2026-12-21).

After a change that is meant (a column added at the end, best; one renamed or removed breaks those scripts):

    python tests/test_columns.py --write
"""

import json
import sys
from pathlib import Path

RECORD = Path(__file__).with_name("columns.json")
ELSEWHERE = ("carve", "containers", "cryptoinv", "files", "linuxaudit", "zipscan")       # what is written out from outside ops


def listed() -> dict:
    import importlib

    from cdexp import ops

    found = {f"ops.{name}": value for name, value in vars(ops).items()}
    for module in ELSEWHERE:
        found |= {f"{module}.{name}": value for name, value in vars(importlib.import_module(f"cdexp.{module}")).items()}
    # a list of names, or of [name, the GUI's label]
    return {name: [list(c) if isinstance(c, tuple) else c for c in value] for name, value in sorted(found.items())
            if name.endswith("COLUMNS") and isinstance(value, list)}


def text(columns: dict) -> str:
    return "{\n" + ",\n".join(f" {json.dumps(name)}: {json.dumps(value)}" for name, value in columns.items()) + "\n}\n"


def test_every_output_keeps_its_columns():
    now, recorded = listed(), json.loads(RECORD.read_text(encoding="utf-8"))
    changed = {name: {"gone": [c for c in recorded.get(name, []) if c not in now.get(name, [])],
                      "new": [c for c in now.get(name, []) if c not in recorded.get(name, [])]}
               for name in sorted(now.keys() | recorded.keys()) if now.get(name) != recorded.get(name)}
    assert not changed, f"columns changed (both empty: their order did). If meant: python {Path(__file__).name} --write"


def test_a_row_that_lacks_a_column_fails_the_test_that_made_it(every_row_can_be_csv):
    """conftest's check: of a result's last view, whether it is read whole or in part, and of rows given as a list."""
    from cdexp import ops

    def rows(_result):
        yield {"a": 1, "b": 2}
        yield {"a": 1}
        yield {"a": 1, "b": 2}
    result = ops._simple_result("one", ["a", "b"], rows)
    assert len(list(result.rows)) == 3 and len(every_row_can_be_csv) == 1
    assert "one: a row without the column 'b'" in every_row_can_be_csv.pop()
    result = ops._simple_result("two", ["a", "b"], rows)
    result.rows = ({**r, "b": 0} for r in result.rows)      # another view, which has the column
    assert len(list(result.rows)) == 3 and not every_row_can_be_csv


def test_no_list_is_empty_or_names_a_column_twice():
    for name, value in listed().items():
        names = [column if isinstance(column, str) else column[0] for column in value]
        assert names and all(names) and len(set(names)) == len(names), name


def test_each_analysis_module_takes_its_lists_from_ops():
    """The lists the analyses write with are those checked here, not copies of the same name."""
    import importlib
    import pkgutil

    from cdexp import analyses, ops

    for module in pkgutil.iter_modules(analyses.__path__):
        for name, value in vars(importlib.import_module(f"cdexp.analyses.{module.name}")).items():
            if name.endswith("COLUMNS") and isinstance(value, list):
                assert value is getattr(ops, name, None), f"{module.name}.{name}"


if __name__ == "__main__":
    sys.path.insert(0, str(RECORD.parent.parent))
    if sys.argv[1:] != ["--write"]:
        raise SystemExit(__doc__)
    RECORD.write_text(text(listed()), encoding="utf-8")
    print(f"{len(listed())} lists written to {RECORD}")
