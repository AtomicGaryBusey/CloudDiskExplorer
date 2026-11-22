"""cdexp/limits.py: the limitations register (standards item 6, ISO/IEC 27041 5.5.1 and 5.7.2)."""

import ast
import json
from pathlib import Path

import pytest

from cdexp import build, cli, limits

ROOT = Path(__file__).resolve().parent.parent


def _test_exists(node: str) -> bool:
    path, _, name = node.partition("::")
    file = ROOT / path
    if not file.is_file() or not name:
        return False
    tree = ast.parse(file.read_text(encoding="utf-8"))
    return any(isinstance(n, ast.FunctionDef) and n.name == name for n in tree.body)


def test_every_known_limit_is_complete_and_its_test_exists():
    ids = [item.id for item in limits.KNOWN]
    assert len(ids) == len(set(ids)) and all(i == i.lower() and " " not in i for i in ids)
    for item in limits.KNOWN:
        assert item.area and item.limit
        if item.test is not None:
            assert _test_exists(item.test), f"{item.id}: {item.test} is not a test"
            assert item.reported, f"{item.id}: a test of a report that is not made"


def test_the_register_lists_what_is_not_assessed_or_not_reported(monkeypatch):
    data = limits.register(with_caps=False)
    assert data["build"]["version"] == build.version() and "caps" not in data
    assert set(data["unassessed"]) == {i.id for i in limits.KNOWN if i.test is None}
    assert data["not_reported"] == []               # each known limit says so when it is met (2026-11-22)
    silent = limits.Limit("silent-demo", "demo", "something not read", None, None)
    monkeypatch.setattr(limits, "KNOWN", limits.KNOWN + [silent])
    data = limits.register(with_caps=False)
    assert data["not_reported"] == ["silent-demo"] and "silent-demo" in data["unassessed"]   # listed, not left out
    assert "NOT REPORTED at the time" in limits.text()


def test_caps_are_read_from_the_source_with_their_values():
    from cdexp import ops, recyclebin

    found = {(c["module"], c["name"]): c for c in limits.caps()}
    assert found[("cdexp.ops", "MAX_PCAP_FILES")]["value"] == ops.MAX_PCAP_FILES
    assert found[("cdexp.ops", "MAX_BIN_NAMES")]["comment"].startswith("Recycle Bin contents names")
    for (module, name), cap in found.items():
        if module in ("cdexp.ops", "cdexp.recyclebin") and cap["value"] is not None:
            assert getattr(ops if module == "cdexp.ops" else recyclebin, name) == cap["value"], name
    assert len(found) > 400 and all(c["module"].startswith("cdexp") for c in found.values())


def test_a_cap_expression_is_evaluated_safely():
    tree = ast.parse("MAX_A = 1 << 20\nMAX_B = MAX_A * 4  # four of them\nMAX_C = 1 << 99999\nMAX_D = f(3)\n")
    names = {}
    values = []
    for node in tree.body:
        value = limits._value(node.value, names)
        names[node.targets[0].id] = value
        values.append(value)
    assert values == [1 << 20, 4 << 20, None, None]


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_the_command_prints_the_register(capsys, fmt):
    cli.main(["limits", "--format", fmt] + (["--caps"] if fmt == "json" else []))
    out = capsys.readouterr().out
    if fmt == "json":
        data = json.loads(out)
        assert data["caps"] and {i["id"] for i in data["known"]} == {i.id for i in limits.KNOWN}
    else:
        assert out.startswith(f"Cloud Disk Explorer {build.version()}: limitations register")
        assert "refs-compression" in out and "cdexp limits --caps" in out
        assert "NOT REPORTED" not in out and "; 0 not reported at the time" in out     # each limit says so when met

