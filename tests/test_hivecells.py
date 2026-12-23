"""Registry hives as Windows reads them (cdexp/registry.py). What Windows gives was read from the registry API
for hives of the same shapes on Windows 11 (docs/research-log.md 89); the hives here are written by hivewriter."""

from __future__ import annotations

import hivewriter as hw

from cdexp import registry


def _root(fill) -> dict:
    root = hw.Key("ROOT")
    fill(root)
    hive, _ = registry.open_hive(hw.hive(root))
    return registry.key_json(hive, "")


def test_names_are_compared_by_windows_upper_case_table():
    """Python upper-cases U+0131 (dotless i) to I and U+017F (long s) to S; Windows does not, so a hive can hold both
    names of each pair. They were flagged as case duplicates of a crafted hive, and values() dropped the second."""
    root = hw.Key("ROOT")
    for name in ("i", "ı"):
        root.key(name)
        root.value(name, hw.REG_SZ, f"value {name}")
    root.key("Straße").key("ÿ")
    hive, _ = registry.open_hive(hw.hive(root))
    found = registry.key_json(hive, "")
    assert not found["notes"] and not any("case_duplicate" in i for i in found["subkeys"] + found["values"])
    assert dict(registry.values(hive.root())) == {"i": "value i", "ı": "value ı"}
    assert registry.open_path(hive, "ı").name == "ı" and registry.open_path(hive, "STRAßE\\Ÿ").name == "ÿ"
    assert registry.fold("aé\u1f80\U00010428") == "AÉ\u1f88\U00010428"     # units past U+FFFF are never upper-cased
