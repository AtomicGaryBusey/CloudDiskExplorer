"""cdexp/plists.py: the one loader every evidence plist goes through."""

import gc
import plistlib
import re
import tracemalloc
from pathlib import Path

import pytest

from cdexp import plists

LARGE = plistlib.dumps({f"k{i}": "x" * 40 for i in range(60_000)})       # 4.5 MiB of XML, strings only


def _held_after(load, raw, times=10):
    """Memory still held after `times` parses whose results are dropped at once."""
    tracemalloc.start()
    try:
        for _ in range(times):
            try:
                load(raw)
            except Exception:
                pass
        return tracemalloc.get_traced_memory()[0]
    finally:
        tracemalloc.stop()


def test_a_large_xml_plist_is_not_kept_after_it_is_parsed():
    """plistlib alone held 91 MiB after these 10 parses (2026-11-22): its parser's reference cycle."""
    assert len(LARGE) > plists.COLLECT_OVER
    assert _held_after(plists.loads, LARGE) < 8 << 20


def test_one_that_fails_part_way_is_not_kept_and_raises_as_plistlib_does():
    cut = LARGE[:-300]
    with pytest.raises(Exception) as caught:
        plists.loads(cut)
    with pytest.raises(type(caught.value)):
        plistlib.loads(cut)
    assert _held_after(plists.loads, cut) < 8 << 20


def test_a_binary_or_small_plist_is_not_collected_for(monkeypatch):
    calls = []
    monkeypatch.setattr(gc, "collect", lambda *a: calls.append(1) or 0)
    value = {f"k{i}": "x" * 40 for i in range(60_000)}
    assert plists.loads(plistlib.dumps(value, fmt=plistlib.FMT_BINARY)) == value
    assert plists.loads(plistlib.dumps({"a": 1})) == {"a": 1}
    assert calls == []
    plists.loads(LARGE)
    assert calls == [1]


def test_every_reader_parses_plists_through_it():
    """A direct plistlib.loads elsewhere would bring the held memory back for that reader."""
    package = Path(plists.__file__).parent
    direct = [f"{p.relative_to(package)}:{n}" for p in sorted(package.rglob("*.py")) if p.name != "plists.py"
              for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1) if re.search(r"plistlib\.loads?\(", line)]
    assert direct == []
