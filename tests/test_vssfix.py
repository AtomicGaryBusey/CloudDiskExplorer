"""dissect.volume VSS: a shadow copy without a previous bitmap must read unchanged blocks from the volume."""

from types import SimpleNamespace

from dissect.volume import vss

from azvhd import vssfix


def test_store_without_previous_bitmap():
    vssfix.patch()
    store = SimpleNamespace(desc3=SimpleNamespace(store_previous_bitmap_offset=0))
    previous = vss.Store.previous_bitmap.func(store)
    # Truthy (so read_block consults it) and never "in use" (so unchanged blocks come from the volume).
    assert previous and previous.in_use(0) is False and previous.in_use(123456) is False
