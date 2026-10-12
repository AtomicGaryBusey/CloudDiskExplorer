"""Workaround for a dissect.volume VSS bug: a store without a previous bitmap can't be read.

`Store.previous_bitmap` reads a StoreBitmap at `store_previous_bitmap_offset` unconditionally. For
the oldest (or only) shadow copy that offset is 0, so dissect parses the volume's boot sector as a
VSS block and raises "not a valid VSS identifier" for every block that held data and didn't change
after the shadow copy. Reported as fox-it/dissect.volume#67. Found on a
volume with one shadow copy (vssadmin create shadow on Windows Server 2022).

`patch()` makes an offset of 0 mean "no previous bitmap", which the read path already handles.
"""

from __future__ import annotations

from functools import cached_property

_patched = False


def patch() -> None:
    global _patched
    if _patched:
        return
    from dissect.volume import vss

    class _NoPrevious:
        """No older snapshot: nothing was free "before", so unchanged blocks come from the volume."""

        def in_use(self, block: int) -> bool:
            return False

        def __bool__(self) -> bool:  # truthy, so read_block consults in_use() instead of skipping it
            return True

    def previous_bitmap(self):
        offset = self.desc3.store_previous_bitmap_offset
        return vss.StoreBitmap(self, offset) if offset else _NoPrevious()

    prop = cached_property(previous_bitmap)
    prop.__set_name__(vss.Store, "previous_bitmap")
    vss.Store.previous_bitmap = prop
    _patched = True
