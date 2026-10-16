"""Workaround for a dissect.volume VSS bug: a store without a previous bitmap can't be read.

`Store.previous_bitmap` reads a StoreBitmap at `store_previous_bitmap_offset` unconditionally. For
the oldest (or only) shadow copy that offset is 0, so dissect parses the volume's boot sector as a
VSS block and raises "not a valid VSS identifier" for every block that held data and didn't change
after the shadow copy. Reported as fox-it/dissect.volume#67. Found on a
volume with one shadow copy (vssadmin create shadow on Windows Server 2022).

`patch()` makes an offset of 0 mean "no previous bitmap", which the read path already handles.

It also bounds `read_block`, which follows a chain of 16 KiB blocks (catalog, block list, range list, bitmap) by
each block's next_offset with no record of where it has been: a block naming itself loops forever, appending 16 KiB
a turn. Each block is now read once; a chain that comes back to a block, or runs past the end of the volume, raises
dissect's VSS error, which the callers already treat as "no shadow copies".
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

    def read_block(fh, offset, struct):
        # dissect.volume.vss.read_block, each block read once
        end = _size(fh)
        first, buf = vss.read_block_data(fh, offset, struct)
        parts, seen = [buf], {offset}
        offset = first.next_offset
        while offset != 0:
            if offset in seen:
                raise vss.Error(f"VSS block chain comes back to the block at {offset}")
            if end is not None and offset + vss.BLOCK_SIZE > end:
                raise vss.Error(f"VSS block chain points past the end of the volume ({offset})")
            seen.add(offset)
            header, buf = vss.read_block_data(fh, offset, struct)
            offset = header.next_offset
            parts.append(buf)
        return first, b"".join(parts)

    vss.read_block = read_block
    _patched = True


def _size(fh) -> int | None:
    size = getattr(fh, "size", None)
    if isinstance(size, int):
        return size
    try:
        here = fh.tell()
        end = fh.seek(0, 2)
        fh.seek(here)
        return end
    except Exception:
        return None
