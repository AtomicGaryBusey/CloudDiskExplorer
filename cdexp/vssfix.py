"""Workarounds for dissect.volume VSS bugs: a store without a previous bitmap, inverted bitmaps, and loops.

`Store.previous_bitmap` reads a StoreBitmap at `store_previous_bitmap_offset` unconditionally. For
the oldest (or only) shadow copy that offset is 0, so dissect parses the volume's boot sector as a
VSS block and raises "not a valid VSS identifier" for every block that held data and didn't change
after the shadow copy. Reported as fox-it/dissect.volume#67. Found on a
volume with one shadow copy (vssadmin create shadow on Windows Server 2022).

`patch()` makes an offset of 0 mean "no previous bitmap".

It also replaces `Store.read_block`, whose last step inverts the bitmaps. A set bit in a store's bitmap means the block
was *not* in use when the snapshot was taken (libvshadow's format document and libvshadow_store_descriptor.c). dissect
zero-fills a block with no block descriptor when its bit is clear, that is when it *was* in use, and reads free blocks
from the volume. It also does this for every older snapshot whose read falls through to the newest store. Found on
CFReDS's NPS 2011 Drug Traffic image: the five newest of 18 shadow copies read zeros for the boot sector and could not
be opened. The rule now follows libvshadow: only a read of the newest store itself zero-fills, and only a block with no
descriptor or reverse descriptor whose bit is set in the store's bitmap and in the previous bitmap (or with no previous
bitmap); everything else that no store describes comes from the volume. dissect's debugging `print`s are left out.
Reported as fox-it/dissect.volume#69 (with a correction to #67).

`BlockList` stops at the first all-zero entry, but a store's block list has empty entries in the middle (16 KiB list
blocks that are only partly filled, followed by full ones). Everything after the first gap was dropped, so those blocks
read as today's volume instead of the copy the store preserved: on the Drug Traffic image, 1,617 of one store's 199,196
descriptors were used. Empty entries are now skipped, as libvshadow does. Reported as fox-it/dissect.volume#68.

`BlockMap.add` resolves a block that an earlier forwarder pointed at differently from libvshadow_block_tree_insert: it
looks the reverse map up by the new descriptor's relative offset instead of its original offset, takes the forwarder's
relative offset instead of its original offset, and files the descriptor under its original offset from before that
change. It now follows libvshadow's order: look up the original offset among the forwarders' relative offsets; on a
match, take that forwarder's original offset and drop it from the reverse map; skip a forwarder that now points at
itself; file the descriptor under the resulting offset (a later one replaces an earlier one; an overlay is merged
into the descriptor already there); and record a forwarder in the reverse map under its relative offset. Reported
as fox-it/dissect.volume#70.

It also bounds `read_block`, which follows a chain of 16 KiB blocks (catalog, block list, range list, bitmap) by
each block's next_offset with no record of where it has been: a block naming itself loops forever, appending 16 KiB
a turn. Each block is now read once; a chain that comes back to a block or overlaps one (headers 48 bytes apart gave 340
times the volume's own bytes), or runs past the end of the volume, raises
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

    def previous_bitmap(self):
        offset = self.desc3.store_previous_bitmap_offset
        return vss.StoreBitmap(self, offset) if offset else None

    prop = cached_property(previous_bitmap)
    prop.__set_name__(vss.Store, "previous_bitmap")
    vss.Store.previous_bitmap = prop
    vss.Store.read_block = _store_read_block
    vss.BlockList.__init__ = _block_list_init
    vss.BlockMap.add = _block_map_add

    def read_block(fh, offset, struct):
        # dissect.volume.vss.read_block, each block read once
        end = _size(fh)
        end = 1 << 63 if end is None else end         # no file has a place past that, and seek() refuses it in its own words
        if not 0 <= offset <= end - vss.BLOCK_SIZE:
            raise vss.Error(f"VSS block past the end of the volume ({offset})")
        first, buf = vss.read_block_data(fh, offset, struct)
        parts, seen = [buf], {offset // vss.BLOCK_SIZE: offset}
        offset = first.next_offset
        while offset != 0:
            at = offset // vss.BLOCK_SIZE
            if any(near in seen and abs(seen[near] - offset) < vss.BLOCK_SIZE for near in (at - 1, at, at + 1)):
                raise vss.Error(f"VSS block chain comes back to a block that it has had, at {offset}")      # or to a part of one
            if offset + vss.BLOCK_SIZE > end:
                raise vss.Error(f"VSS block chain points past the end of the volume ({offset})")
            seen[at] = offset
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


def _store_read_block(self, block: int, active_store=None) -> bytes:
    """dissect.volume.vss.Store.read_block with libvshadow's rule for blocks no store describes (see the module
    docstring). `active_store` is the store that asked, as in dissect: the snapshot being read is `self` only on the
    first call."""
    from dissect.volume import vss

    active_store = active_store or self
    buf = None
    descriptor = self.block_list.map.map.get(block)
    if descriptor:
        if descriptor.is_forwarder:
            if self.next_store:
                buf = self.next_store.read_block(descriptor.relative_offset // vss.BLOCK_SIZE, self)
            else:
                self.fh.seek(descriptor.relative_offset)
                buf = self.fh.read(vss.BLOCK_SIZE)
        elif not descriptor.is_overlay:
            self.fh.seek(descriptor.store_offset)
            buf = self.fh.read(vss.BLOCK_SIZE)

    if not descriptor or descriptor.is_overlay:
        if self.next_store:
            buf = self.next_store.read_block(block, self)
        elif (active_store is self and block not in self.block_list.map.reverse and self.bitmap.is_set(block)
              and (self.previous_bitmap is None or self.previous_bitmap.is_set(block))):
            buf = bytes(vss.BLOCK_SIZE)  # not in use when the snapshot was taken
        else:
            self.fh.seek(block * vss.BLOCK_SIZE)
            buf = self.fh.read(vss.BLOCK_SIZE)

    if not buf:
        raise vss.Error(f"cannot read block {block} of a shadow copy")

    if descriptor and active_store is self and (descriptor.is_overlay or descriptor.overlay):
        buf = bytearray(buf)
        overlay = descriptor if descriptor.is_overlay else descriptor.overlay
        for i in range(32):
            if (overlay.bitmap >> i) & 1:
                self.fh.seek(overlay.store_offset + i * 512)
                buf[i * 512 : (i + 1) * 512] = self.fh.read(512)
    return bytes(buf)


def _block_list_init(self, store, offset: int) -> None:
    """dissect.volume.vss.BlockList.__init__, skipping empty entries instead of stopping at the first one."""
    from dissect.volume import vss

    self.store, self.offset = store, offset
    self.header, data = vss.read_block(store.fh, offset, vss.c_vss.store_header)
    if self.header.record_type != vss.RECORD_TYPE.STORE_INDEX:
        raise vss.Error(f"invalid store header type for block list (got 0x{self.header.record_type:x}, "
                        f"expected 0x{vss.RECORD_TYPE.STORE_INDEX:x})")
    self.map = vss.BlockMap()
    empty = bytes(vss.STORE_BLOCKLIST_ENTRY_SIZE)
    buf = memoryview(data)
    for entry_offset in range(0, len(data) - vss.STORE_BLOCKLIST_ENTRY_SIZE + 1, vss.STORE_BLOCKLIST_ENTRY_SIZE):
        entry = buf[entry_offset : entry_offset + vss.STORE_BLOCKLIST_ENTRY_SIZE]
        if entry != empty:
            self.map.add(vss.BlockDescriptor(entry))


def _block_map_add(self, descriptor) -> None:
    """dissect.volume.vss.BlockMap.add in libvshadow_block_tree_insert's order (see the module docstring)."""
    from dissect.volume import vss

    if not descriptor.is_used:
        return
    original = descriptor.original_offset
    if not descriptor.is_overlay:
        forwarder = self.reverse.pop(original // vss.BLOCK_SIZE, None)
        if forwarder is not None:
            original = forwarder.original_offset
    if descriptor.is_forwarder and original == descriptor.relative_offset:
        return
    descriptor.original_offset = original
    key = original // vss.BLOCK_SIZE
    existing = self.map.get(key)
    if existing:
        if descriptor.is_overlay:
            overlay = existing if existing.is_overlay else existing.overlay
            if overlay:
                overlay.bitmap |= descriptor.bitmap
            else:
                existing.overlay = descriptor
            return
        descriptor.overlay = existing if existing.is_overlay else existing.overlay
    self.map[key] = descriptor
    if descriptor.is_forwarder:
        self.reverse[descriptor.relative_offset // vss.BLOCK_SIZE] = descriptor
