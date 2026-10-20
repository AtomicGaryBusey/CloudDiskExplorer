"""Workarounds for two dissect.apfs 1.1 bugs. A read that starts inside one extent and runs into the next skips data.

`FileStream._read` reads the whole extent, drops the part before the read's offset, and then advances the offset by
`min(extent_length, length)`: by the whole read, not by the bytes the extent gave. The rest of the read starts that
many bytes too far on, so it returns the next extent's data from the wrong place. A compressed file whose chunk
straddles two extents of its resource fork fails to decompress ("Invalid match distance"), and a plain file's read
across an extent boundary is wrong. Found on /usr/lib/dyld of a macOS 27 system volume (a virtual Mac in Parallels):
chunk 8 of its LZVN resource fork crosses the fork's first extent boundary, and Apple's libcompression rejects the
bytes dissect read there too.

Fixed upstream in fox-it/dissect.apfs 7195ff5bab ("Fix reading large extents (#7)"), not yet in a release. `patch()`
reads as that commit does: only the part of the extent the read needs, its XTS tweak counted from that block.

It also gives `BTree._node_search` an answer for a node with no keys: dissect's binary search never sets its result
and raises UnboundLocalError. An empty tree's root has none, and so can a node read from a disk that is being written
(seen once, on the virtual Mac's disk read while macOS ran). An empty node now finds nothing (-1, which the search
already returns for a key before the first), so the caller's own "not found" follows. Not fixed upstream yet.
"""

from __future__ import annotations

_patched = False


def patch() -> None:
    global _patched
    if _patched:
        return
    from dissect.apfs import stream
    from dissect.apfs.exception import Error

    def _read(self, offset: int, length: int) -> bytes:
        result = []
        while length:
            logical_address, physical_address, extent_length, crypto_id = self._lookup(offset)
            offset_in_extent = offset - logical_address
            if offset_in_extent >= extent_length:
                raise Error(f"Offset {offset:#x} is out of bounds for extent ({logical_address:#x}, {extent_length:#x})")
            block_in_extent = offset_in_extent // self.align
            read_length = min(extent_length - offset_in_extent, length)
            block = self.volume.container._read_block(physical_address + block_in_extent, read_length // self.align)
            if self.volume.is_encrypted:
                if not self.volume._cipher:
                    raise Error("Volume is encrypted, unlock it first")
                if not self.volume.is_onekey:
                    raise Error("Multi-key encryption is not supported yet")
                block = self.volume._cipher.decrypt(
                    block, (crypto_id + block_in_extent) * self.volume.container.sectors_per_block)
            result.append(block)
            offset += read_length
            length -= read_length
        return b"".join(result)

    stream.FileStream._read = _read

    from dissect.apfs.objects import btree

    node_search = btree.BTree._node_search

    def _node_search(self, node, key, *args, **kwargs):
        if node.nkeys == 0:
            return -1
        return node_search(self, node, key, *args, **kwargs)

    btree.BTree._node_search = _node_search
    _patched = True
