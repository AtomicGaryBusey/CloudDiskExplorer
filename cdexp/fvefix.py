"""Workaround for BitLocker Encrypt-On-Write bugs in dissect.fve 4.6.

Reported upstream: https://github.com/fox-it/dissect.fve/issues/30

With used-space-only encryption ("EOW", which Azure Disk Encryption uses), a bitmap records which
fixed-size chunks are encrypted. `BitlockerStream._iter_run_state` sizes the first run of a read
from the read's starting sector instead of from the start of its chunk. A read that begins
partway into a chunk therefore extends the first chunk's state past the chunk boundary: plaintext
sectors after an encrypted chunk are "decrypted" into garbage (or ciphertext returned as plain).
Small reads that stay within one chunk are unaffected, which hides the problem.

Separately, `eow._iter_bitmap` mis-reads the chunk bitmap: after a byte with mixed bits it never
resets the bit index for the following bytes, and its inner loop bound uses the remaining count
as an end position. Chunks after such a byte can get the wrong encrypted/plain state regardless of
read alignment.

`patch()` replaces the run iterator with one that accounts for the offset within the first chunk
and reads the bitmap bit by bit.
"""

from __future__ import annotations

import threading
from bisect import bisect_right

_patched = False
_patching = threading.Lock()


def _iter_run_state(self, sector: int, count: int):
    from dissect.fve.bde.bde import BitlockerStream

    if not self.is_eow:
        yield from _original(self, sector, count)
        return

    # A damaged or crafted volume's values, refused as such (the engineering review's D-503): no sectors per chunk
    # divided by zero; a sector before the first bitmap's region took index -1, the last bitmap, and a negative chunk
    spc = self._eow_sectors_per_chunk
    if not isinstance(spc, int) or spc <= 0:
        raise ValueError(f"BitLocker encrypt-on-write: {spc!r} sectors per chunk (a damaged volume)")
    while count > 0:
        bitmap_idx = bisect_right(self._eow_bitmap_lookup, sector)
        if bitmap_idx == 0:
            raise ValueError(f"BitLocker encrypt-on-write: sector {sector} is before the first bitmap's region "
                             f"(a damaged volume)")
        bitmap = self._eow_bitmaps[bitmap_idx - 1]
        region_sector = bitmap.region_offset // self.sector_size
        relative_sector = sector - region_sector
        if relative_sector < 0:
            raise ValueError(f"BitLocker encrypt-on-write: sector {sector} is before its bitmap's region "
                             f"(a damaged volume)")
        chunk, into_chunk = divmod(relative_sector, spc)
        chunk_count = -(-(into_chunk + count) // spc)

        # Don't run past this bitmap's region: the next region may have its own bitmap.
        limit = count
        if bitmap_idx < len(self._eow_bitmap_lookup):
            limit = min(limit, self._eow_bitmap_lookup[bitmap_idx] - sector)
            chunk_count = min(chunk_count, -(-(into_chunk + limit) // spc))

        record = bitmap.active_record
        progressed = False
        for bit_set, bit_count in bitmap_runs(record.bitmap, record.bitmap_size, chunk, chunk_count):
            span = bit_count * spc - into_chunk  # only the first run starts mid-chunk
            into_chunk = 0
            run_count = min(limit, span)
            if run_count <= 0:
                continue
            yield (BitlockerStream.RUN_ENCRYPTED if bit_set else BitlockerStream.RUN_PLAIN, sector, run_count)
            sector += run_count
            count -= run_count
            limit -= run_count
            progressed = True
            if limit == 0:
                break
        if not progressed:
            # Past the end of the bitmap: treat the remainder as plaintext rather than looping.
            yield (BitlockerStream.RUN_PLAIN, sector, limit)
            sector += limit
            count -= limit


def bitmap_runs(bitmap: bytes, size: int, start: int, count: int):
    """Yield (bit, run length) for bits [start, start + count) of a little-endian bitmap of `size` bits. A bitmap
    holding fewer bits than `size` says it is damaged (it raised IndexError: the engineering review's D-503)."""
    if size > len(bitmap) * 8:
        raise ValueError(f"BitLocker encrypt-on-write: a bitmap of {len(bitmap) * 8} bits said to hold {size} "
                         f"(a damaged volume)")
    end = min(start + count, size)
    current, length = None, 0
    for index in range(start, end):
        bit = (bitmap[index >> 3] >> (index & 7)) & 1
        if bit == current:
            length += 1
        else:
            if current is not None:
                yield current, length
            current, length = bit, 1
    if current is not None:
        yield current, length


def patch() -> None:
    global _patched, _original
    from dissect.fve.bde.bde import BitlockerStream

    with _patching:             # two threads patching at once could keep our iterator as the "original"
        if _patched:
            return
        _original = BitlockerStream._iter_run_state
        BitlockerStream._iter_run_state = _iter_run_state
        _patched = True


_original = None
