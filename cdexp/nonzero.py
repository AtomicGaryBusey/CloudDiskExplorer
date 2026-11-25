"""A map of a volume's non-zero ranges: where anything is written at all (`cdexp nonzero-map`), for a volume with no
file system, a wiped one, or the space a file system does not account for.

The volume is read from a start offset in blocks of `granularity` bytes (4 KiB by default): a block is non-zero when
any byte of it is. Non-zero blocks are joined into a run across zero gaps shorter than `min_run` (1 MiB by default),
and a run is listed when it spans at least `min_run`: its offset and length, in bytes of the volume. Shorter runs
are counted, not listed (a stray sector, a partition's backup boot sector), so the map stays short on a volume of
mostly zeros and says how much it left out. At most `max_runs` runs are given; the scan stops there and says where
to go on from.

A zero block says only that its bytes are zero: an unwritten block, a wiped one, and a file's own zeros read alike.
"""

from __future__ import annotations

READ = 4 << 20                  # bytes read at a time
MIN_GRANULARITY, MAX_GRANULARITY = 512, 1 << 20
MAX_RUNS = 100_000              # runs one scan gives at most, whatever is asked


def check_options(start: int, min_run: int, granularity: int, size: int | None = None) -> None:
    """ValueError for options a scan would refuse; without `size`, all that can be told before the volume is open."""
    if not MIN_GRANULARITY <= granularity <= MAX_GRANULARITY or granularity & (granularity - 1):
        raise ValueError(f"granularity must be a power of two from {MIN_GRANULARITY} to {MAX_GRANULARITY} bytes")
    if min_run < granularity:
        raise ValueError("min_run must be at least the granularity")
    if start < 0 or start % granularity or (size is not None and start > size):
        raise ValueError(f"start must be a multiple of the granularity ({granularity})" +
                         (f" within the volume's {size} bytes" if size is not None else ", and not negative"))


def scan(fh, size: int, start: int = 0, min_run: int = 1 << 20, granularity: int = 4096, max_runs: int = 1000,
         log=lambda message: None, prefetch=None):
    """Yield (offset, length) of the non-zero runs of `fh` from `start`, then one dict of totals: scanned_to, runs,
    run_bytes, small_runs, small_bytes, nonzero_blocks, bytes_read (what was read: past scanned_to when the run limit
    ended the scan inside a piece), truncated and next_offset (where to scan from next, when the run limit ended the
    scan). `prefetch([(offset, length)])` is asked for each piece before it is read."""
    check_options(start, min_run, granularity, size)
    max_runs = max(1, min(max_runs, MAX_RUNS))
    zeros = bytes(granularity)
    piece = max(granularity, READ - READ % granularity)
    totals = {"scanned_to": start, "runs": 0, "run_bytes": 0, "small_runs": 0, "small_bytes": 0,
              "nonzero_blocks": 0, "truncated": False, "next_offset": None, "max_runs": max_runs,
              "read_ended_early": False, "bytes_read": 0}
    first = last = None             # the run being built: its first block's offset, the end of its last
    held = 0                        # non-zero blocks of the run being built: counted when the run is closed
    said = 0

    def close():
        """The run built so far: listed when long enough, else counted. False when the run limit is reached."""
        nonlocal first, last, held
        length = last - first
        if length < min_run:
            totals["small_runs"] += 1
            totals["small_bytes"] += length
            totals["nonzero_blocks"] += held
        else:
            if totals["runs"] >= max_runs:
                # the run not given, and its blocks not counted: the next scan, from next_offset, counts them
                # (the adversarial review of 2026-11-12: counted here too, the sum over resumed scans was too high)
                totals["truncated"], totals["next_offset"] = True, first
                return None
            totals["runs"] += 1
            totals["run_bytes"] += length
            totals["nonzero_blocks"] += held
            found = (first, length)
            first, last, held = None, None, 0
            return found
        first, last, held = None, None, 0
        return ()

    from .sparse import data_ranges, holds_data

    stored = data_ranges(fh, start, size - start)  # what the image stored: a block it never wrote reads as zeros
    totals["bytes_not_stored"] = 0
    at = start
    while at < size:
        want = min(piece, size - at)
        if not holds_data(stored, at, at + want):
            totals["bytes_not_stored"] += want      # zeros by the image's own map: not read
            at += want
            totals["scanned_to"] = at
            continue
        if prefetch is not None:
            prefetch([(at, want)])
        fh.seek(at)
        data = fh.read(want)
        if not data:
            totals["read_ended_early"] = True        # said, never silent: the rest of the volume was not looked at
            break
        totals["bytes_read"] += len(data)        # read, whether or not the map goes that far (a cut at max_runs)
        if data.count(0) != len(data):          # not all zeros: look at each block
            for offset in range(0, len(data), granularity):
                block = data[offset:offset + granularity]
                if block == zeros[:len(block)]:
                    continue
                here = at + offset
                if first is not None and here - last >= min_run:
                    done = close()
                    if done is None:
                        totals["scanned_to"] = totals["next_offset"]
                        yield totals
                        return
                    if done:
                        yield done
                if first is None:
                    first = here
                last = here + len(block)
                held += 1
        at += len(data)
        totals["scanned_to"] = at
        said += 1
        if said % 16 == 0 or at >= size:        # every 64 MiB
            log(f"read {at - start} of {size - start} bytes: {totals['runs']} runs")
        if len(data) < want:
            totals["read_ended_early"] = True
            break
    if first is not None:
        done = close()
        if done is None:
            totals["scanned_to"] = totals["next_offset"]
        elif done:
            yield done
    yield totals
