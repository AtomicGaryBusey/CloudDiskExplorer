"""A keyword search of a volume's unallocated space only: the blocks its allocation bitmap marks free, where a
deleted file's contents stay until they are written over. Reading only those is what makes a search of a large
volume affordable over the network: a volume's free space is read once, in windows each fetched in parallel, and a
string that runs from one free block into the next (they are merged into runs) is still found.

ext2, ext3 and ext4: the block bitmap of each block group (extdeleted.Layout reads the group descriptors). A group
whose bitmap was never written (BLOCK_UNINIT) holds no data: its blocks are free but for its own metadata, which
the layout places (bitmaps, inode table) and which is left out; its backup superblock and descriptors, if any, are
searched like free blocks.

Patterns: text, as UTF-8 and as UTF-16LE (Windows' own), with --ignore-case for ASCII letters; or bytes in hex.
Each hit is its volume offset, block, disk offset (where the volume lies in one piece), the pattern and encoding,
and the bytes around it as text.
"""

from __future__ import annotations

import re
import time

WINDOW = 64 << 20               # bytes of free space prefetched, then searched, at a time
MAX_HITS = 10_000
CONTEXT = 48                    # bytes shown before and after a hit
MAX_PATTERN = 4096


def ext_free_runs(layout, notes: list) -> list[tuple[int, int]]:
    """(first block, block count) of each run of free blocks, merged across groups."""
    runs: list[list[int]] = []

    def add(start: int, count: int):
        if count <= 0:
            return
        if runs and runs[-1][0] + runs[-1][1] == start:
            runs[-1][1] += count
        else:
            runs.append([start, count])

    uninit = 0
    for group in range(len(layout.groups)):
        base = layout.first_data_block + group * layout.blocks_per_group
        size = min(layout.blocks_per_group, layout.block_count - base)
        if size <= 0:
            break
        bitmap = layout._bitmap("block_bitmap", group)
        if bitmap is None:                      # BLOCK_UNINIT: free but for the group's own metadata
            uninit += 1
            start = None
            for block in range(base, base + size):
                kind = layout.classify(block)[0]
                if kind in ("block bitmap", "inode bitmap", "inode table", "superblock", "group descriptors"):
                    if start is not None:
                        add(start, block - start)
                        start = None
                elif start is None:
                    start = block
            if start is not None:
                add(start, base + size - start)
            continue
        bit = 0
        while bit < size:
            byte = bitmap[bit >> 3] if bit >> 3 < len(bitmap) else 0xFF
            if bit & 7 == 0 and bit + 8 <= size and byte in (0x00, 0xFF):
                if byte == 0:
                    add(base + bit, 8)
                bit += 8
                continue
            if not byte >> (bit & 7) & 1:
                add(base + bit, 1)
            bit += 1
    if uninit:
        notes.append(f"{uninit} block groups were never written (BLOCK_UNINIT): free but for their own bitmaps and "
                     f"inode tables, which are not searched")
    return [(start, count) for start, count in runs]


MAX_BITMAP = 1 << 30            # bytes of $Bitmap read when the volume's size is not known (8 Gi clusters)


def ntfs_free_runs(volume, notes: list) -> tuple[list[tuple[int, int]], int]:
    """(first cluster, count) of each run of free clusters in NTFS's $Bitmap, and the cluster size."""
    fs = volume.fs
    cluster = fs.cluster_size
    total = getattr(volume, "size", None)
    # Only the bytes the volume's clusters need: $Bitmap's own size comes from the image and may be anything.
    want = -(-(total // cluster) // 8) if total else MAX_BITMAP
    bitmap = fs.mft.get("$Bitmap").open().read(min(want, MAX_BITMAP))
    clusters = min(len(bitmap) * 8, total // cluster) if total else len(bitmap) * 8
    if not total:
        notes.append(f"the volume's size is not known: $Bitmap read to {MAX_BITMAP} bytes at most")
    runs: list[list[int]] = []
    bit = 0
    while bit < clusters:
        byte = bitmap[bit >> 3]
        if bit & 7 == 0 and bit + 8 <= clusters and byte in (0x00, 0xFF):
            if byte == 0:
                if runs and runs[-1][0] + runs[-1][1] == bit:
                    runs[-1][1] += 8
                else:
                    runs.append([bit, 8])
            bit += 8
            continue
        if not byte >> (bit & 7) & 1:
            if runs and runs[-1][0] + runs[-1][1] == bit:
                runs[-1][1] += 1
            else:
                runs.append([bit, 1])
        bit += 1
    if len(bitmap) * 8 < clusters:
        notes.append("$Bitmap is shorter than the volume: the clusters past it are not searched")
    return [(start, count) for start, count in runs], cluster


def compile_patterns(texts: list[str], hexes: list[str], ignore_case: bool) -> tuple[re.Pattern, dict, int]:
    """One regex for every pattern (a named group each), {group: (pattern, encoding)}, the longest pattern's length."""
    parts, names, longest = [], {}, 1

    def letter(char: str, encode) -> bytes:
        raw = re.escape(encode(char))
        if ignore_case and char.isascii() and char.isalpha() and char.lower() != char.upper():
            return b"(?:" + re.escape(encode(char.lower())) + b"|" + re.escape(encode(char.upper())) + b")"
        return raw

    for text in texts:
        if not text or len(text) > MAX_PATTERN:
            raise ValueError("a text pattern must be 1 to 4096 characters")
        for encoding, encode in (("utf-8", lambda c: c.encode("utf-8")), ("utf-16le", lambda c: c.encode("utf-16-le"))):
            name = f"p{len(names)}"
            parts.append(b"(?P<" + name.encode() + b">" + b"".join(letter(c, encode) for c in text) + b")")
            names[name] = (text, encoding)
            longest = max(longest, len(text.encode(encoding.replace("le", "-le") if "16" in encoding else encoding)))
    for value in hexes:
        raw = bytes.fromhex(value.replace(" ", ""))
        if not raw or len(raw) > MAX_PATTERN:
            raise ValueError("a hex pattern must be 1 to 4096 bytes")
        name = f"p{len(names)}"
        parts.append(b"(?P<" + name.encode() + b">" + re.escape(raw) + b")")
        names[name] = (value, "bytes")
        longest = max(longest, len(raw))
    if not parts:
        raise ValueError("no pattern: give --text or --hex")
    return re.compile(b"|".join(parts), re.DOTALL), names, longest


def _shown(raw: bytes, encoding: str) -> str:
    text = raw.decode("utf-16-le", "replace") if encoding == "utf-16le" else raw.decode("utf-8", "replace")
    return "".join(c if c.isprintable() else "." for c in text)


def search(fh, runs, block_size: int, regex, names: dict, longest: int, prefetch=None, log=None,
           max_bytes: int | None = None, max_hits: int = MAX_HITS, notes: list | None = None):
    """Each hit in the free runs, in volume order: dict(offset, block, pattern, encoding, context). `prefetch(ranges)`
    fetches (volume offset, length) ranges ahead of reading them (a remote disk's parallel requests)."""
    notes = notes if notes is not None else []
    total = sum(count for _, count in runs) * block_size
    budget = total if max_bytes is None else min(total, max_bytes)
    if budget < total:
        notes.append(f"--max-bytes: {budget} of the {total} bytes of free space searched")
    done, hits, started = 0, 0, time.perf_counter()

    def windows():
        """Lists of (volume offset, length) pieces of about WINDOW bytes, in volume order, within the budget."""
        pending, size, left = [], 0, budget
        for start, count in runs:
            offset, length = start * block_size, count * block_size
            while length > 0 and left > 0:
                take = min(length, WINDOW - size, left)
                pending.append((offset, take))
                offset, length, size, left = offset + take, length - take, size + take, left - take
                if size >= WINDOW:
                    yield pending
                    pending, size = [], 0
        if pending:
            yield pending

    for pieces in windows():
        for hit in _window(fh, pieces, regex, names, longest, prefetch):
            hit["block"] = hit["offset"] // block_size
            yield hit
            hits += 1
            if hits >= max_hits:
                notes.append(f"more than {max_hits} hits: the search stopped at offset {hit['offset']}")
                return
        done += sum(n for _, n in pieces)
        if log:
            # "read N of M" is what a GUI job's progress is taken from; the time left is at the speed so far
            rate = done / max(time.perf_counter() - started, 1e-6)
            log(f"  read {done >> 20} of {budget >> 20} MiB of free space ({rate / 2**20:.1f} MiB/s, about "
                f"{_duration((budget - done) / rate)} left)")
    notes.append(f"{total >> 20} MiB of free space in {len(runs)} runs; {done >> 20} MiB searched in "
                 f"{time.perf_counter() - started:.1f} s")


def _duration(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 90:
        return f"{seconds} s"
    if seconds < 5400:
        return f"{round(seconds / 60)} min"
    return f"{seconds // 3600} h {round(seconds % 3600 / 60)} min"


def _window(fh, pieces, regex, names, longest, prefetch):
    if prefetch is not None:
        prefetch(pieces)
    for offset, length in pieces:
        fh.seek(offset)
        data = fh.read(length + longest - 1)        # a little past: a match that crosses into the next piece
        for match in regex.finditer(data):
            if match.start() >= length:
                break                               # starts in the next piece: found there
            name = match.lastgroup
            pattern, encoding = names[name]
            at = offset + match.start()
            before = data[max(0, match.start() - CONTEXT):match.start()]
            after = data[match.end():match.end() + CONTEXT]
            yield {"offset": at, "pattern": pattern, "encoding": encoding,
                   "context": _shown(before, encoding) + "[" + _shown(match.group(), encoding) + "]"
                   + _shown(after, encoding)}
