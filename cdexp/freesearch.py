"""A keyword search of a volume's unallocated space only: the blocks its allocation bitmap marks free, where a
deleted file's contents stay until they are written over. Reading only those is what makes a search of a large
volume affordable over the network: a volume's free space is read once, in windows each fetched in parallel, and a
string that runs from one free block into the next (they are merged into runs) is still found.

ext2, ext3 and ext4: the block bitmap of each block group (extdeleted.Layout reads the group descriptors). A group
whose bitmap was never written (BLOCK_UNINIT) holds no data: its blocks are free but for its own metadata, which
the layout places (bitmaps, inode table) and which is left out; its backup superblock and descriptors, if any, are
searched like free blocks.

NTFS: $Bitmap. exFAT: the allocation bitmap; a volume whose bitmap cannot be read is refused, never "no hits",
and a bitmap that ends too soon says how many clusters are not searched. FAT:
the file allocation table kept current; a cluster whose entry was overwritten with a value no FAT holds is searched
too, as nothing says it is in use, and a note counts them.

Patterns: text, as UTF-8 and as UTF-16LE (Windows' own), with --ignore-case for ASCII letters; or bytes in hex.
Each hit is its volume offset, block, disk offset (where the volume lies in one piece), the pattern and encoding,
and the bytes around it as text.
"""

from __future__ import annotations

import re
import time
import unicodedata

from . import searchcodes, textform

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

    uninit = unknown = 0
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
        per = layout.per_bit                    # blocks a bit stands for (more than one with bigalloc)
        bits = -(-size // per)
        unknown += max(0, size - len(bitmap) * 8 * per)          # a bitmap cut short: taken as in use, and said
        bit = 0
        while bit < bits:
            byte = bitmap[bit >> 3] if bit >> 3 < len(bitmap) else 0xFF
            if bit & 7 == 0 and bit + 8 <= bits and byte in (0x00, 0xFF):
                if byte == 0:
                    add(base + bit * per, min(8 * per, size - bit * per))
                bit += 8
                continue
            if not byte >> (bit & 7) & 1:
                add(base + bit * per, min(per, size - bit * per))
            bit += 1
    if unknown:
        notes.append(f"block bitmaps cut short: {unknown} blocks are not searched, as whether they are free is not known")
    if uninit:
        notes.append(f"{uninit} block groups were never written (BLOCK_UNINIT): free but for their own bitmaps and "
                     f"inode tables, which are not searched")
    return [(start, count) for start, count in runs]


MAX_BITMAP = 1 << 30            # bytes of $Bitmap read when the volume's size is not known (8 Gi clusters)


def _bit_runs(bitmap: bytes, count: int) -> list[tuple[int, int]]:
    """(first, count) of each run of clear bits among the first `count`, lowest bit first, whole bytes at a time."""
    runs: list[list[int]] = []

    def add(first: int, n: int):
        if runs and runs[-1][0] + runs[-1][1] == first:
            runs[-1][1] += n
        else:
            runs.append([first, n])

    count = min(count, len(bitmap) * 8)
    for at in range(-(-count // 8)):
        byte, base = bitmap[at], at * 8
        if byte == 0xFF:
            continue
        if byte == 0 and base + 8 <= count:
            add(base, 8)
            continue
        for bit in range(min(8, count - base)):
            if not byte >> bit & 1:
                add(base + bit, 1)
    return [(first, n) for first, n in runs]


def _short(notes: list, name: str, clusters: int, known: int) -> None:
    """What a bitmap that ends too soon leaves unknown: said with its size, and refused when that is everything."""
    if known <= 0 < clusters:
        raise ValueError(f"{name} cannot be read: what is free is not known")
    if known < clusters:
        notes.append(f"{name} ends before the volume does: its last {clusters - known} of {clusters} clusters are not "
                     f"searched, as whether they are free is not known")


def ntfs_free_runs(volume, notes: list) -> tuple[list[tuple[int, int]], int]:
    """(first cluster, count) of each run of free clusters in NTFS's $Bitmap, and the cluster size. ValueError when
    there is nothing in $Bitmap."""
    fs = volume.fs
    cluster = fs.cluster_size
    total = getattr(volume, "size", None)
    # Only the bytes the volume's clusters need: $Bitmap's own size comes from the image and may be anything.
    want = -(-(total // cluster) // 8) if total else MAX_BITMAP
    bitmap = fs.mft.get("$Bitmap").open().read(min(want, MAX_BITMAP))
    clusters = total // cluster if total else len(bitmap) * 8
    if not total:
        notes.append(f"the volume's size is not known: $Bitmap read to {MAX_BITMAP} bytes at most")
    _short(notes, "$Bitmap", max(clusters, 1), len(bitmap) * 8)
    return _bit_runs(bitmap, clusters), cluster


FILE_SYSTEMS = ("ext", "ntfs", "fat", "exfat")


def _merged(units) -> list[tuple[int, int]]:
    """(first, count) of each run in `units`, numbers in ascending order."""
    runs: list[list[int]] = []
    for unit in units:
        if runs and runs[-1][0] + runs[-1][1] == unit:
            runs[-1][1] += 1
        else:
            runs.append([unit, 1])
    return [(first, count) for first, count in runs]


def free_space(volume, notes: list) -> tuple[list[tuple[int, int]], object]:
    """The volume's free space as sorted (byte offset, length) ranges, and a function giving the number of the block or
    cluster at an offset. ValueError for a file system whose free space is not read here, or one that cannot be."""
    from .replayed import refuse_deleted

    refuse_deleted(volume, "a search of free space")
    fs, kind = volume.fs, volume.fs_type
    if kind == "ext":
        from . import extdeleted

        layout = extdeleted.Layout(fs, notes)
        runs, unit, base, first = ext_free_runs(layout, notes), layout.block_size, 0, 0
    elif kind == "ntfs":
        (runs, unit), base, first = ntfs_free_runs(volume, notes), 0, 0
    elif kind == "exfat":
        if not fs.has_bitmap():
            raise ValueError("this exFAT volume's allocation bitmap cannot be read: what is free is not known")
        unit, base, first = fs.cluster_size, fs.heap, 2
        # the boot sector's cluster count may be anything: no more than the volume holds
        clusters = min(fs.cluster_count, max(0, volume.size - base) // unit)
        _short(notes, "the allocation bitmap", clusters, len(fs._bitmap) * 8)
        runs = [(start + 2, count) for start, count in _bit_runs(fs._bitmap, clusters)]
    elif kind == "fat":
        from . import fatdeleted

        seen = overwritten = 0

        def free():
            nonlocal seen, overwritten
            for cluster, value in fatdeleted._entries(fs):
                seen += 1
                if value == 0:
                    yield cluster
                elif fatdeleted._impossible(fs, value):
                    overwritten += 1
                    yield cluster
        runs = _merged(free())
        unit, base, first = fs.cluster_size, fatdeleted.cluster_offset(fs, 2), 2
        if overwritten:
            notes.append(f"{overwritten} clusters whose FAT entry was overwritten (a value no FAT holds) are taken as free: "
                         f"nothing says they are in use")
        if not seen:
            raise ValueError("this volume's FAT cannot be read: what is free is not known")
        if (missing := fatdeleted.data_clusters(fs) - 2 - seen) > 0:
            notes.append(f"the FAT is shorter than the data area: its last {missing} clusters are not taken as free")
    else:
        raise ValueError(f"free space is read on ext, NTFS, FAT and exFAT volumes; this volume is {kind}")
    size = getattr(volume, "size", None)
    ranges = [(base + (start - first) * unit, count * unit) for start, count in runs]
    if size is not None and ranges and ranges[-1][0] + ranges[-1][1] > size:       # numbers the image gives, not its size
        ranges = [(at, min(length, size - at)) for at, length in ranges if at < size]
        notes.append(f"the file system says it is larger than its volume ({size} bytes): nothing past that is searched")
    return (ranges,
            lambda offset: first + (offset - base) // unit)


def compile_patterns(texts: list[str], hexes: list[str], ignore_case: bool, codecs: list[str] | tuple = ()) -> tuple[re.Pattern, dict, int]:
    """One regex for every pattern (a named group each), {group: (pattern, encoding)}, the longest pattern's length. `codecs`: more character sets to
    look for the texts in (searchcodes.py); one that has not all letters of a text is left out for it."""
    parts, names, longest = [], {}, 1

    def letter(char: str, encode) -> bytes:
        if not char.isascii():
            return b"(?:" + b"|".join(re.escape(encode(form)) for form in textform.forms(char, ignore_case)) + b")"
        raw = re.escape(encode(char))
        if ignore_case and char.isascii() and char.isalpha() and char.lower() != char.upper():
            return b"(?:" + re.escape(encode(char.lower())) + b"|" + re.escape(encode(char.upper())) + b")"
        return raw

    for text in texts:
        if not text or len(text) > MAX_PATTERN:
            raise ValueError("a text pattern must be 1 to 4096 characters")
        composed = unicodedata.normalize("NFC", text)
        for encoding, encode in (("utf-8", lambda c: c.encode("utf-8")), ("utf-16le", lambda c: c.encode("utf-16-le"))):
            name = f"p{len(names)}"
            parts.append(b"(?P<" + name.encode() + b">" + b"".join(letter(c, encode) for c in composed) + b")")
            names[name] = (text, encoding)
            longest = max(longest, sum(len(encode(c)) if c.isascii() else max(len(encode(form)) for form in textform.forms(c, ignore_case)) for c in composed))
        for codec in codecs:
            letters = [searchcodes.written(c, codec, ignore_case) for c in composed]
            if all(letters):
                name = f"p{len(names)}"
                parts.append(b"(?P<" + name.encode() + b">" + b"".join(b"(?:" + b"|".join(map(re.escape, forms)) + b")" for forms in letters) + b")")
                names[name] = (text, codec)
                longest = max(longest, sum(max(map(len, forms)) for forms in letters))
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
    text = raw.decode({"utf-16le": "utf-16-le", "bytes": "utf-8", "regex": "utf-8"}.get(encoding, encoding), "replace")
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

    # Whether the patterns can match within zeros alone (a hex pattern of zero bytes): then every byte is read, the
    # zeros an image never stored included; otherwise those are skipped (_reads)
    zeros_match = regex.search(bytes(longest)) is not None
    skipped: list[int] = []
    for pieces in windows():
        for hit in _window(fh, pieces, regex, names, longest, prefetch, zeros_match, skipped):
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
    if sum(skipped):
        left_out = sum(skipped)
        amount = f"{left_out >> 20} MiB" if left_out >= 1 << 20 else f"{max(1, left_out >> 10)} KiB"
        notes.append(f"{amount} of it not read: the image never stored those blocks, so they are zeros, which no "
                     f"pattern matches")


def _duration(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 90:
        return f"{seconds} s"
    if seconds < 5400:
        return f"{round(seconds / 60)} min"
    return f"{seconds // 3600} h {round(seconds % 3600 / 60)} min"


def _reads(fh, pieces, longest: int, zeros_match: bool, skipped: list) -> list[tuple[int, int, int, int]]:
    """What to read for each piece: (piece offset, piece length, read start, read length). A piece is read whole
    and a little past (a match that crosses into the next piece), as before, unless the image says part of that is
    not stored (sparse.data_ranges: a VHD or VHDX block never written, a hole of a local sparse file), which reads
    as zeros. A match can lie within zeros alone only if `zeros_match`; otherwise every match overlaps a stored
    byte, so only the stored ranges are read, each with longest - 1 and CONTEXT bytes of zeros on both sides: the
    hits and their context are the same as when the whole piece is read. `skipped` gets the bytes not read."""
    from .sparse import data_ranges

    out = []
    for offset, length in pieces:
        span = length + longest - 1                      # what the whole read of this piece covers
        stored = [] if zeros_match else data_ranges(fh, offset, span + CONTEXT)
        if zeros_match or stored == [(offset, span + CONTEXT)]:
            out.append((offset, length, offset, span))
            continue
        pad = longest - 1 + CONTEXT
        reads: list[list[int]] = []
        for at, n in stored:
            first, last = max(offset, at - pad), min(offset + span, at + n + pad)
            if first >= last:
                continue
            if reads and first <= reads[-1][1]:
                reads[-1][1] = max(reads[-1][1], last)
            else:
                reads.append([first, last])
        skipped.append(span - sum(b - a for a, b in reads))
        out += [(offset, length, a, b - a) for a, b in reads]
    return out


def _window(fh, pieces, regex, names, longest, prefetch, zeros_match: bool = True, skipped: list | None = None):
    reads = _reads(fh, pieces, longest, zeros_match, skipped if skipped is not None else [])
    if prefetch is not None:
        prefetch([(at, n) for _, _, at, n in reads])
    for offset, length, at, n in reads:
        fh.seek(at)
        data = fh.read(n)
        for match in regex.finditer(data):
            if at + match.start() >= offset + length:
                break                               # starts in the next piece: found there
            name = match.lastgroup
            pattern, encoding = names[name]
            hit = at + match.start()
            # the context the whole piece's read gives: nothing before the piece's own start
            before = data[max(0, match.start() - CONTEXT, offset - at):match.start()]
            after = data[match.end():match.end() + CONTEXT]
            yield {"offset": hit, "pattern": pattern, "encoding": encoding,
                   "context": _shown(before, encoding) + "[" + _shown(match.group(), encoding) + "]"
                   + _shown(after, encoding)}
