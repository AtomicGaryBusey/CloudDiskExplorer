"""Directory index ($I30) slack: names of deleted, renamed and moved files that the index still holds.

A directory's $INDEX_ALLOCATION:$I30 is a B-tree of 4 KiB INDX blocks, each a run of index entries
whose key is the file's $FILE_NAME attribute (parent reference, four times, sizes, flags, name). When an
entry is removed, NTFS moves the entries after it down over it and lowers the block's used length; the
bytes past the new end keep the old entries until something overwrites them. Whole blocks that the
index's $BITMAP marks free keep all theirs. Those are this module's "slack". Willi Ballenthin's
INDXParse (https://github.com/williballenthin/INDXParse, Apache-2.0) is the established tool for this;
this is our own implementation.

Carving: an entry's 16-byte header can be overwritten while its key survives, so keys are found by
their parent reference, which must name the directory being scanned (its segment; the sequence number
may be older). The rest of the key must hold: namespace 0-3, a name of 1-255 UTF-16 characters with no
control characters, four times between 1980 and 2100, and an allocated size not below the size when
both are set. The file reference comes from the header when the header agrees with the key's length
and the reference is possible (sequence number not 0, segment inside $MFT). The first stale entry past a
block's used length never has one: removing entries moves the 16-byte end-of-block entry down over its
header, and a later removal can do the same to part of the next (on a Windows Server 2019 /Users
block, two end entries 16 bytes apart had overwritten a stale entry's header and half its reference).

Each hit is compared with the file's MFT record now: "deleted" (the record is free, or now holds
another file: "deleted, record reused"), "renamed or moved" (the same file, under another name or in
another directory now), or a copy of an entry the directory still has, possibly with the times it had
before (hidden unless asked for: NTFS leaves many of these when it shifts entries). On a clean Windows
Server 2019 volume, 67,547 entries in index slack were: 56,578 stale copies, 9,896 with times since
changed, 858 earlier entries for names still in use, and 215 shown: 127 deleted or renamed with the file
reference overwritten, 54 deleted (record reused), 9 deleted, 25 renamed or moved. Every long name among
them created while the change journal covers (41) was confirmed deleted or renamed there.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .mftfast import apply_fixups, filetime_ns, split_ref
from .unread import unanswered

# Statuses `index-slack` hides unless asked (--all): copies of what the directory still holds.
UNKNOWN = "not known (the file's record was not read)"      # the disk's source did not answer for it
HIDDEN = {"stale copy", "stale copy (times since changed)", "earlier entry, name still in use"}
_KEY = struct.Struct("<QQQQQQQIIBB")      # $FILE_NAME: parent, B, M, C, A, allocated, size, flags, reparse, len, ns
_EARLIEST = filetime_ns(119_600_064_000_000_000)   # 1980-01-01
_LATEST = filetime_ns(157_469_184_000_000_000)     # 2100-01-01


@dataclass
class Hit:
    directory: int             # segment
    name: str
    ref: tuple[int, int] | None
    parent_seq: int
    times: tuple                # B, M, C, A (ns)
    size: int
    allocated: int
    flags: int
    namespace: int
    vcn: int
    offset: int
    free_block: bool
    status: str = ""
    now: str = ""
    copies: int = 1


def _key(buf: bytes, pos: int, segment: int) -> tuple | None:
    if pos + 0x42 > len(buf):
        return None
    parent, b, m, c, a, allocated, size, flags, _reparse, length, namespace = _KEY.unpack_from(buf, pos)
    if parent & 0xFFFFFFFFFFFF != segment or namespace > 3 or not length or pos + 0x42 + 2 * length > len(buf):
        return None
    times = tuple(filetime_ns(t) for t in (b, m, c, a))
    if any(t is None or not _EARLIEST <= t <= _LATEST for t in times):
        return None
    if allocated and size > allocated:
        return None
    try:
        name = buf[pos + 0x42:pos + 0x42 + 2 * length].decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    if any(ord(ch) < 0x20 for ch in name):
        return None
    return name, parent >> 48, times, size, allocated, flags, namespace, length


def carve(block: bytes, start: int, end: int, segment: int, segments: int = 1 << 48):
    """Yield (offset, key fields, file reference or None) for each entry key in block[start:end]."""
    needle = struct.pack("<Q", segment)[:6]
    pos = block.find(needle, start, end)
    while pos != -1:
        if pos % 8 == 0:
            key = _key(block, pos, segment)
            if key is not None:
                ref = None
                if pos >= 16:
                    file_ref, entry_len, key_len = struct.unpack_from("<QHH", block, pos - 16)
                    candidate = split_ref(file_ref)
                    if (key_len == 0x42 + 2 * key[7] and entry_len >= 16 + key_len and candidate[1]
                            and candidate[0] < segments):
                        ref = candidate
                yield pos, key, ref
        pos = block.find(needle, pos + 1, end)


class Limit:
    """How much of a directory's index a scan reads (`bytes`) and how many hits it keeps; `stopped`: it left some."""

    def __init__(self, bytes: int, hits: int):
        self.bytes, self.hits, self.read, self.stopped = bytes, hits, 0, False


def scan_directory(fs, segment: int, segments: int = 1 << 48, limit: Limit | None = None) -> list[Hit]:
    """The Hits in one directory's $I30 slack (allocated blocks past their used length, and blocks the
    index bitmap marks free), one per distinct entry (`copies` counts repeats).
    With `limit`, only as far as it lets."""
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    record = fs.mft.get(segment)
    try:            # (small directories keep everything in $INDEX_ROOT: no blocks, no slack)
        allocation = record.open("$I30", ATTRIBUTE_TYPE_CODE.INDEX_ALLOCATION).read(-1 if limit is None else limit.bytes + 1)
    except Exception as exc:
        if unanswered(exc) is not None:
            raise
        return []
    if limit is not None:
        limit.stopped = len(allocation) > limit.bytes
        allocation = allocation[:limit.bytes]
        limit.read = len(allocation)
    root = record.open("$I30", ATTRIBUTE_TYPE_CODE.INDEX_ROOT).read(16)
    block_size = struct.unpack_from("<I", root, 8)[0] or 4096
    try:
        bitmap = record.open("$I30", ATTRIBUTE_TYPE_CODE.BITMAP).read(
            -1 if limit is None else limit.bytes // 512 // 8 + 1)       # a bit for a block, of 512 bytes at least
    except Exception as exc:
        if unanswered(exc) is not None:
            raise
        bitmap = b""
    hits: dict[tuple, Hit] = {}
    for number in range(len(allocation) // block_size):
        block = bytearray(allocation[number * block_size:(number + 1) * block_size])
        in_use = number // 8 < len(bitmap) and bitmap[number // 8] >> (number % 8) & 1
        if block[:4] == b"INDX":
            apply_fixups(block)  # a torn block still carves; its sector ends just stay unrepaired
            first, used, allocated = struct.unpack_from("<III", block, 0x18)
            start = 0x18 + (used if in_use else first)
            end = min(0x18 + allocated, block_size)
        elif in_use:
            continue
        else:
            start, end = 0x18, block_size
        for offset, key, ref in carve(bytes(block), start, end, segment, segments):
            name, parent_seq, times, size, alloc, flags, namespace, _ = key
            same = (name, times, size, flags)
            if same in hits:
                hits[same].copies += 1
                if hits[same].ref is None:
                    hits[same].ref = ref
                continue
            if limit is not None and len(hits) >= limit.hits:
                limit.stopped = True
                return list(hits.values())
            hits[same] = Hit(segment, name, ref, parent_seq, times, size, alloc, flags, namespace,
                             number * block_size // fs.cluster_size, offset, not in_use)
    return list(hits.values())


def live_entries(fs, segment: int) -> set[tuple]:
    """For each entry the directory's index has now: (name, $FILE_NAME created) and (file reference, name)."""
    live = set()
    for entry in fs.mft.get(segment).index("$I30").entries():
        if entry.is_end:
            continue
        key = bytes(entry.key)
        if len(key) >= 0x42:
            name = key[0x42:0x42 + 2 * key[0x40]].decode("utf-16-le", "replace")
            live.add((name, filetime_ns(struct.unpack_from("<Q", key, 8)[0])))
            live.add(("name", name.lower()))
            reference = entry.header.FileReference
            live.add(((reference.SegmentNumberLowPart | reference.SegmentNumberHighPart << 32,
                       reference.SequenceNumber), name))
    return live


def classify(fs, hit: Hit, live: set[tuple[str, int]], current_path, records: dict) -> None:
    """Set hit.status and hit.now from the directory's live entries and the file's MFT record."""
    if (hit.name, hit.times[0]) in live:
        hit.status = "stale copy"
        return
    if hit.ref is not None and (hit.ref, hit.name) in live:
        # The same file under the same name, with the times it had before (NTFS refreshes the index
        # entry's times on some changes). Kept apart: earlier $FILE_NAME times can matter in a
        # timestomping case.
        hit.status = "stale copy (times since changed)"
        return
    if hit.ref is None:
        # With no reference, an entry for a name the directory still has may be a stale copy whose times
        # changed since, or a file deleted and made again under that name: it can't be told apart.
        in_use = ("name", hit.name.lower()) in live
        hit.status = "earlier entry, name still in use" if in_use else "deleted or renamed (file reference overwritten)"
        return
    segment, seq = hit.ref
    if segment not in records:
        try:
            mft = fs.mft.get(segment)
            records[segment] = (bool(mft.header.Flags & 1), mft.header.SequenceNumber)
        except Exception as exc:
            records[segment] = (None if unanswered(exc) is not None else False, None)
    in_use, now_seq = records[segment]
    if in_use is None:
        hit.status = UNKNOWN
    elif not in_use:
        hit.status = "deleted"
    elif now_seq != seq:
        hit.status = "deleted, record reused"
    else:
        hit.status = "renamed or moved"
        hit.now = current_path(segment) or ""
