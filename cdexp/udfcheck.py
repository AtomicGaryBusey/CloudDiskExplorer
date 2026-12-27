"""check-volume on UDF: the structures ECMA-167 keeps in more than one place, and what the volume says of itself.

Written from ECMA-167 3rd edition (parts 3 and 4) and OSTA UDF 2.60. The anchors and descriptor sequences are read
here from the volume's bytes; the file tree, the space bitmaps and the partition maps come from udf.py's reader.

- the anchor volume descriptor pointers at sector 256, N-256 and N (N the last sector): at least two must be there
  (ECMA-167 3/8.4.2.1), and all of them should name the same main and reserve volume descriptor sequences;
- every descriptor's tag checksum and CRC, in the anchors and both sequences;
- the main volume descriptor sequence against the reserve copy, descriptor by descriptor (their contents, less the
  tag's own location);
- the logical volume integrity descriptor (3/10.10): whether the volume was closed (an open one was not unmounted or
  finalized cleanly), the free space it records against the space bitmap's, the numbers of files and directories
  against the tree's (a note: implementations count differently), and its next unique ID, which must be above every
  file's (4/14.9.24; an ID at or past it means the descriptor is older than the files, or one was changed).
"""

from __future__ import annotations

import struct

from .udf import UdfError, UdfFS, _tag
from .udfhistory import descriptor_ok

TAG_AVDP, TAG_TD, TAG_LVID = 2, 8, 9
MAX_SEQUENCE = 256          # descriptors read in one sequence
MAX_INTEGRITY = 64          # integrity descriptors followed
NAMES = {1: "primary volume descriptor", 2: "anchor", 3: "volume descriptor pointer", 4: "implementation use "
         "volume descriptor", 5: "partition descriptor", 6: "logical volume descriptor", 7: "unallocated space "
         "descriptor", 8: "terminating descriptor", 9: "logical volume integrity descriptor"}


def _read(fh, offset: int, length: int) -> bytes:
    fh.seek(offset)
    return fh.read(length)


def _sequence(fh, block: int, location: int, length: int) -> list[tuple[int, bytes]]:
    """(tag identifier, descriptor block) of each descriptor in a volume descriptor sequence, up to its terminator."""
    out = []
    for i in range(min(length // block, MAX_SEQUENCE)):
        raw = _read(fh, (location + i) * block, block)
        tag = _tag(raw)
        if tag is None:
            break
        out.append((tag, raw))
        if tag == TAG_TD:
            break
    return out


def _body(raw: bytes) -> bytes:
    """A descriptor less its tag (whose location field differs between the copies), as far as its CRC covers."""
    length, = struct.unpack_from("<H", raw, 10)
    return raw[16:16 + length] if length else raw[16:]


def check(fh, size: int, log=lambda message: None) -> tuple[list[dict], dict]:
    findings: list[dict] = []
    coverage: dict = {}

    def finding(kind, severity, detail):
        findings.append({"check": kind, "severity": severity, "detail": detail, "path": None})

    try:
        fs = UdfFS(fh)
    except UdfError as exc:
        raise UdfError(f"not checked: {exc}")
    block = fs.block
    last = size // block - 1
    coverage["block size"] = block
    # Anchors
    anchors = {}
    for name, sector in (("256", 256), ("N-256", last - 256), ("N", last)):
        if sector < 257 and name != "256":
            continue
        raw = _read(fh, sector * block, block)
        if _tag(raw) == TAG_AVDP and struct.unpack_from("<I", raw, 12)[0] == sector:
            if not descriptor_ok(raw):
                finding("anchor", "inconsistent", f"the anchor at sector {sector} ({name}) fails its CRC")
            anchors[name] = raw
    coverage["anchors"] = ", ".join(f"sector {n}" for n in anchors) or "none"
    if len(anchors) < 2:
        missing = [n for n in ("N-256", "N") if n not in anchors]
        finding("anchor", "note", f"only {len(anchors)} anchor volume descriptor pointer(s); ECMA-167 asks for two of "
                                  f"256, N-256 and N (missing at {', '.join(missing)}): an unfinalized disc, or an "
                                  f"image shorter than the volume")
    pointed = {n: struct.unpack_from("<IIII", raw, 16) for n, raw in anchors.items()}
    if len(set(pointed.values())) > 1:
        finding("anchor", "inconsistent", "the anchors name different volume descriptor sequences: "
                + "; ".join(f"{n}: main at {v[1]} ({v[0]} bytes), reserve at {v[3]} ({v[2]} bytes)"
                            for n, v in pointed.items()))
    main_len, main_at, reserve_len, reserve_at = pointed.get("256", next(iter(pointed.values()), (0, 0, 0, 0)))
    # The two sequences
    main = _sequence(fh, block, main_at, main_len)
    reserve = _sequence(fh, block, reserve_at, reserve_len) if reserve_len else []
    for which, sequence, at in (("main", main, main_at), ("reserve", reserve, reserve_at)):
        for i, (tag, raw) in enumerate(sequence):
            if not descriptor_ok(raw):
                finding("descriptor", "inconsistent", f"the {which} sequence's {NAMES.get(tag, f'tag {tag}')} at "
                                                      f"sector {at + i} fails its CRC")
    coverage["volume descriptor sequences"] = f"main {len(main)} descriptors, reserve {len(reserve)}"
    if not reserve:
        finding("descriptor", "note", "no reserve volume descriptor sequence was read")
    else:
        mine = [(tag, _body(raw)) for tag, raw in main if tag != TAG_TD]
        theirs = [(tag, _body(raw)) for tag, raw in reserve if tag != TAG_TD]
        if [t for t, _ in mine] != [t for t, _ in theirs]:
            finding("descriptor", "inconsistent", f"the main and reserve sequences hold different descriptors: "
                                                  f"{[NAMES.get(t, t) for t, _ in mine]} and "
                                                  f"{[NAMES.get(t, t) for t, _ in theirs]}")
        else:
            for (tag, a), (_, b) in zip(mine, theirs):
                if a != b:
                    at = next(i for i in range(min(len(a), len(b))) if a[i] != b[i]) if len(a) == len(b) else None
                    finding("descriptor", "inconsistent",
                            f"the main and reserve copies of the {NAMES.get(tag, f'tag {tag}')} differ"
                            + (f", first at byte {16 + at}" if at is not None else " in length")
                            + ": one was changed after the volume was written")
    # The integrity sequence
    lvd = next((raw for tag, raw in main if tag == 6), None)
    if lvd is None:
        lvd = next((raw for tag, raw in reserve if tag == 6), None)
        finding("integrity", "inconsistent", "no logical volume descriptor in the main sequence"
                + ("" if lvd is None else ": the reserve sequence's is used here"))
    if lvd is None:
        return findings, coverage
    length, location = struct.unpack_from("<II", lvd, 432)
    lvid, followed = None, 0
    while length and followed < MAX_INTEGRITY:
        found_next = False
        for i in range(min(length // block, MAX_INTEGRITY)):
            raw = _read(fh, (location + i) * block, block)
            tag = _tag(raw)
            if tag == TAG_LVID:
                if not descriptor_ok(raw):
                    finding("integrity", "inconsistent", f"the integrity descriptor at sector {location + i} fails "
                                                         f"its CRC")
                lvid = raw
                followed += 1
                next_len, next_at = struct.unpack_from("<II", raw, 32)
                if next_len:
                    length, location, found_next = next_len, next_at, True
                    break
            elif tag == TAG_TD or tag is None:
                break
        if not found_next:
            break
    if lvid is None:
        finding("integrity", "inconsistent", "no logical volume integrity descriptor where the volume names it")
        return findings, coverage
    kind, = struct.unpack_from("<I", lvid, 28)
    coverage["integrity"] = {0: "open", 1: "closed"}.get(kind, f"type {kind}")
    if kind == 0 and not any(m[0] == "virtual" for m in fs.maps):
        finding("integrity", "note", "the logical volume integrity descriptor is open: the volume was not closed "
                                     "(unmounted or finalized) after it was last written, so its counts are not "
                                     "current")
    next_id, = struct.unpack_from("<Q", lvid, 40)
    partitions, impl_len = struct.unpack_from("<II", lvid, 72)
    if partitions > 64 or 80 + 8 * partitions + impl_len > len(lvid):
        finding("integrity", "inconsistent", f"the integrity descriptor names {partitions} partitions")
        return findings, coverage
    free_table = struct.unpack_from(f"<{partitions}I", lvid, 80)
    impl = lvid[80 + 8 * partitions:80 + 8 * partitions + impl_len]
    log("check-volume: reading the file tree")
    entries = [e for e in fs.entries() if not e.deleted]
    for problem in fs.problems:                                  # what of it is damaged, or was not listed
        finding("file tree", "note", problem)
    files = sum(1 for e in entries if e.kind != "dir")
    dirs = sum(1 for e in entries if e.kind == "dir") + 1        # the root
    coverage["files and directories in the tree"] = f"{files} and {dirs}"
    if len(impl) >= 40 and kind == 1:
        said_files, said_dirs = struct.unpack_from("<II", impl, 32)
        coverage["the integrity descriptor's counts"] = f"{said_files} and {said_dirs}"
        if (said_files, said_dirs) != (files, dirs):
            finding("integrity", "note", f"the integrity descriptor counts {said_files} files and {said_dirs} "
                                         f"directories; the tree has {files} and {dirs} (implementations count named "
                                         f"streams and the root differently)")
    # the files' own unique IDs, not their places in the listing (ref): those were compared with a counter of IDs, so
    # the check almost never fired (the engineering review's D-511)
    used = max((e.unique_id for e in entries if e.unique_id is not None), default=0)
    coverage["next unique ID"] = next_id
    if kind == 1 and used >= next_id:
        finding("integrity", "inconsistent", f"a file's unique ID ({used}) is at or past the integrity descriptor's "
                                             f"next unique ID ({next_id}): the descriptor is older than the files, or "
                                             f"one of them was changed")
    for i, m in enumerate(fs.maps):
        if i >= partitions or m[0] != "type1":
            continue
        bitmap = fs._bitmap(m[1])
        if isinstance(bitmap, str):
            continue
        length = fs.partition_lengths.get(m[1], len(bitmap) * 8)
        free = sum(bin(b).count("1") for b in bitmap[:length // 8]) + (
            bin(bitmap[length // 8] & ((1 << (length % 8)) - 1)).count("1") if length % 8 and length // 8 < len(bitmap)
            else 0)
        coverage[f"partition {m[1]} free blocks"] = free
        said = free_table[i]
        if said != 0xFFFFFFFF and said != free and kind == 1:
            finding("integrity", "inconsistent", f"the closed integrity descriptor says partition {m[1]} has {said} "
                                                 f"free blocks; its space bitmap has {free}")
    return findings, coverage
