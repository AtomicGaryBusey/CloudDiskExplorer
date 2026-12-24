"""$Extend/$Reparse and $Extend/$ObjId against the files that claim them (`cdexp check-volume`).

NTFS keeps two volume-wide indexes in step with the MFT:

- `$Extend/$Reparse:$R`: one entry per reparse point, keyed by (reparse tag, file reference), so
  Windows can find every junction, symlink, WOF-compressed or cloud file without scanning the MFT.
- `$Extend/$ObjId:$O`: one entry per object ID, keyed by the 16-byte ID, holding the file reference
  and the birth volume, birth object and domain IDs (distributed link tracking).

NTFS adds and removes the entry in the same transaction as the file's $REPARSE_POINT or $OBJECT_ID
attribute, so on a healthy volume they agree. A tool that writes the MFT directly (to plant a junction,
change where a link points, or remove a file) updates one side only, as does corruption. Reported:

- an index entry whose file record is free, or now holds another file (sequence number changed);
- an index entry whose file has no such attribute, or another tag or object ID;
- a file with a reparse point or object ID that its index doesn't list.

On four Windows Server volumes (2016, 2019, 2022 OS and a 2022 data volume), all 0.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .mftfast import Corrupt, parse_mft, split_ref

REPARSE_ATTRIBUTE = 0x400          # FILE_ATTRIBUTE_REPARSE_POINT in $STANDARD_INFORMATION
TAGS = {0xA0000003: "MOUNT_POINT (junction)", 0xA000000C: "SYMLINK", 0x80000017: "WOF",
        0x80000013: "DEDUP", 0x9000001A: "CLOUD", 0x8000001B: "APPEXECLINK", 0x80000023: "AF_UNIX",
        0xA000001D: "LX_SYMLINK", 0x80000025: "LX_FIFO", 0x80000024: "LX_CHR", 0x80000026: "LX_BLK",
        0x80000014: "NFS", 0x8000000A: "DFS", 0x80000012: "DFSR", 0xA0000019: "GLOBAL_REPARSE",
        0x9000101A: "CLOUD_1", 0x80000021: "ONEDRIVE", 0x0000001F: "WCI", 0x90001018: "WCI_1"}


def tag_name(tag: int) -> str:
    return f"0x{tag:08X}" + (f" ({TAGS[tag]})" if tag in TAGS else "")


@dataclass
class Finding:
    check: str          # "reparse" or "objid"
    ref: int
    path: str
    detail: str


def _entries(fs, path: str, name: str):
    try:
        index = fs.mft.get(path).index(name)
    except Exception:
        return None
    return [entry for entry in index.entries() if not entry.is_end]


def _nonresident_tag(fs, segment: int) -> int | None:
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    try:
        head = fs.mft.get(segment).open("", ATTRIBUTE_TYPE_CODE.REPARSE_POINT).read(4)
        return struct.unpack("<I", head)[0] if len(head) == 4 else None
    except Exception:
        return None


def check(volume, paths: dict[int, str], log) -> tuple[dict, list[Finding]]:
    fs = volume.fs
    log("parsing $MFT for reparse points and object IDs")
    corrupt = Corrupt()
    records = parse_mft(fs.mft.get(0).open(), fs._record_size, corrupt=corrupt)
    damaged = set(corrupt)          # what an index says of these cannot be compared: no sign of a change outside NTFS
    where = lambda segment: paths.get(segment, f"@{segment}")  # noqa: E731
    findings: list[Finding] = []
    coverage: dict = {}
    if damaged:
        coverage["damaged"] = f"{len(damaged)} MFT record(s) are damaged: what the indexes say of them is not compared"

    def state(segment: int, seq: int):
        record = records.get(segment)
        if record is None and segment in corrupt.blank:
            return None, "holds no record"
        if record is None or not record.in_use:
            return None, "is free"
        if record.sequence != seq:
            return None, f"now holds another file (sequence {record.sequence}, the entry says {seq})"
        return record, ""

    # -- $Reparse ---------------------------------------------------------------------------------
    claimed: dict[int, int] = {}
    # Every record's tag, the system records' (below 24) too: they were left out here but not when the index was
    # compared, so an index entry for one was "changed outside NTFS" whatever the record held (the engineering
    # review's D-516). Only the check that a tag is indexed still skips them
    for segment, record in records.items():
        if not record.in_use:
            continue
        tag = record.reparse_tag
        if tag is None and record.attributes is not None and record.attributes & REPARSE_ATTRIBUTE:
            tag = _nonresident_tag(fs, segment)
        if tag:  # 0: an Interix symlink, which is a system file, not a reparse point
            claimed[segment] = tag
    entries = _entries(fs, "$Extend/$Reparse", "$R")
    if entries is None:
        coverage["reparse"] = "no $Extend/$Reparse index"
    else:
        indexed: set[tuple[int, int]] = set()
        for entry in entries:
            key = bytes(entry.key)
            if len(key) < 12:
                continue
            tag = struct.unpack_from("<I", key)[0]
            segment, seq = split_ref(struct.unpack_from("<Q", key, 4)[0])
            indexed.add((segment, tag))
            if segment in damaged:
                continue
            record, why = state(segment, seq)
            if record is None:
                findings.append(Finding("reparse", segment, where(segment),
                                        f"$Extend/$Reparse lists a reparse point {tag_name(tag)} for file "
                                        f"{segment}-{seq}, but that MFT record {why}: the file was removed "
                                        f"without NTFS (a direct MFT write), or the index is damaged"))
            elif claimed.get(segment) != tag:
                has = tag_name(claimed[segment]) if segment in claimed else "no reparse point"
                findings.append(Finding("reparse", segment, where(segment),
                                        f"$Extend/$Reparse lists reparse point {tag_name(tag)}, but the file "
                                        f"has {has}: its reparse point was changed outside NTFS"))
        for segment, tag in claimed.items():
            if segment >= 24 and (segment, tag) not in indexed:
                findings.append(Finding("reparse", segment, where(segment),
                                        f"the file has reparse point {tag_name(tag)}, which $Extend/$Reparse "
                                        f"doesn't list: it was added outside NTFS (a direct MFT write), so "
                                        f"Windows tools that enumerate reparse points won't see it"))
        coverage["reparse"] = f"{len(entries)} index entries, {len(claimed)} files with reparse points"

    # -- $ObjId -----------------------------------------------------------------------------------
    owned: dict[int, bytes] = {segment: record.object_id[:16] for segment, record in records.items()
                               if record.in_use and record.object_id}
    entries = _entries(fs, "$Extend/$ObjId", "$O")
    if entries is None:
        coverage["objid"] = "no $Extend/$ObjId index"
    else:
        indexed_ids: dict[bytes, int] = {}
        for entry in entries:
            key, data = bytes(entry.key)[:16], bytes(entry.data)
            if len(key) < 16 or len(data) < 8:
                continue
            segment, seq = split_ref(struct.unpack_from("<Q", data)[0])
            indexed_ids[key] = segment
            if segment in damaged:
                continue
            record, why = state(segment, seq)
            if record is None:
                findings.append(Finding("objid", segment, where(segment),
                                        f"$Extend/$ObjId lists object ID {key.hex()} for file {segment}-{seq}, "
                                        f"but that MFT record {why}: the file was removed without NTFS, or "
                                        f"the index is damaged"))
            elif owned.get(segment) != key:
                has = owned[segment].hex() if segment in owned else "none"
                findings.append(Finding("objid", segment, where(segment),
                                        f"$Extend/$ObjId lists object ID {key.hex()} for this file, but its "
                                        f"$OBJECT_ID is {has}: changed outside NTFS"))
        for segment, object_id in owned.items():
            if indexed_ids.get(object_id) != segment:
                findings.append(Finding("objid", segment, where(segment),
                                        f"the file has object ID {object_id.hex()}, which $Extend/$ObjId "
                                        f"doesn't list for it: set outside NTFS (FSCTL_SET_OBJECT_ID updates "
                                        f"both), so link tracking can't find the file by it"))
        coverage["objid"] = f"{len(entries)} index entries, {len(owned)} files with object IDs"
    return coverage, findings
