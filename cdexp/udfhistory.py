"""Earlier versions of a UDF volume's directories: files and folders the current tree no longer reaches.

On write-once media (CD-R, DVD±R) and on rewritable discs Windows writes as such (a virtual partition with a VAT, UDF
2.2.10), nothing is overwritten: each change to a directory writes a new File Entry for it, and the Virtual Allocation
Table points the directory's virtual address at the newest one. The older File Entries stay on the disc, with the
directory as it was then: names since renamed or deleted, and the addresses and unique IDs of their own File
Entries, whose data extents still name the clusters the contents were written to.

`scan` reads every block of every physical partition for (Extended) File Entries, checked by their tag checksum and
descriptor CRC (ECMA-167 3/7.2), and groups them by Unique ID (4/14.9.20, 4/14.17.22). Every directory version's file
identifiers give names (child unique ID, parent unique ID); the parent identifier of each version gives the
directory's own parent. An entry the current tree does not reach is listed with the path its latest name gives, its
earlier names, its latest version's times and size, and its data extents: read from there when they are recorded and
no live file's data overlaps them. Deleted identifiers whose address Windows cleared (0, 0, 0) name nothing and are
not used. Nothing here writes.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from .udf import (CHAR_DELETED, CHAR_DIR, CHAR_PARENT, FILE_DIR, FILE_FILE, FILE_SYMLINK, TAG_EFE, TAG_FE,
                  Search, UdfError, _dstring_name, _tag, _timestamp, _unique_id, identifiers)

SCAN_BATCH = 2048      # blocks read at a time (one progress line, one chance to cancel)
LISTED = {FILE_DIR, FILE_FILE, FILE_SYMLINK}     # file types listed; the VAT (248) and stream directories are not


def crc_itu(data: bytes) -> int:
    """CRC-ITU-T (x^16 + x^12 + x^5 + 1, initial 0), as ECMA-167 1/7.2.6 computes descriptor CRCs."""
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def descriptor_ok(raw: bytes) -> bool:
    """The tag checksum and the descriptor CRC both hold (a CRC length of 0 checks nothing more, as the standard
    allows)."""
    if _tag(raw) is None:
        return False
    crc, length = struct.unpack_from("<HH", raw, 8)
    return length == 0 or (16 + length <= len(raw) and crc_itu(raw[16:16 + length]) == crc)


@dataclass
class Version:
    """One File Entry found on the volume."""
    offset: int                 # its byte offset in the volume
    unique_id: int
    is_dir: bool
    size: int
    times: dict
    runs: list                  # (byte offset or None, length) of its data
    embedded: bytes | None
    names: list = field(default_factory=list)    # for a directory: (name, child unique ID or None, deleted)
    parent: int | None = None   # for a directory: its parent identifier's unique ID
    past: int = 0               # bytes of `runs` that its extents do not record: the rest of the block they end in (UdfFS._runs)

    @property
    def past_said(self) -> str:
        return (f"; {self.past:,} more, past the end of its extents, are read from the rest of the block they end in, as Linux does "
                "(it leaves files so that grow inside their last block)") if self.past else ""


@dataclass
class Found:
    unique_id: int
    path: str
    names: list                 # every name seen for it, oldest first
    version: Version            # the one its row describes
    versions: int
    contents: str               # "recorded", or why not
    live_overlap: bool = False
    all_versions: list = field(default_factory=list)    # every File Entry found for it, in the order scanned
    # When it left the tree, from its parent's versions in the order scanned (the MCP server's round r1218: no
    # deletion time per folder): the latest that still names it (a live identifier with its unique ID), and the next,
    # the first that does not. A rename keeps it named; a folder deleted with its parent has no removal of its own.
    last_named: Version | None = None
    removed_by: Version | None = None
    # Without a removal of its own: the nearest folder above it that has one, (path, the version that removed it)
    gone_with: tuple[str, Version] | None = None
    # (old names, new names, the folder's version before, the first with the new name), oldest first
    renames: list = field(default_factory=list)


def _fids(data: bytes):
    """(name, characteristics, ICB (length, block, partition), unique ID) of a directory's identifiers."""
    for _at, characteristics, icb, unique, name, _doubt in identifiers(data, Search(len(data) + 4096)):
        yield _dstring_name(name), characteristics, icb, unique


def _times(fe: bytes) -> dict:
    if _tag(fe) == TAG_EFE:
        return dict(atime=_timestamp(fe[80:92]), mtime=_timestamp(fe[92:104]), btime=_timestamp(fe[104:116]),
                    ctime=_timestamp(fe[116:128]))
    return dict(atime=_timestamp(fe[72:84]), mtime=_timestamp(fe[84:96]), ctime=_timestamp(fe[96:108]))


def _partref(fs) -> int:
    """The partition map File Entries are read through: the virtual one where there is one (VAT discs), else the
    first."""
    return next((i for i, m in enumerate(fs.maps) if m[0] == "virtual"), 0)


def _version(fs, raw: bytes, offset: int, partref: int) -> Version:
    """The File Entry `raw`, at volume byte `offset`: its data, and a directory's names."""
    try:
        runs, embedded = fs._data(raw, partref)
        past = fs._past if embedded is None else 0
    except UdfError:
        runs, embedded, past = [], None, 0
    version = Version(offset=offset, unique_id=_unique_id(raw), is_dir=raw[27] == FILE_DIR,
                      size=struct.unpack_from("<Q", raw, 56)[0], times=_times(raw), runs=runs, embedded=embedded, past=past)
    if version.is_dir:
        try:
            listing = fs._read_recorded(runs, embedded, 4 << 20, "an earlier directory version")
        except UdfError:
            listing = b""
        for name, characteristics, icb, unique in _fids(listing):
            if characteristics & CHAR_PARENT:
                version.parent = unique if icb[0] & 0x3FFFFFFF else None
                continue
            cleared = not icb[0] & 0x3FFFFFFF
            version.names.append((name, None if cleared else unique,
                                  bool(characteristics & CHAR_DELETED), bool(characteristics & CHAR_DIR)))
    return version


def entry_at(fs, offset: int) -> Version:
    """The (Extended) File Entry at volume byte `offset`, as `scan` finds it: what udf-history's `entry_offset`
    names, so a file it recovers is read as an entry (`@at:OFFSET`). ValueError says why none is there."""
    if offset % fs.block:
        raise ValueError(f"{offset} is not a multiple of the volume's block size, {fs.block}: a File Entry starts "
                         f"a block")
    fs.fh.seek(0, 2)
    end = (getattr(fs.fh, "size", None) or fs.fh.tell())
    starts = sorted(fs.partition_starts.values())
    if not starts or offset < starts[0] * fs.block or offset + fs.block > end:
        raise ValueError(f"byte {offset} is outside the volume's partitions")
    fs.fh.seek(offset)
    raw = fs.fh.read(fs.block)
    if _tag(raw) not in (TAG_FE, TAG_EFE):
        raise ValueError(f"no File Entry at byte {offset} (its descriptor tag is not one)")
    if not descriptor_ok(raw):
        raise ValueError(f"the File Entry at byte {offset} fails its tag checksum or descriptor CRC")
    if raw[27] not in LISTED:
        raise ValueError(f"the File Entry at byte {offset} is of file type {raw[27]}: one of the volume's own "
                         f"(the VAT's, a stream directory's), not a file or folder")
    return _version(fs, raw, offset, _partref(fs))


def scan(fs, log=lambda message: None) -> list[Version]:
    """Every File Entry in the volume's physical partitions, in disc order."""
    partref = _partref(fs)
    found: list[Version] = []
    size = getattr(fs.fh, "size", None)
    for number, start in sorted(fs.partition_starts.items()):
        first = start
        fs.fh.seek(0, 2)
        end = (size or fs.fh.tell()) // fs.block
        for batch in range(first, end, SCAN_BATCH):
            count = min(SCAN_BATCH, end - batch)
            fs.fh.seek(batch * fs.block)
            data = fs.fh.read(count * fs.block)
            for i in range(len(data) // fs.block):
                raw = data[i * fs.block:(i + 1) * fs.block]
                if _tag(raw) not in (TAG_FE, TAG_EFE) or raw[27] not in LISTED or not descriptor_ok(raw):
                    continue    # not a file entry, or one of the volume's own (the VAT's, a stream directory's)
                found.append(_version(fs, raw, (batch + i) * fs.block, partref))
            log(f"read {batch + count - first} of {end - first} blocks of partition {number} (phase 1 of 2): "
                f"{len(found)} file entries")
    return found


def live_ids(fs) -> tuple[set[int], list[tuple[int, int]]]:
    """Unique IDs the current tree reaches, and the byte ranges of its files' data."""
    ids, ranges = set(), []
    fe, ref = fs._file_entry(fs.root)
    ids.add(_unique_id(fe) & 0xFFFFFFFF)
    stack = [(fe, ref)]
    seen = set()
    while stack:
        fe, ref = stack.pop()
        runs, embedded = fs._data(fe, ref)
        try:
            listing = fs._read_recorded(runs, embedded, 4 << 20, "a directory")
        except UdfError:
            continue
        for _name, characteristics, icb, _unique in _fids(listing):
            if characteristics & (CHAR_PARENT | CHAR_DELETED) or not icb[0] & 0x3FFFFFFF:
                continue
            try:
                child, child_ref = fs._file_entry(icb)
            except UdfError:
                continue
            ids.add(_unique_id(child) & 0xFFFFFFFF)
            if child[27] == FILE_DIR:
                key = fs._address(icb[2], icb[1])
                if key not in seen:
                    seen.add(key)
                    stack.append((child, child_ref))
            else:
                try:
                    ranges += [(o, n) for o, n in fs._data(child, child_ref)[0] if o is not None]
                except UdfError:
                    pass
    return ids, ranges


def removal(uid: int, named: dict, by_id: dict) -> tuple[Version | None, Version | None]:
    """The parent's latest version (in the order scanned) still naming `uid` with a live identifier, and the next one,
    the first that does not. A deleted identifier that kept its address names it no longer: it is the removal."""
    if uid not in named:
        return None, None
    parent = named[uid][-1][0]
    mine = [v for v in by_id.get(parent, []) if v.is_dir]
    naming = [i for i, v in enumerate(mine) if any(child == uid and not deleted for _, child, deleted, _ in v.names)]
    if not naming:
        return None, None
    last = naming[-1]
    return mine[last], (mine[last + 1] if last + 1 < len(mine) else None)


def folder_removal(uid: int, named: dict, by_id: dict, live: set) -> tuple[int, Version] | None:
    """(unique ID, the version that removed it) of the nearest folder above `uid` with a removal found, for an entry
    its folder's last version still names. None where a folder above is in the current tree (it did not go), names lead
    nowhere, or the removal's time is before the entry was last named."""
    last, _ = removal(uid, named, by_id)
    at, seen = uid, {uid}
    while at in named:
        at = named[at][-1][0]
        if at == 0 or at in live or at in seen:
            return None
        seen.add(at)
        _, removed_by = removal(at, named, by_id)
        if removed_by is not None:
            before, after = last.times.get("mtime") if last else None, removed_by.times.get("mtime")
            return None if before is not None and after is not None and after < before else (at, removed_by)
    return None


def renames(uid: int, listed: list) -> list[tuple[list, list, Version, Version]]:
    """Where a folder's versions (`listed`: (version, {child: its live names}), in the order scanned) give `uid` a name in
    place of another: a name that is only added is a second one (a hard link), and one only taken away is no rename."""
    out, before = [], None
    for version, names in listed:
        now = names.get(uid)
        if not now:
            continue
        if before is not None:
            old, new = [n for n in before[1] if n not in now], [n for n in now if n not in before[1]]
            if old and new:
                out.append((old, new, before[0], version))
        before = version, now
    return out


def live_names(versions: list) -> list[tuple[Version, dict]]:
    """Each directory version with the names its live identifiers give each child."""
    listed = []
    for version in versions:
        if version.is_dir:
            names: dict[int, dict] = {}         # a dict for its names, in order: many of one child cost no search
            for name, child, deleted, _ in version.names:
                if child is not None and not deleted:
                    names.setdefault(child, {})[name] = None
            listed.append((version, names))
    return listed


def history(fs, log=lambda message: None) -> list[Found]:
    """Entries earlier directory versions name that the current tree does not reach, with paths and contents."""
    versions = scan(fs, log)
    live, live_ranges = live_ids(fs)
    by_id: dict[int, list[Version]] = {}
    for version in versions:
        by_id.setdefault(version.unique_id & 0xFFFFFFFF, []).append(version)
    # Names: (parent ID, name) of each child ID, in disc order; a deleted identifier still names its child when its
    # address was kept.
    named: dict[int, list[tuple[int, str]]] = {}
    for version in versions:
        if version.is_dir:
            for name, child, _deleted, _is_dir in version.names:
                if child is not None and (version.unique_id & 0xFFFFFFFF, name) not in named.get(child, []):
                    named.setdefault(child, []).append((version.unique_id & 0xFFFFFFFF, name))

    def path_of(uid: int, depth: int = 0) -> str:
        if uid == 0 or uid not in named or depth > 64:
            return "" if uid == 0 else f"/(unknown folder {uid})"
        parent, name = named[uid][-1]
        return path_of(parent, depth + 1) + "/" + name

    out = []
    listed: dict[int, list] = {}        # a folder's versions with their names, read once for all its children
    for uid in sorted(set(named) | {u for u in by_id if u}):
        if uid in live or uid == 0:
            continue
        mine = by_id.get(uid, [])
        if not mine:
            continue
        # The latest version whose extents are recorded (one written mid-update can name unrecorded space)
        recorded = [v for v in mine if v.is_dir or all(o is not None for o, _ in v.runs)]
        version = (recorded or mine)[-1]
        if version.is_dir:
            contents = "directory"
        elif version.embedded is not None:
            contents = "recorded (in the file entry)"
        elif not version.runs or any(o is None for o, _ in version.runs):
            contents = "not recorded"
            if there := sum(n for o, n in version.runs if o is not None) - version.past:
                contents += (f" in part: {min(there, version.size)} of its {version.size} bytes have a recorded extent "
                             f"(data_map gives their places){version.past_said}")
        else:
            contents = f"recorded{version.past_said}"
        overlap = any(o < lo + ln and lo < o + n for o, n in version.runs if o is not None for lo, ln in live_ranges)
        if overlap:
            contents += "; a live file's data is in the same place: it may have been overwritten"
        last_named, removed_by = removal(uid, named, by_id)
        gone_with = None
        if last_named is not None and removed_by is None and \
                (above := folder_removal(uid, named, by_id, live)) is not None:
            gone_with = path_of(above[0]), above[1]
        changes = []
        if uid in named:
            parent = named[uid][-1][0]
            if parent not in listed:
                listed[parent] = live_names(by_id.get(parent, []))
            changes = renames(uid, listed[parent])
        out.append(Found(uid, path_of(uid) or f"/(unknown {uid})", [n for _, n in named.get(uid, [])], version,
                         len(mine), contents, overlap, list(mine), last_named, removed_by, gone_with, changes))
    return out


def chunks(fs, version: Version, piece: int = 1 << 20):
    """A found file's recorded contents in pieces (embedded, or its extents up to its size)."""
    if version.embedded is not None:
        yield version.embedded[:version.size]
        return
    left = version.size
    for offset, length in version.runs:
        if left <= 0:
            return
        length = min(length, left)
        if offset is None:
            # an extent not recorded: zeros, as UDF reads it, and the rest after it (it ended the version here: the
            # engineering review's D-511)
            for at in range(0, length, piece):
                yield bytes(min(piece, length - at))
            left -= length
            continue
        for at in range(0, length, piece):
            fs.fh.seek(offset + at)
            data = fs.fh.read(min(piece, length - at))
            if not data:
                return
            yield data
        left -= length


def read(fs, version: Version) -> bytes:
    return b"".join(chunks(fs, version))
