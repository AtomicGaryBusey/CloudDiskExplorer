"""Minimal, fast NTFS MFT record parser for building the file index.

dissect.ntfs parses every attribute of every record with a generic struct engine, which costs
about 400 µs per record (60 s for a typical Windows OS volume). Indexing only needs three
attributes, so this parser extracts just those with `struct`:

- $STANDARD_INFORMATION (0x10): the four timestamps
- $FILE_NAME (0x30): name, parent reference, and the $FILE_NAME timestamps
- unnamed $DATA (0x80): the file size

Attributes stored in extension records (files with an $ATTRIBUTE_LIST) are attributed to their
base record, but only when the base is in use, has the sequence number the extension's base
reference names, and lists the extension in its $ATTRIBUTE_LIST (when that list is resident): a
stale or forged extension record must not give another file an extra name. File contents are
still read through dissect.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from . import damaged
from .names import escape_lone_surrogates
from .ntfsmeta import parse_eas
from .unread import damage

STANDARD_INFORMATION = 0x10
ATTRIBUTE_LIST = 0x20
FILE_NAME = 0x30
OBJECT_ID = 0x40
DATA = 0x80
REPARSE_POINT = 0xC0
EA_INFORMATION = 0xD0
EA = 0xE0
LOGGED_UTILITY_STREAM = 0x100
END = 0xFFFFFFFF

# Reparse tags (winnt.h). Symlinks and junctions carry a target; the others change how the file's
# data must be read (WOF compression, deduplication, cloud placeholders) or are special entries.
IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003   # junction / volume mount point
IO_REPARSE_TAG_SYMLINK = 0xA000000C
IO_REPARSE_TAG_WOF = 0x80000017           # Windows Overlay Filter (compact /exe:...)
IO_REPARSE_TAG_DEDUP = 0x80000013
IO_REPARSE_TAG_APPEXECLINK = 0x8000001B
IO_REPARSE_TAG_LX_SYMLINK = 0xA000001D    # WSL symlink
REPARSE_NAMES = {
    0xA0000003: "junction", 0xA000000C: "symlink", 0x80000017: "wof", 0x80000013: "dedup",
    0x8000001B: "appexeclink", 0xA000001D: "wsl-symlink", 0x80000023: "af_unix", 0x8000000A: "dfs",
    0x80000012: "dfsr", 0x9000001A: "cloud", 0x9000101A: "cloud", 0x9000201A: "cloud", 0x9000301A: "cloud",
    0x80000014: "nfs", 0x80000019: "globalreparse", 0xA0000027: "wci-link", 0x90001018: "wci",
}

# $STANDARD_INFORMATION file attribute flags that change how contents must be interpreted.
ATTR_READONLY, ATTR_HIDDEN, ATTR_SYSTEM = 0x1, 0x2, 0x4
ATTR_SPARSE, ATTR_REPARSE, ATTR_COMPRESSED, ATTR_OFFLINE, ATTR_ENCRYPTED = 0x200, 0x400, 0x800, 0x1000, 0x4000
INTERIX_SYMLINK = b"IntxLNK\x01"

FILE_NAME_DOS = 2
FILETIME_EPOCH = 116444736000000000  # 1601-01-01 to 1970-01-01, in 100 ns units

_HEADER = struct.Struct("<4sHHQHHHHIIQH")  # through next_attr_id
_ATTR = struct.Struct("<IIBBHHH")
_RESIDENT = struct.Struct("<IH")
_NONRES_SIZES = struct.Struct("<QQQ")     # allocated, data (real), initialized
_SI_TIMES = struct.Struct("<QQQQ")
_FN = struct.Struct("<QQQQQQQIIBB")


def filetime_ns(value: int) -> int | None:
    if value == 0:
        return None
    return (value - FILETIME_EPOCH) * 100


def decode_runs(raw: bytes, offset: int, end: int):
    """Yield (lcn, count) from NTFS mapping pairs; lcn None for a sparse run."""
    lcn = 0
    while offset < end:
        header = raw[offset]
        if header == 0:
            return
        length_size, offset_size = header & 0x0F, header >> 4
        offset += 1
        if not length_size or offset + length_size + offset_size > end:
            return
        count = int.from_bytes(raw[offset:offset + length_size], "little")
        offset += length_size
        if offset_size:
            lcn += int.from_bytes(raw[offset:offset + offset_size], "little", signed=True)
            offset += offset_size
            yield lcn, count
        else:
            yield None, count


def split_ref(ref: int) -> tuple[int, int]:
    """(segment number, sequence number) of a 64-bit file reference."""
    return ref & 0xFFFFFFFFFFFF, ref >> 48


@dataclass
class FileName:
    parent: int
    parent_seq: int
    name: str
    namespace: int
    btime: int | None
    mtime: int | None
    ctime: int | None = None  # $FILE_NAME "MFT entry changed"
    atime: int | None = None


@dataclass
class Record:
    segment: int
    sequence: int = 0
    in_use: bool = False
    is_dir: bool = False
    base: int = 0
    base_seq: int = 0                 # sequence number in the base reference of an extension record
    unmerged: str | None = None       # an extension record that did not merge into the base it names: why
    # Segments named by a resident $ATTRIBUTE_LIST; None when there is none (attr_list False) or it is
    # non-resident (attr_list True), and can't be read here.
    attr_list: bool = False
    attr_list_segments: set[int] | None = None
    si: tuple | None = None          # (btime, mtime, ctime, atime) in ns
    size: int | None = None
    names: list[FileName] = field(default_factory=list)
    streams: dict[str, int] = field(default_factory=dict)   # named $DATA streams (ADS) -> size
    attributes: int | None = None     # $STANDARD_INFORMATION file attributes
    reparse_tag: int | None = None
    link: str | None = None           # symlink / junction target (print name), or Interix symlink target
    reparse_nonresident: bool = False  # $REPARSE_POINT is not resident (Data Deduplication's): read it later
    dedup_recalled: bool = False      # deduplicated and written to since: the chunk store has the earlier contents
    # Metadata that the native NT API can set and Explorer never shows (see docs/forensics/ntfs-edge-cases.md):
    security_id: int | None = None    # $STANDARD_INFORMATION SecurityId: the owner and ACL in $Secure
    object_id: bytes | None = None    # $OBJECT_ID (FSCTL_SET_OBJECT_ID, link tracking): 16-64 bytes
    ea_size: int | None = None        # $EA size (NtSetEaFile, NtCreateFile EaBuffer)
    ea_count: int | None = None       # EAs with FILE_NEED_EA set, from $EA_INFORMATION
    ea_names: list[str] | None = None  # names, when $EA is resident (it nearly always is)
    txf: bool = False                 # a $TXF_DATA logged utility stream (Transactional NTFS)
    # not in use: (stream, None for an attribute that is no $DATA; its mapping pairs) of what lay in clusters, or NOT_KEPT
    claims: list[tuple[str | None, bytes | None]] = field(default_factory=list)
    damaged: str | None = None        # why its attributes stop short of their end marker; what came before is kept

    def ntfs_extra(self) -> dict:
        """The index's `ntfs` column: what is present, so it can be listed and searched."""
        extra = {}
        if self.damaged:
            extra["recovery_note"] = f"its MFT record {self.segment} is damaged: {self.damaged}"
        if self.unmerged:
            extra["unmerged_extension"] = self.unmerged
        short = [n.name for n in self.names if n.namespace == FILE_NAME_DOS]
        if short:
            extra["short"] = short[0]
        if self.security_id is not None:
            extra["sec"] = self.security_id
        if self.object_id:
            extra["object_id"] = self.object_id[:16].hex()
        if self.ea_size is not None:
            extra["ea"] = self.ea_size
            if self.ea_names is not None:
                extra["ea_names"] = self.ea_names[:32]
        if self.txf:
            extra["txf"] = True
        if self.dedup_recalled:
            extra["dedup_recalled"] = True
        if self.is_dir and self.size is not None:
            # An unnamed $DATA attribute on a directory: NTFS never creates one, Windows never shows it,
            # and chkdsk accepts it, so it hides data (Cheong Kai Wee, 2006). Its size; 0 if empty.
            extra["dir_data"] = self.size
        # The 8.3 name's $FILE_NAME copy, when its times differ from the long name's. Windows doesn't
        # always update both (0.5-3.6% of records on clean Windows Server volumes), so this is context.
        dos = [n for n in self.names if n.namespace == FILE_NAME_DOS]
        long = [n for n in self.names if n.namespace != FILE_NAME_DOS]
        if dos and long:
            times = lambda n: [n.btime, n.mtime, n.ctime, n.atime]  # noqa: E731
            same_parent = [n for n in long if (n.parent, n.parent_seq) == (dos[0].parent, dos[0].parent_seq)]
            if same_parent and times(same_parent[0]) != times(dos[0]):
                extra["fn_dos"] = times(dos[0])
        return extra


def parse_reparse(value: bytes) -> tuple[int, str | None]:
    """(reparse tag, link target) from a $REPARSE_POINT value. Bounds are checked; bad data gives None."""
    tag, data_length = struct.unpack_from("<IH", value, 0)
    data = value[8 : 8 + data_length]
    if tag in (IO_REPARSE_TAG_SYMLINK, IO_REPARSE_TAG_MOUNT_POINT) and len(data) >= 8:
        sub_off, sub_len, print_off, print_len = struct.unpack_from("<HHHH", data, 0)
        base = 12 if tag == IO_REPARSE_TAG_SYMLINK else 8   # symlinks have an extra Flags field
        buffer = data[base:]
        name = buffer[print_off : print_off + print_len] or buffer[sub_off : sub_off + sub_len]
        if len(name) % 2 == 0 and name:
            target = name.decode("utf-16-le", "replace")
            if not buffer[print_off : print_off + print_len] and target.startswith("\\??\\"):
                target = target[4:]  # the substitute name is an NT path: \??\C:\...
            return tag, target
    if tag == IO_REPARSE_TAG_LX_SYMLINK and len(data) >= 4:
        return tag, data[4:].decode("utf-8", "replace")  # version (4 bytes), then the UTF-8 target
    return tag, None


def apply_fixups(buf: bytearray, sector: int = 512) -> bool:
    """Apply the update sequence array in place. Returns False if the record is torn."""
    usa_offset, usa_count = struct.unpack_from("<HH", buf, 4)
    if usa_count == 0 or usa_offset + usa_count * 2 > len(buf):
        return False
    usn = buf[usa_offset : usa_offset + 2]
    for i in range(1, usa_count):
        end = i * sector
        if end > len(buf):
            break
        if buf[end - 2 : end] != usn:
            return False
        buf[end - 2 : end] = buf[usa_offset + 2 * i : usa_offset + 2 * i + 2]
    return True


class DamagedRecord(ValueError):
    """A record signed FILE that cannot be read: its update sequence does not match (torn, or changed)."""


class Corrupt(list):
    """parse_mft's `corrupt` for the index, which lists what is left around damage: the damaged segments, and
    `blank`, those where no record begins at all, with whether anything is there (True) or only zeros; `unread`, those
    a part of which cannot be read. Without it a part of $MFT that cannot be read is an error, as it was."""

    def __init__(self):
        super().__init__()
        self.blank: dict[int, bool] = {}
        self.unread: set[int] = set()
        self.budget = damaged.Budget(damaged.MAX_TABLE)     # `spent`: some of `unread` were not looked at


def sound_sectors(raw: bytes) -> int:
    """How many of a record's sectors, from its first, end in its update sequence number: those are its own."""
    usa_offset, usa_count = struct.unpack_from("<HH", raw, 4)
    if usa_count < 2 or usa_offset + usa_count * 2 > min(len(raw), 510):
        return 0
    usn, sound = raw[usa_offset : usa_offset + 2], 0
    while sound + 1 < usa_count and raw[(sound + 1) * 512 - 2 : (sound + 1) * 512] == usn:
        sound += 1
    return sound


def cut_record(raw: bytes, whole: int) -> tuple[bytes, bool]:
    """A record of which only the first `whole` bytes are sound (sound_sectors), fixed up, that ends after the last
    attribute that lies wholly in them; and whether that is its own end."""
    buf = bytearray(raw)
    apply_fixups(buf)               # (as far as they match)
    offset, = struct.unpack_from("<H", buf, 20)
    ended = False
    while offset + 16 <= whole:
        attr_type, length, non_resident, *_ = _ATTR.unpack_from(buf, offset)
        if attr_type == END:
            ended = True
            break
        if length < (64 if non_resident else 24) or offset + length > whole:
            break
        offset += length
    offset = min(offset, len(buf) - 8)
    return bytes(buf[:offset]) + struct.pack("<I", END) + bytes(len(buf) - offset - 4), ended


def parse_record(segment: int, raw: bytes, readable: int | None = None, runs: list | None = None) -> Record | None:
    """Parse one MFT record. Returns None for a segment that holds no record (no FILE signature). Raises
    DamagedRecord for one torn in its first sector. One torn after that keeps what lies wholly in the sectors before
    (`readable`: its bytes before one that cannot be read), and a record whose attributes stop short of their end marker is returned with what was
    read before the damage and `damaged` saying where. parse_mft counts both, so a damaged record is never dropped
    silently (found by the black-box tests: tests/blackbox, finding 6). `runs`, for a caller that wants to know where the
    main data lies: each non-resident unnamed $DATA attribute is added to it as (lowest VCN, highest VCN, its flags, its
    allocated size, the bytes of its mapping pairs)."""
    if raw[:4] != b"FILE" or len(raw) < 64:
        return None
    buf = bytearray(raw)
    torn = None
    if not apply_fixups(buf) or readable is not None:
        whole = min(sound_sectors(raw) * 512, len(raw) if readable is None else readable)
        if whole < 512:
            raise DamagedRecord("its update sequence does not match (a torn or changed record)")
        torn = (f"its update sequence does not match from byte {whole} on (torn or changed)" if readable is None else
                f"it cannot be read from byte {readable} on") + ": what lies before that is listed, the rest not known"
    (_, _, _, _, sequence, _links, first_attr, flags, used, _alloc, base_ref, _) = _HEADER.unpack_from(buf, 0)
    record = Record(segment, sequence, bool(flags & 1), bool(flags & 2), *split_ref(base_ref))
    interix = None

    offset = first_attr
    limit = min(used, len(buf) if torn is None else whole)
    ended = False
    while offset + 16 <= limit:
        attr_type, length, non_resident, name_length, name_offset, _flags, _id = _ATTR.unpack_from(buf, offset)
        if attr_type == END:
            ended = True
            break
        if length < 16 or offset + length > limit:
            record.damaged = f"the attribute at byte {offset} has length {length}, past the record's {limit} bytes"
            break
        if length < (64 if non_resident else 24):
            # shorter than its own header: its fields at +16 and +40 were read from the next attribute's bytes (the
            # engineering review's D-515)
            record.damaged = (f"the attribute at byte {offset} has length {length}, shorter than a "
                              f"{'non-resident' if non_resident else 'resident'} attribute's header")
            break
        if non_resident and not record.in_use:      # the clusters a deleted file says were its own (index._mark_claims)
            pairs = bytes(buf[offset + struct.unpack_from("<H", buf, offset + 32)[0] : offset + length])
            stream = bytes(buf[offset + name_offset : offset + name_offset + name_length * 2])
            record.claims.append((escape_lone_surrogates(stream.decode("utf-16-le", "surrogatepass"))
                                  if attr_type == DATA else None, pairs))
        if attr_type == DATA and name_length:
            start = offset + name_offset
            # Lone surrogates are escaped like file names, so the name can be stored, shown and used in
            # export paths; files.py unescapes it to open the stream.
            stream = escape_lone_surrogates(bytes(buf[start : start + name_length * 2]).decode("utf-16-le",
                                                                                                "surrogatepass"))
            if not non_resident:
                record.streams[stream] = _RESIDENT.unpack_from(buf, offset + 16)[0]
            elif struct.unpack_from("<Q", buf, offset + 16)[0] == 0:
                record.streams[stream] = _NONRES_SIZES.unpack_from(buf, offset + 40)[1]
            offset += length
            continue
        if attr_type == ATTRIBUTE_LIST:
            record.attr_list = True
        if not non_resident:
            value_length, value_offset = _RESIDENT.unpack_from(buf, offset + 16)
            value = offset + value_offset
            if value + value_length > offset + length:
                offset += length
                continue
            if attr_type == STANDARD_INFORMATION and value_length >= 32:
                record.si = tuple(filetime_ns(t) for t in _SI_TIMES.unpack_from(buf, value))
                if value_length >= 36:
                    record.attributes = struct.unpack_from("<I", buf, value + 32)[0]
                if value_length >= 56:  # NTFS 3.x: owner ID at 0x30, security ID at 0x34
                    record.security_id = struct.unpack_from("<I", buf, value + 0x34)[0]
            elif attr_type == ATTRIBUTE_LIST:
                record.attr_list_segments = _attribute_list_segments(bytes(buf[value : value + value_length]))
            elif attr_type == OBJECT_ID and value_length >= 16:
                record.object_id = bytes(buf[value : value + min(value_length, 64)])
            elif attr_type == EA:
                record.ea_size = value_length
                record.ea_names = [ea["name"] for ea in parse_eas(bytes(buf[value : value + value_length]))[0]]
            elif attr_type == EA_INFORMATION and value_length >= 8:
                record.ea_count = struct.unpack_from("<H", buf, value + 2)[0]
            elif attr_type == REPARSE_POINT and value_length >= 8:
                record.reparse_tag, record.link = parse_reparse(bytes(buf[value : value + value_length]))
            elif attr_type == FILE_NAME and value_length >= 66:
                parent, fn_b, fn_m, _c, _a, _al, _real, _fl, _rp, nlen, namespace = _FN.unpack_from(buf, value)
                name = bytes(buf[value + 66 : value + 66 + nlen * 2]).decode("utf-16-le", "surrogatepass")
                parent_seg, parent_seq = split_ref(parent)
                record.names.append(FileName(parent_seg, parent_seq, name, namespace,
                                             filetime_ns(fn_b), filetime_ns(fn_m), filetime_ns(_c), filetime_ns(_a)))
            elif attr_type == DATA and name_length == 0:
                record.size = value_length
                head = bytes(buf[value : value + value_length])
                if head.startswith(INTERIX_SYMLINK):
                    interix = head
        elif attr_type == DATA and name_length == 0:
            lowest_vcn = struct.unpack_from("<Q", buf, offset + 16)[0]
            if runs is not None:
                highest_vcn, pairs = struct.unpack_from("<QH", buf, offset + 24)
                runs.append((lowest_vcn, highest_vcn, _flags, struct.unpack_from("<Q", buf, offset + 40)[0],
                             bytes(buf[offset + pairs : offset + length])))
            if lowest_vcn == 0:
                _allocated, real, _initialized = _NONRES_SIZES.unpack_from(buf, offset + 40)
                record.size = real
        elif attr_type == REPARSE_POINT and struct.unpack_from("<Q", buf, offset + 16)[0] == 0:
            record.reparse_nonresident = True
        elif attr_type == EA and struct.unpack_from("<Q", buf, offset + 16)[0] == 0:
            record.ea_size = _NONRES_SIZES.unpack_from(buf, offset + 40)[1]
        if attr_type == LOGGED_UTILITY_STREAM and name_length:
            start = offset + name_offset
            if bytes(buf[start : start + name_length * 2]).decode("utf-16-le", "replace") == "$TXF_DATA":
                record.txf = True
        offset += length
    if not ended and record.damaged is None:
        # The end marker is 4 bytes: it can sit in the last 8 bytes the loop does not read a header from
        if not (offset + 4 <= len(buf) and struct.unpack_from("<I", buf, offset)[0] == END):
            record.damaged = f"no attribute end marker at byte {offset}"
    if torn is not None:
        record.damaged = torn
    if interix is not None and record.link is None and (record.attributes or 0) & ATTR_SYSTEM:
        # Interix/SFU symlink (also written by ntfs-3g): a *system* file holding the target. Without the
        # SYSTEM attribute it is ordinary data that any user can write, and must stay a file.
        record.link = interix[8:].decode("utf-16-le", "replace").rstrip("\x00")
        record.reparse_tag = record.reparse_tag or 0
    return record


def _attribute_list_segments(value: bytes) -> set[int]:
    """MFT segments named by the entries of a resident $ATTRIBUTE_LIST value."""
    segments = set()
    offset = 0
    while offset + 0x18 <= len(value):
        entry_length = struct.unpack_from("<H", value, offset + 4)[0]
        segments.add(split_ref(struct.unpack_from("<Q", value, offset + 0x10)[0])[0])
        if entry_length < 0x1A:
            break
        offset += entry_length
    return segments


def _belongs_to(ext: Record, base: Record) -> bool:
    """Whether an in-use extension record really is part of `base`."""
    if not base.in_use or base.sequence != ext.base_seq or not base.attr_list:
        return False
    return base.attr_list_segments is None or ext.segment in base.attr_list_segments


def _unread_records(bad: list[tuple[int, int]], record_size: int) -> dict[int, int]:
    """{segment: its bytes before the first that cannot be read} for the parts of $MFT that cannot be."""
    found: dict[int, int] = {}
    for start, end in bad:
        for segment in range(start // record_size, -(-end // record_size)):
            found.setdefault(segment, max(0, start - segment * record_size))
    return found


MAX_CLAIMS = 2_000_000          # of deleted files, kept in all
MAX_CLAIM_BYTES = 64 << 20      # of their mapping pairs and their streams' names
NOT_KEPT = (None, None)         # in place of a record's claims past those


def parse_mft(stream, record_size: int, block: int = 16 << 20, corrupt: list | None = None,
              unmerged: list | None = None) -> dict[int, Record]:
    """Parse a whole $MFT data stream, merging extension records into their base records.

    Segments whose records could not be parsed are appended to `corrupt` if given. In-use extension
    records that don't belong to the base they name (see _belongs_to) are appended to `unmerged`. With `corrupt` a
    Corrupt, a part of $MFT that cannot be read costs the records it lies in.
    """
    if corrupt is None:
        corrupt = []
    if unmerged is None:
        unmerged = []
    segment = 0
    pending: dict[int, Record] = {}
    extensions: list[Record] = []
    leftover = b""
    claims = claimed = 0
    around = isinstance(corrupt, Corrupt)
    want = block - block % record_size
    while True:
        # Streams may return short reads (e.g. at BitLocker region boundaries), so carry any
        # partial record over to the next read to keep segment numbers aligned.
        bad = ()
        try:
            chunk = stream.read(want)
        except OSError as exc:
            if not around or damage(exc) is None:
                raise
            at = segment * record_size + len(leftover)
            chunk, bad = damaged.around(stream, at, want, corrupt.budget)
            stream.seek(at + len(chunk))
            bad = _unread_records(bad, record_size)
            corrupt.unread.update(bad)
        if not chunk:
            break
        data = leftover + chunk
        usable = len(data) - len(data) % record_size
        leftover = data[usable:]
        for start in range(0, usable, record_size):
            try:
                if bad and segment in bad:
                    record = parse_record(segment, data[start : start + record_size], bad[segment])
                    if record is None:
                        raise DamagedRecord("it cannot be read")
                else:
                    record = parse_record(segment, data[start : start + record_size])
                    if around and record is None:
                        corrupt.blank[segment] = any(data[start : start + record_size])
            except (struct.error, ValueError, IndexError):
                # A corrupt (or deliberately malformed) record must not abort the whole index.
                record = None
                corrupt.append(segment)
            if record is not None and record.damaged:
                corrupt.append(segment)          # counted and warned of; what it held before the damage is kept
            if record is not None and record.claims:
                claims += len(record.claims)
                claimed += sum(len(pairs) + 2 * len(name or "") for name, pairs in record.claims)     # many can point at one name
                if claims > MAX_CLAIMS or claimed > MAX_CLAIM_BYTES:
                    record.claims = [NOT_KEPT]
            if record is not None:
                # by the whole base reference: an extension of $MFT (segment 0) has base segment 0 and a sequence,
                # and was taken for a record of its own (the engineering review's D-515)
                if record.base or record.base_seq:
                    extensions.append(record)
                else:
                    pending[segment] = record
            segment += 1
    for ext in extensions:
        base = pending.get(ext.base)
        if ext.damaged and base is not None and base.damaged is None and _belongs_to(ext, base):
            base.damaged = f"its extension record {ext.segment}: {ext.damaged}"
        if not ext.in_use:
            # deleting a file adds one to its record's sequence number, not to those its extension records name
            if base is not None and not base.in_use and not ext.names and base.sequence - ext.base_seq in (0, 1):
                base.claims.extend(ext.claims)
            if ext.names:       # a deleted record's names, kept as deleted ones are, flagged as an extension's
                ext.unmerged = (f"a deleted extension record of base record {ext.base} (sequence {ext.base_seq}): "
                                f"listed by itself")
                pending[ext.segment] = ext
            continue
        if base is None or not _belongs_to(ext, base):
            unmerged.append(ext.segment)
            if ext.names:
                # Kept as a record of its own, flagged, not dropped: its base reference is on-disk data, and a file's
                # own record with one set (a base segment, or since 14556d86 a base sequence alone) would otherwise
                # vanish from the index (the commit security review of 14556d86)
                ext.unmerged = (f"names base record {ext.base} (sequence {ext.base_seq}) but "
                                f"{'there is none' if base is None else 'does not belong to it'}: listed by itself")
                pending[ext.segment] = ext
                corrupt.append(ext.segment)
            continue
        base.names.extend(ext.names)
        for stream, size in ext.streams.items():
            base.streams.setdefault(stream, size)
        if base.reparse_tag is None and ext.reparse_tag is not None:
            base.reparse_tag, base.link = ext.reparse_tag, ext.link
        if base.size is None and ext.size is not None:
            base.size = ext.size
        for name in ("object_id", "ea_size", "ea_count", "ea_names"):
            if getattr(base, name) is None and getattr(ext, name) is not None:
                setattr(base, name, getattr(ext, name))
        base.txf = base.txf or ext.txf
    return pending
