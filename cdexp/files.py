"""Open files by index entry and stream them out, prefetching their extents in parallel."""

from __future__ import annotations

import errno
import functools
import hashlib
import io
import json
import os
import re
import shutil
import struct
from pathlib import Path
from typing import BinaryIO, Iterator

from . import bulkhash
from .disk import Volume
from .names import escape_component, escape_lone_surrogates, unescape_lone_surrogates
from .winpath import LONG_PATH, _extended, io_path, sqlite_path, sqlite_uri  # noqa: F401 (re-exported)
from . import account, neverread, private, rawread, seeking, sparse, textform, unread

WINDOW = 64 << 20   # prefetch this much of a file at a time
READ = 4 << 20


class ContentsUnavailable(Exception):
    """The file's real contents are not readable (stored elsewhere, or in a format not supported)."""


class ShortRead(ContentsUnavailable):
    """The data ended before the file's size: the image is cut short, or the file's runs point past its end.

    Raised at the end of stream(), so a partial copy is never reported (or hashed) as the whole file."""


class NeverRead(Exception):
    """A file partly on sectors its image's acquisition could not read (neverread.py), where only the whole will do."""


class CutShort(ShortRead):
    """The file is in an archive that is cut short inside it: what there is of it was read, and is all there is.

    The handle says so (`cut`, in words): extract() keeps such a copy, with that note; every other reader of stream()
    gets the exception, as for any short read."""


def cut_short(entry) -> str | None:
    """What the index says of an entry whose archive is cut short inside it (its extra column's `cut_short`)."""
    try:
        said = json.loads(entry["ntfs"] or "{}").get("cut_short")
    except (KeyError, IndexError, TypeError, ValueError, AttributeError):
        return None
    return said if isinstance(said, str) else None


_DEDUP, _CLOUD_MASK = 0x80000013, 0x9000001A
DEDUP_TAG = _DEDUP


def ntfs_record(fs, segment: int):
    """An MFT record, `cdexp_kept` 0. One that is damaged after its first sector (its update sequence tells which) is given
    as far as that: the attributes that lie wholly in its sound sectors, and in `cdexp_kept` how many bytes those are.
    `cdexp_ended`: all of its attributes do."""
    from . import mftfast

    try:
        record = fs.mft.get(segment)
        record.cdexp_kept, record.cdexp_ended = 0, True
        return record
    except ValueError as exc:
        if str(exc) != "Fixup mismatch":
            raise
    from dissect.ntfs.c_ntfs import c_ntfs
    from dissect.ntfs.mft import MftRecord

    fs.mft.fh.seek(segment * fs._record_size)
    raw = fs.mft.fh.read(fs._record_size)
    kept = mftfast.sound_sectors(raw) * 512
    if not kept:
        raise ContentsUnavailable(
            f"MFT record {segment} is damaged: its update sequence does not match in its first sector (torn, changed or "
            "never read), so nothing in it is used")
    data, end = mftfast.cut_record(raw, kept)
    record = MftRecord()
    record.ntfs, record.segment, record.offset, record.data = fs, segment, segment * fs._record_size, data
    record.header = c_ntfs._FILE_RECORD_SEGMENT_HEADER(data)
    record.cdexp_kept, record.cdexp_ended = kept, end
    return record


def _whole_in_record(record, entry, stream: str, attr_type: int | None) -> None:
    """ContentsUnavailable unless what is left of a damaged record tells all there is to know of the contents asked for:
    where the lost part could say that they are elsewhere (a reparse point comes after them), they are not given."""
    if record.cdexp_ended:
        return
    held = attr_type is None and record.has_stream(stream) and record.attributes.find(stream, DATA_ATTRIBUTE)[0].header
    if not held or not stream and (held.flags & 0x8000 or (entry["attributes"] or 0) & 0x400):  # sparse; a reparse point
        raise ContentsUnavailable(
            f"MFT record {record.segment} is damaged from byte {record.cdexp_kept} on: its update sequence does not match "
            "there (a sector torn, changed or never read), and what is before that does not tell where all of these "
            "contents are")


def _special_ntfs_contents(fs, record, entry, before_recall: bool = False):
    """Handle NTFS files whose unnamed $DATA is not their real contents.

    Returns (file object, runs, unit) for WOF-compressed and deduplicated files, raises ContentsUnavailable when
    the contents can't be read, or returns None for ordinary files. Never returns zeros in place of data.
    `before_recall`: a deduplicated file as the chunk store has it, before it was last written to.
    """
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    tag = entry["reparse_tag"] if "reparse_tag" in entry.keys() else None
    if tag is None and record.attributes.get(ATTRIBUTE_TYPE_CODE.REPARSE_POINT):
        # The index has no tag (an index from before non-resident reparse points were read): take it from the
        # record, so a reparse point's sparse $DATA is never read as the file's contents.
        try:
            value = record.open("", ATTRIBUTE_TYPE_CODE.REPARSE_POINT).read(16 * 1024 + 1)
            tag = struct.unpack_from("<I", value)[0] if 4 <= len(value) <= 16 * 1024 else -1
        except Exception:
            tag = -1
    if tag == -1:
        raise ContentsUnavailable("reparse point not readable: the contents may be elsewhere")
    if before_recall and tag != _DEDUP:
        raise ContentsUnavailable("not a deduplicated file: no earlier contents in a chunk store")
    if tag is None:
        return None
    if tag == 0x80000017:  # WOF
        from . import wof

        try:
            value = record.open("", ATTRIBUTE_TYPE_CODE.REPARSE_POINT).read()
            algorithm, chunk = wof.algorithm_of(value)
            if not record.has_stream(wof.STREAM):
                raise ContentsUnavailable("WOF-compressed file without a WofCompressedData stream")
            size = entry["size"] or 0
            stream = wof.WofStream(record.open(wof.STREAM), size, algorithm, chunk)
            try:
                runs = record.dataruns(wof.STREAM)
            except Exception:
                runs = []
        except wof.WofError as exc:
            raise ContentsUnavailable(str(exc)) from None
        # Prefetch ranges refer to the compressed stream, which is what is read from disk.
        stream.prefetch_size = sum(count for _, count in runs) * fs.cluster_size
        return stream, runs, fs.cluster_size
    if tag == _DEDUP:
        from . import dedup

        try:
            value = record.open("", ATTRIBUTE_TYPE_CODE.REPARSE_POINT).read(dedup.REPARSE_MAX + 1)
            stream = dedup.open_file(fs, record, value, entry["size"] or 0, before_recall)
        except dedup.DedupError as exc:
            raise ContentsUnavailable(f"Data Deduplication: {exc}") from None
        return stream, [], fs.cluster_size
    if tag & 0xFFFF0FFF == _CLOUD_MASK:
        try:
            runs = record.dataruns("")
        except Exception:
            runs = []
        if (entry["size"] or 0) > 0 and runs and all(lcn is None for lcn, _ in runs):
            raise ContentsUnavailable("cloud files placeholder: the contents are not on this disk")
    return None


def _exact_stream(record, stream: str):
    """The $DATA attributes named exactly `stream`, when dissect's case-insensitive lookup would pick another.

    NTFS compares stream names without case, but a crafted record can hold ":A" and ":a" (or two unnamed $DATA
    attributes). dissect opens the first case-insensitive match for both, so the second's data would be shown
    under the first's name. Returns None when the name is unambiguous (the usual case); raises
    ContentsUnavailable when several attributes have exactly this name."""
    from dissect.ntfs.util import AttributeCollection

    try:
        similar = [a for a in record.attributes[DATA_ATTRIBUTE] if a.header.name.lower() == stream.lower()]
    except Exception:
        return None
    exact = [a for a in similar if a.header.name == stream]
    starts = [a for a in exact if a.header.resident or not a.header.lowest_vcn]
    if len(starts) > 1:
        raise ContentsUnavailable(f"MFT record {record.segment} has {len(starts)} $DATA attributes named "
                                  f"{stream!r}: which one is the stream is ambiguous")
    if len(exact) == len(similar) or not exact:
        return None
    return AttributeCollection(exact)


def node_runs(node) -> list:
    """Extents of a dissect inode: `dataruns` is a method in dissect.extfs but a property in dissect.xfs."""
    runs = node.dataruns
    return runs() if callable(runs) else runs


def _metadata_only(volume, entry, runs, node=None) -> None:
    """ContentsUnavailable for a file of a container's upper layer whose contents are in a lower one (overlayfs.py)."""
    from . import overlayfs

    if why := overlayfs.why_not_read(volume, entry, runs, node):
        raise ContentsUnavailable(why)


def _udf_unit(fs, default: int) -> int:
    """A UDF volume's logical block size (its sector size: 2048 on a disc, 512 on most hard disks), else `default`."""
    block = getattr(fs, "block", None)
    return block if isinstance(block, int) and block > 0 else default


def _on_account(opens):
    """An entry's contents, known by its path to the run's account (account.py): a read of them that gets no answer
    from the disk's source is that file's."""
    @functools.wraps(opens)
    def opened(volume, entry, *args, **kwargs):
        run = account.current()
        found = opens(volume, entry, *args, **kwargs)
        if run is not None:
            run.opened(found[0], str(entry["path"]))
        return found
    return opened


MODE_OF_NOTHING = ("ufs", "qnx", "erofs", "f2fs")       # their readers list a live name whose inode is all zeros with mode 0 and size 0


def _lost_inode(fs_type: str | None, entry) -> str:
    """Why an entry's inode says nothing of it, or "". Never told by the entry's note, which can quote names from the evidence:
    one that holds these words would have its file refused; nor by the mode alone, as an inode with a size has contents to read."""
    keys = entry.keys()
    if fs_type in ("ext", "fat"):
        said = entry["ntfs"] if "ntfs" in keys else None
        return (json.loads(said).get("inode_lost") or "") if said else ""
    lost = fs_type in MODE_OF_NOTHING and "attributes" in keys and entry["attributes"] == 0 and \
        not entry["size"] and not ("deleted" in keys and entry["deleted"])
    return unread.EMPTY_INODE if lost else ""


@_on_account
def open_entry(volume: Volume, entry, stream: str = "", attr_type: int | None = None,
               raw: bool = False, before_recall: bool = False) -> tuple[BinaryIO, list[tuple[int | None, int]], int]:
    """Return (file object, extents in filesystem units, unit size) for an index entry.

    `stream` names an NTFS alternate data stream; "" is the file's main contents. `raw` reads NTFS
    data past the valid data length as stored on disk instead of as zeros (for slack analysis).
    `before_recall` reads a partly recalled deduplicated file as it was before it was last written to.
    """
    fs = volume.fs
    # A name only in the metadata log: the one kind of ReFS file the index has with no file ID (the commit security
    # review: a path prefix alone would also refuse a real folder of that name)
    if (volume.fs_type == "refs" and entry["ref"] is None and entry["kind"] != "dir" and "deleted" in entry.keys()
            and entry["deleted"]):
        raise ContentsUnavailable("deleted, and known only from ReFS's metadata log: the log holds its name, times and "
                                  "size, not its data")
    if volume.fs_type == "refs" and entry["ref"] is None and entry["kind"] != "dir":
        raise ContentsUnavailable("only in ReFS's metadata log (logged after the checkpoint the volume is read from; "
                                  "Windows would replay it at its next mount): the log holds its name, times and size, "
                                  "not its data")
    if lost := _lost_inode(volume.fs_type, entry):          # read, it gave no bytes, and those have a hash too
        raise ContentsUnavailable(lost)
    if before_recall and (volume.fs_type != "ntfs" or stream or attr_type is not None):
        raise ContentsUnavailable("earlier contents are kept only for deduplicated NTFS files")
    if volume.fs_type == "ntfs":
        record = ntfs_record(fs, entry["ref"])
        if record.cdexp_kept:
            _whole_in_record(record, entry, stream, attr_type)
        if attr_type is not None:
            # A raw NTFS attribute other than $DATA, e.g. a directory's $I30 $INDEX_ALLOCATION.
            from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

            code = ATTRIBUTE_TYPE_CODE(attr_type)
            if not record.has_stream(stream, code):
                raise ValueError(f"no {code.name} attribute named {stream!r}")
            try:
                runs = record.dataruns(stream, code)
            except Exception:
                runs = []
            return record.open(stream, code), runs, fs.cluster_size
        if stream and not record.has_stream(stream):
            stream = unescape_lone_surrogates(stream)  # the index keeps such names as \uD800 text (names.py)
        if not stream:
            special = _special_ntfs_contents(fs, record, entry, before_recall)
            if special is not None:
                return special
        exact = _exact_stream(record, stream)
        if exact is None and not stream and not record.has_stream(""):
            # Some system files ($Extend/$Quota, $Reparse, ...) hold only index attributes and no
            # unnamed $DATA stream; their contents are empty. Only trust that when cdexp's own MFT
            # parse also found no data: otherwise it is a parser failure and must not look like an
            # empty file.
            if entry["size"]:
                raise ContentsUnavailable(f"the $DATA attribute of MFT record {entry['ref']} could not be read")
            return io.BytesIO(b""), [], fs.cluster_size
        try:
            runs = exact.dataruns() if exact is not None else record.dataruns(stream)
        except Exception:
            runs = []  # resident or unusual data; read through the parser only
        fh = exact.open() if exact is not None else record.open(stream)
        valid = valid_data_length(record, stream)
        if not raw and valid is not None and valid < entry_size(fh, entry, stream):
            # Windows returns zeros past the valid data length; the clusters there hold whatever was
            # on disk before (often another file's old data), so never present them as contents.
            fh = ValidLengthStream(fh, valid)
        return fh, runs, fs.cluster_size
    if volume.fs_type == "refs":
        return _open_refs(fs, entry, stream)
    if stream and volume.fs_type == "udf":
        from .optical import SECTOR
        from .udf import UdfError

        try:
            fs.entries()
            found = fs.root_entry if entry["path"] == "/" else fs.entry(entry["ref"])
            fh = fs.open_stream(found, stream)
        except UdfError as exc:
            raise ValueError(str(exc)) from None
        named = next(s for s in found.streams if s.name == stream and not s.deleted)
        unit = _udf_unit(fs, SECTOR)
        return fh, [(offset // unit, -(-length // unit)) for offset, length in named.runs
                    if offset is not None and offset % unit == 0], unit
    if stream and volume.fs_type in ("hfs", "apfs"):
        from .apple import AppleError

        try:
            if volume.fs_type == "apfs" and entry["ref"] is not None:
                return fs.open_stream_ref(entry["ref"], stream), [], 1   # by inode number: no walk of the volume
            if entry["path"] == "/":
                fs.entries()
            found = fs.root_entry if entry["path"] == "/" else fs.entry(entry["ref"])
            return fs.open_stream(found, stream), [], 1   # an extended attribute: read through the reader
        except AppleError as exc:
            raise ValueError(str(exc)) from None
    if stream and volume.fs_type == "jffs2":
        from .jffs2 import Jffs2Error

        try:
            fs.entries()
            found = fs.root_entry if entry["path"] == "/" else fs.entry(entry["ref"])
            return fs.open_stream(found, stream), [], 1   # an extended attribute, held whole by the reader
        except Jffs2Error as exc:
            raise ValueError(str(exc)) from None
    if stream and volume.fs_type == "zfs":
        from .zfs.volume import ZfsError

        try:
            fs.entries()
            found = fs.root_entry if entry["path"] == "/" else fs.entry(entry["ref"])
            return fs.open_stream(found, stream), [], 1   # an extended attribute: a system attribute's or a file's
        except ZfsError as exc:
            raise ValueError(str(exc)) from None
    if stream:
        raise ValueError("alternate data streams exist only on NTFS and ReFS, named streams on UDF, and extended "
                         "attributes on HFS+, APFS, JFFS2 and ZFS")
    if volume.fs_type == "archive":
        from .archive import ArchiveError

        if entry["ref"] is None:
            return io.BytesIO(b""), [], 1   # a directory implied by the paths below it
        try:
            member = fs.entry(entry["ref"])
            fh = fs.open(member)
        except ArchiveError as exc:
            raise ContentsUnavailable(str(exc)) from None
        # Prefetch ranges, in bytes from the start of the volume: data stored there unchanged, or a member's
        # compressed bytes when they are contiguous (fh.prefetch_size: stream() fetches them in one go).
        return fh, fs.volume_runs(member), 1
    if volume.fs_type == "udf" and is_carved(entry):
        return _open_udf_carved(fs, entry)
    if volume.fs_type in ("iso9660", "udf", "hfs", "apfs", "reiserfs", "f2fs", "erofs", "squashfs", "btrfs", "vmfs", "ufs", "qnx", "zfs",
                          "cramfs", "jffs2"):
        from .apple import AppleError
        from .erofs import ErofsError
        from .f2fs import F2fsError
        from .optical import OpticalError, SECTOR
        from .reiserfs import ReiserError
        from .btrfs import BtrfsError
        from .cramfs import CramfsError
        from .jffs2 import Jffs2Error
        from .squashfs import SquashfsError
        from .udf import UdfError
        from .ufs import UfsError
        from .qnxfs import QnxError
        from .vmfs import VmfsError
        from .zfs.volume import ZfsError

        try:
            if volume.fs_type == "apfs" and entry["ref"] is not None:
                fh = fs.open_ref(entry["ref"])   # by inode number: entry() would first walk the whole volume
            else:
                found = fs.entry(entry["ref"])
                fh = fs.open(found)
        except (OpticalError, UdfError, AppleError, ReiserError, F2fsError, ErofsError, SquashfsError,
                BtrfsError, VmfsError, UfsError, CramfsError, Jffs2Error, QnxError, ZfsError) as exc:
            raise ContentsUnavailable(str(exc)) from None
        if volume.fs_type == "apfs":
            # the file's extents, in the container's blocks from its start (the volume read is the container): for
            # allocated, the owner table and nonzero-map --live, which had none on APFS (TODO, 2026-11-12)
            from .apple import apfs_extents

            placed = apfs_extents(fh)
            return (fh, *placed) if placed is not None else (fh, [], SECTOR)
        # Prefetch ranges: recorded runs only, in 2 KiB units from the start of the volume; on UDF in its own
        # logical blocks, which are 512 bytes on a hard disk Windows formatted: every run of those was left out as
        # not on a 2 KiB boundary, and allocated was null for each such file (TODO, 2026-11-12)
        # Btrfs, UFS and VMFS give their runs in their own unit (run_unit: a sector, a fragment, 512 bytes), so a
        # run is not rounded to 2 KiB, nor left out for not starting on a 2 KiB boundary (none before 2026-11-20)
        unit = _udf_unit(fs, SECTOR) if volume.fs_type == "udf" else getattr(fs, "run_unit", None) or SECTOR
        runs = [(offset // unit, -(-length // unit)) for offset, length in found.runs
                if offset is not None and offset % unit == 0]
        if not runs and volume.fs_type in ("btrfs", "f2fs", "erofs"):
            _metadata_only(volume, entry, found.runs)
        # a piece not on a unit's boundary (EROFS's tail packed beside its inode, in a block it shares) is no run in
        # units, but its bytes are on the disk: allocated_bytes counts them as they are (2026-12-03)
        fh.cdexp_unaligned_bytes = sum(length for offset, length in found.runs
                                       if offset is not None and offset % unit)
        return fh, runs, unit
    if volume.fs_type == "exfat":
        from .exfat import ExfatError, ExfatStream

        try:
            found = fs.entry_at(entry["ref"])
        except ExfatError:
            found = _exfat_by_path(fs, entry)
        if entry["deleted"] and not found.deleted:
            # In a deleted directory an entry can still read as live: it is deleted with its directory, so its old
            # clusters are read only while they are free.
            import dataclasses

            found = dataclasses.replace(found, deleted=True)
        try:
            fh = ExfatStream(fs, found, raw=raw)
        except ExfatError as exc:
            raise ContentsUnavailable(str(exc)) from None
        sector = fs.sector_size
        runs = [(offset // sector, length // sector) for offset, length in fh.run_list]
        return fh, runs, sector
    if volume.fs_type in ("ext", "xfs") and entry["ref"] is not None:
        node = fs.get_inode(entry["ref"])
        try:
            runs = node_runs(node)
        except Exception as exc:
            if unread.unanswered(exc):      # a file with no runs is one with no blocks
                raise
            runs = []
        else:
            _metadata_only(volume, entry, runs, node)
        return node.open(), runs, fs.block_size
    if volume.fs_type == "fat":
        return _open_fat(fs, entry)
    node = fs.get(entry["path"])
    return node.open(), [], 1


def is_carved(entry) -> bool:
    """An entry not in the index: decoded where it is (cli.carved_fat_entry, cli.carved_udf_entry), its id None.
    Index rows are sqlite3.Row, others dicts; a row with no id is not one."""
    try:
        return entry["id"] is None and entry["ref"] is None
    except (KeyError, IndexError):
        return False


def _open_udf_carved(fs, entry):
    """A file udf-history recovers, by the File Entry at the volume byte its row names (cli.carved_udf_entry):
    decoded again where it is, never trusted from the row, and read as UDF reads it (extents not recorded as
    zeros)."""
    from . import udfhistory
    from .optical import SECTOR, RunStream

    try:
        offset = json.loads(entry["ntfs"] or "{}")["entry_offset"]
        found = udfhistory.entry_at(fs, int(offset))
    except (ValueError, KeyError, TypeError) as exc:
        raise ContentsUnavailable(f"{entry['path']}: {exc}") from None
    if found.is_dir:
        return io.BytesIO(b""), [], 1
    if found.embedded is not None:
        return io.BytesIO(found.embedded[:found.size]), [], 1
    runs = [(o // SECTOR, -(-n // SECTOR)) for o, n in found.runs if o is not None and o % SECTOR == 0]
    return RunStream(fs.fh, found.runs, found.size), runs, SECTOR


def _open_fat(fs, entry):
    """A FAT file from its own 8.3 directory entry, whose volume offset is the index ref (index._fat_entries).

    Opening by path would return the first entry of that name, so a second same-named entry (listed with its
    own size) would show the first one's data."""
    from dissect.fat.c_fat import c_fat
    from dissect.util.stream import RunlistStream

    if entry["ref"] is None:
        raise ContentsUnavailable(f"FAT entry {entry['path']} has no directory entry position; rebuild the index")
    fs.fh.seek(entry["ref"])
    raw = fs.fh.read(32)
    if entry["deleted"] and len(raw) == 32:
        return _open_fat_deleted(fs, entry, raw), [], 1
    if len(raw) < 32 or raw[0] in (0x00, 0xE5):
        raise ContentsUnavailable(f"no FAT directory entry at volume offset {entry['ref']}")
    dirent = c_fat.Dirent(raw)
    if dirent.DIR_Attr & c_fat.ATTR_DIRECTORY:
        return io.BytesIO(b""), [], 1
    cluster = (dirent.DIR_FstClusHI << 16) | dirent.DIR_FstClusLO
    size = dirent.DIR_FileSize
    return RunlistStream(fs.data_stream, _fat_runs(fs, cluster, size), size, fs.cluster_size), [], 1


def _open_fat_deleted(fs, entry, raw: bytes):
    """A deleted FAT file (fatdeleted.py): its FAT chain was freed, so its clusters are read as one contiguous run from
    the first cluster its entry still names, and only while every one of them is still free. A fragmented file read
    this way is wrong past its first fragment, which nothing on the volume can tell."""
    from dissect.util.stream import RunlistStream

    from . import fatdeleted

    if raw[11] & 0x10:
        return io.BytesIO(b"")
    hi, = struct.unpack_from("<H", raw, 20)
    lo, size = struct.unpack_from("<HI", raw, 26)
    if size and fatdeleted.unplaced_at(fs, entry["ref"]):
        raise ContentsUnavailable(f"deleted file {entry['path']}: {fatdeleted.UNPLACED}, so the cluster it records "
                                  f"({(hi << 16) | lo}) is not one of this volume's")
    candidates = [(hi << 16) | lo] if raw[0] != fatdeleted.DELETED else \
        (fatdeleted.first_clusters(fs, hi, lo) if hi or lo else [0])
    state = fatdeleted.contents_state(fs, candidates, size)
    if state == fatdeleted.EMPTY:
        return io.BytesIO(b"")
    if state == fatdeleted.READABLE:
        first = candidates[0] if len(candidates) == 1 else fatdeleted.narrowed(fs, candidates, size)[0]
        return RunlistStream(fs.data_stream, [(first - 2, -(-size // fs.cluster_size))], size, fs.cluster_size)
    if state == fatdeleted.AMBIGUOUS:
        places = ", ".join(f"{c} (byte {fatdeleted.cluster_offset(fs, c)})" for c in candidates[:8])
        raise ContentsUnavailable(f"deleted file {entry['path']}: the high 16 bits of its first cluster are 0, as "
                                  f"Windows leaves them when it deletes a file on FAT32 (it clears them), so it starts "
                                  f"at one of {len(candidates)} clusters ({places}"
                                  f"{', ...' if len(candidates) > 8 else ''}); read those places with "
                                  f"{rawread.how_to_read(size)} to tell")
    raise ContentsUnavailable(f"deleted file {entry['path']}: {state} (from cluster {candidates[0]}, "
                              f"{-(-size // fs.cluster_size)} clusters), so its old contents cannot be read from there")


def _fat_runs(fs, cluster: int, size: int) -> list[tuple[int, int]]:
    """Runs ((cluster - 2, count), as dissect.fat gives them) of a FAT file: its first cluster, then the FAT chain,
    for exactly as many clusters as its size needs (as Windows reads it). A chain that ends early, leaves the data
    area or comes back to a cluster raises ContentsUnavailable."""
    needed = -(-size // fs.cluster_size)
    limit = fs.data_stream.size // fs.cluster_size + 2
    runs: list[list[int]] = []
    seen = set()
    for i in range(needed):
        if not 2 <= cluster < limit:
            raise ContentsUnavailable(f"FAT chain leaves the data area at cluster {cluster} after {i} of {needed} "
                                      f"clusters")
        if cluster in seen:
            raise ContentsUnavailable(f"FAT chain loops back to cluster {cluster} after {i} of {needed} clusters")
        seen.add(cluster)
        if runs and runs[-1][0] + runs[-1][1] == cluster - 2:
            runs[-1][1] += 1
        else:
            runs.append([cluster - 2, 1])
        if i + 1 < needed:
            cluster = fs.fat.link(cluster)
    return [(start, count) for start, count in runs]


def second_fat(volume, entry) -> tuple[int, int] | None:
    """(the links of a live FAT file's or folder's cluster chain that were read from the second FAT, all its links), or
    None where there are none. Which clusters are its own then rests on that copy: the first FAT is damaged there."""
    if getattr(volume, "fs_type", None) != "fat" or entry["kind"] not in ("file", "dir") or entry["deleted"] or \
            entry["ref"] is None:
        return None
    from .fatfix import folder_runs, from_second

    fs, folder = volume.fs, entry["kind"] == "dir"
    if not folder and not getattr(fs.fat, "cdexp_from_second", None) and not getattr(fs.fat.fh, "bad", None):
        return None                 # nothing of the first FAT was found damaged: the chain is not walked again
    fs.fh.seek(entry["ref"])
    raw = fs.fh.read(32)
    if len(raw) < 32:
        return None
    hi, lo, size = struct.unpack_from("<H4xHI", raw, 20)
    if folder:                      # it has no size: its last cluster's entry is what ends it
        runs = folder_runs(fs, (hi if fs.fat.bits_per_entry == 32 else 0) << 16 | lo)[0]
        links = sum(count for _, count in runs)
        used = sum(from_second(fs.fat, start + 2 + n) for start, count in runs for n in range(count))
        return (used, links) if used else None
    runs = _fat_runs(fs, hi << 16 | lo, size)
    links = sum(count for _, count in runs) - 1         # the last cluster's entry is not needed to read the file
    used = sum(from_second(fs.fat, start + 2 + n) for start, count in runs for n in range(count)) \
        - (bool(runs) and from_second(fs.fat, runs[-1][0] + runs[-1][1] + 1))
    return (used, links) if used else None


def data_errors_said(volume, entry) -> str:
    """How much of a file lies on sectors that the disk's image holds as read with a data error (a floppy's, whose checksum
    was wrong), and where, in words with no "; " in them. Its bytes are what the drive gave and may be right, so it is
    hashed, unlike one on sectors nobody read (neverread.py). "" for none, and for an image that keeps no such record."""
    from .neverread import MAX_SPOTS, _own

    fh = getattr(volume, "fh", None)        # (none: nothing to ask, and a note never fails the read it goes with)
    below = _own(getattr(fh, "parent", fh))
    record = getattr(below, "cdexp_data_errors", None)
    if not record or entry["kind"] != "file":
        return ""
    found = placed(volume, entry)
    if found is None:
        return ("this image has sectors recorded with a data error (their checksum was wrong): whether this file lies on one is "
                "not known")
    spots = [spot for _, at, count in found[0] for spot in record.within(at, count)]
    if not spots:
        return ""
    what = f"its {found[2]} bytes" if found[1] else "the bytes it is stored in"
    more = f", and {len(spots) - MAX_SPOTS} more places" if len(spots) > MAX_SPOTS else ""
    return (f"{sum(n for _, n in spots)} of {what} lie on sectors recorded with a data error (their checksum was wrong), so may "
            "not be what was written: " + ", ".join(f"disk bytes {at}-{at + n - 1}" for at, n in spots[:MAX_SPOTS]) + more)


def damage_passed_said(volume, entry) -> str:
    """What damage a file was read past, in words, for an export's notes, a hash's, stat and cat's line on stderr: its FAT
    chain's (second_fat), its MFT record's (ntfs_record), or its sectors' (data_errors_said). "" for nothing to say."""
    return "; ".join(filter(None, (place_damage_said(volume, entry), data_errors_said(volume, entry))))


EFS_CONTENTS = "encrypted (EFS): its contents are given as they are stored, encrypted, and so are their hashes"
ENCRYPTED = 0x4000              # of a $DATA attribute's flags, and of a file's attributes


def encryption(volume, entry, stream: str = "") -> str:
    """What a file's contents are encrypted with, so that what is read of them is ciphertext: "fscrypt" (ext4, F2FS: its data, not its
    extended attributes), "efs" (NTFS and ReFS), or "". On NTFS each stream's own attribute says it: the file's attributes, which
    anyone can set, are asked where the record gives no such attribute, and for the main stream alone."""
    keys = entry.keys()
    if "kind" not in keys or entry["kind"] != "file":
        return ""
    said = entry["ntfs"] if "ntfs" in keys else None
    if said and not stream and json.loads(said).get("encrypted") == "fscrypt":
        return "fscrypt"
    fs_type = getattr(volume, "fs_type", None)
    if fs_type == "ntfs" and entry["ref"] is not None:
        try:
            flags = [attr.header.flags for attr in ntfs_record(volume.fs, entry["ref"]).attributes.DATA if attr.name == stream]
        except Exception:       # a crafted record can fail anywhere in the parser
            flags = []
        if flags:
            return "efs" if any(flag & ENCRYPTED for flag in flags) else ""
    attributes = entry["attributes"] if "attributes" in keys else None
    return "efs" if fs_type in ("ntfs", "refs") and not stream and attributes and attributes & ENCRYPTED else ""


def encrypted_said(volume, entry, stream: str = "") -> str:
    """That a file's contents are encrypted (encryption), for cat's line on stderr, an export's notes and a hash's. "" for any other."""
    from . import fscrypt

    return {"fscrypt": fscrypt.CONTENTS, "efs": EFS_CONTENTS}.get(encryption(volume, entry, stream), "")


def not_checked_said(volume, entry) -> str:
    """That a file's contents have no checksums on a file system that keeps them of others (Btrfs), for an entry's details
    and an export's notes; no damage, so no part of damage_passed_said. "" for nothing to say."""
    if volume is None or volume.fs_type != "btrfs" or entry["kind"] != "file" or entry["ref"] is None:
        return ""
    return volume.fs.not_checked_said(entry["ref"])


EROFS_NO_INDEX = ("the index that tells where its compressed contents are is all zeros (mkfs.erofs 1.7.1 can leave one so with "
                  "blocks of 512 bytes): what is read by it is the volume's first blocks, which need not be what the file held: "
                  "its hash need not be the file's either")
EROFS_INTO_SUPERBLOCK = ("the index that tells where its compressed contents are leads into the volume's superblock, where no "
                         "file's contents are (mkfs.erofs 1.7.1 can write one so with blocks of 512 bytes or 1 KiB): what is "
                         "read by it need not be what the file held: its hash need not be the file's either")


def place_damage_said(volume, entry) -> str:
    """Of damage_passed_said, what is of the file's place on the volume."""
    from dissect.fat.exceptions import Error

    if volume is None:          # a file of no volume has no place on one
        return ""
    if volume.fs_type == "ntfs" and entry["ref"] is not None:
        try:
            record = ntfs_record(volume.fs, entry["ref"])
        except Exception:       # noqa: BLE001 - its contents were read or refused: what is not known here is not said
            return ""
        return record.cdexp_kept and (
            f"its MFT record {record.segment} is damaged from byte {record.cdexp_kept} on: what was read of it is what "
            "the record's sound part holds or tells the place of") or ""
    if volume.fs_type == "xfs" and entry["ref"] is not None and not entry["deleted"]:
        from . import xfscheck

        try:
            return xfscheck.own(volume).whole(entry["ref"])
        except Exception:       # noqa: BLE001 - as above
            return ""
    if volume.fs_type == "btrfs":
        try:
            return volume.fs.damage_said(entry["ref"]) if entry["kind"] in ("file", "symlink") else ""
        except Exception:       # noqa: BLE001 - as above
            return ""
    if volume.fs_type == "erofs" and entry["kind"] == "file" and entry["ref"] is not None:
        try:
            if volume.fs.index_never_written(entry["ref"]):
                return EROFS_NO_INDEX
            return EROFS_INTO_SUPERBLOCK if volume.fs.leads_into_superblock(entry["ref"]) else ""
        except Exception:       # noqa: BLE001 - as above
            return ""
    if volume.fs_type == "jffs2":       # (a deleted file's lost nodes are said as of a deleted file)
        return "" if entry["deleted"] else _lost_nodes(volume, entry)
    try:
        found = second_fat(volume, entry)
    except (ContentsUnavailable, OSError, ValueError, Error):       # its contents were read: what is not known here is not said
        return ""
    if not found:
        return ""
    if entry["kind"] == "dir":
        return (f"the first FAT is damaged at {found[0]} of the {found[1]} links of this folder's cluster chain: they were "
                f"read from the second FAT, so which entries are the folder's rests on that copy")
    return (f"the first FAT is damaged at {found[0]} of the {found[1]} links of this file's cluster chain: they were read "
            f"from the second FAT, so which clusters are the file's rests on that copy")


def exported_as_file(entry) -> bool:
    """Whether an export copies this entry's contents: a file, or an Interix/SFU symlink (on NTFS a system file
    whose data is "IntxLNK\\x01" and the target, indexed as a symlink with reparse tag 0). Unlike a reparse-point
    or ext/XFS link, the Interix link's bytes are file data on the volume; skipping them would let a planted
    link hide data from cp -r, GUI export and collect. Its target is never followed."""
    kind = entry["kind"]
    tag = entry["reparse_tag"] if "reparse_tag" in entry.keys() else None
    return kind == "file" or (kind == "symlink" and tag == 0)


class LeftOut:
    """What a copy leaves out as it has no contents to copy: symlinks, devices, sockets and entries whose type is lost. One asked
    for by its own name is named, with why, as "copied 0 of 0" said nothing of it; those met below a folder are counted. One whose
    inode or directory entry is lost can have contents on the disk still, so it is told apart."""

    WORDS = {"symlink": ("symlink", "symlinks"), "junction": ("junction", "junctions"),
             "other": ("device, pipe, socket or entry of unknown type", "devices, pipes, sockets or entries of unknown type")}

    def __init__(self):
        self.named: list = []           # (entry, why)
        self.kinds: dict = {}           # kind -> how many below folders
        self.lost: dict = {}            # of them, those of which only the name is left

    def look(self, entry, fs_type: str | None, named: bool = False) -> None:
        kind = entry["kind"]
        if kind == "dir" or exported_as_file(entry):
            return
        kind = kind if kind in self.WORDS else "other"
        lost = _lost_inode(fs_type, entry)
        if named:
            self.named.append((entry, f"where its contents are is not known: {lost}" if lost else
                               f"no contents to copy: it is a {self.WORDS[kind][0]}"))
            return
        self.kinds[kind] = self.kinds.get(kind, 0) + 1
        if lost:
            self.lost[kind] = self.lost.get(kind, 0) + 1

    def said(self) -> str:
        """Those below folders, or ""."""
        out, none = [], {kind: n - self.lost.get(kind, 0) for kind, n in sorted(self.kinds.items())}
        if any(none.values()):
            out.append("not copied, as they have no contents of their own: " + ", ".join(
                f"{n:,} {self.WORDS[kind][n != 1]}" for kind, n in none.items() if n))
        if lost := sum(self.lost.values()):
            out.append(f"not copied, as only {'its name is' if lost == 1 else 'their names are'} left (contents can still be on the disk): "
                       f"{lost:,} {'entry' if lost == 1 else 'entries'}")
        return "; ".join(out)


def exportable_streams(entry, fs_type: str = "ntfs") -> list[str]:
    """Names of the alternate data streams (NTFS, ReFS; UDF named streams) to export along with an entry (file or
    directory).

    Streams hide data that a plain copy misses: a DLL in a directory stream (C:\\Windows\\Tracing:x.dll),
    an upload saved as a stream (uploads:foo.ps1), Zone.Identifier marks. NTFS system files are
    skipped, because their streams can span the whole volume ($BadClus:$Bad) or are metadata
    ($Secure:$SDS); name one explicitly (for example /$Extend/$UsnJrnl:$J) to export it. That rule is NTFS's
    alone: on other file systems a small `ref` is no system file (UDF numbers entries in walk order).
    """
    raw = entry["streams"] if "streams" in entry.keys() else None
    streams = json.loads(raw) if raw else {}
    if not streams:
        return []
    path = entry["path"]
    if fs_type == "ntfs" and ((entry["ref"] is not None and entry["ref"] < 24 and path != "/")
                              or path.startswith("/$Extend/")):
        return []
    return sorted(streams)


MAX_SLACK = 64 << 20


def slack(volume: Volume, entry, stream: str = "") -> bytes:
    """NTFS file slack: the bytes from the end of a stream to the end of its allocation.

    Shrinking a file (FileEndOfFileInformation, SetEndOfFile) or writing less than a cluster leaves
    whatever the clusters held before in this tail; Windows never shows it. Resident, compressed,
    sparse and encrypted streams have no plain slack and raise ValueError.
    """
    if volume.fs_type != "ntfs" or entry["ref"] is None:
        raise ValueError("file slack is read for NTFS files only")
    attributes = (entry["attributes"] if "attributes" in entry.keys() else 0) or 0
    if attributes & (0x200 | 0x800 | 0x4000):
        raise ValueError("sparse, compressed or encrypted streams have no plain file slack")
    record = ntfs_record(volume.fs, entry["ref"])
    attrs = [a for a in record.attributes.get(0x80, []) if a.name == stream]  # $DATA
    if not attrs and not record.cdexp_ended:
        raise ValueError(f"MFT record {record.segment} is damaged, and where the stream lies is lost with it")
    if not attrs or attrs[0].header.resident:
        raise ValueError("the stream is resident in the MFT record, so it has no file slack")
    size, allocated = record.size(stream), record.size(stream, allocated=True)
    fh = record.open(stream, allocated=True)
    fh.seek(size)
    return fh.read(min(allocated - size, MAX_SLACK))


def slack_layout(volume: Volume, entry, data: bytes, stream: str = "") -> dict:
    """Where a stream's slack (`data`, from files.slack) lies: the file's end, its last sector's end (the boot
    sector's sector size) and its last cluster's, with the non-zero bytes in each part. RAM slack, from the file's
    end to its sector's, is what Windows wrote with the file's last sector (zeros since Windows 2000's NTFS, or what
    the writer's buffer held); the rest of the cluster is what the clusters held before."""
    record = ntfs_record(volume.fs, entry["ref"])
    size, allocated = record.size(stream), record.size(stream, allocated=True)
    try:
        volume.fh.seek(0x0B)
        sector = int.from_bytes(volume.fh.read(2), "little")
    except OSError:
        sector = 0
    sector = sector if sector in (512, 1024, 2048, 4096) else 512
    sector_end = min(-(-size // sector) * sector, allocated)
    ram, rest = data[:sector_end - size], data[sector_end - size:]
    return {"file_end": size, "sector_size": sector, "sector_end": sector_end, "cluster_end": allocated,
            "slack_bytes": len(data), "nonzero_count": len(data) - data.count(0),
            "ram_slack_bytes": len(ram), "ram_slack_nonzero": len(ram) - ram.count(0),
            "read_whole": len(data) == allocated - size}


def exportable_extras(entry) -> list[str]:
    """Attributes exported along with an entry besides streams: its extended attributes (EA_TARGET), a
    directory's unnamed $DATA attribute (DIR_DATA_TARGET), which only hidden data would be in, and a partly
    recalled deduplicated file as it was before it was last written to (BEFORE_RECALL_TARGET)."""
    raw = entry["ntfs"] if "ntfs" in entry.keys() else None
    if not raw:
        return []
    extra = json.loads(raw)
    if entry["ref"] is not None and entry["ref"] < 24 and entry["path"] != "/":
        return []
    return ([EA_TARGET] if "ea" in extra else []) + ([DIR_DATA_TARGET] if "dir_data" in extra else []) + \
        ([BEFORE_RECALL_TARGET] if extra.get("dedup_recalled") else [])


def target_suffix(stream: str) -> str:
    """How an export target is named next to its file or directory: NAME[STREAM], NAME[$EA], NAME[$DATA],
    NAME[before-recall]."""
    return {EA_TARGET: "$EA", DIR_DATA_TARGET: "$DATA", BEFORE_RECALL_TARGET: "before-recall"}.get(stream, stream)


def target_shown(path: str, stream: str) -> str:
    """How an export target is written in the manifest and logs: PATH:STREAM, PATH::$EA, PATH::$DATA,
    PATH::before-recall."""
    return path + (stream if stream in EXTRA_TARGETS else f":{stream}" if stream else "")


MAX_CLUSTERS_CHECKED = 1 << 24    # clusters of a deleted file looked up in $Bitmap at most (UDF's and QNX6's too)


SHARED, SHARED_UNKNOWN = "shared", "not known"


def ntfs_shared(entry, stream: str = "") -> str:
    """SHARED where another deleted file names some of the clusters of a deleted NTFS file's stream too, SHARED_UNKNOWN
    where not all of them were compared, else "" (index._mark_claims)."""
    extra = json.loads((entry["ntfs"] if "ntfs" in entry.keys() else None) or "{}")
    return SHARED if stream in (extra.get("shared_with") or {}) else SHARED_UNKNOWN if extra.get("shared_unchecked") else ""


def ntfs_shared_with(entry, index) -> dict[str, str]:
    """{stream: the path of another deleted file that names some of its clusters too}."""
    found = {}
    for stream, other in (json.loads(entry["ntfs"] or "{}").get("shared_with") or {}).items():
        row = index.db.execute("SELECT path FROM entries WHERE ref = ? AND deleted = 1 ORDER BY id LIMIT 1",
                               (other,)).fetchone()
        found[stream] = row["path"] if row else f"(MFT record {other})"
    return found


def ntfs_clusters_in_use(fs, record, shared: str = "") -> dict | None:
    """For a deleted NTFS file: how many of the clusters its record still names are in use again now ($Bitmap), and
    what that says of its contents. A deleted file's record names its old clusters, and its contents read from them
    whatever they hold now: Windows frees them at deletion and gives them to any later file (the MCP server's round
    r1218: a deleted QuickCrypto.ini read as 200 bytes, with nothing to say whether they were its own). None for a
    resident file (its contents are in the record) or one whose runs cannot be read. `shared`: ntfs_shared's
    answer for it."""
    try:
        runs = [(lcn, count) for lcn, count in record.dataruns("") if lcn is not None]
    except Exception:
        return None
    if not runs:
        return None
    total, used, whole = _clusters_marked(fs, runs)
    state = ("free now: most likely still this file's contents, though nothing marks them its own" if not used else
             f"{used} of {total} in use again now: those hold a later file's contents, not this one's"
             if used < total else "all in use again now: what is read there is a later file's, not this one's")
    if shared and not used:
        state = ("free now, but another deleted file names some of them too: one was written over the other, so these "
                 "contents may be that one's" if shared == SHARED else
                 "free now; whether another deleted file was written over them is not known: the volume's deleted files "
                 "name too many clusters for all to be compared")
    if not whole:       # past the clusters looked up, or past the end of $Bitmap: "free now" would be a guess
        state = f"not all of its clusters could be looked up; of {total} looked up, {used} are in use again now"
    return {"clusters": total, "in_use_now": used, "contents": state}


def _clusters_marked(fs, runs) -> tuple[int, int, bool]:
    """(clusters looked up, how many $Bitmap marks in use, whether all of the runs' were looked up)."""
    bitmap = fs.mft.get("$Bitmap").open()
    total = used = 0
    whole = True
    for lcn, count in runs:
        if lcn < 0 or count > MAX_CLUSTERS_CHECKED - total:
            whole = False
        count = min(count, MAX_CLUSTERS_CHECKED - total)
        if count <= 0 or lcn < 0:
            continue
        bitmap.seek(lcn // 8)
        raw = bitmap.read((lcn + count - 1) // 8 - lcn // 8 + 1)
        held = min(count, max(0, len(raw) * 8 - lcn % 8))       # past the end of $Bitmap nothing is known
        whole = whole and held == count
        used += (int.from_bytes(raw, "little") >> lcn % 8 & (1 << held) - 1).bit_count()
        total += held
    return total, used, whole


RECOVERY_UNKNOWN = "unknown"


def deleted_clusters(volume, entry, stream: str = "", variant: str = "") -> tuple[int, int] | str | None:
    """Whether what is read of a deleted file can be a later file's: (clusters its contents are read from, how many
    of them are in use again now), RECOVERY_UNKNOWN when that cannot be worked out, or None for a live file and for
    contents kept in no cluster (resident in the MFT record, or empty). The bytes of a deleted file read by its path
    or @N came with nothing beside them to say so (asked by the MCP server's session, 2026-12-23). A doubt is
    "unknown", never None: None reads as the file's own contents."""
    other = variant not in ("", "slack", "raw") or stream in EXTRA_TARGETS      # not the file's own data stream
    if not entry["deleted"] or (entry["kind"] != "file" and not other) or variant == "record-slack":
        return None
    try:
        if other:
            return RECOVERY_UNKNOWN
        if volume.fs_type == "ntfs":
            return _ntfs_deleted_clusters(volume.fs, entry, stream)
        if not entry["size"] and not stream:
            return None
        if volume.fs_type in ("fat", "exfat") and not stream:
            # read only while every cluster is free (_open_fat_deleted, ExFAT._still_free): the reader's own word
            from . import fatdeleted

            state = json.loads(entry["ntfs"] or "{}")
            state = state.get("exfat_deleted" if volume.fs_type == "exfat" else "fat_deleted") or {}
            # free, but claimed by another deleted entry too (fatdeleted.Claims): the bytes may be that one's
            if state.get("contents") == fatdeleted.READABLE and not state.get("shared_with") and \
                    not state.get("shared_unchecked"):
                return -(-entry["size"] // volume.fs.cluster_size), 0
        if volume.fs_type in ("udf", "qnx", "jffs2") and not stream:
            return volume.fs.in_use_again(volume.fs.entry(entry["ref"]))
    except Exception:
        pass
    return RECOVERY_UNKNOWN


def overwritten(recovery, what: str = "copy") -> str:
    """deleted_clusters' answer where some of the clusters are known to be in use again, in words; "" for any other."""
    return _reuse_said(recovery, what) if isinstance(recovery, tuple) else ""


def recovery_said(recovery, what: str = "copy", zeros=None) -> str:
    """deleted_clusters' answer in words, where what was read may be a later file's, and what `zeros` (onlyzeros.Zeros)
    saw of the bytes; "" where there is nothing to say."""
    from .onlyzeros import said_of

    said, blank = _reuse_said(recovery, what), said_of(zeros, recovery)
    return f"{said}; {blank}" if said and blank else said or blank and f"deleted: {blank}"


def _reuse_said(recovery, what: str) -> str:
    if recovery is None or not isinstance(recovery, str) and not recovery[1]:
        return ""
    if isinstance(recovery, str):       # not worked out, or another deleted entry claims the same clusters
        return f"deleted: whether its clusters still hold its own bytes is not known, so the {what} may hold a later file's bytes"
    return (f"deleted: {recovery[1]} of its {recovery[0]} cluster(s) are in use again, so the {what} most likely holds "
            f"a later file's bytes")


def _ntfs_deleted_clusters(fs, entry, stream: str) -> tuple[int, int] | str | None:
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    if entry["ref"] is None:
        return RECOVERY_UNKNOWN
    record = ntfs_record(fs, entry["ref"])
    if not record.cdexp_ended:
        return RECOVERY_UNKNOWN
    if not stream and record.attributes.get(ATTRIBUTE_TYPE_CODE.REPARSE_POINT):
        from . import wof

        tag = record.open("", ATTRIBUTE_TYPE_CODE.REPARSE_POINT).read(4)
        if tag != struct.pack("<I", 0x80000017):
            return RECOVERY_UNKNOWN         # deduplicated, in the cloud, ...: kept wholly or partly elsewhere
        stream = wof.STREAM                 # Windows' own compression: the contents are in this stream's clusters
    parts = [a for a in record.attributes.DATA if a.name == stream]
    if not parts:
        return RECOVERY_UNKNOWN
    if all(a.header.resident for a in parts):
        return None
    runs = [(lcn, count) for lcn, count in record.dataruns(stream) if lcn is not None]
    total, used, whole = _clusters_marked(fs, runs)
    if not used and ntfs_shared(entry, stream):
        return RECOVERY_UNKNOWN             # free, but the bytes may be those of another deleted file
    return (total, used) if whole and total else RECOVERY_UNKNOWN


def valid_data_length(record, stream: str = "") -> int | None:
    """ValidDataLength of a non-resident $DATA stream (None if resident or unknown)."""
    try:
        for attr in record.attributes.DATA:
            if attr.name != stream:
                continue
            header = attr.header
            if header.resident or header.lowest_vcn:
                continue
            return header.header.Form.Nonresident.ValidDataLength
    except Exception:
        return None
    return None


def entry_size(fh, entry, stream: str) -> int:
    size = getattr(fh, "size", None)
    if size is None:
        size = entry["size"] if not stream else 0
    return size or 0


class ValidLengthStream(io.RawIOBase):
    """A file stream whose bytes past `valid` read as zeros, as on Windows (NTFS ValidDataLength)."""

    def __init__(self, fh, valid: int):
        super().__init__()
        self.fh, self.valid = fh, valid
        self.size = getattr(fh, "size", None)
        self._pos = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=io.SEEK_SET):
        self._pos = seeking.position(self._pos, self.size or 0, offset, whence)
        return self._pos

    def read(self, n=-1):
        end = self.size if n is None or n < 0 else min(self.size, self._pos + n)
        if end <= self._pos:
            return b""
        out = b""
        if self._pos < self.valid:
            self.fh.seek(self._pos)
            out = self.fh.read(min(end, self.valid) - self._pos)
            if len(out) < min(end, self.valid) - self._pos:
                self._pos += len(out)
                return out
        out += bytes(end - self._pos - len(out))
        self._pos = end
        return out

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)


class RefsStream(io.RawIOBase):
    """One ReFS stream as a seekable file object."""

    def __init__(self, fs, stream):
        self.fs, self.stream, self.pos = fs, stream, 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.stream.size, offset, whence)
        return self.pos

    def readinto(self, buffer):
        data = self.fs.read(self.stream, self.pos, len(buffer))
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)


def _open_refs(fs, entry, stream: str):
    from .refs.minstore import RefsError

    try:
        found = _refs_found_in(fs, entry)
        if found is None:
            raise ContentsUnavailable(f"ReFS entry {entry['path']} not found")
        if found.is_dir:
            if stream:
                raise ValueError(f"no stream named {stream!r}")
            return io.BytesIO(b""), [], fs.cluster
        streams = {escape_lone_surrogates(s.name): s for s in fs.streams(found)}
    except RefsError as exc:
        raise ContentsUnavailable(str(exc)) from None
    if stream not in streams:
        if stream:
            raise ValueError(f"no stream named {stream!r}")
        if found.deleted and found.size:
            raise ContentsUnavailable("the copy of this deleted file left in its directory no longer says where its "
                                      "data is (Windows truncates before deleting, and no whole runs are left in "
                                      "slack); `index-slack --old-pages` looks for older copies that do")
        return io.BytesIO(b""), [], fs.cluster
    s = streams[stream]
    return RefsStream(fs, s), fs.physical_runs(s) if s.inline is None else [], fs.cluster


def _refs_lookup(fs, path: str):
    """fs.lookup for a path as the index stores it: names holding '/' are escaped there (names.escape_component)."""
    from .refs.fs import ROOT

    oid, entry = ROOT, None
    for part in [p for p in path.split("/") if p]:
        if entry is not None and not entry.is_dir:
            return None
        entry = next((e for e in fs.list(oid) if escape_component(e.name).lower() == part.lower()), None)
        if entry is None:
            return None
        oid = entry.file_id[0]
    return entry


def _refs_deleted(fs, entry):
    """A deleted ReFS entry from its directory's node slack, by name and packed file ID."""
    parent = entry["parent_path"] or "/"
    holder = _refs_lookup(fs, parent) if parent != "/" else None
    oid = holder.file_id[0] if holder is not None else 0x600
    for e in fs.deleted(oid):
        if escape_component(e.name) == entry["name"] and fs.pack_id(e.file_id) == entry["ref"]:
            return e
    return None


def _exfat_by_path(fs, entry):
    """Find an exFAT entry set by walking its path (for sets that cross into another cluster)."""
    from .exfat import ExfatError

    directory = None
    parts = [p for p in entry["path"].split("/") if p]
    for depth, part in enumerate(parts):
        last = depth == len(parts) - 1
        matches = [e for e in fs.directory(directory) if escape_component(e.name).lower() == part.lower()
                   and (not last or e.offset == entry["ref"]) and (last or e.is_dir)]
        if not matches:
            raise ExfatError(f"exFAT entry {entry['path']} not found")
        directory = matches[0]
    return directory


def _disk_ranges(volume: Volume, runs, unit: int, start: int, end: int):
    """Absolute disk ranges backing file bytes [start, end), to fetch ahead."""
    for _, at, length in _placed_ranges(getattr(volume, "fetch_at", volume.offset), runs, unit, start, end):
        yield at, length


def _placed_ranges(at: int | None, runs, unit: int, start: int, end: int):
    """(offset in the file, absolute disk offset, length) of what backs file bytes [start, end), of a volume that
    starts at `at`."""
    if at is None:
        return
    position = 0
    for lcn, count in runs:
        length = count * unit
        run_start, run_end = position, position + length
        position = run_end
        if lcn is None or run_end <= start or run_start >= end:
            continue
        lo, hi = max(start, run_start), min(end, run_end)
        yield lo, at + lcn * unit + (lo - run_start), hi - lo


def stream(volume: Volume, disk, entry, size: int | None = None, ads: str = "",
           attr_type: int | None = None, raw: bool = False, before_recall: bool = False,
           start: int = 0, length: int | None = None) -> Iterator[bytes]:
    """A file's contents (or a stream's), read in pieces with the disk ranges they need prefetched ahead; with
    `start` and `length`, only that range of it, read from there (a seek, not a read from the beginning)."""
    fh, runs, unit = open_entry(volume, entry, ads, attr_type, raw=raw, before_recall=before_recall)
    try:
        yield from _stream_open(volume, disk, entry, fh, runs, unit, size, attr_type, start, length)
    finally:
        # An archive member's handle is its own (a fresh view, or a temporary file a RAR member or an external
        # tool's output was decompressed into): closed when read, not left to the garbage collector, which on
        # Windows keeps a temporary file on disk until then. Other file systems' handles may share the volume's.
        if getattr(volume, "fs_type", None) == "archive":
            fh.close()


def _packed(fh, upto: int) -> int:
    """How much of a compressed file's stored bytes to fetch ahead for its first `upto` bytes. They are a little more than
    the contents at most (chunks that did not compress, and their table), so the rest is not theirs: a crafted file can have
    any length of it. What is needed and not fetched here is read when it is come to."""
    return min(fh.prefetch_size, upto + (upto >> 7) + (64 << 10))


def _stream_open(volume, disk, entry, fh, runs, unit, size, attr_type, start, length) -> Iterator[bytes]:
    if size is None:
        size = getattr(fh, "size", None) if attr_type is not None else entry["size"]
    size = size or 0
    if start or length is not None:
        yield from _stream_range(volume, disk, fh, runs, unit, size, start, length)
        return
    if hasattr(fh, "prefetch_size"):  # WOF: the runs describe the compressed stream
        disk.prefetch_ranges(list(_disk_ranges(volume, runs, unit, 0, _packed(fh, size))))
        runs = []
    fetch_limit = min(size, fh.valid) if isinstance(getattr(fh, "valid", None), int) else size
    offset = 0
    prefetched_to = 0
    while True:
        if runs and offset >= prefetched_to and offset < fetch_limit:
            window_end = min(fetch_limit, offset + WINDOW)
            disk.prefetch_ranges(list(_disk_ranges(volume, runs, unit, offset, window_end)))
            prefetched_to = window_end
        data = fh.read(READ)
        if not data:
            break
        offset += len(data)
        yield data
    cut = getattr(fh, "cut", None)
    if cut:
        raise CutShort(f"cut short after {offset} bytes: {cut}")
    if offset < size:
        raise ShortRead(f"short read: only {offset} of {size} bytes could be read (the image ends inside this "
                        f"file's data, or its runs point past the end); the copy is incomplete")


def _stream_range(volume, disk, fh, runs, unit, size: int, start: int, length: int | None) -> Iterator[bytes]:
    """Bytes [start, start + length) of an open file (to its end without a length), prefetched as stream() does.

    The end is the handle's own, as in stream(): where a handle gives more bytes than the recorded `size`, a range
    gives them too, so a file read in ranges is byte for byte the file read whole (the two had differed there: a
    range stopped at the recorded size; asked by the MCP server, 2026-11-12). A handle that ends before the
    recorded size is a short read in both."""
    if start < 0 or (length is not None and length < 0):
        raise ValueError("the offset and length cannot be negative")
    stop = None if length is None else start + length       # where the caller's range ends; None: the file's end
    need = size if stop is None else min(size, stop)        # the recorded bytes of it: fewer is a short read
    if stop is not None and start >= stop:
        return
    if hasattr(fh, "prefetch_size"):    # WOF: the runs describe the compressed stream, read once up to the range's end
        disk.prefetch_ranges(list(_disk_ranges(volume, runs, unit, 0, _packed(fh, need))))
        runs = []
    try:
        fh.seek(start)
    except (OverflowError, ValueError):     # an offset no handle can hold (2^63 and up): past any end
        if start < need:
            raise
        return
    offset = prefetched_to = start
    while stop is None or offset < stop:
        if runs and offset >= prefetched_to and offset < need:
            window_end = min(need, offset + WINDOW)
            disk.prefetch_ranges(list(_disk_ranges(volume, runs, unit, offset, window_end)))
            prefetched_to = window_end
        data = fh.read(READ if stop is None else min(READ, stop - offset))
        if not data:
            cut = getattr(fh, "cut", None)
            if cut:         # past what is there, also where that is all the size recorded (a cut .gz tells no other);
                #             a range that ends in what is there is whole, and does not come here
                raise CutShort(f"cut short after {offset - start} bytes of the range: {cut}")
            if offset < need:
                raise ShortRead(f"short read: only {offset - start} of {need - start} bytes could be read (the "
                                f"image ends inside this file's data, or its runs point past the end)")
            return
        offset += len(data)
        yield data


def fetch_ranges(volume: Volume, entry) -> list[tuple[int, int]] | None:
    """The disk ranges stream() reads for a file's whole contents, from its runs alone: no contents are read. [] when
    its bytes are in its own record, read with it; None where the ranges are not known (a reader that gives no runs, a
    volume not on the disk in one piece, contents that cannot be opened). An archive's members are not opened, as
    opening one can decompress it: only a ZIP's and a plain tar's are known (ArchiveFS.placed)."""
    found = placed(volume, entry)
    return None if found is None else [(at, length) for _, at, length in found[0]]


# File systems whose readers give a file's holes among its runs, so a run's place in the list is its place in the file.
# The others leave holes out.
_RUNS_WITH_HOLES = {"ntfs", "ext", "xfs", "fat", "exfat"}


def placed(volume: Volume, entry, stream: str = "", size: int | None = None,
           attr_type: int | None = None, raw: bool = False) -> tuple[list[tuple[int, int, int]], bool, int] | None:
    """Where a file's contents (or a stream's, of `size`) lie: ([(offset in the file, disk offset, length)], whether
    those offsets in the file are right, its size). They are not for a compressed file, whose runs hold its stored
    bytes, nor where holes are left out of the runs. `raw`: as `cat --raw` reads it, past the
    valid data length too. None where the place is not known, as fetch_ranges says."""
    if size is None:
        size = (json.loads(entry["streams"] or "{}").get(stream) if stream else entry["size"]) or 0
    if not size and attr_type is None:
        return [], True, 0
    if not volume.is_contiguous:
        return None
    try:
        if volume.fs_type == "archive":
            runs = volume.fs.placed(volume.fs.entry(entry["ref"]))
            places = list(_placed_ranges(volume.offset, runs, 1, 0, sum(count for _, count in runs)))
            return (places, False, size) if places else None
        fh, runs, unit = open_entry(volume, entry, stream, attr_type, raw=raw)
        if attr_type is not None:
            size = getattr(fh, "size", None) or 0
        if volume.fs_type == "fat":     # runs of the data area, not of the volume, as owner.py turns them into bytes
            from . import fatdeleted

            base, cluster = fatdeleted.cluster_offset(volume.fs, 2), volume.fs.cluster_size
            runs, unit = [(base + start * cluster, count * cluster)
                          for start, count in getattr(fh, "runlist", None) or []], 1
    except Exception:       # noqa: BLE001 - damaged or refused: its fetch is not known, and the caller says so
        return None
    if isinstance(fh, io.BytesIO) and volume.fs_type != "ntfs":
        return None                     # read already, from a place this does not know (jffs2, cramfs, inline data)
    if isinstance(fh, io.BytesIO) or volume.fs_type == "ntfs" and not runs and type(fh).__name__ == "RangeStream":
        return [], True, size           # (what dissect.ntfs opens a resident attribute as: a range of the record)
    if not runs or getattr(fh, "cdexp_unaligned_bytes", 0):     # or a piece of it no run describes
        return None
    end = getattr(fh, "prefetch_size", None)        # WOF: the runs describe the compressed stream
    if end is None:
        end = min(size, fh.valid) if isinstance(getattr(fh, "valid", None), int) else size
    attributes = (entry["attributes"] if "attributes" in entry.keys() else None) or 0
    held = sum(count for _, count in runs) * unit
    # HFS+ has no holes, and gives whole allocation blocks
    logical = not hasattr(fh, "prefetch_size") and not (volume.fs_type == "ntfs" and attributes & 0x800) and (
        volume.fs_type in _RUNS_WITH_HOLES or size <= held < size + unit or volume.fs_type == "hfs" and
        held >= size and volume.fs.compressed is not None and entry["ref"] not in volume.fs.compressed)
    return list(_placed_ranges(volume.offset, runs, unit, 0, end)), logical, size


def reading_order(volume, items: list, entry=lambda item: item) -> list:
    """`items` in the order in which reading the contents of them all costs least: as they are, but for an archive whose files
    are packed together (ArchiveFS.reading_order). `entry` gives an item's index row."""
    from .archive import ArchiveError, ArchiveFS, Member

    if volume.fs_type != "archive" or len(items) < 2 or type(volume.fs).packed_at is ArchiveFS.packed_at:
        return items

    def member(item):
        try:
            return volume.fs.entry(entry(item)["ref"])
        except ArchiveError:                # said when it is read
            return Member("", "file", 0, None)
    return volume.fs.reading_order(items, member)


SOLID_ORDER = ("the files were read, and are given, in the order they lie in the archive's solid blocks, not by path: by path, a block "
               "would be decompressed again and again")


def prefetch_entries(volume: Volume, disk, entries, batch: int = 256 << 20, progress=None) -> None:
    """Prefetch the contents of many files in parallel batches before copying them one by one.

    Without this, each small file costs at least one sequential round trip. Files larger than
    `batch` are left to stream()'s own windowed prefetch.
    """
    if getattr(volume, "fetch_at", volume.offset) is None:
        return
    pending, pending_bytes, done = [], 0, 0
    entries = list(entries)
    for entry in entries:
        done += 1
        size = entry["size"] or 0
        if size == 0 or size > batch:
            continue
        try:
            fh, runs, unit = open_entry(volume, entry)
        except Exception:
            continue
        if isinstance(fh, ValidLengthStream):
            size = min(size, fh.valid)
        ranges = list(_disk_ranges(volume, runs, unit, 0, size))
        pending.extend(ranges)
        pending_bytes += sum(length for _, length in ranges)
        if pending_bytes >= batch:
            disk.prefetch_ranges(pending)
            pending, pending_bytes = [], 0
            if progress:
                progress(done, len(entries))
    if pending:
        disk.prefetch_ranges(pending)
    if progress:
        progress(len(entries), len(entries))


EFS_BLOCK = 512


def efs_tail(volume: Volume, entry) -> bytes:
    """Ciphertext of an EFS file's last 512-byte block beyond its logical size (b"" if none)."""
    size = entry["size"] or 0
    end = -(-size // EFS_BLOCK) * EFS_BLOCK
    if volume.fs_type not in ("ntfs", "refs") or end == size:
        return b""
    if volume.fs_type == "refs":
        return _refs_efs_tail(volume, entry, size, end)
    try:
        runs = ntfs_record(volume.fs, entry["ref"]).dataruns("")
    except Exception:
        return b""  # resident data: no blocks on disk beyond the size
    unit = volume.fs.cluster_size
    out, position = bytearray(), 0
    for lcn, count in runs:
        run_start, run_end = position, position + count * unit
        position = run_end
        lo, hi = max(size, run_start), min(end, run_end)
        if lo >= hi:
            continue
        if lcn is None:
            out += bytes(hi - lo)
        else:
            volume.fh.seek(lcn * unit + lo - run_start)
            out += volume.fh.read(hi - lo)
    return bytes(out)


def _refs_found(volume: Volume, entry):
    return _refs_found_in(volume.fs, entry)


REFS_REBUILT = ("rebuilt: Windows truncated the file before deleting it; its runs come from the slack of its data "
                "attribute (ReFS 1.x) or the extents its record still holds (3.x), and its size from the directory "
                "entry (the clusters may since hold other data)")


def refs_rebuilt(volume: Volume, entry) -> bool:
    """A deleted ReFS file truncated before its delete, read with its size from the entry (Stream.rebuilt)."""
    from .refs.minstore import RefsError

    if not entry["deleted"] or entry["kind"] != "file":
        return False
    try:
        found = _refs_found_in(volume.fs, entry)
        return found is not None and any(s.name == "" and s.rebuilt for s in volume.fs.streams(found))
    except (RefsError, struct.error, ValueError):
        return False


def _refs_found_in(fs, entry):
    """The ReFS entry an index row names: a live one by its path and its packed file ID (two names that differ only
    in case, or a file and a directory of the same name, each resolve to their own), a deleted one from slack."""
    return _refs_deleted(fs, entry) if entry["deleted"] else fs.lookup(entry["path"], entry["ref"])


def _refs_efs_tail(volume: Volume, entry, size: int, end: int) -> bytes:
    """ReFS: the ciphertext between the file size and the end of its last 512-byte EFS block, from its extents."""
    fs = volume.fs
    try:
        found = _refs_found(volume, entry)
        stream = next((s for s in fs.streams(found) if s.name == ""), None) if found is not None else None
    except Exception:
        return b""
    if stream is None or stream.inline is not None:
        return b""
    unit, out, position = fs.cluster, bytearray(), 0
    for lcn, count in fs.physical_runs(stream):
        run_start, run_end = position, position + count * unit
        position = run_end
        lo, hi = max(size, run_start), min(end, run_end)
        if lo >= hi:
            continue
        out += bytes(hi - lo) if lcn is None else fs.store.read(lcn * unit + lo - run_start, hi - lo)
    return bytes(out)


def efs_metadata(volume: Volume, entry) -> bytes | None:
    """The raw $EFS attribute ($LOGGED_UTILITY_STREAM named "$EFS"): the encrypted file key blobs."""
    if volume.fs_type == "refs":
        try:
            found = _refs_found(volume, entry)
            return volume.fs.efs_metadata(found) if found is not None else None
        except Exception:
            return None
    if volume.fs_type != "ntfs" or entry["ref"] is None:
        return None
    try:
        fh, _runs, _unit = open_entry(volume, entry, "$EFS", 0x100)
    except Exception:
        return None
    size = getattr(fh, "size", None)
    if size is None or size > MAX_EFS:
        raise ContentsUnavailable(f"the $EFS attribute is {size} bytes, more than the {MAX_EFS} bytes read for key "
                                  f"blobs; export it as a raw attribute instead")
    try:
        return fh.read(size)
    except Exception:
        return None


MAX_EFS = 1 << 20   # $EFS holds a few KiB of key blobs (one DDF/DRF per user and recovery agent)
MAX_EA = 1 << 16    # NTFS limits a file's extended attributes to 64 KiB


EA_TARGET = "::$EA"  # an export target that is the raw $EA attribute (extended attributes), not a stream
DIR_DATA_TARGET = "::$DATA"  # a directory's unnamed $DATA attribute (directories have none: hidden data)
BEFORE_RECALL_TARGET = "::before-recall"  # a deduplicated file as the chunk store has it, before its last writes
EXTRA_TARGETS = (EA_TARGET, DIR_DATA_TARGET, BEFORE_RECALL_TARGET)  # export targets that are not streams
DATA_ATTRIBUTE = 0x80


HOLE_MIN = 64 << 10      # a zero chunk at least this long is left as a hole in an exported file
_ZEROS = bytes(HOLE_MIN)


def _seekable(out) -> bool:
    """Whether zeros can be skipped in `out`: a regular file opened by us (not a pipe or stdout)."""
    try:
        return out.seekable() and os.path.isfile(out.name)
    except (AttributeError, TypeError, ValueError, OSError):
        return False


FREE_RESERVE = 1 << 30      # an export stops before it leaves less than this free where it writes
SPACE_CHECK = 64 << 20      # bytes written between checks of the free space


def _path_of_descriptor(fd: int) -> str:
    """The path of the file open as descriptor `fd`, from its Windows handle (GetFinalPathNameByHandleW); OSError
    where it cannot be had."""
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_path = kernel32.GetFinalPathNameByHandleW
    get_path.argtypes = (wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD)
    get_path.restype = wintypes.DWORD
    handle = msvcrt.get_osfhandle(fd)
    size = 1024
    while True:
        buffer = ctypes.create_unicode_buffer(size)
        got = get_path(handle, buffer, size, 0)
        if not got:
            raise ctypes.WinError(ctypes.get_last_error())
        if got < size:
            return buffer.value
        size = got + 1


def _free_space(out) -> int | None:
    """Free bytes on the file system `out` is written to, or None where that cannot be known (a pipe, stdout)."""
    try:
        stats = os.fstatvfs(out.fileno())
        return stats.f_bavail * stats.f_frsize
    except AttributeError:      # Windows has no fstatvfs: ask for the folder the file is in
        try:
            name = getattr(out, "name", None)
            if not isinstance(name, str):
                # a file opened from its descriptor (os.fdopen: every export through OutputDir) is named by that number,
                # and abspath of it raised TypeError, answered None: the free-space guard was off for every such export
                # on Windows (the engineering review's D-603). Its path is asked of the handle instead.
                name = _path_of_descriptor(out.fileno())
            return shutil.disk_usage(os.path.dirname(os.path.abspath(name))).free
        except (AttributeError, TypeError, ValueError, OSError):
            return None
    except (OSError, ValueError, io.UnsupportedOperation):
        return None


def _lost_nodes(volume, entry) -> str:
    """What is lost of a JFFS2 file's nodes: which bytes of it are in no node the flash still holds, so are zeros in a copy; "" for none
    and for any other file (a hole of the file's own has a node, so it is not one of these). Versions that are lost are
    said too, which Linux's cleaning up leaves of whole files as well: those alone do not make a copy a part of one."""
    if getattr(volume, "fs_type", None) != "jffs2" or entry["kind"] != "file":
        return ""
    try:
        found = volume.fs.entry(entry["ref"])
        if not entry["deleted"]:
            return volume.fs.lost_of(found)
        return volume.fs._missing(found, found.ino).strip("; ") if found.ino else ""
    except Exception:           # its contents were read: what is known of them stays, and `clusters` says "unknown"
        return ""


def extract(volume: Volume, disk, entry, out: BinaryIO, size: int | None = None, ads: str = "") -> dict:
    """Copy one file (or NTFS alternate data stream, or EA_TARGET) to `out`, returning its size and hashes.

    The free space where `out` is written is checked every SPACE_CHECK bytes written: a copy that would leave less than
    FREE_RESERVE stops with ENOSPC (callers delete the partial copy). A file that expands to far more than it seemed
    (a decompression bomb inside an archive) cannot fill the disk this way; sparse runs written as holes don't count."""
    md5, sha1, sha256, sha384 = bulkhash.md5(usedforsecurity=False), bulkhash.sha1(usedforsecurity=False), bulkhash.sha256(), bulkhash.sha384()
    total = 0
    holes = _seekable(out)
    marked = False        # the output is marked sparse at its first hole only: a file with none stays ordinary
    pending = 0           # zeros skipped since the last write
    written_since_check = SPACE_CHECK     # check before the first write too

    def copy(chunks, keep: int = 0) -> bytes:
        """Write and hash the chunks (streamed: the size comes from the evidence); return the first `keep` bytes.
        A chunk of zeros is skipped with a seek where the output allows it (and the gap APFS fills is punched out), so a sparse or mostly empty file (a
        2 GB dedup index, a preallocated database) is not written out byte by byte; the bytes read back the same.
        Where the volume cannot hold a hole (NTFS without the sparse flag, FAT, exFAT) the zeros are written, so the
        free-space check counts them."""
        nonlocal total, pending, written_since_check, holes, marked
        head = bytearray()
        for chunk in chunks:
            # zeros are looked for in HOLE_MIN pieces: a reader may hand over a whole file (an archive member) as one
            # chunk, and a chunk with a little data in it would otherwise be written out zeros and all
            view = memoryview(chunk)
            step = HOLE_MIN if holes and len(view) > HOLE_MIN else max(len(view), 1)
            for at in range(0, len(view), step):
                data = view[at:at + step]
                hole = holes and len(data) >= HOLE_MIN and data == _ZEROS[:len(data)]
                if hole and not marked:
                    marked = True
                    holes = hole = sparse.mark_sparse(out)
                if hole:
                    out.seek(len(data), 1)
                    pending += len(data)
                else:
                    if written_since_check >= SPACE_CHECK:
                        free = _free_space(out)
                        if free is not None and free < FREE_RESERVE + len(data):
                            raise OSError(errno.ENOSPC, f"stopped after {total} bytes: only {free} bytes are free "
                                                        f"where the copy is written, and {FREE_RESERVE} are kept free")
                        written_since_check = 0
                    out.write(data)
                    written_since_check += len(data)
                    if pending:     # APFS filled the gap behind the write: give it back
                        sparse.punch_hole(out, out.tell() - len(data) - pending, pending)
                        pending = 0
                md5.update(data)
                sha1.update(data)
                sha256.update(data)
                sha384.update(data)
                total += len(data)
                if len(head) < keep:
                    head += data[:keep - len(head)]
        if pending:
            sparse.set_size(out, out.tell())        # a file that ends in zeros: set its size, since nothing was written there
            sparse.punch_hole(out, out.tell() - pending, pending)       # which APFS fills too
            pending = 0
        return bytes(head)

    def result(notes: str) -> dict:
        gap = look.gap
        return {"size": total, "md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest(),
                "sha384": sha384.hexdigest(), "notes": "; ".join(filter(None, [notes, gap and gap.said()])),
                "not_whole": gap.said() if gap else ""}

    if ads == DIR_DATA_TARGET:
        look = neverread.Look(volume, disk, entry, attr_type=DATA_ATTRIBUTE)
        copy(look.over(stream(volume, disk, entry, attr_type=DATA_ATTRIBUTE)))
        return result("the directory's unnamed $DATA attribute: NTFS never creates one and Windows never shows it, "
                      "so its contents were put there by hand (hidden data)")
    if ads == BEFORE_RECALL_TARGET:
        look = neverread.Look(volume, disk, entry, before_recall=True)
        copy(look.over(stream(volume, disk, entry, before_recall=True)))
        return result("Data Deduplication: the file as the chunk store holds it, before it was last written to (the "
                      "4 KiB units written since optimization as they were then)")
    if ads == EA_TARGET:
        from .ntfsmeta import EA_ATTRIBUTE, parse_eas

        look = neverread.Look(volume, disk, entry, attr_type=EA_ATTRIBUTE)
        head = copy(look.over(stream(volume, disk, entry, attr_type=EA_ATTRIBUTE)), keep=MAX_EA)
        eas, problem = parse_eas(head)
        names = ", ".join(ea["name"] for ea in eas)
        if total > MAX_EA:
            problem = "; ".join(filter(None, [problem, f"{total} bytes, more than NTFS allows ({MAX_EA}): "
                                                       f"names read from the first {MAX_EA} bytes only"]))
        return result(f"extended attributes (raw FILE_FULL_EA_INFORMATION list): {names or 'none'}"
                      + (f"; {problem}" if problem else ""))
    from . import onlyzeros

    notes, cut, zeros = [], False, onlyzeros.of_entry(volume, entry, ads)
    missing: list = []                      # why the copy is not the whole file
    look = neverread.Look(volume, disk, entry, ads, size)
    try:
        copy(onlyzeros.passing(look.over(stream(volume, disk, entry, size=size, ads=ads)), zeros))
    except CutShort as exc:
        cut = True
        missing.append(str(exc))
        notes.append(f"CUT SHORT, not the whole file: the size and the hashes are of the {total} bytes that are there "
                     f"({exc})")
    attributes = entry["attributes"] if "attributes" in entry.keys() else None
    if attributes and attributes & 0x4000 and not ads and getattr(volume, "fs_type", "ntfs") in ("ntfs", "refs"):
        # EFS encrypts in 512-byte blocks: the last block's ciphertext runs past the file size.
        # Without it the end of the file can never be decrypted, so keep the whole block.
        tail = efs_tail(volume, entry) if volume is not None else b""
        if tail:
            out.write(tail)
            for h in (md5, sha1, sha256, sha384):
                h.update(tail)
            total += len(tail)
        notes.append(f"EFS-encrypted: contents are ciphertext (the user's EFS key is needed to decrypt); "
                     f"{total} bytes = whole 512-byte EFS blocks, file size {entry['size']}; "
                     f"key blobs in the $EFS attribute")
    if volume is not None and volume.fs_type == "ntfs" and entry["ref"] is not None:
        try:
            valid = valid_data_length(ntfs_record(volume.fs, entry["ref"]), ads)
        except Exception:
            valid = None
        logical = entry["size"] if not ads else size
        if valid is not None and logical and valid < logical:
            notes.append(f"bytes {valid}-{logical} are past the valid data length and read as zeros, as on "
                         f"Windows (the clusters there may hold older data)")
    gap = look.gap
    if gap:
        notes.append(gap.said())
        missing.append(gap.said())
    lost = _lost_nodes(volume, entry) if not ads else ""
    if lost:
        if entry["deleted"]:            # (damage_passed_said says it of others, below)
            notes.append(lost)
        missing += [note for note in lost.split("; ") if LOST_BYTES.fullmatch(note) or DAMAGED_NODES.fullmatch(note)]
    tag = entry["reparse_tag"] if "reparse_tag" in entry.keys() else None
    if tag == 0x80000017 and not ads:
        notes.append("WOF-compressed: decompressed")
    if tag == _DEDUP and not ads:
        recalled = BEFORE_RECALL_TARGET in exportable_extras(entry)
        notes.append("Data Deduplication: rebuilt from the chunk store" + (
            "; written to since it was optimized (the chunk store keeps the earlier contents: NAME[before-recall])"
            if recalled else ""))
    if (entry["kind"] if "kind" in entry.keys() else None) == "symlink" and not ads:
        link = entry["link"] if "link" in entry.keys() else None
        notes.append(f"Interix symlink (to {link!r}): its stored bytes, not the target" if link
                     else "Interix symlink: its stored bytes, not the target")
    from .replayed import rests_on

    efs_said = any(n.startswith("EFS-encrypted") for n in notes)
    notes += filter(None, ("" if efs_said else encrypted_said(volume, entry, ads), rests_on(volume, entry), damage_passed_said(volume, entry),
                           not_checked_said(volume, entry)) if volume is not None else ())
    return {"size": total, "md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest(),
            "sha384": sha384.hexdigest(), "notes": "; ".join(notes), "cut_short": cut,
            "not_whole": "; ".join(missing), "zeros": zeros}


_UNSAFE = re.compile(r"[\x00-\x1f\x7f/\\]")


_WINDOWS_RESERVED = re.compile(r"^(CON|PRN|AUX|NUL|COM[0-9\u00b9\u00b2\u00b3]|LPT[0-9\u00b9\u00b2\u00b3])(\..*)?$", re.IGNORECASE)
_WINDOWS_UNSAFE = re.compile(r'[<>:"|?*]')


NAME_LIMIT = 255        # a name's length: UTF-16 units on Windows (NTFS, ReFS, exFAT), UTF-8 bytes elsewhere (APFS, ext4)


def _name_length(name: str, windows: bool) -> int:
    return len(name.encode("utf-16-le")) // 2 if windows else len(name.encode("utf-8", "surrogateescape"))


def _fit(name: str, windows: bool) -> str:
    """`name` cut to what the examiner's file system takes (NAME_LIMIT), its extension kept, with `~` and 8 hex
    digits of the whole name's SHA-256 so two long names that share a beginning stay apart. A name that fits is
    returned as it is."""
    if _name_length(name, windows) <= NAME_LIMIT:
        return name
    stem, dot, ext = name.rpartition(".") if "." in name[1:] else (name, "", "")
    if not dot or _name_length(ext, windows) > 16:
        stem, dot, ext = name, "", ""
    tag = "~" + hashlib.sha256(name.encode("utf-8", "surrogateescape")).hexdigest()[:8]
    keep = NAME_LIMIT - _name_length(tag + dot + ext, windows)
    while stem and _name_length(stem, windows) > keep:
        stem = stem[:-1]
    if stem and 0xD800 <= ord(stem[-1]) <= 0xDBFF:      # never end on half of a surrogate pair
        stem = stem[:-1]
    return stem + tag + dot + ext


def _safe_component(name: str, windows: bool = False) -> str:
    name = _UNSAFE.sub("_", name)
    if name in ("", ".", ".."):
        name = name.replace(".", "_") or "_"
    if windows:
        # Names that Windows can't create (reserved devices, trailing dots/spaces, <>:"|?*) are
        # changed so exports work there too; the manifest keeps the original path.
        name = _WINDOWS_UNSAFE.sub("_", name)
        if name != name.rstrip(". "):
            name = name.rstrip(". ") + "_"
        if _WINDOWS_RESERVED.match(name):
            name = "_" + name
    return _fit(name, windows)


MAX_NAME_TRIES = 10_000     # names tried for one file before it is given up (safe_destination)


SEAL_NAME = re.compile(r"cdexp-manifest\.csv\.seal(-[^/\\]*)?\.json", re.IGNORECASE)


class Taken(dict):
    """The output paths of an export, each with the path in the evidence that it holds. `like` gives the first of them whose name differs in case or in the
    form of its accents alone: looked for one by one, 20,000 such pairs of a crafted image took many minutes."""

    def __init__(self, *given):
        super().__init__()
        self._folded: dict[str, str] = {}
        self._forms: dict[str, str] = {}
        for path, was in dict(*given).items():
            self[path] = was

    def __setitem__(self, path, was):
        super().__setitem__(path, was)
        self._folded.setdefault(str(path).casefold(), was)
        self._forms.setdefault(textform.key(str(path)), was)

    def like(self, path) -> str | None:
        return self._folded.get(str(path).casefold()) or self._forms.get(textform.key(str(path)))


def safe_destination(out_dir: Path, entry, taken, windows: bool | None = None, why: list | None = None,
                     anchor=None) -> Path:
    """Where to write `entry` under `out_dir`, without ever escaping it or reusing a path.

    Names come from the evidence and may be hostile ("..", slashes, control characters), so each
    component is sanitized. Different entries can share a path (a deleted file and its live
    replacement, hard links, orphans), so a path already written in this export, or already on
    disk, gets a suffix instead of being overwritten: " (deleted, ref N)" / " (ref N)", then a counter.
    `taken` collects the paths written so far in this export: a set, or a dict that also keeps each one's path in the
    evidence (then a name clash says which file it clashed with). `why` collects why the output name differs from
    the evidence's, for the manifest's notes. With `anchor` (outdir.OutputDir, the output folder held open) what is
    already there is asked of that folder, not of whatever its path names now, and the path is not resolved: the
    result is `out_dir` and the names below it, to be made relative to the held folder.
    """
    root = Path(out_dir) if anchor is not None else Path(out_dir).resolve()

    def there(candidate: Path) -> bool:
        if anchor is not None:
            return anchor.kind(candidate.relative_to(root).parts) is not None
        try:
            # lexists: a dangling link is something there (exists() says False for it, and the exclusive create then
            # failed, an error where the next name would have done: the engineering review's D-312)
            return os.path.lexists(io_path(candidate))
        except OSError:
            # a name this file system refuses to stat (too long: Windows' 255 UTF-16 units checked on ext4 or APFS)
            # is not there. Python 3.14's exists() says False for any OSError, 3.11-3.13's only for four, so the same
            # export raised on those (the Linux session's tier 2 of stable-20261215). Nothing is overwritten on this
            # say-so: the copy is created exclusively (private.create, O_EXCL)
            return False
    if windows is None:
        windows = os.name == "nt"
    original = [p for p in str(entry["path"]).split("/") if p]
    parts = [_safe_component(p, windows) for p in original]
    if why is not None:
        why.extend(_component_reason(before, windows) for before, after in zip(original, parts) if before != after)
    if not parts:
        parts = ["_"]
    if len(parts) > 1 and SEAL_NAME.fullmatch(parts[0]):
        # a folder at the top with a seal's name would stop the manifest's seal (the commit review of eb7c9769)
        fitted = _fit(parts[0] + " (folder)", windows)        # still a name the examiner's file system takes
        if why is not None:
            why.append(f"renamed: folder {parts[0]!r} written as {fitted!r} (the name of the manifest's seal)")
        parts = [fitted, *parts[1:]]
    placed = _directory_parts(root, parts, anchor, windows)
    if why is not None:
        why.extend(f"renamed: folder {before!r} written as {after!r} (a file in the output folder has its name)"
                   for before, after in zip(parts[:-1], placed[:-1]) if before != after)
    parts = placed
    candidate = root.joinpath(*parts)
    # the manifest's seal names are kept for its seals: a file from the evidence named cdexp-manifest.csv.seal.json
    # (or .seal-TIME.json) at the folder's top is renamed, so it cannot pass for, or take the place of, a seal (the
    # commit review of 871375ec)
    reserved = len(parts) == 1 and SEAL_NAME.fullmatch(parts[0]) is not None
    if reserved or candidate in taken or there(candidate):
        if why is not None:
            why.append(f"renamed: {parts[0]!r} is the name of the manifest's seal" if reserved and not (
                candidate in taken or there(candidate)) else _clash_reason(candidate, str(entry["path"]), taken))
        stem, dot, ext = parts[-1].partition(".") if not parts[-1].startswith(".") else (parts[-1], "", "")
        label = f"{'deleted, ' if entry['deleted'] else ''}ref {entry['ref']}" if entry["ref"] is not None else (
            "deleted" if entry["deleted"] else "")
        base = f"{stem} ({label})" if label else stem
        n = 1
        while True:
            name = _fit(f"{base}{'' if n == 1 and label else f' {n}'}{dot}{ext}", windows)
            candidate = root.joinpath(*parts[:-1], name)
            if candidate not in taken and not there(candidate):
                break
            n += 1
            if n > MAX_NAME_TRIES:
                # Every name tried reads as taken: a folder of the path became a file or a link since it was
                # looked at, or the folder holds that many files of this name. Stop: the file is not exported.
                raise ValueError(f"no free output name for {entry['path']} after {MAX_NAME_TRIES} tries")
    # defense in depth against symlinked dirs; with a held folder the opens themselves refuse every link
    if anchor is None and not candidate.resolve().is_relative_to(root):
        raise ValueError(f"refusing to write outside {root}: {entry['path']}")
    if isinstance(taken, dict):
        taken[candidate] = str(entry["path"])
    else:
        taken.add(candidate)
    return candidate


def sidecar_target(out_dir: Path, entry, suffix: str, placed: dict, why: list, anchor=None) -> dict:
    """The entry to place a stream's NAME[STREAM] file by: beside its file's output name where that file was renamed
    in this export (`placed`: evidence path -> (output path, renamed)), so the pair stays together and never
    pairs with an unrelated file of the file's own name already in the folder."""
    where = placed.get(str(entry["path"]))
    if where is None or not where[1]:
        return {**dict(entry), "path": f"{entry['path']}[{suffix}]"}
    output = where[0]
    why.append(f"renamed: written beside its file's output name, {output.name}")
    relative = output.relative_to(Path(out_dir) if anchor is not None else Path(out_dir).resolve()).as_posix()
    return {**dict(entry), "path": f"/{relative}[{suffix}]"}


def _component_reason(name: str, windows: bool) -> str:
    """Why a name from the evidence was changed for the output folder (_safe_component)."""
    if name in ("", ".", ".."):
        return f"renamed: {name!r} is not a file name"
    why = []
    if _UNSAFE.search(name):
        why.append("control characters, / or \\ replaced with _")
    if windows and _WINDOWS_UNSAFE.search(name):
        why.append('characters Windows does not allow in a name (< > : " | ? *) replaced with _')
    if windows and name != name.rstrip(". "):
        why.append("Windows drops a name's trailing dots and spaces")
    if windows and _WINDOWS_RESERVED.match(_WINDOWS_UNSAFE.sub("_", name).rstrip(". ")):
        why.append(f"{name.split('.')[0]} is a reserved device name on Windows")
    if _name_length(name, windows) > NAME_LIMIT or _fit(name, windows) != name:
        unit = "UTF-16 units" if windows else "bytes (UTF-8)"
        why.append(f"longer than this file system's {NAME_LIMIT} {unit} ({_name_length(name, windows)}): shortened, "
                   "with ~ and 8 hex digits of its SHA-256")
    return f"renamed: {name!r}: " + ", ".join(why or ["not a name the output folder takes"])


def _clash_reason(candidate: Path, path: str, taken) -> str:
    """Why `path` cannot have the output name `candidate`: another file of this export has it (named when `taken`
    is a dict), in another case where the output folder does not tell case apart, or it was there already."""
    other = taken.get(candidate) if isinstance(taken, dict) else None
    if other is None and isinstance(taken, dict) and candidate not in taken:
        other = (taken if isinstance(taken, Taken) else Taken(taken)).like(candidate)
    if other is not None and not other.startswith("/"):          # not a file of the evidence: the manifest
        return f"renamed: that output name is {other}'s"
    if other is not None and other != path and other.casefold() == path.casefold():
        return f"renamed: case collision with {other} (the output folder does not tell case apart)"
    if other is not None and other != path and textform.key(other) == textform.key(path):
        return f"renamed: {other} has the same name with its accents stored in another form (the output folder does not tell the two apart)"
    if other is not None and other != path:
        return f"renamed: {other} has the same output name (two names that become one once made valid here)"
    if other is not None:
        return f"renamed: {other} has the same output name (a deleted file and its replacement, or one file's names)"
    if candidate in taken:
        return "renamed: another file of this export has the same output name"
    return "renamed: a file of that name was already in the output folder"


def _directory_parts(root: Path, parts: list[str], anchor=None, windows: bool = False) -> list[str]:
    """`parts` with each parent directory renamed where a file already holds its name.

    On a case-insensitive examiner disk (macOS, Windows) the file /home/User and the directory /home/user are one
    path: with the file written first, nothing under the directory could be exported. Such a directory is written
    as "user (dir)" instead; the manifest keeps each file's real path, and later files of that directory find
    the same renamed directory."""
    out = []
    for part in parts[:-1]:
        here, n = root.joinpath(*out, part), 1

        def a_file_has_it(path: Path) -> bool:
            if anchor is not None:
                return anchor.kind(path.relative_to(root).parts) not in (None, "dir")
            return io_path(path).exists() and not io_path(path).is_dir()

        while a_file_has_it(here):
            # cut to the name limit as every other output name is: a long folder name with " (dir)" added went past
            # it, and its files failed to export (the engineering review's D-312)
            here = root.joinpath(*out, _fit(f"{part} (dir{f' {n}' if n > 1 else ''})", windows))
            n += 1
        out.append(here.name)
    return out + parts[-1:]


EXPORTED: dict[str, int] = {}     # manifest path -> rows written by this process since main() cleared it
NOT_WHOLE: dict[str, int] = {}    # and of those, the copies that are not whole files

# In a manifest row's notes when its `output` is the file's place in an output folder that was held open (an export
# with output_identity): the names below that folder, with "/", never a path of the examiner's machine. A reader of
# the manifest finds the copy beside the manifest by these names and by nothing else (casereport._copy_path).
HELD_OUTPUT = "output is relative to the output folder held open"

MANIFEST_COLUMNS = ["source", "volume", "path", "size", "md5", "sha1", "sha256", "deleted",
                    "btime", "mtime", "ctime", "atime", "extracted_at", "output", "ref", "command", "notes",
                    "tool_version", "sha384", "clusters", "clusters_in_use", "not_whole"]
# The columns a caller's row gives, in order (write_row fills tool_version itself, and sha384 from its keyword): new
# columns go last, so a manifest an older build began keeps its own header and every row in it the same width.
# SHA-384 beside SHA-256 (the post-quantum evidence review, 2026-12-11; the owner's go-ahead): never in place of it.
# clusters and clusters_in_use: of a deleted file (deleted_clusters, 2026-12-23), from write_row's `recovery`.
# not_whole: why the copy is not the whole file it was copied from, empty for every other (not_whole(), below).
MAX_PROBLEM_NOTES = 20                  # an index's problems given in a manifest's notes, at most
ROW_COLUMNS = MANIFEST_COLUMNS[:MANIFEST_COLUMNS.index("tool_version")]

LOST_BYTES = re.compile(r"\d+ of its \d+ bytes are in no node left \(.*", re.DOTALL)      # jffs2.py's
DAMAGED_NODES = re.compile(r"\d+ of its nodes are damaged \(a wrong checksum\), .*", re.DOTALL)                 # jffs2.py's too
# What the notes of a manifest without the not_whole column say of a copy that is not the whole file: how each such
# note begins, or the whole of it. The one list of them, for not_whole(). A new kind of note needs a line here
# too: a manifest an older build began has no such column, whichever build adds the row.
NOT_WHOLE_NOTES = (re.compile(r"CUT SHORT, not the whole file\b.*", re.DOTALL),
                   re.compile(r"deleted: \d+ of its \d+ cluster\(s\) are in use again, so the copy most likely holds a "
                              r"later file's bytes"),
                   LOST_BYTES, DAMAGED_NODES,
                   re.compile(r"(up to )?\d+ of (its \d+ bytes|the bytes it is stored in|the bytes read for it) lie on "
                              r"sectors the acquisition could not read, .*", re.DOTALL))
# recovery_said of RECOVERY_UNKNOWN: as it begins now, and in the rows of builds before 2026-12-23's evening
UNKNOWN_NOTE = "deleted: whether its clusters still hold its own bytes is not known"
UNKNOWN_NOTES = (UNKNOWN_NOTE, "deleted: whether its clusters are in use again is not known")


def not_whole(row: dict) -> str:
    """Why a manifest row's copy is not the whole file it was copied from, or "" when nothing is known against it.
    `row` is the row by column names. The not_whole column decides where the row has one, whatever its notes say: they
    can quote names from the evidence. A row without one (an older build's manifest, or a row an older build added to a
    newer one) is told by its notes (NOT_WHOLE_NOTES)."""
    said = row.get("not_whole")
    if said is not None:
        return said.strip()
    return "; ".join(note for note in (row.get("notes") or "").split("; ")
                     if any(known.fullmatch(note) for known in NOT_WHOLE_NOTES))


def not_known_whole(row: dict) -> str:
    """Why it cannot be told whether a deleted file's copy holds that file's own bytes, or "": its clusters could not
    be compared with those in use now, or the build that copied it did not compare them. Never of a copy known not to be
    whole (not_whole), nor of one whose row has no copy."""
    if (row.get("deleted") or "").strip().lower() not in ("1", "true") or not row.get("output") or not_whole(row):
        return ""
    if row.get("clusters") is not None:
        return UNKNOWN_NOTE if row["clusters"] == RECOVERY_UNKNOWN else ""
    if any(note in (row.get("notes") or "") for note in UNKNOWN_NOTES):
        return UNKNOWN_NOTE
    return "deleted: this manifest does not say whether its clusters were in use again"


def open_manifest(path, anchor=None, sources=None, problems=()):
    """Open cdexp-manifest.csv for appending. Returns (file, write_row). With `anchor` (outdir.OutputDir, the output
    folder held open) it is read and appended relative to that folder, never by its path.

    A new file gets the current header. An existing file keeps its own column set: a manifest
    written by an older version without the `notes` column gets rows without it, so one file never
    mixes column counts. `problems` (Index.problems) of the volume copied from are in the notes: the first
    MAX_PROBLEM_NOTES of them in the first row written, how many in every row (a manifest is read long after, without
    cdexp, and a note can be long). `tool_version` (the exact build, cdexp/build.py) is filled here, not by the callers. Text cells a spreadsheet would run as a formula get one ' in front, as in the other CSV
    outputs (ops._cell): a file name like '=HYPERLINK(...)' reaches the notes and output columns.
    """
    import csv

    from .ops import _cell

    columns = MANIFEST_COLUMNS
    shown, path = path, io_path(path)       # a long export folder on Windows (io_path)
    if anchor is not None:
        name = [Path(shown).name]
        began = anchor.head(name) or b""
        if began:
            header = next(csv.reader([began.decode("utf-8", "replace").split("\n", 1)[0].rstrip("\r")]), None)
            if header and header == MANIFEST_COLUMNS[:len(header)]:
                columns = header
        new = not began
        handle = anchor.append(name)
    else:
        if path.exists() and path.stat().st_size:
            with open(path, newline="", encoding="utf-8") as existing:
                header = next(csv.reader(existing), None)
            if header and header == MANIFEST_COLUMNS[:len(header)]:
                columns = header
        new = not path.exists() or not path.stat().st_size
        if not path.exists():
            # made private as the files it lists are, not by the folder's list (which a later loosening reaches): the
            # Windows x64 session's check of fc7e0596; appended to as it is when it is there already
            try:
                handle = io.TextIOWrapper(private.create(path), newline="", encoding="utf-8")
            except FileExistsError:
                handle = open(path, "a", newline="", encoding="utf-8")
        else:
            handle = open(path, "a", newline="", encoding="utf-8")
    writer = csv.writer(handle)
    if new:
        writer.writerow(columns)
    from . import build

    key = str(Path(shown).resolve())
    told: list = []                     # the problems given in full already

    def write_row(row, sha384=None, recovery=None, zeros=None, not_whole=""):
        """Write a row; the reason its copy is not the whole file it was copied from is returned ("" for any other):
        `not_whole` (extract's), and what `recovery` says of a deleted file."""
        EXPORTED[key] = EXPORTED.get(key, 0) + 1     # for the examination record (case.py)
        values = list(row)[:len(ROW_COLUMNS)]
        values += [""] * (len(ROW_COLUMNS) - len(values))
        cells = dict(zip(ROW_COLUMNS, values), tool_version=build.version(),   # the build that wrote each row
                     sha384=sha384 or "")
        if recovery is not None:                # a deleted file's copy, which may hold a later file's bytes
            count, used = (recovery, recovery) if isinstance(recovery, str) else recovery
            cells.update(clusters=count, clusters_in_use=used)
            cells["notes"] = "; ".join(filter(None, [str(cells["notes"]), recovery_said(recovery, zeros=zeros)]))
            not_whole = "; ".join(filter(None, [not_whole, overwritten(recovery)]))
        cells["not_whole"] = not_whole
        if not_whole:
            NOT_WHOLE[key] = NOT_WHOLE.get(key, 0) + 1
        if "notes" in columns:
            from .blob import not_pinned_lines

            # a file read from a source with no strong version marker says so in its own row: of its own disk's
            # sources where the caller knows them (`sources`: the GUI, which holds many disks, says only the exported
            # disk's; the commit review of F2 noted every opened source in every manifest), else of what this
            # process opened (a command opens the disks it names)
            said = "; ".join("source " + line for line in (sources() if sources is not None else not_pinned_lines()))
            if problems:
                count = f"{len(problems)} problem{'s' if len(problems) > 1 else ''} noted when the volume was indexed"
                text = f"{count}, given in the first row of this export" if told else \
                    f"{count}: " + " | ".join(problems[:MAX_PROBLEM_NOTES])
                told.append(True)
                said = "; ".join(filter(None, [said, text]))
            if said:
                cells["notes"] = f"{cells['notes']}; {said}" if cells["notes"] else said
        writer.writerow([_cell(cells.get(column, "")) for column in columns])
        return not_whole
    return handle, write_row


def export_efs_metadata(volume: Volume, entry, out_dir, taken: set, anchor=None):
    """Write an EFS file's $EFS attribute next to it as NAME[$EFS]. Returns (path, size, hashes) or None. With
    `anchor` (outdir.OutputDir) it is made relative to the open output folder."""
    attributes = entry["attributes"] if "attributes" in entry.keys() else None
    if not (attributes and attributes & 0x4000) or volume.fs_type not in ("ntfs", "refs"):   # elsewhere 0x4000 is not EFS
        return None
    data = efs_metadata(volume, entry)
    if not data:
        return None
    target = dict(entry)
    target["path"] = f"{entry['path']}[$EFS]"
    destination = safe_destination(out_dir, target, taken, anchor=anchor)
    if anchor is not None:
        with anchor.create(destination.relative_to(Path(out_dir)).parts) as out:
            out.write(data)
    else:
        private.make_dirs(destination.parent)
        with private.create(io_path(destination)) as out:     # never overwrite; the umask's 0600, on Windows too
            out.write(data)
    return destination, len(data), {name: hashlib.new(name, data, usedforsecurity=False).hexdigest() for name in ("md5", "sha1", "sha256", "sha384")}


def allocated_bytes(volume, entry) -> int | None:
    """The bytes of the volume a file's contents take: the sum of its data runs that are on the disk (a sparse
    file's holes take none, a compressed file's runs are the compressed ones), which is what reading it whole reads
    from the disk. 0 for an empty file; None for a directory, and where it is not known: contents kept in the file's
    own record (NTFS resident data, ext inline data), a reader that gives no runs, or contents that cannot be opened
    (asked by the MCP server, 2026-11-11: a logical size is no upper bound on what a hashed diff reads)."""
    if entry["kind"] != "file":
        return None
    if not entry["size"]:
        return 0
    try:
        fh, runs, unit = open_entry(volume, entry)
    except Exception:
        return None
    if not runs and getattr(volume, "fs_type", None) == "fat":
        # a FAT file's clusters are its stream's runlist ((cluster - 2, count), _fat_runs), not volume runs: null
        # for every FAT file before 2026-11-20, though its chain was read (owner reads the same runlist)
        runlist = getattr(fh, "runlist", None)
        if runlist:
            return sum(count for start, count in runlist if start is not None) * volume.fs.cluster_size
    loose = getattr(fh, "cdexp_unaligned_bytes", 0) or 0
    if not runs and not loose:
        return None
    return sum(length for start, length in runs if start is not None) * unit + loose


MAX_TYPE_READS = 100_000     # files find --type reads the start of, at most


def by_type(volume, rows, wanted: frozenset, stop_after: int | None = None) -> tuple[dict, dict]:
    """Of `rows` (index entries), the files whose contents are one of the `wanted` types (filetype.wanted_types):
    ({position in rows: {"file_type", "type_mismatch"}}, counts). The start of each file is read, so the caller gives
    only what its other filters left; at most MAX_TYPE_READS files, and no further once more than `stop_after` match.
    counts: read, matched, unread (could not be opened or read), empty, unrecognized (read, of no type known here),
    not_reached (files past a bound, not read), deleted (matches that are deleted entries)."""
    from . import filetype
    from .unread import unanswered

    counts = dict.fromkeys(("read", "matched", "unread", "empty", "unrecognized", "not_reached", "deleted"), 0)
    kept: dict = {}
    order = list(enumerate(rows))
    if len(order) <= MAX_TYPE_READS and (stop_after is None or len(order) <= stop_after):     # else which are read goes by path
        order = reading_order(volume, order, lambda item: item[1])
    for at, row in order:
        if row["kind"] != "file":
            continue
        if not row["size"]:
            counts["empty"] += 1
            continue
        if counts["read"] + counts["unread"] >= MAX_TYPE_READS or (stop_after is not None and len(kept) > stop_after):
            counts["not_reached"] += 1
            continue
        try:
            fh, _, _ = open_entry(volume, row)

            def read(offset: int, length: int) -> bytes:
                fh.seek(offset)
                return fh.read(length)

            if not read(0, 1):
                raise OSError("no bytes")
            found = filetype.identify(read, row["size"])
        except Exception as exc:    # noqa: BLE001 - one unreadable file is counted and said, never an end to the search
            if unanswered(exc) is not None:         # but the source is gone: every other file would fail like it
                raise
            counts["unread"] += 1
            continue
        counts["read"] += 1
        if found is None:
            counts["unrecognized"] += 1
        elif found["type"] in wanted:
            kept[at] = {"file_type": found["type"], "type_mismatch": filetype.mismatch(row["name"], found)}
            counts["matched"] += 1
            counts["deleted"] += bool(row["deleted"])
    return dict(sorted(kept.items())), counts


def by_type_note(counts: dict) -> str:
    """What a find by type read and did not, in words."""
    note = (f"by type: the start of {counts['read']} file(s) read, {counts['matched']} of the type(s) asked for, "
            f"{counts['unrecognized']} of no type known here")
    if counts["unread"]:
        note += f"; {counts['unread']} file(s) could not be read, so their type is not known"
    if counts["empty"]:
        note += f"; {counts['empty']} empty"
    if counts["not_reached"]:
        note += (f"; {counts['not_reached']} more NOT read (at most {MAX_TYPE_READS} a search, and no more once the "
                 f"result list is full): narrow with the name pattern, --under or the other filters")
    if counts["deleted"]:
        note += (f"; {counts['deleted']} of the matches are deleted: what is read where they were may be another "
                 f"file's")
    return note


def file_type(volume, entry) -> dict:
    """{"file_type", "type_mismatch"} of an index entry from its first bytes (filetype.py); both None for directories,
    empty files and contents that cannot be read (a deleted file whose clusters are in use again); file_type is
    account.NOT_READ where the disk's source did not answer."""
    from . import filetype

    none = {"file_type": None, "type_mismatch": None}
    if entry["kind"] != "file" or not entry["size"]:
        return none
    try:
        fh, _, _ = open_entry(volume, entry)
    except Exception as exc:
        return dict(none, file_type=account.NOT_READ) if unread.unanswered(exc) else none

    def read(offset: int, length: int) -> bytes:
        fh.seek(offset)
        return fh.read(length)
    try:
        return filetype.describe(entry["name"], read, entry["size"])
    except Exception as exc:        # (dissect's errors, which describe leaves)
        return dict(none, file_type=account.NOT_READ) if unread.unanswered(exc) else none
