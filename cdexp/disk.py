"""Disk layout: VHD footer, partitions, LVM logical volumes, and filesystem detection."""

from __future__ import annotations

import errno
import io
import json
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path

from .blob import RemoteError
from .blob import LocalDisk, RemoteDisk
from .unread import Lost, Soft, answered, hard, lost_of, met, place, soft, unanswered, words

VHD_FOOTER = 512
VHD_TYPES = {2: "fixed", 3: "dynamic", 4: "differencing"}


@dataclass
class VhdFooter:
    disk_type: str
    current_size: int


@dataclass
class Volume:
    label: str               # "0", "1", ... or "lvm:VG/LV"
    offset: int | None       # absolute disk offset; None for LVM volumes
    size: int
    description: str
    fh: io.RawIOBase = field(repr=False)
    fs_type: str | None = None
    fs: object = field(default=None, repr=False)
    encryption: str | None = None    # "bitlocker", "luks" or "apfs" (FileVault, in the file system) when encrypted
    unlocked: bool = False
    tree: str | None = None          # optical images: which directory tree (optical.TREES)
    placed_at: int | None = None     # the partition's own offset, once unlocking has moved `offset` past a header
    holds: list = field(default_factory=list, repr=False)   # an APFS container's or ZFS pool's own volumes, by label
    trouble: str | None = None       # why a container's or pool's volumes are not listed
    beside: bool = False             # listed beside the volume the disk starts with: opened by its label, never picked
    replay: object = field(default=None, repr=False)        # LABEL@replayed: what the view was made of (replayed.py)
    header_note: str | None = None   # which of a LUKS2 volume's two headers it was unlocked by, where one is damaged
    aside: bool = False              # listed, but no partition in use has its bytes: check-disk still looks there
    logical: bool = False            # an LVM logical volume itself, not what is found inside one
    name_encoding: str | None = None # the character set the examiner set for its old names (nameencoding.py)
    missing_bytes: int | None = None # how much larger than the volume its file system is, by its own record (ownsize.py)

    @property
    def is_contiguous(self) -> bool:
        return self.offset is not None

    @property
    def fetch_at(self) -> int | None:
        """Where the volume's own bytes lie on the disk, to fetch them ahead: `offset`, or for LABEL@replayed (whose
        reads go through a map, so it is no range of the disk) its volume's. Never where a file's bytes are."""
        return self.replay.at if self.replay is not None else self.offset

    @property
    def place(self) -> int | None:
        """Where the partition table puts the volume (what an index records), whatever unlocking did to `offset`."""
        return self.placed_at if self.placed_at is not None else self.offset


# The largest offset a file can seek to. A partition table can place a partition past it (a GPT's LBAs are 64 bits):
# the seek raised OverflowError, so one such entry kept every volume of the disk from being listed.
MAX_SEEK = (1 << 63) - 1


class SubFile(io.RawIOBase):
    """A window onto a parent file object, so filesystems see offsets relative to their volume."""

    def __init__(self, parent, offset: int, size: int):
        self.parent, self.offset, self.size, self._pos = parent, offset, size, 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=io.SEEK_SET):
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self._pos, io.SEEK_END: self.size}[whence]
        if base + offset < 0:   # as a real file does; otherwise a read would come from before the window
            raise OSError(errno.EINVAL, f"negative seek position {base + offset}")
        self._pos = base + offset
        return self._pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self._pos
        n = max(0, min(n, self.size - self._pos))
        if self.offset + self._pos > MAX_SEEK:      # past any file's end: nothing, as a read past the end gives
            return b""
        self.parent.seek(self.offset + self._pos)
        try:
            data = self.parent.read(n)
        except OSError as exc:
            place(exc, self.offset + self._pos, n)      # where, for whoever says what could not be read
            met(exc, self.parent)
            raise
        self._pos += len(data)
        return data

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)

    def data_ranges(self, offset: int, length: int) -> list[tuple[int, int]]:
        """What of [offset, offset + length) the parent may hold data in (sparse.data_ranges), in window offsets."""
        from .sparse import data_ranges

        start, end = max(0, offset), min(self.size, offset + length)
        if self.offset + start > MAX_SEEK:
            return []
        return [(at - self.offset, n) for at, n in data_ranges(self.parent, self.offset + start, end - start)]


def open_source(source: str, cache_dir: Path | None = None, **kwargs):
    if source.startswith("gcp://"):
        from .gcp import open_reader

        return open_reader(source, cache_dir=cache_dir)
    if source.startswith("ebs://"):
        from .ebs import EbsSnapshotDisk

        return EbsSnapshotDisk(source, cache_dir=cache_dir)
    if source.startswith(("https://", "http://")):
        return RemoteDisk(source, cache_dir=cache_dir, **kwargs)
    return LocalDisk(source)


def read_footer(disk) -> VhdFooter | None:
    if disk.size < VHD_FOOTER or getattr(disk, "cdexp_no_footer", False):
        return None
    disk = soft(disk)                   # an end that cannot be read is no footer's, and not said to have none
    disk.seek(disk.size - VHD_FOOTER)
    footer = disk.read(VHD_FOOTER)
    if footer[:8] != b"conectix":
        return None
    from .archive.tail import foreign_trailer

    if foreign_trailer(disk):       # of a VHD that is a file at the disk's end: it does not say this disk's size
        return None
    disk_type = VHD_TYPES.get(int.from_bytes(footer[60:64], "big"), "unknown")
    return VhdFooter(disk_type, int.from_bytes(footer[48:56], "big"))


STARTS_WITHIN = 0x10000 + 4096      # where the file systems known here keep what they are recognised by


def detect_filesystem(fh, tree: str | None = None):
    """Return (fs_type, fs) for the first parser that accepts the volume, or (None, None).

    `tree` selects one directory tree of an optical image (see optical.py), or names an archive format
    ("archive:zip", ...; see archive/). Where nothing is found and part of what was asked could not be read, what the
    volume holds is not known: `fh.cdexp_unreadable` says so, and `fh.cdexp_unknown` is True."""
    fh = hard(fh)
    seen = soft(fh)
    before = {name: getattr(fh, name, None) for name in ("cdexp_unreadable", "cdexp_note", "cdexp_encrypted")}
    try:
        with answered():
            kind, fs = _detect(fh, seen, tree)
    except OSError as exc:
        if unanswered(exc) is not None:         # nothing is known of the volume, and nothing is said of it
            for name, value in before.items():
                if getattr(fh, name, None) != value:
                    setattr(fh, name, value)
        if not seen.note(exc):
            raise                       # the source did not answer, or a fault of another kind
        kind = fs = None
    except Exception as exc:            # a reader's own fault, on numbers it did not expect: the disk's other volumes are listed
        if unanswered(exc) is not None:
            raise
        kind = fs = None
        fh.cdexp_unreadable = f"its reader failed on what this volume holds ({type(exc).__name__}: {words(exc)})"
    if kind is None and seen.lost and not getattr(fh, "cdexp_unreadable", None) \
            and not getattr(fh, "cdexp_encrypted", None):
        from .archive.tail import _signature

        named = _signature(seen) if tree is None else "not opened"
        fh.cdexp_unknown = named is None
        fh.cdexp_unreadable = (f"{named}: {seen.lost.said()} could not be read" if named else
                               f"what it holds is not known: {seen.lost.said()} could not be read"
                               if seen.missed(0, STARTS_WITHIN) else
                               f"no file system found in what could be read; {seen.lost.said()} could not")
    return kind, fs


def detect_into(vol: Volume) -> None:
    """Detect a volume's file system. One opened without a part it needs, or by a copy of it, says so in `trouble`:
    each reader's `cdexp_not_opened` ([what is missing and why]), and what a boot sector's copy opened; so does one that
    is larger than its volume by its own record (ownsize.py)."""
    from . import ownsize

    vol.fs_type, vol.fs = detect_filesystem(vol.fh, vol.tree)
    if vol.fs is None:
        return
    by_copy = [vol.fh.cdexp_note] if less_sure(vol.fh) or getattr(vol.fh, "cdexp_boot", None) is not None else []
    without = list(getattr(vol.fs, "cdexp_not_opened", None) or ())
    vol.missing_bytes = ownsize.missing(vol)
    larger = [ownsize.words(vol)] if vol.missing_bytes else []
    if by_copy or without or larger:
        vol.trouble = "; ".join(by_copy + [f"opened without {part}" for part in without] + larger)


def less_sure(fh) -> bool:
    """Whether what detect_filesystem recognised rests on a boot sector's or superblock's copy alone, or on what is left of a
    damaged start: it can be what was there before, or what something else holds. One whose own superblock is there, with its
    signature, was recognised by its start: numbers in it that cannot be right, or the marks of something else, change what is
    said of the volume, not whether it is listed. Anybody can write either."""
    return getattr(fh, "cdexp_boot", None) is not None and not getattr(fh, "cdexp_superblock_there", False) \
        or bool(getattr(fh, "cdexp_guessed", False))


def _not_read(fh, what: str, exc: Exception) -> tuple[None, None]:
    """detect_filesystem's answer for a volume that could not be opened, said on `fh` with the reason. A source that did
    not answer is raised: it is no reason to call the volume unreadable."""
    gone = unanswered(exc)
    if gone is not None:
        raise gone
    fh.cdexp_unreadable = f"{what}: {exc}" if what else str(exc)
    return None, None


def _detect(fh, seen: Soft, tree: str | None):
    """detect_filesystem's answer: `seen` is `fh` for what only asks what is there, `fh` for what then opens it."""
    if tree is not None and tree.startswith("archive:"):
        from .archive import ArchiveError, open_archive

        try:
            return "archive", open_archive(fh, tree[8:])
        except (ArchiveError, OSError) as exc:
            return _not_read(fh, "", exc)
    if tree is not None and tree.startswith("apfsmac:"):   # the Mac as it boots: system volume + Data at its firmlinks
        from .apple import AppleError, ApfsLocked, MergedMacFS

        system, data = (int(n) for n in tree[len("apfsmac:"):].split(":"))
        try:
            return "apfs", MergedMacFS(fh, system, data)
        except ApfsLocked:
            fh.cdexp_encrypted = "apfs"   # its Data volume's password opens it (apply_saved_password)
            return None, None
        except (AppleError, ValueError, IndexError) as exc:
            return _not_read(fh, "", exc)
    if tree is not None and tree.startswith("zfs:"):   # one dataset or snapshot of a pool (zfs/volume.py)
        from .zfs.volume import ZfsError, ZfsFS, ZfsLocked

        try:
            return "zfs", ZfsFS(fh, int(tree[4:]))
        except ZfsLocked:
            fh.cdexp_encrypted = "zfs"   # native encryption: its passphrase opens it (apply_saved_password)
            return None, None
        except (ZfsError, OSError) as exc:
            return _not_read(fh, "", exc)
    if tree is not None and tree.startswith("apfs:"):
        from .apple import AppleError, ApfsFS, ApfsLocked

        try:
            return "apfs", ApfsFS(fh, int(tree[5:]))
        except ApfsLocked:
            fh.cdexp_encrypted = "apfs"   # opened with its password by apply_saved_password
            return None, None
        except (AppleError, ValueError, IndexError) as exc:
            return _not_read(fh, "", exc)
    if tree is not None:
        from .optical import OpticalError, OpticalFS, trees
        from .udf import UdfError, UdfFS

        try:
            if tree == "udf":  # our own reader: pycdlib cannot open images without ISO 9660
                return "udf", UdfFS(fh, also_trees=trees(fh))
            return "iso9660", OpticalFS(fh, tree)
        except (OpticalError, UdfError) as exc:
            return _not_read(fh, "", exc)       # shown with the volume, so the reason is not lost
    from . import extfix, fatfix, ntfsfix, xfsfix

    ntfsfix.patch()  # dissect.ntfs drops attributes at the end of full MFT records, and gives some compressed ends raw
    xfsfix.patch()  # dissect.xfs reads unwritten (preallocated) extents as data; B+tree loop checks
    extfix.patch()  # dissect.extfs extent trees and block maps: depth, fan-out and loop checks
    fatfix.patch()  # dissect.fat follows a looping cluster chain forever
    from dissect.extfs import ExtFS
    from dissect.fat import fat
    from dissect.ntfs import NTFS
    from dissect.xfs import XFS

    from .exfat import ExFAT

    from .mftmirror import NoRecords, open_ntfs

    try:
        # Falls back to $MFTMirr's copy of a broken $MFT record 0-3, as Windows does at mount.
        fs, mirrored = open_ntfs(fh)
        fs.cdexp_mirrored = mirrored
        return "ntfs", fs
    except RemoteError:
        raise             # the source did not answer: not "not this file system"
    except Exception as exc:
        seen.note(exc)
        no_records = exc if isinstance(exc, NoRecords) else None
    for name, parser in (("ext", ExtFS), ("xfs", XFS), ("fat", fat.FATFS), ("exfat", ExFAT)):
        try:
            fh.seek(0)
            return name, parser(fh)
        except RemoteError:
            raise             # the source did not answer: not "not this file system"
        except Exception as exc:
            seen.note(exc)
            continue
    from .floppy import bpbless_fat

    try:   # a DOS 1.x floppy: FAT12 with no BIOS parameter block, geometry from its size and media byte
        patched = bpbless_fat(fh)
        if patched is not None:
            fs = fat.FATFS(patched)
            fh.cdexp_note = "DOS 1.x floppy: no BIOS parameter block; geometry from the size and the FAT's media byte"
            return "fat", fs
    except RemoteError:
        raise             # the source did not answer: not "not this file system"
    except Exception as exc:
        seen.note(exc)
    from .floppy import atari_fat

    try:   # an Atari ST disk: FAT12 with a 68000 boot sector
        found = atari_fat(fh)
        if found is not None:
            fs = fat.FATFS(found[0])
            fh.cdexp_note = found[1]
            return "fat", fs
    except RemoteError:
        raise             # the source did not answer: not "not this file system"
    except Exception as exc:
        seen.note(exc)
    from .apple import AppleError, HfsFS, is_hfs

    header = None               # why no volume opens by an HFS+ volume header that is there
    try:
        if is_hfs(seen):
            return "hfs", HfsFS(fh)
    except AppleError as exc:
        _not_read(fh, "", exc)
        header = str(exc)
    except RemoteError:
        raise
    except OSError as exc:
        seen.note(exc)
    from .udf import UdfError, UdfFS

    udf = udf_reason = None
    try:   # UDF on a hard disk partition, as Windows formats it (`format /FS:UDF`; 512-byte blocks)
        udf = None if getattr(fh, "cdexp_no_udf", False) else UdfFS(fh)
    except UdfError as exc:
        if unanswered(exc):
            _not_read(fh, "", exc)
        if not str(exc).startswith("no UDF anchor"):
            udf_reason = str(exc)
    except RemoteError:
        raise
    except OSError as exc:
        seen.note(exc)
    # UDF's anchor is at sector 256, where Btrfs, ReiserFS, UFS2 and others have no structure of their own: one left
    # from an earlier use of the disk opens as UDF does, so theirs are looked for before UDF is taken for the volume
    before = getattr(fh, "cdexp_unreadable", None)
    refused = []                           # [(kind, why)] of one there by its superblock, whose numbers cannot be right
    kind, fs = _detect_by_signature(fh, seen, refused)
    if refused:                 # before UDF, as one whose numbers are right is
        other = _by_other_superblock(fh, seen, *refused[0])
        if other:
            kind, fs = other
        elif kind:
            said = f"its superblock holds numbers that cannot be right ({refused[0][1]}), and no copy of it does better"
            fs.problems.append(said)
            fh.cdexp_note = "; ".join(filter(None, [getattr(fh, "cdexp_note", None), said]))
    if kind:
        fh.cdexp_also_udf = udf is not None
        return kind, fs
    if udf is not None:
        there = getattr(fh, "cdexp_unreadable", None)
        if there != before:
            fh.cdexp_note = "; ".join(filter(None, [getattr(fh, "cdexp_note", None), f"also here: {there}"]))
        fh.cdexp_unreadable = before
        return "udf", udf
    if getattr(fh, "cdexp_unreadable", None) != before:
        return None, None                   # one by its signature that does not open
    # Only now: a header left from before, with its copy, must not go before what is there
    other = header is not None and _by_other_superblock(fh, seen, "hfs", header)
    if other:
        return other
    if udf_reason and not before:
        fh.cdexp_unreadable, fh.cdexp_udf_reason = udf_reason, True
    kind, fs = _xfs_without_agi(fh, seen)
    if kind is None:
        kind, fs = _by_boot_copy(fh, seen)
    if kind is None and not getattr(fh, "cdexp_unreadable", None):
        kind, fs = _by_superblock_copy(fh, seen)
    if kind is None and not getattr(fh, "cdexp_unreadable", None):
        kind, fs = _flash_after_damage(fh, seen)
    if kind is None and no_records and not getattr(fh, "cdexp_note", None):
        fh.cdexp_note = (f"an NTFS boot sector, but no volume opens by it: {no_records}. `cdexp mft-search` looks for its "
                         f"records all over the volume")
    return kind, fs


def _detect_by_signature(fh, seen: Soft, refused: list):
    """_detect's readers that go by a signature at a place of its own, the last it asks. `refused` is given (kind, why) of a
    UFS or QNX volume whose superblock is there and cannot be right."""
    from .refs import open_refs

    refs = open_refs(fh)  # a RefsFS, or the boot record's facts with why the metadata cannot be read
    if refs is not None:
        return "refs", refs
    from .reiserfs import ReiserError, ReiserFS, superblock

    found = superblock(seen)
    if found is not None:
        try:
            return "reiserfs", ReiserFS(fh)
        except (ReiserError, OSError, ValueError, struct.error) as exc:
            where = " (its original layout, the superblock at 8 KiB)" if found["offset"] == 0x2000 else ""
            return _not_read(fh, f"ReiserFS {found['version']}{where}, recognised by its superblock but not read", exc)
    from .erofs import ErofsError, ErofsFS, is_erofs

    if is_erofs(seen):
        try:
            return "erofs", ErofsFS(fh)
        except (ErofsError, OSError, ValueError, struct.error) as exc:
            return _not_read(fh, "EROFS, recognised by its superblock but not read", exc)
    from .f2fs import F2fsError, F2fsFS, is_f2fs

    if is_f2fs(seen):
        try:
            return "f2fs", F2fsFS(fh)
        except (F2fsError, OSError, ValueError, struct.error) as exc:
            return _not_read(fh, "F2FS, recognised by its superblock but not read", exc)
    from .squashfs import SquashfsError, SquashFsFS, is_squashfs

    if is_squashfs(seen):
        try:
            return "squashfs", SquashFsFS(fh)
        except (SquashfsError, OSError, ValueError, struct.error) as exc:
            return _not_read(fh, "SquashFS, recognised by its superblock but not read", exc)
    from .cramfs import CramFS, CramfsError, is_cramfs

    if is_cramfs(seen):
        try:
            return "cramfs", CramFS(fh)
        except (CramfsError, OSError, ValueError, struct.error) as exc:
            return _not_read(fh, "CramFS, recognised by its superblock but not read", exc)
    from .jffs2 import JFFS2, Jffs2Error, is_jffs2

    if is_jffs2(seen):
        try:
            return "jffs2", JFFS2(fh)
        except (Jffs2Error, OSError, ValueError, struct.error) as exc:
            return _not_read(fh, "JFFS2, recognised by its first node but not read", exc)
    from .btrfs import BtrfsError, BtrfsFS, is_btrfs

    if is_btrfs(seen):
        try:
            return "btrfs", BtrfsFS(fh)
        except (BtrfsError, OSError, ValueError, struct.error) as exc:
            return _not_read(fh, "Btrfs, recognised by its superblock but not read", exc)
    from .vmfs import VmfsError, VmfsFS, is_vmfs

    if is_vmfs(seen):
        try:
            return "vmfs", VmfsFS(fh)
        except (VmfsError, OSError, ValueError, struct.error) as exc:
            return _not_read(fh, "VMFS, recognised by its VMware LVM header but not read", exc)
    from .ufs import UfsError, UfsFS, is_ffs

    if is_ffs(seen):
        try:
            fs = UfsFS(fh)
            doubt = fs.doubt()
            if doubt:
                refused.append(("ufs", doubt))
            return "ufs", fs
        except (UfsError, OSError, ValueError, struct.error) as exc:
            refused.append(("ufs", words(exc)))
            return _not_read(fh, "UFS/FFS, recognised by its superblock but not read", exc)
    from .qnxfs import QnxError, QnxFS, is_qnxfs

    if is_qnxfs(seen):
        try:
            return "qnx", QnxFS(fh)
        except (QnxError, OSError, ValueError, struct.error) as exc:
            refused.append(("qnx", words(exc)))
            return _not_read(fh, "QNX4 or QNX6, recognised by its root entry or superblock but not read", exc)
    known = recognize_unread(seen)
    if known:
        fh.cdexp_unreadable = known
    return None, None


def _xfs_without_agi(fh, seen: Soft):
    """An XFS volume whose first allocation group has lost its inode header (AGI): no file needs it. Asked for only where nothing
    else is recognised, as the superblock can be left from an earlier use of the disk."""
    from . import xfsfix

    seen.seek(0)
    head = seen.read(SECTOR_0)
    if head[:4] != b"XFSB" or len(head) < SECTOR_0:
        return None, None
    try:
        fs = xfsfix.without_agi(fh)
    except Exception as exc:
        if unanswered(exc) is not None:
            raise
        fh.cdexp_note = "; ".join(filter(None, [getattr(fh, "cdexp_note", None), (
            f"an XFS superblock is at its start, but no volume opens by it: {words(exc)}")]))
        return None, None
    at = 2 * fs.sb.sb_sectsize
    seen.seek(at)
    sector = seen.read(fs.sb.sb_sectsize)
    why = ("cannot be read" if len(sector) < fs.sb.sb_sectsize else "is all zeros" if not any(sector) else
           "is damaged, or something else")
    fs.cdexp_not_opened = [
        f"the inode header (AGI) of its first allocation group: the sector at byte {at} {why}. Files are found without it. No other "
        "file system is recognised here, but if the volume was formatted again, this is what it held before"
        + (". The marks of something else are here too" if _holds_other(seen, "XFS") else "")]
    return "xfs", fs


def _by_boot_copy(fh, seen: Soft):
    """A FAT32, exFAT or NTFS volume whose boot sector is damaged, by the copy of it these keep. A volume that was
    formatted again can keep the copy of the one before: only where nothing else is recognised, and said. FAT32's and
    exFAT's copies are among the first sectors, which each of the three writes anew: they are newer than one at the end."""
    from . import bootcopy

    size = getattr(fh, "size", None)
    size = fh.seek(0, io.SEEK_END) if size is None else size
    for kind, name, find, open_by in bootcopy.KINDS:
        found = find(fh, size)
        if found is None:
            continue
        if getattr(fh, "cdexp_unreadable", None) or _holds_other(seen, name):
            return None, None
        seen.seek(0)
        head = seen.read(SECTOR_0)
        if head == found[1][:SECTOR_0]:
            continue                        # the boot sector is whole: something else is wrong
        why = ("cannot be read" if len(head) < SECTOR_0 else "is all zeros" if not any(head) else
               "is damaged" if head[3:11] == found[1][3:11] else "holds something else")
        where = f"byte {found[0]}" + (", just after the volume" if found[0] == size else
                                      ", the last sector of the volume" if kind == "ntfs" else "")
        try:
            fs = open_by(fh, found)
        except Exception as exc:
            if unanswered(exc) is not None:
                raise
            fh.cdexp_note = (f"sector 0 {why}, and nothing is recognised; an {name} boot sector's copy is at {where}, but "
                             f"no {name} volume opens by it: {words(exc)}").replace("an FAT32", "a FAT32")
            continue
        fh.cdexp_note = (f"sector 0 {why}: opened by the copy of the {name} boot sector at {where}. No other file "
                         f"system is recognised here, but if the volume was formatted again, this is what it held before")
        if getattr(fh, "cdexp_over", None):
            fh.cdexp_note += f"; {fh.cdexp_over}"
        fh.cdexp_boot = found
        return kind, fs
    return None, None


def _by_superblock_copy(fh, seen: Soft):
    """An HFS+, UFS, QNX6, XFS or ext volume whose superblock is damaged, by the copy it keeps: as _by_boot_copy."""
    from . import bootcopy
    from .qnxfs import EARLIER

    size = getattr(fh, "size", None)
    size = fh.seek(0, io.SEEK_END) if size is None else size
    for kind, name, what, find, open_by in bootcopy.SUPERBLOCKS:
        tried = bootcopy.by_first_that_opens(fh, find(fh, size), open_by)
        if tried is None:
            continue
        if _holds_other(seen, name):
            return None, None
        found, fs, failed = tried
        at, copy, own = found
        seen.seek(own)
        head = seen.read(len(copy))
        why = "cannot be read" if len(head) < len(copy) else "is all zeros" if not any(head) else "is damaged, or something else"
        said = f"the {what} of an {name} volume, at byte {own}, {why}".replace("an UFS", "a UFS").replace("an QNX", "a QNX")
        if failed is not None:
            fh.cdexp_note = "; ".join(filter(None, [getattr(fh, "cdexp_note", None), (
                f"{said}. A copy of it is at byte {at}, but no volume opens by it: {words(failed)}")]))
            continue
        fh.cdexp_note = (f"{said}: opened by the copy of it at byte {at}"
                         + (f", {EARLIER}" if kind == "qnx" else "")
                         + ". No other file system is recognised here, but if the volume was formatted again, this is what "
                           "it held before")
        fh.cdexp_boot = found
        return kind, fs
    return None, None


def _by_other_superblock(fh, seen: Soft, kind: str, why: str):
    """(kind, its reader) of an HFS+, UFS or QNX6 volume by the copy of its superblock, where the first is there and no volume
    opens by it (`why`). None where there is no copy, or it does no better. The marks of something else do not keep it from being
    opened, as they do not keep one whose numbers are right: anyone can write them. They are said."""
    from . import bootcopy
    from .qnxfs import EARLIER
    from .ufs import superblock_at

    size = getattr(fh, "size", None)
    size = fh.seek(0, io.SEEK_END) if size is None else size
    _, name, what, find, open_by = next(one for one in bootcopy.SUPERBLOCKS if one[0] == kind)
    found, fs, _ = bootcopy.by_first_that_opens(fh, find(fh, size), open_by) or (None, None, None)
    if fs is None:
        return None
    # The one whose numbers were read can be at another of UFS's places than the one that this is a copy of
    read_at = superblock_at(seen) if kind == "ufs" else found[2]
    own, marks = read_at == found[2], _holds_other(seen, name)
    fh.cdexp_note = (f"the {what} of this {name} volume, at byte {read_at}, holds numbers that "
                     f"cannot be right ({why}): opened by the {'copy' if found[0] != found[2] else 'one'} at byte {found[0]}" + (f", {EARLIER}" if kind == "qnx" else "")
                     + ("" if own or found[0] == found[2] else f", of one that belongs at byte {found[2]}")
                     + (". The marks of something else are here too" if marks else "")
                     + ". If the volume was formatted again, the copy can be from before")
    fh.cdexp_boot, fh.cdexp_superblock_there, fh.cdexp_unreadable = found, True, None
    return kind, fs


def _flash_after_damage(fh, seen: Soft):
    """A JFFS2 volume whose first node is damaged: each of its nodes says what it is, so the others are read."""
    from .jffs2 import JFFS2, Jffs2Error, after_damage, sound_nodes

    found = after_damage(seen)
    if found is None or _holds_other(seen, "JFFS2"):
        return None, None
    order, at = found
    try:
        fs = JFFS2(fh, order)
        # By what the reader takes of the whole image, not by where the first is, or by a count of its own: nodes made to
        # look like some, or put before the others, must not hide them. One image at a time is held
        other, left = ">" if order == "<" else "<", 0
        if sound_nodes(fs.image, other)[1]:
            here, fs = fs.taken(), None
            fs = JFFS2(fh, other)
            left = fs.taken()
            if left > here:
                order, left = other, here
            else:
                fs = None
                fs = JFFS2(fh, order)
    except (Jffs2Error, ValueError, struct.error):
        return None, None
    said = (f"no JFFS2 node at the start of the volume, where one is: the first whole entry or inode is at byte {at}. "
            "What is before it is damaged, or something else's. No other file system is recognised here"
            + (f". {left} names and inodes of the other byte order are there too, and are not read" if left else ""))
    fh.cdexp_guessed = True
    fh.cdexp_note = "; ".join(filter(None, [getattr(fh, "cdexp_note", None), said]))
    fs.problems.append(said)
    return "jffs2", fs


SECTOR_0 = 512


def _holds_other(seen: Soft, name: str) -> bool:
    """Whether a volume no file system reader opened is something else that is known: encrypted, a container, an array's
    member, a disc, swap, or a file system too damaged to open, other than `name`, whose own boot sector may be there in
    part."""
    from . import lvmvg, mdraid, spaces
    from .apple import is_apfs_container
    from .archive.tail import _signature
    from .optical import trees
    from .zfs.volume import looks_like_zfs

    left = _signature(seen)
    return bool(encryption_left(seen) or is_apfs_container(seen) or looks_like_zfs(seen) or spaces.is_member(seen)
                or mdraid.is_md(seen) or mdraid.is_ddf(seen) or _is_lvm_pv(seen) or lvmvg.is_pv(seen)
                or describe_swap(seen) or trees(seen) or left and not left.startswith(f"{name}, "))


# File systems recognised by their superblock's magic number but not read: named, so a volume is not just blank.
UNREAD_FILESYSTEMS = (
    (1024, struct.pack("<I", 0xF2F52010), "F2FS (Flash-Friendly File System; Android's userdata on many phones)"),
    (1024, struct.pack("<I", 0xE0F5E1E2), "EROFS (Android 10 and later system partitions)"),
    # ReiserFS 3: the superblock at 64 KiB, its magic 52 bytes in (at 8 KiB in 3.5's original layout); Reiser4's
    # master superblock at 64 KiB
    (0x10000 + 52, b"ReIsErFs\0", "ReiserFS 3.5"),
    (0x10000 + 52, b"ReIsEr2Fs\0", "ReiserFS 3.6"),
    (0x10000 + 52, b"ReIsEr3Fs\0", "ReiserFS 3.6 with its journal on another device"),
    (0x2000 + 52, b"ReIsErFs\0", "ReiserFS 3.5 (its original layout, the superblock at 8 KiB)"),
    (0x10000, b"ReIsEr4\0", "Reiser4"),
    # UBI (raw NAND flash's volume layer, under UBIFS): each erase block starts with its erase counter header; a bare
    # UBIFS volume (a UBI volume's contents) starts with a node whose magic is 0x06101831
    (0, b"UBI#", "UBI (raw NAND flash volumes, usually holding UBIFS)"),
    (0, struct.pack("<I", 0x06101831), "UBIFS"),
)


def recognize_unread(fh) -> str | None:
    """What a volume is, when its superblock is one Cloud Disk Explorer recognises but cannot read; else None."""
    for offset, magic, name in UNREAD_FILESYSTEMS:
        try:
            fh.seek(offset)
            if fh.read(len(magic)) == magic:
                return f"{name}, recognised by its superblock"
        except (OSError, ValueError):
            continue
    return None


_LVM_BACKING_SUFFIX = {
    "thin-pool metadata backing": "_tmeta",
    "thin-pool data backing": "_tdata",
    "cache-pool metadata backing": "_cmeta",
    "cache-pool data backing": "_cdata",
}


def _lvm_lv_note(name: str, visible: bool, claims: list) -> str | None:
    """The listing note for one LVM logical volume (for `_lvm_volumes`).

    `claims` is every pool-backing claim on this LV, each a ``(role, pool_lv_name)`` pair from a thin-pool/
    cache-pool segment that named it. A genuine backing LV is non-visible, claimed exactly once, and named exactly
    as LVM names it — ``f"{pool_lv_name}{suffix}"`` for that role (`_tmeta`/`_tdata`/`_cmeta`/`_cdata`); anything
    else is surfaced as "claimed ... (unverified)" so tampered metadata cannot pass a real volume off as
    housekeeping. The hidden-flag note is kept even when a role applies, so a role label never masks that an LV is
    not marked VISIBLE — both facts reach the examiner.
    """
    parts = []
    if claims:
        role, pool_name = sorted(claims)[0]
        expected = f"{pool_name}{_LVM_BACKING_SUFFIX[role]}" if role in _LVM_BACKING_SUFFIX else None
        verified = visible is False and len(claims) == 1 and name == expected
        parts.append(role if verified else f"claimed {role} (unverified)")
    if not visible:
        parts.append("hidden (not marked VISIBLE in LVM metadata)")
    return "; ".join(parts) or None


def _lvm_volumes(pv_fh, pv_offset: int):
    """Yield (label, absolute offset or None, size, file object or None, note) for EVERY logical volume.

    Nothing is dropped. A forensic listing must not hide a volume on the LVM `VISIBLE` flag: that flag lives in
    plaintext metadata an attacker with disk-write access can edit, so hiding on it would let evidence vanish. So
    every LV is surfaced, and `note` explains what it is: a user volume carries None; a thin/cache pool's own
    backing LV is labelled (identified ONLY by a thin-pool/cache-pool segment naming it — never a stray `pool`/
    `data` field on an ordinary segment, which an attacker could add to point at a victim LV); any other non-visible
    LV is labelled "hidden LV"; an LV that cannot be read (a thin-pool container, a type cdexp does not read) is
    listed with fh None and why. So is a physical volume whose metadata cannot be read, or that has none.

    An LV in one piece on this PV gets an absolute offset, and the prefetch planners can work on it. Anything else
    (striped, multi-segment, multi-PV, thin, RAID, a snapshot) is read through `lvmread`'s streams.
    """
    from .lvmread import LvmError, Pv, _kind, groups_of

    try:
        pv = Pv(pv_fh)
    except LvmError:
        return                              # no LVM label
    groups, alone = groups_of([pv])
    if alone:
        yield f"lvm:{pv.id}", None, 0, None, pv.alone
        return
    vg, = groups
    # Pool-backing claims, taken ONLY from a thin-pool/cache-pool segment that names an LV (never a stray
    # `pool`/`data` field on an ordinary segment). Each is (role, pool_lv_name) so _lvm_lv_note can check the LV is
    # named exactly as that pool names its backing, and can see a double claim. Used to LABEL LVs, never to hide
    # them — a forged reference can only mislabel.
    claims = {}
    for pool_name in vg.lvs:
        for segment in vg.segments(pool_name, quiet=True):
            kind = _kind(segment)
            if kind == "thin-pool":
                pairs = (("metadata", "thin-pool metadata backing"), ("pool", "thin-pool data backing"))
            elif kind == "cache-pool":
                pairs = (("metadata", "cache-pool metadata backing"), ("data", "cache-pool data backing"))
            else:
                continue
            for key, role in pairs:
                ref = segment.get(key)
                if isinstance(ref, str):
                    claims.setdefault(ref, []).append((role, pool_name))
    for name in vg.lvs:
        note = _lvm_lv_note(name, vg.visible(name), claims.get(name, []))
        label = f"lvm:{vg.name}/{name}"
        try:
            fh, said = vg.open(name)
            offset = vg.place(name)
            missing = vg.cut_short()
            if missing:
                said.append(missing)
        except LvmError as exc:
            # The thin-pool container (its thin volumes and backing LVs are listed in their own right), an LV whose
            # extents are on a PV not fed here, or one that cannot be read as Linux would. Listed anyway, so nothing
            # is silently dropped, with the reason and no readable file.
            reason = str(exc)
            if "Physical volume not found" in reason:
                reason = reason.split(",", 1)[0]
            detail = f"not independently readable ({reason})"
            if "Physical volume not found" in reason:
                # the LV spans PVs on disks not fed here; point at the multi-PV source that gathers them
                detail += f"; part of a multi-PV volume group — open with vg:DISK1+DISK2#{vg.name}/{name}"
            yield label, None, 0, None, f"{note}; {detail}" if note else detail
            continue
        note = "; ".join([*([note] if note else []), *said, *vg.said]) or None
        yield label, None if offset is None else pv_offset + offset[1], fh.size, fh, note


@answered()
def sector_size(disk) -> int:
    """The disk's logical sector size: what a VHDX says, else 4096 if the GPT header is at byte 4096 (a 4Kn disk
    image), else 512."""
    declared = getattr(disk, "logical_sector", None)
    if declared:
        return declared
    try:
        disk.seek(512)
        at_512 = disk.read(8)
        disk.seek(4096)
        at_4096 = disk.read(8)
    except Exception:
        return 512
    return 4096 if at_4096 == b"EFI PART" and at_512 != b"EFI PART" else 512


_VBR_MARKS = (b"MSDOS", b"MSWIN", b"NTFS", b"FAT", b"EXFAT", b"-FVE-FS-", b"SYSLINUX")  # as dissect's MBR check
_EXTENDED = (0x05, 0x0F, 0x85)


def _mbr_fallback(disk, sector: int, exc: Exception) -> tuple[list, str | None]:
    """When dissect can't read a partition table: the MBR's own entries (and its logical partitions, each EBR read
    once), with the reason, or ([], None) when sector 0 is not an MBR with plausible entries (a bare file system).
    """
    from types import SimpleNamespace

    from .partfix import MAX_EBRS

    noted = getattr(disk, "cdexp_partition_problem", None)   # partfix refused a table dissect recognized
    try:
        disk.seek(0)
        mbr = disk.read(512)
    except RemoteError:
        raise
    except Exception:
        return [], noted
    if len(mbr) < 512 or mbr[510:512] != b"\x55\xaa" or any(m in mbr[3:11] for m in _VBR_MARKS):
        return [], noted
    if mbr[18:38] == b"Hit Esc for .altboot" or mbr[168:174] == b"\r\nQNX ":
        return [], noted
    size = disk.size

    def entries(raw: bytes):
        out = []
        for i in range(4):
            boot, kind = raw[446 + 16 * i], raw[450 + 16 * i]
            start, count = struct.unpack_from("<II", raw, 454 + 16 * i)
            if kind == 0:
                continue
            if boot not in (0x00, 0x80) or not count:
                return None
            out.append((kind, start, count))
        return out

    primary = entries(mbr)
    if not primary or any(start * sector >= size for kind, start, _ in primary if kind != 0xEE):
        return [], noted  # boot code, not a partition table (a partition may run past the end of a truncated image)
    found = []
    for kind, start, count in primary:
        if kind == 0xEE:
            continue      # a GPT's protective entry: nothing to read in it by itself
        if kind not in _EXTENDED:
            found.append(SimpleNamespace(offset=start * sector, size=count * sector, type=kind, name=None))
            continue
        ebr, seen = start, set()
        while ebr and ebr not in seen and len(seen) < MAX_EBRS and ebr * sector < size:
            seen.add(ebr)
            try:
                disk.seek(ebr * sector)
                raw = disk.read(512)
            except RemoteError:
                raise
            except Exception:
                break
            logical = entries(raw) if raw[510:512] == b"\x55\xaa" else None
            if not logical:
                break
            nxt = 0
            for lkind, lstart, lcount in logical:
                if lkind in _EXTENDED:
                    nxt = nxt or start + lstart          # links count from the first EBR
                elif (ebr + lstart) * sector < size:
                    found.append(SimpleNamespace(offset=(ebr + lstart) * sector, size=lcount * sector, type=lkind,
                                                 name=None))
            ebr = nxt
    reason = noted or ("an extended partition chain too deep to follow" if isinstance(exc, RecursionError) else
                       " ".join(str(exc).split())[:200] or type(exc).__name__)
    return found, reason


_FS_MARKS = (b"FAT", b"NTFS", b"EXFAT", b"MSDOS", b"MSWIN")


@answered()
def _mbr_behind_a_boot_header(disk) -> tuple[list, int] | None:
    """(partitions, sector size) when sector 0 is a partition table that also carries a boot-sector header, which
    dissect takes for a file system: a FAT-looking OEM name and BIOS parameter block, but neither FAT size set, so
    it describes no file system, and primary entries that each start at a real boot sector, counted in 512- or
    4096-byte sectors. Seen on an iPod classic formatted by Windows (NPS 2008 iPod0: 4096-byte sectors, the FAT32
    volume at sector 63). None otherwise, so a real superfloppy is never read as a partition table."""
    from types import SimpleNamespace

    try:
        disk.seek(0)
        head = disk.read(512)
    except RemoteError:
        raise
    except Exception:
        return None
    if len(head) < 512 or head[510:512] != b"\x55\xaa" or not any(m in head[3:11] for m in _VBR_MARKS):
        return None
    if struct.unpack_from("<H", head, 22)[0] or struct.unpack_from("<I", head, 36)[0]:
        return None      # a usable FAT boot sector: the volume starts here
    entries = []
    for i in range(4):
        boot, kind = head[446 + 16 * i], head[450 + 16 * i]
        start, count = struct.unpack_from("<II", head, 454 + 16 * i)
        if kind == 0:
            continue
        if boot not in (0x00, 0x80) or not count or not start or kind in _EXTENDED or kind == 0xEE:
            return None
        entries.append((kind, start, count))
    if not entries:
        return None
    for sector in (512, 4096):
        good = True
        for _kind, start, _count in entries:
            try:
                disk.seek(start * sector)
                boot_sector = disk.read(512)
            except RemoteError:
                raise
            except Exception:
                good = False
                break
            if len(boot_sector) < 512 or boot_sector[510:512] != b"\x55\xaa" or not any(
                    m in boot_sector[3:90] for m in _FS_MARKS):
                good = False
                break
        if good:
            return [SimpleNamespace(offset=start * sector, size=min(count * sector, disk.size - start * sector),
                                    type=kind, name=None) for kind, start, count in entries], sector
    return None


# MBR partition types, the ones an examiner meets (the byte is shown in hex, as fdisk and every reference give it: it
# was in decimal with no scheme, and 131 was not recognized as Linux's 0x83; the cdexp MCP server's round r1112)
MBR_TYPES = {0x00: "unused", 0x01: "FAT12", 0x04: "FAT16 under 32 MiB", 0x05: "extended", 0x06: "FAT16",
             0x07: "NTFS, exFAT or HPFS", 0x0B: "FAT32", 0x0C: "FAT32 (LBA)", 0x0E: "FAT16 (LBA)",
             0x0F: "extended (LBA)", 0x11: "hidden FAT12",
             0x12: "OEM recovery or diagnostics", 0x14: "hidden FAT16 under 32 MiB", 0x16: "hidden FAT16",
             0x17: "hidden NTFS", 0x1B: "hidden FAT32", 0x1C: "hidden FAT32 (LBA)", 0x1E: "hidden FAT16 (LBA)",
             0x27: "Windows recovery environment", 0x42: "Windows dynamic disk (LDM)", 0x82: "Linux swap",
             0x83: "Linux", 0x85: "Linux extended", 0x8E: "Linux LVM", 0xA5: "FreeBSD", 0xA6: "OpenBSD",
             0xA8: "Mac OS X (UFS)", 0xA9: "NetBSD", 0xAB: "Mac OS X boot", 0xAF: "Mac OS X HFS+",
             0xBE: "Solaris boot", 0xBF: "Solaris", 0xDE: "Dell utility", 0xEE: "GPT protective",
             0xEF: "EFI system", 0xFB: "VMware VMFS", 0xFC: "VMware swap", 0xFD: "Linux RAID"}


def _from_gpt(disk, table) -> list:
    """The partitions of one GPT copy (gptcheck.Table), with a hybrid MBR's own entries where dissect puts them, so
    each has the number it has when the primary is read."""
    from types import SimpleNamespace
    from uuid import UUID

    from . import gptcheck

    listed = [SimpleNamespace(offset=offset, size=size, type=UUID(bytes_le=kind), name=name)
              for offset, size, kind, name in gptcheck.partitions(table)]
    disk.seek(0)
    mbr, out, placed = disk.read(512), [], False
    for at in range(446, 510, 16) if mbr[510:512] == b"\x55\xaa" else ():
        kind = mbr[at + 4]
        start, count = struct.unpack_from("<II", mbr, at + 8)
        if kind == gptcheck.PROTECTIVE:
            out += [] if placed else listed
            placed = True
        elif kind and count and kind not in _EXTENDED:
            out.append(SimpleNamespace(offset=start * table.sector, size=count * table.sector, type=kind, name=None))
    return out if placed else listed


def _earlier_gpt(listed: list, use: str, read: str) -> str:
    """What volume 0's description says of a whole GPT whose partitions are not listed."""
    return f" (a GPT lists {len(listed)} partitions, and this is {use}: most likely an earlier partitioning; {read}; " \
           f"at:OFFSET opens one, the first starts at byte {listed[0].offset})"


def _leads_to_its_backup(disk, table) -> bool:
    """Whether the other copy a GPT names is there, so that it is this disk's: a tar of a saved GPT (the file
    `sgdisk --backup` writes) has a whole one at its second sector, where a disk's own is."""
    try:
        disk.seek(table.alternate * table.sector)
        head = disk.read(40)
    except (OSError, OverflowError, ValueError):
        return False
    return len(head) == 40 and head[:8] == b"EFI PART" and \
        struct.unpack_from("<Q", head, 24)[0] == table.alternate != 1


def _whole_disk_use(found: list) -> str | None:
    """What a disk with no table in sector 0 is as one volume (`found`: that volume, and those inside it), or None
    when nothing is recognized: a GPT copy left from before must not take the place of what is there now."""
    whole = found[0]
    if len(found) > 1 or whole.description != "whole disk":
        return "a pool, a container or an array's member"
    kind = detect_filesystem(whole.fh)[0]
    if less_sure(whole.fh):
        kind = None         # as a volume by its boot sector's copy alone: older than a GPT that is still whole
    kind = kind or encryption_left(whole.fh) or describe_swap(whole.fh)
    if kind or (getattr(whole.fh, "cdexp_unreadable", None) and not getattr(whole.fh, "cdexp_unknown", False)):
        return f"{kind or 'a file system'} on the whole disk"
    from .mdraid import is_md
    from .spaces import is_member

    if is_md(whole.fh):
        return "a Linux MD RAID member"
    if is_member(whole.fh):
        return "a Storage Spaces member"
    return "an LVM physical volume" if _is_lvm_pv(whole.fh) else None


def _is_lvm_pv(fh) -> bool:
    """Whether LVM's label is in one of the volume's first four sectors, where LVM looks for it."""
    fh = soft(fh)
    fh.seek(0)
    head = fh.read(4 * 512)
    return any(head[at:at + 8] == b"LABELONE" for at in range(0, 2048, 512))


def _trees_or_volume(disk, usable: int, found: list) -> tuple[list, list, str, bool]:
    """An unpartitioned disk with optical descriptors at 32 KiB can start with a volume too: (the trees that keep
    volume 0, the volumes listed beside volume 0, what volume 0's description says of them, whether volume 0 holds no
    file system of its own: encrypted, a pool's or an array's). A volume whose reader opens it is volume 0, and the
    trees that can be read are beside it (iso, iso:TREE), as beside partitions. HFS+ is made to lie under an ISO 9660
    tree on a disc for both Macs and PCs: the trees keep volume 0 then, and with a volume known only by its
    signature."""
    from .archive import FORMAT_NAMES, recognize
    from .archive.start import CANNOT_TELL, FS_LABEL, volume_under
    from .optical import TREE_NAMES

    under = volume_under(SubFile(disk, 0, usable), udf=False)
    if under is None:
        # An archive at the first byte: left from before the disc's image was written, or a tar or zip of one, whose
        # image happens to lie at a whole sector of it
        kind = recognize(Soft(SubFile(disk, 0, min(usable, 16 * 2048))))
        if kind is None:
            return found, [], "", False
        if not any(detect_filesystem(SubFile(disk, 0, usable), tree)[0] for tree in found):
            return [], [], " (an optical image's descriptors are at byte 32768 too, but its trees cannot be read)", False
        label = f"0:{kind}"
        return found, [Volume(label, 0, usable, f"{FORMAT_NAMES[kind]} archive or data beside volume 0",
                              SubFile(disk, 0, usable), tree=f"archive:{kind}", beside=True)], \
            f" (the first bytes are an archive's too, volume {label}; {CANNOT_TELL})", False
    if under.unknown:
        return found, [], f" ({under.what})", False
    beside, reason = [], None
    for tree in found if under.sure else ():
        stream = SubFile(disk, 0, usable)
        if detect_filesystem(stream, tree)[0] is None:
            reason = reason or getattr(stream, "cdexp_unreadable", None)
            continue
        beside.append(Volume(f"iso:{tree}" if beside else "iso", 0, usable,
                             f"{TREE_NAMES[tree]} tree of the optical image beside volume 0", SubFile(disk, 0, usable),
                             tree=tree, beside=True))
    if not under.sure or under.kind == "hfs" and beside:
        why = "as on a disc made for both Macs and PCs, or left from an earlier use of the disk: cdexp cannot tell " \
              "which" if under.sure else CANNOT_TELL
        return found, [Volume(FS_LABEL, 0, usable, f"whole disk, beside the optical image's trees: {under.what}",
                              SubFile(disk, 0, usable), beside=True)], \
            f" (the disk starts with a volume too, {FS_LABEL}: {under.what}; {why})", False
    if beside:
        said = f"an optical image's trees are here too: volume{'s' if len(beside) > 1 else ''} " \
               f"{', '.join(v.label for v in beside)}; {CANNOT_TELL}"
    else:
        said = f"an optical image's descriptors are at byte 32768 too, most likely left from an earlier use of the " \
               f"disk: its trees cannot be read{': ' + reason if reason else ''}"
    return [], beside, f" ({said})", under.kind is None


def _type_text(kind) -> str:
    """A partition's type as the volume list shows it: an MBR type byte in hex with its usual meaning (the meaning
    is the table's word for what should be there, not what is: fs_type says what was found); any other (a GPT type
    GUID or name, an Apple partition map's) as it is."""
    if isinstance(kind, int) and not isinstance(kind, bool) and 0 <= kind <= 0xFF:
        return f"0x{kind:02x} (MBR: {MBR_TYPES.get(kind, 'a type with no usual meaning here')})"
    return str(kind)


@answered()
def volumes(disk, detect: bool = True) -> list[Volume]:
    """List partitions (and LVM logical volumes inside them). A bare filesystem is volume "0"."""
    from dissect.volume.disk import Disk

    if getattr(disk, "l01", None) is not None:
        # An EnCase logical evidence file: its media data is files' data one after another, not a disk; the ltree
        # says which bytes are which file (archive/l01fs.py). Nothing in it is a partition table.
        vol = Volume("0", 0, disk.size, "files of an EnCase logical evidence file (L01)", SubFile(disk, 0, disk.size))
        vol.tree = "archive:l01"
        if detect:
            detect_into(vol)
        return [vol]
    seen = Soft(disk, Lost())       # for what only asks what is there: a damaged part costs what lies in it
    footer = read_footer(seen)
    usable = footer.current_size if footer and footer.disk_type == "fixed" else disk.size

    from . import gptcheck, partfix

    partfix.patch()  # dissect.volume follows EBR loops and trusts the GPT entry count
    result = []
    problem = gpt_note = copies = None
    sector = 512
    try:
        disk.cdexp_partition_problem = None
        disk.cdexp_partition_note = None
    except AttributeError:
        pass
    try:
        sector = sector_size(seen)
        # dissect checks neither CRC of a GPT and never reads its second copy (gptcheck.py)
        sizes = (sector,) if getattr(disk, "logical_sector", None) else (512, 4096)
        copies = gptcheck.check(seen, sizes, usable)
        if copies.sector0 == "protective" and copies.backup is not None:
            partitions = _from_gpt(seen, copies.backup)
            gpt_note = gptcheck.said(copies)
        else:
            with answered():            # an EBR read in vain is a line in dissect's own list of errors
                window = SubFile(disk, 0, disk.size)
                try:
                    partitions = _from_gpt(seen, copies.primary) if gptcheck.cut(copies) else \
                        Disk(window, sector_size=sector).partitions
                finally:                # what partfix says of the table, it left on the stream dissect was given
                    for said in ("cdexp_partition_note", "cdexp_partition_problem"):
                        setattr(disk, said, getattr(window, said, None))
            if copies.sector0 == "protective" and copies.primary is not None and copies.primary.problems:
                gpt_note = f"the primary GPT is damaged ({copies.reason}) and no backup GPT passes its checks: " \
                           "read as it is written"
    except RemoteError:
        raise                       # the source did not answer: not a table that cannot be read
    except Exception as exc:
        seen.note(exc)
        # A table dissect can't read whole (a BSD slice with no disklabel, a stray 0xEE entry, a looping EBR, a
        # GPT with an impossible entry array) must not hide the partitions the MBR does list, nor pass silently.
        behind = _mbr_behind_a_boot_header(seen)
        if behind:
            partitions, sector = behind
            try:
                disk.cdexp_partition_note = (f"sector 0 is a partition table that also carries a boot-sector header; "
                                             f"{sector}-byte sectors")
            except AttributeError:
                pass
        else:
            partitions, problem = _mbr_fallback(seen, sector, exc)

    # An optical image (ISO 9660, UDF): one volume per directory tree, over the whole image. A hybrid ISO
    # (most Linux install media) also has an MBR/GPT whose partitions are listed as well.
    from .archive.start import CANNOT_TELL, archive_beside, volume_under
    from .optical import TREE_NAMES, trees as optical_trees

    front = Soft(SubFile(disk, 0, usable), seen.lost)
    try:
        with answered():
            found_trees = optical_trees(front) if usable >= 64 * 2048 else []
    except Exception as exc:
        seen.note(exc)
        found_trees = []
    beside, said_beside, bare = [], "", False    # what a disk with no partitions carries beside the volume it starts with
    over = None                                  # the archive over the start of a volume that is there
    if found_trees and not partitions:
        found_trees, beside, said_beside, bare = _trees_or_volume(disk, usable, found_trees)
    base = "0" if not partitions else "iso"
    for n, tree in enumerate(found_trees):
        label = base if n == 0 else f"{base}:{tree}"
        vol = Volume(label, 0, usable, f"{TREE_NAMES[tree]} tree of the optical image", SubFile(disk, 0, usable))
        vol.tree = tree
        result.append(vol)
    archive = zipped = unread = None
    table = copies and copies.sector0 is None and \
        (copies.backup or (copies.primary if copies.primary and not copies.primary.problems else None))
    if not partitions and not found_trees:
        # An Amiga hard disk with a Rigid Disk Block: its partitions, each an AmigaDOS volume
        from .archive.retro import rdb_partitions

        amiga = rdb_partitions(front)
        under = volume_under(front) if amiga else None
        for n, part in enumerate(amiga):
            dostype = part["dostype"][:3].decode("latin-1", "replace") + f"\\{part['dostype'][3]}"
            vol = Volume(str(n), part["offset"], part["size"], f"Amiga partition {part['name']} ({dostype})",
                         SubFile(disk, part["offset"], part["size"]))
            vol.tree = "archive:adf"
            if under and under.sure:            # its Rigid Disk Block is in the bytes a volume here does not use
                vol.label, vol.beside = f"0:rdb{n}", True
                beside.append(vol)
            else:
                result.append(vol)
                archive = "rdb"
        if amiga and not archive:
            said_beside += f" (an Amiga Rigid Disk Block is here too, its partitions as volumes 0:rdbN; {CANNOT_TELL})"
    if not partitions and not found_trees and not archive:
        # An archive (zip, tar, tar.gz, 7z, cab, rar, a .gz/.bz2/.xz file): one volume, its file list.
        from .archive import FORMAT_NAMES, locate
        from .archive.tail import a_whole_zip_starts, second_zip, starts_a_zip_without_its_end, tail_zip, volume_at_start

        found, cut = locate(front), False
        second = second_zip(front) if found and found[0] == "zip" else None
        head = Soft(SubFile(disk, 0, second.before), seen.lost) if second else front    # what the first ZIP can be in
        if found and found[0] == "zip" and starts_a_zip_without_its_end(head):
            under = volume_under(front)                 # one that is there is volume 0, and the ZIP beside it (below)
            cut = not a_whole_zip_starts(head)
            if not (under and (under.sure or under.kind)):
                holds, said = volume_at_start(front)
                if holds and not getattr(front, "cdexp_unknown", False):
                    found, zipped, unread = None, second, said          # a ZIP written over a disk's start
                elif table and cut and _from_gpt(seen, table):
                    found = None
        if found and found[0] in ("zip", "adf", "d64"):
            zipped = tail_zip(front)
            if zipped and found[0] == "zip":        # found from its end only: a volume at the start is not hidden by it
                holds, unread = volume_at_start(front)
                found, zipped = (None, zipped) if holds else (found, None)
                if not holds and table and _from_gpt(seen, table):
                    found = None                        # a file of a partition that a GPT copy still places (below)
        if found:
            archive, at = found
            what = f"{FORMAT_NAMES[archive]} archive" if archive not in ("gzip", "bzip2", "xz", "zstd", "adf", "d64",
                                                                         "aff4l") \
                else FORMAT_NAMES[archive] if archive in ("adf", "d64", "aff4l") else f"{archive}-compressed data"
            if at:
                what += f" (self-extracting: {at} bytes of program before it)"
            vol = Volume("0", at, usable - at, what, SubFile(disk, at, usable - at))
            vol.tree = f"archive:{archive}"
            under = archive_beside(front, archive)
            if under and (under.sure or under.kind):
                vol.label, vol.beside = f"0:{archive}", True
                whole_zip = archive == "zip" and starts_a_zip_without_its_end(head) and not cut
                if second:                              # else its reader takes the last ZIP's directory for its own
                    vol.size, vol.fh = second.before, SubFile(disk, 0, second.before)
                over = f"{'a whole ' if whole_zip else ''}{what} lies over its start: volume {vol.label}"
                said_beside += f" (the first bytes are an archive's too, volume {vol.label}: {what}; {CANNOT_TELL})"
                vol.description += " beside volume 0"
                beside.append(vol)
                archive, zipped = None, second or tail_zip(front)
            else:
                if under:
                    vol.description += f" ({under.what})" if under.unknown else \
                        f" (the disk starts with a volume too: {under.what}; {CANNOT_TELL})"
                if second and second.whole and not cut:         # (else it can be a member of the first)
                    vol.description += f" (another one: {second.said}; {second.copy_out})"
                result.append(vol)
    raw_trees: list = []
    if not partitions and not found_trees and not archive:
        # A raw CD image (BIN, MDF: 2352-byte sectors) holds its file system in the sectors' data bytes.
        from .rawcd import CookedStream, SessionView, detect as detect_raw, nrg_tracks

        try:  # a Nero image says where its data track is; other raw images are recognized by their sync
            nrg = [t for t in (nrg_tracks(Soft(SubFile(disk, 0, disk.size), seen.lost)) or []) if t.mode != "audio"]
            raw_track = nrg[0] if nrg else detect_raw(front)
        except Exception as exc:
            seen.note(exc)
            raw_track = None

        def cooked_track():   # a track in a later session: the disc's address space, which its file system counts in
            stream = CookedStream(SubFile(disk, 0, usable), raw_track)
            return SessionView(stream, raw_track.lba) if raw_track.lba > 0 else stream

        cooked = cooked_track() if raw_track else None
        raw_trees = optical_trees(cooked) if cooked is not None and cooked.size >= 64 * 2048 else []
        under = volume_under(front) if raw_trees else None
        if under and under.sure:
            raw_beside = [Volume("rawcd" if n == 0 else f"rawcd:{tree}", None, cooked.size, f"{TREE_NAMES[tree]} tree "
                                 f"of a raw CD image beside volume 0", cooked_track(), tree=tree, beside=True)
                          for n, tree in enumerate(raw_trees)]
            said_beside += f" (a raw CD image starts here too: volume{'s' if len(raw_beside) > 1 else ''} " \
                           f"{', '.join(v.label for v in raw_beside)}; {CANNOT_TELL})"
            beside += raw_beside
            raw_trees = []
        for n, tree in enumerate(raw_trees):
            label = "0" if n == 0 else f"0:{tree}"
            what = f"{raw_track.sector_size}-byte {raw_track.mode} sectors"
            vol = Volume(label, None, cooked.size, f"{TREE_NAMES[tree]} tree of the raw CD image ({what})",
                         cooked_track())
            vol.tree = tree
            if under and n == 0:
                vol.description += f" ({under.what})" if under.unknown else \
                    f" (the disk starts with a volume too: {under.what}; {CANNOT_TELL})"
            result.append(vol)
        if not raw_trees:
            what = f"whole disk (partition table not readable: {problem})" if problem else "whole disk"
            result.append(whole := Volume("0", 0, usable, what, SubFile(disk, 0, usable)))
            # A bare APFS container (a dd of a Mac's container disk, Apple's cryptex images): its volumes
            result.extend(_apfs_volumes(result[-1]))
            result.extend(_zfs_volumes(result[-1]))
            result.extend(_md_volumes(result[-1], SubFile(disk, 0, usable)))
            if table:
                # Sector 0 holds no partition table, but a whole GPT is on the disk: its first sectors were wiped or
                # damaged, or the disk was partitioned once and is used whole now.
                read = gptcheck.said(copies) if copies.backup else f"read from a GPT at byte {table.offset}"
                use, listed = unread or _whole_disk_use(result), _from_gpt(seen, table)
                if use is None and listed:
                    result.clear()
                    partitions = listed
                    gpt_note = ("sector 0 could not be read" if seen.missed(0, 512) else
                                "sector 0 holds no partition table") + f": {read}"
                elif listed:
                    result[0].description += _earlier_gpt(listed, use, read)
            elif copies and copies.sector0 is None and copies.primary is not None:
                result[0].description += (f" (a GPT header at byte {copies.primary.offset} fails its checks: "
                                          f"{copies.reason}; no backup GPT passes them either, so neither is used)")
            if result:
                result.extend(_whole_disk_lvm(result[0]))
                # What only the disk's end still tells, after a GPT was looked for: it takes no partition's place
                result.extend(_zfs_volumes(whole, at_end=True))
                result.extend(_ldm_volumes(whole, None, SubFile(disk, 0, disk.size)))
    if table and (archive or found_trees or raw_trees) and (copies.backup or _leads_to_its_backup(seen, table)):
        listed = _from_gpt(seen, table)     # an archive or a disc's image written over the start of a partitioned disk
        if listed:
            read = gptcheck.said(copies) if copies.backup else f"read from a GPT at byte {table.offset}"
            result[0].description += _earlier_gpt(listed, "what the disk starts with", read)
    said_first = said_beside
    if result:
        result[0].fh.cdexp_no_udf = bare        # the UDF found on it is the one listed beside it
        result[0].fh.cdexp_over = over          # for the note of a volume that only its boot sector's copy opens
    if zipped:
        from .archive.tail import SECOND_LABEL, ZIP_LABEL

        zip_label = SECOND_LABEL if any(v.label == ZIP_LABEL for v in beside) else ZIP_LABEL
        said_first += (f" ({unread})" if unread else "") + f" ({zipped.said}: volume {zip_label})"
        beside.append(Volume(zip_label, zipped.start, zipped.end - zipped.start,
                             "zip archive near the end of the image: a file of volume 0, or what is left of one",
                             SubFile(disk, zipped.start, zipped.end - zipped.start), tree="archive:zip",
                             beside=True))
    if result:
        result[0].description += said_first
        result += beside
        said_first, beside = "", []             # else the disk's partitions come first, from a GPT copy
    from . import disklabel, partsaid

    # What the table names and is not listed yet, after the volumes that are: a number is what an index hangs on
    listed = len(partitions)
    first = 0 if listed else sum(v.label.isdigit() for v in result)
    rest = partsaid.complete(seen, partitions, copies, sector, usable, first)
    if not listed and result:
        whole = result[0]
        label = disklabel.in_sector_0(seen, usable) if whole.description.startswith("whole disk") else None
        whole.description += "".join(f" ({n})" for n in (*rest.notes, label) if n)
        whole.aside = ((whole.offset, whole.size) == (0, usable) and any(not part.aside for part in rest.parts)
                       and not partsaid.holds_a_volume(seen, usable))
        for vol in result[1:]:      # a disc's other trees, and what is listed beside volume 0: the same bytes
            if vol.offset == 0 and (vol.beside or vol.size == usable and vol.tree in TREE_NAMES):
                vol.aside = whole.aside
    on_lvm = ArraysOnLvm()
    for i, part in enumerate(rest.parts, first):
        name = f" {part.name}" if part.name else ""
        desc = f"type={_type_text(part.type)}{name}"
        note = "; ".join(n for n in (gpt_note, getattr(disk, "cdexp_partition_note", None), *rest.notes) if n)
        if note and i == 0:   # how the table was read, said once
            desc += f" ({note})"
        if part.note:
            desc += f" ({part.note})"
        if problem and i < listed:
            desc += f" (from the MBR's own entries; the partition table is not fully readable: {problem})"
        vol = Volume(str(i), part.offset, part.size, desc, SubFile(disk, part.offset, part.size), aside=part.aside)
        result.append(vol)
        try:
            for label, offset, size, fh, note in _lvm_volumes(vol.fh, part.offset):
                description = "LVM logical volume" + (f" ({note})" if note else "")
                if fh is None:   # an LV that cannot be opened (a thin-pool container): listed for transparency, empty
                    fh = SubFile(vol.fh, part.offset, 0)
                    vol.trouble = vol.trouble if "/" in label else note     # the physical volume's own line
                first = next((v for v in result if v.label == label), None)
                if first is not None:
                    # The same VG/LV name on two partitions (a cloned disk, two copies of one system image): each
                    # needs its own label, or both would share one index and `-v` could name only the first.
                    label = f"{label}@p{i}"
                    description += f" (the same name as one on partition {first.lvm_partition})"
                lvm = Volume(label, offset, size, description, fh)
                lvm.lvm_partition, lvm.logical = i, True
                result.append(lvm)
                result.extend(_md_on_lvm(lvm, disk, on_lvm))
        except Exception as exc:
            _lvm_not_listed(vol, exc)
        vol.fh.seek(0)  # the LVM probe moved it; some parsers read from the current position
        result.extend(_apfs_volumes(vol))
        result.extend(_zfs_volumes(vol) or _zfs_volumes(vol, at_end=True))
        result.extend(_md_volumes(vol, SubFile(disk, part.offset, part.size)))
        result.extend(_ldm_volumes(vol, _type_text(part.type), SubFile(disk, 0, disk.size)))

    if listed:
        from .mdraid import table_note

        result[0].description += table_note(SubFile(disk, 0, disk.size), [vol.fh for vol in result])
    if result:
        result[0].description += said_first
    result += beside
    if detect:
        for vol in result:
            _detect_listed(vol)
    for vol in result:
        _say_lost(vol, lost_of(vol.fh))
    if result:
        _say_lost(result[0], seen.lost, "the disk")
    return result


def _say_lost(vol: Volume, lost: Lost | None, what: str = "it") -> None:
    """Say on a listed volume what could not be read while it, or the disk, was asked what it holds, unless said."""
    said = lost.said(vol.description) if lost else ""
    if said:
        vol.description += f" (not all of {what} could be read: {said}; what is there of its volumes is not known)"


def _detect_listed(vol: Volume) -> None:
    """Detect a listed volume's file system; what is said of it goes in its description."""
    detect_into(vol)
    if vol.fs_type and getattr(vol, "ldm_container", False):
        # Probed all the same: the type byte and the private header are the image's to write, so a file
        # system is never hidden on them. Said instead: on a real dynamic disk, what begins here can be a
        # whole simple volume or only the first part of a spanned, striped or RAID-5 one.
        vol.description += (" (a file system found where the dynamic disk's partition begins: it may be a "
                            "whole simple volume, or only the first part of a spanned, striped or RAID-5 "
                            "one; the :ldm volumes are assembled from the disk's database)")
    reason = getattr(vol.fh, "cdexp_unreadable", None)
    if reason:
        vol.description += f" (not readable yet: {reason})"
    note = getattr(vol.fh, "cdexp_note", None)
    if note:
        vol.description += f" ({note})"
    if vol.fs is None and not vol.tree:
        with answered():
            second, known = luks_by_second_header(vol.fh), luks_left(vol.fh)
        if known:
            vol.description += (f" (LUKS2, known by its second header at byte {second}: the first is not there, written "
                                f"over or cleared, or cannot be read)")
        elif second:
            vol.description += (f" (a LUKS2 volume's second header is whole at byte {second}: left from an earlier use, or "
                                "this was written over the start of that volume)")
    if getattr(vol.fh, "cdexp_also_udf", False) and "optical image" not in vol.description:
        from .archive.start import CANNOT_TELL

        vol.description += f" (UDF's structures are here too, and are not listed: {CANNOT_TELL})"
    if vol.trouble and vol.trouble != note and vol.fs is not None and f"({vol.trouble})" not in vol.description:
        vol.description += f" ({vol.trouble})"


LDM_PARTITION_TYPES = ("0x42", "af9b60a0-1431-4f62-bc68-3311714a69ad")    # MBR's dynamic disk; GPT's LDM data


@answered()
def _ldm_volumes(part: "Volume", type_text: str | None, whole) -> list:
    """The volumes of a dynamic disk (an MBR partition of type 0x42, or GPT's LDM data partition) that can be read
    from this disk alone, each its own volume ("LABEL:ldmN", N its place among the group's volumes by name), read
    through a handle of the whole disk (`whole`: the database is at the disk's own offsets). The partition itself is
    still probed for a file system (nothing is hidden on a type byte or a header an image can write), and one found
    there is flagged: it may be only the first part of a spanned, striped or RAID-5 volume. Volumes that need other
    disks are named in `info` with how to open them (ldm:). `type_text` None: a disk without a partition table (its first
    sectors damaged or wiped, or the disk used whole since), which a copy of the private header says was a dynamic one."""
    from .ldm import find_privhead, lone_volumes

    left = ""
    if type_text is None:
        try:
            if find_privhead(whole) is None:
                return []
            left = f"; {_left_there(whole)}"
        except ValueError:
            return []
    elif not any(mark in type_text.lower() for mark in LDM_PARTITION_TYPES):
        return []

    try:
        found = lone_volumes(whole)
    except Exception as exc:
        soft(part.fh).note(exc)
        return []                           # its database not read: the partition is listed as it is
    finally:
        lost_of(part.fh, make=True).join(lost_of(whole))
    if found is None:
        return []                           # a 0x42 partition with no private header: not a dynamic disk
    out = []
    for n, volume, kind, group, missing, stream in found:
        said = f"; {', '.join(missing)} not here: read from the other side of the mirror" if missing else ""
        out.append(Volume(f"{part.label}:ldm{n}", None, stream.size,
                          f"Windows dynamic volume {volume.name!r} ({kind}, disk group {group!r}), read from this "
                          f"disk alone{said}{left}", stream))
    part.ldm_container = "earlier use" not in left
    head = find_privhead(whole)
    if head is not None and head.note:
        part.description += f" ({head.note})"
    part.description += f" (a dynamic disk{left}: its volumes readable from it alone are the :ldm volumes below; info " \
                        "names the others and how to open them)"
    return out


@answered()
def _whole_disk_lvm(whole: "Volume") -> list:
    """The LVM volumes of a physical volume with no partition table: a whole disk, an opened array or volume."""
    out, on_lvm = [], ArraysOnLvm()
    try:
        for label, offset, size, fh, note in _lvm_volumes(whole.fh, 0):
            if fh is None and "/" not in label:         # the physical volume's own line
                whole.trouble = note
            out.append(lvm := Volume(label, offset, size, "LVM logical volume" + (f" ({note})" if note else ""),
                                     fh or SubFile(whole.fh, 0, 0), logical=True))
            out.extend(_md_on_lvm(lvm, getattr(whole.fh, "parent", None), on_lvm))
    except Exception as exc:
        _lvm_not_listed(whole, exc)
    finally:
        whole.fh.seek(0)
    return out


def _lvm_not_listed(vol: "Volume", exc: Exception) -> None:
    """Keeps why the LVM volumes of a physical volume are not all listed: a damaged place as every other one, anything
    else on the volume itself. A source that did not answer is raised."""
    if soft(vol.fh).note(exc):
        return
    said = re.sub(r" at 0x[0-9a-f]+", "", str(exc))[:200]               # an object's address: another each run
    vol.trouble = ("LVM physical volume, its volumes not all listed" if _is_lvm_pv(vol.fh) else
                   "whether it holds LVM volumes is not known") + f": {type(exc).__name__}: {said}"
    vol.description += f" ({vol.trouble})"


@dataclass
class ArraysOnLvm:
    """What was listed from the arrays on one disk's logical volumes. Forged metadata can name one member as many
    volumes, each time with all that lies inside its array, so both are counted, and an array's inside is looked at only
    while there is room: at most one array's own volumes are listed past MAX_INSIDE."""

    MAX_ARRAYS = 256
    MAX_LOOKED = 64
    MAX_INSIDE = 2048

    arrays: int = 0
    inside: int = 0

    def full(self) -> str | None:
        """Why the inside of the next array is not looked at, or None."""
        if self.arrays >= self.MAX_LOOKED:
            return f"{self.MAX_LOOKED} arrays on logical volumes were looked into already"
        if self.inside >= self.MAX_INSIDE:
            return f"{self.inside} volumes inside arrays on logical volumes are listed already"
        return None


def _md_on_lvm(lvm: "Volume", disk, on_lvm: ArraysOnLvm) -> list:
    """The RAID1 array a logical volume is a member of, listed as a partition's is (`_md_volumes`): mdadm takes logical
    volumes as members too. The volume and the array each read through a window of their own, so neither moves the
    other. Nothing in an array opened by the listing itself is looked at for arrays again (see there)."""
    from .mdraid import is_md

    if not lvm.size or getattr(disk, "cdexp_in_array", False):
        return []
    stream = lvm.fh
    try:
        member = is_md(stream)
    finally:
        stream.seek(0)
    if not member:
        return []
    if on_lvm.arrays >= on_lvm.MAX_ARRAYS:
        lvm.description += (f" (a Linux MD RAID member; its array is not listed: {on_lvm.arrays} arrays on logical "
                            "volumes are listed already. md:DISK#NAME opens it)")
        return []
    lvm.fh = SubFile(stream, 0, lvm.size)
    found = _md_volumes(lvm, SubFile(stream, 0, lvm.size), on_lvm.full())
    on_lvm.arrays += bool(found)
    on_lvm.inside += len(found[1:])
    return found


@answered()
def _md_volumes(member: "Volume", fresh, full: str | None = None) -> list:
    """The RAID1 array a volume is a member of, read from it alone ("LABEL:md"), through a handle of its own
    (`fresh`), so reading the array never moves the member's, and what lies inside the array: its partitions
    ("LABEL:md:0") and LVM volumes ("LABEL:md:lvm:VG/LV"). Other RAID levels need their other members: the member
    is described with how to name them (md:DISK1+DISK2...). An array inside an array is not looked for: forged
    superblocks could name each other without end. `full`: why what lies inside is not looked at, which is said."""
    from .mdraid import is_md, raid1_view

    try:
        if getattr(fresh.parent, "cdexp_in_array", False) or not is_md(member.fh):
            return []
        view = raid1_view(fresh)
    except Exception as exc:
        member.description += f" (a Linux MD RAID1 member, its array not read: {exc})"
        soft(member.fh).note(exc)
        return []
    finally:
        member.fh.seek(0)
    if view is None:
        return []
    stream, size, name, said = view
    label = f"{member.label}:md"
    out = [Volume(label, None, size, f"Linux MD RAID1 array {name!r}, read from this member alone (as md:DISK reads "
                                     f"it){''.join(f'; {what}' for what in said)}", stream)]
    if full:
        out[0].description += f" (what is inside it is not looked at: {full}. md:DISK#NAME opens it)"
        return out
    whole = SubFile(stream, 0, size)
    whole.cdexp_in_array = True
    try:
        for vol in volumes(whole, detect=False):
            if vol.offset == 0 and vol.size == size:
                continue                    # the array as a whole, which is listed above
            vol.label, vol.offset = f"{label}:{vol.label}", None
            vol.description += f" (inside the array {label})"
            out.append(vol)
    except Exception as exc:
        out[0].description += f" (what is inside it not listed: {exc})"
    return out


def _left_there(fh) -> str:
    """What is said of volumes that only the end of a disk or a partition still tells of: its start is damaged, or in use for
    something else since, by a mark that anyone can write. They are listed all the same, and this is said."""
    from .partsaid import known_at

    seen = soft(fh)
    mark = known_at(seen, 0, seen.seek(0, io.SEEK_END))
    return (f"known only by what is at the end; the start carries the mark of something else ({mark!r}), so this can be left from an "
            f"earlier use" if mark else "known only by what is at the end: the start is damaged or was written over")


@answered()
def _zfs_volumes(container: "Volume", at_end: bool = False) -> list:
    """The datasets and snapshots of a ZFS pool on a partition (or a whole disk), each its own Volume
    ("LABEL:zfsOBJ", OBJ the dataset's object number, zdb's ID). One that is not readable yet (native encryption) is
    listed all the same, saying so; a pool that cannot be listed says why on the partition itself. `at_end`: only a pool
    of which nothing but the labels at the end is left."""
    from .zfs.volume import left_at_the_end, pool_volumes

    left = ""
    try:
        if at_end:
            if not left_at_the_end(container.fh):
                return []
            left = f"; {_left_there(container.fh)}"
        found = pool_volumes(container.fh, at_end)
    except Exception as exc:                # listing must not stop the disk's other volumes being listed
        container.trouble = f"ZFS, its pool not listed: {exc}"
        container.description += f" ({container.trouble})"
        return []
    finally:
        container.fh.seek(0)
    if found is None:
        return []
    described, datasets = found
    container.description += f" ({described}{left})"
    if not datasets and not left:
        container.trouble = described
    out = []
    for obj, _name, description in datasets:
        vol = Volume(f"{container.label}:zfs{obj}", container.offset, container.size, description + left,
                     SubFile(container.fh, 0, container.size) if not isinstance(container.fh, SubFile) else
                     SubFile(container.fh.parent, container.fh.offset, container.size))
        vol.tree = f"zfs:{obj}"
        out.append(vol)
    container.holds += [vol.label for vol in out]
    return out


def _apfs_by_copy(container: "Volume") -> str:
    """What is said of an APFS container whose block 0 is damaged and that a checkpoint's superblock opens (kept as
    `cdexp_nx`), "" for none: only where nothing else is recognised, as the checkpoints outlast a format."""
    from .apple import apfs_superblock_copy
    from .archive.tail import _signature

    other = SubFile(container.fh, 0, container.size)            # its notes are not the container's
    seen = soft(other)
    if _signature(seen):        # another file system's start: 64 KiB of it are not asked for, as a source may not give them
        return ""
    found = apfs_superblock_copy(container.fh)
    if found is None:
        return ""
    if detect_encryption(seen) or detect_filesystem(other)[0] or _holds_other(seen, "APFS"):
        return ""
    container.fh.cdexp_nx = found
    return (f"block 0, the superblock of an APFS container, is damaged: opened by the one of a checkpoint, at byte {found[0]}. "
            "No other file system is recognised here, but if the volume was formatted again, this is what it held before")


def _as_opened(vol: "Volume", container: "Volume", by_copy: str) -> "Volume":
    if by_copy:
        vol.fh.cdexp_nx = vol.fh.cdexp_boot = container.fh.cdexp_nx
        vol.fh.cdexp_note = vol.trouble = by_copy
    return vol


@answered()
def _apfs_volumes(container: "Volume") -> list:
    """The volumes inside an APFS container partition, each its own Volume ("LABEL:apfsN")."""
    from .apple import apfs_declared_size, apfs_volumes, is_apfs_container

    is_container, by_copy = False, ""
    try:
        is_container = is_apfs_container(soft(container.fh))
        if not is_container:
            by_copy = _apfs_by_copy(container)
            if not by_copy:
                return []
        declared = apfs_declared_size(container.fh)
        found = apfs_volumes(container.fh)
    except Exception as exc:                # a damaged container is said, and the disk's other volumes still listed
        if is_container or by_copy:
            container.trouble = f"APFS container, its volumes not listed: {words(exc)}"
            container.description += f" ({container.trouble})"
        else:
            soft(container.fh).note(exc)
        return []
    finally:
        container.fh.seek(0)
    short = f", {declared} bytes by its own superblock but only {container.size} here: what lies past them is not " \
            f"read" if declared > container.size else ""
    container.missing_bytes = max(declared - container.size, 0) or None
    container.description += f" (APFS container{short})" + (f" ({by_copy})" if by_copy else "")
    out = []
    for index, name, why, encrypted, hint in found:
        description = f"APFS volume {name!r}" + (", encrypted (FileVault)" if encrypted else "") + \
            (f", password hint {hint!r}" if hint else "") + (f" (not readable yet: {why})" if why else "")
        vol = Volume(f"{container.label}:apfs{index}", container.offset, container.size, description,
                     SubFile(container.fh, 0, container.size) if not isinstance(container.fh, SubFile) else
                     SubFile(container.fh.parent, container.fh.offset, container.size))
        vol.tree = f"apfs:{index}"
        out.append(_as_opened(vol, container, by_copy))
    from .apple import apfs_groups

    try:   # each macOS install (10.15+), also as one volume: what macOS shows at / once booted
        groups = apfs_groups(container.fh)
    except Exception:
        groups = []
    finally:
        container.fh.seek(0)
    names = {index: name for index, name, *_ in found}
    for system, data in groups:
        merged = Volume(f"{container.label}:apfs{system}+apfs{data}", container.offset, container.size,
                        f"macOS as it boots: APFS volume {names.get(system, '')!r} with {names.get(data, '')!r} at its "
                        f"firmlinks", SubFile(container.fh, 0, container.size) if not isinstance(container.fh, SubFile)
                        else SubFile(container.fh.parent, container.fh.offset, container.size))
        merged.tree = f"apfsmac:{system}:{data}"
        out.append(_as_opened(merged, container, by_copy))
    container.holds += [vol.label for vol in out]
    return out


def merged_data_label(label: str) -> str | None:
    """The Data volume of a merged Mac volume (1:apfs0+apfs4 -> 1:apfs4), whose saved password opens it; else None."""
    base, plus, data = label.rpartition("+")
    if not plus or not data.startswith("apfs") or ":" not in base:
        return None
    return f"{base.rpartition(':')[0]}:{data}"


def apply_saved_password(vol: Volume, saved: dict | None) -> None:
    """Reopen a volume encrypted at the file system's level with the password(s) `cdexp unlock` saved: an archive (an
    encrypted file list, or encrypted members), an encrypted APFS volume, or a ZFS dataset with native encryption."""
    password = (saved or {}).get("passwords") or (saved or {}).get("password")
    if password is None and (vol.tree or "").startswith("zfs:"):
        password = (saved or {}).get("keyfile")     # a ZFS raw or hex key file's bytes
    if password is None:
        return
    if (vol.tree or "").startswith("archive:"):
        from .archive import ArchiveError, open_archive

        try:
            vol.fs_type, vol.fs = "archive", open_archive(vol.fh, vol.tree[len("archive:"):], password=password)
        except ArchiveError as exc:
            vol.fh.cdexp_unreadable = str(exc)
    elif (vol.tree or "").startswith("apfs:") and vol.fs is None:
        from .apple import AppleError, ApfsFS

        try:
            vol.fs_type, vol.fs = "apfs", ApfsFS(vol.fh, int(vol.tree[5:]), password=password)
        except AppleError as exc:
            vol.fh.cdexp_unreadable = str(exc)
    elif (vol.tree or "").startswith("zfs:") and vol.fs is None:
        from .zfs.volume import ZfsError, ZfsFS

        try:
            vol.fs_type, vol.fs = "zfs", ZfsFS(vol.fh, int(vol.tree[4:]), password=password)
        except ZfsError as exc:
            vol.fh.cdexp_unreadable = str(exc)
    elif (vol.tree or "").startswith("apfsmac:") and vol.fs is None:
        from .apple import AppleError, MergedMacFS

        system, data = (int(n) for n in vol.tree[len("apfsmac:"):].split(":"))
        try:
            vol.fs_type, vol.fs = "apfs", MergedMacFS(vol.fh, system, data, password=password)
        except AppleError as exc:
            vol.fh.cdexp_unreadable = str(exc)


def _layout_cache(disk):
    return disk.cache_path / "volumes.json" if getattr(disk, "cache_path", None) else None


# A Linux swap area: its signature ends the first page (linux/swap.h, union swap_header), on any page size a kernel
# may have used. In place of SWAPSPACE2, a hibernation image's signature: the swap area then holds the memory the
# system was hibernated with (the MCP server's round r1215: a swap volume showed fs_type null with no word).
SWAP_PAGE_SIZES = (4096, 8192, 16384, 65536)
SWAP_SIGNATURES = {b"SWAPSPACE2": None, b"SWAP-SPACE": "an old version 0 swap area",
                   b"S1SUSPEND": "hibernated (swsusp)", b"S2SUSPEND": "hibernated (swsusp)",
                   b"ULSUSPEND": "hibernated (uswsusp)", b"LINHIB0001": "hibernated (swsusp, old)"}


def describe_swap(fh) -> str | None:
    """"Linux swap ..." for a volume that is a Linux swap area (with its label, UUID and size where the version 1
    header gives them, and a hibernation image named), or None."""
    import uuid

    fh = soft(fh)
    for page in SWAP_PAGE_SIZES:
        fh.seek(page - 10)
        tail = fh.read(10)
        found = next((sig for sig in SWAP_SIGNATURES if tail.startswith(sig)), None)
        if found is None:
            continue
        fh.seek(1024)
        head = fh.read(44)
        said = [f"{page // 1024} KiB pages"]
        if len(head) == 44 and found != b"SWAP-SPACE":
            version, last_page = struct.unpack_from("<II", head)
            if version == 1:
                said.append(f"{last_page + 1} pages")
                ident = head[12:28]
                if any(ident):
                    said.append(f"UUID {uuid.UUID(bytes=ident)}")
                label = head[28:44].split(b"\0", 1)[0].decode("utf-8", "replace")
                if label:
                    said.append(f"label {label!r}")
        state = SWAP_SIGNATURES[found]
        if state and state.startswith("hibernated"):
            said.append(f"{state}: it holds the memory the system was hibernated with")
        elif state:
            said.append(state)
        return "linux swap (" + "; ".join(said) + ")"
    return None


def detect_encryption(fh) -> str | None:
    fh = soft(fh)
    fh.seek(0)
    head = fh.read(16)
    fh.seek(0)
    if head[3:11] == b"-FVE-FS-":
        return "bitlocker"
    if head[:6] == b"LUKS\xba\xbe":
        return "luks"
    return None


def open_luks(fh):
    """dissect's LUKS over `fh`, its header's sizes checked first. For LUKS2, by the header cryptsetup would take
    (luksfix.choose). `cdexp_note` on it says when the other is not whole, or neither is."""
    from dissect.fve.luks import LUKS

    from . import luksfix

    luksfix.patch()
    note = luksfix.choose(fh)[1]
    check_luks_header(fh)
    luks = LUKS(fh)
    luks.cdexp_note = note
    return luks


def luks_by_second_header(fh) -> int | None:
    """The byte of a LUKS2 volume's second header, where its first is not there: written over, cleared or not readable.
    cryptsetup keeps the two alike and opens the volume by either. Its own place, size and checksum have to be right
    (luksfix.py). Asked only where no file system is found: a volume formatted since can keep the old header."""
    from .luksfix import second_copy

    return second_copy(fh)


def luks_left(fh) -> int | None:
    """luks_by_second_header, for a volume on which no file system was found: None as well when something else is known
    there (swap, LVM, a RAID member, a file system's mark). The header is then an earlier use's, or the volume's own under
    what was written over its start: cryptsetup does not recover by it either ("ambiguous signatures")."""
    from .luksfix import other_there

    at = luks_by_second_header(fh)
    return None if at is None or other_there(fh) else at


def encryption_left(fh) -> str | None:
    """detect_encryption, for a volume on which no file system was found: by what is left of its header too."""
    return detect_encryption(fh) or ("luks" if luks_left(fh) else None)


class UnlockError(Exception):
    pass


class VolumeLocked(KeyError):
    """A volume at an offset that is encrypted, with no key saved that opens it. `label`: the volume whose key does."""

    def __init__(self, vol: Volume):
        self.label, self.encryption = merged_data_label(vol.label) or vol.label, vol.encryption
        super().__init__(f"volume {vol.label} is {vol.encryption}-encrypted and locked: unlock it with "
                         f"`cdexp unlock DISK -v {self.label}` and its key")


MAX_HOLDS_SAID = 20     # of a container's volumes, how many a message names


def holds_note(vol: Volume) -> str:
    """What to say after "there is no file system on this volume": why what is there is not read, or the volumes of
    the APFS container or ZFS pool it is, by the labels that open them. "" for nothing recognized."""
    reason = vol.trouble or getattr(vol.fh, "cdexp_unreadable", None)
    said = f": {reason}" if reason else ""
    if vol.holds:
        more = f" and {len(vol.holds) - MAX_HOLDS_SAID} more" if len(vol.holds) > MAX_HOLDS_SAID else ""
        said += f"; it holds volumes of its own, each opened by its label: {', '.join(vol.holds[:MAX_HOLDS_SAID])}{more}"
    return said


# What a LUKS header on hostile evidence may ask for before any key is tried. cryptsetup writes LUKS2 headers of
# 16 KiB to 4 MiB (a power of two), at most 32 key slots, anti-forensic splits of 4000 stripes of a 32-64 byte key,
# Argon2 with at most 4 GiB and 4 threads, and PBKDF2 counts it benchmarks to about 2 seconds (a few million on most
# machines, tens of millions with a long --iter-time on a fast one). The limits leave room for those and stop the
# hostile ones: 2^27 PBKDF2 iterations is under a minute here, and Argon2 is bounded by memory x passes, since
# cryptsetup trades one for the other (little memory benchmarks to many passes).
LUKS2_HEADER_SIZES = frozenset(16 << 10 << n for n in range(9))
LUKS_MAX_SLOTS = 32
LUKS_MAX_SPLIT = 4 << 20        # bytes of key material one key slot may read (key size x stripes)
LUKS_MAX_KEY = 1 << 10          # bytes: dm-crypt's longest are under 200, and a slot can hold a key of another use
LUKS_MAX_PBKDF2 = 1 << 27       # iterations per key slot or digest
LUKS_MAX_ARGON2_KIB = 4 << 20   # 4 GiB, cryptsetup's own maximum
LUKS_MAX_ARGON2_WORK = LUKS_MAX_ARGON2_KIB * 32     # KiB x passes: 32 passes over 4 GiB, or more passes over less
LUKS_MAX_ARGON2_THREADS = 16
LUKS_MAX_PBKDF2_TOTAL = 1 << 28                  # over all key slots and their digest checks: a few real slots fit
LUKS_MAX_ARGON2_TOTAL = 2 * LUKS_MAX_ARGON2_WORK


def check_luks_header(fh) -> None:
    """Refuse LUKS2 header sizes dissect would use as read lengths without checking: 0 or a few bytes reads the whole
    rest of the volume into memory, a huge one reads that much."""
    from dissect.fve.luks.luks import find_luks_headers

    from .luksfix import good_header
    from .unread import soft

    start = soft(fh)                # the first header can lie in a damaged part: then the second one is used
    start.seek(0)
    if start.read(8) == b"LUKS\xba\xbe\0\1":      # LUKS1: whatever lies where a second LUKS2 header would
        fh.seek(0)
        return
    if good_header(fh) is not None:     # the copy that is used, its size among what was checked
        fh.seek(0)
        return
    first, second, version = find_luks_headers(fh)
    if version != 2:
        return

    def size_at(offset: int) -> int:
        fh.seek(offset + 8)
        return int.from_bytes(fh.read(8).ljust(8, b"\0"), "big")

    sizes = []
    if first is not None:
        sizes.append(size_at(0))
        # dissect would read by the second one, wherever it is
        if second is not None and second != sizes[0] and sizes[0] in LUKS2_HEADER_SIZES:
            raise UnlockError(f"a second LUKS2 header is at byte {second}, and the first one says that its own is at "
                              f"byte {sizes[0]}: left from an earlier use, or crafted. Not read")
        # dissect reads the second header where the first one's area ends, also when its magic number is not there
        if sizes[0] in LUKS2_HEADER_SIZES:
            sizes.append(size_at(sizes[0]))
    elif second is not None:
        raise UnlockError(f"the second LUKS2 header at byte {second} is not whole")     # and none after it is
    fh.seek(0)
    for size in sizes:
        if size not in LUKS2_HEADER_SIZES:
            raise UnlockError(f"the LUKS2 header declares a header size of {size} bytes; cryptsetup writes 16 KiB to "
                              "4 MiB (a power of two): refused")


def check_luks_costs(metadata) -> None:
    """Refuse key slots and digests whose cost would hang or exhaust the machine before a key is checked: dissect
    runs each slot's KDF with the header's parameters (and the digest's PBKDF2 after it), trying every slot in turn,
    and reads key size x stripes bytes for each. Each slot is bounded, and so is the sum over all slots."""
    def number(value) -> int:       # a cost field from the header's JSON: a non-negative int, or 0 (refused below)
        return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0

    slots, digests = metadata.keyslots or {}, metadata.digests or {}
    if len(slots) > LUKS_MAX_SLOTS or len(digests) > LUKS_MAX_SLOTS:
        raise UnlockError(f"the LUKS header lists {len(slots)} key slots and {len(digests)} digests (cryptsetup "
                          f"allows {LUKS_MAX_SLOTS}): refused")
    digest_cost = 0
    for name, digest in digests.items():
        if str(getattr(digest, "type", "")) == "pbkdf2":
            iterations = number(digest.iterations)
            if not 0 < iterations <= LUKS_MAX_PBKDF2:
                raise UnlockError(f"LUKS digest {name} asks for {digest.iterations!r} PBKDF2 iterations (at most "
                                  "2^27 here): refused")
            digest_cost = max(digest_cost, iterations)
    pbkdf2_total, argon2_total = 0, 0
    for name, slot in slots.items():
        what = f"LUKS key slot {name}"
        stripes = number(getattr(slot.af, "stripes", None)) or 1
        if not 0 < number(slot.key_size) * stripes <= LUKS_MAX_SPLIT:
            raise UnlockError(f"{what} declares {slot.key_size!r} x {stripes} bytes of key material (at most "
                              f"{LUKS_MAX_SPLIT >> 20} MiB here): refused")
        # the slot's own key: PBKDF2 makes it piece by piece, each at the cost of all the iterations
        sizes = [number(slot.key_size), number(getattr(getattr(slot, "area", None), "key_size", None))]
        if max(sizes) > LUKS_MAX_KEY:
            raise UnlockError(f"{what} declares a key of {max(sizes)} bytes (at most {LUKS_MAX_KEY} here): refused")
        pieces = max(1, -(-max(sizes) // 64))
        pbkdf2_total += digest_cost         # the digest is checked after each slot's key is derived
        kdf = slot.kdf
        kind = str(getattr(kdf, "type", "") or "")
        if kind == "pbkdf2":
            iterations = number(kdf.iterations)
            if not 0 < iterations <= LUKS_MAX_PBKDF2:
                raise UnlockError(f"{what} asks for {kdf.iterations!r} PBKDF2 iterations (at most 2^27 here): refused")
            pbkdf2_total += iterations * pieces
        elif kind.startswith("argon2"):
            memory, time, cpus = number(kdf.memory), number(kdf.time), number(kdf.cpus)
            if not (0 < memory <= LUKS_MAX_ARGON2_KIB and 0 < time and memory * time <= LUKS_MAX_ARGON2_WORK
                    and 0 < cpus <= LUKS_MAX_ARGON2_THREADS):
                raise UnlockError(f"{what} asks for Argon2 with {kdf.memory!r} KiB, {kdf.time!r} passes and "
                                  f"{kdf.cpus!r} threads (at most 4 GiB, 4 GiB x 32 passes of work and "
                                  f"{LUKS_MAX_ARGON2_THREADS} threads here): refused")
            argon2_total += memory * time
    if pbkdf2_total > LUKS_MAX_PBKDF2_TOTAL or argon2_total > LUKS_MAX_ARGON2_TOTAL:
        raise UnlockError(f"the LUKS key slots together ask for {pbkdf2_total} PBKDF2 iterations and "
                          f"{argon2_total >> 20} GiB x passes of Argon2 (at most 2^28 and "
                          f"{LUKS_MAX_ARGON2_TOTAL >> 20} here): refused")


def unlock(vol: Volume, key: dict) -> None:
    """Replace the volume's stream with a decrypting one.

    `key` is {"bek": bytes} or {"recovery_password": str} for BitLocker, or {"passphrase": str} or
    {"keyfile": bytes} for LUKS. Decryption happens locally; only ciphertext crosses the network.
    BitLocker maps sectors one to one, so prefetch ranges computed on the plaintext still apply.
    """
    vol.fh.seek(0)
    from . import fastcrypto, needs

    if vol.encryption == "luks":
        needs.check("dissect.fve", UnlockError)
    fastcrypto.patch()  # native AES-XTS instead of dissect's per-block Python loop
    try:
        if vol.encryption == "bitlocker":
            from dissect.fve.bde import BDE

            from . import fvefix

            fvefix.patch()  # dissect.fve EOW run bug; see fvefix.py
            bde = BDE(vol.fh)
            if "bek" in key:
                bde.unlock_with_bek(io.BytesIO(key["bek"]))
            elif "recovery_password" in key:
                bde.unlock_with_recovery_password(key["recovery_password"])
            else:
                raise UnlockError("BitLocker needs a BEK file or a recovery password")
            if not bde.unlocked:
                raise UnlockError("the key did not unlock this BitLocker volume")
            vol.fh = bde.open()
        elif vol.encryption == "luks":
            from dissect.fve.luks.luks import CryptStream

            # A detached header (Azure Disk Encryption on Linux OS disks keeps it in
            # /luks/osluksheader on a separate boot partition) is passed in as bytes.
            header = key.get("header")
            header_fh = io.BytesIO(header) if header else vol.fh
            luks = open_luks(header_fh)
            vol.header_note = luks.cdexp_note
            check_luks_costs(luks.metadata)
            if "passphrase" in key:
                luks.unlock_with_passphrase(key["passphrase"])
            elif "keyfile" in key:
                luks.unlock_with_key_fh(io.BytesIO(key["keyfile"]))
            else:
                raise UnlockError("LUKS needs a passphrase or a key file")
            if header:
                slot = luks._active_keyslot_id
                segment = luks.find_segment(slot)
                stream = CryptStream(vol.fh, segment.encryption, luks._active_volume_key,
                                     luks.metadata.keyslots[slot].key_size * 8, segment.offset, segment.size,
                                     segment.iv_tweak, segment.sector_size)
            else:
                stream = luks.open()
            vol.fh = stream
            if vol.header_note:
                vol.description += f" ({vol.header_note})"
            # LUKS maps sectors linearly after its header: plaintext offset X is ciphertext at
            # header offset + X. Shift the absolute offset so prefetch planners keep working.
            data_offset = getattr(stream, "offset", None)
            vol.placed_at = vol.place
            vol.offset = vol.offset + data_offset if vol.offset is not None and data_offset is not None else None
        else:
            raise UnlockError(f"volume {vol.label} is not encrypted")
    except (UnlockError, RemoteError):      # a source that did not answer says nothing of the key
        raise
    except Exception as exc:
        gone = unanswered(exc)
        if gone is not None:
            raise gone                  # the source did not answer: it says nothing of the key
        raise UnlockError(f"could not unlock volume {vol.label}: {exc}") from exc
    vol.unlocked = True


ADE_LUKS_HEADER = "/luks/osluksheader"
MAX_DETACHED_HEADER = 256 << 20   # two 4 MiB LUKS2 metadata areas plus the largest key slot area (128 MiB) fit


def find_detached_header(vols: list[Volume]) -> str | None:
    """Return "LABEL:PATH" of an Azure Disk Encryption detached LUKS header on this disk, if any."""
    for vol in vols:
        if vol.size > 2 << 30:  # ADE's boot partition is small (256 MiB)
            continue
        fs_type, fs = detect_filesystem(vol.fh)
        if fs_type in ("ext", "fat"):
            try:
                fs.get(ADE_LUKS_HEADER)
                return f"{vol.label}:{ADE_LUKS_HEADER}"
            except Exception:
                continue
    return None


def read_detached_header(vols: list[Volume], ref: str) -> bytes:
    label, path = ref.split(":", 1)
    for vol in vols:
        if vol.label == label:
            fs_type, fs = detect_filesystem(vol.fh)
            if fs is None:
                break
            data = fs.get(path).open().read(MAX_DETACHED_HEADER + 1)   # the evidence's file: may claim any size
            if len(data) > MAX_DETACHED_HEADER:
                raise UnlockError(f"{ref} is larger than {MAX_DETACHED_HEADER >> 20} MiB: not a LUKS header")
            if data[:6] != b"LUKS\xba\xbe":
                raise UnlockError(f"{ref} is not a LUKS header")
            return data
    raise UnlockError(f"detached LUKS header {ref} not found")


def resolve_key(vols: list[Volume], key: dict) -> dict:
    """Expand a saved key: a "detached_header" reference becomes the header bytes."""
    if "detached_header" in key:
        key = dict(key, header=read_detached_header(vols, key["detached_header"]))
    return key


@answered()
def encryption_of(vol: Volume, all_vols: list[Volume], saved_key: dict | None = None) -> tuple[str | None, dict]:
    """(encryption type, extra key fields) for a volume, including LUKS with a detached header.

    The extra fields ({"detached_header": "LABEL:PATH"}) belong in the key that unlocks the volume.
    """
    encryption = detect_encryption(vol.fh)
    if encryption:
        return encryption, {}
    if saved_key and "detached_header" in saved_key:
        return "luks", {}
    if not vol.fs_type and not vol.tree and luks_left(vol.fh) and detect_filesystem(vol.fh)[0] is None:
        return "luks", {}
    if vol.size > 2 << 30 and detect_filesystem(vol.fh)[0] is None:
        ref = find_detached_header([v for v in all_vols if v.label != vol.label])
        if ref:
            return "luks", {"detached_header": ref}
    return None, {}


@answered()
def shadow_copies(fh) -> list:
    """Volume Shadow Copies on an NTFS volume stream: [(index, creation time ns, store)], oldest first."""
    from dissect.volume import vss

    from . import vssfix

    vssfix.patch()  # dissect.volume can't read a shadow copy without a previous bitmap
    try:
        stores = vss.VSS(fh).catalog.stores
    except Exception:
        return []
    filetime_epoch = 116444736000000000
    result = []
    for store in stores:
        created = getattr(store, "creation_time", None)
        ns = (created - filetime_epoch) * 100 if isinstance(created, int) and created else None
        result.append((ns, store))
    result.sort(key=lambda item: item[0] or 0)
    return [(i + 1, ns, store) for i, (ns, store) in enumerate(result)]


# A file system the partition table does not list (a deleted or overwritten partition, a volume after a damaged table,
# an image's second file system): at:OFFSET, to the end of the disk, or at:OFFSET:SIZE, in bytes, decimal. One
# spelling per place, so one place never gets two indexes.
AT_LABEL = re.compile(r"at:(0|[1-9][0-9]{0,18})(?::([1-9][0-9]{0,18}))?")
# A volume of the APFS container or ZFS pool there: that label, then what a partition's has after its number
AT_INSIDE = re.compile(rf"({AT_LABEL.pattern}):(?:apfs[0-9]+(?:\+apfs[0-9]+)?|zfs[0-9]+)")


def at_place(label: str) -> str | None:
    """The at:OFFSET[:SIZE] part of a label at an offset (`at:65536` of `at:65536:apfs1@snap2`); None for others."""
    base = re.split("@(?:vss|snap|txg|replayed)", label, maxsplit=1)[0]
    inside = AT_INSIDE.fullmatch(base)
    return inside[1] if inside else base if AT_LABEL.fullmatch(base) else None


def volume_at(disk, label: str) -> Volume:
    """The volume `at:OFFSET[:SIZE]` names, its file system not yet detected."""
    match = AT_LABEL.fullmatch(label)
    if not match:
        raise KeyError(f"no volume {label!r}: a volume at an offset is at:OFFSET or at:OFFSET:SIZE, in bytes, as "
                       f"decimal numbers without leading zeros (at:1048576, at:32256:209715200)")
    footer = read_footer(disk)
    usable = footer.current_size if footer and footer.disk_type == "fixed" else disk.size
    offset = int(match.group(1))
    size = int(match.group(2)) if match.group(2) else usable - offset
    if offset >= usable or size <= 0 or offset + size > usable:
        what = f"{size} bytes from byte {offset}" if match.group(2) else f"a volume from byte {offset}"
        raise KeyError(f"no volume {label}: the disk has {usable} bytes, so {what} does not fit")
    return Volume(label, offset, size, f"read at byte offset {offset}, not from the partition table",
                  SubFile(disk, offset, size))


@answered()
def volumes_at(disk, label: str, detect: bool = False) -> list[Volume]:
    """The volume at the offset `label` names, then those of the APFS container or ZFS pool it is, listed and labelled
    as a partition's are (at:OFFSET:apfsN, at:OFFSET:zfsID). KeyError when the place does not fit the disk."""
    found = [volume_at(disk, at_place(label) or label)]
    found += _apfs_volumes(found[0]) + (_zfs_volumes(found[0]) or _zfs_volumes(found[0], at_end=True))
    if detect:
        for vol in found:
            _detect_listed(vol)
    for vol in found:
        _say_lost(vol, lost_of(vol.fh))
    return found


def volumes_for(disk, label: str) -> list[Volume]:
    """The volumes `label` is looked for among, not yet detected: the disk's, or those at the offset it names."""
    return volumes_at(disk, label) if label.startswith("at:") else volumes(disk, detect=False)


def no_volume_at(label: str, found: list[Volume]) -> str:
    """Why `label` names none of the volumes `found` at its offset."""
    return f"no volume {label!r}: {found[0].label} is {found[0].description}" + \
        (holds_note(found[0]) if found[0].holds else "")


def get_volume(disk, label: str, keys: dict | None = None) -> Volume:
    """_open_volume, with its old names in the character set that the examiner set, if one is (nameencoding)."""
    from . import nameencoding

    volume = _open_volume(disk, label, keys)
    nameencoding.apply(disk, volume)
    return volume


def _open_volume(disk, label: str, keys: dict | None = None) -> Volume:
    """Open one volume, detecting only its filesystem. "auto" picks the largest with a filesystem.

    `keys` maps volume labels to unlock keys (see `unlock`) for encrypted volumes. Detected types are
    remembered in the disk cache, so "auto" doesn't have to probe every partition on every command.
    """
    keys = keys or {}
    if "@vss" in label:
        # A Volume Shadow Copy of another volume: LABEL@vssN (N counts from the oldest copy).
        base_label, _, number = label.partition("@vss")
        base = get_volume(disk, base_label, keys)
        for index, created, store in shadow_copies(base.fh):
            if str(index) == number:
                shadow = Volume(label, None, base.size, f"Volume Shadow Copy {index} of volume {base_label}",
                                store.open())
                shadow.created_ns = created
                detect_into(shadow)
                return shadow
        raise KeyError(f"volume {base_label} has no shadow copy {number}")
    if label.endswith("@replayed"):
        # The volume as Linux would show it once its journal is replayed: LABEL@replayed (replayed.py).
        from .replayed import NoReplay, view_of

        base = get_volume(disk, label.removesuffix("@replayed"), keys)
        try:
            return view_of(base)
        except NoReplay as exc:
            raise KeyError(f"no volume {label!r}: {exc}") from None
    if "@txg" in label:
        # A ZFS dataset as it stood at an earlier pool state: LABEL@txgN (an uberblock the labels still keep)
        from .zfs.volume import ZfsError, ZfsFS

        base_label, _, number = label.partition("@txg")
        base = next((v for v in volumes_for(disk, base_label) if v.label == base_label), None)
        if base is None or not (base.tree or "").startswith("zfs:") or not number.isdigit():
            raise KeyError(f"no volume {label!r}: earlier states are of ZFS datasets, as LABEL@txgN")
        saved = keys.get(base_label) or {}
        secret = saved.get("passwords") or saved.get("password") or saved.get("keyfile")
        try:
            fs = ZfsFS(base.fh, int(base.tree[4:]), password=secret, txg=int(number))
        except ZfsError as exc:
            raise KeyError(f"volume {label}: {exc}") from None
        then = Volume(label, base.offset, base.size, f"{fs.describe()} (volume {base_label})", base.fh)
        then.tree, then.fs_type, then.fs = base.tree, "zfs", fs
        return then
    if "@snap" in label:
        # An APFS snapshot: LABEL@snapN (N counts from the oldest), opened with the volume's saved password if any.
        from .apple import AppleError, ApfsFS

        base_label, _, number = label.partition("@snap")
        base = next((v for v in volumes_for(disk, base_label) if v.label == base_label), None)
        if base is None or not (base.tree or "").startswith("apfs:") or not number.isdigit():
            raise KeyError(f"no volume {label!r}: snapshots are of APFS volumes, as LABEL@snapN")
        # the saved key as the live volume reads it (disk.py's unlock): "passwords" first, so a volume unlocked by
        # one of several tried opens its snapshots too (only "password" was read: the engineering review's D-526)
        saved = keys.get(base_label) or {}
        try:
            fs = ApfsFS(base.fh, int(base.tree[5:]), password=saved.get("passwords") or saved.get("password"),
                        snapshot=int(number))
        except AppleError as exc:
            raise KeyError(f"volume {base_label}: {exc}") from None
        snap = Volume(label, base.offset, base.size, f"{fs.describe()} of volume {base_label}", base.fh)
        snap.tree, snap.fs_type, snap.fs = base.tree, "apfs", fs
        return snap
    vols = volumes(disk, detect=False)
    cache = _layout_cache(disk)
    known = json.loads(cache.read_text(encoding="utf-8")) if cache and cache.exists() else {}
    for vol in vols:    # recorded by a build that took the volume for an archive or a disc, or did not: probed again
        kind = known.get(vol.label)
        if kind and ((kind == "archive") != (vol.tree or "").startswith("archive:") or kind == "iso9660" and not vol.tree
                     or kind == "udf" and getattr(vol.fh, "cdexp_no_udf", False)):
            del known[vol.label]

    def probe(vol) -> str | None:
        if not vol.unlocked:
            vol.encryption = detect_encryption(vol.fh)
            if not vol.encryption and "detached_header" in keys.get(vol.label, {}):
                vol.encryption = "luks"
        if not vol.encryption:
            detect_into(vol)
            if vol.fs is None and not vol.tree and luks_left(vol.fh):
                vol.encryption = "luks"
        if vol.encryption and not vol.unlocked:
            if vol.label in keys:
                unlock(vol, resolve_key(vols, keys[vol.label]))
            else:
                return f"{vol.encryption}:locked"
        if vol.encryption:
            detect_into(vol)
        apply_saved_password(vol, keys.get(vol.label) or keys.get(merged_data_label(vol.label) or ""))
        inside = getattr(vol.fh, "cdexp_encrypted", None)
        if inside in ("apfs", "zfs"):   # encrypted inside the file system: its password opens it
            vol.encryption, vol.unlocked = inside, vol.fs is not None
            if not vol.unlocked:
                return f"{inside}:locked"
        kind = vol.fs_type
        return f"{vol.encryption}:{kind}" if vol.encryption else kind

    if label.startswith("at:"):
        found = volumes_at(disk, label)
        vol = next((v for v in found if v.label == label), None)
        if vol is None:
            raise KeyError(no_volume_at(label, found))
        kind = probe(vol)
        if kind and kind.endswith(":locked"):
            raise VolumeLocked(vol)
        return vol

    if label == "auto":
        from .blob import FAILED_REQUESTS

        vols = [v for v in vols if not v.beside]        # opened by its name, never picked for the disk

        failed_before = FAILED_REQUESTS.count
        if not all(known.get(v.label) for v in vols):
            before = dict(known)
            for vol in vols:
                if not known.get(vol.label):   # never probed, or probed and nothing found: tried again
                    known[vol.label] = probe(vol)
            if cache and known != before:
                cache.write_text(json.dumps(known), encoding="utf-8")
        def usable(v):
            kind = known.get(v.label)
            return kind and (not kind.endswith(":locked") or v.label in keys)
        candidates = [v for v in vols if usable(v)] or [v for v in vols if known.get(v.label)]
        # an entry marked unused, or a BSD slice around its partitions, only where nothing else is there
        candidates = [v for v in candidates if not v.aside or v is vols[0]] or candidates
        if not candidates:
            failed = FAILED_REQUESTS.count - failed_before
            if failed:
                # not a verdict on the format: reads the probes needed did not come (the Linux ARM64 session, 2026-12-03:
                # a transient failure from NIST's server read as "no volume with a recognized filesystem")
                raise KeyError(f"no volume could be recognized: {failed} read(s) from the disk's source failed while "
                               f"its volumes were probed, so this says nothing of what they hold; run it again")
            unsure = [f"; volume {v.label}: {v.fh.cdexp_unreadable}" for v in vols
                      if lost_of(v.fh) and getattr(v.fh, "cdexp_unreadable", None)]
            raise KeyError("no volume with a recognized filesystem" + "".join(unsure[:MAX_HOLDS_SAID]))
        label = max(candidates, key=lambda v: v.size).label

    for vol in vols:
        if vol.label == label:
            # Reopen fresh: probing above may have consumed or wrapped the stream.
            vol.fh.seek(0)
            kind = probe(vol)
            if cache and known.get(label) != kind:
                known[label] = kind
                cache.write_text(json.dumps(known), encoding="utf-8")
            return vol
    raise KeyError(f"no volume {label!r}; available: {', '.join(v.label for v in vols)}")
