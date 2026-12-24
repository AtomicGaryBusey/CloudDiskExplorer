"""A ZIP archive known only from its end: other bytes start the image. A ZIP's directory is at its end, so a
self-extracting ZIP looks the same from there as a ZIP or an Office document that is a file in the last 64 KiB of a file
system. What the image starts with decides (disk.volumes): a volume there is listed as it would be without the ZIP, and
the ZIP beside it as volume ZIP_LABEL, so that neither hides the other.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from ..unread import answered, soft

ZIP_LABEL = "0:zip"
SECOND_LABEL = "0:zip-end"      # the same ZIP where another one lies over the start of the volume, and is ZIP_LABEL
STARTS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


@dataclass
class TailZip:
    start: int      # where its directory says it starts
    end: int        # the byte after its end record and comment
    whole: bool     # a ZIP does start there; else it is in pieces (a fragmented file) or partly written over
    before: int = 0     # second_zip's: where what comes before it ends (its directory, when its start is elsewhere)

    @property
    def said(self) -> str:
        return f"a ZIP archive ends near the end of the image, at byte {self.end}"

    @property
    def copy_out(self) -> str:
        """How to reach it where it is no volume (a disk with partitions)."""
        if self.whole:
            return f"`cdexp read DISK {self.start} {self.end - self.start}` copies it out"
        return "it is not in one piece: if it is a file, open that file (inner:DISK#VOLUME:PATH)"


def tail_zip(fh) -> TailZip | None:
    """The ZIP `fh` ends with, when it is not what `fh` starts with; None when there is none, or it starts `fh`."""
    from . import ArchiveError
    from .zip import ZipFS, find_end

    fh = soft(fh)
    fh.seek(0)
    if fh.read(4) in STARTS:
        return None
    found = find_end(fh)
    if found is None:
        return None
    at, record = found
    end = at + 22 + struct.unpack_from("<H", record, 20)[0]
    try:
        zipped = ZipFS(fh)          # its end records only (Zip64's too): the directory is not read here
        start = 0 if zipped.split else max(0, zipped.shift)
    except (ArchiveError, OSError, struct.error):
        start = 0                   # a file list that is encrypted, or records that do not add up
    fh.seek(start)
    return TailZip(start, end, fh.read(4) in STARTS)


def from_its_end(fh):
    """The ZIP `fh` ends with, by its end records alone, or None. ZipFS takes a ZIP that `fh` starts with too for one cut
    short, and the last ZIP for a member of it: here its `shift` stays what those records say. A file list that is
    encrypted is not read. Raises where the records do not add up."""
    from .zip import ZipFS, find_end

    class FromItsEnd(ZipFS):
        def _starts_with_a_member(self):
            return False

        def _central_directory(self):
            return None

    return FromItsEnd(fh) if find_end(fh) is not None else None


@answered()
def second_zip(fh) -> TailZip | None:
    """The ZIP near the end of `fh` when `fh` starts with another one: that one's own directory is not the last. It can
    be a member of the first, whose end is missing then, or a file of the volume whose start the first lies over."""
    from . import ArchiveError

    fh = soft(fh)
    fh.seek(0)
    if fh.read(4) not in STARTS:
        return None
    try:
        zipped = from_its_end(fh)
    except (ArchiveError, OSError, ValueError, struct.error):
        return None
    if zipped is None or zipped.shift <= 0 or not (zipped.count or zipped.cd_size):
        return None                     # (an end record of no members can be the first ZIP's, partly written over)
    fh.seek(zipped.shift)
    whole = fh.read(4) in STARTS
    return TailZip(zipped.shift, zipped.end_offset + 22 + zipped.comment_length, whole,
                   zipped.shift if whole else zipped.cd_offset)


def starts_a_zip_without_its_end(fh) -> bool:
    """Whether `fh` starts as a ZIP does but has no ZIP's end: one that is cut short, or the disk whose first sectors a
    ZIP was written over (or left in), which its volume says (disk.volumes)."""
    from .zip import find_end

    fh.seek(0)
    return fh.read(4) in STARTS and find_end(fh) is None


@answered()
def a_whole_zip_starts(fh) -> bool:
    """Whether the ZIP that `fh` starts with, and does not end with, is whole: its own end is behind it, and other data
    follows, so it is an archive that was put there and not the first sectors of one."""
    from . import ArchiveError
    from .zip import ZipFS

    try:
        zipped = ZipFS(soft(fh))
        zipped.members()
        return not zipped.from_headers
    except (ArchiveError, OSError, ValueError, struct.error):
        return False


def volume_at_start(fh) -> tuple[bool, str | None]:
    """(whether `fh` starts with something cdexp opens or names as a volume, what it is when no reader opens it and none
    says why). Only what would have accepted or named the volume without the ZIP is asked, and then the signatures of
    file systems whose readers refuse a damaged one without a word. Asked only when a ZIP is found from its end alone:
    over a remote disk each probe can be a request."""
    from .. import lvmvg, mdraid, spaces
    from ..apple import is_apfs_container
    from ..disk import describe_swap, detect_encryption, detect_filesystem, luks_by_second_header
    from ..zfs.volume import looks_like_zfs

    if detect_encryption(fh) or _raw_cd(fh):
        return True, None
    if detect_filesystem(fh)[0] or getattr(fh, "cdexp_unreadable", None):
        return True, None
    if is_apfs_container(fh) or looks_like_zfs(fh) or spaces.is_member(fh) or mdraid.is_md(fh) \
            or mdraid.is_ddf(fh) or lvmvg.is_pv(fh) or describe_swap(fh) or luks_by_second_header(fh):
        return True, None
    damaged = _signature(fh)
    return damaged is not None, damaged


def _raw_cd(fh) -> bool:
    from ..optical import trees
    from ..rawcd import CookedStream, SessionView, detect, nrg_tracks

    try:                            # as disk.volumes looks for one
        tracks = [t for t in (nrg_tracks(fh) or []) if t.mode != "audio"]
        track = tracks[0] if tracks else detect(fh)
        if track is None:
            return False
        cooked = CookedStream(fh, track)
        if track.lba > 0:
            cooked = SessionView(cooked, track.lba)
        return cooked.size >= 64 * 2048 and bool(trees(cooked))
    except Exception:
        return False


def _signature(fh) -> str | None:
    """A file system whose first structure is there but which its reader did not open."""
    from ..diskcheck import boot_sector

    fh.seek(0)
    head = fh.read(2048)
    if len(head) < 2048:
        return None
    boot = boot_sector(head[:512])
    if boot is not None:
        return f"{boot['fs']}, recognised by its boot sector but not read"
    if head[:4] == b"XFSB":
        return "XFS, recognised by its superblock but not read"
    inodes, blocks = struct.unpack_from("<II", head, 1024)
    magic, state = struct.unpack_from("<HH", head, 1024 + 56)
    log_block, = struct.unpack_from("<I", head, 1024 + 24)
    if magic == 0xEF53 and inodes and blocks and log_block <= 6 and state <= 7:
        return "ext2, ext3 or ext4, recognised by its superblock but not read"
    if head[1024:1026] in (b"H+", b"HX") and struct.unpack_from(">H", head, 1026)[0] in (4, 5):
        return "HFS+, recognised by its volume header but not read"
    return None


# -- the trailers of disk images ---------------------------------------------------------------------------------------
# A DMG's koly block and a VHD's footer are the last 512 bytes of their file, so a disk whose last sector is the end of
# such a file ends with one too. The trailer's own offsets tell: they count from the start of the file it belongs to.

TRAILER = 512


def _last(fh) -> tuple[int, bytes]:
    fh.seek(0, 2)
    size = fh.tell()
    if size < TRAILER:
        return size, b""
    fh.seek(size - TRAILER)
    return size, fh.read(TRAILER)


def _starts_a_disk(fh, size: int) -> bool:
    """Whether `fh`, read as it is, has a partition table, an optical tree or a volume at its start."""
    from ..disk import SubFile, volumes

    whole = SubFile(fh, 0, size)
    whole.cdexp_no_footer = True        # its last sector is what is being asked about (read_footer asks here)
    listed = volumes(whole, detect=False)
    if len(listed) > 1 or listed[0].tree or listed[0].offset or listed[0].size != size:
        return True
    start = SubFile(fh, 0, size)
    return volume_at_start(start)[0] and not getattr(start, "cdexp_unknown", False)


def foreign_trailer(fh) -> str | None:
    """What the DMG or VHD trailer `fh` ends with says it is, when it is another file's: the structures it places are
    not there, and `fh` starts with a disk or a volume of its own. None when there is no trailer, when it is `fh`'s own,
    or when nothing else is known in `fh` (a damaged DMG or VHD is still said to be one)."""
    from ..unread import hard

    fh = soft(fh)                   # an end that cannot be read is no trailer's
    size, trailer = _last(fh)
    where = "ends at the end of the image; if it is a file here, inner:DISK#VOLUME:PATH opens it"
    if trailer[:4] == b"koly":
        at, length = struct.unpack_from(">QQ", trailer, 0xD8)
        if not length:                              # a resource fork only: nothing here to check it by
            return None
        fh.seek(min(at, size))
        if fh.read(64).lstrip().startswith((b"<?xml", b"<!DOCTYPE", b"<plist", b"bplist")):
            return None
        what = "an Apple disk image (DMG)"
    elif trailer[:8] == b"conectix":
        kind, = struct.unpack_from(">I", trailer, 60)
        if kind == 2:
            disk_size, = struct.unpack_from(">Q", trailer, 48)
            start = size - TRAILER - disk_size
            if start <= 0:
                return None                         # this image's own, or one cut short
            what = "a fixed VHD"
            where = (f"of {disk_size} bytes {where}; in one piece, `cdexp read DISK {start} {size - start}` copies it "
                     f"out")
        elif kind in (3, 4):
            header, = struct.unpack_from(">Q", trailer, 16)
            fh.seek(0)
            if fh.read(8) == b"conectix":           # the footer's copy, which starts a dynamic VHD
                return None
            fh.seek(min(header, size))
            if fh.read(8) == b"cxsparse":
                return None
            what = "a dynamic VHD" if kind == 3 else "a differencing VHD"
        else:
            return None
    else:
        return None
    return f"{what} {where}" if _starts_a_disk(hard(fh), size) else None
