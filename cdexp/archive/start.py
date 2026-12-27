"""An unpartitioned disk whose first bytes can be read in two ways. A file system leaves bytes unused at its start (ext4
the first 1024, Btrfs and ReiserFS the first 64 KiB, F2FS most of its first MiB, a FAT32 made by Windows its reserved
sectors), and what an earlier use of the disk wrote there stays: a tar's header, a CD image's descriptors at 32 KiB. Or
the disk is the later thing now, and the file system's own first structure is what is left. cdexp cannot tell which, so
both are listed (disk.volumes): the volume as the disk without the other would be, "0", and the other beside it.
tail.py does the same for a ZIP known from its end.

`volume_under` is asked only when something else was recognized first: over a remote disk each probe can be a request.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from ..unread import Lost, Soft, answered, hard

FS_LABEL = "0:fs"           # the file system beside optical trees that keep volume 0 (a hybrid disc's HFS+)
NAMES = {"ntfs": "NTFS", "ext": "ext2, ext3 or ext4", "xfs": "XFS", "fat": "FAT", "exfat": "exFAT", "hfs": "HFS+",
         "udf": "UDF", "refs": "ReFS", "reiserfs": "ReiserFS", "erofs": "EROFS", "f2fs": "F2FS", "squashfs": "SquashFS",
         "cramfs": "CramFS", "jffs2": "JFFS2", "btrfs": "Btrfs", "vmfs": "VMFS", "ufs": "UFS", "qnx": "QNX"}
CANNOT_TELL = "one of the two is left from an earlier use of the disk, and cdexp cannot tell which"


@dataclass
class Under:
    """The volume a disk starts with, whatever else its first bytes look like."""
    what: str               # in words: "Btrfs file system", "LUKS volume"
    kind: str | None        # its fs_type, when a reader opened it
    sure: bool              # opened, encrypted, a pool or an array's member; False for a signature no reader opens, and
                            # for a volume that only its boot sector's copy opens (`kind` says its type then)
    unknown: bool = False   # what could not be read may be a volume's: `what` says that whole


@answered()
def volume_under(fh, udf: bool = True) -> Under | None:
    """What `fh` starts with that cdexp opens or names as a volume. Only what lies at the start counts: a RAID
    superblock or DDF anchor at the end can be older than all of it. `udf` False: UDF is what it was asked beside.
    A part that cannot be read costs what lies in it, and where nothing is found the answer is that it is not known."""
    from ..disk import SubFile

    window = SubFile(hard(fh), 0, fh.seek(0, 2))    # what is lost while this is asked is kept on it, not on the disk
    seen = Soft(window)
    under = _volume_under(window, seen, udf)
    if under is None and seen.lost:
        return Under(f"whether the disk starts with a volume too is not known: {seen.lost.said()} could not be read",
                     None, False, True)
    return under


def _copied(kind: str) -> str:
    from ..bootcopy import SUPERBLOCKS

    return next((what for each, _, what, *_ in SUPERBLOCKS if each == kind), "boot sector")


def _volume_under(window, fh, udf: bool) -> Under | None:
    """volume_under's answer: `fh` is `window` for what only asks what is there."""
    from .. import lvmvg, spaces
    from ..apple import apfs_volumes, is_apfs_container
    from ..disk import describe_swap, detect_encryption, detect_filesystem, less_sure, luks_by_second_header
    from ..zfs.volume import looks_like_zfs
    from .retro import is_adf, is_d64
    from .tail import _signature

    encryption = detect_encryption(fh)
    if encryption:
        return Under({"bitlocker": "BitLocker volume", "luks": "LUKS volume"}.get(encryption, encryption), None, True)
    kind = detect_filesystem(fh)[0]
    if kind and less_sure(window) and getattr(window, "cdexp_boot", None) is not None:   # it can be the volume from before a later format
        return Under(f"{NAMES.get(kind, kind)} file system, opened by the copy of its {_copied(kind)}", kind, False)
    if kind and less_sure(window):
        return Under(f"{NAMES.get(kind, kind)} file system, with a damaged start", kind, False)
    if kind and (udf or kind != "udf"):
        return Under(f"{NAMES.get(kind, kind)} file system", kind, True)
    if is_adf(fh) or is_d64(fh):
        return Under("Amiga or Commodore volume", None, True)
    for found, what in ((lambda: is_apfs_container(fh) and apfs_volumes(window), "APFS container"),
                        (lambda: looks_like_zfs(fh), "ZFS pool"),
                        (lambda: spaces.is_member(fh), "Storage Spaces member"),
                        (lambda: _md_at_start(fh), "Linux MD RAID member"),
                        (lambda: lvmvg.is_pv(fh), "LVM physical volume"),
                        (lambda: describe_swap(fh), "Linux swap area"),
                        (lambda: luks_by_second_header(fh), "LUKS2 volume, by its second header")):
        try:
            if found():
                return Under(what, None, True)
        except Exception as exc:    # its signature is there and what it leads to is not
            fh.note(exc)
    said = None if getattr(window, "cdexp_unknown", False) else getattr(window, "cdexp_unreadable", None)
    if not udf and getattr(window, "cdexp_udf_reason", False):
        said = None
    said = said or _signature(fh)
    return Under(said, None, False) if said else None


def _md_at_start(fh) -> bool:
    """A Linux MD superblock where versions 1.1 and 1.2 put it (0.90 and 1.0 are at the end)."""
    from ..mdraid import is_md

    for at in (0, 4096):
        fh.seek(at)
        if fh.read(4) == b"\xfc\x4e\x2b\xa9":
            return is_md(fh)
    return False


def archive_beside(fh, kind: str) -> Under | None:
    """The volume that a `kind` archive found from the first bytes of `fh` (archive.locate) lies beside, or None: the
    archive is all there is. A ZIP whose directory, at the end, says it starts at the first byte is the whole of `fh`;
    an Amiga or Commodore disk is a volume itself."""
    if kind in ("adf", "d64") or kind in ("zip", "aff4l") and whole_zip(fh):
        return None
    return volume_under(fh)


@answered()
def whole_zip(fh) -> bool:
    """Whether the ZIP that `fh` ends with starts at its first byte."""
    from . import ArchiveError
    from .tail import from_its_end

    fh = Soft(hard(fh), Lost())
    try:
        zipped = from_its_end(fh)
        return zipped is not None and zipped.shift <= 0
    except (ArchiveError, OSError, ValueError, struct.error):
        return not fh.lost          # its end record is there


# -- the first bytes of disk images -----------------------------------------------------------------------------------

@answered()
def container_head(fh) -> str | None:
    """The disk image format whose first bytes `fh` starts with, by its magic alone, as cli.open_any looks for them."""
    from .. import ad1, aff, aff4, ewf, floppy, vdi

    fh = Soft(hard(fh), Lost())
    fh.seek(0)
    head = fh.read(4096)
    for magic, name in ((aff.MAGIC, "an AFF image"), (ad1.SEGMENT, "an AD1"), (ad1.ADCRYPT, "an AD-encrypted image"),
                        (ewf.MAGIC, "an E01"), (ewf.LOGICAL, "an L01"), (ewf.EWF2[0], "an Ex01"),
                        (ewf.EWF2[1], "an Lx01"), (b"vhdsetv1", "a VHD Set"), (b"vhdxfile", "a VHDX"),
                        (b"conectix", "a dynamic VHD"), (b"QFI\xfb", "a qcow image"), (b"KDMV", "a VMDK"),
                        (b"# Disk DescriptorFile", "a VMDK descriptor"), (b"sprs", "an Apple sparse image"),
                        (b"encrcdsa", "an encrypted Apple disk image"), (b"AEA1", "an Apple Encrypted Archive")):
        if head.startswith(magic):
            return name
    if head[0x40:0x44] == vdi.SIGNATURE.to_bytes(4, "little"):
        return "a VDI"
    if floppy.is_imd(head) or floppy.is_td0(head[:12]) or floppy.is_msa(head):
        return "a floppy image (ImageDisk, Teledisk or MSA)"
    return "an AFF4 container" if head[:4] == b"PK\x03\x04" and aff4.is_aff4(fh) else None


def head_over_volume(fh) -> tuple[str, Under] | None:
    """(the disk image format `fh` starts as, the volume it starts with as it is), when it does both."""
    name = container_head(fh)
    under = volume_under(fh) if name else None
    return (name, under) if under and (under.sure or under.kind) else None
