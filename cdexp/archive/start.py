"""An unpartitioned disk whose first bytes can be read in two ways. A file system leaves bytes unused at its start (ext4
the first 1024, Btrfs and ReiserFS the first 64 KiB, F2FS most of its first MiB, a FAT32 made by Windows its reserved
sectors), and what an earlier use of the disk wrote there stays: a tar's header, a CD image's descriptors at 32 KiB. Or
the disk is the later thing now, and the file system's own first structure is what is left. cdexp cannot tell which, so
both are listed (disk.volumes): the volume as the disk without the other would be, "0", and the other beside it.
tail.py does the same for a ZIP known from its end.

`volume_under` is asked only when something else was recognized first: over a remote disk each probe can be a request.
"""

from __future__ import annotations

import io
from dataclasses import dataclass

from ..blob import RemoteError

FS_LABEL = "0:fs"           # the file system beside optical trees that keep volume 0 (a hybrid disc's HFS+)
NAMES = {"ntfs": "NTFS", "ext": "ext2, ext3 or ext4", "xfs": "XFS", "fat": "FAT", "exfat": "exFAT", "hfs": "HFS+",
         "udf": "UDF", "refs": "ReFS", "reiserfs": "ReiserFS", "erofs": "EROFS", "f2fs": "F2FS", "squashfs": "SquashFS",
         "cramfs": "CramFS", "jffs2": "JFFS2", "btrfs": "Btrfs", "vmfs": "VMFS", "ufs": "UFS", "qnx": "QNX"}
CANNOT_TELL = "one of the two is left from an earlier use of the disk, and cdexp cannot tell which"


class _Watched(io.RawIOBase):
    """`fh`, keeping the first failure of the source behind it, whatever the reader above makes of it."""

    def __init__(self, fh):
        self.fh, self.failed = fh, None

    def __setattr__(self, name, value):     # what detect_filesystem notes on a volume's stream is for its caller
        if name.startswith("cdexp_"):
            setattr(self.fh, name, value)
        else:
            super().__setattr__(name, value)

    def __getattr__(self, name):        # what a reader asks a volume's stream for, beside its bytes
        if name in ("size", "data_ranges") or name.startswith("cdexp_"):
            return getattr(self.fh, name)
        raise AttributeError(name)

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.fh.tell()

    def seek(self, offset, whence=io.SEEK_SET):
        return self.fh.seek(offset, whence)

    def read(self, n=-1):
        try:
            return self.fh.read(n)
        except RemoteError as exc:
            self.failed = self.failed or exc
            raise

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)


def answered(probe, fh, *args):
    """probe(fh, *args), which says whether something is in `fh`. A reader's recognition takes any error for a "no",
    also that the disk's source did not answer: that failure is raised here instead, whatever the probe said."""
    watched = _Watched(fh)
    try:
        found = probe(watched, *args)
    except Exception:
        if watched.failed is None:
            raise
        raise watched.failed from None
    if watched.failed is not None:
        raise watched.failed
    return found


@dataclass
class Under:
    """The volume a disk starts with, whatever else its first bytes look like."""
    what: str               # in words: "Btrfs file system", "LUKS volume"
    kind: str | None        # its fs_type, when a reader opened it
    sure: bool              # opened, encrypted, a pool or an array's member; False for a signature no reader opens


def volume_under(fh, udf: bool = True) -> Under | None:
    """What `fh` starts with that cdexp opens or names as a volume. Only what lies at the start counts: a RAID
    superblock or DDF anchor at the end can be older than all of it. `udf` False: UDF is what it was asked beside.
    RemoteError when the disk's source did not answer, so that it is not known."""
    return answered(_volume_under, fh, udf)


def _volume_under(fh, udf: bool) -> Under | None:
    from .. import lvmvg, spaces
    from ..apple import apfs_volumes, is_apfs_container
    from ..disk import describe_swap, detect_encryption, detect_filesystem
    from ..zfs.volume import looks_like_zfs
    from .retro import is_adf, is_d64
    from .tail import _signature

    encryption = detect_encryption(fh)
    if encryption:
        return Under({"bitlocker": "BitLocker volume", "luks": "LUKS volume"}.get(encryption, encryption), None, True)
    kind = detect_filesystem(fh)[0]
    if kind and (udf or kind != "udf"):
        return Under(f"{NAMES.get(kind, kind)} file system", kind, True)
    if is_adf(fh) or is_d64(fh):
        return Under("Amiga or Commodore volume", None, True)
    for found, what in ((lambda: is_apfs_container(fh) and apfs_volumes(fh), "APFS container"),
                        (lambda: looks_like_zfs(fh), "ZFS pool"),
                        (lambda: spaces.is_member(fh), "Storage Spaces member"),
                        (lambda: _md_at_start(fh), "Linux MD RAID member"),
                        (lambda: lvmvg.is_pv(fh), "LVM physical volume"),
                        (lambda: describe_swap(fh), "Linux swap area")):
        try:
            if found():
                return Under(what, None, True)
        except Exception:           # its signature is there and what it leads to is not
            continue
    said = getattr(fh, "cdexp_unreadable", None)
    if not udf and getattr(fh, "cdexp_udf_reason", False):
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


def whole_zip(fh) -> bool:
    """Whether the ZIP that `fh` ends with starts at its first byte."""
    return answered(_whole_zip, fh)


def _whole_zip(fh) -> bool:
    from . import ArchiveError
    from .zip import ZipFS, find_end

    if find_end(fh) is None:
        return False
    try:
        zipped = ZipFS(fh)
        return zipped.split or zipped.shift <= 0
    except (ArchiveError, OSError, ValueError):
        return True                 # an encrypted file list: its end record is there


# -- the first bytes of disk images -----------------------------------------------------------------------------------

def container_head(fh) -> str | None:
    """The disk image format whose first bytes `fh` starts with, by its magic alone, as cli.open_any looks for them."""
    return answered(_container_head, fh)


def _container_head(fh) -> str | None:
    from .. import ad1, aff, aff4, ewf, floppy, vdi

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
    return (name, under) if under and under.sure else None
