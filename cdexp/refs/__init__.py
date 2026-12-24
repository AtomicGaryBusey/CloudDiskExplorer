"""ReFS (Microsoft's Resilient File System): recognition, and the reader in minstore.py and fs.py (docs/design/refs-plan.md).

The volume boot record starts with Microsoft's FILE_SYSTEM_RECOGNITION_STRUCTURE: "ReFS" at byte 3, "FSRS"
at 0x10, then (named by Nordvik et al. 2019 and Prade et al. 2020 from experiments) the sector count at 0x18,
bytes per sector at 0x20, sectors per cluster at 0x24, the version at 0x28 (major) and 0x29 (minor), and
the volume serial number at 0x38. A newer Windows upgrades a 3.x volume when it mounts it writable (the
"Windows ReFS versions" tables by 0xbadfca11 and XenoPanther), so on 3.x the version is that of the newest
Windows that wrote to it. For 1.x the reports differ: those tables list no automatic upgrade, while Georges
(MSc thesis, NTNU, 2018) and Nordvik et al. (2019) saw a 1.2 volume become 3.2 after a Windows update. The
volume information records two versions and the time of the last mount (check.py). An upgrade we watched
(3.4 -> 3.14, Windows Server 2025) rewrote this boot record but not its backup in the volume's last sector, which
check-volume reports with the other traces of the upgrade (tests/fixtures/refs-upgrade/).

Major version 2 (2.0) and the preview versions 7.2 to 22.2 were written only by 2014-2015 preview builds of
Windows 10 and Windows Server 2016; released Windows does not mount them. They are recognized and refused.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass


class RefsUnsupported(ValueError):
    """Raised where a ReFS volume's metadata cannot be read (or it is a version the reader does not know)."""


@dataclass
class RefsVolume:
    major: int
    minor: int
    bytes_per_sector: int
    cluster_size: int
    sectors: int
    serial: int
    reason: str = "not browsable yet"

    @property
    def version(self) -> str:
        return f"{self.major}.{self.minor}"

    def describe(self) -> str:
        return (f"ReFS {self.version}, {self.cluster_size // 1024} KiB clusters, serial {self.serial:016x}: "
                f"{self.reason}; the raw volume can still be exported")


def recognize(fh) -> RefsVolume | None:
    """The ReFS boot record's facts, or None if the volume is not ReFS."""
    fh.seek(0)
    boot = fh.read(512)
    if len(boot) < 0x40 or boot[3:7] != b"ReFS" or boot[0x10:0x14] != b"FSRS":
        return None
    sectors, bytes_per_sector, sectors_per_cluster = struct.unpack_from("<QII", boot, 0x18)
    major, minor = boot[0x28], boot[0x29]
    serial = struct.unpack_from("<Q", boot, 0x38)[0]
    if bytes_per_sector not in (512, 1024, 2048, 4096) or not sectors_per_cluster:
        return None
    return RefsVolume(major, minor, bytes_per_sector, bytes_per_sector * sectors_per_cluster, sectors, serial)


NO_LOG_1X = ("mlog: no metadata log to read on ReFS 1.x: on a ReFS 1.2 volume made by Windows Server 2012 R2 "
             "every block is accounted for without one (docs/design/refs-plan.md, phase 6). File changes are in "
             "its change journal: cdexp journal")


def require_log(fs) -> None:
    """`mlog` on ReFS 1.x: there is no metadata log to read (the 1.2 volume's blocks were all accounted for without
    one: docs/design/refs-plan.md, phase 6)."""
    if getattr(fs, "v1", False):
        raise SystemExit(NO_LOG_1X)


def open_refs(fh):
    """A browsable RefsFS, or (if its metadata cannot be read) the boot record's facts with the reason; None if
    the volume is not ReFS."""
    from ..unread import soft, unanswered

    found = recognize(soft(fh))
    if found is None:
        return None
    if found.major not in (1, 3):
        preview = " (a 2014-2015 Windows preview format)" if found.major in (2, 7, 9, 11, 12, 22) else ""
        found.reason = f"ReFS {found.version}{preview} is not supported yet (1.x and 3.x are)"
        return found
    from .fs import RefsFS
    from .minstore import RefsError
    from .v1 import Refs1FS

    try:
        fs = Refs1FS(fh) if found.major == 1 else RefsFS(fh)
        fs.list()                      # the root directory must read, or nothing will
        return fs
    except (RefsError, OSError, ValueError, IndexError, KeyError, struct.error) as exc:
        # struct.error is not a ValueError: an offset in crafted metadata that points outside its page
        gone = unanswered(exc)
        if gone is not None:
            raise gone                 # the source did not answer: not "metadata unreadable"
        found.reason = f"metadata unreadable ({exc})"
        return found
