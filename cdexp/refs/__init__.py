"""ReFS (Microsoft's Resilient File System): recognition, and the reader in minstore.py and fs.py (docs/design/refs-plan.md).

The volume boot record starts with Microsoft's FILE_SYSTEM_RECOGNITION_STRUCTURE: "ReFS" at byte 3, "FSRS"
at 0x10, then (named by Nordvik et al. 2019 and Prade et al. 2020 from experiments) the sector count at 0x18,
bytes per sector at 0x20, sectors per cluster at 0x24, the version at 0x28 (major) and 0x29 (minor), and
the volume serial number at 0x38. Windows upgrades the on-disk version whenever it mounts a volume, so the
version is that of the newest Windows that mounted it.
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
    found = recognize(fh)
    if found is None:
        return None
    if found.major not in (1, 3):
        found.reason = f"ReFS {found.version} is not supported yet (1.x and 3.x are)"
        return found
    from .fs import RefsFS
    from .minstore import RefsError
    from .v1 import Refs1FS

    try:
        fs = Refs1FS(fh) if found.major == 1 else RefsFS(fh)
        fs.list()                      # the root directory must read, or nothing will
        return fs
    except (RefsError, OSError, ValueError, IndexError, KeyError) as exc:
        found.reason = f"metadata unreadable ({exc})"
        return found
