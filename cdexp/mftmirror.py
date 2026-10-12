"""$MFTMirr: compare the MFT mirror with $MFT, and open a volume through it when $MFT record 0 is broken.

NTFS keeps a copy of the first MFT records in $MFTMirr (MFT record 1): $MFT itself (whose $DATA runs
locate the rest of the table), $MFTMirr, $LogFile and $Volume. On the Windows Server 2016, 2019 and 2022
volumes we measured, the mirror is one 4 KiB cluster, so four 1 KiB records, at LCN 2 near the start of
the volume (the boot sector gives both locations), and identical to $MFT.

- `compare()` reads both copies (a few KiB) and reports any record that differs, and which copy is
  intact. A difference means corruption, a crash between the two writes, or a tool (a wiper, a hex
  editor) that changed one copy and not the other.
- `MirroredRecords` is a file object over the volume that serves the mirror's copy of a record whose
  $MFT copy is broken (bad signature or update sequence) while the mirror's is intact. `open_ntfs()`
  uses it only when dissect cannot open the volume otherwise, which is what Windows does at mount.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

MIRROR_RECORDS = 4


@dataclass
class Layout:
    cluster: int
    record: int
    mft: int        # byte offset of $MFT in the volume
    mirror: int     # byte offset of $MFTMirr in the volume


def layout(fh) -> Layout | None:
    """Sizes and locations from the NTFS boot sector, or None if it isn't one (or is implausible)."""
    fh.seek(0)
    boot = fh.read(512)
    if len(boot) < 512 or boot[3:11] != b"NTFS    ":
        return None
    sector, per_cluster = struct.unpack_from("<HB", boot, 0x0B)
    cluster = sector * (per_cluster if per_cluster <= 0x80 else 1 << (256 - per_cluster))
    mft_lcn, mirror_lcn = struct.unpack_from("<QQ", boot, 0x30)
    raw = struct.unpack_from("<b", boot, 0x40)[0]
    record = raw * cluster if raw > 0 else 1 << -raw
    if sector not in (512, 1024, 2048, 4096) or not 512 <= cluster <= 2 << 20 or record not in (1024, 2048, 4096):
        return None
    return Layout(cluster, record, mft_lcn * cluster, mirror_lcn * cluster)


def intact(record: bytes) -> bool:
    """A FILE record whose update sequence array checks out."""
    if len(record) < 48 or record[:4] != b"FILE":
        return False
    usa_offset, usa_count = struct.unpack_from("<HH", record, 4)
    if usa_offset + usa_count * 2 > len(record) or usa_count < 2:
        return False
    usn = record[usa_offset : usa_offset + 2]
    return all(record[i * 512 - 2 : i * 512] == usn for i in range(1, usa_count) if i * 512 <= len(record))


def compare(fh) -> dict:
    """{"records": n, "differ": [{"record", "mft_intact", "mirror_intact"}...]} for the mirrored records."""
    geometry = layout(fh)
    if geometry is None:
        return {"error": "no NTFS boot sector"}
    size = MIRROR_RECORDS * geometry.record
    fh.seek(geometry.mft)
    mft = fh.read(size)
    fh.seek(geometry.mirror)
    mirror = fh.read(size)
    differ = []
    for i in range(MIRROR_RECORDS):
        a = mft[i * geometry.record : (i + 1) * geometry.record]
        b = mirror[i * geometry.record : (i + 1) * geometry.record]
        if a != b:
            differ.append({"record": i, "mft_intact": intact(a), "mirror_intact": intact(b)})
    return {"records": MIRROR_RECORDS, "differ": differ}


NAMES = ("$MFT", "$MFTMirr", "$LogFile", "$Volume")


def describe(result: dict) -> str | None:
    """One line for a mismatch, or None when the copies agree."""
    if "error" in result or not result["differ"]:
        return None
    parts = []
    for item in result["differ"]:
        which = ("the $MFT copy is broken; the mirror's is intact" if item["mirror_intact"] and not item["mft_intact"]
                 else "the mirror's copy is broken; the $MFT copy is intact" if item["mft_intact"] and not item["mirror_intact"]
                 else "both copies are intact but differ" if item["mft_intact"]
                 else "both copies are broken")
        parts.append(f"record {item['record']} ({NAMES[item['record']]}): {which}")
    return ("$MFTMirr differs from $MFT: " + "; ".join(parts) + ". NTFS writes both, so this means corruption, "
            "a crash between the two writes, or a tool that changed only one copy")


class MirroredRecords:
    """The volume, with the mirror's copy served for each mirrored record whose $MFT copy is broken."""

    def __init__(self, fh, geometry: Layout, records: list[int], mirror: bytes):
        self.fh, self.geometry, self.pos = fh, geometry, 0
        self.patches = [(geometry.mft + i * geometry.record, mirror[i * geometry.record : (i + 1) * geometry.record])
                        for i in records]
        self.size = getattr(fh, "size", None)

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence == 2:
            end = self.fh.seek(0, 2)
            self.pos = end + offset
        else:
            self.pos = offset if whence == 0 else self.pos + offset
        return self.pos

    def tell(self) -> int:
        return self.pos

    def read(self, n: int = -1) -> bytes:
        self.fh.seek(self.pos)
        data = bytearray(self.fh.read(n))
        start, end = self.pos, self.pos + len(data)
        for offset, patch in self.patches:
            low, high = max(start, offset), min(end, offset + len(patch))
            if low < high:
                data[low - start : high - start] = patch[low - offset : high - offset]
        self.pos = end
        return bytes(data)

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True


def open_ntfs(fh):
    """dissect NTFS over `fh`; if that fails, over MirroredRecords. Returns (fs, mirrored record numbers)."""
    from dissect.ntfs import NTFS

    try:
        fh.seek(0)
        return NTFS(fh), []
    except Exception:
        geometry = layout(fh)
        if geometry is None:
            raise
        result = compare(fh)
        broken = [d["record"] for d in result.get("differ", []) if d["mirror_intact"] and not d["mft_intact"]]
        if not broken:
            raise
        fh.seek(geometry.mirror)
        mirror = fh.read(MIRROR_RECORDS * geometry.record)
        patched = MirroredRecords(fh, geometry, broken, mirror)
        patched.seek(0)
        return NTFS(patched), broken
