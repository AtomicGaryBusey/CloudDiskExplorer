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
- `backup_boot()` finds the copy of the boot sector, and `open_by_copy()` opens a volume by it (disk.py).
"""

from __future__ import annotations

import io
import struct

from . import damaged, seeking
from .unread import answered, damage, unanswered, words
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
    boot = boot_sector(fh)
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


def _records(fh, at: int, geometry: Layout) -> list[bytes | None]:
    """The first records of one copy; None for one that cannot be read."""
    try:
        fh.seek(at)
        data = fh.read(MIRROR_RECORDS * geometry.record)
        return [data[i * geometry.record : (i + 1) * geometry.record] for i in range(MIRROR_RECORDS)]
    except OSError as exc:
        if damage(exc) is None:
            raise
    out: list[bytes | None] = []
    for i in range(MIRROR_RECORDS):
        try:
            fh.seek(at + i * geometry.record)
            out.append(fh.read(geometry.record))
        except OSError as exc:
            if damage(exc) is None:
                raise
            out.append(None)
    return out


def mirror_copies(fh, records) -> dict[int, bytes]:
    """The mirror's copies of those of `records` it holds intact."""
    geometry = layout(fh)
    if geometry is None or not any(i < MIRROR_RECORDS for i in records):
        return {}
    copies = _records(fh, geometry.mirror, geometry)
    return {i: copies[i] for i in records if i < MIRROR_RECORDS and copies[i] is not None and intact(copies[i])}


def boot_sector(fh) -> bytes:
    """The boot sector a volume was opened by: its own, or the copy `open_by_copy` found."""
    found = getattr(fh, "cdexp_boot", None)
    if found is not None:
        return found[1][:512]
    fh.seek(0)
    return fh.read(512)


def backup_boot(fh, size: int) -> tuple[int, bytes] | None:
    """(where, the sector) of the copy of an NTFS boot sector that `format` puts in the partition's last sector, for a
    volume whose first is damaged; None when there is none. The volume by its own count ends where the copy begins,
    which tells it from a boot sector that is a file's data. A volume made larger may count the whole partition: its
    copy is the sector after that (volcheck.py)."""
    disk, start = getattr(fh, "parent", None), getattr(fh, "offset", None)
    for sector in (512, 4096):
        last = (size // sector - 1) * sector
        for source, base, at in ((fh, 0, last), (disk, start, size)):
            if source is None or base is None or at <= 0 or at % sector:
                continue
            try:
                source.seek(base + at)
                boot = source.read(sector)
            except (OSError, ValueError, OverflowError) as exc:
                if isinstance(exc, OSError) and damage(exc) is None:
                    raise
                continue
            if len(boot) < 512 or boot[3:11] != b"NTFS    " or boot[510:512] != b"\x55\xaa":
                continue
            own, = struct.unpack_from("<H", boot, 0x0B)
            total, = struct.unpack_from("<Q", boot, 0x28)
            if own == sector and total * own == at:
                return at, boot
    return None


def open_by_copy(fh, found: tuple[int, bytes]):
    """open_ntfs over `fh` with the copy `found` (backup_boot) as its boot sector. The copy stands in only while the
    volume is opened: what $Boot holds is read from its own place."""
    view = Patched(fh, [(0, found[1])])
    geometry = layout(view)
    if geometry is None or not any(intact(_records(view, at, geometry)[0] or b"")
                                   for at in (geometry.mft, geometry.mirror)):
        raise ValueError("no $MFT record where the copy says it is")
    fs, mirrored = open_ntfs(view)
    view.patches = []
    return fs, mirrored


def compare(fh) -> dict:
    """{"records": n, "differ": [{"record", "mft_intact", "mirror_intact"}...]} for the mirrored records; an item has
    `unread`, "mft", "mirror" or "both", when a copy cannot be read."""
    geometry = layout(fh)
    if geometry is None:
        return {"error": "no NTFS boot sector"}
    differ = []
    for i, (a, b) in enumerate(zip(_records(fh, geometry.mft, geometry), _records(fh, geometry.mirror, geometry))):
        if a is None or b is None or a != b:
            differ.append({"record": i, "mft_intact": intact(a or b""), "mirror_intact": intact(b or b"")})
        if a is None or b is None:
            differ[-1]["unread"] = "mft" if b is not None else "mirror" if a is not None else "both"
    return {"records": MIRROR_RECORDS, "differ": differ}


UNREAD = {("mft", True): "the $MFT copy cannot be read; the mirror's is intact",
          ("mft", False): "the $MFT copy cannot be read and the mirror's is broken",
          ("mirror", True): "the mirror's copy cannot be read; the $MFT copy is intact",
          ("mirror", False): "the mirror's copy cannot be read and the $MFT copy is broken",
          ("both", False): "neither copy can be read"}
NAMES = ("$MFT", "$MFTMirr", "$LogFile", "$Volume")


def describe(result: dict) -> str | None:
    """One line for a mismatch, or None when the copies agree."""
    if "error" in result or not result["differ"]:
        return None
    parts = []
    for item in result["differ"]:
        which = (UNREAD[item["unread"], item["mft_intact"] or item["mirror_intact"]] if item.get("unread") else
                 "the $MFT copy is broken; the mirror's is intact" if item["mirror_intact"] and not item["mft_intact"]
                 else "the mirror's copy is broken; the $MFT copy is intact" if item["mft_intact"] and not item["mirror_intact"]
                 else "both copies are intact but differ" if item["mft_intact"]
                 else "both copies are broken")
        parts.append(f"record {item['record']} ({NAMES[item['record']]}): {which}")
    if any(item.get("unread") for item in result["differ"]):
        return "$MFT and $MFTMirr, which holds a copy of its first records: " + "; ".join(parts)
    return ("$MFTMirr differs from $MFT: " + "; ".join(parts) + ". NTFS writes both, so this means corruption, "
            "a crash between the two writes, or a tool that changed only one copy")


class Patched:
    """`fh`, with other bytes served at some places: `patches`, [(offset, bytes)]."""

    def __init__(self, fh, patches: list[tuple[int, bytes]]):
        self.fh, self.patches, self.pos = fh, patches, 0
        self.size = getattr(fh, "size", None)

    def seek(self, offset: int, whence: int = 0) -> int:
        end = self.fh.seek(0, 2) if whence == 2 else None
        self.pos = seeking.position(self.pos, end, offset, whence)
        return self.pos

    def tell(self) -> int:
        return self.pos

    def read(self, n: int = -1) -> bytes:
        start = self.pos
        self.fh.seek(start)
        try:
            data = bytearray(self.fh.read(n))
        except OSError as exc:
            if damage(exc) is None or n is None or n < 0:
                raise
            data = self._beside(start, n)
        end = start + len(data)
        for offset, patch in self.patches:
            low, high = max(start, offset), min(end, offset + len(patch))
            if low < high:
                data[low - start : high - start] = patch[low - offset : high - offset]
        self.pos = end
        return bytes(data)

    def _beside(self, start: int, n: int) -> bytearray:
        """[start, start + n) without asking for the patched records, whose own place may be what cannot be read."""
        data, at = bytearray(), start
        for offset, patch in [*self.patches, (start + n, b"")]:
            upto = min(max(at, offset), start + n)
            if at < upto:
                self.fh.seek(at)
                data += self.fh.read(upto - at)
            end = min(offset + len(patch), start + n)
            if max(at, upto) < end:
                data += bytes(end - max(at, upto))
            at = max(at, upto, end)
        return data

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True


class MirroredRecords(Patched):
    """The volume, with the mirror's copy served for each mirrored record whose $MFT copy is broken."""

    def __init__(self, fh, geometry: Layout, records: list[int], mirror: bytes):
        super().__init__(fh, [(geometry.mft + i * geometry.record,
                               mirror[i * geometry.record : (i + 1) * geometry.record]) for i in records])
        self.geometry = geometry


class NoRecords(ValueError):
    """A volume with an NTFS boot sector and no file record to open it by."""


LOOKED_AT = 16 << 20        # bytes of $MFT


def _holds_records(fs, record: int) -> bool | None:
    """Whether $MFT holds any record past those that $MFTMirr has a copy of; None when it is longer than what was looked
    at. A part that cannot be read may hold one."""
    try:
        stream = fs.mft.get(0).open()
        for at in range(0, LOOKED_AT, 1 << 20):
            stream.seek(at)
            data = stream.read(1 << 20)
            for start in range(0 if at else MIRROR_RECORDS * record, len(data), record):
                if data[start:start + 4] in (b"FILE", b"BAAD"):
                    return True
            if len(data) < 1 << 20:
                return False
    except OSError as exc:
        if damage(exc) is None:
            raise
        return True
    return None


@answered()
def open_ntfs(fh):
    """dissect NTFS over `fh`; if that fails, over MirroredRecords. Returns (fs, mirrored record numbers). dissect
    also looks up $Secure and the change journal, through the root folder: a volume where only that fails is opened
    without them, and `cdexp_not_opened` says so."""
    from dissect.ntfs import NTFS

    try:
        fh.seek(0)
        return _exactly(NTFS(fh)), []
    except Exception as exc:
        if unanswered(exc) is not None:
            raise
        first = exc
    geometry = layout(fh)
    if geometry is None:
        raise first
    result = compare(fh)
    broken = [d["record"] for d in result.get("differ", []) if d["mirror_intact"] and not d["mft_intact"]]
    if broken:
        copies = mirror_copies(fh, broken)
        mirror = b"".join(copies.get(i, b"").ljust(geometry.record, b"\0") for i in range(MIRROR_RECORDS))
        patched = MirroredRecords(fh, geometry, broken, mirror)
        patched.seek(0)
        try:
            return _exactly(NTFS(patched)), broken
        except Exception:
            fh = patched
    if not intact(_records(fh, geometry.mft, geometry)[0] or b""):
        raise NoRecords("neither copy of the record that says where $MFT is can be used") from first
    fh.seek(0)
    fs = _exactly(NTFS(fh, sds=io.BytesIO(), usnjrnl=io.BytesIO()))
    held = _holds_records(fs, geometry.record)
    if held is False:
        raise NoRecords("$MFT holds no record" + (", but for the first ones, of which $MFTMirr has a copy" if broken else "")
                        ) from first
    from dissect.ntfs.secure import Secure
    from dissect.ntfs.usnjrnl import UsnJrnl

    fs.secure = fs.usnjrnl = None
    fs.cdexp_not_opened = [] if held else [f"any file: the first {LOOKED_AT >> 20} MiB of $MFT hold no record"]
    for name, part, opened in (("secure", "$Secure (owners and permissions)", lambda: Secure(fs.mft.get("$Secure"))),
                               ("usnjrnl", "the change journal ($UsnJrnl)",
                                lambda: UsnJrnl(fs.mft.get("$Extend\\$Usnjrnl").open("$J"), ntfs=fs))):
        try:
            setattr(fs, name, opened())
        except Exception as exc:
            more = "; `journal` looks for it by its own file record too" if name == "usnjrnl" else ""
            fs.cdexp_not_opened.append(f"{part}: {words(exc)}{more}")
    return fs, broken


def _exactly(fs):
    """`fs`, each MFT record read by itself where the cluster it lies in cannot be read whole."""
    if fs.mft is not None:
        fs.mft.fh = damaged.Exactly(fs.mft.fh)
    return fs
