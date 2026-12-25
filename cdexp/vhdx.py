"""VHDX (Virtual Hard Disk v2): the disk inside, read on demand. Written from Microsoft's open specification
[MS-VHDX] revision 8.0 (2024-04-23), which Microsoft licenses for implementation.

Layout: the first 1 MB holds the file type identifier ("vhdxfile"), two headers at 64 and 128 KiB (CRC-32C; the
valid one with the higher sequence number is current) and two region tables at 192 and 256 KiB (CRC-32C), which
locate the block allocation table (BAT) and the metadata region. The metadata gives the block size, the virtual
size, the sector sizes, the disk ID and, for a differencing disk, the parent locator.

The BAT has a 64-bit entry per payload block (state in bits 0-2, file offset in MB in bits 20-63), with one
sector-bitmap entry after every "chunk ratio" payload entries (chunk = 2^23 logical sectors). Payload states:
0 not present (a differencing disk's parent holds it; otherwise zeros), 1 undefined, 2 zero, 3 unmapped (all read
as zeros here), 6 fully present, 7 partially present (differencing only: the sector bitmap says, per sector,
whether this file or the parent has it).

The log: a VHDX not closed cleanly can hold metadata writes that a reader MUST replay first. The evidence is never
written: the active log sequence is found as [MS-VHDX] 2.3.3 describes and replayed into an in-memory overlay
over the file's bytes; `log_replayed` says how many entries were applied.

A differencing disk needs its parent: found from the parent locator's relative path (a local file, or a sibling of
a URL, keeping its query), or given explicitly with the source `chain:CHILD+PARENT[+GRANDPARENT...]`. The parent's
DataWriteGuid must match the child's parent_linkage, as the specification requires; otherwise it is refused.
"""

from __future__ import annotations

import bisect
import errno
import heapq
import io
import math
import struct
import sys
import threading
import uuid
from array import array
from collections import OrderedDict

from .refs.minstore import crc32c
from .blob import RemoteError
from .vhd import clip, parent_search
from . import neverread
from .unread import answered

MB = 1 << 20
SIGNATURE = b"vhdxfile"
BAT_GUID = uuid.UUID("2DC27766-F623-4200-9D64-115E9BFD4A08").bytes_le
METADATA_GUID = uuid.UUID("8B7CA206-4790-4B9A-B8FE-575F050F886E").bytes_le
FILE_PARAMETERS = uuid.UUID("CAA16737-FA36-4D43-B3B6-33F0AA44E76B").bytes_le
VIRTUAL_DISK_SIZE = uuid.UUID("2FA54224-CD1B-4876-B211-5DBED83BF4B8").bytes_le
VIRTUAL_DISK_ID = uuid.UUID("BECA12AB-B2E6-4523-93EF-C309E000C746").bytes_le
LOGICAL_SECTOR_SIZE = uuid.UUID("8141BF1D-A96F-4709-BA47-F233A8FAAB5F").bytes_le
PHYSICAL_SECTOR_SIZE = uuid.UUID("CDA348C7-445D-4471-9CC9-E9885251C556").bytes_le
PARENT_LOCATOR = uuid.UUID("A8D35F2D-B30B-454D-ABF7-D3D84834AB0C").bytes_le
VHDX_LOCATOR_TYPE = uuid.UUID("B04AEFB7-D19E-4A81-B789-25B8E9445913").bytes_le
KNOWN_METADATA = {FILE_PARAMETERS, VIRTUAL_DISK_SIZE, VIRTUAL_DISK_ID, LOGICAL_SECTOR_SIZE, PHYSICAL_SECTOR_SIZE,
                  PARENT_LOCATOR}
NOT_PRESENT, UNDEFINED, ZERO, UNMAPPED, FULLY_PRESENT, PARTIALLY_PRESENT = 0, 1, 2, 3, 6, 7
SB_PRESENT = 6
UNMAPPED_V095 = 5       # what the format's version 0.95 wrote for UNMAPPED; QEMU reads it as zeros too
STATES = (NOT_PRESENT, UNDEFINED, ZERO, UNMAPPED, UNMAPPED_V095, FULLY_PRESENT, PARTIALLY_PRESENT)

MAX_LOG = 64 * MB      # the longest log replayed: it is held in memory. The format sets no limit; Windows writes 1 MiB
LOG_CLAIMS = 8          # its entries may claim this many times its length in all, and each is checksummed


class VhdxError(Exception):
    pass


class VhdxReadError(VhdxError, OSError):
    """A read past the end of the VHDX file: an OSError too, so file system walkers treat it as one bad block."""


@answered()
def is_vhdx(fh) -> bool:
    try:
        fh.seek(0)
        return fh.read(8) == SIGNATURE
    except RemoteError:
        raise                 # the source did not answer: not a "no" (an E01 was opened as a raw disk)
    except OSError:
        return False


def _crc_ok(buf: bytes, at: int = 4) -> bool:
    body = bytearray(buf)
    stored, = struct.unpack_from("<I", body, at)
    body[at:at + 4] = b"\0\0\0\0"
    return crc32c(bytes(body)) == stored


class _LogOverlay:
    """The file's bytes with the active log sequence applied in memory (4 KiB granularity). Zeroed ranges are kept
    as (start, end), not as pages: a log entry may zero any length. They are in order and do not touch."""

    def __init__(self, fh, sectors: dict[int, bytes], zeros: list[tuple[int, int]] = ()):
        self.fh, self.sectors, self.zeros = fh, sectors, list(zeros)

    def _zeroed(self, lo: int, hi: int):
        """The parts of [lo, hi) the log zeroes."""
        for i in range(max(bisect.bisect_right(self.zeros, (lo, math.inf)) - 1, 0), len(self.zeros)):
            start, end = self.zeros[i]
            if start >= hi:
                break
            if end > lo:
                yield max(start, lo), min(end, hi)

    def read_at(self, offset: int, length: int) -> bytes:
        self.fh.seek(offset)
        data = bytearray(self.fh.read(length))
        if len(data) < length:
            # past the end of the file only what the log writes there is known: the rest is missing, not zeros
            for page in range((offset + len(data)) // 4096 * 4096, offset + length, 4096):
                if page not in self.sectors and (page, page + 4096) not in self._zeroed(page, page + 4096):
                    raise VhdxReadError(f"short read at byte {max(page, offset + len(data))} of the VHDX")
            data += bytes(length - len(data))
        for lo, hi in self._zeroed(offset, offset + length):   # data written there later is in self.sectors
            data[lo - offset:hi - offset] = bytes(hi - lo)
        for sector in range((offset // 4096) * 4096, offset + length, 4096):
            patch = self.sectors.get(sector)
            if patch is None:
                continue
            lo, hi = max(sector, offset), min(sector + 4096, offset + length)
            data[lo - offset:hi - offset] = patch[lo - sector:hi - sector]
        return bytes(data)


class VhdxDisk(io.RawIOBase):
    """The virtual disk inside a VHDX, as a seekable file object."""

    def __init__(self, fh, source: str = "", opener=None, parent=None, cache_blocks: int = 16, search=()):
        self.fh = fh
        self.source = source
        self.search = tuple(search)   # folders to look for the parent in too (parents:)
        self.parent = None
        self.lock = threading.Lock()
        fh.seek(0)
        if fh.read(8) != SIGNATURE:
            raise VhdxError("not a VHDX file (no vhdxfile signature)")
        self.creator = self._read(8, 512).decode("utf-16-le", "replace").split("\0")[0]
        self.header = self._current_header()
        self.log_replayed = 0
        self.overlay = _LogOverlay(fh, {})
        if self.header["log_guid"] != bytes(16):
            self.overlay = self._replay_log()
        regions = self._regions()
        if BAT_GUID not in regions or METADATA_GUID not in regions:
            raise VhdxError("the region table has no BAT or no metadata region")
        self._metadata(*regions[METADATA_GUID])
        self.chunk_ratio = (1 << 23) * self.logical_sector // self.block_size
        bat_offset, bat_length = regions[BAT_GUID]
        blocks = -(-self.size // self.block_size)
        if self.has_parent:  # [MS-VHDX] 2.5: up to the sector bitmap entry of the last chunk
            entries = -(-blocks // self.chunk_ratio) * (self.chunk_ratio + 1)
        else:                # up to the last payload block
            entries = blocks + (blocks - 1) // self.chunk_ratio
        length = min(bat_length, entries * 8)
        fh.seek(0, io.SEEK_END)
        if bat_offset + length > fh.tell():
            raise VhdxError(f"the BAT ({length} bytes at byte {bat_offset}) runs past the end of the file")
        if bat_length < entries * 8:    # the blocks past it would read as zeros
            raise VhdxError(f"the BAT region is {bat_length} bytes, and a disk of {self.size} bytes needs {entries * 8}")
        self.bat = array("Q", self.overlay.read_at(bat_offset, length // 8 * 8))   # 8 bytes an entry, not an int
        if sys.byteorder == "big":
            self.bat.byteswap()
        self.blocks = blocks
        self.parent = parent
        if self.has_parent and parent is None:
            if opener is None:
                raise VhdxError("a differencing VHDX: its parent is needed (give it as chain:CHILD+PARENT)")
            self.parent = self._open_parent(opener)
        if self.parent is not None:
            self._check_parent(self.parent)
        self._cache: OrderedDict[int, bytes] = OrderedDict()
        self._cache_max = cache_blocks
        self._bitmaps: OrderedDict[int, bytes] = OrderedDict()
        self.pos = 0
        self.cache_path = getattr(fh, "cache_path", None)
        self.allocated = None

    # -- structures ------------------------------------------------------------------------------------

    def _read(self, offset: int, length: int) -> bytes:
        with self.lock:
            self.fh.seek(offset)
            data = self.fh.read(length)
        if len(data) < length:
            raise VhdxReadError(f"short read at byte {offset} of the VHDX")
        return data

    def _current_header(self) -> dict:
        found = []
        for offset in (64 * 1024, 128 * 1024):
            raw = self._read(offset, 4096)
            if raw[:4] != b"head" or not _crc_ok(raw):
                continue
            seq, = struct.unpack_from("<Q", raw, 8)
            log_version, version, log_length = struct.unpack_from("<HHI", raw, 0x40)
            log_offset, = struct.unpack_from("<Q", raw, 0x48)
            found.append({"sequence": seq, "file_write_guid": raw[0x10:0x20], "data_write_guid": raw[0x20:0x30],
                          "log_guid": raw[0x30:0x40], "log_version": log_version, "version": version,
                          "log_length": log_length, "log_offset": log_offset})
        if not found:
            raise VhdxError("no valid header (both fail their signature or CRC-32C): the file is corrupt")
        header = max(found, key=lambda h: h["sequence"])
        if header["version"] != 1:
            raise VhdxError(f"VHDX format version {header['version']} (only version 1 is specified)")
        if header["log_guid"] != bytes(16) and header["log_version"] != 0:
            raise VhdxError(f"log version {header['log_version']} with a log to replay (only 0 is specified)")
        return header

    def _regions(self) -> dict:
        for offset in (192 * 1024, 256 * 1024):
            raw = self.overlay.read_at(offset, 64 * 1024)
            if raw[:4] != b"regi" or not _crc_ok(raw):
                continue
            count, = struct.unpack_from("<I", raw, 8)
            if count > 2047:
                continue
            regions = {}
            for i in range(count):
                guid, file_offset, length, required = struct.unpack_from("<16sQII", raw, 16 + 32 * i)
                if required & 1 and guid not in (BAT_GUID, METADATA_GUID):
                    raise VhdxError(f"a required region this reader does not know ({uuid.UUID(bytes_le=guid)})")
                regions[guid] = (file_offset, length)
            return regions
        raise VhdxError("no valid region table (both copies fail their signature or CRC-32C)")

    def _metadata(self, offset: int, length: int):
        table = self.overlay.read_at(offset, 64 * 1024)
        if table[:8] != b"metadata":
            raise VhdxError("no metadata table")
        count, = struct.unpack_from("<H", table, 10)
        items = {}
        for i in range(min(count, 2047)):
            guid, item_offset, item_length, flags = struct.unpack_from("<16sIII", table, 32 + 32 * i)
            is_user, required = flags & 1, flags & 4
            if required and not is_user and guid not in KNOWN_METADATA:
                raise VhdxError(f"a required metadata item this reader does not know ({uuid.UUID(bytes_le=guid)})")
            if item_length > MB or item_offset + item_length > length:
                raise VhdxError("a metadata item outside the metadata region")
            items[guid] = self.overlay.read_at(offset + item_offset, item_length) if item_length else b""
        for name, guid in (("file parameters", FILE_PARAMETERS), ("virtual disk size", VIRTUAL_DISK_SIZE),
                           ("logical sector size", LOGICAL_SECTOR_SIZE)):
            if guid not in items:
                raise VhdxError(f"no {name} metadata item")
        for guid, need in ((FILE_PARAMETERS, 8), (VIRTUAL_DISK_SIZE, 8), (LOGICAL_SECTOR_SIZE, 4),
                           (PHYSICAL_SECTOR_SIZE, 4), (VIRTUAL_DISK_ID, 16)):
            if guid in items and len(items[guid]) < need:
                raise VhdxError(f"a metadata item of {len(items[guid])} bytes where {need} are needed: damaged")
        self.block_size, bits = struct.unpack_from("<II", items[FILE_PARAMETERS], 0)
        self.leave_allocated, self.has_parent = bool(bits & 1), bool(bits & 2)
        self.size, = struct.unpack_from("<Q", items[VIRTUAL_DISK_SIZE], 0)
        self.logical_sector, = struct.unpack_from("<I", items[LOGICAL_SECTOR_SIZE], 0)
        self.physical_sector = struct.unpack_from("<I", items[PHYSICAL_SECTOR_SIZE], 0)[0] \
            if PHYSICAL_SECTOR_SIZE in items else None
        self.disk_id = str(uuid.UUID(bytes_le=items[VIRTUAL_DISK_ID])) if VIRTUAL_DISK_ID in items else None
        if not (MB <= self.block_size <= 256 * MB) or self.block_size & (self.block_size - 1):
            raise VhdxError(f"block size {self.block_size}: not a power of two between 1 and 256 MB")
        # a size of 0 made no block, a BAT of -1 entries and a read of -8 bytes, which reads to the end of the file
        # (a whole remote blob) (the engineering review's D-520)
        if self.logical_sector not in (512, 4096) or self.size % self.logical_sector or not 0 < self.size <= 64 << 40:
            raise VhdxError(f"implausible geometry: size {self.size}, logical sector {self.logical_sector}")
        self.locator = self._parent_locator(items.get(PARENT_LOCATOR, b"")) if self.has_parent else {}

    @staticmethod
    def _parent_locator(raw: bytes) -> dict:
        if len(raw) < 20 or raw[:16] != VHDX_LOCATOR_TYPE:
            raise VhdxError("a differencing VHDX without a VHDX parent locator")
        count, = struct.unpack_from("<H", raw, 18)
        if 20 + 12 * count > len(raw):
            raise VhdxError(f"a parent locator of {len(raw)} bytes with {count} entries: damaged")
        out = {}
        for i in range(count):
            ko, vo, kl, vl = struct.unpack_from("<IIHH", raw, 20 + 12 * i)
            if ko + kl > len(raw) or vo + vl > len(raw):
                continue
            out[raw[ko:ko + kl].decode("utf-16-le", "replace")] = raw[vo:vo + vl].decode("utf-16-le", "replace")
        if not out.get("parent_linkage", "").strip():    # [MS-VHDX] 2.6.2.6.1: required
            raise VhdxError("a differencing VHDX whose parent locator has no parent_linkage, so no parent can be "
                            "checked against it")
        return out

    # -- the log ---------------------------------------------------------------------------------------

    def _entry(self, log: bytes, at: int, log_guid: bytes):
        """A valid log entry at `at` of the log: (sequence, tail, length, writes) or None. `writes` lists, in order,
        ("data", file offset, 4 KiB) and ("zero", file offset, length)."""
        size = len(log)
        if at + 64 > size or log[at:at + 4] != b"loge":
            return None
        length, tail, seq, count = struct.unpack_from("<IIQI", log, at + 8)
        if not length or length % 4096 or length > size or seq == 0 or log[at + 32:at + 48] != log_guid:
            return None
        raw = log[at:] + log[:at + length - size] if at + length > size else log[at:at + length]   # wraps around
        if not _crc_ok(raw):
            return None
        descriptors = []
        for i in range(count):
            d = 64 + 32 * i if i < 126 else 4096 + 32 * (i - 126)
            if d + 32 > length:
                return None
            descriptors.append(raw[d:d + 32])
        data_at = 4096 * (1 if count <= 126 else 1 + -(-(count - 126) // 128))
        writes = []
        for desc in descriptors:
            if desc[:4] == b"zero":
                zero_length, file_offset, dseq = struct.unpack_from("<QQQ", desc, 8)
                if dseq != seq or zero_length % 4096 or file_offset % 4096:
                    return None
                writes.append(("zero", file_offset, zero_length))
            elif desc[:4] == b"desc":
                trailing, leading, file_offset, dseq = struct.unpack_from("<4sQQQ", desc, 4)
                sector = raw[data_at:data_at + 4096]
                data_at += 4096
                if dseq != seq or len(sector) < 4096 or sector[:4] != b"data" or \
                        struct.unpack_from("<I", sector, 4)[0] != seq >> 32 or \
                        struct.unpack_from("<I", sector, 4092)[0] != seq & 0xFFFFFFFF:
                    return None
                if file_offset % 4096:
                    return None
                writes.append(("data", file_offset, struct.pack("<Q", leading) + sector[8:4092] + trailing))
            else:
                return None
        return seq, tail, length, writes

    def _replay_log(self) -> _LogOverlay:
        h = self.header
        if h["log_length"] > MAX_LOG:
            raise VhdxError(f"the header names a log of {h['log_length']} bytes to replay (up to {MAX_LOG} is read; "
                            "Windows writes 1 MiB)")
        log = self._read(h["log_offset"], h["log_length"])
        size, guid = len(log), h["log_guid"]
        if size < 4096:
            # a log to replay (its GUID set) of no length: the walk's `% size` divided by zero (D-520)
            raise VhdxError(f"the header names a log to replay, but its log is {size} bytes (at least 4096)")
        best: list = []
        # Each entry is read once, whatever the starts it is reached from, and the lengths the entries claim are
        # added up: those of a real log hardly overlap, and a made one can claim the whole log at every 4 KiB.
        entries: dict = {}
        claimed = 0

        def entry_at(at: int):
            nonlocal claimed
            if at not in entries:
                if log[at:at + 4] == b"loge" and at + 12 <= size:
                    claimed += min(struct.unpack_from("<I", log, at + 8)[0], size)
                    if claimed > LOG_CLAIMS * size:
                        raise VhdxError(f"the log's entries claim over {LOG_CLAIMS} times the log's {size} bytes: "
                                        "corrupt, or made to keep a reader busy")
                entries[at] = self._entry(log, at, guid)
            return entries[at]

        # The entries of sequences that do not hold their own tail, each with the tail its sequence ends on: a walk that
        # joins one goes the same way from there, so it is not walked again unless that tail is among its own entries.
        failed: dict[int, int] = {}
        tail = old_tail = 0
        while True:
            seq_entries, walked, head, joined = [], set(), tail, False
            while True:
                entry = entry_at(head)
                if entry is None or (seq_entries and entry[0] != seq_entries[-1][1][0] + 1):
                    break
                if head in failed and failed[head] not in walked:
                    joined = True
                    break
                seq_entries.append((head, entry))
                walked.add(head)
                head = (head + entry[2]) % size
                if len(seq_entries) > size // 4096:
                    break
            valid = not joined and bool(seq_entries) and seq_entries[-1][1][1] in walked
            if valid and (not best or seq_entries[-1][1][0] > best[-1][1][0]):
                best = seq_entries
            if not valid and seq_entries:
                failed.update(dict.fromkeys(walked, failed[head] if joined else seq_entries[-1][1][1]))
            tail = (tail + 4096) % size if not valid else head
            if tail <= old_tail:
                break
            old_tail = tail
        if not best:
            raise VhdxError("the header says the log holds writes, but it has no valid log sequence: corrupt")
        start = next(i for i, (at, _) in enumerate(best) if at == best[-1][1][1])
        writes = [write for _, entry in best[start:] for write in entry[3]]
        last = {offset: n for n, (kind, offset, _) in enumerate(writes) if kind == "data"}     # each page's last write
        ranges = sorted((offset, offset + length, n) for n, (kind, offset, length) in enumerate(writes)
                        if kind == "zero" and length)
        zeros: list[tuple[int, int]] = []       # (start, end), in order, joined where they touch
        for lo, hi, _ in ranges:
            if zeros and lo <= zeros[-1][1]:
                zeros[-1] = zeros[-1][0], max(hi, zeros[-1][1])
            else:
                zeros.append((lo, hi))
        # In order of offset, with the ranges begun so far, the latest written first: a page is as its last write left
        # it unless a range written after that holds it.
        sectors: dict[int, bytes] = {}
        begun, at = [], 0
        for offset in sorted(last):
            while at < len(ranges) and ranges[at][0] <= offset:
                heapq.heappush(begun, (-ranges[at][2], ranges[at][1]))
                at += 1
            while begun and begun[0][1] <= offset:
                heapq.heappop(begun)
            if not begun or -begun[0][0] < last[offset]:
                sectors[offset] = writes[last[offset]][2]
        self.log_replayed = len(best) - start
        return _LogOverlay(self.fh, sectors, zeros)

    # -- the parent ------------------------------------------------------------------------------------

    def parent_candidates(self) -> list[str]:
        return parent_search(self.source, self.locator.get("relative_path"),
                             [v for k, v in self.locator.items() if k.endswith("path")], self.search)

    def _open_parent(self, opener):
        errors = []
        for candidate in self.parent_candidates():
            try:
                return opener(candidate)
            except Exception as exc:  # noqa: BLE001 (any reason a candidate fails is reported)
                errors.append(f"{clip(candidate)}: {clip(str(exc), 2000)}")
        paths = ", ".join(f"{clip(k, 40)}={clip(v)}" for k, v in self.locator.items() if k.endswith("path"))
        raise VhdxError("a differencing VHDX whose parent could not be opened (" + ("; ".join(errors) or "no "
                        "relative path") + f"); its locator names {paths or 'no path'}; give a folder to look in as "
                        "parents:DIR#CHILD, or the parent itself as chain:CHILD+PARENT")

    def _check_parent(self, parent):
        # Hyper-V writes parent_linkage2 as the zero GUID: never a match, or a parent with a zero DataWriteGuid
        # would pass as any child's.
        linkage = ({self.locator.get(k, "").strip("{}").lower() for k in ("parent_linkage", "parent_linkage2")}
                   - {"", str(uuid.UUID(int=0))})
        if not isinstance(parent, VhdxDisk):
            raise VhdxError("the parent of a VHDX must be a VHDX")
        theirs = str(uuid.UUID(bytes_le=parent.header["data_write_guid"]))
        if theirs not in linkage:
            raise VhdxError(f"the parent's DataWriteGuid {{{theirs}}} does not match the child's parent_linkage "
                            f"{sorted(linkage)}: not this child's parent (or the parent was changed since)")
        if parent.logical_sector != self.logical_sector or parent.size < self.size:
            raise VhdxError("the parent's sector size or size does not fit the child")

    # -- reading ---------------------------------------------------------------------------------------

    def _entry_for(self, block: int) -> tuple[int, int]:
        index = block + block // self.chunk_ratio
        value = self.bat[index]
        state, at = value & 7, (value >> 20) * MB
        if state not in STATES or (state == PARTIALLY_PRESENT and self.parent is None):
            raise VhdxReadError(f"block {block} has payload state {state}" + (
                " (partially present) in a disk with no parent" if state == PARTIALLY_PRESENT else
                ", which the format does not define") + ": the block table is damaged")
        if state in (FULLY_PRESENT, PARTIALLY_PRESENT) and at < MB:
            raise VhdxReadError(f"block {block} is stored at byte {at}, inside the file's headers: the block table is "
                                f"damaged")
        return state, at

    def _bitmap(self, block: int) -> bytes:
        chunk = block // self.chunk_ratio
        index = (chunk + 1) * (self.chunk_ratio + 1) - 1
        value = self.bat[index]
        if value & 7 != SB_PRESENT or value >> 20 == 0:
            # a partly present block always has one (it says which sectors are this file's): without it, all of the
            # block was read as the parent's, the older state
            raise VhdxReadError(f"block {block} is partly present, and its sector bitmap is not there (state "
                                f"{value & 7}, byte {(value >> 20) * MB}): the block table is damaged")
        with self.lock:
            bitmap = self._bitmaps.get(chunk)
            if bitmap is None:   # through the log, which can hold sector bitmap writes as well as BAT ones
                with neverread.making(self, chunk):
                    bitmap = self._bitmaps[chunk] = self.overlay.read_at((value >> 20) * MB, MB)
                while len(self._bitmaps) > 8:
                    self._bitmaps.popitem(last=False)
            else:
                neverread.again(self, chunk)
        return bitmap

    def block_runs(self, offset: int, length: int):
        """(virtual offset, length, file offset or None for zeros or "parent") covering [offset, offset+length)."""
        end = min(offset + length, self.size)
        while offset < end:
            block = offset // self.block_size
            inside = offset - block * self.block_size
            n = min(end - offset, self.block_size - inside)
            state, file_offset = self._entry_for(block)
            if state == FULLY_PRESENT:
                yield offset, n, file_offset + inside
            elif state == PARTIALLY_PRESENT and self.parent is not None:
                bitmap = self._bitmap(block)
                sector = self.logical_sector
                first_sector = (block % self.chunk_ratio) * (self.block_size // sector)
                def present(s):
                    bit = first_sector + s
                    return bitmap[bit // 8] >> (bit % 8) & 1

                pos = 0
                while pos < n:                       # runs of sectors with the same owner
                    s = (inside + pos) // sector
                    here = present(s)
                    m = min(n - pos, (s + 1) * sector - (inside + pos))
                    while pos + m < n and present((inside + pos + m) // sector) == here:
                        m = min(n - pos, m + sector)
                    yield offset + pos, m, (file_offset + inside + pos) if here else "parent"
                    pos += m
            elif state == NOT_PRESENT and self.parent is not None:
                yield offset, n, "parent"
            else:                                    # undefined, zero, unmapped, or not present without a parent
                yield offset, n, None
            offset += n

    def data_ranges(self, offset: int, length: int) -> list[tuple[int, int]]:
        """What of [offset, offset + length) may hold data (sparse.data_ranges): the blocks stored in this file, and
        what a differencing disk's parent holds for the rest. A block never written reads as zeros. A block table that
        cannot be followed gives the whole piece (the read then says why)."""
        from .sparse import data_ranges, in_file, joined

        out: list[tuple[int, int]] = []
        try:
            runs = list(self.block_runs(offset, length))
        except (VhdxError, OSError):
            return [(offset, length)]
        for voff, n, where in runs:
            if where == "parent":
                for run in data_ranges(self.parent, voff, n):
                    joined(out, *run)
            elif where is not None:
                in_file(out, self.fh, voff, n, where)   # joined as they come: a partly present block's runs stay few
        if offset + length > self.size:                 # past the disk's end: a read there comes up short, and says so
            joined(out, max(offset, self.size), offset + length - max(offset, self.size))
        return out

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        pos = offset if whence == io.SEEK_SET else self.pos + offset if whence == io.SEEK_CUR else self.size + offset
        if pos < 0:     # as a real file does: block -1 would be the BAT's last entry
            raise OSError(errno.EINVAL, f"negative seek position {pos}")
        self.pos = pos
        return self.pos

    def readinto(self, buffer):
        want = min(len(buffer), max(0, self.size - self.pos))
        done = 0
        for voff, n, where in self.block_runs(self.pos, want):
            at = voff - self.pos
            if where is None:
                buffer[at:at + n] = bytes(n)
            elif where == "parent":
                self.parent.seek(voff)
                data = self.parent.read(n)
                buffer[at:at + len(data)] = data
                if len(data) < n:
                    buffer[at + len(data):at + n] = bytes(n - len(data))
            else:
                buffer[at:at + n] = self._read(where, n)
            done = at + n
        self.pos += done
        return done

    def prefetch_ranges(self, ranges, progress=None) -> int:
        """Fetch the file ranges behind virtual ranges in one batch (and the parent's, for a differencing disk)."""
        own, parent = [], []
        for offset, length in ranges:
            for voff, n, where in self.block_runs(offset, length):
                if where == "parent":
                    parent.append((voff, n))
                elif where is not None:
                    own.append((where, n))
        fetched = self.fh.prefetch_ranges(own, progress) if own and hasattr(self.fh, "prefetch_ranges") else 0
        if parent and self.parent is not None and hasattr(self.parent, "prefetch_ranges"):
            fetched += self.parent.prefetch_ranges(parent, progress)
        return fetched

    @property
    def stats(self):
        return getattr(self.fh, "stats", None)

    def kind(self) -> str:
        return "differencing" if self.has_parent else "fixed" if self.leave_allocated else "dynamic"

    def describe(self) -> str:
        depth, parent = 0, self.parent
        while parent is not None:
            depth += 1
            parent = getattr(parent, "parent", None)
        return (f"VHDX, {self.kind()}, {self.size / 2**30:.2f} GiB, {self.block_size >> 20} MiB blocks, "
                f"{self.logical_sector}-byte sectors" + (f", {depth} parent{'s' if depth > 1 else ''}" if depth else "")
                + (f"; {self.log_replayed} log entr{'y' if self.log_replayed == 1 else 'ies'} replayed in memory"
                   if self.log_replayed else ""))

    def close(self):
        try:
            self.fh.close()
            if self.parent is not None:
                self.parent.close()
        finally:
            super().close()
