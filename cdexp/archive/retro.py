"""Disk images of two home computers' file systems, read as a tree of files: Amiga (ADF: OFS and FFS) and
Commodore (D64: CBM DOS on a 1541 disk).

Amiga (`.adf`, 880 KB or 1.76 MB, 512-byte blocks), as Laurent Clevy's "The ADF disk format" FAQ (ADFlib)
documents it: the boot block ("DOS" and a flags byte: bit 0 FFS, bit 1 international
names, bit 2 directory cache), the root block in the middle of the disk, header blocks with a 72-slot hash table
(directories) or the file's data block numbers, last first (files, continued in extension blocks), names and
comments as BCPL strings, dates as days since 1978-01-01, minutes and ticks (1/50 s). OFS data blocks carry a
24-byte header (and up to 488 bytes); FFS data blocks are all data. Header block checksums are checked.

Commodore 1541 (`.d64`, as Peter Schepers' D64.TXT documents it; 35 or 40 tracks, 256-byte sectors; 17-21 sectors a track; optionally a byte of error
information per sector after them). The block availability map at track 18 sector 0 (disk name and ID), the
directory from track 18 sector 1, 32-byte entries (type, first track and sector, a 16-byte name padded with
0xA0, the size in sectors), each file a chain of sectors whose first two bytes link to the next (or, in the last,
say how many bytes it uses). Scratched (deleted) files keep their entry with type 0: they are listed as deleted,
read through their chain as far as it still goes; their sectors may have been reused. Names are PETSCII: the
printable ASCII range is shown as is, anything else as \\xNN.

Both checked on images made by independent tools (amitools' xdftool, VICE's c1541).
"""

from __future__ import annotations

import io
import struct

from . import ArchiveError, ArchiveFS, Member

AMIGA_EPOCH = 252460800       # 1978-01-01 in seconds since 1970
ADF_SIZES = {901120: 1760, 1802240: 3520}
D64_SIZES = {174848: (35, False), 175531: (35, True), 196608: (40, False), 197376: (40, True)}
# 1571 (.d71: two 1541 sides, 70 tracks) and 1581 (.d81: 80 tracks of 40 sectors), with or without error bytes
CBM_SIZES = {**{n: ("d64", t, e) for n, (t, e) in D64_SIZES.items()},
             349696: ("d71", 70, False), 351062: ("d71", 70, True), 819200: ("d81", 80, False), 822400: ("d81", 80, True)}
ST_ROOT, ST_DIR, ST_FILE, ST_SOFTLINK, ST_LINKDIR, ST_LINKFILE = 1, 2, -3, 3, 4, -4


def _size(fh) -> int:
    fh.seek(0, io.SEEK_END)
    return fh.tell()


# -- Amiga --------------------------------------------------------------------------------------------------

def _root_block(blocks: int, reserved: int = 2) -> int:
    """Where AmigaDOS puts the root block: the middle of the volume, counting its reserved (boot) blocks."""
    return (blocks - 1 + reserved) // 2


def is_adf(fh) -> bool:
    """An AmigaDOS volume at the start of `fh`: a floppy (.adf) or a hard-disk file without partitions (.hdf), any
    size; its boot block says DOS and its root block is where AmigaDOS puts it, with a valid checksum."""
    try:
        size = _size(fh)
        if size % 512 or not 1760 * 512 <= size <= 1 << 40:
            return False
        blocks = size // 512
        fh.seek(0)
        boot = fh.read(4)
        if boot[:3] != b"DOS" or boot[3] > 7:
            return False
        fh.seek(_root_block(blocks) * 512)
        root = fh.read(512)
        return (struct.unpack_from(">i", root, 0)[0] == 2 and struct.unpack_from(">i", root, 508)[0] == ST_ROOT
                and _checksum_ok(root))
    except Exception:
        return False


def _checksum_ok(block: bytes) -> bool:
    return sum(struct.unpack(">128I", block)) & 0xFFFFFFFF == 0


class AmigaFS(ArchiveFS):
    kind = "adf"

    def __init__(self, fh):
        super().__init__(fh)
        size = _size(fh)
        if size % 512 or size < 1760 * 512:
            raise ArchiveError("not an AmigaDOS volume")
        self.blocks = size // 512
        fh.seek(0)
        boot = fh.read(4)
        if boot[:3] != b"DOS":
            raise ArchiveError("not an AmigaDOS disk (no DOS boot block)")
        self.flags = boot[3]
        self.ffs = bool(self.flags & 1)
        self.root = _root_block(self.blocks)
        root = self._block(self.root)
        self.label = _bcpl(root, 0x1B0, 30)
        self.created = _amiga_time(root, 0x1A4)

    def summary(self) -> str:
        kind = ("FFS" if self.ffs else "OFS") + (", directory cache and international names" if self.flags & 4 else
                                                 ", international names" if self.flags & 2 else "")
        what = "Amiga disk" if self.blocks in ADF_SIZES.values() else "AmigaDOS volume"
        return f"{what} ({kind}; {self.blocks * 512 // 1024} KB)"

    def _block(self, n: int) -> bytes:
        if not 0 <= n < self.blocks:
            raise ArchiveError(f"block {n} is outside the disk")
        self.fh.seek(n * 512)
        data = self.fh.read(512)
        if len(data) != 512:
            raise ArchiveError(f"block {n} is cut short")
        return data

    def _scan(self) -> list[Member]:
        out: list[Member] = []
        seen: set[int] = set()
        stack = [(self.root, "")]
        while stack:
            directory, prefix = stack.pop()
            block = self._block(directory)
            for slot in struct.unpack_from(">72I", block, 0x18):
                n = slot
                while n and n not in seen:
                    if len(seen) > self.blocks:
                        raise ArchiveError("directory loop")
                    seen.add(n)
                    header = self._block(n)
                    name = _bcpl(header, 0x1B0, 30)
                    path = f"{prefix}{name}"
                    kind_code = struct.unpack_from(">i", header, 508)[0]
                    m = Member(stored=path, kind="file", size=0, ref=n, mtime=_amiga_time(header, 0x1A4))
                    protect, = struct.unpack_from(">I", header, 0x140)
                    m.info["protection"] = _protection(protect)
                    comment = _bcpl(header, 0x148, 79)
                    if comment:
                        m.info["comment"] = comment
                    if not _checksum_ok(header):
                        m.info["note"] = "its header block fails its checksum"
                    if kind_code == ST_DIR:
                        m.kind = "dir"
                        stack.append((n, path + "/"))
                    elif kind_code == ST_FILE:
                        m.size, = struct.unpack_from(">I", header, 0x144)
                    elif kind_code == ST_SOFTLINK:
                        m.kind = "symlink"
                        m.link = header[0x18:0x138].split(b"\0", 1)[0].decode("latin-1")
                    elif kind_code in (ST_LINKFILE, ST_LINKDIR):
                        m.hardlink = True
                        real, = struct.unpack_from(">I", header, 0x1D4)
                        m.info["note"] = f"hard link to the entry in block {real}"
                        m.info["_real"] = real
                        if kind_code == ST_LINKDIR:
                            m.kind = "dir"
                    else:
                        m.kind = "other"
                        m.info["note"] = f"block type {kind_code}"
                    out.append(m)
                    n, = struct.unpack_from(">I", header, 0x1F0)
        by_block = {m.ref: m for m in out}
        for m in out:
            if m.hardlink and m.info.get("_real") in by_block:
                target = by_block[m.info["_real"]]
                m.link, m.size = target.stored, target.size
        return out

    def _open(self, member: Member):
        if member.kind != "file":
            raise ArchiveError("not a file")
        header = self._block(member.ref)
        blocks: list[int] = []
        seen = {member.ref}
        while True:
            count, = struct.unpack_from(">I", header, 0x08)
            if count > 72:
                raise ArchiveError("a file header names more than 72 data blocks")
            table = struct.unpack_from(">72I", header, 0x18)
            blocks.extend(table[71 - i] for i in range(count))   # stored last first
            if len(blocks) * (512 if self.ffs else 488) >= member.size:
                break   # enough blocks named for the whole file
            extension, = struct.unpack_from(">I", header, 0x1F8)
            if not extension or extension in seen or len(seen) > self.blocks:
                break
            seen.add(extension)
            header = self._block(extension)
        # The file's bytes as runs of the volume, read when wanted (a file can be gigabytes on a hard-disk volume);
        # a data block named twice is refused, so a crafted header cannot make one block stand for many.
        runs: list[tuple[int, int]] = []
        total, used_blocks = 0, set()
        for n in blocks:
            if total >= member.size:
                break
            if n in used_blocks:
                raise ArchiveError(f"the file names data block {n} more than once")
            used_blocks.add(n)
            if not 0 < n < self.blocks:
                raise ArchiveError(f"block {n} is outside the disk")
            if self.ffs:
                start, length = n * 512, 512
            else:
                used, = struct.unpack_from(">I", self._block(n), 12)
                start, length = n * 512 + 24, min(used, 488)
            length = min(length, member.size - total)
            if runs and runs[-1][0] + runs[-1][1] == start:
                runs[-1] = (runs[-1][0], runs[-1][1] + length)
            else:
                runs.append((start, length))
            total += length
        if total < member.size:
            raise ArchiveError(f"the file's blocks hold {total} of its {member.size} bytes")
        return _Runs(self.fh, runs, member.size)

    def open(self, member: Member):
        """A hard link opens the entry in the block it names (its stored path could name another entry)."""
        if member.hardlink and member.kind != "dir":
            self.members()
            target = self._by_ref.get(member.info.get("_real"))
            if target is None or target.hardlink or target.kind != "file":
                raise ArchiveError(f"hard link to block {member.info.get('_real')}, which holds no file")
            return super().open(target)
        return super().open(member)


class _Runs(io.RawIOBase):
    """A file made of (offset, length) runs of `fh`, found by bisection (a fragmented file has many runs)."""

    def __init__(self, fh, runs: list[tuple[int, int]], size: int):
        self.fh, self.runs, self.size, self.pos = fh, runs, size, 0
        self.starts, at = [], 0
        for _, length in runs:
            self.starts.append(at)
            at += length

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = offset if whence == io.SEEK_SET else self.pos + offset if whence == io.SEEK_CUR else self.size + offset
        return self.pos

    def readinto(self, buffer):
        from bisect import bisect_right

        want, done = min(len(buffer), max(0, self.size - self.pos)), 0
        index = bisect_right(self.starts, self.pos) - 1
        while done < want and 0 <= index < len(self.runs):
            offset, length = self.runs[index]
            inside = self.pos + done - self.starts[index]
            n = min(want - done, length - inside)
            self.fh.seek(offset + inside)
            chunk = self.fh.read(n)
            buffer[done:done + len(chunk)] = chunk
            done += len(chunk)
            if len(chunk) < n:
                break
            index += 1
        self.pos += done
        return done


def _bcpl(block: bytes, at: int, limit: int) -> str:
    n = min(block[at], limit)
    return block[at + 1:at + 1 + n].decode("latin-1")


def _amiga_time(block: bytes, at: int) -> int | None:
    days, minutes, ticks = struct.unpack_from(">III", block, at)
    if days == minutes == ticks == 0:
        return None
    return (AMIGA_EPOCH + days * 86400 + minutes * 60) * 1_000_000_000 + ticks * 20_000_000


def _protection(bits: int) -> str:
    # rwed are set when denied (inverted); hspa when set
    flags = "".join(c if bits & (1 << i) else "-" for i, c in ((7, "h"), (6, "s"), (5, "p"), (4, "a")))
    flags += "".join("-" if bits & (1 << i) else c for i, c in ((3, "r"), (2, "w"), (1, "e"), (0, "d")))
    return flags


# -- Commodore 1541 -------------------------------------------------------------------------------------------

def _sectors(track: int, kind: str = "d64") -> int:
    if kind == "d81":
        return 40
    if kind == "d71" and track > 35:
        track -= 35          # the second side repeats the first's zones
    return 21 if track <= 17 else 19 if track <= 24 else 18 if track <= 30 else 17


def _offset(track: int, sector: int, tracks: int, kind: str = "d64") -> int:
    if not 1 <= track <= tracks or not 0 <= sector < _sectors(track, kind):
        raise ArchiveError(f"track {track} sector {sector} is not on the disk")
    return (sum(_sectors(t, kind) for t in range(1, track)) + sector) * 256


def cbm_kind(fh) -> str | None:
    """"d64", "d71" or "d81" when `fh` is such a disk image: by its size, then its header (or BAM) sector."""
    try:
        spec = CBM_SIZES.get(_size(fh))
        if spec is None:
            return None
        kind, tracks, _ = spec
        if kind == "d81":   # the header at track 40 sector 0 links to the directory (40/3) and says DOS "D"
            fh.seek(_offset(40, 0, tracks, kind))
            header = fh.read(256)
            return kind if header[0] == 40 and header[1] == 3 and header[2] == 0x44 else None
        fh.seek(_offset(18, 0, tracks, kind))
        bam = fh.read(256)
        fh.seek(_offset(18, 1, tracks, kind))
        directory = fh.read(256)
        # the BAM links to the directory (track 18) and says DOS format "A"; the directory chain stays on track 18
        return kind if bam[0] == 18 and bam[1] < 19 and bam[2] == 0x41 and directory[0] in (0, 18) else None
    except Exception:
        return None


def is_d64(fh) -> bool:
    return cbm_kind(fh) is not None


def petscii(raw: bytes) -> str:
    raw = raw.rstrip(b"\xa0")
    return "".join(chr(b) if 0x20 <= b < 0x60 else f"\\x{b:02X}" for b in raw)


TYPES = {0: "DEL", 1: "SEQ", 2: "PRG", 3: "USR", 4: "REL", 5: "CBM"}


class CbmFS(ArchiveFS):
    kind = "d64"

    def __init__(self, fh):
        super().__init__(fh)
        spec = CBM_SIZES.get(_size(fh))
        if spec is None:
            raise ArchiveError("not a D64, D71 or D81 image")
        self.disk, self.tracks, self.has_errors = spec
        if self.disk == "d81":
            header = self._sector(40, 0)
            self.label, self.disk_id = petscii(header[0x04:0x14]), petscii(header[0x16:0x18])
            self.directory = (header[0], header[1])
        else:
            bam = self._sector(18, 0)
            self.label, self.disk_id = petscii(bam[0x90:0xA0]), petscii(bam[0xA2:0xA4])
            self.directory = (18, 1)
        self.errors = {}
        if self.has_errors:
            total = sum(_sectors(t, self.disk) for t in range(1, self.tracks + 1))
            fh.seek(total * 256)
            codes = fh.read(total)
            self.errors = {i: c for i, c in enumerate(codes) if c not in (0, 1)}

    def summary(self) -> str:
        drive = {"d64": "1541", "d71": "1571", "d81": "1581"}[self.disk]
        text = f"Commodore {drive} disk ({self.tracks} tracks; ID {self.disk_id!r})"
        if self.errors:
            text += f"; {len(self.errors)} sector(s) recorded with read errors"
        return text

    def _sector(self, track: int, sector: int) -> bytes:
        self.fh.seek(_offset(track, sector, self.tracks, self.disk))
        data = self.fh.read(256)
        if len(data) != 256:
            raise ArchiveError(f"track {track} sector {sector} is cut short")
        return data

    def _chain(self, track: int, sector: int, limit: int):
        """(track, sector, data) along a chain of sectors, stopping at a loop or after `limit` sectors."""
        seen = set()
        while track and len(seen) < limit:
            if (track, sector) in seen:
                raise ArchiveError("a sector chain loops")
            seen.add((track, sector))
            data = self._sector(track, sector)
            yield track, sector, data
            track, sector = data[0], data[1]

    def _scan(self) -> list[Member]:
        out = []
        n = 0
        for _t, _s, data in self._chain(*self.directory, 64 if self.disk != "d81" else 40):
            for k in range(8):
                entry = data[k * 32:k * 32 + 32]
                kind = entry[2]
                if not any(entry[2:]):
                    continue
                name = petscii(entry[5:21])
                file_type = TYPES.get(kind & 7, f"type {kind & 7}")
                track, sector = entry[3], entry[4]
                blocks, = struct.unpack_from("<H", entry, 30)
                m = Member(stored=name or f"\\x{n:02x}", kind="file", size=0, ref=n)
                m.info.update(type=file_type, blocks=blocks, _start=(track, sector))
                if kind & 0x40:
                    m.info["locked"] = "locked (write-protected)"
                if kind == 0:
                    m.deleted = True
                    m.info["note"] = "scratched (deleted): read through its sector chain, whose sectors may since have been reused"
                elif not kind & 0x80:
                    m.info["note"] = "not closed (a file left open when it was written: a splat file)"
                if file_type == "REL":
                    m.info["note"] = "a relative file: its record structure is not decoded; the data chain is read as is"
                m.size = self._length(track, sector, blocks) if track else 0
                out.append(m)
                n += 1
        return out

    def _length(self, track: int, sector: int, blocks: int) -> int:
        size = 0
        try:
            for _t, _s, data in self._chain(track, sector, max(blocks, 1) + 8):
                size += 254 if data[0] else max(data[1] - 1, 0)   # the last sector uses bytes 2 to data[1]
        except ArchiveError:
            pass
        return max(size, 0)

    def _open(self, member: Member):
        track, sector = member.info["_start"]
        out = bytearray()
        for _t, _s, data in self._chain(track, sector, max(member.info["blocks"], 1) + 8):
            out += data[2:data[1] + 1] if data[0] == 0 else data[2:]
        return io.BytesIO(bytes(out[:member.size]))

    def details(self, member: Member):
        return [(k, str(v)) for k, v in (("type", member.info.get("type")), ("blocks", member.info.get("blocks")))
                if v is not None] + super().details(member)


# -- Amiga hard-disk partitions (Rigid Disk Block) -------------------------------------------------------------
#
# A hard disk (.hdf) usually starts with a Rigid Disk Block ("RDSK", in one of the first 16 blocks; its block
# checksum makes the longwords sum to zero): the partition list at +0x1C, each partition a "PART" block (next at
# +0x10, the drive name as a BCPL string at +0x24, the DosEnvec from +0x80: surfaces at +0x8C, blocks per track at
# +0x94, reserved blocks at +0x98, low and high cylinders at +0xA4/+0xA8, DOS type at +0xC0).

def rdb_partitions(fh) -> list[dict]:
    """The partitions of an Amiga hard disk with a Rigid Disk Block, or [] when there is none."""
    try:
        size = _size(fh)
        for n in range(16):
            fh.seek(n * 512)
            block = fh.read(512)
            if block[:4] == b"RDSK":
                break
        else:
            return []
        longs = struct.unpack_from(">I", block, 4)[0]
        if not 64 <= longs <= 128 or sum(struct.unpack(f">{longs}I", block[:longs * 4])) & 0xFFFFFFFF:
            return []
        out, part, seen = [], struct.unpack_from(">I", block, 0x1C)[0], set()
        while part != 0xFFFFFFFF and part not in seen and len(out) < 64:
            seen.add(part)
            fh.seek(part * 512)
            p = fh.read(512)
            if p[:4] != b"PART":
                break
            surfaces, per_track, reserved = struct.unpack_from(">I", p, 0x8C)[0], *struct.unpack_from(">II", p, 0x94)
            low, high = struct.unpack_from(">II", p, 0xA4)
            per_cylinder = surfaces * per_track
            start, length = low * per_cylinder * 512, (high - low + 1) * per_cylinder * 512
            if per_cylinder and high >= low and start + length <= size:
                out.append({"name": _bcpl(p, 0x24, 31), "offset": start, "size": length, "reserved": reserved,
                            "dostype": p[0xC0:0xC4]})
            part = struct.unpack_from(">I", p, 0x10)[0]
        return out
    except Exception:
        return []
