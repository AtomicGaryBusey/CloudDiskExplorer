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
ST_ROOT, ST_DIR, ST_FILE, ST_SOFTLINK, ST_LINKDIR, ST_LINKFILE = 1, 2, -3, 3, 4, -4


def _size(fh) -> int:
    fh.seek(0, io.SEEK_END)
    return fh.tell()


# -- Amiga --------------------------------------------------------------------------------------------------

def is_adf(fh) -> bool:
    try:
        blocks = ADF_SIZES.get(_size(fh))
        if blocks is None:
            return False
        fh.seek(0)
        boot = fh.read(4)
        if boot[:3] != b"DOS" or boot[3] > 7:
            return False
        fh.seek(blocks // 2 * 512)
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
        self.blocks = ADF_SIZES.get(_size(fh))
        if self.blocks is None:
            raise ArchiveError("not an ADF image (880 KB or 1.76 MB)")
        fh.seek(0)
        boot = fh.read(4)
        if boot[:3] != b"DOS":
            raise ArchiveError("not an AmigaDOS disk (no DOS boot block)")
        self.flags = boot[3]
        self.ffs = bool(self.flags & 1)
        self.root = self.blocks // 2
        root = self._block(self.root)
        self.label = _bcpl(root, 0x1B0, 30)
        self.created = _amiga_time(root, 0x1A4)

    def summary(self) -> str:
        kind = ("FFS" if self.ffs else "OFS") + (", directory cache and international names" if self.flags & 4 else
                                                 ", international names" if self.flags & 2 else "")
        return f"Amiga disk ({kind}; {self.blocks * 512 // 1024} KB)"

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
            extension, = struct.unpack_from(">I", header, 0x1F8)
            if not extension or extension in seen or len(seen) > self.blocks:
                break
            seen.add(extension)
            header = self._block(extension)
        out = bytearray()
        for n in blocks:
            data = self._block(n)
            if self.ffs:
                out += data
            else:
                used, = struct.unpack_from(">I", data, 12)
                out += data[24:24 + min(used, 488)]
            if len(out) >= member.size:
                break
        if len(out) < member.size:
            raise ArchiveError(f"the file's blocks hold {len(out)} of its {member.size} bytes")
        return io.BytesIO(bytes(out[:member.size]))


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

def _sectors(track: int) -> int:
    return 21 if track <= 17 else 19 if track <= 24 else 18 if track <= 30 else 17


def _offset(track: int, sector: int, tracks: int) -> int:
    if not 1 <= track <= tracks or not 0 <= sector < _sectors(track):
        raise ArchiveError(f"track {track} sector {sector} is not on the disk")
    return (sum(_sectors(t) for t in range(1, track)) + sector) * 256


def is_d64(fh) -> bool:
    try:
        spec = D64_SIZES.get(_size(fh))
        if spec is None:
            return False
        fh.seek(_offset(18, 0, spec[0]))
        bam = fh.read(256)
        fh.seek(_offset(18, 1, spec[0]))
        directory = fh.read(256)
        # the BAM links to the directory (track 18) and says DOS format "A"; the directory chain stays on track 18
        return bam[0] == 18 and bam[1] < 19 and bam[2] == 0x41 and directory[0] in (0, 18)
    except Exception:
        return False


def petscii(raw: bytes) -> str:
    raw = raw.rstrip(b"\xa0")
    return "".join(chr(b) if 0x20 <= b < 0x60 else f"\\x{b:02X}" for b in raw)


TYPES = {0: "DEL", 1: "SEQ", 2: "PRG", 3: "USR", 4: "REL"}


class CbmFS(ArchiveFS):
    kind = "d64"

    def __init__(self, fh):
        super().__init__(fh)
        spec = D64_SIZES.get(_size(fh))
        if spec is None:
            raise ArchiveError("not a D64 image")
        self.tracks, self.has_errors = spec
        bam = self._sector(18, 0)
        self.label = petscii(bam[0x90:0xA0])
        self.disk_id = petscii(bam[0xA2:0xA4])
        self.errors = {}
        if self.has_errors:
            total = sum(_sectors(t) for t in range(1, self.tracks + 1))
            fh.seek(total * 256)
            codes = fh.read(total)
            self.errors = {i: c for i, c in enumerate(codes) if c not in (0, 1)}

    def summary(self) -> str:
        text = f"Commodore 1541 disk ({self.tracks} tracks; ID {self.disk_id!r})"
        if self.errors:
            text += f"; {len(self.errors)} sector(s) recorded with read errors"
        return text

    def _sector(self, track: int, sector: int) -> bytes:
        self.fh.seek(_offset(track, sector, self.tracks))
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
        for _t, _s, data in self._chain(18, 1, 64):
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
