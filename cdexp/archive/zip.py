"""Zip archives (PKWARE APPNOTE 6.3.10), our own central directory reader.

The central directory at the end of the archive lists every member, so listing needs one read near the end
whatever the archive's size. Zip64 sizes and offsets, data before the archive (self-extracting programs:
offsets are corrected by the difference) and archive comments are handled. Names are UTF-8 when flagged
(bit 11) or when they decode as UTF-8 (macOS Archive Utility does not set the flag), otherwise code page 437.
Times come from the NTFS extra field (0x000A: modified, accessed, created), the Info-ZIP extended timestamp
(0x5455: modified) or the MS-DOS time, in that order; the MS-DOS time has no time zone and is shown as UTC.

Stored members are read straight from their bytes; deflate, bzip2, LZMA (method 14) and xz (95) are
decompressed here; other methods (Deflate64, Zstandard, PPMd, ...) go through libarchive's bsdtar when it is
installed. Encrypted members (ZipCrypto, AES) are listed, not decrypted.
"""

from __future__ import annotations

import stat
import struct

from . import ArchiveError, ArchiveFS, Member, dos_time, filetime
from .stream import Decompressed, bzip2, deflate, lzma1_filter, lzma_raw, xz, zstd

EOCD = b"PK\x05\x06"
METHODS = {0: "stored", 1: "shrunk", 6: "imploded", 8: "deflate", 9: "Deflate64", 12: "bzip2", 14: "LZMA",
           93: "Zstandard", 95: "xz", 96: "JPEG", 97: "WavPack", 98: "PPMd", 99: "AES-encrypted"}
HOSTS = {0: "MS-DOS (FAT)", 1: "Amiga", 2: "OpenVMS", 3: "Unix", 6: "OS/2 (HPFS)", 7: "Macintosh", 10: "Windows (NTFS)",
         11: "MVS", 14: "Windows (VFAT)", 19: "macOS"}


def find_end(fh) -> tuple[int, bytes] | None:
    """(offset, record) of the end of central directory record whose directory checks out, or None."""
    try:
        fh.seek(0, 2)
        size = fh.tell()
        start = max(0, size - 65557)
        fh.seek(start)
        tail = fh.read(size - start)
    except Exception:
        return None
    at = len(tail)
    while True:
        at = tail.rfind(EOCD, 0, at)
        if at < 0 or len(tail) - at < 22:
            return None
        record = tail[at:at + 22]
        entries, cd_size, cd_offset, comment = struct.unpack_from("<HIIH", record, 10)
        if at + 22 + comment <= len(tail):
            if entries == 0 and cd_size == 0:
                return start + at, tail[at:]
            # the directory ends where this record begins (or the offsets are Zip64's)
            if cd_offset == 0xFFFFFFFF or entries == 0xFFFF:
                return start + at, tail[at:]
            fixed = start + at - cd_size
            if 0 <= fixed < size:
                fh.seek(fixed)
                if fh.read(4) == b"PK\x01\x02":
                    return start + at, tail[at:]
        at -= 1


class ZipFS(ArchiveFS):
    kind = "zip"

    def __init__(self, fh):
        super().__init__(fh)
        end = find_end(fh)
        if end is None:
            raise ArchiveError("no zip central directory (end record not found): a truncated or damaged zip")
        self.end_offset, record = end
        disk, cd_disk, _, self.count, self.cd_size, cd_offset, comment_length = struct.unpack_from("<HHHHIIH", record, 4)
        self.comment = record[22:22 + comment_length].decode("cp437") or None
        self.zip64 = False
        if self.count == 0xFFFF or cd_offset == 0xFFFFFFFF or self.cd_size == 0xFFFFFFFF:
            fh.seek(self.end_offset - 20)
            locator = fh.read(20)
            if locator[:4] != b"PK\x06\x07":
                raise ArchiveError("Zip64 values without a Zip64 locator")
            z64, = struct.unpack_from("<Q", locator, 8)
            fh.seek(z64)
            head = fh.read(56)
            if head[:4] != b"PK\x06\x06":
                # data in front of the archive moves the Zip64 record too; it ends where the locator begins
                fh.seek(self.end_offset - 20 - 56)
                head = fh.read(56)
                if head[:4] != b"PK\x06\x06":
                    raise ArchiveError("Zip64 end record not found")
            disk, cd_disk = struct.unpack_from("<II", head, 16)
            self.count, _, self.cd_size, cd_offset = struct.unpack_from("<QQQQ", head, 24)
            self.zip64 = True
            directory_end = self.end_offset - 20 - 56
        else:
            directory_end = self.end_offset
        # Data in front of the archive (a self-extracting program): every stored offset is off by this much.
        self.shift = directory_end - self.cd_size - cd_offset
        self.cd_offset = cd_offset + self.shift
        self.split = disk != 0 or cd_disk != 0
        if self.split:
            self.problems.append(f"the last part (disk {disk}) of a split archive: members on other parts cannot be read")

    def summary(self) -> str:
        text = "zip archive" + (" (Zip64)" if self.zip64 else "")
        if self.shift > 0:
            text += f", {self.shift} bytes before it (self-extracting?)"
        return text

    def _scan(self) -> list[Member]:
        fh = self.fh
        fh.seek(self.cd_offset)
        data = fh.read(self.cd_size)
        out, at = [], 0
        while at + 46 <= len(data) and data[at:at + 4] == b"PK\x01\x02":
            (made, _need, flags, method, time, date, crc, packed, size, nlen, elen, clen, disk, _iattr, eattr,
             offset) = struct.unpack_from("<HHHHHHIIIHHHHHII", data, at + 4)
            raw = data[at + 46:at + 46 + nlen]
            extra = data[at + 46 + nlen:at + 46 + nlen + elen]
            comment = data[at + 46 + nlen + elen:at + 46 + nlen + elen + clen]
            ref = at  # the record's position in the directory
            at += 46 + nlen + elen + clen
            fields = _extras(extra)
            if 1 in fields:   # Zip64: the 64-bit values of the fields that are all ones, in this order
                z, pos = fields[1], 0
                for name in ("size", "packed", "offset"):
                    value = {"size": size, "packed": packed, "offset": offset}[name]
                    if value == 0xFFFFFFFF and pos + 8 <= len(z):
                        value, = struct.unpack_from("<Q", z, pos)
                        pos += 8
                        if name == "size":
                            size = value
                        elif name == "packed":
                            packed = value
                        else:
                            offset = value
                if disk == 0xFFFF and pos + 4 <= len(z):
                    disk, = struct.unpack_from("<I", z, pos)
            name, how = _name(raw, flags, fields.get(0x7075))
            host = made >> 8
            m = Member(stored=name, kind="file", size=size, ref=ref, backslash=host in (0, 6, 10, 11, 14))
            info = m.info
            info.update(method=METHODS.get(method, f"method {method}"), packed=packed, crc32=crc,
                        host=HOSTS.get(host, f"system {host}"), offset=offset + self.shift)
            info["_method"], info["_disk"], info["_flags"], info["_raw_name"] = method, disk, flags, raw
            if how:
                info["note"] = how
            if comment:
                info["comment"] = comment.decode("utf-8" if flags & 0x800 else "cp437", "replace")
            if flags & 1:
                strength = ""
                if method == 99 and 0x9901 in fields and len(fields[0x9901]) >= 7:
                    strength = {1: "-128", 2: "-192", 3: "-256"}.get(fields[0x9901][4], "")
                    info["method"] = METHODS.get(struct.unpack_from("<H", fields[0x9901], 5)[0], "unknown method")
                info["encrypted"] = f"AES{strength}" if method == 99 else \
                    ("strong encryption" if flags & 0x40 else "ZipCrypto (traditional PKWARE)")
            if disk != 0:
                info["split"] = f"on part {disk} of a split archive"
            if host == 3 or (host == 19):
                m.mode = eattr >> 16 or None
                if m.mode:
                    info["mode"] = m.mode
            if host in (0, 6, 10, 11, 14) or (eattr & 0xFFFF and not m.mode):
                m.attributes = eattr & 0xFFFF or None
            if name.endswith(("/", "\\") if m.backslash else "/") or (m.mode and stat.S_ISDIR(m.mode)) or \
                    (m.attributes and m.attributes & 0x10 and size == 0):
                m.kind, m.size = "dir", 0
            elif m.mode and stat.S_ISLNK(m.mode):
                m.kind = "symlink"
            elif m.mode and not stat.S_ISREG(m.mode) and stat.S_IFMT(m.mode):
                m.kind = "other"
            m.mtime = dos_time(date, time)
            if 0x5455 in fields and len(fields[0x5455]) >= 5 and fields[0x5455][0] & 1:
                m.mtime = struct.unpack_from("<i", fields[0x5455], 1)[0] * 1_000_000_000
            if 0x000A in fields:
                times = _ntfs_times(fields[0x000A])
                if times:
                    m.mtime, m.atime, m.btime = times
            out.append(m)
        if len(out) != self.count and not self.split:
            self.problems.append(f"the end record counts {self.count} members; the directory holds {len(out)}")
        for m in out:
            if m.kind == "symlink" and not m.info.get("encrypted") and m.size < 4096:
                try:
                    m.link = self._open(m).read(m.size).decode("utf-8", "surrogateescape")
                except Exception:
                    pass
        return out

    def _data_offset(self, member: Member) -> int:
        offset = member.info["offset"]
        self.fh.seek(offset)
        head = self.fh.read(30)
        if head[:4] != b"PK\x03\x04":
            raise ArchiveError(f"no local header at offset {offset} for {member.stored!r}")
        nlen, elen = struct.unpack_from("<HH", head, 26)
        flags, method, _, _, crc, packed, size = struct.unpack_from("<HHHHIII", head, 6)
        local_name = self.fh.read(nlen)
        differences = []
        if local_name != member.info["_raw_name"]:
            differences.append(f"name {local_name.decode('utf-8', 'backslashreplace')!r}")
        if method != member.info["_method"]:
            differences.append(f"method {method}")
        if not flags & 0x08 and packed != 0xFFFFFFFF:   # without a data descriptor the local sizes are real
            if (crc, packed, size) != (member.info["crc32"], member.info["packed"] & 0xFFFFFFFF, member.size & 0xFFFFFFFF):
                differences.append("CRC-32 or sizes")
        if differences:
            member.info["local_mismatch"] = "the local header differs from the central directory: " + ", ".join(differences)
        return offset + 30 + nlen + elen

    def _open(self, member: Member):
        from ..optical import RunStream

        if member.info.get("_disk"):
            raise ArchiveError(member.info["split"])
        method, packed = member.info["_method"], member.info["packed"]
        start = self._data_offset(member)
        if method == 0:
            member.runs = [(start, min(packed, member.size))]
            return RunStream(self.fh, member.runs, member.size)
        factory = {8: deflate, 12: bzip2, 93: zstd, 95: xz}.get(method)
        if factory is not None:
            member.runs = [(start, packed)]   # the compressed bytes: fetched in one go (prefetch_size)
            stream = Decompressed(self.fh, start, packed, factory, size=member.size)
            stream.prefetch_size = packed
            return stream
        if method == 14:
            self.fh.seek(start)
            head = self.fh.read(4)
            props_size, = struct.unpack_from("<H", head, 2)
            props = self.fh.read(props_size)
            skip = 4 + props_size
            return Decompressed(self.fh, start + skip, packed - skip, lzma_raw([lzma1_filter(props)]), size=member.size)
        from .external import extract

        return extract(self, member)


def _extras(extra: bytes) -> dict[int, bytes]:
    fields, at = {}, 0
    while at + 4 <= len(extra):
        tag, length = struct.unpack_from("<HH", extra, at)
        fields.setdefault(tag, extra[at + 4:at + 4 + length])
        at += 4 + length
    return fields


def _ntfs_times(data: bytes):
    at = 4
    while at + 4 <= len(data):
        tag, length = struct.unpack_from("<HH", data, at)
        if tag == 1 and length >= 24:
            mtime, atime, ctime = struct.unpack_from("<QQQ", data, at + 4)
            return filetime(mtime), filetime(atime), filetime(ctime)
        at += 4 + length
    return None


def _name(raw: bytes, flags: int, unicode_extra: bytes | None) -> tuple[str, str | None]:
    if unicode_extra and len(unicode_extra) > 5 and unicode_extra[0] == 1:
        import zlib

        if struct.unpack_from("<I", unicode_extra, 1)[0] == zlib.crc32(raw):
            return unicode_extra[5:].decode("utf-8", "surrogateescape"), None
    if flags & 0x800:
        return raw.decode("utf-8", "surrogateescape"), None
    try:
        text = raw.decode("utf-8")
        if not raw.isascii():
            return text, "name in UTF-8 without the UTF-8 flag"
        return text, None
    except UnicodeDecodeError:
        return raw.decode("cp437"), None
