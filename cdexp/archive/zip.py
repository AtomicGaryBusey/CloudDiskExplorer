"""Zip archives (PKWARE APPNOTE 6.3.10), our own central directory reader.

The central directory at the end of the archive lists every member, so listing needs one read near the end
whatever the archive's size. Zip64 sizes and offsets, data before the archive (self-extracting programs:
offsets are corrected by the difference) and archive comments are handled. Names are UTF-8 when flagged
(bit 11) or when they decode as UTF-8 (macOS Archive Utility does not set the flag), otherwise code page 437.
Times come from the NTFS extra field (0x000A: modified, accessed, created), the Info-ZIP extended timestamp
(0x5455: modified), Info-ZIP's old Unix field (0x5855: accessed and modified) or the MS-DOS time, in that order, all
UTC but the last: the MS-DOS time is the writer's local clock with no zone, shown as if UTC, and each member's `time`
(in `stat`) and the archive's description say which.

Stored members are read straight from their bytes; deflate, bzip2, LZMA (method 14) and xz (95) are
decompressed here; other methods (Deflate64, Zstandard, PPMd, ...) go through libarchive's bsdtar when it is
installed. Encrypted members (ZipCrypto, AES) are listed, not decrypted.
"""

from __future__ import annotations

import stat
import struct
import zlib

from . import UNDER_ENCRYPTION, ArchiveError, ArchiveFS, Member, _visible, dos_time, filetime
from .stream import Decompressed, bzip2, deflate, lzma1_filter, lzma_raw, xz, zstd

EOCD = b"PK\x05\x06"
METHODS = {0: "stored", 1: "shrunk", 6: "imploded", 8: "deflate", 9: "Deflate64", 12: "bzip2", 14: "LZMA",
           93: "Zstandard", 95: "xz", 96: "JPEG", 97: "WavPack", 98: "PPMd", 99: "AES-encrypted"}
HOSTS = {0: "MS-DOS (FAT)", 1: "Amiga", 2: "OpenVMS", 3: "Unix", 6: "OS/2 (HPFS)", 7: "Macintosh", 10: "Windows (NTFS)",
         11: "MVS", 14: "Windows (VFAT)", 19: "macOS"}


PROBES = 16   # end-record candidates whose directory is looked for outside the tail already read
PIECE = 4 << 20   # central directory bytes read at a time
UNLISTED_NAMED = 20     # members outside the central directory named one by one (check-archive); the others counted
ENCRYPTED_DIRECTORY_MAX = 1 << 30   # an encrypted central directory is decrypted whole: no larger than this


class _Directory:
    """The central directory, read forward a piece at a time as its records are parsed: a directory size taken
    from a damaged or crafted end record (a whole disk, say) costs no more reading than the records that are
    really there. `data`: the whole directory, already in memory (a decrypted one)."""

    def __init__(self, fh, offset: int, size: int, data: bytes | None = None):
        self.fh, self.offset, self.size = fh, offset, size
        self.base, self.data = 0, data if data is not None else b""
        self.whole = data is not None

    def get(self, at: int, n: int) -> bytes:
        """Directory bytes [at, at + n) (fewer at its end); `at` never goes back past an earlier call's."""
        end = min(at + n, self.size)
        if not self.whole and self.base + len(self.data) < end:
            keep = self.data[at - self.base:] if at >= self.base else b""
            self.base = at
            want = min(max(end - at - len(keep), PIECE), self.size - at - len(keep))
            self.fh.seek(self.offset + at + len(keep))
            self.data = keep + self.fh.read(want)
        return self.data[at - self.base:end - self.base]


def find_end(fh) -> tuple[int, bytes] | None:
    """(offset, record) of the end of central directory record whose directory checks out, or None.

    Candidates are tried from the end. Checking one whose directory lies before the tail costs a read there, so
    only PROBES of those are tried: the last 64 KiB of a disk filled with fake records costs a few reads, not
    thousands."""
    from ..unread import soft

    fh = soft(fh)               # what a damaged sector in the tail leaves readable after it is still looked at
    try:
        size = fh.seek(0, 2)
        start, tail = fh.end(65557)
    except Exception:
        return None
    probes = [PROBES]

    def signature_at(offset: int, signature: bytes) -> bool:
        if start <= offset and offset + 4 <= size:
            return tail[offset - start:offset - start + 4] == signature
        if not 0 <= offset < size or probes[0] <= 0:
            return False
        probes[0] -= 1
        fh.seek(offset)
        return fh.read(4) == signature

    end = len(tail)
    while True:
        at = tail.rfind(EOCD, 0, end)
        if at < 0 or len(tail) - at < 22:
            return None
        end = at + len(EOCD) - 1   # the next search ends before this candidate (at 0 too: no candidate is seen twice)
        record = tail[at:at + 22]
        entries, cd_size, cd_offset, comment = struct.unpack_from("<HIIH", record, 10)
        if at + 22 + comment <= len(tail):
            if entries == 0 and cd_size == 0:
                return start + at, tail[at:]
            # the directory ends where this record begins (or, with Zip64 offsets, where the Zip64 record does)
            if cd_offset == 0xFFFFFFFF or entries == 0xFFFF or cd_size == 0xFFFFFFFF:
                if _zip64_directory_found(fh, start + at, signature_at, probes):
                    return start + at, tail[at:]
                if cd_size == 0xFFFFFFFF:
                    continue                # else 65,535 members exactly, or an offset not known (see ZipFS)
            if signature_at(start + at - cd_size, b"PK\x01\x02"):
                return start + at, tail[at:]
            # a Zip64 record in between although the values fit here (bsdtar's zip:zip64 option)
            if start + at >= 20 and tail[max(0, at - 20):at].startswith(b"PK\x06\x07") and \
                    _zip64_directory_found(fh, start + at, signature_at, probes):
                return start + at, tail[at:]


def _zip64_directory_found(fh, end_at: int, signature_at, probes: list) -> bool:
    """A Zip64 locator in front of the end record, the Zip64 record it names (or the one just before it, when data
    in front of the archive moved it), and a central directory where that record says it ends."""
    if not signature_at(end_at - 20, b"PK\x06\x07") or probes[0] <= 0:
        return False
    probes[0] -= 1
    try:
        fh.seek(end_at - 20 + 8)
        z64, = struct.unpack("<Q", fh.read(8))
        for record_at in (z64, end_at - 20 - 56):
            if 0 <= record_at < end_at:
                fh.seek(record_at)
                head = fh.read(56)
                if len(head) == 56 and head[:4] == b"PK\x06\x06":
                    break
        else:
            return False
    except (OSError, struct.error):
        return False
    record_size, = struct.unpack_from("<Q", head, 4)
    count, _, cd_size, _ = struct.unpack_from("<QQQQ", head, 24)
    if count == 0 and cd_size == 0:
        return True
    if record_size >= 44 + 28:   # version 2: the directory may be encrypted, so it has no signature to look for
        return cd_size <= record_at
    return signature_at(record_at - cd_size, b"PK\x01\x02")


class ZipFS(ArchiveFS):
    kind = "zip"
    decrypts = True   # ZipCrypto and WinZip AES, with the password from `cdexp unlock`

    def __init__(self, fh, password=None):
        super().__init__(fh)
        from ..parts import boundaries_of

        bounds = boundaries_of(fh)   # a split zip given as its parts, end to end
        self.disk_starts = [start for start, _ in bounds] if bounds else None
        end = find_end(fh)
        if end is None:
            raise ArchiveError("no zip central directory (end record not found): a truncated or damaged zip")
        self.end_offset, record = end
        disk, cd_disk, _, self.count, self.cd_size, cd_offset, comment_length = struct.unpack_from("<HHHHIIH", record, 4)
        self.comment_length = comment_length
        self.comment = _name(record[22:22 + comment_length], 0, None)[0] or None
        self.zip64 = False
        full = cd_offset == 0xFFFFFFFF or self.cd_size == 0xFFFFFFFF
        fh.seek(max(0, self.end_offset - 20))
        locator = fh.read(20)
        located = self.end_offset >= 20 and locator[:4] == b"PK\x06\x07"
        if full and not located:
            if self.cd_size == 0xFFFFFFFF:
                raise ArchiveError("Zip64 values without a Zip64 locator")
            cd_offset = self.end_offset - self.cd_size      # `zip -fz` to a pipe: no Zip64 record, yet this offset
        if located and not full and self.count != 0xFFFF:
            # values that fit, and a locator all the same: a Zip64 record, or a member's comment that reads like one
            fh.seek(max(0, self.end_offset - self.cd_size))
            located = self.cd_size > 0 and fh.read(4) != b"PK\x01\x02"
        if located:
            z64_disk, z64 = struct.unpack_from("<IQ", locator, 4)
            if self.disk_starts and z64_disk < len(self.disk_starts):
                z64 += self.disk_starts[z64_disk]
            fh.seek(z64)
            head = fh.read(56)
            record_at = z64
            if head[:4] != b"PK\x06\x06":
                # data in front of the archive moves the Zip64 record too; it ends where the locator begins
                record_at = self.end_offset - 20 - 56
                fh.seek(record_at)
                head = fh.read(56)
                if head[:4] != b"PK\x06\x06":
                    raise ArchiveError("Zip64 end record not found")
            disk, cd_disk = struct.unpack_from("<II", head, 16)
            self.count, _, self.cd_size, cd_offset = struct.unpack_from("<QQQQ", head, 24)
            self.zip64 = True
            record_size, = struct.unpack_from("<Q", head, 4)
            if record_size >= 44 + 28:   # version 2: the central directory's compression and strong encryption
                ext = fh.read(28)   # straight after the 56 bytes just read
                if len(ext) == 28:
                    method, packed, size, alg, bits = struct.unpack_from("<HQQHH", ext, 0)
                    self.cd_encryption = {"method": method, "packed": packed, "size": size, "alg": alg, "bits": bits}
            directory_end = record_at   # the directory ends where the Zip64 record starts (it may be longer than 56)
        else:
            directory_end = self.end_offset
        self.parts = disk + 1
        if (disk or cd_disk) and self.disk_starts and len(self.disk_starts) == disk + 1:
            # every part is here: offsets count from the start of the part they name
            self.shift = 0
            self.cd_offset = self.disk_starts[cd_disk] + cd_offset
            self.split = False
        else:
            self.disk_starts = None
            # Data in front of the archive (a self-extracting program): every stored offset is off by this much.
            self.shift = directory_end - self.cd_size - cd_offset
            self.cd_offset = cd_offset + self.shift
            self.split = disk != 0 or cd_disk != 0
        if self.split:
            if cd_disk != disk:
                raise ArchiveError(f"the last part of a {disk + 1}-part split zip, whose central directory starts on "
                                   f"part {cd_disk + 1}: give all the parts, or put them beside it")
            self.problems.append(f"the last of the {disk + 1} parts of a split zip: only the members stored in it can be "
                                 f"read (give all the parts, or put them beside it)")
        if self.cd_encryption is not None:
            # an encrypted file list: read now (with the password, if given), as 7z and RAR do, so a volume
            # without it is reported locked rather than empty
            self.passwords = [password] if isinstance(password, str) else list(password or [])
            self.password = self.passwords[0] if self.passwords else None
            self._central = self._central_directory()

    dos_times = 0           # members whose only time is the MS-DOS one (the writer's local clock)

    def summary(self) -> str:
        text = "zip archive" + (" (Zip64)" if self.zip64 else "")
        if self.dos_times:
            text += (f", {self.dos_times} member time(s) MS-DOS only: the writer's local clock, no zone, shown as if "
                     f"UTC")
        if self.cd_encryption is not None:
            from .crypto import STRONG_NAMES

            alg = STRONG_NAMES.get(self.cd_encryption["alg"], f"algorithm {self.cd_encryption['alg']:#06x}")
            text += (f", file list encrypted (PKWARE strong encryption, {alg}"
                     + ("; decrypted, local headers masked" if getattr(self, "masked_locals", False) else "") + ")")
        if self.disk_starts:
            text += f", split into {self.parts} parts"
        if self.shift > 0:
            text += f", {self.shift} bytes before it (self-extracting?)"
        return text

    cd_encryption = None

    def _central_directory(self):
        """The directory: a _Directory read a piece at a time (its stated size may be anything), or the decrypted
        bytes of an encrypted one."""
        fh = self.fh
        fh.seek(self.cd_offset)
        if self.cd_encryption is None or fh.read(4) == b"PK\x01\x02":
            return _Directory(fh, self.cd_offset, self.cd_size)
        # PKWARE strong encryption of the central directory (APPNOTE 7.3; flag bit 13 masks the local headers):
        # a decryption header and AES-CBC as for a member, then the directory compressed with the method the
        # Zip64 end record names. Checked on SecureZIP archives.
        from .crypto import strong_stream

        if not (self.passwords or self.password):
            raise ArchiveError("the file list is encrypted (PKWARE strong encryption): unlock the volume with its "
                               "password (cdexp unlock -v VOLUME --password-file FILE)")
        declared = self.cd_encryption["size"]
        if self.cd_size > ENCRYPTED_DIRECTORY_MAX or declared > ENCRYPTED_DIRECTORY_MAX:
            raise ArchiveError(f"the encrypted file list is larger than cdexp reads "
                               f"({max(self.cd_size, declared)} bytes; the limit is {ENCRYPTED_DIRECTORY_MAX})")
        problem = None
        for password in _password_bytes(self.passwords or [self.password]):
            try:
                stream, _ = strong_stream(fh, self.cd_offset, self.cd_size, password)
                plain = stream._read_at(0, stream.size)
                method = self.cd_encryption["method"]
                if method == 8:   # inflated no further than the size the Zip64 record declares
                    inflater = zlib.decompressobj(-15)
                    plain = inflater.decompress(plain, declared + 1)
                    if len(plain) > declared:
                        raise ArchiveError(f"the decrypted file list inflates past its declared {declared} bytes")
                elif method != 0:
                    raise ArchiveError(f"an encrypted central directory compressed with method {method}")
            except (ArchiveError, zlib.error) as exc:
                problem = str(exc)
                continue
            if len(plain) == self.cd_encryption["size"] and plain[:4] == b"PK\x01\x02":
                self.masked_locals = True   # APPNOTE 7.3: local headers and the end record's counts are masked
                return _Directory(None, 0, len(plain), plain)
            problem = "the decrypted file list is not a central directory"
        raise ArchiveError(f"wrong password for the encrypted file list ({problem})")

    def _scan(self) -> list[Member]:
        data = getattr(self, "_central", None) or self._central_directory()
        out, at = [], 0
        while at + 46 <= data.size:
            head = data.get(at, 46)
            if len(head) < 46 or head[:4] != b"PK\x01\x02":
                break
            (made, _need, flags, method, time, date, crc, packed, size, nlen, elen, clen, disk, _iattr, eattr,
             offset) = struct.unpack_from("<HHHHHHIIIHHHHHII", head, 4)
            central = (crc, packed, size)   # as stored (before Zip64), to compare with the local header
            rest = data.get(at + 46, nlen + elen + clen)
            raw = rest[:nlen]
            extra = rest[nlen:nlen + elen]
            comment = rest[nlen + elen:nlen + elen + clen]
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
            where = self.disk_starts[disk] + offset if self.disk_starts and disk < len(self.disk_starts) else offset + self.shift
            info.update(method=METHODS.get(method, f"method {method}"), packed=packed, crc32=crc,
                        host=HOSTS.get(host, f"system {host}"), offset=where)
            info["_method"], info["_disk"], info["_flags"], info["_raw_name"] = method, disk, flags, raw
            info["_dostime"] = time
            info["_central"] = central
            if how:
                info["note"] = how
            if comment:
                info["comment"] = _visible(_name(comment, flags, fields.get(0x6375))[0])
            if flags & 1:
                strength = ""
                if method == 99 and 0x9901 in fields and len(fields[0x9901]) >= 7:
                    version, = struct.unpack_from("<H", fields[0x9901], 0)
                    bits, inner = fields[0x9901][4], struct.unpack_from("<H", fields[0x9901], 5)[0]
                    strength = {1: "-128", 2: "-192", 3: "-256"}.get(bits, "")
                    info["method"] = METHODS.get(inner, "unknown method")
                    info["_aes"] = (bits, inner, version)
                    if version == 2:   # AE-2 leaves the CRC-32 zero; the HMAC is the check
                        info["crc32"] = None
                info["encrypted"] = f"AES{strength}" if method == 99 else \
                    ("strong encryption" if flags & 0x40 else "ZipCrypto (traditional PKWARE)")
                if flags & 0x40 and 0x0017 in fields and len(fields[0x0017]) >= 4:   # its algorithm (APPNOTE 7.2.3)
                    from .crypto import STRONG_NAMES

                    alg, = struct.unpack_from("<H", fields[0x0017], 2)
                    info["encrypted"] = f"PKWARE strong encryption ({STRONG_NAMES.get(alg, f'algorithm {alg:#06x}')})"
            if self.split and disk != self.parts - 1:
                info["split"] = f"on part {disk + 1} of the split zip, which is not here"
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
            # Where the time comes from, as `stat` shows it (the cdexp MCP server's round 32: an MS-DOS time is the
            # writer's local clock, with no zone, and was taken for UTC)
            basis = "MS-DOS time: the writer's local clock, no zone recorded (shown as if UTC)"
            if 0x5855 in fields and len(fields[0x5855]) >= 8:     # Info-ZIP's old Unix field: access, then modified
                m.atime, m.mtime = (_unix_time(fields[0x5855], at, date) for at in (0, 4))
                basis = "UTC (the Info-ZIP Unix extra field, 0x5855)"
            if 0x5455 in fields and len(fields[0x5455]) >= 5 and fields[0x5455][0] & 1:
                m.mtime = _unix_time(fields[0x5455], 1, date)
                basis = "UTC (the extended timestamp extra field, 0x5455)"
            if 0x000A in fields:
                times = _ntfs_times(fields[0x000A])
                if times:
                    m.mtime, m.atime, m.btime = times
                    basis = "UTC (the NTFS extra field, 0x000A)"
            m.info["time"] = basis
            self.dos_times += basis.startswith("MS-DOS")
            out.append(m)
        if len(out) != self.count and not self.split and not getattr(self, "masked_locals", False):
            self.problems.append(f"the end record counts {self.count} members; the directory holds {len(out)}")
        self._read_links([m for m in out if m.kind == "symlink" and (not m.info.get("encrypted") or self.password)
                          and m.size < 4096])
        return out

    def _data_offset(self, member: Member) -> int:
        offset = member.info["offset"]
        if offset < 0:          # the front of the archive is missing, or the end record's offsets are wrong
            raise ArchiveError(f"the data of {member.stored!r} starts {-offset} bytes before the archive does: the "
                               f"archive's beginning is missing")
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
            if (crc, packed, size) != member.info["_central"]:
                differences.append("CRC-32 or sizes")
        if differences and not getattr(self, "masked_locals", False):
            member.info["local_mismatch"] = "the local header differs from the central directory: " + ", ".join(differences)
        return offset + 30 + nlen + elen

    def unlisted(self) -> list[str]:
        """Members with a local header that the central directory does not list, in words, and what follows the end
        record. A tool that reads a zip from its start (bsdtar from a pipe, a streaming unzipper) shows such members;
        one that goes by the directory, as cdexp and unzip do, does not. Reads each listed member's local header and
        all of the archive that belongs to none: for check-archive, which reads all of it anyway."""
        if self.split or self.disk_starts or getattr(self, "masked_locals", False):
            return []           # offsets go by part, or the local headers are masked
        taken = []
        for m in self.members():
            offset = m.info["offset"]
            self.fh.seek(max(0, offset))
            head = self.fh.read(30)
            if offset >= 0 and len(head) == 30 and head[:4] == b"PK\x03\x04":
                taken.append((offset, offset + 30 + sum(struct.unpack_from("<HH", head, 26)) + m.info["packed"]))
        found, more, at = [], 0, 0
        for start, end in sorted(taken) + [(self.cd_offset, self.cd_offset)]:
            for name, offset in self._local_headers(at, start):
                if len(found) < UNLISTED_NAMED:
                    found.append(f"a local header at offset {offset} for {name!r}, which the central directory does not "
                                 f"list: tools that read a zip from its start show this member")
                else:
                    more += 1
            at = max(at, end)
        if more:
            found.append(f"{more} more local headers of members the central directory does not list")
        self.fh.seek(self.end_offset + 22 + self.comment_length)
        after = self.fh.read(0x10000)       # find_end looks no further back than this
        if after.strip(b"\0"):              # zeros fill up the last block of a zip bsdtar writes to a pipe
            found.append(f"{len(after)} bytes after the end of the archive")
        return found

    def _local_headers(self, at: int, end: int):
        """(name, offset) of each local header in [at, end), passing over the data of those that give its size."""
        base, data = at, b""
        while at + 30 <= end:
            # a whole header with its name, or all there is: read once however many signatures stand in it
            if at + 30 + 0xFFFF > base + len(data) and base + len(data) < end or at > base + len(data):
                self.fh.seek(at)
                base, data = at, self.fh.read(min(PIECE, end - at))
                if len(data) < min(PIECE, end - at):
                    end = base + len(data)
            hit = data.find(b"PK\x03\x04", at - base)
            if hit < 0:
                at = max(at + 1, base + len(data) - 3)      # a signature may lie across two pieces
                continue
            at = base + hit
            head = data[hit:hit + 30]
            if len(head) < 30 or at + 30 + 0xFFFF > base + len(data) < end:
                if at == base:
                    return
                data = b""                                  # too near the piece's end: read again from here
                continue
            need, flags, method = struct.unpack_from("<HHH", head, 4)
            packed, _, length, extra = struct.unpack_from("<IIHH", head, 18)
            # the signature alone may be a constant in a self-extractor's program
            if need & 0xFF <= 63 and method in METHODS and length and at + 30 + length + extra <= end:
                yield _name(data[hit + 30:hit + 30 + length], flags, None)[0], at
                following = at + 30 + length + extra + (0 if flags & 8 or packed == 0xFFFFFFFF else packed)
                if following <= end:
                    at = following
                    continue
            at += 4

    def _decrypted(self, member: Member, start: int):
        """(plaintext stream, the compression method under the encryption) of an encrypted member."""
        from .crypto import WinZipAesStream, ZipCryptoStream

        info = member.info
        last = None
        for password in _password_bytes(self.passwords or ([self.password] if self.password else None)):
            try:
                if "_aes" in info:
                    strength, inner, _ = info["_aes"]
                    return WinZipAesStream(self.fh, start, info["packed"], password, strength), inner
                if info["_flags"] & 0x40:
                    from .crypto import strong_stream

                    stream, header = strong_stream(self.fh, start, info["packed"], password)
                    info["encrypted"] = f"PKWARE strong encryption ({header['name']})"
                    return stream, info["_method"]
                check = (info["_dostime"] >> 8) & 0xFF if info["_flags"] & 0x08 else (info["crc32"] >> 24) & 0xFF
                return ZipCryptoStream(self.fh, start, info["packed"], password, check), info["_method"]
            except ArchiveError as exc:
                last = exc
        raise last

    def verify(self, member: Member):
        """WinZip AES (AE-2 keeps no CRC-32): the HMAC-SHA1 over the encrypted data."""
        if "_aes" not in member.info or self.password is None:
            return None
        stream, _ = self._decrypted(member, self._data_offset(member))
        return (True, "the WinZip AES authentication code matches") if stream.authentic() else \
            (False, "the WinZip AES authentication code does not match (altered, or a wrong password)")

    def placed(self, member: Member) -> list[tuple[int, int]]:
        info = member.info
        if info.get("split") or info.get("encrypted") or info["_method"] not in (0, 8, 12, 93, 95):    # as _open's
            return []
        return [(self._data_offset(member), info["packed"])]        # its local header is read, not its data

    def _open(self, member: Member, external: bool = True):
        """`external`: False refuses a method only bsdtar or 7-Zip read (listing does not run them)."""
        from ..optical import RunStream

        if member.info.get("split"):
            raise ArchiveError(member.info["split"])
        method, packed = member.info["_method"], member.info["packed"]
        start = self._data_offset(member)
        source = self.fh
        if member.info.get("encrypted"):
            source, method = self._decrypted(member, start)
            member.runs = [(start, packed)]
            start, packed = 0, source.size
        if method == 0:
            if source is self.fh:
                member.runs = [(start, min(packed, member.size))]
            return RunStream(source, [(start, min(packed, member.size))], member.size)
        factory = {8: deflate, 12: bzip2, 93: zstd, 95: xz}.get(method)
        if factory is not None:
            if source is self.fh:
                member.runs = [(start, packed)]   # the compressed bytes: fetched in one go (prefetch_size)
            stream = Decompressed(source, start, packed, factory, size=member.size)
            stream.prefetch_size = member.runs[0][1]
            stream.weak_password = source is not self.fh and "_aes" not in member.info
            return stream
        if method == 14:
            source.seek(start)
            head = source.read(4)
            props_size, = struct.unpack_from("<H", head, 2)
            props = source.read(props_size)
            skip = 4 + props_size
            return Decompressed(source, start + skip, packed - skip, lzma_raw([lzma1_filter(props)]), size=member.size)
        if source is not self.fh:
            raise ArchiveError(f"{member.info.get('method')} {UNDER_ENCRYPTION}")
        if not external:
            raise ArchiveError(f"{member.info.get('method')} is not decompressed by cdexp itself")
        return self._external(member, start)

    def _external(self, member: Member, start: int):
        """The member through bsdtar or 7-Zip, given to them alone: a one-entry zip made from its central directory
        entry and its data. Given the whole archive, bsdtar reads the local headers from the start and would take
        any entry of that name, also one the central directory does not list."""
        import tempfile
        from types import SimpleNamespace

        from .external import _feed_range, extract

        info = member.info
        self.fh.seek(info["offset"])
        local_flags, local_method = struct.unpack_from("<HH", self.fh.read(10), 6)
        masked = getattr(self, "masked_locals", False)   # PKWARE strong encryption masks the local headers
        if not masked and ((local_flags ^ info["_flags"]) & 0x41 or local_method != info["_method"]):
            raise ArchiveError("the local header differs from the central directory (encryption or method); "
                               "not passed to an external tool")
        raw, method, crc = info["_raw_name"], info["_method"], info["crc32"] or 0
        packed, size = info["packed"], member.size
        flags = info["_flags"] & ~0x08 & 0xFFFF   # the sizes are in the header: no data descriptor
        big = packed >= 0xFFFFFFFF or size >= 0xFFFFFFFF
        z64 = struct.pack("<HHQQ", 1, 16, size, packed) if big else b""
        sizes = (0xFFFFFFFF, 0xFFFFFFFF) if big else (packed, size)
        need = 45 if big else 20
        local = struct.pack("<IHHHHHIIIHH", 0x04034B50, need, flags, method, info["_dostime"], 0x21, crc, *sizes,
                            len(raw), len(z64)) + raw + z64
        directory = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, need, need, flags, method, info["_dostime"], 0x21,
                                crc, *sizes, len(raw), len(z64), 0, 0, 0, 0, 0) + raw + z64
        at = len(local) + packed
        end = b""
        if at >= 0xFFFFFFFF:
            end = (struct.pack("<IQHHIIQQQQ", 0x06064B50, 44, 45, 45, 0, 0, 1, 1, len(directory), at)
                   + struct.pack("<IIQI", 0x07064B50, 0, at + len(directory), 1))
        end += struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(directory), min(at, 0xFFFFFFFF), 0)
        alone = tempfile.TemporaryFile()
        try:
            alone.write(local)
            _feed_range(self.fh, start, packed, alone)
            if alone.tell() != len(local) + packed:
                raise ArchiveError(f"the member's data is cut short ({alone.tell() - len(local)} of {packed} bytes)")
            alone.write(directory + end)
            alone.flush()
            return extract(SimpleNamespace(fh=alone, kind="zip", volumes=None), member)
        finally:
            alone.close()


def _password_bytes(passwords):
    """Each password as zip tools encode it: UTF-8 (Info-ZIP, 7-Zip), else the DOS code page (Windows Explorer)."""
    if not passwords:
        raise ArchiveError("encrypted: unlock the volume with its password")
    seen = []
    for password in passwords:
        for encoding in ("utf-8", "cp437", "cp1252"):
            try:
                encoded = password.encode(encoding)
            except UnicodeEncodeError:
                continue
            if encoded not in seen:
                seen.append(encoded)
                yield encoded


def _extras(extra: bytes) -> dict[int, bytes]:
    fields, at = {}, 0
    while at + 4 <= len(extra):
        tag, length = struct.unpack_from("<HH", extra, at)
        fields.setdefault(tag, extra[at + 4:at + 4 + length])
        at += 4 + length
    return fields


def _unix_time(data: bytes, at: int, dos_date: int) -> int:
    """A 32-bit Unix time from an extra field, in ns. It is signed, but writers put times after January 2038 in it too:
    one that would be before 1970 is that when the member's MS-DOS date says 2038 or later (as unzip reads it)."""
    value, = struct.unpack_from("<i", data, at)
    if value < 0 and dos_date >> 9 >= 2038 - 1980:
        value += 1 << 32
    return value * 1_000_000_000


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
    """A name's or a comment's text, and a note on it. `unicode_extra`: its Info-ZIP Unicode field (0x7075, 0x6375),
    good only while its CRC-32 is that of the bytes it stands for."""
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
