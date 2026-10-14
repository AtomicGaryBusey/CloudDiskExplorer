"""RAR archives, versions 4 (RAR 2.9-4.x) and 5: our own header reader (RAR 5 from RARLAB's published archive
format description; RAR 4 from the technote that came with RAR and unrar's documented layout).

Each member's header comes just before its data, so listing reads one header per member (the page cache makes
neighbouring small members cheap). Stored members (method 0, "store") are read straight from their bytes. RAR
compression is proprietary to RARLAB, whose unrar licence forbids using its code to re-create the compressor,
so it is not decompressed here: compressed members go through libarchive's bsdtar (its own, independently
written RAR decoder) when it is installed. Encrypted members are listed, not decrypted; an archive whose headers
are encrypted cannot be listed. Members split across volumes of a multi-volume set are listed, not read.
"""

from __future__ import annotations

import io
import struct

from ..names import decode_utf16
from . import ArchiveError, ArchiveFS, Member, dos_time, filetime

RAR4 = b"Rar!\x1a\x07\x00"
RAR5 = b"Rar!\x1a\x07\x01\x00"
HOSTS4 = {0: "MS-DOS", 1: "OS/2", 2: "Windows", 3: "Unix", 4: "Mac OS", 5: "BeOS"}
METHODS4 = {0x30: "store", 0x31: "fastest", 0x32: "fast", 0x33: "normal", 0x34: "good", 0x35: "best"}
METHODS5 = {0: "store", 1: "fastest", 2: "fast", 3: "normal", 4: "good", 5: "best"}


def _vint(data: bytes, at: int) -> tuple[int, int]:
    value, shift = 0, 0
    while True:
        if at >= len(data) or shift > 63:
            raise ArchiveError("RAR header ends inside a number")
        b = data[at]
        at += 1
        value |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return value, at


def _rar4_unicode(name: bytes, encoded: bytes) -> str:
    """RAR 4's compact Unicode name encoding (unrar's EncodeFileName in reverse)."""
    out = []
    high = encoded[0] if encoded else 0
    pos, flags, bits = 1, 0, 0
    try:
        while pos < len(encoded):
            if bits == 0:
                flags, bits = encoded[pos], 8
                pos += 1
            bits -= 2
            kind = (flags >> bits) & 3
            if kind == 0:
                out.append(encoded[pos])
                pos += 1
            elif kind == 1:
                out.append(encoded[pos] | (high << 8))
                pos += 1
            elif kind == 2:
                out.append(encoded[pos] | (encoded[pos + 1] << 8))
                pos += 2
            else:
                length = encoded[pos]
                pos += 1
                if length & 0x80:
                    correction = encoded[pos]
                    pos += 1
                    for _ in range((length & 0x7F) + 2):
                        out.append(((name[len(out)] + correction) & 0xFF) | (high << 8))
                else:
                    for _ in range(length + 2):
                        out.append(name[len(out)])
    except IndexError:
        pass
    return decode_utf16(b"".join(struct.pack("<H", c & 0xFFFF) for c in out))


class RarFS(ArchiveFS):
    kind = "rar"

    def __init__(self, fh):
        super().__init__(fh)
        fh.seek(0)
        head = fh.read(8)
        if head.startswith(RAR5):
            self.version, self.start = 5, 8
        elif head.startswith(RAR4):
            self.version, self.start = 4, 7
        else:
            raise ArchiveError("not a RAR archive")
        fh.seek(0, 2)
        self.total = fh.tell()
        self.solid = False
        self.volume = False
        self.locked = False
        from ..parts import boundaries_of

        self.volumes = boundaries_of(fh)   # a volume set given as its parts, end to end
        self._read_main()

    def summary(self) -> str:
        text = f"RAR {self.version} archive"
        whole = bool(self.volumes)
        notes = [n for n, on in (("solid", self.solid), (f"{len(self.volumes)} volumes" if whole else "one volume of a set",
                                                         self.volume), ("locked", self.locked)) if on]
        return text + (f" ({', '.join(notes)})" if notes else "")

    # -- headers -------------------------------------------------------------------------------------------

    def _read_main(self) -> None:
        block = self._header_at(self.start)
        if block is None:
            raise ArchiveError("no RAR main header")
        kind, flags, body, _, _ = block
        if self.version == 5:
            if kind == 4:
                raise ArchiveError("the RAR headers are encrypted (file names too); they are not decrypted")
            if kind == 1:
                flags, _ = _vint(body[0], body[1])   # the archive flags, after the common fields
                self.volume = bool(flags & 0x01)
                self.solid = bool(flags & 0x04)
                self.locked = bool(flags & 0x10)
        else:
            if kind == 0x73:
                if flags & 0x0080:
                    raise ArchiveError("the RAR headers are encrypted (file names too); they are not decrypted")
                self.volume = bool(flags & 0x0001)
                self.solid = bool(flags & 0x0008)
                self.locked = bool(flags & 0x0004)

    def _header_at(self, at: int):
        """(type, flags, header bytes, data offset, data size) of the block at `at`, or None at the end."""
        fh = self.fh
        if at >= self.total:
            return None
        fh.seek(at)
        if self.version == 5:
            head = fh.read(16)
            if len(head) < 7:
                return None
            size, body = _vint(head, 4)
            if size > 2 << 20:   # RAR 5 headers are at most 2 MiB
                raise ArchiveError(f"RAR header at {at} claims {size} bytes")
            fh.seek(at + body)
            data = fh.read(size)
            if len(data) < size:
                raise ArchiveError(f"RAR header at {at} ends early")
            kind, p = _vint(data, 0)
            flags, p = _vint(data, p)
            extra = data_size = 0
            if flags & 0x01:
                extra, p = _vint(data, p)
            if flags & 0x02:
                data_size, p = _vint(data, p)
            return kind, flags, (data, p, extra), at + body + size, data_size
        head = fh.read(7)
        if len(head) < 7:
            return None
        _, kind, flags, size = struct.unpack("<HBHH", head)
        if size < 7:
            raise ArchiveError(f"RAR block at {at} has a bad size")
        fh.seek(at)
        data = fh.read(size)
        add = 0
        if flags & 0x8000 or kind in (0x74, 0x7A):
            add, = struct.unpack_from("<I", data, 7)
        if kind in (0x74, 0x7A) and flags & 0x0100 and len(data) >= 36:
            add |= struct.unpack_from("<I", data, 32)[0] << 32
        return kind, flags, data, at + size, add

    def _blocks(self):
        """Every block, volume after volume (each volume starts with its own signature and main header)."""
        signature, sig_len = (RAR5, 8) if self.version == 5 else (RAR4, 7)
        for n, (vstart, vsize) in enumerate(self.volumes or [(0, self.total)]):
            if n:
                self.fh.seek(vstart)
                if not self.fh.read(sig_len).startswith(signature):
                    self.problems.append(f"part {n + 1} is not a RAR {self.version} volume")
                    return
            at, end = vstart + sig_len, vstart + vsize
            while at < end:
                block = self._header_at(at)
                if block is None:
                    break
                yield at, block
                kind, flags, _, data_at, data_size = block
                if (self.version == 5 and kind == 5) or (self.version == 4 and kind == 0x7B):
                    break
                nxt = data_at + data_size
                if nxt <= at:
                    raise ArchiveError(f"RAR block at {at} does not move forward")
                at = nxt

    def _scan(self) -> list[Member]:
        out = []
        try:
            for at, block in self._blocks():
                kind = block[0]
                if self.version == 5 and kind == 2:
                    out.append(self._file5(at, block))
                elif self.version == 4 and kind == 0x74:
                    out.append(self._file4(at, block))
        except ArchiveError as exc:
            self.problems.append(f"listing stopped: {exc}")
        out = self._join_volumes(out)
        by_name = {m.stored: m for m in out if not m.hardlink}
        for m in out:
            if m.hardlink and m.link in by_name:
                m.size = by_name[m.link].size
        return out

    def _join_volumes(self, found: list[Member]) -> list[Member]:
        """A file split across volumes has a header in each, flagged as continuing; one member, its pieces in order."""
        out, open_by_name = [], {}
        for m in found:
            if m.info.get("_from_prev"):
                head = open_by_name.get(m.stored)
                if head is not None:
                    head.info["_segments"] += m.info["_segments"]
                    head.info["packed"] += m.info["packed"]
                    if m.info.get("crc32") is not None:   # the last piece's header has the whole file's CRC-32
                        head.info["crc32"] = m.info["crc32"]
                    head.info["_to_next"] = m.info.get("_to_next")
                    if not head.info["_to_next"]:
                        del open_by_name[m.stored]
                    continue
            out.append(m)
            if m.info.get("_to_next"):
                open_by_name[m.stored] = m
        for m in out:
            pieces = len(m.info["_segments"])
            if pieces > 1:
                m.info["volumes"] = f"in {pieces} volumes"
            if m.info.get("_from_prev"):
                m.info["split"] = "continues from a volume that is not here"
            elif m.info.get("_to_next"):
                m.info["split"] = "continues into a volume that is not here"
        return out

    def _member_at(self, ref: int) -> Member | None:
        if self.volumes:
            return None   # a member may be in pieces: the listing joins them
        try:
            block = self._header_at(ref)
        except ArchiveError:
            return None
        if block is None:
            return None
        if self.version == 5 and block[0] == 2:
            return self._file5(ref, block)
        if self.version == 4 and block[0] == 0x74:
            return self._file4(ref, block)
        return None

    def _file5(self, at: int, block) -> Member:
        _, header_flags, (data, p, extra_size), data_at, data_size = block
        file_flags, p = _vint(data, p)
        size, p = _vint(data, p)
        attrs, p = _vint(data, p)
        mtime = crc = None
        if file_flags & 0x02:
            mtime, = struct.unpack_from("<I", data, p)
            p += 4
        if file_flags & 0x04:
            crc, = struct.unpack_from("<I", data, p)
            p += 4
        comp, p = _vint(data, p)
        host, p = _vint(data, p)
        name_len, p = _vint(data, p)
        name = data[p:p + name_len].decode("utf-8", "surrogateescape")
        p += name_len
        m = Member(stored=name, kind="dir" if file_flags & 0x01 else "file", size=0 if file_flags & 0x01 else size,
                   ref=at, backslash=False)
        method = (comp >> 7) & 7
        m.info.update(method=METHODS5.get(method, f"method {method}") + (f" (RAR {comp & 0x3F} format)" if method else ""),
                      packed=data_size, offset=data_at, host={0: "Windows", 1: "Unix"}.get(host, f"system {host}"))
        m.info["_method"] = method
        if crc is not None:
            m.info["crc32"] = crc
        if comp & 0x40:
            m.info["solid"] = "uses the dictionary of the members before it (solid)"
        if file_flags & 0x08:
            m.info["note"] = "unpacked size unknown"
        m.info["_from_prev"], m.info["_to_next"] = bool(header_flags & 0x08), bool(header_flags & 0x10)
        m.info["_segments"] = [(data_at, data_size)]
        if host == 0:
            m.attributes = attrs
        else:
            m.mode = attrs
            m.info["mode"] = attrs
        if mtime is not None:
            m.mtime = mtime * 1_000_000_000
        if extra_size:
            self._extra5(m, data[len(data) - extra_size:])
        return m

    def _extra5(self, m: Member, extra: bytes) -> None:
        p = 0
        while p < len(extra):
            size, q = _vint(extra, p)
            end = q + size
            if size == 0 or end > len(extra):
                break
            kind, q = _vint(extra, q)
            if kind == 1:
                m.info["encrypted"] = "AES-256 (RAR 5)"
            elif kind == 3:   # file times
                flags, q = _vint(extra, q)
                unix = flags & 0x01
                for bit, attr in ((0x02, "mtime"), (0x04, "btime"), (0x08, "atime")):
                    if flags & bit:
                        if unix:
                            value = struct.unpack_from("<I", extra, q)[0] * 1_000_000_000
                            q += 4
                        else:
                            value = filetime(struct.unpack_from("<Q", extra, q)[0])
                            q += 8
                        setattr(m, attr, value)
                if unix and flags & 0x10:   # nanoseconds for each time present
                    for bit, attr in ((0x02, "mtime"), (0x04, "btime"), (0x08, "atime")):
                        if flags & bit and q + 4 <= end:
                            setattr(m, attr, getattr(m, attr) + (struct.unpack_from("<I", extra, q)[0] & 0x3FFFFFFF))
                            q += 4
                if unix and m.btime is not None:   # RAR 5 on Unix stores the change time in the creation slot
                    m.ctime, m.btime = m.btime, None
            elif kind == 5:   # redirection: symlink, junction, hard link, file copy
                redirect, q = _vint(extra, q)
                _, q = _vint(extra, q)
                length, q = _vint(extra, q)
                target = extra[q:q + length].decode("utf-8", "surrogateescape")
                if redirect in (1, 2, 3):
                    m.kind, m.link = "symlink", target
                    if redirect == 3:
                        m.info["note"] = "junction"
                elif redirect == 4:
                    m.hardlink, m.link = True, target
                elif redirect == 5:
                    m.hardlink, m.link = True, target
                    m.info["note"] = "file copy (a reference to an earlier member)"
            elif kind == 6:   # Unix owner
                flags, q = _vint(extra, q)
                user = group = None
                if flags & 0x01:
                    n, q = _vint(extra, q)
                    user = extra[q:q + n].decode("utf-8", "replace")
                    q += n
                if flags & 0x02:
                    n, q = _vint(extra, q)
                    group = extra[q:q + n].decode("utf-8", "replace")
                    q += n
                uid = gid = None
                if flags & 0x04:
                    uid, q = _vint(extra, q)
                if flags & 0x08:
                    gid, q = _vint(extra, q)
                m.info["owner"] = f"{user or uid}" + (f" ({uid})" if user and uid is not None else "") + \
                    f":{group or gid}" + (f" ({gid})" if group and gid is not None else "")
            p = end

    def _file4(self, at: int, block) -> Member:
        _, flags, data, data_at, packed = block
        (_, size, host, crc, ftime, version, method, name_len, attrs) = struct.unpack_from("<IIBIIBBHI", data, 7)
        p = 32
        if flags & 0x0100:
            high_size, = struct.unpack_from("<I", data, 36)
            size |= high_size << 32
            p = 40
        raw = data[p:p + name_len]
        p += name_len
        if flags & 0x0200 and b"\0" in raw:
            plain, encoded = raw.split(b"\0", 1)
            name = _rar4_unicode(plain, encoded)
        elif flags & 0x0200:
            name = raw.decode("utf-8", "surrogateescape")
        else:   # the OEM code page, or UTF-8 from RAR for Unix (it does not set the Unicode flag)
            try:
                name = raw.decode("utf-8")
            except UnicodeDecodeError:
                name = raw.decode("cp437")
        if flags & 0x0400:
            p += 8   # salt
        directory = (flags & 0xE0) == 0xE0
        m = Member(stored=name, kind="dir" if directory else "file", size=0 if directory else size, ref=at,
                   backslash=True)   # RAR 4 separates components with "\\" whatever system wrote it
        m.info.update(method=METHODS4.get(method, f"method {method:#x}"), packed=packed, crc32=crc, offset=data_at,
                      host=HOSTS4.get(host, f"system {host}"))
        m.info["_method"] = 0 if method == 0x30 else method
        if version:
            m.info["note"] = f"needs RAR {version // 10}.{version % 10} to extract"
        if flags & 0x0004:
            m.info["encrypted"] = "RAR 3/4 (AES-128)" if version >= 29 else "RAR 2 (old cipher)"
        if flags & 0x0010:
            m.info["solid"] = "uses the dictionary of the members before it (solid)"
        m.info["_from_prev"], m.info["_to_next"] = bool(flags & 0x01), bool(flags & 0x02)
        m.info["_segments"] = [(data_at, packed)]
        if host == 3:
            m.mode = attrs
            m.info["mode"] = attrs
            import stat

            if stat.S_ISLNK(attrs):
                m.kind = "symlink"
            elif stat.S_ISDIR(attrs):
                m.kind = "dir"
        else:
            m.attributes = attrs
            if attrs & 0x10:
                m.kind = "dir"
        m.mtime = dos_time(ftime >> 16, ftime & 0xFFFF)
        if flags & 0x1000 and p + 2 <= len(data):
            self._ext_time4(m, ftime, data, p)
        if m.kind == "symlink" and m.info["_method"] == 0 and packed < 4096:
            self.fh.seek(data_at)
            m.link = self.fh.read(packed).decode("utf-8", "surrogateescape")
        return m

    def _ext_time4(self, m: Member, ftime: int, data: bytes, p: int) -> None:
        """RAR 4 extended times: modified, created, accessed (and archived), each to 100 ns."""
        flags, = struct.unpack_from("<H", data, p)
        p += 2
        values = []
        for i in range(4):
            mode = flags >> ((3 - i) * 4)
            if not mode & 8:
                values.append(None)
                continue
            if i == 0:
                dos = ftime
            else:
                if p + 4 > len(data):
                    return
                dos, = struct.unpack_from("<I", data, p)
                p += 4
            base = dos_time(dos >> 16, dos & 0xFFFF)
            count = mode & 3
            remainder = 0
            for j in range(count):
                remainder |= data[p + j] << ((j + 3 - count) * 8)
            p += count
            if base is not None:
                base += remainder * 100 + (1_000_000_000 if mode & 4 else 0)
            values.append(base)
        if values[0] is not None:
            m.mtime = values[0]
        m.btime, m.atime = values[1], values[2]

    # -- data ----------------------------------------------------------------------------------------------

    def _open(self, member: Member):
        from ..optical import RunStream

        if member.info.get("split"):
            raise ArchiveError(f"{member.info['split']}: needs the other volumes of the set")
        if member.kind == "symlink":
            return io.BytesIO((member.link or "").encode("utf-8", "surrogateescape"))
        if member.info["_method"] == 0:
            member.runs = list(member.info["_segments"])
            return RunStream(self.fh, member.runs, member.size)
        from .external import extract

        return extract(self, member)
