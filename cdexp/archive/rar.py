"""RAR archives, versions 4 (RAR 2.9-4.x) and 5: our own header reader (RAR 5 from RARLAB's published archive
format description; RAR 4 from the technote that came with RAR and unrar's documented layout).

Each member's header comes just before its data, so listing reads one header per member (the page cache makes
neighbouring small members cheap). Stored members (method 0, "store") are read straight from their bytes.
Compressed members are decompressed by rardec.py, a port of libarchive's own RAR decoders (written independently
of RARLAB's unrar, whose licence forbids using its code to re-create the compressor). In a solid archive a member
is decoded through the members before it, with the decoder kept between reads. What rardec.py does not decode
(RAR 7 compression, RAR 1.5-2.6, non-standard RarVM programs) goes through libarchive's bsdtar or 7-Zip.

Encryption, with the password from `cdexp unlock` (key derivation and AES in crypto.py): RAR 5 (AES-256, keys from
PBKDF2-HMAC-SHA256, a password check value, checksums optionally made into MACs) and RAR 3/4 (AES-128, keys from
RAR's SHA-1 derivation, no password check: the CRC-32 tells). Encrypted headers are decrypted to list the files.
Member data is decrypted on the way into the decoder. A RAR 5 member split across volumes is one cipher stream over
its pieces (each volume's header repeats the first's salt and IV, and a piece ends where its volume does, not on an
AES block); a piece whose header gives another key or IV is decrypted from that header.
"""

from __future__ import annotations

import contextlib
import io
import os
import struct
import types

from ..names import decode_utf16
from . import ArchiveError, ArchiveFS, Member, dos_time, filetime, room

RAR4 = b"Rar!\x1a\x07\x00"
RAR5 = b"Rar!\x1a\x07\x01\x00"
HOSTS4 = {0: "MS-DOS", 1: "OS/2", 2: "Windows", 3: "Unix", 4: "Mac OS", 5: "BeOS"}
METHODS4 = {0x30: "store", 0x31: "fastest", 0x32: "fast", 0x33: "normal", 0x34: "good", 0x35: "best"}
METHODS5 = {0: "store", 1: "fastest", 2: "fast", 3: "normal", 4: "good", 5: "best"}
# PBKDF2 rounds one password may cost per archive (a RAR 5 key costs 3 x 2^count rounds, count <= 24): about
# five derivations at count 24, or thousands at WinRAR's default 15. Real archives reuse one salt; a crafted one
# with a salt per member would otherwise cost seconds per member.
KDF_BUDGET = 1 << 28
HEADER_MORE = 64          # bytes: at most what a header gets longer by in a decrypted copy, and what its first and last blocks take
DECRYPT_CHUNK = 1 << 20   # encrypted member data is decrypted this much at a time (a multiple of 16)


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
    decrypts = True

    def __init__(self, fh, password=None):
        super().__init__(fh)
        self.passwords = [password] if isinstance(password, str) else list(password or [])
        self.password = self.passwords[0] if self.passwords else None
        self._header_key = None      # RAR 5 encrypted headers: the AES key
        self._header_hp = False      # RAR 4 encrypted headers (-hp): a key per header, from its salt
        self._keys: dict = {}
        self._kdf_spent: dict = {}   # password -> PBKDF2 rounds spent on it (KDF_BUDGET)
        self._main_raw = None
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
        block = self._header_at(self.start, plain=True)
        if block is None:
            raise ArchiveError("no RAR main header")
        kind, flags, body, after, _ = block
        if self.version == 5:
            if kind == 4:
                self._unlock_headers5(body)
                block = self._header_at(after)
                if block is None:
                    raise ArchiveError("no RAR main header after the encryption header")
                kind, flags, body, _, _ = block
            if kind == 1:
                self._main_raw = body[0]
                flags, _ = _vint(body[0], body[1])   # the archive flags, after the common fields
                self.volume = bool(flags & 0x01)
                self.solid = bool(flags & 0x04)
                self.locked = bool(flags & 0x10)
        else:
            if kind == 0x73:
                self._main_raw = body
                if flags & 0x0080:
                    self._unlock_headers4(after)
                self.volume = bool(flags & 0x0001)
                self.solid = bool(flags & 0x0008)
                self.locked = bool(flags & 0x0004)

    def _need_password(self) -> None:
        if not self.passwords:
            raise ArchiveError("the RAR headers are encrypted (file names too): unlock the volume with its password "
                               "(cdexp unlock -v VOLUME --password-file FILE)")

    def _unlock_headers5(self, body) -> None:
        self._need_password()
        from .crypto import rar5_check_ok

        data, p, _ = body
        _, p = _vint(data, p)        # encryption version (0: AES-256)
        flags, p = _vint(data, p)
        count = data[p]
        salt = data[p + 1:p + 17]
        check = data[p + 17:p + 29] if flags & 0x01 else None
        for password in self.passwords:
            key, _, value = self._rar5(password, salt, count)
            if check is not None and not rar5_check_ok(check, value):
                continue
            self._header_key, self.password = key, password
            return
        raise ArchiveError("wrong password: it does not match the RAR 5 header encryption's check")

    def _unlock_headers4(self, after: int) -> None:
        """RAR 3/4 -hp: no password check; the first encrypted header's CRC tells."""
        self._need_password()
        self._header_hp = True
        for password in self.passwords:
            self.password = password
            try:
                if self._header_at(after) is not None:
                    return
            except ArchiveError:
                continue
        raise ArchiveError("wrong password: the encrypted RAR headers do not decrypt")

    def _header_at(self, at: int, plain: bool = False):
        """(type, flags, header bytes, data offset, data size) of the block at `at`, or None at the end. `plain`: the
        header is not encrypted even when the archive's headers are (a volume's first header)."""
        fh = self.fh
        if at >= self.total:
            return None
        if self.version == 5 and self._header_key is not None and not plain:
            return self._header5_encrypted(at)
        if self.version == 4 and self._header_hp and not plain:
            return self._header4_encrypted(at)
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
            return self._parse5(data, at + body + size)
        head = fh.read(7)
        if len(head) < 7:
            return None
        _, kind, flags, size = struct.unpack("<HBHH", head)
        if size < 7:
            raise ArchiveError(f"RAR block at {at} has a bad size")
        fh.seek(at)
        data = fh.read(size)
        return self._parse4(data, at + size)

    @staticmethod
    def _parse5(data: bytes, data_at: int):
        kind, p = _vint(data, 0)
        flags, p = _vint(data, p)
        extra = data_size = 0
        if flags & 0x01:
            extra, p = _vint(data, p)
        if flags & 0x02:
            data_size, p = _vint(data, p)
        return kind, flags, (data, p, extra), data_at, data_size

    @staticmethod
    def _parse4(data: bytes, data_at: int):
        _, kind, flags, size = struct.unpack_from("<HBHH", data)
        add = 0
        if flags & 0x8000 or kind in (0x74, 0x7A):
            add, = struct.unpack_from("<I", data, 7)
        if kind in (0x74, 0x7A) and flags & 0x0100 and len(data) >= 36:
            add |= struct.unpack_from("<I", data, 32)[0] << 32
        return kind, flags, data, data_at, add

    def _header5_encrypted(self, at: int):
        """RAR 5: a 16-byte IV, then the header (CRC-32, size, body) in AES-256-CBC, padded to 16 bytes."""
        import zlib

        from .crypto import cbc_decrypt

        fh = self.fh
        fh.seek(at)
        iv = fh.read(16)
        first = fh.read(16)
        if len(first) < 16:
            return None
        plain = cbc_decrypt(self._header_key, iv, first)
        size, body = _vint(plain, 4)
        if size > 2 << 20:
            raise ArchiveError(f"encrypted RAR header at {at} does not decrypt (a wrong password?)")
        padded = -(-(body + size) // 16) * 16
        fh.seek(at + 16)
        plain = cbc_decrypt(self._header_key, iv, fh.read(padded))
        if zlib.crc32(plain[4:body + size]) != struct.unpack_from("<I", plain)[0]:
            raise ArchiveError(f"encrypted RAR header at {at} fails its CRC (a wrong password?)")
        return self._parse5(plain[body:body + size], at + 16 + padded)

    def _header4_encrypted(self, at: int):
        """RAR 3/4 -hp: an 8-byte salt, then the header in AES-128-CBC with the key from that salt, padded to 16."""
        import zlib

        from .crypto import cbc_decrypt, rar3_key

        fh = self.fh
        fh.seek(at)
        salt = fh.read(8)
        first = fh.read(16)
        if len(first) < 16:
            return None
        key, iv = self._rar3(self.password, salt)
        head = cbc_decrypt(key, iv, first)
        crc, kind, flags, size = struct.unpack_from("<HBHH", head)
        if size < 7:
            raise ArchiveError(f"encrypted RAR header at {at} does not decrypt (a wrong password?)")
        padded = -(-size // 16) * 16
        fh.seek(at + 8)
        data = cbc_decrypt(key, iv, fh.read(padded))[:size]
        if zlib.crc32(data[2:]) & 0xFFFF != crc:
            raise ArchiveError(f"encrypted RAR header at {at} fails its CRC (a wrong password?)")
        return self._parse4(data, at + 8 + padded)

    def _rar3(self, password: str, salt: bytes):
        from .crypto import rar3_key

        k = ("rar3", password, salt)
        if k not in self._keys:
            self._keys[k] = rar3_key(password, salt)
        return self._keys[k]

    def _rar5(self, password: str, salt: bytes, count: int):
        from .crypto import rar5_keys

        k = ("rar5", password, salt, count)
        if k not in self._keys:
            spent = self._kdf_spent.get(password, 0)
            cost = 3 << min(count, 31)
            if spent and spent + cost > KDF_BUDGET:
                raise ArchiveError(f"RAR 5 key derivation refused: the archive's salts would cost more than "
                                   f"2^{KDF_BUDGET.bit_length() - 1} PBKDF2 rounds per password (one salt per "
                                   f"member, each needing its own key: a crafted archive?)")
            self._keys[k] = rar5_keys(password, salt, count)
            self._kdf_spent[password] = spent + cost
        return self._keys[k]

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
            first = True
            while at < end:
                block = self._header_at(at, plain=first)
                first = False   # only a volume's first header is never encrypted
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
        targets = self.link_targets(out)
        for m in out:
            if m.hardlink and m.ref in targets:
                m.size = targets[m.ref].size
        return out

    def _join_volumes(self, found: list[Member]) -> list[Member]:
        """A file split across volumes has a header in each, flagged as continuing; one member, its pieces in order."""
        out, open_by_name = [], {}
        for m in found:
            if m.info.get("_from_prev"):
                head = open_by_name.get(m.stored)
                if head is not None:
                    head.info.setdefault("_pieces", [_crypt_of(head)]).append(_crypt_of(m))
                    head.info["_segments"] += m.info["_segments"]
                    head.info["packed"] += m.info["packed"]
                    # The last piece's header has the whole file's CRC-32, keyed (a MAC) when the data is encrypted
                    # without the headers (-p). The pieces before it have the CRC-32 of their own packed part,
                    # never keyed: kept as the file's, an encrypted member in three volumes or more was checked
                    # against the middle piece's (research log 98).
                    head.info.pop("crc32", None)
                    head.info.pop("_mac_crc", None)
                    if not m.info.get("_to_next"):
                        for key in ("crc32", "_mac_crc"):
                            if m.info.get(key) is not None:
                                head.info[key] = m.info[key]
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
        # (algorithm version 0 is RAR 5's; 1 is RAR 7's, which RAR writes for dictionaries over 4 GiB only)
        how = "" if not method else " (RAR 5 compression)" if not comp & 0x3F else \
            f" (RAR 7 compression, a {_dict5(comp) >> 20} MiB dictionary)" if comp & 0x3F == 1 else \
            f" (compression version {comp & 0x3F})"
        m.info.update(method=METHODS5.get(method, f"method {method}") + how,
                      packed=data_size, offset=data_at, host={0: "Windows", 1: "Unix"}.get(host, f"system {host}"))
        m.info["_method"] = method
        m.info["_comp"] = comp
        if crc is not None:
            m.info["crc32"] = crc
        if comp & 0x40:
            m.info["solid"] = "uses the dictionary of the members before it (solid)"
        if file_flags & 0x08:
            m.info["note"] = "unpacked size unknown"
        m.info["_from_prev"], m.info["_to_next"] = bool(header_flags & 0x08), bool(header_flags & 0x10)
        m.info["_segments"] = [(data_at, data_size)]
        m.info["_raw"] = (data, header_flags)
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
            if kind == 1:   # encryption: version, flags, KDF count, salt, IV, [password check]
                m.info["encrypted"] = "AES-256 (RAR 5)"
                _, q = _vint(extra, q)
                flags, q = _vint(extra, q)
                m.info["_crypt5"] = {"flags": flags, "count": extra[q], "salt": extra[q + 1:q + 17],
                                     "iv": extra[q + 17:q + 33],
                                     "check": extra[q + 33:q + 45] if flags & 0x01 else None}
                if flags & 0x02 and m.info.get("crc32") is not None:   # the CRC-32 is a MAC: checked by verify()
                    m.info["_mac_crc"] = m.info.pop("crc32")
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
        salt_at = p if flags & 0x0400 else None
        if flags & 0x0400:
            p += 8   # salt
        directory = (flags & 0xE0) == 0xE0
        m = Member(stored=name, kind="dir" if directory else "file", size=0 if directory else size, ref=at,
                   backslash=True)   # RAR 4 separates components with "\\" whatever system wrote it
        m.info.update(method=METHODS4.get(method, f"method {method:#x}"), packed=packed, crc32=crc, offset=data_at,
                      host=HOSTS4.get(host, f"system {host}"))
        m.info["_method"] = 0 if method == 0x30 else method
        m.info["_unpver"], m.info["_dict"] = version, 0x10000 << ((flags >> 5) & 7)
        if not flags & 0x0200:
            try:
                raw.decode("utf-8")
            except UnicodeDecodeError:
                m.info["_unnamed"] = raw, "cp437"
        if version:
            m.info["note"] = f"needs RAR {version // 10}.{version % 10} to extract"
        if flags & 0x0004:
            m.info["encrypted"] = "RAR 3/4 (AES-128)" if version >= 29 else "RAR 2 (old cipher)"
        if flags & 0x0010:
            m.info["solid"] = "uses the dictionary of the members before it (solid)"
        m.info["_from_prev"], m.info["_to_next"] = bool(flags & 0x01), bool(flags & 0x02)
        m.info["_segments"] = [(data_at, packed)]
        m.info["_raw"] = (data, salt_at)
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
        if member.info.get("encrypted"):
            return self._open_encrypted(member)
        if member.info["_method"] == 0:
            member.runs = list(member.info["_segments"])
            return RunStream(self.fh, member.runs, member.size)
        try:
            return self._unpack(member, None)
        except _Unsupported:
            from .external import extract

            return extract(self, member)

    # -- compressed members: rardec.py (a port of libarchive's decoders) -----------------------------------

    def _chain(self, member: Member) -> list[Member]:
        """The members whose data the target's decompression starts from: in a solid archive, every member back
        to the last one that starts a new dictionary; otherwise the member alone."""
        stream = [m for m in self.members() if m.kind != "dir" and m.info.get("_method") and "_segments" in m.info
                  and not m.hardlink]
        try:
            at = next(i for i, m in enumerate(stream) if m is member)
        except StopIteration:
            return [member]
        start = at
        while start > 0 and "solid" in stream[start].info:
            start -= 1
        return stream[start:at + 1]

    def _reader(self, member: Member, password: str | None):
        """read(n) over the member's compressed data, across volumes, decrypted when it is encrypted."""
        from .crypto import cbc_decrypt

        segments = list(member.info["_segments"])
        pieces = member.info.get("_pieces") or [_crypt_of(member)] * len(segments)
        # Encrypted data is decrypted a chunk at a time into `buf` (CBC: a chunk's last cipher block is the next
        # chunk's IV), and `buf` is read from `off` on: never a whole segment in memory, nor a copy per read.
        state = {"i": -1, "buf": b"", "off": 0, "at": 0, "left": 0, "key": None, "iv": None, "carry": b"",
                 "first": None}

        def one_stream(i: int) -> bool:
            """Whether piece `i` goes on the cipher stream of the pieces before it. RAR 5 writes one CBC stream
            over a member's pieces: each volume's header repeats the first's salt and IV, and a piece ends where
            the volume does, not on an AES block (seen on RAR 7.23's sets, checked against the files packed:
            research log 98). Each piece had been decrypted from its own header's IV, whole blocks only, so a
            member in more than one volume read wrong from the first boundary. A piece whose header gives another
            key or IV starts anew, as before (RAR 3/4's volumes each have a salt; not seen with this)."""
            return i > 0 and state["first"] is not None and \
                self._piece_key(pieces[i], password) == state["first"]

        def next_segment():
            state["i"] += 1
            if state["i"] >= len(segments):
                return False
            offset, length = segments[state["i"]]
            state.update(buf=b"", off=0, at=offset, left=length)
            if password is not None and member.info.get("encrypted"):
                if one_stream(state["i"]):
                    return True         # the key, the chain's IV and the bytes carried over stay
                state["key"], state["iv"] = self._piece_key(pieces[state["i"]], password)
                state["carry"] = b""
                if state["i"] == 0:
                    state["first"] = (state["key"], state["iv"])
                if not (state["i"] + 1 < len(segments) and one_stream(state["i"] + 1)):
                    state["left"] = length - length % 16   # whole AES blocks only
            else:
                state["key"] = None
            return True

        def decrypt_more() -> bool:
            self.fh.seek(state["at"])
            got = self.fh.read(min(DECRYPT_CHUNK, state["left"]))
            if not got:
                state["left"] = 0       # the file ends inside the piece
                return bool(state["buf"][state["off"]:])
            state["at"] += len(got)
            state["left"] -= len(got)
            cipher = state["carry"] + got
            whole = len(cipher) - len(cipher) % 16
            cipher, state["carry"] = cipher[:whole], cipher[whole:]   # a block cut by a volume's end: with the next
            if not cipher:
                state["buf"], state["off"] = b"", 0
                return True
            state["buf"], state["off"] = cbc_decrypt(state["key"], state["iv"], cipher), 0
            state["iv"] = cipher[-16:]
            return True

        def read(n: int) -> bytes:
            out = []
            while n > 0:
                if state["off"] < len(state["buf"]):
                    piece = state["buf"][state["off"]:state["off"] + n]
                    state["off"] += len(piece)
                elif state["left"] and state["key"] is not None:
                    if not decrypt_more():
                        break
                    continue
                elif state["left"]:
                    self.fh.seek(state["at"])
                    piece = self.fh.read(min(n, state["left"]))
                    if not piece:
                        break
                    state["at"] += len(piece)
                    state["left"] -= len(piece)
                elif not next_segment():
                    break
                else:
                    continue
                out.append(piece)
                n -= len(piece)
            return b"".join(out)

        return read

    def _unpack(self, member: Member, password: str | None):
        """Decompress the member (and, in a solid archive, the members before it in its chain) into a temporary
        file; the decoder is kept, so reading a solid archive's members in order decodes each once."""
        import tempfile
        import zlib

        from .rardec import Rar4, Rar5, RarDataError

        chain = self._chain(member)
        for m in chain:
            why = _unsupported(self.version, m)
            if why:
                raise _Unsupported(why)
        kept = getattr(self, "_decoder", None)
        if kept and kept["start"] is chain[0] and kept["password"] == password and kept["done"] in chain[:-1]:
            decoder, todo = kept["decoder"], chain[chain.index(kept["done"]) + 1:]
        else:
            decoder, todo = (Rar5() if self.version == 5 else Rar4()), chain
        self._decoder = None
        out = None
        for m in todo:
            target = m is member
            if target:
                room(m.size)
            sink = tempfile.TemporaryFile() if target else None
            crc, size = 0, 0
            try:
                for chunk in decoder.member(self._reader(m, password), m.size, _dict_size(self.version, m),
                                            m is not chain[0]):
                    crc = zlib.crc32(chunk, crc)
                    size += len(chunk)
                    if sink is not None:
                        sink.write(chunk)
                if size != m.size or self._check_fails(m, password, crc):
                    raise _Mismatch()
            except _Mismatch:
                if sink is not None:
                    sink.close()
                if size != m.size:
                    raise ArchiveError(f"decompressed to {size} bytes, not {m.size}") from None
                where = "" if target else f" ({m.stored}, before it in the solid archive)"
                raise ArchiveError(f"the decompressed data fails its CRC-32{where}") from None
            except BaseException as exc:
                if sink is not None:            # whatever stopped it (a damaged member, a cancel): not left open
                    sink.close()
                if isinstance(exc, IndexError):     # a decoder read past crafted data: damaged, said as such (D-524)
                    exc = RarDataError(f"damaged compressed data ({exc})")
                if not isinstance(exc, RarDataError):
                    raise
                if "not supported" in str(exc):
                    raise _Unsupported(str(exc)) from None
                where = "" if target else f" (in {m.stored}, which comes before it in the solid archive)"
                raise ArchiveError(f"cannot decompress{where}: {exc}") from None
            if target:
                sink.seek(0)
                out = sink
        self._decoder = {"decoder": decoder, "start": chain[0], "password": password, "done": member}
        return out

    def _check_fails(self, member: Member, password: str | None, crc: int) -> bool:
        if member.info.get("_mac_crc") is not None:
            if password is None:
                return False
            from .crypto import rar5_mac_crc

            crypt = member.info["_crypt5"]
            return rar5_mac_crc(self._rar5(password, crypt["salt"], crypt["count"])[1], crc) != member.info["_mac_crc"]
        stored = member.info.get("crc32")
        return stored is not None and crc != stored

    # -- encrypted members ---------------------------------------------------------------------------------

    def _candidates(self, member: Member) -> list[str]:
        """The passwords to try for a member, in order; RAR 5's password check rules out the wrong ones."""
        if not self.passwords:
            raise ArchiveError("encrypted: unlock the volume with its password")
        crypt = member.info.get("_crypt5")
        if crypt is None or crypt["check"] is None:
            return list(self.passwords)
        from .crypto import rar5_check_ok

        found = [p for p in self.passwords if rar5_check_ok(crypt["check"], self._rar5(p, crypt["salt"], crypt["count"])[2])]
        if not found:
            raise ArchiveError("wrong password: none matches the member's RAR 5 password check")
        return found

    def _piece_key(self, crypt: dict, password: str) -> tuple[bytes, bytes]:
        """The AES key and IV of one piece of a member's data."""
        if crypt.get("_crypt5") is not None:
            c = crypt["_crypt5"]
            return self._rar5(password, c["salt"], c["count"])[0], c["iv"]
        raw, salt_at = crypt["_raw"]
        if salt_at is None:
            raise ArchiveError("an encrypted RAR 2 member (its old cipher is not supported)")
        return self._rar3(password, raw[salt_at:salt_at + 8])

    def _crc_matches(self, member: Member, password: str, crc: int) -> bool | None:
        """`crc`: the CRC-32 of the member's data."""
        if member.info.get("_mac_crc") is not None:
            from .crypto import rar5_mac_crc

            crypt = member.info["_crypt5"]
            return rar5_mac_crc(self._rar5(password, crypt["salt"], crypt["count"])[1], crc) == member.info["_mac_crc"]
        stored = member.info.get("crc32")
        return None if stored is None else crc == stored

    def _open_encrypted(self, member: Member):
        problem = None
        for password in self._candidates(member):
            if member.info["_method"] == 0:
                out, crc = _spool(self._reader(member, password), member.size)
                if self._crc_matches(member, password, crc) is False:
                    out.close()
                    problem = "the decrypted data fails its CRC-32"
                    continue
                return out
            try:
                return self._unpack(member, password)
            except _Unsupported:
                pass
            except ArchiveError as exc:
                problem = str(exc)
                continue
            if self.volumes:
                raise ArchiveError("this member of an encrypted RAR volume set needs a decoder cdexp does not have")
            from .external import extract, tools

            if not tools("rar"):
                return extract(self, member)        # says which to install: nothing is decrypted for a tool that is not there
            with self._plain_copy(member, password) as plain:
                try:
                    out = extract(plain, member)
                except ArchiveError as exc:
                    if "RAR 4 solid" in str(exc):
                        raise   # not the password: the tool
                    problem = str(exc)
                    continue
            if member.info.get("_mac_crc") is not None:
                crc = _crc_of(out)
                out.seek(0)
                if self._crc_matches(member, password, crc) is False:
                    problem = "the decrypted data fails its CRC-32"
                    continue
            return out
        raise ArchiveError(f"wrong password, or damaged ({problem})")

    def verify(self, member: Member):
        """RAR 5 checksums made into MACs (encryption flag 0x02): check the CRC-32 that way."""
        if member.info.get("_mac_crc") is None or not self.passwords:
            return None
        with self.open(member) as stream:       # a temporary file for a decompressed member: closed once read
            crc = _crc_of(stream)
        for password in self._candidates(member):
            if self._crc_matches(member, password, crc):
                return True, "the CRC-32 (stored as a MAC) matches"
        return False, "the CRC-32 (stored as a MAC) does not match"

    @contextlib.contextmanager
    def _plain_copy(self, member: Member, password: str):
        """An archive of the member alone (in a solid archive: of those that it is unpacked from too), decrypted with `password`
        and its encryption records removed: what bsdtar can decompress (it decrypts nothing). Written a piece at a time, and
        gone once used. It was a copy of the whole archive for each password, kept until the archive was closed, with each
        member whole in memory (the Daybreak review, 2026-12-25)."""
        import tempfile

        chain = self._chain(member)
        end = self.fh.seek(0, 2)
        size = sum(min(length, max(end - offset, 0)) for m in chain for offset, length in m.info["_segments"])
        size += len(self._main_raw) + sum(len(m.info["_raw"][0]) for m in chain) + HEADER_MORE * (len(chain) + 1)
        room(2 * size + member.size)        # 7-Zip and unrar get a copy of the copy, and then the member is written
        with tempfile.TemporaryDirectory(prefix="cdexp-rar-") as work:
            path = os.path.join(work, "plain.rar")
            with open(path, "wb") as copy:
                (self._write_plain5 if self.version == 5 else self._write_plain4)(_Limited(copy, size), chain, password)
            with open(path, "rb") as fh:        # closed before the folder goes: Windows removes no open file
                yield types.SimpleNamespace(kind="rar", volumes=None, fh=fh)

    def _write_member(self, out, member: Member, password: str, header) -> None:
        """`header(size of the data)`, always of one length, and the member's data, decrypted. How much of that is data is known
        at its end only (the cipher's padding is none, and bsdtar reads on), so the header is written again then."""
        at = out.tell()
        out.write(header(0))
        start = out.tell()
        read = self._reader(member, password)
        blocks = _Blocks() if self.version == 5 and member.info.get("encrypted") and member.info["_method"] else None
        size = 0
        while piece := read(DECRYPT_CHUNK):
            out.write(piece)
            size += len(piece)
            if blocks is not None:
                blocks.feed(piece)
        if blocks is not None:
            size = blocks.end()
        out.seek(at)
        out.write(header(size))
        out.seek(start + size)
        out.truncate()

    def _write_plain5(self, out, members: list, password: str) -> None:
        import zlib

        def block(body: bytes) -> bytes:
            head = _vint_bytes(len(body)) + body
            return struct.pack("<I", zlib.crc32(head)) + head

        out.write(RAR5)
        out.write(block(self._main_raw))
        for m in members:
            data, header_flags = m.info["_raw"]
            kind, p = _vint(data, 0)
            hflags, p = _vint(data, p)
            extra_size = data_size = 0
            if hflags & 0x01:
                extra_size, p = _vint(data, p)
            if hflags & 0x02:
                data_size, p = _vint(data, p)
            fields_end = len(data) - extra_size
            # the file fields, without the CRC-32 when it is a MAC (bsdtar would check it as a plain CRC)
            q = p
            file_flags, q = _vint(data, q)
            rest_start = q
            fields = bytearray()
            unp, q = _vint(data, q)
            attrs, q = _vint(data, q)
            mtime = crc = b""
            if file_flags & 0x02:
                mtime, q = data[q:q + 4], q + 4
            if file_flags & 0x04:
                crc, q = data[q:q + 4], q + 4
            if m.info.get("_mac_crc") is not None:
                file_flags &= ~0x04
                crc = b""
            fields += _vint_bytes(file_flags) + _vint_bytes(unp) + _vint_bytes(attrs) + mtime + crc + data[q:fields_end]
            del rest_start
            extra = bytearray()
            e = fields_end
            while e < len(data):
                size, r = _vint(data, e)
                end = r + size
                record_kind, _ = _vint(data, r)
                if record_kind not in (1, 2):   # drop encryption and the hash (a MAC too, when encrypted)
                    extra += data[e:end]
                e = end
            flags = (hflags & ~0x19) | (0x01 if extra else 0) | 0x02
            before = _vint_bytes(kind) + _vint_bytes(flags) + (_vint_bytes(len(extra)) if extra else b"")
            after = bytes(fields) + bytes(extra)
            self._write_member(out, m, password, lambda size: block(before + _vint_bytes(size, 8) + after))
        out.write(block(_vint_bytes(5) + _vint_bytes(0) + _vint_bytes(0)))

    def _write_plain4(self, out, members: list, password: str) -> None:
        import zlib

        def block(data: bytes) -> bytes:
            data = bytearray(data)
            struct.pack_into("<H", data, 5, len(data))
            struct.pack_into("<H", data, 0, zlib.crc32(bytes(data[2:])) & 0xFFFF)
            return bytes(data)

        out.write(RAR4)
        main = bytearray(self._main_raw)
        struct.pack_into("<H", main, 3, struct.unpack_from("<H", main, 3)[0] & ~0x0080)
        out.write(block(main))
        for m in members:
            raw, salt_at = m.info["_raw"]
            data = bytearray(raw if salt_at is None else raw[:salt_at] + raw[salt_at + 8:])
            flags = struct.unpack_from("<H", data, 3)[0] & ~(0x0004 | 0x0400 | 0x0003)
            struct.pack_into("<H", data, 3, flags)

            def header(size: int, data=data, large=flags & 0x0100) -> bytes:
                struct.pack_into("<I", data, 7, size & 0xFFFFFFFF)
                if large:
                    struct.pack_into("<I", data, 32, size >> 32)
                return block(data)

            self._write_member(out, m, password, header)
        out.write(block(struct.pack("<HBHH", 0, 0x7B, 0x4000, 7)))


def _rar5_block(data: bytes, at: int) -> int | None:
    """The whole length of the RAR 5 compressed block whose header is at `at` (flags, a check byte, a 1-3 byte size, then that
    many bytes); None where there is no header, or its check byte is wrong."""
    flags, check = data[at], data[at + 1]
    count = ((flags >> 3) & 3) + 1
    if count > 3 or at + 2 + count > len(data):
        return None
    size = int.from_bytes(data[at + 2:at + 2 + count], "little")
    if check != (0x5A ^ flags ^ (size & 0xFF) ^ ((size >> 8) & 0xFF) ^ ((size >> 16) & 0xFF)) & 0xFF:
        return None
    return 2 + count + size


def _rar5_compressed_length(data: bytes) -> int:
    """How much of `data` is RAR 5 compressed blocks, up to the one flagged last. Past a header whose check byte is wrong, the
    rest is kept."""
    at = 0
    while at + 3 <= len(data):
        size = _rar5_block(data, at)
        if size is None:
            return len(data)
        last = data[at] & 0x40
        at += size
        if last:
            return min(at, len(data))
    return len(data)


class _Blocks:
    """_rar5_compressed_length of data that comes in pieces."""

    def __init__(self):
        self.at = self.seen = 0         # where the next block's header is, and how much has come
        self.held = b""                 # what came from there on, too little for a header
        self.found: int | None = None

    def feed(self, data: bytes) -> None:
        start = self.seen - len(self.held)
        data = self.held + data
        self.seen = start + len(data)
        self.held = b""
        while self.found is None and self.at + 5 <= self.seen:
            here = self.at - start
            size = _rar5_block(data, here)
            if size is None:
                self.found = -1
            else:
                last = data[here] & 0x40
                self.at += size
                if last:
                    self.found = self.at
        if self.found is None and self.at < self.seen:
            self.held = data[self.at - start:]

    def end(self) -> int:
        if self.found is None:
            return self.seen - len(self.held) + _rar5_compressed_length(self.held)
        return self.seen if self.found < 0 else min(self.found, self.seen)


def _vint_bytes(value: int, width: int = 1) -> bytes:
    """`width`: at least so many bytes (a reader takes the zeros after a number's end as such)."""
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        more = value or len(out) + 1 < width
        out.append(b | (0x80 if more else 0))
        if not more:
            return bytes(out)


class _Limited:
    """A file being written that never gets longer than what room was asked for."""

    def __init__(self, out, size: int):
        self.out, self.size = out, size
        self.tell, self.seek, self.truncate = out.tell, out.seek, out.truncate

    def write(self, data) -> None:
        if self.out.tell() + len(data) > self.size:
            raise ArchiveError(f"its decrypted copy would be longer than the {self.size} bytes that it can take")
        self.out.write(data)


class _Mismatch(Exception):
    """A member that decompressed to another size, or fails its CRC: its temporary file is closed first."""


class _Unsupported(Exception):
    """What rardec.py does not decode (the member then goes to bsdtar or 7-Zip, when installed)."""


def _spool(read, size: int):
    """The first `size` bytes of `read(n)` in a temporary file (rewound), and their CRC-32."""
    import tempfile
    import zlib

    room(size)
    out = tempfile.TemporaryFile()
    crc = 0
    try:
        while size > 0:
            chunk = read(min(size, DECRYPT_CHUNK))
            if not chunk:
                break
            crc = zlib.crc32(chunk, crc)
            out.write(chunk)
            size -= len(chunk)
        out.seek(0)
    except BaseException:                       # a read that failed part way: the file is not left open
        out.close()
        raise
    return out, crc


def _crc_of(stream) -> int:
    import zlib

    crc = 0
    while chunk := stream.read(1 << 20):
        crc = zlib.crc32(chunk, crc)
    return crc


def _crypt_of(member: Member) -> dict:
    return {"_crypt5": member.info.get("_crypt5"), "_raw": member.info.get("_raw")}


def _dict_size(version: int, member: Member) -> int:
    if version == 5:
        return _dict5(member.info["_comp"])
    return member.info["_dict"]


def _dict5(comp: int) -> int:
    """A RAR 5 member's dictionary, from its compression information: 128 KiB doubled N times (bits 10-13; RAR 7's
    algorithm version 1 has a fifth bit, and bits 15-19 add that many 32nds, for sizes over 4 GiB that are not
    powers of two). Read off RAR 7.23's `-md8g` archive of a 4.4 GB file, which `rar lt` shows as -md=4224m."""
    if comp & 0x3F:
        return (0x20000 << ((comp >> 10) & 0x1F)) * (32 + ((comp >> 15) & 0x1F)) // 32
    return 0x20000 << ((comp >> 10) & 15)


def _unsupported(version: int, member: Member) -> str | None:
    if version == 5:
        if member.info["_comp"] & 0x3F:
            return f"RAR 7 compression (algorithm version {member.info['_comp'] & 0x3F})"
        return None
    if member.info.get("_unpver") not in (29, 36):
        return f"RAR {member.info.get('_unpver', 0) // 10}.{member.info.get('_unpver', 0) % 10} compression"
    return None
