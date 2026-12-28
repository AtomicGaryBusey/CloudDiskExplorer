"""7z archives, our own header reader (from 7zFormat.txt in Igor Pavlov's LZMA SDK, public domain).

The file list is in the header at the end of the archive (usually compressed itself: an "encoded header"),
so listing needs two or three reads whatever the archive's size. Member data lives in "folders": one
compressed stream holding one file, or many files back to back in a solid archive. A member is read by
decompressing its folder from the start up to the member (stream.Decompressed keeps the decompressor's place,
so reading the members of a folder in order decompresses it once).

Decompressed here: LZMA, LZMA2, Deflate, BZip2 and Copy, with the BCJ branch filters (x86, ARM, ARM Thumb,
PowerPC, SPARC, IA-64) and Delta in front of LZMA. Other coders (BCJ2, PPMd, Zstandard, ...) go through bsdtar
when it is installed. AES-encrypted members are listed, not decrypted; an encrypted file list cannot be listed.
"""

from __future__ import annotations

import io
import lzma
import stat
import struct
import zlib
from dataclasses import dataclass, field

from ..names import escape_lone_surrogates
from . import UNDER_ENCRYPTION, ArchiveError, ArchiveFS, Member, filetime
from .stream import Decompressed, Filtered, _Copy, bzip2, deflate, lzma1_filter, lzma2_filter, lzma_raw, zstd

SIGNATURE = b"7z\xbc\xaf\x27\x1c"
(END, HEADER, ARCHIVE_PROPERTIES, ADDITIONAL_STREAMS, MAIN_STREAMS, FILES_INFO, PACK_INFO, UNPACK_INFO,
 SUBSTREAMS_INFO, SIZE, CRC, FOLDER, CODERS_UNPACK_SIZE, NUM_UNPACK_STREAM, EMPTY_STREAM, EMPTY_FILE, ANTI,
 NAME, CTIME, ATIME, MTIME, WIN_ATTRIBUTES, COMMENT, ENCODED_HEADER, START_POS, DUMMY) = range(26)

COPY, LZMA, LZMA2, DEFLATE, DEFLATE64, BZIP2 = b"\x00", b"\x03\x01\x01", b"\x21", b"\x04\x01\x08", b"\x04\x01\x09", b"\x04\x02\x02"
ZSTD = b"\x04\xf7\x11\x01"
AES, DELTA, BCJ2, PPMD = b"\x06\xf1\x07\x01", b"\x03", b"\x03\x03\x01\x1b", b"\x03\x04\x01"
BRANCH = {b"\x03\x03\x01\x03": ("BCJ", lzma.FILTER_X86), b"\x03\x03\x02\x05": ("PPC", lzma.FILTER_POWERPC),
          b"\x03\x03\x04\x01": ("IA64", lzma.FILTER_IA64), b"\x03\x03\x05\x01": ("ARM", lzma.FILTER_ARM),
          b"\x03\x03\x07\x01": ("ARMT", lzma.FILTER_ARMTHUMB), b"\x03\x03\x08\x05": ("SPARC", lzma.FILTER_SPARC)}
if hasattr(lzma, "FILTER_ARM64"):
    BRANCH[b"\x0a"] = ("ARM64", lzma.FILTER_ARM64)
NAMES = {COPY: "Copy", LZMA: "LZMA", LZMA2: "LZMA2", DEFLATE: "Deflate", DEFLATE64: "Deflate64", BZIP2: "BZip2",
         AES: "AES-256", DELTA: "Delta", BCJ2: "BCJ2", PPMD: "PPMd", b"\x04\xf7\x11\x01": "Zstandard",
         b"\x04\xf7\x11\x04": "LZ4", b"\x04\xf7\x11\x02": "Brotli", b"\x0a": "ARM64", b"\x0b": "RISCV",
         **{k: v[0] for k, v in BRANCH.items()}}
HEADER_MAX = 1 << 30        # the most header bytes read, or decoded from an encoded header
HEADER_FREE = 64 << 20      # an encoded header may always decode to this much (beyond: 1024 times its packed size)
FILES_FREE = 1 << 16        # files listed whatever the archive's size (beyond: one per byte of archive)
FOLDER_STREAMS = 2          # folder decompressors kept for reading on (each holds its dictionary)


# Key-derivation rounds one password may cost per archive: 64 keys at 7-Zip's default 2^19, or 2 at the 2^24 the
# reader accepts. The first key is always derived.
KDF_BUDGET = 1 << 25

class _Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def byte(self) -> int:
        if self.pos >= len(self.data):
            raise ArchiveError("7z header ends early")
        b = self.data[self.pos]
        self.pos += 1
        return b

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ArchiveError("7z header ends early")
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def number(self) -> int:
        first, mask, value = self.byte(), 0x80, 0
        for i in range(8):
            if not first & mask:
                return value | ((first & (mask - 1)) << (8 * i))
            value |= self.byte() << (8 * i)
            mask >>= 1
        return value

    def count(self) -> int:
        """A number of things that follow: no more than the bytes left (each takes at least one bit or byte)."""
        n = self.number()
        if n > 8 * (len(self.data) - self.pos) + 8:
            raise ArchiveError(f"7z header claims {n} items in {len(self.data) - self.pos} bytes")
        return n

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.take(8))[0]

    def bits(self, n: int) -> list[bool]:
        out, mask, b = [], 0, 0
        for _ in range(n):
            if not mask:
                b, mask = self.byte(), 0x80
            out.append(bool(b & mask))
            mask >>= 1
        return out

    def defined(self, n: int) -> list[bool]:
        return [True] * n if self.byte() else self.bits(n)

    def digests(self, n: int) -> list[int | None]:
        have = self.defined(n)
        return [self.u32() if d else None for d in have]


@dataclass
class Coder:
    id: bytes
    ins: int
    outs: int
    props: bytes


@dataclass
class Folder:
    coders: list
    bind_pairs: list            # (in-stream index, out-stream index)
    packed: list                # in-stream indexes fed from packed streams
    unpack_sizes: list = field(default_factory=list)
    crc: int | None = None
    first_pack: int = 0         # index of its first packed stream
    files: int = 0

    def main_out(self) -> int:
        bound = {o for _, o in self.bind_pairs}
        return next(i for i in range(sum(c.outs for c in self.coders)) if i not in bound)

    @property
    def size(self) -> int:
        return self.unpack_sizes[self.main_out()] if self.unpack_sizes else 0

    def chain(self) -> list[Coder]:
        """Coders from the output back to the packed stream, when they form a single line; else raise."""
        if len(self.packed) != 1 or any(c.ins != 1 or c.outs != 1 for c in self.coders):
            raise ArchiveError(f"coders {self.method()} (several streams) are not decompressed by cdexp itself")
        # with one in and one out each, coder k owns in-stream k and out-stream k
        out, chain = self.main_out(), []
        while True:
            if len(chain) >= len(self.coders):   # a coder's input bound, through others, to its own output
                raise ArchiveError("7z coders bound in a loop")
            coder = self.coders[out]
            chain.append(coder)
            bound = next((o for i, o in self.bind_pairs if i == out), None)
            if bound is None:
                return chain
            out = bound

    def method(self) -> str:
        parts = []
        for c in self.coders:
            name = NAMES.get(c.id, "coder " + c.id.hex())
            if c.id == LZMA2 and c.props:
                try:
                    name += f":{lzma2_filter(c.props)['dict_size'].bit_length() - 1}"
                except ArchiveError:
                    pass
            elif c.id == LZMA and len(c.props) >= 5:
                name += f":{int.from_bytes(c.props[1:5], 'little').bit_length() - 1}"
            parts.append(name)
        return " + ".join(parts)


def _folder(r: _Reader) -> Folder:
    coders = []
    for _ in range(r.count()):
        flag = r.byte()
        if flag & 0x80:
            raise ArchiveError("7z alternative coder methods are not supported")
        cid = r.take(flag & 0x0F)
        ins, outs = (r.count(), r.count()) if flag & 0x10 else (1, 1)
        props = r.take(r.number()) if flag & 0x20 else b""
        coders.append(Coder(cid, ins, outs, props))
    total_in, total_out = sum(c.ins for c in coders), sum(c.outs for c in coders)
    if total_out == 0:
        raise ArchiveError("7z folder without coders")
    pairs = [(r.number(), r.number()) for _ in range(total_out - 1)]
    # each in-stream and out-stream is bound at most once, to one that exists
    if any(i >= total_in or o >= total_out for i, o in pairs) or len({i for i, _ in pairs}) != len(pairs) \
            or len({o for _, o in pairs}) != len(pairs):
        raise ArchiveError("7z coder bindings name a stream twice, or one that does not exist")
    count = total_in - len(pairs)
    if count < 1:
        raise ArchiveError("7z folder without a packed stream")
    if count == 1:
        bound = {i for i, _ in pairs}
        packed = [next(i for i in range(total_in) if i not in bound)]
    else:
        packed = [r.number() for _ in range(count)]
        if any(i >= total_in for i in packed):
            raise ArchiveError("7z packed stream bound to an in-stream that does not exist")
    return Folder(coders, pairs, packed)


@dataclass
class Streams:
    pack_pos: int = 0
    pack_sizes: list = field(default_factory=list)
    folders: list = field(default_factory=list)
    substreams: list = field(default_factory=list)   # (folder index, offset in folder, size, crc)


def _streams(r: _Reader) -> Streams:
    s = Streams()
    t = r.number()
    if t == PACK_INFO:
        s.pack_pos = r.number()
        count = r.count()
        t = r.number()
        if t == SIZE:
            s.pack_sizes = [r.number() for _ in range(count)]
            t = r.number()
        if t == CRC:
            r.digests(count)
            t = r.number()
        if t != END:
            raise ArchiveError("unexpected property in 7z pack info")
        t = r.number()
    if t == UNPACK_INFO:
        if r.number() != FOLDER:
            raise ArchiveError("7z unpack info without folders")
        count = r.count()
        if r.byte():
            raise ArchiveError("7z external folder data is not supported")
        s.folders = [_folder(r) for _ in range(count)]
        first = 0
        for f in s.folders:
            f.first_pack = first
            first += len(f.packed)
        if r.number() != CODERS_UNPACK_SIZE:
            raise ArchiveError("7z folders without sizes")
        for f in s.folders:
            f.unpack_sizes = [r.number() for _ in range(sum(c.outs for c in f.coders))]
        t = r.number()
        if t == CRC:
            for f, crc in zip(s.folders, r.digests(count)):
                f.crc = crc
            t = r.number()
        if t != END:
            raise ArchiveError("unexpected property in 7z unpack info")
        t = r.number()
    nums = [1] * len(s.folders)
    sizes: list[list[int]] = [[f.size] for f in s.folders]
    crcs: list[list[int | None]] = [[f.crc] for f in s.folders]
    if t == SUBSTREAMS_INFO:
        t = r.number()
        if t == NUM_UNPACK_STREAM:
            nums = [r.count() for _ in s.folders]
            t = r.number()
        sizes = []
        for f, n in zip(s.folders, nums):
            if n == 0:
                sizes.append([])
                continue
            part = [r.number() for _ in range(n - 1)] if t == SIZE else []
            if sum(part) > f.size:
                raise ArchiveError("7z substreams larger than their folder")
            if len(part) != n - 1:
                raise ArchiveError("7z substream sizes missing")
            sizes.append(part + [f.size - sum(part)])
        if t == SIZE:
            t = r.number()
        unknown = sum(n for f, n in zip(s.folders, nums) if not (n == 1 and f.crc is not None))
        crcs = [[f.crc] if n == 1 and f.crc is not None else [None] * n for f, n in zip(s.folders, nums)]
        if t == CRC:
            values = iter(r.digests(unknown))
            for f, n, cs in zip(s.folders, nums, crcs):
                if not (n == 1 and f.crc is not None):
                    cs[:] = [next(values) for _ in range(n)]
            t = r.number()
        if t != END:
            raise ArchiveError("unexpected property in 7z substreams info")
        t = r.number()
    if t != END:
        raise ArchiveError("unexpected property in 7z streams info")
    for index, (f, part, cs) in enumerate(zip(s.folders, sizes, crcs)):
        offset = 0
        f.files = len(part)
        for size, crc in zip(part, cs):
            s.substreams.append((index, offset, size, crc))
            offset += size
    return s


class SevenZipFS(ArchiveFS):
    kind = "7z"
    decrypts = True   # AES-256, with the password from `cdexp unlock`

    def __init__(self, fh, password=None):
        super().__init__(fh)
        self.passwords = [password] if isinstance(password, str) else list(password or [])
        self.password = self.passwords[0] if self.passwords else None
        self.header_encrypted = False   # the file list itself is encrypted
        self._keys: dict[tuple, bytes] = {}       # (password, rounds, salt) -> AES key
        self._kdf_spent: dict[str, int] = {}      # password -> key-derivation rounds spent on it (KDF_BUDGET)
        fh.seek(0)
        start = fh.read(32)
        if len(start) < 32 or not start.startswith(SIGNATURE):
            raise ArchiveError("not a 7z archive")
        self.version = f"{start[6]}.{start[7]}"
        crc, offset, size, next_crc = struct.unpack_from("<IQQI", start, 8)
        if zlib.crc32(start[12:32]) != crc:
            self.problems.append("the start header fails its CRC")
        fh.seek(0, 2)
        total = fh.tell()
        self.after = max(0, total - (32 + offset + size))       # bytes after the archive's end
        self._folder_streams: dict[int, Decompressed] = {}
        self.streams = Streams()
        self.files: list = []
        if size == 0:
            return   # an empty archive
        if 32 + offset + size > total:
            raise ArchiveError(f"the 7z header lies past the end of the file ({32 + offset + size} > {total}): "
                               f"a truncated archive, or the first part of a split one")
        if size > HEADER_MAX:
            raise ArchiveError(f"the 7z header is {size} bytes, more than cdexp reads ({HEADER_MAX})")
        self.total = total
        fh.seek(32 + offset)
        data = fh.read(size)
        if zlib.crc32(data) != next_crc:
            self.problems.append("the 7z header fails its CRC")
        self.header_encoded = False
        for _ in range(4):
            r = _Reader(data)
            kind = r.number()
            if kind == HEADER:
                self._header(r)
                return
            if kind != ENCODED_HEADER:
                raise ArchiveError(f"unknown 7z header type {kind}")
            self.header_encoded = True
            packed = _streams(r)
            if not packed.folders:
                raise ArchiveError("7z encoded header without a folder")
            folder = packed.folders[0]
            encrypted = any(c.id == AES for c in folder.coders)
            self.header_encrypted = self.header_encrypted or encrypted
            if encrypted and self.password is None:
                raise ArchiveError("the file list is encrypted (7z header encryption): unlock the volume with its "
                                   "password (cdexp unlock -v VOLUME --password-file FILE)")
            # decoded whole, so no larger than real headers get: 7-Zip's are a few hundred bytes a file, and
            # compress well, but not a thousandfold
            limit = min(HEADER_MAX, max(HEADER_FREE, 1024 * sum(packed.pack_sizes)))
            if folder.size > limit:
                raise ArchiveError(f"the encoded 7z header claims {folder.size} bytes decoded "
                                   f"(from {sum(packed.pack_sizes)}); the limit is {limit}")
            data = None
            for password in (self.passwords if encrypted else [self.password]):
                self.password = password
                try:
                    candidate = self._folder_stream(packed, 0).read(folder.size)
                except ArchiveError:
                    if encrypted:
                        continue
                    raise
                if encrypted and folder.crc is not None and zlib.crc32(candidate) != folder.crc:
                    continue
                data = candidate
                break
            if data is None:
                raise ArchiveError("wrong password: the encrypted file list does not decrypt")
            if folder.crc is not None and zlib.crc32(data) != folder.crc:
                self.problems.append("the decoded 7z header fails its CRC")
        raise ArchiveError("7z header nested too deeply")

    def _header(self, r: _Reader) -> None:
        t = r.number()
        if t == ARCHIVE_PROPERTIES:
            while r.number() != END:
                r.take(r.number())
            t = r.number()
        if t == ADDITIONAL_STREAMS:
            _streams(r)
            t = r.number()
        if t == MAIN_STREAMS:
            self.streams = _streams(r)
            t = r.number()
        if t == FILES_INFO:
            self.files = self._files_info(r)
            t = r.number()
        if t != END:
            raise ArchiveError("unexpected property in the 7z header")

    def _files_info(self, r: _Reader) -> list[dict]:
        n = r.count()
        # Every file listed costs memory here and in the listing (about 1 KB), while a compressed header can name a
        # million in a few bytes: no more files than bytes of archive, past the first FILES_FREE.
        limit = FILES_FREE + getattr(self, "total", 0)
        if n > limit:
            raise ArchiveError(f"the 7z header lists {n} files in an archive of {getattr(self, 'total', 0)} bytes; "
                               f"cdexp lists at most {limit} (one a byte, past the first {FILES_FREE})")
        files = [{} for _ in range(n)]
        empty_stream = [False] * n
        empty_file: list[bool] = []
        anti: list[bool] = []
        while True:
            kind = r.number()
            if kind == END:
                break
            sub = _Reader(r.take(r.number()))
            empties = sum(empty_stream)
            if kind == EMPTY_STREAM:
                empty_stream = sub.bits(n)
            elif kind == EMPTY_FILE:
                empty_file = sub.bits(empties)
            elif kind == ANTI:
                anti = sub.bits(empties)
            elif kind == NAME:
                if sub.byte():
                    raise ArchiveError("7z external names are not supported")
                names = sub.data[1:].decode("utf-16-le", "surrogatepass").split("\0")
                for f, name in zip(files, names):
                    f["name"] = escape_lone_surrogates(name)
            elif kind in (CTIME, ATIME, MTIME, WIN_ATTRIBUTES):
                have = sub.defined(n)
                if sub.byte():
                    raise ArchiveError("7z external file data is not supported")
                key = {CTIME: "ctime", ATIME: "atime", MTIME: "mtime", WIN_ATTRIBUTES: "attrs"}[kind]
                for f, d in zip(files, have):
                    if d:
                        f[key] = sub.u32() if kind == WIN_ATTRIBUTES else sub.u64()
        e = 0
        for i, f in enumerate(files):
            f["has_stream"] = not empty_stream[i]
            if empty_stream[i]:
                f["empty_file"] = empty_file[e] if e < len(empty_file) else False
                f["anti"] = anti[e] if e < len(anti) else False
                e += 1
        return files

    def summary(self) -> str:
        folders = self.streams.folders
        solid = any(f.files > 1 for f in folders)
        methods = sorted({f.method() for f in folders})
        return (f"7z archive (version {self.version}" + (", solid" if solid else "") +
                (f"; {', '.join(methods)}" if methods else "") + ")")

    def _scan(self) -> list[Member]:
        out = []
        subs = iter(self.streams.substreams)
        for index, f in enumerate(self.files):
            attrs = f.get("attrs")
            mode = attrs >> 16 if attrs is not None and attrs & 0x8000 else None
            m = Member(stored=f.get("name", f"file{index}"), kind="file", size=0, ref=index + 1, backslash=False)
            m.attributes = (attrs & 0x7FFF) if attrs is not None else None
            if mode:
                m.mode = mode
                m.info["mode"] = mode
            m.mtime, m.atime, m.btime = (filetime(f[k]) if f.get(k) else None for k in ("mtime", "atime", "ctime"))
            if f["has_stream"]:
                try:
                    folder_index, offset, size, crc = next(subs)
                except StopIteration:
                    raise ArchiveError("7z lists more files with data than it has streams") from None
                folder = self.streams.folders[folder_index]
                m.size = size
                m.info.update(_folder=folder_index, _offset=offset, crc32=crc, method=folder.method(),
                              packed=sum(self.streams.pack_sizes[folder.first_pack:folder.first_pack + len(folder.packed)]))
                if folder.files > 1:
                    m.info["solid"] = f"one of {folder.files} files in a solid block ({folder.size} bytes unpacked)"
                if any(c.id == AES for c in folder.coders):
                    m.info["encrypted"] = "AES-256 (7z)"
            elif f.get("anti"):
                m.kind = "other"
                m.info["note"] = "anti-item: marks a deletion in an update archive"
            elif not f.get("empty_file"):
                m.kind = "dir"
            if m.mode and stat.S_ISDIR(m.mode):
                m.kind = "dir"
            elif m.mode and stat.S_ISLNK(m.mode) and m.kind == "file":
                m.kind = "symlink"
            out.append(m)
        self._read_links([m for m in out if m.kind == "symlink" and m.size < 4096
                          and (not m.info.get("encrypted") or self.password)])
        return out

    def unlisted(self) -> list[str]:
        """What check-archive says of data the archive's own list does not cover."""
        if self.after <= 0x10000:       # zeros may only fill up the last block, as in what bsdtar writes to a pipe
            self.fh.seek(0, 2)
            self.fh.seek(self.fh.tell() - self.after)
            if not self.fh.read(self.after).strip(b"\0"):
                return []
        return [f"{self.after} bytes after the end of the archive"]

    def _pack_offset(self, streams: Streams, folder: Folder) -> int:
        return 32 + streams.pack_pos + sum(streams.pack_sizes[:folder.first_pack])

    def _key(self, cycles: int, salt: bytes) -> bytes:
        """The AES key for this password, rounds and salt, derived once. A crafted archive can give every folder
        its own salt (7-Zip uses one per archive), and each key costs up to 2^24 SHA-256 rounds in Python, so the
        rounds one password may cost are limited per archive."""
        from .crypto import seven_zip_derive

        password = self.password
        found = self._keys.get((password, cycles, salt))
        if found is None:
            cost = 0 if cycles == 0x3F else 1 << cycles
            spent = self._kdf_spent.get(password, 0)
            if spent and spent + cost > KDF_BUDGET:
                raise ArchiveError(f"7z AES key derivation refused: the archive asks for more than 2^{KDF_BUDGET.bit_length() - 1} "
                                   "rounds for one password (a salt per folder; 7-Zip uses one)")
            self._kdf_spent[password] = spent + cost
            found = self._keys[(password, cycles, salt)] = seven_zip_derive(cycles, salt, password)
        return found

    def _folder_stream(self, streams: Streams, index: int):
        folder = streams.folders[index]
        start = self._pack_offset(streams, folder)
        packed = streams.pack_sizes[folder.first_pack] if folder.first_pack < len(streams.pack_sizes) else None
        chain = folder.chain()
        source = self.fh
        if chain[-1].id == AES:   # decrypted first: the coders above it read the plaintext
            if self.password is None:
                raise ArchiveError("encrypted (AES-256, 7z): unlock the volume with its password")
            from .crypto import CbcStream, seven_zip_params

            cycles, salt, iv = seven_zip_params(chain[-1].props)
            source = CbcStream(self.fh, start, packed, self._key(cycles, salt), iv)
            start, packed = 0, source.size
            chain = chain[:-1]
            if not chain:   # encrypted, not compressed (7-Zip does this for small encrypted file lists)
                from ..optical import RunStream

                return RunStream(source, [(0, folder.size)], folder.size)
        if any(c.id == AES for c in chain):
            raise ArchiveError("7z AES in the middle of a coder chain is not supported")
        base, after = chain[-1], [c for c in chain[:-1] if c.id != COPY]
        if base.id == COPY and not after:
            from ..optical import RunStream

            return RunStream(source, [(start, folder.size)], folder.size)
        filters = []
        for coder in after:
            if coder.id == DELTA:
                filters.append({"id": lzma.FILTER_DELTA, "dist": (coder.props[0] if coder.props else 0) + 1})
            elif coder.id in BRANCH:
                spec = {"id": BRANCH[coder.id][1]}
                if len(coder.props) >= 4:
                    spec["start_offset"] = int.from_bytes(coder.props[:4], "little")
                filters.append(spec)
            else:
                raise ArchiveError(f"coders {folder.method()} are not decompressed by cdexp itself")
        size = folder.size

        def window(spec: dict) -> dict:
            # no match reaches back further than the output so far: a dictionary larger than the folder (a crafted
            # 1.5 GiB one, say) only costs memory
            spec["dict_size"] = max(4096, min(spec["dict_size"], size))
            return spec

        if base.id == LZMA2:   # LZMA2 ends with a marker: liblzma runs the whole chain itself
            return Decompressed(source, start, packed, lzma_raw(filters + [window(lzma2_filter(base.props))]), size=size)
        if base.id == LZMA:
            inner = lzma_raw([window(lzma1_filter(base.props))])
        elif base.id == DEFLATE:
            inner = deflate
        elif base.id == BZIP2:
            inner = bzip2
        elif base.id == COPY:
            inner = _Copy
        elif base.id == ZSTD:   # 7-Zip ZS and p7zip-zstd: a plain Zstandard frame
            inner = zstd
        else:
            raise ArchiveError(f"coders {folder.method()} are not decompressed by cdexp itself")
        if not filters:
            return Decompressed(source, start, packed, inner, size=size)
        return Decompressed(source, start, packed, lambda: Filtered(inner(), filters, size), size=size)

    def packed_at(self, member: Member) -> tuple | None:
        return (member.info["_folder"], member.info["_offset"]) if "solid" in member.info else None

    def _open(self, member: Member, external: bool = True):
        """`external`: False refuses coders only bsdtar or 7-Zip read (listing does not run them)."""
        from ..optical import RunStream

        if "_folder" not in member.info:   # an empty file: no stream at all
            return io.BytesIO(b"")
        index = member.info["_folder"]
        stream = self._folder_streams.pop(index, None)
        if stream is None:
            try:
                stream = self._folder_stream(self.streams, index)
            except ArchiveError as exc:
                if "not decompressed by cdexp itself" in str(exc) and member.info.get("encrypted"):
                    # bsdtar decrypts no 7z, and 7-Zip is given no password: both would call sound data damaged
                    raise ArchiveError(f"{member.info.get('method')} {UNDER_ENCRYPTION}") from exc
                if "not decompressed by cdexp itself" in str(exc) and external:
                    from .external import extract

                    return extract(self, member)
                raise
        # kept for the next member of the same folder (solid archives read in order); only the most recent few,
        # as each holds its decompressor and dictionary
        self._folder_streams[index] = stream
        while len(self._folder_streams) > FOLDER_STREAMS:
            del self._folder_streams[next(iter(self._folder_streams))]
        offset = member.info["_offset"]
        if isinstance(stream, RunStream) and stream.fh is self.fh:
            member.runs = [(stream.runs[0][0] + offset, member.size)]
            return RunStream(self.fh, member.runs, member.size)
        return RunStream(stream, [(offset, member.size)], member.size)

