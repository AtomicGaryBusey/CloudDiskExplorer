"""AFF4 (the Advanced Forensic Format 4, Standard v1.0, as Evimetry and pyaff4 write it): the disk inside one .aff4
container, or a striped set of them.

Written for this project from the AFF4 Standard v1.0 (github.com/aff4/Standard) and checked against the AFF4
Canonical Reference Images (github.com/aff4/ReferenceImages, Evimetry) and pyaff4's reading of them; pyaff4 (Apache
2.0) is a reference only, no code is taken from it.

A container is a ZIP (ZIP64 for large ones) whose comment, and `container.description`, name the volume's URN. Its
`information.turtle` (RDF in Turtle) describes what it holds: an aff4:Image (the disk: its size, the device's make,
model and serial, the acquisition's times and hashes) whose aff4:dataStream is an aff4:Map or an aff4:ImageStream.

- An ImageStream is the data in chunks of aff4:chunkSize bytes, aff4:chunksInSegment to a bevy: the member
  `<stream>/NNNNNNNN` holds a bevy's chunks and `<stream>/NNNNNNNN.index` a (64-bit offset, 32-bit length) for each
  (little-endian). A chunk whose length is the chunk size is stored as it is; any other is compressed with the
  stream's aff4:compressionMethod: snappy, LZ4 (a block), zlib (RFC 1950), DEFLATE (RFC 1951), or stored.
- A Map lays ranges of the disk over its targets: the member `<map>/map` holds (disk offset, length, target offset,
  target number) entries of 8, 8, 8 and 4 bytes, `<map>/idx` the targets' URNs one to a line. A target is an
  ImageStream, perhaps in another container of a striped set, or a symbolic stream: aff4:Zero, aff4:SymbolicStreamXX
  (byte XX repeated), aff4:UnknownData and aff4:UnreadableData ("UNKNOWN" and "UNREADABLEDATA" repeated, as tiles of
  1 MiB from the target offset, as pyaff4 gives them). The disk between ranges is the map's aff4:mapGapDefaultStream
  (aff4:Zero when none is named).

Member names are the URNs %-escaped (`aff4%3A%2F%2F<uuid>/00000000`). A stream a map names that no container holds is
an error, never zeros. AFF4 before the standard (Evimetry 2.x, the afflib.org/2009 namespace) is read as the standard
is, its names translated (PRESTD_NAMES), the image its own map, its bevy index (`NNNNNNNN/index`) 32-bit offsets
from the second chunk on, its symbolic streams spelt afflib.org/2009/aff4#FF or afflib.org/2012/SymbolicStream#61.
A logical image (AFF4-L, AFF4 Standard v1.1: files, not a disk) is read by Aff4Logical: each aff4:FileImage (and
aff4:Folder) with its aff4:originalFileName, size and times, its data a zip member (a "zip segment", named by its URN
with the volume's URN taken off the front), an ImageStream, or a Map; a hash-based one (as Container.createURN writes
it) a Map over blocks named by their hash (aff4:sha512:...), each block's aff4:dataStream a slice of an ImageStream,
`<stream[0xOFFSET:0xLENGTH]>`. archive/aff4l.py lists it as a volume.

An encrypted container (AFF4 Standard v1.2, as pyaff4 writes it) holds an aff4:EncryptedStream: 512-byte chunks in
bevies as an ImageStream's, each AES-XTS encrypted with its chunk number as the tweak, under a 256-bit key (two AES-128
keys) its key bags hold. An aff4:PasswordWrappedKeyBag wraps it (RFC 3394 AES key wrap) under PBKDF2-HMAC-SHA256 of
the password, its salt and iterations; an aff4:PublicKeyEncryptedKeyBag encrypts it to a certificate's RSA key (OAEP,
SHA-256 with MGF1-SHA-1, as pyaff4 writes it), opened with the certificate's private key. Aff4Decrypted is the
decrypted stream: another AFF4 container, opened as any is.
"""

from __future__ import annotations

import base64
import bisect
import hashlib
import io
import re
import struct
import threading
import zipfile
import zlib
from collections import OrderedDict
from urllib.parse import unquote

from . import seeking

AFF4 = "http://aff4.org/Schema#"
RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
PRESTD = "http://afflib.org/2009/aff4#"
SYMBOLIC_2012 = "http://afflib.org/2012/SymbolicStream#"
# Evimetry 2.x (before the standard): its names for what the standard renamed; the rest keep their local name
PRESTD_NAMES = {"map": "Map", "stream": "ImageStream", "chunk_size": "chunkSize", "chunks_in_segment": "chunksInSegment",
                "CompressionMethod": "compressionMethod", "make": "diskMake", "model": "diskModel",
                "serial": "diskSerial", "firmwareString": "diskFirmware", "deviceName": "diskDeviceName",
                "diskInterfaceType": "diskInterfaceType", "StartTime": "startTime", "EndTime": "endTime",
                "caseNotes": "CaseNotes"}
COMPRESSION = {
    "http://code.google.com/p/snappy/": "snappy", "https://github.com/google/snappy": "snappy",
    "https://code.google.com/p/lz4/": "lz4", "https://github.com/lz4/lz4": "lz4",
    "https://www.ietf.org/rfc/rfc1950.txt": "zlib", "http://www.zlib.net/": "zlib",
    "https://tools.ietf.org/html/rfc1951": "deflate", "https://www.ietf.org/rfc/rfc1951.txt": "deflate",
    AFF4 + "NullCompressor": "stored", AFF4 + "compression/stored": "stored",
}
FIRST_MEMBERS = {"container.description", "version.txt", "information.turtle"}
MAX_TURTLE = 64 << 20
MAX_CHUNK = 4 << 20                   # Evimetry writes 32 KiB chunks, pyaff4 32 KiB by default
MAX_CHUNKS_PER_SEGMENT = 1 << 16      # Evimetry 2,048, pyaff4 1,024
MAX_IDX = 64 << 20                    # a map's idx member: its targets' URNs
INDEX_CACHE = 64 << 20                # bytes of bevy indexes kept
MAX_MAP_ENTRIES = 50_000_000
MAX_TARGETS = 1 << 20
MAX_SIZE = 1 << 63
CACHE_BYTES = 256 << 20
TILE = 1 << 20
MAX_SIBLINGS = 64
SLICE = re.compile(r"([^\[\]]+)\[0x([0-9a-fA-F]{1,16}):0x([0-9a-fA-F]{1,16})\]")   # <stream[0xOFFSET:0xLENGTH]>
BLOCK_HASH_ORDER = ("md5", "sha1", "sha256", "sha512", "blake2b")      # in the block-map hash, pyaff4's order
BLOCK_HASH_SIZES = {"md5": 16, "sha1": 20, "sha256": 32, "sha512": 64, "blake2b": 64}
MAX_SEGMENT_HELD = 64 << 20
MAX_MAP_PATH = 1 << 20                # a map's mapPath member (a few bytes in every image seen)
ENCRYPTED_CHUNK = 512
MAX_KDF_ITERATIONS = 10_000_000       # pyaff4 writes 147,256
MAX_PASSWORD_BAGS = 8                 # password key bags tried, each up to MAX_KDF_ITERATIONS of PBKDF2
MAX_CERTIFICATE_BAGS = 64             # certificate key bags tried, each an RSA decryption
MAX_KEY_FILE = 1 << 20
MAX_RSA_BITS = 16384
KEY_BAG_PASSWORD = AFF4 + "PasswordWrappedKeyBag"
KEY_BAG_CERTIFICATE = AFF4 + "PublicKeyEncryptedKeyBag"           # a deflated zip segment up to this is decompressed once and kept
MAX_LOGICAL_ITEMS = 10_000_000
MAP_ENTRY = struct.Struct("<QQQI")
INDEX_ENTRY = struct.Struct("<QI")


class Aff4Error(Exception):
    pass


class Aff4ReadError(OSError):
    pass


# -- Turtle -------------------------------------------------------------------------------------------------------

_TOKEN = re.compile(r'''
    (?P<ws>\s+|\#[^\n]*)
  | (?P<iri><[^>\s]*>)
  | (?P<long>"""(?:[^"\\]|\\.|"(?!""))*""")
  | (?P<str>"(?:[^"\\\n]|\\.)*")
  | (?P<lang>@[A-Za-z]+(?:-[A-Za-z0-9]+)*)
  | (?P<dt>\^\^)
  | (?P<punct>[;,.\[\]()])
  | (?P<num>[+-]?(?:\d+\.\d*|\.\d+|\d+)(?:[eE][+-]?\d+)?)
  | (?P<name>(?:[A-Za-z][\w-]*)?:(?:[\w%-](?:[\w.%-]*[\w%-])?)?|[A-Za-z_]\w*)
''', re.X)
_ESCAPES = {"t": "\t", "n": "\n", "r": "\r", "b": "\b", "f": "\f", '"': '"', "'": "'", "\\": "\\"}


def _unescape(text: str) -> str:
    def one(m):
        e = m.group(1)
        if e[0] in "uU":
            return chr(int(e[1:], 16))
        return _ESCAPES.get(e, e)
    return re.sub(r"\\(u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|.)", one, text)


class Literal(str):
    """A literal's text, with its datatype IRI (or None)."""
    datatype: str | None = None


def parse_turtle(text: str) -> dict[str, dict[str, list]]:
    """The triples of a Turtle document, as {subject: {predicate: [object, ...]}}: IRIs as str, literals as Literal.
    The subset AFF4 writers use: @prefix and PREFIX, @base, IRIs, prefixed names, `a`, literals with a language or a
    datatype, numbers and booleans, `;` and `,`. Blank nodes and collections are refused."""
    tokens = []
    at = 0
    while at < len(text):
        m = _TOKEN.match(text, at)
        if not m:
            raise Aff4Error(f"information.turtle: not Turtle at character {at}")
        at = m.end()
        if m.lastgroup != "ws":
            tokens.append((m.lastgroup, m.group()))
    prefixes: dict[str, str] = {}
    base = ""
    graph: dict[str, dict[str, list]] = {}
    i = 0

    def take():
        nonlocal i
        if i >= len(tokens):
            raise Aff4Error("information.turtle: cut short")
        i += 1
        return tokens[i - 1]

    def iri(kind, value):
        if kind == "iri":
            ref = _unescape(value[1:-1])
            return ref if re.match(r"[A-Za-z][\w+.-]*:", ref) or not base else base + ref
        if kind == "name":
            if value == "a":
                return RDF_TYPE
            prefix, sep, local = value.partition(":")
            if sep and prefix in prefixes:
                return prefixes[prefix] + local
            raise Aff4Error(f"information.turtle: the prefix of {value!r} is not declared")
        raise Aff4Error(f"information.turtle: {value!r} where an IRI should be")

    def term():
        kind, value = take()
        if kind in ("str", "long"):
            out = Literal(_unescape(value[3:-3] if kind == "long" else value[1:-1]))
            if i < len(tokens) and tokens[i][0] == "lang":
                take()
            elif i < len(tokens) and tokens[i][0] == "dt":
                take()
                out.datatype = iri(*take())
            return out
        if kind == "num":
            out = Literal(value)
            out.datatype = "http://www.w3.org/2001/XMLSchema#" + ("integer" if re.fullmatch(r"[+-]?\d+", value)
                                                                  else "decimal")
            return out
        if kind == "name" and value in ("true", "false"):
            out = Literal(value)
            out.datatype = "http://www.w3.org/2001/XMLSchema#boolean"
            return out
        if kind == "punct":
            raise Aff4Error("information.turtle: blank nodes and collections are not read")
        return iri(kind, value)

    while i < len(tokens):
        kind, value = take()
        if kind == "name" and value.lower() in ("@prefix", "prefix") or kind == "lang" and value == "@prefix":
            name_kind, name = take()
            _, target = take()
            prefixes[name.rstrip(":")] = _unescape(target[1:-1])
            if value.startswith("@"):
                take()                              # the "."
            continue
        if kind == "lang" and value == "@base" or kind == "name" and value.lower() == "base":
            _, target = take()
            base = _unescape(target[1:-1])
            if value.startswith("@"):
                take()
            continue
        if kind == "punct":
            raise Aff4Error("information.turtle: blank nodes and collections are not read")
        subject = iri(kind, value)
        node = graph.setdefault(subject, {})
        while True:
            predicate = iri(*take())
            objects = node.setdefault(predicate, [])
            while True:
                objects.append(term())
                sep = take()
                if sep != ("punct", ","):
                    break
            if sep == ("punct", ";"):
                if i < len(tokens) and tokens[i] == ("punct", "."):
                    take()
                    break
                continue
            if sep == ("punct", "."):
                break
            raise Aff4Error(f"information.turtle: {sep[1]!r} after an object")
    return graph


# -- containers ---------------------------------------------------------------------------------------------------

def _prestd_index(raw: bytes, bevy_size: int) -> bytes:
    """Evimetry 2.x's bevy index, 32-bit chunk offsets from the second chunk on (the first starts at 0; the last runs
    to the bevy's end), as the standard's (64-bit offset, 32-bit length) entries."""
    offsets = struct.unpack(f"<{len(raw) // 4}I", raw[:len(raw) // 4 * 4])
    starts = ([0] if not offsets or offsets[0] != 0 else []) + list(offsets)
    out = bytearray()
    for i, start in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else bevy_size
        if start >= bevy_size or end < start:
            break
        out += INDEX_ENTRY.pack(start, end - start)
    return bytes(out)


def _from_prestd(graph: dict) -> dict:
    """Evimetry 2.x's graph in the standard's names: its afflib.org/2009 predicates and types renamed (PRESTD_NAMES,
    else the same local name in the standard's namespace)."""
    def name(iri):
        if isinstance(iri, str) and not isinstance(iri, Literal) and iri.startswith(PRESTD):
            local = iri[len(PRESTD):]
            return AFF4 + PRESTD_NAMES.get(local, local)
        return iri
    out = {}
    for subject, node in graph.items():
        renamed = out.setdefault(subject, {})
        for predicate, objects in node.items():
            values = [name(o) for o in objects] if predicate == RDF_TYPE else objects
            renamed.setdefault(name(predicate), []).extend(values)
    return out


def is_aff4(fh) -> bool:
    """A ZIP whose first member is one an AFF4 container starts with, or whose comment is an AFF4 volume URN."""
    try:
        fh.seek(0)
        head = fh.read(30)
        if len(head) < 30 or head[:4] != b"PK\x03\x04":
            return False
        length = struct.unpack_from("<H", head, 26)[0]
        if fh.read(length).decode("utf-8", "replace") in FIRST_MEMBERS:
            return True
        end = fh.seek(0, io.SEEK_END)
        fh.seek(max(0, end - 65557))
        tail = fh.read()
        at = tail.rfind(b"PK\x05\x06")
        return at >= 0 and tail[at + 22:at + 29] == b"aff4://"
    except OSError:
        return False


class _Container:
    """One .aff4 file: its members (stored ones by their data's offset) and its Turtle."""

    def __init__(self, fh, name: str):
        self.fh, self.name = fh, name
        try:
            self.zip = zipfile.ZipFile(fh)
        except (zipfile.BadZipFile, OSError, ValueError) as exc:
            raise Aff4Error(f"{name}: not a ZIP ({exc})") from None
        self.members = {unquote(info.filename): info for info in self.zip.infolist()}
        self.urn = self.zip.comment.rstrip(b"\0").decode("utf-8", "replace")
        if "information.turtle" not in self.members:
            raise Aff4Error(f"{name}: no information.turtle: not an AFF4 container")
        info = self.members["information.turtle"]
        if info.file_size > MAX_TURTLE:
            raise Aff4Error(f"{name}: information.turtle is {info.file_size} bytes, more than this reads")
        self.turtle = self.read("information.turtle").decode("utf-8", "replace")
        self.version = (self.read("version.txt", 1 << 16).decode("utf-8", "replace")
                        if "version.txt" in self.members else "")
        self._where: dict[str, tuple[int, int]] = {}

    def read(self, member: str, limit: int = MAX_TURTLE) -> bytes:
        """A member's bytes, never more than `limit`: the read itself is bounded, not only the size the ZIP declares
        (zipfile stops at the declared size too, and then fails its CRC; this does not lean on that)."""
        try:
            with self.zip.open(self.members[member]) as f:
                data = f.read(limit + 1)
        except (zipfile.BadZipFile, OSError, zlib.error, EOFError, RuntimeError, NotImplementedError) as exc:
            # RuntimeError: an encrypted member; NotImplementedError: a compression zipfile does not read
            raise Aff4ReadError(f"{self.name}: member {member} not read ({exc})") from None
        if len(data) > limit:
            raise Aff4ReadError(f"{self.name}: member {member} is more than {limit} bytes")
        return data

    def hash_member(self, member: str, limit: int, hashers: list) -> None:
        """Feed a member's bytes to `hashers` in pieces, never more than `limit` (an error past it)."""
        info = self.members[member]
        if info.file_size > limit:
            raise Aff4ReadError(f"{self.name}: member {member} is {info.file_size} bytes, more than {limit}")
        done = 0
        try:
            with self.zip.open(info) as f:
                while piece := f.read(1 << 20):
                    done += len(piece)
                    if done > limit:
                        raise Aff4ReadError(f"{self.name}: member {member} is more than {limit} bytes")
                    for h in hashers:
                        h.update(piece)
        except (zipfile.BadZipFile, OSError, zlib.error, EOFError, RuntimeError, NotImplementedError) as exc:
            raise Aff4ReadError(f"{self.name}: member {member} not read ({exc})") from None

    def member_for(self, urn: str, suffix: str = "") -> str | None:
        """The member holding `urn` + suffix: named by the whole URN, or (a logical image's, as pyaff4 writes them)
        by what follows the volume's URN and a "/"."""
        whole = unquote(urn) + suffix
        if whole in self.members:
            return whole
        volume = unquote(self.urn).rstrip("/") + "/"
        if self.urn and whole.startswith(volume) and whole[len(volume):] in self.members:
            return whole[len(volume):]
        return None

    def where(self, member: str) -> tuple[int, int]:
        """(file offset, length) of a stored member's data."""
        found = self._where.get(member)
        if found is None:
            info = self.members[member]
            if info.compress_type != zipfile.ZIP_STORED:
                raise Aff4ReadError(f"{self.name}: member {member} is compressed in the ZIP ({info.compress_type})")
            self.fh.seek(info.header_offset)
            head = self.fh.read(30)
            if len(head) < 30 or head[:4] != b"PK\x03\x04":
                raise Aff4ReadError(f"{self.name}: member {member}'s local header is not where the ZIP says")
            name_len, extra_len = struct.unpack_from("<HH", head, 26)
            found = (info.header_offset + 30 + name_len + extra_len, info.file_size)
            self._where[member] = found
        return found


def _literal(node: dict, predicate: str):
    values = node.get(AFF4 + predicate) or []
    return values[0] if values else None


def _int(node: dict, predicate: str, what: str, low: int = 0, high: int = MAX_SIZE) -> int:
    value = _literal(node, predicate)
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise Aff4Error(f"{what}: aff4:{predicate} is {value!r}, not a number") from None
    if not low <= number <= high:
        raise Aff4Error(f"{what}: aff4:{predicate} is {number}, past what this reads")
    return number


def _types(node: dict) -> set:
    return {t for t in node.get(RDF_TYPE, []) if not isinstance(t, Literal)}


# -- streams ------------------------------------------------------------------------------------------------------

class _Symbolic:
    def __init__(self, urn: str):
        self.urn = urn
        name = urn[len(AFF4):] if urn.startswith(AFF4) else urn[len(PRESTD):] if urn.startswith(PRESTD) else \
            "SymbolicStream" + urn[len(SYMBOLIC_2012):] if urn.startswith(SYMBOLIC_2012) else ""
        if urn.startswith(PRESTD) and re.fullmatch(r"[0-9A-Fa-f]{2}", name):
            name = "SymbolicStream" + name             # Evimetry 2.x's afflib.org/2009/aff4#FF
        if name == "Zero":
            self.pattern = b"\0"
        elif name == "UnknownData":
            self.pattern = b"UNKNOWN"
        elif name == "UnreadableData":
            self.pattern = b"UNREADABLEDATA"
        elif re.fullmatch(r"SymbolicStream[0-9A-Fa-f]{2}", name):
            self.pattern = bytes([int(name[-2:], 16)])
        else:
            raise Aff4Error(f"stream {urn}: not in any container of the set, and not a symbolic stream")
        tile = self.pattern * (TILE // len(self.pattern) + 1)
        self.tile = tile[:TILE] * 2                 # a tile of 1 MiB from offset 0, as pyaff4 repeats it, twice over

    def read(self, offset: int, length: int) -> bytes:
        if len(self.pattern) == 1:
            return self.pattern * length
        out = bytearray()
        while len(out) < length:
            at = (offset + len(out)) % TILE
            out += self.tile[at:at + min(length - len(out), TILE)]
        return bytes(out)


class _ImageStream:
    def __init__(self, disk, urn: str, node: dict, container: _Container):
        self.disk, self.urn, self.container = disk, urn, container
        self.size = _int(node, "size", urn)
        self.chunk = _int(node, "chunkSize", urn, 1, MAX_CHUNK)
        self.per_bevy = _int(node, "chunksInSegment", urn, 1, MAX_CHUNKS_PER_SEGMENT)
        method = _literal(node, "compressionMethod")
        self.compression = COMPRESSION.get(str(method)) if method is not None else "stored"
        if self.compression is None:
            raise Aff4Error(f"stream {urn}: compression {method} is not one this reads")
        self.hashes = {str(h.datatype or "").rpartition("#")[2].lower(): str(h)
                       for h in node.get(AFF4 + "hash", []) if isinstance(h, Literal)}

    def _index(self, bevy: int) -> tuple[int, int, bytes]:
        """A bevy's data (file offset, length) and its index, kept as the stored bytes, within INDEX_CACHE in all."""
        found = self.disk._index_get((self.urn, bevy))
        if found is None:
            name = self.container.member_for(self.urn, f"/{bevy:08d}")
            if name is None:
                raise Aff4ReadError(f"stream {self.urn}: bevy {bevy} is not in {self.container.name}")
            prestd = self.disk.prestd
            index_name = name + ("/index" if prestd else ".index")
            entry = 4 if prestd else INDEX_ENTRY.size
            if index_name not in self.container.members:
                raise Aff4ReadError(f"stream {self.urn}: bevy {bevy}'s index is not in {self.container.name}")
            declared = self.container.members[index_name].file_size
            if declared > self.per_bevy * entry:       # before reading it (the commit security review)
                raise Aff4ReadError(f"stream {self.urn}: bevy {bevy}'s index is {declared} bytes, more than "
                                    f"{self.per_bevy} chunks need")
            data_at, data_len = self.container.where(name)
            raw = self.container.read(index_name, self.per_bevy * entry)
            if prestd:
                raw = _prestd_index(raw, data_len)
            found = (data_at, data_len, raw)
            self.disk._index_put((self.urn, bevy), found)
        return found

    def block_hash_algos(self) -> dict[str, str]:
        """The algorithms this stream stores a hash of each chunk with (AFF4's hash-based imaging): name -> the member
        name pattern, `<stream>/NNNNNNNN.blockHash.<algo>` (the standard) or `.../NNNNNNNN/blockHash.<algo>`
        (Evimetry 2.x)."""
        found = {}
        for algo in BLOCK_HASH_ORDER:
            for pattern in ("{bevy:08d}.blockHash.{algo}", "{bevy:08d}/blockHash.{algo}"):
                if self.container.member_for(self.urn, "/" + pattern.format(bevy=0, algo=algo)) is not None:
                    found[algo] = pattern
                    break
        return found

    def stored_block_hash(self, number: int, algo: str, pattern: str) -> bytes | None:
        """The digest stored for chunk `number` with `algo`, or None when its bevy holds none."""
        bevy, k = divmod(number, self.per_bevy)
        key = (self.urn, "blockhash", algo, bevy)
        raw = self.disk._cache_get(key)
        if raw is None:
            member = self.container.member_for(self.urn, "/" + pattern.format(bevy=bevy, algo=algo))
            if member is None:
                return None
            size = BLOCK_HASH_SIZES[algo]
            raw = self.container.read(member, self.per_bevy * size)
            self.disk._cache_put(key, raw)
        size = BLOCK_HASH_SIZES[algo]
        return raw[k * size:(k + 1) * size] if (k + 1) * size <= len(raw) else None

    def stored(self, number: int) -> tuple[int, int]:
        """(file offset, length) of chunk `number` in its container."""
        bevy, k = divmod(number, self.per_bevy)
        data_at, data_len, raw = self._index(bevy)
        if (k + 1) * INDEX_ENTRY.size > len(raw):
            raise Aff4ReadError(f"stream {self.urn}: chunk {number} is not in bevy {bevy}'s index")
        offset, length = INDEX_ENTRY.unpack_from(raw, k * INDEX_ENTRY.size)
        if offset + length > data_len or length > self.chunk:
            raise Aff4ReadError(f"stream {self.urn}: chunk {number} lies past bevy {bevy}, or is longer than a "
                                f"chunk")
        return data_at + offset, length

    def chunk_data(self, number: int) -> bytes:
        key = (self.urn, number)
        cached = self.disk._cache_get(key)
        if cached is not None:
            return cached
        at, length = self.stored(number)
        with self.disk._io_lock:
            self.container.fh.seek(at)
            raw = self.container.fh.read(length)
        if len(raw) < length:
            raise Aff4ReadError(f"stream {self.urn}: chunk {number} is cut short")
        want = min(self.chunk, self.size - number * self.chunk)
        where = f"stream {self.urn}, chunk {number}"
        if length == self.chunk or self.compression == "stored":
            data = raw
        else:
            try:
                if self.compression == "snappy":
                    from dissect.util.compression import snappy

                    # The length it decompresses to, a varint first, read as dissect reads it (dissect decodes up
                    # to it): held to a chunk (the commit security review: a cap that read fewer bytes of it than
                    # dissect does could be passed)
                    said, k = 0, 0
                    while True:
                        if k >= len(raw) or k >= 10:
                            raise ValueError("its length is cut short or more than 10 bytes")
                        said |= (raw[k] & 0x7F) << (7 * k)
                        k += 1
                        if raw[k - 1] < 0x80:
                            break
                    if said > self.chunk:
                        raise ValueError(f"it says {said} bytes")
                    data = snappy.decompress(raw)
                elif self.compression == "lz4":
                    from .erofs import ErofsError, lz4_block

                    try:
                        data = lz4_block(raw, self.chunk)
                    except ErofsError as exc:
                        raise ValueError(str(exc)) from None
                elif self.compression == "zlib":
                    data = zlib.decompressobj().decompress(raw, self.chunk)
                else:
                    data = zlib.decompressobj(-15).decompress(raw, self.chunk)
            except (ValueError, IndexError, EOFError, ZeroDivisionError, zlib.error, struct.error) as exc:
                raise Aff4ReadError(f"{where} does not decompress ({self.compression}): {exc}") from None
            if len(data) > self.chunk:
                raise Aff4ReadError(f"{where} decompresses to {len(data)} bytes, more than the chunk size")
        if len(data) < want:
            raise Aff4ReadError(f"{where} holds {len(data)} bytes, not {want}")
        data = bytes(data[:want])
        self.disk._cache_put(key, data)
        return data

    def read(self, offset: int, length: int) -> bytes:
        if offset + length > self.size:
            raise Aff4ReadError(f"stream {self.urn}: bytes {offset} to {offset + length} asked for, past its "
                                f"{self.size}")
        out = bytearray()
        while len(out) < length:
            number, inside = divmod(offset + len(out), self.chunk)
            data = self.chunk_data(number)
            out += data[inside:inside + length - len(out)]
            if inside >= len(data):
                raise Aff4ReadError(f"stream {self.urn}: chunk {number} is short")
        return bytes(out)


class _Map:
    def __init__(self, disk, urn: str, node: dict, container: _Container):
        self.urn = urn
        self.size = _int(node, "size", urn)
        names = {member: container.member_for(urn, "/" + member) for member in ("map", "idx")}
        if self.size == 0 and not any(names.values()):   # an empty file's map: pyaff4 writes neither member
            names = None
        for member, name in (names or {}).items():
            if name is None:
                raise Aff4Error(f"map {urn}: no {member} member in {container.name}")
        for member, most in (("idx", MAX_IDX), ("map", MAX_MAP_ENTRIES * MAP_ENTRY.size)) if names else ():
            size = container.members[names[member]].file_size
            if size > most:                                 # before reading it (the commit security review)
                raise Aff4Error(f"map {urn}: its {member} is {size} bytes, more than this reads")
        targets = container.read(names["idx"], MAX_IDX).decode("utf-8", "replace").splitlines() if names else []
        if len(targets) > MAX_TARGETS:
            raise Aff4Error(f"map {urn}: {len(targets)} targets")
        raw = container.read(names["map"], MAX_MAP_ENTRIES * MAP_ENTRY.size) if names else b""
        count = len(raw) // MAP_ENTRY.size
        if count > MAX_MAP_ENTRIES:
            raise Aff4Error(f"map {urn}: {count} entries, more than this reads")
        entries = []
        for k in range(count):
            offset, length, target_offset, target = MAP_ENTRY.unpack_from(raw, k * MAP_ENTRY.size)
            if length == 0:
                continue
            if target >= len(targets):
                raise Aff4Error(f"map {urn}: entry {k} names target {target} of {len(targets)}")
            entries.append((offset, length, target_offset, target))
        entries.sort()
        self.problems = []
        kept = []
        for entry in entries:            # overlapping ranges: the later one starts where the earlier ends
            if kept and entry[0] < kept[-1][0] + kept[-1][1]:
                cut = kept[-1][0] + kept[-1][1] - entry[0]
                if cut >= entry[1]:
                    continue
                entry = (entry[0] + cut, entry[1] - cut, entry[2] + cut, entry[3])
                self.problems.append(f"map {urn}: overlapping ranges")
            kept.append(entry)
        self.entries = kept
        self.starts = [e[0] for e in kept]
        self.target_urns = [t.strip() for t in targets]
        self.targets = [disk._stream(t) for t in self.target_urns]
        gap = node.get(AFF4 + "mapGapDefaultStream")
        self.gap = disk._stream(str(gap[0])) if gap else _Symbolic(AFF4 + "Zero")

    def pieces(self, offset: int, length: int):
        """(stream, stream offset, length) covering [offset, offset + length)."""
        end = offset + length
        entries = self.entries
        k = bisect.bisect_right(self.starts, offset) - 1
        if k < 0 or offset >= entries[k][0] + entries[k][1]:
            k += 1                                      # the first entry at or after the offset
        while offset < end:
            if k < len(entries) and entries[k][0] <= offset:
                start, n, target_offset, target = entries[k]
                step = min(end, start + n) - offset
                yield self.targets[target], target_offset + offset - start, step
                k += 1
            else:                                       # a gap: the map's default stream, up to the next entry
                step = min(end, entries[k][0] if k < len(entries) else end) - offset
                yield self.gap, offset, step
            offset += step

    def read(self, offset: int, length: int) -> bytes:
        return b"".join(stream.read(at, n) for stream, at, n in self.pieces(offset, length))


class _EncryptedStream(_ImageStream):
    """An aff4:EncryptedStream: an ImageStream's bevies of 512-byte chunks, each AES-XTS encrypted with its number as
    the tweak (the last one padded to 512 bytes)."""

    def __init__(self, disk, urn: str, node: dict, container: _Container, key: bytes):
        super().__init__(disk, urn, node, container)
        if self.chunk != ENCRYPTED_CHUNK or self.compression != "stored":
            raise Aff4Error(f"encrypted stream {urn}: chunks of {self.chunk} bytes, {self.compression}; this reads "
                            f"{ENCRYPTED_CHUNK}-byte ones, stored")
        self.key = key

    def chunk_data(self, number: int) -> bytes:
        key = (self.urn, number)
        cached = self.disk._cache_get(key)
        if cached is not None:
            return cached
        at, length = self.stored(number)
        if length != ENCRYPTED_CHUNK:
            raise Aff4ReadError(f"encrypted stream {self.urn}: chunk {number} is {length} bytes, not "
                                f"{ENCRYPTED_CHUNK}")
        with self.disk._io_lock:
            self.container.fh.seek(at)
            raw = self.container.fh.read(length)
        if len(raw) < length:
            raise Aff4ReadError(f"encrypted stream {self.urn}: chunk {number} is cut short")
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        decryptor = Cipher(algorithms.AES(self.key), modes.XTS(number.to_bytes(16, "little"))).decryptor()
        data = (decryptor.update(raw) + decryptor.finalize())[:min(self.chunk, self.size - number * self.chunk)]
        self.disk._cache_put(key, data)
        return data


class _Slice:
    """Part of another stream: a hash-based logical image's block, `<stream[0xOFFSET:0xLENGTH]>`."""

    def __init__(self, base, offset: int, length: int, urn: str):
        if not isinstance(base, _ImageStream):          # not a map, a symbolic stream or another slice
            raise Aff4Error(f"block {urn}: a slice of something other than an ImageStream")
        if length > MAX_CHUNK:                          # a block: checked whole (the commit security review)
            raise Aff4Error(f"block {urn}: {length} bytes, longer than a block this reads")
        if offset + length > base.size:
            raise Aff4Error(f"block {urn}: past the end of its stream ({base.size} bytes)")
        self.base, self.offset, self.size, self.urn = base, offset, length, urn

    def read(self, offset: int, length: int) -> bytes:
        if offset + length > self.size:
            raise Aff4ReadError(f"block {self.urn}: bytes {offset} to {offset + length} asked for, past its "
                                f"{self.size}")
        return self.base.read(self.offset + offset, length)


class _Segment:
    """A logical image's file held as one zip member (a "zip segment"), stored or deflated."""

    def __init__(self, streams, urn: str, member: str, container: _Container, declared: int | None):
        self.streams, self.urn, self.member, self.container = streams, urn, member, container
        info = container.members[member]
        self.size = info.file_size
        self.method = "stored" if info.compress_type == zipfile.ZIP_STORED else \
            "deflated" if info.compress_type == zipfile.ZIP_DEFLATED else f"zip method {info.compress_type}"
        self.problem = None
        self._open = None                   # a large deflated member: open, and where it is
        if declared is not None and declared != self.size:
            self.problem = f"aff4:size says {declared} bytes, its zip member holds {self.size}"

    def read(self, offset: int, length: int) -> bytes:
        if offset + length > self.size:
            raise Aff4ReadError(f"file {self.urn}: bytes {offset} to {offset + length} asked for, past its "
                                f"{self.size}")
        if not length:
            return b""
        if self.method == "stored":
            at, _ = self.container.where(self.member)
            with self.streams._io_lock:
                self.container.fh.seek(at + offset)
                data = self.container.fh.read(length)
            if len(data) < length:
                raise Aff4ReadError(f"file {self.urn}: its zip member is cut short")
            return data
        if self.size <= MAX_SEGMENT_HELD:   # decompressed once, then kept with the chunks
            key = (self.urn, "segment")
            data = self.streams._cache_get(key)
            if data is None:
                with self.streams._io_lock:
                    data = self.container.read(self.member, self.size)
                if len(data) != self.size:
                    raise Aff4ReadError(f"file {self.urn}: its zip member holds {len(data)} bytes, not {self.size}")
                self.streams._cache_put(key, data)
            return data[offset:offset + length]
        try:    # a large deflated member: kept open and read forward (the commit security review: reopened for
            # each read, zipfile decompressed it from the start every time, quadratic over the file)
            with self.streams._io_lock:
                if self._open is None or offset < self._open.tell():
                    if self._open is not None:
                        self._open.close()
                    self._open = self.container.zip.open(self.container.members[self.member])
                self._open.seek(offset)
                data = self._open.read(length)
        except (zipfile.BadZipFile, OSError, zlib.error, EOFError, RuntimeError, NotImplementedError) as exc:
            self._open = None
            raise Aff4ReadError(f"file {self.urn}: its zip member not read ({exc})") from None
        if len(data) < length:
            raise Aff4ReadError(f"file {self.urn}: its zip member is cut short")
        return data


class _Empty:
    size = 0

    def read(self, offset: int, length: int) -> bytes:
        if offset or length:
            raise Aff4ReadError("an empty file: nothing to read")
        return b""


# -- the disk -----------------------------------------------------------------------------------------------------

class _Streams:
    """The containers of a set, their merged Turtle, and the streams it names (cached chunks and bevy indexes)."""

    def _load(self, fh, name: str, more=()):
        self.fh = fh
        self.containers = [_Container(fh, name)]
        for other_fh, other_name in more:
            self.containers.append(_Container(other_fh, other_name))
        self._lock, self._io_lock = threading.Lock(), threading.RLock()
        self._cache: OrderedDict = OrderedDict()
        self._cached = 0
        self._indexes: OrderedDict = OrderedDict()      # (stream, bevy) -> its index, within INDEX_CACHE bytes
        self._indexed = 0
        self.graph: dict[str, dict[str, list]] = {}
        self.where: dict[str, _Container] = {}          # stream URN -> its container
        for c in self.containers:
            graph = parse_turtle(c.turtle)
            for subject, node in graph.items():
                merged = self.graph.setdefault(subject, {})
                for predicate, objects in node.items():
                    merged.setdefault(predicate, []).extend(o for o in objects if o not in merged.get(predicate, []))
            volume = unquote(c.urn).rstrip("/") + "/"
            for member in c.members:
                if member.endswith(("/00000000", "/map")):
                    stream = member.rsplit("/", 1)[0]
                    if c.urn and not stream.startswith("aff4:"):   # named after the volume's URN (AFF4-L)
                        stream = volume + stream
                    self.where.setdefault(stream, c)
        # Evimetry 2.x, before the standard: its namespace and names, read as the standard's
        self.prestd = any(PRESTD in p for node in self.graph.values() for p in node)
        if self.prestd:
            self.graph = _from_prestd(self.graph)
        self._streams: dict[str, object] = {}


    def _stream(self, urn: str):
        if urn in self._streams:
            found = self._streams[urn]
            if found is None:
                raise Aff4Error(f"map {urn} names itself, directly or through another map")
            return found
        node = self.graph.get(urn, {})
        types = _types(node)
        held = self.where.get(unquote(urn))
        sliced = SLICE.fullmatch(urn)
        if AFF4 + "Map" in types:
            if held is None and _int(node, "size", urn) != 0:
                raise Aff4Error(f"map {urn}: in no container of the set (a striped set's other files beside it?)")
            self._streams[urn] = None                       # a map that names itself is refused below
            found = _Map(self, urn, node, held or self.containers[0])
        elif AFF4 + "EncryptedStream" in types:
            if held is None:
                raise Aff4Error(f"encrypted stream {urn}: in no container of the set")
            if getattr(self, "_xts_key", None) is None:
                raise Aff4Error(f"encrypted stream {urn}: no key")
            found = _EncryptedStream(self, urn, node, held, self._xts_key)
        elif AFF4 + "ImageStream" in types:
            if held is None:
                raise Aff4Error(f"stream {urn}: in no container of the set (a striped set's other files beside "
                                f"it?)")
            found = _ImageStream(self, urn, node, held)
        elif sliced:                                        # a block of a hash-based image: <stream[0xA:0xB]>
            if AFF4 + "ImageStream" not in _types(self.graph.get(sliced.group(1), {})):
                # checked before opening it (the commit security review: a base that was itself a slice recursed
                # once for each [0x..:0x..] a URN carried)
                raise Aff4Error(f"block {urn}: a slice of something other than an ImageStream")
            self._streams[urn] = None
            found = _Slice(self._stream(sliced.group(1)), int(sliced.group(2), 16), int(sliced.group(3), 16), urn)
        elif not types and node.get(AFF4 + "dataStream"):   # a block named by its hash: where its bytes are
            where = str(node[AFF4 + "dataStream"][0])
            if not SLICE.fullmatch(where):
                # only a slice, so hash nodes cannot chain (the commit security review: a chain thousands long
                # passed Python's recursion limit)
                raise Aff4Error(f"block {urn}: its aff4:dataStream {where} is not a slice of a stream")
            self._streams[urn] = None
            found = self._stream(where)
        elif AFF4 + "FileImage" in types or AFF4 + "ZipSegment" in types:
            found = self._segment(urn, node)
        else:
            found = _Symbolic(urn)
        self._streams[urn] = found
        return found

    def _segment(self, urn: str, node: dict):
        """A logical image's file that is neither a Map nor an ImageStream: its zip member."""
        declared = _literal(node, "size")
        declared = int(declared) if declared is not None and str(declared).isdigit() else None
        for c in self.containers:
            member = c.member_for(urn)
            if member is not None:
                return _Segment(self, urn, member, c, declared)
        if declared == 0:
            return _Empty()
        raise Aff4Error(f"file {urn}: no zip member holds it, and it is not a Map or an ImageStream")

    def _index_get(self, key):
        with self._lock:
            found = self._indexes.get(key)
            if found is not None:
                self._indexes.move_to_end(key)
            return found

    def _index_put(self, key, found):
        with self._lock:
            if key not in self._indexes:
                self._indexes[key] = found
                self._indexed += len(found[2])
                while self._indexed > INDEX_CACHE and len(self._indexes) > 1:
                    _, old = self._indexes.popitem(last=False)
                    self._indexed -= len(old[2])

    def _cache_get(self, key):
        with self._lock:
            data = self._cache.get(key)
            if data is not None:
                self._cache.move_to_end(key)
            return data

    def _cache_put(self, key, data: bytes):
        with self._lock:
            if key not in self._cache:
                self._cache[key] = data
                self._cached += len(data)
                while self._cached > CACHE_BYTES and len(self._cache) > 1:
                    _, old = self._cache.popitem(last=False)
                    self._cached -= len(old)


class Aff4Encrypted(Aff4Error):
    """The container is encrypted: Aff4Decrypted, with its password, gives the container inside."""


class Aff4Locked(Aff4Error, SystemExit):
    """An encrypted container with no password, or a wrong one: a SystemExit too, so the command line says why as
    open_any says any refusal, and a caller that asks for the password (the GUI) can tell it apart."""

    def __init__(self, *args):
        super().__init__(*args)
        # Exception.__init__ comes first in the MRO, so SystemExit's would never set `code`: without this the
        # command line exited 0 and said nothing
        self.code = args[0] if args else None


class Aff4Logical(Aff4Error):
    """The container is a logical image (files), not a disk: archive/aff4l.py reads it."""


class Aff4Disk(_Streams, io.RawIOBase):
    """The disk inside an AFF4 container (and the other containers of a striped set), as a seekable file object.
    `fh` is the open container; `more` the other containers' (fh, name) pairs."""

    def __init__(self, fh, name: str = "", more=()):
        self._load(fh, name, more)
        images = sorted(s for s, node in self.graph.items() if AFF4 + "Image" in _types(node)
                        and AFF4 + "FileImage" not in _types(node)       # a logical image's file (AFF4-L)
                        and (node.get(AFF4 + "dataStream") or AFF4 + "Map" in _types(node)))
        if not images:
            types = {t for node in self.graph.values() for t in _types(node)}
            if AFF4 + "EncryptedStream" in types:
                raise Aff4Encrypted("an encrypted AFF4 container")
            if AFF4 + "FileImage" in types or AFF4 + "Folder" in types:
                raise Aff4Logical("an AFF4 logical image (files, AFF4-L), not a disk")
            raise Aff4Error("no aff4:Image with a data stream in the container")
        self.image_urn = images[0]
        self.image = self.graph[self.image_urn]
        self.other_images = images[1:]
        stream_urn = str(self.image[AFF4 + "dataStream"][0]) if self.image.get(AFF4 + "dataStream") else \
            self.image_urn             # Evimetry 2.x: the image is its own map
        self.data = self._stream(stream_urn)
        if isinstance(self.data, _Symbolic):
            raise Aff4Error(f"the image's data stream {stream_urn} is symbolic")
        declared = _literal(self.image, "size")
        self.size = int(declared) if declared is not None and str(declared).isdigit() else self.data.size
        if self.size > MAX_SIZE:
            raise Aff4Error(f"a disk of {self.size} bytes")
        self.sector_size = 512
        block = _literal(self.image, "blockSize")
        if block is not None and str(block).isdigit() and int(block) in (512, 1024, 2048, 4096):
            self.sector_size = int(block)
        self.pos = 0
        self.cache_path = getattr(fh, "cache_path", None)
        self.allocated = None
        self.aff4_evidence = self._evidence()
        self._opened = True

    # -- what it records --------------------------------------------------------------------------------------

    def _evidence(self) -> dict:
        """What the container records about the device and the acquisition."""
        out: dict = {"image": self.image_urn, "files": len(self.containers)}
        for key in ("diskMake", "diskModel", "diskSerial", "diskFirmware", "diskInterfaceType", "diskDeviceName",
                    "acquisitionCompletionState"):
            value = _literal(self.image, key)
            if value is not None:
                out[key] = str(value)
        for subject, node in self.graph.items():
            types = _types(node)
            if AFF4 + "TimeStamps" in types:
                for key in ("startTime", "endTime"):
                    if _literal(node, key) is not None:
                        out.setdefault(key, str(_literal(node, key)))
            if AFF4 + "CaseDetails" in types or AFF4 + "CaseNotes" in types:
                for key in ("caseName", "caseNumber", "evidenceNumber", "examiner"):
                    if _literal(node, key) is not None:
                        out.setdefault(key, str(_literal(node, key)))
        streams = [s for s in self._all_streams() if isinstance(s, _ImageStream)]
        out["streams"] = [{"urn": s.urn, "size": s.size, "chunk_size": s.chunk, "compression": s.compression,
                           "hashes": s.hashes} for s in streams]
        tool = re.search(r"tool=(.*)", self.containers[0].version)
        if tool:
            out["tool"] = tool.group(1).strip()
        return out

    def _all_streams(self):
        seen = []
        todo = [self.data]
        while todo:
            s = todo.pop()
            if s in seen:
                continue
            seen.append(s)
            if isinstance(s, _Map):
                todo.extend(s.targets)
        return seen

    def describe(self) -> str:
        e = self.aff4_evidence
        kinds = sorted({s["compression"] for s in e["streams"]})
        parts = [f"AFF4 image ({'/'.join(kinds) or 'symbolic'}"
                 + (f", {e['files']} files of a striped set" if e["files"] > 1 else "")
                 + (f", by {e['tool']}" if e.get("tool") else "")]
        for key, label in (("diskMake", "make"), ("diskModel", "model"), ("diskSerial", "serial"),
                           ("startTime", "acquired"), ("acquisitionCompletionState", "completion")):
            if e.get(key):
                parts.append(f"{label} {e[key]!r}")
        if self.other_images:
            parts.append(f"{len(self.other_images)} more image(s) in the container: the first is read")
        return "; ".join(parts) + ")"

    @property
    def stats(self):
        return getattr(self.fh, "stats", None)

    # -- reading ----------------------------------------------------------------------------------------------

    def read_at(self, offset: int, length: int) -> bytes:
        length = max(0, min(length, self.size - offset))
        if isinstance(self.data, _Map):
            return self.data.read(offset, length)
        return self.data.read(offset, min(length, self.data.size - offset))

    def prefetch_ranges(self, ranges, progress=None) -> int:
        """Fetch the stored chunks behind disk ranges in one batch, per container."""
        wanted: dict[int, set] = {}
        for offset, length in ranges:
            offset, length = max(0, offset), min(length, self.size - max(0, offset))
            if length <= 0:
                continue
            pieces = self.data.pieces(offset, length) if isinstance(self.data, _Map) else [(self.data, offset,
                                                                                           length)]
            for stream, at, n in pieces:
                if not isinstance(stream, _ImageStream):
                    continue
                for number in range(at // stream.chunk, (at + n - 1) // stream.chunk + 1):
                    try:
                        where = stream.stored(number)
                    except Aff4ReadError:
                        continue
                    wanted.setdefault(id(stream.container), set()).add(where)
        total = 0
        for c in self.containers:
            spans = sorted(wanted.get(id(c), ()))
            if spans and hasattr(c.fh, "prefetch_ranges"):
                total += c.fh.prefetch_ranges(spans, progress) or 0
        return total

    def unread_sectors(self, offset: int, length: int) -> list[tuple[int, int]]:
        """(first sector, count) ranges in [offset, offset + length) the map lays over aff4:UnreadableData: what the
        acquisition could not read."""
        if not isinstance(self.data, _Map):
            return []
        offset, length = max(0, offset), max(0, min(length, self.size - max(0, offset)))
        out, at = [], offset
        for stream, _, n in self.data.pieces(offset, length):
            if isinstance(stream, _Symbolic) and stream.pattern == b"UNREADABLEDATA":
                first = at // self.sector_size
                out.append((first, -(-(at + n) // self.sector_size) - first))
            at += n
        return out

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.size, offset, whence)
        return self.pos

    def readinto(self, buffer):
        want = min(len(buffer), max(0, self.size - self.pos))
        data = self.read_at(self.pos, want) if want else b""
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)

    def close(self):
        # Only once opened: one refused half-way (a logical image, opened next as a volume) is collected, and
        # io.IOBase's finalizer calls close(), which must not close the caller's file under it
        for c in self.containers if getattr(self, "_opened", False) else ():
            try:
                c.fh.close()
            except Exception:
                pass
        super().close()


def sibling_names(name: str) -> list[str]:
    """The other files of a striped set a file may belong to: BASE_1.aff4, BASE_2.aff4, ... beside BASE_N.aff4."""
    m = re.match(r"(?s)(.*)_(\d+)(\.aff4)$", name, re.I)
    if not m:
        return []
    return [f"{m.group(1)}_{n}{m.group(3)}" for n in range(1, MAX_SIBLINGS + 1) if str(n) != m.group(2)]


# -- a logical image (AFF4-L) -------------------------------------------------------------------------------------

LOGICAL_TIMES = ("lastWritten", "lastAccessed", "recordChanged", "birthTime")
HASHES = {"md5": "md5", "sha1": "sha1", "sha256": "sha256", "sha512": "sha512", "blake2b": "blake2b"}


class Aff4LogicalImage(_Streams):
    """The files and folders of an AFF4-L container (and the rest of a striped set): `items` lists them, `open`
    gives one's data as a stream (`size`, `read(offset, length)`)."""

    def __init__(self, fh, name: str = "", more=()):
        self._load(fh, name, more)
        self.items = []
        for urn, node in self.graph.items():
            types = _types(node)
            folder = AFF4 + "Folder" in types
            if not folder and AFF4 + "FileImage" not in types:
                continue
            if len(self.items) >= MAX_LOGICAL_ITEMS:
                raise Aff4Error(f"more than {MAX_LOGICAL_ITEMS} files in the container")
            original = _literal(node, "originalFileName")
            size = _literal(node, "size")
            kind = "Map" if AFF4 + "Map" in types else "ImageStream" if AFF4 + "ImageStream" in types else \
                "folder" if folder else "zip segment"
            self.items.append({
                "urn": urn, "name": str(original) if original is not None else None, "folder": folder,
                "size": int(size) if size is not None and str(size).isdigit() else None, "stored_as": kind,
                "times": {k: str(_literal(node, k)) for k in LOGICAL_TIMES if _literal(node, k) is not None},
                "hashes": {str(h.datatype or "").rpartition("#")[2].lower(): str(h)
                           for h in node.get(AFF4 + "hash", []) if isinstance(h, Literal)}})
        self.items.sort(key=lambda i: (i["name"] or "", i["urn"]))
        tool = re.search(r"tool=(.*)", self.containers[0].version)
        self.tool = tool.group(1).strip() if tool else None
        self.version = " ".join(re.findall(r"(?:major|minor)=(\d+)", self.containers[0].version)).replace(" ", ".")

    def open(self, urn: str):
        """The data of the file `urn` names: a stream with `size` and `read(offset, length)`."""
        node = self.graph.get(urn, {})
        if AFF4 + "Folder" in _types(node) and AFF4 + "FileImage" not in _types(node):
            return _Empty()
        found = self._stream(urn)
        if isinstance(found, _Symbolic):
            raise Aff4Error(f"file {urn}: its data is not in the container")
        return found

    def verify(self, urn: str, item: dict):
        """(ok, text) for a file's data against what the container records: its aff4:hash values, and for a
        hash-based image each block against the SHA-512 it is named by; None when it records neither."""
        found = self.open(urn)
        checks, failed = [], []
        wanted = {k: v for k, v in item["hashes"].items() if k in HASHES}
        if wanted:
            digests = {k: hashlib.new(HASHES[k]) for k in wanted}
            for at in range(0, found.size, 1 << 20):
                block = found.read(at, min(1 << 20, found.size - at))
                for d in digests.values():
                    d.update(block)
            bad = [k for k, d in digests.items() if d.hexdigest() != wanted[k].lower()]
            if bad:
                failed.append(f"its recorded {', '.join(bad)} does not match")
            else:
                checks.append(f"recorded {', '.join(sorted(wanted))} match")
        if isinstance(found, _Map) and found.entries:
            blocks = bad = 0
            for target_urn, target in dict(zip(found.target_urns, found.targets)).items():   # each block once
                m = re.fullmatch(r"aff4:sha512:([A-Za-z0-9_-]+=*)", target_urn)
                if not m or not isinstance(target, _Slice):
                    # only a block (a slice, at most a chunk; the commit security review: a stream given a hash's
                    # name was read whole into memory)
                    continue
                blocks += 1
                try:
                    named = base64.urlsafe_b64decode(m.group(1))
                except ValueError:
                    named = None
                if hashlib.sha512(target.read(0, target.size)).digest() != named:
                    bad += 1
            if blocks:
                if bad:
                    failed.append(f"{bad} of {blocks} block(s) do not match the SHA-512 they are named by")
                else:
                    checks.append(f"{blocks} block(s) match the SHA-512 they are named by")
        if failed:
            return False, "; ".join(failed)
        return (True, "; ".join(checks)) if checks else None

    def describe(self) -> str:
        files = sum(1 for i in self.items if not i["folder"])
        return (f"AFF4 logical image (AFF4-L{', version ' + self.version if self.version else ''}"
                f"{', by ' + self.tool if self.tool else ''}; {files} file(s)"
                f"{', ' + str(len(self.containers)) + ' containers of a striped set' if len(self.containers) > 1 else ''})")

    def close(self):
        for c in self.containers:
            try:
                c.fh.close()
            except Exception:
                pass


def is_logical(fh) -> bool:
    """An AFF4 container that holds files (AFF4-L), not a disk."""
    if not is_aff4(fh):
        return False
    try:
        c = _Container(fh, "")
        types = {t for node in parse_turtle(c.turtle).values() for t in _types(node)}
    except (Aff4Error, OSError, ValueError):
        return False
    finally:
        fh.seek(0)
    return (AFF4 + "FileImage" in types or AFF4 + "Folder" in types) and AFF4 + "EncryptedStream" not in types


# -- an encrypted container ---------------------------------------------------------------------------------------

def _hex(node: dict, predicate: str, what: str) -> bytes:
    value = _literal(node, predicate)
    try:
        return bytes.fromhex(str(value))
    except (TypeError, ValueError):
        raise Aff4Error(f"{what}: aff4:{predicate} is not hex") from None


class Aff4Decrypted(_Streams, io.RawIOBase):
    """The container inside an encrypted AFF4 container, decrypted with `password` (its password key bags) or
    `private_key` (a PEM or DER private key: its certificate key bags), as a seekable file. Aff4Locked without
    either, or when neither opens a key bag."""

    def __init__(self, fh, name: str = "", password: str | None = None, private_key: bytes | None = None):
        self._load(fh, name)
        streams = sorted(s for s, node in self.graph.items() if AFF4 + "EncryptedStream" in _types(node))
        if len(streams) != 1:
            raise Aff4Error(f"{len(streams)} encrypted streams in the container: this reads one")
        node = self.graph[streams[0]]
        bags = [str(b) for b in node.get(AFF4 + "keyBag", []) if not isinstance(b, Literal)]
        kinds = {b: _types(self.graph.get(b, {})) for b in bags}
        by_password = [b for b in bags if KEY_BAG_PASSWORD in kinds[b]]
        by_certificate = [b for b in bags if KEY_BAG_CERTIFICATE in kinds[b]]
        self.key_bags = ["password" if KEY_BAG_PASSWORD in kinds[b] else "certificate" if KEY_BAG_CERTIFICATE in kinds[b]
                         else "unknown" for b in bags]
        if not by_password and not by_certificate:
            raise Aff4Error("an encrypted AFF4 container with no password or certificate key bag (" +
                            (", ".join(self.key_bags) or "none") + ")")
        if len(by_password) > MAX_PASSWORD_BAGS:
            raise Aff4Error(f"{len(by_password)} password key bags: this tries at most {MAX_PASSWORD_BAGS} (each "
                            f"costs a key derivation)")
        if len(by_certificate) > MAX_CERTIFICATE_BAGS:
            raise Aff4Error(f"{len(by_certificate)} certificate key bags: this tries at most {MAX_CERTIFICATE_BAGS}")
        self.unlocked_by = None
        self._xts_key = None
        if private_key is not None:
            if not by_certificate:
                raise Aff4Locked("a private key was given, but the container has no certificate key bag: its "
                                 "password is needed")
            key = _private_key(private_key)
            for bag in by_certificate:
                self._xts_key = self._decrypt_bag(self.graph[bag], bag, key)
                if self._xts_key is not None:
                    self.unlocked_by = "a certificate's private key"
                    break
            if self._xts_key is None:
                raise Aff4Locked("the private key opens none of the encrypted AFF4 container's certificate key bags")
        elif password is not None:
            if not by_password:
                raise Aff4Locked("the container has no password key bag: its certificate's private key is needed "
                                 "(`cdexp unlock DISK -v image --keyfile KEY.pem`)")
            for bag in by_password:
                self._xts_key = self._unwrap(self.graph[bag], bag, password)
                if self._xts_key is not None:
                    self.unlocked_by = "its password"
                    break
            if self._xts_key is None:
                raise Aff4Locked("the password unwraps none of the encrypted AFF4 container's password key bags")
        else:
            needed = " or ".join((["its password"] if by_password else [])
                                 + (["its certificate's private key (--keyfile KEY.pem)"] if by_certificate else []))
            raise Aff4Locked(f"an encrypted AFF4 container: {needed} is needed (`cdexp unlock DISK -v image` asks "
                             f"for it, or the GUI's Image password)")
        self.data = self._stream(streams[0])
        self.size = self.data.size
        self.pos = 0
        self.cache_path = getattr(fh, "cache_path", None)
        self.sector_size = 512
        self.allocated = None
        self._opened = True

    @property
    def stats(self):
        return getattr(self.fh, "stats", None)

    @staticmethod
    def _unwrap(node: dict, bag: str, password: str) -> bytes | None:
        from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap

        salt = _hex(node, "salt", bag)
        wrapped = _hex(node, "wrappedKey", bag)
        iterations = _int(node, "iterations", bag, 1, MAX_KDF_ITERATIONS)
        size = _int(node, "keySizeInBytes", bag, 1, 64)
        if size != 32 or len(wrapped) != 40:
            raise Aff4Error(f"key bag {bag}: a {size}-byte key ({len(wrapped)} wrapped): this reads 32 (AES-128-XTS)")
        kek = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, size)
        try:
            return aes_key_unwrap(kek, wrapped)
        except InvalidUnwrap:
            return None

    @staticmethod
    def _decrypt_bag(node: dict, bag: str, key) -> bytes | None:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding

        wrapped = _hex(node, "wrappedKey", bag)
        size = _int(node, "keySizeInBytes", bag, 1, 64)
        if size != 32:
            raise Aff4Error(f"key bag {bag}: a {size}-byte key: this reads 32 (AES-128-XTS)")
        if len(wrapped) != key.key_size // 8:
            return None                     # encrypted to another key's size: not this key's
        try:
            found = key.decrypt(wrapped, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA256(),
                                                      label=None))
        except ValueError:
            return None
        return found if len(found) == size else None

    def describe(self) -> str:
        return (f"encrypted AFF4 container (AES-128-XTS; key bags: {', '.join(self.key_bags)}; unlocked with "
                f"{self.unlocked_by})")

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.size, offset, whence)
        return self.pos

    def readinto(self, buffer):
        want = min(len(buffer), max(0, self.size - self.pos))
        data = self.data.read(self.pos, want) if want else b""
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)

    def close(self):
        for c in self.containers if getattr(self, "_opened", False) else ():
            try:
                c.fh.close()
            except Exception:
                pass
        super().close()


def _private_key(data: bytes):
    """An RSA private key from PEM or DER bytes (not itself encrypted)."""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import load_der_private_key, load_pem_private_key

    if len(data) > MAX_KEY_FILE:
        raise Aff4Error(f"the private key file is {len(data)} bytes, more than a key's")
    try:
        key = (load_pem_private_key if b"-----BEGIN" in data else load_der_private_key)(data, password=None)
    except TypeError:
        raise Aff4Error("the private key file is itself encrypted: give it decrypted (`openssl pkey -in KEY -out "
                        "PLAIN.pem`)") from None
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise Aff4Error(f"not a private key file this reads ({exc})") from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise Aff4Error("the private key is not an RSA key: AFF4's certificate key bags are RSA")
    if key.key_size > MAX_RSA_BITS:
        raise Aff4Error(f"a {key.key_size}-bit RSA key: this reads up to {MAX_RSA_BITS}")
    return key


def is_encrypted(fh) -> bool:
    """An encrypted AFF4 container (an aff4:EncryptedStream)."""
    if not is_aff4(fh):
        return False
    try:
        c = _Container(fh, "")
        return any(AFF4 + "EncryptedStream" in _types(node) for node in parse_turtle(c.turtle).values())
    except (Aff4Error, OSError, ValueError):
        return False
    finally:
        fh.seek(0)
