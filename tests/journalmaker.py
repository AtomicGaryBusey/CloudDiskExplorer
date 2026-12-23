"""Small systemd journal files, made from the documented format (https://systemd.io/JOURNAL_FILE_FORMAT/) with invented
messages: synthetic, not journald's. test_systemdjournal.py has systemd's own journalctl list and verify them where it
is installed, so their hashes, hash tables, chains and counts are all filled in."""

import lzma
import struct

FILE_ID, MACHINE, BOOT, SEQUENCE_ID = (bytes([n]) * 16 for n in (0x11, 0x22, 0x33, 0x44))
M32, M64 = 0xFFFFFFFF, (1 << 64) - 1
OBJECT_FLAG = {"xz": 1, "lz4": 2, "zstd": 4}
HEADER_FLAG = {"xz": 1, "lz4": 2, "zstd": 8}


def _rot(x, k):
    return (x << k | x >> 32 - k) & M32


def jenkins(data: bytes) -> int:
    """Bob Jenkins' lookup3 hashlittle2, its two halves as journald joins them."""
    a = b = c = 0xDEADBEEF + len(data) & M32
    if not data:
        return c << 32 | b
    data, words = data.ljust((len(data) + 11) // 12 * 12, b"\0"), None
    words = struct.unpack(f"<{len(data) // 4}I", data)
    for n in range(0, len(words), 3):
        a, b, c = (a + words[n]) & M32, (b + words[n + 1]) & M32, (c + words[n + 2]) & M32
        if n + 3 < len(words):
            a = (a - c & M32) ^ _rot(c, 4); c = c + b & M32
            b = (b - a & M32) ^ _rot(a, 6); a = a + c & M32
            c = (c - b & M32) ^ _rot(b, 8); b = b + a & M32
            a = (a - c & M32) ^ _rot(c, 16); c = c + b & M32
            b = (b - a & M32) ^ _rot(a, 19); a = a + c & M32
            c = (c - b & M32) ^ _rot(b, 4); b = b + a & M32
    for x, y, k in (("c", "b", 14), ("a", "c", 11), ("b", "a", 25), ("c", "b", 16), ("a", "c", 4), ("b", "a", 14),
                    ("c", "b", 24)):
        v = {"a": a, "b": b, "c": c}
        v[x] = (v[x] ^ v[y]) - _rot(v[y], k) & M32
        a, b, c = v["a"], v["b"], v["c"]
    return c << 32 | b


def siphash(data: bytes, key: bytes) -> int:
    k0, k1 = struct.unpack("<QQ", key)
    v = [k0 ^ 0x736F6D6570736575, k1 ^ 0x646F72616E646F6D, k0 ^ 0x6C7967656E657261, k1 ^ 0x7465646279746573]

    def rot(x, n):
        return (x << n | x >> 64 - n) & M64

    def rounds(n):
        for _ in range(n):
            v[0] = v[0] + v[1] & M64; v[1] = rot(v[1], 13) ^ v[0]; v[0] = rot(v[0], 32)
            v[2] = v[2] + v[3] & M64; v[3] = rot(v[3], 16) ^ v[2]
            v[0] = v[0] + v[3] & M64; v[3] = rot(v[3], 21) ^ v[0]
            v[2] = v[2] + v[1] & M64; v[1] = rot(v[1], 17) ^ v[2]; v[2] = rot(v[2], 32)

    tail = data[len(data) // 8 * 8:].ljust(7, b"\0") + bytes([len(data) & 255])
    for word, in struct.iter_unpack("<Q", data[:len(data) // 8 * 8] + tail):
        v[3] ^= word
        rounds(2)
        v[0] ^= word
    v[2] ^= 0xFF
    rounds(4)
    return v[0] ^ v[1] ^ v[2] ^ v[3]


def lz4(data: bytes) -> bytes:
    """An LZ4 block with matches (the first earlier place of each four bytes), its last 12 bytes as literals."""
    def run(n):
        return b"" if n < 15 else b"\xff" * ((n - 15) // 255) + bytes([(n - 15) % 255])

    out, seen, start, i = b"", {}, 0, 0
    while i < len(data) - 12:
        at = seen.setdefault(data[i:i + 4], i)
        if at == i or i - at > 65535:
            i += 1
            continue
        n = 4
        while i + n < len(data) - 5 and data[at + n] == data[i + n]:
            n += 1
        out += bytes([min(i - start, 15) << 4 | min(n - 4, 15)]) + run(i - start) + data[start:i]
        out += struct.pack("<H", i - at) + run(n - 4)
        i = start = i + n
    return out + bytes([min(len(data) - start, 15) << 4]) + run(len(data) - start) + data[start:]


def packed(how: str, data: bytes) -> bytes:
    if how == "xz":
        return lzma.compress(data, check=lzma.CHECK_NONE)
    if how == "lz4":
        return struct.pack("<Q", len(data)) + lz4(data)
    try:
        from compression import zstd
        return zstd.compress(data)
    except ImportError:
        import zstandard
        return zstandard.ZstdCompressor().compress(data)


class Maker:
    """add() entries, then bytes(). `where` keeps each entry's offset, `arrays` each global array's, `data` each
    payload's."""

    def __init__(self, compact=False, keyed=True, compress=None, threshold=64, buckets=16):
        self.compact, self.keyed, self.compress, self.threshold = compact, keyed, compress, threshold
        self.buf = bytearray(272)
        self.where, self.arrays, self.data, self.names = [], [], {}, {}
        self.count = dict.fromkeys(("objects", "entries", "data", "fields", "arrays"), 0)
        self.depth = [0, 0]
        self.array_used = self.array_room = 0
        self.stats: list = []
        self.tables = [self._object(kind, bytes(16 * buckets)) + 16 for kind in (4, 5)]
        self.buckets = buckets

    def _object(self, kind, body, flags=0) -> int:
        self.buf += bytes(-len(self.buf) % 8)
        at = len(self.buf)
        self.buf += struct.pack("<BB6xQ", kind, flags, 16 + len(body)) + body
        self.count["objects"] += 1
        self.tail = at
        return at

    def _u64(self, at, value=None):
        if value is not None:
            struct.pack_into("<Q", self.buf, at, value)
        return struct.unpack_from("<Q", self.buf, at)[0]

    def _hash(self, data):
        return siphash(data, FILE_ID) if self.keyed else jenkins(data)

    def _chain(self, table, digest, at):
        bucket = self.tables[table] + 16 * (digest % self.buckets)
        if not self._u64(bucket):
            self._u64(bucket, at)
        else:
            self._u64(self._u64(bucket + 8) + 24, at)
            depth, walk = 0, self._u64(bucket)
            while walk != at:
                walk, depth = self._u64(walk + 24), depth + 1
            self.depth[table] = max(self.depth[table], depth)
        self._u64(bucket + 8, at)

    def _value(self, payload: bytes) -> int:
        if payload in self.data:
            return self.data[payload]
        flags, stored = 0, payload
        if self.compress and len(payload) >= self.threshold:
            flags, stored = OBJECT_FLAG[self.compress], packed(self.compress, payload)
        digest = self._hash(payload)
        at = self._object(1, struct.pack("<QQQQQQ", digest, 0, 0, 0, 0, 0) + bytes(8 * self.compact) + stored, flags)
        self.count["data"] += 1
        self._chain(0, digest, at)
        name = payload.partition(b"=")[0]
        if name not in self.names:
            digest = self._hash(name)
            self.names[name] = self._object(2, struct.pack("<QQQ", digest, 0, 0) + name)
            self.count["fields"] += 1
            self._chain(1, digest, self.names[name])
        self._u64(at + 32, self._u64(self.names[name] + 32))
        self._u64(self.names[name] + 32, at)
        self.data[payload] = at
        return at

    def _array(self, room) -> int:
        self.count["arrays"] += 1
        return self._object(6, bytes(8 + room * (4 if self.compact else 8)))

    def _put(self, array, n, entry):
        struct.pack_into("<I" if self.compact else "<Q", self.buf, array + 24 + n * (4 if self.compact else 8), entry)

    def add(self, fields, realtime, monotonic=1_000_000, boot=BOOT, link=True):
        """An entry; with link=False the object is written and no array or value leads to it, as when journald stops
        between the two."""
        payloads = [name.encode() + b"=" + (value if isinstance(value, bytes) else value.encode())
                    for name, value in fields]
        places = sorted((self._value(p), p) for p in payloads)
        xor = 0
        for _, p in places:
            xor ^= jenkins(p)
        items = b"".join(struct.pack("<I", at) if self.compact else struct.pack("<QQ", at, self._u64(at + 16))
                         for at, _ in places)
        self.sequence = len(self.where) + 1
        entry = self._object(3, struct.pack("<QQQ16sQ", self.sequence, realtime, monotonic, boot, xor) + items)
        self.where.append(entry)
        if not link:
            return entry
        self.count["entries"] += 1
        self.stats.append((self.sequence, realtime, monotonic, boot, entry))
        if self.array_used == self.array_room:
            self.array_used, self.array_room = 0, self.array_room * 2 or 4
            new = self._array(self.array_room)
            if self.arrays:
                self._u64(self.arrays[-1] + 16, new)
            self.arrays.append(new)
        self._put(self.arrays[-1], self.array_used, entry)
        self.array_used += 1
        for at, _ in places:                            # each value's own list: its first entry, then arrays of 4
            n = self._u64(at + 56)
            if not n:
                self._u64(at + 40, entry)
            else:
                last, more = self._u64(at + 48), (n - 1) // 4
                if (n - 1) % 4 == 0:
                    new = self._array(4)
                    if not last:
                        self._u64(at + 48, new)
                    else:
                        while self._u64(last + 16):
                            last = self._u64(last + 16)
                        self._u64(last + 16, new)
                    last = new
                else:
                    for _ in range(more):
                        last = self._u64(last + 16)
                self._put(last, (n - 1) % 4, entry)
                if self.compact:
                    struct.pack_into("<II", self.buf, at + 64, last, (n - 1) % 4 + 1)
            self._u64(at + 56, n + 1)
        return entry

    def bytes(self, state=0) -> bytes:
        self.buf += bytes(-len(self.buf) % 8)
        c, first, last = self.count, self.stats[0], self.stats[-1]
        size = 16 * self.buckets
        head = struct.pack("<8sIIB7x16s16s16s16s", b"LPKSHHRH", 2,
                           4 * self.keyed | 16 * self.compact | HEADER_FLAG.get(self.compress, 0), state, FILE_ID,
                           MACHINE, last[3], SEQUENCE_ID)
        head += struct.pack("<23Q", 272, len(self.buf) - 272, self.tables[0], size, self.tables[1], size, self.tail,
                            c["objects"], c["entries"], last[0], first[0], self.arrays[0], first[1], last[1], last[2],
                            c["data"], c["fields"], 0, c["arrays"], *self.depth,
                            self.arrays[-1] | self.array_used << 32, last[4])
        return head + bytes(self.buf[272:])
