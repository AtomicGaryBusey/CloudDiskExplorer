"""ZFS objects: an object set's dnodes, an object's blocks through its indirect levels, and ZAP objects.

An object set (objset_phys_t) begins with its meta-dnode: a dnode whose data is the array of the set's dnodes, 512
bytes a slot (a dnode may take more slots: dn_extra_slots). A dnode (dnode_phys_t) gives its type, its indirect
block size (1 << indblkshift), its levels, its block pointers (nblkptr of them, from byte 64), its data block size
(datablkszsec sectors), its last block id, and a bonus buffer after the block pointers. Block `id` at level 0 is
reached from the top level down: each indirect block holds (1 << indblkshift) / 128 block pointers.

A ZAP object maps names to integers (or arrays of them). Its first block's first word says which form: a micro ZAP
(1 << 63 | 3), names of up to 49 bytes with one 64-bit value each in 64-byte entries; or a fat ZAP (1 << 63 | 1), a
header and pointer table in block 0 and leaf blocks of 24-byte chunks: entry chunks naming a chain of array chunks
for the name and another for the value (big-endian integers). Every leaf's entries are listed: no hashing is needed
to list them all.

Bounds, since every number here is the image's: at most MAX_LEVELS indirect levels, MAX_ZAP_ENTRIES names a ZAP, a
chunk chain at most as long as its leaf has chunks, and blocks only within an object's maxblkid.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from . import blkptr

DNODE_SLOT = 512
MAX_LEVELS = 8
MAX_ZAP_ENTRIES = 1_000_000
MAX_ZAP_BLOCKS = 65_536       # blocks of one fat ZAP read (the commit review of d6948fc0: maxblkid is the image's)
MAX_DATA = 64 << 20           # bytes of one object read whole by data() (packed configs, small system objects)
ZBT_LEAF, ZBT_HEADER, ZBT_MICRO = 1 << 63, (1 << 63) + 1, (1 << 63) + 3
ZAP_MAGIC, LEAF_MAGIC = 0x2F52AB2AB, 0x2AB1EAF
CHUNK, CHUNK_ENTRY, CHUNK_ARRAY, CHUNK_FREE = 24, 252, 251, 253


class DmuError(ValueError):
    pass


@dataclass
class Dnode:
    type: int
    indblkshift: int
    nlevels: int
    blkptrs: list
    datablksz: int
    maxblkid: int
    bonustype: int
    bonus: bytes
    raw: bytes


def parse_dnode(raw: bytes, order: str = "little") -> Dnode:
    if len(raw) < DNODE_SLOT:
        raise DmuError("a dnode is 512 bytes")
    e = "<" if order == "little" else ">"
    (kind, indshift, nlevels, nblkptr, bonustype, _ck, _comp, _flags, datasec, bonuslen, extra) = struct.unpack_from(
        e + "8BHHB", raw, 0)
    maxblkid, = struct.unpack_from(e + "Q", raw, 16)
    if not 1 <= nblkptr <= 3 or nlevels > MAX_LEVELS:
        if kind == 0:
            return Dnode(0, 0, 0, [], 0, 0, 0, b"", raw)
        raise DmuError(f"a dnode with {nblkptr} block pointers and {nlevels} levels")
    # an indirect block holds 2**indshift / 128 block pointers: a shift of 1 to 6 holds none, and the walk's shift was
    # -1, a ValueError (the engineering review's D-513)
    if datasec * 512 > blkptr.MAX_BLOCK or indshift > 17 or 0 < indshift < 7:
        raise DmuError(f"a dnode's block size {datasec * 512} or indirect shift {indshift} past ZFS's own limits")
    size = DNODE_SLOT * (1 + extra)
    bps = [blkptr.parse(raw[64 + 128 * i:192 + 128 * i], order) for i in range(nblkptr)]
    bonus_at = 64 + 128 * nblkptr
    bonus = raw[bonus_at:min(bonus_at + bonuslen, size, len(raw))]
    return Dnode(kind, indshift, nlevels, bps, datasec * 512, maxblkid, bonustype, bonus, raw[:size])


class ObjectSet:
    """An object set from its root block pointer: its meta-dnode and the objects it holds."""

    def __init__(self, read_at, bp: blkptr.BlockPointer, problems: list | None = None, key=None,
                 salt: bytes | None = None):
        """`key`: an encrypted dataset's crypt.DatasetKey, for its encrypted blocks. `salt`: the pool's checksum salt,
        for blocks checksummed by BLAKE3 (blkptr.verify)."""
        self.read_at, self.problems, self.key = read_at, problems if problems is not None else [], key
        self.salt = salt
        block = blkptr.read(read_at, bp, self.problems, key, salt=salt)
        self.order = "little" if bp.little else "big"
        if key is not None:     # the root of the encrypted tree: its MACs before any pointer in it is followed
            from . import crypt

            if not bp.little:
                raise DmuError("a big-endian object set with native encryption: not read yet")
            if not crypt.objset_macs_hold(key, block):
                raise DmuError("the object set's MACs do not hold (damaged, or not this dataset's key): refused")
        self.meta = parse_dnode(block[:DNODE_SLOT], self.order)
        self.os_type, = struct.unpack_from("<Q" if bp.little else ">Q", block, 512 + 192)
        self._cache: dict = {}

    def block(self, dnode: Dnode, blkid: int) -> bytes:
        """Level-0 block `blkid` of an object: its logical bytes (zeros for a hole)."""
        if blkid > dnode.maxblkid:
            raise DmuError(f"block {blkid} past the object's last ({dnode.maxblkid})")
        per = (1 << dnode.indblkshift) // 128 if dnode.indblkshift else 1
        top = dnode.nlevels - 1
        index = blkid >> (top * (per.bit_length() - 1)) if top else blkid
        if index >= len(dnode.blkptrs):
            return bytes(dnode.datablksz)
        bp = dnode.blkptrs[index]
        for level in range(top, 0, -1):
            if bp.hole:
                return bytes(dnode.datablksz)
            self._placed(dnode, bp, level)
            key = bytes(bp.raw)
            ind = self._cache.get(key)
            if ind is None:
                ind = blkptr.read(self.read_at, bp, self.problems, getattr(self, "key", None),
                                  salt=getattr(self, "salt", None))
                if getattr(self, "key", None) is not None:      # its children's MACs, before one is followed
                    import hmac

                    from .crypt import indirect_mac
                    if not bp.encrypted or not hmac.compare_digest(indirect_mac(ind), bp.raw[112:128]):
                        raise DmuError("an indirect block's MAC of the blocks below it does not hold: refused")
                if len(self._cache) > 256:
                    self._cache.clear()
                self._cache[key] = ind
            shift = (level - 1) * (per.bit_length() - 1)
            slot = (blkid >> shift) & (per - 1)
            bp = blkptr.parse(ind[slot * 128:slot * 128 + 128], self.order)
        if bp.hole:
            return bytes(dnode.datablksz)
        self._placed(dnode, bp, 0)
        return blkptr.read(self.read_at, bp, self.problems, getattr(self, "key", None), salt=getattr(self, "salt", None))

    def _placed(self, dnode: Dnode, bp: blkptr.BlockPointer, level: int) -> None:
        """A pointer must say the level of the place it is read from and its object's type, as OpenZFS writes every
        one; what the pointer says is the image's, so a pointer that claims another (to pass as a type that is not
        encrypted, or as an indirect block) is refused (the commit review of 69386a6a). With a dataset key, a level-0
        block of an encrypted object type must be ciphertext, judged by the dnode's type, not the pointer's."""
        if bp.embedded:
            if level:
                raise DmuError("an embedded block pointer above level 0")
        elif bp.level != level or bp.type != dnode.type:
            raise DmuError(f"a block pointer of type {bp.type} at level {bp.level} where its object (type "
                           f"{dnode.type}) has level {level}: refused")
        if level == 0 and getattr(self, "key", None) is not None and blkptr._encrypted_type(dnode.type) and \
                not bp.ciphertext:
            raise DmuError("a block of an encrypted object that is not encrypted, in a dataset with native "
                           "encryption: refused")

    def dnode(self, number: int) -> Dnode:
        size = self.meta.datablksz or 16384
        at = number * DNODE_SLOT
        data = self.block(self.meta, at // size)
        return parse_dnode(data[at % size:at % size + DNODE_SLOT * 8], self.order)

    def data(self, dnode: Dnode, limit: int) -> bytes:
        """An object's first `limit` bytes, from its level-0 blocks (at most MAX_DATA: a length is the image's)."""
        if limit > MAX_DATA:
            raise DmuError(f"an object of {limit} bytes to read whole (at most {MAX_DATA})")
        out = bytearray()
        blkid = 0
        while len(out) < limit and blkid <= dnode.maxblkid:
            out += self.block(dnode, blkid)
            blkid += 1
        return bytes(out[:limit])

    def zap(self, dnode: Dnode) -> dict:
        """A ZAP object's names and values: an int, or a list of ints, or bytes for a byte array."""
        first = self.block(dnode, 0)
        kind = int.from_bytes(first[:8], "little" if self.order == "little" else "big")
        if kind == ZBT_MICRO:
            return _micro(first, self.order)
        if kind != ZBT_HEADER:
            raise DmuError(f"not a ZAP (block type {kind:#x})")
        e = "<" if self.order == "little" else ">"
        magic, = struct.unpack_from(e + "Q", first, 8)
        if magic != ZAP_MAGIC:
            raise DmuError("a fat ZAP's magic does not hold")
        out: dict = {}
        if dnode.maxblkid > MAX_ZAP_BLOCKS:
            raise DmuError(f"a ZAP of {dnode.maxblkid + 1} blocks (at most {MAX_ZAP_BLOCKS})")
        for blkid in range(1, dnode.maxblkid + 1):
            leaf = self.block(dnode, blkid)
            if int.from_bytes(leaf[:8], self.order) != ZBT_LEAF:
                continue
            _leaf(leaf, self.order, out)
            if len(out) > MAX_ZAP_ENTRIES:
                raise DmuError(f"more than {MAX_ZAP_ENTRIES} names in a ZAP")
        return out


def _micro(block: bytes, order: str) -> dict:
    e = "<" if order == "little" else ">"
    out = {}
    for at in range(64, len(block) - 63, 64):
        value, cd = struct.unpack_from(e + "QI", block, at)
        name = block[at + 14:at + 64].split(b"\0", 1)[0]
        if name:
            out[name.decode("utf-8", "surrogateescape")] = value
    return out


def _leaf(block: bytes, order: str, out: dict) -> None:
    e = "<" if order == "little" else ">"
    magic, = struct.unpack_from(e + "I", block, 24)
    if magic != LEAF_MAGIC:
        raise DmuError("a ZAP leaf's magic does not hold")
    shift = len(block).bit_length() - 1
    hash_entries = 1 << (shift - 5)
    chunks_at = 48 + 2 * hash_entries
    nchunks = (len(block) - chunks_at) // CHUNK

    def chunk(i: int) -> bytes:
        if not 0 <= i < nchunks:
            raise DmuError(f"a ZAP chunk {i} outside its leaf")
        return block[chunks_at + i * CHUNK:chunks_at + (i + 1) * CHUNK]

    used: set = set()           # each array chunk belongs to one chain: a crafted leaf cannot replay one chain from
    # many entries, or a chain into itself, to multiply its output (the commit review of d6948fc0)

    def array(first: int, length: int) -> bytes:
        data, i, steps = bytearray(), first, 0
        while len(data) < length:
            c = chunk(i)
            if c[0] != CHUNK_ARRAY:
                raise DmuError("a ZAP array chain reaches a chunk that is not an array")
            if i in used:
                raise DmuError("a ZAP array chunk reached twice (a chain that loops, or two that share it)")
            used.add(i)
            data += c[1:22]
            i, = struct.unpack_from(e + "H", c, 22)
            steps += 1
            if steps > nchunks:
                raise DmuError("a ZAP array chain loops")
        return bytes(data[:length])

    for i in range(nchunks):
        c = chunk(i)
        if c[0] != CHUNK_ENTRY:
            continue
        intlen = c[1]
        name_chunk, name_len, value_chunk, value_count = struct.unpack_from(e + "HHHH", c, 4)
        name = array(name_chunk, name_len).rstrip(b"\0").decode("utf-8", "surrogateescape")
        if intlen not in (1, 2, 4, 8):
            raise DmuError(f"a ZAP value of {intlen}-byte integers")
        raw = array(value_chunk, intlen * value_count)
        if intlen == 1:
            out[name] = raw
        else:
            values = [int.from_bytes(raw[k:k + intlen], "big") for k in range(0, len(raw), intlen)]
            out[name] = values[0] if len(values) == 1 else values
