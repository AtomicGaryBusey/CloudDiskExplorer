"""macOS bills of materials (.bom): the files a package installed, beside its receipt.

A BOM is a "BOMStore": a big-endian header (magic, version 1, block count, the block table's offset and length, the
variables' offset and length); a block table (a count, then each block's offset and length); and named variables,
each a block number. `Paths` is a B+tree ("tree", version 1, the root node's block, the node size, the path count):
a node is (is_leaf u16, count u16, forward u32, backward u32) and `count` pairs of block numbers. In a branch the
first of a pair is a child node; in a leaf it is the path's info (an ID and the block of its details) and the second
is its name (the parent's ID and a NUL-terminated name), so a full path is built by following the parents up to the
root, ".". The details: type (1 file, 2 folder, 3 symbolic link, 4 device), architecture, mode (with its file type
bits), user and group IDs, modification time (seconds since 1970, UTC), size, checksum (for a device, its device
number), and a symbolic link's target.

Read as bom(5), lsbom(8) and Apple's mkbom output show it (no format document is published); checked against lsbom on
macOS 27: every path, mode, owner, size, time, checksum and link target. `Size64` is a tree of the files of 4 GiB or
more: each leaf pair is a block holding the 64-bit size and a block holding the number of the file's details block.
Not read: `HLIndex` (hard links) and `VIndex`, and a fat binary's per-architecture records after a file's details.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

MAGIC = b"BOMStore"
MAX_BOM = 256 << 20
MAX_BLOCKS = 1 << 24
MAX_PATHS = 1 << 22
MAX_NODES = 1 << 22
MAX_DEPTH = 64
MAX_NAME = 4096
MAX_PATH = 64 << 10
MAX_PATH_TOTAL = 1 << 28
TYPES = {1: "file", 2: "dir", 3: "symlink", 4: "device"}


class BomError(ValueError):
    pass


@dataclass
class BomEntry:
    path: str            # "." for the root, "./Library/..." below it, as lsbom prints them
    kind: str            # file, dir, symlink, device, or "type N"
    mode: int
    uid: int
    gid: int
    mtime: int           # seconds since 1970, UTC
    size: int
    checksum: int        # a device's device number
    link: str | None
    arch: int


class Bom:
    def __init__(self, raw: bytes):
        if len(raw) > MAX_BOM:
            raise BomError(f"{len(raw)} bytes, larger than {MAX_BOM}")
        if len(raw) < 32 or raw[:8] != MAGIC:
            raise BomError("not a bill of materials (no BOMStore header)")
        self.raw = raw
        version, nblocks, index_at, index_len, vars_at, vars_len = struct.unpack_from(">6I", raw, 8)
        if version != 1:
            raise BomError(f"BOMStore version {version}, not 1")
        count = self._u32(index_at, "the block table")
        if count > MAX_BLOCKS or 4 + count * 8 > index_len or index_at + 4 + count * 8 > len(raw):
            raise BomError(f"the block table's {count} blocks do not fit in it")
        self.nblocks = count
        self.table = index_at + 4          # the table stays in the file's bytes, read per block
        self.vars: dict[str, int] = {}
        n = self._u32(vars_at, "the variables")
        at = vars_at + 4
        for _ in range(n):
            if at + 5 > len(raw) or at + 5 > vars_at + vars_len:
                raise BomError("the variables run past their space")
            block, length = struct.unpack_from(">IB", raw, at)
            name = raw[at + 5:at + 5 + length]
            if len(name) < length:
                raise BomError("a variable's name runs past the file")
            self.vars[name.decode("latin-1")] = block
            at += 5 + length

    def _u32(self, at: int, what: str) -> int:
        if at < 0 or at + 4 > len(self.raw):
            raise BomError(f"{what} lie past the end of the file")
        return struct.unpack_from(">I", self.raw, at)[0]

    def block(self, n: int, need: int = 0) -> bytes:
        if not 0 < n < self.nblocks:
            raise BomError(f"block {n} is not in the block table ({self.nblocks} blocks)")
        at, length = struct.unpack_from(">II", self.raw, self.table + n * 8)
        if at + length > len(self.raw) or length < need:
            raise BomError(f"block {n} ({length} bytes at {at}) does not fit or is too short")
        return self.raw[at:at + length]

    def tree(self, name: str) -> tuple[int, int] | None:
        """A tree variable's (root node block, path count); None if the BOM has no such variable."""
        if name not in self.vars:
            return None
        head = self.block(self.vars[name], 21)
        if head[:4] != b"tree":
            raise BomError(f"{name} is not a tree")
        _version, root, _node_size, paths = struct.unpack_from(">4I", head, 4)
        return root, paths

    def leaves(self, root: int):
        """Each leaf pair (first, second) of the tree at `root`, in order: down the first children to the leftmost
        leaf, then along the leaves' forward links."""
        node, depth = root, 0
        while True:
            raw = self.block(node, 12)
            is_leaf, count = struct.unpack_from(">HH", raw, 0)
            if is_leaf:
                break
            if not count or 12 + 8 > len(raw):
                raise BomError(f"tree node {node} is a branch with no children")
            node = struct.unpack_from(">I", raw, 12)[0]
            depth += 1
            if depth > MAX_DEPTH:
                raise BomError(f"the tree is more than {MAX_DEPTH} levels deep")
        seen, pairs = set(), 0
        while node:
            if node in seen or len(seen) >= MAX_NODES:
                raise BomError(f"the leaves loop or are too many (at block {node})")
            seen.add(node)
            raw = self.block(node, 12)
            is_leaf, count, forward = struct.unpack_from(">HHI", raw, 0)
            if not is_leaf:
                raise BomError(f"tree node {node}, linked as a leaf, is a branch")
            if 12 + count * 8 > len(raw):
                raise BomError(f"tree node {node}'s {count} entries do not fit in it")
            pairs += count          # counted as read: leaves sharing bytes must not multiply the work
            if pairs > MAX_PATHS:
                raise BomError(f"the tree's leaves hold more than {MAX_PATHS} entries")
            for i in range(count):
                yield struct.unpack_from(">II", raw, 12 + i * 8)
            node = forward

    def entries(self) -> list[BomEntry]:
        """Every path of `Paths`, in the tree's order (lsbom's)."""
        found = self.tree("Paths")
        if found is None:
            raise BomError("no Paths tree")
        root, _ = found
        large = self.sizes64()
        rows = []
        for info, name in self.leaves(root):
            if len(rows) >= MAX_PATHS:
                raise BomError(f"more than {MAX_PATHS} paths")
            head = self.block(info, 8)
            pid, details = struct.unpack_from(">II", head, 0)
            raw = self.block(name, 5)
            parent = struct.unpack_from(">I", raw, 0)[0]
            text = raw[4:4 + MAX_NAME].split(b"\0", 1)[0].decode("utf-8", "surrogateescape")
            d = self.block(details, 31)
            kind, _unknown, arch, mode, uid, gid, mtime, size, _unknown2, checksum, link_len = struct.unpack_from(
                ">BBHHIIIIBII", d, 0)
            link = None
            if kind == 3 and link_len:
                link = d[31:31 + link_len].split(b"\0", 1)[0].decode("utf-8", "surrogateescape")
            rows.append((pid, parent, text, BomEntry("", TYPES.get(kind, f"type {kind}"), mode, uid, gid, mtime,
                                                     large.get(details, size), checksum, link, arch)))
        names = {}
        for pid, parent, text, _ in rows:
            names.setdefault(pid, (parent, text))         # a repeated ID: its first record names the folder
        paths: dict[int, str] = {}
        total = 0
        for _pid, parent, text, entry in rows:
            base = self._path(parent, names, paths) if parent else None
            entry.path = text if base is None else f"{base}/{text}"
            total += len(entry.path)
            if total > MAX_PATH_TOTAL:
                raise BomError(f"its paths come to more than {MAX_PATH_TOTAL} characters")
        # lsbom's order: depth first from each top record (a parent of 0), each folder's children in the tree's
        # order. Rows by their place in the tree, so a repeated ID keeps every record.
        children: dict[int, list[int]] = {}
        for i, (_pid, parent, _text, _entry) in enumerate(rows):
            children.setdefault(parent if parent in names else 0, []).append(i)
        out, stack, done, opened = [], list(reversed(children.get(0, []))), set(), set()
        while stack:
            i = stack.pop()
            if i in done:
                continue
            done.add(i)
            out.append(rows[i][3])
            pid = rows[i][0]
            if pid not in opened:
                opened.add(pid)
                stack.extend(reversed(children.get(pid, [])))
        out.extend(row[3] for i, row in enumerate(rows) if i not in done)       # in a parent loop
        return out

    @staticmethod
    def _path(pid: int, names: dict, paths: dict) -> str:
        """The path of `pid`, from its parents' (kept in `paths`, so each folder's is built once)."""
        chain, seen = [], set()
        while pid in names and pid not in paths:
            if pid in seen or len(seen) > MAX_DEPTH * 64:
                raise BomError(f"path {pid}'s parents loop")
            seen.add(pid)
            chain.append(pid)
            pid = names[pid][0]
        base = paths.get(pid, f"(unknown parent {pid})" if pid else None)      # 0: the top
        for p in reversed(chain):
            text = names[p][1]
            base = text if base is None else f"{base}/{text}"
            if len(base) > MAX_PATH:
                raise BomError(f"path {p} is longer than {MAX_PATH}")
            paths[p] = base
        return base

    def sizes64(self) -> dict[int, int]:
        """`Size64`: {details block: 64-bit size} of the files of 4 GiB or more."""
        found = self.tree("Size64")
        if found is None:
            return {}
        out = {}
        for size_block, details_block in self.leaves(found[0]):
            if len(out) >= MAX_PATHS:
                raise BomError(f"Size64 lists more than {MAX_PATHS} files")
            out[struct.unpack_from(">I", self.block(details_block, 4), 0)[0]] = struct.unpack_from(
                ">Q", self.block(size_block, 8), 0)[0]
        return out


def read(raw: bytes) -> list[BomEntry]:
    """A BOM's entries, in lsbom's order."""
    return Bom(raw).entries()


_REVERSED = bytes(int(f"{b:08b}"[::-1], 2) for b in range(256))


def _reverse32(n: int) -> int:
    return int(f"{n:032b}"[::-1], 2)


class Cksum:
    """POSIX cksum's CRC (the checksum a BOM records for a file; `cksum` on macOS gives the same): CRC-32 with the
    polynomial 0x04C11DB7, most significant bit first, over the data and then its length (least significant byte
    first, no zero bytes past the highest one), complemented. Computed with zlib's reflected CRC-32 over bit-reversed
    bytes, so a file is checked at zlib's speed."""

    def __init__(self):
        self.value = 0xFFFFFFFF      # zlib.crc32's state for a register of 0
        self.length = 0

    def update(self, data: bytes) -> None:
        self.value = zlib.crc32(data.translate(_REVERSED), self.value)
        self.length += len(data)

    def digest(self) -> int:
        n, tail = self.length, bytearray()
        while n:
            tail.append(n & 0xFF)
            n >>= 8
        value = zlib.crc32(bytes(tail).translate(_REVERSED), self.value)
        return _reverse32(value ^ 0xFFFFFFFF) ^ 0xFFFFFFFF
