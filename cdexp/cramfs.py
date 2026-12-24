"""CramFS (the compressed read-only file system of older embedded Linux: router and set-top firmware, initrds),
read by cdexp's own reader: its files, folders, symbolic links and device nodes, their mode, owner and group, and
their contents.

Read as the Linux kernel's ``include/uapi/linux/cramfs_fs.h`` and ``fs/cramfs/inode.c`` describe it, and checked on
images util-linux's ``mkfs.cramfs`` made, in both byte orders (tests/fixtures/make-flashfs.sh):

- The superblock is at byte 0, or at 512 when the image was padded for a boot loader (offsets and the size then
  still count from the image's start; the CRC covers the superblock on, not the padding): magic 0x28cd3d45 in the byte
  order of the computer that made it (big-endian images come from MIPS and PowerPC devices), the image's size,
  flags, "Compressed ROMFS", a CRC32 of the whole image (with its own field zero), and the root inode.
- An inode is 12 bytes of bit fields (mode 16, uid 16, size 24, gid 8, name length in 4-byte units 6, offset in
  4-byte units 26), laid out from the low bits on a little-endian image and from the high bits on a big-endian one,
  then its name. A folder's offset is its first child's inode and its size the bytes of its children's inodes; a
  file's or link's offset is an array of block pointers (each the end of its block), then the blocks, each 4 KiB
  of data compressed with zlib, stored as it is (bit 31) or, where flagged, a hole (an empty block).
- With the superblock's flag 0x800 (cramfs-tools' extension, in Linux's own format: images made to be run in place),
  a pointer with bit 30 set says where its block starts, its other 30 bits times 4: a stored block is 4 KiB there (a
  file's last: what is left of the size), a compressed one its length in 2 bytes, then its data. A pointer without
  the bit still ends its block, which starts where the block before it ended. Read as the header
  ``include/uapi/linux/cramfs_fs.h`` gives the flags and as the kernel's ``cramfs_read_folio`` reads them (its code
  in Linux 7.0.0-1028's cramfs module); checked only on images cdexp's tests make: mkfs.cramfs writes none.
- There are no times (the kernel shows 1970; cdexp leaves them empty rather than invent one), no hard links (mkfs.cramfs stores identical files once, so two entries
  can share their data), and gid keeps only its low 8 bits.

Not read: a direct, stored last block of a file whose size is a whole number of blocks (Linux reads it as zeros
though the pointer names data: said, with where it is), and the LZO and LZ4 blocks of patched kernels: nothing in
such a block says what it is, so it is refused as one that does not inflate. A block that starts with XZ's magic
(which no zlib stream does) says so, and is read as one XZ stream, its own checks holding; which patched kernels
wrote such blocks is not established, and this was tried only on images cdexp's tests make.
"""

from __future__ import annotations

import io
import lzma
import stat
import struct
import zlib
from dataclasses import dataclass, field

from .names import escape_component
from .unread import reason

MAGIC = 0x28CD3D45
SIGNATURE = b"Compressed ROMFS"
BLOCK = 4096
SUPER = 76                                        # superblock bytes: 64, then the root inode (12)
FLAG_FSID_V2, FLAG_HOLES, FLAG_SHIFTED_ROOT = 0x1, 0x100, 0x400
FLAG_EXT_BLOCK_POINTERS = 0x800
UNCOMPRESSED, DIRECT = 1 << 31, 1 << 30
XZ_MAGIC = b"\xfd7zXZ\x00"
MAX_XZ_MEMORY = 1 << 27                           # what an XZ block's header may ask for (xz -9 asks for 65 MiB)
MAX_ENTRIES = 1_000_000
MAX_DEPTH = 256
MAX_FILE = 1 << 24                                # sizes are 24 bits
CHECK_CRC_UP_TO = 256 << 20


class CramfsError(Exception):
    pass


@dataclass
class Entry:
    path: str
    name: str
    kind: str                     # file | dir | symlink | other
    size: int
    ref: int = 0                  # the byte offset of its inode
    runs: list = field(default_factory=list)
    btime: int | None = None
    mtime: int | None = None
    ctime: int | None = None
    atime: int | None = None
    link: str | None = None
    attributes: int | None = None  # the POSIX mode
    uid: int | None = None
    gid: int | None = None
    data: int = 0                 # where its block pointers (a file, a link) or children (a folder) start
    rdev: int | None = None


def find_super(fh) -> tuple[int, str] | None:
    """(superblock offset, byte order "<" or ">") when the volume is CramFS; None otherwise."""
    for at in (0, 512):
        try:
            fh.seek(at)
            head = fh.read(32)
        except (OSError, ValueError):
            return None
        if len(head) < 32 or head[16:32] != SIGNATURE:
            continue
        for order in ("<", ">"):
            if struct.unpack_from(order + "I", head, 0)[0] == MAGIC:
                return at, order
    return None


def is_cramfs(fh) -> bool:
    return find_super(fh) is not None


def _inode(raw: bytes, order: str) -> tuple[int, int, int, int, int, int]:
    """(mode, uid, size, gid, name length in bytes, offset in bytes) of a 12-byte inode."""
    w0, w1, w2 = struct.unpack(order + "III", raw)
    if order == "<":
        mode, uid = w0 & 0xFFFF, w0 >> 16
        size, gid = w1 & 0xFFFFFF, w1 >> 24
        namelen, offset = w2 & 0x3F, w2 >> 6
    else:                                          # big-endian bit fields: the first field in the high bits
        mode, uid = w0 >> 16, w0 & 0xFFFF
        size, gid = w1 >> 8, w1 & 0xFF
        namelen, offset = w2 >> 26, w2 & 0x3FFFFFF
    return mode, uid, size, gid, namelen * 4, offset * 4


def _inflate(raw: bytes, i: int) -> bytes:
    """Block `i`'s data: zlib, or an XZ stream where it starts with XZ's magic."""
    if raw.startswith(XZ_MAGIC):
        xz = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=MAX_XZ_MEMORY)
        try:
            block = xz.decompress(raw, BLOCK + 1)
        except lzma.LZMAError as exc:
            raise CramfsError(f"block {i} is XZ and does not decompress ({exc})") from None
        if not xz.eof:
            raise CramfsError(f"block {i} is XZ, and cut short or longer than {BLOCK} bytes")
        return block
    try:
        # whole, so its Adler-32 is checked: at most 8 KiB in, so at most about 8 MiB out
        return zlib.decompress(raw)
    except zlib.error as exc:
        raise CramfsError(f"its data does not inflate ({exc}): block {i} is damaged, or a patched kernel's (LZO, "
                          f"LZ4), which carries no mark of its compression and is not read") from None


def _kind(mode: int) -> str:
    if stat.S_ISDIR(mode):
        return "dir"
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISLNK(mode):
        return "symlink"
    return "other"


class CramFS:
    tells_no_answer = True      # `unreadable` has an unread.NoAnswer for what the source did not answer for

    def __init__(self, fh):
        found = find_super(fh)
        if found is None:
            raise CramfsError("no CramFS superblock")
        self.fh, (self.base, self.order) = fh, found
        fh.seek(self.base)
        sb = fh.read(SUPER)
        if len(sb) < SUPER:
            raise CramfsError("the superblock is cut short")
        self.size, self.flags = struct.unpack_from(self.order + "II", sb, 4)
        self.crc, self.edition, self.blocks, self.files = struct.unpack_from(self.order + "IIII", sb, 32)
        self.label = sb[48:64].split(b"\0", 1)[0].decode("utf-8", "replace")
        if self.flags & ~0x0FFF:
            raise CramfsError(f"feature flags {self.flags:#x} this reader does not know")
        mode, uid, size, gid, _namelen, offset = _inode(sb[64:76], self.order)
        if not stat.S_ISDIR(mode):
            raise CramfsError("the root inode is not a folder")
        self.problems: list[str] = []
        self.unreadable: dict[str, str] = {}
        self.root_entry = Entry("/", "", "dir", 0, self.base + 64, attributes=mode, uid=uid, gid=gid, data=offset)
        self._root_size = size
        self._by_ref = {self.root_entry.ref: self.root_entry}
        self._entries: list[Entry] | None = None

    def describe(self) -> str:
        endian = "big-endian" if self.order == ">" else "little-endian"
        name = f" \"{self.label}\"" if self.label else ""
        return f"CramFS file system{name} ({endian}, {self.files} files)"

    def checksum(self) -> str:
        """"good", "wrong", or why it was not checked (the CRC32 of the whole image, its own field zero)."""
        if not self.flags & FLAG_FSID_V2:
            return "not kept (an image older than the version 2 superblock)"
        if self.size > CHECK_CRC_UP_TO:
            return f"not checked (over {CHECK_CRC_UP_TO} bytes)"
        if self.size <= self.base:
            # read(-N) reads to the end: the whole volume under a crafted superblock (the engineering review's D-506)
            return "wrong (its size is not past the superblock's offset)"
        self.fh.seek(self.base)                    # from the superblock to the size (counted from the image's start)
        data = bytearray(self.fh.read(self.size - self.base))
        if len(data) < self.size - self.base:
            return "wrong (the image is cut short)"
        data[32:36] = b"\0\0\0\0"
        return "good" if zlib.crc32(data) == self.crc else "wrong"

    def _read(self, at: int, length: int) -> bytes:
        self.fh.seek(at)                           # offsets count from the image's start, padding included
        data = self.fh.read(length)
        if len(data) < length:
            raise CramfsError(f"{length} bytes at {at} run past the end of the image")
        return data

    def _children(self, folder: Entry, size: int):
        """(entry) of each inode in a folder's span: read from its own offsets, never from where a file handle is."""
        at, end = folder.data, folder.data + size
        if size and (at < self.base + SUPER or end > self.size):
            raise CramfsError(f"its entries ({size} bytes at {at}) lie outside the image")
        while at < end:
            raw = self._read(at, 12)
            mode, uid, fsize, gid, namelen, offset = _inode(raw, self.order)
            if not namelen or at + 12 + namelen > end:
                raise CramfsError(f"the entry at {at} runs past its folder")
            name = self._read(at + 12, namelen).rstrip(b"\0")
            yield at, name, mode, uid, fsize, gid, offset
            at += 12 + namelen

    def entries(self) -> list[Entry]:
        if self._entries is not None:
            return self._entries
        out: list[Entry] = []
        stack = [(self.root_entry, self._root_size, 0)]
        walked = {self.root_entry.data}
        while stack:
            folder, size, depth = stack.pop()
            try:
                for at, name, mode, uid, fsize, gid, offset in self._children(folder, size):
                    text = escape_component(name.decode("utf-8", "backslashreplace"))
                    path = f"{folder.path.rstrip('/')}/{text}"
                    kind = _kind(mode)
                    entry = Entry(path, text, kind, 0 if kind == "dir" else fsize if kind != "other" else 0, at, attributes=mode, uid=uid, gid=gid, data=offset,
                                  rdev=fsize if stat.S_ISCHR(mode) or stat.S_ISBLK(mode) else None)
                    if kind == "symlink":
                        try:
                            entry.link = self._contents(entry)[:4096].decode("utf-8", "surrogateescape")
                        except CramfsError as exc:
                            self.problems.append(f"{path}: link target not read ({exc})")
                    out.append(entry)
                    self._by_ref[entry.ref] = entry
                    if len(out) > MAX_ENTRIES:
                        self.problems.append(f"more than {MAX_ENTRIES} entries: the rest not listed")
                        self._entries = out
                        return out
                    if kind == "dir" and fsize:
                        if offset in walked:
                            self.problems.append(f"{path}: its entries were listed already (a loop); not again")
                        elif depth >= MAX_DEPTH:
                            self.problems.append(f"{path}: folders nested deeper than {MAX_DEPTH}; not listed")
                        else:
                            walked.add(offset)
                            stack.append((entry, fsize, depth + 1))
            except (CramfsError, OSError) as exc:
                self.unreadable[folder.path] = reason(exc)
                self.problems.append(f"{folder.path}: not listed to its end ({exc})")
        self._entries = out
        return out

    def entry(self, ref: int) -> Entry:
        if self._entries is None:
            self.entries()
        found = self._by_ref.get(ref)
        if found is None:
            raise CramfsError(f"no inode at {ref}")
        return found

    def _contents(self, entry: Entry) -> bytes:
        """A file's or link's bytes: its blocks, through the block pointers."""
        size = entry.size
        if not size:
            return b""
        if size > MAX_FILE:
            raise CramfsError(f"a size of {size}, more than 24 bits hold")
        count = -(-size // BLOCK)
        if entry.data < self.base + SUPER or entry.data + 4 * count > self.size:
            raise CramfsError(f"its block pointers (at {entry.data}) lie outside the image")
        pointers = struct.unpack(f"{self.order}{count}I", self._read(entry.data, 4 * count))
        out = bytearray()
        start = entry.data + 4 * count
        extended = self.flags & FLAG_EXT_BLOCK_POINTERS
        for i, pointer in enumerate(pointers):
            want = min(BLOCK, size - i * BLOCK)
            stored = extended and pointer & UNCOMPRESSED
            if extended and pointer & DIRECT:
                start, end = self._direct(i, pointer, size, stored)
            else:
                end = pointer & ~(UNCOMPRESSED | DIRECT) if extended else pointer
            if end == start:                       # an empty block: a hole, zeros
                out += bytes(want)
                continue
            if not start < end <= self.size or end - start > 2 * BLOCK:
                raise CramfsError(f"block {i} ({start} to {end}) lies outside the image")
            raw = self._read(start, end - start)
            if stored:
                block = raw
            else:
                block = _inflate(raw, i)
            if len(block) != want:
                raise CramfsError(f"block {i} is {len(block)} bytes, not {want}")
            out += block
            start = end
        return bytes(out)

    def _direct(self, i: int, pointer: int, size: int, stored: int) -> tuple[int, int]:
        """(start, end) of block `i`, whose pointer says where it starts (see the module's notes)."""
        at = (pointer & ~(UNCOMPRESSED | DIRECT)) << 2
        if not self.base + SUPER <= at <= self.size - 2:
            raise CramfsError(f"block {i} (direct, at {at}) lies outside the image")
        if not stored:
            return at + 2, at + 2 + struct.unpack(self.order + "H", self._read(at, 2))[0]
        if (i + 1) * BLOCK == size:
            raise CramfsError(f"its last block is direct and stored, and its size a whole number of blocks: Linux "
                              f"reads that block as zeros, though {BLOCK} bytes are named at {at}; which are the "
                              f"file's is not known")
        return at, at + min(BLOCK, size - i * BLOCK)

    def open(self, entry: Entry):
        if entry.kind == "dir" or entry.kind == "other":
            return io.BytesIO(b"")
        return io.BytesIO(self._contents(entry))
