"""The ZFS POSIX layer of one dataset: its directories, its files' attributes (system attributes) and their bytes.

A ZPL object set's object 1 is its master node, a ZAP: ROOT names the root directory's object, SA_ATTRS the SA master
node, whose REGISTRY (attribute name -> number, byte swap and length) and LAYOUTS (layout number -> the attribute
numbers in order) say how each object's attributes are laid out.

An object's attributes are in its bonus buffer (bonus type 44, DMU_OT_SA), and, when its dnode's flags say so, in a
spill block too, each beginning with a header (sa_hdr_phys_t): magic 0x2F505A, then a 16-bit word holding the layout
number (bits 0-9) and the header's size in 8-byte units (bits 10-15), then the lengths of the variable-length
attributes. The attributes follow in the layout's order, each starting on an 8-byte boundary. Times are two 64-bit
words, seconds and nanoseconds since 1970 UTC.

A directory is a ZAP whose names are the entries' names and whose values hold the entry's type (bits 60-63, the
DT_ value: 4 a directory, 8 a file, 10 a symbolic link) and its object number (bits 0-47). Paths are given as tuples
of names, never joined here, so a name holding "/" (which no ZFS tool writes) cannot pass for two; such a name, and
"." or "..", is said in `problems`. Objects whose bonus is the older znode_phys_t (bonus type 17, pools before ZPL
version 5) are not read yet: said, not guessed.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from . import blkptr, dmu

SA_MAGIC = 0x2F505A
DMU_OT_SA = 44
DMU_OT_ZNODE = 17
SPILL_FLAG = 4
MAX_DEPTH = 4096
MAX_READ = dmu.MAX_DATA
MAX_SYMLINK = 4096          # PATH_MAX: a longer target (the image's to say) is cut there, and said
MAX_XATTRS = 4096           # extended attributes kept for one object
MAX_XATTR_READS = 1_000_000  # attribute-directory entries read for one file system, all objects together
DT_DIR, DT_REG, DT_LNK = 4, 8, 10
S_IFMT, S_IFDIR, S_IFREG, S_IFLNK = 0o170000, 0o040000, 0o100000, 0o120000


@dataclass
class Inode:
    obj: int
    mode: int = 0
    size: int = 0
    uid: int = 0
    gid: int = 0
    links: int = 0
    parent: int = 0
    gen: int = 0
    flags: int = 0
    times: dict = field(default_factory=dict)       # atime, mtime, ctime, crtime -> (seconds, nanoseconds)
    symlink: bytes | None = None
    attrs: dict = field(default_factory=dict)       # every attribute read: name -> its raw bytes

    @property
    def is_dir(self) -> bool:
        return self.mode & S_IFMT == S_IFDIR

    @property
    def is_link(self) -> bool:
        return self.mode & S_IFMT == S_IFLNK


class FileSystem:
    def __init__(self, objset: dmu.ObjectSet, problems: list | None = None):
        self.os = objset
        self.problems = problems if problems is not None else objset.problems
        self.e = "<" if objset.order == "little" else ">"
        if objset.os_type != 2:
            raise dmu.DmuError(f"an object set of type {objset.os_type}, not a ZPL one (2)")
        master = objset.zap(objset.dnode(1))
        root, sa_obj = master.get("ROOT"), master.get("SA_ATTRS")
        if not isinstance(root, int):
            raise dmu.DmuError("the master node has no ROOT")
        self.root = root
        self.version = master.get("VERSION")
        self.registry: dict = {}        # attribute number -> (name, length; 0 for variable)
        self.layouts: dict = {}         # layout number -> [attribute numbers]
        if isinstance(sa_obj, int):
            sa = objset.zap(objset.dnode(sa_obj))
            if isinstance(sa.get("REGISTRY"), int):
                for name, value in objset.zap(objset.dnode(sa["REGISTRY"])).items():
                    if isinstance(value, int):
                        self.registry[value & 0xFFFF] = (name, value >> 24 & 0xFFFF)
            if isinstance(sa.get("LAYOUTS"), int):
                for name, value in objset.zap(objset.dnode(sa["LAYOUTS"])).items():
                    if name.isdigit():
                        self.layouts[int(name)] = value if isinstance(value, list) else [value]

    # -- attributes

    def _sa(self, buf: bytes, where: str) -> dict:
        e = self.e
        if len(buf) < 8:
            raise dmu.DmuError(f"{where}: {len(buf)} bytes, no SA header")
        magic, info = struct.unpack_from(e + "IH", buf, 0)
        if magic != SA_MAGIC:
            raise dmu.DmuError(f"{where}: the SA header's magic is {magic:#x}, not {SA_MAGIC:#x}")
        layout, hdrsz = info & 0x3FF, (info >> 10) * 8
        if layout not in self.layouts:
            raise dmu.DmuError(f"{where}: SA layout {layout}, which the pool's LAYOUTS does not hold")
        nums = self.layouts[layout]
        if any(n not in self.registry for n in nums):
            raise dmu.DmuError(f"{where}: SA layout {layout} names an attribute the REGISTRY does not")
        nvar = sum(1 for n in nums if self.registry[n][1] == 0)
        if hdrsz < 6 + 2 * nvar or hdrsz > len(buf):
            raise dmu.DmuError(f"{where}: an SA header of {hdrsz} bytes for {nvar} variable lengths")
        lengths = list(struct.unpack_from(e + f"{nvar}H", buf, 6))
        out, at = {}, hdrsz
        for n in nums:
            name, length = self.registry[n]
            if length == 0:
                length = lengths.pop(0)
            if at + length > len(buf):
                raise dmu.DmuError(f"{where}: attribute {name} runs past the end ({at}+{length} of {len(buf)})")
            out[name] = buf[at:at + length]
            at = (at + length + 7) & ~7
        return out

    def inode(self, obj: int) -> Inode:
        node = self.os.dnode(obj)
        where = f"object {obj}"
        if node.bonustype == DMU_OT_ZNODE:
            raise dmu.DmuError(f"{where}: a znode_phys bonus (ZPL before version 5): not read yet")
        if node.bonustype != DMU_OT_SA:
            raise dmu.DmuError(f"{where}: bonus type {node.bonustype}, not system attributes")
        attrs = self._sa(node.bonus, where)
        if node.raw[7] & SPILL_FLAG:
            spill = blkptr.parse(node.raw[len(node.raw) - 128:], self.os.order)
            spilled = blkptr.read(self.os.read_at, spill, self.problems, getattr(self.os, "key", None),
                                  salt=getattr(self.os, "salt", None))
            for name, value in self._sa(spilled, where + " spill").items():
                if name in attrs and attrs[name] != value:      # ZFS keeps an attribute in one place: said, not chosen
                    self.problems.append(f"{where}: {name} in both the bonus and the spill block, with different "
                                         f"values: the bonus's is used")
                attrs.setdefault(name, value)
        ino = Inode(obj, attrs=attrs)

        def u64(name: str) -> int:
            raw = attrs.get(name, b"")
            return struct.unpack_from(self.e + "Q", raw)[0] if len(raw) >= 8 else 0
        ino.mode, ino.size, ino.uid, ino.gid = u64("ZPL_MODE"), u64("ZPL_SIZE"), u64("ZPL_UID"), u64("ZPL_GID")
        ino.links, ino.parent, ino.gen, ino.flags = u64("ZPL_LINKS"), u64("ZPL_PARENT"), u64("ZPL_GEN"), u64("ZPL_FLAGS")
        for t in ("atime", "mtime", "ctime", "crtime"):
            raw = attrs.get("ZPL_" + t.upper(), b"")
            if len(raw) >= 16:
                ino.times[t] = struct.unpack_from(self.e + "QQ", raw)
        if "ZPL_SYMLINK" in attrs:
            ino.symlink = attrs["ZPL_SYMLINK"]
        elif ino.is_link:                                   # a target too long for the bonus is the object's data
            ino.symlink = self.read(ino, 0, min(ino.size, MAX_SYMLINK))
        if ino.symlink is not None and len(ino.symlink) > MAX_SYMLINK or ino.is_link and ino.size > MAX_SYMLINK:
            self.problems.append(f"{where}: a symlink target of {max(ino.size, len(ino.symlink or b''))} bytes, "
                                 f"more than PATH_MAX: cut to {MAX_SYMLINK}")
            ino.symlink = (ino.symlink or b"")[:MAX_SYMLINK]
        return ino

    # -- directories and data

    def listdir(self, obj: int) -> list:
        """A directory's entries as (name, object, DT_ type), by name."""
        out = []
        for name, value in sorted(self.os.zap(self.os.dnode(obj)).items()):
            if not isinstance(value, int):
                self.problems.append(f"directory {obj}: entry {name!r} holds no object number")
                continue
            if "/" in name or "\0" in name or name in ("", ".", ".."):
                self.problems.append(f"directory {obj}: an entry named {name!r}, which ZFS does not write")
            out.append((name, value & ((1 << 48) - 1), value >> 60))
        return out

    def read(self, ino: Inode, offset: int, length: int) -> bytes:
        """`length` bytes of a file from `offset`, up to its size; a hole reads as zeros. Every block is taken at the
        dnode's block size: one that decompresses to another size (the image's to say) is cut or padded, and said."""
        if offset < 0:
            raise dmu.DmuError(f"a read at offset {offset}")
        length = max(0, min(length, ino.size - offset))
        if length > MAX_READ:
            raise dmu.DmuError(f"a read of {length} bytes at once (at most {MAX_READ})")
        if not length:
            return b""
        node = self.os.dnode(ino.obj)
        bs = node.datablksz or 512
        out = bytearray()
        first, last = offset // bs, (offset + length - 1) // bs
        skip = offset - first * bs
        for blkid in range(first, last + 1):            # bounded by count, not by bytes a block gives
            block = self.os.block(node, blkid) if blkid <= node.maxblkid else bytes(bs)
            if len(block) != bs:
                self.problems.append(f"object {ino.obj}: block {blkid} is {len(block)} bytes, not the dnode's {bs}: "
                                     f"taken at {bs}")
                block = block[:bs].ljust(bs, b"\0")
            out += block
        return bytes(out[skip:skip + length])

    def xattrs(self, ino: Inode) -> list[tuple[str, int, object]]:
        """An object's extended attributes, (name, size, where), where being the value itself (bytes) when it is a
        system attribute, or the object number of its file in the object's attribute directory. ZFS keeps both: with
        xattr=sa the small ones are a packed name-value list (ZPL_DXATTR, XDR), and one too large for it, or every one
        with xattr=dir, a file of a hidden directory (ZPL_XATTR). As ZFS's own lookup does, a name in both is the
        system attribute's, and the other is said."""
        from . import nvlist

        out: dict[str, tuple[int, object]] = {}
        packed = ino.attrs.get("ZPL_DXATTR")
        if packed:
            try:
                for name, value in nvlist.unpack(packed).items():
                    if isinstance(value, (bytes, bytearray)) and len(out) < MAX_XATTRS:
                        out[name] = (len(value), bytes(value))
                    elif not isinstance(value, (bytes, bytearray)):
                        self.problems.append(f"object {ino.obj}: extended attribute {name!r} is not a byte array")
            except nvlist.NvlistError as exc:
                self.problems.append(f"object {ino.obj}: its system-attribute extended attributes not read: {exc}")
        folder = ino.attrs.get("ZPL_XATTR", b"")
        if len(folder) >= 8:
            obj = struct.unpack_from(self.e + "Q", folder)[0]
            # ZFS gives each object its own attribute directory, whose parent is that object. A directory is read
            # once, only after its parent is checked to be this object, and its listing (names, objects, sizes) kept:
            # a crafted object naming another's directory cannot claim it first and hide the real owner's attributes,
            # and an owner reading again is not charged again (the commit reviews of 4137fe4e and 2d509635). The
            # budget is checked before a directory is listed, and every object it leaves unread says so.
            listed = self.__dict__.setdefault("_xattr_dirs", {})
            try:
                if obj not in listed:
                    if self.inode(obj).parent != ino.obj:
                        self.problems.append(f"object {ino.obj}: attribute directory {obj} names another parent: "
                                             f"not read")
                        return [(name, size, where) for name, (size, where) in sorted(out.items())]
                    spent = self.__dict__.get("_xattr_reads", 0)
                    if spent >= MAX_XATTR_READS:
                        self.problems.append(f"object {ino.obj}: its attribute directory {obj} not read: more than "
                                             f"{MAX_XATTR_READS} attribute-directory entries read in this file system")
                        return [(name, size, where) for name, (size, where) in sorted(out.items())]
                    listed[obj] = (ino.obj, [])          # kept whatever follows: never listed or charged twice
                    entries = self.listdir(obj)[:MAX_XATTRS + 1]
                    self.__dict__["_xattr_reads"] = spent + len(entries)
                    kept = []
                    for name, child, _k in entries:     # one unreadable attribute hides none of the others
                        try:
                            size = self.inode(child).size
                        except (dmu.DmuError, blkptr.BlockError) as exc:
                            size = None
                            self.problems.append(f"object {ino.obj}: extended attribute {name!r} (object {child}): "
                                                 f"its size not read: {exc}")
                        kept.append((name, child, size))
                    listed[obj] = (ino.obj, kept)
                owner, listing = listed[obj]
                if owner != ino.obj:
                    self.problems.append(f"object {ino.obj}: its attribute directory {obj} is object {owner}'s: not "
                                         f"read for this one")
                    return [(name, size, where) for name, (size, where) in sorted(out.items())]
                for name, child, size in listing:
                    if name in out:
                        self.problems.append(f"object {ino.obj}: extended attribute {name!r} both in its system "
                                             f"attributes and in its attribute directory: the system attribute's "
                                             f"value is the one ZFS gives")
                        continue
                    if len(out) >= MAX_XATTRS:
                        self.problems.append(f"object {ino.obj}: more than {MAX_XATTRS} extended attributes")
                        break
                    out[name] = (size, child)
            except (dmu.DmuError, blkptr.BlockError) as exc:
                self.problems.append(f"object {ino.obj}: its attribute directory {obj} not read: {exc}")
        return [(name, size, where) for name, (size, where) in sorted(out.items())]

    def xattr(self, ino: Inode, name: str) -> bytes:
        for found, size, where in self.xattrs(ino):
            if found == name:
                if isinstance(where, bytes):
                    return where
                if size is None:        # its object's inode not read: min(None, ...) raised TypeError (D-513)
                    raise dmu.DmuError(f"extended attribute {name!r}: its object {where} was not read, so its size "
                                       f"is not known")
                return self.read(self.inode(where), 0, size)
        raise dmu.DmuError(f"no extended attribute named {name!r}")

    def walk(self, start: int | None = None):
        """Every entry below a directory, depth first: (path as a tuple of names, object, DT_ type, its Inode or None
        when that was not read, which is said). A directory
        reached a second time (a loop or a second link, which ZFS does not make) is said and not entered again.
        An entry is entered when its DT_ type OR its object's mode says directory (both are the image's to write: a
        directory marked a file in its entry must not hide what it holds), and a disagreement is said. Paths in
        `problems` are shown with repr(), which escapes every character str.isprintable() refuses."""
        seen = set()
        stack = [((), self.root if start is None else start, 0)]
        while stack:
            path, obj, depth = stack.pop()
            if obj in seen or depth > MAX_DEPTH:
                self.problems.append(f"{path!r}: directory {obj} reached again, or too deep: not entered")
                continue
            seen.add(obj)
            try:
                entries = self.listdir(obj)
            except (dmu.DmuError, blkptr.BlockError) as exc:
                self.problems.append(f"{path!r}: not read: {exc}")
                continue
            for name, child, kind in reversed(entries):
                here = path + (name,)
                try:
                    ino = self.inode(child)
                    mode_dir = ino.is_dir
                except (dmu.DmuError, blkptr.BlockError) as exc:
                    ino = mode_dir = None
                    self.problems.append(f"{here!r}: object {child} not read: {exc}")
                if mode_dir is not None and mode_dir != (kind == DT_DIR):
                    self.problems.append(f"{here!r}: its entry says type {kind}, its object's mode says "
                                         f"{'a directory' if mode_dir else 'not a directory'}: "
                                         f"{'entered' if mode_dir else 'not entered as a directory'}")
                yield here, child, kind, ino
                if kind == DT_DIR or mode_dir:
                    stack.append((here, child, depth + 1))
