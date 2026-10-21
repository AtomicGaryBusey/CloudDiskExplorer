"""Faster B-tree lookups for dissect.apfs: cached nodes, tables of contents read with struct, cached object-map lookups.

Every APFS lookup (a file's inode, its attributes, its extents, a directory's entries) searches B-trees from their root,
and dissect.apfs 1.1 builds every node on the way again each time: reads its block, parses its header with cstruct,
and its table of contents into one cstruct object per key. Its lru_cache on `_node_child` is keyed by the node object,
which is new each time, so it never hits. Reading 6,460 compressed files of a macOS 27 system volume spent most of its
8.3 s there (380,000 table-of-contents entries parsed).

- Nodes are kept per container, by address and cipher (a block of a disk being read does not change). A node is built
  only from what dissect itself built, and kept at most MAX_NODES per container.
- A node's table of contents is read with struct into (key offset, key length, value offset, value length) tuples
  (fixed-size entries: the tree's own sizes), and `_read_key`/`_read_value` read from those, as dissect does from
  its cstruct objects.
- An object map's lookups are kept per map (an object at a transaction always has the same address).
- File-system record keys are read with struct, and a volume's records for an object found comparing integers, where
  dissect parsed each key with cstruct and compared cstruct enums (every attribute of `c_apfs` is looked up through
  cstruct's own __getattr__: 3.8 million calls walking a Data volume of 59,590 entries).
"""

from __future__ import annotations

import functools
import struct
from collections import OrderedDict

MAX_NODES = 16384     # cached nodes per container (4 KiB blocks: 64 MiB at most)
MAX_OMAP = 1 << 18    # cached object-map lookups per map

_patched = False
ORIGINALS: dict = {}   # dissect's own functions, kept for tests/test_apfsfast.py to compare against


def patch() -> None:
    global _patched
    if _patched:
        return
    from dissect.apfs.c_apfs import c_apfs
    from dissect.apfs.objects import btree, btree_node, omap

    ORIGINALS.update(read_key=btree.BTree._read_key, read_value=btree.BTree._read_value)
    node_header = len(c_apfs.btree_node_phys)
    info_size = len(c_apfs.btree_info)

    def toc(node) -> tuple:
        cached = node.__dict__.get("_cdexp_toc")
        if cached is not None:
            return cached
        nkeys = node.object.btn_nkeys
        start = node_header + node.object.btn_table_space.off
        block = node.block
        if node._has_fixed_kv_size:   # kvoff: key offset, value offset (lengths are the tree's)
            if start + 4 * nkeys > len(block):
                raise ValueError(f"a B-tree node's table of {nkeys} entries runs past its block")
            raw = struct.unpack_from(f"<{2 * nkeys}H", block, start)
            entries = tuple((raw[2 * i], None, raw[2 * i + 1], None) for i in range(nkeys))
        else:                         # kvloc: key offset and length, value offset and length
            if start + 8 * nkeys > len(block):
                raise ValueError(f"a B-tree node's table of {nkeys} entries runs past its block")
            raw = struct.unpack_from(f"<{4 * nkeys}H", block, start)
            entries = tuple(raw[4 * i:4 * i + 4] for i in range(nkeys))
        node.__dict__["_cdexp_toc"] = entries
        return entries

    def _read_key(self, node, idx: int) -> bytes:
        k_off, k_len, _, _ = toc(node)[idx]
        size = self._key_size if k_len is None else k_len
        start = node._key_offset + k_off
        return bytes(node.block[start:start + size])

    def _read_value(self, node, idx: int) -> bytes:
        _, _, v_off, v_len = toc(node)[idx]
        size = self._val_size if v_len is None else v_len
        end = self._node_size - (info_size if node.is_root else 0)
        return bytes(node.block[end - v_off:end - v_off + size])

    btree.BTree._read_key = _read_key
    btree.BTree._read_value = _read_value

    original_from_address = btree_node.BTreeNode.from_address.__func__

    def from_address(cls, container, address, count=1, *, cipher=None):
        if cls is not btree_node.BTreeNode or count != 1:
            return original_from_address(cls, container, address, count, cipher=cipher)
        return cached_node(container, address, cipher,
                           lambda: original_from_address(cls, container, address, count, cipher=cipher))

    btree_node.BTreeNode.from_address = classmethod(from_address)

    original_lookup = omap.ObjectMap.lookup
    ORIGINALS["lookup"] = original_lookup

    def lookup(self, oid: int, xid: int | None = None) -> int:
        cache = self.__dict__.get("_cdexp_lookups")
        if cache is None:
            cache = self.__dict__["_cdexp_lookups"] = {}
        key = (oid, xid)
        found = cache.get(key)
        if found is None:
            found = original_lookup(self, oid, xid)
            if len(cache) >= MAX_OMAP:
                cache.clear()
            cache[key] = found
        return found

    omap.ObjectMap.lookup = lookup

    # File-system record keys with struct and a table of APFS_TYPE members (dissect returns the same member for a
    # value each time, so the table gives what it would), and _records comparing integers, not cstruct enums.
    from dissect.apfs import util
    from dissect.apfs.objects import fs

    quad = struct.Struct("<Q")
    id_mask, type_mask, type_shift = int(c_apfs.OBJ_ID_MASK), int(c_apfs.OBJ_TYPE_MASK), int(c_apfs.OBJ_TYPE_SHIFT)
    types = tuple(c_apfs.APFS_TYPE(v) for v in range(16))
    any_type = int(c_apfs.APFS_TYPE.ANY.value)

    ORIGINALS.update(parse_fs_object_key=util.parse_fs_object_key, records=fs.FS._records)

    def parse_fs_object_key(data: bytes):
        value, = quad.unpack_from(data)
        return value & id_mask, types[(value & type_mask) >> type_shift]

    def _records(self, oid: int, type):
        want = int(type.value) if hasattr(type, "value") else int(type)
        cursor = self._cursor(oid)
        while True:
            key = cursor.key()
            value, = quad.unpack_from(key)
            current_oid, current_type = value & id_mask, (value & type_mask) >> type_shift
            if current_oid < oid:
                if not cursor.next():
                    break
                continue
            if current_oid > oid or (want != any_type and current_type > want):
                break
            if want == any_type or current_type == want:
                yield types[current_type], key, cursor.value()
            if not cursor.next():
                break

    util.parse_fs_object_key = parse_fs_object_key
    fs.parse_fs_object_key = parse_fs_object_key   # fs.py imported the name
    fs.FS._records = _records

    # Directory entries: key and value read with struct into objects with the attributes dissect's cstruct ones have
    drec_val = struct.Struct("<QQH")
    drec_val_size = len(c_apfs.j_drec_val)
    hash_mask, hash_shift, len_mask = int(c_apfs.J_DREC_HASH_MASK), int(c_apfs.J_DREC_HASH_SHIFT), int(c_apfs.J_DREC_LEN_MASK)
    original_init = fs.DirectoryEntry.__init__
    ORIGINALS.update(dirent_init=original_init)

    def dirent_init(self, volume, key: bytes, value: bytes):
        if len(value) < drec_val_size or len(key) < 10:
            return original_init(self, volume, key, value)   # dissect says what is wrong with it
        self.volume = volume
        hashed = volume.is_case_insensitive or volume.is_normalization_insensitive
        k = _Key()
        k.hdr = _Header()
        k.hdr.obj_id_and_type, = quad.unpack_from(key)
        if hashed:
            if len(key) < 12:
                return original_init(self, volume, key, value)
            k.name_len_and_hash, = struct.unpack_from("<I", key, 8)
            k.name = bytes(key[12:12 + (k.name_len_and_hash & len_mask)])
        else:
            k.name_len_and_hash = None
            k.name_len, = struct.unpack_from("<H", key, 8)
            k.name = bytes(key[10:10 + k.name_len])
        self.key = k
        v = _Value()
        v.file_id, v.date_added, v.flags = drec_val.unpack_from(value)
        self.value = v
        self.xfields = {}
        if len(value) != drec_val_size:
            for field, data in fs._read_xfields(value[drec_val_size:]):
                type = c_apfs.DREC_EXT_TYPE(field.x_type)
                self.xfields[type] = (c_apfs.XF(field.x_flags), fs.XF_MAP.get(type, lambda buf: buf)(data))

    def dirent_hash(self):
        found = self.key.name_len_and_hash
        return None if found is None else (found & hash_mask) >> hash_shift

    fs.DirectoryEntry.__init__ = dirent_init
    fs.DirectoryEntry.hash = property(dirent_hash)

    # An inode's fixed part (j_inode_val, 92 bytes) and its extended fields read with struct, into objects with the
    # field names dissect's cstruct ones have; anything short of what it declares is left to dissect (its EOFError)
    inode_val = struct.Struct("<QQQQQQQiIIIIIHHQ")
    inode_fields = ("parent_id", "private_id", "create_time", "mod_time", "change_time", "access_time",
                    "internal_flags", "nchildren", "default_protection_class", "write_generation_counter",
                    "bsd_flags", "owner", "group", "mode", "pad1", "uncompressed_size")
    original_inode = fs.INode.__dict__["inode"].func
    ORIGINALS.update(inode=original_inode)

    def inode(self):
        raw = self._inode_raw
        if len(raw) < inode_val.size:
            return original_inode(self)
        value = _Inode()
        for name, field in zip(inode_fields, inode_val.unpack_from(raw)):
            setattr(value, name, field)
        value.nlink = value.nchildren   # a union in the struct
        return value

    inode_property = functools.cached_property(inode)
    inode_property.__set_name__(fs.INode, "inode")
    fs.INode.inode = inode_property

    original_read_xfields = fs._read_xfields
    ORIGINALS.update(read_xfields=original_read_xfields)
    blob_header = struct.Struct("<HH")
    xfield = struct.Struct("<BBH")

    def read_xfields(data: bytes):
        if len(data) < 4:
            yield from original_read_xfields(data)
            return
        count, used = blob_header.unpack_from(data)
        start = 4 + 4 * count
        if start + used > len(data):
            yield from original_read_xfields(data)   # dissect raises on it, as before
            return
        blob = bytes(data[start:start + used])
        pos = 0
        for i in range(count):
            field = _XField()
            field.x_type, field.x_flags, field.x_size = xfield.unpack_from(data, 4 + 4 * i)
            yield field, blob[pos:pos + field.x_size]
            pos = (pos + field.x_size + 7) & -8

    fs._read_xfields = read_xfields
    _patched = True


def cached_node(container, address: int, cipher, build):
    """The node at `address` read with `cipher`, from the container's cache or built (`build()`) and kept. Keyed by
    address and cipher; a node found must carry the very cipher asked for (an id can be reused once one is freed)."""
    cache = container.__dict__.get("_cdexp_nodes")
    if cache is None:
        cache = container.__dict__["_cdexp_nodes"] = OrderedDict()
    key = (address, id(cipher) if cipher is not None else None)
    node = cache.get(key)
    if node is not None and node.cipher is cipher:
        cache.move_to_end(key)
        return node
    node = build()
    cache[key] = node
    if len(cache) > MAX_NODES:
        cache.popitem(last=False)
    return node


class _Header:
    __slots__ = ("obj_id_and_type",)


class _Key:
    __slots__ = ("hdr", "name_len_and_hash", "name_len", "name")


class _Value:
    __slots__ = ("file_id", "date_added", "flags")


class _Inode:
    __slots__ = ("parent_id", "private_id", "create_time", "mod_time", "change_time", "access_time", "internal_flags",
                 "nchildren", "nlink", "default_protection_class", "write_generation_counter", "bsd_flags", "owner",
                 "group", "mode", "pad1", "uncompressed_size")


class _XField:
    __slots__ = ("x_type", "x_flags", "x_size")
