"""cdexp/apfsfast.py against dissect.apfs's own functions, on every record of every APFS fixture volume: the keys,
the B-tree tables of contents, an object's records, directory entries, inodes and their extended fields all read the
same as dissect reads them (macOS 27 volumes were checked the same way: 574,001 entries, research log 38)."""

import json
import lzma
import tarfile
from pathlib import Path

import pytest

pytest.importorskip("dissect.apfs")

from cdexp import apfsfast, cli  # noqa: E402
from cdexp.disk import get_volume, volumes  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
IMAGES = [("mac-xattrs.tar.xz", "apfs.dmg", None), ("apfs-snapshots.tar.xz", "apfs-snapshots.dmg", None),
          ("apfs-clones.tar.xz", "apfs-clones.dmg", None), ("apfs-compressed.tar.xz", "apfs-compressed.dmg", None),
          ("apfs-times.tar.xz", "apfs-times.dmg", None),
          ("apfs-encrypted.tar.xz", "apfs-encrypted.sparseimage", "apfs-encrypted.json")]
INODE_FIELDS = ("parent_id", "private_id", "create_time", "mod_time", "change_time", "access_time", "internal_flags",
                "nchildren", "nlink", "default_protection_class", "write_generation_counter", "bsd_flags", "owner",
                "group", "mode", "pad1", "uncompressed_size")


@pytest.fixture(autouse=True)
def _patched():
    apfsfast.patch()   # as opening an APFS volume does; ORIGINALS holds dissect's own functions from then on


def _fs_volumes(tmp_path):
    for archive, image, keys in IMAGES:
        with lzma.open(FIXTURES / archive) as src, tarfile.open(fileobj=src) as tar:
            tar.extractall(tmp_path, filter="data")
        disk = cli.open_any(str(tmp_path / image))
        password = json.loads((FIXTURES / keys).read_text(encoding="utf-8"))["password"] if keys else None
        for v in volumes(disk):
            if (v.tree or "").startswith("apfs:"):
                vol = get_volume(disk, v.label, keys={v.label: {"password": password}} if password else {})
                if vol.fs is not None:
                    yield f"{image} {v.label}", vol.fs.volume


def test_every_record_reads_as_dissect_reads_it(tmp_path):
    from dissect.apfs.c_apfs import c_apfs
    from dissect.apfs.cursor import Cursor
    from dissect.apfs.objects import fs

    o = apfsfast.ORIGINALS
    assert set(o) >= {"read_key", "read_value", "lookup", "parse_fs_object_key", "records", "dirent_init", "inode",
                      "read_xfields"}
    seen = {"records": 0, "dirents": 0, "inodes": 0, "volumes": 0}
    for name, volume in _fs_volumes(tmp_path):
        seen["volumes"] += 1
        cursor = volume.cursor()
        tree = cursor.btree
        oids = set()
        for key, value in Cursor(tree, cursor.omap, cursor.oid, cursor.xid).walk():
            seen["records"] += 1
            assert o["parse_fs_object_key"](key) == fs.parse_fs_object_key(key), name
            oid, kind = fs.parse_fs_object_key(key)
            oids.add(oid)
            if kind == c_apfs.APFS_TYPE.DIR_REC:
                mine = fs.DirectoryEntry(volume, key, value)
                theirs = fs.DirectoryEntry.__new__(fs.DirectoryEntry)
                o["dirent_init"](theirs, volume, key, value)
                assert (mine.name, mine.file_id, mine.value.date_added, mine.value.flags, mine.xfields,
                        mine.key.hdr.obj_id_and_type) == \
                    (theirs.name, theirs.file_id, theirs.value.date_added, theirs.value.flags, theirs.xfields,
                     theirs.key.hdr.obj_id_and_type), name
                original_hash = None if isinstance(theirs.key, c_apfs.j_drec_key) else \
                    (theirs.key.name_len_and_hash & c_apfs.J_DREC_HASH_MASK) >> c_apfs.J_DREC_HASH_SHIFT
                assert mine.hash == original_hash
                seen["dirents"] += 1
            elif kind == c_apfs.APFS_TYPE.INODE:
                node = volume.inode(oid)
                node.__dict__["_inode_raw"] = value
                theirs = o["inode"](node)
                assert all(getattr(node.inode, f) == getattr(theirs, f) for f in INODE_FIELDS), name
                rest = value[len(c_apfs.j_inode_val):]
                if rest:
                    assert [(f.x_type, f.x_flags, f.x_size, d) for f, d in fs._read_xfields(rest)] == \
                        [(f.x_type, f.x_flags, f.x_size, bytes(d)) for f, d in o["read_xfields"](rest)], name
                seen["inodes"] += 1
        for oid in sorted(oids)[:400]:   # an object's records, as dissect's _records gives them (or the same error)
            assert _outcome(volume._records, oid) == _outcome(lambda *a: o["records"](volume, *a), oid), name
    assert seen["volumes"] >= 6 and seen["dirents"] > 50 and seen["inodes"] > 50, seen   # 7, 71, 71 in the fixtures


def _outcome(records, oid):
    from dissect.apfs.c_apfs import c_apfs

    try:
        return [(int(t), bytes(k), bytes(v)) for t, k, v in records(oid, c_apfs.APFS_TYPE.ANY)]
    except Exception as exc:
        return type(exc).__name__


def test_tables_of_contents_and_object_maps_read_as_dissect_reads_them(tmp_path):
    from dissect.apfs.cursor import Cursor

    o = apfsfast.ORIGINALS
    checked = 0
    for name, volume in _fs_volumes(tmp_path):
        tree = volume.cursor().btree
        for btree in (tree, volume.omap.btree):
            cursor = Cursor(btree, volume.omap if btree is tree else None, 0, volume.xid if btree is tree else None)
            if not cursor.first():
                continue
            while True:
                node, idx = cursor._node, cursor._idx
                assert btree._read_key(node, idx) == o["read_key"](btree, node, idx), name
                assert btree._read_value(node, idx) == o["read_value"](btree, node, idx), name
                checked += 1
                if not cursor.next():
                    break
        oid = volume.object.apfs_root_tree_oid
        assert volume.omap.lookup(oid, volume.xid) == o["lookup"](volume.omap, oid, volume.xid)
    assert checked > 200   # the fixtures' trees hold 322 entries


def test_a_cached_node_is_never_shared_between_ciphers(monkeypatch):
    """Nodes are kept by address and cipher, a node found must carry the cipher asked for, and the cache is bounded."""
    from types import SimpleNamespace

    class Container:
        pass

    container, a, b, built = Container(), object(), object(), []

    def build(cipher, address=5):
        def make():
            built.append(address)
            return SimpleNamespace(cipher=cipher, address=address)
        return make

    first = apfsfast.cached_node(container, 5, a, build(a))
    assert apfsfast.cached_node(container, 5, a, build(a)) is first and built == [5]
    other = apfsfast.cached_node(container, 5, b, build(b))
    assert other is not first and other.cipher is b and built == [5, 5]
    monkeypatch.setattr(apfsfast, "MAX_NODES", 3)
    for address in range(10, 20):
        apfsfast.cached_node(container, address, None, build(None, address))
    assert len(container._cdexp_nodes) == 3
