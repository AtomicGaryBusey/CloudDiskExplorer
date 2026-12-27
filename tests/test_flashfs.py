"""JFFS2 and CramFS (cdexp/jffs2.py, cdexp/cramfs.py: cdexp's own readers). tests/fixtures/make-flashfs.sh builds
both from one tree with mtd-utils' mkfs.jffs2 and util-linux's mkfs.cramfs, in both byte orders, and a CramFS padded
for a boot loader; flashfs.json is the tree as it was (kind, mode, owner, SHA-256, link, mtime). The JFFS2 rules
mkfs.jffs2 never exercises (overwrites, truncation, deletions, nodes out of version order, bad CRCs) are checked on
images written here node by node."""

import argparse
import hashlib
import io
import json
import lzma
import re
import struct
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from cdexp import cli, cramfs as C, disk, files, index, jffs2 as J
from cdexp.gui.state import entry_json

FIX = Path(__file__).parent / "fixtures"
MANIFEST = json.loads((FIX / "flashfs.json").read_text(encoding="utf-8"))
IMAGES = ["jffs2", "jffs2-be", "cramfs", "cramfs-be", "cramfs-padded"]


def _image(name):
    return lzma.open(FIX / f"{name}.img.xz").read()


def _reader(name, raw):
    return (J.JFFS2 if name.startswith("jffs2") else C.CramFS)(io.BytesIO(raw))


@pytest.mark.parametrize("name", IMAGES)
def test_the_tree_as_mkfs_made_it(name):
    fs = _reader(name, _image(name))
    got = {}
    for e in fs.entries():
        item = {"kind": e.kind, "mode": e.attributes & 0o7777, "uid": e.uid, "gid": e.gid}
        if e.kind == "file":
            data = fs.open(e).read()
            item.update(size=len(data), sha256=hashlib.sha256(data).hexdigest())
        if e.kind == "symlink":
            item["link"] = e.link
        if name.startswith("jffs2"):
            item["mtime"] = e.mtime // 1_000_000_000
        got[e.path] = item
    assert set(got) == set(MANIFEST)
    for path, want in MANIFEST.items():
        keys = [k for k in want if k != "mtime" or name.startswith("jffs2")]
        assert {k: got[path].get(k) for k in keys} == {k: want[k] for k in keys}, path
    assert not fs.problems
    if name.startswith("cramfs"):
        assert fs.checksum() == "good" and all(e.mtime is None for e in fs.entries())   # CramFS keeps no times
        assert fs.describe().startswith('CramFS file system "flashfs" (' + ("big" if "be" in name else "little"))
    else:
        assert fs.counts["bad_crc"] == 0 and ("big-endian" in fs.describe()) == ("be" in name)


@pytest.mark.parametrize("name", ["jffs2-be", "cramfs-padded"])
def test_through_the_index_and_files(name, tmp_path, monkeypatch):
    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "config"))
    path = tmp_path / f"{name}.img"
    path.write_bytes(_image(name))
    session = cli.Session(argparse.Namespace(disk=str(path), volume="auto"))
    assert session.volume.fs_type == name.split("-")[0]
    row = session.index.lookup("/var/log/messages")
    data = b"".join(files.stream(session.volume, session.disk, row))
    assert hashlib.sha256(data).hexdigest() == MANIFEST["/var/log/messages"]["sha256"]
    assert session.index.lookup("/etc/caf\\xe9.txt")["size"] == 9          # a Latin-1 name, as escaped text
    session.close()


def test_ubi_and_ubifs_are_named_not_read():
    assert disk.recognize_unread(io.BytesIO(b"UBI#" + bytes(4092))).startswith("UBI (raw NAND")
    assert disk.recognize_unread(io.BytesIO(struct.pack("<I", 0x06101831) + bytes(4092))).startswith("UBIFS")


# CramFS, damaged or crafted

def _cramfs():
    return bytearray(_image("cramfs"))


def test_a_damaged_cramfs_block_is_an_error_and_the_crc_says_so():
    raw = _cramfs()
    fs = C.CramFS(io.BytesIO(bytes(raw)))
    messages = next(e for e in fs.entries() if e.path == "/var/log/messages")
    first = messages.data + 4 * -(-messages.size // C.BLOCK)
    raw[first + 40] ^= 0xFF                                    # inside its first block's compressed bytes
    fs = C.CramFS(io.BytesIO(bytes(raw)))
    assert fs.checksum() == "wrong"
    # a superblock 512 bytes in with a size short of it (the engineering review's D-506): read(-N) read to the end of
    # the volume before saying "wrong"; it is said with nothing read
    sizes = []
    reading = fs.fh.read
    fs.fh.read = lambda n=-1: sizes.append(n) or reading(n)
    kept = fs.base, fs.size
    fs.base, fs.size = 512, 100
    assert fs.checksum().startswith("wrong (its size") and sizes == []
    fs.fh.read, (fs.base, fs.size) = reading, kept
    with pytest.raises((C.CramfsError, zlib.error)):
        fs.open(next(e for e in fs.entries() if e.path == "/var/log/messages")).read()


def test_a_folder_that_lists_its_parent_again_is_not_walked_twice():
    raw = _cramfs()
    fs = C.CramFS(io.BytesIO(bytes(raw)))
    deep = next(e for e in fs.entries() if e.path == "/deep/a/b/c/d")
    # point folder d's entries at the root's: a loop
    w2 = struct.unpack_from("<I", raw, deep.ref + 8)[0]
    struct.pack_into("<I", raw, deep.ref + 8, (w2 & 0x3F) | ((fs.root_entry.data // 4) << 6))
    struct.pack_into("<I", raw, deep.ref + 4, (struct.unpack_from("<I", raw, deep.ref + 4)[0] & 0xFF000000)
                     | fs._root_size)
    looped = C.CramFS(io.BytesIO(bytes(raw)))
    entries = looped.entries()
    assert len(entries) < 100 and any("a loop" in p for p in looped.problems)


def test_entries_and_blocks_outside_the_image_are_refused():
    raw = _cramfs()
    fs = C.CramFS(io.BytesIO(bytes(raw)))
    etc = next(e for e in fs.entries() if e.path == "/etc")
    struct.pack_into("<I", raw, etc.ref + 4, (struct.unpack_from("<I", raw, etc.ref + 4)[0] & 0xFF000000) | 0xFFFFFF)
    bad = C.CramFS(io.BytesIO(bytes(raw)))
    bad.entries()
    assert "/etc" in bad.unreadable and "outside the image" in bad.unreadable["/etc"]
    raw = _cramfs()
    messages = next(e for e in fs.entries() if e.path == "/var/log/messages")
    struct.pack_into("<I", raw, messages.data, 0x7FFFFFF0)
    with pytest.raises(C.CramfsError, match="outside the image"):
        C.CramFS(io.BytesIO(bytes(raw))).open(messages).read()


def test_a_block_that_inflates_past_4_kib_is_refused():
    fs = C.CramFS(io.BytesIO(bytes(_cramfs())))
    bomb = zlib.compress(bytes(1 << 20))                       # 1 MiB of zeros in about 1 KiB
    fs.fh = io.BytesIO(bytes(204) + bomb + bytes(64))
    fs.size = len(fs.fh.getvalue())
    struct.pack_into("<I", fs.fh.getbuffer(), 200, 204 + len(bomb))
    entry = C.Entry("/x", "x", "file", 4096, 1, data=200)
    with pytest.raises(C.CramfsError, match="is 1048576 bytes, not 4096"):
        fs.open(entry)


# JFFS2, node by node

def _cramfs_of(order, blocks, size=None, flags=0x801):
    """A CramFS made here from the structures of include/uapi/linux/cramfs_fs.h (mkfs.cramfs writes no direct block
    pointers): a root folder holding one file, "f". `blocks` is (how, bytes) per block: "zlib" and "stored" follow
    the block before them, "direct" and "direct-stored" are placed at the next multiple of 4 and pointed at, "hole"
    is empty. Returns (image, the file's inode offset, its pointer table's offset)."""
    def inode(mode, size, name_len, offset):
        if order == "<":
            return struct.pack("<III", mode, size, name_len // 4 | (offset // 4) << 6)
        return struct.pack(">III", mode << 16, size << 8, (name_len // 4) << 26 | offset // 4)

    table, data = 92, bytearray(92 + 4 * len(blocks))
    pointers = []
    for how, body in blocks:
        how, squeeze = (how[3:], lzma.compress) if how.startswith("xz-") else (how, zlib.compress)
        raw = body if how in ("stored", "direct-stored") else squeeze(body) if how != "hole" else b""
        if how.startswith("direct"):
            data += bytes(-len(data) % 4 + 8)                      # a gap: only the pointer says where it is
            pointers.append(0x40000000 | len(data) // 4 | (0x80000000 if how == "direct-stored" else 0))
            data += (struct.pack(order + "H", len(raw)) if how == "direct" else b"") + raw
        else:
            data += raw
            pointers.append(len(data) | (0x80000000 if how == "stored" else 0))
    size = sum(len(body) for _how, body in blocks) if size is None else size
    struct.pack_into(f"{order}{len(pointers)}I", data, table, *pointers)
    data[0:16] = struct.pack(order + "IIII", C.MAGIC, len(data), flags, 0)
    data[16:32] = b"Compressed ROMFS"
    data[32:48] = struct.pack(order + "IIII", 0, 0, 1, 2)
    data[64:76] = inode(0o40755, 16, 0, 76)
    data[76:92] = inode(0o100644, size, 4, table) + b"f\0\0\0"
    struct.pack_into(order + "I", data, 32, zlib.crc32(bytes(data)))
    return data, 76, table


def _noise(seed: int, n: int = 4096) -> bytes:
    return hashlib.shake_256(bytes([seed])).digest(n)


def _file_of(image) -> bytes:
    fs = C.CramFS(io.BytesIO(bytes(image)))
    f, = fs.entries()
    return fs.open(f).read()


@pytest.mark.parametrize("order", ["<", ">"])
def test_cramfs_direct_block_pointers_are_followed(order):
    """Blocks in every order of the two kinds: a block after a direct one starts where the direct one ended."""
    blocks = [("zlib", _noise(0)), ("direct", b"a" * 4096), ("zlib", b"b" * 4096), ("direct-stored", _noise(3)),
              ("zlib", b"c" * 4096), ("hole", bytes(4096)), ("direct", _noise(6)), ("stored", _noise(7)),
              ("direct-stored", _noise(8, 100))]
    image, _inode_at, _table = _cramfs_of(order, blocks, size=8 * 4096 + 100)
    assert C.CramFS(io.BytesIO(bytes(image))).checksum() == "good"
    assert _file_of(image) == b"".join(body for _how, body in blocks)


def test_cramfs_direct_pointers_without_the_flag_are_not_followed():
    image, _inode_at, _table = _cramfs_of("<", [("direct", b"a" * 100)], flags=1)
    with pytest.raises(C.CramfsError, match="lies outside the image"):
        _file_of(image)


def test_cramfs_a_direct_stored_last_block_of_a_whole_number_of_blocks_is_said():
    image, _inode_at, table = _cramfs_of("<", [("zlib", b"a" * 4096), ("direct-stored", _noise(1))])
    where = (struct.unpack_from("<I", image, table + 4)[0] & 0x3FFFFFFF) * 4
    assert image[where:where + 4096] == _noise(1)
    with pytest.raises(C.CramfsError, match=f"Linux reads that block as zeros, though 4096 bytes are named at {where}"):
        _file_of(image)


@pytest.mark.parametrize("pointer, length, why", [
    (0x40000000, None, "direct, at 0"),                              # into the superblock
    (0x40000000 | 0x3FFFFFFF, None, "direct, at 4294967292"),       # past the image
    (0xC0000000 | 0x100000, None, "direct, at 4194304"),
    (None, 0xFFFF, "lies outside the image"),                        # the length word runs past the image
    (None, 9000, "lies outside the image"),
    (None, 3, "does not inflate"),
])
def test_cramfs_crafted_direct_pointers_are_refused(pointer, length, why):
    image, _inode_at, table = _cramfs_of("<", [("direct", b"a" * 4096), ("zlib", b"b" * 10)])
    where = (struct.unpack_from("<I", image, table)[0] & 0x3FFFFFFF) * 4
    if pointer is not None:
        struct.pack_into("<I", image, table, pointer)
    else:
        image += bytes(10000 if length == 9000 else 0)
        struct.pack_into("<I", image, 4, len(image))
        struct.pack_into("<H", image, where, length)
    with pytest.raises(C.CramfsError, match=why):
        _file_of(image)


@pytest.mark.parametrize("order", ["<", ">"])
def test_cramfs_blocks_that_start_with_xz_s_magic_are_read_as_xz(order):
    blocks = [("xz-zlib", b"a" * 4096), ("zlib", b"b" * 4096), ("xz-direct", _noise(2)), ("xz-zlib", b"end")]
    image, _inode_at, _table = _cramfs_of(order, blocks)
    assert _file_of(image) == b"".join(body for _how, body in blocks)


def test_cramfs_an_xz_block_that_is_damaged_too_long_or_greedy_is_refused(monkeypatch):
    image, _inode_at, _table = _cramfs_of("<", [("xz-zlib", b"a" * 4096)])
    at = image.index(C.XZ_MAGIC)
    bad = bytearray(image)
    bad[at + 8] ^= 0xFF                                              # the stream header's CRC32
    with pytest.raises(C.CramfsError, match="block 0 is XZ and does not decompress"):
        _file_of(bad)
    long, _inode_at, _table = _cramfs_of("<", [("xz-zlib", bytes(1 << 20))], size=4096)
    with pytest.raises(C.CramfsError, match="cut short or longer than 4096 bytes"):
        _file_of(long)
    monkeypatch.setattr(C, "MAX_XZ_MEMORY", 1 << 16)
    with pytest.raises(C.CramfsError, match="Memory usage limit"):
        _file_of(image)


def test_cramfs_a_block_with_no_mark_that_does_not_inflate_says_what_it_may_be():
    image, _inode_at, table = _cramfs_of("<", [("stored", b"\x17" * 100)])
    struct.pack_into("<I", image, table, struct.unpack_from("<I", image, table)[0] & 0x7FFFFFFF)
    with pytest.raises(C.CramfsError, match=r"does not inflate .* patched kernel's \(LZO, LZ4\)"):
        _file_of(image)


def _node(order, nodetype, body):
    head = struct.pack(order + "HHI", J.MAGIC, nodetype, 12 + len(body))
    raw = head + struct.pack(order + "I", J.crc(head)) + body
    return raw + bytes(-len(raw) % 4)


def _dirent(order, pino, version, ino, name, dtype=8, nodetype=J.DIRENT):
    fixed = struct.pack(order + "IIIIBBH", pino, version, ino, 1700000000 + version, len(name), dtype, 0)
    head = struct.pack(order + "HHII", J.MAGIC, nodetype, 40 + len(name), 0)
    head = head[:8] + struct.pack(order + "I", J.crc(head[:8]))
    body = fixed + struct.pack(order + "II", J.crc(head + fixed), J.crc(name)) + name
    raw = head + body
    return raw + bytes(-len(raw) % 4)


def _inode(order, ino, version, isize, offset, data, mode=0o100644, compr=J.COMPR_NONE, stored=None, dsize=None):
    stored = data if stored is None else stored
    dsize = len(data) if dsize is None else dsize
    fixed = struct.pack(order + "IIIHHIIIIIIIBBH", ino, version, mode, 0, 0, isize, 1700000000, 1700000000 + version,
                        1700000000, offset, len(stored), dsize, compr, 0, 0)
    head = struct.pack(order + "HHII", J.MAGIC, J.INODE, 68 + len(stored), 0)
    head = head[:8] + struct.pack(order + "I", J.crc(head[:8]))
    body = fixed + struct.pack(order + "II", J.crc(stored), J.crc(head + fixed)) + stored
    raw = head + body
    return raw + bytes(-len(raw) % 4)


def _fs(order, *nodes):
    image = _node(order, 0x2003, b"") + b"".join(nodes) + b"\xff" * 64        # a clean marker first, as mkfs writes
    return J.JFFS2(io.BytesIO(image))


@pytest.mark.parametrize("order", ["<", ">"])
def test_overwrites_and_truncation_go_by_version_not_place(order):
    fs = _fs(order,
             _inode(order, 2, 4, 9, 8, b"X"),                         # written last, stored first
             _dirent(order, 1, 1, 2, b"a"),
             _inode(order, 2, 1, 11, 0, b"hello world"),
             _inode(order, 2, 3, 5, 5, b""),                          # truncated to 5 bytes
             _inode(order, 2, 2, 11, 6, b"there"))                    # overwrote "world"
    entry = next(e for e in fs.entries() if e.path == "/a")
    assert fs.open(entry).read() == b"hello\0\0\0X" and entry.size == 9


@pytest.mark.parametrize("order", ["<", ">"])
def test_a_header_that_says_it_is_large_does_not_hide_the_nodes_after_it(order, monkeypatch):
    """The commit security review of ba00b71e: the size of a node was gone by, though nothing else of it held."""
    def bare(kind, size, rest=b""):
        head = struct.pack(order + "HHI", J.MAGIC, kind, size)
        return (head + struct.pack(order + "I", J.crc(head)) + rest).ljust(80, b"\0")

    def large(node):                                             # whole, but it says that it goes on
        head = node[:4] + struct.pack(order + "I", 200)
        head += struct.pack(order + "I", J.crc(head))
        return head + node[12:32] + struct.pack(order + "I", J.crc(head + node[12:32])) + node[36:]

    after = _dirent(order, 1, 2, 3, b"b"), _inode(order, 3, 1, 4, 0, b"data")
    for before in (bare(J.INODE, 200), bare(0x2004, 200), large(_dirent(order, 1, 1, 2, b"a"))):
        fs = _fs(order, before, *after, b"\xff" * 200)
        assert "/b" in {e.path for e in fs.entries()}
        assert any("2 whole nodes lie in what other nodes say is theirs" in p for p in fs.problems)
        assert next(e.note for e in fs.entries() if e.path == "/b") == J.INSIDE
        assert fs.open(next(e for e in fs.entries() if e.path == "/b")).read() == b"data"
    broken = bytearray(_inode(order, 2, 1, 150, 0, b"x" * 150))   # its data does not hold, and has nodes in it
    broken[68:68 + sum(map(len, after))] = b"".join(after)
    assert "/b" in {e.path for e in _fs(order, bytes(broken)).entries()}
    # What a node outside gives stays, though one inside is of a later version: a file can hold a flash image
    outside = _dirent(order, 1, 1, 5, b"b"), _inode(order, 5, 1, 4, 0, b"real")
    fs = _fs(order, bytes(broken), *outside)
    entry = next(e for e in fs.entries() if e.path == "/b")
    assert entry.ino == 5 and entry.note is None and fs.open(entry).read() == b"real"
    assert any("1 are of a later version" in p for p in fs.problems)
    assert J.INSIDE in next(e.note for e in fs.entries() if e.ino == 3)         # no name outside is this one's
    monkeypatch.setattr(J, "CRC_BYTES", 3)                          # names are read all the same, and it is said
    fs = _fs(order, bytes(broken))
    assert "/b" in {e.path for e in fs.entries()} and any("1 nodes of inodes or attributes" in p for p in fs.problems)
    monkeypatch.setattr(J, "MAX_NODES", 3)
    fs = _fs(order, bytes(broken))
    assert any("more than 3 nodes" in p for p in fs.problems) and any("1 whole nodes lie" in p for p in fs.problems)


def _holding(order, *inside):
    """A node of file 2 whose data does not hold, with nodes in it."""
    data = b"".join(inside)
    broken = bytearray(_inode(order, 2, 1, len(data) + 8, 0, b"x" * (len(data) + 8)))
    broken[68:68 + len(data)] = data
    return bytes(broken)


def test_what_nodes_inside_others_add_is_told_apart_everywhere():
    """The commit security review of 8520972a: folder times, attributes and the names of deleted files went without."""
    folder = _dirent("<", 1, 1, 4, b"d", 4), _inode("<", 4, 1, 0, 0, b"", mode=0o040755)
    was = next(e for e in _fs("<", *folder).entries() if e.path == "/d").mtime
    fs = _fs("<", _holding("<", _dirent("<", 4, 9, 7, b"new"), _inode("<", 7, 1, 1, 0, b"n")), *folder)
    found = {e.path: e for e in fs.entries()}
    assert found["/d"].mtime == was and found["/d"].note is None                        # its time is not the inside one's
    assert found["/d/new"].note == J.INSIDE

    # An attribute whose reference is outside and whose value is inside; and a value outside is not taken over
    names = _dirent("<", 1, 1, 5, b"f"), _inode("<", 5, 1, 1, 0, b"f"), _xref("<", 5, 1, 2)
    inside = _xattr("<", 1, 9, 1, b"a", b"planted")
    held = next(e for e in _fs("<", _holding("<", inside), *names).entries() if e.path == "/f")
    assert held.streams[0].value == b"planted" and held.note == f"an extended attribute of it is {J.INSIDE}"
    for marked in (0x2000, 0):                                      # in use, and marked as no longer used
        real = bytearray(_xattr("<", 1, 1, 1, b"a", b"real"))
        struct.pack_into("<H", real, 2, struct.unpack_from("<H", real, 2)[0] & ~0x2000 | marked)
        held = next(e for e in _fs("<", _holding("<", inside), *names, bytes(real)).entries() if e.path == "/f")
        values = [s.value for s in held.streams] + [h["value"] for h in held.attribute_history]
        assert values == [b"real"] and held.note is None
    fs = _fs("<", _holding("<", inside, _xref("<", 5, 1, 2)), *names[:2])
    assert not next(e for e in fs.entries() if e.path == "/f").streams
    assert any("1 other inodes have references to attributes" in p for p in fs.problems)

    # A live name that only such a node gives, of an inode outside
    fs = _fs("<", _holding("<", _dirent("<", 1, 1, 6, b"alias")), _inode("<", 6, 1, 1, 0, b"z"))
    assert next(e.note for e in fs.entries() if e.path == "/alias") == J.INSIDE

    # A deleted name, one in a folder that nothing reaches, and the name of an inode that is not reachable
    gone = _dirent("<", 1, 1, 8, b"gone"), _dirent("<", 1, 2, 0, b"gone", 0), _dirent("<", 30, 1, 9, b"lost")
    fs = _fs("<", _holding("<", *gone), _inode("<", 8, 1, 1, 0, b"g"), _inode("<", 9, 1, 1, 0, b"l"))
    for name in ("gone", "lost"):
        notes = [e.note for e in fs.entries() if e.name == name]
        assert notes and all(J.INSIDE in note for note in notes)
    fs = _fs("<", _holding("<", gone[2]), _inode("<", 9, 1, 1, 0, b"l"))
    said = fs._known_as(9)
    assert "'lost'" in said and J.INSIDE in said
    outside = _fs("<", _holding("<", gone[2]), _dirent("<", 31, 1, 9, b"own"))
    assert outside._known_as(9) == "an entry names it 'own' in the folder of inode 31"


def test_what_is_said_of_the_root_folder_is_in_the_index(tmp_path, monkeypatch):
    """The commit security review of 024c63eb: its row had neither its note nor its earlier attributes."""
    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "config"))
    path = tmp_path / "root.img"
    path.write_bytes((_node("<", 0x2003, b"") + _holding("<", _xattr("<", 1, 1, 1, b"a", b"planted"))
                      + _xattr("<", 2, 1, 1, b"a", b"earlier") + _xref("<", 1, 1, 4) + _xref("<", 1, 2, 2)
                      + _dirent("<", 1, 1, 5, b"f") + _inode("<", 5, 1, 1, 0, b"f")).ljust(0x10000, b"\xff"))
    session = cli.Session(argparse.Namespace(disk=str(path), volume="auto"))
    row = session.entry("/")
    found = entry_json(row, "jffs2")
    assert found["entry_note"] == f"an extended attribute of it is {J.INSIDE}"
    assert [h["value"] for h in found["attribute_history"]] == ["earlier"] and "user.a" in row["streams"]
    session.close()


def test_a_deletion_stored_before_the_name_it_deletes():
    o = "<"
    fs = _fs(o,
             _dirent(o, 1, 6, 0, b"b"),                               # the deletion, stored before the creation
             _dirent(o, 1, 5, 3, b"b"), _inode(o, 3, 1, 4, 0, b"gone"),
             _dirent(o, 1, 7, 0, b"c"), _dirent(o, 1, 8, 4, b"c"),     # deleted, then made again
             _inode(o, 4, 1, 3, 0, b"new"))
    entries = {(e.path, e.deleted): e for e in fs.entries()}
    gone = entries[("/b", True)]
    assert gone.ino == 3 and gone.size == 4 and fs.open(gone).read() == b"gone"       # its inode's nodes are left
    assert "deleted by entry version 6 at 2023-11-14T22:13:26Z: inode 3" in gone.note
    assert not entries[("/c", False)].deleted and fs.open(entries[("/c", False)]).read() == b"new"
    assert not fs.problems


def test_deleted_files_folders_and_nameless_inodes():
    """What `rm` leaves on the flash until garbage collection: the deleting entry (inode 0) and the inode's nodes."""
    o = "<"
    fs = _fs(o,
             _dirent(o, 1, 1, 2, b"kept"), _inode(o, 2, 1, 2, 0, b"ok"),
             # a folder with a file in it, both deleted (rm -r: the file's name first, then the folder's)
             _dirent(o, 1, 2, 3, b"dir", dtype=4), _inode(o, 3, 1, 0, 0, b"", mode=0o40755),
             _dirent(o, 3, 3, 4, b"inner"), _inode(o, 4, 1, 5, 0, b"inner"),
             _dirent(o, 3, 4, 0, b"inner"), _dirent(o, 1, 5, 0, b"dir", dtype=4),
             # a name given to a second file: the first one is listed as well
             _dirent(o, 1, 6, 5, b"reused"), _inode(o, 5, 1, 3, 0, b"one"),
             _dirent(o, 1, 7, 0, b"reused"), _dirent(o, 1, 8, 6, b"reused"), _inode(o, 6, 1, 3, 0, b"two"),
             # a deleted name whose inode has no node left
             _dirent(o, 1, 9, 7, b"erased"), _dirent(o, 1, 10, 0, b"erased"),
             # nodes no entry names any more
             _inode(o, 9, 1, 6, 0, b"orphan"),
             # a hard link with both names deleted
             _dirent(o, 1, 11, 8, b"l1"), _dirent(o, 1, 12, 8, b"l2"), _inode(o, 8, 1, 4, 0, b"link"),
             _dirent(o, 1, 13, 0, b"l1"), _dirent(o, 1, 14, 0, b"l2"))
    got = {(e.path, e.deleted): e for e in fs.entries()}
    assert not fs.problems
    assert set(got) == {("/kept", False), ("/dir", True), ("/dir/inner", True), ("/reused", False),
                        ("/reused", True), ("/erased", True), ("/(inode 9)", True), ("/l1", True), ("/l2", True)}
    assert got[("/dir", True)].kind == "dir" and fs.open(got[("/dir/inner", True)]).read() == b"inner"
    assert fs.open(got[("/reused", True)]).read() == b"one" and fs.open(got[("/reused", False)]).read() == b"two"
    assert "an earlier file of this name (entry version 6); the name is inode 6's now" in got[("/reused", True)].note
    erased = got[("/erased", True)]
    assert erased.ino == 0 and fs.open(erased).read() == b""
    assert erased.note == "deleted (entry version 10): the name only; it named inode 7, which has no node left"
    assert fs.open(got[("/(inode 9)", True)]).read() == b"orphan"
    assert "no directory entry left names it" in got[("/(inode 9)", True)].note
    assert fs.open(got[("/l1", True)]).read() == fs.open(got[("/l2", True)]).read() == b"link"
    refs = [e.ref for e in fs.entries()]
    assert len(refs) == len(set(refs)) and all(fs.entry(r).ref == r for r in refs)


def test_a_deleted_folder_that_names_itself_is_listed_once():
    o = "<"
    fs = _fs(o, _dirent(o, 1, 1, 3, b"d", dtype=4), _inode(o, 3, 1, 0, 0, b"", mode=0o40755),
             _dirent(o, 3, 2, 3, b"loop", dtype=4), _dirent(o, 3, 3, 0, b"loop", dtype=4),
             _dirent(o, 1, 4, 0, b"d", dtype=4))
    paths = sorted(e.path for e in fs.entries())
    assert paths == ["/d", "/d/loop"]


def test_bad_crcs_obsolete_nodes_and_compressions():
    o = "<"
    good = _inode(o, 2, 2, 8, 0, b"original")
    bad = bytearray(_inode(o, 2, 3, 8, 0, b"tampered"))
    bad[70] ^= 1                                                     # its data, so its data CRC is wrong
    obsolete = _inode(o, 3, 1, 0, 0, b"")
    obsolete = bytearray(obsolete)
    struct.pack_into(o + "H", obsolete, 2, J.INODE & ~J.ACCURATE)    # the kernel clears the bit; the CRCs stay
    fs = _fs(o, _dirent(o, 1, 1, 2, b"f"), good, bytes(bad), bytes(obsolete),
             _dirent(o, 1, 2, 5, b"z"), _inode(o, 5, 1, 4096, 0, bytes(4096), compr=J.COMPR_ZERO, stored=b""),
             _dirent(o, 1, 3, 6, b"zl"), _inode(o, 6, 1, 1000, 0, b"ab" * 500, compr=J.COMPR_ZLIB,
                                              stored=zlib.compress(b"ab" * 500)))
    entries = {e.path: e for e in fs.entries()}
    assert fs.open(entries["/f"]).read() == b"original"            # the tampered node is not used
    assert fs.counts["bad_crc"] == 1 and fs.counts["obsolete"] == 1
    assert fs.open(entries["/z"]).read() == bytes(4096)
    assert fs.open(entries["/zl"]).read() == b"ab" * 500


def _rtime_compress(data: bytes) -> bytes:
    """fs/jffs2/compr_rtime.c's compressor."""
    positions = [0] * 256
    out, pos = bytearray(), 0
    while pos < len(data):
        value = data[pos]
        out.append(value)
        pos += 1
        back = positions[value]
        positions[value] = pos
        run = 0
        while back + run < pos and pos < len(data) and data[pos] == data[back + run] and run < 255:
            pos += 1
            run += 1
        out.append(run)
    return bytes(out)


def test_rtime():
    data = b"aaaaabababababcabcabc" * 20 + bytes(range(256))
    assert J._rtime(_rtime_compress(data), len(data)) == data
    with pytest.raises(J.Jffs2Error, match="ends after"):
        J._rtime(_rtime_compress(data)[:10], len(data))


def test_a_data_node_past_the_size_limit_is_refused(monkeypatch):
    monkeypatch.setattr(J, "MAX_FILE", 100)
    o = "<"
    fs = _fs(o, _dirent(o, 1, 1, 2, b"big"), _inode(o, 2, 1, 1 << 30, (1 << 30) - 1, b"x"))
    with pytest.raises(J.Jffs2Error, match="past 100 bytes"):
        fs.open(next(e for e in fs.entries() if e.path == "/big")).read()


@pytest.mark.parametrize("seed", range(40))
def test_damaged_images_do_not_crash(seed):
    """Random bytes changed in each image: opening, listing and reading raise only the readers' own errors."""
    import random

    rnd = random.Random(seed)
    name = IMAGES[seed % len(IMAGES)]
    data = bytearray(_image(name))
    for _ in range(rnd.randrange(1, 60)):
        data[rnd.randrange(0, len(data))] = rnd.randrange(256)
    try:
        fs = _reader(name, bytes(data))
    except (J.Jffs2Error, C.CramfsError):
        return
    for e in fs.entries():
        if e.kind == "file":
            try:
                fs.open(e).read()
            except (J.Jffs2Error, C.CramfsError):
                pass


def test_a_volume_whose_first_erase_block_is_empty():
    erased = b"\xff" * 0x10000 + _image("jffs2")
    assert J.byte_order(io.BytesIO(erased)) == "<"
    fs = J.JFFS2(io.BytesIO(erased))
    assert len(fs.entries()) == len(MANIFEST)
    assert J.byte_order(io.BytesIO(b"\xff" * (2 << 20))) is None
    assert J.byte_order(io.BytesIO(b"\xff" * (3 << 20) + b"\xff" * 0x200 + _image("jffs2"))) == "<"   # past FIND_IN
    assert J.byte_order(io.BytesIO(b"\0" * 0x10000 + _image("jffs2"))) is None     # not erased: not looked into


def test_a_jffs2_that_linux_wrote_and_used():
    """jffs2-kernel: written by Linux (Alpine's linux-lts 6.6 in QEMU, on block2mtd: 1 MiB of 64 KiB erase blocks),
    then remounted and listed by the kernel itself (jffs2-kernel.json). It holds what only a kernel makes: LZO data
    (its preferred compressor), a ZERO node for a sparse file's hole, truncation nodes, and, after one file was
    rewritten 300 times, garbage collection: the oldest versions erased, a partial node rewritten, nodes copied with
    their versions. Every entry reads as the kernel gave it."""
    want = json.loads((FIX / "jffs2-kernel.json").read_text(encoding="utf-8"))["entries"]
    fs = J.JFFS2(io.BytesIO(_image("jffs2-kernel")))
    got = {e.path: e for e in fs.entries()}
    assert not fs.problems and set(got) == set(want) - {"/"}
    assert min(w["mtime"] for p, w in want.items() if p != "/") > 1_700_000_000     # the VM's clock was set
    for path, w in want.items():
        if path == "/":
            continue
        e = got[path]
        assert (e.attributes & 0o7777, e.uid, e.gid, e.mtime // 10**9) == (w["mode"], w["uid"], w["gid"], w["mtime"]), \
            path
        if "sha256" in w:
            data = fs.open(e).read()
            assert (len(data), hashlib.sha256(data).hexdigest()) == (w["size"], w["sha256"]), path
        if "link" in w:
            assert e.link == w["link"]
    assert fs.open(got["/etc/trunc.txt"]).read() == b"hello\0\0\0X"
    compressions = {n.compr for nodes in fs.data.values() for n in nodes}
    assert {J.COMPR_LZO, J.COMPR_ZERO, J.COMPR_NONE} <= compressions
    counter = fs.data[got["/counter.txt"].ref]
    assert min(n.version for n in counter) > 300                     # the first rewrites' blocks were erased


def test_files_linux_deleted_from_a_jffs2():
    """jffs2-deleted (make-jffs2-deleted.sh): Linux deleted files on 4 MiB of flash and did not collect garbage, and
    hashed each one just before (jffs2-deleted.json "deleted"). Each comes back as the kernel last had it: a file of
    several nodes, a folder's files, one rewritten and one truncated before deletion, the earlier file of a reused
    name. The hard link's removed name and a renamed file's old name are names only, pointing at the live file. Linux
    began writing 1.9 MiB in (its first mount starts at a pseudo-random erase block): found past the erased start."""
    want = json.loads((FIX / "jffs2-deleted.json").read_text(encoding="utf-8"))
    image = _image("jffs2-deleted")
    assert len(image) - len(image.lstrip(b"\xff")) > J.FIND_IN                 # the old 1 MiB window missed it
    fs = J.JFFS2(io.BytesIO(image))
    entries = fs.entries()
    live = {e.path for e in entries if not e.deleted}
    assert not fs.problems and live == set(want["entries"]) - {"/"}
    deleted = {e.path: e for e in entries if e.deleted}
    assert set(deleted) == set(want["deleted"]) | {"/gone-dir", "/etc/link.txt", "/etc/old-name.txt"}
    for path, w in want["deleted"].items():
        data = fs.open(deleted[path]).read()
        assert (len(data), hashlib.sha256(data).hexdigest()) == (w["size"], w["sha256"]), path
        assert deleted[path].ino and "read from its" in deleted[path].note, path
        # its own bytes (the kernel's hash): not said to be a later file's, or unknown
        row = {"deleted": 1, "kind": "file", "ref": deleted[path].ref, "size": len(data), "ntfs": None}
        assert files.deleted_clusters(SimpleNamespace(fs_type="jffs2", fs=fs), row) is None, path
    assert deleted["/gone-dir"].kind == "dir"
    assert "the name is inode" in deleted["/etc/reused.txt"].note
    for path, now in (("/etc/link.txt", "/keep/linked.txt"), ("/etc/old-name.txt", "/keep/new-name.txt")):
        e = deleted[path]
        assert not e.ino and fs.open(e).read() == b"" and f"which is not deleted: its file is {now}" in e.note


def test_deleted_jffs2_files_through_the_index_ls_and_cat(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "config"))
    o = "<"
    image = (_node(o, 0x2003, b"") + _dirent(o, 1, 1, 2, b"gone.txt") + _inode(o, 2, 1, 10, 0, b"soon gone\n")
             + _dirent(o, 1, 2, 3, b"d", dtype=4) + _inode(o, 3, 1, 0, 0, b"", mode=0o40755)
             + _dirent(o, 3, 3, 4, b"f") + _inode(o, 4, 1, 6, 0, b"inner\n")
             + _dirent(o, 3, 4, 0, b"f") + _dirent(o, 1, 5, 0, b"d", dtype=4)
             + _dirent(o, 1, 6, 0, b"gone.txt"))
    image += b"\xff" * (-len(image) % 0x10000)
    path = tmp_path / "jffs2-deleted.img"
    path.write_bytes(image)
    session = cli.Session(argparse.Namespace(disk=str(path), volume="auto"))
    assert session.volume.fs_type == "jffs2"
    for want, data in (("/gone.txt", b"soon gone\n"), ("/d/f", b"inner\n")):
        row = next(r for r in session.index.lookup_all(want) if r["deleted"])
        assert row["ref"] >= J.DELETED_REF and b"".join(files.stream(session.volume, session.disk, row)) == data
        found = entry_json(row, "jffs2")
        assert found["deleted"] and "read from its 1 node(s) still on the flash" in found["recovery_note"]
        assert found["attributes"] == ["mode -rw-r--r-- (0644)"]       # the POSIX mode, not Windows attributes
    assert session.index.meta()["jffs2_reader"] == index.JFFS2_READER
    session.close()
    capsys.readouterr()
    cli.main(["stat", str(path), "/gone.txt"])
    out = capsys.readouterr().out
    assert "recovered           deleted by entry version 6" in out and "mode                -rw-r--r-- (0644)" in out


def test_a_jffs2_index_from_before_deleted_files_is_built_again(tmp_path, monkeypatch):
    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "config"))
    path = tmp_path / "j.img"
    path.write_bytes(_image("jffs2"))
    session = cli.Session(argparse.Namespace(disk=str(path), volume="auto"))
    assert session.index.complete
    session.index.db.execute("DELETE FROM meta WHERE key = 'jffs2_reader'")
    assert not session.index.complete
    session.close()


@pytest.mark.parametrize("fs_type", sorted(cli.POSIX_MODE_FS))
def test_a_posix_mode_is_shown_as_a_mode(fs_type):
    """Every reader that keeps the POSIX mode in `attributes` (before 2026-11-21 only HFS+ and APFS were read so:
    0o100644 elsewhere showed as Windows' system, archive and temporary flags)."""
    assert cli.attribute_names(0o100644, fs_type) == ["mode -rw-r--r-- (0644)"]
    assert cli.attribute_names(0x20, "ntfs") == ["archive"]


def test_a_chain_of_deleted_folders_stops_at_the_depth_limit(monkeypatch):
    """The commit security review of b1962f48: deleted folders nested in deleted folders were walked to any depth, each
    path longer than the last."""
    monkeypatch.setattr(J, "MAX_DEPTH", 5)
    o = "<"
    nodes = []
    for n in range(2, 12):                       # inode n is a deleted folder inside inode n - 1 (1: the root)
        nodes += [_dirent(o, n - 1, 2 * n, n, b"d", dtype=4), _dirent(o, n - 1, 2 * n + 1, 0, b"d", dtype=4),
                  _inode(o, n, 1, 0, 0, b"", mode=0o40755)]
    fs = _fs(o, *nodes)
    depths = [e.path.count("/") for e in fs.entries()]
    assert max(depths) == 5 and any("nested deeper than 5" in p for p in fs.problems)


def _xattr(order, xid, version, prefix, name, value, bad_data=False):
    data = name + b"\0" + value
    fixed = struct.pack(order + "IIBBHI", xid, version, prefix, len(name), len(value), J.crc(data) ^ bad_data)
    head = struct.pack(order + "HHI", J.MAGIC, J.XATTR, 32 + len(data))
    head += struct.pack(order + "I", J.crc(head))
    raw = head + fixed + struct.pack(order + "I", J.crc(head + fixed)) + data
    return raw + bytes(-len(raw) % 4)


def _xref(order, ino, xid, seqno):
    head = struct.pack(order + "HHI", J.MAGIC, J.XREF, 28)
    head += struct.pack(order + "I", J.crc(head))
    fixed = struct.pack(order + "III", ino, xid, seqno)
    return head + fixed + struct.pack(order + "I", J.crc(head + fixed))


def test_extended_attributes_linux_set_on_a_jffs2(tmp_path, monkeypatch, capsys):
    """jffs2-xattr (make-jffs2-xattr.sh): Linux 6.6 set user, trusted and security attributes and an empty one, gave
    two files the same attribute (one shared attribute node), changed a value, removed an attribute, set one on a
    folder, and deleted a file that had attributes; getfattr read each (jffs2-xattr.json). Every attribute in effect
    is a stream with getfattr's value, the deleted file's too; the changed value's earlier one and the removed one
    are its attribute history, through the index, stat, cat PATH:NAME and the GUI's entry."""
    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "config"))
    want = json.loads((FIX / "jffs2-xattr.json").read_text(encoding="utf-8"))
    image = _image("jffs2-xattr")
    fs = J.JFFS2(io.BytesIO(image))
    entries = [fs.root_entry] + fs.entries()
    assert not fs.problems and fs.counts["bad_crc"] == 0
    for e in entries:
        expected = want["deleted"][e.path] if e.deleted else want["attributes"][e.path]
        assert {s.name: s.value.hex() for s in e.streams} == expected, e.path
    assert want["attributes"]["/etc/attrs.txt"]["user.empty"] == "" and "security.label" in want["attributes"][
        "/etc/attrs.txt"]
    history = {e.path: [(h["name"], h["value"], h["state"]) for h in e.attribute_history] for e in entries}
    assert history["/etc/changed.txt"] == [("user.v", b"first", "replaced by a later value")]
    assert history["/etc/removed.txt"] == [("user.gone", b"was-here", "removed")]
    assert sum(bool(h) for h in history.values()) == 2
    assert {xid for xid, (_v, name, _x) in fs.xdatums.items() if name == "user.shared"} == {5}    # one, shared
    path = tmp_path / "jffs2-xattr.img"
    path.write_bytes(image)
    cli.main(["stat", str(path), "/etc/removed.txt"])
    out = capsys.readouterr().out
    assert "earlier attribute" in out and "user.gone=was-here (removed)" in out and "stream :user.stays" in out
    session = cli.Session(argparse.Namespace(disk=str(path), volume="auto"))
    row, stream, _ = session.entry_and_stream("/etc/deleted.txt:trusted.t")      # cat PATH:NAME's resolution
    assert row["deleted"] and b"".join(files.stream(session.volume, session.disk, row, size=3, ads=stream)) == \
        b"\x00\xff\x10"
    row = session.entry("/etc/changed.txt")
    assert entry_json(row, "jffs2")["attribute_history"] == [
        {"name": "user.v", "state": "replaced by a later value", "value": "first"}]
    session.close()


def test_attribute_nodes_with_a_wrong_crc_or_too_many_references_are_not_used():
    """An attribute node whose data CRC is wrong is not used (counted, as any other node), nor a reference with a
    wrong CRC; an attribute whose node is not on the flash is said, not invented."""
    o = "<"
    bad_ref = bytearray(_xref(o, 2, 3, 4))
    bad_ref[-1] ^= 1
    fs = _fs(o, _dirent(o, 1, 1, 2, b"f"), _inode(o, 2, 1, 1, 0, b"x"),
             _xattr(o, 1, 1, 1, b"good", b"value"), _xref(o, 2, 1, 2),
             _xattr(o, 2, 1, 1, b"bad", b"value", bad_data=True), _xref(o, 2, 2, 4),
             bytes(bad_ref), _xref(o, 2, 9, 6))
    entry = next(e for e in fs.entries() if e.path == "/f")
    assert [(s.name, s.value) for s in entry.streams] == [("user.good", b"value")]
    assert fs.counts["bad_crc"] == 2
    assert entry.attribute_history[-1]["state"].startswith("2 reference(s) to an attribute whose node is not")


def test_a_deleted_file_garbage_collection_partly_erased():
    """jffs2-gc (make-jffs2-gc.sh): Linux deleted a 60-page file on 1 MiB of flash, then rewrote another file until
    garbage collection had erased 50 of its 64 nodes, and the entry naming it. Its 14 nodes left are listed as
    "(inode N)", the name as a name only; every page those nodes cover reads as the kernel had it, and the note gives
    the bytes no node left covers, which read as zeros: nothing is made up where the flash holds nothing."""
    want = json.loads((FIX / "jffs2-gc.json").read_text(encoding="utf-8"))
    gone = want["deleted"]
    assert (want["nodes_after_deletion"], want["nodes_left"]) == (64, 14)
    fs = J.JFFS2(io.BytesIO(_image("jffs2-gc")))
    deleted = {e.path: e for e in fs.entries() if e.deleted}
    assert deleted[gone["path"]].note.endswith("the name only") and not deleted[gone["path"]].ino
    entry = deleted[f"/(inode {gone['inode']})"]
    data = fs.open(entry).read()
    assert fs.in_use_again(entry) == "unknown"              # not whole: bytes the flash has lost
    assert len(data) == gone["size"] and len(fs.data[gone["inode"]]) == want["nodes_left"]
    m = re.search(r"(\d+) of its (\d+) bytes are in no node left .* bytes 0-(\d+)$", entry.note)
    assert m and int(m[1]) == int(m[3]) + 1 and int(m[2]) == gone["size"]
    first = int(m[1])                                       # the first byte a node left covers
    assert not any(data[:first])
    whole = [i for i in range(len(gone["pages"])) if i * 4096 >= first]
    assert len(whole) == 13 and all(
        hashlib.sha256(data[i * 4096:(i + 1) * 4096]).hexdigest() == gone["pages"][i] for i in whole)


def test_a_nand_dump_with_its_out_of_band_areas():
    """jffs2-nand (make-jffs2-nand.sh): JFFS2 Linux (Ubuntu 24.04's 6.8) wrote on nandsim as a 128 MiB chip of 2 KiB
    pages and 64 bytes out of band, dumped with nanddump --oob, as a chip-off read gives it. Found and read without
    the out-of-band bytes: every file as the kernel listed it, the deleted one as it was, no node's CRC wrong. As it
    is, the dump's first MiB holds no node (only cleanmarkers in the out-of-band areas), and nodes across pages are
    cut by the out-of-band bytes in them."""
    want = json.loads((FIX / "jffs2-nand.json").read_text(encoding="utf-8"))
    image = _image("jffs2-nand")
    assert (want["page"], want["oob"]) == (2048, 64) and len(image) == want["size"] // 2048 * 2112
    assert J._order_in(image[:J.FIND_IN]) is None and J.byte_order(io.BytesIO(image)) == "<"
    fs = J.JFFS2(io.BytesIO(image))
    assert fs.nand == (2048, 64) and "a NAND dump: 2048-byte pages" in fs.describe()
    # the choice is said, with what the dump as it is held (the commit security review of 120da3fc)
    assert len(fs.problems) == 1 and fs.problems[0].startswith("read as a NAND dump: 2048-byte pages")
    assert re.search(r"read as it is, (\d+) of (\d+) directory entries", fs.problems[0])
    assert fs.counts["bad_crc"] == 0
    entries = fs.entries()
    live = {e.path: e for e in entries if not e.deleted}
    assert set(live) == set(want["entries"]) - {"/"}
    for path, w in want["entries"].items():
        if "sha256" in w:
            data = fs.open(live[path]).read()
            assert (len(data), hashlib.sha256(data).hexdigest()) == (w["size"], w["sha256"]), path
    for path, w in want["deleted"].items():
        gone = next(e for e in entries if e.path == path and e.deleted)
        assert hashlib.sha256(fs.open(gone).read()).hexdigest() == w["sha256"]
    assert J._valid_nodes(image)[0] < J._valid_nodes(J.nand_strip(image, 2048, 64))[0]


def test_an_image_that_is_not_nand_is_read_as_it_is():
    """No layout is taken where taking the out-of-band bytes out does not make more nodes whole: an image a NAND
    layout divides is still read as it is when its nodes are whole."""
    o = "<"
    nodes = _node(o, 0x2003, b"") + _dirent(o, 1, 1, 2, b"f") + _inode(o, 2, 1, 5, 0, b"hello")
    image = nodes + b"\xff" * (2112 * 8 - len(nodes))
    fs = J.JFFS2(io.BytesIO(image))
    assert fs.nand is None and fs.open(fs.entries()[0]).read() == b"hello"


def test_a_volume_that_starts_erased_costs_no_nand_reads(monkeypatch):
    """The NAND probe tries only a layout that puts the first byte not erased in an out-of-band area of one of the
    first 64 pages: an erased volume with something else after it is not read again for each layout."""
    stripped = []
    monkeypatch.setattr(J, "nand_strip", lambda raw, page, oob: stripped.append(page) or b"")
    assert J.byte_order(io.BytesIO(b"\xff" * (3 << 20) + b"\x01" * 100)) is None and stripped == []
    assert J.byte_order(io.BytesIO(b"\xff" * 2050 + b"\x85\x19\x03\x20" + b"\xff" * 4096)) is None
    assert 2048 in stripped                                  # a cleanmarker where 2 KiB pages keep it: tried


def test_nand_layouts_are_chosen_from_a_bounded_sample(monkeypatch):
    """The layout is chosen from NAND_SAMPLE_PAGES pages from the first node on, and the whole dump is stripped once
    (the commit security review of 120da3fc: each layout stripped the whole image, several copies of up to 1 GiB);
    an image whose nodes are whole there is not stripped at all."""
    image = _image("jffs2-nand")
    stripped = []
    real = J.nand_strip
    monkeypatch.setattr(J, "nand_strip", lambda raw, page, oob: stripped.append(len(raw)) or real(raw, page, oob))
    fs = J.JFFS2(io.BytesIO(image))
    assert fs.nand == (2048, 64)
    assert sorted(stripped)[:-1] == [n for n in sorted(stripped)[:-1] if n <= J.NAND_SAMPLE_PAGES * (16384 + 1280)]
    assert stripped.count(len(image)) == 1                 # the whole dump, once
    stripped.clear()
    o = "<"
    nodes = _node(o, 0x2003, b"") + _dirent(o, 1, 1, 2, b"f") + _inode(o, 2, 1, 5, 0, b"hello")
    J.JFFS2(io.BytesIO(nodes + b"\xff" * (2112 * 8 - len(nodes))))
    assert stripped == []


def test_whole_nodes_across_out_of_band_areas_keep_a_dump_as_it_is():
    """A crafted image that looks like a NAND dump in the sample that chooses a layout, with a whole inode past it
    lying across an out-of-band area (which a NAND dump cannot have): read as it is, and said, so stripping does
    not drop that node (the commit security review of 39200dd3)."""
    image = bytearray(_image("jffs2-nand"))
    unit = 2048 + 64
    node = _inode("<", 77, 1, 5, 0, b"plain") + _dirent("<", 1, 1, 77, b"hidden.txt")
    at = (len(image) // unit - 2) * unit + 2048 - 40              # near the end, across the page's out-of-band area
    image[at:at + len(node)] = node
    assert J.whole_across_oob(bytes(image), 2048, 64)[0] >= 1
    fs = J.JFFS2(io.BytesIO(bytes(image)))
    assert fs.nand is None and any("which a NAND dump cannot have" in p for p in fs.problems)
    assert any(e.path == "/hidden.txt" for e in fs.entries())


def test_the_whole_image_check_is_bounded_and_fails_closed(monkeypatch):
    """The check for whole nodes across out-of-band areas counts extended attribute nodes too, and when it cannot
    finish (here MAX_NODES lowered) keeps the image as it is, said (the commit security review of 29761f3e)."""
    image = _image("jffs2-nand")
    assert J.whole_across_oob(image, 2048, 64) == (0, True)
    planted = bytearray(image)
    unit = 2048 + 64
    at = (len(planted) // unit - 3) * unit + 2048 - 16
    node = _xattr("<", 9, 1, 1, b"n", b"v" * 8)
    planted[at:at + len(node)] = node
    assert J.whole_across_oob(bytes(planted), 2048, 64) == (1, True)
    monkeypatch.setattr(J, "MAX_NODES", 5)
    assert J.whole_across_oob(image, 2048, 64)[1] is False
    fs = J.JFFS2(io.BytesIO(image))
    assert fs.nand is None and any("too many nodes to check" in p for p in fs.problems)


def _by_path(fs) -> dict:
    return {e.path: e for e in fs.entries()}


def test_names_whose_folder_nothing_reaches_are_listed_and_not_called_deleted_or_nameless():
    """Folder 9's own entry and nodes are gone (garbage collection, or damage): its names are still on the flash. The
    file was given at the root as an inode that "no directory entry left names"."""
    o = "<"
    fs = _fs(o, _dirent(o, 1, 1, 2, b"kept"), _inode(o, 2, 1, 2, 0, b"ok"),
             _dirent(o, 9, 1, 5, b"ledger.xls"), _inode(o, 5, 1, 6, 0, b"secret"),
             _dirent(o, 9, 2, 6, b"nameonly.txt"),
             _dirent(o, 9, 3, 7, b"gone.doc"), _dirent(o, 9, 4, 0, b"gone.doc"),
             _dirent(o, 9, 5, 10, b"sub", dtype=4), _dirent(o, 10, 1, 11, b"deep"), _inode(o, 11, 1, 1, 0, b"d"))
    got = _by_path(fs)
    assert set(got) == {"/kept", "/(inode 9)", "/(inode 9)/ledger.xls", "/(inode 9)/nameonly.txt",
                        "/(inode 9)/gone.doc", "/(inode 9)/sub", "/(inode 9)/sub/deep"}
    assert {p for p, e in got.items() if e.deleted} == {"/(inode 9)/gone.doc"}      # the one with a deleting entry
    assert fs.open(got["/(inode 9)/ledger.xls"]).read() == b"secret"
    assert "whether it was deleted is not known" in got["/(inode 9)/ledger.xls"].note
    assert got["/(inode 9)"].kind == got["/(inode 9)/sub"].kind == "dir"
    assert not any("no directory entry left names it" in (e.note or "") for e in fs.entries())
    assert any("1 folder(s) that no listed folder names hold names" in p for p in fs.problems)
    refs = [e.ref for e in fs.entries()]
    assert len(refs) == len(set(refs)) and all(fs.entry(r).ref == r for r in refs)


def test_a_file_a_deleted_folder_still_names_keeps_its_name():
    """The folder's name was deleted, and no deletion of the file's own name is on the flash."""
    o = "<"
    fs = _fs(o, _dirent(o, 1, 1, 3, b"dir", dtype=4), _inode(o, 3, 1, 0, 0, b"", mode=0o40755),
             _dirent(o, 3, 2, 4, b"inner"), _inode(o, 4, 1, 5, 0, b"inner"), _dirent(o, 1, 3, 0, b"dir", dtype=4))
    got = _by_path(fs)
    assert set(got) == {"/dir", "/dir/inner"} and got["/dir/inner"].deleted
    assert "in a deleted folder, with no entry left that deletes this name" in got["/dir/inner"].note


def test_folders_that_only_name_each_other_are_listed_once():
    o = "<"
    fs = _fs(o, _dirent(o, 8, 1, 9, b"a", dtype=4), _dirent(o, 9, 1, 8, b"b", dtype=4))
    assert sorted(_by_path(fs)) == ["/(inode 8)", "/(inode 8)/a", "/(inode 8)/a/b"]


def test_jffs2_dot_names_are_listed_and_flagged():
    o = "<"
    nodes = [_dirent(o, 1, 1, 5, b".."), _inode(o, 5, 1, 6, 0, b"secret"), _dirent(o, 1, 1, 6, b"."),
             _inode(o, 6, 1, 6, 0, b"hidden")]
    fs = _fs(o, *nodes)
    got = _by_path(fs)
    assert set(got) == {"/\\x2E\\x2E", "/\\x2E"} and all(e.note and not e.deleted for e in got.values())
    assert len(fs.problems) == 2


def test_the_names_of_one_inode_share_its_attributes(monkeypatch):
    """1,500 names of an inode with 1,500 attributes, 230 KB of flash, made 2.2 million of them in memory."""
    o, n = "<", 40
    nodes = [_xattr(o, i + 1, 1, 1, b"a%d" % i, b"v") for i in range(n)] + [_xref(o, 5, i + 1, 2) for i in range(n)]
    nodes += [_inode(o, 5, 1, 0, 0, b"")] + [_dirent(o, 1, 1, 5, b"n%02d" % i) for i in range(n)]
    entries = _fs(o, *nodes).entries()
    assert len(entries) == n and all(len(e.streams) == n for e in entries)
    assert len({id(e.streams) for e in entries}) == 1
    monkeypatch.setattr(J, "MAX_ATTRIBUTE_BYTES", 10 * n * 70)
    fs = _fs(o, *nodes)
    listed = [len(e.streams) for e in fs.entries()]
    assert len(listed) == n and 0 < listed.count(n) < n and set(listed) == {0, n}
    assert f"{listed.count(0)} entries are listed without their extended attributes" in fs.problems[-1]


def test_a_files_sizes_are_applied_without_building_each(monkeypatch):
    """Nodes that raise a file to 256 MiB and cut it to 0 again, over and over, wrote those zeros at each."""
    o, size = "<", J.MAX_FILE // 4
    nodes = [_inode(o, 5, 2 * i + k + 1, size if k == 0 else 0, 0, b"", mode=0o120777) for i in range(60) for k in (0, 1)]
    fs = _fs(o, _dirent(o, 1, 1, 5, b"link", 10), *nodes, _inode(o, 5, 999, 3, 0, b"abc", mode=0o120777))
    import tracemalloc

    tracemalloc.start()
    [link] = fs.entries()
    assert link.link == "abc" and tracemalloc.get_traced_memory()[1] < 16 << 20
    tracemalloc.stop()
    # what a cut leaves, a later node that makes the file longer does not bring back
    fs = _fs(o, _dirent(o, 1, 1, 5, b"f"), _inode(o, 5, 1, 8, 0, b"abcdefgh"), _inode(o, 5, 2, 3, 3, b""),
             _inode(o, 5, 3, 6, 5, b"Z"))
    assert fs.open(_by_path(fs)["/f"]).read() == b"abc\0\0Z"
    monkeypatch.setattr(J, "MAX_WORK", 10)
    with pytest.raises(J.Jffs2Error, match="rewritten ones counted"):
        fs = _fs(o, _dirent(o, 1, 1, 5, b"f"), _inode(o, 5, 1, 8, 0, b"abcdefgh"), _inode(o, 5, 2, 8, 0, b"abcdefgh"))
        fs.open(_by_path(fs)["/f"]).read()


def test_a_compressed_node_gives_at_most_a_page():
    """A node's own size bounds what it is inflated to, and 200 KB of flash said 200 MB for a file of 5 bytes."""
    import tracemalloc

    o, size = "<", 200 << 20
    bomb = zlib.compress(bytes(size))
    fs = _fs(o, _dirent(o, 1, 1, 5, b"f"), _inode(o, 5, 1, 5, 0, b"", compr=J.COMPR_ZLIB, stored=bomb, dsize=size))
    entry = _by_path(fs)["/f"]
    tracemalloc.start()
    with pytest.raises(J.Jffs2Error, match="a compressed node of 209715200 bytes"):
        fs.open(entry).read()
    assert tracemalloc.get_traced_memory()[1] < 8 << 20
    tracemalloc.stop()


def test_what_an_unreached_folder_still_names_is_not_called_deleted_because_a_deleted_one_names_it_too():
    """Folder 7 is named in a deleted folder and in folder 9, whose own entry is gone: what is in 7 may be live."""
    o = "<"
    nodes = [_dirent(o, 1, 1, 3, b"gone", dtype=4), _inode(o, 3, 1, 0, 0, b"", mode=0o40755),
             _dirent(o, 1, 2, 0, b"gone", dtype=4), _dirent(o, 3, 1, 7, b"x", dtype=4),
             _dirent(o, 7, 1, 8, b"f"), _inode(o, 8, 1, 1, 0, b"f")]
    got = _by_path(_fs(o, *nodes, _dirent(o, 9, 1, 7, b"kept", dtype=4)))
    assert not got["/(inode 9)/kept/f"].deleted and "/gone/x/f" not in got and got["/gone/x"].deleted
    got = _by_path(_fs(o, *nodes))                                      # only the deleted one names it
    assert got["/gone/x/f"].deleted and not any("(inode" in p for p in got)
    # 7 and 9 name each other: still not said to be deleted, and still listed once
    got = _by_path(_fs(o, *nodes, _dirent(o, 7, 2, 9, b"in", dtype=4), _dirent(o, 9, 1, 7, b"kept", dtype=4)))
    assert [(p, e.deleted) for p, e in got.items() if p.endswith("/f")] == [("/(inode 9)/kept/f", False)]


@pytest.mark.parametrize("order", ["<", ">"])
def test_a_folders_times_are_its_newest_entrys_where_that_is_newer(order):
    """An entry's time counts only where its version is above the folder's inode node's, a deleting entry's too."""
    def times(*nodes):
        fs = _fs(order, _dirent(order, 1, 1, 3, b"d", dtype=4), *nodes)
        found = {e.path: e for e in fs.entries()}["/d"]
        return found.mtime // 10**9 - 1_700_000_000, found.ctime // 10**9 - 1_700_000_000, found.atime // 10**9
    folder = _inode(order, 3, 5, 0, 0, b"", mode=0o40755)
    made, removed = _dirent(order, 3, 6, 4, b"x"), _dirent(order, 3, 7, 0, b"x")
    assert times(folder) == (5, 0, 1_700_000_000)
    assert times(folder, _dirent(order, 3, 4, 4, b"x")) == (5, 0, 1_700_000_000)
    assert times(folder, removed, made) == (7, 7, 1_700_000_000)
    fs = _fs(order, _dirent(order, 1, 1, 3, b"f"), _inode(order, 3, 5, 0, 0, b""), made)      # no folder: its own
    assert {e.path: e.mtime for e in fs.entries()}["/f"] == 1_700_000_005 * 10**9


def _unused(order, node):
    """The node as Linux leaves it on NOR flash when it is no longer used: one bit of its type cleared in place."""
    at = 3 if order == "<" else 2
    return node[:at] + bytes([node[at] & 0xDF]) + node[at + 1:]


@pytest.mark.parametrize("order", ["<", ">"])
def test_nodes_marked_as_no_longer_used_are_a_deleted_files_and_never_a_live_ones(order):
    """On NOR flash Linux writes no deleting entry: it marks the name's entry and the file's nodes."""
    fs = _fs(order,
             _dirent(order, 1, 9, 2, b"live"), _inode(order, 2, 1, 4, 0, b"live"),
             _unused(order, _inode(order, 2, 7, 5, 0, b"other")),            # an earlier file's with this number
             _unused(order, _dirent(order, 1, 2, 3, b"gone")), _unused(order, _inode(order, 3, 1, 4, 0, b"gone")),
             _unused(order, _inode(order, 3, 3, 6, 4, b"!!")),                # version 2 is left nowhere
             _unused(order, _dirent(order, 1, 3, 4, b"live")), _unused(order, _inode(order, 4, 5, 3, 0, b"old")),
             _unused(order, _dirent(order, 1, 4, 2, b"former")))
    assert fs.counts["bad_crc"] == 0 and fs.counts["obsolete"] == 7 and fs.order == order
    got = {(e.path, e.deleted): e for e in fs.entries()}
    assert sorted(got) == [("/former", True), ("/gone", True), ("/live", False), ("/live", True)]
    assert fs.open(got["/live", False]).read() == b"live" and got["/live", False].mtime == 1_700_000_001 * 10**9
    gone = got["/gone", True]
    assert fs.open(gone).read() == b"gone!!"
    assert gone.note.startswith("deleted, when is not known: entry version 2, which the flash marks as no longer used: "
                                "inode 3, read from its 2 node(s)")
    assert "1 of its 3 versions are in no node left" in gone.note and fs.in_use_again(gone) == "unknown"
    assert fs.open(got["/live", True]).read() == b"old"
    former = got["/former", True]
    assert former.mtime is None and "or a later file given the same number" in former.note
    assert not fs.problems


def test_a_deleted_files_number_given_again_is_said():
    """After a mount Linux numbers on from the highest inode in use, so two deleted files can have one number."""
    o = "<"
    one = [_unused(o, _dirent(o, 1, 1, 3, b"one")), _unused(o, _inode(o, 3, 1, 3, 0, b"one"))]
    two = [_unused(o, _dirent(o, 1, 5, 3, b"two")), _unused(o, _inode(o, 3, 1, 3, 0, b"two"))]
    fs = _fs(o, *one, *two)
    for entry in fs.entries():                                # two nodes of one version: neither is given
        assert "nodes are of more than one deleted file" in entry.note and fs.in_use_again(entry) == "unknown"
        with pytest.raises(J.Jffs2Error, match="cannot be told apart"):
            fs.open(entry)
    fs = _fs(o, *one, two[0])                                 # the second file's nodes are erased
    notes = {e.path: e.note for e in fs.entries()}
    assert "number 3 was given to another file after a mount" in notes["/two"]
    assert "was given to another file" not in notes["/one"]
    fs = _fs(o, *one, one[1])                                 # one node twice, as garbage collection leaves it
    assert fs.open(fs.entries()[0]).read() == b"one"
    # a deleted folder's number, a live file's now: its names are not that file's, and it has none of its details
    fs = _fs(o, _dirent(o, 1, 1, 3, b"file"), _inode(o, 3, 1, 1, 0, b"x"), _unused(o, _dirent(o, 3, 2, 4, b"in")),
             _unused(o, _inode(o, 4, 1, 2, 0, b"in")))
    got = {e.path: e for e in fs.entries()}
    assert sorted(got) == ["/(inode 3)", "/(inode 3)/in", "/file"]
    assert got["/(inode 3)"].attributes is None and "number 3 is another file's now" in got["/(inode 3)"].note


def test_attributes_of_nodes_marked_as_no_longer_used():
    o = "<"
    fs = _fs(o, _dirent(o, 1, 1, 2, b"f"), _inode(o, 2, 1, 1, 0, b"x"), _xattr(o, 1, 1, 1, b"kept", b"k"), _xref(o, 2, 1, 2),
             _unused(o, _xattr(o, 2, 1, 1, b"gone", b"g")), _xref(o, 2, 2, 4),               # its value's node
             _xattr(o, 3, 1, 1, b"shared", b"s"), _unused(o, _xref(o, 2, 3, 6)),            # its reference
             _unused(o, _dirent(o, 1, 2, 5, b"d")), _unused(o, _inode(o, 5, 1, 1, 0, b"y")), _unused(o, _xref(o, 5, 2, 8)))
    got = {e.path: e for e in fs.entries()}
    assert [(s.name, s.value) for s in got["/f"].streams] == [("user.kept", b"k")]
    assert [(h["name"], h["value"]) for h in got["/f"].attribute_history] == [("user.shared", b"s"), ("user.gone", b"g")]
    assert all("no longer used" in h["state"] for h in got["/f"].attribute_history)
    assert [(s.name, s.value) for s in got["/d"].streams] == [("user.gone", b"g")]


def test_a_header_crc_made_with_the_bit_clear_is_not_a_node():
    o = "<"
    node = bytearray(_unused(o, _inode(o, 3, 1, 3, 0, b"one")))
    struct.pack_into(o + "I", node, 8, J.crc(bytes(node[:8])))
    fs = _fs(o, bytes(node))
    assert fs.counts["bad_crc"] == 1 and fs.entries() == []


def test_a_deleted_file_on_nor_flash_as_linux_left_it():
    """kernel-jffs2 (tests/linuxvm): made by Linux 6.8 on NOR flash, with files deleted and one written again."""
    fs = J.JFFS2(io.BytesIO(lzma.decompress((FIX / "kernel-jffs2.img.xz").read_bytes())))
    got = {(e.path, e.deleted): e for e in fs.entries()}
    assert fs.counts["bad_crc"] == 0 and fs.counts["obsolete"]
    assert fs.open(got["/gone", True]).read() == (b"gone " * 2000)[:9000]
    assert fs.open(got["/d/a", True]).read() == b"a" and got["/gonelink", True].link == "there"
    assert ("/twice", True) not in got
    assert all("which the flash marks as no longer used" in e.note for e in got.values() if e.deleted)


@pytest.mark.parametrize("stored, size, why", [
    (b"\x11\x4b\x28", 100, "damaged LZO data"),            # a copy from before the start: the native decoder panics
    (b"\x19some tex\x11\0\0", 7, "more than 7"),
    (bytes(500), 100, "more than 100 bytes compress to")])
def test_a_damaged_lzo_node_is_that_files_error(stored, size, why):
    o = "<"
    fs = _fs(o, _dirent(o, 1, 1, 2, b"bad"), _inode(o, 2, 1, size, 0, b"", compr=J.COMPR_LZO, stored=stored, dsize=size),
             _dirent(o, 1, 2, 3, b"good"), _inode(o, 3, 1, 8, 0, b"", compr=J.COMPR_LZO,
                                                  stored=b"\x19some tex\x11\0\0", dsize=8))
    bad, good = fs.entries()
    assert (bad.path, fs.open(good).read()) == ("/bad", b"some tex")
    with pytest.raises(J.Jffs2Error, match=why):
        fs.open(bad)
