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
import struct
import zlib
from pathlib import Path

import pytest

from cdexp import cli, cramfs as C, disk, files, jffs2 as J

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


def test_a_deletion_stored_before_the_name_it_deletes():
    o = "<"
    fs = _fs(o,
             _dirent(o, 1, 6, 0, b"b"),                               # the deletion, stored before the creation
             _dirent(o, 1, 5, 3, b"b"), _inode(o, 3, 1, 4, 0, b"gone"),
             _dirent(o, 1, 7, 0, b"c"), _dirent(o, 1, 8, 4, b"c"),     # deleted, then made again
             _inode(o, 4, 1, 3, 0, b"new"))
    entries = {e.path: e for e in fs.entries()}
    assert entries["/b"].deleted and fs.open(entries["/b"]).read() == b""
    assert not entries["/c"].deleted and fs.open(entries["/c"]).read() == b"new"
    assert any("1 inode(s) no live name points at" in p for p in fs.problems)


def test_bad_crcs_obsolete_nodes_and_compressions():
    o = "<"
    good = _inode(o, 2, 2, 8, 0, b"original")
    bad = bytearray(_inode(o, 2, 3, 8, 0, b"tampered"))
    bad[70] ^= 1                                                     # its data, so its data CRC is wrong
    obsolete = _inode(o, 3, 1, 0, 0, b"")
    obsolete = bytearray(obsolete)
    struct.pack_into(o + "H", obsolete, 2, J.INODE & ~J.ACCURATE)    # the kernel clears the bit; the header CRC with it
    struct.pack_into(o + "I", obsolete, 8, J.crc(bytes(obsolete[:8])))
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
