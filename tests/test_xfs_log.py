"""The XFS log (cdexp/xfslog.py; `cdexp xfs-log`). tests/fixtures/make-xfs-log.sh builds the images: Linux (in a
container) made and deleted fresh/f1.txt and block/gone.txt within one mount (their inodes never written in place
with their extents), unmounted cleanly (xfs-log-clean), then made dirty.txt and shut the file system down
(xfs-log-dirty: the log not replayed). xfs-log.json has each file's inode, size, extents and SHA-256 from before its
deletion; xfs-log-*.logprint.txt.xz is xfs_logprint's transactional view of the whole log (-t -i -b -o -s 0)."""

import argparse
import hashlib
import io
import json
import lzma
import re
import struct
from pathlib import Path

import pytest
from dissect.util import crc32c as _crc32c

from cdexp import cli, ops, xfsdeleted as X, xfslog as L
import fixturecopy

FIX = Path(__file__).parent / "fixtures"
MANIFEST = json.loads((FIX / "xfs-log.json").read_text(encoding="utf-8"))
BLOCK = 4096
FREE_NOW = "free now (they may still have been overwritten while free, and the file may have been changed after this copy)"


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    out = {}
    for name in ("clean", "dirty", "forks", "v4", "extlog"):
        path = tmp_path_factory.mktemp("xfs-log") / f"{name}.img"
        with lzma.open(FIX / f"xfs-log-{name}.img.xz") as src, open(path, "wb") as dst:
            fixturecopy.copyfileobj(src, dst)
        out[name] = path
    yield out
    for path in out.values():
        fixturecopy.remove(path.parent, "xfs-log")   # tmp_path_factory's folders stay otherwise


EXTLOG_DATA, EXTLOG_LOG = 2048 * 512, 657408 * 512      # xfs-log-extlog: its two partitions (make-xfs-log-older.sh)


def _log_of(path):
    from dissect.xfs import XFS

    from cdexp.disk import SubFile

    fh = open(path, "rb")
    extlog = Path(path).name == "extlog.img"
    fs = XFS(SubFile(fh, EXTLOG_DATA, 320 << 20) if extlog else fh)
    geo = X.Geometry(fs.sb)
    at = EXTLOG_LOG if extlog else geo.fsb_to_byte(fs.sb.sb_logstart)

    def read(offset, length):
        fh.seek(at + offset)
        return fh.read(length)

    notes = []
    return L.Log(read, fs.sb.sb_logblocks * fs.sb.sb_blocksize, bytes(fs.sb.sb_uuid), notes), geo, notes, fh


def _logprint(name):
    """xfs_logprint's transactions, items (inode number and fields, buffer block and length) and inode cores."""
    items, cores, core = [], [], None
    for line in lzma.open(FIX / f"xfs-log-{name}.logprint.txt.xz", "rt"):
        if m := re.match(r"TRANS: tid:0x([0-9a-f]+)", line):
            items.append(("T", int(m.group(1), 16)))
        elif m := re.match(r"\tINODE: #regs:\d+\s+ino:0x([0-9a-f]+)\s+flags:0x([0-9a-f]+)", line):
            items.append(("I", int(m.group(1), 16), int(m.group(2), 16)))
            core = {"inode": int(m.group(1), 16)}
            cores.append(core)
        elif m := re.match(r"\tBUF:\s+#regs:\d+\s+start blkno:0x([0-9a-f]+)\s+len:(\d+)", line):
            items.append(("B", int(m.group(1), 16), int(m.group(2))))
        elif m := re.match(r"(ICR|EFI|EFD): cnt", line):
            items.append(("O", m.group(1)))
        elif core is not None and (m := re.search(r"mode:0x([0-9a-f]+)\s+ver:\d+\s+format:(\d+)", line)):
            core.update(mode=int(m.group(1), 16), format=int(m.group(2)))
        elif core is not None and (m := re.search(r"size:0x([0-9a-f]+)\s+nblks:0x([0-9a-f]+).*?\snextents:(\d+)", line)):
            core.update(size=int(m.group(1), 16), nblocks=int(m.group(2), 16), nextents=int(m.group(3)))
            core["anextents"] = int(re.search(r"anextents:(\d+)", line).group(1))
        elif core is not None and (m := re.search(r"nlink:(\d+)", line)):
            core["links"] = int(m.group(1))
        if core is not None and (m := re.search(r"\sgen:(\d+)", line)):
            core["generation"] = int(m.group(1))
        if core is not None and (m := re.match(r"\t\t(DATA|ATTR) FORK ([A-Z]+) inode data", line)):
            core[m.group(1).lower() + "_fork"] = m.group(2)
    return items, cores


@pytest.mark.parametrize("name", ["clean", "dirty", "forks", "v4", "extlog"])
def test_every_item_and_inode_core_as_xfs_logprint(images, name):
    xlog, geo, notes, fh = _log_of(images[name])
    items, cores, misread = [], [], []
    for trans in L.transactions(xlog, list(xlog.records()), notes):
        if not trans.items:
            continue
        order = L.byte_order(trans)
        assert order == "<" and trans.committed                   # written on a little-endian computer
        items.append(("T", trans.tid))
        for regions in trans.items:
            kind = L.item_type(regions, order)
            if kind == L.LI_INODE:
                found = L.inode_item(regions, order, geo)
                items.append(("I", found["inode"], found["fields"]))
                core = {k: found[k] for k in ("inode", "mode", "format", "size", "nblocks", "nextents", "links",
                                              "generation")}
                # the forks' kinds as xfs_logprint labels them: each region read as the kind it is
                if "btree_root" in found:
                    core["data_fork"] = "BTREE"
                elif "extents" in found:
                    core["data_fork"] = "EXTENTS"
                elif "entries" in found or "link" in found:
                    core["data_fork"] = "LOCAL"
                if "attributes" in found:
                    core["attr_fork"] = "LOCAL"
                elif "attribute_extents" in found:
                    core["attr_fork"] = "EXTENTS"
                elif found.get("attribute_btree"):
                    core["attr_fork"] = "BTREE"
                core["anextents"] = struct.unpack_from("<H", regions[1], 80)[0]
                # what the 64-bit counter layout (di_big_nextents at 24, di_big_anextents at 76) makes of the bytes
                misread.append((found["version"], struct.unpack_from("<Q", regions[1], 24)[0],
                                struct.unpack_from("<I", regions[1], 76)[0]))
                cores.append(core)
            elif kind == L.LI_BUF:
                found = L.buffer_item(regions, order)
                items.append(("B", found["daddr"], found["length"] // 512))
            else:
                items.append(("O", {L.LI_ICREATE: "ICR", L.LI_EFI: "EFI", L.LI_EFD: "EFD"}[kind]))
    fh.close()
    want_items, want_cores = _logprint(name)
    # xfs_logprint 6.1 prints some version 2 cores with the 64-bit extent counter layout (di_big_nextents at 24,
    # where a v2 core has padding and di_flushiter; di_big_anextents at 76, where it has di_nextents), though a copy
    # with the same bytes there is printed right: it seems to decide by bytes past the 96-byte core, where a v2
    # inode has no di_flags2. A copy is taken as its bytes say only where logprint's two numbers are exactly that
    # layout's reading of them.
    fixed = 0
    for ours, theirs, (version, big, big_a) in zip(cores, want_cores, misread):
        if version == 2 and (theirs.get("nextents"), theirs.get("anextents")) == (big, big_a) != (
                ours.get("nextents"), ours.get("anextents")):
            theirs.update(nextents=ours["nextents"], anextents=ours["anextents"])
            fixed += 1
    assert fixed == 0 or name == "v4"
    assert items == want_items and cores == want_cores
    assert len(items) > (50 if name == "v4" else 100) and not notes


@pytest.mark.parametrize("name,cancelled", [("clean", 2), ("forks", 54), ("v4", 5)])
def test_a_buffer_freed_is_cancelled(images, name, cancelled):
    """XFS_BLF_CANCEL is 0x2, as xfs_logprint shows the same items: a buffer with that flag has no data logged, and all
    others have. (0x4, which was read for it, is a user quota block.)"""
    log, _geo, notes, fh = _log_of(images[name])
    with fh:
        found = []
        for trans in L.transactions(log, list(log.records()), notes):
            order = L.byte_order(trans)
            found += [(L.buffer_item(regions, order)["cancelled"], len(regions) == 1) for regions in trans.items
                      if L.item_type(regions, order) == L.LI_BUF]
    assert all(cancel == empty for cancel, empty in found) and sum(cancel for cancel, _ in found) == cancelled


def _rows(image, tmp_path, monkeypatch, **opts):
    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "config"))
    session = cli.Session(argparse.Namespace(disk=str(image), volume=opts.pop("volume", "auto")))
    result = ops.run_xfs_log(session, argparse.Namespace(**opts), lambda m: None)
    rows = list(result.rows)
    session.close()
    return rows, result


def _copies(rows, inode):
    return [r for r in rows if r["item"] == "inode" and r["inode"] == inode]


def test_files_made_and_deleted_in_one_mount(images, tmp_path, monkeypatch):
    rows, result = _rows(images["clean"], tmp_path, monkeypatch)
    for path in ("/fresh/f1.txt", "/block/gone.txt"):
        before = MANIFEST[path][0]
        used, freed = _copies(rows, before["inode"])[:2]      # later copies: a new folder took the number
        want = "; ".join(f"{fb}+{count}@{block * BLOCK}" for fb, block, count in before["extents"])
        assert (used["kind"], used["size"], used["extents"], used["names"]) == ("file", before["size"], want, path)
        assert used["inode_now"] != "in use, the same file" and used["blocks_state"] == FREE_NOW
        assert used["sha256"] == before["sha256"]                  # its own hash: the size is in the copy
        assert freed["kind"] == "free" and freed["names"] == path and freed["generation"] == used["generation"] + 1
        assert freed["changed"] > used["changed"]
    gone = MANIFEST["/block/gone.txt"][0]["inode"]
    blocks = [r for r in rows if r["item"] == "directory block" and r["directory"] == "/block"]
    assert any(f"gone.txt -> {gone}" in r["entries"] and "(freed" not in r["entries"] for r in blocks)
    assert any(f"gone.txt -> {gone} (freed: low 32 bits)" in r["entries"] for r in blocks)
    assert {"name": "f1.txt", "inode": 134, "state": "live"} in json.loads(
        next(r for r in rows if r["directory"] == "/fresh" and r["entries"] and "f1.txt" in r["entries"])
        ["entries_json"])
    grow = _copies(rows, MANIFEST["/keep/grow.txt"][0]["inode"])
    assert [r["size"] for r in grow] == [12, 23, 23] and {r["inode_now"] for r in grow} == {"in use, the same file"}
    assert result.summary["clean"] is True and result.summary["inodes_only_in_log"] == 3     # f1, gone, inner
    assert result.summary["records"] == 15 and result.summary["not_committed"] == 0
    assert any("unmounted cleanly" in n for n in result.notes)
    assert all("active log" not in r["state"] for r in rows)


def test_a_log_not_replayed(images, tmp_path, monkeypatch):
    rows, result = _rows(images["dirty"], tmp_path, monkeypatch)
    before = MANIFEST["/dirty.txt"][0]
    newest = _copies(rows, before["inode"])[-1]
    assert newest["names"] == "/dirty.txt" and newest["size"] == before["size"]
    assert newest["sha256"] == before["sha256"] and newest["inode_now"] == "free"     # not on the volume yet
    assert newest["state"] == "committed; in the active log: replayed on the next mount"
    # fresh/f1.txt's blocks were given to dirty.txt: its copy says so, and has no hash of another file's data
    f1 = next(r for r in _copies(rows, MANIFEST["/fresh/f1.txt"][0]["inode"]) if r["kind"] == "file")
    assert f1["names"] == "/fresh/f1.txt" and f1["sha256"] is None
    assert f1["blocks_state"] == f"used again later in the log (inode {before['inode']}, generation " \
                                 f"{newest['generation']})"
    assert result.summary["clean"] is False
    assert any("does not end with an unmount record" in n for n in result.notes)
    hashless, _ = _rows(images["dirty"], tmp_path, monkeypatch, no_hash=True)
    assert all(r["sha256"] is None for r in hashless)


# Synthetic logs: records written as XFS writes them (cycle stamps, CRC32C), little-endian format structures.

UUID = bytes(range(16))


def _ops(tid, regions, start=True, commit=True):
    """Operations of one transaction: (tid, flags, client, payload)."""
    out = [(tid, L.START, L.CLIENT_TRANS, b"")] if start else []
    out += [(tid, 0, L.CLIENT_TRANS, r) for r in regions]
    if commit:
        out.append((tid, L.COMMIT, L.CLIENT_TRANS, b""))
    return out


def _record(cycle, block, ops, tail=None, version=2, crc=True):
    data = b"".join(struct.pack(">IIBBH", tid, len(p), client, flags, 0) + p for tid, flags, client, p in ops)
    length = len(data)
    nblocks = -(-length // 512)
    data = bytearray(data + bytes(nblocks * 512 - length))
    words = []
    for i in range(nblocks):
        words.append(data[i * 512:i * 512 + 4])
        data[i * 512:i * 512 + 4] = struct.pack(">I", cycle)
    head = bytearray(512)
    struct.pack_into(">IIII", head, 0, L.REC_MAGIC, cycle, version, length)
    struct.pack_into(">QQ", head, 16, cycle << 32 | block, tail if tail is not None else cycle << 32 | block)
    struct.pack_into(">i", head, 40, len(ops))
    for i, w in enumerate(words[:64]):
        head[44 + 4 * i:48 + 4 * i] = w
    head[304:320] = UUID
    struct.pack_into(">i", head, 320, 32768)
    if crc:
        value = _crc32c.crc32c(bytes(head[:32]) + b"\0\0\0\0" + bytes(head[36:L.REC_HEADER_LEN]) + bytes(data[:length]))
        struct.pack_into("<I", head, 32, value)
    return bytes(head) + bytes(data)


def _inode(ino, mode, gen, size=0, extents=(), order="<"):
    fmt = struct.pack(order + "HHIHHI", L.LI_INODE, 3 if extents else 2, L.ILOG_CORE | (L.ILOG_DEXT if extents else 0),
                      0, 16 * len(extents), 0) + struct.pack(order + "Q", ino) + bytes(16) + bytes(16)
    core = bytearray(176)
    core[0:2] = b"IN"[::-1] if order == "<" else b"IN"
    struct.pack_into(order + "HBB", core, 2, mode, 3, 2 if extents else 1)
    struct.pack_into(order + "qQ", core, 56, size, len(extents))
    struct.pack_into(order + "I", core, 92, gen)
    regions = [fmt, bytes(core)]
    if extents:
        regions.append(b"".join(struct.pack(">QQ", fb << 9 | fsb >> 43, (fsb & ((1 << 43) - 1)) << 21 | n)
                                for fb, fsb, n in extents))
    return regions


def _trans_header(order="<"):
    return struct.pack(order + "IIII", L.TRANS_MAGIC, 0, 0, 1)


def _log(blocks, *records):
    raw = bytearray(blocks * 512)
    for block, data in records:
        for i in range(0, len(data), 512):
            at = (block * 512 + i) % len(raw)
            raw[at:at + 512] = data[i:i + 512]
    raw = bytes(raw)
    notes = []
    return L.Log(lambda offset, length: raw[offset:offset + length], len(raw), UUID, notes), notes


GEO = type("Geo", (), {"agblklog": 15, "agcount": 4, "agblocks": 20480, "inopblog": 3, "ftype": True,
                       "fsb_valid": lambda self, fsb, n: X.Geometry.fsb_valid(self, fsb, n),
                       "inode_valid": lambda self, ino: X.Geometry.inode_valid(self, ino)})()


def _inodes(xlog, notes, recs=None):
    out = []
    for trans in L.transactions(xlog, recs if recs is not None else list(xlog.records()), notes):
        order = L.byte_order(trans)
        for regions in trans.items:
            if L.item_type(regions, order) == L.LI_INODE:
                found = L.inode_item(regions, order, GEO)
                out.append((trans.committed, found["inode"], found["mode"], found["size"], found.get("extents")))
    return out


def test_a_record_that_goes_round_the_logs_end_is_read():
    """Linux stamps the part of a record that goes on at the log's start with the next cycle, before the checksum is
    made (found on volumes cut off while mounted: tests/linuxvm; it replayed the records cdexp gave as overwritten)."""
    ops_ = _ops(0x1234, [_trans_header()] + _inode(200, 0o100644, 7, 5000) + [b"\0" * 900])
    raw = bytearray(_record(5, 62, ops_, crc=False))
    assert len(raw) > 3 * 512
    for i in range(2, len(raw) // 512):                             # blocks 62 and 63, then the log's first ones
        raw[i * 512:i * 512 + 4] = struct.pack(">I", 6)
    length, = struct.unpack_from(">I", raw, 12)
    struct.pack_into("<I", raw, 32, _crc32c.crc32c(bytes(raw[:32]) + b"\0\0\0\0" + bytes(raw[36:L.REC_HEADER_LEN])
                                                   + bytes(raw[512:512 + length])))
    xlog, notes = _log(64, (62, bytes(raw)))
    rec, = xlog.records()
    assert xlog.load(rec) and rec.state == "checksum good"
    assert [found[1] for found in _inodes(xlog, notes, [rec])] == [200]
    raw[2 * 512:2 * 512 + 4] = struct.pack(">I", 5)                 # the record's own cycle there: an older one's block
    xlog, _ = _log(64, (62, bytes(raw)))
    rec, = xlog.records()
    assert xlog.load(rec) == b"" and rec.state == "partly overwritten"


@pytest.mark.parametrize("order", ["<", ">"])
def test_byte_order_and_a_region_continued_in_the_next_record(order):
    regions = [_trans_header(order)] + _inode(200, 0o100644, 7, 5000, [(0, 11, 2)], order)
    whole = _ops(0x1234, regions)
    core = whole[3]
    first = whole[:3] + [(0x1234, L.CONTINUE, L.CLIENT_TRANS, core[3][:100])]
    second = [(0x1234, L.WAS_CONT, L.CLIENT_TRANS, core[3][100:])] + whole[4:]
    a = _record(1, 2, first)
    xlog, notes = _log(64, (2, a), (2 + len(a) // 512, _record(1, 2 + len(a) // 512, second)))
    assert _inodes(xlog, notes) == [(True, 200, 0o100644, 5000, [(0, 11, 2, False)])] and not notes


def test_overwritten_torn_and_damaged_records():
    regions = [_trans_header()] + _inode(202, 0o100644, 1, 10, [(0, 13, 1)])
    old = _record(1, 4, _ops(5, regions + [struct.pack("<HH", 0x9999, 1) + bytes(1200)]))
    newer = _record(2, 6, _ops(6, [_trans_header()] + _inode(203, 0o40755, 1)))     # a later pass, over old's end
    xlog, notes = _log(64, (4, old), (6, newer))
    recs = {r.block: r for r in xlog.records()}
    assert set(recs) == {4, 6}                              # the newer header inside the older record is found
    found = _inodes(xlog, notes, list(recs.values()))
    assert recs[4].state == "partly overwritten" and recs[6].state == "checksum good"
    assert found == [(True, 203, 0o40755, 0, None)]

    damaged = bytearray(_record(1, 2, _ops(7, regions)))
    damaged[600] ^= 1                                       # a byte of the data: the checksum no longer matches
    xlog, notes = _log(64, (2, bytes(damaged)))
    rec = next(xlog.records())
    xlog.load(rec)
    assert rec.state == "checksum wrong"
    unstamped = _record(1, 2, _ops(7, regions), crc=False)
    xlog, notes = _log(64, (2, unstamped))
    rec = next(xlog.records())
    xlog.load(rec)
    assert rec.state == "no checksum"                        # 0, as mkfs writes it

    # a transaction whose commit was not written, and one that runs past its record
    xlog, notes = _log(64, (2, _record(1, 2, _ops(8, regions, commit=False))))
    assert _inodes(xlog, notes) == [(False, 202, 0o100644, 10, [(0, 13, 1, False)])]
    short = bytearray(_record(1, 2, _ops(8, regions)))
    struct.pack_into(">i", short, 40, 50)                   # more operations than the record holds
    struct.pack_into("<I", short, 32, 0)
    xlog, notes = _log(64, (2, bytes(short)))
    _inodes(xlog, notes)
    assert any("run past its length" in n for n in notes)


def test_headers_of_another_volume_or_with_a_wrong_lsn_are_not_records():
    rec = bytearray(_record(1, 2, _ops(1, [_trans_header()] + _inode(204, 0o100644, 1))))
    other = bytearray(rec)
    other[304] ^= 1                                         # another file system's UUID
    moved = _record(1, 2, _ops(1, [_trans_header()]))       # an LSN that names another block
    xlog, _ = _log(64, (2, bytes(other)), (20, moved))
    assert list(xlog.records()) == []


def test_directory_entries_from_logged_chunks():
    block = bytearray(4096)
    block[0:4] = b"XDB3"
    struct.pack_into(">Q", block, 40, 262272)
    entry = struct.pack(">Q", 262333) + bytes([8]) + b"gone.txt" + b"\x01"
    entry += bytes((-len(entry) - 2) % 8) + struct.pack(">H", 64)
    block[64:64 + len(entry)] = entry
    chunks = {0: bytes(block[0:128])}
    owner, found = L.directory_entries(chunks, GEO)
    assert owner == 262272 and [(e["name"], e["inode"], e["state"]) for e in found] == [(b"gone.txt", 262333, "live")]
    block[64:68] = b"\xff\xff\x00\x18"
    owner, found = L.directory_entries({0: bytes(block[0:128])}, GEO)
    assert [(e["name"], e["inode"], e["state"]) for e in found] == [(b"gone.txt", 262333 & 0xFFFFFFFF, "freed")]
    # an entry whose bytes were not all logged is not read
    assert L.directory_entries({0: bytes(block[0:64]) + bytes(64)}, GEO)[1] == []
    sf = bytes([1, 0]) + struct.pack(">I", 128) + bytes([6]) + struct.pack(">H", 0x60) + b"f1.txt" + b"\x01" + \
        struct.pack(">I", 134)
    assert [(e["name"], e["inode"]) for e in L.shortform_entries(sf, True)] == [(b"..", 128), (b"f1.txt", 134)]


def _folder_block(*names):
    """A v5 directory block of these entries from byte 64, and the offset of each."""
    block, at, offsets = bytearray(4096), 64, []
    block[0:4] = b"XDD3"
    struct.pack_into(">Q", block, 40, 262272)
    for n, name in enumerate(names):
        entry = struct.pack(">Q", 262333 + n) + bytes([len(name)]) + name + b"\x01"
        entry += bytes((-len(entry) - 2) % 8) + struct.pack(">H", at)
        block[at:at + len(entry)] = entry
        offsets.append(at)
        at += len(entry)
    return block, [*offsets, at]


def _free(block, start, end):
    struct.pack_into(">HH", block, start, 0xFFFF, end - start)
    struct.pack_into(">H", block, end - 2, start)


def test_an_entry_inside_a_joined_free_region_is_not_live():
    """Linux joins free regions by their first start and last two bytes only: an entry between keeps its own tag."""
    block, at = _folder_block(b"kept", b"one", b"two", b"three", b"last")
    _free(block, at[1], at[2])
    _free(block, at[3], at[4])
    _free(block, at[1], at[4])                              # "two" deleted last
    _, found = L.directory_entries({o: bytes(block[o:o + 128]) for o in (0, 128)}, GEO)
    assert [(e["name"], e["state"], e.get("whole"), e["inode"]) for e in found] == [
        (b"kept", "live", None, 262333), (b"one", "freed", None, 262334), (b"two", "freed", True, 262335),
        (b"last", "live", None, 262337)]

    # the region's start in bytes that were not logged: its last two bytes still give it
    names = [b"name number %02d" % n for n in range(12)]    # 32 bytes each, four to a chunk of 128
    block, at = _folder_block(*names)
    _free(block, at[1], at[2])
    _free(block, at[5], at[6])
    _free(block, at[1], at[6])
    _, found = L.directory_entries({128: bytes(block[128:256])}, GEO)
    assert {e["name"]: e["state"] for e in found} == {names[2]: "freed", names[3]: "freed", names[4]: "freed"}
    _, found = L.directory_entries({256: bytes(block[256:384])}, GEO)
    assert {e["state"] for e in found} == {"live"} and len(found) == 4


@pytest.mark.parametrize("size", [0, 2, 8, 15, 0xFFF8, 0xFFFF])
def test_free_regions_of_impossible_lengths(size):
    block, at = _folder_block(b"one", b"two", b"three")
    struct.pack_into(">HH", block, at[0], 0xFFFF, size)
    for chunks in ({0: bytes(block[0:128])}, {128: b"\xff" * 128}, {128: bytes(128)}):
        _, found = L.directory_entries(chunks, GEO)
        assert all(e["name"] in (b"one", b"two", b"three") for e in found)
    for cut in range(0, 24):                                # nothing read past the end of the logged bytes
        assert L._region_start(bytes(block[at[1]:at[1] + 9 + cut]).ljust(9, b"\0"), 0, GEO) == -1 or cut >= 7


def test_reuse_lookups_share_a_budget(monkeypatch):
    monkeypatch.setattr(ops._XfsLogClaims, "BUDGET", 30)
    geo = type("G", (), {"agblklog": 15, "agblocks": 20480})()
    claims = ops._XfsLogClaims(geo)
    for i in range(10):
        claims.add(i, (i, 1), [(0, 0, 20000, False)])
    claims.done()
    assert claims.reused([(0, 0, 1, False)], 0, (0, 1)) == (1, 1)
    for _ in range(3):
        claims.reused([(0, 5, 1, False)], 9, (9, 1))          # none later: each looks at every claim
    assert claims.exhausted and claims.reused([(0, 0, 1, False)], 0, (0, 1)) is None


def test_one_long_claim_does_not_make_every_lookup_read_the_short_ones():
    """A lookup passes over the claims that end before its range: with a window as long as the longest claim, one
    5,000-block extent made each lookup among 10,000 one-block extents read about 2,500 of them."""
    geo = type("G", (), {"agblklog": 15, "agblocks": 20480})()
    claims = ops._XfsLogClaims(geo)
    claims.add(0, (1, 1), [(0, 0, 5000, False)])
    for k in range(10000):
        claims.add(1, (2, 1), [(k, 10 + 2 * k, 1, False)])
    claims.done()
    before = claims.left
    assert claims.reused([(0, 15000, 1, False)], 5, (3, 1)) is None
    assert before - claims.left < 64
    assert claims.reused([(0, 6000, 1, False)], 0, (3, 1)) == (2, 1)        # past the long one: a short one
    assert claims.reused([(0, 4001, 1, False)], -1, (3, 1)) == (1, 1)       # between two short ones: the long one


def test_cli_and_gui_options():
    args = cli.build_parser().parse_args(["xfs-log", "disk", "--no-hash", "--log-volume", "1", "--format", "json"])
    assert args.no_hash and args.log_volume == "1" and args.func is cli.cmd_xfs_log
    from cdexp.gui import analysis

    assert analysis.KINDS["xfs-log"][0] == ("xfs",) and "log_volume" in analysis.KINDS["xfs-log"][1]
    assert analysis.Analyses._options("xfs-log", {"log_volume": "1"}).log_volume == "1"
    assert analysis.Analyses._options("xfs-log", {}).log_volume is None


def test_a_short_record_checksums_only_the_extension_headers_its_data_needs():
    """A log of 256 KiB records has 8 header blocks; one written short (at a sync) checksums the header and only the
    extension headers its data needs, while the rest keep stale words (as Linux 7.0 left them on the busy log of
    research log 86: 17 such records)."""
    ops_ = _ops(3, [_trans_header()] + _inode(205, 0o100644, 1, 3, [(0, 14, 1)]))
    data = b"".join(struct.pack(">IIBBH", tid, len(p), client, flags, 0) + p for tid, flags, client, p in ops_)
    length, nblocks = len(data), -(-len(data) // 512)
    data = bytearray(data + bytes(nblocks * 512 - len(data)))
    head = bytearray(8 * 512)
    struct.pack_into(">IIII", head, 0, L.REC_MAGIC, 1, 2, length)
    struct.pack_into(">QQ", head, 16, 1 << 32 | 2, 1 << 32 | 2)
    struct.pack_into(">i", head, 40, len(ops_))
    for i in range(nblocks):
        head[44 + 4 * i:48 + 4 * i] = data[i * 512:i * 512 + 4]
        data[i * 512:i * 512 + 4] = struct.pack(">I", 1)
    head[304:320] = UUID
    struct.pack_into(">i", head, 320, 262144)
    for x in range(1, 8):
        struct.pack_into(">I", head, x * 512, 1)
    head[5 * 512 + 4:5 * 512 + 8] = b"\x3b\xd4\x50\x57"           # a stale word of an earlier, longer record
    value = _crc32c.crc32c(bytes(head[:32]) + b"\0\0\0\0" + bytes(head[36:L.REC_HEADER_LEN]) + bytes(data[:length]))
    struct.pack_into("<I", head, 32, value)
    xlog, notes = _log(64, (2, bytes(head) + bytes(data)))
    rec = next(xlog.records())
    assert rec.xheads == 8 and xlog.load(rec) and rec.state == "checksum good"
    assert _inodes(xlog, notes, [rec]) == [(True, 205, 0o100644, 3, [(0, 14, 1, False)])]


def test_a_record_size_past_256_kib_is_not_a_record():
    rec = bytearray(_record(1, 2, _ops(1, [_trans_header()] + _inode(206, 0o100644, 1))))
    struct.pack_into(">i", rec, 320, 1 << 30)               # would mean 32,768 extension header blocks
    xlog, _ = _log(64, (2, bytes(rec)))
    assert list(xlog.records()) == []


def test_a_record_longer_than_its_headers_cover_is_not_a_record():
    """A 32 KiB record size keeps the first words of 64 blocks; a record of more blocks would have its data cut."""
    big = _ops(2, [_trans_header()] + _inode(207, 0o100644, 1) + [struct.pack("<HH", 0x9999, 1) + bytes(40000)])
    xlog, _ = _log(256, (2, _record(1, 2, big)))
    assert list(xlog.records()) == []


def test_unfinished_transactions_hold_a_bounded_number_of_bytes(monkeypatch):
    monkeypatch.setattr(L, "MAX_BUFFERED", 4096)
    # 10 transactions, each with an item that says it has 9 regions and gives 2 of 1 KiB: none finishes
    ops_ = []
    for tid in range(10):
        fmt = struct.pack("<HH", L.LI_BUF, 9) + bytes(1020)
        ops_ += _ops(100 + tid, [_trans_header(), fmt, bytes(1024)], commit=False)
    xlog, notes = _log(256, (2, _record(1, 2, ops_)))
    assert list(L.transactions(xlog, list(xlog.records()), notes)) is not None
    assert any("bytes of unfinished transactions" in n for n in notes)


def test_a_name_that_is_not_utf8_is_written_escaped(images, tmp_path, monkeypatch):
    """Directory entries' names come from the volume; one that is not UTF-8 is escaped in entries and entries_json,
    so the JSON can be written at all."""
    real = L.directory_entries

    def odd(chunks, geo):
        owner, found = real(chunks, geo)
        for e in found:
            if e["name"] == b"gone.txt":
                e["name"] = b"go\xffne.txt"
        return owner, found

    monkeypatch.setattr(L, "directory_entries", odd)
    rows, _ = _rows(images["clean"], tmp_path, monkeypatch)
    out = tmp_path / "rows.json"
    out.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows), encoding="utf-8")
    named = [r for r in rows if r["entries"] and "go" in r["entries"] and "ne.txt" in r["entries"]]
    assert named and all("go\\uDCFFne.txt -> " in r["entries"]
                         and {"go\\uDCFFne.txt"} & {e["name"] for e in json.loads(r["entries_json"])} for r in named)


def test_a_deleted_folder_keeps_its_own_path_after_its_inode_is_used_again(images, tmp_path, monkeypatch):
    """olddir was deleted with olddir/sub/inner.txt, then a new folder took olddir's inode number. The file's path is
    built from the deleted folder's own generation in the log, not from the folder that has the number now (on a
    RHEL 9 volume, folders of a deleted initramfs tree were named after live folders under /var/log)."""
    reuse = MANIFEST["reuse"]
    taken = [path for path, ino in reuse["now"].items() if ino == reuse["olddir"]]
    assert taken                                            # the fixture shows the reuse
    rows, _ = _rows(images["clean"], tmp_path, monkeypatch)
    before = MANIFEST["/olddir/sub/inner.txt"][0]
    used = next(r for r in _copies(rows, before["inode"]) if r["kind"] == "file")
    assert used["names"] == "/olddir/sub/inner.txt" and used["sha256"] == before["sha256"]
    olddir = [r for r in _copies(rows, reuse["olddir"]) if r["kind"] == "dir" and r["entries"] and "sub" in r["entries"]]
    assert olddir and all(r["directory"] == "/olddir" for r in olddir)
    newdir = [r for r in _copies(rows, reuse["olddir"]) if r["kind"] == "dir" and r["names"] == taken[0]]
    assert newdir and all(r["inode_now"] == "in use, the same file" for r in newdir)


def test_a_freed_entry_of_another_type_is_not_a_name_of_the_file_with_its_inode(images, tmp_path, monkeypatch):
    """block/wasfile.txt was deleted and a symbolic link given its inode in the same checkpoint, so the log's only
    copy of the inode with the folder block is the link's. The file's freed entry keeps its type (a file), so it is
    not taken for the link's own name, and is shown there, flagged, only where the log does not say whose it was (on
    a RHEL 9 volume, a deleted file's name was given to the folder that had its inode next, and so to every path
    under it)."""
    retyped = MANIFEST["retyped"]
    assert retyped["link"] == retyped["inode"]               # the fixture shows the reuse
    rows, _ = _rows(images["clean"], tmp_path, monkeypatch)
    copies = _copies(rows, retyped["inode"])
    assert [(r["kind"], r["names"]) for r in copies] == [
        ("file", "/block/wasfile.txt"),
        ("symlink", "/block/a-symbolic-link-with-a-long-name")]     # the log has the entry live too: it was the file's
    blocks = [r for r in rows if r["item"] == "directory block" and r["directory"] == "/block"]
    assert any(f"wasfile.txt -> {retyped['inode']} (freed" in r["entries"] for r in blocks)   # still shown there
    renamed = next(r for r in _copies(rows, retyped["renamed"]) if r["kind"] == "file")
    # renamed before the log was written: the old name is there as a freed entry only
    assert renamed["names"] == "/block/renamed.txt | /block/.tmp-rename-XYZ123 (a freed entry: perhaps an earlier " \
                               "file with this number)"

    real = L.directory_entries                              # with the entry's live copies gone from the log
    monkeypatch.setattr(L, "directory_entries", lambda chunks, geo: (lambda owner, entries: (owner, [
        e for e in entries if e["name"] != b"wasfile.txt" or e["state"] == "freed"]))(*real(chunks, geo)))
    rows, _ = _rows(images["clean"], tmp_path, monkeypatch)
    assert _copies(rows, retyped["inode"])[1]["names"] == \
        "/block/a-symbolic-link-with-a-long-name | /block/wasfile.txt (a freed entry of a file: perhaps an earlier " \
        "file with this number)"


def test_a_freed_copy_is_the_generation_before_it(images, tmp_path, monkeypatch):
    """XFS adds one to an inode's generation when it frees it, and a new file given the inode keeps that number. A
    freed copy with no used copy of the file before it in the log (made before the log begins; on a RHEL 9 volume,
    the Azure agent's files) is that file's generation, one less: its names are its own, not the next file's."""
    gone = MANIFEST["/block/gone.txt"][0]["inode"]
    real = L.inode_item

    def without_the_file(regions, order, geo):
        found = real(regions, order, geo)
        return None if found and found["inode"] == gone and found["mode"] & 0o170000 == 0o100000 else found

    monkeypatch.setattr(L, "inode_item", without_the_file)
    rows, _ = _rows(images["clean"], tmp_path, monkeypatch)
    copies = _copies(rows, gone)
    assert [(r["kind"], r["names"]) for r in copies[:2]] == [("free", "/block/gone.txt"), ("dir", "/olddir")]


def test_every_file_system_an_analysis_takes_has_a_name_for_its_refusal():
    """The GUI's wrong-file-system refusal names each fs_type a kind allows; one missing raised KeyError (a 500)
    instead of the 400 (reported by the cdexp MCP session)."""
    from cdexp.gui import analysis as A
    allowed = {f for fs_types, _ in A.KINDS.values() if fs_types for f in fs_types}
    assert allowed <= set(A.FS_NAMES)


def _value(text):
    return bytes.fromhex(text[2:]) if text.startswith("0x") else text.encode()


def test_b_tree_extents_and_attributes_as_the_kernel_had_them(images, tmp_path, monkeypatch):
    """xfs-log-forks (make-xfs-log-forks.sh): files whose extents are a B+tree (one level: 230 extents; two: 11,990)
    and files with attributes, in the inode and in attribute blocks, each recorded by the kernel before it was
    deleted (xfs-log-forks.json). A B+tree's blocks come from the log's copies as of the copy's transaction: the
    two-level tree's node block was never written in place (zeros on the volume), and inplace.bin's leaf block was
    then given to logonly.bin, which took its inode number too."""
    want = json.loads((FIX / "xfs-log-forks.json").read_text(encoding="utf-8"))
    rows, result = _rows(images["forks"], tmp_path, monkeypatch)

    def extents(path):
        return "; ".join(f"{fb}+{count}@{block * BLOCK}" for fb, block, count in want[path]["extents"])
    for path, state in (("/tree/inplace.bin", "used again"), ("/tree/live.bin", None), ("/tree/logonly.bin", FREE_NOW),
                        ("/tree/deep.bin", FREE_NOW)):
        copies = [r for r in _copies(rows, want[path]["inode"]) if r["names"] == path and r["kind"] == "file"]
        # the record's xfs_bmap parse keeps no flags: the blocks between those written (every other one) are
        # unwritten, preallocated by the kernel, and only those
        same = [r for r in copies if r["extents"].replace(" unwritten", "") == extents(path)]
        for r in same:
            for extent in r["extents"].split("; "):
                assert extent.endswith(" unwritten") == (int(extent.split("+")[0]) % 2 == 1), (path, extent)
        assert same and all(r["extents_from"].startswith("its B+tree as logged") for r in same), path
        if state is None:
            assert {r["inode_now"] for r in same} == {"in use, the same file"}
        elif state == FREE_NOW:
            assert {(r["blocks_state"], r["sha256"]) for r in same} == {(FREE_NOW, want[path]["sha256"])}, path
        else:
            assert all(r["blocks_state"].startswith("used again later in the log (inode 132,") and not r["sha256"]
                       for r in same)
    deep = [r for r in _copies(rows, want["/tree/deep.bin"]["inode"])
            if (r["extents"] or "").replace(" unwritten", "") == extents("/tree/deep.bin")]
    assert {r["extents_from"] for r in deep} == {"its B+tree as logged"}         # no block of it from the volume
    for path, source in (("/attrs/short.txt", "the inode (short form)"), ("/attrs/leaf.txt", "its attribute blocks "
                                                                                                "as logged"),
                         ("/attrs/live.txt", "the inode (short form)")):
        copies = [r for r in _copies(rows, want[path]["inode"]) if r["kind"] == "file"]
        assert copies and all(r["attributes_from"] == source for r in copies), path
        for r in copies:
            got = {a["name"]: _value(a["value"]) for a in json.loads(r["attributes_json"])}
            assert got == {k: bytes.fromhex(v) for k, v in want[path]["attributes"].items()}, path
    assert "user.colour=blue | user.empty= | trusted.tag=t1" in {r["attributes"] for r in rows if r["attributes"]}
    assert not any("its B+tree of extents" in n or "too many long extents" in n for n in result.notes)


def test_a_b_tree_block_that_is_not_the_files_is_refused():
    """A block below the root is taken only with the B+tree magic, the level it should have and (v5) the inode as
    its owner; a loop is read once."""
    geo = type("G", (), {"agblklog": 15, "agcount": 4, "agblocks": 20480})()
    geo.fsb_valid = lambda fsb, count: X.Geometry.fsb_valid(geo, fsb, count)

    def leaf(owner, level=0, records=(), pointers=()):
        raw = bytearray(BLOCK)
        raw[:4] = b"BMA3"
        struct.pack_into(">HH", raw, 4, level, len(records) or len(pointers))
        struct.pack_into(">Q", raw, 56, owner)
        for i, (fb, fsb, count) in enumerate(records):
            struct.pack_into(">QQ", raw, 72 + 16 * i, fb << 9 | fsb >> 43, (fsb & ((1 << 43) - 1)) << 21 | count)
        most = (BLOCK - 72) // 16
        for i, p in enumerate(pointers):
            struct.pack_into(">Q", raw, 72 + 8 * most + 8 * i, p)
        return bytes(raw)
    blocks = {10: leaf(7, records=[(0, 100, 1), (2, 102, 1)]), 11: leaf(8, records=[(4, 104, 1)]),
              12: leaf(7, level=1, pointers=[12])}
    read = lambda fsb: (blocks[fsb], "log") if fsb in blocks else (None, "not there")    # noqa: E731
    got, problems = L.btree_extents((1, [10, 11, 13]), read, 7, geo, True)
    assert got == [(0, 100, 1, False), (2, 102, 1, False)]
    assert any("owner 8" in p for p in problems) and any("13: not there" in p for p in problems)
    got, problems = L.btree_extents((2, [12]), read, 7, geo, True)
    assert got == [] and any("level 1 (not 0)" in p or "a loop" in p for p in problems)
    assert L.btree_root(b"BMA3" + struct.pack(">HH", 0, 1) + bytes(80)) is None                  # level 0: no root
    assert L.btree_root(b"BMA3" + struct.pack(">HH", 1, 9) + bytes(80)) is None                  # more than room


def test_logged_blocks_and_remote_values_are_bounded(monkeypatch):
    """A crafted log: a chunk past its block is not kept (it would grow the block and count as covering it); laying
    copies over each other shares one budget; a remote value of one-byte blocks is not read block after block."""
    geo = type("G", (), {"agblklog": 15, "agblocks": 20480, "block_size": BLOCK, "v5": True})()
    geo.fsb_to_byte = lambda fsb: X.Geometry.fsb_to_byte(geo, fsb)
    notes = []
    head = bytearray(128)
    head[:4] = b"BMA3"
    struct.pack_into(">Q", head, 56, 7)
    fs = type("F", (), {"fh": io.BytesIO(bytes(BLOCK * 4))})()
    blocks = ops._XfsLogBlocks(fs, geo, notes)
    blocks.add({"daddr": 8, "length": BLOCK, "chunks": {0: bytes(head), BLOCK * 2: bytes(128)}}, 0)
    raw, where = blocks.block(1, 0, 7)
    assert len(raw) == BLOCK and where == "log"          # one chunk of 32 from the log, no volume copy of it
    monkeypatch.setattr(ops._XfsLogBlocks, "BUDGET", 3)
    blocks = ops._XfsLogBlocks(fs, geo, notes)
    for when in range(5):
        blocks.add({"daddr": 8, "length": BLOCK, "chunks": {0: bytes(head)}}, when)
    assert blocks.block(1, 9, 7) == (None, "not read (too many logged copies of blocks)")
    assert sum("too many logged copies" in n for n in notes) == 1
    reads = []

    def one_byte(blk):
        reads.append(blk)
        raw = bytearray(BLOCK)
        raw[:4] = b"XARM"
        struct.pack_into(">III", raw, 4, 0, 1, 0)
        struct.pack_into(">Q", raw, 32, 7)                    # the owner, after the CRC and the volume's UUID
        return bytes(raw)
    assert L.remote_value(one_byte, 0, 10000, 7, True, BLOCK) is None and len(reads) <= 10000 // (BLOCK - 56) + 2


def _attribute_values(row):
    """A row's attributes as make-xfs-log-older.sh records them: hex, or sha256: for a long value; None where the
    row's 1 MiB of values was spent."""
    out = {}
    for a in json.loads(row["attributes_json"] or "[]"):
        if a["value"] is None:
            out[a["name"]] = None
            continue
        raw = _value(a["value"])
        out[a["name"]] = ("sha256:" + hashlib.sha256(raw).hexdigest()) if len(raw) > 128 else raw.hex()
    return out


def test_a_version_4_volume(images, tmp_path, monkeypatch):
    """xfs-log-v4 (make-xfs-log-older.sh, mkfs.xfs -m crc=0, 256-byte inodes): files made and deleted in one mount,
    as the kernel recorded them: a plain file, a B+tree of 230 extents, attributes in the inode, and attributes in
    blocks whose three extents already make a B+tree in so small an inode."""
    want = json.loads((FIX / "xfs-log-v4.json").read_text(encoding="utf-8"))
    rows, result = _rows(images["v4"], tmp_path, monkeypatch)
    for path, w in want.items():
        copies = [r for r in _copies(rows, w["inode"]) if r["kind"] == "file" and r["size"] == w["size"]]
        assert copies and all(r["names"] == path for r in copies), path
        assert {(r["blocks_state"], r["sha256"]) for r in copies} == {(FREE_NOW, w["sha256"])}, path
        assert all(_attribute_values(r) == w["attributes"] for r in copies), path
    leaf = _copies(rows, want["/fresh/leaf.txt"]["inode"])[0]
    assert leaf["attributes_from"] == "its attribute blocks and B+tree as logged"
    assert result.summary["clean"] is True and not any(n.startswith("inode ") for n in result.notes)


def test_a_log_on_another_volume(images, tmp_path, monkeypatch):
    """xfs-log-extlog: a v5 XFS whose log is its disk's second partition (mkfs.xfs -l logdev=). --log-volume names
    it, checked by the UUID each record carries; a file made and deleted comes back from it, and one with 400
    attributes in an attribute fork B+tree (xfs_db: aformat 3) has them all, each value read as getfattr gave it
    until the row's 1 MiB of values is spent."""
    want = json.loads((FIX / "xfs-log-extlog.json").read_text(encoding="utf-8"))
    assert want["/work/many.txt"]["attribute_format"] == "3 (btree)"
    with pytest.raises(SystemExit, match="external log.*--log-volume LABEL"):
        _rows(images["extlog"], tmp_path, monkeypatch, volume="0")
    with pytest.raises(SystemExit, match="that is this volume"):
        _rows(images["extlog"], tmp_path, monkeypatch, volume="0", log_volume="0")
    rows, result = _rows(images["extlog"], tmp_path, monkeypatch, volume="0", log_volume="1")
    gone = want["/work/gone.txt"]
    used = [r for r in _copies(rows, gone["inode"]) if r["kind"] == "file" and r["size"] == gone["size"]]
    assert used and {(r["blocks_state"], r["sha256"]) for r in used} == {(FREE_NOW, gone["sha256"])}
    many = want["/work/many.txt"]
    for r in [r for r in _copies(rows, many["inode"]) if r["kind"] == "file"]:
        got = _attribute_values(r)
        assert set(got) == set(many["attributes"]) and len(got) == 400
        read = {k: v for k, v in got.items() if v is not None}
        assert len(read) > 300 and read == {k: many["attributes"][k] for k in read}
        assert r["attributes_from"] == "its attribute blocks and B+tree as logged, and on the volume where the log " \
                                       "has no copy"            # remote values are written in place, not logged
    assert any("an external log device" in n for n in result.notes)


def test_quota_and_realtime_items_are_counted_and_said_not_read(images, tmp_path, monkeypatch):
    """Quota items and quota or realtime blocks in the log are not decoded (limit xfslog-quota-realtime): a note
    counts them. The test images hold none, so the AGF, which every one logs, stands in for a block type not read."""
    from cdexp import xfslog

    _, result = _rows(images["clean"], tmp_path, monkeypatch, no_hash=True)
    assert not [n for n in result.notes if n.startswith("quota and realtime items")]
    monkeypatch.setattr(xfslog, "NOT_READ_BUFFERS", xfslog.NOT_READ_BUFFERS | {5})
    _, result = _rows(images["clean"], tmp_path, monkeypatch, no_hash=True)
    (note,) = [n for n in result.notes if n.startswith("quota and realtime items")]
    assert note.startswith("quota and realtime items in the log are not read: ") and " AGF block(s)" in note


def test_a_reused_inode_names_its_live_holder(images, tmp_path, monkeypatch):
    """A deleted file's inode number used again: inode_now names the live file holding it now, from the volume's
    index (the evaluation round of 2026-12-05)."""
    rows, _ = _rows(images["clean"], tmp_path, monkeypatch)
    inode = MANIFEST["/fresh/f1.txt"][0]["inode"]
    session = cli.Session(argparse.Namespace(disk=str(images["clean"]), volume="auto"))
    holder = session.index.db.execute("SELECT path FROM entries WHERE ref = ? AND deleted = 0", (inode,)).fetchone()[0]
    session.close()
    used = _copies(rows, inode)[0]
    assert holder != "/fresh/f1.txt" and used["inode_now"].endswith(f": {holder})"), used["inode_now"]


def test_a_log_volume_is_another_even_where_neither_has_an_offset(images, tmp_path, monkeypatch):
    """The engineering review's D-715: the check that --log-volume is not this volume compared offsets, and an LVM,
    MD or LDM volume or a shadow copy has offset None: an XFS on one with its log on another got "that is this
    volume". Here the log volume is given offset None as such a device's would be, and this volume's too."""
    from cdexp import disk as disk_module, ops as ops_module

    real = disk_module.get_volume

    def no_offset(*args, **kwargs):
        found = real(*args, **kwargs)
        found.offset = None
        return found
    monkeypatch.setattr(disk_module, "get_volume", no_offset)
    seen = {}
    original = ops_module.run_xfs_log

    def run(session, opts, log):
        seen["offset"] = session.volume.offset
        session.volume.offset = None
        return original(session, opts, log)
    monkeypatch.setattr(ops_module, "run_xfs_log", run)
    rows, _ = _rows(images["extlog"], tmp_path, monkeypatch, volume="0", log_volume="1")
    assert rows
    with pytest.raises(SystemExit, match="that is this volume"):
        _rows(images["extlog"], tmp_path, monkeypatch, volume="0", log_volume="0")


def test_headers_that_claim_more_than_is_theirs_cost_what_is_there():
    """Every block of a log can claim to be a record of 256 KiB: each was read and checksummed whole before it was
    found overwritten, 521 MB for a 1 MB log. A record is read no further than the next one's header."""
    count, reads = 400, []
    raw = bytearray()
    for block in range(count):
        head = bytearray(512)
        struct.pack_into(">IIII", head, 0, L.REC_MAGIC, 1, 2, 256 << 10)
        struct.pack_into(">QQ", head, 16, 1 << 32 | block, 0)
        struct.pack_into("<I", head, 32, 1)
        struct.pack_into(">i", head, 40, 1)
        head[304:320] = UUID
        struct.pack_into(">i", head, 320, 256 << 10)
        raw += head

    def read(offset, length):
        reads.append(length)
        return bytes(raw[offset:offset + length])

    log = L.Log(read, len(raw), UUID, [])
    recs = list(log.records())
    assert len(recs) == count
    reads.clear()
    assert all(log.load(rec) == b"" and rec.state == "partly overwritten" for rec in recs)
    assert sum(reads) <= 8 * len(raw)
    # with the header's own magic as the cycle every header would be a stamp too: XFS never uses that number
    for block in range(count):
        struct.pack_into(">I", raw, block * 512 + 4, L.REC_MAGIC)
        struct.pack_into(">Q", raw, block * 512 + 16, L.REC_MAGIC << 32 | block)
    assert list(log.records()) == []


def test_a_record_past_the_end_of_what_is_read_does_not_stop_the_log():
    regions = [_trans_header()] + _inode(202, 0o100644, 1, 10, [(0, 13, 1)])
    raw = bytes(2 * 512) + _record(1, 2, _ops(7, regions + [struct.pack("<HH", 0x9999, 1) + bytes(6000)]))
    notes = []
    log = L.Log(lambda offset, length: raw[offset:min(offset + length, 8 * 512)], len(raw), UUID, notes)
    rec = next(log.records())
    assert log.load(rec) == b"" and rec.state == "cut short" and "not all there" in notes[0]


def _named(kind, uuid, place, owner):
    """The start of a version 5 block that names its inode: xfs_attr3_rmt_hdr and xfs_dsymlink_hdr (the same places),
    xfs_btree_block_lhdr, xfs_dir3_blk_hdr, xfs_da3_blkinfo."""
    out = bytearray(64)
    uuid_at, place_at, owner_at = {b"XARM": (16, 40, 32), b"XSLM": (16, 40, 32), b"BMA3": (40, 24, 56),
                                   b"XDD3": (24, 8, 40), b"\x3b\xee": (32, 16, 48)}[kind]
    at = 8 if len(kind) == 2 else 0
    out[at:at + len(kind)] = kind
    out[uuid_at:uuid_at + 16] = uuid
    struct.pack_into(">Q", out, place_at, place // 512)
    struct.pack_into(">Q", out, owner_at, owner)
    return bytes(out)


@pytest.mark.parametrize("kind, what", [(b"XARM", "an extended attribute's value"), (b"XSLM", "a symbolic link's target"),
                                        (b"BMA3", "a list of extents"), (b"XDD3", "a folder's entries"),
                                        (b"\x3b\xee", "extended attributes")])
def test_a_block_that_names_its_inode_is_not_the_deleted_files(images, tmp_path, monkeypatch, kind, what):
    """A freed block can hold an attribute's value since, which XFS writes past its log: the row gave that block's
    SHA-256 with no word of it (tests/linuxvm: 20 of 114 contents that were not the files')."""
    before = MANIFEST["/block/gone.txt"][0]
    with open(images["clean"], "rb") as fh:
        uuid = fh.read(48)[32:]
    rows, _ = _rows(images["clean"], tmp_path, monkeypatch)
    row = next(r for r in rows if r["sha256"] == before["sha256"])
    place = int(row["extents"].split("@")[1].split(";")[0])
    blocks = -(-row["size"] // BLOCK)
    changed = tmp_path / "changed.img"

    def states(head):
        with open(images["clean"], "rb") as src, open(changed, "wb") as dst:
            fixturecopy.copyfileobj(src, dst)
            dst.seek(place)
            dst.write(head)
        new, _ = _rows(changed, tmp_path, monkeypatch)
        return {(r["blocks_state"], r["sha256"] is None) for r in new
                if r["inode"] == row["inode"] and r["generation"] == row["generation"] and r["kind"] == "file" and r["extents"]}

    good = _named(kind, uuid, place, 9999)
    # said, with the hash of what is there: whoever wrote the file could have put such a header in it (the Daybreak
    # review, 2026-12-25)
    assert states(good) == {(f"{FREE_NOW}; by their own headers, 1 of {blocks} blocks is {what} of inode 9999: used again "
                             f"since, or the file's own data made to look so", False)}
    # one of another volume, or copied from elsewhere on this one, is a file's data
    assert states(_named(kind, bytes(16), place, 9999)) == {(FREE_NOW, False)}
    assert states(_named(kind, uuid, place + BLOCK, 9999)) == {(FREE_NOW, False)}


def test_blocks_past_the_end_of_the_volume_are_said(images, tmp_path, monkeypatch):
    """An image cut short: its missing bytes read as zeros, with no word of it (the Daybreak review, 2026-12-25)."""
    from types import SimpleNamespace

    geo = SimpleNamespace(block_size=512, fsb_to_byte=lambda fsb: fsb * 512)
    fh = io.BytesIO(bytes(512 * 4 + 100))
    assert X.not_held(fh, geo, [(0, 1, 3, 0)], 1536) == ""
    assert X.not_held(fh, geo, [(0, 3, 3, 0)], 1400) == \
        "not whole: 788 of its 1400 bytes lie past the end of the volume, and are given as zeros"
    assert X.not_held(fh, geo, [(0, 50, 1, 1), (9, 50, 1, 0)], 1024) == ""      # never written; past the file's end
    rows, _ = _rows(images["clean"], tmp_path, monkeypatch)
    row = next(r for r in rows if r["sha256"] == MANIFEST["/block/gone.txt"][0]["sha256"])
    assert "whole" not in row["blocks_state"]
    monkeypatch.setattr(X, "not_held", lambda fh, geo, extents, size: f"not whole: of {size}")
    rows, _ = _rows(images["clean"], tmp_path, monkeypatch)
    assert next(r for r in rows if r["lsn"] == row["lsn"] and r["inode"] == row["inode"] and r["sha256"])[
        "blocks_state"].endswith(f"; not whole: of {row['size']}")


def test_every_block_that_names_its_inode_is_counted():
    from types import SimpleNamespace

    uuid = bytes(range(1, 17))
    geo = SimpleNamespace(uuids={uuid}, block_size=512, fsb_to_byte=lambda fsb: fsb * 512)
    disk = bytearray(512 * 10)
    for block in (2, 3, 7):
        disk[block * 512:block * 512 + 64] = _named(b"XARM", uuid, block * 512, 131)
    fh = io.BytesIO(disk)

    def said(extents, size):
        return X.named_by_itself(fh, geo, extents, size, ops.xfs_file_bytes(fh, geo, extents, 0, size))
    assert said([(0, 1, 3, 0)], 1536) == "2 of 3 blocks are an extended attribute's value of inode 131 (the first)"
    assert said([(0, 1, 3, 0)], 512) is None                    # past the file's end: not its bytes
    assert said([(0, 1, 2, 0)], 515) == "1 of 2 blocks is an extended attribute's value of inode 131"    # 3 bytes of it
    assert said([(0, 7, 1, 1), (4, 1, 1, 0)], 2560) is None     # never written: reads as zeros, whatever is there
    assert said([(0, 1, 1, 0), (4, 7, 1, 0)], 2560) == "1 of 2 blocks is an extended attribute's value of inode 131"
    assert said([(0, 7, 1, 1), (4, 2, 1, 0)], 2560) == "1 of 1 blocks is an extended attribute's value of inode 131"
    geo.uuids = set()                                           # version 4: no such headers
    assert said([(0, 1, 3, 0)], 1536) is None


def test_a_file_modified_after_its_last_copy(images, tmp_path, monkeypatch):
    """The freed inode in the log keeps the time the file was last modified: where that is later than a copy's, the copy
    is not the file as it was deleted."""
    gone = MANIFEST["/block/gone.txt"][0]["inode"]
    rows, result = _rows(images["clean"], tmp_path, monkeypatch)
    assert not any("modified again" in (r["blocks_state"] or "") for r in rows)
    assert sum("does not show that the deleted file was unknown" in n for n in result.notes) == 1
    _, hashless = _rows(images["clean"], tmp_path, monkeypatch, no_hash=True)
    assert not any("does not show that the deleted file" in n for n in hashless.notes)
    real = L.inode_item

    def later(regions, order, geo):
        found = real(regions, order, geo)
        if found and found["inode"] == gone and not found["mode"]:
            found["modified"] += 5_000_000_000
        return found

    monkeypatch.setattr(L, "inode_item", later)
    rows, _ = _rows(images["clean"], tmp_path, monkeypatch)
    said = {r["blocks_state"] for r in _copies(rows, gone) if r["sha256"]}
    assert len(said) == 1 and said.pop().startswith(FREE_NOW + "; modified again after this copy: 20")
    # nor does a header in its first block take the place of that (the commit security review, 2026-12-25)
    monkeypatch.setattr(X, "named_by_itself", lambda *_: "1 of 1 blocks is a folder's entries of inode 7")
    rows, _ = _rows(images["clean"], tmp_path, monkeypatch)
    said, = {r["blocks_state"] for r in _copies(rows, gone) if r["sha256"]}
    assert said.startswith(FREE_NOW + "; by their own headers, 1 of 1 blocks") and "; modified again after this copy: 20" in said
