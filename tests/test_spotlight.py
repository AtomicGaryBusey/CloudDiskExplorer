"""macOS Spotlight store (cdexp/spotlight.py; `cdexp spotlight`). The store is built in the layout the cdexp-macOS
VM's (macOS 27.0.1) had: tables in dbStr-N.map files, metadata blocks of LZ4 "bv41" chunks, the second referring back
into the first. On the VM, all 3,630 items whose ID was an inode on the Data volume had that inode's name, 3,601
the same path; their creation dates were the inodes' to the millisecond."""

import struct
import types

import pytest
from workcount import at_most

from cdexp import files, ops, spotlight as SP

from test_execution import _index

# (name, property type, value type)
PROPS = {1: ("_kMDItemFileName", 0, 0x0B), 2: ("kMDItemKind", 3, 0x0F), 3: ("kMDItemContentType", 0, 0x0F),
         4: ("_kMDItemCreationDate", 0, 0x0C), 5: ("kMDItemUseCount", 0, 0x07), 6: ("kMDItemWhereFroms", 2, 0x0B),
         7: ("kMDItemContentTypeTree", 2, 0x0F), 8: ("kMDItemLastUsedDate", 0, 0x0C), 9: ("_kMDItemBundleID", 0, 0x0B)}
CATEGORIES = {1: b"public.folder", 2: b"Folder", 3: b"public.item", 4: b"public.jpeg", 5: b"JPEG image\x16\x02en"}
INDEX1 = {1: (1, 3), 2: (4, 3)}         # content type trees
INDEX2 = {1: (2,), 2: (5,)}             # kinds


def num(n: int) -> bytes:
    """Spotlight's variable-size number."""
    if n < 0x80:
        return bytes([n])
    if n < 1 << 14:
        return bytes([0x80 | n >> 8, n & 0xFF])
    if n < 1 << 21:
        return bytes([0xC0 | n >> 16]) + (n & 0xFFFF).to_bytes(2, "big")
    return bytes([0xFF]) + n.to_bytes(8, "big")


def _map(entries: dict[int, bytes]) -> tuple[bytes, bytes]:
    data, offs = bytearray(b"\x01\x00"), bytearray(4)
    for i in range(1, max(entries) + 1):
        if i in entries:
            offs += struct.pack("<I", len(data))
            data += num(len(entries[i])) + entries[i]
        else:
            offs += struct.pack("<I", 1)                 # deleted
    return bytes(data), bytes(offs + bytes(4))


def _index_map(entries: dict[int, tuple], extra: bool) -> tuple[bytes, bytes]:
    data, offs = bytearray(b"\x01\x00"), bytearray(4)
    for i in range(1, max(entries) + 1):
        offs += struct.pack("<I", len(data))
        body = struct.pack(f"<{len(entries[i])}i", *entries[i])
        data += bytes([len(body) + 2]) + num(len(body)) + (b"\0" if extra else b"") + body
    return bytes(data), bytes(offs + bytes(4))


MAPS = {1: _map({n: bytes([vt, pt]) + name.encode() + b"\0" for n, (name, pt, vt) in PROPS.items()}),
        2: _map({n: c + b"\0" for n, c in CATEGORIES.items()}),
        4: _index_map(INDEX1, False), 5: _index_map(INDEX2, True)}


def _item(ident: int, parent: int, values: list[tuple[int, bytes]], updated: int = 1792543964000000) -> bytes:
    body = num(ident) + b"\0" + num(ident) + num(parent) + num(updated)
    last = 0
    for n, value in values:
        body += num(n - last) + value
        last = n
    return struct.pack("<I", len(body)) + body


def _text(*strings: str) -> bytes:
    raw = b"".join(s.encode() + b"\0" for s in strings)
    return num(len(raw)) + raw


ITEMS = [_item(2, 1, [(1, _text("")), (2, num(1)), (3, num(1))]),
         _item(16, 2, [(1, _text("Users")), (2, num(1)), (3, num(1))]),
         _item(500, 16, [(1, _text("picture.jpg")), (2, num(2)), (3, num(4)),
                         (4, struct.pack("<d", 814236764.5)), (5, num(3)),
                         (6, _text("https://example.org/picture.jpg", "https://example.org/")), (7, num(2)),
                         (8, struct.pack("<d", 814236800.0))])]


def _literal_lz4(raw: bytes) -> bytes:
    """An LZ4 block of literals only."""
    n = len(raw)
    if n < 15:
        return bytes([n << 4]) + raw
    rest, out = n - 15, bytearray([0xF0])
    while rest >= 255:
        out.append(255)
        rest -= 255
    return bytes(out) + bytes([rest]) + raw


def _block(payload: bytes) -> bytes:
    """A metadata block: the first half of payload as one bv41 chunk, then a chunk repeating its first 16 bytes by a
    match back into the chunk before (the way the VM's second chunks refer to their first)."""
    first = _literal_lz4(payload)
    repeat = bytes([0x0C]) + struct.pack("<H", len(payload))  # no literals, a match of 16 at the chunk before's start
    chunks = (b"bv41" + struct.pack("<II", len(payload), len(first)) + first +
              b"bv41" + struct.pack("<II", 16, len(repeat)) + repeat + b"bv4$")
    head = b"2pbd" + struct.pack("<IIII", 0x4000, 20 + len(chunks), 0x1009, 0)
    return (head + chunks).ljust(0x4000, b"\0")


def _store(items: list[bytes]) -> bytes:
    header = bytearray(0x1000)
    header[0:4] = b"8tsd"
    struct.pack_into("<I", header, 4, 0x20901)
    struct.pack_into("<III", header, 36, 0x1000, 0x4000, 0x4000)
    path = b"/System/Volumes/Data/.Spotlight-V100/Store-V2/1FC61EF9-D9E4-4142-B263-1D18B314890C"
    header[0x144:0x144 + len(path)] = path
    block0 = bytearray(0x4000)
    block0[0:12] = b"2mbd" + struct.pack("<II", 0x4000, 1)
    struct.pack_into("<QII", block0, 20, 500, 5, 0x4000)
    return bytes(header + block0) + _block(b"".join(items))


def _tables():
    return SP.Tables().from_maps(MAPS)


def test_numbers_and_lz4():
    for n in (0, 0x7F, 0x80, 0x3FFF, 0x4000, 0x1FFFFF, 1 << 40):
        assert SP.varnum(num(n), 0) == (n, len(num(n)))
    assert SP.lz4_block(_literal_lz4(b"abc"), 3) == b"abc"
    assert SP.lz4_block(bytes([0x0C]) + struct.pack("<H", 4), 16, b"wxyz") == b"wxyz" * 4
    with pytest.raises(ValueError, match="before the data"):
        SP.lz4_block(bytes([0x0C]) + struct.pack("<H", 9), 16, b"wxyz")
    with pytest.raises(ValueError, match="gave"):
        SP.lz4_block(_literal_lz4(b"abc"), 5)


def test_tables_and_items():
    t = _tables()
    assert t.properties[6] == ("kMDItemWhereFroms", 2, 0x0B) and t.categories[5] == b"JPEG image\x16\x02en"
    assert t.index1 == INDEX1 and t.index2 == INDEX2
    store = SP.Store(_store(ITEMS))
    assert store.tables_in_maps and store.path.endswith("1FC61EF9-D9E4-4142-B263-1D18B314890C")
    notes = []
    blocks = list(store.metadata(notes))
    assert notes == [] and len(blocks) == 1
    page, data = blocks[0]
    assert page == 5 and data.endswith(data[:16])           # the second chunk: 16 bytes back into the first
    found = list(SP.items(data[:-16], t, notes))
    picture = found[2]
    assert (picture["id"], picture["parent"], picture["note"]) == (500, 16, None)
    assert picture["values"] == {
        "_kMDItemFileName": "picture.jpg", "kMDItemKind": "JPEG image", "kMDItemContentType": "public.jpeg",
        "_kMDItemCreationDate": 1792543964500000000, "kMDItemUseCount": 3,
        "kMDItemWhereFroms": ["https://example.org/picture.jpg", "https://example.org/"],
        "kMDItemContentTypeTree": ["public.jpeg", "public.item"], "kMDItemLastUsedDate": 1792544000000000000}
    places = SP.paths({it["id"]: (it["parent"], it["values"]["_kMDItemFileName"]) for it in found})
    assert places[500] == "/Users/picture.jpg"


def test_damage_and_loops():
    t = _tables()
    unknown = SP.item(_item(7, 2, [(40, num(1))])[4:], t)
    assert unknown["note"].startswith("property 40 not in the table")
    cut = SP.item(_item(7, 2, [(4, struct.pack("<d", 1.0))])[4:-3], t)
    assert cut["note"].startswith("the item stops early")
    assert SP.paths({5: (6, "a"), 6: (5, "b")}) == {2: "/"}           # parents in a loop: no path

    long_chain = {n: (n + 1, "x") for n in range(10, 30_010)}           # 30,000 deep, never reaching the root
    with at_most(1_500_000, SP):    # a count, not a time: walked to its end from every item, 450 million steps
        assert SP.paths(long_chain) == {2: "/"}
    deep = {n: (n - 1 if n > 10 else 2, "n" * 200) for n in range(10, 2_010)}   # reaches the root, 400,000 long
    built = SP.paths(deep)
    assert max(map(len, built.values())) <= SP.MAX_PATH and 10 in built and 2_009 not in built
    with pytest.raises(ValueError, match="version 1"):
        SP.Store(b"7tsd" + bytes(0x2000))
    with pytest.raises(ValueError, match="no 8tsd"):
        SP.Store(bytes(0x2000))
    broken = bytearray(_store(ITEMS))
    broken[0x5000 + 20:0x5000 + 24] = b"bv41"
    struct.pack_into("<II", broken, 0x5000 + 24, 1 << 30, 4)
    notes = []
    assert list(SP.Store(bytes(broken)).metadata(notes)) == [] and "LZ4 chunk of" in notes[0]


def test_a_page_listed_twice_is_read_once():
    data = bytearray(_store(ITEMS))
    struct.pack_into("<I", data, 0x1000 + 8, 900)                        # 900 entries...
    for i in range(900):
        struct.pack_into("<QII", data, 0x1000 + 20 + 16 * i, 500, 5, 0x4000)   # ...all naming page 5
    assert len(list(SP.Store(bytes(data)).metadata([]))) == 1
    budget, notes = [2], []
    page, raw = next(SP.Store(_store(ITEMS)).metadata([]))
    assert len(list(SP.items(raw[:-16], _tables(), notes, budget))) == 2 and "more than" in notes[0]


def test_the_spotlight_command(tmp_path, monkeypatch):
    folder = "/.Spotlight-V100/Store-V2/1FC61EF9-D9E4-4142-B263-1D18B314890C"
    gone = _item(900, 16, [(1, _text("deleted.txt")), (2, num(1)), (3, num(1))])
    contents = {folder + "/store.db": _store(ITEMS + [gone]), "/Users/picture.jpg": b"jpeg"}
    for n, (data, offs) in MAPS.items():
        contents[f"{folder}/dbStr-{n}.map.data"], contents[f"{folder}/dbStr-{n}.map.offsets"] = data, offs
    app = "/Users/anone.moose/Library/Metadata/CoreSpotlight/Priority/index.spotlightV3"
    contents[app + "/store.db"] = _store([_item(77, 1, [(1, _text("x")), (9, _text("com.apple.reminders"))])])
    for n, (data, offs) in MAPS.items():
        contents[f"{app}/dbStr-{n}.map.data"], contents[f"{app}/dbStr-{n}.map.offsets"] = data, offs
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    index = _index(tmp_path, contents)
    index.db.execute("UPDATE entries SET ref = 2 WHERE path = '/'")                 # APFS's root inode
    index.db.execute("UPDATE entries SET ref = 16 WHERE path = '/Users'")
    index.db.execute("UPDATE entries SET ref = 500 WHERE path = '/Users/picture.jpg'")
    session = types.SimpleNamespace(index=index, case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="apfs", label="1:apfs4"))
    result = ops.run_spotlight(session, types.SimpleNamespace(), lambda m: None)
    rows = {(r["scope"], r["id"]): r for r in result.rows}
    picture = rows[("this volume", 500)]
    assert (picture["path"], picture["on_volume"], picture["kind"], picture["use_count"]) == \
        ("/Users/picture.jpg", "live", "JPEG image", 3)
    assert picture["where_froms"] == "https://example.org/picture.jpg | https://example.org/"
    assert picture["created"] == "2026-10-21T00:52:44.5000000Z" and picture["updated"] == "2026-10-21T00:52:44.0000000Z"
    deleted = rows[("this volume", 900)]
    assert (deleted["path"], deleted["on_volume"]) == ("/Users/deleted.txt", "missing")
    reminder = rows[("app content (CoreSpotlight)", 77)]
    assert (reminder["app"], reminder["on_volume"], reminder["path"]) == ("com.apple.reminders", None, None)
    only_gone = list(ops.run_spotlight(session, types.SimpleNamespace(deleted_only=True), lambda m: None).rows)
    assert [r["id"] for r in only_gone] == [900]
    every = list(ops.run_spotlight(session, types.SimpleNamespace(attributes=True, grep="picture"),
                                   lambda m: None).rows)
    assert len(every) == 1 and '"kMDItemUseCount": 3' in every[0]["attributes"]


def test_cli_and_gui_registration():
    from cdexp import cli
    from cdexp.gui import analysis, server

    args = cli.build_parser().parse_args(["spotlight", "--deleted-only", "--attributes", "--grep", "x", "d"])
    assert args.func is cli.cmd_spotlight and args.deleted_only and args.attributes and args.grep == "x"
    assert analysis.KINDS["spotlight"][0] is None and "spotlight" in server.FEATURES
    assert analysis.Analyses._options("spotlight", {"deleted_only": True}).deleted_only is True


def test_a_merged_mac_views_data_volume_items_are_found_by_their_bare_inode(tmp_path, monkeypatch):
    """The engineering review's D-419 (2026-12-15): in a merged Mac view (apple.MergedMacFS) a Data volume entry's
    ref carries DATA_TAG or MOUNT_TAG, while a Spotlight store's item IDs are bare inodes, so every Data volume item
    was "missing". The lookup is now by volume and bare inode: the Data volume's store finds its items, and a system
    volume file with the same inode number is not taken for one."""
    from cdexp.apple import DATA_TAG, MOUNT_TAG

    folder = "/System/Volumes/Data/.Spotlight-V100/Store-V2/1FC61EF9-D9E4-4142-B263-1D18B314890C"
    contents = {folder + "/store.db": _store(ITEMS), "/Users/picture.jpg": b"jpeg", "/bin/other": b"x"}
    for n, (data, offs) in MAPS.items():
        contents[f"{folder}/dbStr-{n}.map.data"], contents[f"{folder}/dbStr-{n}.map.offsets"] = data, offs
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    index = _index(tmp_path, contents)
    index.db.execute("UPDATE entries SET ref = ? WHERE path = '/'", (2,))
    index.db.execute("UPDATE entries SET ref = ? WHERE path = '/Users'", (DATA_TAG | 16,))
    index.db.execute("UPDATE entries SET ref = ? WHERE path = '/Users/picture.jpg'", (DATA_TAG | 500,))
    index.db.execute("UPDATE entries SET ref = ? WHERE path = ?", (MOUNT_TAG | 9000, folder + "/store.db"))
    session = types.SimpleNamespace(index=index, case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="apfs", label="1:apfs4"))
    rows = {r["id"]: r for r in ops.run_spotlight(session, types.SimpleNamespace(), lambda m: None).rows}
    assert rows[500]["on_volume"] == "live"
    # the same bare inode on the system volume, under another name, is not the Data volume's item
    index.db.execute("UPDATE entries SET ref = ? WHERE path = '/Users/picture.jpg'", (DATA_TAG | 501,))
    index.db.execute("UPDATE entries SET ref = ? WHERE path = '/bin/other'", (500,))
    rows = {r["id"]: r for r in ops.run_spotlight(session, types.SimpleNamespace(), lambda m: None).rows}
    assert rows[500]["on_volume"] == "missing"


def test_used_dates_given_as_one_value_do_not_stop_the_run(tmp_path, monkeypatch):
    """The engineering review's D-432 (2026-12-15): run_spotlight iterated kMDItemUsedDates as a list, while a store
    whose property lacks the many-valued flag gives one value: a crafted store raised TypeError out of the run. One
    value or a list is taken now, as kMDItemDownloadedDate already was."""
    folder = "/.Spotlight-V100/Store-V2/1FC61EF9-D9E4-4142-B263-1D18B314890C"
    contents = {folder + "/store.db": _store(ITEMS), "/Users/picture.jpg": b"jpeg"}
    for n, (data, offs) in MAPS.items():
        contents[f"{folder}/dbStr-{n}.map.data"], contents[f"{folder}/dbStr-{n}.map.offsets"] = data, offs
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    real = SP.items

    def one_date(*args, **kwargs):
        for item in real(*args, **kwargs):
            item["values"]["kMDItemUsedDates"] = 1788155040 * 10 ** 9     # one value, not a list
            yield item

    monkeypatch.setattr(SP, "items", one_date)
    index = _index(tmp_path, contents)
    session = types.SimpleNamespace(index=index, case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="apfs", label="1:apfs4"))
    rows = list(ops.run_spotlight(session, types.SimpleNamespace(), lambda m: None).rows)
    assert rows and any(r.get("used_dates") for r in rows), rows[:2]
