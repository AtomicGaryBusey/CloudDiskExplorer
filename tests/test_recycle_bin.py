"""The Recycle Bin's records (cdexp/recyclebin.py; cdexp recycle-bin and the recycle-bin analysis).

tests/fixtures/recycle-bin/ holds real records: the INFO2 of NIST CFReDS's Hacking Case (Windows XP), the two $I
version 1 files of Digital Corpora's 2012 NGDC usb-0716 drive (Windows 7), and three $I version 2 files Windows 11
wrote (make-recycle-bin-windows.ps1; its printed times are below)."""

import json
import struct
import types
from pathlib import Path

import pytest

from cdexp import cli, files, ops, recyclebin
from cdexp.index import Index

BIN = Path(__file__).parent / "fixtures" / "recycle-bin"
NS = 1_000_000_000


def _iso(ns):
    return cli._time_full(ns)


def test_xp_info2_of_the_hacking_case():
    items = recyclebin.parse_info2((BIN / "hacking-case-INFO2").read_bytes())
    assert [(i.record, i.drive, i.size, i.purged) for i in items] == [
        (1, "C", 2160128, False), (2, "C", 1325056, False), (3, "C", 442880, False), (4, "C", 8460800, False)]
    assert items[0].original_path == r"C:\Documents and Settings\Mr. Evil\Desktop\lalsetup250.exe"
    assert _iso(items[3].deleted_ns) == "2004-08-27T15:29:58.1610000Z" and items[0].format == "INFO2 v5"
    assert recyclebin.contents_name(items[0], "/RECYCLER/S-1-5-21-1/INFO2") == "/RECYCLER/S-1-5-21-1/Dc1.exe"


def test_windows_7_i_files():
    doc = recyclebin.parse_i((BIN / "usb-0716-$I8FAFWF.doc").read_bytes())
    folder = recyclebin.parse_i((BIN / "usb-0716-$IIJCV9H").read_bytes())
    assert (doc.format, doc.original_path, doc.size) == ("$I v1", r"F:\NGDCblank.doc", 48128)
    assert _iso(folder.deleted_ns) == "2012-07-10T16:23:48.7520000Z" and folder.original_path == r"F:\NGDC letterhead"
    assert recyclebin.contents_name(doc, "/$RECYCLE.BIN/$I8FAFWF.doc") == "/$RECYCLE.BIN/$R8FAFWF.doc"


# What make-recycle-bin-windows.ps1 printed just before each delete (UTC)
WIN11 = {"$IV6VA23.txt": (r"E:\report.txt", 16, "2026-10-22T01:00:00.8033825Z"),
         "$IX9NQ4I": (r"E:\Old project", 8, "2026-10-22T01:00:01.1718338Z"),
         "$I92XQ2L.txt": ("E:\\Données privées\\un dossier au nom assez long pour dépasser la largeur fixe\\encore "
                          "plus profond\\résumé final.txt", 11, "2026-10-22T01:00:01.2250221Z")}


@pytest.mark.parametrize("name", sorted(WIN11))
def test_windows_11_i_files(name):
    item = recyclebin.parse_i((BIN / f"win11-{name}").read_bytes())
    path, size, before = WIN11[name]
    assert (item.format, item.original_path, item.size) == ("$I v2", path, size)
    assert before < _iso(item.deleted_ns) < before[:17] + "03Z"         # deleted just after the script said so


def _info2(records, size=800, purge=()):
    out = struct.pack("<5I", 5, 0, 0, size, 0)
    for n, path in enumerate(records, 1):
        raw = bytearray(size)
        ansi = path.encode("cp1252")
        raw[:len(ansi)] = ansi
        if n in purge:
            raw[0] = 0
        struct.pack_into("<IIQI", raw, 260, n, 3, 132_000_000_000_000_000, 4096)
        if size == 800:
            wide = path.encode("utf-16-le")
            raw[280:280 + len(wide)] = wide
        out += bytes(raw)
    return out


def test_purged_and_windows_95_records():
    items = recyclebin.parse_info2(_info2([r"D:\kept.txt", r"D:\gone.txt"], purge=(2,)))
    assert [(i.original_path, i.purged, i.drive) for i in items] == [(r"D:\kept.txt", False, "D"),
                                                                     (r"D:\gone.txt", True, "D")]
    old = recyclebin.parse_info2(_info2([r"D:\a.txt", r"D:\b.doc"], size=280, purge=(2,)))
    assert old[0].original_path == r"D:\a.txt" and old[1].original_path == r"?:\b.doc"     # its first byte is gone
    assert "zeroed" in old[1].note


@pytest.mark.parametrize("data", [b"", b"\x01" * 10, struct.pack("<5I", 5, 0, 0, 77, 0), struct.pack("<QQQ", 9, 0, 0),
                                  struct.pack("<QQQI", 2, 1, 1, 10_000), struct.pack("<QQQ", 1, 1, 1) + b"x"])
def test_damaged_records_are_refused(data):
    with pytest.raises(ValueError):
        recyclebin.parse_info2(data) if len(data) == 20 or len(data) < 20 else recyclebin.parse_i(data)


def test_the_command_over_an_index(tmp_path, monkeypatch):
    sid = "S-1-5-21-1-2-3-1001"
    contents = {f"/RECYCLER/{sid}/INFO2": (BIN / "hacking-case-INFO2").read_bytes(),
                "/$RECYCLE.BIN/$I8FAFWF.doc": (BIN / "usb-0716-$I8FAFWF.doc").read_bytes(),
                "/$Recycle.Bin/x/$Inot-a-record": b"junk"}
    rows = [("/", None, "", "dir", 0, 5, 0)]
    for path, data in contents.items():
        parent, name = path.rsplit("/", 1)
        rows.append((path, parent, name, "file", len(data), 10 + len(rows), 0))
    rows += [(f"/RECYCLER/{sid}/Dc1.exe", f"/RECYCLER/{sid}", "Dc1.exe", "file", 1, 90, 0),
             ("/$RECYCLE.BIN/$R8FAFWF.doc", "/$RECYCLE.BIN", "$R8FAFWF.doc", "file", 1, 91, 1)]
    # record 3's contents a recycled folder: its files moved into the bin with it (the MCP server's round r1203)
    folder = f"/RECYCLER/{sid}/Dc3.exe"
    rows += [(folder, f"/RECYCLER/{sid}", "Dc3.exe", "dir", 0, 92, 0),
             (f"{folder}/a.txt", folder, "a.txt", "file", 7, 93, 0),
             (f"{folder}/sub", folder, "sub", "dir", 0, 94, 0),
             (f"{folder}/sub/b.bin", f"{folder}/sub", "b.bin", "file", 9, 95, 0),
             (f"{folder}/gone.txt", folder, "gone.txt", "file", 3, 96, 1),
             # a sibling differing only in case (a case-sensitive file system can hold both): not this folder's
             (f"/RECYCLER/{sid}/DC3.EXE", f"/RECYCLER/{sid}", "DC3.EXE", "dir", 0, 97, 0),
             (f"/RECYCLER/{sid}/DC3.EXE/other.txt", f"/RECYCLER/{sid}/DC3.EXE", "other.txt", "file", 5, 98, 0)]
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    result = ops.run_recycle_bin(session, types.SimpleNamespace(), lambda m: None)
    found = list(result.rows)
    assert len(found) == 5 and result.summary == {"record_files": 3, "unreadable": 1}
    first = next(r for r in found if r["record"] == 1)
    assert first["user"] == sid and first["contents_kind"] == "file" and first["purged"] is False
    assert next(r for r in found if r["record"] == 2)["contents_kind"] == "not on the volume"
    recycled_folder = next(r for r in found if r["record"] == 3)
    assert recycled_folder["contents_kind"] == "dir" and recycled_folder["members_total"] == 2
    assert recycled_folder["members"] == [{"path": "a.txt", "size": 7}, {"path": "sub/b.bin", "size": 9}]
    assert first["members"] is None and first["members_total"] is None          # a file: none
    doc = next(r for r in found if r["format"] == "$I v1")
    assert doc["user"] is None and doc["contents_kind"] == "file (deleted)"
    # A $I record keeps no purged flag: inferred from its $R (the cdexp MCP server's round 32: null though gone)
    assert doc["purged"] is True and "purged inferred from the $R contents" in doc["note"]
    assert any("not read: /$Recycle.Bin/x/$Inot-a-record" in n for n in result.notes)
    # The MCP server's round r1216: contents_sha256 was empty for a $R on the volume with no word why (only
    # --contents-info hashes): the one item whose contents are a live file here is counted in a note
    assert first["contents_sha256"] is None
    assert any(n.startswith("1 item(s) have their contents on the volume") and "--contents-info" in n
               for n in result.notes)
    assert json.loads("".join(result.renderers["json"]([doc], {})))["original_path"] == r"F:\NGDCblank.doc"


def test_gui_kind():
    from cdexp.gui import analysis

    assert analysis.KINDS["recycle-bin"][0] is None


def test_an_item_gone_from_the_volume_is_looked_for_in_its_shadow_copies(tmp_path, monkeypatch):
    """The cdexp MCP server's round 15: the Data Leakage PC's $R folders were "not on the volume", and its agent found
    them only by listing 1@vss1 by hand. contents_kind now names the shadow copies that hold the item, and what it
    is there."""
    from cdexp import disk as disk_mod

    record = (BIN / "usb-0716-$I8FAFWF.doc").read_bytes()
    contents = {"/$RECYCLE.BIN/$I8FAFWF.doc": record}
    rows = [("/", None, "", "dir", 0, 5, 0), ("/$RECYCLE.BIN", "/", "$RECYCLE.BIN", "dir", 0, 6, 0),
            ("/$RECYCLE.BIN/$I8FAFWF.doc", "/$RECYCLE.BIN", "$I8FAFWF.doc", "file", len(record), 7, 0)]
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))

    class Fs:
        def __init__(self, held):
            self.mft = types.SimpleNamespace(get=lambda path: held[path])

    held = {"$RECYCLE.BIN/$R8FAFWF.doc": types.SimpleNamespace(is_dir=lambda: True)}
    copies = {"0@vss1": Fs({}), "0@vss2": Fs(held)}
    monkeypatch.setattr(disk_mod, "shadow_copies", lambda fh: [(1, 0, None), (2, 0, None)])
    monkeypatch.setattr(disk_mod, "get_volume", lambda disk, label, keys: types.SimpleNamespace(fs=copies[label]))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=None, keys={},
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0", fh=None))
    (row,) = list(ops.run_recycle_bin(session, types.SimpleNamespace(), lambda m: None).rows)
    assert row["contents_kind"] == ("not on the volume; in shadow copy 0@vss2:/$RECYCLE.BIN/$R8FAFWF.doc (a folder) "
                                    "(read it with -v LABEL@vssN)")     # the path in it too (round 19)

    # The limitations register (cap-shadow-lookups): more shadow copies than are searched is said, not silent
    monkeypatch.setattr(ops, "MAX_SHADOW_LOOKUPS", 1)
    result = ops.run_recycle_bin(session, types.SimpleNamespace(), lambda m: None)
    (row,) = list(result.rows)
    assert "0@vss2" not in (row["contents_kind"] or "")
    assert "2 shadow copies: only the first 1 were searched for items not on the volume" in result.notes



def _shadow_session(tmp_path, monkeypatch):
    """A volume with one $I record, and a shadow copy listing a folder and a file under their long and 8.3 names,
    and a record the volume does not have."""
    from cdexp import disk as disk_mod

    record = (BIN / "usb-0716-$I8FAFWF.doc").read_bytes()
    sid = "S-1-5-21-1-2-3-1000"
    contents = {f"/$Recycle.Bin/{sid}/$I8FAFWF.doc": record}
    rows = [("/", None, "", "dir", 0, 5, 0), ("/$Recycle.Bin", "/", "$Recycle.Bin", "dir", 0, 6, 0),
            (f"/$Recycle.Bin/{sid}", "/$Recycle.Bin", sid, "dir", 0, 7, 0),
            (f"/$Recycle.Bin/{sid}/$I8FAFWF.doc", f"/$Recycle.Bin/{sid}", "$I8FAFWF.doc", "file", len(record), 8, 0)]
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    entries = {"$Recycle.Bin": (1, {sid: 0, "S-1-5-~1": 0}),
               f"$Recycle.Bin/{sid}": (2, {"$I8FAFWF.doc": 0, "$I8FAF~1.DOC": 0, "$IT12FO0": 0}),
               "$Recycle.Bin/S-1-5-~1": (2, {}), f"$Recycle.Bin/{sid}/$I8FAFWF.doc": (3, {}),
               f"$Recycle.Bin/{sid}/$I8FAF~1.DOC": (3, {}), f"$Recycle.Bin/{sid}/$IT12FO0": (4, {})}

    def get(path):
        segment, listing = entries[path]
        return types.SimpleNamespace(segment=segment, listdir=lambda: listing, is_dir=lambda: bool(listing),
                                     open=lambda: __import__("io").BytesIO(record))
    shadow = types.SimpleNamespace(fs=types.SimpleNamespace(mft=types.SimpleNamespace(get=get)))
    monkeypatch.setattr(disk_mod, "shadow_copies", lambda fh: [(1, 0, None)])
    monkeypatch.setattr(disk_mod, "get_volume", lambda disk, label, keys: shadow)
    session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=None, keys={},
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="1", fh=None))
    return session, sid


def test_records_only_in_a_shadow_copy_are_listed_once(tmp_path, monkeypatch):
    """The cdexp MCP server's round 16: the Data Leakage PC's $IT12FO0 was only in 1@vss1. Each folder and file is
    read once (not again under its 8.3 name), and a record the volume has is not repeated."""
    session, sid = _shadow_session(tmp_path, monkeypatch)
    found = list(ops.run_recycle_bin(session, types.SimpleNamespace(), lambda m: None).rows)
    assert [r["record_file"] for r in found] == [f"/$Recycle.Bin/{sid}/$I8FAFWF.doc",
                                                 f"1@vss1:/$Recycle.Bin/{sid}/$IT12FO0"]
    assert found[1]["note"].startswith("the record is only in shadow copy 1@vss1")


def test_shadow_records_are_read_within_a_budget(tmp_path, monkeypatch):
    """Security review: every shadow-only record file was read into memory before any was parsed; they are now read
    as their rows are made, 256 MiB in all."""
    session, _ = _shadow_session(tmp_path, monkeypatch)
    monkeypatch.setattr(ops, "MAX_SHADOW_RECORD_BYTES", 0)
    result = ops.run_recycle_bin(session, types.SimpleNamespace(), lambda m: None)
    found = list(result.rows)
    assert len(found) == 1 and "@vss" not in found[0]["record_file"]
    assert any("past 0 MiB" in n for n in result.notes)


def test_when_an_item_left_the_bin_comes_from_the_change_journal(tmp_path, monkeypatch):
    """The cdexp MCP server's eval runs of 2026-11-04: the purge time, where it can be recovered. No record file keeps
    it; the change journal does, while it still holds the record: the $R contents' FILE_DELETE (purged), or their
    rename out of the bin (restored: then the item is not purged, which the missing $R alone had said)."""
    from cdexp import journal

    sid = "S-1-5-21-1-2-3-1001"
    contents = {f"/$Recycle.Bin/{sid}/$IV6VA23.txt": (BIN / "win11-$IV6VA23.txt").read_bytes(),
                f"/$Recycle.Bin/{sid}/$IX9NQ4I": (BIN / "win11-$IX9NQ4I").read_bytes(),
                f"/$Recycle.Bin/{sid}/$I92XQ2L.txt": (BIN / "win11-$I92XQ2L.txt").read_bytes(),
                "/RECYCLER/S-1/INFO2": (BIN / "hacking-case-INFO2").read_bytes()}
    rows = [("/", None, "", "dir", 0, 5, 0), ("/$Recycle.Bin", "/", "$Recycle.Bin", "dir", 0, 70, 0),
            (f"/$Recycle.Bin/{sid}", "/$Recycle.Bin", sid, "dir", 0, 71, 0), ("/Users", "/", "Users", "dir", 0, 80, 0),
            ("/RECYCLER", "/", "RECYCLER", "dir", 0, 72, 0), ("/RECYCLER/S-1", "/RECYCLER", "S-1", "dir", 0, 73, 0)]
    for path, data in contents.items():
        parent, name = path.rsplit("/", 1)
        rows.append((path, parent, name, "file", len(data), 100 + len(rows), 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    T = 1_793_000_000 * NS

    def record(usn, reason, ref, parent, name):
        return journal.Record(usn, T + usn * NS, reason, (ref, 1), (parent, 1), name, 0, 0, 0, 2)
    records = [record(1, 0x200, 500, 71, "$RV6VA23.txt"),                  # purged
               record(2, 0x1000, 501, 71, "$RX9NQ4I"), record(3, 0x2000, 501, 80, "Old project"),   # restored
               record(4, 0x200, 502, 99, "$R92XQ2L.txt"),                  # another folder's: not this item's
               record(5, 0x200, 503, 73, "Dc2.exe")]                       # INFO2's: its own purged flag stays
    reads = []
    monkeypatch.setattr(journal, "read", lambda volume, disk, log, counts: reads.append(1) or iter(records))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    result = ops.run_recycle_bin(session, types.SimpleNamespace(), lambda m: None)
    found = {r["original_path"]: r for r in result.rows}
    purged, restored, other = found[r"E:\report.txt"], found[r"E:\Old project"], found[next(
        p for p in found if p.endswith("résumé final.txt"))]
    assert purged["purged"] is True and purged["removed"] == _iso(T + NS)
    assert purged["removed_how"].startswith("purged: the change journal's FILE_DELETE of $RV6VA23.txt (USN 1)")
    assert "purged inferred" not in (purged["note"] or "")
    assert restored["purged"] is False and restored["removed"] == _iso(T + 2 * NS)
    assert restored["removed_how"].startswith("renamed out of the bin to /Users/Old project")
    assert other["removed"] is None and other["purged"] is True and "purged inferred" in other["note"]
    dc2 = next(r for r in found.values() if r["record"] == 2)
    assert dc2["removed_how"].startswith("purged: the change journal's FILE_DELETE of Dc2.exe") and dc2["purged"] is False
    assert reads == [1]                                                     # the journal is read once
    # The limitations register (cap-bin-names): names past the cap are not followed, and a note says so
    monkeypatch.setattr(ops, "MAX_BIN_NAMES", 1)
    capped = ops.run_recycle_bin(session, types.SimpleNamespace(), lambda m: None)
    list(capped.rows)
    assert any(n.startswith("more than 1 Recycle Bin names in the change journal") for n in capped.notes)
    monkeypatch.setattr(ops, "MAX_BIN_NAMES", 1_000_000)
    monkeypatch.setattr(journal, "read", lambda *a: (_ for _ in ()).throw(KeyError("$Extend/$UsnJrnl")))
    result = ops.run_recycle_bin(session, types.SimpleNamespace(), lambda m: None)
    assert all(r["removed"] is None for r in result.rows) and result.summary["unreadable"] == 0
    assert any(n.startswith("the change journal could not be read") for n in result.notes)


def test_loose_records_named_by_path(tmp_path, monkeypatch):
    """The cdexp MCP server's round 12: $I files outside a Recycle Bin folder (copied out, or carved and saved) were
    never read. Named, they are: by name, and a renamed one by its content ($I, then INFO2)."""
    i_file = (BIN / "usb-0716-$I8FAFWF.doc").read_bytes()
    info2 = (BIN / "hacking-case-INFO2").read_bytes()
    contents = {"/Users/a/Desktop/saved/$I8FAFWF.doc": i_file, "/Users/a/Desktop/saved/$R8FAFWF.doc": b"x",
                "/carved/f001.bin": i_file, "/carved/f002.bin": info2, "/carved/f003.bin": b"junk" * 10,
                "/$Recycle.Bin/S-1/$IABC.txt": i_file}
    rows = [("/", None, "", "dir", 0, 5, 0)]
    for folder in ("/Users", "/Users/a", "/Users/a/Desktop", "/Users/a/Desktop/saved", "/carved", "/$Recycle.Bin",
                   "/$Recycle.Bin/S-1"):
        parent, name = folder.rsplit("/", 1)
        rows.append((folder, parent or "/", name, "dir", 0, 10 + len(rows), 0))
    for path, data in contents.items():
        parent, name = path.rsplit("/", 1)
        rows.append((path, parent, name, "file", len(data), 10 + len(rows), 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="fat", label="0"))

    def run(*paths):
        result = ops.run_recycle_bin(session, types.SimpleNamespace(path=list(paths) or None), lambda m: None)
        return list(result.rows), result

    # by default only the bin's own records
    found, _ = run()
    assert [r["record_file"] for r in found] == ["/$Recycle.Bin/S-1/$IABC.txt"] and found[0]["user"] == "S-1"
    # a folder: its $I files (by name); the $R beside the loose one is found
    found, _ = run("/Users/a/Desktop")
    assert len(found) == 1 and found[0]["original_path"] == r"F:\NGDCblank.doc" and found[0]["user"] is None
    assert found[0]["contents"] == "/Users/a/Desktop/saved/$R8FAFWF.doc" and found[0]["contents_kind"] == "file"
    assert "not in a Recycle Bin folder" in found[0]["note"]
    # files named directly: renamed ones read by their content; one that is neither is said so
    found, result = run("/carved/f001.bin", "/carved/f002.bin", "/carved/f003.bin", "/nowhere")
    assert {r["format"] for r in found} == {"$I v1", "INFO2 v5"}
    assert next(r for r in found if r["format"] == "$I v1")["contents"] is None    # no $R name to look for
    assert any("f003.bin: neither a $I file" in n for n in result.notes)
    assert any(n == "not found: /nowhere" for n in result.notes)


def test_contents_info_types_and_hashes_contents_on_the_volume_and_in_a_shadow_copy(tmp_path, monkeypatch):
    """The MCP server's round r1110, carried over: the Data Leakage PC's items only in 1@vss1 were named, and their
    types and hashes taken by hand. --contents-info reads each item's contents, on the volume or else in the first
    shadow copy that has them: its type, whether the original name's extension fits, and SHA-256."""
    import hashlib
    import io

    from cdexp import disk as disk_mod

    session, sid = _shadow_session(tmp_path, monkeypatch)
    jpeg = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + bytes(200)
    shadow = disk_mod.get_volume(None, "1@vss1", {})
    plain = shadow.fs.mft.get

    def get(path):
        if path == f"$Recycle.Bin/{sid}/$RT12FO0":
            return types.SimpleNamespace(is_dir=lambda: False, open=lambda: io.BytesIO(jpeg))
        return plain(path)
    shadow.fs.mft.get = get
    plain_opts = types.SimpleNamespace()
    assert all(r["contents_sha256"] is None for r in ops.run_recycle_bin(session, plain_opts, lambda m: None).rows)
    result = ops.run_recycle_bin(session, types.SimpleNamespace(contents_info=True), lambda m: None)
    rows = {r["record_file"].rsplit("/", 1)[-1]: r for r in result.rows}
    shadowed = rows["$IT12FO0"]
    assert shadowed["contents_read_from"] == "1@vss1" and shadowed["contents_type"].startswith("JPEG")
    assert shadowed["contents_sha256"] == hashlib.sha256(jpeg).hexdigest()
    assert shadowed["contents_type_mismatch"]          # NGDCblank.doc's contents are a JPEG
    assert rows["$I8FAFWF.doc"]["contents_sha256"] is None      # its $R is in neither
    assert result.summary["contents_read"] == 1 and any("1 from a shadow copy" in n for n in result.notes)


def test_contents_info_reads_live_contents_from_the_volume(tmp_path, monkeypatch):
    import hashlib
    import io

    sid = "S-1-5-21-1-2-3-1001"
    info2 = (BIN / "hacking-case-INFO2").read_bytes()
    exe = b"MZ" + bytes(300)
    rows = [("/", None, "", "dir", 0, 5, 0), (f"/RECYCLER/{sid}/INFO2", f"/RECYCLER/{sid}", "INFO2", "file",
                                              len(info2), 10, 0),
            (f"/RECYCLER/{sid}/Dc1.exe", f"/RECYCLER/{sid}", "Dc1.exe", "file", len(exe), 90, 0)]
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([info2]))
    monkeypatch.setattr(files, "open_entry", lambda volume, row, *a, **k: (io.BytesIO(exe), [], 1))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0@vss1"))
    found = list(ops.run_recycle_bin(session, types.SimpleNamespace(contents_info=True), lambda m: None).rows)
    first = next(r for r in found if r["record"] == 1)
    assert first["contents_read_from"] == "the volume" and first["contents_sha256"] == hashlib.sha256(exe).hexdigest()
    assert first["contents_type"] and first["contents_type_mismatch"] is None       # an .exe that is one


def test_contents_info_says_how_far_it_is_in_a_large_item(tmp_path, monkeypatch):
    """A large item is hashed whole (a part's hash is not the file's), and the job says how far it is."""
    import hashlib

    sid = "S-1-5-21-1-2-3-1001"
    info2 = (BIN / "hacking-case-INFO2").read_bytes()
    size = 600 << 20

    class Zeros:                    # 600 MiB of zeros, never held at once
        def __init__(self):
            self.at = 0

        def seek(self, offset, whence=0):
            self.at = offset if whence == 0 else size
            return self.at

        def read(self, length=-1):
            length = size - self.at if length < 0 else min(length, size - self.at)
            self.at += length
            return bytes(length)

    rows = [("/", None, "", "dir", 0, 5, 0), (f"/RECYCLER/{sid}/INFO2", f"/RECYCLER/{sid}", "INFO2", "file",
                                              len(info2), 10, 0),
            (f"/RECYCLER/{sid}/Dc1.exe", f"/RECYCLER/{sid}", "Dc1.exe", "file", size, 90, 0)]
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([info2]))
    monkeypatch.setattr(files, "open_entry", lambda volume, row, *a, **k: (Zeros(), [], 1))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    said = []
    found = list(ops.run_recycle_bin(session, types.SimpleNamespace(contents_info=True), said.append).rows)
    first = next(r for r in found if r["record"] == 1)
    digest = hashlib.sha256()
    for _ in range(size >> 22):
        digest.update(bytes(4 << 20))
    assert first["contents_sha256"] == digest.hexdigest()               # the whole of it
    progress = [m for m in said if m.startswith("read ") and " bytes of " in m]
    assert [m.rsplit(" bytes of ", 1)[0] for m in progress] == [f"read {n << 20} of {size}" for n in (256, 512)]


def test_a_recycled_file_with_a_name_outside_the_bin_says_so(tmp_path, monkeypatch):
    """The MCP server's eval round r1205, item 11 (the Data Leakage PC): recycle-bin said "file (deleted)" for files
    the journal showed also stood as hard links in Desktop/temp while they lay in the bin. The row now names the
    other names (other_names, and a note), from the same journal pass; a restore's move out of the bin is not one."""
    from cdexp import journal

    sid = "S-1-5-21-1-2-3-1001"
    contents = {f"/$Recycle.Bin/{sid}/$IV6VA23.txt": (BIN / "win11-$IV6VA23.txt").read_bytes(),
                f"/$Recycle.Bin/{sid}/$IX9NQ4I": (BIN / "win11-$IX9NQ4I").read_bytes()}
    rows = [("/", None, "", "dir", 0, 5, 0), ("/$Recycle.Bin", "/", "$Recycle.Bin", "dir", 0, 70, 0),
            (f"/$Recycle.Bin/{sid}", "/$Recycle.Bin", sid, "dir", 0, 71, 0), ("/Users", "/", "Users", "dir", 0, 80, 0)]
    for path, data in contents.items():
        parent, name = path.rsplit("/", 1)
        rows.append((path, parent, name, "file", len(data), 100 + len(rows), 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    T = 1_793_000_000 * NS

    def record(usn, reason, ref, parent, name):
        return journal.Record(usn, T + usn * NS, reason, (ref, 1), (parent, 1), name, 0, 0, 0, 2)
    records = [record(1, 0x2000, 500, 71, "$RV6VA23.txt"),                 # recycled
               record(2, 0x10000, 500, 80, "report.txt"),                  # its hard link outside the bin
               record(3, 0x2000, 500, 80, "x7Qz!wiped"),                    # that name renamed by a wiper
               record(3, 0x2000, 500, 80, "$Rlooks-binned.txt"),            # a bin-like name outside it: still one
               record(4, 0x200, 500, 71, "$RV6VA23.txt"),                  # then the bin emptied
               record(5, 0x200, 500, 80, "after.txt"),                     # after it left the bin: not counted
               record(6, 0x1000, 501, 71, "$RX9NQ4I"), record(7, 0x2000, 501, 80, "Old project")]   # restored
    monkeypatch.setattr(journal, "read", lambda volume, disk, log, counts: iter(records))
    header = types.SimpleNamespace(header=types.SimpleNamespace(SequenceNumber=1, Flags=1))   # each folder live, seq 1
    mft = types.SimpleNamespace(get=lambda segment: header)
    session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0",
                                                                 fs=types.SimpleNamespace(mft=mft)))
    result = ops.run_recycle_bin(session, types.SimpleNamespace(), lambda m: None)
    found = {r["original_path"]: r for r in result.rows}
    purged, restored = found[r"E:\report.txt"], found[r"E:\Old project"]
    assert [o["path"] for o in purged["other_names"]] == ["/Users/report.txt", "/Users/x7Qz!wiped",
                                                          "/Users/$Rlooks-binned.txt"]
    assert purged["other_names"][1]["last_seen"] == _iso(T + 3 * NS)
    assert "had 3 other names outside the bin while it lay there (a hard link): " in purged["note"]
    assert "/Users/report.txt, last seen" in purged["note"] and "the newest" not in purged["note"]
    # past OTHER_NAMES_SAID: a count and the newest, every one in other_names (the MCP server's round r1221)
    monkeypatch.setattr(ops, "OTHER_NAMES_SAID", 2)
    cut = {r["original_path"]: r for r in ops.run_recycle_bin(session, types.SimpleNamespace(),
                                                               lambda m: None).rows}[r"E:\report.txt"]
    assert "(the newest 2; every one in other_names)" in cut["note"] and "/Users/report.txt" not in cut["note"]
    assert len(cut["other_names"]) == 3
    assert restored["other_names"] is None and "outside the bin" not in (restored["note"] or "")
    assert "other_names" in ops.RECYCLE_COLUMNS
    assert "Burn folder" not in purged["note"]
    # binned from a Burn folder: why it had another name is said, as an inference (the MCP server's round r1219: the
    # Data Leakage PC's Burn\Burn pictures as hard links of Desktop\temp files, not explained)
    from cdexp import recyclebin

    parse_i = recyclebin.parse_i

    def from_burn(data):
        item = parse_i(data)
        if item.original_path == r"E:\report.txt":
            item.original_path = r"C:\Users\a\AppData\Local\Microsoft\Windows\Burn\Burn\report.txt"
        return item
    monkeypatch.setattr(recyclebin, "parse_i", from_burn)
    burned = next(r for r in ops.run_recycle_bin(session, types.SimpleNamespace(), lambda m: None).rows
                  if r["original_path"].endswith(r"Burn\Burn\report.txt"))
    assert burned["note"].endswith("it was binned from a Burn folder, where Windows stages a file added to a disc from "
                                   "the same volume as a hard link of it rather than a copy, so the other name is "
                                   "likely the file that was added (an inference)")


def test_a_bin_with_no_sid_folder_says_where_the_account_may_be(tmp_path, monkeypatch):
    """The MCP server's round r1218 (the USB case): user and SID were null with only "none on removable drives" to say
    why. A record in the Recycle Bin folder itself, with no SID folder, says that no account is recorded on the volume
    and where it may be; one in a SID folder does not."""
    i_file = (BIN / "usb-0716-$I8FAFWF.doc").read_bytes()
    contents = {"/$RECYCLE.BIN/$I8FAFWF.doc": i_file, "/$Recycle.Bin/S-1/$IABC.txt": i_file}
    rows = [("/", None, "", "dir", 0, 5, 0)]
    for folder in ("/$RECYCLE.BIN", "/$Recycle.Bin", "/$Recycle.Bin/S-1"):
        parent, name = folder.rsplit("/", 1)
        rows.append((folder, parent or "/", name, "dir", 0, 10 + len(rows), 0))
    for path, data in contents.items():
        parent, name = path.rsplit("/", 1)
        rows.append((path, parent, name, "file", len(data), 10 + len(rows), 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="exfat", label="0"))
    result = ops.run_recycle_bin(session, types.SimpleNamespace(path=None), lambda m: None)
    found = {r["record_file"]: r for r in result.rows}
    flat = found["/$RECYCLE.BIN/$I8FAFWF.doc"]
    assert flat["user"] is None and flat["note"].startswith("no SID folder")
    assert "not recorded on this volume" in flat["note"] and "drive letter" in flat["note"]
    sid = found["/$Recycle.Bin/S-1/$IABC.txt"]
    assert sid["user"] == "S-1" and "no SID folder" not in (sid["note"] or "")
