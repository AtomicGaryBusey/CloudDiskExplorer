"""macOS recent items (cdexp/recent.py, cdexp/bookmark.py; `cdexp recent`). The bookmarks are three of the
cdexp-macOS VM's (macOS 27.0.1): a Finder recent folder, a recent app and the sidebar's AirDrop. All 34 of the VM's
bookmarks were read the same as Foundation's NSURL resourceValuesForKeys:fromBookmarkData: read them (path, creation
date, volume name, UUID, path, size and creation date; tools/oracles/bookmark-values.swift)."""

import base64
import plistlib
import types

import pytest
from workcount import at_most

from cdexp import bookmark, files, ops, recent

from test_execution import _index
from test_persistence import _archive

SHARED = base64.b64decode(
    "Ym9va0ACAAAAAAUQQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEQBAAAEAAAAAwMA"
    "AAACACAFAAAAAQEAAFVzZXJzAAAABgAAAAEBAABTaGFyZWQAAAgAAAABBgAAEAAAACAAAAAIAAAABAMAAIEOAAAAAAAACAAAAAQD"
    "AACCDgAAAAAAAAgAAAABBgAAQAAAAFAAAAAIAAAAAAQAAEHIMoWG3PIKGAAAAAECAAACAAAAAAAAAA8AAAAAAAAAAAAAAAAAAAAA"
    "AAAAAQUAAAgAAAABCQAAZmlsZTovLy8MAAAAAQEAAE1hY2ludG9zaCBIRAgAAAAEAwAAAADAoB4AAAAIAAAAAAQAAEHIMoI2gAAA"
    "JAAAAAEBAAAyNTFENUVCNy0wNUU4LTQyNTctOEQ2RC0yRTA2MjYwMjczREYYAAAAAQIAAIEAAAABAAAA7xMAAAEAAAAAAAAAAAAA"
    "AAEAAAABAQAALwAAALQAAAD+////AQAAAAAAAAAOAAAABBAAADAAAAAAAAAABRAAAGAAAAAAAAAAEBAAAIAAAAAAAAAAQBAAAHAA"
    "AAAAAAAAAiAAADgBAAAAAAAABSAAAKgAAAAAAAAAECAAALgAAAAAAAAAESAAAOwAAAAAAAAAEiAAAMwAAAAAAAAAEyAAANwAAAAA"
    "AAAAICAAABgBAAAAAAAAMCAAAKAAAAAAAAAAAdAAAKAAAAAAAAAAENAAAAQAAAAAAAAA"
)
CALCULATOR = base64.b64decode(
    "Ym9vazQCAAAAAAUQQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADgBAAAEAAAAAwMA"
    "AAAAACAGAAAAAQEAAFN5c3RlbQAADAAAAAEBAABBcHBsaWNhdGlvbnMOAAAAAQEAAENhbGN1bGF0b3IuYXBwAAAMAAAAAQYAABAA"
    "AAAgAAAANAAAAAgAAAAABAAAQcgygjaAAAAYAAAAAQIAABICAAAAAAAAHwIAAAAAAAAaAgAAAAAAAAgAAAABCQAAZmlsZTovLy8M"
    "AAAAAQEAAE1hY2ludG9zaCBIRAgAAAAEAwAAAADAoB4AAAAkAAAAAQEAADI1MUQ1RUI3LTA1RTgtNDI1Ny04RDZELTJFMDYyNjAy"
    "NzNERhgAAAABAgAAgQAAAAEAAADvEwAAAQAAAAAAAAAAAAAAAQAAAAEBAAAvAAAAAAAAAAEFAAAKAAAAAQEAAENhbGN1bGF0b3IA"
    "ALQAAAD+////AQAAAAAAAAAOAAAABBAAAEwAAAAAAAAAEBAAAHAAAAAAAAAAQBAAAGAAAAAAAAAAAiAAABABAAAAAAAABSAAAJAA"
    "AAAAAAAAECAAAKAAAAAAAAAAESAAAMQAAAAAAAAAEiAAALQAAAAAAAAAEyAAAGAAAAAAAAAAICAAAPAAAAAAAAAAMCAAABwBAAAA"
    "AAAAENAAAAQAAAAAAAAAF/AAACQBAAAAAAAADwAPABwBAAAAAAAA"
)
AIRDROP = base64.b64decode(
    "Ym9va5wAAAAAAAUQQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADAAAAAEAAAAAwMA"
    "AAAAACAXAAAAAQEAAG53bm9kZTovL2RvbWFpbi1BaXJEcm9wACQAAAD+////AQAAAAAAAAACAAAAAxAAABAAAAAAAAAAENAAAAQA"
    "AAAAAAAA"
)


def test_bookmarks_as_foundation_reads_them():
    shared = bookmark.parse(SHARED)
    assert bookmark.path(shared) == "/Users/Shared" and shared["file_ids"][-1] == 3714
    assert shared["created"] == 1790235533726136000                # Foundation: 2026-09-24T07:38:53.726Z
    assert (shared["volume_name"], shared["volume_uuid"], shared["volume_path"]) == \
        ("Macintosh HD", "251D5EB7-05E8-4257-8D6D-2E06260273DF", "/")
    assert shared["volume_size"] == 131545956352
    assert bookmark.path(bookmark.parse(CALCULATOR)) == "/System/Applications/Calculator.app"
    airdrop = bookmark.parse(AIRDROP)
    assert bookmark.path(airdrop) is None and airdrop["url"] == "nwnode://domain-AirDrop"
    with pytest.raises(ValueError, match="not bookmark data"):
        bookmark.parse(b"alis" + bytes(40))


def test_damaged_bookmarks_do_not_raise_past_their_items():
    for cut in (20, 64, 100, 300, len(SHARED) - 1):
        try:
            bookmark.parse(SHARED[:cut])                              # what is left, or ValueError: nothing else
        except ValueError as exc:
            assert "header" in str(exc)
    loop = bytearray(SHARED)
    header = int.from_bytes(loop[12:16], "little")
    first = int.from_bytes(loop[header:header + 4], "little")       # the first table's offset
    assert loop[header + first + 4:header + first + 8] == b"\xfe\xff\xff\xff"
    loop[header + first + 12:header + first + 16] = first.to_bytes(4, "little")    # its next table: itself
    assert bookmark.path(bookmark.parse(bytes(loop))) == "/Users/Shared"


def _crafted(items: list[bytes], toc_key: int) -> bytes:
    """Bookmark data of these items (each its type and body), one table of contents naming the last as toc_key."""
    data, offsets = bytearray(b"\0\0\0\0"), []
    for kind, body in items:
        offsets.append(len(data))
        data += len(body).to_bytes(4, "little") + kind.to_bytes(4, "little") + body
    toc = len(data)
    data += (20 + 12).to_bytes(4, "little") + b"\xfe\xff\xff\xff" + bytes(8) + (1).to_bytes(4, "little")
    data += toc_key.to_bytes(4, "little") + offsets[-1].to_bytes(4, "little") + bytes(4)
    data[0:4] = toc.to_bytes(4, "little")
    return b"book" + (48 + len(data)).to_bytes(4, "little") + bytes(4) + (48).to_bytes(4, "little") + bytes(32) + data


def test_crafted_references_cannot_multiply_work():

    # Each array lists the one before it 64 times, 16 deep: 64**16 reads if each reference were read anew.
    items, prev = [(0x0101, b"x")], 4
    for _ in range(16):
        items.append((0x0601, prev.to_bytes(4, "little") * 64))
        prev = 4 + sum(8 + len(b) for _, b in items[:-1])
    with at_most(20_000, bookmark):          # a count, not a time: each reference read anew is 64 ** 16 reads
        found = bookmark.parse(_crafted(items, 0x1004))
    assert isinstance(found["path"], list)
    # The same nesting as a dictionary's key: not written out as text.
    key = 4 + sum(8 + len(b) for _, b in items[:-1])
    nested = items + [(0x0701, key.to_bytes(4, "little") + (4).to_bytes(4, "little"))]
    with at_most(20_000, bookmark):
        assert bookmark.parse(_crafted(nested, 0x1004))["path"] == {"<list>": "x"}
    # An array that lists itself, and relative URLs doubling 16 times: no loop, no 2**16-fold string.
    assert bookmark.parse(_crafted([(0x0601, (4).to_bytes(4, "little"))], 0x1004))["path"] == [None]
    items, prev = [(0x0101, b"y" * 1000)], 4
    for _ in range(16):
        items.append((0x0902, prev.to_bytes(4, "little") * 2))
        prev = 4 + sum(8 + len(b) for _, b in items[:-1])
    assert len(bookmark.parse(_crafted(items, 0x1003))["url"] or "") <= bookmark.MAX_URL      # not 1000 * 2**16


def _list(items, props=None) -> bytes:
    return _archive(("SFLListItems", {"items": [("SFLListItem", it) for it in items],
                                      "properties": props or {}}))


def test_the_recent_command(tmp_path, monkeypatch):
    home = "/Users/anone.moose/" + recent.FOLDER
    apps = _list([{"Bookmark": CALCULATOR, "Name": "Calculator", "uuid": "257BFE09-417B-420F-B557-4D118BAACC43",
                   "visibility": 0, "CustomItemProperties": {}},
                  {"Bookmark": b"junk", "Name": "Broken", "visibility": 0, "CustomItemProperties": {}}])
    sidebar = _list([{"Bookmark": AIRDROP, "Name": None, "visibility": 0, "CustomItemProperties": {}}])
    finder = plistlib.dumps({"FXRecentFolders": [{"name": "Shared", "file-bookmark": SHARED}],
                             "GoToField": "~/Library", "GoToFieldHistory": ["~/Library", "/tmp"]})
    contents = {home + "/com.apple.LSSharedFileList.RecentApplications.sfl4": apps,
                home + "/com.apple.LSSharedFileList.FavoriteVolumes.sfl4": sidebar,
                home + "/com.apple.LSSharedFileList.ApplicationRecentDocuments/com.apple.textedit.sfl4": _list([]),
                "/Users/anone.moose/" + recent.FINDER: finder}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=_index(tmp_path, contents), case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="apfs", label="1:apfs4"))
    result = ops.run_recent(session, types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)
    by = {(r["list"], r["position"]): r for r in rows}
    calc = by[("RecentApplications", 0)]
    assert (calc["user"], calc["name"], calc["target"], calc["volume_name"]) == \
        ("anone.moose", "Calculator", "/System/Applications/Calculator.app", "Macintosh HD")
    assert by[("RecentApplications", 1)]["note"].startswith("bookmark not read")
    assert by[("FavoriteVolumes", 0)]["url"] == "nwnode://domain-AirDrop"
    folder = by[("Finder: Recent Folders", 0)]
    assert (folder["target"], folder["file_id"], folder["target_created"]) == \
        ("/Users/Shared", 3714, "2026-09-24T07:38:53.7261360Z")
    assert [by[("Finder: Go to Folder", n)]["name"] for n in (0, 1)] == ["~/Library", "/tmp"]
    assert result.summary == {"lists": 4, "items": 6}
    assert recent.list_name("com.apple.LSSharedFileList.ApplicationRecentDocuments/com.apple.textedit.sfl4") == \
        "ApplicationRecentDocuments: com.apple.textedit"


def test_cli_and_gui_registration():
    from cdexp import cli
    from cdexp.gui import analysis, server

    assert cli.build_parser().parse_args(["recent", "d"]).func is cli.cmd_recent
    assert analysis.KINDS["recent"][0] is None and "recent" in server.FEATURES


def test_a_nameless_list_and_a_lookalike_user_name(tmp_path, monkeypatch):
    """The engineering review's D-424 (2026-12-15): a list file named only its extension (.sfl4) had the name "",
    and `name or item["list"]` raised KeyError outside the per-file guard, ending the run; and the subfolder query
    used LIKE, where a user's "_" matches any character, so a_b was given a1b's lists as well."""
    item = [{"Bookmark": CALCULATOR, "Name": "Calculator", "visibility": 0, "CustomItemProperties": {}}]
    contents = {"/Users/a_b/" + recent.FOLDER + "/.sfl4": _list(item),
                "/Users/a1b/" + recent.FOLDER + "/com.apple.LSSharedFileList.ApplicationRecentDocuments/x.sfl4":
                    _list(item)}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=_index(tmp_path, contents), case_insensitive=False, disk=None,
                                    volume=types.SimpleNamespace(fs_type="apfs", label="1:apfs4"))
    rows = list(ops.run_recent(session, types.SimpleNamespace(), lambda m: None).rows)
    assert sorted((r["user"], r["list"]) for r in rows) == [("a1b", "ApplicationRecentDocuments: x"),
                                                             ("a_b", ".sfl4")]
