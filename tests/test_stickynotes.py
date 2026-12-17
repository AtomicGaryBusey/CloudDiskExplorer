"""Sticky Notes (cdexp/stickynotes.py; `cdexp sticky-notes`), on StickyNotes.snt files built here. The real check
was the Data Leakage PC: informant's one note, "Tomorrow... Everything will be OK...", its storage created
2015-03-24 18:31:17 UTC and its ID's own time 18:30:08."""

import struct
import types

import pytest

from cdexp import cfb, files, ops, stickynotes
from cdexp.index import Index

FREE, END = 0xFFFFFFFF, 0xFFFFFFFE
FT = 116444736000000000 + (1427221877 * 1000 + 26) * 10000      # 2015-03-24 18:31:17.026 UTC, as a FILETIME
NOTE_ID = "ccbb72fb-d253-11e4-b"
RTF = rb"{\rtf1\ansi{\fonttbl{\f0 Segoe Print;}}\f0 Tomorrow...\par Everything will be OK...\par}"
GONE = rb"{\rtf1\ansi{\fonttbl{\f0 Segoe Print;}}\f0 meet at the \{usual\} place\par}"


def snt(notes: list[tuple[str, bytes, str]], metafile_ids: list[str], free: bytes = b"") -> bytes:
    """A version 3 compound file of 512-byte sectors, every stream in the mini stream: Version, Metafile (naming
    `metafile_ids` in UTF-16), and a storage per (id, rtf, text) with streams 0, 1 and 3; `free` is written into mini
    sectors no stream holds."""
    ministream, minifat = b"", []

    def mini(data: bytes) -> int:
        nonlocal ministream
        start = len(ministream) // 64
        ministream += data + bytes(-len(data) % 64)
        count = max(1, -(-len(data) // 64))
        minifat.extend([start + i + 1 for i in range(count - 1)] + [END])
        return start

    meta = b"".join(i.encode("utf-16-le") + b"\0\0" for i in metafile_ids)
    entries = [("Version", 2, mini(struct.pack("<I", 2)), 4, 0, None), ("Metafile", 2, mini(meta), len(meta), 0, None)]
    children = []
    for note_id, rtf, text in notes:
        utf16 = text.encode("utf-16-le") + b"\0\0"
        kids = [("0", 2, mini(rtf), len(rtf), 0, None), ("1", 2, mini(bytes(10)), 10, 0, None),
                ("3", 2, mini(utf16), len(utf16), 0, None)]
        children.append(kids)
        entries.append((note_id, 1, 0, 0, FT, kids))
    if free:
        ministream += free + bytes(-len(free) % 64)
        minifat.extend([FREE] * (-(-len(free) // 64)))       # free mini sectors: their bytes stay

    def entry(name, kind, start, size, left=FREE, right=FREE, child=FREE, time=0):
        raw = (name.encode("utf-16-le") + b"\0\0").ljust(64, b"\0")
        raw += struct.pack("<HBB", len(name) * 2 + 2, kind, 1) + struct.pack("<III", left, right, child)
        return raw + bytes(16 + 4) + struct.pack("<QQ", time, time + 320000 if time else 0) + struct.pack("<IQ", start, size)

    # directory: root, then the root's children as a right-linked chain, then each storage's children
    sids, at = {}, 1 + len(entries)
    for kids in children:
        sids[id(kids)] = at
        at += len(kids)
    sectors, fat = [], {}

    def place(data: bytes) -> int:
        data += bytes(-len(data) % 512) or bytes(512 if not data else 0)
        first = len(sectors)
        for i in range(len(data) // 512):
            sectors.append(data[i * 512:(i + 1) * 512])
            fat[first + i] = first + i + 1
        fat[len(sectors) - 1] = END
        return first

    root_start = place(ministream)
    mini_start = place(struct.pack(f"<{len(minifat)}I", *minifat))
    directory = entry("Root Entry", 5, root_start, len(ministream), child=1)
    for i, (name, kind, start, size, time, kids) in enumerate(entries, 1):
        directory += entry(name, kind, start, size, right=i + 1 if i < len(entries) else FREE,
                           child=sids[id(kids)] if kids else FREE, time=time)
    for kids in children:
        first = sids[id(kids)]
        for j, (name, kind, start, size, _time, _) in enumerate(kids):
            directory += entry(name, kind, start, size, right=first + j + 1 if j < len(kids) - 1 else FREE)
    directory += bytes(-len(directory) % 512)
    dir_start = place(directory)
    fat_sector = len(sectors)
    fat[fat_sector] = 0xFFFFFFFD
    sectors.append(b"")
    sectors[fat_sector] = struct.pack("<128I", *[fat.get(i, FREE) for i in range(128)])
    header = cfb.OLE_MAGIC + bytes(16) + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + bytes(6)
    header += struct.pack("<IIIIIIIII", 0, 1, dir_start, 0, 4096, mini_start, 1, END, 0)
    header += struct.pack("<109I", fat_sector, *[FREE] * 108)
    return header + b"".join(sectors)


def test_a_note_its_times_and_a_deleted_notes_traces():
    data = snt([(NOTE_ID, RTF, "Tomorrow...\r\n\r\nEverything will be OK...\r\n")],
               [NOTE_ID, "0d6f2a10-d254-11e4-a"], free=GONE)
    notes = []
    rows = list(stickynotes.read_snt(data, notes))
    live, meta, carved = rows
    assert (live["source"], live["note_id"], live["text"]) == ("storage", NOTE_ID,
                                                               "Tomorrow...\n\nEverything will be OK...")
    assert live["created"] == (FT - 116444736000000000) * 100 and live["modified"] > live["created"]
    assert stickynotes.id_time(NOTE_ID) // 10**9 == 1427221808            # 2015-03-24 18:30:08 UTC
    assert (meta["source"], meta["note_id"]) == ("Metafile", "0d6f2a10-d254-11e4-a") and "deleted" in meta["note"]
    assert carved["source"] == "free space" and carved["text"] == "meet at the {usual} place"
    assert notes == []


def test_the_live_notes_rtf_is_not_carved_again():
    rows = list(stickynotes.read_snt(snt([(NOTE_ID, RTF, "x")], [NOTE_ID]), []))
    assert [r["source"] for r in rows] == ["storage"]


def test_a_note_without_its_text_stream_falls_back_to_the_rtf():
    data = snt([(NOTE_ID, RTF, "")], [NOTE_ID])
    (row,) = stickynotes.read_snt(data, [])
    assert row["text"] == "Tomorrow...\nEverything will be OK..."


def test_id_time_only_for_version_1():
    assert stickynotes.id_time("ccbb72fb-d253-41e4-b") is None and stickynotes.id_time("not an id") is None


@pytest.mark.parametrize("seed", range(40))
def test_damaged_files_raise_only_value_error(seed):
    import random

    rnd = random.Random(seed)
    data = bytearray(snt([(NOTE_ID, RTF, "x")], [NOTE_ID], free=GONE))
    for _ in range(rnd.randrange(1, 30)):
        data[rnd.randrange(len(data))] = rnd.randrange(256)
    try:
        list(stickynotes.read_snt(bytes(data), []))
    except ValueError:
        pass


def test_the_command_reads_every_users_file(tmp_path, monkeypatch):
    data = snt([(NOTE_ID, RTF, "Tomorrow...")], [NOTE_ID])
    folder = "/Users/informant/AppData/Roaming/Microsoft/Sticky Notes"
    rows = [("/", None, "", "dir", 0, 5, 0), ("/Users", "/", "Users", "dir", 0, 6, 0),
            ("/Users/informant", "/Users", "informant", "dir", 0, 7, 0),
            (folder, "/Users/informant", "Sticky Notes", "dir", 0, 8, 0),
            (folder + "/StickyNotes.snt", folder, "StickyNotes.snt", "file", len(data), 9, 0)]
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([data]))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    result = ops.run_sticky_notes(session, types.SimpleNamespace(path=None), lambda m: None)
    (row,) = list(result.rows)
    assert (row["user"], row["text"], row["file_deleted"]) == ("informant", "Tomorrow...", False)
    assert row["created"] == "2015-03-24T18:31:17.0260000Z" and row["id_time"].startswith("2015-03-24T18:30:08")


def test_the_api_and_cli_take_it():
    from cdexp import cli
    from cdexp.gui import analysis, server

    assert analysis.Analyses._options("sticky-notes", {"path": "/x/StickyNotes.snt"}).path == ["/x/StickyNotes.snt"]
    assert "sticky-notes" in server.FEATURES
    assert cli.build_parser().parse_args(["sticky-notes", "d"]).func is cli.cmd_sticky_notes


def test_carving_scans_each_byte_once(monkeypatch):
    """The commit security review of 23b0a1d: free space full of "{\\rtf" made every start rescan up to 1 MiB."""
    scanned = []
    real = stickynotes._rtf_end
    monkeypatch.setattr(stickynotes, "_rtf_end", lambda buf, at: scanned.append(real(buf, at) - at) or real(buf, at))
    free = rb"{\rtf" * 2000                       # never closed: each scan runs to the buffer's end
    rows = list(stickynotes.read_snt(snt([(NOTE_ID, RTF, "x")], [NOTE_ID], free=free), []))
    assert sum(scanned) <= 2 * len(free) and [r["source"] for r in rows].count("free space") == 1
    assert "offset 384 of the mini stream" in rows[-1]["note"]  # after Version, Metafile, 0 (two), 1 and 3: 6 mini sectors


def test_storages_sharing_a_tree_are_walked_once(monkeypatch):
    """The commit security review of 23b0a1d: storages whose child is one shared tree made each walk repeat it."""
    data = bytearray(snt([(f"{i:08x}-d253-11e4-b", RTF, "x") for i in range(40)], []))
    compound = cfb.Compound(bytes(data))
    first = compound.children(compound.root)
    shared = next(i for i in first if i.kind == 1).child
    dir_at = 512 + struct.unpack_from("<I", data, 48)[0] * 512
    for item in first:                             # every storage's child: the first storage's tree
        if item.kind == 1:
            struct.pack_into("<I", data, dir_at + 128 * item.sid + 76, shared)
    compound = cfb.Compound(bytes(data))
    reads = []
    real = compound.entry
    monkeypatch.setattr(compound, "entry", lambda sid: reads.append(sid) or real(sid))
    for _ in range(3):
        for item in compound.children(compound.root):
            compound.children(item)
    compound.live()
    assert len(reads) == len(set(reads)) <= compound.entries


def test_a_deleted_note_sharing_a_long_header_with_a_live_one_is_still_carved():
    """The engineering review's D-410 (2026-12-15): a free-space RTF was skipped when its first 256 bytes matched a
    live note's, so a deleted note whose header (font and colour tables) ran past 256 bytes, the same as a live
    note's, was never shown. The whole body is compared now; a copy of the live note itself is still left out."""
    header = rb"{\rtf1\ansi{\fonttbl{\f0 Segoe Print;}{\f1 Segoe UI;}}{\colortbl;" + rb"\red0\green0\blue0;" * 20 + b"}"
    assert len(header) > 256
    live = header + rb"\f0 still here\par}"
    gone = header + rb"\f0 the deleted note\par}"
    rows = list(stickynotes.read_snt(snt([(NOTE_ID, live, "x")], [NOTE_ID], free=gone), []))
    carved = [r for r in rows if r["source"] == "free space"]
    assert len(carved) == 1 and "the deleted note" in carved[0]["text"], rows
    again = list(stickynotes.read_snt(snt([(NOTE_ID, live, "x")], [NOTE_ID], free=live), []))
    assert [r["source"] for r in again] == ["storage"]                 # the live note's own copy: not again
