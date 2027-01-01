"""macOS Biome (cdexp/biome.py; `cdexp biome`). The payloads are records of a macOS 27.0.1 VM's streams (Apple's own
apps: Finder, Setup Assistant), where the reading was checked: 55 of the 64 focus intervals of _DKEvent.App.InFocus
matched App.InFocus's came/left pairs within a second (the rest loginwindow, outside the user's session, or seconds
apart), every App.WebUsage page load within 0.15 s of a visit in Safari's History.db, every CRC good. The segments are
built here in the layouts biome.py describes; version 1 has no real sample."""

import struct
import types
import zlib

from cdexp import biome, files, ops

from test_execution import _index

IN_FOCUS = bytes.fromhex("1001180121a98542cef443c8413210636f6d2e6170706c652e66696e6465724a0432372e30520431383635580160016800")
DK_IN_FOCUS = bytes.fromhex(
    "0a1c0a0c2f6170702f696e466f637573120c080210de9687bb96c6eeaf5b11000000cff443c84119000000d0f443c84122200a0c080210de9687"
    "bb96c6eeaf5b1a10636f6d2e6170706c652e66696e6465722a2430344533433842302d373641422d343938392d413345392d42343337383844"
    "4643444345")
MENU_ITEM = bytes.fromhex("0a18636f6d2e6170706c652e5365747570417373697374616e741a195369676e20696e204c6174657220696e20536574"
                          "74696e6773")
WRITTEN = 814213532.519704                  # 2026-10-20T18:25:32.519704Z


def segb2(records, size=4096, bad_crc=()) -> bytes:
    """A version 2 segment: (payload, state, written) records, a trailer at the end."""
    body, trailer = bytearray(), []
    for k, (payload, state, written) in enumerate(records):
        crc = zlib.crc32(payload) ^ (1 if k in bad_crc else 0)
        body += struct.pack("<Ii", crc, 2) + payload
        trailer.append(struct.pack("<iid", len(body), state, written))
        body += bytes(-len(body) % 4)
    data = bytearray(size)
    struct.pack_into("<4sid", data, 0, b"SEGB", len(records), WRITTEN)
    data[32:32 + len(body)] = body
    data[size - 16 * len(trailer):] = b"".join(trailer)
    return bytes(data)


def segb1(records) -> bytes:
    body = bytearray()
    for payload, state, written in records:
        body += struct.pack("<iiddIi", len(payload), state, written, written, zlib.crc32(payload), 0) + payload
        body += bytes(-(56 + len(body)) % 8)
    head = bytearray(56)
    struct.pack_into("<I", head, 0, 56 + len(body))
    head[52:56] = b"SEGB"
    return bytes(head + body)


def test_version_2_records_and_their_trailer():
    notes = []
    data = segb2([(IN_FOCUS, 1, WRITTEN), (MENU_ITEM, 3, WRITTEN + 1), (DK_IN_FOCUS, 1, WRITTEN + 2)], bad_crc={2})
    got = list(biome.records(data, notes))
    assert [(k, state, ok) for k, state, _, ok, _ in got] == [(0, "written", True), (1, "deleted", True),
                                                              (2, "written", False)]
    assert got[1][4] == MENU_ITEM and not notes
    # a trailer entry naming the same end again: the same record, as later marked
    again = bytearray(segb2([(IN_FOCUS, 1, WRITTEN)], size=4096))
    struct.pack_into("<i", again, 4, 2)
    struct.pack_into("<iid", again, 4096 - 32, 8 + len(IN_FOCUS), 1, WRITTEN)
    struct.pack_into("<iid", again, 4096 - 16, 8 + len(IN_FOCUS), 3, WRITTEN + 5)
    assert [(s, p) for _, s, _, _, p in biome.records(bytes(again), [])] == [("written", IN_FOCUS), ("deleted", IN_FOCUS)]
    bad = bytearray(data)
    struct.pack_into("<i", bad, 4, 10 ** 6)                       # a trailer larger than the file
    assert list(biome.records(bytes(bad), notes)) == [] and "does not fit" in notes[-1]


def test_version_1_as_described():
    notes = []
    data = segb1([(IN_FOCUS, 1, WRITTEN), (MENU_ITEM, 3, WRITTEN)])
    assert [(s, ok, p) for _, s, _, ok, p in biome.records(data, notes)] == [("written", True, IN_FOCUS),
                                                                             ("deleted", True, MENU_ITEM)]
    cut = bytearray(data)
    struct.pack_into("<i", cut, 56, 10 ** 6)                     # the first record claims more than there is
    assert list(biome.records(bytes(cut), notes)) == [] and "runs past" in notes[-1]
    assert list(biome.records(b"nothing", notes)) == [] and notes[-1] == "not a SEGB segment"


def test_named_streams():
    rows = list(biome.events(segb2([(IN_FOCUS, 1, WRITTEN)]), "App.InFocus", []))
    assert rows[0]["app"] == "com.apple.finder" and rows[0]["event"] == "came into focus"
    assert rows[0]["time"] == 1792520732519704000 and rows[0]["detail"] == "27.0 (1865)"       # microseconds kept
    dk = next(biome.events(segb2([(DK_IN_FOCUS, 1, WRITTEN)]), "_DKEvent.App.InFocus", []))
    assert (dk["app"], dk["time"], dk["end"]) == ("com.apple.finder", 1792520734000000000, 1792520736000000000)
    menu = next(biome.events(segb2([(MENU_ITEM, 1, WRITTEN)]), "App.MenuItem", []))
    assert (menu["app"], menu["detail"], menu["time"]) == ("com.apple.SetupAssistant", "Sign in Later in Settings", None)
    other = next(biome.events(segb2([(MENU_ITEM, 1, WRITTEN)]), "Some.Other", []))
    assert other["app"] is None and other["fields"] == \
        '[[1,"com.apple.SetupAssistant"],[3,"Sign in Later in Settings"]]'
    cleared = next(biome.events(segb2([(bytes(40), 3, WRITTEN)], bad_crc={0}), "App.InFocus", []))
    assert (cleared["state"], cleared["crc_ok"], cleared["detail"]) == ("deleted", False, "(its 40 bytes cleared: zeros)")
    junk = next(biome.events(segb2([(b"\x0f\xff", 1, WRITTEN)]), "App.InFocus", []))
    assert junk["fields"] is None and junk["detail"].startswith("(not a protobuf message")


def test_web_usage_states():
    def record(state):
        return (b"\x11" + struct.pack("<d", WRITTEN) + b"\x18" + bytes([state]) + b"\x22\x14https://example.org/"
                + b"\x32\x10com.apple.Safari")
    names = [next(biome.events(segb2([(record(s), 1, WRITTEN)]), "App.WebUsage", []))["event"] for s in (3, 2, 1, 7)]
    assert names == ["active", "inactive", "left", "state 7"]


def test_decoding_without_a_schema_is_bounded():
    deep = b"\x0a\x00"
    for _ in range(40):                                          # nested messages far past MAX_DEPTH
        deep = b"\x0a" + bytes([len(deep)]) + deep if len(deep) < 127 else deep
    biome.decode(deep)                                           # stops nesting; no recursion error
    for bad in (b"\x08", b"\x09\x00", b"\x0a\x05ab", b"\x0b", b"\x00\x00"):
        try:
            biome.decode(bad)
        except ValueError:
            continue
        raise AssertionError(bad)
    assert biome.cocoa_ns(float("nan")) is None and biome.cocoa_ns(1e12) is None and biome.cocoa_ns(5.0) is not None


def test_where_a_segment_belongs():
    user = "/Users/anone.moose/Library/Biome/streams/restricted/App.InFocus/local/814213532519704"
    assert biome.place(user) == ("App.InFocus", "anone.moose", "restricted", False, None)
    machine = "/private/var/db/biome/streams/restricted/_DKEvent.App.InFocus/local/tombstone/814216448539834"
    assert biome.place(machine) == ("_DKEvent.App.InFocus", "system", "restricted", True, None)
    other = "/Users/x/Library/Biome/streams/restricted/App.InFocus/remote/0A-1B/"
    assert biome.place(other + "814") == ("App.InFocus", "x", "restricted", False, "0A-1B")
    assert biome.place(other + "tombstone/814") == ("App.InFocus", "x", "restricted", True, "0A-1B")
    assert biome.place(other.removesuffix("0A-1B/") + "814") is biome.place(other + "a/b/c") is None
    assert biome.place("/Users/x/Library/Biome/streams/restricted/App.InFocus/lock") is None
    assert biome.place("/Users/x/Documents/notes.txt") is None


def test_the_biome_command(tmp_path, monkeypatch):
    user = "/Users/anone.moose/Library/Biome/streams/restricted/"
    contents = {user + "App.InFocus/local/814213532519704": segb2([(IN_FOCUS, 1, WRITTEN)]),
                user + "App.MenuItem/local/814213481848319": segb2([(MENU_ITEM, 3, WRITTEN)], bad_crc={0}),
                user + "App.InFocus/lock": b"",
                "/private/var/db/biome/streams/restricted/_DKEvent.App.InFocus/local/1": segb2([(DK_IN_FOCUS, 1,
                                                                                               WRITTEN)])}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=_index(tmp_path, contents), case_insensitive=False, disk=None,
                                    volume=types.SimpleNamespace(fs_type="apfs", label="1:apfs4"))
    result = ops.run_biome(session, types.SimpleNamespace(streams=None), lambda m: None)
    rows = list(result.rows)
    assert result.summary == {"segments": 3, "streams": 3, "records": 3, "deleted": 1, "cleared": 0, "crc_failed": 1}
    by = {r["stream"]: r for r in rows}
    assert by["App.InFocus"]["owner"] == "anone.moose" and by["App.InFocus"]["time"] == "2026-10-20T18:25:32.5197040Z"
    assert by["_DKEvent.App.InFocus"]["owner"] == "system" and by["App.MenuItem"]["state"] == "deleted"
    assert by["App.MenuItem"]["crc_ok"] is False and by["App.InFocus"]["written"] == "2026-10-20T18:25:32.5197040Z"
    assert {r["device"] for r in rows} == {None} and not any("other devices" in n for n in result.notes)
    only = ops.run_biome(session, types.SimpleNamespace(streams=["app.menuitem"]), lambda m: None)
    assert [r["stream"] for r in only.rows] == ["App.MenuItem"]


def test_records_of_another_device_are_given_and_said_to_be(tmp_path, monkeypatch):
    """They were passed by, with no count. The place as research on Biome has it; the stream is made up."""
    streams = "/Users/anone.moose/Library/Biome/streams/restricted/App.InFocus/"
    contents = {streams + "local/1": segb2([(IN_FOCUS, 1, WRITTEN)]), streams + "remote/0A-1B/2": segb2([(IN_FOCUS, 1, WRITTEN)] * 2)}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=_index(tmp_path, contents), case_insensitive=False, disk=None,
                                    volume=types.SimpleNamespace(fs_type="apfs", label="1:apfs4"))
    result = ops.run_biome(session, types.SimpleNamespace(streams=None), lambda m: None)
    assert sorted((r["segment"], r["device"]) for r in result.rows) == [(streams + "local/1", None)] + [(streams + "remote/0A-1B/2", "0A-1B")] * 2
    assert result.summary["other_devices"] == 2 and any(n.startswith("2 record(s) are of other devices") for n in result.notes)


def test_cli_and_gui_registration():
    from cdexp import cli
    from cdexp.gui import analysis, server

    args = cli.build_parser().parse_args(["biome", "--stream", "App.InFocus", "d"])
    assert args.func is cli.cmd_biome and args.streams == ["App.InFocus"]
    assert analysis.KINDS["biome"][0] is None and "biome" in server.FEATURES
    assert analysis.Analyses._options("biome", {"streams": ["App.InFocus"]}).streams == ["App.InFocus"]
    assert analysis.Analyses._options("biome", {}).streams is None


def test_a_string_with_a_line_break_is_text_and_a_submessage_is_still_one():
    """The engineering review's D-407 (2026-12-15): a length-delimited field read as text only when every character
    was printable, so a string holding a tab or a line break came out as hex. Tabs and line breaks are allowed past
    the first character; a nested message, whose first byte is a tag (0x0A), is still decoded as one."""
    def field(number, payload):
        return bytes([number << 3 | 2, len(payload)]) + payload

    text = "first line\r\nsecond\tcolumn".encode()
    assert biome.get(biome.decode(field(1, text)), 1) == "first line\r\nsecond\tcolumn"
    inner = b"thirty-two printable characters!"                  # 32 bytes: its length byte is 0x20, a space
    nested = field(1, inner)                                      # 0x0A 0x20 ...: every byte printable but the tag
    assert biome.get(biome.decode(field(2, nested)), 2, 1) == inner.decode()
