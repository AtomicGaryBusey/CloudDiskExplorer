"""Registry hives as Windows reads them (cdexp/hivecells.py). What Windows gives was read from the registry API
for hives of the same shapes on Windows 11 (docs/research-log.md 89); the hives here are written by hivewriter."""

from __future__ import annotations

import hashlib
import json
import random
import struct
import types

import hivewriter as hw
import pytest

from cdexp import hivecells, registry

U16 = "utf-16-le"


def _root(fill) -> dict:
    root = hw.Key("ROOT")
    fill(root)
    hive, _ = registry.open_hive(hw.hive(root))
    return registry.key_json(hive, "")


def _value(kind: int, data: bytes) -> dict:
    value, = _root(lambda root: root.values.append(("v", kind, data)))["values"]
    return value


def test_names_are_compared_by_windows_upper_case_table():
    """Python upper-cases U+0131 (dotless i) to I and U+017F (long s) to S; Windows does not, so a hive can hold both
    names of each pair. They were flagged as case duplicates of a crafted hive, and values() dropped the second."""
    root = hw.Key("ROOT")
    for name in ("i", "ı"):
        root.key(name)
        root.value(name, hw.REG_SZ, f"value {name}")
    root.key("Straße").key("ÿ")
    hive, _ = registry.open_hive(hw.hive(root))
    found = registry.key_json(hive, "")
    assert not found["notes"] and not any("case_duplicate" in i for i in found["subkeys"] + found["values"])
    assert dict(registry.values(hive.root())) == {"i": "value i", "ı": "value ı"}
    assert registry.open_path(hive, "ı").name == "ı" and registry.open_path(hive, "STRAßE\\Ÿ").name == "ÿ"
    assert registry.fold("aé\u1f80\U00010428") == "AÉ\u1f88\U00010428"     # units past U+FFFF are never upper-cased


@pytest.mark.parametrize("text", ["日本語", "中", "Привет", "abc", "é", "A\u4e41"])
def test_a_string_is_utf_16_whatever_its_first_character(text):
    """dissect.regf took a string whose second byte is not 0 as 8-bit text: "日本" was read as "\u00e5e,g"."""
    for tail in ("\0", ""):
        assert _value(1, (text + tail).encode(U16)) == {"name": "v", "type": "REG_SZ", "data": text}
    assert _value(7, f"{text}\0{text}\0\0".encode(U16))["data"] == [text, text]


def test_what_a_string_leaves_out_is_said_with_its_bytes():
    raw = "shown\0hidden".encode(U16)
    value = _value(1, raw)
    assert value["data"] == "shown" and value["data_hex"] == raw.hex() and "14 bytes follow the text" in value["note"]
    assert "note" not in _value(1, "padded\0\0\0\0".encode(U16))
    raw = "a\ud800b\0".encode(U16, "surrogatepass")
    value = _value(2, raw)                  # half a surrogate pair was dropped with nothing said
    assert value["data"] == "a\\uD800b" and value["data_hex"] == raw.hex() and "surrogate" in value["note"]
    assert _value(7, "a\ud800\0\0".encode(U16, "surrogatepass"))["data"] == ["a\\uD800"]       # was an error
    value = _value(1, "ab".encode(U16) + b"c")
    assert value["data"] == "ab" and "1 bytes follow" in value["note"]


def test_a_multi_string_goes_on_past_an_empty_string():
    """PendingFileRenameOperations marks each deletion with an empty string: all after the first was lost."""
    listed = "\\??\\C:\\a\0\0\\??\\C:\\b\0\\??\\C:\\c\0\0"
    assert _value(7, listed.encode(U16)) == {"name": "v", "type": "REG_MULTI_SZ",
                                             "data": ["\\??\\C:\\a", "", "\\??\\C:\\b", "\\??\\C:\\c"]}
    for empty in ("", "\0", "\0\0", "\0\0\0\0"):
        assert _value(7, empty.encode(U16))["data"] == []
    assert _value(7, "a\0\0\0".encode(U16))["data"] == ["a", ""]            # a deletion last in the list
    assert _value(7, "a".encode(U16))["data"] == ["a"] and _value(7, "a\0\0\0\0\0".encode(U16))["data"] == ["a"]


@pytest.mark.parametrize("kind,size", [(4, 4), (5, 4), (11, 8)])
def test_a_number_of_the_wrong_size_is_an_error_with_its_bytes(kind, size):
    """An empty REG_DWORD was read as 0, and a longer one as its first four bytes."""
    good = bytes(range(1, size + 1))
    assert _value(kind, good)["data"] == int.from_bytes(good, "big" if kind == 5 else "little")
    for data in (b"", b"\1\2", good + b"\0"):
        value = _value(kind, data)
        assert "data" not in value and f"of {len(data)} bytes, not {size}" in value["error"]
        assert value["data_hex"] == data.hex()
    root = hw.Key("ROOT")
    root.values.append(("n", kind, b""))
    hive, _ = registry.open_hive(hw.hive(root))
    assert "n" not in registry.values(hive.root())
    assert any("value 'n' cannot be read" in n for n in registry.lookup_notes(hive))


def test_names_are_read_as_stored():
    """An 8-bit name is Latin-1 (it was tried as UTF-8 first), half a surrogate pair is a name (it was shown as a Python
    bytes literal), and the default value, which has no name, is not a value named "(Default)"."""
    def fill(root):
        root.key("Ã©").key("in")
        root.key("x\ud83d")
        root.value("", hw.REG_SZ, "the default").value("(Default)", hw.REG_SZ, "named so").value("Ã©", hw.REG_SZ, "1")
    found = _root(fill)
    assert [k["name"] for k in found["subkeys"]] == ["x\\uD83D", "Ã©"] and not found["notes"]
    assert found["values"] == [{"name": "(Default)", "type": "REG_SZ", "default": True, "data": "the default"},
                               {"name": "(Default)", "type": "REG_SZ", "data": "named so"},
                               {"name": "Ã©", "type": "REG_SZ", "data": "1"}]
    root = hw.Key("ROOT")
    fill(root)
    hive, _ = registry.open_hive(hw.hive(root))
    assert dict(registry.values(hive.root())) == {"": "the default", "(Default)": "named so", "Ã©": "1"}
    for typed in ("x\ud83d", "x\\uD83D"):
        assert registry.key_json(hive, "", segments=[typed])["path"] == typed


def test_big_values_are_joined_and_a_short_segment_ends_them():
    data = random.Random(1).randbytes(16344 * 2 + 5)
    assert _value(3, data)["data"] == data.hex()
    root = hw.Key("ROOT")
    root.values.append(("v", 3, data))
    raw = bytearray(hw.hive(root))
    at = raw.index(data[:64]) - 4               # the first segment's cell, made half as long
    struct.pack_into("<i", raw, at, -8176)
    hive, _ = registry.open_hive(bytes(raw))
    value, = registry.key_json(hive, "")["values"]
    assert value["data"] == data[:8172].hex() and value["note"] == f"only 8172 of its {len(data)} bytes are in the hive"


def _family() -> bytes:
    root = hw.Key("ROOT")
    for name in ("Alpha", "Beta", "Gamma"):
        root.key(name).value("v", hw.REG_SZ, f"the data of {name}")
    for name in ("one", "two", "three"):
        root.value(name, hw.REG_SZ, f"value {name}")
    return hw.hive(root)


def _damaged(old: bytes, new: bytes) -> tuple[dict, object]:
    raw = _family()
    assert raw.count(old) == 1 and len(old) == len(new)
    hive, _ = registry.open_hive(raw.replace(old, new))
    return registry.key_json(hive, ""), hive


def _record(signature: bytes, name: bytes) -> bytes:
    """A key's or value's record in _family()'s hive, from its signature to its name."""
    raw = _family()
    at = raw.index(name)
    return raw[raw.rindex(signature, 0, at):at + len(name)]


def test_a_lost_subkey_or_value_costs_only_itself_and_is_said():
    """One bad cell among a key's subkeys or values ended the read of the whole key with an error."""
    beta = _record(b"nk", b"Beta")
    found, hive = _damaged(beta, b"XX" + beta[2:])
    assert [k["name"] for k in found["subkeys"]] == ["Alpha", "Gamma"] and len(found["values"]) == 3
    assert any("1 of its subkeys cannot be read" in n for n in found["notes"])
    assert any("1 of its subkeys cannot be read" in n for n in registry.lookup_notes(hive))
    two = _record(b"vk", b"two")
    found, _ = _damaged(two, b"XX" + two[2:])
    assert [v["name"] for v in found["values"]] == ["one", "three"] and len(found["subkeys"]) == 3
    assert any("1 of its values cannot be read" in n for n in found["notes"])


def test_a_class_name_that_is_not_text_does_not_cost_the_key():
    root = hw.Key("ROOT")
    root.key("A").class_name = b"\x00\xd8c\x00"
    root.key("B")
    hive, _ = registry.open_hive(hw.hive(root))
    assert [k["name"] for k in registry.key_json(hive, "")["subkeys"]] == ["A", "B"]
    assert registry.open_path(hive, "A").class_name == "\\uD800c"


def test_counts_that_do_not_agree_and_keys_out_of_order_are_said():
    root = _record(b"nk", b"ROOT")
    assert struct.unpack_from("<I", root, 20) == (3,) and struct.unpack_from("<I", root, 36) == (3,)
    found, _ = _damaged(root, root[:20] + struct.pack("<I", 7) + root[24:])
    assert len(found["subkeys"]) == 3 and any("counts 7 subkeys, its list names 3" in n for n in found["notes"])
    found, _ = _damaged(root, root[:36] + struct.pack("<I", 900) + root[40:])
    assert len(found["values"]) == 3 and any("counts 900 values" in n for n in found["notes"])
    # Windows checks a list's order as it loads a hive, and drops a key that is not in its place
    beta = _record(b"nk", b"Beta")
    found, _ = _damaged(beta, beta[:-4] + b"Zeta")
    assert [k["name"] for k in found["subkeys"]] == ["Alpha", "Zeta", "Gamma"]
    assert any("1 of its subkeys are out of order" in n for n in found["notes"])


def test_a_key_listed_under_itself_is_said():
    raw = bytearray(_family())
    lists = raw.index(b"li\x03\x00")
    root_cell, = struct.unpack_from("<I", raw, 36)
    struct.pack_into("<I", raw, lists + 4, root_cell)
    hive, _ = registry.open_hive(bytes(raw))
    found = registry.key_json(hive, "")
    assert len(found["subkeys"]) == 3 and any("name another key as their parent (a loop" in n for n in found["notes"])


def test_a_cut_hive_and_a_lost_bin_are_said():
    """A hive shorter than its header says was read with nothing said of what is gone."""
    root = hw.Key("ROOT")
    root.value("v", hw.REG_BINARY, b"\7" * 9000)
    raw = hw.hive(root)
    hive, report = registry.open_hive(raw)
    assert report.notes == []
    hive, report = registry.open_hive(raw[:8192])
    assert any("cut short" in n and f"{len(raw)} bytes, and 8192 are here" in n for n in report.notes)
    found = registry.key_json(hive, "")
    assert found["values"] == [] and any("its 1 values cannot be read" in n for n in found["notes"])
    short = bytearray(raw)
    struct.pack_into("<i", short, raw.index(b"\7" * 9000) - 4, -4096)         # the data's cell, cut
    hive, _ = registry.open_hive(bytes(short))
    value, = registry.key_json(hive, "")["values"]
    assert value["data"] == "07" * 4092 and value["note"] == "only 4092 of its 9000 bytes are in the hive"
    registry.values(hive.root())
    assert any("only 4092 of its 9000 bytes" in n for n in registry.lookup_notes(hive))
    _, report = registry.open_hive(raw[:4096] + b"nibh" + raw[4100:])
    assert any("in no valid hive bin (the first at byte 4096)" in n for n in report.notes)


def _reg(monkeypatch, raw: bytes, key: str) -> None:
    """`cdexp reg` of a key in a hive of these bytes."""
    from types import SimpleNamespace

    from cdexp import cli, files

    session = SimpleNamespace(volume=None, disk=None, case_insensitive=False, close=lambda: None,
                              index=SimpleNamespace(lookup_all=lambda path, case_insensitive=False: []),
                              entry=lambda path: {"kind": "file", "size": len(raw), "path": path, "deleted": 0,
                                                  "ref": 5})
    monkeypatch.setattr(cli, "Session", lambda args: session)
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: [raw])
    cli.cmd_reg(SimpleNamespace(hive="/SYSTEM", key=key, segments=None, json=False, apply_unordered_logs=False))


def test_data_in_a_cell_that_is_free_or_none_is_said():
    root = hw.Key("ROOT")
    root.value("v", hw.REG_BINARY, b"\7" * 100)
    raw = bytearray(hw.hive(root))
    at = raw.index(b"\7" * 100) - 4
    for size, said in ((104, "a cell marked free"), (-107, "a size no cell has")):
        struct.pack_into("<i", raw, at, size)
        hive, _ = registry.open_hive(bytes(raw))
        value, = registry.key_json(hive, "")["values"]
        assert value["data"] == "07" * 100 and said in value["note"]
    record = raw.index(b"vk")
    struct.pack_into("<I", raw, record + 4, 0)
    value, = registry.key_json(registry.open_hive(bytes(raw))[0], "")["values"]
    assert value["data"] == "" and "its length is 0, but it names a data cell" in value["note"]


def test_a_key_not_found_is_said_with_what_was_lost(monkeypatch):
    raw, beta = _family(), _record(b"nk", b"Beta")
    with pytest.raises(SystemExit) as missing:
        _reg(monkeypatch, raw, "Alpha/None")
    assert str(missing.value) == "/SYSTEM: no key Alpha\\None"
    with pytest.raises(SystemExit) as missing:
        _reg(monkeypatch, raw.replace(beta, b"XX" + beta[2:]), "Beta")
    assert "no key Beta (key 'ROOT': 1 of its subkeys cannot be read" in str(missing.value)


def test_the_reg_command_says_what_a_line_leaves_out(monkeypatch, capsys):
    root = hw.Key("ROOT")
    root.value("", hw.REG_SZ, "the default").value("(Default)", hw.REG_SZ, "named so")
    root.value("long", hw.REG_SZ, "x" * 500)                    # was cut at 400 characters with nothing said
    root.values.append(("rest", 1, "shown\0hidden".encode(U16)))
    _reg(monkeypatch, hw.hive(root), "")
    lines = [line.strip() for line in capsys.readouterr().out.splitlines()]
    assert lines[1].endswith("(Default) = the default")
    assert lines[2].endswith("(Default) = named so  (a value of that name, not the key's default)")
    assert lines[3].endswith("x ... (500 characters; --json has all)")
    assert lines[4].endswith("rest = shown  (14 bytes follow the text; --json has the bytes)")


def test_damaged_hives_never_raise_past_their_keys():
    """Bytes changed at random: every hive gives its keys and notes, or one HiveError."""
    rng, whole = random.Random(7), _family()
    for _ in range(1500):
        raw = bytearray(whole)
        for _ in range(rng.choice([1, 1, 3, 20])):
            at = rng.randrange(4096, len(raw))
            raw[at:at + 4] = rng.choice([bytes(4), b"\xff" * 4, rng.randbytes(4), struct.pack("<i", -8)])
        if rng.random() < 0.2:
            del raw[rng.randrange(4096, len(raw)):]
        try:
            hive, _ = registry.open_hive(bytes(raw))
        except registry.HiveError:
            continue
        for path in ("", "Alpha", "Beta", "Gamma"):
            try:
                registry.key_json(hive, path)
                registry.values(registry.open_path(hive, path))
            except KeyError:
                pass


def test_a_listing_that_stops_at_its_limit_says_so():
    """At most 10,000 subkeys and values are listed; nothing in the answer said that there are more."""
    root = hw.Key("ROOT")
    for i in range(5):
        root.key(f"k{i}")
        root.value(f"v{i}", hw.REG_DWORD, i)
    hive, _ = registry.open_hive(hw.hive(root))
    found = registry.key_json(hive, "", limit=3)
    assert len(found["subkeys"]) == len(found["values"]) == 3
    assert "only the first 3 subkeys are listed: the key's record counts 5" in found["notes"]
    assert "only the first 3 values are listed: the key's record counts 5" in found["notes"]
    assert registry.key_json(hive, "", limit=5)["notes"] == []


def _logged(sequence: int, primary: bytes, old: bytes = b"Beta", new: bytes = b"BETA") -> bytes:
    """A log whose one entry makes Beta's value "the data of BETA" (or `old`'s that of `new`). As Windows' do, it starts with the hive's
    base block."""
    old, new = ("the data of " + old.decode()).encode(U16), ("the data of " + new.decode()).encode(U16)
    page = next(p for p in range(len(primary) // 512) if old in
                primary[4096 + 512 * p:4096 + 512 * (p + 1)])
    data = primary[4096 + 512 * page:4096 + 512 * (page + 1)].replace(old, new)
    log = hw.new_log(sequence, [[(512 * page, data)]], len(primary) - 4096)
    root, = struct.unpack_from("<I", primary, 36)
    return hw.base_block(sequence, sequence, root, len(primary) - 4096)[:512] + log[512:]


def _beta(hive) -> str:
    return registry.value(registry.open_path(hive, "Beta"), "v")


def test_a_hives_damaged_base_block_is_taken_from_its_log():
    """Windows 11 loads a hive whose base block is zeroed from the copy its transaction log starts with."""
    primary = _family()
    log = _logged(1, primary)
    hive, report = registry.open_hive(bytes(4096) + primary[4096:], [log])
    assert report.dirty and report.applied == 1 and _beta(hive) == "the data of BETA"
    assert any("base block is damaged: the copy in its transaction log" in n for n in report.notes)
    with pytest.raises(registry.HiveError):
        registry.open_hive(bytes(4096) + primary[4096:])
    with pytest.raises(registry.HiveError):
        registry.open_hive(bytes(len(primary)), [log])


def test_a_replay_says_when_windows_would_do_otherwise():
    primary = _family()
    hive, report = registry.open_hive(primary, [_logged(1, primary)])       # sequence numbers 1 and 1: clean
    assert _beta(hive) == "the data of BETA"
    assert any("Windows would load it without its logs" in n for n in report.notes)
    dirty = hw.base_block(2, 1, struct.unpack_from("<I", primary, 36)[0], len(primary) - 4096) + primary[4096:]
    hive, report = registry.open_hive(dirty, [_logged(1, primary)])
    assert _beta(hive) == "the data of BETA" and report.notes == []         # as Windows recovers it
    _, report = registry.open_hive(dirty)
    assert any("no log applied here completes it" in n for n in report.notes)
    _, report = registry.open_hive(dirty, [_logged(5, primary)])
    assert any("Windows itself does apply such entries" in n for n in report.notes)


def _with_cells(raw: bytes, *cells: bytes) -> tuple[bytearray, list[int]]:
    """(a hive with one more bin for each of these cells, each cell's offset)."""
    raw, offsets = bytearray(raw), []
    for data in cells:
        start, size = len(raw) - 4096, -(-(len(data) + 36) // 4096) * 4096
        raw += struct.pack("<4sII20x", b"hbin", start, size) + struct.pack("<i", 32 - size) + data.ljust(size - 36, b"\0")
        offsets.append(start + 32)
    struct.pack_into("<I", raw, 40, len(raw) - 4096)
    return raw, offsets


def test_a_value_with_a_long_name_is_read_whole():
    """A value's record is first read as far as a name of 256 bytes goes."""
    root = hw.Key("ROOT")
    names = ["n" * size for size in (255, 256, 257, 5000)]
    for name in names:
        root.value(name, hw.REG_DWORD, len(name))
    key = hivecells.Hive(hw.hive(root)).root()
    assert [(v.name, v.value) for v in key.values()] == [(name, len(name)) for name in names] and not key.problems


def test_lists_that_name_no_key_are_counted_for_the_whole_hive(monkeypatch):
    """Keys that share a list of empty lists: each gives no key, so what counts keys never ended a walk of them."""
    monkeypatch.setattr(hivecells, "MAX_EMPTY_LISTS", 500)
    raw = _family()
    root = raw.index(b"nk")
    made, (empty,) = _with_cells(raw, b"li\0\0" + bytes(50_000))
    made, (top,) = _with_cells(made, b"ri" + struct.pack("<H", 400) + struct.pack("<I", empty) * 400)
    struct.pack_into("<I", made, root + 28, top)
    hive = hivecells.Hive(bytes(made))
    fh, reads = hive.fh, []
    hive.fh = types.SimpleNamespace(seek=fh.seek, read=lambda size: reads.append(size) or fh.read(size))
    assert list(hive.root().subkeys()) == [] and hive.empty_lists == 400
    assert sum(reads) < 20_000          # of 400 lists in cells of 50,000 bytes, only what they count
    key = hive.cell(hive.root().offset)
    assert list(key.subkeys()) == [] and hive.empty_lists == 501
    assert any("more than 500 lists of subkeys in this hive name none" in text for text in key.problems)


def test_a_crafted_list_costs_no_more_than_the_hive_is_large():
    """A list of lists names 65,535 x 65,535 cells in half a megabyte. Each that could not be read was skipped and never
    counted, so opening the key ran for hours and kept a reason for each (this branch's review)."""
    raw = _family()
    root = raw.index(b"nk")
    alpha, = struct.unpack_from("<I", raw, raw.index(b"li\3\0") + 4)
    for entry in (8, alpha):                    # no cell, and a key named again and again
        leaf = b"li" + struct.pack("<H", 400) + struct.pack("<I", entry) * 400
        made, (at,) = _with_cells(raw, leaf)
        made, (top,) = _with_cells(made, b"ri" + struct.pack("<H", 400) + struct.pack("<I", at) * 400)
        struct.pack_into("<I", made, root + 28, top)
        hive, _ = registry.open_hive(bytes(made))
        read, cell = [], hive.cell
        hive.cell = lambda offset: read.append(offset) or cell(offset)
        found = registry.key_json(hive, "")
        assert len(read) <= len(made) // 80 and any("more subkeys than the hive has room for" in n for n in found["notes"])
    made, (at,) = _with_cells(raw, struct.pack("<I", 8) * 3000)
    struct.pack_into("<II", made, root + 36, 3000, at)
    hive, _ = registry.open_hive(bytes(made))
    notes = registry.key_json(hive, "")["notes"]
    assert any("its list names 3000 values, more than" in n for n in notes)
    # each cut name is one note: they are not kept without end
    record = struct.pack("<2sHIIIHH", b"vk", 60000, 0x80000004, 7, 4, 1, 0)
    made, offsets = _with_cells(raw, *[record + b"%d" % i for i in range(150)])
    made, (at,) = _with_cells(made, struct.pack("<150I", *offsets))
    struct.pack_into("<II", made, root + 36, 150, at)
    hive, _ = registry.open_hive(bytes(made))
    found = registry.key_json(hive, "")
    assert len(found["values"]) == 150 and len(found["notes"]) == 101 and "more of it is damaged" in found["notes"][-1]


@pytest.mark.parametrize("kind,data,text", [
    (1, b"path\0", "'path'"), (2, b"four\0", "'four'"), (1, b"app.exe\0", "'app.exe'"),
    (1, b"no end", "'no end'"), (1, b"M\xfcller\0", "'Müller' (read as Windows-1252)"),
    (1, b"in a buffer\0junk", "'in a buffer'"), (7, b"one\0two\0\0", "['one', 'two']"),
    (1, b"one notes.\0\0", "'one notes.'"), (1, b"a first line\r\nand a second\0", "'a first line\\r\\nand a second'"),
    (1, b"a first line\r\nand a second\0\0", "'a first line\\r\\nand a second'")])
def test_8_bit_text_in_a_string_value_is_given_beside_what_windows_shows(kind, data, text):
    """Programs write 8-bit text as REG_SZ. dissect.regf gave it; read as UTF-16 only, as Windows does, "path" is two
    Chinese characters, and nothing in any analysis said what the bytes are."""
    value = _value(kind, data)
    assert value["data_hex"] == data.hex() and f"may be 8-bit text, not UTF-16: {text}" in value["note"]
    root = hw.Key("ROOT")
    root.values.append(("v", kind, data))
    hive, _ = registry.open_hive(hw.hive(root))
    registry.values(hive.root())
    assert [n for n in registry.lookup_notes(hive) if text in n]


@pytest.mark.parametrize("text", ["日本語", "中", "中文", "Привет", "a", "ab", "1", "é", "abc\0junk", ""])
def test_utf_16_text_is_not_called_8_bit(text):
    for kind, tail in ((1, "\0"), (1, "\0\0"), (7, "\0\0"), (7, f"\0{text}\0\0")):
        assert "8-bit" not in _value(kind, (text + tail).encode(U16)).get("note", "")


def test_a_reader_of_a_keys_own_values_leaves_its_notes_too():
    """BAM, shellbags, MountedDevices and the SAM's names are read from KeyNode.values(), not registry.values(): what
    was wrong with a value there was said nowhere."""
    from cdexp import usb

    root = hw.Key("ROOT")
    mounted = root.key("MountedDevices")
    mounted.values += [("\\DosDevices\\C:", 3, b"\7" * 24), ("\\DosDevices\\D:", 4, b"\1\2")]
    raw = bytearray(hw.hive(root))
    struct.pack_into("<i", raw, raw.index(b"\7" * 24) - 4, 32)            # its cell marked free
    hive, _ = registry.open_hive(bytes(raw))
    assert [m["name"] for m in usb.mounted_devices(hive)] == ["\\DosDevices\\C:"]
    notes = registry.lookup_notes(hive)
    assert len(notes) == 2 and "'\\\\DosDevices\\\\C:': its data is in a cell marked free" in notes[0]
    assert "'\\\\DosDevices\\\\D:' cannot be read (a REG_DWORD of 2 bytes, not 4: 01 02)" in notes[1]


def test_the_older_of_two_logs_gives_the_base_block_whichever_file_holds_it():
    """Windows 11 applies both logs' entries to a hive with no base block, the older first. cdexp took the first file's
    copy, so where .LOG1 held the newer entries the older ones were left out with nothing said."""
    primary = _family()
    older, newer = _logged(1, primary), _logged(2, primary, b"Gamma", b"GAMMA")
    for logs in ([older, newer], [newer, older]):
        hive, report = registry.open_hive(bytes(4096) + primary[4096:], logs)
        assert report.applied == 2 and report.sequence == (2, 2) and _beta(hive) == "the data of BETA"
        assert registry.value(registry.open_path(hive, "Gamma"), "v") == "the data of GAMMA"
    apart = _logged(5, primary, b"Gamma", b"GAMMA")           # entries between are missing: Windows starts at the newer
    for logs in ([older, apart], [apart, older]):
        hive, report = registry.open_hive(bytes(4096) + primary[4096:], logs)
        assert report.applied == 1 and report.sequence == (5, 5) and _beta(hive) == "the data of Beta"
        assert any("entries from 1 on that do not lead up to 5" in n for n in report.warnings)


def test_what_a_whole_hive_has_lost_reaches_every_analysis(monkeypatch):
    """The notes on the replay stayed with it, and most analyses give only the hive's own: a hive read with a log's base
    block, cut short or left dirty was shown there with nothing said."""
    from cdexp import timezone

    primary = _family()
    log = bytearray(_logged(1, primary))
    log[48:68] = "ntuser.dat".encode(U16)
    log[508:512] = bytes(4)
    struct.pack_into("<I", log, 508, _xor(log[:508]))
    files = {"/SYSTEM": bytes(4096) + primary[4096:], "/SYSTEM.LOG1": bytes(log)}
    monkeypatch.setattr(timezone, "_read", lambda volume, disk, row, limit: files[row["path"]])

    class Index:
        def lookup_all(self, path, case_insensitive=False):
            return [{"path": path, "kind": "file", "deleted": 0, "size": len(files[path]), "ref": 7}] if path in files else []

    row, = Index().lookup_all("/SYSTEM")
    hive, replayed, _ = timezone.load_hive(None, None, Index(), row)
    note, = registry.lookup_notes(hive)
    assert note.startswith("hive /SYSTEM: the hive's base block is damaged") and "a hive named 'ntuser.dat'" in note
    assert note.removeprefix("hive /SYSTEM: ") in replayed.notes
    files["/SYSTEM"], files["/SYSTEM.LOG1"] = primary, b""
    assert not registry.lookup_notes(timezone.load_hive(None, None, Index(), row)[0])
    files["/SYSTEM"] = primary[:-512]
    hive, _, _ = timezone.load_hive(None, None, Index(), row)
    assert any("cut short" in n for n in registry.lookup_notes(hive))


def _xor(block: bytes) -> int:
    out = 0
    for (word,) in struct.iter_unpack("<I", bytes(block)):
        out ^= word
    return out


def test_a_count_of_none_beside_a_list_and_a_list_in_a_free_cell_are_said():
    """A key whose count was set to 0 hid its subkeys or values with nothing said. Windows writes no list where it
    counts none (63,000 keys, those emptied through the API too)."""
    root = _record(b"nk", b"ROOT")
    for at, what in ((20, "subkeys"), (36, "values")):
        found, hive = _damaged(root, root[:at] + bytes(4) + root[at + 4:])
        assert found[what] == [] and any(f"counts no {what}, but names a list" in n for n in found["notes"])
    raw = bytearray(_family())
    for at, kind in ((28, "subkeys"), (40, "values")):
        cell, = struct.unpack_from("<I", root, at)
        size, = struct.unpack_from("<i", raw, 4096 + cell)
        struct.pack_into("<i", raw, 4096 + cell, -size)
    notes = registry.key_json(registry.open_hive(bytes(raw))[0], "")["notes"]
    assert any("a list of its subkeys is in a cell marked free" in n for n in notes)
    assert any("its list of values is in a cell marked free" in n for n in notes)


def test_a_hive_with_more_notes_than_are_kept_says_so(monkeypatch):
    monkeypatch.setattr(registry, "MAX_LOOKUP_NOTES", 2)
    root = hw.Key("ROOT")
    root.values += [(f"v{i}", 4, b"") for i in range(5)]
    hive, _ = registry.open_hive(hw.hive(root))
    registry.values(hive.root())
    notes = registry.lookup_notes(hive)
    assert len(notes) == 3 and notes[2].startswith("more than 2 notes on this hive")


def test_a_value_named_default_does_not_stand_for_the_default_value():
    """An account's RID is its Names key's default value's type: a value named "(Default)" beside it gave another."""
    from cdexp import winsys

    root = hw.Key("ROOT")
    users = root.key("SAM").key("Domains").key("Account").key("Users")
    users.key("000003E9")
    name = users.key("Names").key("alice")
    name.values += [("(Default)", 500, b""), ("", 1001, b"")]
    hive, _ = registry.open_hive(hw.hive(root))
    assert winsys.accounts(hive)["users"][0]["names_key"] == "alice"


def test_the_api_says_what_was_lost_beside_a_key_it_does_not_find():
    import threading
    import weakref
    from types import SimpleNamespace

    from cdexp.gui import server

    raw, beta = _family(), _record(b"nk", b"Beta")
    disk_state = type("DiskState", (), {})()
    row = {"path": "/SYSTEM", "kind": "file", "size": len(raw), "ref": 5, "deleted": 0}
    state = SimpleNamespace(fs_lock=threading.RLock(), index_lock=threading.Lock(), disk_state=disk_state,
                            require_index=lambda: SimpleNamespace(lookup=lambda path: row, lookup_all=lambda *a, **k: [row],
                                                                  meta=lambda: {}))
    app = server.App.__new__(server.App)
    app.volume, app._hives, app.lock = lambda name, label: state, {}, threading.Lock()
    for hive_bytes, key, said in (
            (raw, "Alpha/None", "no key 'Alpha\\\\None' in /SYSTEM"),
            (raw.replace(beta, b"XX" + beta[2:]), "Beta",
             "no key 'Beta' in /SYSTEM (key 'ROOT': 1 of its subkeys cannot be read (")):
        app._hives[("d", "0", "/SYSTEM", 5, False, False)] = (weakref.ref(disk_state), *registry.open_hive(hive_bytes))
        for asked in ({"key": key}, {"segments": json.dumps(key.split("/"))}):
            with pytest.raises(server.ApiError) as missing:
                app.registry_key("d", "0", {"hive": "/SYSTEM", **asked})
            text = str(missing.value)
            assert missing.value.code == "no_key" and (text == said if said[-1] != "(" else text.startswith(said))


def test_the_upper_case_table_is_windows_own():
    """The digest is of RtlUpcaseUnicodeChar's answer for each of the 65,536 units (Windows 11, build 28000)."""
    upper = "".join(registry.fold(chr(c)) for c in range(0x10000)).encode(U16, "surrogatepass")
    assert hashlib.sha256(upper).hexdigest() == \
        "41c26bc7a12bdaeb26025c93118697c7e3ef81ee048b00fe5cce2a472e0e0742"


def test_a_1_4_hive_holds_big_values_in_segments_and_a_1_3_hive_in_one_cell():
    data = random.Random(2).randbytes(20000)
    root = hw.Key("ROOT")
    root.values.append(("v", 3, data))
    raw = bytearray(hw.hive(root))
    for minor, whole in ((4, True), (3, False)):
        struct.pack_into("<I", raw, 24, minor)
        value, = registry.key_json(registry.open_hive(bytes(raw))[0], "")["values"]
        assert (value["data"] == data.hex()) is whole


def test_a_bin_out_of_its_place_and_an_offset_between_cells_are_said():
    raw = bytearray(_family())
    struct.pack_into("<I", raw, 4096 + 4, 4096)                 # the bin's header says it is another's place
    _, report = registry.open_hive(bytes(raw))
    assert any("in no valid hive bin" in n for n in report.notes)
    raw = bytearray(_family())
    at = raw.index(b"li\3\0") + 4
    beta, = struct.unpack_from("<I", raw, at + 4)
    struct.pack_into("<I", raw, at + 4, beta + 2)
    notes = registry.key_json(registry.open_hive(bytes(raw))[0], "")["notes"]
    assert any(f"no cell can be at {beta + 2:#x}" in n for n in notes)


def test_a_bad_checksum_with_matching_sequence_numbers_is_not_called_clean():
    """Windows recovers such a hive from its logs, so it is not said that it would load it without them."""
    primary = bytearray(_family())
    primary[508] ^= 1
    _, report = registry.open_hive(bytes(primary), [_logged(1, _family())])
    assert report.applied == 1 and any("checksum does not match" in n for n in report.notes)
    assert not any("without its logs" in n for n in report.notes)


def test_a_value_whose_data_cell_has_no_size_is_an_error():
    root = hw.Key("ROOT")
    root.value("v", hw.REG_BINARY, b"\7" * 100)
    raw = bytearray(hw.hive(root))
    struct.pack_into("<i", raw, raw.index(b"\7" * 100) - 4, 0)
    value, = registry.key_json(registry.open_hive(bytes(raw))[0], "")["values"]
    assert "data" not in value and "has a bad size, 0" in value["error"]


PUSH = b"Windows.SystemToast.X;" * 9


@pytest.mark.parametrize("kind,data,text", [
    # 16 bytes whatever the end, in the lengths of Windows 10's PushNotifications values
    (1, PUSH[:21] + b"\0\0\0", PUSH[:21]), (1, PUSH[:185] + b"\0\0\0", PUSH[:185]), (1, PUSH[:187] + b"\0\0\0", PUSH[:187]),
    (1, PUSH[:21] + b"\0", PUSH[:21]), (1, PUSH[:16], PUSH[:16]), (2, PUSH[:16] + b"\0\0", PUSH[:16]),
    (7, PUSH[:16] + b"\0\0", PUSH[:16]), (1, b" ~" * 8 + bytes(40), b" ~" * 8),
    # 8 where the length is odd
    (1, b"setup.ex\0", b"setup.ex"), (2, b"setup.exe", b"setup.exe"), (1, b"setup.exe\0\0", b"setup.exe"),
    (7, b"setup.ex\0", b"setup.ex"), (1, PUSH[:15], PUSH[:15])])
def test_ascii_stored_in_a_string_value_is_the_value(kind, data, text):
    value = _value(kind, data)
    text = text.decode()
    assert value["data"] == ([text] if kind == 7 else text) and value["data_hex"] == data.hex()
    windows = data[:len(data) // 2 * 2].decode(U16).split("\0")[0]
    assert value["note"] == ("stored as 8-bit text, not UTF-16: a Windows program reads "
                             f"{[windows] if kind == 7 else windows!r}")


@pytest.mark.parametrize("kind,data", [
    (1, b"setup.e\0\0"), (1, b"set.exe"), (1, b"app.exe\0"),                       # fewer than 8, or 8 of an even length
    (1, b"setup.ex"), (1, b"setup.exe\0"), (1, PUSH[:15] + b"\0"), (1, PUSH[:14] + b"\0\0"),      # than 16
    (1, b"C:\\Tools\\run.exe\0junk"), (7, b"C:\\Tools1\0run2.exe\0\0\0"),            # not one text to its end
    (1, b"C:\\Tools\tand run.exe\0"), (1, b"C:\\Tools\\m\xfcller.exe\0"), (1, b"C:\\Tools\\run.exe\x7f")])     # nor printable ASCII
def test_other_ascii_bytes_leave_the_value_as_windows_reads_it(kind, data):
    value = _value(kind, data)
    units = data[:len(data) // 2 * 2].decode(U16)
    assert value["data"] == (units.split("\0")[0] if kind == 1 else units.rstrip("\0").split("\0"))
    assert "stored as 8-bit" not in value.get("note", "")
    assert ("may be 8-bit text" in value.get("note", "")) is not data.endswith(b"\x7f")


def test_a_note_quotes_no_more_of_a_long_name_than_windows_allows():
    root = hw.Key("ROOT")
    root.key("k" * 5000).values.append(("v" * 5000, 4, b""))
    hive, _ = registry.open_hive(hw.hive(root))
    registry.values(next(iter(hive.root().subkeys())))
    note, = registry.lookup_notes(hive)
    assert note.count("... (5000 characters)") == 2 and len(note) < 700


def test_a_note_gives_the_other_reading_from_4_bytes():
    assert "note" not in _value(1, b"abc\0") and "'abcd'" in _value(1, b"abcd\0")["note"]
    era = "元年\0".encode(U16)                                    # InitialEraYear: 43 51 74 5e 00 00
    assert era == b"CQt^\0\0"
    value = _value(1, era)
    assert value["data"] == "元年" and value["data_hex"] == era.hex() and "may be 8-bit text, not UTF-16: 'CQt^'" in value["note"]


@pytest.mark.parametrize("text", [
    "用户", "公用", "打印机", "用户公用打印机", "用户公用", "日本語", "デスクトップ", "お気に入り", "Администратор",
    "Общие документы", "नमसतहमरमत", "ਨਮਸਤਹਮਰਮਤ", "നമസതഹമരമത", "用户नमसतहम", "用户 公用 打印机"])
def test_text_in_other_scripts_stays_utf_16(text):
    """The first five are printable ASCII bytes throughout: 用户 is "(u7b". The Hindi, Punjabi and Malayalam ones are 20
    bytes of printable ASCII, tabs and line ends."""
    for tail in ("\0", "", "\0\0"):
        value = _value(1, (text + tail).encode(U16))
        assert value["data"] == text and "stored as 8-bit" not in value.get("note", "")
        if text[-1] in "तਤതम":
            assert "note" not in value
    for strings in ([text], [text, text], ["用户", text]):
        value = _value(7, ("\0".join(strings) + "\0\0").encode(U16))
        assert value["data"] == strings and "stored as 8-bit" not in value.get("note", "")


def test_a_list_of_utf_16_and_8_bit_strings_has_a_note():
    raw = "160\0".encode(U16) + b'{"name":"an app","of":"a list"}\0\0'
    value = _value(7, raw)
    assert value["data"][0] == "160" and value["data_hex"] == raw.hex()
    assert """the bytes of some of its strings may be 8-bit text, not UTF-16: ['{"name":"an app","of":"a list"}']""" in value["note"]


def test_a_list_that_starts_with_an_empty_string_is_given():
    """WBEM's Autorecover MOFs: 26,672 bytes were shown as an empty list."""
    listed = [""] + [f"%windir%\\system32\\wbem\\{i}.mof" for i in range(400)]
    assert _value(7, ("\0".join(listed) + "\0\0").encode(U16)) == {"name": "v", "type": "REG_MULTI_SZ", "data": listed}


def test_every_reader_gives_the_same_reading_of_8_bit_text():
    """A path, a SID's folder, a name and a date from values stored as 8-bit text, by analyses and by `reg`."""
    from cdexp import winsys

    root = hw.Key("ROOT")
    microsoft = root.key("Microsoft")
    nt = microsoft.key("Windows NT").key("CurrentVersion")
    sid = "S-1-5-21-1-2-3-1001"
    nt.key("ProfileList").key(sid).values.append(("ProfileImagePath", 2, b"C:\\Users\\examiner\0"))
    nt.key("Winlogon").values.append(("DefaultUserName", 1, b"examiner\0"))
    program = microsoft.key("Windows").key("CurrentVersion").key("Uninstall").key("App")
    program.values += [("DisplayName", 1, b"An old program\0"), ("InstallDate", 1, b"20240506\0")]
    hive, _ = registry.open_hive(hw.hive(root))
    assert winsys.profiles(hive)[0]["path"] == "C:\\Users\\examiner"
    logon = winsys.last_logon(hive)
    assert logon["user"] == "examiner" and logon["sid"] == sid           # found by the folder's name
    (found,), _, _ = winsys._programs(hive)
    assert found["name"] == "An old program" and found["install_date"] == "20240506"
    listed = registry.key_json(hive, "Microsoft/Windows/CurrentVersion/Uninstall/App")["values"]
    assert [v["data"] for v in listed] == [found["name"], found["install_date"]]
    assert sum("stored as 8-bit text" in n for n in registry.lookup_notes(hive)) == 4


def test_the_shapes_of_real_values():
    """The shapes a rule for 8-bit text met in real hives of Windows XP and 7 (docs/research-log.md 89)."""
    era = "大正_大_Taisho_T"                       # 27 59 63 6b 5f 00: ASCII bytes up to its first zero byte
    for tail in ("\0", ""):                       # 1,876 REG_SZ had no terminator
        assert _value(1, (era + tail).encode(U16)) == {"name": "v", "type": "REG_SZ", "data": era}
        when = "\u200e2011\u200e-\u200e05\u200e-\u200e06"
        assert _value(1, (when + tail).encode(U16)) == {"name": "v", "type": "REG_SZ", "data": when}
    raw = "1\0".encode(U16) + b"\x7e"             # Winlogon's ParseAutoexec
    value = _value(1, raw)
    assert value["data"] == "1" and value["data_hex"] == raw.hex() and value["note"] == "3 bytes follow the text"
    for text in (era, "C:\\Windows", "用户公用打印机用户公用"):      # 94 had data after the terminator
        raw = f"{text}\0left".encode(U16)
        value = _value(1, raw)
        assert value["data"] == text and value["data_hex"] == raw.hex() and value["note"] == "10 bytes follow the text"


def test_a_group_number_in_a_default_value_that_says_it_is_text():
    """SAM's Aliases\\Members keys keep the count of the groups as the value's type: one group's number is a REG_SZ."""
    for kind, numbers in ((1, [544]), (2, [545, 1001]), (7, [544, 545, 546, 551, 555, 1000, 1001])):
        raw = struct.pack(f"<{kind}I", *numbers)
        root = hw.Key("ROOT")
        root.values += [("", kind, raw), ("named", 1, "Я\0".encode(U16))]
        hive, _ = registry.open_hive(hw.hive(root))
        value, named = registry.key_json(hive, "")["values"]
        said = "its bytes may be 32-bit numbers, not text: " + ", ".join(map(str, numbers))
        assert value["default"] and value["data_hex"] == raw.hex() and said in value["note"]
        assert set(named) == {"name", "type", "data"}                    # the letter U+042F, not the number 1071
        registry.values(hive.root())
        assert [n for n in registry.lookup_notes(hive) if said in n]
    default, = _root(lambda root: root.values.append(("", 1, "Я\0б\0".encode(U16))))["values"]
    assert default["note"] == "6 bytes follow the text"                    # two numbers would say REG_EXPAND_SZ
    for raw in ("中\0", "A\0", "ab", "Яя"):                                # text, or no number of a group
        default, = _root(lambda root: root.values.append(("", 1, raw.encode(U16))))["values"]
        assert set(default) == {"name", "type", "data", "default"}


def test_file_renames_keep_their_pairs():
    """PendingFileRenameOperations is pairs, a source and its new name, "" for a deletion: an empty string lost or moved
    gives every later file another's name."""
    pairs = [("\\??\\C:\\a.tmp", ""), ("\\??\\C:\\b.tmp", "!\\??\\C:\\b.dll"), ("\\??\\C:\\用户", ""), ("\\??\\C:\\d", "")]
    listed = [name for pair in pairs for name in pair]
    raw = ("\0".join(listed) + "\0\0").encode(U16)
    assert _value(7, raw) == {"name": "v", "type": "REG_MULTI_SZ", "data": listed}
    for more, said in ((b"\0\0", "4 NULs end the list"), (b"x", "an odd byte follows the text"),
                       (b"\0\0x", "an odd byte follows the text; 4 NULs end the list")):
        value = _value(7, raw + more)
        assert value["data_hex"] == (raw + more).hex() and value["note"].startswith(said)
        assert value["data"][:7] == listed[:7]
    assert _value(7, bytes(4)) == {"name": "v", "type": "REG_MULTI_SZ", "data": []}
    assert "3 NULs end the list" in _value(7, bytes(6))["note"]
