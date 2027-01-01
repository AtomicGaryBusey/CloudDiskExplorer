"""Shortcuts, jump lists and shellbags (cdexp/shortcuts.py, cdexp/shellitems.py).

Every input is built here as bytes, laid out as MS-SHLLINK, the libyal "Jump lists format" and "Windows Shell Item
format" documents, and [MS-CFB] give them; the shellbag hives come from tests/hivewriter.py.
"""

import calendar
import json
import random
import struct
import types
import uuid
from pathlib import Path

import pytest
from workcount import at_most

import hivewriter as hw
from cdexp import files, names, ops, registry, shellitems, shortcuts
from cdexp.index import Index

FT_CREATED = 132_000_000_000_000_000        # 2019-04-14 17:20:00 UTC
FT_ACCESSED = 132_000_000_100_000_000
FT_WRITTEN = 132_000_000_050_000_000
MY_COMPUTER = uuid.UUID("20d04fe0-3aea-1069-a2d8-08002b30309d")
DROID_FILE = uuid.UUID("a1b2c3d4-0e0f-11e9-8000-0800273a4b5c")     # a version 1 GUID: node 08:00:27:3a:4b:5c


def _ns(filetime):
    return (filetime - shortcuts.FILETIME_EPOCH) * 100


def _dos(y, mo, d, h, mi, s):
    return (((y - 1980) << 9) | (mo << 5) | d) | (((h << 11) | (mi << 5) | (s // 2)) << 16)


def _epoch(y, mo, d, h, mi, s):
    return calendar.timegm((y, mo, d, h, mi, s)) * 1_000_000_000


# -- shell items ----------------------------------------------------------------------------------------------

def _item(body: bytes) -> bytes:
    return struct.pack("<H", len(body) + 2) + body


def root_item(guid=MY_COMPUTER) -> bytes:
    return _item(b"\x1f\x50" + guid.bytes_le)


def volume_item(letter="C") -> bytes:
    return _item(b"\x2f" + f"{letter}:\\".encode().ljust(22, b"\0"))


def file_item(short: str, long: str, folder=True, modified=_dos(2019, 4, 14, 10, 0, 0),
              created=_dos(2018, 1, 2, 3, 4, 6), accessed=_dos(2019, 4, 15, 0, 0, 0), reference=None) -> bytes:
    body = bytes([0x31 if folder else 0x32, 0]) + struct.pack("<IIH", 1234, modified, 0x10)
    name = short.encode() + b"\0"
    if len(name) % 2:
        name += b"\0"
    body += name
    ext_start = len(body) + 2        # from the item's start (the size field is 2 bytes)
    version = 8 if reference is not None else 3
    ext = struct.pack("<IIH", created, accessed, 0x14)
    if version >= 7:
        ext += struct.pack("<HQQ", 0, reference, 0)
    ext += struct.pack("<H", 0)                       # localized name offset
    if version >= 8:
        ext += struct.pack("<I", 0)
    ext += long.encode("utf-16-le", "surrogatepass") + b"\0\0"
    ext += struct.pack("<H", ext_start)               # the first extension block's offset
    ext = struct.pack("<HHI", len(ext) + 8, version, 0xBEEF0004) + ext
    return _item(body + ext)


def test_shell_items_names_types_and_times():
    data = root_item() + volume_item() + file_item("SECRET~1", "Secret Plans", reference=(3 << 48) | 4242) \
        + b"\0\0"
    items = list(shellitems.parse_shell_item_list(data))
    assert [i.kind for i in items] == ["ROOT_FOLDER", "VOLUME", "FILE_ENTRY (folder)"]
    assert shellitems.path_of(items) == "My Computer\\C:\\Secret Plans"
    folder = items[2]
    assert folder.modification_time == _epoch(2019, 4, 14, 10, 0, 0)
    assert folder.creation_time == _epoch(2018, 1, 2, 3, 4, 6)
    assert folder.access_time == _epoch(2019, 4, 15, 0, 0, 0)
    assert folder.file_reference == (3 << 48) | 4242
    assert all(i.problem is None for i in items)


@pytest.mark.parametrize("data", [b"\xff\xff\x1f", b"\x03\x00", b"\x05\x00\x31\x00\x00", b"\x02\x00\x02\x00",
                                  file_item("A", "a")[:-9] + b"\0\0"])
def test_damaged_shell_items_do_not_raise(data):
    items = list(shellitems.parse_shell_item_list(data))
    assert len(items) <= 2
    for item in items:
        assert isinstance(item.name, str)


def test_a_huge_list_stops_at_the_cap():
    items = list(shellitems.parse_shell_item_list(_item(b"\x00\x00") * 10_000))
    assert len(items) == shellitems.MAX_ITEMS


def test_a_shell_item_whose_name_holds_half_a_surrogate_pair():
    """Against the Shell's own SHGetNameFromIDList on Windows 11 (2026-12-23): such a name (Windows allows it) cost the
    item its long name, created and accessed times and MFT reference, with no note; a UTF-16 primary name (type 0x35,
    where the file system gave no short name) the whole item."""
    (item,) = shellitems.parse_shell_item_list(file_item("A_B~1", "a\ud83db", reference=(3 << 48) | 4242))
    assert item.name == "a\\uD83Db" and item.problem is None
    assert item.creation_time == _epoch(2018, 1, 2, 3, 4, 6) and item.access_time == _epoch(2019, 4, 15, 0, 0, 0)
    assert item.file_reference == (3 << 48) | 4242
    (item,) = shellitems.parse_shell_item_list(_item(
        b"\x35\0" + struct.pack("<IIH", 0, 0, 0x10) + "\udc00x".encode("utf-16-le", "surrogatepass") + b"\0\0"))
    assert (item.kind, item.name, item.problem) == ("FILE_ENTRY (folder)", "\\uDC00x", None)


def test_a_control_panel_file_or_a_stream_named_with_half_a_surrogate_pair(monkeypatch):
    """As a volume's opening leaves cstruct (names.patch_wchar): the half was given raw, which no UTF-8 file can hold,
    so -o for a CSV or JSON of it stopped."""
    from dissect.cstruct.types.wchar import Wchar

    for method in ("_read_array", "_read_0"):
        monkeypatch.setattr(Wchar, method, Wchar.__dict__[method])          # as they were, after the test
    monkeypatch.setattr(names, "_wchar_patched", False)
    names.patch_wchar()
    cpl = b"\0\0" + struct.pack("<IIIIHH", 0xFFFFFF38, 0, 0, 0, 0, 0) \
        + "a\ud83d.cpl\0Name\0\0".encode("utf-16-le", "surrogatepass")
    (item,) = shellitems.parse_shell_item_list(_item(cpl))
    assert item.name == "<CONTROL_PANEL_CPL_FILE path=a\\uD83D.cpl name=Name comments=>"
    cfb = make_cfb({"2x": make_lnk()}).replace("2x".encode("utf-16-le"), "2\udc00".encode("utf-16-le", "surrogatepass"))
    assert [i.stream for i in shortcuts.read_automatic(cfb, [])[1]] == ["2\\uDC00"]


def test_a_damaged_extension_block_is_said_and_a_clsid_block_gives_no_times():
    good = file_item("SECRET~1", "Secret Plans", reference=(3 << 48) | 4242)
    first = struct.unpack_from("<H", good, len(good) - 2)[0]
    cut = bytearray(good)                                     # its size ends the block inside the long name
    struct.pack_into("<H", cut, first, 50)
    (item,) = shellitems.parse_shell_item_list(bytes(cut))
    assert item.name == "SECRET~1" and item.creation_time == _epoch(2018, 1, 2, 3, 4, 6)
    assert item.file_reference == (3 << 48) | 4242 and "BEEF0004" in item.problem
    struct.pack_into("<H", cut, first, 12)                    # and before its second time
    (item,) = shellitems.parse_shell_item_list(bytes(cut))
    assert item.creation_time is None and "too short for its times" in item.problem
    struct.pack_into("<H", cut, first, 0xFFFF)
    (item,) = shellitems.parse_shell_item_list(bytes(cut))
    assert item.creation_time is None and "does not fit the item" in item.problem
    # 0xBEEF0003, a folder's CLSID: its first eight bytes were given as a created and an accessed time
    body = b"\xb1\0" + struct.pack("<IIH", 0, _dos(2019, 4, 14, 10, 0, 0), 0x10) + b"JUNC\0\0"
    clsid = struct.pack("<HHIII", 26, 3, 0xBEEF0003, _dos(2001, 1, 1, 1, 1, 2), _dos(2002, 2, 2, 2, 2, 2)) + bytes(8)
    (item,) = shellitems.parse_shell_item_list(_item(body + clsid + struct.pack("<H", len(body) + 2)))
    assert (item.creation_time, item.access_time, item.problem) == (None, None, None)
    assert item.modification_time == _epoch(2019, 4, 14, 10, 0, 0)


def test_an_ansi_name_is_read_in_windows_1252():
    """Read as UTF-8 with its other bytes kept, "café" came out caf\\uDCE9, half a surrogate pair no file has. The
    two file entries' names are what SHGetNameFromIDList gives on a Windows 11 whose code page is 1252."""
    entry = struct.pack("<IIH", 0, 0, 0x10)
    for data, name in ((b"\x31\0" + entry + b"caf\xe9\0\0", "café"), (b"\x32\0" + entry + b"\x80\x99z\0", "€™z"),
                       (b"\xc3\x01\0" + b"\\\\srv\\donn\xe9es\0", "\\\\srv\\données"),
                       (b"\x61\0\0\0" + bytes(2) + b"ftp://h/\xe9\0" + bytes(4), "ftp://h/é")):
        (item,) = shellitems.parse_shell_item_list(_item(data))
        assert item.name.rstrip("\0") == name and item.problem is None


def test_an_ansi_name_in_another_code_page_keeps_its_bytes():
    """Five bytes Windows-1252 does not define each became U+FFFD, so a Japanese name's own bytes were lost.
    MultiByteToWideChar gives them as U+0081 and so on."""
    name = "メモ帳ソ".encode("cp932")
    assert b"\x81" in name
    entry = b"\x32\0" + struct.pack("<IIH", 0, 0, 0x10) + name + b"\0\0"
    (item,) = shellitems.parse_shell_item_list(_item(entry))
    link = shortcuts.parse_lnk(_lnk_with(struct.pack("<H", len(name)) + name, 0x4))
    every = shellitems.ansi(bytes(range(256)))
    assert len(set(every)) == 256 and "\ufffd" not in every and every[0x81] == "\x81" and every[0x80] == "€"
    assert item.name == link.description == "".join(every[b] for b in name)


@pytest.mark.parametrize("kind", [0xB1, 0xB2, 0xB5, 0xB6])
def test_a_file_entry_with_a_clsid_is_one_whatever_else_it_is(kind):
    name = "漢x".encode("utf-16-le") + b"\0\0" if kind & 4 else b"KX~1\0\0"
    (item,) = shellitems.parse_shell_item_list(_item(bytes([kind, 0]) + struct.pack("<IIH", 0, 0, 0x10) + name))
    assert (item.name, item.kind) == ("漢x" if kind & 4 else "KX~1", "FILE_ENTRY (folder)" if kind & 1 else
                                      "FILE_ENTRY (file)")


def _profile_item(entry: bytes, extension: bytes) -> bytes:
    """A folder in the user's profile folder (0x74, CFSF), laid out as Windows 11 writes it; built here."""
    data = struct.pack("<IH", 0x46534643, len(entry)) + entry + b"\0\0"
    body = b"\x74\0" + struct.pack("<H", len(data)) + data + shellitems.DELEGATE_ITEM_IDENTIFIER + bytes(16)
    return _item(body + extension + struct.pack("<H", len(body) + 2))


def test_a_folder_in_the_users_profile_has_its_long_name():
    """A shortcut's and a shellbag's "Users Files" folder came out by its short name (PROJEC~1), its long one in the
    BEEF0004 block read and passed over."""
    whole = file_item("PROJEC~1", "Project Data", reference=(3 << 48) | 4242)
    first = struct.unpack_from("<H", whole, len(whole) - 2)[0]
    item, extension = whole[2:first], whole[first:-2]
    items = list(shellitems.parse_shell_item_list(root_item(uuid.UUID("59031a47-3f72-44a7-89c5-5595fe6b30ee"))
                                                  + _profile_item(item, extension)))
    assert shellitems.path_of(items) == "Users Files\\Project Data" and items[1].problem is None
    assert items[1].file_reference == (3 << 48) | 4242
    assert items[1].modification_time == _epoch(2019, 4, 14, 10, 0, 0)
    (bare,) = shellitems.parse_shell_item_list(_profile_item(item, b""))
    assert bare.name == "PROJEC~1"
    wide = b"\x35" + item[1:12] + "漢字".encode("utf-16-le") + b"\0\0"
    (bare,) = shellitems.parse_shell_item_list(_profile_item(wide, b""))
    assert bare.name == "漢字"


def test_a_profile_folders_utf16_name_with_no_end_does_not_raise():
    """One of an odd length raised EOFError from the item's name: no row for that shortcut, and none after it for
    shellbags; one with no NUL ran on into the bytes after the entry."""
    entry = b"\x35\0" + struct.pack("<IIH", 0, 0, 0x10) + b"a\0b\0"
    for name in (entry, entry + b"c"):
        (item,) = shellitems.parse_shell_item_list(_item(b"\x74\0" + struct.pack("<HIH", len(name) + 6, 0x46534643,
                                                                                 len(name)) + name))
        assert item.name == "ab"
    (item,) = shellitems.parse_shell_item_list(_item(b"\x74\0" + struct.pack("<HIH", len(entry) + 6, 0x46534643,
                                                                             len(entry)) + entry + b"xyz\0\0"))
    assert item.name == "ab"


# -- shortcuts --------------------------------------------------------------------------------------------------

def _tracker(machine=b"desktop-7", droid=DROID_FILE) -> bytes:
    volume = uuid.UUID("11111111-2222-3333-4444-555555555555")
    body = struct.pack("<II", 0x58, 0) + machine.ljust(16, b"\0") + volume.bytes_le + droid.bytes_le \
        + volume.bytes_le + droid.bytes_le
    return struct.pack("<II", 8 + len(body), shortcuts.TRACKER_SIGNATURE) + body


def _wstring(text: str) -> bytes:
    return struct.pack("<H", len(text)) + text.encode("utf-16-le")


def make_lnk(local=True, unicode_info=False, tracker=True) -> bytes:
    flags = 0x1 | 0x2 | 0x10 | 0x20 | 0x80
    header = struct.pack("<I16sIIQQQIiIHHII", 0x4C, shortcuts.LINK_CLSID, flags, 0x20, FT_CREATED, FT_ACCESSED,
                         FT_WRITTEN, 52_811, 0, 1, 0, 0, 0, 0)
    ids = root_item() + volume_item() + file_item("SECRET~1.DOC", "secret.docx", folder=False) + b"\0\0"
    if local:
        label = b"EVIDENCE\0"
        volume = struct.pack("<IIII", 16 + len(label), 3, 0x1234ABCD, 0x10) + label
        if unicode_info:
            base_w = "C:\\Users\\x\\séc.docx".encode("utf-16-le") + b"\0\0"
            head_size = 0x24
            volume_at = head_size
            base_at = volume_at + len(volume)
            ansi = b"C:\\Users\\x\\s?c.docx\0"
            suffix_at = base_at + len(ansi)
            base_w_at = suffix_at + 1
            suffix_w_at = base_w_at + len(base_w)
            body = volume + ansi + b"\0" + base_w + b"\0\0"
            info = struct.pack("<9I", head_size + len(body), head_size, 1, volume_at, base_at, 0, suffix_at,
                               base_w_at, suffix_w_at) + body
        else:
            base = b"C:\\Users\\x\\secret.docx\0"
            body = volume + base + b"\0"
            info = struct.pack("<7I", 0x1C + len(body), 0x1C, 1, 0x1C, 0x1C + len(volume), 0,
                               0x1C + len(volume) + len(base)) + body
    else:
        net = b"\\\\SERVER\\share\0"
        device = b"Z:\0"
        cnrl = struct.pack("<5I", 20 + len(net) + len(device), 3, 20, 20 + len(net), 0x20000) + net + device
        suffix = b"plans\\secret.docx\0"
        info = struct.pack("<7I", 0x1C + len(cnrl) + len(suffix), 0x1C, 2, 0, 0, 0x1C, 0x1C + len(cnrl)) + cnrl \
            + suffix
    strings = _wstring("C:\\Users\\x") + _wstring("/q \"x\"")
    extra = (_tracker() if tracker else b"") + b"\0\0\0\0"
    return header + struct.pack("<H", len(ids)) + ids + info + strings + extra


def test_a_shortcut_with_linkinfo_and_a_tracker_block():
    link = shortcuts.parse_lnk(make_lnk())
    assert link.target_path == "C:\\Users\\x\\secret.docx"
    assert link.working_dir == "C:\\Users\\x" and link.arguments == "/q \"x\""
    assert (link.target_created, link.target_accessed, link.target_modified) == \
        (_ns(FT_CREATED), _ns(FT_ACCESSED), _ns(FT_WRITTEN))
    assert link.target_size == 52_811
    assert (link.drive_type, link.volume_serial, link.volume_label) == ("fixed", "1234-ABCD", "EVIDENCE")
    assert link.machine_id == "desktop-7" and link.droid_mac == "08:00:27:3a:4b:5c"
    assert link.id_list_path == "My Computer\\C:\\secret.docx"
    assert link.problems == []


def test_linkinfo_unicode_paths_and_a_network_share():
    assert shortcuts.parse_lnk(make_lnk(unicode_info=True)).target_path == "C:\\Users\\x\\séc.docx"
    link = shortcuts.parse_lnk(make_lnk(local=False, tracker=False))
    assert link.network_share == "\\\\SERVER\\share" and link.device == "Z:"
    assert link.target_path == "\\\\SERVER\\share\\plans\\secret.docx"
    assert link.machine_id is None and link.droid_mac is None


def test_truncated_and_damaged_shortcuts_never_raise_anything_but_value_error():
    data = make_lnk()
    for end in range(len(data)):
        try:
            link = shortcuts.parse_lnk(data[:end])
        except ValueError:
            assert end < shortcuts.HEADER_SIZE
            continue
        assert isinstance(link.problems, list)
    rng = random.Random(7)
    for _ in range(300):
        broken = bytearray(data)
        for _ in range(8):
            broken[rng.randrange(shortcuts.HEADER_SIZE, len(broken))] = rng.randrange(256)
        shortcuts.parse_lnk(bytes(broken))
    with pytest.raises(ValueError):
        shortcuts.parse_lnk(b"\x4c\0\0\0" + bytes(100))


def test_a_block_list_that_never_ends_stops():
    data = make_lnk(tracker=False)[:-4] + struct.pack("<II", 8, 0xA0000001) * 100_000
    link = shortcuts.parse_lnk(data)
    assert link.target_path == "C:\\Users\\x\\secret.docx"


def _raw_string(raw: bytes) -> bytes:
    return struct.pack("<H", len(raw) // 2) + raw


def _lnk_with(strings: bytes, flags: int, extra: bytes = b"\0\0\0\0") -> bytes:
    """A shortcut with string data and extra data only."""
    return struct.pack("<I16sIIQQQIiIHHII", 0x4C, shortcuts.LINK_CLSID, flags, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0) \
        + strings + extra


def test_string_data_is_utf16_whatever_it_holds():
    """Against the Shell's own IShellLinkW on Windows 11 (2026-12-23): half a surrogate pair in one string lost every
    string and the tracker block after them; a first character U+FEFF was dropped, and U+FFFE read the string with its
    bytes swapped, each as if it were a byte order mark."""
    strings = b"".join((_raw_string("a\ud83db".encode("utf-16-le", "surrogatepass")), _wstring("\ufeffC:\\x"),
                        _wstring("\ufffe/c calc")))
    link = shortcuts.parse_lnk(_lnk_with(strings, 0x4 | 0x10 | 0x20 | 0x80, _tracker() + b"\0\0\0\0"))
    assert link.problems == []
    assert link.description == "a\\uD83Db"                 # as the index writes such a name
    assert (link.working_dir, link.arguments) == ("\ufeffC:\\x", "\ufffe/c calc")
    assert link.machine_id == "desktop-7"


def test_a_shortcut_cut_in_its_strings_keeps_what_it_has_and_says_so():
    whole = _lnk_with(_wstring("described") + _wstring("C:\\work") + _wstring("/q now"), 0x4 | 0x10 | 0x20 | 0x80)
    link = shortcuts.parse_lnk(whole[:-10])                      # 4 of the end mark's bytes, 3 of the 6 characters
    assert (link.description, link.working_dir, link.arguments) == ("described", "C:\\work", "/q ")
    assert link.problems == ["the file ends in its arguments (3 of 6 characters)"]
    link = shortcuts.parse_lnk(whole[:-17])                      # inside the arguments' count
    assert link.working_dir == "C:\\work" and link.arguments is None
    assert link.problems == ["the file ends before its arguments"]
    ansi = _lnk_with(struct.pack("<H", 4) + b"caf\xe9", 0x4)
    assert shortcuts.parse_lnk(ansi).description == "café"


LIMITED_STRINGS = [(0x04, "description", "description"), (0x08, "relative_path", "relative path"),
                   (0x10, "working_dir", "working dir"), (0x40, "icon", "icon")]


def _over_limit(name: str, chars: int) -> str:
    return (f"{name} is {chars} characters long; the format allows 260, so other programs may show this shortcut "
            f"differently")


@pytest.mark.parametrize("wide", [True, False], ids=["utf16", "codepage"])
@pytest.mark.parametrize("flag, attr, name", LIMITED_STRINGS, ids=[a for _, a, _ in LIMITED_STRINGS])
def test_a_string_over_the_formats_limit_is_said_and_kept_whole(flag, attr, name, wide):
    """MS-SHLLINK 2.4: each of these strings has at most 260 characters."""
    for chars, notes in ((260, []), (261, [_over_limit(name, 261)])):
        text = "a" * (chars - 1) + "z"
        stored = _wstring(text) if wide else struct.pack("<H", chars) + text.encode("cp1252")
        link = shortcuts.parse_lnk(_lnk_with(stored, flag | (0x80 if wide else 0)))
        assert (getattr(link, attr), link.problems) == (text, notes)


@pytest.mark.parametrize("wide", [True, False], ids=["utf16", "codepage"])
def test_long_arguments_are_not_said(wide):
    """MS-SHLLINK 2.4 puts no limit on COMMAND_LINE_ARGUMENTS."""
    for chars in (261, 5000):
        stored = _wstring("a" * chars) if wide else struct.pack("<H", chars) + b"a" * chars
        link = shortcuts.parse_lnk(_lnk_with(stored, 0x20 | (0x80 if wide else 0)))
        assert (link.arguments, link.problems) == ("a" * chars, [])


def test_the_length_said_is_the_count_the_file_gives():
    """UTF-16 units, as the file counts them: 130 characters outside the BMP and one more are 261."""
    text = "\U0001F600" * 130 + "a"
    link = shortcuts.parse_lnk(_lnk_with(struct.pack("<H", 261) + text.encode("utf-16-le"), 0x84))
    assert (link.description, link.problems) == (text, [_over_limit("description", 261)])


def test_each_string_over_the_limit_has_its_own_note():
    strings = b"".join(_wstring("a" * n) for n in (261, 262, 263, 264, 265))
    link = shortcuts.parse_lnk(_lnk_with(strings, 0x7C | 0x80))
    *notes, other = link.problems
    assert notes == [_over_limit(name, chars) for name, chars in
                     (("description", 261), ("relative path", 262), ("working dir", 263), ("icon", 265))]
    assert other.startswith("Windows takes 260 characters of such a string")


OVER = Path(__file__).parent / "fixtures" / "lnk-over-260"
MEASURED = json.loads((OVER / "expected.json").read_text(encoding="utf-8"))["files"]
NAMES = {"description": "description", "working folder": "working_dir", "arguments": "arguments", "icon": "icon"}


@pytest.mark.parametrize("name", MEASURED)
def test_what_a_shortcut_with_a_string_over_the_limit_runs_is_shown_as_windows_ran_it(name):
    """Files made for it, and what Windows 11 read and ran of them: the command that a reader goes by the counts for is another one."""
    link, made = shortcuts.parse_lnk((OVER / name).read_bytes()), MEASURED[name]
    for said, attr in NAMES.items():
        shown, want = getattr(link, attr), made["windows_read"][said]
        if isinstance(want, dict):                                  # a string over the limit: kept whole
            assert len(shown) > 260 == want["characters"] and shown.startswith(want["starts"])
        else:
            assert shown == want
    word = made["windows_ran"]["word"]
    assert f"(echo {word}&cd)" in link.arguments
    counted = made["by_the_counts"]["arguments"]
    notes = [n for n in link.problems if f'arguments "{counted}"' in n and "what it reads and runs" in n]
    assert len(notes) == (word != "WRITTEN") and len(link.problems) == len(made["over_the_limit"]) + len(notes)


def _hiding(hidden: bytes, after: bytes, *, wide: bool = True) -> bytes:
    """A description of over 260 characters with `hidden` from its 261st on, then `after`."""
    width = 2 if wide else 1
    inside = b"d\0" * 260 if wide else b"d" * 260
    return struct.pack("<H", 260 + len(hidden) // width) + inside + hidden + after


def test_arguments_have_no_limit_of_260_characters():
    """Windows takes them whole: an icon's path inside them, from the 261st on, is part of the command and not the icon."""
    inside = _wstring("C:\\hidden.ico") + "z".encode("utf-16-le") * 40
    link = shortcuts.parse_lnk(_lnk_with(_hiding(inside, _wstring("C:\\shown.ico")), 0x20 | 0x40 | 0x80))
    assert link.icon == "C:\\shown.ico" and len(link.arguments) == 260 + len(inside) // 2 and not any("what it reads and runs" in p for p in link.problems)
    hidden = _hiding(inside, _wstring("C:\\shown.ico"))                          # and so where Windows comes to them inside another text
    link = shortcuts.parse_lnk(_lnk_with(_hiding(hidden, _wstring("/c other") + _wstring("other.ico")), 0x4 | 0x20 | 0x40 | 0x80))
    assert link.icon == "C:\\shown.ico" and len(link.arguments) == 260 + len(inside) // 2


def test_strings_that_end_before_they_are_read_as_windows_does_are_shown_by_their_counts():
    hidden = _wstring("/c hidden") + struct.pack("<H", 9000)                    # an icon that the file has no room for
    link = shortcuts.parse_lnk(_lnk_with(_hiding(hidden, _wstring("/c shown") + _wstring("x.ico")), 0x4 | 0x20 | 0x40 | 0x80))
    assert (link.arguments, link.icon) == ("/c shown", "x.ico")
    assert 'what it then runs is not known' in link.problems[1] and 'arguments "/c hidden"' in link.problems[1]
    assert len(link.problems) == 2


def test_ansi_strings_are_cut_at_the_same_number_of_characters():
    hidden = struct.pack("<H", 9) + b"/c hidden"
    link = shortcuts.parse_lnk(_lnk_with(_hiding(hidden, struct.pack("<H", 8) + b"/c shown", wide=False), 0x4 | 0x20))
    assert link.arguments == "/c hidden" and 'arguments "/c shown"' in link.problems[1]


def test_what_a_note_gives_of_a_string_is_cut():
    hidden = _wstring("/c hidden")
    link = shortcuts.parse_lnk(_lnk_with(_hiding(hidden, _wstring("C:\\" + "s" * 5000 + "\n")), 0x4 | 0x20 | 0x80))
    assert len(link.problems[1]) < 1000 and 'arguments "C:\\sss' in link.problems[1] and "(5004 characters)" in link.problems[1]


def _hidden_target(target: str) -> bytes:
    return struct.pack("<II", 0x314, 0xA0000001) + target.encode().ljust(260, b"\0") + target.encode("utf-16-le").ljust(520, b"\0") + b"\0\0\0\0"


@pytest.mark.parametrize("flag, hidden, after", [(0x4 | 0x20, _wstring("/c hidden"), _wstring("/c shown")),
                                                 (0x40, b"", b"")])          # the last of the strings: no other one is read in another way
def test_blocks_where_windows_comes_to_count_and_the_others_are_kept(flag, hidden, after):
    """The security review's case: a target can be hidden in the icon's text also."""
    hidden += _hidden_target("C:\\hidden.exe")
    link = shortcuts.parse_lnk(_lnk_with(_hiding(hidden, after), flag | 0x80, make_lnk()[-0x64:]))
    assert link.target_path == "C:\\hidden.exe" and link.machine_id == shortcuts.parse_lnk(make_lnk()).machine_id is not None
    note, = [p for p in link.problems if "blocks of extra data" in p]
    assert note.endswith("environment path not found")
    shown = _hidden_target("C:\\shown.exe")
    link = shortcuts.parse_lnk(_lnk_with(_hiding(hidden, after), flag | 0x80, shown))
    assert link.target_path == "C:\\hidden.exe" and any('environment path "C:\\shown.exe"' in p for p in link.problems)


@pytest.mark.parametrize("filler, said", [
    (struct.pack("<II", 8, 0xA0000009) * 64, "more than 64 extra data blocks"),             # the target is after as many as are read
    (struct.pack("<II", 8, 0xB0000009) * 64, "where 64 blocks of extra data were read"),     # of kinds that Windows does not know
    (struct.pack("<II", 8, 0xA0000009) + struct.pack("<II", 8, 0xA0000001), "environment variable block at offset"),
    (struct.pack("<II", 8, 0xA0000009) + struct.pack("<II", 9000, 0xA0000001), "runs past the end of the file")])
def test_blocks_in_an_overlong_text_that_are_not_all_read_are_said(filler, said):
    """The security review's case: a target after many blocks was passed by with no word."""
    link = shortcuts.parse_lnk(_lnk_with(_hiding(filler + _hidden_target("C:\\hidden.exe"), b""), 0x40 | 0x80))
    note, = [p for p in link.problems if "the target and the computer's name can be others than shown" in p]
    assert said in note


@pytest.mark.parametrize("first, cut", [(struct.pack("<II", 1 << 30, 0xA0000001), False), (struct.pack("<II", 1 << 30, 0x00200020), True)])
def test_a_first_block_that_cannot_be_read_is_said(monkeypatch, first, cut):
    """The security review's case: with no block read at all, nothing was said. A kind that Windows knows is no text, and where only the
    start of the data was read, the rest of it can be there."""
    raw = _lnk_with(_hiding(first + b"  " * 500, b""), 0x40 | 0x80)
    if cut:
        monkeypatch.setattr(shortcuts, "MAX_LNK", len(raw) - 100)
    link = shortcuts.parse_lnk(raw)
    assert sum("where 0 blocks of extra data were read, not all of them whole" in p for p in link.problems) == 1


TARGETS = json.loads((OVER / "expected-target.json").read_text(encoding="utf-8"))["files"]


@pytest.mark.parametrize("name", TARGETS)
def test_the_target_that_windows_ran_is_shown_or_said(name):
    """Windows 11 was asked which program it started for each of these files."""
    link, ran = shortcuts.parse_lnk((OVER / name).read_bytes()), TARGETS[name]["windows_ran"]
    said = [p for p in link.problems if p.startswith("its environment variable block names another target: ")]
    if ran["program"] is None:                          # a block that only the stored lengths lead to: nothing ran
        assert link.target_path is None and "names C:\\Windows\\System32\\cmd.exe, but Windows does not read that block" in " ".join(link.problems)
    elif any(p.endswith(". Windows 11 ran that one in a test") for p in said):
        assert f"target: {ran['program']}. Windows" in said[0]
    else:
        assert link.target_path.removeprefix("My Computer\\").lower() == ran["program"].lower()
    assert ran["program"] is None or f"(echo {ran['word']}&cd)" in link.arguments


def test_the_rest_of_an_ordinary_long_text_is_no_damage():
    link = shortcuts.parse_lnk(_lnk_with(_wstring("an icon " * 50), 0x40 | 0x80))
    assert link.problems == [_over_limit("icon", 400)]


def test_a_file_that_ends_in_its_overlong_text_is_read_where_windows_reads_it():
    raw = _lnk_with(_hiding(_hidden_target("C:\\hidden.exe"), b""), 0x40 | 0x80, b"")
    link = shortcuts.parse_lnk(raw[:-2])            # the text's last character is missing
    assert link.target_path == "C:\\hidden.exe" and any("the file ends in its icon" in p for p in link.problems)



def test_the_analyses_rows_carry_the_note_of_a_string_over_the_limit(tmp_path, monkeypatch):
    """lnk, and jumplists of both kinds: in the rows, and so in the CSV and JSON made of them."""
    recent = "/Users/x/AppData/Roaming/Microsoft/Windows/Recent"
    long = _lnk_with(_wstring("d" * 300), 0x84)
    custom = struct.pack("<4i", 2, 1, 0, 2) + struct.pack("<i", 1) + shortcuts.LINK_CLSID + long \
        + struct.pack("<I", shortcuts.CUSTOM_FOOTER)
    session = _session(tmp_path, monkeypatch, {
        f"{recent}/long.lnk": long,
        f"{recent}/AutomaticDestinations/5d696d521de238c3.automaticDestinations-ms":
            make_cfb({"1": long, "DestList": destlist(3, [(1, "C:\\a.txt", FT_CREATED)])}),
        f"{recent}/CustomDestinations/0123456789abcdef.customDestinations-ms": custom})
    for run, count in ((ops.run_lnk, 1), (ops.run_jumplists, 2)):
        rows = list(run(session, types.SimpleNamespace(path=None), lambda m: None).rows)
        assert [(r["description"], r["note"]) for r in rows] == \
            [("d" * 300, _over_limit("description", 300))] * count
        for kind in ("csv", "json"):
            made = "".join(run(session, types.SimpleNamespace(path=None), lambda m: None).render(kind))
            assert made.count(_over_limit("description", 300)) == count


def _environment(named: str) -> bytes:
    return struct.pack("<II", 0x314, 0xA0000001) + named.encode("cp1252", "replace").ljust(
        260, b"\0") + named.encode("utf-16-le").ljust(520, b"\0")


def test_a_target_named_only_by_the_environment_block_is_given():
    """IShellLinkW gives %windir%\\a.exe for this shortcut; target_path was empty, with no note."""
    link = shortcuts.parse_lnk(_lnk_with(b"", 0x280, _environment("%windir%\\é漢.exe") + b"\0\0\0\0"))
    assert (link.target_path, link.problems) == ("%windir%\\é漢.exe", [])
    link = shortcuts.parse_lnk(_lnk_with(b"", 0x80, _environment("%windir%\\a.exe") + b"\0\0\0\0"))
    assert link.target_path == "%windir%\\a.exe" and "flag for that block is not set" in link.problems[0]


@pytest.mark.parametrize("named, same", [
    ("C:\\Users\\Bob\\a.exe", True), ("C:\\users\\%USERNAME%\\a.exe", True), ("%HOMEDRIVE%%HOMEPATH%\\a.exe", True),
    ("%ComSpec%", True), ("%a%\\%b%\\a.exe", True), ("a.exe", False), ("bob\\%x%\\a.exe", False),
    ("C:\\Windows\\%USERNAME%\\a.exe", False),
    ("%x%e", False), ("%a%\\bob\\%b%\\bob\\a.exe", False), ("D:\\Users\\bob\\a.exe", False), ("%x%" * 80 + "\\b.exe", False)])
def test_an_environment_blocks_path_against_the_shell_items(named, same):
    """With no LinkInfo the target is the shell items' path, which starts at My Computer: the same file was said to be
    another, as one with a variable inside its path or two at its start was, and %x%e was taken for any .exe."""
    ids = root_item() + volume_item() + b"".join(file_item(n.upper(), n) for n in ("Users", "bob", "a.exe")) + b"\0\0"
    link = shortcuts.parse_lnk(_lnk_with(struct.pack("<H", len(ids)) + ids, 0x281, _environment(named) + bytes(4)))
    assert link.target_path == "My Computer\\C:\\Users\\bob\\a.exe"
    assert link.problems == ([] if same else [f"its environment variable block names another target: {named}. Windows 11 ran that one in a test"])


@pytest.mark.parametrize("named, note", [
    ("%USERPROFILE%\\Secret.docx", None), ("C:\\users\\x\\secret.docx", None), ("%ProgramFiles%\\evil.exe", "another"),
    ("D:\\users\\x\\secret.docx", "another")])
def test_an_environment_block_that_names_another_target_is_said(named, note):
    data = make_lnk(tracker=False)[:-4] + _environment(named) + _tracker() + b"\0\0\0\0"
    link = shortcuts.parse_lnk(data)
    assert link.target_path == "C:\\Users\\x\\secret.docx" and link.machine_id == "desktop-7"
    assert link.problems == ([] if note is None else [
        f"its environment variable block names another target: {named} (the header's flag for that block is not set). Windows 11 did not run that one in a test"])


def test_a_shortcut_cut_anywhere_says_so():
    """Cut between two blocks, a shortcut lost its tracker (machine_id, droid_mac) with no note."""
    data = make_lnk()
    for end in range(shortcuts.HEADER_SIZE, len(data)):
        assert shortcuts.parse_lnk(data[:end]).problems, end
    assert shortcuts.parse_lnk(data).problems == []


@pytest.mark.parametrize("extra, said", [
    (_tracker() + bytes(4) + b"MZ overlay", "10 byte(s) after its end mark"), (_tracker() + bytes(64), None),
    (b"\x02\0\0\0" + _tracker() + bytes(4), "after its end mark"),
    (struct.pack("<II", 12, 0x1234) + bytes(8), "of no known kind (0x00001234)"),
    (struct.pack("<II", 12, 0xA0000042) + bytes(8), "of no known kind (0xA0000042)"),
    (struct.pack("<II", 0x5C, 0xA0000003) + bytes(0x58), "tracker (machine_id, droid_mac) block at offset 76 is too"),
    (struct.pack("<II", 0x310, 0xA0000001) + bytes(0x30C), "environment variable block at offset 76 is too short"),
    (struct.pack("<II", 8, 0xA0000009) * 70 + _tracker() + bytes(4), "more than 64 extra data blocks")])
def test_extra_data_that_is_not_read_is_said(extra, said):
    problems = shortcuts.parse_lnk(_lnk_with(b"", 0x80, extra)).problems
    assert problems == [] if said is None else len(problems) == 1 and said in problems[0]


def _info(flags=1, volume_at=0x1C, base_at=0x35, network_at=0, suffix_at=0x3E, tail=b"") -> bytes:
    """LinkInfo alone: a VolumeID at 0x1C ("EVIDENCE"), C:\\a.txt at 0x35, the suffix's NUL at 0x3E."""
    body = struct.pack("<IIII", 25, 3, 0x1234ABCD, 0x10) + b"EVIDENCE\0" + b"C:\\a.txt\0" + b"\0" + tail
    return struct.pack("<7I", 0x1C + len(body), 0x1C, flags, volume_at, base_at, network_at, suffix_at) + body


@pytest.mark.parametrize("info, said", [
    (_info(), []), (_info(volume_at=0x3B), ["VolumeID is outside it"]), (_info(volume_at=0), ["VolumeID is outside it"]),
    (_info(base_at=0x400), ["local path is outside it (offset 1024 of 63)"]),
    (_info(tail=b"no end", suffix_at=0x3F), ["path suffix runs past its end"]),
    (_info(suffix_at=0), ["path suffix is given inside a header"]),
    (_info(base_at=4), ["local path is given inside a header"]),
    (_info(flags=2, network_at=0x3A), ["network share is outside it"]),
    (_info(flags=0), ["names neither a volume nor a network share"])],
    ids=["whole", "volume", "volume in the header", "path", "suffix", "suffix in the header", "path in the header",
         "share", "neither"])
def test_what_linkinfo_points_outside_itself_is_said(info, said):
    """Each was left empty with no note: a shortcut with no volume serial looks the same as one that has none."""
    problems = shortcuts.parse_lnk(_lnk_with(info, 0x2 | 0x80)).problems
    assert len(problems) == len(said) and all(s in p for s, p in zip(said, problems)), problems


def test_linkinfos_sizes_and_offsets_are_not_read_as_text():
    """A path suffix at offset 0 put LinkInfo's own size on the end of target_path, as a character, with no note."""
    link = shortcuts.parse_lnk(_lnk_with(_info(suffix_at=0), 0x2 | 0x80))
    assert (link.target_path, link.volume_label) == ("C:\\a.txt", "EVIDENCE")
    label = bytearray(_info())
    struct.pack_into("<I", label, 0x1C + 12, 4)                   # the label's offset: the drive type's
    link = shortcuts.parse_lnk(_lnk_with(bytes(label), 0x2 | 0x80))
    assert link.volume_label == "" and "volume label is given inside a header" in link.problems[0]
    share = struct.pack("<5I", 32, 3, 4, 8, 0x20000) + b"\\\\S\\x\0Z:\0\0\0"
    info = struct.pack("<7I", 0x1C + len(share), 0x1C, 2, 0, 0, 0x1C, 0x1C + len(share) - 1) + share
    link = shortcuts.parse_lnk(_lnk_with(info, 0x2 | 0x80))
    assert (link.network_share, link.device, link.target_path) == (None, None, None)
    assert ["network share" in p or "device name" in p for p in link.problems] == [True, True]


def test_a_shell_item_list_not_read_to_its_end_is_said():
    ids = root_item() + b"\0\0" + volume_item() + b"\0\0"
    link = shortcuts.parse_lnk(_lnk_with(struct.pack("<H", len(ids)) + ids, 0x1 | 0x80))
    assert link.id_list_path == "My Computer" and "its shell items end at 20 of" in link.problems[0]
    items = list(shellitems.parse_shell_item_list(_item(b"\x00\x00") * (shellitems.MAX_ITEMS + 1)))
    assert "more than 512 shell items" in items[-1].problem and items[-2].problem is None
    items = list(shellitems.parse_shell_item_list(_item(b"\x00\x00") * shellitems.MAX_ITEMS + b"\0\0"))
    assert items[-1].problem is None


# -- jump lists -------------------------------------------------------------------------------------------------

def _dest_entry(version, number, path, filetime, pin=-1, count=3, host=b"desktop-7"):
    head = bytes(8) + bytes(16) + DROID_FILE.bytes_le + bytes(32) + host.ljust(16, b"\0")
    head += struct.pack("<IIfQi", number, 0, 1.0, filetime, pin)
    if version >= 2:
        head += struct.pack("<iIQ", -1, count, 0)
    head += struct.pack("<H", len(path)) + path.encode("utf-16-le")
    return head + (b"\0\0\0\0" if version >= 2 else b"")


def destlist(version, entries, count=None):
    body = b"".join(_dest_entry(version, *e) for e in entries)
    return struct.pack("<IIIfIIII", version, len(entries) if count is None else count, 0, 0.0, 2, 0, 5, 0) + body


@pytest.mark.parametrize("version", [1, 3, 4])
def test_destlist_versions(version):
    problems = []
    got_version, entries = shortcuts.parse_destlist(destlist(version, [
        (2, "C:\\b.txt", FT_WRITTEN), (1, "C:\\a.txt", FT_CREATED, 0)]), problems)
    assert got_version == version and problems == []
    assert [(e.entry, e.position, e.path, e.pin) for e in entries] == [(2, 0, "C:\\b.txt", None),
                                                                     (1, 1, "C:\\a.txt", 0)]
    assert entries[0].last_access == _ns(FT_WRITTEN) and entries[0].netbios == "desktop-7"
    assert entries[0].access_count == (None if version == 1 else 3)


def test_damaged_destlists_are_reported():
    problems = []
    _, entries = shortcuts.parse_destlist(destlist(3, [(1, "C:\\a", FT_CREATED)], count=1_000_000), problems)
    assert len(entries) == 1 and any("1000000" in p for p in problems)
    problems = []
    data = destlist(3, [(1, "C:\\a", FT_CREATED)])
    data = data[:32 + 128] + b"\xff\xff" + data[32 + 130:]       # a path of 65,535 characters
    assert shortcuts.parse_destlist(data, problems)[1] == [] and problems
    assert shortcuts.parse_destlist(b"\x01\0", []) == (None, [])


def _property_store(size=60, storages=1) -> bytes:
    return (struct.pack("<I", size) + b"1SPS").ljust(size, b"\x41") * storages + bytes(4)


def _with_store(entry: bytes, store: bytes, size: int | None = None) -> bytes:
    return entry[:-4] + struct.pack("<I", len(store) if size is None else size) + store


def test_a_version_6_destlist_with_property_stores_is_read_whole():
    """Windows 11 build 28000: the 4 bytes after an entry's path are the size of a property store that follows. It was
    read as the next entries: rows of its bytes in place of the real ones."""
    store = _property_store()
    one, two, three = (_dest_entry(6, n, f"C:\\{n}.txt", FT_CREATED + n) for n in (1, 2, 3))
    head = destlist(6, [], count=3)
    problems = []
    data = head + _with_store(one, store) + two + _with_store(three, _property_store(storages=9))
    version, entries = shortcuts.parse_destlist(data, problems)
    assert (version, [(e.entry, e.path, e.last_access) for e in entries]) == \
        (6, [(n, f"C:\\{n}.txt", _ns(FT_CREATED + n)) for n in (1, 2, 3)])
    assert problems == ["DestList: the property stores of 2 entries are not decoded"]
    for size in (len(store) + 1000, 0xFFFFFFFF):
        problems = []
        entries = shortcuts.parse_destlist(head + _with_store(one, store[:-4] + b"\x01\0\0\0", size) + two, problems)[1]
        assert [e.entry for e in entries] == [1] and "runs past the stream" in problems[0]
        assert "counts 3 entries; 1" in problems[-1]
    problems = []                                                # a number there that is no store's size
    entries = shortcuts.parse_destlist(destlist(3, [], count=2) + _with_store(one, b"", 7) + two, problems)[1]
    assert [e.entry for e in entries] == [1, 2] and "not the size of a property store" in problems[0]


def test_a_property_store_whose_size_does_not_fit_makes_no_entries_of_its_bytes():
    """A store passed over by a wrong size gave a row made of its bytes, or of the next entry's, in the place of the
    real one; a store with nothing in it (a size of 4) was taken for a number that is no store's."""
    store = _property_store(storages=3)
    one, two = (_dest_entry(6, n, f"C:\\{n}.txt", FT_CREATED + n) for n in (1, 2))
    head = destlist(6, [], count=2)
    for size in (1, 20, len(store) - 4, len(store) + 20, 0xFFFFFFFF):
        problems = []
        entries = shortcuts.parse_destlist(head + _with_store(one, store, size) + two, problems)[1]
        assert [(e.entry, e.path) for e in entries] == [(1, "C:\\1.txt"), (2, "C:\\2.txt")]
        assert len(problems) == 1 and f"ends after {len(store)} bytes, not the {size} its size says" in problems[0]
    problems = []
    entries = shortcuts.parse_destlist(head + _with_store(one, bytes(4)) + two, problems)[1]
    assert [e.entry for e in entries] == [1, 2] and problems == []
    broken = store[:60] + struct.pack("<I", 61) + store[64:]       # its second storage's size: its own size is used
    entries = shortcuts.parse_destlist(head + _with_store(one, broken) + two, problems)[1]
    assert [e.entry for e in entries] == [1, 2] and "property store is damaged" in problems[0]


SECTOR = 512
END, FREE, FATSECT = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD


def _dir_entry(name, kind, start=END, size=0, left=FREE, right=FREE, child=FREE):
    raw = name.encode("utf-16-le") + b"\0\0"
    return (raw.ljust(64, b"\0") + struct.pack("<HBBIII", len(raw), kind, 1, left, right, child) + bytes(16)
            + struct.pack("<IQQIIH", 0, 0, 0, start, size, 0)).ljust(128, b"\0")


def make_cfb(streams: dict[str, bytes], loop=False) -> bytes:
    """A compound file with every stream in the regular FAT (mini stream cutoff 0, so no mini stream), its directory
    entries a chain of right siblings under the root."""
    names = list(streams)
    data_sectors, fat = [], []
    dir_count = -(-(len(names) + 1) // 4)
    first_data = 1 + dir_count
    starts = {}
    for name in names:
        chunks = [streams[name][i:i + SECTOR] for i in range(0, len(streams[name]), SECTOR)] or []
        starts[name] = first_data + len(data_sectors) if chunks else END
        for i, chunk in enumerate(chunks):
            data_sectors.append(chunk.ljust(SECTOR, b"\0"))
            fat.append(None if i < len(chunks) - 1 else END)
    entries = [_dir_entry("Root Entry", 5, child=1 if names else FREE)]
    for i, name in enumerate(names):
        right = i + 2 if i + 1 < len(names) else (1 if loop else FREE)
        entries.append(_dir_entry(name, 2, starts[name], len(streams[name]), right=right))
    directory = b"".join(entries).ljust(dir_count * SECTOR, b"\0")
    table = [FATSECT] + [i + 2 if i + 1 < dir_count else END for i in range(dir_count)]
    for i, link in enumerate(fat):
        table.append(first_data + i + 1 if link is None else END)
    fat_sector = b"".join(struct.pack("<I", v) for v in table).ljust(SECTOR, b"\xff")
    header = (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(16)
              + struct.pack("<HHHHHHIIIIIIIIII", 0x3E, 3, 0xFFFE, 9, 6, 0, 0, 0, 1, 1, 0, 0, END, 0, END, 0)
              + struct.pack("<I", 0) + b"\xff" * 4 * 108)
    return header + fat_sector + directory + b"".join(data_sectors)


def test_an_automatic_destinations_file():
    lnk = make_lnk()
    data = make_cfb({"1": lnk, "2": lnk, "DestList": destlist(4, [(2, "C:\\b.txt", FT_WRITTEN),
                                                                    (1, "C:\\a.txt", FT_CREATED, 0),
                                                                    (9, "C:\\gone.txt", FT_CREATED)])})
    problems = []
    version, items = shortcuts.read_automatic(data, problems)
    assert version == 4 and problems == []
    assert [(i.stream, i.dest.entry, i.dest.position) for i in items] == [("2", 2, 0), ("1", 1, 1), ("9", 9, 2)]
    assert items[0].link.target_path == "C:\\Users\\x\\secret.docx" and items[1].dest.pin == 0
    assert items[2].link is None and "no stream 9" in items[2].problem


def test_a_version_6_lists_property_store_stream_is_no_entry():
    lists = {"1": make_lnk(), "DestList": destlist(6, [(1, "C:\\a.txt", FT_CREATED)]), "DestListPropertyStore": bytes(4)}
    problems = []
    _, items = shortcuts.read_automatic(make_cfb(lists), problems)
    assert [i.stream for i in items] == ["1"] and problems == []
    lists["DestListPropertyStore"] = struct.pack("<I", 64) + _property_store()
    _, items = shortcuts.read_automatic(make_cfb(lists), problems)
    assert [i.stream for i in items] == ["1"] and "DestListPropertyStore stream (68 bytes)" in problems[0]


def test_a_looping_ole_directory_and_damaged_compound_files():
    lnk = make_lnk()
    problems = []
    _, items = shortcuts.read_automatic(make_cfb({"1": lnk, "DestList": destlist(1, [(1, "C:\\a", FT_CREATED)])},
                                                 loop=True), problems)
    assert len(items) == 1 and items[0].link is not None
    good = make_cfb({"1": lnk, "DestList": destlist(1, [(1, "C:\\a", FT_CREATED)])})
    rng = random.Random(3)
    for _ in range(200):
        broken = bytearray(good)
        for _ in range(6):
            broken[rng.randrange(0, len(broken))] = rng.randrange(256)
        try:
            shortcuts.read_automatic(bytes(broken), [])
        except ValueError:
            pass
    with pytest.raises(ValueError):
        shortcuts.read_automatic(b"not ole" * 100, [])


def test_a_compound_files_lost_streams_are_said():
    """A directory sector of zeros (as a bad sector copies) gave no rows and no note; a stream whose sector chain ends
    before its size was read short with none."""
    lnk = _lnk_with(_wstring("x" * 400), 0x20 | 0x80)               # two sectors
    good = make_cfb({"1": lnk, "DestList": destlist(3, [(1, "C:\\a", FT_CREATED)])})
    problems = []
    assert shortcuts.read_automatic(good[:1024] + bytes(512) + good[1536:], problems) == (None, [])
    assert "OLE root entry is damaged" in problems[0]
    problems = []                                                 # the first stream's entry alone, and so its siblings
    assert shortcuts.read_automatic(good[:1152] + bytes(128) + good[1280:], problems) == (None, [])
    assert problems[0].startswith("OLE directory entry 1 is damaged (type 0,")
    cut = bytearray(good)
    struct.pack_into("<I", cut, 512 + 4 * 2, END)                 # stream 1's first sector (2) is its last
    problems = []
    _, items = shortcuts.read_automatic(bytes(cut), problems)
    assert len(items) == 1 and f"512 of its {len(lnk)} bytes" in problems[0]


def test_a_custom_destinations_file():
    lnk = make_lnk()
    data = struct.pack("<4i", 2, 1, 0, 2) + struct.pack("<i", 2) + shortcuts.LINK_CLSID + lnk \
        + shortcuts.LINK_CLSID + lnk + struct.pack("<I", shortcuts.CUSTOM_FOOTER)
    problems = []
    items = shortcuts.read_custom(data, problems)
    assert problems == [] and len(items) == 2 and items[0].link.machine_id == "desktop-7"
    problems = []
    assert shortcuts.read_custom(data[:200], problems) and any("footer" in p for p in problems)


def _custom_list(*categories) -> bytes:
    """(name, shortcuts) for a custom category, (None, shortcuts) for tasks, (1 or 2, []) for a known category."""
    out = struct.pack("<3I", 2, len(categories), 0)
    for name, links in categories:
        if isinstance(name, int):
            out += struct.pack("<2I", 1, name)
        else:
            out += struct.pack("<I", 2) if name is None else struct.pack("<I", 0) + _wstring(name)
            out += struct.pack("<I", len(links)) + b"".join(shortcuts.LINK_CLSID + link for link in links)
        out += struct.pack("<I", shortcuts.CUSTOM_FOOTER)
    return out


def test_a_custom_list_says_when_it_holds_fewer_shortcuts_than_it_counts():
    """A list cut where a category ends, or with a shortcut's header damaged, gave fewer rows and no note."""
    lnk = make_lnk()
    data = _custom_list(("Récents", [lnk, lnk]), (1, []), (None, [lnk]))
    problems = []
    assert len(shortcuts.read_custom(data, problems)) == 3 and problems == []
    cut = data[:data.rindex(struct.pack("<2I", 2, 1))]           # before the last category: the footer is in place
    assert len(shortcuts.read_custom(cut, problems)) == 2 and "cannot be followed" in problems[0]
    problems = []                                                # bytes after its last category
    assert len(shortcuts.read_custom(data + data[-4:], problems)) == 3 and "cannot be followed" in problems[0]
    problems = []
    broken = data.replace(b"\x4c\0\0\0" + shortcuts.LINK_CLSID, b"\x4d\0\0\0" + shortcuts.LINK_CLSID, 1)
    assert len(shortcuts.read_custom(broken, problems)) == 2
    assert problems == ["its categories count 3 shortcut(s); 2 were read"]
    for end in range(20, len(data)):
        problems = []
        shortcuts.read_custom(data[:end], problems)
        assert problems, end
    problems = []
    assert shortcuts.read_custom(_custom_list(), problems) == [] and problems == []     # Windows' own empty list
    with pytest.raises(ValueError):
        shortcuts.read_custom(b"", [])


def test_app_ids():
    assert shortcuts.app_name("5D696D521DE238C3") == "Google Chrome"
    assert shortcuts.app_name("0123456789abcdef") == "unknown AppID"


# -- shellbags --------------------------------------------------------------------------------------------------

def _bag_hive(depth=0):
    root = hw.Key("ROOT")
    bag = root.key("Software").key("Microsoft").key("Windows").key("Shell").key("BagMRU", 125_000_000_000_000_000)
    bag.value("0", hw.REG_BINARY, root_item() + b"\0\0")
    bag.value("MRUListEx", hw.REG_BINARY, struct.pack("<II", 0, 0xFFFFFFFF))
    computer = bag.key("0", 126_000_000_000_000_000)
    computer.value("0", hw.REG_BINARY, volume_item("E") + b"\0\0")
    computer.value("1", hw.REG_BINARY, volume_item("C") + b"\0\0")
    computer.value("MRUListEx", hw.REG_BINARY, struct.pack("<III", 1, 0, 0xFFFFFFFF))
    drive = computer.key("1", 127_000_000_000_000_000)
    drive.value("0", hw.REG_BINARY, file_item("SECRET~1", "Secret Plans", reference=(2 << 48) | 77) + b"\0\0")
    drive.value("1", hw.REG_BINARY, b"\x05\x00\xff")           # damaged
    deep = drive.key("0")
    for level in range(depth):
        deep.value("0", hw.REG_BINARY, file_item(f"D{level}", f"d{level}") + b"\0\0")
        deep = deep.key("0")
    return hw.hive(root)


def test_shellbags_walk_paths_mru_and_times():
    hive, _ = registry.open_hive(_bag_hive())
    problems = []
    bags = list(shortcuts.walk_bags(hive, shortcuts.NTUSER_BAGS[0], problems))
    assert [(b.path, b.mru_position) for b in bags] == [
        ("My Computer", 0), ("My Computer\\C:\\", 0), ("My Computer\\C:\\Secret Plans", None),
        ("My Computer\\C:\\<UNKNOWN size=0x0003 type=0xff>", None), ("My Computer\\E:\\", 1)]
    plans = bags[2]
    assert "runs past" in bags[3].problem
    assert plans.item_type == "FILE_ENTRY (folder)" and plans.file_reference == (2 << 48) | 77
    assert plans.modified == _epoch(2019, 4, 14, 10, 0, 0) and plans.created == _epoch(2018, 1, 2, 3, 4, 6)
    assert plans.written == _ns(127_000_000_000_000_000)
    assert bags[1].folder_written == _ns(127_000_000_000_000_000) and bags[0].written == _ns(125_000_000_000_000_000)
    assert problems == []


def test_deep_shellbags_stop_at_the_cap():
    hive, _ = registry.open_hive(_bag_hive(depth=shortcuts.MAX_BAG_DEPTH + 5))
    problems = []
    bags = list(shortcuts.walk_bags(hive, shortcuts.NTUSER_BAGS[0], problems))
    assert max(b.path.count("\\") for b in bags) <= shortcuts.MAX_BAG_DEPTH + 2
    assert any("deeper than" in p for p in problems)
    assert list(shortcuts.walk_bags(hive, "No\\Such\\Key", problems)) == []


# -- the commands -----------------------------------------------------------------------------------------------

def _session(tmp_path, monkeypatch, contents):
    rows, dirs = [], {"/"}
    for path in contents:
        parts = path.split("/")
        for i in range(2, len(parts)):
            dirs.add("/".join(parts[:i]))
    for d in sorted(dirs):
        rows.append((d, (d.rsplit("/", 1)[0] or "/") if d != "/" else None, d.rsplit("/", 1)[-1], "dir", 0,
                     len(rows) + 5, 0))
    for path, data in contents.items():
        rows.append((path, path.rsplit("/", 1)[0], path.rsplit("/", 1)[1], "file", len(data), len(rows) + 5, 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    return types.SimpleNamespace(index=ix, case_insensitive=True, disk=None,
                                 volume=types.SimpleNamespace(fs_type="ntfs", label="0"))


def test_a_shortcuts_own_times_are_clock_corrected(tmp_path, monkeypatch):
    """The MCP server's round r1225: lnk had no --clock-corrected. The .lnk file's own times are checked against the
    clock changes; the target's, which another computer can have written, stay as they are, with no note."""
    from cdexp.gui import analysis
    from cdexp.gui.state import ApiError

    session = _session(tmp_path, monkeypatch, {"/Users/x/AppData/Roaming/Microsoft/Windows/Recent/a.lnk": make_lnk()})
    noon = 1_709_294_400 * 10**9                    # 2024-03-01T12:00:00Z
    session.index.db.execute("UPDATE entries SET mtime = ?, btime = ?, atime = ?", (noon, noon, noon + 86400 * 10**9))
    change = {"large": True, "wrong_since": "2024-03-01T06:00:00Z", "old_time": "2024-03-01T18:00:00Z",
              "jump_seconds": -3600.0, "logged_again": 0, "record": 7, "log": "System"}
    monkeypatch.setattr(ops, "run_clock_changes", lambda s, o, l: types.SimpleNamespace(rows=[change], summary={}))
    plain = list(ops.run_lnk(session, types.SimpleNamespace(path=None), lambda m: None).rows)[0]
    result = ops.run_lnk(session, types.SimpleNamespace(path=None, clock_corrected=True), lambda m: None)
    (row,) = result.rows
    assert {k: v for k, v in row.items() if k not in ops.CORRECTED_COLUMNS} == plain
    assert row["time_corrected"].startswith("2024-03-01T11:00:00")
    assert row["clock_note"].count("-3600 s") == 2 and "lnk_created -3600 s" in row["clock_note"]
    assert "lnk_accessed" not in row["clock_note"] and "target" not in row["clock_note"]
    assert "time_corrected,clock_note" in next(iter(result.renderers["csv"](iter(()), {})))
    assert any("target_* times are left" in n for n in result.notes)
    session.volume.fs_type = "fat"
    with pytest.raises(SystemExit, match="NTFS"):
        ops.run_lnk(session, types.SimpleNamespace(path=None, clock_corrected=True), lambda m: None)
    assert analysis.Analyses._options("lnk", {"clock_corrected": True}).clock_corrected is True
    with pytest.raises(ApiError, match="true or false"):
        analysis.Analyses._options("lnk", {"clock_corrected": "yes"})


def test_the_commands_over_an_index(tmp_path, monkeypatch):
    recent = "/Users/x/AppData/Roaming/Microsoft/Windows/Recent"
    contents = {f"{recent}/secret.docx.lnk": make_lnk(), f"{recent}/bad.lnk": b"junk",
                "/Documents and Settings/old/Recent/a.lnk": make_lnk(local=False),
                "/Users/x/Desktop/elsewhere.lnk": make_lnk(),
                "/Users/x/Desktop/Tools/deep/tool on desktop.lnk": make_lnk(),     # a Desktop subfolder (round r1204)
                "/Users/x/AppData/Roaming/Microsoft/Windows/Network Shortcuts/share on server/target.lnk": make_lnk(),
                "/ProgramData/Microsoft/Windows/Start Menu/Programs/tool.lnk": make_lnk(),
                f"{recent}/AutomaticDestinations/5d696d521de238c3.automaticDestinations-ms":
                    make_cfb({"1": make_lnk(), "DestList": destlist(3, [(1, "C:\\a.txt", FT_CREATED)])}),
                "/Users/x/NTUSER.DAT": _bag_hive(),
                "/Users/x/AppData/Local/Microsoft/Windows/UsrClass.dat": hw.hive(hw.Key("ROOT"))}
    session = _session(tmp_path, monkeypatch, contents)
    opts = types.SimpleNamespace(path=None)
    result = ops.run_lnk(session, opts, lambda m: None)
    found = list(result.rows)
    # The MCP server's round r1203: the default reads the Desktops and NetHood too
    assert sorted(r["lnk"].rsplit("/", 1)[1] for r in found) == sorted(
        ["a.lnk", "target.lnk", "bad.lnk", "secret.docx.lnk", "elsewhere.lnk", "tool on desktop.lnk"])
    found = [next(r for r in found if r["lnk"].endswith(n)) for n in ("/a.lnk", "/bad.lnk", "/secret.docx.lnk")]
    assert found[0]["user"] == "old" and found[0]["network_share"] == "\\\\SERVER\\share"
    assert found[2]["volume_serial"] == "1234-ABCD" and found[2]["droid_mac"] == "08:00:27:3a:4b:5c"
    assert found[1]["note"].startswith("not read")
    start = "/ProgramData/Microsoft/Windows/Start Menu/Programs"
    assert result.summary == {"usb_volume": 0, "files": 6, "unreadable": 1, "elsewhere": 1, "elsewhere_by_folder": {start: 1},
                              "covered": "the users' Recent folders (Windows' and Office's, XP's too), Desktops (their "
                                         "subfolders too) and network shortcuts (NetHood)"}
    # The MCP server's round r1110: the default says what it covered, and which shortcuts it left out, by folder
    assert any(n.startswith("not read: 1 other .lnk file(s)") and f"{start} (1)" in n and "--all" in n
               for n in result.notes)
    assert any("the shortcut's own record of the target's volume" in n and '"fixed"' in n for n in result.notes)
    assert not any("Authorized USB" in n or "Leakage" in n for n in result.notes)      # no test case in output
    assert json.loads("".join(result.renderers["json"]([found[2]], {})))["target_path"] == "C:\\Users\\x\\secret.docx"
    named = list(ops.run_lnk(session, types.SimpleNamespace(path=["/Users/x/Desktop"]), lambda m: None).rows)
    assert sorted(r["lnk"] for r in named) == ["/Users/x/Desktop/Tools/deep/tool on desktop.lnk",
                                               "/Users/x/Desktop/elsewhere.lnk"]
    every = ops.run_lnk(session, types.SimpleNamespace(path=None, all=True), lambda m: None)
    assert len(list(every.rows)) == 7 and every.summary["covered"] == "every .lnk on the volume"
    assert every.summary["elsewhere"] is None and every.summary["elsewhere_by_folder"] is None
    assert not any(n.startswith("not read: ") for n in every.notes)
    assert not any("Desktop of" in n or "whether the Desktop" in n for n in result.notes)
    with pytest.raises(SystemExit, match="not both"):
        ops.run_lnk(session, types.SimpleNamespace(path=["/Users"], all=True), lambda m: None)

    jump = list(ops.run_jumplists(session, opts, lambda m: None).rows)
    assert len(jump) == 1 and jump[0]["application"] == "Google Chrome" and jump[0]["entry"] == 1
    assert jump[0]["kind"] == "automatic (DestList v3)" and jump[0]["access_count"] == 3
    assert jump[0]["target_path"] == "C:\\Users\\x\\secret.docx" and jump[0]["pinned"] is False

    bags = list(ops.run_shellbags(session, opts, lambda m: None).rows)
    assert [b["path"] for b in bags][:3] == ["My Computer", "My Computer\\C:\\", "My Computer\\C:\\Secret Plans"]
    assert bags[2]["mft_entry"] == 77 and bags[2]["mft_sequence"] == 2 and bags[2]["user"] == "x"
    csv_text = "".join(ops.run_shellbags(session, opts, lambda m: None).render("csv"))
    assert csv_text.splitlines()[0] == ",".join(ops.SHELLBAG_COLUMNS)
    # The cdexp MCP server's round 29: a zip folder's folder_written read as the zip's open time. Its rows say what
    # that time is, and which time dates an opening (key_written, at MRU position 0 only)
    def zip_bags(hive, root, told):
        for position in (0, 3):
            yield shortcuts.Bag("BagMRU\\1", str(position), position, f"C:\\a.zip\\ppt{position}", "ZIP_CONTENT",
                                1_700_000_000 * 10**9, 1_699_990_000 * 10**9, None, None, None, None)
    monkeypatch.setattr(shortcuts, "walk_bags", zip_bags)
    result = ops.run_shellbags(session, opts, lambda m: None)
    first, other = [b for b in result.rows if b["item_type"] == "ZIP_CONTENT"][:2]
    assert "not when the zip was opened" in first["note"] and "key_written, with this at MRU position 0" in first["note"]
    assert "no time here dates its opening" in other["note"]
    assert any("not when the folder itself was opened" in n for n in result.notes)
    # the shell item's own times: UTC, rounded up to 2 s, and how a FAT volume's local clock got there (the MCP
    # server's round r1221, two runs: whether these were local or UTC was unclear)
    said = next(n for n in result.notes if "item_* are" in n)
    assert "MS-DOS date-times in UTC" in said and "converted that to UTC by the machine's zone" in said
    assert "a copy keeps the modified time" in said


def test_a_file_that_is_not_a_shortcut_says_what_it_holds(tmp_path, monkeypatch):
    """The MCP server's eval round r1205: "not a shortcut" alone left an agent to infer that a deleted .lnk had been
    overwritten. The note now says what the bytes are, and for a deleted file that they may not be its own."""
    recent = "/Users/x/AppData/Roaming/Microsoft/Windows/Recent"
    contents = {f"{recent}/zeros.lnk": bytes(300), f"{recent}/empty.lnk": b"",
                f"{recent}/png.lnk": b"\x89PNG\r\n\x1a\n" + bytes(64), f"{recent}/other.lnk": b"\x01\x02junk" * 8,
                f"{recent}/gone.lnk": b"\x89PNG\r\n\x1a\n" + bytes(64), f"{recent}/good.lnk": make_lnk()}
    session = _session(tmp_path, monkeypatch, contents)
    session.index.db.execute("UPDATE entries SET deleted = 1 WHERE path LIKE '%/gone.lnk'")
    result = ops.run_lnk(session, types.SimpleNamespace(path=None), lambda m: None)
    notes = {r["lnk"].rsplit("/", 1)[1]: r["note"] for r in result.rows}
    assert notes["good.lnk"] is None
    assert notes["zeros.lnk"] == "not read: not a shortcut (no MS-SHLLINK header); its 300 bytes are all zero"
    assert notes["empty.lnk"].endswith("; the file is empty")
    assert "; its bytes are " in notes["png.lnk"] and "PNG" in notes["png.lnk"] and "deleted" not in notes["png.lnk"]
    assert notes["other.lnk"].endswith("are no type cdexp knows; they begin " + (b"\x01\x02junk" * 8)[:16].hex())
    assert "PNG" in notes["gone.lnk"] and notes["gone.lnk"].endswith(
        "a deleted file, whose space may have been used again since: these may not be the shortcut's own bytes")
    assert result.summary["unreadable"] == 5


def test_a_custom_lists_repeated_shortcuts_are_one_row_with_their_count(tmp_path, monkeypatch):
    """The MCP server's eval round r1205: a browser's and Getting Started's custom lists repeat the same task many
    times, and the rows filled the page. The same entry of one file is one row, `times` says how many the file
    holds, and nothing is dropped unsaid; the same entry in another file is that file's own row, and execution's
    count of a program's entries is of the entries, not the rows."""
    recent = "/Users/x/AppData/Roaming/Microsoft/Windows/Recent/CustomDestinations"
    one, other = make_lnk(), make_lnk(local=False)

    def custom(*links):
        return struct.pack("<4i", 2, 1, 0, 2) + struct.pack("<i", len(links)) \
            + b"".join(shortcuts.LINK_CLSID + link for link in links) + struct.pack("<I", shortcuts.CUSTOM_FOOTER)

    contents = {f"{recent}/5d696d521de238c3.customDestinations-ms": custom(one, other, one, one),
                f"{recent}/0123456789abcdef.customDestinations-ms": custom(one)}
    session = _session(tmp_path, monkeypatch, contents)
    result = ops.run_jumplists(session, types.SimpleNamespace(path=None), lambda m: None)
    rows = list(result.rows)
    chrome = [r for r in rows if r["app_id"] == "5d696d521de238c3"]
    assert [r["times"] for r in chrome] == [3, 1] and len(rows) == 3            # in the file's order, first seen
    assert chrome[0]["target_path"] != chrome[1]["target_path"] or chrome[0]["machine_id"] != chrome[1]["machine_id"]
    assert [r["times"] for r in rows if r["app_id"] == "0123456789abcdef"] == [1]
    assert result.summary["repeated"] == 2 and result.summary["files"] == 2
    assert any(n.startswith("2 entry(ies) the same in every column") for n in result.notes)
    assert "times" in ops.JUMPLIST_COLUMNS and ops.JUMPLIST_COLUMNS[-1] == "note"
    alone = ops.run_jumplists(session, types.SimpleNamespace(path=[f"{recent}/0123456789abcdef.customDestinations-ms"]),
                              lambda m: None)
    assert [r["times"] for r in alone.rows] == [1] and alone.summary["repeated"] == 0
    assert not any("the same in every column" in n for n in alone.notes)


def test_gui_kinds_and_features():
    from cdexp.gui import analysis, server

    for kind in ("lnk", "jumplists", "shellbags"):
        assert analysis.KINDS[kind][0] is None and kind in server.FEATURES


def test_custom_destinations_count_every_marker(monkeypatch):
    """Every shortcut marker counts against the cap, parsed or not, and is checked in place before any copy (security
    review: a file of bare CLSIDs made one parse attempt, and one copy of up to 1 MiB, per 16 bytes)."""

    monkeypatch.setattr(shortcuts, "MAX_SHORTCUTS", 1000)
    data = struct.pack("<4i", 2, 0, 0, 0) + shortcuts.LINK_CLSID * 200_000 + struct.pack("<I", shortcuts.CUSTOM_FOOTER)
    problems: list[str] = []
    with at_most(30_000, shortcuts):   # a count: 1,000 markers looked at of 200,000
        assert shortcuts.read_custom(data, problems) == []
    assert any("more than 1000 shortcut markers" in p for p in problems)


# -- shell items the round 15 found undecoded (CFReDS Data Leakage PC, Windows 7) ------------------------------------

# Items inside winter_whether_advisory.zip as Explorer recorded them (BagMRU\1\4\0\0 and its subkey), byte for byte
ZIP_PPT = bytes.fromhex(
    "6a0034fefe070000000000000000000000000000000000000000000000000000100000004e002f0041000000000000003aaa4977000000"
    "000000000000000000030000007f0300003054567700000000ffff000003000000000000007000700074000000000000000000")
ZIP_SLIDES = bytes.fromhex(
    "7800000000000000000000000000000000000000000000000000000000000000100000004e002f00410000000700000064eb3008000000"
    "00000000000000000002000000000000000000000000000000ffff0000060000000400000073006c006900640065007300000070007000"
    "74002f00000000000000")


def _store(fmtid: bytes, pid: int, text: str) -> bytes:
    data = text.encode("utf-16-le") + b"\x00\x00"
    value = struct.pack("<IIBHHI", 17 + len(data), pid, 0, 0x1F, 0, len(text) + 1) + data
    return struct.pack("<I", 24 + len(value) + 4) + b"1SPS" + fmtid + value + bytes(4)


def test_items_inside_a_zip_file_are_named():
    items = list(shellitems.parse_shell_item_list(ZIP_PPT + ZIP_SLIDES + b"\x00\x00"))
    assert [(type(i).__name__, i.name) for i in items] == [("ZIP_CONTENT", "ppt"), ("ZIP_CONTENT", "slides")]
    assert items[1].inner_path == "ppt/slides"
    assert shellitems.path_of(items) == "ppt\\slides"


def _zip_file_item(name: str, parent: str = "", when: str = "05/06/2019  07:08:10", first: int = 0x3A, number: int = 0,
                   ends: bytes = b"\0\0") -> bytes:
    """A file in a zip as Windows 11's Explorer names it (laid out as SHParseDisplayName gave it; built here)."""
    head = bytearray(0x5C)
    head[2] = first
    struct.pack_into("<II", head, 0x08, 5, 0)
    struct.pack_into("<I", head, 0x10, 5)
    head[0x24:0x24 + 2 * len(when)] = when.encode("utf-16-le")
    struct.pack_into("<III", head, 0x50, number, len(name), len(parent))
    body = bytes(head) + name.encode("utf-16-le") + ends + parent.encode("utf-16-le") + ends + bytes(4)
    return struct.pack("<H", len(body)) + body[2:]


@pytest.mark.parametrize("first", [0x3A, 0x00, 0x1F, 0x31, 0x74, 0xB7])
def test_a_file_inside_a_zip_is_named_whatever_its_third_byte(first):
    """Only a folder in a zip was known (0xFFFF at 0x50, where a file has its number): a file was <UNKNOWN>, or, by its
    left-over third byte, a root folder with a GUID of its own bytes or a folder with no name."""
    (item,) = shellitems.parse_shell_item_list(_zip_file_item("ghij.txt", "dir1/dir2/", first=first, number=7))
    assert (item.kind, item.name, item.inner_path) == ("ZIP_CONTENT", "ghij.txt", "dir1/dir2/ghij.txt")


def test_an_item_that_only_resembles_a_zips_file_is_not_one():
    for item in (_zip_file_item("a.txt", when="05-06-2019  07:08:10"), _zip_file_item("a.txt", ends=b"xx")):
        assert next(shellitems.parse_shell_item_list(item)).kind == "UNKNOWN"
    whole = _zip_file_item("a.txt", "b/")
    for at in (0x5C + 10, 0x5C + 10 + 2 + 4):                 # the NUL of the name alone, then of the path alone
        assert next(shellitems.parse_shell_item_list(whole[:at] + b"xx" + whole[at + 2:])).kind == "UNKNOWN"
    for size in range(3, len(whole)):                         # cut anywhere: never raises
        assert isinstance(next(shellitems.parse_shell_item_list(struct.pack("<H", size) + whole[2:size])).name, str)


def test_an_installed_app_is_named_by_its_appusermodelid():
    """SHGetNameFromIDList's parsing name for the item; it was <UNKNOWN0 0x53f>, in target_path too."""
    applications = root_item(uuid.UUID("4234d49b-0245-4df3-b780-3893943456e1"))
    app = "Example.App_8wekyb3d8bbwe!App"
    # System.AppUserModel.ID: {9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}, 5
    fmtid = uuid.UUID("9f4c2855-9f79-4b39-a8d0-e1d42de1d5f3").bytes_le
    for store, name in ((_store(fmtid, 5, app), app), (b"", "<APPLICATION>")):
        data = b"\0\0" + struct.pack("<H4sH", len(store) + 8, b"APPS", len(store)) + bytes(8) + store + bytes(4)
        link = shortcuts.parse_lnk(_lnk_with(struct.pack("<H", len(applications + _item(data)) + 2) + applications
                                             + _item(data) + b"\0\0", 0x1 | 0x80))
        assert link.target_path == "Applications\\" + name and link.problems == []


def test_library_items_get_their_names():
    library = uuid.UUID("491e922f-5643-4af4-a7eb-4e7a138d8174").bytes_le     # FOLDERID_VideosLibrary
    head = struct.pack("<HBBHIHH", 0, 0, 0, 0, 0x23FEBBEE, 0, 16) + library
    item = struct.pack("<H", len(head)) + head[2:]
    assert shellitems.parse_shell_item_list(item + b"\x00\x00").__next__().name == "Videos library"
    store = _store(shellitems.FMTID_STORAGE, shellitems.PID_STG_NAME, "Sample Videos")
    head = struct.pack("<HBBHIHH", 0, 0, 0, 0, 0x10141981, len(store), 2) + b"\x00\x00" + store
    item = struct.pack("<H", len(head)) + head[2:]
    assert next(shellitems.parse_shell_item_list(item + b"\x00\x00")).name == "Sample Videos"


def test_a_saved_search_view_gives_its_caption():
    caption = "Search Results in Authorized USB (E:)"
    body = struct.pack("<HBBHIHH", 0, 0x1F, 0, 0, 0x23A3DFD5, 0, 2) + b"\x00\x00" + bytes(40) + \
        shellitems.SEARCH_CAPTION + struct.pack("<H", len(caption)) + caption.encode("utf-16-le") + bytes(8)
    item = struct.pack("<H", len(body)) + body[2:]
    assert next(shellitems.parse_shell_item_list(item + b"\x00\x00")).name == f"<{caption}>"


def test_app_ids_are_computed_from_programs_paths():
    """The cdexp MCP server's round 14: Office AppIDs such as 47bb2136fda3f1ed were "unknown AppID". The CRC-64 is
    checked against published pairs, then Office's AppIDs are computed from its usual paths."""
    assert shortcuts.app_id_of("Microsoft.InternetExplorer.Default") == "28c8b86deab549a1"
    assert shortcuts.app_id_of("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\notepad.exe") == "9b9cdc69c1c24e2b"
    assert shortcuts.app_id_of("{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}\\Microsoft Office\\Office14\\WINWORD.EXE") \
        == "a7bd71699cd38d1c"                                   # Word 2010 (32-bit) in Eric Zimmerman's list
    assert shortcuts.app_name("47bb2136fda3f1ed") == "Microsoft Word 2013 (64-bit; computed from its path)"
    assert shortcuts.app_name("69bacc0499d41c4").startswith("Microsoft Excel 2013")   # its leading zero dropped
    assert shortcuts.app_name("6d2bac8f1edf6668") == "Microsoft Outlook 2013 (computed from its AppUserModelID)"
    assert shortcuts.app_name("12dc1ea8e34b5a6") == "Microsoft Paint 6.1"
    assert shortcuts.app_name("0123456789abcdef") == "unknown AppID"
    # The MCP server's round r1110, item 8: IE 11 was named "Internet Explorer 8 / 9". Its AppID is its
    # AppUserModelID's, which IE 8 to 11 share, so no version is named
    assert shortcuts.app_name("28c8b86deab549a1").startswith("Internet Explorer 8 to 11 (its AppUserModelID")
    assert shortcuts.app_name("5cba76820e941dfe") == ("Internet Explorer (32-bit, any version) (computed from "
                                                      "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}\\Internet Explorer\\"
                                                      "iexplore.exe)")


def _mtp(signature: int, counts_at: int, strings: list[str], extra_counts: int = 0, times=(0, 0)) -> bytes:
    """An MTP shell item laid out as on the Africa DFIR CTF 2021 Windows 10 image (built here, not copied)."""
    head = bytearray(counts_at)
    struct.pack_into("<HBBHI", head, 0, 0, 0, 0, 0, signature)
    if counts_at >= 0x2A:                                       # a file entry: its two FILETIMEs
        struct.pack_into("<QQ", head, 0x1A, *times)
    counts = b"".join(struct.pack("<I", len(s) + 1) for s in strings) + struct.pack("<I", 7) * extra_counts
    body = bytes(head) + counts + b"".join(s.encode("utf-16-le") + b"\x00\x00" for s in strings) + bytes(8)
    return struct.pack("<H", len(body)) + body[2:]


def test_mtp_volumes_and_folders_are_named():
    """The cdexp MCP server's round 16: phone folders came out <MTP_VOLUME>\\<MTP_FILE_ENTRY>, and its agent decoded
    DCIM\\Camera by hand."""
    created, modified = 132_349_000_000_000_000, 132_642_000_000_000_000           # 2020, then 2021
    volume = _mtp(0x10312005, 0x26, ["Internal storage", "SID-{10001,,22687535104}", "Generic hierarchical"],
                  extra_counts=1)
    folder = _mtp(0x07192006, 0x3E, ["Camera", "Camera", "{608B15B9-1FD7-B73A-0000-000000000000}"],
                  times=(created, modified))
    unset = _mtp(0x07192006, 0x3E, ["DCIM", "DCIM", "{1}"], times=(5 * 10 ** 7, modified))
    items = list(shellitems.parse_shell_item_list(volume + folder + unset + b"\x00\x00"))
    assert [i.name for i in items] == ["Internal storage", "Camera", "DCIM"]
    assert items[1].creation_time == shortcuts.filetime_ns(created)
    assert items[1].modification_time == shortcuts.filetime_ns(modified)
    assert items[2].creation_time is None                       # a FILETIME near 1601: the phone sent no time


def test_a_folder_at_bagmrus_top_level_is_on_the_desktop():
    """The cdexp MCP server's round 16: "S data\\Secret Project Data\\..." had no root, so the agent called its
    location undetermined; BagMRU's top level is the Desktop's."""
    root = hw.Key("ROOT")
    bag = root.key("Software").key("Microsoft").key("Windows").key("Shell").key("BagMRU")
    bag.value("0", hw.REG_BINARY, root_item() + b"\0\0")
    bag.value("1", hw.REG_BINARY, file_item("SDATA~1", "S data") + b"\0\0")
    bag.key("1").value("0", hw.REG_BINARY, file_item("SECRET~1", "Secret Project Data") + b"\0\0")
    hive, _ = registry.open_hive(hw.hive(root))
    paths = [b.path for b in shortcuts.walk_bags(hive, shortcuts.NTUSER_BAGS[0], [])]
    assert paths == ["My Computer", "Desktop\\S data", "Desktop\\S data\\Secret Project Data"]


def test_a_network_shares_unc_name_starts_the_path_again():
    """The cdexp MCP server's round 17: `Network\\10.11.11.128\\\\\\10.11.11.128\\secured_drive\\...`, the share's
    UNC name joined under the shell's Network\\server."""
    from cdexp import shellitems

    named = [types.SimpleNamespace(name=n) for n in ("Network", "10.11.11.128", "\\\\10.11.11.128\\secured_drive",
                                                     "Common Data")]
    assert shellitems.path_of(named[:2]) == "Network\\10.11.11.128"
    assert shellitems.path_of(named) == "\\\\10.11.11.128\\secured_drive\\Common Data"
    assert shellitems.path_of([types.SimpleNamespace(name="C:\\"), types.SimpleNamespace(name="x")]) == "C:\\x"


# The Africa DFIR CTF 2021 Windows 10 image's shellbag item for its phone (UsrClass.dat, BagMRU\1, value 4): a delegate
# item whose data holds the name Explorer showed and the device's interface path. Read as a delegate's struct, its
# shell identifier came out 2 bytes off ({6d3cba28-...}) and the phone was unnamed.
PHONE_ITEM = bytes.fromhex(
    "5e012e003801062031080300000000000000030000006800000001000000060000005000000000004c00470020005100370000005c005c00"
    "3f005c0075007300620023007600690064005f00310030003000340026007000690064005f00360033003300650023006c006d0071003700"
    "320035006b00320063003100620037003200610023007b00360061006300320037003800370038002d0061003600660061002d0034003100"
    "350035002d0062006100380035002d006600390038006600340039003100640034006600330033007d0000000d00000003d5150c17d0ce47"
    "90167b3f978721cc020000009a97d42643e626469e2b736dc0c92fdc0c0000001f0000000c0000004c0047002000510037000000932d058f"
    "caabc54fa5acb01df4dbe59802000000480000006b46ea08a4e33643a1f3a44d2b5c438c0000741a595e96dfd3488d671733bcee28ba3c6d"
    "783575b0b94988dd029876e11c010000")


def test_a_phone_in_explorer_is_named_and_tied_to_its_usb_device():
    """The cdexp MCP server's round 23, item 9: tie an MTP shellbag entry to its usb portable_devices row."""
    (item,) = list(shellitems.parse_shell_item_list(PHONE_ITEM))
    assert isinstance(item, shellitems.DELEGATE) and item.name == "LG Q7"
    assert str(item.shell_identifier) == "35786d3c-b075-49b9-88dd-029876e11c01"
    assert item.device == "USB\\VID_1004&PID_633E\\LMQ725K2C1B72A"          # usb's row: serial LMQ725K2C1B72A


@pytest.mark.parametrize("name", ["\u0422\u0435\u043b\u0435\u0444\u043e\u043d", "\u624b\u673a", "Galaxy \u0410\u043d\u043d\u044b", "LG \U0001f4f1"])
def test_a_phone_named_in_another_script_keeps_its_name(name):
    """The name was looked for as a run of ASCII text: one in another script was left out, a mixed one cut short."""
    old, new = "LG Q7\0".encode("utf-16-le"), (name + "\0").encode("utf-16-le")
    at = PHONE_ITEM.index(old)
    body = bytearray(PHONE_ITEM[:at] + new + PHONE_ITEM[at + len(old):-2])      # -2: the list's end
    struct.pack_into("<H", body, 0, len(body))
    struct.pack_into("<H", body, 4, struct.unpack_from("<H", PHONE_ITEM, 4)[0] + len(new) - len(old))
    struct.pack_into("<I", body, 0x1E, len(new) // 2)
    (item,) = list(shellitems.parse_shell_item_list(bytes(body) + b"\0\0"))
    assert isinstance(item, shellitems.DELEGATE) and item.name == name
    assert item.device == "USB\\VID_1004&PID_633E\\LMQ725K2C1B72A"


def test_the_device_reaches_every_folder_below_it():
    root = hw.Key("UsrClass")
    bags = root.key("Local Settings").key("Software").key("Microsoft").key("Windows").key("Shell").key("BagMRU")
    bags.value("MRUListEx", hw.REG_BINARY, struct.pack("<2I", 0, 0xFFFFFFFF)).value("0", hw.REG_BINARY, PHONE_ITEM)
    bags.key("0").value("MRUListEx", hw.REG_BINARY, struct.pack("<2I", 0, 0xFFFFFFFF)) \
        .value("0", hw.REG_BINARY, file_item("DCIM", "DCIM") + b"\0\0")
    hive, _ = registry.open_hive(hw.hive(root))
    found = list(shortcuts.walk_bags(hive, shortcuts.USRCLASS_BAGS[0], []))
    assert [(b.path, b.device) for b in found] == [
        ("LG Q7", "USB\\VID_1004&PID_633E\\LMQ725K2C1B72A"),
        ("LG Q7\\DCIM", "USB\\VID_1004&PID_633E\\LMQ725K2C1B72A")]


def test_shell_folder_names_are_whole_lower_case_guids_and_name_the_ones_a_registry_gave():
    """shellitems.SHELL_FOLDERS: a key that is not a lower-case GUID never matches (the lookup is by str(UUID)), so
    a mistyped one would silently name nothing. A few of the names read from a Windows 11 registry (2026-12-05)."""
    import re
    import uuid

    from cdexp import shellitems

    for key, name in shellitems.SHELL_FOLDERS.items():
        assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", key) and str(uuid.UUID(key)) == key, key
        assert name and name == name.strip()
    named = shellitems._guid_name
    assert named(uuid.UUID("018D5C66-4533-4307-9B53-224DE2ED1FE6")) == "OneDrive"
    assert named(uuid.UUID("a8cdff1c-4878-43be-b5fd-f8091c1c60d0")) == "Documents"
    assert named(uuid.UUID("7007acc7-3202-11d1-aad2-00805fc1270e")) == "Network Connections"
    assert named(uuid.UUID("20d04fe0-3aea-1069-a2d8-08002b30309d")) == "My Computer"            # as before
    unknown = uuid.UUID("ed228fdf-9ea8-4870-83b1-96b02cfe0d52")        # not in that registry: left as its GUID
    assert named(unknown) == "{ed228fdf-9ea8-4870-83b1-96b02cfe0d52}"


def test_a_shortcut_to_a_volume_windows_recorded_names_its_usb_device(tmp_path, monkeypatch):
    """The evaluation round r1203: shortcuts' volume serials were matched against `usb` by hand. usb_volume gives the
    EMDMgmt volume with the shortcut's serial, its label and its paired device with how it was paired; the examined
    volume's own serial, which EMDMgmt lists too (the Data Leakage PC's C:, CA0C-7A48), is said to be that, and not
    counted; a serial EMDMgmt does not have gets nothing."""
    from cdexp import volmeta, winsys

    recent = "/Users/x/AppData/Roaming/Microsoft/Windows/Recent"
    session = _session(tmp_path, monkeypatch, {f"{recent}/secret.docx.lnk": make_lnk()})
    usb_finding = {"devices": [{"key": "k", "serial": "4C530012450531101593", "friendly_name": "SanDisk Cruzer Fit USB Device"}],
                   "volume_names": [{"volume_serial": "1234-ABCD", "label": "Authorized USB",
                                     "device_serial": "4C530012450531101593", "device_key": "k",
                                     "paired_by": "time, not proven: EMDMgmt written 1.5 s from the device's first "
                                                  "install", "unpaired": None}]}
    monkeypatch.setattr(winsys, "find_usb", lambda volume, disk, index: [usb_finding])
    for own, want, counted in (("CA0C-7A48", "EMDMgmt: label 'Authorized USB'; device 4C530012450531101593 (SanDisk "
                                "Cruzer Fit USB Device), paired by time, not proven", 1),
                               ("1234-abcd", None, 0)):
        monkeypatch.setattr(volmeta, "read", lambda volume, own=own: {"fields": {"serial": own}})
        result = ops.run_lnk(session, types.SimpleNamespace(path=None), lambda m: None)
        (row,) = list(result.rows)
        if want:
            assert row["usb_volume"].startswith(want), row["usb_volume"]
        else:
            assert "the volume examined has this serial" in row["usb_volume"] and "4C53" in row["usb_volume"]
        assert result.summary["usb_volume"] == counted
        assert row["usb_pairing"] == "by serial, with a device"          # EMDMgmt's record names the device
    # a jump list's entries are shortcuts too
    jump = f"{recent}/AutomaticDestinations/5d696d521de238c3.automaticDestinations-ms"
    session = _session(tmp_path, monkeypatch, {jump: make_cfb({"1": make_lnk(),
                                                                "DestList": destlist(3, [(1, "C:\\a.txt", FT_CREATED)])})})
    monkeypatch.setattr(volmeta, "read", lambda volume: {"fields": {"serial": "CA0C-7A48"}})
    result = ops.run_jumplists(session, types.SimpleNamespace(path=None), lambda m: None)
    (row,) = [r for r in result.rows if r["volume_serial"]]
    assert row["usb_volume"].startswith("EMDMgmt: label 'Authorized USB'; device 4C530012450531101593")
    assert result.summary["usb_volume"] == 1
    session = _session(tmp_path, monkeypatch, {f"{recent}/secret.docx.lnk": make_lnk()})
    usb_finding["volume_names"][0]["volume_serial"] = "0000-0001"
    monkeypatch.setattr(volmeta, "read", lambda volume: {"fields": {"serial": "CA0C-7A48"}})
    (row,) = list(ops.run_lnk(session, types.SimpleNamespace(path=None), lambda m: None).rows)
    assert row["usb_volume"] is None and row["usb_pairing"] is None


def test_a_cd_burning_shell_item_is_named():
    """The CD burning staging area's shell item (signature 0x4D677541) has no name of its own: it is said what it is,
    not "<CDBURN>" (TODO's unnamed shell items, 2026-12-12)."""
    data = root_item() + _item(b"\x00\x00" + struct.pack("<III", 0x4D677541, 0, 0)) + b"\x00\x00"
    items = list(shellitems.parse_shell_item_list(data))
    assert type(items[-1]).__name__ == "CDBURN"
    assert items[-1].name == "CD Burning (files waiting to be written to a disc)"


def test_a_control_panel_item_is_named_as_windows_names_it():
    """TODO's unnamed Control Panel shell items: their CLSIDs, as Windows 11's ControlPanel\\NameSpace names them (read
    there by the RTX session, 2026-12-12), name the item; one not in the table keeps its GUID."""
    import uuid

    def item(guid):
        return _item(b"\x71\x00" + b"\x00" * 10 + uuid.UUID(guid).bytes_le)
    data = root_item() + item("74246bfc-4c96-11d0-abef-0020af6b0b7a") + b"\x00\x00"
    items = list(shellitems.parse_shell_item_list(data))
    assert type(items[-1]).__name__ == "CONTROL_PANEL" and items[-1].name == "Device Manager"
    data = root_item() + item("a8a91a66-3a7d-4424-8d24-04e180695c7a") + b"\x00\x00"
    assert list(shellitems.parse_shell_item_list(data))[-1].name == "Devices and Printers"
    data = root_item() + item("00000000-1111-2222-3333-444444444444") + b"\x00\x00"
    assert "00000000-1111-2222-3333-444444444444" in list(shellitems.parse_shell_item_list(data))[-1].name


def test_a_shortcuts_volume_is_paired_by_label_where_emdmgmt_has_no_record(tmp_path, monkeypatch):
    """The MCP server's round r1218 (W10 r1 item 8, r3 item 11): Windows 10 kept no EMDMgmt record of the HACKPLANET
    volume, and its shortcuts were matched to the LGE USB Drive by hand through Windows Portable Devices. Where no
    EMDMgmt volume has the serial and exactly one portable device's volume has the shortcut's label, that device is
    named, said as by label only; two devices with the label give nothing."""
    from cdexp import volmeta, winsys

    recent = "/Users/x/AppData/Roaming/Microsoft/Windows/Recent"
    session = _session(tmp_path, monkeypatch, {f"{recent}/IMG_0560.JPG.lnk": make_lnk()})
    monkeypatch.setattr(volmeta, "read", lambda volume: {"fields": {"serial": "CA0C-7A48"}})
    one = {"devices": [], "volume_names": [], "portable_devices": [
        {"kind": "volume", "friendly_name": "EVIDENCE", "device_serial": "AA00000000000873"},
        {"kind": "device (MTP)", "friendly_name": "EVIDENCE", "device_serial": "PHONE1"}]}
    monkeypatch.setattr(winsys, "find_usb", lambda volume, disk, index: [one])
    result = ops.run_lnk(session, types.SimpleNamespace(path=None), lambda m: None)
    (row,) = list(result.rows)
    assert row["usb_volume"].startswith("Windows Portable Devices: a volume labelled 'EVIDENCE' on device "
                                        "AA00000000000873, paired by label only, likely, not proven")
    assert result.summary["usb_volume"] == 1
    # how sure, in a short field of its own (the MCP server's round r1221: the end of usb_volume's text, cut off)
    assert row["usb_pairing"] == "by label only: likely, not proven"
    two = dict(one, portable_devices=one["portable_devices"] + [
        {"kind": "volume", "friendly_name": "EVIDENCE", "device_serial": "BB11"}])
    monkeypatch.setattr(winsys, "find_usb", lambda volume, disk, index: [two])
    (row,) = list(ops.run_lnk(session, types.SimpleNamespace(path=None), lambda m: None).rows)
    assert row["usb_volume"] is None and row["usb_pairing"] is None


def _desktop_at(place, kind=hw.REG_SZ):
    hive = hw.Key("ROOT")
    key = hive
    for part in shortcuts.SHELL_FOLDERS.split("\\"):
        key = key.key(part)
    key.value("Desktop", kind, place)
    return hw.hive(hive)


@pytest.mark.parametrize("place,moved", [
    ("%USERPROFILE%\\Desktop", False), ("C:\\Users\\ann\\OneDrive - Contoso\\Desktop", False), ("%USERPROFILE%\\OneDrive\\Bureau", True),
    ("D:\\Users\\ann\\Desktop", True), ("\\\\server\\home\\ann\\Desktop", True), ("C:\\Users\\ann\\Desktop\\..\\..\\..\\Temp", True), ("", False)])
def test_where_an_accounts_desktop_is(place, moved):
    from cdexp import registry

    assert shortcuts.moved_desktop(registry.open_hive(_desktop_at(place))[0], "/Users/ann/NTUSER.DAT") == (place if moved else None)


def test_lnk_reads_a_desktop_in_onedrive_and_names_one_that_was_moved(tmp_path, monkeypatch):
    """The Windows audit of 2027-01-01: `lnk` said that the Desktops were read, and passed by those that OneDrive keeps."""
    session = _session(tmp_path, monkeypatch, {
        "/Users/ann/OneDrive - Contoso/Desktop/Tools/a.lnk": make_lnk(), "/Users/bob/OneDrive/Desktop/b.lnk": make_lnk(),
        "/Users/bob/OneDrive/Documents/c.lnk": make_lnk(), "/Work/Bureau/d.lnk": make_lnk(),
        "/Users/ann/NTUSER.DAT": _desktop_at("%USERPROFILE%\\OneDrive - Contoso\\Desktop"), "/Users/bob/NTUSER.DAT": _desktop_at("C:\\Work\\Bureau"),
        "/Users/kim/NTUSER.DAT": b"no hive", "/copies/x/NTUSER.DAT": _desktop_at("E:\\"),
        "/Users/ann/backup/NTUSER.DAT": _desktop_at("F:\\")})
    result = ops.run_lnk(session, types.SimpleNamespace(path=None), lambda m: None)
    assert sorted(r["lnk"][-5:] for r in result.rows) == ["a.lnk", "b.lnk"] and result.summary["elsewhere"] == 2
    said = [n for n in result.notes if "Desktop of" in n]
    assert len(said) == 2 and said[0].startswith("not read: the Desktop of bob, which its registry says is at C:\\Work\\Bureau: give that folder as PATH")
    assert said[1].startswith("whether the Desktop of 1 account(s) was moved is not known (kim)")
    named = ops.run_lnk(session, types.SimpleNamespace(path=["/Work/Bureau"]), lambda m: None)
    assert [r["lnk"] for r in named.rows] == ["/Work/Bureau/d.lnk"] and not any("Desktop of" in n for n in named.notes)
