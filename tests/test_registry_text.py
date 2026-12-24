"""Registry text in any script, as behaviour: through registry.open_hive, `cdexp reg --json`, the GUI's registry route
and analyses that read a hive. Windows keeps text as UTF-16-LE, whatever its first character is, and a "compressed" name
as one byte a character (each UTF-16 unit's low byte: Latin-1). dissect.regf 3.14 guessed 8-bit text from the first two
bytes, so a value starting past U+00FF was garbled and cut short, with nothing said.

The hives are hivewriter's, their bytes given as Windows stores them (checked with regipy below).
"""

import json
import struct
from types import SimpleNamespace

import pytest

import hivewriter as hw
from cdexp import cli, files, registry

REG_EXPAND_SZ, REG_MULTI_SZ = 2, 7
SCRIPTS = {"russian": "Привет мир", "chinese": "北京测试", "polish": "Łódź", "japanese": "日本語", "hebrew": "עברית",
           "arabic": "مرحبا", "greek": "Ωμέγα", "korean": "서울", "thai": "ภาษาไทย",
           "low byte zero": "一二", "emoji": "\U0001f600 ok", "french": "Éric", "mixed": "C:\\Users\\Иван\\файл.txt"}
# Characters whose bytes are all printable ASCII, so that the same bytes read as 8-bit letters. "元年" is a value every
# Windows 10 has (Control\\Nls\\Calendars\\Japanese, InitialEraYear)
ALIKE = {"元年": "CQt^", "時": "Bf", "整": "te", "单": "US", "てすと": "f0Y0h0"}


def wide(text: str) -> bytes:
    return text.encode("utf-16-le")


def value_of(kind: int, data: bytes):
    """One value as `reg` gives it, from a hive that holds it."""
    root = hw.Key("ROOT")
    root.key("K").value("V", kind, data) if kind != hw.REG_SZ else root.key("K").values.append(("V", kind, data))
    hive, _ = registry.open_hive(hw.hive(root))
    shown, = registry.key_json(hive, "K")["values"]
    read = registry.values(registry.open_path(hive, "K"))["V"]
    assert read == shown["data"]                          # the analyses' reader and `reg` agree
    return read


def named(blob: bytes, compressed: bool, of_key: bool):
    """The name a key or value with these name bytes is given."""
    stand_in = "N" * len(blob)
    root = hw.Key("ROOT")
    top = root.key("K")
    top.key(stand_in) if of_key else top.value(stand_in, hw.REG_DWORD, 7)
    data = bytearray(hw.hive(root))
    at = data.index(stand_in.encode())
    data[at:at + len(blob)] = blob
    flags, bit = (at - 74, 0x20) if of_key else (at - 4, 0x01)
    if not compressed:
        struct.pack_into("<H", data, flags, struct.unpack_from("<H", data, flags)[0] & ~bit)
    hive, _ = registry.open_hive(bytes(data))
    found = registry.key_json(hive, "K")
    item, = found["subkeys"] if of_key else found["values"]
    if of_key:
        assert registry.open_key(hive, ["K", item["name"]])[0].name == item["name"]       # and it opens by it
    return item["name"]


@pytest.mark.parametrize("kind", [hw.REG_SZ, REG_EXPAND_SZ])
@pytest.mark.parametrize("text", SCRIPTS.values(), ids=SCRIPTS)
def test_text_in_any_script_is_read_whole(text, kind):
    assert value_of(kind, wide(text + "\0")) == text
    assert value_of(kind, wide(text)) == text                                   # a program may leave the NUL out
    assert value_of(kind, wide(text + "\0") + wide("old\0")) == text            # what follows the NUL is not it


@pytest.mark.parametrize("text", ALIKE, ids=ALIKE.values())
def test_text_whose_bytes_are_all_ascii_letters_stays_utf_16(text):
    """Ended by a 16-bit NUL, as Windows writes it, such a value is what its type says."""
    assert wide(text).decode("ascii") == ALIKE[text]
    assert value_of(hw.REG_SZ, wide(text + "\0")) == text


def test_a_multi_string_in_any_script():
    texts = list(SCRIPTS.values())
    assert value_of(REG_MULTI_SZ, wide("\0".join(texts) + "\0\0")) == texts
    assert value_of(REG_MULTI_SZ, wide("\0".join(texts))) == texts              # no end marks


@pytest.mark.parametrize("text", ["नमसतेनमसते", "മലയാളമലയാള", "ਪੰਬਾਬੀਪੰਬਾਬੀ"],
                         ids=["devanagari", "malayalam", "gurmukhi"])
def test_a_tab_or_line_end_byte_is_no_sign_of_8_bit_text(text):
    """The high bytes of these scripts are 09, 0D and 0A, their low bytes printable ASCII: a test for 8-bit text that
    let tabs and line ends through took long words of them for it (keyboard labels in every Windows 10's SOFTWARE hive
    have the shape)."""
    raw = wide(text)
    assert len(raw) >= 16 and all(0x20 <= c < 0x7F or c in (9, 10, 13) for c in raw)
    assert value_of(hw.REG_SZ, raw + b"\0\0") == text and value_of(hw.REG_SZ, raw) == text


@pytest.mark.parametrize("data, later", [
    ("\\??\\C:\\a.exe\0\0\\??\\C:\\b.exe\0\0\0", "b.exe"), ("\0%windir%\\system32\\wbem\\later.mof\0\0", "later.mof")],
    ids=["PendingFileRenameOperations", "Autorecover MOFs"])
def test_strings_after_an_empty_one_are_shown_or_said(data, later):
    """Windows keeps empty strings inside a REG_MULTI_SZ: in PendingFileRenameOperations one means "delete", and a real
    Windows 10's WMI list of Autorecover MOFs starts with one, so 26,672 bytes of names were shown as an empty list."""
    root = hw.Key("ROOT")
    root.key("K").value("V", REG_MULTI_SZ, wide(data))
    hive, _ = registry.open_hive(hw.hive(root))
    assert later in json.dumps(registry.key_json(hive, "K"))


def test_an_odd_byte_after_the_text_does_not_change_it():
    """Winlogon's ParseAutoexec on a real Windows XP hive is 31 00 00 00 d8: "1", then a byte that is not text."""
    assert value_of(hw.REG_SZ, bytes.fromhex("31000000d8")) == "1"
    assert value_of(hw.REG_SZ, wide("Привет\0") + b"\xd8") == "Привет"


@pytest.mark.parametrize("data", [b"C:\\Program Files\\App\\app.exe\0", b"C:\\Program Files\\App\\apps.exe\0",
                                  b"C:\\Program Files\\App\\app.exe", b"C:\\Program Files\\App\\apps.exe",
                                  b"1;1234567890123456789\0\0\0", b"1;1234567890123456789\0",
                                  b"https://push.example.org/?token=" + b"AbC9" * 38 + b"x\0\0\0"],
                         ids=["odd path", "even path", "odd path, no NUL", "even path, no NUL", "ID and three NULs",
                              "ID and one NUL", "address and three NULs"])
def test_text_a_program_wrote_in_8_bits_is_read(data):
    """Windows 10 itself does: its push notifications' channelId and channelUri (PushNotifications\\Backup) are 8-bit
    text in a REG_SZ of even length, three of the four seen ending in three NULs, so in a 16-bit NUL too."""
    assert value_of(hw.REG_SZ, data) == data.rstrip(b"\0").decode()


def test_half_a_surrogate_pair_does_not_lose_the_value():
    """A crafted value: a tool that refuses it hides it. The text around it is kept."""
    for kind in (hw.REG_SZ, REG_MULTI_SZ):
        shown = value_of(kind, wide("файл") + b"\x3d\xd8" + wide(".exe\0\0"))
        shown = shown if isinstance(shown, str) else shown[0]
        assert shown.startswith("файл") and shown.endswith(".exe")
        json.dumps(shown, ensure_ascii=False).encode("utf-8")                  # and it can be written out


@pytest.mark.parametrize("of_key", [True, False], ids=["key", "value"])
def test_a_compressed_name_is_one_byte_a_character(of_key):
    """Windows drops each unit's high byte where all are 0, so the bytes C3 A9 are the two letters of "Ã©": they were
    read as UTF-8, "é". The German name is a real XP hive's."""
    assert named(b"MS Code Page-\xdcbersetzer", True, of_key) == "MS Code Page-Übersetzer"
    assert named("Ã©t".encode("latin-1"), True, of_key) == "Ã©t"
    assert named(wide("Привет"), False, of_key) == "Привет"
    assert named(wide("北京"), False, of_key) == "北京"
    assert named(wide("a") + b"\x3d\xd8" + wide("b"), False, of_key) == "a\\uD83Db"     # as file names show it


def _user_hive() -> bytes:
    root = hw.Key("NTUSER")
    explorer = root.key("Software").key("Microsoft").key("Windows").key("CurrentVersion").key("Explorer")
    explorer.key("RunMRU").value("MRUList", hw.REG_SZ, "ab").value("a", hw.REG_SZ, "北京测试\\1") \
        .value("b", hw.REG_SZ, "привет.exe\\1")
    explorer.key("TypedPaths").value("url1", hw.REG_SZ, "Документы")
    return hw.hive(root)


def test_the_hives_here_are_as_an_independent_reader_reads_them(tmp_path):
    from regipy.registry import RegistryHive

    (tmp_path / "NTUSER.DAT").write_bytes(_user_hive())
    key = RegistryHive(str(tmp_path / "NTUSER.DAT")).get_key("\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU")
    assert {v.name: v.value for v in key.iter_values()} == {"MRUList": "ab", "a": "北京测试\\1", "b": "привет.exe\\1"}


def test_the_explorer_lists_show_what_the_user_typed():
    from cdexp import explorermru

    hive, _ = registry.open_hive(_user_hive())
    rows = [(r["list"], r["text"]) for r in explorermru.entries(hive)]
    assert rows == [("TypedPaths", "Документы"), ("RunMRU", "北京测试"), ("RunMRU", "привет.exe")]


def test_reg_prints_it(monkeypatch, capsys):
    raw = _user_hive()

    class Session:
        volume = disk = None
        case_insensitive = False
        index = SimpleNamespace(lookup_all=lambda path, case_insensitive=False: [])     # no logs

        def __init__(self, args):
            pass

        def entry(self, path):
            return {"kind": "file", "size": len(raw), "path": path, "deleted": 0, "ref": 5}

        def close(self):
            pass

    monkeypatch.setattr(cli, "Session", Session)
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: [raw])
    key = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU"
    for options in ([], ["--json"]):
        args = cli.build_parser().parse_args(["reg", "disk", "/NTUSER.DAT", key, *options])
        args.func(args)
        out = capsys.readouterr().out
        if options:
            assert {v["name"]: v["data"] for v in json.loads(out)["values"]} == {
                "MRUList": "ab", "a": "北京测试\\1", "b": "привет.exe\\1"}
        else:
            assert "a = 北京测试\\1" in out and "b = привет.exe\\1" in out


class _Disk:
    """A DiskState in the test (the route keeps a weak reference to it)."""
    disk = None


def test_the_registry_route_gives_it(monkeypatch):
    import threading

    from cdexp.gui import server as gui_server

    raw = _user_hive()
    row = {"kind": "file", "size": len(raw), "path": "/NTUSER.DAT", "deleted": 0, "ref": 5}
    index = SimpleNamespace(lookup=lambda path: row,
                            lookup_all=lambda path, case_insensitive=False: [row] if path == "/NTUSER.DAT" else [])
    monkeypatch.setattr(gui_server.files, "stream", lambda volume, disk, row, **_: iter([raw]))
    state = SimpleNamespace(fs_lock=threading.RLock(), index_lock=threading.Lock(), require_index=lambda: index,
                            open_volume=lambda: SimpleNamespace(fs_type="ntfs"), disk_state=_Disk())
    app = gui_server.App.__new__(gui_server.App)
    app.volume = lambda name, label: state
    app._hives, app.lock = {}, threading.Lock()
    key = app.registry_key("d", "0", {"hive": "/NTUSER.DAT",
                                      "key": "Software/Microsoft/Windows/CurrentVersion/Explorer/TypedPaths"})
    assert [v["data"] for v in key["values"]] == ["Документы"]
