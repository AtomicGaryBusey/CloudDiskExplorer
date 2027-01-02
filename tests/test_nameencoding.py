"""The character set that the examiner sets for old names (`cdexp encoding`): FAT's short names and labels, archives, discs without Joliet."""
import io
import json
import threading
import types

import pytest

import fixturecopy
from cdexp import cli, disk as disks, fatdirent, index, nameencoding
from cdexp.fatdeleted import recover_name, short_checksum
from test_archivenames import _zip
from test_cli import run as _run
from test_gui import env, server, vol_url             # noqa: F401


def run(capsys, *args):
    return _run(capsys, *args).out


RUSSIAN = "ОТЧЁТ"


@pytest.fixture
def home(tmp_path, monkeypatch):
    for name in ("CONFIG", "CACHE"):
        (tmp_path / name).mkdir()
        monkeypatch.setattr(cli, name, tmp_path / name)
    return tmp_path


def _fat(tmp_path, name11: bytes, lower: int = 0):
    """A FAT32 image that has one of its files renamed: a short name alone, in a code page."""
    path = fixturecopy.gunzip("fat32-names.img.gz", tmp_path / "t.img")
    data = bytearray(path.read_bytes())
    at = data.find(b"UPPER   TXT")
    assert at > 0 and data[at - 32 + 11] != 0x0F and len(name11) == 11
    data[at:at + 11], data[at + 12] = name11, lower
    path.write_bytes(data)
    return path


def _names(capsys, path, *more):
    return [line.rsplit("/", 1)[-1].split("  @")[0] for line in run(capsys, "find", str(path), "*", *more).splitlines() if "config/" in line.lower() and "/._" not in line]


@pytest.mark.parametrize(("name11", "lower", "chosen", "before", "after"), [
    (RUSSIAN.encode("cp866").ljust(8) + b"DOC", 0, "cp866", "ÄÆù≡Æ.DOC", "ОТЧЁТ.DOC"),
    ("資料".encode("cp932").ljust(8) + b"TXT", 0x10, "shift_jis", "ÄæùÐ.txt", "資料.txt"),
    ("ソA".encode("cp932").ljust(8) + b"TXT", 0x18, "cp932", None, "ソa.txt"),
    (b"\xe5\x8a\xbf\xff    TXT", 0, "cp932", None, None)])
def test_short_names_of_fat(home, capsys, name11, lower, chosen, before, after):
    if name11[0] == 0xE5:
        name11 = b"\x05" + name11[1:]           # how FAT keeps a first byte that would mark a deleted file
        after = "蜉ｿ\\uf8f3.TXT"                # the last byte is no letter: Python gives a private one, which is shown by its number
    path = _fat(home, name11, lower)
    old = _names(capsys, path)
    assert len(old) == 4 and (before is None or before in old or before == "ÄæùÐ.txt")
    assert f"{nameencoding.parse(chosen)} (" in run(capsys, "encoding", str(path), chosen)
    new = _names(capsys, path)
    assert after in new and len(new) == 4, new
    assert run(capsys, "cat", str(path), f"/config/{after}") == "this is UPPER.TXT\n"
    run(capsys, "encoding", str(path), "--clear")
    assert _names(capsys, path) == old and nameencoding.chosen(cli.CONFIG, str(path)) == {}


def test_a_deleted_short_name_and_its_first_character():
    name = "表題.txt"
    short = "表題".encode("cp932").ljust(8) + b"TXT"
    piece = _long_piece(name, short)
    slot = b"\xe5" + short[1:] + bytes(21)
    got = recover_name(slot, [bytes(piece)], kept=False, encoding=nameencoding.tolerant("cp932"))
    assert (got["long_name"], got["first_char"]) == (name, "表") and "checked by its checksum" in got["first_char_status"]
    old = recover_name(slot, [bytes(piece)], kept=False)
    assert old["first_char"] is None                            # cp437 has no such letter
    kept = recover_name(short + bytes(21), [], kept=True, encoding=nameencoding.tolerant("cp932"))
    assert kept["first_char"] == "表"


def test_a_deleted_file_and_the_label_and_a_wrong_size(home, capsys):
    path = _fat(home, "資料".encode("cp932").ljust(8) + b"TXT")
    data = bytearray(path.read_bytes())
    at = data.find(b"CASE       FAT32   ")
    data[at:at + 11] = "ラベル".encode("cp932").ljust(11)
    wrong = data.find("資料".encode("cp932").ljust(8) + b"TXT")
    data[wrong + 28:wrong + 32] = (1 << 20).to_bytes(4, "little")           # more than its clusters hold
    gone = data.find(b"NOTES   TXT")
    data[gone:gone + 11] = b"\xe5" + "題表".encode("cp932")[1:].ljust(7) + b"TXT"
    path.write_bytes(data)
    run(capsys, "encoding", str(path), "cp932")
    fields = json.loads(run(capsys, "volinfo", str(path), "--json"))["fields"]
    assert fields["boot_sector_label"] == "ラベル"
    assert "/config/資料.TXT" in run(capsys, "check-volume", str(path)).replace("CONFIG", "config")
    lost = b"?" + "題表".encode("cp932")[1:]
    assert lost.decode("cp932", "backslashreplace") + ".txt" in run(capsys, "find", str(path), "*")
    disk = cli.open_any(str(path))
    disk.cdexp_encodings = {"*": "cp932"}
    volume = disks.get_volume(disk, "auto")
    assert volume.fs.volume_label == "ラベル"
    disk.close()


def _long_piece(name, short):
    piece, text = bytearray(32), (name + "\0").encode("utf-16-le").ljust(26, b"\xff")
    piece[0], piece[1:11], piece[11], piece[13], piece[14:26], piece[28:32] = 0xE5, text[:10], 0x0F, short_checksum(short), text[10:22], text[22:26]
    return bytes(piece)


def test_a_deleted_file_with_a_long_name_on_a_volume(home, capsys):
    path = _fat(home, b"A       TXT")
    data, short = bytearray(path.read_bytes()), "題表".encode("cp932").ljust(8) + b"TXT"
    at = data.find(b"NOTES   TXT")
    data[at - 32:at + 11] = _long_piece("題表.txt", short) + b"\xe5" + short[1:]
    path.write_bytes(data)
    assert "the long name does not give" in run(capsys, "stat", str(path), "/config/題表.txt")
    run(capsys, "encoding", str(path), "cp932")
    assert "from the long name, checked by its checksum" in run(capsys, "stat", str(path), "/config/題表.txt")


def test_a_first_byte_that_is_no_letter_is_kept():
    slot = b"\x85\xffA     TXT" + bytes(21)
    assert recover_name(slot, [], kept=True, encoding=nameencoding.tolerant("cp932"))["first_byte"] == b"\x85"
    from types import SimpleNamespace

    from cdexp.fatdeleted import Deleted
    fs = SimpleNamespace(encoding=nameencoding.tolerant("cp1252"))
    slot = b"\x81A      TXT" + bytes(21)
    got = recover_name(slot, [], kept=True, encoding=fs.encoding)
    assert got["first_char"] == "\\x81" and Deleted(fs, slot, got, 0, placed=False).short_name == "\\x81A.TXT"


def test_an_archive(home, capsys):
    path = home / "a.zip"
    path.write_bytes(_zip(["Отчёт\\Итоги.txt".encode("cp866"), b"plain.txt"]))
    assert "Отчёт" not in run(capsys, "find", str(path), "*")
    run(capsys, "encoding", str(path), "ibm866")
    assert {"/Отчёт/Итоги.txt", "/plain.txt"} <= {"/" + line.split("  /")[-1] for line in run(capsys, "find", str(path), "*").splitlines()}
    said = run(capsys, "stat", str(path), "/Отчёт/Итоги.txt")
    assert "read as cp866, which the examiner chose" in said and "a guess" not in said
    assert "examiner" not in run(capsys, "stat", str(path), "/plain.txt")


def _iso(path, old: bytes, new: bytes):
    import pycdlib

    iso = pycdlib.PyCdlib()
    iso.new(vol_ident="LABEL")
    iso.add_fp(io.BytesIO(bytes(1 << 20)), 1 << 20, f"/{old.decode()};1")
    out = io.BytesIO()
    iso.write_fp(out)
    iso.close()
    data = out.getvalue()
    assert old in data and len(old) == len(new)
    path.write_bytes(data.replace(old, new).replace(b"LABEL", "ラベル"[:2].encode("cp932") + b"X"))


def test_a_disc_without_joliet(home, capsys):
    path = home / "d.iso"
    _iso(path, b"ABCD.TXT", "資料".encode("cp932") + b".TXT")
    assert "資料" not in run(capsys, "find", str(path), "*")
    run(capsys, "encoding", str(path), "cp932")
    assert "/資料.TXT" in run(capsys, "find", str(path), "*")
    assert json.loads(run(capsys, "volinfo", str(path), "--json"))["fields"]["volume_identifier"] == "ラベX"
    disk = cli.open_any(str(path))
    disk.cdexp_encodings = {"*": "cp932"}
    assert disks.get_volume(disk, "auto").fs.label == "ラベX"
    disk.close()


def test_what_was_listed_already_is_read_again(tmp_path):
    from cdexp.archive.zip import ZipFS
    from cdexp.optical import OpticalFS

    fs = ZipFS(io.BytesIO(_zip(["Итоги.txt".encode("cp866")])))
    assert [e.name for e in fs.entries()] != ["Итоги.txt"]
    fs.read_names_as("cp866")
    assert [e.name for e in fs.entries()] == ["Итоги.txt"] and fs.entry(fs.entries()[0].ref).name == "Итоги.txt"
    _iso(tmp_path / "d.iso", b"ABCD.TXT", "資料".encode("cp932") + b".TXT")
    with open(tmp_path / "d.iso", "rb") as fh:
        disc = OpticalFS(fh, "iso9660")
        assert [e.name for e in disc.entries()] != ["資料.TXT"]
        disc.read_names_as("cp932")
        assert [e.name for e in disc.entries()] == ["資料.TXT"]
        again = OpticalFS(fh, "iso9660")
        again._tolerant("iso9660", ValueError("as for a damaged disc"))          # its own reader, folder by folder
        again.read_names_as("cp932")
        assert [e.name for e in again.entries()] == ["資料.TXT"] and again.label == "ラベX"


def test_an_index_is_made_again_only_when_the_character_set_changes(home, capsys, monkeypatch):
    path = _fat(home, RUSSIAN.encode("cp866").ljust(8) + b"DOC")
    made = []
    build = cli.build_index
    monkeypatch.setattr(cli, "build_index", lambda *a, **k: made.append(1) or build(*a, **k))
    for command, count in ((None, 1), (None, 1), ("cp866", 2), ("ibm866", 2), ("cp1251", 3), ("--clear", 4)):
        if command:
            run(capsys, "encoding", str(path), command)
        run(capsys, "find", str(path), "*")
        assert len(made) == count, command


def test_what_is_set_for_a_volume_comes_before_that_of_the_disk(tmp_path):
    nameencoding.choose(tmp_path, "d", None, "cp866")
    nameencoding.choose(tmp_path, "d", "1", "shift-jis")
    nameencoding.choose(tmp_path, "e", None, "cp1251")

    class Disk:
        cdexp_encodings = nameencoding.chosen(tmp_path, "d")
    assert [nameencoding.of(Disk, label, "fat") for label in ("0", "1", "1@vss2")] == ["cp866", "cp932", "cp932"]
    assert nameencoding.of(Disk, "1", "ntfs") is None and nameencoding.of(object(), "1", "fat") is None
    nameencoding.choose(tmp_path, "d", "1", None)
    assert nameencoding.chosen(tmp_path, "d") == {"*": "cp866"}
    nameencoding.choose(tmp_path, "e", None, None)
    assert json.loads((tmp_path / nameencoding.FILE).read_text(encoding="utf-8")) == {"d": {"*": "cp866"}}
    (tmp_path / nameencoding.FILE).write_text(json.dumps({"d": {"*": "utf-16", "1": 5, "2": "koi8-r"}, "e": []}), encoding="utf-8")
    assert nameencoding.chosen(tmp_path, "d") == {"2": "koi8-r"} and nameencoding.chosen(tmp_path, "e") == {}


def test_character_sets_for_names():
    assert all(nameencoding.parse(name) == name for name in nameencoding.OFFERED)
    for bad in ("utf-16", "utf-7", "iso-2022-jp", "hz", "cp037", "base64", "nothing", ""):
        with pytest.raises(nameencoding.EncodingError):
            nameencoding.parse(bad)
    for name in nameencoding.OFFERED:           # never fails, and no two bytes are one
        codec = nameencoding.tolerant(name)
        assert len({bytes([c]).decode(codec) for c in range(256)}) == 256, name
        assert "é".encode(codec, "replace")


def test_the_command(home, capsys):
    assert "cp866" in run(capsys, "encoding", "--list")
    path = _fat(home, b"A       TXT")
    assert "none set" in run(capsys, "encoding", str(path))
    for args in (["encoding"], ["encoding", str(path), "utf-16"]):
        with pytest.raises(SystemExit) as failed:
            run(capsys, *args)
        assert failed.value.code not in (0, None)


def test_the_api(server, tmp_path):                                                                     # noqa: F811
    path = _fat(tmp_path, RUSSIAN.encode("cp866").ljust(8) + b"DOC")
    server.json("POST", "/api/disks", {"name": "f", "url": str(path)}, expect=201)
    label = server.json("GET", "/api/disks/f")["volumes"][0]["label"]
    assert server.json("GET", vol_url("f", label, "encoding"))["text_encoding"] is None               # before there is an index

    def names():
        job = server.json("POST", vol_url("f", label, "index"), {}, expect=202)["job"]
        assert server.wait_job(job["id"])["status"] == "done"
        return {r["name"] for r in server.json("GET", vol_url("f", label, "ls", path="/config"))}

    def indexed():
        return server.request("GET", vol_url("f", label, "ls", path="/config"))[0].status == 200
    assert "ÄÆù≡Æ.DOC" in names() and indexed()
    told = server.json("GET", vol_url("f", label, "encoding"))
    assert told["encoding"] is None and told["has_old_names"] and {"name": "cp866", "label": "DOS, Russian"} in told["encodings"]
    assert told["text_encoding"] is None and told["text_encoding_source"] is None                     # no Windows or Linux is on it
    saved = cli.CONFIG / nameencoding.FILE
    assert server.json("POST", "/api/disks/f/encoding", {"encoding": "ibm866", "volume": label, "save": False}) == {"disk": "f", "volume": label, "encoding": "cp866", "saved": False}
    assert not saved.exists() and not indexed() and "ОТЧЁТ.DOC" in names() and indexed()
    assert server.json("GET", vol_url("f", label, "encoding"))["encoding"] == "cp866"
    at, start = path.read_bytes().index(RUSSIAN.encode("cp866")), disks.get_volume(disks.LocalDisk(str(path)), label).offset
    raw = lambda volume="": server.json("GET", f"/api/disks/f/bytes?offset={at - start if volume else at}&length=32&decode=fat{volume}")["fat_entries"][0]["short_name"]   # noqa: E731
    assert (raw(f"&volume={label}"), raw()) == ("ОТЧЁТ.DOC", "ÄÆù≡Æ.DOC")
    assert server.json("POST", "/api/disks/f/encoding", {"encoding": "cp1251"})["saved"] and json.loads(saved.read_text(encoding="utf-8")) == {"f": {"*": "cp1251"}}
    assert indexed()                                                                 # the volume's own, of this session, comes first
    server.json("POST", "/api/disks/f/encoding", {"encoding": None, "volume": label, "save": False})
    assert not indexed() and RUSSIAN.encode("cp866").decode("cp1251") + ".DOC" in names()
    for body, code in (({"encoding": "utf-16"}, "bad_encoding"), ({"encoding": 5}, "bad_request"), ({"encoding": "cp866", "volume": 1}, "bad_request")):
        assert server.json("POST", "/api/disks/f/encoding", body, expect=400)["code"] == code
    assert "name-encoding" in server.json("GET", "/api/info")["features"]
    before = saved.read_text(encoding="utf-8")
    server.json("POST", "/api/disks", {"name": "held", "url": str(path), "transient": True}, expect=201)
    assert server.json("POST", "/api/disks/held/encoding", {"encoding": "cp866"})["saved"] is False and saved.read_text(encoding="utf-8") == before
    assert server.json("GET", vol_url("held", label, "encoding"))["encoding"] == "cp866"


def test_raw_entries_of_fat(home, capsys):
    """read --fat-entries and the API read names in what the examiner set for the volume, or for the disk; they were cp437 always."""
    path = _fat(home, "表題".encode("cp932").ljust(8) + b"TXT")
    data = path.read_bytes()
    at, start = data.index("表題".encode("cp932")), disks.get_volume(disks.LocalDisk(str(path)), "0").offset
    row = lambda *args: json.loads(run(capsys, "read", str(path), *args, str(at - start if args else at), "32", "--fat-entries", "--json").splitlines()[0])    # noqa: E731
    read = lambda *args: row(*args)["short_name"]                                     # noqa: E731
    before = read("-v", "0")
    assert before == "表題".encode("cp932").decode("cp437") + ".TXT" == read()
    run(capsys, "encoding", str(path), "cp932")
    assert read("-v", "0") == read() == "表題.TXT" and row()["plausible"]              # the second byte of 表 is a backslash's
    run(capsys, "encoding", str(path), "--clear")
    run(capsys, "encoding", str(path), "-v", "0", "cp932")
    assert (read("-v", "0"), read()) == ("表題.TXT", before)


def test_a_deleted_raw_entry_and_a_label():
    short = "表題".encode("cp932").ljust(8) + b"TXT"
    codec = nameencoding.tolerant("cp932")
    piece = bytearray(_long_piece("表題.txt", short))
    piece[0] = 0xE5
    got = fatdirent.decode(bytes(piece) + b"\xe5" + short[1:] + b"\x20" + bytes(20), 0, codec)[-1]
    assert (got["long_name"], got["short_name"], got["state"]) == ("表題.txt", "表題.TXT", "deleted") and got["plausible"]
    for name, bad in ((b"A\\B     TXT", True), (b"\x95\\\\     TXT", True), (b"\x95\\A     T|T", True), (b"\x95\\A     \x83|T", False)):
        assert fatdirent.decode(name + b"\x20" + bytes(20), 0, codec)[0]["plausible"] is not bad
    assert not fatdirent.decode(b"\xe5\\B     TXT\x20" + bytes(20))[0]["plausible"]
    twice = b"\x87\x90".ljust(8) + b"TXT"                     # a letter that cp932 has in two places
    piece = bytearray(_long_piece("≒.txt", twice))
    piece[0] = 0xE5
    assert fatdirent.decode(bytes(piece) + b"\xe5" + twice[1:] + b"\x20" + bytes(20), 0, codec)[-1]["short_name"] == "≒.TXT"
    lost = fatdirent.decode(b"\xe5" + b"BCD    TXT" + b"\x20" + bytes(20), 0, codec)[0]
    assert lost["short_name"] == "?BCD.TXT"
    label = fatdirent.decode("東京データ".encode("cp932").ljust(11) + b"\x08" + bytes(20), 0, codec)[0]
    assert (label["kind"], label["short_name"]) == ("volume label", "東京データ")


HERE = {"ansi": 1251, "source": "/SYSTEM", "basis": "system"}
COPY = {"ansi": 1251, "source": "/copy/SYSTEM", "basis": "copy"}
OTHER = {"ansi": 1252, "source": "/SYSTEM on volume 1", "basis": "copy", "volume": "1"}
KOI8 = ("koi8-r", "/etc/locale.conf", "system")
WRITABLE = ("koi8-r", "/etc/locale.conf", "copy", "accounts other than root can change that file")
ELSEWHERE = ("koi8-r", "/etc/locale.conf on volume 1", "copy", "that volume can be another system's")


@pytest.mark.parametrize(("here", "there", "found"), [
    ((HERE, KOI8), (HERE, KOI8), ("cp1251", "/SYSTEM", "system")), ((COPY, KOI8), (COPY, KOI8), KOI8), ((COPY, None), (COPY, None), None), ((None, None), (None, None), None),
    (({**HERE, "ansi": 99999}, None), (None, None), None), ((None, KOI8), (OTHER, KOI8), KOI8), ((None, None), (OTHER, KOI8), ("cp1252", "/SYSTEM on volume 1", "copy")),
    ((None, WRITABLE), (OTHER, WRITABLE), ("cp1252", "/SYSTEM on volume 1", "copy")), ((None, WRITABLE), (None, WRITABLE), WRITABLE[:3]), ((None, WRITABLE), (None, ELSEWHERE), ELSEWHERE[:3])])
def test_the_character_set_of_text_for_the_viewer(monkeypatch, here, there, found):
    """The volume's own system comes first, a Linux beside a Windows too. Asked for once: a hive that cannot be read is not read for each file."""
    from cdexp import ansi, unixtext
    from cdexp.gui import analysis, state

    closed = []
    session = types.SimpleNamespace(code_pages=lambda: there[0], locale=lambda: there[1], volume=1, disk=2, index=3,
                                    _index=types.SimpleNamespace(db=types.SimpleNamespace(close=lambda: closed.append(1))))
    monkeypatch.setattr(analysis, "GuiSession", lambda volume: session)
    monkeypatch.setattr(ansi, "of_volume", lambda *given: here[0])
    monkeypatch.setattr(unixtext, "of_volume", lambda *given: here[1])
    volume = types.SimpleNamespace(_text_encoding=...)
    assert state.VolumeState.text_encoding(volume) == state.VolumeState.text_encoding(volume) == found and closed == [1]
    volume.index_lock, volume.index = threading.Lock(), None
    state.VolumeState.reset_index(volume)
    assert volume._text_encoding is ...                     # a new index can have the system that the old one had not


def test_no_character_set_of_text_without_an_index(monkeypatch):
    from cdexp.gui import analysis, state

    class NotIndexed:
        volume = disk = _index = None

        @property
        def index(self):
            raise state.ApiError(409, "volume 0 is not indexed yet", "not_indexed")
    monkeypatch.setattr(analysis, "GuiSession", lambda volume: NotIndexed())
    volume = types.SimpleNamespace(_text_encoding=...)
    assert state.VolumeState.text_encoding(volume) is None and volume._text_encoding is ...          # asked again when it is indexed


def test_a_second_file_viewed_meanwhile_is_not_told_that_no_system_is_known(monkeypatch):
    """The answer was stored as none before the registry was read, which takes a while on a remote disk."""
    import types

    from cdexp import ansi
    from cdexp.gui import analysis, state

    volume = types.SimpleNamespace(_text_encoding=...)
    meanwhile = []

    def pages(*_):
        if not meanwhile:
            meanwhile.append(None)
            meanwhile[0] = state.VolumeState.text_encoding(volume)
        return {"basis": "system", "ansi": 1251, "source": "/SYSTEM"}
    monkeypatch.setattr(analysis, "GuiSession", lambda _: types.SimpleNamespace(volume=None, disk=None, index=None, _index=None, code_pages=lambda: None, locale=lambda: None))
    monkeypatch.setattr(ansi, "of_volume", pages)
    assert state.VolumeState.text_encoding(volume) == ("cp1251", "/SYSTEM", "system") == meanwhile[0] == volume._text_encoding
