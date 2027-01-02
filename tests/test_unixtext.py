"""Lines of Linux text files that are no UTF-8 are read in the character set of the system's locale, or keep their bytes (cdexp/unixtext.py)."""

import json
import types
from pathlib import Path

import pytest

import test_ansi as made
from cdexp import account, ansi, cli, files, linuxusers, ops, unixtext

LOG = "/var/log/auth.log"
LINE = "Mar  3 10:00:0{} web sshd[7]: Failed password for invalid user {} from 192.0.2.7 port 5 ssh2\n"


def _session(tmp_path, monkeypatch, contents, other=None):
    session = made._session(tmp_path, monkeypatch, contents, other)
    session.zone, session.disk_name = (lambda: None), "d"
    session.locale = lambda: cli.Session.locale(session)
    return session


def _users(session):
    opts = types.SimpleNamespace(path=[LOG], verbose=0, grep=None, program=None, since=None, until=None, year=2024, all=True, utc=False, limit=None, address=None, user=None)
    result = ops.run_text_logs(session, opts, lambda *a: None)
    return [row["user"] for row in result.rows], result


@pytest.mark.parametrize(("place", "setting", "codec", "name"), [
    ("/etc/default/locale", 'LANG="ru_RU.KOI8-R"\n', "koi8-r", "Иван"), ("/etc/locale.conf", "LANG=ja_JP.eucJP\n", "euc_jp", "山田"),
    ("/etc/sysconfig/i18n", "LANG=en_US.UTF-8\nLC_ALL=de_DE.ISO-8859-1\n", "cp1252", "Jürgen"),
    ("/etc/default/locale", "LANG=fr_FR.iso885915@euro\n", "iso8859-15", "Renée")])
def test_a_line_in_the_character_set_of_the_system(tmp_path, monkeypatch, place, setting, codec, name):
    log = LINE.format(1, name).encode(codec) + LINE.format(2, name).encode() + LINE.format(3, "bob").encode()
    users, result = _users(_session(tmp_path, monkeypatch, {LOG: log, place: setting.encode()}))
    assert users == [name, name, "bob"]
    assert result.summary["old_lines"] == {"lines": 1, "encoding": codec, "source": place, "basis": "system", "rows": 2}      # the second row has the same word
    assert any(note.startswith(unixtext.SAID + f"1, read as {codec}, the character set that {place} names") for note in result.notes)


@pytest.mark.parametrize("setting", [None, b"LANG=en_US.UTF-8\n", b"LANG=C\n", b"LANG=x.utf-16\n", b"LANG=x.nonsense\n", b"LANG=ja_JP.ISO-2022-JP\n", b"LANG=x.hz\n"])
def test_with_no_such_character_set_the_bytes_stay(tmp_path, monkeypatch, setting):
    log = LINE.format(1, "J\udcfcrgen").encode("utf-8", "surrogateescape") + LINE.format(2, "Jürgen").encode()
    users, result = _users(_session(tmp_path, monkeypatch, {LOG: log, **({"/etc/locale.conf": setting} if setting else {})}))
    assert users == ["J\\xfcrgen", "Jürgen"] and result.summary["old_lines"]["encoding"] is None
    assert any("is given as \\xNN" in note for note in result.notes)


def test_the_system_is_on_another_volume(tmp_path, monkeypatch):
    log = LINE.format(1, "Иван").encode("koi8-r")
    users, result = _users(_session(tmp_path, monkeypatch, {LOG: log}, {"/etc/locale.conf": b"LANG=ru_RU.KOI8-R\n"}))
    assert users == ["Иван"] and (result.summary["old_lines"]["source"], result.summary["old_lines"]["basis"]) == ("/etc/locale.conf on volume 1", "copy")
    (tmp_path / "again").mkdir()
    found = _session(tmp_path / "again", monkeypatch, {LOG: log}, {"/etc/locale.conf": b"LANG=ru_RU.KOI8-R\n"})
    opts = types.SimpleNamespace(path=[LOG], verbose=0, grep=None, program=None, since=None, until=None, year=2024, all=True, utc=False, limit=None, address=None, user=None)
    assert [row["text_encoding_basis"] for row in ops.run_text_logs(found, opts, lambda *a: None).rows] == ["copy"]
    assert any("read as koi8-r, which is a guess: /etc/locale.conf on volume 1 names it, and that volume can be another system's" in note for note in result.notes)


KOI, GREEK = b"LANG=ru_RU.KOI8-R\n", b"LANG=el_GR.ISO-8859-7\n"


def _locales(monkeypatch, here, *others, fs_type="ext"):
    """cli.Session.locale of volumes whose files are given as {path: (content, mode, uid)}."""
    from cdexp import files

    def volume(label, held):
        rows = {path: {"path": path, "deleted": 0, "kind": "file", "size": 9, "attributes": mode, "ref": path, "ntfs": None if uid is None or fs_type == "btrfs" else json.dumps({"uid": uid, "gid": 0}),
                       "data": data, "uid": uid}
                for path, (data, mode, uid) in held.items()}
        fs = types.SimpleNamespace(entry=lambda ref: types.SimpleNamespace(uid=rows[ref]["uid"]))
        index = types.SimpleNamespace(lookup_all=lambda path: [rows[path]] if path in rows else [], db=types.SimpleNamespace(close=lambda: None))
        return label, types.SimpleNamespace(fs_type=fs_type, fs=fs), None, index

    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([row["data"]]))
    _, own, disk, index = volume("0", here)
    session = types.SimpleNamespace(volume=own, disk=disk, index=index, other_indexes=lambda: iter([lambda n=n, held=held: volume(str(n), held) for n, held in enumerate(others, 1)]))
    return cli.Session.locale(session)


CONF, DEFAULT = "/etc/locale.conf", "/etc/default/locale"


@pytest.mark.parametrize("fs_type", ["ext", "xfs", "btrfs"])
@pytest.mark.parametrize(("mode", "uid", "why"), [(0o100644, 0, ""), (0o100646, 0, "accounts other"), (0o100664, 0, "accounts other"), (0o100644, 1000, "accounts other"),
                                                  (0o100644, None, "the owner or the mode of that file is not known"), (None, 0, "the owner or the mode"), (0o100666, None, "accounts other")])
def test_a_locale_that_is_perhaps_not_roots_is_a_guess(monkeypatch, fs_type, mode, uid, why):
    found = _locales(monkeypatch, {CONF: (KOI, mode, uid)}, fs_type=fs_type)
    assert found[:3] == ("koi8-r", CONF, "copy" if why else "system") and found.why.startswith(why) and bool(found.why) == bool(why)


@pytest.mark.parametrize("image", ["kernel-overlay-xfs.img.xz", "btrfs-check.img.xz", "linux-ext4.img.gz"])
def test_the_owner_is_known_on_real_volumes(tmp_path, monkeypatch, image):
    """Else the locale of every system on such a file system would be called a guess."""
    import argparse

    import fixturecopy
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config.json")
    name = tmp_path / "x.img"
    if image.endswith(".xz"):
        fixturecopy.unpack(Path(__file__).with_name("fixtures") / image, name)
    else:
        fixturecopy.gunzip(image, name)
    session = cli.Session(argparse.Namespace(disk=str(name), volume="auto"))
    try:
        rows = [row for row in session.index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND NOT deleted LIMIT 50")]
        whys = [unixtext._not_roots(session.volume, row) for row in rows]
        assert rows and not any("not known" in why for why in whys)
    finally:
        session.close()


def test_a_locale_that_only_root_can_change_comes_first(monkeypatch):
    bad, good = (KOI, 0o100666, 0), (GREEK, 0o100644, 0)
    assert _locales(monkeypatch, {CONF: bad, DEFAULT: good})[:3] == ("iso8859-7", DEFAULT, "system")
    assert _locales(monkeypatch, {CONF: bad, DEFAULT: (GREEK, 0o100666, 0)})[:3] == ("koi8-r", CONF, "copy")      # of two guesses the first
    assert _locales(monkeypatch, {CONF: bad}, {CONF: good})[:3] == ("iso8859-7", f"{CONF} on volume 1", "copy")     # a real one elsewhere, but still a guess
    assert _locales(monkeypatch, {CONF: bad}, {CONF: (GREEK, 0o100666, 0)})[:3] == ("koi8-r", CONF, "copy")
    assert _locales(monkeypatch, {}, {CONF: bad}, {CONF: good}, {CONF: (KOI, 0o100644, 0)})[:2] == ("iso8859-7", f"{CONF} on volume 2")
    assert _locales(monkeypatch, {CONF: good}, {CONF: (KOI, 0o100644, 0)})[:2] == ("iso8859-7", CONF)


def test_where_a_file_system_has_no_modes_its_attributes_are_none(monkeypatch):
    assert _locales(monkeypatch, {CONF: (KOI, 0x22, 1000)}, fs_type="fat").basis == "system"


@pytest.mark.parametrize(("settings", "codec"), [
    (b"LANG=ru_RU.KOI8-R\nLC_ALL=C\n", None), (b"LC_ALL=POSIX\nLANG=ru_RU.KOI8-R\n", None), (b"LANG=ru_RU.KOI8-R\nLC_CTYPE=C\n", None), (b"LANG=ru_RU.KOI8-R\nLC_ALL=\n", "koi8-r"),
    (b'LANG=ru_RU.KOI8-R\nLC_ALL=""\n', "koi8-r"), (b"LANG=ru_RU.KOI8-R\nLC_ALL=C.UTF-8\n", "utf-8"), (b"LANG=ru_RU.KOI8-R\nLC_MESSAGES=C\n", "koi8-r"), (b"export LANG='el_GR.ISO-8859-7'\n", "iso8859-7"),
    (b"LANG=C\nLANG=ru_RU.KOI8-R\n", "koi8-r"), (b"", None)])
def test_the_strongest_setting_decides(settings, codec):
    assert unixtext._named(settings) == codec


def test_utf_8_asks_nothing_and_says_nothing(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {LOG: LINE.format(1, "Иван").encode()})
    session.locale = lambda: 1 / 0
    users, result = _users(session)
    assert users == ["Иван"] and "old_lines" not in result.summary and not any(unixtext.SAID in note for note in result.notes)


def test_the_names_of_accounts(tmp_path, monkeypatch):
    contents = {"/etc/passwd": b"root:x:0:0:root:/root:/bin/sh\nivan:x:1000:1000:" + "Иван Петров".encode("koi8-r") + b":/home/ivan:/bin/sh\n",
                "/etc/locale.conf": b"LANG=ru_RU.KOI8-R\n"}
    index = made._index(tmp_path / "x", contents)
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    first, *_ = linuxusers.find_accounts(None, None, index)
    assert "Иван Петров" in str(first["users"]) and any(note.startswith(unixtext.SAID + "1, read as koi8-r") for note in first["notes"])


def test_half_a_letter_is_not_half_a_surrogate_pair():
    """What is given can be written as UTF-8 in every case."""
    reader = unixtext.Reader(lambda: unixtext.Locale("gb18030", "/x"))
    reader.text(b"\xff\n\x81\n\xed\xa0\x80\n").encode("utf-8")
    assert reader.lines == 3


def test_the_note_stands_once():
    run = account.Account(stops=True)
    run.page = ansi.Page([])
    result = types.SimpleNamespace(summary={}, notes=[])
    with account.use(run):
        for _ in range(2):
            assert unixtext.text(b"\xff") == "\\xff"
            run.tell(result)
    assert len(result.notes) == 1 and result.summary == {"old_lines": {"lines": 2, "encoding": None, "source": None}}


@pytest.mark.parametrize("end", ["\x85", "\u2028", "\u2029", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\r"])
def test_what_someone_sent_makes_no_line_of_its_own(tmp_path, monkeypatch, end):
    """The commit security review: str.splitlines() ends a line at these, and no program of a Unix does."""
    forged = LINE.format(2, "root").rstrip()
    users, _ = _users(_session(tmp_path, monkeypatch, {LOG: (LINE.format(1, "x" + end) + LINE.format(3, "bob")).replace(" from", " " + end + forged + " from", 1).encode()}))
    assert len(users) == 2 and users[-1] == "bob"
    assert unixtext.lines(f"a{end}b\r\nc\n\nd") == [f"a{end}b", "c", "", "d"] and unixtext.lines("a \r\n") == ["a "] and unixtext.lines("") == []


def test_a_name_makes_no_account_of_its_own(tmp_path, monkeypatch):
    contents = {"/etc/passwd": "root:x:0:0:root:/root:/bin/sh\nann:x:1000:1000:Ann\u2028eve:x:0:0::/:/bin/sh\n".encode()}
    index = made._index(tmp_path / "x", contents)
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    assert [user["name"] for user in linuxusers.find_accounts(None, None, index)[0]["users"]] == ["root", "ann"]


@pytest.mark.parametrize("end", ["\r", "\0", "\n", "\r\n"])
def test_a_line_of_systemd_ends_where_systemd_ends_it(end):
    """The commit security review: "# x\\rExecStart=..." was taken for a comment, and systemd runs it."""
    from cdexp import linuxnet, linuxpersist

    assert linuxpersist.unit_settings(f"[Service]\n# x{end}ExecStart=/tmp/evil\n")[0] == ["/tmp/evil"]
    assert linuxpersist.unit_settings(f"[Service]\nExecStart=/bin/a \\{end}-b\n")[0] == ["/bin/a -b"]
    found = linuxnet.parse_networkd(f"[Match]\nName=e0\n[Network]\n# x{end}DNS=192.0.2.1\n", "/x")
    assert "192.0.2.1" in str(found)


def test_the_ends_of_systemd_together():
    from cdexp import linuxpersist

    assert unixtext.systemd_lines("a\r\nb\n\rc\0d\n\ne\r\n\0f\x85g\u2028h") == ["a", "b", "c", "d", "", "e", "f\x85g\u2028h"]
    assert unixtext.systemd_lines("a\0\nb\r\0\nc\n\0\rd") == ["a", "", "b", "", "c", "", "d"]
    assert linuxpersist.unit_settings("[Service]\nDescription=x \\\0\nExecStart=/tmp/evil\n")[0] == ["/tmp/evil"]


@pytest.mark.parametrize(("data", "codec"), [
    (b'LC_ALL=ru_RU.KOI8-R\nLC_ALL=""\n', None), (b'LC_ALL="ru_RU.KOI8-R"\nLC_ALL=\n', None), (b"LC_ALL=ru_RU.KOI8-R\nLC_ALL=\nLANG=el_GR.ISO-8859-7\n", "iso8859-7"),
    (b'LANG=ru_RU.KOI8-R\nLC_ALL=""\n', "koi8-r"), (b'LANG=ru_RU.KOI8-R\nLC_ALL="" # none\n', "koi8-r"), (b'LANG=ru_RU.KOI8-R\nLC_ALL="   "\n', None), (b"LANG=ru_RU.KOI8-R\nLC_ALL= \n", "koi8-r"),
    (b"LANG=C\nLANG=ru_RU.KOI8-R\n", "koi8-r")])
def test_the_last_of_two_settings_counts_an_empty_one_too(data, codec):
    """The engineering review of 2027-01-02: an empty one did not take back the one before it."""
    assert unixtext._named(data) == codec


def test_a_second_file_is_a_guess_where_the_first_sets_another_locale(monkeypatch):
    plain = (b"LC_ALL=C\n", 0o100644, 0)
    found = _locales(monkeypatch, {CONF: plain, DEFAULT: (GREEK, 0o100644, 0)})
    assert found[:3] == ("iso8859-7", DEFAULT, "copy") and found.why == f"{CONF} sets a locale that names no such character set"
    for first in ((b"# LANG=C\n", 0o100644, 0), (b"LC_ALL=C\n", 0o100666, 0), (b"LC_ALL=\n", 0o100644, 0)):        # says nothing, or everyone can write it
        assert _locales(monkeypatch, {CONF: first, DEFAULT: (GREEK, 0o100644, 0)})[:3] == ("iso8859-7", DEFAULT, "system")
    assert _locales(monkeypatch, {CONF: plain}) is None
