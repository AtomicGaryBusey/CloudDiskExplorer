"""Time zones of phones and tablets (cdexp/timezone.py: android, ios, zone_offsets) and SQLite write-ahead logs applied
in memory (cdexp/sqlitewal.py).

The values are those found on real devices: NIST CFReDS's Android chip-offs (HTC Desire 626, LG K7, Samsung S2 and
S4, HTC Desire S and One XL) and the 2012 National Gallery DC scenario's tablet and iPhone (docs/research-log.md).
The WAL files are written by SQLite itself, the independent writer the replay is checked against.
"""

import shutil
import sqlite3
import struct
from types import SimpleNamespace

import pytest

from cdexp import sqlitewal, timezone

NS = 1_000_000_000
APRIL_2018 = 1522760994 * NS           # the HTC Desire 626's property, 2018-04-03 13:09:54 UTC
MARCH_1970 = 7768504 * NS              # the LG K7's, 1970-03-31 21:55:04: its clock was not set yet


def _wal_database(tmp_path, rows_after: int = 3):
    """(database bytes, WAL bytes, what SQLite itself reads): a settings table in WAL mode, changed after the last
    checkpoint, copied while the connection is open (closing would checkpoint the log into the database)."""
    work = tmp_path / "live"
    work.mkdir()
    db = sqlite3.connect(work / "settings.db", isolation_level=None)
    db.execute("PRAGMA journal_mode = wal")
    db.execute("PRAGMA wal_autocheckpoint = 0")
    db.execute("CREATE TABLE global (_id INTEGER PRIMARY KEY, name TEXT UNIQUE, value TEXT)")
    db.execute("INSERT INTO global (name, value) VALUES ('auto_time_zone', '0'), ('auto_time', '1')")
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db.execute("UPDATE global SET value = '1' WHERE name = 'auto_time_zone'")
    for i in range(rows_after):
        db.execute("INSERT INTO global (name, value) VALUES (?, ?)", (f"later_{i}", "x" * 3000))
    copy = tmp_path / "copy"
    copy.mkdir()
    shutil.copy(work / "settings.db", copy / "settings.db")
    shutil.copy(work / "settings.db-wal", copy / "settings.db-wal")
    expected = sorted(db.execute("SELECT name, value FROM global"))
    db.close()
    return (copy / "settings.db").read_bytes(), (copy / "settings.db-wal").read_bytes(), expected


def test_a_wal_is_applied_as_sqlite_applies_it(tmp_path):
    database, wal, expected = _wal_database(tmp_path)
    assert database[18:20] == b"\x02\x02" and len(wal) > 32
    connection, report = sqlitewal.open_bytes(database, wal)
    assert sorted(connection.execute("SELECT name, value FROM global")) == expected
    assert report.applied == report.frames > 0 and not report.notes
    alone, _ = sqlitewal.open_bytes(database)
    assert dict(alone.execute("SELECT name, value FROM global"))["auto_time_zone"] == "0"   # the database alone is older
    connection.close()
    alone.close()


def test_a_damaged_or_foreign_wal_is_not_trusted(tmp_path):
    database, wal, _ = _wal_database(tmp_path)
    page = struct.unpack(">I", wal[8:12])[0]
    broken = bytearray(wal)
    broken[32 + 24 + 100] ^= 0xFF                                  # the first frame's page
    _, report = sqlitewal.apply_wal(database, bytes(broken))
    assert report.applied == 0 and "checksum" in report.notes[0]
    foreign = bytearray(wal)
    struct.pack_into(">I", foreign, 16, 12345)                     # salt 1 changed, header checksum left as it was
    _, report = sqlitewal.apply_wal(database, bytes(foreign))
    assert report.applied == 0 and "header's checksum" in report.notes[0]
    cut = wal[:32 + 24 + page + 24 + page // 2]                    # the log ends inside a frame
    data, report = sqlitewal.apply_wal(database, cut)
    assert report.frames <= 1 and data[18:20] == b"\x01\x01"
    assert sqlitewal.apply_wal(database, b"not a wal at all, but long enough")[1].notes


def _index(tmp_path, entries):
    """An index of {path: (kind, data, mtime ns, link)}, and a volume and a stream() for it."""
    from cdexp.index import Index

    index = Index(tmp_path / "m.sqlite")
    blank = (None,) * 7
    rows, dirs = [], {"/"}
    for path in entries:
        parts = path.split("/")
        for i in range(2, len(parts)):
            dirs.add("/".join(parts[:i]))
    for d in sorted(dirs):
        parent = d.rsplit("/", 1)[0] or "/" if d != "/" else None
        rows.append((d, parent, d.rsplit("/", 1)[-1], "dir", 0, len(rows) + 5, 0, *blank))
    for path, (kind, data, mtime, link) in entries.items():
        rows.append((path, path.rsplit("/", 1)[0] or "/", path.rsplit("/", 1)[-1], kind, len(data), len(rows) + 5, 0,
                     None, mtime, None, None, None, None, link))
    index._insert(rows)
    index._finish({"fs_type": "ext"})
    index.db.row_factory = sqlite3.Row
    contents = {path: data for path, (_, data, _, _) in entries.items()}
    return index, (lambda vol, disk, row: iter([contents[row["path"]]]))


def _protobuf(properties: dict) -> bytes:
    def field(number, data):
        return bytes([number << 3 | 2, len(data)]) + data
    return b"".join(field(1, field(1, k.encode()) + field(2, v.encode())) for k, v in properties.items())


def test_android_property_settings_and_offsets(tmp_path, monkeypatch):
    xml = (b'<?xml version="1.0"?><settings version="-1">'
           b'<setting id="6" name="auto_time_zone" value="1" package="android" />'
           b'<setting id="5" name="auto_time" value="0" package="android" /></settings>')
    index, stream = _index(tmp_path, {
        "/property/persist.sys.timezone": ("file", b"America/New_York", APRIL_2018, None),
        "/system/users/0/settings_global.xml": ("file", xml, APRIL_2018, None)})
    monkeypatch.setattr(timezone.files, "stream", stream)
    found, = [f for f in timezone.find(SimpleNamespace(fs_type="ext"), None, index) if f["source"] == "Android property"]
    assert found["name"] == "America/New_York" and found["written"] == APRIL_2018
    assert (found["standard_offset"], found["daylight_offset"], found["offset_then"]) == (-300, -240, -240)
    assert found["rules_year"] == 2018 and found["auto_time_zone"] is True and found["auto_time"] is False
    assert not found["notes"]


def test_android_9_persistent_properties_and_a_clock_not_set(tmp_path, monkeypatch):
    index, stream = _index(tmp_path, {
        "/data/property/persistent_properties": ("file", _protobuf({"persist.sys.locale": "en-US",
                                                                    "persist.sys.timezone": "Australia/Sydney"}),
                                                 MARCH_1970, None)})
    monkeypatch.setattr(timezone.files, "stream", stream)
    found = timezone.android(SimpleNamespace(fs_type="ext"), None, index)
    assert found["name"] == "Australia/Sydney" and found["artifact"] == "/data/property/persistent_properties"
    assert found["standard_offset"] == 600 and found["daylight_offset"] == 660   # daylight time in January there
    assert found["offset_then"] is None and any("clock was not set" in n for n in found["notes"])


def test_android_settings_db_with_its_wal(tmp_path, monkeypatch):
    database, wal, _ = _wal_database(tmp_path)
    base = "/data/com.android.providers.settings/databases/settings.db"
    index, stream = _index(tmp_path, {"/property/persist.sys.timezone": ("file", b"Asia/Kolkata", APRIL_2018, None),
                                      base: ("file", database, APRIL_2018, None),
                                      base + "-wal": ("file", wal, APRIL_2018, None)})
    monkeypatch.setattr(timezone.files, "stream", stream)
    found = timezone.android(SimpleNamespace(fs_type="ext"), None, index)
    assert found["auto_time_zone"] is True                         # only the WAL says so
    assert found["settings_wal"]["applied"] > 0 and found["daylight_offset"] is None
    assert found["standard_offset"] == 330


def test_an_empty_android_settings_db_is_said_not_raised(tmp_path, monkeypatch):
    """An empty settings.db: SQLite's MemoryError stopped the finding (2026-11-25); now a note, the zone kept."""
    base = "/data/com.android.providers.settings/databases/settings.db"
    index, stream = _index(tmp_path, {"/property/persist.sys.timezone": ("file", b"Asia/Kolkata", APRIL_2018, None),
                                      base: ("file", b"", APRIL_2018, None)})
    monkeypatch.setattr(timezone.files, "stream", stream)
    found = timezone.android(SimpleNamespace(fs_type="ext"), None, index)
    assert found["name"] == "Asia/Kolkata" and "auto_time_zone" not in found
    assert any(base in n and "could not be read" in n for n in found["notes"])


def test_android_12_binary_xml_is_named_not_guessed(tmp_path, monkeypatch):
    index, stream = _index(tmp_path, {
        "/property/persist.sys.timezone": ("file", b"Europe/Paris", APRIL_2018, None),
        "/system/users/0/settings_global.xml": ("file", b"ABX\x00\x10\x00\x00", APRIL_2018, None)})
    monkeypatch.setattr(timezone.files, "stream", stream)
    found = timezone.android(SimpleNamespace(fs_type="ext"), None, index)
    assert "auto_time_zone" not in found and any("Android Binary XML" in n for n in found["notes"])


def test_ios_link_and_settings(tmp_path, monkeypatch):
    import plistlib

    june_2012 = 1339009491 * NS
    index, stream = _index(tmp_path, {
        "/db/timezone/localtime": ("symlink", b"", june_2012, "/usr/share/zoneinfo/America/New_York"),
        "/mobile/Library/Preferences/com.apple.preferences.datetime.plist":
            ("file", plistlib.dumps({"timezoneset": True, "timezone": "New York"}, fmt=plistlib.FMT_BINARY),
             june_2012, None)})
    monkeypatch.setattr(timezone.files, "stream", stream)
    found = timezone.ios(SimpleNamespace(fs_type="hfs"), None, index)
    assert found["name"] == "America/New_York" and found["settings_city"] == "New York" and found["zone_chosen"]
    assert found["offset_then"] == -240 and found["rules_year"] == 2012
    from cdexp.cli import timezone_lines

    text = "\n".join(timezone_lines(found))
    assert "UTC-04:00 when written" in text and "city shown 'New York'" in text


def test_zone_names_from_evidence_are_checked():
    for name in ("../../etc/passwd", "/etc/passwd", "America/../../x", "x" * 100, "Not/A_Zone", "", None, 5):
        assert timezone.zone_offsets(name) is None, name
    assert timezone.zone_offsets("UTC")["standard_offset"] == 0


def test_a_commit_frame_cannot_make_the_replay_allocate_what_the_evidence_does_not_hold(tmp_path):
    """A small WAL whose commit frame claims a huge database is refused, not rebuilt (automated security review)."""

    database, wal, _ = _wal_database(tmp_path, rows_after=0)
    page = struct.unpack(">I", wal[8:12])[0]
    big = struct.unpack(">I", wal[:4])[0] == sqlitewal.MAGIC_BE
    frame = bytearray(wal[32:32 + 24 + page])
    # commit: "the database now has 60,000 pages", 245 MB: under MAX_DATABASE, so only what the database and the log
    # hold refuses it (70,000 pages, as this was, were refused by MAX_DATABASE whether or not that bound was there)
    assert 60_000 * page <= sqlitewal.MAX_DATABASE
    struct.pack_into(">I", frame, 4, 60_000)
    s0, s1 = struct.unpack(">II", wal[24:32])
    s0, s1 = sqlitewal._checksum(bytes(frame[:8]), big, s0, s1)
    s0, s1 = sqlitewal._checksum(bytes(frame[24:]), big, s0, s1)
    struct.pack_into(">II", frame, 16, s0, s1)
    data, report = sqlitewal.apply_wal(database, wal[:32] + bytes(frame))
    assert len(data) == len(database) and "not applied" in report.notes[-1]


def test_settings_xml_of_unclosed_elements_is_read_in_linear_time():
    """A file of '<setting ' with no '>' once made the search quadratic (automated security review)."""

    # the bytes the searches go over are counted, not the seconds: searched to the end from every '<setting', they are
    # the file's size times itself (and a bound on the time, looked at after the call, never got to fail)
    class File(bytes):
        scanned = 0

        def find(self, sub, start=0):
            at = super().find(sub, start)
            self.scanned += (len(self) if at < 0 else at + len(sub)) - start
            assert self.scanned <= 3 * len(self), "the file is searched again from element after element"
            return at

    for data, wanted in ((File(b"<setting " * ((32 << 20) // 9)), ("auto_time_zone", "auto_time")),
                         (File(b'<setting name="x">' * 200_000), ("auto_time",))):
        assert timezone._xml_settings(data, wanted) == {} and data.scanned > 0
    assert timezone._xml_settings(b'<setting value="0" name="auto_time" id="5" />', ("auto_time",)) == {"auto_time": "0"}


def test_android_12_settings_global_in_binary_xml(tmp_path, monkeypatch):
    """Android 12 and later write settings_global.xml as Android Binary XML: auto_time_zone read from it."""
    from test_abx import settings

    index, stream = _index(tmp_path, {
        "/property/persist.sys.timezone": ("file", b"Europe/Berlin", APRIL_2018, None),
        "/system/users/0/settings_global.xml": ("file", settings(auto_time="1", auto_time_zone="0"), APRIL_2018,
                                                None)})
    monkeypatch.setattr(timezone.files, "stream", stream)
    found, = [f for f in timezone.find(SimpleNamespace(fs_type="ext"), None, index) if f["source"] == "Android property"]
    assert found["auto_time_zone"] is False and found["auto_time"] is True
    assert any("is Android Binary XML (Android 12 and later), read as AOSP defines it" in n for n in found["notes"])
    (tmp_path / "cut").mkdir()
    index, stream = _index(tmp_path / "cut", {
        "/property/persist.sys.timezone": ("file", b"Europe/Berlin", APRIL_2018, None),
        "/system/users/0/settings_global.xml": ("file", settings(auto_time="1")[:30], APRIL_2018, None)})
    monkeypatch.setattr(timezone.files, "stream", stream)
    found, = [f for f in timezone.find(SimpleNamespace(fs_type="ext"), None, index) if f["source"] == "Android property"]
    assert "auto_time_zone" not in found and any("could not be read: cut short" in n for n in found["notes"])


def test_a_relative_localtime_link_and_a_time_past_any_clock(tmp_path, monkeypatch):
    """The engineering review's D-207 (2026-12-15):
    - systemd writes /etc/localtime as ../usr/share/zoneinfo/X; the link was looked up as written, so the TZif rule
      was never read and the note said the target was not on this volume;
    - a wall-clock time near the end of year 9999, west of UTC, raised OverflowError from wall_to_utc_ns, ending
      browser-history; its UTC is said unknown (None)."""
    from cdexp import zoneofrecord

    tzif = b"TZif2" + b"\0" * 39 + b"\nCET-1CEST,M3.5.0,M10.5.0/3\n"
    index, stream = _index(tmp_path, {
        "/etc/localtime": ("symlink", b"", 0, "../usr/share/zoneinfo/Europe/Paris"),
        "/usr/share/zoneinfo/Europe/Paris": ("file", tzif, 0, None)})
    monkeypatch.setattr(timezone.files, "stream", stream)
    found = timezone.unix(SimpleNamespace(fs_type="ext"), None, index)
    assert found["name"] == "Europe/Paris" and found["rule"] == "CET-1CEST,M3.5.0,M10.5.0/3", found
    assert not any("not on this volume" in n for n in found["notes"])

    import zoneinfo

    zone = zoneofrecord.Zone("America/Chicago", "test", zoneinfo.ZoneInfo("America/Chicago"))
    end = (253402300799 - 3600) * NS                                 # 9999-12-31T22:59:59 as a wall clock
    assert zoneofrecord.wall_to_utc_ns(end, zone) is None
    assert zoneofrecord.wall_to_utc_ns(0, zone) == 6 * 3600 * NS     # an ordinary time still converts


def test_a_localtime_link_through_a_deleted_entry_is_not_followed(tmp_path, monkeypatch):
    """Our commit security review of de61eb15: the /etc/localtime walk looked entries up with index.lookup, which takes
    a deleted one too, so a link could be followed through a deleted entry the system no longer has. Live entries
    only, and the walk's reason said."""
    index, stream = _index(tmp_path, {
        "/etc/localtime": ("symlink", b"", 0, "../usr/share/zoneinfo/Europe/Paris"),
        "/usr/share/zoneinfo/Europe/Berlin": ("file", b"TZif2", 0, None)})     # the folders are there, live
    index._insert([("/usr/share/zoneinfo/Europe/Paris", "/usr/share/zoneinfo/Europe", "Paris", "file", 40, 990, 1,
                    None, 0, None, None, None, None, None)])
    monkeypatch.setattr(timezone.files, "stream", stream)
    found = timezone.unix(SimpleNamespace(fs_type="ext"), None, index)
    assert found["rule"] is None and any("is not" in n for n in found["notes"]), found
