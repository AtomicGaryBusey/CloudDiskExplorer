"""SRUM (cdexp/srum.py; `cdexp srum`). No SRUDB.dat is in the fixtures: the only one at hand is a Windows 11 VM's
own activity. The reading was checked on it (srum.py's docstring); here the mapping is tested on tables shaped as
dissect.database.ese's, with values as that VM's database holds them (an OLE date as the integer of its bits, an
Ethernet interface's LUID, a binary SID)."""

import io
import struct
import types

import pytest

from cdexp import files, ops, srum

from test_execution import _index

NETWORK, APP, CONNECTIVITY = (srum.TABLES[k][0] for k in ("network", "app", "connectivity"))
STAMP = 4676591459598225317                   # 2026-08-31T05:44:00Z, as the VM's database stores it
LUID = 1689399616077824                       # ifType 6: Ethernet
SID = b"\x01\x05\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00" + struct.pack("<4I", 1922950831, 2885433235, 3376031405, 1000)


class Column:
    def __init__(self, name):
        self.name = name


class Record(dict):
    def get(self, column, default=None):
        return super().get(column, default)


class Table:
    def __init__(self, rows):
        self.rows = rows
        self.columns = [Column(c) for c in (rows[0] if rows else {})]

    def records(self):
        return iter(self.rows)


class Database:
    def __init__(self, tables):
        self.tables = tables

    def table(self, name):
        return self.tables[name]


def _database():
    ids = [Record(IdType=0, IdIndex=420, IdBlob="\\Device\\HarddiskVolume4\\Tools\\nc.exe".encode("utf-16-le")),
           Record(IdType=2, IdIndex=421, IdBlob="Microsoft.WindowsCalculator_8wekyb3d8bbwe".encode("utf-16-le")),
           Record(IdType=1, IdIndex=422, IdBlob="CryptSvc\0".encode("utf-16-le")),
           Record(IdType=3, IdIndex=9, IdBlob=SID), Record(IdType=3, IdIndex=4, IdBlob=b"\x01\x01" + bytes(5) + b"\x01" + bytes(4)),
           Record(IdType=3, IdIndex=5, IdBlob=b"\x09junk")]                           # not a SID: shown by number
    network = [Record(AutoIncId=1, TimeStamp=STAMP, AppId=420, UserId=9, InterfaceLuid=LUID, L2ProfileId=0,
                      L2ProfileFlags=0, BytesSent=17979, BytesRecvd=29520, WakeCount=0),
               Record(AutoIncId=2, TimeStamp=STAMP, AppId=999, UserId=5, InterfaceLuid=0, L2ProfileId=3,
                      L2ProfileFlags=0, BytesSent=1, BytesRecvd=2, WakeCount=0)]
    app = [Record(AutoIncId=3, TimeStamp=STAMP, AppId=421, UserId=4, ForegroundCycleTime=1701632702,
                  BackgroundCycleTime=6719235, FaceTime=0, ForegroundBytesRead=21612032, ForegroundBytesWritten=98304,
                  BackgroundBytesRead=131072, BackgroundBytesWritten=0)]
    connectivity = [Record(AutoIncId=4, TimeStamp=STAMP, AppId=1, UserId=2, InterfaceLuid=LUID, L2ProfileId=0,
                           ConnectedTime=3832257, ConnectStartTime=134287963609431276, L2ProfileFlags=0)]
    return Database({"SruDbIdMapTable": Table(ids), NETWORK: Table(network), APP: Table(app),
                     CONNECTIVITY: Table(connectivity)})


def _ese(state=2):
    head = bytearray(0x40)
    head[4:8] = b"\xef\xcd\xab\x89"
    struct.pack_into("<I", head, 0x34, state)
    return bytes(head)


@pytest.fixture
def fake_ese(monkeypatch):
    import dissect.database.ese

    monkeypatch.setattr(dissect.database.ese, "ESE", lambda fh: _database())


def test_values_as_srum_stores_them():
    assert srum.ole_date(STAMP) == 1788155040 * 10 ** 9                       # 2026-08-31T05:44:00Z
    assert srum.ole_date(struct.unpack("<q", struct.pack("<d", float("nan")))[0]) is None
    assert srum.ole_date(0) is None and srum.ole_date(None) is None
    # 2026-08-31T08:39:00Z: whole seconds, not .000000512 (a live Windows 11 SRUDB.dat printed 28% of its times so)
    assert srum.ole_date(struct.unpack("<q", struct.pack("<d", 46265.36041666667))[0]) == 1788165540 * 10 ** 9
    assert srum.sid(SID) == "S-1-5-21-1922950831-2885433235-3376031405-1000"
    assert srum.sid(b"\x01\x05" + bytes(6)) is None and srum.sid(b"") is None   # five sub-authorities, none there
    assert srum.interface(LUID) == "Ethernet (LUID 0x6008000000000)"
    assert srum.interface(71 << 48 | 5) == "Wi-Fi (LUID 0x47000000000005)" and srum.interface(0) is None
    assert srum.filetime(134287963609431276) == 1784322760943127600


def test_each_table_with_its_names(fake_ese):
    notes = []
    rows = list(srum.read(io.BytesIO(_ese()), list(srum.TABLES), notes))
    assert [r["table"] for r in rows] == ["network", "network", "app", "connectivity"]
    nc, unknown, calc, link = rows
    assert nc["app"] == "\\Device\\HarddiskVolume4\\Tools\\nc.exe" and nc["app_kind"] == "program"
    assert nc["user"] == "S-1-5-21-1922950831-2885433235-3376031405-1000"
    assert (nc["bytes_sent"], nc["bytes_received"], nc["interface"]) == (17979, 29520, "Ethernet (LUID 0x6008000000000)")
    assert nc["time"] == 1788155040 * 10 ** 9
    assert unknown["app"] == "#999" and unknown["user"] == "#5" and unknown["interface"] is None
    assert unknown["profile_id"] == 3
    assert calc["app_kind"] == "packaged app" and calc["user"] == "S-1-1-0" and calc["foreground_bytes_read"] == 21612032
    assert link["connected_seconds"] == 3832257 and link["connected_since"] == 1784322760943127600
    assert notes == ["the database was not shut down cleanly (Windows had it open): read as its pages are; rows held "
                     "only in its transaction logs (SRU*.log) are not applied"]
    assert [r["table"] for r in srum.read(io.BytesIO(_ese(3)), ["app"], [])] == ["app"]


def test_what_is_not_srum(fake_ese):
    with pytest.raises(ValueError, match="not an ESE database"):
        list(srum.read(io.BytesIO(b"\0" * 64), ["network"], []))


def test_the_srum_command(tmp_path, monkeypatch, fake_ese):
    contents = {srum.DEFAULT: _ese()}
    monkeypatch.setattr(files, "open_entry", lambda volume, row: (io.BytesIO(contents[row["path"]]), None, None))
    session = types.SimpleNamespace(index=_index(tmp_path, contents), case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    result = ops.run_srum(session, types.SimpleNamespace(path=None, tables=["network"]), lambda m: None)
    rows = list(result.rows)
    assert result.summary == {"databases": 1, "network": 2}
    assert rows[0]["database"] == srum.DEFAULT and rows[0]["time"] == "2026-08-31T05:44:00.0000000Z"
    assert "".join(result.renderers["csv"](rows[:1], {})).startswith("database,table,time,app,app_kind,user,")
    assert any("times are UTC" in n for n in result.notes)
    missing = ops.run_srum(session, types.SimpleNamespace(path=["/nope.dat"], tables=None), lambda m: None)
    assert list(missing.rows) == [] and any("not found: /nope.dat" in n for n in missing.notes)


def test_a_time_written_on_a_wrong_clock_gets_the_corrected_one(tmp_path, monkeypatch, fake_ese):
    """--clock-corrected, as tasks and the other analyses have it: both of a row's times are judged, the recorded ones stay,
    and a volume that is not NTFS is refused."""
    contents = {srum.DEFAULT: _ese()}
    monkeypatch.setattr(files, "open_entry", lambda volume, row: (io.BytesIO(contents[row["path"]]), None, None))
    change = {"large": True, "wrong_since": "2026-08-31T05:00:00Z", "old_time": "2026-08-31T06:00:00Z",
              "jump_seconds": -86400.0, "logged_again": 0, "record": 7, "log": "System"}
    monkeypatch.setattr(ops, "run_clock_changes", lambda s, o, l: types.SimpleNamespace(rows=[change], summary={}))
    session = types.SimpleNamespace(index=_index(tmp_path, contents), case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    asked = types.SimpleNamespace(path=None, tables=["network", "connectivity"], clock_corrected=True)
    result = ops.run_srum(session, asked, lambda m: None)
    rows = list(result.rows)
    assert [r["time"][:19] for r in rows] == ["2026-08-31T05:44:00"] * 3
    assert [r["time_corrected"][:19] for r in rows] == ["2026-08-30T05:44:00"] * 3
    assert all("clock change, record 7" in r["clock_note"] for r in rows)
    since = {**change, "wrong_since": "2026-07-17T21:00:00Z", "old_time": "2026-07-17T22:00:00Z", "record": 8}
    monkeypatch.setattr(ops, "run_clock_changes", lambda s, o, l: types.SimpleNamespace(rows=[since], summary={}))
    link = list(ops.run_srum(session, asked, lambda m: None).rows)[-1]
    assert link["connected_since"].startswith("2026-07-17T21:1") and "connected_since" in link["clock_note"] \
        and "record 8" in link["clock_note"]
    assert [c for c, _ in result.columns][-3:] == ops.CORRECTED_COLUMNS and result.summary["network"] == 2
    assert any("used on the other clock" in n for n in result.notes)
    session.volume.fs_type = "fat"
    with pytest.raises(SystemExit, match="NTFS"):
        ops.run_srum(session, asked, lambda m: None)


def test_cli_and_gui_registration():
    from cdexp import cli
    from cdexp.gui import analysis, server

    args = cli.build_parser().parse_args(["srum", "--table", "network", "--table", "app", "d"])
    assert args.tables == ["network", "app"] and args.func is cli.cmd_srum
    assert analysis.KINDS["srum"][0] is None and "srum" in server.FEATURES
    assert analysis.Analyses._options("srum", {"tables": ["network"], "path": "/x/SRUDB.dat"}).tables == ["network"]
    assert analysis.Analyses._options("srum", {"clock_corrected": True}).clock_corrected is True
    assert "srum-clock-corrected" in server.FEATURES
    with pytest.raises(Exception, match="true or false"):
        analysis.Analyses._options("srum", {"clock_corrected": "yes"})
    with pytest.raises(Exception, match="unknown"):
        analysis.Analyses._options("srum", {"tables": ["bogus"]})


def test_a_table_whose_rows_stop_being_read_does_not_end_the_others(monkeypatch):
    """The engineering review's D-416 (2026-12-15): `for record in table.records()` was unguarded, so a damaged page
    past a table's first rows raised out of srum.read and every table after it went unread. That table's rows stop
    there, said in the notes, and the next table is read."""
    import dissect.database.ese

    database = _database()
    network = database.tables[NETWORK]

    def breaks():
        yield network.rows[0]
        raise ValueError("a damaged page")

    network.records = breaks
    monkeypatch.setattr(dissect.database.ese, "ESE", lambda fh: database)
    notes = []
    rows = list(srum.read(io.BytesIO(_ese()), list(srum.TABLES), notes))
    assert [r["table"] for r in rows] == ["network", "app", "connectivity"]
    assert any("stopped being read after 1 (ValueError)" in n for n in notes), notes
