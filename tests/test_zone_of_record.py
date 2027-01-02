"""Every time on two clocks (cdexp/zoneofrecord.py): the zone of record (the examiner's, the volume's own system's),
local times beside UTC ones, UTC beside FAT's wall clock, and the hours daylight saving repeats or skips."""

import json
import struct
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

import hivewriter as hw
from cdexp import cli, files, zoneofrecord as z
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)
from test_registry import XP_CENTRAL, _system
import fixturecopy

FIXTURES = Path(__file__).parent / "fixtures"
NS = 1_000_000_000


def _ns(*parts) -> int:
    return int(datetime(*parts, tzinfo=timezone.utc).timestamp()) * NS


WIN_CENTRAL = z.Zone("Central Standard Time", "test", _windows={      # the Hacking Case's XP rules
    "standard_offset": -360, "daylight_offset": -300, "rules": {
        "daylight": {"year": 0, "month": 4, "day": 1, "weekday": 0, "hour": 2, "minute": 0},
        "standard": {"year": 0, "month": 10, "day": 5, "weekday": 0, "hour": 2, "minute": 0}}})
WIN_SYDNEY = z.Zone("AUS Eastern Standard Time", "test", _windows={   # daylight saving across the new year
    "standard_offset": 600, "daylight_offset": 660, "rules": {
        "daylight": {"year": 0, "month": 10, "day": 1, "weekday": 0, "hour": 2, "minute": 0},
        "standard": {"year": 0, "month": 4, "day": 1, "weekday": 0, "hour": 3, "minute": 0}}})


@pytest.mark.parametrize("zone", [z.parse("America/Chicago", "test"), WIN_CENTRAL])
def test_utc_to_local_and_back_around_the_2004_changes(zone):
    assert z.pair(_ns(2004, 8, 20, 12, 0), False, zone)["local"] == "2004-08-20T07:00:00.0000000-05:00"
    assert z.pair(_ns(2004, 1, 5, 12, 0), False, zone)["local"] == "2004-01-05T06:00:00.0000000-06:00"
    summer = z.pair(_ns(2004, 7, 1, 9, 0), True, zone)                       # a FAT wall clock of 09:00
    assert (summer["utc"], summer["local"]) == ("2004-07-01T14:00:00.0000000Z", "2004-07-01T09:00:00.0000000-05:00")
    skipped = z.pair(_ns(2004, 4, 4, 2, 30), True, zone)                    # 02:30 never happened that morning
    assert skipped["utc"] is None and "skips" in skipped["note"]
    repeated = z.pair(_ns(2004, 10, 31, 1, 30), True, zone)                  # 01:30 happened twice
    assert repeated["utc"] == "2004-10-31T06:30:00.0000000Z" and "2004-10-31T07:30:00.0000000Z" in repeated["note"]
    assert z.pair(_ns(2004, 4, 4, 1, 59), True, zone)["local"].endswith("-06:00")
    assert z.pair(_ns(2004, 4, 4, 3, 0), True, zone)["local"].endswith("-05:00")


def test_southern_hemisphere_windows_rules_agree_with_the_tz_database():
    sydney = z.parse("Australia/Sydney", "test")
    for moment in (_ns(2024, 1, 15, 3, 0), _ns(2024, 6, 15, 3, 0), _ns(2024, 10, 6, 15, 59), _ns(2024, 10, 6, 16, 0),
                   _ns(2024, 4, 6, 15, 59), _ns(2024, 4, 6, 16, 0)):
        assert WIN_SYDNEY.offset_at_utc(moment) == sydney.offset_at_utc(moment), moment


def test_no_zone_and_bad_zones():
    assert z.pair(_ns(2020, 1, 1), True, None) == {
        "utc": None, "local": "2020-01-01T00:00:00.0000000",
        "basis": "the writer's wall clock recorded, no zone: UTC unknown (set one with cdexp zone)"}
    assert z.pair(_ns(2020, 1, 1), False, None)["local"] is None
    assert z.parse("UTC-05:30", "x").offset_at_utc(0) == -330 and z.parse("+0900", "x").name == "+09:00"
    for bad in ("Mars/Olympus", "../../etc/passwd", "UTC+15:00", "", "a" * 80 + "/b"):
        with pytest.raises(z.ZoneError):
            z.parse(bad, "x")


def test_examiner_zones_are_kept_and_cleared(tmp_path):
    z.set_examiner_zone(tmp_path, "usb", None, "America/Denver")
    z.set_examiner_zone(tmp_path, "usb", "1", "UTC+02:00")
    assert z.examiner_zone(tmp_path, "usb", "0").source == "set by the examiner for the whole disk"
    assert z.examiner_zone(tmp_path, "usb", "1").name == "+02:00"
    z.set_examiner_zone(tmp_path, "usb", None, None)
    assert z.examiner_zone(tmp_path, "usb", "0") is None and z.examiner_zone(tmp_path, "usb", "1") is not None
    with pytest.raises(z.ZoneError):
        z.set_examiner_zone(tmp_path, "usb", None, "Nowhere/Land")


def test_a_windows_volume_gives_its_own_zone(tmp_path, monkeypatch, request):
    from cdexp.index import Index, open_index

    hive = hw.hive(_system({**XP_CENTRAL, "TimeZoneKeyName": (hw.REG_SZ, "Central Standard Time")}))
    index = Index(tmp_path / "i.sqlite")
    blank = (None,) * 7
    index._insert([("/", None, "", "dir", 0, 5, 0, *blank),
                   ("/Windows/System32/config/SYSTEM", "/Windows/System32/config", "SYSTEM", "file", len(hive), 40, 0,
                    *blank),
                   ("/evidence.doc", "/", "evidence.doc", "file", 1, 41, 0, None, _ns(2004, 8, 19, 22, 0), None, None)])
    index._finish({"fs_type": "ntfs"})
    index.db.close()
    index = open_index(tmp_path / "i.sqlite")
    request.addfinalizer(index.db.close)
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([hive]))
    volume = SimpleNamespace(fs_type="ntfs", label="0")
    zone = z.resolve(tmp_path / "config", "case", "0", volume, None, index)
    assert zone.name == "Central Standard Time" and "/Windows/System32/config/SYSTEM" in zone.source
    both = z.times(index.lookup("/evidence.doc"), "ntfs", zone)["mtime"]
    assert both["local"] == "2004-08-19T17:00:00.0000000-05:00" and both["utc"] == "2004-08-19T22:00:00.0000000Z"
    assert json.loads(index.meta()[z.ZONE_META])["name"] == "Central Standard Time"     # cached for next time
    z.set_examiner_zone(tmp_path / "config", "case", "0", "Asia/Tokyo")                 # the examiner's comes first
    assert z.resolve(tmp_path / "config", "case", "0", volume, None, index).name == "Asia/Tokyo"


@pytest.fixture
def fat16(tmp_path):
    with tarfile.open(FIXTURES / "fat-deleted-windows.tar.xz") as tar:
        tar.extract("windel-FAT.vhd", tmp_path, filter="data")
    return tmp_path / "windel-FAT.vhd"


def test_cli_stat_ls_timeline_and_zone(env, fat16, capsys):
    data = fat16.read_bytes()
    entry = data.find(b"KEEP    TXT")
    wtime, wdate = struct.unpack_from("<HH", data, entry + 22)
    wall = f"{1980 + (wdate >> 9)}-{(wdate >> 5) & 15:02}-{wdate & 31:02}T{wtime >> 11:02}:{(wtime >> 5) & 63:02}:" \
           f"{(wtime & 31) * 2:02}"
    cli.main(["stat", str(fat16), "/keep.txt"])
    out = capsys.readouterr().out
    lines = {line.split(None, 1)[0]: line.split(None, 1)[1] for line in out.splitlines() if " " in line}
    assert lines["modified"] == f"UTC unknown  local {wall}.0000000" and lines["zone"].startswith("none: FAT records")
    cli.main(["zone", str(fat16), "America/Los_Angeles"])            # where the Windows VM that wrote it was
    assert "America/Los_Angeles (set by the examiner for the whole disk)" in capsys.readouterr().out
    cli.main(["stat", str(fat16), "/keep.txt"])
    out = capsys.readouterr().out
    moment = datetime.fromisoformat(wall).replace(tzinfo=z.parse("America/Los_Angeles", "x")._tz)
    utc = moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    lines = {line.split(None, 1)[0]: line.split(None, 1)[1] for line in out.splitlines() if " " in line}
    assert lines["modified"] == f"{utc}.0000000Z  local {wall}.0000000-07:00"
    cli.main(["ls", "-l", "--times", "both", str(fat16), "/"])
    assert f"{utc}Z {wall}-07:00" in capsys.readouterr().out
    cli.main(["timeline", str(fat16)])
    captured = capsys.readouterr()
    line = next(l for l in captured.out.splitlines() if "|/keep.txt|" in l)
    assert line.split("|")[8] == str(int(moment.timestamp())) and "put on UTC with America/Los_Angeles" in captured.err
    cli.main(["zone", "--clear", str(fat16)])
    assert "no zone of record" in capsys.readouterr().out


def test_gui_times_and_zone_routes(server, fat16):
    server.json("POST", "/api/disks", {"name": "f", "url": str(fat16)}, expect=201)
    job = server.json("POST", vol_url("f", "0", "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    entry = server.json("GET", vol_url("f", "0", "entry", path="/keep.txt"))
    assert entry["zone"] is None and entry["times"]["mtime"]["utc"] is None and entry["local_times"]
    assert server.json("GET", vol_url("f", "0", "zone")) == {"volume": "0", "zone": None}
    response, raw = server.request("POST", "/api/disks/f/zone", {"zone": "Nowhere/Land"})
    assert response.status == 400 and b"bad_zone" in raw
    server.json("POST", "/api/disks/f/zone", {"zone": "America/Los_Angeles"})
    entry = server.json("GET", vol_url("f", "0", "entry", path="/keep.txt"))
    assert entry["zone"]["name"] == "America/Los_Angeles" and entry["times"]["mtime"]["local"].endswith("-07:00")
    rows = server.json("GET", vol_url("f", "0", "ls", path="/"))
    assert all(r["times"]["mtime"]["utc"] for r in rows if r.get("times", {}).get("mtime"))
    assert "times-local" in server.json("GET", "/api/info")["features"]


def test_gui_zone_for_this_session_only(server, fat16):
    """save=false: held by this GUI process, never written to zones.json, ahead of a saved zone, cleared on its own."""
    server.json("POST", "/api/disks", {"name": "f", "url": str(fat16)}, expect=201)
    job = server.json("POST", vol_url("f", "0", "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    zones = cli.CONFIG / z.ZONES_FILE
    assert server.json("POST", "/api/disks/f/zone", {"zone": "Asia/Tokyo", "save": False})["saved"] is False
    assert not zones.exists()
    entry = server.json("GET", vol_url("f", "0", "entry", path="/keep.txt"))
    assert entry["zone"] == {"name": "Asia/Tokyo",
                             "source": "set by the examiner for this session only, not saved, for the whole disk"}
    assert entry["times"]["mtime"]["local"].endswith("+09:00") and "not saved" in entry["times"]["mtime"]["basis"]
    # a listing's and a search's rows give the zone their times were read with, as the entry does: the Properties
    # pane asks the entry route about files and folders only, and said "None set or found" for the other kinds
    # (the engineering review's D-822)
    rows = server.json("GET", vol_url("f", "0", "ls", path="/"))
    assert rows and all(r["zone"] == entry["zone"] for r in rows)
    found = server.json("GET", vol_url("f", "0", "find", pattern="*"))
    found = found["results"] if isinstance(found, dict) else found
    assert found and all(r["zone"] == entry["zone"] for r in found)
    server.json("POST", "/api/disks/f/zone", {"zone": "America/Los_Angeles"})        # saved: under the session's
    assert json.loads(zones.read_text(encoding="utf-8"))["f"] == {"*": "America/Los_Angeles"}
    assert server.json("GET", vol_url("f", "0", "zone"))["zone"]["name"] == "Asia/Tokyo"
    server.json("POST", "/api/disks/f/zone", {"zone": None, "save": False})           # the session's cleared
    assert server.json("GET", vol_url("f", "0", "zone"))["zone"]["name"] == "America/Los_Angeles"
    response, _ = server.request("POST", "/api/disks/f/zone", {"zone": "Nowhere/Land", "save": False})
    assert response.status == 400
    response, _ = server.request("POST", "/api/disks/f/zone", {"zone": "UTC", "save": "no"})
    assert response.status == 400


def test_gui_does_not_keep_no_zone(server, fat16, tmp_path, monkeypatch):
    """A volume with no zone of record was answered so for as long as the server ran: after `cdexp zone` in a terminal,
    and after the volume that holds the system was indexed. Resolved again when either changes, never per request."""
    server.json("POST", "/api/disks", {"name": "f", "url": str(fat16)}, expect=201)
    job = server.json("POST", vol_url("f", "0", "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    calls, real = [], z.examiner_zone                                   # asked first each time a zone is resolved

    def examiner_zone(*args):
        calls.append(args)
        return real(*args)
    monkeypatch.setattr(z, "examiner_zone", examiner_zone)

    def zone():
        return server.json("GET", vol_url("f", "0", "zone"))["zone"]
    assert zone() is None and zone() is None and len(calls) == 1
    z.set_examiner_zone(cli.CONFIG, "f", None, "Asia/Tokyo")            # as `cdexp zone` does, in its own process
    assert zone()["name"] == "Asia/Tokyo" and zone()["name"] == "Asia/Tokyo" and len(calls) == 2
    z.set_examiner_zone(cli.CONFIG, "f", None, None)
    assert zone() is None and len(calls) == 3
    # another volume of the disk indexed since: its Windows can give this one its zone
    from cdexp.gui import state as gui_state

    layout = gui_state.DiskState.layout
    monkeypatch.setattr(gui_state.DiskState, "layout", lambda self, nowait=False: {"volumes": [
        *layout(self, nowait)["volumes"], {"label": "1", "indexed": True}]})
    assert zone() is None and zone() is None and len(calls) == 4


def test_an_analysis_uses_the_session_zone():
    """The zone set for this session only (save false) is the browsing routes'; an analysis' local times went by the
    saved one, or none."""
    from types import SimpleNamespace

    from cdexp.gui.analysis import GuiSession

    session = GuiSession.__new__(GuiSession)
    found = z.parse("Asia/Tokyo", "this session")
    library = SimpleNamespace(session_zone=lambda disk, label: found if (disk, label) == ("f", "0") else None)
    session._zone, session.disk_name = ..., "f"
    session._state = SimpleNamespace(label="0", disk_state=SimpleNamespace(library=library))
    assert session.zone() is found


def test_hostile_offsets_and_dates_never_raise():
    """A crafted hive's Bias, and dates at the ends of the calendar, give no zone or an out-of-range pair, never an
    error (automated security review)."""
    finding = {"source": "Windows registry", "name": "X", "standard_offset": -(2 ** 31), "daylight_offset": 0,
               "rules": None}
    assert z.from_finding(finding, "test") is None
    sane = {**finding, "standard_offset": 60, "daylight_offset": 2 ** 31 - 1, "rules": WIN_CENTRAL._windows["rules"]}
    assert z.from_finding(sane, "test")._windows["rules"] is None          # its daylight offset is not used
    far = int((datetime(9999, 12, 31, 23, 0, tzinfo=timezone.utc) - datetime(1970, 1, 1, tzinfo=timezone.utc))
              .total_seconds()) * NS
    for zone in (z.parse("Pacific/Kiritimati", "t"), z.parse("UTC+14:00", "t"), WIN_SYDNEY):
        for value, wall in ((far, False), (far, True), (-62135596800 * NS, True), (-62135596800 * NS, False)):
            found = z.pair(value, wall, zone)
            assert set(found) >= {"utc", "local", "basis"}


# The exfat-deleted-dirs fixture was written by macOS 27 on this project's Mac while it was at UTC-07:00 (PDT): every
# entry records +07:00, the sign inverted, with the wall clock shifted to match, so UTC is right (2026-10-21 19:38Z).
MAC_UTC = "2026-10-21T19:38:57.4800000Z"


def test_macos_inverted_offsets():
    ns = 1_761_075_537_480_000_000                          # 2025-10-21T19:38:57.48Z: the instant is all that matters
    assert z.pair(ns, False, None, 7 * 60)["local"].endswith("+07:00")          # no sign of macOS: as recorded
    fixed = z.pair(ns, False, None, 7 * 60, mac="entry")
    assert fixed["local"].endswith("-07:00") and fixed["local"].startswith("2025-10-21T12:38:57")
    assert "inverts the offset's sign" in fixed["basis"] and fixed["utc"] == z.pair(ns, False, None, 420)["utc"]
    kept = z.pair(ns, False, None, 7 * 60, mac="volume")
    assert kept["local"].endswith("+07:00") and "12:38:57.4800000-07:00" in kept["note"]
    assert z.pair(ns, False, None, 0, mac="entry")["basis"] == "recorded"     # UTC+00:00 is its own inverse
    assert z.mac_written("/._after.txt") and z.mac_written("/.Spotlight-V100/Store-V2/x")
    assert z.mac_written("/a/.DS_Store") and not z.mac_written("/after.txt") and not z.mac_written("/a._b")
    # writer_offsets: the real sign where macOS's is identified, by the entry or by the volume's mirror (round r1205)
    traces = z.MacTraces({240})
    assert z.writer_offsets({"path": "/VM.vmdk"}, [240, -240, None], traces) == {
        "btime": {"offset": -240, "basis": "inferred from the volume: macOS wrote on it and other entries recorded "
                                           "this offset's mirror"}}
    assert z.writer_offsets({"path": "/plain.txt"}, [420, 420, 0], z.MacTraces()) is None     # macOS only on the volume


def test_macos_written_exfat_through_stat_and_the_api(env, server, tmp_path, capsys):

    image = tmp_path / "mac-exfat.img"
    fixturecopy.unpack(Path(__file__).parent / "fixtures" / "exfat-deleted-dirs.img.gz", image)
    server.json("POST", "/api/disks", {"name": "m", "url": str(image)}, expect=201)
    job = server.json("POST", vol_url("m", "0", "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    rows = {r["name"]: r for r in server.json("GET", vol_url("m", "0", "ls", path="/"))}
    assert rows["._after.txt"]["times"]["mtime"]["local"] == "2026-10-21T12:38:57.4800000-07:00"
    assert "inverts" in rows["after.txt"]["times"]["mtime"]["note"]
    # the writer's real offset beside the recorded one, where macOS's sign is identified (round r1205: find rows)
    assert rows["._after.txt"]["utc_offsets"]["mtime"] == 420
    assert rows["._after.txt"]["writer_utc_offsets"]["mtime"] == {
        "offset": -420, "basis": "macOS wrote this entry and inverts the sign"}
    assert "writer_utc_offsets" not in rows["after.txt"]           # only a note: macOS may not have written it
    found = server.json("GET", vol_url("m", "0", "find", pattern="._after*"))
    found = found["results"] if isinstance(found, dict) else found
    assert next(r for r in found if r["name"] == "._after.txt")["writer_utc_offsets"]["mtime"]["offset"] == -420
    # every time's writer offset, normalised, in ls and find alike: macOS's sign put right where identified, the
    # recorded one otherwise, with its basis (the MCP server's round r1218: +240 beside -240 for one zone)
    assert rows["._after.txt"]["writer_offsets"]["mtime"] == {
        "offset": -420, "basis": "macOS wrote this entry and inverts the sign"}
    assert rows["after.txt"]["writer_offsets"]["mtime"]["offset"] == rows["after.txt"]["utc_offsets"]["mtime"]
    assert rows["after.txt"]["writer_offsets"]["mtime"]["basis"].startswith("as recorded")
    assert next(r for r in found if r["name"] == "._after.txt")["writer_offsets"]["mtime"]["offset"] == -420
    # one line per entry naming which kind of writer set which time (the MCP server's round r1219: read only field by
    # field before)
    assert "by macOS (it wrote this entry)" in rows["._after.txt"]["writers"]
    assert rows["after.txt"]["writers"].startswith("btime, mtime, atime with the offset as recorded") or \
        "with the offset as recorded" in rows["after.txt"]["writers"]
    assert rows["after.txt"]["writers"].endswith("by the recorded offsets' signs, an inference")
    from cdexp import zoneofrecord

    mixed = zoneofrecord.normalised_offsets([-240, -240, -240], {"atime": {"offset": 240,
                                                                          "basis": "inferred from the volume: x"}})
    assert zoneofrecord.writers(mixed).startswith("btime, mtime with the offset as recorded")
    assert "; atime by macOS, inferred from the volume" in zoneofrecord.writers(mixed)
    assert zoneofrecord.writers(zoneofrecord.normalised_offsets([None, None, None], None)) is None
    cli.main(["stat", str(image), "/._after.txt"])
    lines = {line.split(None, 1)[0]: line.split(None, 1)[1] for line in capsys.readouterr().out.splitlines()}
    assert lines["modified"].startswith(f"{MAC_UTC}  local 2026-10-21T12:38:57.4800000-07:00  (recorded by macOS")
    cli.main(["stat", str(image), "/after.txt"])                # not evidently macOS's own: as recorded, with a note
    lines = {line.split(None, 1)[0]: line.split(None, 1)[1] for line in capsys.readouterr().out.splitlines()}
    assert "local 2026-10-22T02:38:57.4800000+07:00" in lines["modified"]
    assert "if it wrote this one, the writer's clock read 2026-10-21T12:38:57.4800000-07:00" in lines["modified"]


def test_times_before_created_are_flagged():
    sec = 1_000_000_000
    row = {"path": "/a", "btime": 100_000 * sec, "mtime": 50_000 * sec, "atime": 90_000 * sec, "ctime": 100_000 * sec,
           "ntfs": None}
    found = z.times(row, "ntfs", None)
    assert "flag" not in found["mtime"]                # a copy keeps its modified time: normal
    assert found["atime"]["flag"].startswith("accessed before it was created")
    assert "flag" not in found["ctime"] and "flag" not in found["btime"]
    assert "the created time" not in found["atime"]["flag"]          # one writer: nothing more said
    # exFAT, the accessed time macOS's (+240 inferred from the volume) and the created time another writer's (-240):
    # the flag names both writers and says the order holds (the MCP server's round r1221)
    import json

    usb = {"path": "/doc.pdf", "btime": 100_000 * sec, "mtime": 100_000 * sec, "atime": 90_000 * sec, "ctime": None,
           "ntfs": json.dumps({"utc_offsets": [-240, -240, 240]})}
    mixed = z.times(usb, "exfat", None, z.MacTraces({240}))
    assert mixed["atime"]["flag"].startswith("accessed before it was created")
    assert "this time written by macOS (inferred from the volume), the created time written by a writer that keeps " \
           "the offset's sign (Windows, Linux): compared in UTC" in mixed["atime"]["flag"]
    day = 86_400 * sec                                  # FAT keeps a date of last access, no time: compared by day
    fat = {"path": "/a", "btime": 3 * day + 10 * 3600 * sec, "mtime": 3 * day, "atime": 3 * day, "ctime": None}
    assert "flag" not in z.times(fat, "fat", None)["atime"]
    assert "flag" in z.times({**fat, "atime": 2 * day}, "fat", None)["atime"]
    # exFAT: a time with a UTC offset and one without are not on the same clock, so not compared
    exfat = {"path": "/a", "btime": 100_000 * sec, "mtime": None, "atime": 90_000 * sec, "ctime": None,
             "ntfs": json.dumps({"utc_offsets": [-240, None, None]})}
    assert "flag" not in z.times(exfat, "exfat", None)["atime"]
    exfat["ntfs"] = json.dumps({"utc_offsets": [-240, None, -240]})
    assert "flag" in z.times(exfat, "exfat", None)["atime"]
    # exFAT keeps an access time to 2 s and a created time to 10 ms: 1.45 s "earlier" is the same instant (as macOS
    # wrote the exfat-deleted-dirs fixture)
    assert "flag" not in z.times({**exfat, "btime": 90_000 * sec + 1_450_000_000}, "exfat", None)["atime"]


def test_mirrored_offsets_read_as_macos(tmp_path, request):
    """When macOS wrote on an exFAT volume and other entries recorded -P, an entry recording +P is read as macOS's -P
    (MCP round 11: on usb-0716 Windows wrote -04:00 and the Mac +04:00, and every +04:00 entry showed local +04:00);
    the -P entries are the other writer's, with no macOS note. Without the mirror, or without macOS, as before."""
    import json
    import sqlite3
    from types import SimpleNamespace

    def index(*entries):
        db = sqlite3.connect(":memory:")
        request.addfinalizer(db.close)          # unclosed, three ResourceWarnings (Windows run of a18774b3)
        db.execute("CREATE TABLE entries (name TEXT, ntfs TEXT)")
        db.executemany("INSERT INTO entries VALUES (?, ?)",
                       [(name, json.dumps({"utc_offsets": offsets})) for name, offsets in entries])
        return SimpleNamespace(db=db)

    ns = 1_342_108_420_000_000_000                          # 2012-07-12T15:53:40Z
    both = z.mac_traces(index(("._x", [240, 240, 240]), ("a.pdf", [-240, -240, 240])))
    assert both and both.mirrored == {240}
    row = {"path": "/a.pdf", "ntfs": json.dumps({"utc_offsets": [-240, -240, 240]}), "btime": ns, "mtime": ns,
           "atime": ns}
    out = z.times(row, "exfat", None, both)
    assert out["atime"]["local"] == "2012-07-12T11:53:40.0000000-04:00"
    assert "macOS's inverted sign" in out["atime"]["basis"] and "east of Greenwich" in out["atime"]["note"]
    assert out["btime"] == {"utc": out["btime"]["utc"], "local": "2012-07-12T11:53:40.0000000-04:00",
                            "basis": "recorded"}                                          # no macOS note
    alone = z.mac_traces(index(("._x", [240, 240, 240]), ("a.pdf", [240, 240, 240])))
    assert alone and alone.mirrored == frozenset()
    assert z.times(row, "exfat", None, alone)["atime"]["local"].endswith("+04:00")       # only a note, as before
    assert z.mac_traces(index(("a.pdf", [-240, 240, 240]))) is False                      # no sign of macOS


def _systemtime(month, day, weekday, hour) -> bytes:
    return struct.pack("<8H", 0, month, weekday, day, hour, 0, 0, 0)       # Year, Month, DayOfWeek, Day, ...


def _tzi(standard: tuple, daylight: tuple) -> bytes:
    return struct.pack("<iii", 300, 0, -60) + _systemtime(*standard) + _systemtime(*daylight)


def test_dynamic_dst_applies_each_years_own_rules(tmp_path, monkeypatch, request):
    """Windows' per-year rules (SOFTWARE ...\\Time Zones\\<zone>\\Dynamic DST): US Eastern's daylight time ran from
    the first Sunday of April to the last of October until 2006, and from the second Sunday of March to the first
    of November since 2007. With only the zone's current rules, March 20 and October 30, 2006 came out an hour off."""
    from cdexp.index import Index, open_index

    eastern = {"Bias": (hw.REG_DWORD, 300), "StandardName": (hw.REG_SZ, "Eastern Standard Time"),
               "StandardBias": (hw.REG_DWORD, 0), "DaylightBias": (hw.REG_DWORD, -60),
               "StandardStart": (hw.REG_BINARY, struct.pack("<8H", 0, 11, 1, 2, 0, 0, 0, 0)),   # TIME_FIELDS
               "DaylightStart": (hw.REG_BINARY, struct.pack("<8H", 0, 3, 2, 2, 0, 0, 0, 0)),
               "TimeZoneKeyName": (hw.REG_SZ, "Eastern Standard Time")}
    system = hw.hive(_system(eastern))
    root = hw.Key("CMI-CreateHive{199DAFC2-6F16-4946-BF90-5A3FC3A60902}")
    zones = root.key("Microsoft").key("Windows NT").key("CurrentVersion").key("Time Zones")
    dynamic = zones.key("Eastern Standard Time").key("Dynamic DST")
    dynamic.value("FirstEntry", hw.REG_DWORD, 2006).value("LastEntry", hw.REG_DWORD, 2007)
    # The values Windows 11 (build 26200) holds there, as `reg query` shows them
    windows_2006 = bytes.fromhex("2C01000000000000C4FFFFFF00000A0000000500020000000000000000000400000001000200000000000000")
    windows_2007 = bytes.fromhex("2C01000000000000C4FFFFFF00000B0000000100020000000000000000000300000002000200000000000000")
    assert (windows_2006, windows_2007) == (_tzi((10, 5, 0, 2), (4, 1, 0, 2)), _tzi((11, 1, 0, 2), (3, 2, 0, 2)))
    dynamic.value("2006", hw.REG_BINARY, windows_2006)
    dynamic.value("2007", hw.REG_BINARY, windows_2007)
    software = hw.hive(root)
    index = Index(tmp_path / "i.sqlite")
    blank = (None,) * 7
    index._insert([("/", None, "", "dir", 0, 5, 0, *blank),
                   ("/Windows/System32/config/SYSTEM", "/Windows/System32/config", "SYSTEM", "file", len(system), 40,
                    0, *blank),
                   ("/Windows/System32/config/SOFTWARE", "/Windows/System32/config", "SOFTWARE", "file",
                    len(software), 41, 0, *blank)])
    index._finish({"fs_type": "ntfs"})
    index.db.close()
    index = open_index(tmp_path / "i.sqlite")
    request.addfinalizer(index.db.close)
    hives = {"/Windows/System32/config/SYSTEM": system, "/Windows/System32/config/SOFTWARE": software}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([hives[row["path"]]]))
    zone = z.resolve(tmp_path / "config", "case", "0", SimpleNamespace(fs_type="ntfs", label="0"), None, index)
    assert zone._windows["dynamic"]["first"] == 2006
    new_york = z.parse("America/New_York", "test")
    for moment in (_ns(2006, 3, 20, 15, 0), _ns(2006, 4, 2, 6, 59), _ns(2006, 4, 2, 7, 1), _ns(2006, 10, 30, 15, 0),
                   _ns(2005, 3, 20, 15, 0), _ns(2008, 3, 20, 15, 0), _ns(2008, 11, 1, 15, 0), _ns(2012, 7, 1)):
        assert zone.offset_at_utc(moment) == new_york.offset_at_utc(moment), moment
    plain = z.Zone("Eastern", "test", _windows={**zone._windows, "dynamic": None})
    assert plain.offset_at_utc(_ns(2006, 3, 20, 15, 0)) == -240                  # what the current rules alone said
    assert zone.offset_at_utc(_ns(2006, 3, 20, 15, 0)) == -300


def test_timeline_fractions_and_the_deleted_marker(env, fat16, tmp_path):
    """The cdexp MCP server's 2026-10-21 list (real-world round 3): the bodyfile lost the fractions of a second find
    shows. --fractions writes them (FAT keeps creation times to 10 ms); whole seconds stay the default, as the Sleuth
    Kit's fls writes them. Deleted entries carry " (deleted)", and the mode is the Sleuth Kit's (r/rrwxr-xr-x)."""
    whole, parts = tmp_path / "whole.body", tmp_path / "parts.body"
    cli.main(["timeline", str(fat16), "-o", str(whole)])
    cli.main(["timeline", str(fat16), "--fractions", "-o", str(parts)])
    plain = whole.read_text(encoding="utf-8").splitlines()
    fine = parts.read_text(encoding="utf-8").splitlines()
    assert len(plain) == len(fine) and not any("." in field for line in plain for field in line.split("|")[7:])
    crtimes = [line.split("|")[10] for line in fine]
    assert any("." in t for t in crtimes)                                         # 10 ms creation times
    assert all(int(float(t)) == int(p.split("|")[10]) for t, p in zip(crtimes, plain))
    assert any(line.split("|")[1].endswith(" (deleted)") for line in plain)
    assert {line.split("|")[3] for line in plain} <= {"r/rrwxr-xr-x", "d/drwxr-xr-x", "l/lrwxrwxrwx"}


def test_a_missing_tz_database_is_named_as_such(monkeypatch):
    # Windows has no system tz database; without the tzdata package every named zone fails. Say that, rather than
    # calling a real zone name unknown (found on a Windows 11 x64 run, 2026-10-30).
    import zoneinfo

    def no_zone(name):
        raise zoneinfo.ZoneInfoNotFoundError(name)

    monkeypatch.setattr(zoneinfo, "ZoneInfo", no_zone)
    monkeypatch.setattr(zoneinfo, "available_timezones", lambda: set())
    with pytest.raises(z.ZoneError, match="no tz database .*tzdata"):
        z.parse("America/Chicago", "test")
    assert z.parse("UTC-05:00", "test").name == "-05:00"        # fixed offsets need no database


def test_tzdata_is_a_dependency():
    # the fallback database zoneinfo uses where the system has none (Windows, slim Linux images)
    import tomllib

    deps = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8"))["project"]["dependencies"]
    assert any(d.split(">")[0].split(";")[0].strip() == "tzdata" for d in deps)


def test_check_times_lists_the_entries_accessed_before_created(tmp_path, request):
    """The cdexp MCP server's carried-over ask (exFAT atime-before-btime flags): the flag `times` gives each entry,
    listed for the whole volume by check-times on FAT and exFAT, deleted entries too."""
    import json
    from types import SimpleNamespace

    from cdexp import ops
    from cdexp.index import Index

    sec = 1_000_000_000
    ix = Index(tmp_path / "i")
    request.addfinalizer(ix.db.close)
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 1, 0), ("/copied.txt", "/", "copied.txt", "file", 1, 2, 0),
                ("/same.txt", "/", "same.txt", "file", 1, 3, 0), ("/mixed.txt", "/", "mixed.txt", "file", 1, 4, 0),
                ("/gone.txt", "/", "gone.txt", "file", 1, 5, 1)])
    ix._finish({})
    both = json.dumps({"utc_offsets": [-240, None, -240]})
    for path, b, a, ntfs in (("/copied.txt", 100_000, 90_000, both), ("/same.txt", 100_001, 100_000, both),
                             ("/mixed.txt", 100_000, 90_000, json.dumps({"utc_offsets": [-240, None, None]})),
                             ("/gone.txt", 100_000, 50_000, both)):
        ix.db.execute("UPDATE entries SET btime = ?, atime = ?, ntfs = ? WHERE path = ?", (b * sec, a * sec, ntfs, path))
    ix.db.commit()
    session = SimpleNamespace(index=ix, volume=SimpleNamespace(fs_type="exfat", label="0"),
                              entry=lambda path: {"path": "/"})
    result = ops.run_check_times(session, SimpleNamespace(path="/", only=None, history=False, also=[]), lambda m: None)
    found = {r["path"]: r for r in result.rows}
    assert set(found) == {"/copied.txt", "/gone.txt (deleted)"}       # same instant within 2 s; clocks not compared
    assert found["/copied.txt"]["check"] == "exfat-order"
    assert found["/copied.txt"]["detail"].startswith("accessed before it was created")
    assert result.summary["coverage"]["exfat"] == {"entries checked": 4, "accessed before created": 2}
    with pytest.raises(SystemExit, match="are NTFS checks"):
        ops.run_check_times(session, SimpleNamespace(path="/", only=["usn"], history=False, also=[]), lambda m: None)


def test_resolve_closes_the_other_indexes_it_opened(monkeypatch, tmp_path):
    """An index resolve opens through a callable (cli.Session.zone's others) is closed once read; one given as a tuple
    is its caller's. Left open, each kept an index file locked on Windows (the GUI's analyses, 2026-11-24)."""
    from types import SimpleNamespace

    from cdexp import zoneofrecord

    closed = []

    def fake(name):
        return SimpleNamespace(db=SimpleNamespace(close=lambda: closed.append(name)))

    monkeypatch.setattr(zoneofrecord, "examiner_zone", lambda *a: None)
    monkeypatch.setattr(zoneofrecord, "system_finding", lambda volume, disk, index: None)
    others = [lambda: ("1", None, None, fake("opened")), ("2", None, None, fake("given"))]
    assert zoneofrecord.resolve(tmp_path, "d", "0", None, None, None, others) is None
    assert closed == ["opened"]


def test_a_windows_zone_says_its_two_offsets():
    """The MCP server's round r1216: Windows names a zone by its standard time ("Central Standard Time") in daylight
    months too, and readers took it for UTC-06:00 while UTC-05:00 was applied. Its label says both offsets."""
    assert WIN_CENTRAL.label == ("Central Standard Time (Windows' name for the zone: UTC-06:00, UTC-05:00 in daylight "
                                 "saving time; each time takes the offset of its date)")
    fixed = z.Zone("India Standard Time", "test", _windows={"standard_offset": 330, "daylight_offset": None,
                                                            "rules": None})
    assert fixed.label == "India Standard Time (Windows' name for the zone: UTC+05:30, no daylight saving)"
    assert z.parse("America/Chicago", "test").label == "America/Chicago"
