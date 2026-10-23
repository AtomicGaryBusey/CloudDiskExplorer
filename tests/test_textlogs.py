"""Linux text logs (cdexp/textlogs.py; cdexp text-logs). The logs are written here; the real check was the OSDFCon 2019
webserver (docs/research-log.md)."""

import datetime
import struct
import types
import zoneinfo

from cdexp import files, ops, textlogs
from cdexp.index import Index

BRUSSELS = zoneinfo.ZoneInfo("Europe/Brussels")
SYSLOG = """Apr  3 18:15:13 web rsyslogd: [origin software="rsyslogd" swVersion="7.4.4" x-pid="404" x-info="http://www.rsyslog.com"] start
Apr  3 18:15:14 web systemd-logind[421]: New seat seat0.
May  4 19:37:44 web sshd[1521]: Accepted password for alice from 192.0.2.5 port 35682 ssh2
Oct  5 11:41:52 web rsyslogd: [origin software="rsyslogd" swVersion="7.4.4" x-pid="404" x-info="http://www.rsyslog.com"] start
Oct  5 13:05:47 web sudo:    alice : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/vim /etc/passwd
a line in no known form
"""


def _boots(*utc):
    return [(datetime.datetime.fromisoformat(t).replace(tzinfo=datetime.timezone.utc).astimezone(BRUSSELS)
             .replace(tzinfo=None), t) for t in utc]


def _utc(line):
    return datetime.datetime.fromtimestamp(line.time_ns / 1e9, datetime.timezone.utc).isoformat()


def test_boots_give_each_part_of_an_unrotated_file_its_year():
    """A file spanning 2016 to 2019 with nothing between: the boots wtmp records place each part (the mtime alone
    would put the 2016 lines in 2019)."""
    lines, notes = textlogs.parse(SYSLOG), set()
    textlogs.assign_years(lines, _boots("2016-04-03T16:15:16", "2019-10-05T09:41:55"),
                          datetime.datetime(2019, 10, 5, 13, 24), notes)
    textlogs.resolve(lines, BRUSSELS, notes)
    assert [ln.year for ln in lines] == [2016, 2016, 2016, 2019, 2019, None]
    assert _utc(lines[2]) == "2016-05-04T17:37:44+00:00"            # CEST, UTC+2
    assert lines[4].fields == {"host": "web", "program": "sudo", "pid": None,
                               "message": "   alice : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/vim /etc/passwd"}
    assert lines[3].year_from.startswith("a boot wtmp records at 2019-10-05") and lines[5].kind is None
    assert notes == set()


def test_a_file_rsyslog_does_not_start_in_is_anchored_by_lines_near_a_boot():
    auth = "\n".join(SYSLOG.splitlines()[1:3]) + "\nOct  5 11:41:55 web sshd[1020]: Server listening on 0.0.0.0 port 22.\n"
    lines, notes = textlogs.parse(auth), set()
    textlogs.assign_years(lines, _boots("2016-04-03T16:15:16", "2019-10-05T09:41:55"),
                          datetime.datetime(2019, 10, 5, 13, 24), notes)
    assert [ln.year for ln in lines] == [2016, 2016, 2019]


def test_without_a_boot_the_year_comes_from_the_last_write_time_back_across_new_year():
    lines, notes = textlogs.parse("Dec 31 23:59:58 h a: x\nJan  1 00:00:02 h a: y\n"), set()
    textlogs.assign_years(lines, [], datetime.datetime(2020, 1, 1, 0, 5), notes)
    assert [ln.year for ln in lines] == [2019, 2020] and lines[0].year_from == "the file's last-write time"
    assert any("cannot be seen" in n for n in notes)


def test_apache_logs_and_the_hour_summer_time_ends():
    access = ('192.0.2.9 - bob [05/Oct/2019:13:17:48 +0200] "GET /jabc/scripts/update.php?cmd=id HTTP/1.1" 200 125 '
              '"-" "curl/7.58"\n')
    error = "[Sun Oct 27 02:30:00.000001 2019] [:error] [pid 1789] [client 192.0.2.9:41888] PHP Notice: x\n"
    lines, notes = textlogs.parse(access + error), set()
    textlogs.resolve(lines, BRUSSELS, notes)
    assert _utc(lines[0]) == "2019-10-05T11:17:48+00:00" and lines[0].fields["status"] == "200"
    assert lines[0].fields["user"] == "bob" and lines[0].fields["request"].startswith("GET /jabc")
    assert _utc(lines[1]) == "2019-10-27T00:30:00.000001+00:00"       # 02:30 came twice: the first (CEST) is taken
    assert any("twice" in n for n in notes)


def test_hostile_input_does_not_raise():
    for text in ("Feb 30 25:61:61 h x\n", "Abc  1 00:00:00 h x\n", "\x00" * 1000, "[Mon Feb 30 00:00:00 2019] x\n",
                 "a" * (textlogs.MAX_LINE * 2)):
        lines, notes = textlogs.parse(text), set()
        textlogs.assign_years(lines, [], datetime.datetime(2020, 1, 1), notes)
        textlogs.resolve(lines, BRUSSELS, notes)
        assert all(len(ln.text) <= textlogs.MAX_LINE for ln in lines)


def _wtmp_boot(sec):
    return struct.pack("<hxxi32s4s32s256shhiii16s20x", 2, 0, b"~", b"~~", b"reboot", b"5.15", 0, 0, 0, sec, 0, bytes(16))


def test_the_command_reads_the_logs_with_the_volumes_zone_and_wtmp(tmp_path, monkeypatch):
    contents = {"/var/log/syslog": SYSLOG.encode(), "/var/log/wtmp": _wtmp_boot(1459700116) + _wtmp_boot(1570268515),
                "/var/log/apache2/access.log": b'192.0.2.9 - - [05/Oct/2019:13:17:48 +0200] "GET / HTTP/1.1" 200 1\n',
                "/var/log/dpkg.log": b"2016-04-03 18:05:57 startup archives unpack\n",
                "/etc/timezone": b"Europe/Brussels\n"}
    rows = [("/", None, "", "dir", 0, 1, 0)]
    for folder in ("/etc", "/var", "/var/log", "/var/log/apache2"):
        rows.append((folder, folder.rsplit("/", 1)[0] or "/", folder.rsplit("/", 1)[1], "dir", 0, 2 + len(rows), 0))
    for path, data in contents.items():
        parent, name = path.rsplit("/", 1)
        rows.append((path, parent, name, "file", len(data), 20 + len(rows), 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=ix, case_insensitive=False, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ext", label="0"))
    result = ops.run_text_logs(session, types.SimpleNamespace(path=None), lambda m: None)
    found = list(result.rows)
    assert {r["file"] for r in found} == {"/var/log/syslog", "/var/log/apache2/access.log"}   # dpkg.log is not one
    sudo = next(r for r in found if r["program"] == "sudo")
    assert sudo["time"] == "2019-10-05T11:05:47.0000000Z" and sudo["year_from"].startswith("a boot wtmp records")
    assert any("Europe/Brussels" in n for n in result.notes)
    grep = ops.run_text_logs(session, types.SimpleNamespace(path=None, grep="vim /etc/passwd",
                                                            after="2019-01-01T00:00:00Z"), lambda m: None)
    assert [r["line"] for r in grep.rows] == [5]
