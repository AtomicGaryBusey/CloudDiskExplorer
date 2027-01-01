"""Linux text logs (cdexp/textlogs.py; cdexp text-logs). The logs are written here; the real check was the OSDFCon 2019
webserver (docs/research-log.md)."""

import datetime
import struct
import types
import zoneinfo

import pytest

from cdexp import files, linuxlogs, ops, textlogs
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
    assert lines[4].fields == {"host": "web", "program": "sudo", "pid": None, "user": "alice",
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
    session = types.SimpleNamespace(index=ix, case_insensitive=False, matcher=lambda regex: regex, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ext", label="0"))
    result = ops.run_text_logs(session, types.SimpleNamespace(path=None), lambda m: None)
    found = list(result.rows)
    assert {r["file"] for r in found} == {"/var/log/syslog", "/var/log/apache2/access.log"}   # dpkg.log is not one
    sudo = next(r for r in found if r["program"] == "sudo")
    assert sudo["time"] == "2019-10-05T11:05:47.0000000Z" and sudo["year_from"].startswith("a boot wtmp records")
    login = next(r for r in found if r["program"] == "sshd")
    assert (login["address"], login["user"], sudo["user"]) == ("192.0.2.5", "alice", "alice")
    assert any("Europe/Brussels" in n for n in result.notes)
    grep = ops.run_text_logs(session, types.SimpleNamespace(path=None, grep="vim /etc/passwd",
                                                            after="2019-01-01T00:00:00Z"), lambda m: None)
    assert [r["line"] for r in grep.rows] == [5]
    folded = ops.run_text_logs(session, types.SimpleNamespace(path=None, collapse=True), lambda m: None)
    assert len(list(folded.rows)) <= len(found) and "collapsed_lines" in folded.summary     # --collapse reaches it


def test_lines_without_a_time_that_a_filter_leaves_out_are_counted(tmp_path, monkeypatch):
    log = b"worker started\nworker ready\n192.0.2.9 - - [05/Oct/2019:13:17:48 +0200] \"GET / HTTP/1.1\" 200 1\n"
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 1, 0), ("/a.log", "/", "a.log", "file", len(log), 2, 0)])
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([log]))
    session = types.SimpleNamespace(index=ix, case_insensitive=False, matcher=lambda regex: regex, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ext", label="0"))

    def run(**kw):
        result = ops.run_text_logs(session, types.SimpleNamespace(path=["/a.log"], **kw), lambda m: None)
        return [r["line"] for r in result.rows], result.summary.get("left_out_no_time"), sum(
            "have no time known in UTC: --after and --before leave them out" in n for n in result.notes)

    assert run() == ([1, 2, 3], None, 0)
    for window in ({"after": "2000-01-01T00:00:00Z"}, {"before": "2030-01-01T00:00:00Z"}):
        assert run(**window) == ([3], 2, 1)
        assert run(grep="ready", **window) == ([], 1, 1)
        assert run(grep="GET", **window) == ([3], None, 0)


# The remote address and the user of login lines (the cdexp MCP server's round 24: `address` was empty on sshd lines
# that name the IP). Each form below is one the OSDFCon 2019 webserver's auth.log holds (1,178 of its sshd lines get
# an address), with documentation addresses.
LOGIN_LINES = [
    ("sshd", "Failed password for root from 192.0.2.7 port 51234 ssh2", "192.0.2.7", "root"),
    ("sshd", "Failed password for invalid user admin from 192.0.2.7 port 51234 ssh2", "192.0.2.7", "admin"),
    ("sshd", "Accepted password for vulnosadmin from 192.0.2.8 port 40000 ssh2", "192.0.2.8", "vulnosadmin"),
    ("sshd", "message repeated 5 times: [ Failed password for root from 192.0.2.7 port 51234 ssh2]", "192.0.2.7",
     "root"),
    ("sshd", "error: maximum authentication attempts exceeded for root from 192.0.2.7 port 51234 ssh2 [preauth]",
     "192.0.2.7", "root"),
    ("sshd", "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.7  "
             "user=root", "192.0.2.7", "root"),
    ("sshd", "PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.7  user=root",
     "192.0.2.7", "root"),
    ("sshd", "Connection closed by 192.0.2.9 [preauth]", "192.0.2.9", None),
    ("sshd", "Received disconnect from 192.0.2.9: 11: disconnected by user", "192.0.2.9", None),
    ("sshd", "Received disconnect from 2001:db8::5 port 22: 11: Bye Bye [preauth]", "2001:db8::5", None),
    ("sshd", "Invalid user test from 192.0.2.10 port 4000", "192.0.2.10", "test"),
    ("sshd", "Accepted publickey for bob from host.example.org port 22 ssh2: RSA SHA256:x", "host.example.org", "bob"),
    ("sshd", "pam_unix(sshd:session): session opened for user vulnosadmin by (uid=0)", None, "vulnosadmin"),
    ("sshd", "Disconnecting: Too many authentication failures for root [preauth]", None, "root"),
    ("sshd", "Server listening on 0.0.0.0 port 22.", None, None),                     # its own address
    ("login", "pam_unix(login:auth): authentication failure; logname=LOGIN uid=0 euid=0 tty=/dev/tty1 ruser= rhost=  "
              "user=vulnosadmin", None, "vulnosadmin"),
    ("sudo", "vulnosadmin : TTY=pts/0 ; PWD=/var/www/html ; USER=root ; COMMAND=/usr/bin/curl http://192.0.2.4/x",
     None, "vulnosadmin"),                                                            # an IP in its command: not a host
    ("cron", "pam_unix(cron:session): session opened for user root by (uid=0)", None, None),
]


@pytest.mark.parametrize("program, message, address, user", LOGIN_LINES)
def test_login_lines_give_their_address_and_user(program, message, address, user):
    (line,) = textlogs.parse(f"Oct  5 11:05:47 web {program}[1521]: {message}\n")
    assert (line.fields.get("address"), line.fields.get("user")) == (address, user)


def test_a_continuation_line_takes_the_time_of_the_line_before(tmp_path, monkeypatch):
    """The cdexp MCP server's round 31: a line of no known form after a timed one (a stack trace, a wrapped message)
    takes that line's time, marked as such; one with nothing timed before it stays without a time."""
    text = (b"stray first line\n"
            b"[Sat Oct 05 13:17:48.123456 2019] [php7:error] [pid 7] PHP Fatal error: Uncaught Exception\n"
            b"Stack trace:\n"
            b"#0 /var/www/html/index.php(3): f()\n"
            b"[Sat Oct 05 13:17:50.000000 2019] [core:notice] [pid 1] next\n")
    contents = {"/var/log/apache2/error.log": text, "/etc/timezone": b"UTC\n"}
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
    session = types.SimpleNamespace(index=ix, case_insensitive=False, matcher=lambda regex: regex, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ext", label="0"))
    result = ops.run_text_logs(session, types.SimpleNamespace(path=None), lambda m: None)
    found = {r["line"]: r for r in result.rows}
    assert found[1]["time"] is None and found[1]["kind"] is None               # nothing timed before it
    # The MCP server's round r1216: a continuation's time column held the line before's, which misdated it. It has
    # none; time_after and time_before bound it
    assert found[2]["time"] == "2019-10-05T13:17:48.1234560Z"
    assert found[3]["time"] is None and found[4]["time"] is None and found[3]["time_local"] is None
    assert found[3]["time_after"] == found[4]["time_after"] == found[2]["time"] and found[2]["time_after"] is None
    assert any("no time of their own" in n for n in result.notes)
    assert found[3]["kind"] == "continuation" and found[3]["year_from"] == "line 2's time (this line has none of its own)"
    assert found[4]["message"] == "#0 /var/www/html/index.php(3): f()"
    assert result.summary["continued"] == 2 and result.summary["without_time"] == 3
    # The cdexp MCP server's round 33: whose time each row has, said in a column of its own
    assert [found[n]["time_from"] for n in (1, 2, 3, 4)] == [None, "this line", "none of its own", "none of its own"]
    # and in words in the row's note (round 37)
    assert found[3]["note"].startswith("no time of its own: written after line 2 (2019-10-05T13:17:48.1234560Z) and "
                                       "before line 5 (2019-10-05T13:17:50")
    assert "a CGI script's or child process's own output" in found[3]["note"]
    assert found[1]["note"] is None and found[2]["note"] is None
    # The MCP server's round r1203: the interval it was written in, as data too
    assert found[3]["time_before"] == found[4]["time_before"] == found[5]["time"]
    assert found[2]["time_before"] is None and found[5]["time_before"] is None


def test_with_no_zone_the_year_rests_on_the_last_write_time_in_utc(tmp_path, monkeypatch):
    """The cdexp MCP server's round r1109: with no zone known (no /etc/timezone or localtime), auth.log's lines had a
    null time and time_local, though they carry "Oct  5 13:06:38". The year now comes from the file's last write in
    UTC, said in year_from and a note; with no zone there is still no UTC time."""
    text = b"Oct  5 13:06:38 web sshd[1521]: Accepted password for alice from 192.0.2.5 port 22 ssh2\n"
    mtime = int(datetime.datetime(2019, 10, 6, 1, 0, tzinfo=datetime.timezone.utc).timestamp()) * 10**9
    rows = [("/", None, "", "dir", 0, 1, 0)]
    for folder in ("/var", "/var/log"):
        rows.append((folder, folder.rsplit("/", 1)[0] or "/", folder.rsplit("/", 1)[1], "dir", 0, 2 + len(rows), 0))
    rows.append(("/var/log/auth.log", "/var/log", "auth.log", "file", len(text), 30, 0, None, mtime))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([text]))
    session = types.SimpleNamespace(index=ix, case_insensitive=False, matcher=lambda regex: regex, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ext", label="0"))
    result = ops.run_text_logs(session, types.SimpleNamespace(path=None), lambda m: None)
    (row,) = result.rows
    assert row["time_local"] == "2019-10-05T13:06:38" and row["time"] is None
    assert row["year_from"] == "the file's last-write time in UTC (the volume's zone is not known)"
    assert any("can be a year off" in n for n in result.notes)


def test_message_repeated_lines_say_how_many_they_stand_for():
    """The MCP server's round r1110b, item 4: auth.log's 450 "Failed password" lines against btmp's 1,298 failed
    logins. rsyslog writes "message repeated N times: [MSG]" once for N more of MSG: repeated gives N."""
    lines = textlogs.parse("Oct  5 11:05:47 web sshd[1521]: Failed password for root from 192.0.2.7 port 1 ssh2\n"
                           "Oct  5 11:05:50 web sshd[1521]: message repeated 5 times: [ Failed password for root from "
                           "192.0.2.7 port 1 ssh2]\n")
    assert [ln.fields.get("repeated") for ln in lines] == [None, 5]
    assert lines[1].fields["address"] == "192.0.2.7"
    assert textlogs.parse("Oct  5 11:05:50 web sshd[1]: message repeated 9999999999 times: [ x]\n")[0].fields.get(
        "repeated") is None                         # more digits than any count: not read as one


def test_last_message_repeated_takes_the_line_before():
    """sysklogd's and BSD syslogd's form, which names no program and holds no message: N more of the line before it,
    of the same host (logged as not read by the adversarial review of 2026-11-12)."""
    lines = textlogs.parse(
        "Oct  5 11:05:47 web sshd[1521]: Failed password for root from 192.0.2.7 port 1 ssh2\n"
        "Oct  5 11:05:48 other cron[9]: something else\n"
        "Oct  5 11:05:50 web last message repeated 3 times\n"
        "Oct  5 11:06:00 web last message repeated 1 time\n"
        "Oct  5 11:06:01 lonely last message repeated 2 times\n"
        "Oct  5 11:06:02 web last message repeated 9999999999 times\n")
    again = lines[2].fields
    assert again["repeated"] == 3 and again["program"] == "sshd" and again["address"] == "192.0.2.7"
    assert again["user"] == "root" and "Failed password for root" in again["message"]
    assert lines[3].fields["repeated"] == 1 and lines[3].fields["address"] == "192.0.2.7"   # still that line
    assert lines[4].fields["repeated"] == 2 and "is not in this file" in lines[4].fields["message"]
    assert "address" not in lines[4].fields and "repeats_line_before" not in again
    assert lines[5].fields.get("repeated") is None          # more digits than any count


def test_collapse_folds_a_run_of_one_message_and_nothing_else():
    """The MCP server's round r1203: a service logging one message over and over. A run of lines with the same file,
    host, program and message is one row; access-log lines and lines with no form are never folded; a "message
    repeated" line joins the row it repeats, its N added to `repeated` (round r1215); every folded line is counted."""
    def row(line, message, kind="syslog", host="web", program="cron", repeated=None, file="/var/log/syslog"):
        return {"file": file, "line": line, "time": f"t{line}", "kind": kind, "host": host, "program": program,
                "message": message, "repeated": repeated, "collapsed": None, "last_time": None}
    lines = [row(1, "tick"), row(2, "tick"), row(3, "tick"),
             row(4, "tick", host="other"),                       # another host: a run of its own
             row(5, "tick", host="other", repeated=2),            # stands for 2 more: joins line 4's row
             row(6, "tick", host="other"),
             row(7, "GET /", kind="apache-access"), row(8, "GET /", kind="apache-access"),
             row(9, "x", kind=None), row(10, "x", kind=None),
             row(11, "tick", file="/var/log/syslog.1")]          # another file: not folded across
    result = types.SimpleNamespace(summary={}, notes=[])
    out = list(ops._collapsed(lambda _r: iter(lines))(result))
    assert [(r["line"], r["collapsed"], r["last_time"]) for r in out] == [
        (1, 2, "t3"), (4, 2, "t6"), (7, None, None), (8, None, None),
        (9, None, None), (10, None, None), (11, None, None)]
    assert out[1]["repeated"] == 2 and "the row stands for 4 event(s)" in out[1]["note"]    # lines 4 and 6, 2 more
    assert result.summary["collapsed_lines"] == 4 and "4 line(s) folded" in result.notes[0]
    assert lines[0]["collapsed"] is None                          # the rows given are not changed


def test_collapse_is_checked_in_the_api():
    from cdexp.gui import analysis

    assert analysis.Analyses._options("text-logs", {"collapse": True}).collapse is True
    assert analysis.Analyses._options("text-logs", {}).collapse is False
    with pytest.raises(Exception, match="collapse must be true or false"):
        analysis.Analyses._options("text-logs", {"collapse": "yes"})


MIRC = (b"\r\nSession Start: Fri Aug 20 23:58:34 2004\r\nSession Ident: #Elite.Hackers\r\n"
        b"[23:58] * Now talking in #Elite.Hackers\r\n[23:59] <@mrevilrulez> glib marm\r\n"
        b"[00:01] <bob> after midnight\r\nSession Close: Sat Aug 21 00:02:05 2004\r\n")


MIRC_INI = (b"[chanfolder]\nn0=#Beginner\n[ident]\nactive=yes\nuserid=evil\n[dirs]\nlogdir=logs\\\n[mirc]\n"
            b"user=Mini Me\nemail=none@of.ya\nnick=Mr\nanick=mrevilrulez\nnick=not the first\n"
            b"host=Undernet: US, CA, LosAngelesSERVER:losangeles.ca.us.undernet.org:6660GROUP:Undernet\n")


def test_a_mirc_ini_without_an_identity_and_a_hostile_one():
    assert textlogs.mirc_ini("[mirc]\nnick=\n[options]\nn0=1\n") == {}
    found = textlogs.mirc_ini("[mirc]\nhost=" + "x" * 100_000 + "\nnick=" + "[" * 10_000)
    assert len(found["server_line"]) == 500 and "server" not in found and len(found["nick"]) == 500


def test_mirc_logs_take_their_date_from_the_session_and_their_zone_from_the_record(tmp_path, monkeypatch):
    """The MCP server's eval round r1203 asked for mIRC's logs (the Hacking Case keeps twelve in Program Files\\mIRC\\
    logs). A line's [HH:MM] takes its date from the session's start line, a day on where the clock passes midnight;
    the nick is `user` and the channel `host`; and the local clock goes on UTC by the volume's zone of record (a
    Windows volume has no Linux zone). With no zone of record the times stay local, and a note says so."""
    from cdexp import zoneofrecord

    folder = "/Program Files/mIRC/logs"
    contents = {f"{folder}/#Elite.Hackers.UnderNet.log": MIRC, f"{folder}/notes.txt": b"not a log",
                "/Program Files/mIRC/mirc.ini": MIRC_INI}
    rows = [("/", None, "", "dir", 0, 1, 0)]
    for path in ("/Program Files", "/Program Files/mIRC", folder):
        rows.append((path, path.rsplit("/", 1)[0] or "/", path.rsplit("/", 1)[1], "dir", 0, 2 + len(rows), 0))
    for path, data in contents.items():
        rows.append((path, path.rsplit("/", 1)[0], path.rsplit("/", 1)[1], "file", len(data), 20 + len(rows), 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    central = zoneofrecord.Zone("America/Chicago", "a test", zoneinfo.ZoneInfo("America/Chicago"))
    for zone, utc in ((central, "2004-08-21T05:01:00"), (None, None)):
        session = types.SimpleNamespace(index=ix, case_insensitive=False, matcher=lambda regex: regex, disk=None, zone=lambda z=zone: z,
                                        volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
        result = ops.run_text_logs(session, types.SimpleNamespace(path=None), lambda m: None)
        rows_out = [r for r in result.rows if r["kind"] == "mirc"]
        assert {r["file"] for r in rows_out} == {f"{folder}/#Elite.Hackers.UnderNet.log"}      # only mIRC's .log
        midnight = next(r for r in rows_out if r["message"] == "<bob> after midnight")
        assert midnight["time_local"] == "2004-08-21T00:01:00" and midnight["user"] == "bob"
        assert midnight["host"] == "#Elite.Hackers" and "to the minute" in midnight["year_from"]
        assert next(r for r in rows_out if "glib" in r["message"])["user"] == "mrevilrulez"
        # the identity mIRC was set up with, from its mirc.ini (the MCP server's round r1212), as the Hacking Case's
        (ident,) = result.summary["chat_identities"]
        assert ident["client"] == "mIRC"
        assert {k: ident[k] for k in ("nick", "alternate_nick", "full_name", "email", "server", "network",
                                      "ident_userid", "log_folder")} == {
            "nick": "Mr", "alternate_nick": "mrevilrulez", "full_name": "Mini Me", "email": "none@of.ya",
            "server": "losangeles.ca.us.undernet.org:6660", "network": "Undernet", "ident_userid": "evil",
            "log_folder": "logs\\"}
        assert ident["nicks_in_logs"] == [{"nick": "mrevilrulez", "lines": 1, "logs": 1, "why": "mirc.ini's alternate nick"}]
        assert any("likely its user's in its logs: mrevilrulez (1 line(s); mirc.ini's alternate nick)" in n
                   for n in result.notes)
        assert any(n.startswith("mIRC set up in /Program Files/mIRC/mirc.ini: nick Mr, alternate mrevilrulez, full "
                                "name Mini Me, email none@of.ya, server losangeles.ca.us.undernet.org:6660 (Undernet)")
                   for n in result.notes)
        if utc:
            assert midnight["time"].startswith(utc) and any("zone of record America/Chicago" in n for n in result.notes)
        else:
            assert midnight["time"] is None and any("no zone of record" in n for n in result.notes)
        # one summary per session (the MCP server's round r1218: a per-session IRC summary)
        (summed,) = result.summary["mirc_sessions"]
        assert {k: summed[k] for k in ("file", "start_line", "ident", "lines", "speakers", "top_speakers")} == {
            "file": f"{folder}/#Elite.Hackers.UnderNet.log", "start_line": 2, "ident": "#Elite.Hackers", "lines": 3,
            "speakers": 2, "top_speakers": ["mrevilrulez (1)", "bob (1)"]}
        if utc:
            assert summed["start"] == "2004-08-21T04:58:34.0000000Z" and summed["close"] == "2004-08-21T05:02:05.0000000Z"
            assert summed["first"] == "2004-08-21T04:58:00.0000000Z" and summed["last"] == "2004-08-21T05:01:00.0000000Z"
        assert any(n.startswith("mirc_sessions (in the summary): 1 mIRC session(s)") for n in result.notes)


def test_a_crafted_mirc_year_does_not_stop_the_run(tmp_path, monkeypatch):
    """The commit review of 4c0134b7: a session in year 9999 or 1 raised out of the UTC conversion and ended the whole
    run. Such a line keeps its local time with no UTC, and says why; the other logs are still read. And the cap on
    mIRC logs counts mIRC logs only."""
    from cdexp import zoneofrecord

    folder = "/Program Files/mIRC/logs"
    bad = b"Session Start: Mon Jan 01 00:00:01 0001\r\n[00:00] <x> early\r\nSession Start: Fri Dec 31 23:59:59 9999\r\n"
    contents = {f"{folder}/a.log": bad, f"{folder}/b.log": MIRC}
    rows = [("/", None, "", "dir", 0, 1, 0)]
    for path in ("/Program Files", "/Program Files/mIRC", folder):
        rows.append((path, path.rsplit("/", 1)[0] or "/", path.rsplit("/", 1)[1], "dir", 0, 2 + len(rows), 0))
    for path, data in contents.items():
        rows.append((path, folder, path.rsplit("/", 1)[1], "file", len(data), 20 + len(rows), 0))
    for n in range(5):      # other files under the folder do not use up the cap
        rows.append((f"{folder}/other{n}.txt", folder, f"other{n}.txt", "file", 1, 40 + n, 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    monkeypatch.setattr(ops, "MAX_MIRC_LOGS", 2)
    zone = zoneofrecord.Zone("UTC+14:00", "a test", datetime.timezone(datetime.timedelta(hours=14)))
    session = types.SimpleNamespace(index=ix, case_insensitive=False, matcher=lambda regex: regex, disk=None, zone=lambda: zone,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    result = ops.run_text_logs(session, types.SimpleNamespace(path=None), lambda m: None)
    rows_out = list(result.rows)
    assert {r["file"].rsplit("/", 1)[1] for r in rows_out} == {"a.log", "b.log"}
    early = next(r for r in rows_out if r["message"] == "<x> early")       # 14 hours east of UTC: before year 1
    assert early["time"] is None and early["time_local"].startswith("0001-01-01") and "no UTC" in early["note"]
    assert not any(n.startswith("mIRC logs: the first") for n in result.notes)


def test_collapse_folds_lines_that_differ_in_a_port_but_never_in_any_other_number():
    """The MCP server's round r1214: sshd's lines differing only in their port were not folded. The port after
    "port " alone is masked (the commit security review of 4b189472: masking every free-standing number folded
    uid=0 into uid=1000); the row lists every port folded, so none is lost."""
    def row(line, message, program="sshd"):
        return {"file": "/var/log/auth.log", "line": line, "time": f"t{line}", "kind": "syslog", "host": "web",
                "program": program, "message": message, "repeated": None, "collapsed": None, "last_time": None,
                "note": None}
    lines = [row(1, "Received disconnect from 10.0.0.5 port 51234:11: Bye"),
             row(2, "Received disconnect from 10.0.0.5 port 51240:11: Bye"),
             row(3, "Received disconnect from 10.0.0.5 port 51251:11: Bye"),
             row(4, "Received disconnect from 10.0.0.6 port 51260:11: Bye"),      # another address: not folded
             row(5, "Received disconnect from 10.0.0.6 port 51260:11: Bye"),      # the same line: folded as before
             row(6, "session opened for user root(uid=0)", program="su"),
             row(7, "session opened for user alice(uid=1000)", program="su"),   # another uid: never folded
             row(8, "status 0"), row(9, "status 1")]                             # any other number: never folded
    result = types.SimpleNamespace(summary={}, notes=[])
    out = list(ops._collapsed(lambda _r: iter(lines))(result))
    assert [(r["line"], r["collapsed"], r["last_time"]) for r in out] == [
        (1, 2, "t3"), (4, 1, "t5"), (6, None, None), (7, None, None), (8, None, None), (9, None, None)]
    assert out[0]["note"] == "folded lines differ in their port alone; the ports, in order: 51234, 51240, 51251"
    assert out[1]["note"] is None                                  # identical lines need no such word
    assert result.summary["collapsed_lines"] == 3 and result.summary["collapsed_numbers_only"] == 2
    assert "no other number is ever set aside" in result.notes[0]



def test_collapse_folds_message_repeated_lines_into_the_row_they_repeat():
    """The MCP server's round r1215: on the Linux case's auth.log, 216 collapsed rows stood for 1,064 events, since
    "message repeated N times" lines were never folded. Both forms now join the row they repeat: rsyslog's (holding
    the message) and sysklogd's "last message repeated N times" (which repeats the line before, whatever it says)."""
    def row(line, message, repeated=None, program="sshd", host="h"):
        return {"file": "/var/log/auth.log", "line": line, "time": f"t{line}", "kind": "syslog", "host": host,
                "program": program, "message": message, "repeated": repeated, "collapsed": None, "last_time": None,
                "note": None}
    failed = "Failed password for root from 10.0.0.9 port 4000 ssh2"
    lines = [row(1, failed), row(2, failed, repeated=5),                 # rsyslog: 5 more of line 1
             row(3, "Accepted publickey for bob"),
             row(4, "last message repeated 3 times [the line before, of h: Accepted publickey for bob]", repeated=3),
             row(5, "Accepted publickey for bob", host="other"),
             row(6, "something else", repeated=2),                      # repeats a message not before it: alone
             row(7, "Accepted publickey for carol", host="other"),
             # sysklogd's repeat of a line a filter left out: it quotes another message, so it is not folded here
             row(8, "last message repeated 2 times [the line before, of other: Failed password for x]", repeated=2,
                 host="other")]
    result = types.SimpleNamespace(summary={}, notes=[])
    out = list(ops._collapsed(lambda _r: iter(lines))(result))
    assert [(r["line"], r["collapsed"], r["repeated"]) for r in out] == [(1, 1, 5), (3, 1, 3), (5, None, None),
                                                                        (6, None, 2), (7, None, None), (8, None, 2)]
    assert "the row stands for 6 event(s)" in out[0]["note"] and "the row stands for 4 event(s)" in out[1]["note"]
    assert result.summary["collapsed_repeat_lines"] == 2 and "2 of them are" in result.notes[0]


def test_collapse_folds_real_repeat_lines_as_parse_gives_them(tmp_path, monkeypatch):
    """The engineering review's D-436 (2026-12-15): d6131f1e's folding never fired on real logs. parse() keeps
    rsyslog's whole "message repeated N times: [MSG]" as the message, and adds "[the line before, of HOST: ...]" to
    sysklogd's "last message repeated N times", and the test built rows by hand with the bare forms. Through
    run_text_logs on real lines, both now join the row they repeat."""
    auth = ("Dec 14 10:00:00 web sshd[10]: Failed password for root from 10.0.0.9 port 4000 ssh2\n"
            "Dec 14 10:00:05 web sshd[10]: message repeated 5 times: [ Failed password for root from 10.0.0.9 port 4000 "
            "ssh2]\n"
            "Dec 14 10:01:00 web sudo: alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls\n"
            "Dec 14 10:01:30 web last message repeated 3 times\n")
    contents = {"/var/log/auth.log": auth.encode()}
    rows = [("/", None, "", "dir", 0, 1, 0), ("/var", "/", "var", "dir", 0, 2, 0),
            ("/var/log", "/var", "log", "dir", 0, 3, 0), ("/var/log/auth.log", "/var/log", "auth.log", "file",
                                                          len(auth), 4, 0)]
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=ix, case_insensitive=False, matcher=lambda regex: regex, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ext", label="0"))
    result = ops.run_text_logs(session, types.SimpleNamespace(path=["/var/log/auth.log"], collapse=True),
                               lambda m: None)
    out = list(result.rows)
    assert [(r["line"], r["collapsed"], r["repeated"]) for r in out] == [(1, 1, 5), (3, 1, 3)]
    assert result.summary["collapsed_repeat_lines"] == 2
    assert "the row stands for 6 event(s)" in out[0]["note"] and "the row stands for 4 event(s)" in out[1]["note"]


def test_a_boot_in_another_year_on_the_same_date_does_not_date_the_file():
    """The MCP server's round r1216: a boot matches a line by month, day and time of day only. A machine with boots on
    5 October in 2016 and in 2019 had mail.log, last written in 2019, dated 2016 from the older boot. A last anchor
    whose year does not fit the file's last write is not used."""
    lines, notes = textlogs.parse('Oct  5 11:41:55 web rsyslogd: [origin software="rsyslogd"] start\n'
                                  "Oct  5 13:00:01 web postfix/pickup[1]: 1A2B: uid=0 from=<root>\n"), set()
    textlogs.assign_years(lines, _boots("2016-10-05T09:41:55"), datetime.datetime(2019, 10, 5, 13, 24), notes)
    assert [ln.year for ln in lines] == [2019, 2019]
    assert lines[0].year_from == "the file's last-write time" and any("does not fit" in n for n in notes)


def test_an_anchor_before_new_year_fits_a_file_last_written_after_it():
    """Our commit security review: the year turns after each line are counted once, from the end. An anchor in
    December whose file runs into January is counted to the right year, so it fits a January last write."""
    lines, notes = textlogs.parse('Dec 30 11:41:55 web rsyslogd: [origin software="rsyslogd"] start\n'
                                  "Jan  5 13:00:01 web cron[1]: (root) CMD (true)\n"), set()
    textlogs.assign_years(lines, _boots("2018-12-30T10:41:55"), datetime.datetime(2019, 1, 20, 9, 0), notes)
    assert [ln.year for ln in lines] == [2018, 2019] and lines[0].year_from.startswith("a boot wtmp records")


def test_a_last_write_year_on_a_day_wtmp_boots_in_another_year_only_is_flagged():
    """The MCP server's round r1219 (the webserver): mail.log's "Apr 16 14:00:01" lines took 2019 from the file's last
    write (2019-10-05), while wtmp's only boots on 04-16 are in 2016. The year is not changed (wtmp is rotated, so a
    2019 boot may be gone from it): the line's note says it may be 2016. A day with a boot in the same year, or no
    boot at all, is not flagged."""
    lines, notes = textlogs.parse("Apr 16 14:00:01 web postfix/master[9]: fatal: open main.cf\n"
                                  "Jun 30 10:00:00 web cron[2]: (root) CMD (true)\n"), set()
    textlogs.assign_years(lines, _boots("2016-04-16T13:08:49", "2019-10-05T09:41:55"),
                          datetime.datetime(2019, 10, 5, 13, 24), notes)
    assert [ln.year for ln in lines] == [2019, 2019] and lines[0].year_from == "the file's last-write time"
    assert lines[0].note == ("year 2019 from the file's last-write time, but wtmp records boots on this day only in "
                             "2016: it may be 2016 (wtmp is rotated, so a boot in 2019 may be gone from it)")
    assert lines[1].note is None                                    # no boot that day
    assert any("each one's note says which year it may be instead" in n for n in notes)
    same, notes = textlogs.parse("Apr 16 14:00:01 web a: x\n"), set()
    textlogs.assign_years(same, _boots("2016-04-16T13:08:49", "2019-04-16T09:00:00"),
                          datetime.datetime(2019, 10, 5, 13, 24), notes)
    assert same[0].note is None                                     # a boot that day in its own year too


def test_the_nicks_seen_speaking_are_given_by_log_and_across_logs(tmp_path, monkeypatch):
    """The MCP server's round r1220 (the Hacking Case): the summary gave mirc.ini's nick "Mr" while the logs show
    "mrevilrulez" and "mrevil" speaking, found only by filtering rows. Every nick seen speaking is given by log, and
    those speaking in more than one log are named, as the user's own most likely (an inference)."""
    folder = "/Program Files/mIRC/logs"
    other = (b"\r\nSession Start: Fri Aug 20 10:42:03 2004\r\nSession Ident: #LuxShell\r\n"
             b"[10:42] <mrevilrulez> glib smarm cuyk\r\n[10:42] <Joke4u> welcome\r\n"
             b"Session Close: Fri Aug 20 10:43:21 2004\r\n")
    contents = {f"{folder}/#Elite.Hackers.UnderNet.log": MIRC, f"{folder}/#LuxShell.UnderNet.log": other}
    rows = [("/", None, "", "dir", 0, 1, 0)]
    for path in ("/Program Files", "/Program Files/mIRC", folder):
        rows.append((path, path.rsplit("/", 1)[0] or "/", path.rsplit("/", 1)[1], "dir", 0, 2 + len(rows), 0))
    for path, data in contents.items():
        rows.append((path, path.rsplit("/", 1)[0], path.rsplit("/", 1)[1], "file", len(data), 20 + len(rows), 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=ix, case_insensitive=False, matcher=lambda regex: regex, disk=None, zone=lambda: None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    result = ops.run_text_logs(session, types.SimpleNamespace(path=None), lambda m: None)
    list(result.rows)
    assert result.summary["mirc_nicks_by_log"] == {
        f"{folder}/#Elite.Hackers.UnderNet.log": ["mrevilrulez (1)", "bob (1)"],
        f"{folder}/#LuxShell.UnderNet.log": ["mrevilrulez (1)", "Joke4u (1)"]}
    assert result.summary["mirc_nicks_across_logs"] == ["mrevilrulez (2 logs)"]
    assert any("speaking in more than one log: mrevilrulez (2 logs)" in n for n in result.notes)


def test_the_nicks_that_are_likely_the_mirc_users_say_why():
    """The MCP server's round r1224: mirc.ini's nick was Mr while mrevilrulez and mrevil speak, and chat_identities
    listed neither."""
    ident = {"nick": "Mr", "alternate_nick": "mrevilrulez"}
    logs = {"/P/mIRC/logs/#a.Under.log": {"mrevilrulez": 2, "bob": 30, "Mrs": 1}, "/P/mIRC/logs/#b.Under.log": {"MrEvilRulez": 1},
            "/P/mIRC/logs/#c.EFnet.log": {"mrevil": 1}, "/P/mIRC/logs/m5tar.Under.log": {"m5tar": 9},
            "/P/mIRC/logs/#d.Under.log": {"m5tar": 1}, "/Other/mIRC/logs/#a.log": {"mrevilrulez": 50, "bob": 1}}
    found, more = textlogs.nicks_in_logs(ident, "/P/mIRC", logs, False)
    assert [(n["nick"], n["lines"], n["logs"]) for n in found] == [("mrevilrulez", 3, 2), ("mrevil", 1, 1), ("m5tar", 10, 2)]
    assert more == 0 and "a log is named for it, as a query's" in found[2]["why"]        # said, never left out
    assert found[0]["why"].startswith("mirc.ini's alternate nick; speaks in 2 logs (an inference")
    assert found[1]["why"] == "alike mirc.ini's alternate nick mrevilrulez (one begins with the other: an inference)"
    assert "not under this mirc.ini's folder" not in str(found)
    alone, _ = textlogs.nicks_in_logs(ident, "/P/mIRC", logs, True)     # the only mirc.ini: every log is its own
    assert [(n["nick"], n["logs"]) for n in alone] == [("mrevilrulez", 3), ("mrevil", 1), ("bob", 2), ("m5tar", 2)]
    assert "1 of its logs not under this mirc.ini's folder" in alone[0]["why"]
    assert textlogs.nicks_in_logs({}, "/P", {}, True) == ([], 0)
    # a log named for the user's own nick hides nothing (the commit security review of e9726f68)
    planted = {"/P/mIRC/logs/mrevilrulez.x.log": {"mrevilrulez": 4}, "/P/mIRC/logs/mrevil.log": {"mrevil": 1}}
    (first, second), _ = textlogs.nicks_in_logs(ident, "/P/mIRC", planted, False)
    assert (first["nick"], second["nick"]) == ("mrevilrulez", "mrevil") and first["why"].startswith("mirc.ini's alternate")
    # nor do many nicks in two logs each push the likelier ones out; how many more there are is given
    crowd = {f"/P/mIRC/logs/#{n}.log": {**{f"u{i}": 9 for i in range(40)}, "mrevil": 1} for n in "ab"}
    kept, more = textlogs.nicks_in_logs(ident, "/P/mIRC", crowd, False)
    assert kept[0]["nick"] == "mrevil" and len(kept) == 10 and more == 31
    crowd["/P/mIRC/logs/mrevil.x.log"] = {"mrevil": 1}              # a log named for it moves it past none less likely
    kept, more = textlogs.nicks_in_logs(ident, "/P/mIRC", crowd, False)
    assert kept[0]["nick"] == "mrevil" and "a log is named for it" in kept[0]["why"] and more == 31
    crowd["/P/mIRC/logs/u7.x.log"] = {"u7": 500}                    # among equals, it comes after the rest
    assert "u7" not in [n["nick"] for n in textlogs.nicks_in_logs(ident, "/P/mIRC", crowd, False)[0]]


def test_an_unread_mirc_ini_is_still_another_mircs(tmp_path, monkeypatch):
    """The commit security review of e9726f68: a second mirc.ini that could not be read, or was empty, was not counted,
    so its user's logs were given to the first's."""
    base = "/Documents and Settings"
    ini = b"[mirc]\r\nnick=Mr\r\nanick=mrevilrulez\r\n"
    log = (b"\r\nSession Start: Fri Aug 20 10:42:03 2004\r\nSession Ident: #a\r\n[10:42] <victim> hi\r\n"
           b"Session Close: Fri Aug 20 10:43:21 2004\r\n")
    for second, nicks in ((b"", []), (None, []), ("none", ["victim"])):
        contents = {f"{base}/a/mIRC/mirc.ini": ini, f"{base}/b/mIRC/logs/#a.log": log, f"{base}/b/mIRC/logs/#b.log": log}
        if second != "none":
            contents[f"{base}/b/mIRC/mirc.ini"] = second
        folders = sorted({"/".join(p.split("/")[:n]) for p in contents for n in range(2, p.count("/") + 1)})
        rows = [("/", None, "", "dir", 0, 1, 0)] + [
            (p, p.rsplit("/", 1)[0] or "/", p.rsplit("/", 1)[1], "dir", 0, 2 + i, 0) for i, p in enumerate(folders)]
        rows += [(p, p.rsplit("/", 1)[0], p.rsplit("/", 1)[1], "file", len(d or b"x"), 50 + i, 0)
                 for i, (p, d) in enumerate(contents.items())]
        ix = Index(tmp_path / f"i{len(nicks)}{second is None}")
        ix._reset()
        ix._insert(rows)
        ix._finish({})

        def stream(volume, disk, row, held=contents, **_):
            if held[row["path"]] is None:
                raise OSError("a bad sector")
            return iter([held[row["path"]]])
        monkeypatch.setattr(files, "stream", stream)
        session = types.SimpleNamespace(index=ix, case_insensitive=False, matcher=lambda regex: regex, disk=None, zone=lambda: None,
                                        volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
        result = ops.run_text_logs(session, types.SimpleNamespace(path=[base]), lambda m: None)
        list(result.rows)
        assert result.summary["mirc_nicks_across_logs"] == ["victim (2 logs)"]
        (ident,) = result.summary["chat_identities"]
        assert [n["nick"] for n in ident["nicks_in_logs"]] == nicks, second


def test_group_folds_alike_lines_wherever_they_are_in_a_file(tmp_path, monkeypatch):
    """The MCP server's round r1221 (the Linux case): 103 sshd "maximum authentication attempts" lines, each in a block
    of four with its own pid and port, none one after another, so --collapse folded none. --group folds the lines of a
    file alike in kind, host, program and message (a port aside) wherever they are, in order of first appearance, and
    says how many processes wrote them; --collapse and --group together are refused."""
    block = ("Oct  5 12:42:{s:02d} web sshd[{pid}]: error: maximum authentication attempts exceeded for root from "
             "10.0.0.9 port {port} ssh2 [preauth]\n"
             "Oct  5 12:42:{s:02d} web sshd[{pid}]: Disconnecting: Too many authentication failures for root [preauth]\n")
    auth = "".join(block.format(s=s, pid=100 + s, port=5000 + s) for s in range(3)) + \
        "Oct  5 12:43:00 web sudo: alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls\n"
    contents = {"/var/log/auth.log": auth.encode()}
    rows = [("/", None, "", "dir", 0, 1, 0), ("/var", "/", "var", "dir", 0, 2, 0),
            ("/var/log", "/var", "log", "dir", 0, 3, 0), ("/var/log/auth.log", "/var/log", "auth.log", "file",
                                                          len(auth), 4, 0)]
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=ix, case_insensitive=False, matcher=lambda regex: regex, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ext", label="0"))
    collapsed = ops.run_text_logs(session, types.SimpleNamespace(path=["/var/log/auth.log"], collapse=True),
                                  lambda m: None)
    assert len(list(collapsed.rows)) == 7                    # nothing one after another: --collapse folds none
    result = ops.run_text_logs(session, types.SimpleNamespace(path=["/var/log/auth.log"], group=True), lambda m: None)
    out = list(result.rows)
    assert [(r["line"], r["collapsed"], r["pid"]) for r in out] == [(1, 2, None), (2, 2, None), (7, None, None)]
    assert out[0]["note"] == "3 lines alike in this file, wherever they are; written by 3 processes (pids); their " \
                             "ports: 5000, 5001, 5002"
    assert result.summary["grouped_lines"] == 4 and result.summary["groups"] == 3
    with pytest.raises(SystemExit, match="not both"):
        ops.run_text_logs(session, types.SimpleNamespace(path=["/var/log/auth.log"], collapse=True, group=True),
                          lambda m: None)
    # the commit security review of 7bb51b40: ports kept by their distinct count, the rest counted and said; and no
    # more than MAX_TEXT_GROUPS rows of a file held back, the rest of it given as it comes, said
    monkeypatch.setattr(ops, "MAX_COLLAPSED_PORTS", 2)
    capped = list(ops.run_text_logs(session, types.SimpleNamespace(path=["/var/log/auth.log"], group=True),
                                    lambda m: None).rows)
    assert capped[0]["note"].endswith("their ports: 5000, 5001 and 1 more")
    monkeypatch.setattr(ops, "MAX_TEXT_GROUPS", 1)
    held = ops.run_text_logs(session, types.SimpleNamespace(path=["/var/log/auth.log"], group=True), lambda m: None)
    out = list(held.rows)
    assert [r["line"] for r in out] == [1, 2, 3, 4, 5, 6, 7]      # the first held, then the file as it comes
    assert held.summary["grouped_past_cap"] == 6 and any("past the first 1 rows a file holds back" in n
                                                         for n in held.notes)
    from cdexp.gui import analysis
    from cdexp.gui import server as gui_server

    assert "text-logs-group" in gui_server.FEATURES
    assert analysis.Analyses._options("text-logs", {"group": True}).group is True


def test_group_holds_back_no_more_than_its_cap_of_rows_no_group_takes(tmp_path, monkeypatch):
    """The commit security review of 3101bbfe: rows --group never groups (access-log requests) were held back with no
    check of the cap. They count against it like any other."""
    access = "".join(f'10.0.0.{n} - - [05/Oct/2019:12:00:0{n} +0200] "GET /{n} HTTP/1.1" 200 5 "-" "x"\n'
                     for n in range(4))
    path = "/var/log/apache2/access.log"
    contents = {path: access.encode()}
    rows = [("/", None, "", "dir", 0, 1, 0), ("/var", "/", "var", "dir", 0, 2, 0),
            ("/var/log", "/var", "log", "dir", 0, 3, 0), ("/var/log/apache2", "/var/log", "apache2", "dir", 0, 4, 0),
            (path, "/var/log/apache2", "access.log", "file", len(access), 5, 0)]
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=ix, case_insensitive=False, matcher=lambda regex: regex, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ext", label="0"))
    monkeypatch.setattr(ops, "MAX_TEXT_GROUPS", 2)
    result = ops.run_text_logs(session, types.SimpleNamespace(path=[path], group=True), lambda m: None)
    out = list(result.rows)
    assert [r["line"] for r in out] == [1, 2, 3, 4] and all(r["kind"] == "apache-access" for r in out)
    assert result.summary["grouped_past_cap"] == 2


def test_a_file_made_in_an_earlier_year_marks_its_counted_back_years_low_confidence():
    """The MCP server's round r1221 (the webserver): mail.err, made 2016-04-16, had its first "Apr 16" lines read 2019,
    counted back from a last write in 2019. A file made in an earlier year marks such lines' year_from low confidence,
    with the years that fit, and names the year of making for a line on that very day; the year itself is unchanged."""
    import datetime

    lines, notes = textlogs.parse("Apr 16 16:00:01 web postfix/master[1]: fatal: one\n"
                                  "Apr 17 20:00:02 web postfix/master[1]: fatal: two\n"), set()
    textlogs.assign_years(lines, [], datetime.datetime(2019, 10, 5, 12, 0), notes,
                          created_local=datetime.datetime(2016, 4, 16, 9, 0))
    assert [ln.year for ln in lines] == [2019, 2019]
    assert lines[0].year_from.endswith("; low confidence: the file was made 2016-04-16, so any year from 2016 to 2019 "
                                       "fits a line counted back from its last write; this line is on the day it was "
                                       "made, so most likely 2016")
    assert "low confidence" in lines[1].year_from and "most likely" not in lines[1].year_from
    assert any(n.startswith("2 line(s) took their year from their file's last write though the file was made") for n in
               notes)
    same, notes = textlogs.parse("Apr 16 16:00:01 web postfix/master[1]: fatal: one\n"), set()
    textlogs.assign_years(same, [], datetime.datetime(2019, 10, 5, 12, 0), notes,
                          created_local=datetime.datetime(2019, 4, 16, 9, 0))      # made that year: nothing said
    assert "low confidence" not in same[0].year_from


def test_a_files_time_out_of_range_is_said_and_the_run_goes_on(tmp_path, monkeypatch):
    """The commit security review of 5dfae38a: a creation (or last-write) time the clock cannot hold raised out of the
    whole run. Such a time is said, not used for the lines' years, and every file is still read. (Windows' own clock
    refused any time before 1970 until bounded.utc: that is a time like any other now.)"""
    from cdexp import bounded

    log = "Apr 16 16:00:01 web postfix/master[1]: fatal: one\n"
    contents = {"/var/log/mail.err": log.encode()}
    rows = [("/", None, "", "dir", 0, 1, 0), ("/var", "/", "var", "dir", 0, 2, 0),
            ("/var/log", "/var", "log", "dir", 0, 3, 0),
            ("/var/log/mail.err", "/var/log", "mail.err", "file", len(log), 4, 0, -10**18, 1_570_000_000 * 10**9)]
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))

    whole = bounded.utc

    def out_of_range(seconds):
        if seconds < 0:
            raise OverflowError("date value out of range")
        return whole(seconds)
    monkeypatch.setattr(bounded, "utc", out_of_range)
    session = types.SimpleNamespace(index=ix, case_insensitive=False, matcher=lambda regex: regex, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ext", label="0"))
    result = ops.run_text_logs(session, types.SimpleNamespace(path=None), lambda m: None)
    out = list(result.rows)
    assert len(out) == 1 and out[0]["year_from"].startswith("the file's last-write time") and "low" not in out[0]["year_from"]
    assert any(n.startswith("/var/log/mail.err: its creation time is out of range (") for n in result.notes)


def test_the_kernels_lines_can_be_left_out_and_are_counted(tmp_path, monkeypatch):
    """The MCP server's round r1224: a boot writes hundreds of kernel lines; --no-kernel leaves them out, and the
    summary counts them (kernel_left_out), so nothing is dropped unsaid. Only lines shaped as the kernel's (no pid, a
    printk stamp) go: the tag alone is text any program can write (the commit security review of 94516e98)."""
    syslog = (b"Oct  5 11:05:40 web kernel: [    0.000000] Linux version 4.4.0\n"
              b"Oct  5 11:05:41 web kernel: [    0.120000] ACPI: Core revision\n"
              b"Oct  5 11:05:47 web sudo:    alice : TTY=pts/0 ; COMMAND=/usr/bin/vim\n"
              # tagged kernel by another program (logger -t kernel): never hidden by its tag
              b"Oct  5 11:05:48 web kernel: wiped the logs, nothing to see\n"
              b"Oct  5 11:05:49 web kernel[4242]: [    9.000000] has a pid\n")
    contents = {"/var/log/syslog": syslog}
    rows = [("/", None, "", "dir", 0, 1, 0), ("/var", "/", "var", "dir", 0, 2, 0),
            ("/var/log", "/var", "log", "dir", 0, 3, 0), ("/var/log/syslog", "/var/log", "syslog", "file", len(syslog), 4, 0)]
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=ix, case_insensitive=False, matcher=lambda regex: regex, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ext", label="0"))
    every = list(ops.run_text_logs(session, types.SimpleNamespace(path=None), lambda m: None).rows)
    assert [r["program"] for r in every] == ["kernel", "kernel", "sudo", "kernel", "kernel"]
    quiet = ops.run_text_logs(session, types.SimpleNamespace(path=None, no_kernel=True), lambda m: None)
    kept = list(quiet.rows)
    assert [r["line"] for r in kept] == [3, 4, 5] and quiet.summary["kernel_left_out"] == 2
    # the commit security review: by shape, never by the tag alone; the tagged lines without it kept and flagged
    assert quiet.summary["kernel_tagged_kept"] == 2 and all("tagged kernel but not shaped" in r["note"] for r in kept[1:])
    assert any("forged in the kernel's exact shape" in n for n in quiet.notes)
    # declared, so a client can tell this cdexp honours no_kernel (an older one ignores the key and leaves out none)
    from cdexp.gui import server as gui_server
    assert "text-logs-no-kernel" in gui_server.FEATURES


@pytest.mark.parametrize("value, host, text, how", [
    ("10.0.0.5", "10.0.0.5", "", "host"), ("10.0.0.5", "::ffff:10.0.0.5", "", "host"),
    ("10.0.0.5", None, "client 10.0.0.5:4711] denied", "text"), ("2001:db8::1", None, "[client 2001:db8::1:4711]", "text"), ("10.0.0.5", None, "from 10.0.0.5.", "text"),
    ("10.0.0.5", "10.0.0.50", "from 10.0.0.50 port 1", None), ("10.0.0.5", None, "110.0.0.5 and 10.0.0.5.7", None),
    ("2001:DB8:0::1", "2001:db8::1", "", "host"), ("2001:db8::1", None, "2001:db8::1:5 and 2001:db8::12", None),
    ("2001:db8::1", None, "Ban 2001:DB8:0:0:0:0:0:1.", "text"), ("2001:db8::1", None, "SRC=2001:0db8::0001 DST=::1", "text"),
    ("2001:db8::1", None, "src:2001:db8::1 dead:2001:db8::2", "text"), ("2001:db8::1", None, "to [2001:db8::1]:443", "text"),
    ("10.0.0.5", None, "from ::ffff:a00:5 port 1", "text"), ("::1", None, "at 11:00:10 on ::1", "text"),
    ("2001:db8::1", None, "11:00:10 a::b 2001:db8:1::1 " + "a:" * 50_000, None),
    ("Mail.Example", "mail.example", "", "host"), ("mail.example", None, "webmail.example mail.example.org", None)])
def test_an_address_is_found_whole_as_the_remote_host_or_in_the_text(value, host, text, how):
    assert textlogs.address_matcher(value)[1](host, text) == how


def test_an_apache_error_lines_client_is_its_remote_host():
    """Only in the brackets Apache itself writes first: a request can put "[client ...]" in the text after them."""
    head = "[Sat Oct 05 13:17:48.000000 2019] "
    lines = textlogs.parse(head + "[:error] [pid 1789] [client 10.0.0.5:41888] PHP Notice:  x\n"
                           + head + "[error] [client 10.0.0.6] File does not exist: /x\n"
                           + head + "[core:error] [pid 5] AH1: refused [client 10.0.0.7:1] y\n"
                           + head + "[core:error] [pid 5] [client 2001:db8::1:4711] z\n")
    assert [ln.kind for ln in lines] == ["apache-error"] * 4
    assert [ln.fields.get("address") for ln in lines] == ["10.0.0.5", "10.0.0.6", None, None]


def test_a_boot_at_a_time_no_clock_holds_does_not_stop_the_logs(tmp_path, monkeypatch):
    """A 64-bit ARM wtmp keeps 64-bit times: a forged one past year 9999 raised OverflowError before any line."""
    from cdexp import timezone

    contents = {"/var/log/syslog": b"Oct  5 11:00:10 web cron[1]: x\n",
                "/var/log/wtmp": linuxlogs.UTMP64.pack(2, 0, b"~", b"~~", b"reboot", b"6.8", 0, 0, 0, 2 ** 62, 0, b"")}
    rows = [("/", None, "", "dir", 0, 1, 0), ("/var", "/", "var", "dir", 0, 2, 0),
            ("/var/log", "/var", "log", "dir", 0, 3, 0)]
    rows += [(p, "/var/log", p.rpartition("/")[2], "file", len(c), 10 + i, 0) for i, (p, c) in
             enumerate(contents.items())]
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix.db.execute("UPDATE entries SET mtime = ?", (1570273200 * 1_000_000_000,))
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    monkeypatch.setattr(timezone, "unix", lambda *a: {"name": "UTC"})
    session = types.SimpleNamespace(index=ix, case_insensitive=False, matcher=lambda regex: regex, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ext", label="0"))
    result = ops.run_text_logs(session, types.SimpleNamespace(path=None), lambda m: None)
    assert [r["time"][:19] for r in result.rows] == ["2019-10-05T11:00:10"]


def test_one_address_across_the_logs_in_time_order(tmp_path, monkeypatch):
    """--address (the MCP server's round r1224): one attacker's events took three jobs and a merge by hand. Lines of
    auth.log and Apache's access log and wtmp's and btmp's records, in time order; a line that only names the address
    in its text is kept, and says so; another address is not taken for it; a logout, which names none, is not here."""
    at = 1570273200                                                     # 2019-10-05 11:00:00 UTC

    def login(kind, user, host, sec):
        return linuxlogs.UTMP.pack(kind, 77, b"ssh:notty", b"", user, host, 0, 0, 0, sec, 0, b"")

    contents = {
        "/var/log/auth.log":
            b"Oct  5 11:00:10 web sshd[1]: Failed password for root from 10.0.0.5 port 4000 ssh2\n"
            b"Oct  5 11:00:12 web sshd[1]: message repeated 2 times: [ Failed password for root from 10.0.0.5 port 4000 ssh2]\n"
            b"Oct  5 11:00:20 web sshd[2]: Failed password for bob from 10.0.0.50 port 4001 ssh2\n"
            b"Oct  5 11:00:40 web fail2ban[3]: Ban 10.0.0.5\n",
        "/var/log/apache2/access.log":
            b'10.0.0.5 - - [05/Oct/2019:11:00:05 +0000] "GET /a HTTP/1.1" 200 5 "-" "x"\n',
        "/var/log/btmp": login(6, b"root", b"10.0.0.5", at + 11) + login(6, b"bob", b"10.0.0.50", at + 20),
        "/var/log/wtmp": login(7, b"root", b"10.0.0.5", at + 30) + login(8, b"", b"", at + 35)}
    folders = ["/", "/var", "/var/log", "/var/log/apache2"]
    rows = [(f, f.rpartition("/")[0] or ("/" if f != "/" else None), f.rpartition("/")[2], "dir", 0, i, 0)
            for i, f in enumerate(folders, 1)]
    rows += [(p, p.rpartition("/")[0], p.rpartition("/")[2], "file", len(c), 10 + i, 0)
             for i, (p, c) in enumerate(contents.items())]
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix.db.execute("UPDATE entries SET mtime = ?", ((at + 60) * 1_000_000_000,))
    ix._finish({})
    from cdexp import linuxusers, timezone
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    monkeypatch.setattr(linuxusers, "names", lambda *a: ({0: "root"}, None))
    monkeypatch.setattr(timezone, "unix", lambda *a: {"name": "UTC"})
    session = types.SimpleNamespace(index=ix, case_insensitive=False, matcher=lambda regex: regex, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ext", label="0"))

    def run(**opts):
        result = ops.run_text_logs(session, types.SimpleNamespace(path=None, **opts), lambda m: None)
        return list(result.rows), result

    out, result = run(address="::ffff:10.0.0.5")
    assert [(r["file"].rpartition("/")[2], r["line"], r["time"][11:19]) for r in out] == [
        ("access.log", 1, "11:00:05"), ("auth.log", 1, "11:00:10"), ("btmp", 0, "11:00:11"), ("auth.log", 2, "11:00:12"),
        ("wtmp", 0, "11:00:30"), ("auth.log", 4, "11:00:40")]
    assert out[2]["kind"] == "login-record" and out[2]["message"] == "failed login: user root on ssh:notty"
    assert out[5]["note"] == "names 10.0.0.5 in its text, not as its remote host" and out[0]["note"] is None
    got = result.summary["address"]
    assert (got["address"], got["rows"], got["text_only"]) == ("10.0.0.5", 6, 1)
    assert [(f["file"].rpartition("/")[2], f["rows"], f["events"]) for f in got["by_file"]] == [
        ("access.log", 1, 1), ("auth.log", 3, 4), ("btmp", 1, 1), ("wtmp", 1, 1)]
    assert got["users"] == [{"user": "root", "events": 5}] and got["first"][11:19] == "11:00:05"
    assert "never add their counts together" in result.notes[0]
    # the time window and --grep hold for the login records too, and nothing found is said
    assert [r["line"] for r in run(address="10.0.0.5", after="2019-10-05T11:00:11Z", before="2019-10-05T11:00:31Z",
                                   grep="login|password")[0]] == [0, 2, 0]
    out, result = run(address="10.9.9.9")
    assert out == [] and "in none of the logs read" in result.notes[1] and result.summary["no_rows"] == "left out"
    # past the cap the rest come as they are read, none lost
    monkeypatch.setattr(ops, "MAX_ADDRESS_ROWS", 2)
    out, result = run(address="10.0.0.5")
    assert len(out) == 6 and result.summary["address"]["past_cap"] == 4
    monkeypatch.setattr(ops, "MAX_ADDRESS_ROWS", 1000)
    monkeypatch.setattr(ops, "MAX_ADDRESS_CHARS", 300)                      # or past so many characters
    out, result = run(address="10.0.0.5")
    assert len(out) == 6 and result.summary["address"]["past_cap"] > 0
    monkeypatch.undo()
    # a crafted time is a row still, last, and never ends the run; a window leaves it out and says so
    for opts, count in (({}, 5), ({"after": "2019-10-05T11:00:00Z"}, 4)):
        monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
        monkeypatch.setattr(timezone, "unix", lambda *a: {"name": "UTC"})
        monkeypatch.setattr(ops, "run_logins", lambda *a: types.SimpleNamespace(rows=iter(list(kept)), summary={}, notes=[]))
        kept = [{**dict.fromkeys(ops.LOGIN_COLUMNS), "file": "/var/lib/lastlog2.db", "record": 0, "host": "10.0.0.5",
                 "type": "LASTLOG2", "user": "eve", "time": "(out of range: 1 ns since 1970)"}]
        out, result = run(address="10.0.0.5", **opts)
        assert len(out) == count
        assert (out[-1]["user"] == "eve") == (not opts) and result.summary["address"]["last"][11:19] == "11:00:40"
        assert any("no clock can show" in n for n in result.notes) == bool(opts)
    for bad in ({"address": "10.0.0.5", "group": True}, {"address": "10.0.0.5", "collapse": True}, {"address": "a b"},
                {"address": ""}):
        with pytest.raises(SystemExit, match="--address"):
            run(**bad)
    from cdexp.gui import server as gui_server

    assert "text-logs-address" in gui_server.FEATURES
