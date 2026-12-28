"""Linux artifacts: login records (cdexp/linuxlogs.py; cdexp logins), accounts from /etc/passwd, shadow, group and
sudoers (cdexp/linuxusers.py; cdexp accounts), and an ext inode's owner and mode (cdexp stat, the entry route).

tests/fixtures/linux-ext4.img.gz is a 2 MiB ext4 made on macOS with mke2fs 1.47.2 -d from a folder holding
/etc/passwd (root, alice uid 501), /etc/group (staff 20 with alice, sudo 27 with alice), /home/alice/notes.txt
(mode 4750) and /var/log/plain.txt (0640); every file is owned by uid 501, gid 0 (the macOS user who made it)."""

import contextlib
import gzip
import io
import ipaddress
import json
import random
import sqlite3
import struct
import types
from pathlib import Path

import pytest
from workcount import at_most

from cdexp import cli, files, linuxlogs, linuxusers, ops, winsys
from cdexp.index import Index

FIXTURES = Path(__file__).parent / "fixtures"
NS = 1_000_000_000


def _utmp(ut_type, user="", line="", host="", sec=0, usec=0, addr=b"", pid=0, ut_id="", session=0, exit=(0, 0)):
    return struct.pack("<hxxi32s4s32s256shhiii16s20x", ut_type, pid, line.encode(), ut_id.encode(), user.encode(),
                       host.encode(), exit[0], exit[1], session, sec, usec, addr.ljust(16, b"\0"))


def _lastlog(sec, line="", host=""):
    return struct.pack("<i32s256s", sec, line.encode(), host.encode())


# -- utmp, wtmp, btmp ---------------------------------------------------------------------------------------------

def test_record_sizes():
    assert linuxlogs.UTMP_SIZE == 384 and linuxlogs.LASTLOG_SIZE == 292


def test_wtmp_records_every_type_and_both_address_families():
    v6 = ipaddress.IPv6Address("2001:db8::17").packed
    data = b"".join([
        _utmp(2, "reboot", "~", "4.4.0-generic", sec=1_570_000_000, ut_id="~~"),
        _utmp(1, "runlevel", "~", "4.4.0-generic", sec=1_570_000_001, pid=20018),
        _utmp(5, line="tty1", sec=1_570_000_002, pid=900, ut_id="tty1"),
        _utmp(6, "LOGIN", "tty1", sec=1_570_000_003, pid=900, ut_id="tty1"),
        _utmp(7, "alice", "pts/0", "203.0.113.9", sec=1_570_000_100, usec=250_000, addr=bytes([203, 0, 113, 9]),
              pid=1234, ut_id="ts/0", session=1234),
        _utmp(7, "bob", "pts/1", "2001:db8::17", sec=1_570_000_200, addr=v6, pid=1300),
        _utmp(8, line="pts/0", sec=1_570_000_300, pid=1234, exit=(0, 1)),
        bytes(384),                                     # an empty slot
        _utmp(3, sec=1_570_000_400), _utmp(4, sec=1_570_000_401), _utmp(9, sec=1_570_000_402), _utmp(0, sec=5),
    ])
    told = []
    found = list(linuxlogs.read_utmp(data, told))
    assert [r.type for r in found] == ["BOOT_TIME", "RUN_LVL", "INIT_PROCESS", "LOGIN_PROCESS", "USER_PROCESS",
                                       "USER_PROCESS", "DEAD_PROCESS", "NEW_TIME", "OLD_TIME", "ACCOUNTING", "EMPTY"]
    alice = found[4]
    assert (alice.user, alice.line, alice.host, alice.address, alice.pid, alice.id, alice.session) == \
        ("alice", "pts/0", "203.0.113.9", "203.0.113.9", 1234, "ts/0", 1234)
    assert cli._time_full(alice.time_ns) == "2019-10-02T07:08:20.2500000Z"
    assert found[5].address == "2001:db8::17" and found[0].host == "4.4.0-generic" and found[0].address is None
    assert found[6].exit == "0/1" and found[8].record == 9          # the empty slot keeps its number
    assert told == ["1 empty record(s) (all zeros) skipped"]


def _utmp64(ut_type, user="", line="", host="", sec=0, usec=0, addr=b"", pid=0, ut_id="", session=0):
    return struct.pack("<hxxi32s4s32s256shhqqq16s24x", ut_type, pid, line.encode(), ut_id.encode(), user.encode(),
                       host.encode(), 0, 0, session, sec, usec, addr.ljust(16, b"\0"))


def test_the_64_bit_arm_records_are_told_from_the_x86_ones():
    """glibc on 64-bit ARM writes 400-byte utmp and 296-byte lastlog records (64-bit times). Read as 384 and 292, an
    ARM64 server's wtmp of 675 records gave 607 "EMPTY" ones with no note, and a lastlog the wrong uid and time."""
    def records(make):
        return [make(2, "reboot", "~", "6.8.0", sec=1_700_000_000, ut_id="~~"),
                make(7, "alice", "pts/0", "203.0.113.9", sec=1_700_000_100, usec=250_000,
                     addr=bytes([203, 0, 113, 9]), pid=1234, ut_id="ts/0", session=9),
                make(8, line="pts/0", sec=1_700_000_200, pid=1234)]

    def fields(data):
        return [(r.type, r.user, r.line, r.host, r.address, r.pid, r.id, r.session, r.time_ns, r.note)
                for r in linuxlogs.read_utmp(data, [])]

    x86, arm = records(_utmp), records(_utmp64)
    assert (len(x86[0]), len(arm[0])) == (384, 400)
    for count in (1, 2, 3, 75):         # 24 * 400 == 25 * 384: a size alone does not tell
        assert fields(b"".join(arm * 25)[:count * 400]) == fields(b"".join(x86 * 25)[:count * 384])
    assert fields(b"".join(arm) + arm[0][:399]) == fields(b"".join(x86))
    assert fields(b"".join(x86) + x86[0][:16]) == fields(b"".join(x86))
    assert fields(x86[1] + x86[1][:16]) == fields(x86[1])       # one whole record, and a size that is 400
    list(linuxlogs.read_utmp(b"".join(arm), told := []))
    assert told == ["read as 400-byte records with 64-bit times (glibc on 64-bit ARM, RISC-V and LoongArch)"]
    late = next(linuxlogs.read_utmp(_utmp64(7, "x", sec=2 ** 33), []))
    assert late.time_ns == 2 ** 33 * NS and next(linuxlogs.read_utmp(_utmp64(7, sec=-5), [])).time_ns == -5 * NS

    for at in (0, 73, 1000):
        data = bytes(296 * at) + struct.pack("<q32s256s", 1_700_000_000, b"pts/3", b"198.51.100.4") + bytes(296)
        (one,) = linuxlogs.read_lastlog(data, told := [])
        assert (one.uid, one.line, one.host, one.time_ns) == (at, "pts/3", "198.51.100.4", 1_700_000_000 * NS)
        assert "296-byte" in told[0]
        (one,) = linuxlogs.read_lastlog(bytes(292 * at) + _lastlog(1_700_000_000, "pts/3", "h") + bytes(292), told := [])
        assert (one.uid, one.line, one.host) == (at, "pts/3", "h") and told == []


def test_records_that_fit_both_sizes_are_said():
    # a time and nothing else, 73 * 296 == 74 * 292 bytes in: the same bytes in either layout
    data = bytes(73 * 296) + struct.pack("<i", 1_700_000_000) + bytes(296 * 73 - 4)
    list(linuxlogs.read_lastlog(data, told := []))
    assert "fit 292 bytes (x86) and 296 (64-bit ARM) equally well: read as 292" in told[0]


def test_a_record_cut_short_is_reported_not_raised():
    data = _utmp(7, "alice", "pts/0", sec=1_600_000_000) + _utmp(7, "eve", sec=1)[:100]
    told = []
    assert [r.user for r in linuxlogs.read_utmp(data, told)] == ["alice"]
    assert "the last 100 bytes are a record cut short" in told[0]


def test_hostile_utmp_does_not_raise():
    rng = random.Random(13)
    for size in (0, 1, 383, 384, 385, 384 * 7 + 5, 399, 400, 401, 400 * 7 + 5, 9600):
        list(linuxlogs.read_utmp(bytes(rng.getrandbits(8) for _ in range(size)), []))
    odd = list(linuxlogs.read_utmp(_utmp(77, "x", sec=-1, usec=-5), []))[0]
    assert odd.type == "77" and "unknown record type" in odd.note and "microseconds" in odd.note
    assert odd.time_ns == 0xFFFFFFFF * NS               # a 32-bit time read unsigned (after 2038, not before 1970)
    bad_utf8 = list(linuxlogs.read_utmp(_utmp(7, sec=1) [:44] + b"\xff\xfe" + bytes(338), []))[0]
    assert bad_utf8.user == "\ufffd\ufffd"


# -- lastlog, lastlog2 --------------------------------------------------------------------------------------------

def test_lastlog_is_indexed_by_uid_and_sparse():
    data = bytearray(292 * 1001)
    data[0:292] = _lastlog(1_550_000_000, "tty1")
    data[1000 * 292:1001 * 292] = _lastlog(1_560_000_000, "pts/3", "198.51.100.4")
    found = list(linuxlogs.read_lastlog(bytes(data) + b"xx", told := []))
    assert [(r.uid, r.line, r.host) for r in found] == [(0, "tty1", None), (1000, "pts/3", "198.51.100.4")]
    assert cli._time_full(found[1].time_ns).startswith("2019-06-08T13:20:00") and "2 bytes" in told[0]


def test_lastlog2_through_dissect_database(tmp_path):
    path = tmp_path / "lastlog2.db"
    with contextlib.closing(sqlite3.connect(path)) as db, db:   # sqlite3's own `with` commits, does not close
        db.execute("CREATE TABLE Lastlog2(Name TEXT PRIMARY KEY, Time INTEGER NOT NULL, TTY TEXT, RemoteHost TEXT, "
                   "Service TEXT)")
        db.executemany("INSERT INTO Lastlog2 VALUES (?, ?, ?, ?, ?)",
                       [("alice", 1_700_000_000, "pts/0", "192.0.2.5", "sshd"), ("root", 1_700_000_100, "tty1",
                                                                                  None, "login")])
    found = list(linuxlogs.read_lastlog2(path.read_bytes(), told := []))
    assert {(r.user, r.line, r.host, r.service, r.time_ns) for r in found} == {
        ("alice", "pts/0", "192.0.2.5", "sshd", 1_700_000_000 * NS), ("root", "tty1", None, "login",
                                                                      1_700_000_100 * NS)}
    assert told == []
    list(linuxlogs.read_lastlog2(b"SQLite format 3\0" + bytes(200), told := []))
    list(linuxlogs.read_lastlog2(b"junk", told))
    assert len(told) == 2


def _index(tmp_path, contents: dict[str, bytes], dirs=()):
    rows = [("/", None, "", "dir", 0, 1, 0)]
    for folder in dirs:
        rows.append((folder, folder.rsplit("/", 1)[0] or "/", folder.rsplit("/", 1)[1], "dir", 0, 2 + len(rows), 0))
    for path, data in contents.items():
        parent, name = path.rsplit("/", 1)
        rows.append((path, parent or "/", name, "file", len(data), 10 + len(rows), 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    return ix


def _session(ix, fs_type="ext"):
    return types.SimpleNamespace(index=ix, case_insensitive=False, disk=None,
                                 volume=types.SimpleNamespace(fs_type=fs_type, label="0"))


def test_an_arm64_login_file_is_said_to_be_one_and_is_no_problem(tmp_path, monkeypatch):
    contents = {"/var/log/wtmp": _utmp64(7, "alice", "pts/0", "203.0.113.9", sec=1_700_000_000)}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    result = ops.run_logins(_session(_index(tmp_path, contents, dirs=("/var", "/var/log"))),
                            types.SimpleNamespace(path=None), lambda m: None)
    assert [r["user"] for r in result.rows] == ["alice"] and result.summary["problems"] == 0
    assert any(n.startswith("/var/log/wtmp: read as 400-byte records") for n in result.notes)


def test_the_logins_command_over_an_index(tmp_path, monkeypatch):
    wtmp = _utmp(7, "alice", "pts/0", "203.0.113.9", sec=1_600_000_000, addr=bytes([203, 0, 113, 9]))
    contents = {"/var/log/wtmp": wtmp + b"\x01\x02",
                "/var/log/wtmp.1.gz": gzip.compress(_utmp(2, "reboot", "~", "5.15", sec=1_590_000_000)),
                "/var/log/btmp": _utmp(6, "admin", "ssh:notty", "198.51.100.66", sec=1_600_000_500),
                "/var/log/lastlog": bytes(292 * 3) + _lastlog(1_600_000_000, "pts/0", "203.0.113.9"),
                "/var/log/syslog": b"not a login file",
                "/var/log/btmp.1.gz": b"not gzip"}
    ix = _index(tmp_path, contents, dirs=("/var", "/var/log"))
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    result = ops.run_logins(_session(ix), types.SimpleNamespace(path=None), lambda m: None)
    found = list(result.rows)
    assert [(r["file"], r["type"], r["user"] or r["uid"]) for r in found] == [
        ("/var/log/btmp", "LOGIN_PROCESS", "admin"), ("/var/log/lastlog", "LASTLOG", 3),
        ("/var/log/wtmp", "USER_PROCESS", "alice"), ("/var/log/wtmp.1.gz", "BOOT_TIME", "reboot")]
    assert found[2]["address"] == "203.0.113.9" and found[2]["time"] == "2020-09-13T12:26:40.0000000Z"
    # what each record is, in words: btmp's is a failed login though sshd typed it LOGIN_PROCESS (the MCP server's
    # round r1204), the others by their type
    assert [r["event"] for r in found] == ["failed login", "the user's last login", "login", "boot"]
    assert {k: v for k, v in result.summary.items() if k not in ("failed_logins", "logins_from")} == {
        "files": 5, "records": 4, "uid_from_passwd": 0, "user_from_passwd": 0, "problems": 2}
    assert any("/var/log/wtmp: the last 2 bytes" in n for n in result.notes)
    assert any("/var/log/btmp.1.gz: not read" in n for n in result.notes)
    csv_text = "".join(result.renderers["csv"](found, {}))
    assert csv_text.splitlines()[0] == ",".join(ops.LOGIN_COLUMNS)
    one = ops.run_logins(_session(ix), types.SimpleNamespace(path=["/var/log/btmp", "/nope"]), lambda m: None)
    assert [r["user"] for r in one.rows] == ["admin"] and "not found: /nope" in one.notes



def test_wtmp_logins_get_their_uid_from_passwd(tmp_path, monkeypatch):
    """The cdexp MCP server's round 16: uid was null on wtmp USER_PROCESS rows (the record holds none)."""
    contents = {"/var/log/wtmp": _utmp(7, "alice", "pts/0", "203.0.113.9", sec=1_600_000_000)
                + _utmp(7, "ghost", "pts/1", "", sec=1_600_000_100),
                "/etc/passwd": b"root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/sh\n"}
    ix = _index(tmp_path, contents, dirs=("/etc", "/var", "/var/log"))
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    result = ops.run_logins(_session(ix), types.SimpleNamespace(path=None), lambda m: None)
    assert [(r["user"], r["uid"]) for r in result.rows] == [("alice", 1000), ("ghost", None)]
    assert result.summary["uid_from_passwd"] == 1


def test_lastlog_rows_get_their_user_from_passwd(tmp_path, monkeypatch):
    """The cdexp MCP server's round 17: lastlog rows had a uid (the record number) and no user."""
    contents = {"/var/log/lastlog": bytes(292 * 1000) + _lastlog(1_600_000_000, "pts/0", "203.0.113.9")
                + _lastlog(1_600_000_500, "pts/1", "198.51.100.7"),
                "/etc/passwd": b"root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/sh\n"}
    ix = _index(tmp_path, contents, dirs=("/etc", "/var", "/var/log"))
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    result = ops.run_logins(_session(ix), types.SimpleNamespace(path=None), lambda m: None)
    assert [(r["type"], r["uid"], r["user"]) for r in result.rows] == [("LASTLOG", 1000, "alice"),
                                                                      ("LASTLOG", 1001, None)]
    assert result.summary["user_from_passwd"] == 1


# -- passwd, shadow, group, sudoers -------------------------------------------------------------------------------

SALT, HASH = "Qx7salTsalt9", "Zk3hash" + "H" * 79
PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
          "alice:x:1000:1000:Alice,,,:/home/alice:/bin/bash\n"
          "bob:x:1001:1001::/home/bob:/bin/sh\n"
          "carol:x:1002:1002::/home/carol:/bin/zsh\n"
          "dave:x:1003:1003::/home/dave:/bin/bash\n"
          "old:" + "abcdefghijklm" + ":1004:100::/home/old:/bin/sh\n"
          "broken line\n")
SHADOW = (f"root:!$6${SALT}${HASH}:18000:0:99999:7:::\n"
          "daemon:*:18000:0:99999:7:::\n"
          f"alice:$y$j9T${SALT}${HASH}:19000:0:99999:7::20000:\n"
          f"bob:$2b$12${SALT}{HASH}:0::::::\n"
          "carol::19500:0:99999:7:::\n"
          f"dave:$5$rounds=5000${SALT}${HASH}:19100:1:90:14:30::\n"
          f"ghost:$1${SALT}${HASH}:1:::::\n")
GROUP = "root:x:0:\nsudo:x:27:alice\nalice:x:1000:\nbob:x:1001:\nadm:x:4:bob,alice\nwheel:x:10:dave\n"
SUDOERS = ("Defaults env_reset\n"
           "# a comment\n"
           "User_Alias OPS = bob, \\\n   carol\n"
           "root\tALL=(ALL:ALL) ALL\n"                 # Ubuntu writes a tab here
           "%sudo\tALL=(ALL:ALL) ALL   # admins\n"
           "OPS ALL = (root) NOPASSWD: /usr/bin/systemctl\n"
           "#includedir /etc/sudoers.d\n"
           "@include extra\n")


def _etc(tmp_path, monkeypatch, extra=None):
    contents = {"/etc/passwd": PASSWD.encode(), "/etc/shadow": SHADOW.encode(), "/etc/group": GROUP.encode(),
                "/etc/sudoers": SUDOERS.encode(),
                "/etc/sudoers.d/90-dave": b"dave ALL=(ALL) NOPASSWD: ALL\n#include /etc/sudoers\n",
                "/etc/sudoers.d/README": b"# no rules\n",
                "/etc/sudoers.d/skip.bak": b"carol ALL=(ALL) ALL\n",
                "/etc/sudoers.d/skip~": b"carol ALL=(ALL) ALL\n",
                "/etc/extra": b"%#1001 ALL=(ALL) /bin/ls\n"}
    contents.update(extra or {})
    ix = _index(tmp_path, contents, dirs=("/etc", "/etc/sudoers.d"))
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    return ix


def test_linux_accounts_never_show_a_hash_or_salt(tmp_path, monkeypatch):
    ix = _etc(tmp_path, monkeypatch)
    found = winsys.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix)
    assert len(found) == 1 and found[0]["system"] == "linux"
    finding = found[0]
    text = json.dumps(found) + "\n".join(cli.accounts_lines(finding))
    for secret in (SALT, HASH, HASH[:20], "abcdefghijklm", "rounds=5000", "j9T"):
        assert secret not in text
    users = {u["name"]: u for u in finding["users"]}
    assert users["root"]["password"] | {} == {**users["root"]["password"], "algorithm": "sha512crypt",
                                               "locked": True, "empty": False}
    assert users["daemon"]["password"]["set"] is False and users["daemon"]["password"]["locked"] is True
    assert users["daemon"]["login_shell"] is False and users["root"]["login_shell"] is True
    alice = users["alice"]["password"]
    assert (alice["algorithm"], alice["last_change"], alice["expires"]) == ("yescrypt", "2022-01-08", "2024-10-04")
    assert users["bob"]["password"]["algorithm"] == "bcrypt" and users["bob"]["password"]["must_change"] is True
    assert users["carol"]["password"]["empty"] is True
    dave = users["dave"]["password"]
    assert (dave["algorithm"], dave["min_days"], dave["max_days"], dave["warn_days"], dave["inactive_days"]) == \
        ("sha256crypt", 1, 90, 14, 30)
    assert users["old"]["password"] == {"source": "passwd", "algorithm": "DES crypt", "locked": False,
                                        "empty": False, "set": True}
    assert users["alice"]["groups"] == ["alice", "sudo", "adm"] and users["alice"]["gecos"] == "Alice,,,"
    assert any("shadow names ghost" in n for n in finding["notes"])
    assert any("passwd line 8" in n for n in finding["notes"])
    lines = cli.accounts_lines(finding)
    assert "  password:         sha512crypt, locked  (from shadow)" in lines
    assert "  password:         empty (no password)  (from shadow)" in lines


def test_sudo_rules_with_aliases_groups_and_includes(tmp_path, monkeypatch):
    ix = _etc(tmp_path, monkeypatch)
    finding = linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix)[0]
    assert finding["sudoers"] == ["/etc/sudoers", "/etc/sudoers.d/90-dave", "/etc/sudoers.d/README", "/etc/extra"]
    users = {u["name"]: u for u in finding["users"]}
    rules = lambda name: [(r["rule"], r["nopasswd"]) for r in users[name]["sudo"]]   # noqa: E731
    assert rules("root") == [("ALL=(ALL:ALL) ALL", False)]
    assert rules("alice") == [("ALL=(ALL:ALL) ALL", False)]                 # %sudo, with the comment cut
    assert rules("bob") == [("ALL = (root) NOPASSWD: /usr/bin/systemctl", True), ("ALL=(ALL) /bin/ls", False)]
    assert rules("carol") == [("ALL = (root) NOPASSWD: /usr/bin/systemctl", True)]   # the alias's second line
    assert rules("dave") == [("ALL=(ALL) NOPASSWD: ALL", True)]
    assert users["dave"]["sudo"][0]["file"] == "/etc/sudoers.d/90-dave"


def test_sudo_rules_that_name_no_account_are_listed(tmp_path, monkeypatch):
    """The MCP server's round r1232: they were in the count alone."""
    sudoers = (b"User_Alias GONE = zed, yan\nroot ALL=(ALL) ALL\n%admin ALL=(ALL) ALL\nGONE ALL=(ALL) NOPASSWD: /bin/sh\n"
               b"%sudo ALL=(ALL) ALL\nmallory, trent ALL=/bin/ls\n")
    ix = _etc(tmp_path, monkeypatch, {"/etc/sudoers": sudoers})
    volume = types.SimpleNamespace(fs_type="ext")
    finding = linuxusers.find_accounts(volume, None, ix)[0]
    assert finding["sudo_rules"] == 5
    assert [(r["line"], r["who"], r["rule"], r["nopasswd"]) for r in finding["sudo_unmatched"]] == [
        (3, ["%admin"], "ALL=(ALL) ALL", False), (4, ["GONE"], "ALL=(ALL) NOPASSWD: /bin/sh", True),
        (6, ["mallory", "trent"], "ALL=/bin/ls", False)]
    assert any(n.startswith("sudo_unmatched: ") for n in finding["notes"])
    lines = cli.accounts_lines(finding)
    assert "  names no account listed: GONE ALL=(ALL) NOPASSWD: /bin/sh  (/etc/sudoers:4, NOPASSWD)" in lines
    with monkeypatch.context() as m:                    # not matched to every account: not known
        m.setattr(linuxusers, "MAX_WORK", 1)
        assert linuxusers.find_accounts(volume, None, ix)[0]["sudo_unmatched"] is None
    (tmp_path / "many").mkdir()
    many = _etc(tmp_path / "many", monkeypatch, {"/etc/sudoers": b"ALL ALL=/bin/ls\n" * 60 + b"%admin ALL=ALL\n"})
    assert len(linuxusers.find_accounts(volume, None, many)[0]["sudo_unmatched"]) == 1
    with monkeypatch.context() as m:                    # the pairs of accounts and rules alone past the cap
        m.setattr(linuxusers, "MAX_WORK", 100)
        finding = linuxusers.find_accounts(volume, None, many)[0]
        assert finding["sudo_unmatched"] is None and not any("memberships" in n for n in finding["notes"])
    with monkeypatch.context() as m:
        m.setattr(linuxusers, "MAX_ACCOUNTS", 2)
        assert linuxusers.find_accounts(volume, None, ix)[0]["sudo_unmatched"] is None
    for missing in ("/etc/group", "/etc/passwd"):
        ix.db.execute("UPDATE entries SET deleted = 1 WHERE path = ?", (missing,))
        assert linuxusers.find_accounts(volume, None, ix)[0]["sudo_unmatched"] is None, missing
        ix.db.execute("UPDATE entries SET deleted = 0 WHERE path = ?", (missing,))


def test_hostile_etc_files_do_not_raise(tmp_path, monkeypatch):
    rng = random.Random(5)
    junk = bytes(rng.getrandbits(8) for _ in range(5000))
    deep = {f"/etc/s{i}": f"@include /etc/s{i + 1}\nu{i} ALL=ALL\n".encode() for i in range(40)}
    ix = _etc(tmp_path, monkeypatch, {"/etc/passwd": junk + b"\nx:y:99999999999999999999:-1:::\n::::::\n",
                                      "/etc/shadow": b"a:$$:\nb:$verylongidentifier$x$y:abc:::::99999999999999:\n"
                                                     b"c\n:\n" + junk,
                                      "/etc/group": junk + b"\n::\n",
                                      "/etc/sudoers": b"@include /etc/s0\n=\n\\\n" + junk, **deep})
    finding = linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix)[0]
    assert len(finding["sudoers"]) == 1 + linuxusers.MAX_INCLUDE_DEPTH
    assert any("nested more than" in n for n in finding["notes"])
    cli.accounts_lines(finding)
    shadow = linuxusers.parse_shadow("b:$verylongidentifier$x$y:abc:::::99999999:\n", [])
    assert shadow["b"]["algorithm"] == "unrecognized" and shadow["b"]["expires"].startswith("(out of range")
    assert "verylongidentifier" not in json.dumps(shadow)


def test_no_linux_root_means_no_linux_finding(tmp_path, monkeypatch):
    ix = _index(tmp_path, {"/readme.txt": b"x"})
    assert linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix) == []


# -- ext owner and mode -------------------------------------------------------------------------------------------

def _ext_image(tmp_path, patch=None):
    from dissect.extfs import ExtFS

    data = bytearray(gzip.decompress((FIXTURES / "linux-ext4.img.gz").read_bytes()))
    if patch:
        fs = ExtFS(io.BytesIO(bytes(data)))
        number = fs.get("/home/alice/notes.txt").inum
        group, slot = divmod(number - 1, fs.sb.s_inodes_per_group)
        at = fs._read_group_desc(group).bg_inode_table_lo * fs.block_size + slot * fs.sb.s_inode_size
        patch(data, at)
    path = tmp_path / "linux.img"
    path.write_bytes(bytes(data))
    return path


def _ext_volume(tmp_path, patch=None):
    from cdexp import index
    from cdexp.blob import LocalDisk
    from cdexp.disk import get_volume

    disk = LocalDisk(str(_ext_image(tmp_path, patch)))
    volume = get_volume(disk, "0")
    index.build_index(volume, disk, tmp_path / "index.sqlite", log=lambda *_: None)
    return volume, disk, index.open_index(tmp_path / "index.sqlite")


def test_ext_owner_mode_and_names(tmp_path):
    volume, disk, ix = _ext_volume(tmp_path)
    assert volume.fs_type == "ext"
    owner = linuxusers.ext_owner(volume, disk, ix, ix.lookup("/home/alice/notes.txt"))
    assert owner == {"uid": 501, "gid": 0, "mode": "4750", "permissions": "-rwsr-x---", "file_type": "file",
                     "links": 1, "dtime": None, "user": "alice", "group": "root"}
    folder = linuxusers.ext_owner(volume, disk, ix, ix.lookup("/etc"))
    assert (folder["permissions"], folder["file_type"], folder["links"]) == ("drwxr-xr-x", "directory", 2)
    plain = linuxusers.ext_owner(volume, disk, ix, ix.lookup("/var/log/plain.txt"))
    assert plain["mode"] == "0640"
    accounts = linuxusers.find_accounts(volume, disk, ix)[0]
    assert [(u["name"], u["groups"]) for u in accounts["users"]] == [("root", ["root"]), ("alice", ["staff", "sudo"])]
    assert linuxusers.ext_owner(types.SimpleNamespace(fs_type="ntfs"), disk, ix, ix.lookup("/etc")) is None


def test_ext_owner_32_bit_ids_and_dtime(tmp_path):
    def patch(data, at):
        struct.pack_into("<I", data, at + 0x14, 1_600_000_000)      # i_dtime
        struct.pack_into("<HH", data, at + 0x78, 0x0001, 0x0002)    # i_uid_high, i_gid_high

    volume, disk, ix = _ext_volume(tmp_path, patch)
    owner = linuxusers.ext_owner(volume, disk, ix, ix.lookup("/home/alice/notes.txt"))
    assert (owner["uid"], owner["gid"], owner["dtime"], owner["user"]) == (0x10000 + 501, 0x20000, 1_600_000_000,
                                                                           None)


def test_gui_kind_and_features():
    from cdexp.gui import analysis, server

    assert analysis.KINDS["logins"][0] is None
    assert {"logins", "linux-accounts", "ext-owner"} <= set(server.FEATURES)


def test_many_users_groups_and_rules_stay_linear(tmp_path, monkeypatch):

    users, groups, rules = 5000, 2000, 5000
    passwd = "".join(f"u{i}:x:{1000 + i}:{1000 + i % groups}::/home/u{i}:/bin/bash\n" for i in range(users))
    group = "".join(f"g{g}:x:{1000 + g}:" + ",".join(f"u{(g + k * 5) % users}" for k in range(250)) + "\n"
                    for g in range(groups))
    sudoers = "User_Alias BIG = " + ", ".join(f"u{i}" for i in range(0, users, 100)) + "\n"
    sudoers += "".join(f"%g{r % groups},BIG host{r}=(root) /bin/cmd{r}\n" for r in range(rules))
    ix = _etc(tmp_path, monkeypatch, {"/etc/passwd": passwd.encode(), "/etc/shadow": b"",
                                      "/etc/group": group.encode(), "/etc/sudoers": sudoers.encode(),
                                      "/etc/extra": b""})
    looked = [0]                              # member lists read: once or so a group, not every group's for every user

    class Group(dict):
        def __getitem__(self, key):
            looked[0] += key == "members"
            assert looked[0] <= 20 * groups_n, "every group is looked through for every account"
            return super().__getitem__(key)
    groups_n, parse = groups, linuxusers.parse_group
    monkeypatch.setattr(linuxusers, "parse_group", lambda text, notes: [Group(g) for g in parse(text, notes)])
    with at_most(60_000_000, linuxusers):     # a count: users x groups x members, and users x rules, took hours
        finding = linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix)[0]
    by_name = {u["name"]: u for u in finding["users"]}
    u = by_name["u1501"]                          # primary group g1501 (not in BIG); a member of every g listing it
    member = {f"g{g}" for g in range(groups) if any((g + k * 5) % users == 1501 for k in range(250))}
    assert u["groups"][0] == "g1501" and set(u["groups"]) == member and len(member) == 250
    named = {f"/bin/cmd{r}" for r in range(rules) if f"g{r % groups}" in member}
    assert {r["rule"].split()[-1] for r in u["sudo"]} == named and 0 < len(named) < rules
    assert len(by_name["u100"]["sudo"]) == rules     # in BIG: every rule names the alias
    assert not any("more than" in n or "larger than" in n for n in finding["notes"])


def test_exploding_aliases_finish_fast(tmp_path, monkeypatch):

    # 300 aliases of 300 aliases of 300 names, and 3000 rules each naming 40 of the top ones (repeated, too)
    lines = [f"User_Alias T{a} = " + ", ".join(f"M{(a + b) % 300}" for b in range(300)) for a in range(300)]
    lines += [f"User_Alias M{m} = " + ", ".join(f"u{(m * 7 + n) % 9000}" for n in range(300)) for m in range(300)]
    lines += [", ".join(f"T{(r + k) % 300}" for k in range(40)) + ", T0, T0 ALL=(ALL) /bin/r" + str(r)
              for r in range(3000)]
    ix = _etc(tmp_path, monkeypatch, {"/etc/sudoers": ("\n".join(lines) + "\n").encode(), "/etc/extra": b""})
    with at_most(18_000_000, linuxusers):     # a count: each alias's members are walked once, and within MAX_WORK
        finding = linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix)[0]
    assert any("steps matching rules to names" in n or "expands to more than" in n for n in finding["notes"])


def test_a_truncated_alias_is_visible(tmp_path, monkeypatch):
    monkeypatch.setattr(linuxusers, "MAX_ALIAS_MEMBERS", 2)
    ix = _etc(tmp_path, monkeypatch, {"/etc/sudoers": b"User_Alias ADM = alice, dave, bob\nADM ALL=(ALL) ALL\n"
                                                      b"root ALL=(ALL) ALL\n",
                                      "/etc/extra": b""})
    finding = linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix)[0]
    assert any("User_Alias ADM expands to more than 2 names" in n for n in finding["notes"])
    users = {u["name"]: u for u in finding["users"]}
    assert [(r["rule"], r["membership_incomplete"]) for r in users["alice"]["sudo"]] == [("ALL=(ALL) ALL", True)]
    assert users["bob"]["sudo"] == []                           # cut off: the note and the mark say so
    assert users["root"]["sudo"][0]["membership_incomplete"] is False
    assert any("membership incomplete" in line for line in cli.accounts_lines(finding))


def test_work_caps_leave_a_note(tmp_path, monkeypatch):
    monkeypatch.setattr(linuxusers, "MAX_WORK", 2)
    ix = _etc(tmp_path, monkeypatch, {"/etc/sudoers": b"User_Alias OPS = bob, carol\nOPS ALL=(ALL) /a\n"
                                                      b"OPS, dave ALL=(ALL) /b\n", "/etc/extra": b""})
    finding = linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix)[0]
    assert any("/etc/group: more than 2 memberships" in n for n in finding["notes"])
    assert any("sudoers: more than 2 steps matching rules to names; from /etc/sudoers line 3 on" in n
               for n in finding["notes"])
    users = {u["name"]: u for u in finding["users"]}
    assert users["dave"]["sudo"] == [] and any("more than 2 account and rule pairs" in n
                                               for n in users["dave"]["notes"])


def test_a_huge_alias_first_cannot_hide_a_later_name(tmp_path, monkeypatch):
    monkeypatch.setattr(linuxusers, "MAX_ALIAS_MEMBERS", 50)
    huge = ", ".join(f"x{i}" for i in range(500))
    passwd = PASSWD + "mallory:x:1666:1666::/home/mallory:/bin/bash\n"
    ix = _etc(tmp_path, monkeypatch, {"/etc/passwd": passwd.encode(),
                                      "/etc/sudoers": f"User_Alias HUGE_ALIAS = {huge}\n"
                                                      f"HUGE_ALIAS, mallory ALL=(ALL) NOPASSWD: ALL\n".encode(),
                                      "/etc/extra": b""})
    finding = linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix)[0]
    mallory = next(u for u in finding["users"] if u["name"] == "mallory")
    assert [(r["rule"], r["nopasswd"], r["membership_incomplete"]) for r in mallory["sudo"]] == [
        ("ALL=(ALL) NOPASSWD: ALL", True, True)]
    assert any("User_Alias HUGE_ALIAS expands to more than 50 names" in n for n in finding["notes"])
    assert any("membership incomplete" in line for line in cli.accounts_lines(finding))



def test_btmps_failed_logins_are_summarised_per_user_and_host(tmp_path, monkeypatch):
    """The cdexp MCP server's round 32: btmp's failed logins counted per user and host (a console's by its line),
    with the first and last of each; on the OSDFCon 2019 webserver, root from 192.168.210.131 1,298 times."""
    btmp = (_utmp(6, "root", "ssh:notty", "198.51.100.66", sec=1_600_000_000)
            + _utmp(6, "root", "ssh:notty", "198.51.100.66", sec=1_600_000_060)
            + _utmp(6, "UNKNOWN", "tty1", "", sec=1_600_000_120))
    contents = {"/var/log/btmp": btmp}
    ix = _index(tmp_path, contents, dirs=("/var", "/var/log"))
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    result = ops.run_logins(_session(ix), types.SimpleNamespace(path=None), lambda m: None)
    list(result.rows)
    assert result.summary["failed_logins"] == [
        {"user": "root", "from": "198.51.100.66", "attempts": 2, "first": "2020-09-13T12:26:40.0000000Z",
         "last": "2020-09-13T12:27:40.0000000Z"},
        {"user": "UNKNOWN", "from": "tty1 (local)", "attempts": 1, "first": "2020-09-13T12:28:40.0000000Z",
         "last": "2020-09-13T12:28:40.0000000Z"}]
    assert any(n.startswith("btmp: 3 failed login(s), 2 user and host pair(s)") for n in result.notes)


def test_accounts_against_their_backups(tmp_path, monkeypatch):
    """The cdexp MCP server's carried-over ask (accounts against passwd-): /etc/passwd-, shadow- and group- are the
    files as they were before the last useradd, usermod, passwd and the like. Dave was added, mallory removed, bob's
    shell and alice's password changed (said as "password", never its hash), alice joined sudo, group old removed."""
    old_passwd = PASSWD.replace("dave:x:1003:1003::/home/dave:/bin/bash\n", "mallory:x:1005:1005::/home/m:/bin/bash\n") \
        .replace("/home/bob:/bin/sh", "/home/bob:/bin/bash").replace("bob:x:1001", "bob:OLDPASSWDFIELD:1001")
    old_shadow = SHADOW.replace(f"alice:$y$j9T${SALT}${HASH}", "alice:$y$j9T$OLDSALTVALUE$OLDHASHVALUE")
    old_group = GROUP.replace("sudo:x:27:alice", "sudo:x:27:") + "old:x:99:mallory\n"
    ix = _etc(tmp_path, monkeypatch, {"/etc/passwd-": old_passwd.encode(), "/etc/shadow-": old_shadow.encode(),
                                      "/etc/group-": old_group.encode()})
    finding = linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix)[0]
    users = {u["name"]: u for u in finding["users"]}
    assert users["dave"]["since_backup"] == "added"
    assert users["bob"]["since_backup"] == ["password field", "shell"] and users["alice"]["since_backup"] == ["password"]
    assert users["root"]["since_backup"] is None
    # what bob's shell was (the MCP server's round r1221: the old shell never established); alice's password changed,
    # and no value of it is given, nor of anything in shadow
    assert users["bob"]["backup_values"] == {"shell": "/bin/bash"}
    assert "  in the backup:    shell /bin/bash" in cli.accounts_lines(finding)
    assert "backup_values" not in users["alice"] and "backup_values" not in users["root"]
    assert "OLDHASHVALUE" not in str(finding) and "OLDSALTVALUE" not in str(finding)
    assert "OLDPASSWDFIELD" not in str(finding)                # passwd's own password field: never shown either
    backup = finding["backup"]
    assert [u["name"] for u in backup["removed"]] == ["mallory"] and (backup["added"], backup["changed"]) == (1, 2)
    changes = {c["group"]: c for c in backup["group_changes"]}
    assert changes["sudo"]["joined"] == ["alice"] and changes["old"]["change"] == "removed"
    text = json.dumps(finding) + "\n".join(cli.accounts_lines(finding))
    for secret in (SALT, HASH, "OLDSALTVALUE", "OLDHASHVALUE"):
        assert secret not in text
    lines = cli.accounts_lines(finding)
    assert "  since backup:     changed: password" in lines and "  since backup:     added (not in passwd-)" in lines
    assert any(line.startswith("  removed:          1005: mallory") for line in lines)
    assert "  group sudo: joined alice" in lines
    (tmp_path / "p").mkdir()
    plain = linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, _etc(tmp_path / "p", monkeypatch))[0]
    assert plain["backup"] is None and "since_backup" not in plain["users"][0]


def test_large_groups_compared_at_once(tmp_path, monkeypatch):
    """The commit security review of f040280: a group of 100,000 members in group and group- was compared item by
    item (10^10 steps). Sets now; and no cap on the groups compared, which padding could reach before sudo."""
    (tmp_path / "p").mkdir()

    members = ",".join(f"u{i}" for i in range(50_000))      # under the per-group cap
    group = f"big:x:5000:{members}\n"
    ix = _etc(tmp_path, monkeypatch, {"/etc/group": group.encode(), "/etc/passwd-": PASSWD.encode(),
                                      "/etc/group-": (f"big:x:5000:{members},gone\n" + "big2:x:5001:a\n").encode()})
    scanned = [0]                   # members gone through looking for one, item by item: none, with sets

    class Members(list):
        def __contains__(self, name):
            scanned[0] += len(self)
            assert scanned[0] <= 1_000_000, "a group's members are compared item by item"
            return super().__contains__(name)
    parse = linuxusers.parse_group
    monkeypatch.setattr(linuxusers, "parse_group",
                        lambda text, notes: [{**g, "members": Members(g["members"])} for g in parse(text, notes)])
    finding = linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix)[0]
    changes = {c["group"]: c for c in finding["backup"]["group_changes"]}
    assert changes["big"]["left"] == ["gone"] and changes["big"]["joined"] == []
    # no cap stops it: a group sorted after a padded one is still compared (the review of 44c5890)
    padded = "".join(f"pad{i}:x:{6000 + i}:{members}\n" for i in range(3))
    ix = _etc(tmp_path / "p", monkeypatch, {"/etc/group": (padded + "sudo:x:27:alice,mallory\n").encode(),
                                            "/etc/passwd-": PASSWD.encode(),
                                            "/etc/group-": (padded + "sudo:x:27:alice\n").encode()})
    finding = linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix)[0]
    changes = {c["group"]: c for c in finding["backup"]["group_changes"]}
    assert changes["sudo"]["joined"] == ["mallory"]


def test_an_account_moved_up_the_file_since_the_backup_is_said(tmp_path, monkeypatch):
    """The MCP server's round r1110c, item 1: on the web server, php was at line 29 of /etc/passwd- and line 12 of
    /etc/passwd, moved up among the system accounts, and no field said so. Only the moved account is named: one
    removed above, which shifts every later line, moves none."""
    lines = PASSWD.splitlines(keepends=True)
    carol = next(line for line in lines if line.startswith("carol:"))
    old = [line for line in lines if not line.startswith("carol:")]
    old.insert(old.index(next(line for line in old if line.startswith("old:"))) + 1, carol)      # carol was lower
    old.insert(1, "gone:x:50:50::/nonexistent:/bin/false\n")                                    # and one was removed
    ix = _etc(tmp_path, monkeypatch, {"/etc/passwd-": "".join(old).encode()})
    finding = linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix)[0]
    users = {u["name"]: u for u in finding["users"]}
    assert users["carol"]["line_moved"] == {"backup_line": 8, "line": 5}
    assert users["carol"]["since_backup"] == ["line moved (line 8 in the backup, line 5 now)"]
    assert all("line_moved" not in u for name, u in users.items() if name != "carol")
    assert users["alice"]["since_backup"] is None and finding["backup"]["moved"] == 1
    assert any("moved by hand" in n for n in finding["notes"])
    assert linuxusers.moved_lines({}, {}) == {}
    # many accounts in reverse order: linear, and all but one named
    names = [f"u{n}" for n in range(20000)]
    before = {n: {"line": i} for i, n in enumerate(names)}
    now = {n: {"line": i} for i, n in enumerate(reversed(names))}
    assert len(linuxusers.moved_lines(before, now)) == 19999


def test_a_name_on_two_lines_is_said_and_makes_no_false_move(tmp_path, monkeypatch):
    """The adversarial review of 2026-11-12: a second bob line (uid 0) put at the top shifted the real one by a
    line, which was called a move, and the last line's fields were the ones compared. The first line of a name is
    the one the system uses; a name on more than one line is said."""
    doubled = "bob:x:0:0::/root:/bin/bash\n" + PASSWD
    ix = _etc(tmp_path, monkeypatch, {"/etc/passwd-": PASSWD.encode(), "/etc/passwd": doubled.encode()})
    finding = linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix)[0]
    assert finding["backup"]["moved"] == 1                      # bob's first line is now line 1: that is the move
    moved = [u for u in finding["users"] if u.get("line_moved")]
    assert [(u["name"], u["line_moved"]["line"]) for u in moved] == [("bob", 1)]
    assert any("/etc/passwd: bob is on 2 lines (1, 5)" in n for n in finding["notes"])
    second = next(u for u in finding["users"] if u["name"] == "bob" and u.get("line") == 5)
    assert second["since_backup"] == ["duplicate name: line 5; the system uses line 1"]


def test_a_sudo_rule_excluding_an_account_is_not_its_and_odd_passwd_digits_do_not_stop_the_read(tmp_path,
                                                                                                    monkeypatch):
    """The engineering review's D-409 (2026-12-15): "ALL, !alice ALL=(ALL) ALL" was listed as alice's (the exclusion
    was dropped, and ALL matched); a uid "1²" (str.isdigit accepts it, int() does not) ended the read of /etc/passwd;
    "#include ./x" was looked up unnormalised. Sudo reads a rule's list in order, the last item naming an account
    deciding: "!bob, ALL" is bob's again."""
    sudoers = (b"ALL, !alice ALL=(ALL) /bin/everyone\n"
               b"!bob, ALL ALL=(ALL) /bin/bobtoo\n"
               b"#include ./sudoers.d/90-dave\n")
    passwd = PASSWD + "odd:x:1²:1::/home/odd:/bin/sh\n"
    ix = _etc(tmp_path, monkeypatch, {"/etc/sudoers": sudoers, "/etc/passwd": passwd.encode()})
    finding = linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix)[0]
    users = {u["name"]: u for u in finding["users"]}
    rules = lambda name: [r["rule"] for r in users[name]["sudo"] if not r["excluded"]]   # noqa: E731
    # an excluded rule stays in the account's list, said to exclude it (never removed: the commit security review)
    alice_everyone = [r for r in users["alice"]["sudo"] if r["rule"] == "ALL=(ALL) /bin/everyone"]
    assert len(alice_everyone) == 1 and alice_everyone[0]["excluded"] == "!alice"
    assert "but this account is excluded (!alice)" in "\n".join(cli.accounts_lines(finding))
    assert "ALL=(ALL) /bin/everyone" not in rules("alice") and "ALL=(ALL) /bin/everyone" in rules("bob")
    assert "ALL=(ALL) /bin/bobtoo" in rules("bob") and "ALL=(ALL) /bin/bobtoo" in rules("alice")
    assert "/etc/sudoers.d/90-dave" in finding["sudoers"] and "ALL=(ALL) NOPASSWD: ALL" in rules("dave")
    assert "odd" in users and users["odd"]["uid"] is None


def test_an_ipv6_address_with_zero_low_bits_is_not_read_as_reserved_ipv4():
    """The engineering review's D-408 (2026-12-15): a utmp address whose last 12 bytes are zero is IPv4 by glibc's
    layout, so fe80:: (link-local) read as 254.128.0.0. A first byte of 0xF0 or more is no host's IPv4 (240/4 is
    reserved), so it is IPv6; an ordinary IPv4 address is as before."""
    import ipaddress

    assert linuxlogs._address(ipaddress.IPv6Address("fe80::").packed) == "fe80::"
    assert linuxlogs._address(ipaddress.IPv6Address("ff02::").packed) == "ff02::"
    assert linuxlogs._address(bytes([192, 168, 1, 20]) + bytes(12)) == "192.168.1.20"
    assert linuxlogs._address(ipaddress.IPv6Address("2001:db8::1").packed) == "2001:db8::1"
    assert linuxlogs._address(bytes(16)) is None


def test_wtmps_logins_are_summarised_per_user_and_where_from(tmp_path, monkeypatch):
    """The MCP server's round r1217 (Linux): a summary of successful logins per address, as btmp's failures have one.
    wtmp's sessions (USER_PROCESS) counted per user and where from, with the first and last of each; utmp, which
    holds the open sessions again, is not counted."""
    wtmp = (_utmp(7, "alice", "pts/0", "203.0.113.9", sec=1_600_000_000)
            + _utmp(7, "alice", "pts/1", "203.0.113.9", sec=1_600_003_600)
            + _utmp(7, "bob", "tty1", "", sec=1_600_007_200))
    contents = {"/var/log/wtmp": wtmp, "/var/run/utmp": _utmp(7, "alice", "pts/0", "203.0.113.9", sec=1_600_003_600)}
    ix = _index(tmp_path, contents, dirs=("/var", "/var/log", "/var/run"))
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    result = ops.run_logins(_session(ix), types.SimpleNamespace(path=None), lambda m: None)
    list(result.rows)
    assert result.summary["logins_from"] == [
        {"user": "alice", "from": "203.0.113.9", "logins": 2, "first": "2020-09-13T12:26:40.0000000Z",
         "last": "2020-09-13T13:26:40.0000000Z"},
        {"user": "bob", "from": "tty1 (local)", "logins": 1, "first": "2020-09-13T14:26:40.0000000Z",
         "last": "2020-09-13T14:26:40.0000000Z"}], result.summary.get("logins_from")
    assert any(n.startswith("wtmp: 3 login(s), 2 user and where-from pair(s)") for n in result.notes)


def test_remote_keeps_only_logins_from_another_machine(tmp_path, monkeypatch):
    """The MCP server's round r1218 (Linux r1 item 6): the web server's 2016 tty records buried 2019's SSH sessions,
    and a second call with a time filter was needed. --remote keeps the records naming a remote host or address: not
    a console login, not a local display (":0"), not a boot (whose host is the kernel's release). The summaries
    still count every record."""
    wtmp = (_utmp(7, "alice", "pts/0", "203.0.113.9", sec=1_570_000_000)
            + _utmp(7, "root", "tty1", "", sec=1_460_000_000)
            + _utmp(7, "bob", ":0", ":0", sec=1_460_000_100)
            + _utmp(2, "reboot", "~", "4.15.0-20-generic", sec=1_460_000_200))
    contents = {"/var/log/wtmp": wtmp}
    ix = _index(tmp_path, contents, dirs=("/var", "/var/log"))
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    result = ops.run_logins(_session(ix), types.SimpleNamespace(path=None, remote=True), lambda m: None)
    rows = list(result.rows)
    assert [(r["user"], r["host"]) for r in rows] == [("alice", "203.0.113.9")]
    assert result.summary["local_left_out"] == 3 and any(n.startswith("--remote: 3 record(s)") for n in result.notes)
    assert {e["user"] for e in result.summary["logins_from"]} == {"alice", "root", "bob"}     # every one counted
    every = ops.run_logins(_session(ix), types.SimpleNamespace(path=None), lambda m: None)
    assert len(list(every.rows)) == 4


def test_each_sudoers_file_s_times_are_given_beside_its_rules(tmp_path, monkeypatch):
    """The MCP server's round r1220: whether /etc/sudoers had been changed was checked apart, with find. The accounts
    finding gives each sudoers file read with its modified and changed times; none recorded is null."""
    ix = _etc(tmp_path, monkeypatch)
    ix.db.execute("UPDATE entries SET mtime = ?, ctime = ? WHERE path = '/etc/sudoers'",
                  (1_400_000_000 * 10**9, 1_459_641_600 * 10**9))
    ix.db.commit()
    finding = linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix)[0]
    times = {t["path"]: t for t in finding["sudoers_times"]}
    assert list(times) == finding["sudoers"]
    assert (times["/etc/sudoers"]["modified"], times["/etc/sudoers"]["changed"]) == ("2014-05-13T16:53:20Z",
                                                                                     "2016-04-03T00:00:00Z")
    assert times["/etc/sudoers.d/90-dave"]["modified"] is None
    lines = cli.accounts_lines(finding)
    assert "  /etc/sudoers: modified 2014-05-13T16:53:20Z, changed 2016-04-03T00:00:00Z" in lines
    assert "  /etc/sudoers.d/90-dave: modified -, changed -" in lines


def test_an_accounts_software_is_looked_for_by_its_name(tmp_path, monkeypatch):
    """The MCP server's round r1221 (the webserver): "no analysis says whether a service in /etc/passwd (webmin) is
    actually installed". Each account lists the installed packages whose name begins with its own (mysql:
    mysql-server), and whether its home folder is on the volume; null where dpkg's status was not read."""
    status = ("Package: mysql-server\nStatus: install ok installed\nVersion: 5.5\n\n"
              "Package: mysql-common\nStatus: deinstall ok config-files\nVersion: 5.5\n\n"
              "Package: bash\nStatus: install ok installed\nVersion: 4.3\n")
    ix = _etc(tmp_path, monkeypatch, {"/var/lib/dpkg/status": status.encode()})
    users = {u["name"]: u for u in linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix)[0]["users"]}
    assert users["root"]["packages_by_name"] == [] and users["alice"]["packages_by_name"] == []
    assert all("packages_by_name" in u and "home_exists" in u for u in users.values())
    (tmp_path / "b").mkdir()
    (tmp_path / "c").mkdir()
    ix2 = _etc(tmp_path / "b", monkeypatch, {"/etc/passwd": (PASSWD + "mysql:x:115:125::/nonexistent:/bin/false\n").encode(),
                                             "/var/lib/dpkg/status": status.encode()})
    mysql = next(u for u in linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix2)[0]["users"]
                 if u["name"] == "mysql")
    assert mysql["packages_by_name"] == ["mysql-server"] and mysql["home_exists"] is False   # config-files: not installed
    # found by bisection over the sorted names, at most MAX_PACKAGES_BY_NAME (the commit security review of 2fbeeea5)
    (tmp_path / "d").mkdir()
    many = "".join(f"Package: mysql-tool{n}\nStatus: install ok installed\nVersion: 1\n\n" for n in range(9))
    ix3 = _etc(tmp_path / "d", monkeypatch, {"/etc/passwd": (PASSWD + "mysql:x:115:125::/nonexistent:/bin/false\n").encode(),
                                             "/var/lib/dpkg/status": many.encode()})
    monkeypatch.setattr(linuxusers, "MAX_PACKAGES_BY_NAME", 2)
    capped = next(u for u in linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix3)[0]["users"]
                  if u["name"] == "mysql")
    assert capped["packages_by_name"] == ["mysql-tool0", "mysql-tool1"]
    plain = _etc(tmp_path / "c", monkeypatch)
    assert all(u["packages_by_name"] is None
               for u in linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, plain)[0]["users"])


# -- account changes linked to auth.log ------------------------------------------------------------------------------

def _syslog(when, program, message):
    return f"{when} web01 {program}[77]: {message}\n"


AUTH = (_syslog("Mar  1 10:00:00", "useradd", "new user: name=dave, UID=1003, GID=1003, home=/home/dave, "
                "shell=/bin/bash")
        + _syslog("Mar  1 10:00:01", "sudo", "alice : TTY=pts/0 ; PWD=/root ; USER=root ; "
                  "COMMAND=/usr/sbin/useradd -m -p $6$" + SALT + "$" + HASH + " -G sudo -s /bin/bash dave")
        + _syslog("Mar  1 10:00:30", "passwd", "pam_unix(passwd:chauthtok): password changed for dave")
        + _syslog("Mar  1 10:00:31", "usermod", "add 'dave' to group 'sudo'")
        + _syslog("Mar  1 10:00:32", "chage", "changed password expiry for dave")
        + _syslog("Mar  1 10:01:00", "useradd", "new user: name=eve, UID=1005, GID=1005, home=/tmp/e, shell=/bin/sh")
        + _syslog("Mar  1 10:02:00", "userdel", "delete user `eve'")
        + _syslog("Mar  1 10:02:01", "userdel", "removed group 'eve' owned by 'eve'")
        + _syslog("Mar  1 10:03:00", "sudo", "bob : 1 incorrect password attempt ; TTY=tty1 ; PWD=/ ; USER=root ; "
                  "COMMAND=/usr/bin/passwd root")
        + _syslog("Mar  1 10:04:00", "cron", "useradd new user: name=forged, UID=0, GID=0, home=/, shell=/bin/sh")
        + _syslog("Mar  1 10:05:00", "useradd", "failed adding user 'nobody2', data deleted")
        # words quoted inside another message are not the message
        + _syslog("Mar  1 10:06:00", "useradd", "would not add new user: name=ghost, UID=7, GID=7, home=/h, shell=/s"))
OLDER = (_syslog("Feb 20 09:00:00", "groupadd", "new group: name=wheel, GID=10")
         + _syslog("Feb 20 09:00:01", "useradd", "new user: name=carol, UID=999, GID=999, home=/home/c, shell=/bin/sh")
         + _syslog("Feb 20 09:00:02", "useradd", "new user: name=zed, UID=1001, GID=1001, home=/home/z, shell=/bin/sh"))


def _logged(tmp_path, monkeypatch, logs):
    """/etc and /var/log with every time 2022-03-01T10:00:00Z (the files' last write), which gives the logs' year."""
    contents = {"/etc/passwd": PASSWD.encode(), "/etc/shadow": SHADOW.encode(), "/etc/group": GROUP.encode(),
                "/etc/passwd-": PASSWD.replace("dave:x:1003:1003::/home/dave:/bin/bash\n", "").encode(),
                "/etc/group-": GROUP.encode(), "/etc/timezone": b"Etc/UTC\n", **logs}
    ix = _index(tmp_path, contents, dirs=("/etc", "/var", "/var/log"))
    ix.db.execute("UPDATE entries SET mtime = ?, btime = NULL", (1_646_128_830 * 10**9,))     # 10:00:30
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    return linuxusers.find_accounts(types.SimpleNamespace(fs_type="ext"), None, ix)[0]


def test_accounts_name_the_log_lines_of_their_changes(tmp_path, monkeypatch):
    finding = _logged(tmp_path, monkeypatch, {"/var/log/auth.log": AUTH.encode(),
                                              "/var/log/auth.log.2.gz": gzip.compress(OLDER.encode()),
                                              "/var/log/secure-20220101.gz": b"not gzip"})
    users = {u["name"]: u for u in finding["users"]}
    dave = users["dave"]["log_lines"]
    assert [(e["file"], e["line"], e["action"]) for e in dave] == [
        ("/var/log/auth.log", 1, "account created"), ("/var/log/auth.log", 2, "sudo ran useradd"),
        ("/var/log/auth.log", 3, "password changed"), ("/var/log/auth.log", 4, "added to group"),
        ("/var/log/auth.log", 5, "password ageing changed")]
    assert dave[0]["time"] == "2022-03-01T10:00:00Z" and dave[0]["uid"] == 1003
    assert dave[0]["basis"] == ("user name; the same uid; 30 s from the last write of /etc/passwd; 30 s from the last "
                                "write of /etc/shadow")
    assert dave[1]["by"] == "alice" and dave[3]["groups"] == ["sudo"]
    # carol's line names another uid, bob's uid is one a line gave to another name: each said
    assert "uid 999 is not this account's 1002" in users["carol"]["log_lines"][0]["basis"]
    assert users["bob"]["log_lines"][0]["basis"].startswith("uid only: the line names zed")
    assert users["root"]["log_lines"][0]["action"] == "refused or failed: sudo ran passwd"
    logs = finding["account_logs"]
    gone = {(g["kind"], g["name"]): g for g in logs["log_only"]}
    assert set(gone) == {("account", "eve"), ("account", "zed")}            # no forged tag, no failed line
    assert [e["action"] for e in gone[("account", "eve")]["log_lines"]] == ["account created", "account deleted"]
    assert [(f["path"], f["events"]) for f in logs["files"]] == [("/var/log/auth.log", 9),
                                                                 ("/var/log/auth.log.2.gz", 3)]
    assert logs["first"] == "2022-02-20T09:00:00Z" and "alice" in logs["without_creation_line"]
    assert any("secure-20220101.gz: not read" in n for n in logs["notes"])
    assert any("a link, not proof" in n for n in logs["notes"])
    assert "before the logs begin (2022-02-20)" in users["root"]["log_note"]
    text = json.dumps(finding) + "\n".join(cli.accounts_lines(finding))
    assert SALT not in text and HASH[:20] not in text and "COMMAND" not in text
    assert any(line.startswith("  log:              /var/log/auth.log:1  2022-03-01T10:00:00Z  useradd: account "
                               "created (uid 1003") for line in cli.accounts_lines(finding))
    assert "only in logs:    account eve (not in passwd or group now)" in cli.accounts_lines(finding)


def test_many_lines_of_one_account_keep_the_first_and_the_newest(tmp_path, monkeypatch):
    from cdexp import accountlog

    monkeypatch.setattr(accountlog, "MAX_PER_NAME", 4)
    text = "".join(_syslog(f"Mar  1 10:00:{i:02d}", "passwd", "password changed for root") for i in range(9))
    root = _logged(tmp_path, monkeypatch, {"/var/log/secure": text.encode()})["users"][0]
    assert [e["line"] for e in root["log_lines"]] == [1, 2, 8, 9] and root["log_lines_left_out"] == 5


def test_accounts_say_when_there_is_no_auth_log(tmp_path, monkeypatch):
    finding = _logged(tmp_path, monkeypatch, {})
    assert finding["account_logs"]["files"] == [] and finding["users"][0]["log_lines"] == []
    assert any("no auth.log or secure" in n for n in finding["account_logs"]["notes"])


def test_a_log_that_cannot_be_dated_or_read_loses_neither_the_accounts_nor_the_other_logs(tmp_path, monkeypatch):
    from cdexp import accountlog, textlogs

    far = "0001-01-01T00:00:00+23:00 host useradd[1]: new user: name=old, UID=5, GID=5\n" + \
        "9999-12-31T23:59:59-23:00 host useradd[1]: new user: name=new, UID=6, GID=6\n"
    lines = textlogs.parse(far)                     # no UTC time, and no error
    assert [ln.time_ns for ln in lines] == [None, None]
    real = textlogs.resolve
    calls = []

    def resolve(found, zone, said):
        calls.append(1)
        if len(calls) == 1:
            raise OverflowError("a time past the calendar")
        return real(found, zone, said)

    monkeypatch.setattr(textlogs, "resolve", resolve)
    finding = _logged(tmp_path, monkeypatch, {"/var/log/auth.log": AUTH.encode(),
                                              "/var/log/auth.log.1": OLDER.encode()})
    notes = finding["account_logs"]["notes"]
    assert any("not read in full: OverflowError" in n for n in notes)
    assert len(finding["account_logs"]["files"]) == 1 and finding["users"]
    monkeypatch.setattr(accountlog, "read", lambda *a: 1 / 0)
    (tmp_path / "b").mkdir()
    finding = _logged(tmp_path / "b", monkeypatch, {"/var/log/auth.log": AUTH.encode()})
    assert {u["name"] for u in finding["users"]} >= {"root", "dave"}
    assert any("could not be linked (ZeroDivisionError" in n for n in finding["notes"])


def test_a_login_log_past_the_limits_says_so(tmp_path, monkeypatch):
    from cdexp import textlogs

    lines = len(AUTH.splitlines())
    for name in "ab":
        (tmp_path / name).mkdir()
    finding = _logged(tmp_path / "a", monkeypatch, {"/var/log/auth.log": AUTH.encode()})
    assert not any("not read in full" in n for n in finding["account_logs"]["notes"])
    monkeypatch.setattr(textlogs, "MAX_LINES", lines - 1)
    finding = _logged(tmp_path / "b", monkeypatch, {"/var/log/auth.log": AUTH.encode()})
    assert f"/var/log/auth.log: not read in full: {lines} lines, of which the first {lines - 1} are read" in \
        finding["account_logs"]["notes"]


def test_compressed_logs_and_wtmp_are_not_made_past_the_budget(tmp_path, monkeypatch):
    from cdexp import accountlog, seeking

    asked, real = [], seeking.read_at_most
    monkeypatch.setattr(seeking, "read_at_most", lambda fh, limit, *a: asked.append(limit) or real(fh, limit, *a))
    spent = [0]
    with pytest.raises(ValueError, match="more than 1000 bytes"):
        accountlog._decompress(gzip.compress(bytes(100_000)), "auth.log.1.gz", 1000, spent)
    assert asked == [1001] and spent == [1001]
    cut = gzip.compress(bytes(3 << 20))[:-12]       # fails part way: what was made is charged
    with pytest.raises(EOFError):
        accountlog._decompress(cut, "auth.log.1.gz", 8 << 20, spent)
    assert spent[0] >= 1 << 20
    # two bombs: each is held to half the total, and the second is charged after the first
    monkeypatch.setattr(accountlog, "MAX_LOG_BYTES", 4000)
    asked.clear()
    finding = _logged(tmp_path, monkeypatch, {f"/var/log/auth.log.{n}.gz": gzip.compress(bytes(50_000))
                                              for n in (1, 2, 3)})
    assert asked == [2001, 2000]                  # the third: nothing left, not opened
    assert sum("not read in full" in n for n in finding["account_logs"]["notes"]) == 3

    monkeypatch.setattr(accountlog, "MAX_WTMP_FILES", 2)
    notes: list = []
    rows = [{"kind": "file", "name": f"wtmp.{n}", "path": f"/var/log/wtmp.{n}", "size": 4, "mtime": n}
            for n in range(5)]
    read = []
    monkeypatch.setattr(accountlog.files, "stream", lambda v, d, row: read.append(row["name"]) or iter([b"xxxx"]))
    index = types.SimpleNamespace(children=lambda *a, **k: rows)
    accountlog.boots_local(None, None, index, None, notes)
    assert read == ["wtmp.4", "wtmp.3"] and notes[0].startswith("3 wtmp file(s) not read")
    monkeypatch.setattr(accountlog, "MAX_WTMP_BYTES", 6)
    read.clear()
    notes.clear()
    accountlog.boots_local(None, None, index, None, notes)
    assert read == ["wtmp.4"] and notes[0].startswith("4 wtmp file(s) not read")
