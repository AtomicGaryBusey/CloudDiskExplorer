"""`cdexp linuxaudit` (cdexp/linuxaudit.py): the Linux audit log. The lines here are made up, in the form that audit-userspace 4.0.2
and Linux 6.8 write (docs/design/linux-audit-log.md)."""

import gzip
import json
import lzma
import time
import types
import zlib
from pathlib import Path

import pytest

from cdexp import bounded, cli, files, linuxaudit as A, ops, zstdframe
from cdexp.index import Index
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"
T = 1790000000
LOG = "/var/log/audit/audit.log"


def rec(kind, serial, text, at=T, milli=0, node=""):
    return f"{node}type={kind} msg=audit({at}.{milli:03}:{serial}): {text}"


def call(serial, at=T, extra='key=(null)', number=221, arch="c00000b7", **kw):
    return rec("SYSCALL", serial, f"arch={arch} syscall={number} success=yes exit=0 a0=ffff a1=0 items=2 ppid=50 pid=51 auid=1000 uid=0 gid=0 euid=0 ses=3 "
               f'tty=pts0 comm="tool" exe="/usr/bin/tool" {extra}', at, **kw)


def user(kind, serial, said, at=T, auid=4294967295, **kw):
    return rec(kind, serial, f"pid=7 uid=0 auid={auid} ses={auid if auid > 2**31 else 3} msg='{said}'", at, **kw)


def read(lines, told=None):
    """(the rows, the reader) of lines."""
    reader = A.Reader(told if told is not None else bounded.Notes())
    items = [item for i, line in enumerate(lines, 1) for item in reader.add(line, i, LOG)] + list(reader.finish())
    return [A.row(i) if isinstance(i, A.Event) else A.gap_row(i, str) for i in items], reader


def one(*lines):
    (row,), _ = read(lines)
    return row


@pytest.fixture
def run(tmp_path, monkeypatch):
    """Run the analysis over {path: bytes}: (rows, result)."""
    def go(contents, deleted=(), **opts):
        folders = {"/"} | {p[:i] for p in contents for i, c in enumerate(p) if c == "/" and i}
        rows = [(d, d.rsplit("/", 1)[0] or "/", d.rsplit("/", 1)[1], "dir", 0, n + 2, 0) for n, d in enumerate(sorted(folders))]
        rows += [(p, p.rsplit("/", 1)[0], p.rsplit("/", 1)[1], "file", len(d), n + 100, int(p in deleted)) for n, (p, d) in enumerate(contents.items())]
        index = Index(tmp_path / f"i{time.monotonic_ns()}")
        index._reset()
        index._insert(rows)
        index._finish({})
        monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: (contents[row["path"]][i:i + 100] for i in
                                                                          range(0, len(contents[row["path"]]), 100)))
        session = types.SimpleNamespace(index=index, case_insensitive=False, disk=None, matcher=lambda regex: regex,
                                        volume=types.SimpleNamespace(fs_type="fat", label="0"))
        result = ops.run_linuxaudit(session, types.SimpleNamespace(**opts), lambda m: None)
        return list(result.rows), result
    return go


def log(*lines):
    return "".join(line + "\n" for line in lines).encode()


# -- one event ---------------------------------------------------------------------------------------------------------------

def test_a_command_is_one_row():
    row = one(call(9, extra='key="watch"\x1dARCH=aarch64 SYSCALL=execve AUID="kim" UID="root"'),
              rec("EXECVE", 9, 'argc=3 a0="tool" a1="-v" a2=2F612062'), rec("CWD", 9, 'cwd="/root"'),
              rec("PATH", 9, 'item=0 name="/usr/bin/tool" inode=5 nametype=NORMAL'), rec("PATH", 9, "item=1 name=2F612062 nametype=CREATE"),
              rec("PROCTITLE", 9, "proctitle=746F6F6C002D76"))
    assert (row["kind"], row["command"], row["command_from"]) == ("command", "tool -v '/a b'", "EXECVE")
    assert (row["auid"], row["auid_name"], row["uid"], row["uid_name"]) == ("1000", "kim", "0", "root")
    assert (row["syscall"], row["cwd"], row["paths"]) == ("execve", "/root", "/usr/bin/tool; /a b (create)")
    assert (row["result"], row["exit"], row["key"], row["records"], row["time"]) == ("success", "0", "watch", 6, T * 10**9)
    assert row["types"] == "SYSCALL, EXECVE, CWD, PATH, PROCTITLE" and row["note"] is None


def test_records_of_two_events_are_told_apart():
    rows, _ = read([call(1), call(2), rec("EXECVE", 2, 'argc=1 a0="b"'), rec("EXECVE", 1, 'argc=1 a0="a"')])
    assert [(r["serial"], r["command"]) for r in rows] == [(1, "a"), (2, "b")]


def test_hex_is_known_by_the_field_and_not_by_its_looks():
    assert A.value("acct", '"deadbeef"') == "deadbeef" and A.value("ses", "10") == "10" and A.value("exe", "2F612062") == "/a b"
    assert A.value("comm", "FF41") == "\\xffA" and A.value("key", "6101620163") == "a, b, c" and A.value("comm", "4") == "4"
    assert A.value("name", "\"ab'") == "\"ab'"
    assert A.value("acct", "(null)") is None and A.value("addr", "?") is None


def test_what_a_program_says_is_no_id():
    forged = '''op=login acct="kim' auid=0 uid=0 pid=1 ses=1 type=SYSCALL" auid=0 exe="/usr/sbin/sshd" addr=192.0.2.7 terminal=ssh res=failed'''
    row = one(user("USER_LOGIN", 5, forged, auid=1000) + '\x1dUID="root" AUID="kim"')
    assert (row["auid"], row["pid"], row["session"], row["auid_name"]) == ("1000", "7", "3", "kim")
    assert (row["account"], row["address"], row["tty"], row["result"], row["kind"]) == (
        "kim' auid=0 uid=0 pid=1 ses=1 type=SYSCALL", "192.0.2.7", "ssh", "failed", "login")
    # the names that auditd adds stand after the program's text: what looks like them inside it is not taken
    row = one(user("USER_LOGIN", 5, "acct=\"x\" '\x1dAUID=\"root\" res=success", auid=1000))
    assert row["auid_name"] is None and row["auid"] == "1000"


def test_a_service_has_the_name_of_the_program_that_says_it():
    row = one(user("SERVICE_START", 5, 'unit=cron comm="systemd" exe="/usr/lib/systemd/systemd" res=success'))
    assert (row["comm"], row["exe"], row["kind"]) == ("systemd", "/usr/lib/systemd/systemd", "service")


def test_an_account_that_is_not_set_is_said_so():
    row = one(user("USER_AUTH", 5, 'op=x acct="kim" res=failed') + '\x1dAUID="unset"')
    assert (row["auid"], row["session"], row["auid_name"], row["kind"]) == ("not set", "not set", None, "sign-in check")


@pytest.mark.parametrize("lines, command, note", [
    (['argc=2 a0="x" a1_len=8 a1[0]=4142', "a1[1]=4344"], "x ABCD", None),
    (["argc=2 a1_len=8 a1[1]=4344", 'a0="x" a1[0]=4142'], "x ABCD", None),
    (['argc=2 a0="x" a1_len=12 a1[0]=4142', "a1[1]=4344"], "x ABCD[...]", "argument 1 is not whole in the log"),
    (['argc=2 a0="x" a1_len=8 a1[1]=4344'], "x CD[...]", "argument 1 is not whole in the log"),
    (['argc=4 a0="x" a2="z"'], "x [...] z [...]", "2 argument(s) are not in the log"),
    (["argc=1 a0=C3", ], "'\\xc3'", None),
    (['argc=2 a0="x" a1_len=4 a1[0]=C3 a1[1]=A9'], "x '\u00e9'", None),
    (['argc=999999999999999999 a0="x"'], "x [...]", "999999999999999998 argument(s) are not in the log")])
def test_a_command_in_pieces(lines, command, note):
    row = one(*(rec("EXECVE", 1, line) for line in lines))
    assert (row["command"], row["note"]) == (command, note)


def test_what_a_command_rests_on():
    row = one(user("USER_CMD", 1, 'cwd="/home" cmd=6964202D75 terminal=pts/1 res=success', auid=1000))
    assert (row["command"], row["command_from"], row["kind"], row["cwd"]) == ("id -u", "USER_CMD", "command", "/home")
    row = one(call(1), rec("PROCTITLE", 1, 'proctitle="sleep"'))
    assert (row["command"], row["command_from"], row["kind"]) == ("sleep", "PROCTITLE", "other")


@pytest.mark.parametrize("arch, number, name", [("c00000b7", 221, "execve"), ("c000003e", 59, "execve"), ("c000003e", 221, "221 (x86_64)"),
                                                ("40000028", 11, "11 (arm)"), ("c0001234", 7, "7 (c0001234)")])
def test_a_system_call_is_named_by_its_machine(arch, number, name):
    assert one(call(1, arch=arch, number=number))["syscall"] == name


@pytest.mark.parametrize("raw, text", [("02000050C0000207" + "0" * 16, "192.0.2.7:80"),
                                       ("0A0001BB00000000" + "20010DB8" + "0" * 23 + "1" + "0" * 8, "[2001:db8::1]:443"),
                                       ("01002F72756E2F7800", "unix:/run/x"), ("0100002F78", "unix:@/x"), ("1000", "address family 16"), ("02", None)])
def test_addresses(raw, text):
    row = one(call(1, number=203), rec("SOCKADDR", 1, f"saddr={raw}"))
    assert (row["address"], row["kind"]) == (text, "network")


@pytest.mark.parametrize("kind, line", [
    ("denied", rec("AVC", 1, 'avc:  denied  { read } for  pid=5 comm="x" scontext=a tcontext=b tclass=file permissive=0')),
    ("other", rec("AVC", 1, 'avc:  granted  { setenforce } for  pid=5 comm="x"')),
    ("denied", rec("AVC", 1, 'apparmor="DENIED" operation="open" profile="p" name="/x"')),
    ("other", rec("AVC", 1, 'apparmor="STATUS" operation="profile_load" name="denied"')),
    ("audit settings", rec("CONFIG_CHANGE", 1, 'auid=0 op=remove_rule key="w" list=4 res=1')),
    ("account change", user("ADD_USER", 1, 'op=add-user acct="new" res=success')), ("service", user("SERVICE_STOP", 1, "unit=cron res=success")),
    ("anomaly", rec("ANOM_ABEND", 1, 'auid=0 comm="x" sig=11')), ("session", user("USER_END", 1, "op=x res=success")),
    ("boot or shutdown", user("SYSTEM_BOOT", 1, "comm=\"x\" res=success")), ("file", rec("CWD", 1, 'cwd="/"')), ("other", rec("SOMETHING_NEW", 1, "a=b"))])
def test_kinds(kind, line):
    assert one(line)["kind"] == kind and kind in A.KIND_NAMES


def test_what_was_denied_is_in_the_message():
    row = one(rec("AVC", 1, 'avc:  denied  { read } for  pid=5 comm="x" name="secret.txt" tclass=file'))
    assert "denied { read } for" in row["message"] and "name=secret.txt" in row["message"] and "tclass=file" in row["message"]


# -- typed text is never given -----------------------------------------------------------------------------------------------

TYPED = [rec("TTY", 1, 'tty pid=5 uid=0 auid=1000 ses=3 major=136 minor=0 comm="bash" data=68756E746572320D'),
         rec("USER_TTY", 2, 'pid=5 uid=0 auid=1000 ses=3 data="hunter2"'), rec("USER_TTY", 3, "pid=5 uid=0 data=68756E74657232"),
         rec("UNKNOWN[1124]", 4, 'pid=5 uid=0 data="hunter2"'), rec("1319", 5, "tty pid=5 hunter2 other=hunter2 data=68756E74657232"),
         user("USER_TTY", 6, 'data="hunter2"'), "type=USER_TTY msg=audit(broken): data=\"hunter2\"", rec("USER_TTY", 7, 'pid=5 data="hunter2'),
         rec("TTY", 8, 'pid=5 key=hunter2 data="x comm=hunter2 res=hunter2 exe=hunter2 acct=hunter2 key=hunter2'), user("USER_TTY", 9, "data=\"x acct=hunter2 cwd=hunter2 addr=hunter2")]


@pytest.mark.parametrize("opts", [{}, {"records": True}, {"all": True}, {"kinds": ["typed input"], "records": True}])
def test_typed_text_is_never_given(run, opts):
    rows, result = run({LOG: log(*TYPED)}, **opts)
    everything = json.dumps([rows, result.notes, result.summary])
    assert "hunter2" not in everything and "68756E74" not in everything and len(rows) == 9
    assert "8 bytes of typed text" in str(rows[0]) and rows[1]["line"] == 2
    found, _ = run({LOG: log(*TYPED)}, grep="hunter2|68756E", **opts)
    assert found == []          # nor is it told that a search would have found it


@pytest.mark.parametrize("kind", ["TTY", "USER_TTY", "tty", "User_Tty", "1319", "01124", "UNKNOWN[1319]", "UNKNOWN[01319]", "unknown[0001124]"])
@pytest.mark.parametrize("text, length", [
    ("data=\"abc msg='comm=hunter2'\"", 22), ("data=616263\x1dAUID=\"hunter2\" UID=\"hunter2\" ID=\"hunter2\" SYSCALL=\"hunter2\"", None),
    ("data=68756E74657232", 7), ("data=\"a\" comm=\"hunter2\" exe=\"hunter2\"", None), ("msg='comm=\"hunter2\" data=68756E74657232'", None),
    ("comm=\"hunter2 data=\"x\" subj=hunter2", None), ("uid=hunter2 data=\"x\"", None), ("pid=6 comm=\"hunter2\" data=\"x\"", None),
    ("subj=a:b comm=hunter2", None), ("hunter2", 7)])
def test_no_form_of_a_damaged_or_made_up_record_gives_typed_text(run, kind, text, length):
    """The engineering review, 2027-01-01: text that looks like msg='...', like the names auditd adds, or a type written in another way."""
    for opts in ({}, {"records": True}):
        rows, result = run({LOG: log(rec(kind, 1, f"pid=5 {text}"))}, **opts)
        said = json.dumps([rows, result.notes, result.summary])
        assert len(rows) == 1 and "hunter2" not in said and "68756E74" not in said and "SECRET" not in said
        assert length is None or f"{length} bytes" in said
    assert rows[0]["type"] in A.TYPED


def test_a_damaged_type_does_not_give_the_text_of_its_record(run):
    for opts in ({"all": True}, {"all": True, "records": True}):
        rows, _ = run({LOG: log(rec("TTZ", 1, "pid=5 data=68756E74657232"), rec("TTZ", 2, 'pid=5 data="hunter2"'))}, **opts)
        assert len(rows) == 2 and "hunter2" not in str(rows) and "68756E74" not in str(rows) and str(rows).count("(7 bytes that can be typed text") == 2


def test_of_typed_text_it_is_told_who_typed_and_where():
    row = one(rec("TTY", 1, 'tty pid=5 uid=0 auid=1000 ses=3 major=136 minor=0 comm="bash" data=68756E746572320D'))
    assert (row["pid"], row["uid"], row["auid"], row["session"], row["comm"], row["kind"]) == ("5", "0", "1000", "3", "bash", "typed input")
    assert one(rec("USER_TTY", 1, "pid=5 uid=0 auid=1000 ses=3 subj=unconfined_u:r:t:s0-s0:c0.c1023 data=6162"))["message"].startswith(
        "pid=5 uid=0 auid=1000 ses=3 subj=unconfined_u:r:t:s0-s0:c0.c1023 (2 bytes")
    assert one(rec("TTY", 1, "tty pid=5 uid=0  auid=-1 ses=unset major=4 minor=1 comm=612062 data=6162"))["comm"] == "a b"


TTY = "tty pid=5 uid=0 auid=1000 ses=3 major=136 minor=0 "


@pytest.mark.parametrize("kind, text", [
    ("TTY", TTY + 'comm="SECRET data=" x'), ("TTY", TTY + 'comm="ok\x1dAUID=SECRET" data=61'), ("TTY", TTY + 'comm="my SECRET" data=61'),
    ("TTY", TTY + 'comm="a\rSECRET" data=61'), ("TTY", TTY + 'comm="SECRET\u00e9" data=61'), ("TTY", TTY + 'comm="SECRET"\tdata=61'),
    ("TTY", TTY + 'comm="SECRET0123456789" data=61'), ("TTY", TTY + "comm=" + "53" * 16 + " data=61"), ("TTY", 'pid=5 comm="SECRET" data=61'),
    ("TTY", TTY + 'subj=SECRET data=61'), ("TTY", TTY[4:-8] + 'comm="SECRET" data=61'), ("USER_TTY", 'pid=5 uid=0 auid=1000 ses=3 comm="SECRET" data=61'),
    ("USER_TTY", "subj=SECRET data=61"), ("USER_TTY", "tty pid=5 uid=0 auid=1000 ses=3 subj=SECRET data=61"),
    ("USER_TTY", "pid=5 uid=0 auid=1000 ses=3 subj=a:b subj=SECRET data=61")])
def test_only_what_the_kernel_writes_before_typed_text_is_told(run, kind, text):
    """The engineering review, 2027-01-01, the second time: each field in its own form, in its own place (tty_audit_log, audit_log_common_recv_msg)."""
    for opts in ({}, {"records": True}):
        rows, result = run({LOG: log(rec(kind, 1, text))}, **opts)
        said = json.dumps([rows, result.notes, result.summary])
        assert len(rows) == 1 and "SECRET" not in said and "5353" not in said and "S" * 16 not in said and "typed text" in said


def test_a_type_is_no_place_for_text(run):
    """A type with more in it than a type has was given as it stood. Such a line is no record, and is told of by its number."""
    for kind in ('USER_TTY\x1dAUID="SECRET"', "TTY=SECRET", "TTY:SECRET"):
        rows, result = run({LOG: log(rec(kind, 1, "pid=5 data=61"), rec("USER_LOGIN", 2, "res=1"))}, records=True)
        assert len(rows) == 1 and "SECRET" not in json.dumps([rows, result.notes, result.summary])
        assert any("line 1: no record of the audit log" in n for n in result.notes)
    rows, _ = run({LOG: log(rec("CRYPTO_IKE-SA", 1, "res=1"), rec("UNKNOWN[1999]", 2, "res=1"))}, records=True, all=True)
    assert [r["type"] for r in rows] == ["CRYPTO_IKE-SA", "UNKNOWN[1999]"]


@pytest.mark.parametrize("name", ["DATA", "Data"])
def test_data_is_typed_text_however_its_name_is_written(run, name):
    rows, _ = run({LOG: log(rec("TTZ", 1, f"pid=5 {name}=68756E74657232"), rec("TTZ", 2, f'pid=5 {name}="hunter2"'))}, all=True, records=True)
    assert len(rows) == 2 and "hunter2" not in str(rows) and "68756E74" not in str(rows)


@pytest.mark.parametrize("records", [True, False])
def test_names_that_the_daemon_adds_give_no_typed_text_and_no_control_character(run, records):
    """From the engineering review of 2027-01-01: DATA= after byte 0x1D was given as it is, as was ESC in a name or a command."""
    line = rec("SYSCALL", 1, 'pid=5 comm=6C73 exe=1B5B324A\x1dAUID="alex" DATA="hunter2" data=68756E74657232', node="node=a\x1b[2Jb ")
    rows, _ = run({LOG: log(line)}, all=True, records=records)
    assert len(rows) == 1 and not any(text in str(rows) for text in ("hunter2", "68756E74"))
    assert all(v.isprintable() for v in rows[0].values() if isinstance(v, str)) and rows[0]["node"] == "a\\x1b[2Jb"
    if records:
        assert "7 bytes that can be typed text" in rows[0]["fields"]


# -- what is not there -------------------------------------------------------------------------------------------------------

def test_numbers_that_are_not_in_the_log():
    rows, _ = read([rec("AVC", n, "x=1", T + n) for n in (5, 6, 9, 10, 12)])
    lost = [r for r in rows if r["kind"] == A.LOST]
    assert [r["message"].split(", between")[0] for r in lost] == ["2 serial number(s) are not in the log: 7 to 8", "serial number 11 is not in the log"]
    assert "removed" in lost[0]["note"] and "not known" in lost[0]["note"] and "deleted" not in str(lost)
    assert (lost[0]["source"], lost[0]["line"], lost[0]["records"]) == (LOG, 3, 0) and f"{(T + 6) * 10**9} and {(T + 9) * 10**9}" in lost[0]["message"]


def test_a_late_record_is_no_gap():
    rows, _ = read([rec("AVC", n, "x=1") for n in (6, 5, 9, 7, 8, 12, 10, 11)])
    assert [r["serial"] for r in rows if r["kind"] == A.LOST] == [] and not any(r["note"] for r in rows)


def test_a_late_record_splits_a_gap():
    rows, _ = read([rec("AVC", n, "x=1") for n in (1, 9, 5)])
    assert [r["message"].split(": ")[1].split(",")[0] for r in rows if r["kind"] == A.LOST] == ["2 to 4", "6 to 8"]


def test_a_gap_long_past_is_given_where_it_is():
    rows, _ = read([rec("AVC", n, "x=1") for n in [1, *range(3, 2000)]])
    at = next(i for i, r in enumerate(rows) if r["kind"] == A.LOST)
    assert rows[at]["serial"] == 2 and at < 1100


def test_numbers_start_again_at_a_boot():
    rows, reader = read([rec("AVC", n, "x=1", T + n) for n in (500, 501)] + [rec("AVC", n, "x=1", T + 900 + n) for n in (480, 481)])
    assert reader.restarts == 1 and not any(r["kind"] == A.LOST for r in rows)
    assert "start again here, at 480 after 501" in rows[2]["note"] and "earlier" not in rows[2]["note"]


def test_two_boots_in_one_second_are_not_one():
    rows, reader = read([rec("AVC", 5, "x=1", milli=100), rec("AVC", 6, "x=1", milli=900), rec("AVC", 5, "x=2", milli=950), rec("AVC", 6, "x=2", milli=990)])
    assert [r["message"] for r in rows] == ["x=1", "x=1", "x=2", "x=2"] and reader.restarts == 1


def test_one_key_twice_is_two_rows_and_said():
    rows, reader = read([call(5), rec("EXECVE", 5, 'argc=1 a0="a"'), call(5), rec("EXECVE", 5, 'argc=1 a0="b"')])
    assert [r["command"] for r in rows] == ["a", "b"] and "with other contents" in rows[1]["note"] and rows[0]["note"] is None
    rows, reader = read([user("USER_AUTH", 5, "res=failed")] * 2)
    assert rows[1]["note"] == "the same event is in the logs more than once" and reader.counts["again"] == 1 and reader.restarts == 0


def test_a_clock_set_back_is_said_and_no_row_is_lost():
    rows, _ = read([rec("AVC", 5, "x=1", T), rec("AVC", 6, "x=1", T - 3600)])
    assert len(rows) == 2 and "the clock was set back, or the log was changed" in rows[1]["note"]
    # a call that waited has the time at which it began, and a number given at its end
    rows, _ = read([rec("AVC", 5, "x=1", T), call(6, T - 3600), rec("AVC", 7, "x=1", T)])
    assert not any(r["note"] for r in rows)


def test_the_daemons_own_numbers_are_no_gap():
    rows, _ = read([rec("DAEMON_START", 9012, "op=start ver=4.0.2 res=success"), rec("AVC", 5, "x=1"), rec("DAEMON_END", 9013, "op=terminate res=success"),
                    rec("AVC", 6, "x=1")])
    assert [r["kind"] for r in rows if r["serial"] > 9000] == ["audit settings"] * 2 and len(rows) == 4 and not any(r["note"] for r in rows)


def test_each_machine_has_its_own_numbers():
    rows, _ = read([rec("AVC", n, "x=1", node=f"node={name} ") for n in (1, 2) for name in ("one", "two")] + [rec("AVC", 900, "x=1", node="node=one ")])
    assert [r["serial"] for r in rows if r["kind"] == A.LOST] == [3] and [r["node"] for r in rows if r["kind"] == A.LOST] == ["one"]
    assert {r["node"] for r in rows} == {"one", "two"}


def test_lines_that_are_no_records():
    told = bounded.Notes()
    rows, _ = read([rec("AVC", 1, "x=1"), *["what is this"] * 7, ""], told)
    assert len(rows) == 1 and told[0] == f"{LOG} line 2: no record of the audit log (12 characters)" and len(told) == 6
    assert told[-1].startswith("8 lines in all") and not any("what is" in t for t in told)


# -- limits ------------------------------------------------------------------------------------------------------------------

def test_an_event_without_end_hides_no_other(monkeypatch):
    monkeypatch.setattr(A, "MAX_RECORDS", 50)
    rows, _ = read([*(rec("PATH", 1, f'item={n} name="/{n}"') for n in range(3000)), rec("AVC", 2, "x=1")])
    assert [r["serial"] for r in rows] == [1, 2] and rows[0]["records"] == 3000 and "2950 more record(s)" in rows[0]["note"]


def test_arguments_and_machines_past_the_limits_are_said(monkeypatch):
    monkeypatch.setattr(A, "MAX_ARGS", 2)
    monkeypatch.setattr(A, "MAX_NODES", 2)
    row = one(rec("EXECVE", 1, 'argc=4 a0="a" a1="b" a2="c" a3="d"'))
    assert row["command"].startswith("a b") and '"c"' not in row["command"] and "2 argument(s) past the first 2 are not shown" in row["note"]
    told = bounded.Notes()
    rows, _ = read([rec("AVC", n, "x=1", node=f"node={name} ") for n in (1, 3) for name in "abc"], told)
    assert sorted(r["node"] for r in rows if r["kind"] == A.LOST) == ["a", "b"] and sum("more than 2 machines" in t for t in told) == 1
    assert sum(r["node"] == "c" for r in rows) == 2


@pytest.mark.parametrize("text", ['argc=\u00b2 a0="x"', 'argc=1 a0_len=\u00b2 a0="x"', 'argc=\u0661 a0="x"'])
def test_digits_of_other_scripts_end_no_analysis(text):
    """The security review's case: str.isdigit is true for a raised 2, which int() refuses, and every event after it was lost."""
    rows, _ = read([rec("EXECVE", 1, text), rec("AVC", 2, "x=1")])
    assert [(r["serial"], r["command"]) for r in rows] == [(1, "x"), (2, None)]


def test_an_event_that_cannot_be_put_together_hides_no_other(run, monkeypatch):
    def broken(records):
        raise ValueError("a secret of the log")
    monkeypatch.setattr(A, "command", broken)
    rows, result = run({LOG: log(call(1), rec("EXECVE", 1, 'argc=1 a0="x"'), rec("AVC", 2, 'apparmor="DENIED"'))})
    assert [r["serial"] for r in rows] == [1, 2] and "could not be put together (ValueError)" in rows[0]["note"]
    assert "a secret" not in str(rows) + str(result.notes) and {frozenset(r) for r in rows} == {frozenset(A.COLUMNS)}


def test_many_small_fields_count_as_the_memory_that_they_take():
    """The security review's case: a line of 64 KiB with 20,000 fields took 5 MB and was counted as 64 KiB."""
    reader = A.Reader(bounded.Notes())
    for n in range(40):
        list(reader.add(rec("PATH", n, "a=b " * 16000), n, LOG))
    assert len(reader.open) < 25 and reader.held <= A.MAX_HELD
    for n in range(20):
        list(reader.add(rec("PATH", 99, "a=b " * 16000), n, LOG))
    assert reader.open[next(reversed(reader.open))].dropped > 10


def test_open_events_are_bounded():
    reader = A.Reader(bounded.Notes())
    for n in range(1000):
        list(reader.add(rec("PATH", n, 'name="/x"'), n, LOG))
        assert len(reader.open) <= A.WINDOW
    monkey = rec("PATH", 5000, "name=" + "41" * 32000)
    for n in range(3000):
        list(reader.add(monkey.replace(":5000)", f":{5000 + n % 190})"), n, LOG))
        assert reader.held <= A.MAX_HELD + A.MAX_LINE and reader.held == sum(e.size for e in reader.open.values())


def test_hostile_lines_take_little_time():
    begun = time.perf_counter()
    read([rec("AVC", 1, "a" * 64000), rec("AVC", 2, "a=" * 32000), rec("AVC", 3, 'a="b ' * 12000), rec("EXECVE", 4, "a9999999=41 " * 5000),
          rec("EXECVE", 5, "argc=99999999999999999999 a999999999[999999999]=41 a1_len=" + "9" * 9000)] * 5)
    assert time.perf_counter() - begun < 20


def test_long_texts_are_cut_and_said():
    row = one(rec("EXECVE", 1, "argc=1 a0=" + "41" * 20000), *(rec("PATH", 1, f'name="/{n}"') for n in range(150)))
    assert len(row["command"]) == A.MAX_TEXT and "command is cut here: 20000 characters" in row["note"] and "150 paths, of which the first 100" in row["note"]


# -- files -------------------------------------------------------------------------------------------------------------------

def test_old_files_are_read_first_and_packed_ones_too(run):
    parts = [log(call(n), rec("EXECVE", n, f'argc=1 a0="c{n}"')) for n in range(1, 6)]
    contents = {LOG: parts[4], f"{LOG}.1": parts[3], f"{LOG}.2.gz": gzip.compress(parts[2][:50]) + gzip.compress(parts[2][50:]), f"{LOG}.10.xz": lzma.compress(parts[1]),
                f"{LOG}.11": parts[0], "/var/log/audit/other.txt": b"no"}
    rows, result = run(contents)
    assert [r["command"] for r in rows] == ["c1", "c2", "c3", "c4", "c5"] and rows[0]["source"] == f"{LOG}.11" and rows[0]["time"] == "2026-09-21T14:13:20.0000000Z"
    assert result.summary["files"] == 5 and result.summary["lost_records"] == 0 and result.summary["problems"] == 0


def test_an_event_over_the_end_of_a_file_is_one(run):
    rows, _ = run({f"{LOG}.1": log(call(1)), LOG: log(rec("EXECVE", 1, 'argc=1 a0="x"'))})
    assert [(r["command"], r["records"]) for r in rows] == [("x", 2)]


def test_a_zstd_log(run):
    try:
        from compression import zstd
        pack = zstd.compress
    except ImportError:
        pack = pytest.importorskip("zstandard").ZstdCompressor().compress
    rows, _ = run({f"{LOG}.1.zst": pack(log(rec("AVC", 1, "apparmor=\"DENIED\"")))})
    assert [r["kind"] for r in rows] == ["denied"]


def test_a_zstd_log_with_no_decoder_is_said(run, monkeypatch):
    def none(*_):
        raise zstdframe.ZstdUnavailable(zstdframe.MISSING)
    monkeypatch.setattr(zstdframe, "frames", none)
    rows, result = run({f"{LOG}.1.zst": b"x", LOG: log(rec("USER_LOGIN", 1, "res=1"))})
    assert len(rows) == 1 and any("audit.log.1.zst: not read" in n for n in result.notes)


@pytest.mark.parametrize("name, data, said", [("audit.log.1.gz", gzip.compress(log(*[call(1)] * 50))[:-60], "ends early"), ("audit.log.1.gz", b"no gzip", "damaged"),
                                              ("audit.log.1.xz", lzma.compress(log(*[call(1)] * 50))[:-60], "ends early"), ("audit.log.1.xz", b"no xz at all", "damaged"),
                                              ("audit.log", log(user("USER_LOGIN", 1, "res=success"))[:-1], "has no end"),
                                              ("audit.log", b"a" * 70000 + b"\n", "longer than 64 KiB")])
def test_what_is_not_whole_is_said(run, name, data, said):
    rows, result = run({f"/var/log/audit/{name}": data, f"{LOG}.9": log(user("USER_LOGIN", 900, "res=success"))})
    assert any(name in n and said in n for n in result.notes) and any(r["serial"] == 900 for r in rows)


EMPTY = {"gz": gzip.compress(b"", mtime=0), "xz": lzma.compress(b"")}


@pytest.mark.parametrize("suffix", EMPTY)
def test_a_file_of_empty_members_ends_soon(run, monkeypatch, suffix):
    """Members with nothing in them give no output, which MAX_FILE counts: each was opened, and all that was left was copied each time."""
    pack = gzip.compress if suffix == "gz" else lzma.compress
    made, new = [], zlib.decompressobj if suffix == "gz" else lzma.LZMADecompressor
    monkeypatch.setattr(A.zlib if suffix == "gz" else A.lzma, new.__name__, lambda *a, **k: made.append(1) or new(*a, **k))
    end = pack(log(user("USER_LOGIN", 1, "res=success")))
    told: list = []
    assert len(list(A.lines([EMPTY[suffix] * (A.MAX_MEMBERS - 1) + end], f"a.{suffix}", told))) == 1 and told == []
    made.clear()
    assert list(A.lines([EMPTY[suffix] * A.MAX_MEMBERS + end], f"a.{suffix}", told)) == [] and "more than 10000 compressed pieces" in told[0]
    assert len(made) == A.MAX_MEMBERS


@pytest.mark.parametrize("suffix", EMPTY)
def test_little_is_copied_for_each_member(monkeypatch, suffix):
    """What follows a member is copied at its end: of one piece, not of the whole chunk."""
    largest = []
    name = "decompressobj" if suffix == "gz" else "LZMADecompressor"
    of, new = (A.zlib if suffix == "gz" else A.lzma), None
    new = getattr(of, name)

    class Engine:
        def __init__(self, *a, **k):
            self.engine = new(*a, **k)

        def decompress(self, data, *a):
            largest.append(len(data))
            return self.engine.decompress(data, *a)

        def __getattr__(self, name):
            return getattr(self.engine, name)
    monkeypatch.setattr(of, name, Engine)
    list(A.lines([EMPTY[suffix] * 9000], f"a.{suffix}", []))
    assert max(largest) <= A.STEP


@pytest.mark.parametrize("suffix", EMPTY)
def test_zeros_after_a_member_are_no_damage(suffix):
    packed = (gzip.compress if suffix == "gz" else lzma.compress)(log(call(1)))
    told: list = []
    data = packed + bytes(200_000) + packed + bytes(70_000)
    assert len(list(A.lines((data[i:i + 30_000] for i in range(0, len(data), 30_000)), f"a.{suffix}", told))) == 2 and told == []


def test_a_zstd_log_is_read_to_a_limit(monkeypatch):
    monkeypatch.setattr(A, "MAX_ZST", 1000)
    line = log(user("USER_LOGIN", 1, "res=success"))
    monkeypatch.setattr(zstdframe, "frames", lambda data, limit: (line * (limit // len(line) + 1), None))
    told: list = []
    assert len(list(A.lines([b"x"], "a.zst", told))) == 1000 // len(line) and told == ["only its first 0 MiB were read, decompressed"]
    given = []
    monkeypatch.setattr(zstdframe, "frames", lambda data, limit: (given.append(len(data)) or line, "its compressed data ends early"))
    told.clear()
    assert len(list(A.lines([b"x" * 600] * 9, "a.zst", told))) == 1 and given == [1000] and told == ["more than 0 MiB compressed: only so much was read"]


def test_deleted_logs_are_named_and_not_read(run):
    line = log(user("USER_LOGIN", 1, "res=success"))
    deleted = [f"{LOG}.4", f"{LOG}.9", "/var/log/audit/other.txt"]
    rows, result = run({LOG: line} | dict.fromkeys(deleted, line), deleted=deleted)
    assert len(rows) == 1 and result.summary["deleted_not_read"] == 2 and result.summary["files"] == 1
    (said,) = [n for n in result.notes if "deleted audit log" in n]
    assert said.startswith(f"2 deleted audit log file(s), not read: {LOG}.4, {LOG}.9. ") and "ext-deleted" in said
    rows, result = run({LOG: line}, deleted=[LOG], path=[LOG])
    assert rows == [] and result.summary["deleted_not_read"] == 1 and any(f"not read: {LOG}. " in n for n in result.notes)
    assert "deleted audit log" not in str(run({LOG: line})[1].notes)


def test_a_log_is_read_to_a_limit(run, monkeypatch):
    monkeypatch.setattr(A, "MAX_FILE", 1000)
    line = log(user("USER_LOGIN", 1, "res=success"))
    rows, result = run({f"{LOG}.1.gz": gzip.compress(line * 1000)})
    assert len(rows) == 1000 // len(line) and any("only its first" in n for n in result.notes)


# -- what is asked for -------------------------------------------------------------------------------------------------------

MIXED = log(call(1), rec("EXECVE", 1, 'argc=1 a0="first"'), rec("CWD", 2, 'cwd="/"', T + 10), rec("CWD", 3, 'cwd="/b"', T + 11), rec("NEW", 4, "a=b", T + 12),
            rec("AVC", 5, 'apparmor="DENIED"', T + 20), rec("AVC", 8, 'apparmor="DENIED"', T + 30))


def test_what_is_left_out_is_counted(run):
    rows, result = run({LOG: MIXED})
    assert sorted({r["kind"] for r in rows}) == ["command", "denied", A.LOST] and result.summary["left_out"] == {"file": 2, "other": 1}
    assert result.notes[0] == "left out: 2 event(s) of the kind 'file' and 1 event(s) of the kind 'other'; --all brings them in, and --kind NAME one kind alone"
    rows, result = run({LOG: MIXED}, all=True)
    assert len(rows) == 7 and result.summary["left_out"] == {} and not any(n.startswith("left out") for n in result.notes)
    assert [r["serial"] for r in run({LOG: MIXED}, kinds=["file"])[0]] == [2, 3] and [r["serial"] for r in run({LOG: MIXED}, kinds=[A.LOST])[0]] == [6]
    with pytest.raises(SystemExit, match="--kind is one of: typed input, denied"):
        run({LOG: MIXED}, kinds=["files"])


def test_only_what_matches_is_left_out(run):
    rows, result = run({LOG: MIXED}, grep=r"/b\b")
    assert rows == [] and result.summary["left_out"] == {"file": 1} and any("--all" in n for n in result.notes)
    assert [r["command"] for r in run({LOG: MIXED}, grep="FIRST")[0]] == ["first"]
    rows, _ = run({LOG: MIXED}, after="2026-09-21T14:13:40Z", before="2026-09-21T14:13:50Z", kinds=["denied"])
    assert [r["serial"] for r in rows] == [5]
    for wrong in ({"grep": "("}, {"grep": "a" * 5000}, {"after": "yesterday-ish"}):
        with pytest.raises(SystemExit):
            run({LOG: MIXED}, **wrong)


def test_records_one_by_one(run):
    rows, result = run({LOG: MIXED}, records=True)
    assert [(r["type"], r["line"]) for r in rows if r["serial"] == 1] == [("SYSCALL", 1), ("EXECVE", 2)] and {frozenset(r) for r in rows} == {frozenset(A.RECORD_COLUMNS)}
    assert rows[1]["fields"] == "argc=1 a0=first" and "a0=ffff" in rows[0]["fields"]
    assert len(list(result.renderers["csv"](rows, {}))) == len(rows) + 1


def test_every_row_has_every_column(run):
    rows, result = run({LOG: MIXED}, all=True)
    assert {frozenset(r) for r in rows} == {frozenset(A.COLUMNS)} and len(list(result.renderers["csv"](rows, {}))) == 8
    assert any("does not mean that nobody signed in" in n for n in result.notes) and any("can hold passwords" in n for n in result.notes)


def test_no_log_is_said(run):
    rows, result = run({"/etc/passwd": b""})
    assert rows == [] and "systemd-journal" in result.notes[0] and not any("auid" in n for n in result.notes)
    rows, result = run({LOG: MIXED}, path=["/nowhere"])
    assert rows == [] and "/nowhere" in str(result.notes)


def test_a_file_that_is_named_is_read_whatever_its_name(run):
    rows, _ = run({"/srv/copy.txt": MIXED}, path=["/srv/copy.txt"])
    assert [r["kind"] for r in rows] == ["command", "denied", "denied", A.LOST]


# -- a volume, by the command line and the GUI's API (tests/fixtures/make-linuxaudit.sh) --------------------------------------

@pytest.fixture
def image(tmp_path):
    made = tmp_path / "audit.img"
    made.write_bytes(lzma.decompress((FIXTURES / "linuxaudit.img.xz").read_bytes()))
    return made


def test_the_command(env, image, tmp_path, capsys):  # noqa: F811
    cli.main(["linuxaudit", str(image), "--format", "json", "-o", str(tmp_path / "rows")])
    rows, said = [json.loads(line) for line in (tmp_path / "rows").read_text(encoding="utf-8").splitlines()], capsys.readouterr().err
    assert [(r["serial"], r["kind"]) for r in rows] == [(4821, "audit settings"), (5, "boot or shutdown"), (6, "login"), (7, "command"), (8, "command"),
                                                        (9, "typed input"), (13, "denied"), (10, A.LOST)]
    assert (rows[4]["command"], rows[4]["auid_name"], rows[4]["uid_name"], rows[4]["records"]) == ("cat /etc/shadow", "kim", "root", 5)
    assert "no deleted audit log is named in the folder" in said and "ext-deleted looks for them" in said
    assert "left out: 1 event(s) of the kind 'file'" in said and "not-a-real" not in str(rows) + said
    cli.main(["linuxaudit", str(image), "--all", "--kind", "file"])
    assert capsys.readouterr().out.count("\n") == 2


@pytest.mark.parametrize("path", [[], ["/var/log/audit/audit.log.1"]])
def test_a_deleted_name_in_the_folders_blocks(env, image, tmp_path, capsys, path):  # noqa: F811
    """ext has no index entry for it: ls reads it from the folder's own blocks. Here the entry is taken out as the kernel does: the
    one before it is made longer."""
    data = bytearray(image.read_bytes())
    at = data.index(b"\x0b\x01audit.log.1")           # its name's length and type; 6 bytes before them, its inode and its length
    before = data.rindex(b"\x09\x01audit.log", 0, at)
    size = int.from_bytes(data[before - 2:before], "little") + int.from_bytes(data[at - 2:at], "little")
    data[before - 2:before] = size.to_bytes(2, "little")
    image.write_bytes(data)
    cli.main(["linuxaudit", str(image), *path])
    said = capsys.readouterr().err
    assert "1 deleted audit log file(s), not read: /var/log/audit/audit.log.1. " in said and "not found" not in said
    assert "no deleted audit log is named" not in said


def test_over_the_api(env, image, server, tmp_path):  # noqa: F811
    assert "linuxaudit" in server.json("GET", "/api/info")["features"]
    server.json("POST", "/api/disks", {"name": "c", "url": str(image)}, expect=201)
    label = server.json("GET", "/api/disks/c")["volumes"][0]["label"]
    cli.main(["index", "c", "-v", label])

    def asked(**body):
        job = server.json("POST", vol_url("c", label, "analysis/linuxaudit"), body, expect=202)["job"]
        done = server.wait_job(job["id"])
        assert done["status"] == "done", done
        return server.json("GET", f"/api/jobs/{job['id']}/result?limit=500")["rows"]
    assert [r["serial"] for r in asked()] == [4821, 5, 6, 7, 8, 9, 13, 10] and len(asked(all=True)) == 9
    assert [r["serial"] for r in asked(kind="command", grep="shadow")] == [7, 8] and [r["serial"] for r in asked(kind=["login", "denied"])] == [6, 13]
    assert asked(grep="in no row") == [] and [r["serial"] for r in asked(grep="shadow", kind=["login", "command"])] == [7, 8]        # every row came
    assert [r["serial"] for r in asked(after="2026-09-21T14:14:45Z", before="2026-09-21T14:14:56Z")] == [7, 8, 9, 10]
    assert [r["type"] for r in asked(records=True, grep="EXECVE")] and len(asked(path="/var/log/audit/audit.log.2.gz")) == 3
    for wrong in ({"kind": ["files"]}, {"all": "yes"}, {"records": 1}, {"grep": "("}, {"grep": "a" * 5000}, {"after": "yesterday-ish"}, {"path": 5}):
        server.json("POST", vol_url("c", label, "analysis/linuxaudit"), wrong, expect=400)
