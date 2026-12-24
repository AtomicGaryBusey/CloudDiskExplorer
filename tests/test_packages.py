"""Linux packages (cdexp/packages.py; `cdexp packages`). Files written here; the real check was the OSDFCon 2019
webserver: eggdrop (an IRC bot) installed 2016-05-04 15:44:58 UTC by "apt-get install eggdrop", 2,066 rows from
dpkg's status, dpkg.log and apt's history, local times in Europe/Brussels."""

import gzip
import sqlite3
import struct
import types

import pytest

from cdexp import files, ops, packages
from cdexp.index import Index

STATUS = b"""Package: eggdrop
Status: install ok installed
Architecture: i386
Version: 1.6.19-1.2ubuntu7
Description: Advanced Internet Relay Chat bot
 continued line: Package: not-a-package

Package: oldtool
Status: deinstall ok config-files
Architecture: i386
Version: 1.0
"""
DPKG_LOG = b"""2016-05-04 17:44:59 startup archives unpack
2016-05-04 17:44:59 install eggdrop:i386 <none> 1.6.19-1.2ubuntu7
2016-05-04 17:45:00 status installed eggdrop:i386 1.6.19-1.2ubuntu7
2016-04-20 10:00:00 upgrade bash:i386 4.3-7ubuntu1 4.3-7ubuntu1.5
2016-04-21 11:00:00 remove oldtool:i386 1.0 <none>
"""
HISTORY = b"""
Start-Date: 2016-05-04  17:44:58
Commandline: apt-get install eggdrop
Requested-By: alice (1000)
Install: eggdrop:i386 (1.6.19-1.2ubuntu7), eggdrop-data:i386 (1.6.19-1.2ubuntu7, automatic)
End-Date: 2016-05-04  17:45:01

Start-Date: 2016-04-03  18:06:12
Commandline: apt-get -o APT::Status-Fd=4 -o APT::Keep-Fds::=5 -q -y --no-remove install linux-generic
Install: linux-generic:i386 (3.13.0.24.28)
End-Date: 2016-04-03  18:06:40

Start-Date: 2016-04-20  10:00:00
Commandline: apt-get upgrade
Upgrade: bash:i386 (4.3-7ubuntu1, 4.3-7ubuntu1.5)
End-Date: 2016-04-20  10:00:30
Start-Date: 2016-03-01  09:00:00
Commandline: apt-get -o APT::Status-Fd=4 -q -y install oldtool
Install: oldtool:i386 (1.0)
End-Date: 2016-03-01  09:00:10
"""
ZONE = b"Europe/Brussels\n"


def _rpm_header(fields: dict) -> bytes:
    """An rpm header blob: (tag, type, value) entries, strings (6) and int32 (4)."""
    index, store = b"", b""
    for tag, (kind, value) in fields.items():
        if kind == 4:
            store += bytes(-len(store) % 4)
            index += struct.pack(">IIII", tag, kind, len(store), 1)
            store += struct.pack(">I", value)
        else:
            index += struct.pack(">IIII", tag, kind, len(store), 1)
            store += value.encode() + b"\0"
    return struct.pack(">II", len(fields), len(store)) + index + store


def _session(tmp_path, monkeypatch, contents):
    rows, dirs = [("/", None, "", "dir", 0, 1, 0)], set()
    for path in contents:
        parts = path.strip("/").split("/")
        for i in range(1, len(parts)):
            dirs.add("/" + "/".join(parts[:i]))
    for d in sorted(dirs):
        rows.append((d, d.rsplit("/", 1)[0] or "/", d.rsplit("/", 1)[1], "dir", 0, len(rows) + 2, 0))
    for path, data in contents.items():
        rows.append((path, path.rsplit("/", 1)[0], path.rsplit("/", 1)[1], "file", len(data), len(rows) + 2, 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    return types.SimpleNamespace(index=ix, case_insensitive=False, disk=None,
                                 volume=types.SimpleNamespace(fs_type="ext", label="0"))


def test_debian_status_log_and_history(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {
        "/var/lib/dpkg/status": STATUS, "/var/log/dpkg.log": DPKG_LOG, "/var/log/dpkg.log.2.gz": gzip.compress(
            b"2016-04-01 09:00:00 install curl:i386 <none> 7.35.0\n"),
        "/var/log/apt/history.log": HISTORY, "/etc/timezone": ZONE})
    result = ops.run_packages(session, types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)
    status = [r for r in rows if r["source"] == "/var/lib/dpkg/status"]
    assert [(r["package"], r["action"]) for r in status] == [("eggdrop", "installed now"),
                                                             ("oldtool", "listed (deinstall ok config-files)")]
    log = [r for r in rows if r["source"] == "/var/log/dpkg.log"]
    assert [(r["action"], r["package"], r["old_version"], r["version"]) for r in log] == [
        ("install", "eggdrop", None, "1.6.19-1.2ubuntu7"), ("upgrade", "bash", "4.3-7ubuntu1", "4.3-7ubuntu1.5"),
        ("remove", "oldtool", "1.0", None)]
    assert log[0]["time"] == "2016-05-04T15:44:59Z" and log[0]["time_local"] == "2016-05-04T17:44:59"   # CEST
    assert any(r["source"].endswith(".gz") and r["package"] == "curl" for r in rows)
    apt = [r for r in rows if r["source"] == "/var/log/apt/history.log"]
    first, dependency, installer, upgrade, _ = apt
    assert (first["package"], first["commandline"], first["requested_by"], first["time"]) == (
        "eggdrop", "apt-get install eggdrop", "alice (1000)", "2016-05-04T15:44:58Z")
    assert dependency["note"] == ("installed as a dependency (automatic); by a command run outside the installer "
                                  "(apt's command line: typed by hand, or run by a script)")
    assert installer["note"] is None and "typed by hand" not in (upgrade["note"] or "")
    # as a field too, not only the note's words (the MCP server's list, 2026-12-19): empty where no command line
    assert (first["by_hand"], dependency["by_hand"], installer["by_hand"]) == (True, True, False)
    assert log[0]["by_hand"] is None
    # every row has every column: the rows of packages gone since had no by_hand, and the CSV ended with a KeyError
    assert {frozenset(r) for r in rows} == {frozenset(ops.PACKAGE_COLUMNS)} and any(
        r["action"].startswith("state now") for r in rows)
    assert len(list(result.renderers["csv"](rows, {}))) == len(rows) + 1
    # The cdexp MCP server's round 29: the installs typed by hand, listed with how long after the installer
    (said,) = [n for n in result.notes if "run outside the installer, by hand or by a script" in n]
    assert said.startswith("1 install command(s) run outside the installer") and "installer's last ran 2016-04-03T16:06:12Z" in said
    assert "2016-05-04T15:44:58Z `apt-get install eggdrop` (by alice (1000)), 31 days after the installer: eggdrop, " \
           "eggdrop-data" in said
    assert result.summary["installs_by_hand"] == 1
    assert (upgrade["action"], upgrade["old_version"], upgrade["version"]) == ("upgrade", "4.3-7ubuntu1",
                                                                               "4.3-7ubuntu1.5")
    assert any("Europe/Brussels" in n for n in result.notes)
    # The MCP server's round r1212: a package the logs show but dpkg's status does not list as installed has a
    # "state now" row, with the logs' last record of it
    now = {r["package"]: r for r in rows if r["source"] == "(dpkg's status and the logs)"}
    assert "eggdrop" not in now and set(now) == {"bash", "curl", "eggdrop-data", "linux-generic", "oldtool"}
    assert now["oldtool"]["action"] == "state now: removed, its configuration files kept"
    assert now["oldtool"]["time"] == "2016-04-21T09:00:00Z" and "remove (/var/log/dpkg.log)" in now["oldtool"]["note"]
    assert now["curl"]["action"] == "state now: not in dpkg's status (purged, or its record lost)"
    assert result.summary["not_installed_now"] == 5
    # whether each package is installed now, on every row, by the live status (the MCP server's round r1218)
    assert {r["package"]: r["installed_now"] for r in status} == {"eggdrop": True, "oldtool": False}
    assert log[0]["installed_now"] is True and log[2]["installed_now"] is False      # eggdrop; oldtool, removed
    assert all(r["installed_now"] is False for r in now.values())


def test_rpm_sqlite(tmp_path, monkeypatch):
    db = sqlite3.connect(tmp_path / "rpmdb.sqlite")
    db.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)")
    db.execute("INSERT INTO Packages (blob) VALUES (?)", (_rpm_header(
        {1000: (6, "openssh-server"), 1001: (6, "8.7p1"), 1002: (6, "34.el9"), 1022: (6, "x86_64"),
         1008: (4, 1_660_000_000)}),))
    db.commit()
    db.close()
    session = _session(tmp_path, monkeypatch, {"/var/lib/rpm/rpmdb.sqlite": (tmp_path / "rpmdb.sqlite").read_bytes()})
    (row,) = list(ops.run_packages(session, types.SimpleNamespace(), lambda m: None).rows)
    assert (row["package"], row["version"], row["arch"], row["time"]) == (
        "openssh-server", "8.7p1-34.el9", "x86_64", "2022-08-08T23:06:40Z")
    assert row["installed_now"] is True                      # an rpm database lists only installed packages


@pytest.mark.parametrize("blob", [b"", struct.pack(">II", 10**6, 0), struct.pack(">II", 1, 4) + bytes(16)])
def test_a_damaged_rpm_header(blob):
    with pytest.raises(ValueError):                 # too short, too many entries, data past its end
        packages.rpm_header(blob)


def test_the_api_and_cli_take_packages():
    from cdexp import cli
    from cdexp.gui import analysis, server

    assert analysis.Analyses._options("packages", {}) is not None and "packages" in server.FEATURES
    assert cli.build_parser().parse_args(["packages", "d"]).func is cli.cmd_packages


def test_hostile_lines_do_not_backtrack(monkeypatch):
    """The commit security review of 1269539: package patterns whose tokens overlapped backtracked on long lines."""
    import time

    # the packages of a list are matched one anchored piece at a time, never searched for in the whole value: asked
    # first of a short one, which fails at once where the long ones below would run for minutes
    seen: list = []
    piece = packages.APT_PACKAGE

    class Pieces:
        def fullmatch(self, text):
            seen.append(text)
            return piece.fullmatch(text)
    monkeypatch.setattr(packages, "APT_PACKAGE", Pieces())
    list(packages.apt_history("Start-Date: 2016-05-04  17:44:58\nInstall: a (1.0), b (2.0)\n", None, set()))
    assert len(seen) == 2, seen
    dpkg = "2016-05-04 17:44:59 install " + "a:" * 1500 + "x"
    # a clock stays for the patterns themselves: what a regular expression's backtracking costs is inside one call.
    # All of this takes well under 0.1 s
    start = time.perf_counter()
    assert list(packages.dpkg_log(dpkg, None, set())) == []
    for value in ("a:" * 30_000, "a" * 60_000, "(x " * 20_000, "a (1.0), " * 6_000):    # the second review's shapes
        list(packages.apt_history(f"Start-Date: 2016-05-04  17:44:58\nInstall: {value}\n", None, set()))
    assert time.perf_counter() - start < 2
    found = list(packages.apt_history("Start-Date: 2016-05-04  17:44:58\nInstall: a:i386 (1.0), b (2.0, automatic)\n",
                                      None, set()))
    assert [(r["package"], r["arch"], r["version"], r["note"]) for r in found] == [
        ("a", "i386", "1.0", None), ("b", None, "2.0", "installed as a dependency (automatic)")]


def test_a_deleted_dpkg_status_is_not_what_is_installed_now(tmp_path, monkeypatch):
    """The engineering review's D-433 (2026-12-15): index.lookup gives a deleted dpkg status when there is no live one,
    and its packages were listed as "installed now". A live status is preferred; a deleted one alone is read as what
    it is ("installed when this deleted status was written", with a note), and not used to say a package's state now."""
    status = b"Package: nginx\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.24.0\n\n"
    session = _session(tmp_path, monkeypatch, {"/var/lib/dpkg/status": status})
    session.index.db.execute("UPDATE entries SET deleted = 1 WHERE path = '/var/lib/dpkg/status'")
    session.index.db.commit()
    result = ops.run_packages(session, types.SimpleNamespace(), lambda m: None)
    nginx = next(r for r in result.rows if r["package"] == "nginx")
    assert nginx["action"] == "installed when this deleted status was written", nginx
    assert "deleted dpkg status" in (nginx["note"] or "")


def test_a_listing_past_its_row_cap_still_gives_its_summary(tmp_path, monkeypatch):
    """D-433 too: past MAX_ROWS the rows generator returned, so the summary (files, rows, problems) was never filled
    in. It stops listing, says so, and fills the summary."""
    from cdexp import packages

    status = b"".join(b"Package: p%d\nStatus: install ok installed\nArchitecture: all\nVersion: 1\n\n" % n
                      for n in range(5))
    session = _session(tmp_path, monkeypatch, {"/var/lib/dpkg/status": status})
    monkeypatch.setattr(packages, "MAX_ROWS", 3)
    result = ops.run_packages(session, types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)
    assert len(rows) == 3 and result.summary.get("rows") == 4 and result.summary.get("files") == 1, result.summary
    assert any("more than 3 rows" in n for n in result.notes)


def test_an_apt_history_line_past_the_cap_is_said_not_skipped(monkeypatch):
    """The engineering review's D-433 (2026-12-15), a third part: apt_history skipped a line over MAX_APT_FIELD without
    a word, the packages it named missing from the listing. It is a row of its own now, saying so."""
    from cdexp import packages

    long_list = ", ".join(f"pkg{n}:amd64 (1.0)" for n in range(5000))
    monkeypatch.setattr(packages, "MAX_APT_FIELD", 64 << 10)
    text = f"Start-Date: 2026-01-02  03:04:05\nCommandline: apt install many\nInstall: {long_list}\n"
    assert len(long_list) > packages.MAX_APT_FIELD
    rows = list(packages.apt_history(text, None, set()))
    said = [r for r in rows if r["action"] == "not read"]
    assert len(said) == 1 and "Install:" in said[0]["note"] and "not listed" in said[0]["note"], rows[:2]
    assert said[0]["commandline"] == "apt install many"


def test_a_dpkg_stanza_is_read_as_dpkg_reads_it():
    """Each shape as dpkg-query 1.22.6 reads it (tests/test_linux_tools.py compares them): cdexp asked for ": ", split
    at every line end Python knows, and joined stanzas parted by CR LF, so packages were missing or had a forged
    Status."""
    hostile = "Package: a\nMaintainer: x{}Status: deinstall ok config-files\nStatus: install ok installed\nVersion: 1\n"
    for end in ("\f", "\v", "\x1c", "\x85", "\u2028", "\r"):
        assert list(packages.dpkg_status(hostile.format(end))) == [("a", None, "1", "install ok installed")], repr(end)
    text = ("package:lower\nSTATUS:install   ok installed\narchitecture:all\nversion:\t3 \nDescription: d\n \n more\n"
            "Homepage: h\n\n\n\nPackage: b\r\nStatus: hold ok installed\r\n\r\nPackage: c\nno colon\nVersion: 2")
    assert list(packages.dpkg_status(text)) == [("lower", "all", "3", "install ok installed"),
                                                ("b", None, None, "hold ok installed"), ("c", None, "2", None)]
    assert list(packages.dpkg_status("")) == list(packages.dpkg_status("\n\n: x\n\0\nPackage:\n")) == []


def test_a_package_with_triggers_to_run_is_installed(tmp_path, monkeypatch):
    """dpkg's triggers-pending and triggers-awaited packages are unpacked and configured (`dpkg -l`: it, iW). They
    were "listed", with installed_now false, and a "state now" row said they are not installed."""
    status = "".join(f"Package: {name}\nStatus: install ok {state}\nArchitecture: all\nVersion: 2\n\n" for name, state in (
        ("a", "installed"), ("nginx", "triggers-pending"), ("c", "triggers-awaited"), ("d", "half-configured")))
    session = _session(tmp_path, monkeypatch, {
        "/var/lib/dpkg/status": status.encode(), "/etc/timezone": b"UTC\n", "/var/log/dpkg.log": "".join(
            f"2026-01-02 03:04:05 install {n}:all <none> 2\n" for n in ("a", "nginx", "c", "d")).encode()})
    result = ops.run_packages(session, types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)
    assert [(r["package"], r["action"], r["installed_now"]) for r in rows if r["status"]] == [
        ("a", "installed now", True), ("nginx", "installed now", True), ("c", "installed now", True),
        ("d", "listed (install ok half-configured)", False), ("d", "state now: install ok half-configured", False)]
    assert result.summary["not_installed_now"] == 1
    assert any("left part-installed" in n for n in result.notes)
    # the web server's package too, for `webapps`
    from cdexp import webapps
    found, _notes = webapps.find(session.volume, None, session.index)
    assert [(r["application"], r["version"]) for r in found] == [("nginx", "2")]


def test_each_architecture_of_a_package_has_its_own_state(tmp_path, monkeypatch):
    """Multi-Arch packages have one stanza per architecture: the last one's Status was taken for all of them, so with
    libc6:i386 removed, libc6:amd64 read as not installed now (or the removed one as installed)."""
    def stanza(name, arch, status):
        return f"Package: {name}\nStatus: {status}\nArchitecture: {arch}\nVersion: 2\n\n"

    status = (stanza("libc6", "amd64", "install ok installed") + stanza("libc6", "i386", "deinstall ok config-files")
              + stanza("nginx", "amd64", "install ok installed") + stanza("nginx", "i386", "deinstall ok config-files")
              + stanza("data", "all", "install ok installed"))
    log = "".join(f"2026-01-02 03:04:{n:02} {line}\n" for n, line in enumerate((
        "install libc6:amd64 <none> 2", "install libc6:i386 <none> 2", "install data:all <none> 2",
        "install gone:all <none> 2", "install zlib:amd64 <none> 2", "install zlib:i386 <none> 2",
        "remove zlib:i386 2 <none>", "install libc6 <none> 1")))
    apt = "Start-Date: 2026-01-02  03:04:01\nInstall: data:amd64 (2), gone:amd64 (2)\n"
    session = _session(tmp_path, monkeypatch, {
        "/var/lib/dpkg/status": status.encode(), "/etc/timezone": b"UTC\n", "/var/log/dpkg.log": log.encode(),
        "/var/log/apt/history.log": apt.encode()})
    rows = list(ops.run_packages(session, types.SimpleNamespace(), lambda m: None).rows)
    now = {(r["package"], r["arch"], r["installed_now"]) for r in rows if r["source"].startswith("/var/log")}
    assert now == {("libc6", "amd64", True), ("libc6", "i386", False), ("libc6", None, True), ("data", "all", True),
                   ("data", "amd64", True), ("gone", "all", False), ("gone", "amd64", False), ("zlib", "amd64", False),
                   ("zlib", "i386", False)}
    state = [(r["package"], r["arch"], r["note"].split(" (")[0]) for r in rows if r["action"].startswith("state now")]
    assert state == [("gone", "all", "the logs' last record of it: install"),
                     ("libc6", "i386", "the logs' last record of it: install"),
                     ("zlib", "amd64", "the logs' last record of it: install"),
                     ("zlib", "i386", "the logs' last record of it: remove")]
    from cdexp import webapps
    found, _notes = webapps.find(session.volume, None, session.index)
    assert [r["application"] for r in found] == ["nginx"]


def _stanza(name, status="install ok installed", arch="amd64", version="1", more=""):
    return f"Package: {name}\nStatus: {status}\nArchitecture: {arch}\nVersion: {version}\n{more}\n"


def test_what_an_interrupted_dpkg_left_in_its_journal(tmp_path, monkeypatch):
    """/var/lib/dpkg/updates holds each change until dpkg merges them into status: status alone gave the state before
    the interrupted run. dpkg-query 1.22.6 reads these files as asserted here."""
    same = "Multi-Arch: same\n"
    session = _session(tmp_path, monkeypatch, {
        "/var/lib/dpkg/status": (_stanza("nginx") + _stanza("m", more=same) + _stanza("cross")
                                 + _stanza("still")).encode(),
        "/var/lib/dpkg/updates/0000": _stanza("nginx", "install ok half-installed", version="2").encode(),
        "/var/lib/dpkg/updates/0001": _stanza("nginx", "deinstall ok config-files", version="2").encode(),
        "/var/lib/dpkg/updates/0002": _stanza("m", arch="i386", more=same).encode(),
        "/var/lib/dpkg/updates/0003": _stanza("cross", arch="i386", version="3").encode(),
        "/var/lib/dpkg/updates/0004": _stanza("apache2").encode(),
        "/var/lib/dpkg/updates/tmp.i": _stanza("unfinished").encode()})
    result = ops.run_packages(session, types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)
    assert [(r["package"], r["arch"], r["version"], r["status"], r["source"].rpartition("/")[2]) for r in rows] == [
        ("nginx", "amd64", "2", "deinstall ok config-files", "0001"), ("m", "amd64", "1", "install ok installed", "status"),
        ("m", "i386", "1", "install ok installed", "0002"), ("cross", "i386", "3", "install ok installed", "0003"),
        ("still", "amd64", "1", "install ok installed", "status"),
        ("apache2", "amd64", "1", "install ok installed", "0004")]
    assert rows[0]["installed_now"] is False and rows[0]["note"].endswith(
        "which says install ok installed, version 1"), rows[0]["note"]
    assert rows[-1]["note"].endswith("which says nothing of it") and rows[1]["note"] is None
    assert any("5 change(s) an interrupted dpkg left" in n for n in result.notes)
    from cdexp import webapps
    found, _notes = webapps.find(session.volume, None, session.index)
    assert [r["application"] for r in found] == ["apache2"]


def test_hostile_journal_files(tmp_path, monkeypatch):
    monkeypatch.setattr(packages, "MAX_UPDATE", 100)
    monkeypatch.setattr(packages, "MAX_UPDATES", 3)
    contents = {"/var/lib/dpkg/status": _stanza("a").encode(), "/var/lib/dpkg/updates/0000": b"\xff\0" * 20,
                "/var/lib/dpkg/updates/0001": b"P" * 101, "/var/lib/dpkg/updates/0002": b"Package: b\nStatus",
                "/var/lib/dpkg/updates/0003": _stanza("c").encode()}
    result = ops.run_packages(_session(tmp_path, monkeypatch, contents), types.SimpleNamespace(), lambda m: None)
    assert [(r["package"], r["action"]) for r in result.rows] == [("a", "installed now"), ("b", "listed (None)")]
    assert any("0001: not read: 101 bytes" in n for n in result.notes)
    assert any("4 files; the first 3 read" in n for n in result.notes)


def test_the_journal_files_are_bounded_together(tmp_path, monkeypatch):
    size = len(_stanza("b"))
    monkeypatch.setattr(packages, "MAX_UPDATES_BYTES", 2 * size)
    contents = {"/var/lib/dpkg/status": _stanza("a").encode(),
                **{f"/var/lib/dpkg/updates/000{n}": _stanza(p).encode() for n, p in enumerate("bcd")}}
    result = ops.run_packages(_session(tmp_path, monkeypatch, contents), types.SimpleNamespace(), lambda m: None)
    assert [r["package"] for r in result.rows] == ["a", "b", "c"]
    assert any(f"more than {2 * size} bytes in all: /var/lib/dpkg/updates/0002 and later" in n for n in result.notes)


def test_dpkgs_log_its_disappearances_and_what_is_not_read(tmp_path, monkeypatch):
    """The lines dpkg 1.22.6 wrote as a package took over all of another's files. "disappear" is how that other one
    left the system: it was not listed. A line cut short or damaged was skipped without a word."""
    log = (b"2026-12-23 12:44:51 startup archives install\n2026-12-23 12:44:51 install eater:all <none> 5\n"
           b"2026-12-23 12:44:52 disappear a:all 1 <none>\n2026-12-23 12:44:52 status not-installed a:all <none>\n"
           b"2026-12-23 12:44:53 remove b:all\n2026-12-23 12:44:53 install c:all <none> " + b"9" * 5000 + b"\n"
           b"2026-12-23 12:4\n\n2026-12-23 12:44:54 install d:all <none> 1\x0c2026-12-23 12:44:55 install e:all <none> 1\n")
    session = _session(tmp_path, monkeypatch, {"/var/log/dpkg.log": log, "/etc/timezone": b"UTC\n"})
    result = ops.run_packages(session, types.SimpleNamespace(), lambda m: None)
    rows = [(r["action"], r["package"], r["old_version"], r["version"], r["time"]) for r in result.rows]
    assert rows == [("install", "eater", None, "5", "2026-12-23T12:44:51Z"),
                    ("disappear", "a", "1", None, "2026-12-23T12:44:52Z")]
    assert "/var/log/dpkg.log: 4 line(s) not in dpkg's form, not read (the first is line 5)" in result.notes
    assert result.summary["problems"] == 1


def test_apts_failed_cut_short_and_disappeared_runs():
    """An apt run that ended with an Error listed its packages as any other; a run a crash cut short, with no empty
    line after it, gave the next one its Requested-By; a name not in apt's form was skipped without a word."""
    text = ("\nStart-Date: 2026-01-02  03:04:05\nCommandline: apt install a\x0cInstall: forged:all (1)\n"
            "Requested-By: alice (1000)\nInstall: a:all (1), b:amd64 (2, automatic)\n"
            "Error: Sub-process /usr/bin/dpkg returned an error code (1)\nEnd-Date: 2026-01-02  03:04:06\n"
            "\nStart-Date: 2026-01-02  04:00:00\nRequested-By: bob (1001)\nInstall: c:all (1), d:al\n"
            "Start-Date: 2026-01-02  05:00:00\nDisappeared: e, f:all (3), g h\nUpgrade: i:all (1, 2)\n")
    rows = list(packages.apt_history(text, None, set(), told := []))
    failed = "apt ended this run with an error: Sub-process /usr/bin/dpkg returned an error code (1)"
    assert [(r["action"], r["package"], r["old_version"], r["version"], r["requested_by"], r["note"]) for r in rows] == [
        ("install", "a", None, "1", "alice (1000)", failed),
        ("install", "b", None, "2", "alice (1000)", "installed as a dependency (automatic); " + failed),
        ("install", "c", None, "1", "bob (1001)", None), ("disappeared", "e", None, None, None, None),
        ("disappeared", "f", None, "3", None, None), ("upgrade", "i", "1", "2", None, None)]
    assert told == ["2 package name(s) not in apt's form, not read"]
    assert rows[-1]["time_local"] == "2026-01-02T05:00:00"


def test_a_release_upgrades_long_list_is_read():
    """A real apt history had a line of 85,221 characters: over the 65,536 read, so none of its packages was listed."""
    names = ", ".join(f"package-{n}:amd64 (1.2.3-4ubuntu{n}, 1.2.4-1ubuntu{n})" for n in range(5000))
    rows = list(packages.apt_history(f"Start-Date: 2026-01-02  03:04:05\nUpgrade: {names}\n", None, set(), told := []))
    assert len(names) > 200_000 and len(rows) == 5000 and told == []
    assert (rows[-1]["package"], rows[-1]["version"]) == ("package-4999", "1.2.4-1ubuntu4999")
