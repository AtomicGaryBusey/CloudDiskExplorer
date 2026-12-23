"""A Linux root's system summary (cdexp/linuxsys.py; `cdexp system`). The MCP server's round r1212, the OSDFCon
web server: "cdexp_system returns nothing for Linux. The OS release and kernel had to be read by hand". Files
written here, as the web server (Ubuntu 14.04, kernel 3.13.0-24) has them."""

import gzip

from cdexp import cli, files, linuxsys, winsys
from cdexp.index import Index

SEC = 1_000_000_000
MKFS = 1_459_699_200 * SEC           # 2016-04-03T16:00:00Z
INSTALLER = 1_459_700_000 * SEC      # 2016-04-03T16:13:20Z
LATER = 1_462_376_699 * SEC          # 2016-05-04T15:44:59Z
CONTENTS = {
    "/etc/os-release": b'NAME="Ubuntu"\nVERSION="14.04.4 LTS, Trusty Tahr"\nID=ubuntu\nID_LIKE=debian\n'
                       b'PRETTY_NAME="Ubuntu 14.04.4 LTS"\nVERSION_ID="14.04"\nNOT A KEY = x\n',
    "/etc/lsb-release": b"DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=14.04\nDISTRIB_CODENAME=trusty\n"
                        b'DISTRIB_DESCRIPTION="Ubuntu 14.04.4 LTS"\n',
    "/etc/debian_version": b"jessie/sid\n",
    "/etc/hostname": b"VCSA\n",
    "/etc/timezone": b"Europe/Brussels\n",
    "/boot/vmlinuz-3.13.0-24-generic": b"\0",
    "/boot/vmlinuz-3.13.0-85-generic": b"\0",
    "/boot/config-3.13.0-24-generic": b"\0",
    "/var/log/kern.log": b"May  4 17:40:01 VCSA kernel: [    0.000000] Linux version 3.13.0-85-generic (buildd@lgw01-"
                         b"19) (gcc version 4.8.2) #129-Ubuntu SMP\nMay  4 17:40:01 VCSA kernel: [    0.000000] "
                         b"Command line: BOOT_IMAGE=/vmlinuz\n",
    "/var/log/kern.log.2.gz": gzip.compress(b"Apr  3 18:20:00 VCSA kernel: [    0.000000] Linux version "
                                            b"3.13.0-24-generic (buildd@x) #46-Ubuntu SMP\n"),
    "/var/log/dmesg": b"[    0.000000] Linux version 3.13.0-85-generic (buildd@lgw01-19) #129-Ubuntu SMP\n",
    "/var/log/auth.log": b"May  4 17:40:01 VCSA kernel: [    0.000000] Linux version 9.9.9 (not a kernel log)\n",
    "/etc/machine-id": b"0123456789abcdef0123456789abcdef\n",
    "/lib/modules/README": b"a file, not a kernel's folder\n",
}
DIRS_WITH_TIMES = {"/lost+found": MKFS, "/var/log/installer": INSTALLER}


def _volume(tmp_path, monkeypatch, contents=CONTENTS):
    tmp_path.mkdir(parents=True, exist_ok=True)
    dirs = {"/", *DIRS_WITH_TIMES, "/lib/modules/3.13.0-85-generic"}
    for path in list(contents) + list(dirs):
        parts = path.split("/")
        for n in range(2, len(parts)):
            dirs.add("/".join(parts[:n]))
    rows = []
    for d in sorted(dirs):
        when = DIRS_WITH_TIMES.get(d, LATER)
        rows.append((d, None if d == "/" else d.rsplit("/", 1)[0] or "/", d.rsplit("/", 1)[-1], "dir", 0,
                     len(rows) + 2, 0, when, when, when, when, None, None, None))
    for path, data in contents.items():
        rows.append((path, path.rsplit("/", 1)[0], path.rsplit("/", 1)[-1], "file", len(data), len(rows) + 2, 0,
                     LATER, LATER, LATER, LATER, None, None, None))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    ix.db.row_factory = __import__("sqlite3").Row
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    return ix


def test_a_linux_roots_system_summary(tmp_path, monkeypatch):
    ix = _volume(tmp_path, monkeypatch)
    (found,) = [f for f in winsys.find_system(None, None, ix) if f.get("system") == "linux"]
    assert (found["name"], found["id"], found["version_id"], found["codename"]) == (
        "Ubuntu 14.04.4 LTS", "ubuntu", "14.04", "trusty")
    assert found["debian_version"] == "jessie/sid" and found["hostname"] == "VCSA"
    assert found["zone"] == "Europe/Brussels" and found["artifact"] == "/etc/os-release"
    kernels = {k["kernel"]: k["found"] for k in found["kernels"]}
    assert kernels == {"3.13.0-24-generic": ["/boot/vmlinuz-3.13.0-24-generic"],
                       "3.13.0-85-generic": ["/boot/vmlinuz-3.13.0-85-generic", "/lib/modules/3.13.0-85-generic"]}
    # each boot's "Linux version" line, from kern.log, its rotated .gz copy and dmesg; auth.log is not a kernel log
    boots = [(b["logged"], b["kernel"], b["log"]) for b in found["boots"]]
    assert boots == [(None, "3.13.0-85-generic", "/var/log/dmesg"),
                     ("May  4 17:40:01", "3.13.0-85-generic", "/var/log/kern.log"),
                     ("Apr  3 18:20:00", "3.13.0-24-generic", "/var/log/kern.log.2.gz")]
    assert found["boots_count"] == 3
    clues = {c["path"]: c for c in found["install_clues"]}
    assert clues["/lost+found"]["created"] == MKFS and clues["/var/log/installer"]["created"] == INSTALLER
    assert "/etc/machine-id" in clues and "/root/anaconda-ks.cfg" not in clues
    text = "\n".join(cli.system_lines(found))
    assert "distribution:    Ubuntu 14.04.4 LTS (id ubuntu, version 14.04, trusty)" in text
    assert "kernel:          3.13.0-85-generic  (/boot/vmlinuz-3.13.0-85-generic, /lib/modules/3.13.0-85-generic)" in text
    assert "boot:            Apr  3 18:20:00 2016  kernel 3.13.0-24-generic  (/var/log/kern.log.2.gz)" in text
    assert "install clue:    /lost+found  created 2016-04-03T16:00:00" in text


def test_not_a_linux_root_and_a_journald_only_one(tmp_path, monkeypatch):
    assert linuxsys.find_system(None, None, _volume(tmp_path / "a", monkeypatch, {"/etc/hosts": b"x\n"})) == []
    ix = _volume(tmp_path / "b", monkeypatch, {"/usr/lib/os-release": b"ID=fedora\nVERSION_ID=40\n",
                                               "/var/log/journal/x/system.journal": b"\0"})
    (found,) = linuxsys.find_system(None, None, ix)
    assert found["id"] == "fedora" and found["boots"] == [] and found["name"] is None
    assert any("a journald system keeps them in /var/log/journal: `cdexp systemd-journal` lists it" in n for n in found["notes"])


def test_hostile_lines_are_bounded():
    assert linuxsys.boots("May  4 17:40:01 h kernel: [    0.000000] Linux version " + "x" * 10_000, "l") == ([], 0)
    assert linuxsys.boots("[ " + " " * 50_000 + "0.000000] Linux version 1", "l") == ([], 0)
    # boots past the room counted, not kept (the commit security review of 5b293432)
    kept, count = linuxsys.boots("[    0.000000] Linux version 1\n" * 10, "l", 3)
    assert len(kept) == 3 and count == 10


def test_kernel_logs_are_capped_in_number_bytes_and_unpacked_size(tmp_path, monkeypatch):
    """The commit security review of 5b293432: every kern.log.N.gz was read, each to 64 MiB, and every boot kept."""
    monkeypatch.setattr(linuxsys, "MAX_LOG_FILES", 2)
    monkeypatch.setattr(linuxsys, "MAX_LOG", 1000)
    contents = {"/etc/os-release": b"ID=ubuntu\n",
                "/var/log/kern.log": b"[    0.000000] Linux version 1\n",
                "/var/log/kern.log.1": b"[    0.000000] Linux version 2\n",
                "/var/log/kern.log.2.gz": gzip.compress(b"[    0.000000] Linux version 3\n"),
                "/var/log/kern.log.3.gz": gzip.compress(b"\n" * 5000)}       # small, unpacks past the cap
    (found,) = linuxsys.find_system(None, None, _volume(tmp_path, monkeypatch, contents))
    assert [b["kernel"] for b in found["boots"]] == ["1", "2"]
    (said,) = [n for n in found["notes"] if "kernel log(s) not read" in n]
    assert said.startswith("2 kernel log(s) not read") and "/var/log/kern.log.2.gz" in said
    monkeypatch.setattr(linuxsys, "MAX_LOG_FILES", 64)
    (found,) = linuxsys.find_system(None, None, _volume(tmp_path / "b", monkeypatch, contents))
    assert any("kern.log.3.gz: more than 1000 bytes uncompressed; not read" in n for n in found["notes"])
    # the total counts the unpacked bytes: a .gz of 31 bytes unpacked, 3 x 31 past a total of 70
    monkeypatch.setattr(linuxsys, "MAX_LOG_TOTAL", 70)
    small = {k: v for k, v in contents.items() if not k.endswith(".3.gz")}
    (found,) = linuxsys.find_system(None, None, _volume(tmp_path / "c", monkeypatch, small))
    assert [b["kernel"] for b in found["boots"]] == ["1", "2"]
    assert linuxsys.key_values("A" * 100 + "=1\nB=" + "\"" * 3) == {"B": "\""}
    # bytes, not characters: 4-byte characters fill the total four times as fast (the commit security review of
    # bc22161e)
    wide = {"/etc/os-release": b"ID=ubuntu\n",
            "/var/log/kern.log": ("[    0.000000] Linux version 1 " + "\U0001F600" * 20 + "\n").encode(),
            "/var/log/kern.log.1": b"[    0.000000] Linux version 2\n"}
    monkeypatch.setattr(linuxsys, "MAX_LOG_TOTAL", len(wide["/var/log/kern.log"]))
    (found,) = linuxsys.find_system(None, None, _volume(tmp_path / "d", monkeypatch, wide))
    assert [b["kernel"] for b in found["boots"]] == ["1"]


def test_release_files_that_are_links_are_followed_on_the_volume(tmp_path, monkeypatch):
    """The engineering review's D-429 (2026-12-15): _text read files only, so Fedora's /etc/redhat-release, a link to
    fedora-release, gave no release line; and /etc/os-release as a link was taken to mean /usr/lib/os-release whatever
    it named. Links are followed within the volume, relative ones from their own folder."""
    ix = _volume(tmp_path, monkeypatch, {"/etc/fedora-release": b"Fedora release 40 (Forty)\n",
                                         "/usr/lib/os-release.d/fedora": b'NAME="Fedora Linux"\nID=fedora\n'})
    link = ("symlink", 0)
    ix._insert([("/etc/redhat-release", "/etc", "redhat-release", *link, 900, 0, LATER, LATER, LATER, LATER, None, None,
                 "fedora-release"),
                ("/etc/os-release", "/etc", "os-release", *link, 901, 0, LATER, LATER, LATER, LATER, None, None,
                 "../usr/lib/os-release.d/fedora")])
    (found,) = linuxsys.find_system(None, None, ix)
    assert found["redhat_release"] == "Fedora release 40 (Forty)"
    assert found["id"] == "fedora" and found["artifact"] == "/usr/lib/os-release.d/fedora"


def test_boots_carry_a_year_and_one_in_two_logs_is_one_row(tmp_path, monkeypatch):
    """The MCP server's round r1217 (Linux r2, r3): `system`'s boots had no year, and a boot rsyslog wrote to kern.log
    and to syslog alike was listed twice. Every log here was last written 2016-05-04: May 4 is 2016, Dec 30 (after
    May 4) is 2015; syslog's copy of kern.log's boot is kern.log's row, with syslog in also_in."""
    boot = b"May  4 17:40:01 VCSA kernel: [    0.000000] Linux version 3.13.0-85-generic (b) #129-Ubuntu SMP\n"
    contents = {**CONTENTS, "/var/log/syslog": boot.replace(b"May  4", b"Dec 30") + boot,
                "/var/log/messages": b"2016-05-04T17:40:01+02:00 VCSA kernel: [    0.000000] Linux version 4.0\n"}
    ix = _volume(tmp_path, monkeypatch, contents)
    (found,) = [f for f in winsys.find_system(None, None, ix) if f.get("system") == "linux"]
    rows = {(b["logged"], b["kernel"]): b for b in found["boots"]}
    may = rows[("May  4 17:40:01", "3.13.0-85-generic")]
    assert may["year"] == 2016 and may["log"] == "/var/log/kern.log" and may["also_in"] == ["/var/log/syslog"]
    assert rows[("Dec 30 17:40:01", "3.13.0-85-generic")]["year"] == 2015
    assert rows[("Apr  3 18:20:00", "3.13.0-24-generic")]["year"] == 2016
    iso = rows[("2016-05-04T17:40:01+02:00", "4.0")]
    assert iso["year"] == 2016 and iso["year_from"] == "in the line"
    assert rows[(None, "3.13.0-85-generic")]["year"] is None          # dmesg's: no time at all
    assert len(found["boots"]) == found["boots_count"] == 5
    # the CLI: the year after syslog's time, and the other log beside the first
    text = "\n".join(cli.linux_system_lines(found))
    assert "May  4 17:40:01 2016  kernel 3.13.0-85-generic  (/var/log/kern.log, /var/log/syslog)" in text
    assert "2016-05-04T17:40:01+02:00  kernel 4.0" in text


def test_wtmps_boots_are_listed_with_the_logs(tmp_path, monkeypatch):
    """The MCP server's round r1217 (Linux r3): the OSDFCon web server's 2019 boot is in wtmp, not in any kernel log
    left, and `system` missed it. wtmp's BOOT_TIME records are boots, UTC with their year, the kernel from the host
    field; one in wtmp and in wtmp.1 is one row."""
    from test_linux import _utmp

    boot = _utmp(2, "reboot", "~", "4.15.0-20-generic", sec=1_570_268_515)      # 2019-10-05T09:41:55Z
    login = _utmp(7, "alice", "pts/0", "203.0.113.9", sec=1_570_268_600)
    ix = _volume(tmp_path, monkeypatch, {**CONTENTS, "/var/log/wtmp": boot + login, "/var/log/wtmp.1": boot})
    (found,) = [f for f in winsys.find_system(None, None, ix) if f.get("system") == "linux"]
    wtmp = [b for b in found["boots"] if b["log"].startswith("/var/log/wtmp")]
    assert wtmp == [{"logged": "2019-10-05T09:41:55Z", "host": None, "kernel": "4.15.0-20-generic",
                     "log": "/var/log/wtmp", "year": 2019, "year_from": "in the record (wtmp's times are UTC)",
                     "also_in": ["/var/log/wtmp.1"]}]
    assert found["boots_count"] == 4 and any("from wtmp's boot records" in n for n in found["notes"])


def test_a_log_whose_modified_time_is_out_of_range_gives_no_year_and_no_failure():
    """Our commit security review of ab8ce8bf: a crafted inode's modified time far out of datetime's range (or before
    1970, which Windows' gmtime refuses) raised and lost the whole system summary; now the year is not known."""
    assert linuxsys.boot_year("May  4 17:40:01", 2 ** 63 - 1)[0] == 2261   # 2262-04-11: May 4 is the year before
    assert linuxsys.boot_year("May  4 17:40:01", 10 ** 30) == (None, None)          # past year 9999
    assert linuxsys.boot_year("May  4 17:40:01", -10 ** 30) == (None, None)
    assert linuxsys.boot_year("May  4 17:40:01", -SEC)[0] == 1969
    assert linuxsys.boot_year("May  4 17:40:01", 0)[0] == 1969       # 0 is a time (1970-01-01), not "none"


def test_wtmp_boots_keep_the_kernel_logs_limits(tmp_path, monkeypatch):
    """Our commit security review of 8923f8fd: wtmp* files had no limit in number or bytes in all, and a file repeating
    one boot record added its path to also_in once a record. Each path is there once; past MAX_LOG_FILES, a note."""
    from test_linux import _utmp

    boot = _utmp(2, "reboot", "~", "4.15", sec=1_570_268_515)
    extra = {f"/var/log/wtmp.{n}": boot * 3 for n in range(1, 4)}
    monkeypatch.setattr(linuxsys, "MAX_LOG_FILES", 3)
    ix = _volume(tmp_path, monkeypatch, {**CONTENTS, "/var/log/wtmp": boot * 5, **extra})
    (found,) = [f for f in winsys.find_system(None, None, ix) if f.get("system") == "linux"]
    (wtmp,) = [b for b in found["boots"] if b["log"].startswith("/var/log/wtmp")]
    assert wtmp["log"] == "/var/log/wtmp" and wtmp["also_in"] == ["/var/log/wtmp.1", "/var/log/wtmp.2"]
    assert any(n.startswith("1 wtmp file(s) not read") and "/var/log/wtmp.3" in n for n in found["notes"])
