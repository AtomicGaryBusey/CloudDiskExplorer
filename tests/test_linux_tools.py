"""cdexp's readers of Linux artifacts against the system's own tools, on files made here from a fixed seed: login
records (linuxlogs.py) against `utmpdump`, `last` and `lastlog`, and dpkg's database (packages.py) against
`dpkg-query`. Each part is skipped where its tool is missing. CDEXP_LINUX_TOOLS_SEEDS=N runs N seeds of each part (the
default is a few); a failure shows its `seed`.

The tools read only their own machine's record size, 384 bytes or 400 (64-bit ARM): each list of records is written in
both, cdexp reads both, and the tool the one it knows. Where the two rightly differ (_shown, and the comments below),
the comparison says why. No file of the machine itself is read."""

from __future__ import annotations

import datetime
import os
import platform
import random
import re
import shutil
import struct
import subprocess
import types

import pytest

from cdexp import files, linuxlogs, packages

SEEDS = int(os.environ.get("CDEXP_LINUX_TOOLS_SEEDS", "0"))
WIDE = platform.machine() in ("aarch64", "riscv64", "loongarch64")      # this machine's own record size
ENV = {"PATH": os.environ.get("PATH", ""), "TZ": "UTC", "LC_ALL": "C.UTF-8"}
# glibc before 2.40 reads an x86 record's time as signed, so its tools show one past 2038 as before 1970; cdexp counts
# on, to 2106: such times are compared only where the tools' own record keeps 64 bits
LAST_TIME = 2**32 - 1 if WIDE else 2**31 - 1
NARROW_RECORD = struct.Struct("<hxxi32s4s32s256shhiIi16s20x")
WIDE_RECORD = struct.Struct("<hxxi32s4s32s256shhqqq16s24x")


def _run(*command, status=0):
    done = subprocess.run(command, capture_output=True, env=ENV, timeout=60)
    assert done.returncode == status, (command, done.stderr[-500:])
    return done.stdout.decode("utf-8", "surrogateescape")


def _need(tool):
    if platform.system() != "Linux" or shutil.which(tool) is None:
        pytest.skip(f"no {tool} here")


# -- login records --------------------------------------------------------------------------------------------------

def _field(rng, size: int, plain=False) -> bytes:
    """A text field: usual, empty, full with no NUL, or (not plain) bytes that are not UTF-8 or not printable."""
    kind = rng.randrange(8)
    if kind == 0:
        return b""
    if kind == 1:
        return bytes(rng.choice(b"abcdefghijkXYZ019./-") for _ in range(size))
    if kind == 2 and not plain:
        return bytes(rng.randrange(1, 256) for _ in range(rng.randint(1, size)))
    return bytes(rng.choice(b"abcxyz0123456789") for _ in range(rng.randint(1, min(size, 12))))


def _records(rng, count: int, plain=False) -> list[tuple]:
    clock, made = 1_500_000_000, []
    for _ in range(count):
        # mostly onwards, at times a step back or far on
        clock = max(1, min(clock + rng.choice([rng.randrange(5000)] * 8 + [-10**6, 2 * 10**9, -2 * 10**9]), LAST_TIME))
        address = rng.choice([bytes(16), bytes([rng.randrange(1, 240)]) + rng.randbytes(3) + bytes(12),
                              b"\x20\x01\x0d\xb8" + rng.randbytes(12), bytes(10) + b"\xff\xff" + rng.randbytes(4)])
        made.append((rng.choice([7, 7, 7, 8, 8, 2, 1, 3, 4, 5, 6, 9]), rng.randrange(0, 1 << 22),
                     rng.choice([b"pts/0", b"pts/1", b"tty1", b"~", _field(rng, 32, plain)]), _field(rng, 4, plain),
                     _field(rng, 32, plain), _field(rng, 256, plain), rng.randrange(3), rng.randrange(3),
                     rng.randrange(1 << 20), clock, rng.randrange(1_000_000), address))
    return made


def _files(records, tail=b"") -> dict[bool, bytes]:
    return {wide: b"".join(shape.pack(*r) for r in records) + tail
            for wide, shape in ((False, NARROW_RECORD), (True, WIDE_RECORD))}


def _shown(text: str | None, size: int) -> str:
    """A field as utmpdump prints it: each byte that is not printable ASCII, and each square bracket, a "?"."""
    raw = (text or "").encode("utf-8", "surrogateescape")[:size]
    return re.sub(rb"[^\x20-\x5a\x5c\x5e-\x7e]", b"?", raw).decode().strip()


def _login_records_against_utmpdump(seed, tmp_path):
    rng = random.Random(seed)
    records = _records(rng, rng.choice([1, 2, 3, 24, 25, 60]))
    made = _files(records, rng.randbytes(rng.randrange(380)) if seed % 3 == 0 else b"")
    told = {False: [], True: []}
    read = {wide: list(linuxlogs.read_utmp(data, told[wide])) for wide, data in made.items()}
    if any("equally well" in t for t in told[False] + told[True]):
        # one record dated in 1970 with part of another after it makes sense in both sizes: cdexp says so
        assert len(records) == 1 and records[0][9] < 1_000_000
        return
    assert read[False] == read[True], "the two record sizes read differently"
    (tmp_path / "wtmp").write_bytes(made[WIDE][:len(records) * (400 if WIDE else 384)])    # a tail makes utmpdump stop
    line = re.compile(r"\[(\d+)\] \[(-?\d+)\] \[(.*?)\] \[(.*?)\] \[(.*?)\] \[(.*?)\] \[(\S+) *\] \[(\S+)\]")
    dumped = [line.fullmatch(text).groups() for text in _run("utmpdump", str(tmp_path / "wtmp")).splitlines()]
    assert len(dumped) == len(read[WIDE]) == len(records)
    for rec, raw, theirs in zip(read[WIDE], records, dumped):
        # the names cdexp gives hold \xNN for a byte that is not UTF-8 (so while no locale is named, as here: else they
        # are read in its character set, tests/test_unixtext.py), so the bytes written stand for them here; that cdexp's
        # text is those bytes' is asserted first
        texts = [raw[2], raw[3], raw[4], raw[5]]
        assert [rec.line, rec.id, rec.user, rec.host] == [t.decode("utf-8", "backslashreplace") or None for t in texts]
        row, ident, user, host = (t.decode("utf-8", "surrogateescape") for t in texts)
        at = datetime.datetime(1970, 1, 1) + datetime.timedelta(microseconds=rec.time_ns // 1000)
        ours = (str([k for k, v in linuxlogs.UT_TYPES.items() if v == rec.type][0]), f"{rec.pid:05}",
                _shown(ident, 4), _shown(user, 32), _shown(row, 32), _shown(host, 256), rec.address or "0.0.0.0",
                at.strftime("%Y-%m-%dT%H:%M:%S,%f+00:00"))
        assert ours[:6] + ours[7:] == tuple(t.strip() for t in theirs[:6] + theirs[7:])
        assert linuxlogs.ipaddress.ip_address(ours[6]) == linuxlogs.ipaddress.ip_address(theirs[6])
        assert (rec.session, rec.exit) == (raw[8], f"{raw[6]}/{raw[7]}" if raw[6] or raw[7] else None)


def _logins_against_last(seed, tmp_path):
    """Every login and boot `last` lists is a record cdexp has, with its user, line, address and time, and the other
    way round (`last` cuts a line at 12 characters without a word). `last` joins a login with its logout, which cdexp leaves to its reader, so when each ended is not
    compared. `last` also takes any record with a user and a line for a login, whatever type the file gives it
    (LOGIN_PROCESS here): cdexp gives the file's type."""
    rng = random.Random(seed)
    records = []
    for kind, pid, line, ident, user, *rest in _records(rng, 60, plain=True):
        if kind == 2:
            line, ident, user = b"~", b"~~", b"reboot"
        elif kind != 8:
            kind = rng.choice((7, 7, 6))
            line, user = line if line not in (b"", b"~") else b"pts/9", user or b"nobody"
        elif line == b"~":
            line = b"pts/9"
        records.append((kind, pid, line, ident, user, *rest))
    data = _files(records)[WIDE]
    (tmp_path / "wtmp").write_bytes(data)

    def address(text):          # `last` prints ::ffff:10.0.0.5 as 10.0.0.5
        ip = linuxlogs.ipaddress.ip_address(text)
        return str(getattr(ip, "ipv4_mapped", None) or ip)

    listed = []
    for text in _run("last", "-f", str(tmp_path / "wtmp"), "-w", "-i", "--time-format", "iso").splitlines():
        found = re.match(r"(\S+) +(system boot|\S+) +(\S+) +(\d{4}-\S+)", text)
        if found and " begins " not in text:
            listed.append((found[1], "~" if found[2] == "system boot" else found[2], address(found[3]), found[4]))
    ours = [(rec.user, rec.line[:12], address(rec.address or "0.0.0.0"),
             datetime.datetime.fromtimestamp(rec.time_ns // 10**9, datetime.timezone.utc).isoformat())
            for rec in linuxlogs.read_utmp(data, []) if rec.type in ("USER_PROCESS", "LOGIN_PROCESS", "BOOT_TIME")]
    assert sorted(listed) == sorted(ours)


def _last_logins_against_lastlog(seed, tmp_path):
    rng = random.Random(seed)
    who = {uid: (rng.randrange(1, 2**31), _field(rng, 32, True), _field(rng, 256, True))
           for uid in rng.sample(range(1100), 12)}
    made = {}
    for wide, shape in ((False, struct.Struct("<I32s256s")), (True, struct.Struct("<q32s256s"))):
        data = bytearray(shape.size * 1100)
        for uid, record in who.items():
            shape.pack_into(data, uid * shape.size, *record)
        made[wide] = bytes(data)
    read = {wide: [(r.uid, r.time_ns // 10**9, r.line, r.host) for r in linuxlogs.read_lastlog(data, [])]
            for wide, data in made.items()}
    assert read[False] == read[True] == [(uid, sec, line.decode() or None, host.decode() or None)
                                         for uid, (sec, line, host) in sorted(who.items())]
    # lastlog reads /var/log/lastlog only, or one under -R, which needs a user namespace where the user is not root
    (tmp_path / "etc").mkdir()
    (tmp_path / "var/log").mkdir(parents=True)
    (tmp_path / "etc/passwd").write_text("".join(f"u{uid}:x:{uid}:0::/:/bin/sh\n" for uid in range(1100)), encoding="utf-8")
    (tmp_path / "var/log/lastlog").write_bytes(made[WIDE])
    if subprocess.run(["unshare", "-r", "true"], capture_output=True).returncode:
        pytest.skip("no user namespaces here")
    shown = {}
    for text in _run("unshare", "-r", "lastlog", "-R", str(tmp_path)).splitlines()[1:]:
        if "**Never logged in**" not in text:
            # the host runs into the date where it fills its column
            when = datetime.datetime.strptime(text[-26:], "%b %d %H:%M:%S %z %Y")
            shown[int(text.split()[0][1:])] = int(when.timestamp()), text
    assert {uid: at for uid, (at, _) in shown.items()} == {uid: at for uid, at, _, _ in read[WIDE]}
    for uid, _at, line, host in read[WIDE]:
        assert (line or "")[:8] in shown[uid][1] and (host or "")[:16] in shown[uid][1]


# -- dpkg's database ------------------------------------------------------------------------------------------------

WANT = ("install", "hold", "deinstall", "purge")
STATE = ("installed", "installed", "installed", "config-files", "half-installed", "unpacked", "half-configured",
         "triggers-awaited", "triggers-pending")
VERSIONS = ("1", "1:2.3-4", "0~rc1", "2.0+dfsg-1ubuntu0.1", "9:1.2~beta3+git20260102-0.1~bpo12+1", "10.a.b-c")


def _stanza(rng, name: str, arch: str, same: bool) -> str:
    state = rng.choice(STATE)
    want = rng.choice(WANT)
    flag = "reinstreq" if state in ("half-installed", "unpacked") and rng.random() < 0.3 else "ok"
    fields = [("Package", name), ("Status", rng.choice((" ", "  ", "\t")).join((want, flag, state))),
              ("Architecture", arch), ("Version", rng.choice(VERSIONS)), ("Maintainer", rng.choice((
                  "A <a@example.com>", "B\x0cStatus: purge ok not-installed", "C\u2028Version: 7", "D\x85Package: x"))),
              ("Description", "short\n long: Package: y\n .\n \n Status: x")]
    if same:
        fields.append(("Multi-Arch", "same"))
    if state.startswith("triggers-awaited"):
        fields.append(("Triggers-Awaited", "other"))
    if state.startswith("triggers-pending"):
        fields.append(("Triggers-Pending", "ldconfig"))
    if state != "config-files" and rng.random() < 0.4:
        fields.append(("Conffiles", f"\n /etc/{name}.conf {'0' * 32}\n /etc/{name}.old {'1' * 32} obsolete"))
    first, rest = fields[:1], fields[1:]
    rng.shuffle(rest)
    return "".join(f"{rng.choice((key, key, key.lower(), key.upper()))}:{rng.choice((' ', ' ', '', '  '))}{value}\n"
                   for key, value in first + rest)


def _the_package_database_against_dpkg_query(seed, tmp_path, monkeypatch):
    rng = random.Random(seed)
    names = {f"p{n}{rng.choice(('', '-dev', '+x', '.1'))}": rng.random() < 0.4 for n in range(rng.randint(1, 25))}
    stanzas = [_stanza(rng, name, arch, same) for name, same in names.items() for arch in (
        rng.sample(("amd64", "arm64", "armhf", "i386"), rng.randint(1, 3)) if same else
        [rng.choice(("all", "amd64", "arm64"))])]
    rng.shuffle(stanzas)
    text = "".join(s + "\n" * rng.choice((1, 1, 1, 3)) for s in stanzas)
    # what an interrupted dpkg left: changes of packages in status, of another architecture too, and new ones
    updates = {}
    for number in range(rng.choice((0, 0, 1, 6))):
        name = rng.choice([*names, "new1", "new2"])
        updates[f"{number:04}"] = _stanza(rng, name, rng.choice(("amd64", "arm64")) if names.get(name) else
                                          rng.choice(("all", "amd64")), names.get(name, False))
    updates["tmp.i"] = "Package: unfinished\nStat"
    for folder in ("updates", "info", "triggers"):
        (tmp_path / folder).mkdir()
    (tmp_path / "status").write_text(text, encoding="utf-8", newline="")
    for name, update in updates.items():
        (tmp_path / "updates" / name).write_text(update, encoding="utf-8", newline="")
    out = _run("dpkg-query", f"--admindir={tmp_path}", "-W", "-f",
               "${Package}|${Architecture}|${Version}|${Status}|${db:Status-Abbrev}\\n")
    theirs = [line.split("|") for line in out.splitlines()]

    rows = [{"kind": "file", "name": name, "path": f"{packages.UPDATES}/{name}", "size": None} for name in updates]
    index = types.SimpleNamespace(children=lambda path, include_deleted: rows)
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([updates[row["name"]].encode()]))
    ours = list(packages.dpkg_database(text, packages.dpkg_updates(None, None, index, notes := [])))
    assert sorted(row[:4] for row in ours) == sorted(tuple(row[:4]) for row in theirs) and notes == []
    # installed, as `dpkg -l` has it: i, or triggers awaited (W) or pending (t)
    assert {(r[0], r[1]): packages.is_installed(r[3]) for r in ours} == {
        (r[0], r[1]): r[4][1] in "iWt" for r in theirs}


@pytest.mark.parametrize("compare, tools, few", [
    (_login_records_against_utmpdump, ["utmpdump"], 25), (_logins_against_last, ["last"], 25),
    (_last_logins_against_lastlog, ["lastlog", "unshare"], 8),
    (_the_package_database_against_dpkg_query, ["dpkg-query"], 40)], ids=lambda v: getattr(v, "__name__", ""))
def test_against_the_systems_tools(compare, tools, few, tmp_path, monkeypatch):
    for tool in tools:
        _need(tool)
    more = (monkeypatch,) if compare is _the_package_database_against_dpkg_query else ()
    for seed in range(SEEDS or few):
        folder = tmp_path / str(seed)
        folder.mkdir()
        compare(seed, folder, *more)
        shutil.rmtree(folder)
