"""ext and XFS entries keep their POSIX mode, owner and group in the index (index.UNIX_READER 2; the owner's decision
of 2026-12-06: setuid files and find --mode), and find --mode filters by mode bits on every file system that keeps
one."""

import argparse
import gzip
import sqlite3
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from cdexp import cli, index
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def ext4(tmp_path):
    image = tmp_path / "linux-ext4.img"
    image.write_bytes(gzip.decompress((FIXTURES / "linux-ext4.img.gz").read_bytes()))
    return image


def _index(image):
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    ix = session.index
    return session, ix


def test_ext_modes_and_owners_are_indexed_and_older_ext_indexes_rebuild(env, ext4):
    session, ix = _index(ext4)
    row = ix.lookup("/var/log/plain.txt")
    assert stat.filemode(row["attributes"]) == "-rw-r-----"
    assert cli._ntfs_extra(row) == {"uid": 501, "gid": 0}
    assert stat.S_ISDIR(ix.lookup("/etc")["attributes"])
    assert ix.meta()["unix_reader"] == index.UNIX_READER
    path = session.index_path
    session.close()
    # an index from before (no unix_reader): not complete, so it is built again, for ext and XFS volumes only
    db = sqlite3.connect(path)
    db.execute("DELETE FROM meta WHERE key = 'unix_reader'")
    db.commit()
    db.close()
    assert not index.open_index(path).complete
    db = sqlite3.connect(path)
    db.execute("UPDATE meta SET value = 'ntfs' WHERE key = 'fs_type'")
    db.commit()
    db.close()
    assert index.open_index(path).complete                          # another file system: kept as it is


def test_find_mode_by_word_or_octal_and_refused_where_no_mode_is_kept(env, ext4, capsys):
    cli.main(["find", "--mode", "setuid", str(ext4), "*"])
    assert capsys.readouterr().out.split()[-1] == "/home/alice/notes.txt"     # the fixture's one setuid file
    cli.main(["find", "--mode", "0640", str(ext4), "*"])
    assert "/var/log/plain.txt" in capsys.readouterr().out
    for bad in ("readable", "9", "0", "12345"):
        with pytest.raises(SystemExit, match="--mode"):
            cli.mode_filter(bad, "ext")
    with pytest.raises(SystemExit, match="keep no POSIX mode"):
        cli.mode_filter("setuid", "ntfs")
    writable = cli.mode_filter("world-writable", "xfs")
    assert writable({"attributes": 0o100666}) and not writable({"attributes": 0o100644})
    assert not writable({"attributes": None})                       # no mode kept: never a match
    both = cli.mode_filter("6000", "ext")                           # every bit asked for, not any one of them
    assert both({"attributes": 0o106755}) and not both({"attributes": 0o104755})


def test_the_api_gives_the_owner_and_the_mode(server, ext4):
    server.json("POST", "/api/disks", {"name": "lx", "url": str(ext4)}, expect=201)
    job = server.json("POST", vol_url("lx", "0", "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    rows = {r["name"]: r for r in server.json("GET", vol_url("lx", "0", "ls", path="/var/log"))}
    assert rows["plain.txt"]["unix_owner"] == {"uid": 501, "gid": 0}
    assert rows["plain.txt"]["attributes"][0].startswith("mode -rw-r-----")
    # find's mode over the API too (feature find-mode), refused where no mode is kept, and on a bad value
    found = server.json("GET", vol_url("lx", "0", "find", mode="setuid"))
    found = found["results"] if isinstance(found, dict) else found
    assert [r["path"] for r in found] == ["/home/alice/notes.txt"]
    assert server.json("GET", vol_url("lx", "0", "find", mode="readable"), expect=400)["code"] == "bad_request"
    assert "find-mode" in server.json("GET", "/api/info")["features"]
    # with the volume not open (as after a refresh, or a server started on an existing index): read from the index,
    # not a 500 from state.volume being None (the engineering review's D-805)
    server.app.library.disk("lx").invalidate("0")
    found = server.json("GET", vol_url("lx", "0", "find", mode="setuid"))
    found = found["results"] if isinstance(found, dict) else found
    assert [r["path"] for r in found] == ["/home/alice/notes.txt"]


def test_persistence_lists_setuid_files_and_flags_one_outside_the_system_folders(env, ext4, capsys):
    """Every live setuid or setgid file is a persistence row, wherever it is; one outside the folders a distribution
    keeps its own in is flagged (the fixture's /home/alice/notes.txt, mode 4750, owner alice). A file in those folders
    is listed without the flag: on the OSDFCon 2019 web server, 38 of them, none flagged."""
    from cdexp import linuxpersist

    rows = [r for r in _rows(ext4, capsys) if r["kind"].endswith(" file") and "set" in r["kind"]]
    (notes,) = rows
    assert notes["kind"] == "setuid file" and notes["user"] == "alice" and notes["program"] == "/home/alice/notes.txt"
    assert notes["note"].startswith("mode -rwsr-x--- (4750); runs as its owner (alice); outside the folders")
    assert "/usr/bin" in linuxpersist.SYSTEM_PROGRAM_DIRS


def test_persistence_looks_for_file_capabilities_too(env, ext4, capsys):
    cli.main(["persistence", str(ext4)])
    out = capsys.readouterr()
    assert "file capabilities: looked for in " in out.out + out.err


def _rows(image, capsys):
    import json as _json
    cli.main(["persistence", "--format", "json", str(image)])
    return [r for r in (_json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip())
            if isinstance(r, dict) and "kind" in r]


def test_unusual_setuid_files_come_first_and_usr_local_is_not_the_distributions(monkeypatch):
    """The commit review of bfaef56f: the cap was taken in path order, so files flooding a system folder could push
    an unusual one out; and /usr/local, the administrator's, and any depth under /usr/bin passed as the
    distribution's. Unusual files now come first and are counted; only files directly in /bin, /sbin, /usr/bin and
    /usr/sbin, or under the library folders, pass."""
    import types
    from cdexp import linuxpersist
    from cdexp.index import Index

    assert linuxpersist._system_program("/usr/bin/passwd") and linuxpersist._system_program("/usr/lib/openssh/x")
    for path in ("/usr/local/bin/helper", "/usr/bin/.hidden/backdoor", "/bin/x/y", "/home/a/b"):
        assert not linuxpersist._system_program(path), path
    ix = Index(Path(__import__("tempfile").mkdtemp()) / "i")
    ix._reset()
    rows = [("/", None, "", "dir", 0, 1, 0)]
    for folder in ("/usr", "/usr/bin", "/usr/libexeC"):
        rows.append((folder, folder.rsplit("/", 1)[0] or "/", folder.rsplit("/", 1)[1], "dir", 0, 2 + len(rows), 0))
    for n in range(6):
        rows.append((f"/usr/bin/s{n}", "/usr/bin", f"s{n}", "file", 1, 10 + n, 0, None, None, None, None, None,
                     None, None, None, 0o104755))
    rows.append(("/usr/libexeC/zz", "/usr/libexeC", "zz", "file", 1, 30, 0, None, None, None, None, None, None, None, None,
                 0o104755))        # not /usr/libexec: case counts, in the SQL ordering too (the commit review of 583a1473)
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(linuxpersist, "MAX_SETUID", 3)
    reader = linuxpersist.Reader(SimpleNamespace(fs_type="ext"), None, ix)   # setuid is looked for where modes are POSIX
    monkeypatch.setattr(reader, "text", lambda row: None)
    linuxpersist._setuid(reader)
    listed = [r["program"] for r in reader.rows if r]
    assert listed[0] == "/usr/libexeC/zz" and len(listed) == 3    # first, though after /usr/bin by path
    assert any("those outside the system program folders first (1 of them)" in n for n in reader.notes)


@pytest.mark.parametrize("fs_type", ["btrfs", "zfs"])
def test_a_mode_of_more_than_16_bits_is_shown(fs_type):
    """These keep it in 32 and 64 bits, and stat.filemode raises for more than 16: one crafted entry, and its folder
    was not listed (the commit security review)."""
    assert cli.attribute_names(0o100644, fs_type) == ["mode -rw-r--r-- (0644)"]
    for wide in (1 << 16, 1 << 31, (1 << 63) - 1 - 0xFFFF):
        assert cli.attribute_names(wide | 0o104755, fs_type) == [
            f"mode -rwsr-xr-x (4755; {wide | 0o104755:#x} as stored, and a mode has 16 bits)"]
