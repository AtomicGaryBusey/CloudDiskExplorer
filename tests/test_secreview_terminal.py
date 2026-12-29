"""Evidence text on the examiner's terminal and in the analysis outputs (security review, group "terminal").

Names, labels, tags and error text come from the evidence or the account under investigation. They must
never reach a terminal raw (escape sequences retitle the window, clear the screen or forge lines), never
carry a SAS token, and must reach mactime and spreadsheets in a form those tools cannot misread.
"""

import csv
import dataclasses
import gzip
import io
import re
import shutil
import struct
import types
import uuid
import zipfile
from pathlib import Path

import pytest

from cdexp import cli, files, ops
import fixturecopy

FIX = Path(__file__).parent / "fixtures"
ESC = "\x1b]0;PWNED\x07\x1b[2J\x1b[31mFAKE"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


@pytest.fixture(scope="module")
def ntfs_meta(tmp_path_factory):
    path = tmp_path_factory.mktemp("meta") / "ntfs-meta.img"
    with gzip.open(FIX / "ntfs-meta.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


def raw(text: str) -> bool:
    """True if text holds a control character a terminal acts on (ESC, BEL, CR, C1)."""
    return bool(re.search(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", text))


# -- the sinks -------------------------------------------------------------------------------------

def test_log_escapes_every_message(capsys):
    cli.log(f"building index for volume lvm:{ESC}/lv\nforged line")
    err = capsys.readouterr().err
    assert not raw(err) and err.count("\n") == 1
    assert "\\x1b]0;PWNED\\x07" in err and "\\x0aforged line" in err


def test_index_build_note_is_escaped(capsys):
    """terminal-13: index.py logs an unreadable directory's path through the CLI's log."""
    from cdexp import index as ix
    from cdexp.exfat import Entry, ExfatError

    evil = Entry(name="docs" + ESC, offset=4096, attributes=0x10, deleted=False, size=1 << 30, valid=0,
                 first_cluster=5, contiguous=True, allocated=True, btime=None, mtime=None, atime=None)

    class FS:
        root_cluster, cluster_count, cluster_size, own_clusters = 4, 16, 512, []
        listed_end = b"", None

        def directory(self, d=None, damage=None):
            if d is None:
                return [evil, dataclasses.replace(evil, name="ends" + ESC, first_cluster=6, size=512)]
            if d.name.startswith("ends"):           # it ends in a sector of zeros, beside clusters that nothing names
                self.listed_end = bytes(512), 0
                return []
            raise ExfatError(f"directory {d.name!r} claims {d.size} bytes")

        def has_bitmap(self):
            return True

        def allocation_bitmap(self):
            return b"\xff\xff"

        def bitmap_not_read(self):
            return []

        def chain_of(self, first, most):
            return [first], False

    class Idx:
        def _insert(self, rows):
            pass

    ix._build_exfat(types.SimpleNamespace(fs=FS()), None, Idx(), cli.log)
    err = capsys.readouterr().err
    assert "unreadable directory /docs\\x1b]0;PWNED" in err and not raw(err)
    assert "so names can be missing" in err and "/ends\\x1b]0;PWNED" in err


def _vhd_differencing(locator: str, parent_name: str) -> bytes:
    """A dynamic differencing VHD (no blocks) whose parent cannot be found."""
    size, block = 4 << 20, 2 << 20
    entries = size // block

    def checksum(buf, at):
        buf[at:at + 4] = bytes(4)
        struct.pack_into(">I", buf, at, (~sum(buf)) & 0xFFFFFFFF)

    footer = bytearray(512)
    footer[0:8] = b"conectix"
    struct.pack_into(">Q", footer, 16, 512)
    struct.pack_into(">QQ", footer, 40, size, size)
    struct.pack_into(">I", footer, 60, 4)
    footer[68:84] = uuid.uuid4().bytes
    checksum(footer, 64)
    header = bytearray(1024)
    header[0:8] = b"cxsparse"
    struct.pack_into(">QQ", header, 8, 0xFFFFFFFFFFFFFFFF, 1536)
    struct.pack_into(">III", header, 24, 0x00010000, entries, block)
    header[40:56] = b"\x11" * 16
    name = parent_name.encode("utf-16-be")[:512]
    header[64:64 + len(name)] = name
    text = locator.encode("utf-16-le")
    struct.pack_into(">4sIIIQ", header, 576, b"W2ru", len(text), len(text), 0, 4096)
    checksum(header, 36)
    body = bytearray(4096)
    body[0:512] = footer
    body[512:1536] = header
    body[1536:1536 + 4 * entries] = b"\xff" * 4 * entries
    return bytes(body) + text + bytes(-len(text) % 512) + bytes(footer)


def test_parent_error_is_scrubbed_and_escaped(env, tmp_path, range_server):
    """terminal-02: a differencing VHD opened from a SAS URL whose parent is missing (or names itself with
    escape sequences): the SystemExit text must carry neither the signature nor raw escapes."""
    image = tmp_path / "child.vhd"
    image.write_bytes(_vhd_differencing("parent" + ESC + ".vhd", ESC))
    url = range_server(image)
    assert "sig=SECRET" in url
    with pytest.raises(SystemExit) as caught:
        cli.main(["info", url])
    message = str(caught.value.code)
    assert "SECRET" not in message
    assert not raw(message)


# -- info, stat, cp ----------------------------------------------------------------------------------

def test_info_storage_spaces_names_escaped(env, tmp_path, monkeypatch, capsys):
    """terminal-01 (b): a pool member's space names are printed in the volume list."""
    from cdexp import spaces

    image = tmp_path / "member.img"
    image.write_bytes(bytes(1 << 20))
    monkeypatch.setattr(spaces, "is_member", lambda fh: True)
    monkeypatch.setattr(spaces, "parse_member", lambda fh: types.SimpleNamespace(
        spaces={1: types.SimpleNamespace(name="data" + ESC + "\nforged")}))
    cli.main(["info", str(image)])
    out = capsys.readouterr().out
    assert "storage-spaces member (spaces: data\\x1b]0;PWNED" in out
    assert not raw(out) and "\nforged" not in out


def test_stat_ea_name_key_escaped(env, ntfs_meta, monkeypatch, capsys):
    """terminal-01 (a): an EA name is the key column of `stat`."""
    from cdexp import ntfsmeta

    real = ntfsmeta.details

    def details(fs, row):
        info = real(fs, row)
        info.setdefault("eas", []).append({"name": ESC, "flags": 0, "known": "", "size": 1, "preview": "x"})
        info.setdefault("ea_size", 1)
        return info

    monkeypatch.setattr(ntfsmeta, "details", details)
    cli.main(["stat", str(ntfs_meta), "/ea.txt"])
    out = capsys.readouterr().out
    assert "EA \\x1b]0;PWNED\\x07" in out and not raw(out)


def test_cp_note_escaped(env, ntfs_meta, monkeypatch, capsys):
    """terminal-03: the cp note line carries EA names from the evidence."""
    real = files.extract

    def extract(*a, **k):
        result = real(*a, **k)
        if k.get("ads") == files.EA_TARGET:
            result["notes"] = (result.get("notes") or "") + ", " + ESC
        return result

    monkeypatch.setattr(files, "extract", extract)
    cli.main(["cp", str(ntfs_meta), "/ea.txt", "-o", str(env / "out")])
    err = capsys.readouterr().err
    assert "note: " in err and "\\x1b]0;PWNED" in err and not raw(err)


def test_failed_copy_leaves_no_partial_file(env, ntfs_meta, monkeypatch, capsys):
    """terminal-07: a copy that fails part way is removed, so no truncated file sits at the clean name."""
    def extract(volume, disk, entry, out, **k):
        out.write(b"partial data")
        raise OSError("run past the end of the volume")

    monkeypatch.setattr(files, "extract", extract)
    out = env / "out"
    with pytest.raises(SystemExit):
        cli.main(["cp", str(ntfs_meta), "/ea.txt", "--no-streams", "-o", str(out)])
    assert not (out / "ea.txt").exists()
    assert "partial copy was removed" in capsys.readouterr().err


# -- cloud listings and unlock -------------------------------------------------------------------------

def test_aws_disks_name_tags_escaped(env, monkeypatch, capsys):
    """terminal-05: Name tags are set by whoever controls the investigated account."""
    from cdexp import aws

    monkeypatch.setattr(aws, "session_region", lambda region, profile: "us-east-1")
    monkeypatch.setattr(aws, "resources", lambda region, profile: [
        {"kind": "volume", "id": "vol-1", "name": "web" + ESC, "sizeGb": 8, "state": "in-use", "encrypted": False,
         "instance": "i-1", "instance_name": ESC, "volume": None}])
    cli.main(["aws", "disks"])
    out = capsys.readouterr().out
    assert "web\\x1b]0;PWNED" in out and not raw(out)


def _zipcrypto(path: Path, name: str, password: bytes) -> None:
    """A ZipCrypto (stored) zip with one member."""
    import zlib

    from cdexp.archive.crypto import _Keys

    data = b"hello world\n" * 10
    crc = zlib.crc32(data)
    keys = _Keys(password)
    out = bytearray()
    for p in bytes(11) + bytes([(crc >> 24) & 0xFF]) + data:
        t = (keys.k2 | 2) & 0xFFFF
        out.append(p ^ (((t * (t ^ 1)) >> 8) & 0xFF))
        keys.update(p)
    raw_name = name.encode()
    local = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 1, 0, 0, 0, crc, len(out), len(data), len(raw_name), 0)
    cd = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 1, 0, 0, 0, crc, len(out), len(data),
                     len(raw_name), 0, 0, 0, 0, 0, 0) + raw_name
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cd), len(local) + len(raw_name) + len(out), 0)
    path.write_bytes(local + raw_name + bytes(out) + cd + eocd)


def test_unlock_archive_messages_escaped(env, tmp_path, capsys):
    """terminal-06: `unlock` logs the member it checked the password on."""
    image = tmp_path / "z.zip"
    _zipcrypto(image, "\x1b]2;owned\x07\x1b[2K\rreport.txt", b"secret")
    password = tmp_path / "pw"
    password.write_text("secret\n", encoding="utf-8")
    cli.main(["unlock", str(image), "-v", "0", "--password-file", str(password)])
    err = capsys.readouterr().err
    assert "password checked" in err and "\\x1b]2;owned" in err and not raw(err)


# -- analysis outputs: bodyfile, CSV, check-archive, diff ---------------------------------------------

def mactime_fields(line: str) -> list[str]:
    """What mactime (TSK 4.x tm_split) makes of a bodyfile line."""
    return [re.sub(r"%([A-Fa-f0-9]{2})", lambda m: chr(int(m[1], 16)), f) for f in line.split("|")]


NAMES = ["hidden|payload.exe", "x%1B]0;PWNED%07RED.txt", "..%2F..%2FWindows%2Fbeep.sys", "e" + ESC + ".txt"]


def test_bodyfile_names_survive_mactime(env, tmp_path, capsys):
    """terminal-08: '|' must not split the line and '%XX' in a name must not be decoded into bytes."""
    image = tmp_path / "t.zip"
    with zipfile.ZipFile(image, "w") as z:
        for name in NAMES:
            z.writestr(name, b"x")
    body = tmp_path / "t.body"
    cli.main(["timeline", str(image), "-o", str(body)])
    lines = body.read_text(encoding="utf-8").splitlines()
    shown = set()
    for line in lines:
        fields = mactime_fields(line)
        assert len(fields) == 11, line
        assert re.fullmatch(r"\d+", fields[2])     # the inode field mactime checks
        assert not raw(fields[1])
        shown.add(fields[1])
    assert {"/hidden|payload.exe", "/x%1B]0;PWNED%07RED.txt", "/..%2F..%2FWindows%2Fbeep.sys",
            "/e\\x1b]0;PWNED\\x07\\x1b[2J\\x1b[31mFAKE.txt"} <= shown
    if shutil.which("mactime"):
        import subprocess

        out = subprocess.run(["mactime", "-b", str(body), "-d"], capture_output=True, check=True).stdout.decode()
        assert "/hidden|payload.exe" in out and "/x%1B]0;PWNED%07RED.txt" in out and not raw(out.replace("\n", ""))


def test_csv_formula_cells_are_guarded():
    line = ops._csv_line(["=HYPERLINK(\"http://x\")", "+1", "-cmd", "@SUM(A1)", "'quoted", "/path", "plain", -5, 3])
    row = next(csv.reader(io.StringIO(line)))
    assert row == ["'=HYPERLINK(\"http://x\")", "'+1", "'-cmd", "'@SUM(A1)", "''quoted", "/path", "plain", "-5", "3"]
    # Reversible: drop one leading ' to get the exact value back.
    assert [c[1:] if c.startswith("'") else c for c in row[:5]] == ["=HYPERLINK(\"http://x\")", "+1", "-cmd",
                                                                    "@SUM(A1)", "'quoted"]


class _Tty(io.StringIO):
    def isatty(self):
        return True


def test_csv_to_a_terminal_is_escaped_to_a_pipe_exact(monkeypatch):
    """terminal-09/10: journal, mlog and index-slack write CSV to stdout by default."""
    def result():
        rows = [{"path": "/" + ESC, "now": "x\ry"}]
        return ops.Result("t", [], rows, {"csv": lambda rows, _s: (ops._csv_line([r["path"], r["now"]]) for r in rows)})

    tty = _Tty()
    monkeypatch.setattr(cli.sys, "stdout", tty)
    cli._emit(result(), "csv")
    shown = tty.getvalue()
    assert shown.endswith("\r\n") and not raw(shown[:-2]) and "\\x1b]0;PWNED" in shown
    pipe = io.StringIO()
    monkeypatch.setattr(cli.sys, "stdout", pipe)
    cli._emit(result(), "csv")
    assert next(csv.reader(io.StringIO(pipe.getvalue()))) == ["/" + ESC, "x\ry"]


def test_check_archive_detail_escaped(env, tmp_path, monkeypatch, capsys):
    """terminal-12: 7-Zip's error text echoes the member name with its control characters."""
    from cdexp.archive import check as check_module

    image = tmp_path / "a.zip"
    with zipfile.ZipFile(image, "w") as z:
        z.writestr("a.txt", b"x")
    monkeypatch.setattr(check_module, "check", lambda fs, log=None: iter([
        {"status": "bad", "path": "/a" + ESC, "method": "PPMd", "size": 1, "stored_crc": None, "read_crc": None,
         "detail": "7-Zip could not extract it (PPMd): ERROR: Data Error : a" + ESC}]))
    with pytest.raises(SystemExit):
        cli.main(["check-archive", str(image)])
    out = capsys.readouterr().out
    assert "Data Error : a\\x1b]0;PWNED" in out and not raw(out)


def _index(path: Path, rows):
    from cdexp.index import Index

    ix = Index(path)
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    return ix


def test_diff_reports_a_second_entry_at_one_path(tmp_path):
    """terminal-11: a planted record at an existing path, or a case-only twin, is reported as added."""
    base = [("/", None, "", "dir", 0, 5, 0), ("/Windows", "/", "Windows", "dir", 0, 30, 0),
            ("/Windows/svchost.exe", "/Windows", "svchost.exe", "file", 1000, 40, 0, None, 111)]
    planted = ("/Windows/svchost.exe", "/Windows", "svchost.exe", "file", 666666, 41, 0, None, 222)
    twin = ("/Windows/SVCHOST.EXE", "/Windows", "SVCHOST.EXE", "file", 666666, 41, 0, None, 222)
    a = _index(tmp_path / "a.sqlite", base)
    exact = _index(tmp_path / "b.sqlite", base[:2] + [planted] + base[2:])
    case = _index(tmp_path / "c.sqlite", base + [twin])

    def session(ix):
        return types.SimpleNamespace(index=ix, case_insensitive=True, volume=types.SimpleNamespace(fs_type="ntfs"))

    for other, path in ((exact, "/Windows/svchost.exe"), (case, "/Windows/SVCHOST.EXE")):
        result = ops.run_diff(session(a), session(other), types.SimpleNamespace(only=None))
        rows = list(result.rows)
        assert result.summary["counts"] == {"added": 1, "removed": 0, "modified": 0, "moved": 0, "deleted": 0,
                                            "undetermined": 0}, rows
        assert rows[0]["change"] == "added" and rows[0]["path"] == path and rows[0]["size"] == 666666
        assert "2 entries share this path" in rows[0]["detail"]
    same = ops.run_diff(session(a), session(_index(tmp_path / "d.sqlite", base)), types.SimpleNamespace(only=None))
    assert same.summary["counts"] == {"added": 0, "removed": 0, "modified": 0, "moved": 0, "deleted": 0,
                                      "undetermined": 0}


def test_export_manifest_cells_are_guarded_against_formulas(tmp_path):
    import csv as csv_mod

    from cdexp import files as files_mod

    # `sources`: none, whatever disks other tests opened in this process
    handle, write_row = files_mod.open_manifest(tmp_path / "cdexp-manifest.csv", sources=lambda: [])
    with handle:
        write_row(["src", "0", "/=cmd|' /C calc'!A0", 5, "m", "s1", "s256", 0, "", "", "", "", "t",
                   "=HYPERLINK(\"http://x\")", 7, "cp", "@SUM(1)"])
    with open(tmp_path / "cdexp-manifest.csv", newline="", encoding="utf-8") as written:    # not the locale's
        row = list(csv_mod.reader(written))[1]
    assert row[2] == "/=cmd|' /C calc'!A0"                  # a path starts with '/': left exact
    assert row[13] == "'=HYPERLINK(\"http://x\")" and row[16] == "'@SUM(1)" and row[3] == "5"


def test_library_log_messages_and_warnings_are_escaped(monkeypatch, capsys):
    """dissect logs what it cannot parse, often with evidence text; Python would print it raw."""
    import logging
    import warnings

    monkeypatch.setattr(logging.getLogger(), "handlers", [])
    monkeypatch.setattr(warnings, "showwarning", warnings.showwarning)
    cli._route_library_output()
    logging.getLogger("dissect.ntfs").warning("bad name %s", "evil\x1b]0;pwned\x07.txt")
    warnings.warn("attribute \x1b[2J at https://x.blob.core.windows.net/c/d?sv=1&sig=SECRET")
    err = capsys.readouterr().err
    assert "\x1b" not in err and "\x07" not in err and "SECRET" not in err
    assert "warning: dissect.ntfs: bad name evil\\x1b]0;pwned\\x07.txt" in err
