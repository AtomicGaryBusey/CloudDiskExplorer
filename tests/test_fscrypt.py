"""cdexp/fscrypt.py: encrypted folders of ext4 and F2FS (fscrypt, as Android uses it) without the key. tests/fixtures/make-fscrypt.sh made the
ext4 volume on Linux 6.8 and listed it there without the key: a folder of one block, one with an index, and one that ignores case."""

from __future__ import annotations

import argparse
import base64
import gzip
import io
import json
import lzma
import pathlib
import types

import fixturecopy
import pytest
from dissect.extfs import extfs

from cdexp import cli, extfix, files, fscrypt
from test_gui import env, server, vol_url  # noqa: F401

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
LINUX = json.loads((FIXTURES / "fscrypt-ext4.json").read_text(encoding="utf-8"))["without_key"]


@pytest.fixture
def ext4(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    path = tmp_path / "ext4.img"
    path.write_bytes(lzma.open(FIXTURES / "fscrypt-ext4.img.xz").read())
    return path


def _found(path, capsys) -> list[str]:
    capsys.readouterr()
    cli.main(["find", str(path), "*", "--with", "encrypted"])
    return ["/" + line.partition(" /")[2].partition("  [")[0].partition(" -> ")[0] for line in capsys.readouterr().out.splitlines()]


def test_names_and_targets_are_those_linux_shows_without_the_key(ext4, capsys):
    session = cli.Session(argparse.Namespace(disk=str(ext4), volume="auto"))
    rows = {row["path"][1:]: row for row in map(dict, session.index.find("*")) if row["path"] != "/"}
    session.close()
    said = capsys.readouterr().err
    assert set(rows) == set(LINUX) and len([p for p in rows if p.startswith("many/")]) == 120 and \
        len([p for p in rows if p.startswith("folded/")]) == 9
    for path, want in LINUX.items():
        assert rows[path]["ref"] == want["inode"], path
        if want["target"] is not None:      # Linux gives the length of the target it shows, and the inode that of what is stored
            assert rows[path]["link"] == want["target"] and rows[path]["size"] == 34 and want["size"] == len(want["target"])
        elif rows[path]["kind"] == "file":
            assert rows[path]["size"] == want["size"], path
    assert "which no file system allows" not in said and "139 file(s), folder(s) and link(s) are encrypted (fscrypt" in said


def test_an_encrypted_entry_is_said_to_be_one(ext4, capsys):
    secret = next(p for p, w in LINUX.items() if p.startswith("secret/") and w["size"] == 4800)
    link = next(p for p, w in LINUX.items() if w["target"])
    for path, said in ((secret, fscrypt.CONTENTS), (link, fscrypt.TARGET), ("secret", fscrypt.NAMES), ("plain.txt", None)):
        cli.main(["stat", str(ext4), "/" + path])
        out = capsys.readouterr().out
        assert said in out if said else "fscrypt" not in out, path
    found = {path[1:] for path in _found(ext4, capsys)}
    assert found == {p for p in LINUX if p.startswith(("secret", "many", "folded"))}      # and no other folder


def test_contents_that_leave_the_volume_are_said_to_be_encrypted(ext4, capsysbinary, tmp_path):
    secret = next(p for p, w in LINUX.items() if p.startswith("secret/") and w["size"] == 4800)
    cli.main(["cat", str(ext4), "/" + secret])
    got = capsysbinary.readouterr()
    assert len(got.out) == 4800 and b"secret text" not in got.out and fscrypt.CONTENTS.encode() in got.err
    cli.main(["cat", str(ext4), "/plain.txt"])
    got = capsysbinary.readouterr()
    assert got.out == b"plain text\n" and b"encrypted (fscrypt)" not in got.err
    cli.main(["cp", str(ext4), "/" + secret, "/plain.txt", "-o", str(tmp_path / "out")])
    manifest, = (tmp_path / "out").rglob("*manifest*.csv")
    lines = manifest.read_text(encoding="utf-8-sig").splitlines()
    assert [fscrypt.CONTENTS in line for line in lines if "secret/" in line] == [True]
    assert [fscrypt.CONTENTS in line for line in lines if "plain.txt" in line] == [False]


def test_hashes_of_encrypted_contents_are_said_to_be_that(ext4, tmp_path, capsys):
    secret = next(p for p, w in LINUX.items() if p.startswith("secret/") and w["size"] == 4800)
    listed = tmp_path / "bad.txt"
    listed.write_text("0" * 64 + "\n", encoding="utf-8")
    cli.main(["hashset", str(ext4), "--known-bad", str(listed), "--show", "all", "--format", "json"])
    told = capsys.readouterr().out
    rows = {row["path"][1:]: row for row in (json.loads(told) if told.startswith("[") else map(json.loads, told.splitlines()))}
    assert rows[secret]["sha256"] and rows[secret]["note"] == fscrypt.CONTENTS and not rows["plain.txt"]["note"]
    cli.main(["case", "open", str(tmp_path / "case")])
    args = argparse.Namespace(disk=str(ext4), volume="auto", path="/" + secret, hash=True)
    assert fscrypt.CONTENTS in json.dumps(cli._bookmark_item(args))


def test_f2fs_entries_are_said_to_be_encrypted_too(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    path = tmp_path / "f2fs.img"
    path.write_bytes(gzip.open(FIXTURES / "f2fs-encrypted.img.gz").read())
    found = _found(path, capsys)
    assert found and "/plain.txt" not in found
    cli.main(["stat", str(path), next(p for p in found if p.count("/") > 1)])
    assert "encrypted (fscrypt)" in capsys.readouterr().out


def test_the_filter_reads_a_mode_as_no_attribute():
    """EFS's attribute is 0x4000, and so is a folder's bit in a mode, which an ext entry has in the same column."""
    row = {"attributes": 0x41ED, "ntfs": None}
    for fs, found in (("ntfs", True), ("refs", True), ("ext", False), ("f2fs", False)):
        (test,), read = cli.with_filters(["encrypted"], fs)
        assert test(row) is found and read == []


@pytest.mark.parametrize("version, hashes", [       # e2fsprogs 1.47's `debugfs -R "dx_hash -h WORD -s SEED NAME"`
    (1, [(0x8D08EC4C, 0x2FBCCD78), (0xF54F014A, 0xD928C19D), (0x6D2E8DAC, 0xBF6A0C78), (0xB79D3B64, 0xBD12678F)]),
    (2, [(0xF53528F0, 0xEA54FB01), (0xE5B24162, 0x9AC5292E), (0xC4B7B762, 0xE44915CC), (0xC329D0E8, 0x933F3D90)]),
    (0, [(0xE74B53E2, 0), (0x75AFD992, 0), (0x3E5C79BC, 0), (0x3F5C329C, 0)])])
def test_the_hash_of_a_name_in_its_folder(version, hashes):
    names = ["a", "abc", "x" * 17, "YXZcéXéXé_1é90ZX_0101_"]
    assert [fscrypt.ext_hash(name.encode(), version, bytes(range(1, 17))) for name in names] == hashes
    plain = [fscrypt.ext_hash(name.encode(), version + 3, bytes(range(1, 17))) for name in names]
    assert plain[:3] == hashes[:3] and plain[3] != hashes[3]            # unsigned characters: of ASCII, the same
    assert fscrypt.ext_hash(b"a", 6, bytes(16)) is None                 # SipHash, which needs the key: kept beside the name


def test_a_folder_with_an_index_has_its_own_hash_version():
    """Its index's first block says it (dx_root_info), and Linux hashes its names by that, not by what the superblock has for new folders."""
    extfix.patch()
    image = bytearray(lzma.open(FIXTURES / "fscrypt-ext4.img.xz").read())

    def names(folder):
        return {node.filename for node in extfs.ExtFS(io.BytesIO(image)).get(folder).iterdir()} - {".", ".."}
    (block, _), *_ = extfs.ExtFS(io.BytesIO(image)).get("many").dataruns()
    assert image[block * 4096 + 0x1C] == 1 and names("many") == {p[5:] for p in LINUX if p.startswith("many/")}
    image[block * 4096 + 0x1C] = 2
    stored = [base64.urlsafe_b64decode(p[5:] + "=" * (-len(p[5:]) % 4))[8:] for p in LINUX if p.startswith("many/")]
    seed = extfs.ExtFS(io.BytesIO(image)).sb.s_hash_seed
    assert names("many") == {fscrypt.nokey_name(name, *fscrypt.ext_hash(name, 5, seed)) for name in stored}
    image[block * 4096 + 0x1C] = 0                                      # the oldest hash, with signed characters: version 0 is not "no hash"
    assert image[0x400 + 0x160] & 2
    image[0x400 + 0x160] &= ~2
    assert names("many") == {fscrypt.nokey_name(name, *fscrypt.ext_hash(name, 0, seed)) for name in stored}


def test_names_of_all_lengths():
    assert fscrypt.nokey_name(b"\x01" * 16, 0x12345678) == "eFY0EgAAAAABAQEBAQEBAQEBAQEBAQEB"
    assert len(fscrypt.nokey_name(bytes(149), 0)) == 210 and len(fscrypt.nokey_name(bytes(255), 0)) == 252
    for stored in (b"", b"\x10", b"\xff\xff" + bytes(3)):               # a damaged link's
        assert fscrypt.nokey_target(stored) == fscrypt.nokey_name(stored[2:], 0)


def test_only_a_file_has_contents_to_speak_of():
    row = {"kind": "file", "ntfs": '{"encrypted": "fscrypt"}'}
    ext = types.SimpleNamespace(fs_type="ext")
    assert files.encrypted_said(ext, row) == fscrypt.CONTENTS
    assert [files.encrypted_said(ext, other) for other in ({**row, "kind": "dir"}, {**row, "ntfs": None}, {"kind": "file"})] == [""] * 3
    assert files.encrypted_said(ext, row, "user.note") == ""            # an extended attribute of it is not encrypted
    assert files.encryption(ext, {"kind": "file", "attributes": 0x4000}) == ""      # a mode there, not EFS's attribute


def _ntfs(*streams):
    """An NTFS volume whose every record has $DATA attributes of these (name, flags)."""
    data = [types.SimpleNamespace(name=name, header=types.SimpleNamespace(flags=flags)) for name, flags in streams]
    record = types.SimpleNamespace(attributes=types.SimpleNamespace(DATA=data))
    return types.SimpleNamespace(fs_type="ntfs", fs=types.SimpleNamespace(mft=types.SimpleNamespace(get=lambda _: record)))


def test_each_ntfs_stream_says_itself_whether_it_is_encrypted():
    """The MCP server, 2027-01-01: a hash of an encrypted file's bytes was given as of any file. EFS marks each stream's own attribute."""
    entry = {"kind": "file", "ref": 40, "attributes": 0x20}
    volume = _ntfs(("", 0x4000), ("zone", 0), ("secret", 0x4000))
    assert [files.encryption(volume, entry, name) for name in ("", "zone", "secret")] == ["efs", "", "efs"]
    assert files.encrypted_said(volume, entry) == files.EFS_CONTENTS
    marked = {**entry, "attributes": 0x4020}
    assert files.encryption(_ntfs(("", 0)), marked) == ""                # the file's attributes say so, its contents' own do not
    assert files.encryption(_ntfs(), marked) == "efs" and files.encryption(_ntfs(), marked, "zone") == ""
    assert files.encryption(types.SimpleNamespace(fs_type="ntfs", fs=None), marked) == "efs"        # a record that cannot be read
    assert files.encryption(volume, {**entry, "kind": "dir"}) == ""


@pytest.mark.parametrize("image,folder,secret,plain,how", [
    ("fscrypt-ext4.img.xz", "", None, "/plain.txt", "fscrypt"), ("refs-efs.vhd.xz", "/efs", "/efs/secret-small.txt", None, "efs")])
def test_a_download_says_that_its_bytes_are_encrypted(server, env, image, folder, secret, plain, how):
    path = env / "image.bin"
    fixturecopy.unpack(FIXTURES / image, path)          # in pieces: one is 2 GiB, which took 4.5 GB of memory when read whole
    secret = secret or "/" + next(p for p, w in LINUX.items() if p.startswith("secret/") and w["size"] == 4800)
    server.json("POST", "/api/disks", {"name": "t", "url": str(path)}, expect=201)
    label = next(v["label"] for v in server.json("GET", "/api/disks/t")["volumes"] if v["fs_type"] in ("ext", "refs"))
    job = server.json("POST", vol_url("t", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    if plain is None:
        plain = next(f["path"] for f in json.loads((FIXTURES / "refs-2025-efs.json").read_text(encoding="utf-8"))["refs_efs"]["files"] if not f["path"].startswith("/efs"))
    for route in ("download", "view"):
        assert server.request("GET", vol_url("t", label, route, path=secret))[0].getheader("X-Cdexp-Encrypted") == how
        assert server.request("GET", vol_url("t", label, route, path=plain))[0].getheader("X-Cdexp-Encrypted") is None
