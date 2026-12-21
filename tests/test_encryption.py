"""Unlock a LUKS2 volume over HTTP and verify its contents (tests/fixtures/luks2.img.gz).

Built by tests/fixtures/make-luks.sh: LUKS2, passphrase "azvhd-test-passphrase", ext4 inside.
BitLocker is covered by tests/test_fvefix.py and by the Azure integration runs (docs/testing.md).
"""

import gzip
import hashlib
import io
import json
from pathlib import Path

import pytest

from cdexp import files, index
from cdexp.blob import RemoteDisk
from cdexp.disk import UnlockError, get_volume, volumes, detect_encryption, unlock
import fixturecopy
from test_gui import env, server  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"
PASSPHRASE = "azvhd-test-passphrase"


@pytest.fixture(scope="session")
def luks_image(tmp_path_factory):
    path = tmp_path_factory.mktemp("luks") / "luks2.img"
    with gzip.open(FIXTURES / "luks2.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


def test_detects_luks_and_rejects_wrong_key(luks_image, range_server):
    disk = RemoteDisk(range_server(luks_image))
    vol = volumes(disk, detect=False)[0]
    assert detect_encryption(vol.fh) == "luks"
    vol.encryption = "luks"
    with pytest.raises(UnlockError):
        unlock(vol, {"passphrase": "wrong"})


def test_locked_volume_is_reported_not_parsed(luks_image, range_server):
    disk = RemoteDisk(range_server(luks_image))
    vol = get_volume(disk, "0")
    assert vol.encryption == "luks" and not vol.unlocked and vol.fs is None


def test_unlock_index_and_extract(luks_image, range_server, tmp_path):
    disk = RemoteDisk(range_server(luks_image), cache_dir=tmp_path / "cache")
    vol = get_volume(disk, "0", keys={"0": {"passphrase": PASSPHRASE}})
    assert vol.unlocked and vol.fs_type == "ext"
    assert vol.offset == 1024 * 1024  # data segment starts after the 1 MiB LUKS2 header area
    vol.fh.seek(0)
    plain_head = vol.fh.read(4096)
    assert plain_head  # planners prefetch ciphertext at vol.offset; the decrypting stream reads the same place
    assert disk.prefetch_ranges([(vol.offset, 4096)]) == 0  # already cached by the read above
    index.build_index(vol, disk, tmp_path / "index.sqlite", log=lambda *_: None)
    idx = index.open_index(tmp_path / "index.sqlite")
    expected = dict(line.split()[::-1] for line in (FIXTURES / "luks2.sha256").read_text(encoding="utf-8").splitlines())
    for name, digest in expected.items():
        entry = idx.lookup("/" + name)
        out = io.BytesIO()
        assert files.extract(vol, disk, entry, out)["sha256"] == digest


def test_an_encrypted_volume_found_at_an_offset_is_unlocked(luks_image, tmp_path, env, capsysbinary):  # noqa: F811
    """A LUKS volume with no partition table naming it, read at its offset (at:OFFSET): `unlock -v at:OFFSET` saves
    its key, and the volume opens with it (TODO: "unlocking an encrypted volume found at an offset is not done")."""
    from cdexp import cli

    disk = tmp_path / "offset.img"
    disk.write_bytes(bytes(range(256)) * 256 + luks_image.read_bytes())        # 64 KiB first, no partition table
    with pytest.raises(KeyError, match="luks-encrypted and locked: unlock it with `cdexp unlock DISK -v at:65536`"):
        get_volume(cli.open_any(str(disk)), "at:65536")
    with pytest.raises(SystemExit, match="could not unlock volume at:65536: No valid keyslot found"):
        cli.main(["unlock", str(disk), "-v", "at:65536", "--passphrase", "wrong"])
    with pytest.raises(SystemExit, match="does not fit"):
        cli.main(["unlock", str(disk), "-v", f"at:{disk.stat().st_size}", "--passphrase", PASSPHRASE])
    # an offset with no BitLocker or LUKS volume says what at: unlocks (the engineering review's D-817: an APFS or ZFS
    # passphrase there read as plainly "not encrypted")
    with pytest.raises(SystemExit, match="unlocked as BitLocker or LUKS only: an encrypted APFS or ZFS volume there"):
        cli.main(["unlock", str(disk), "-v", "at:0", "--passphrase", PASSPHRASE])
    cli.main(["unlock", str(disk), "-v", "at:65536", "--passphrase", PASSPHRASE])
    assert b"unlocked luks volume at:65536: ext inside" in capsysbinary.readouterr().err
    expected = dict(line.split()[::-1] for line in (FIXTURES / "luks2.sha256").read_text(encoding="utf-8").splitlines())
    cli.main(["cat", str(disk), "-v", "at:65536", "/luks-known.txt"])
    assert hashlib.sha256(capsysbinary.readouterr().out).hexdigest() == expected["luks-known.txt"]


def test_gui_unlocks_a_volume_at_an_offset(luks_image, tmp_path, env, server):  # noqa: F811
    from test_gui import vol_url

    disk = tmp_path / "offset.img"
    disk.write_bytes(bytes(65536) + luks_image.read_bytes())
    server.json("POST", "/api/disks", {"name": "atluks", "url": str(disk)}, expect=201)
    route = vol_url("atluks", "at:65536", "unlock")
    assert server.json("POST", route, {"passphrase": "wrong"}, expect=422)["code"] == "bad_key"
    server.json("POST", route, {"passphrase": PASSPHRASE}, expect=200)
    job = server.json("POST", vol_url("atluks", "at:65536", "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    listed = server.json("GET", vol_url("atluks", "at:65536", "ls", path="/"))
    assert "luks-known.txt" in json.dumps(listed)


def test_a_luks_passphrase_is_taken_from_a_file_or_stdin_kept_out_of_the_process_list(luks_image, tmp_path, env,
                                                                                         capsysbinary, monkeypatch):  # noqa: F811
    """The engineering review's D-310 (2026-12-15): a BitLocker recovery password and a LUKS passphrase were taken
    only as arguments (--recovery-password, --passphrase), which other users read through ps, and --password-file and
    --password-stdin were refused for them. Both are taken now; the argument form still works, with a warning."""
    from cdexp import cli

    disk = tmp_path / "offset.img"
    disk.write_bytes(bytes(range(256)) * 256 + luks_image.read_bytes())
    secret = tmp_path / "passphrase.txt"
    secret.write_text(PASSPHRASE + "\n", encoding="utf-8")
    cli.main(["unlock", str(disk), "-v", "at:65536", "--password-file", str(secret)])
    assert b"unlocked luks volume at:65536" in capsysbinary.readouterr().err
    monkeypatch.setattr("sys.stdin", io.StringIO("wrong\n"))
    with pytest.raises(SystemExit, match="No valid keyslot found"):
        cli.main(["unlock", str(disk), "-v", "at:65536", "--password-stdin"])
    with pytest.raises(SystemExit):
        cli.main(["unlock", str(disk), "-v", "at:65536", "--passphrase", "wrong"])
    assert b"can be read by other users of this machine (ps)" in capsysbinary.readouterr().err


def test_password_files_and_stdin_as_windows_shells_write_them(tmp_path, monkeypatch):
    """The Windows x64 session's checks of D-310 (2026-12-16): a --password-file was read as strict UTF-8, so Windows
    PowerShell 5.1's Out-File (UTF-16 with a BOM) raised a traceback and its -Encoding utf8 (a BOM) put U+FEFF before a
    recovery password; --password-stdin took the ANSI code page and garbled a non-ASCII passphrase. Bytes now, with a
    UTF-8 or UTF-16 BOM honoured, else UTF-8, and a plain message where they are neither."""
    import types

    from cdexp import cli

    secret = "café-日本-pass"
    for raw in ((codecs := __import__("codecs")).BOM_UTF16_LE + (secret + "\r\n").encode("utf-16-le"),
                codecs.BOM_UTF8 + (secret + "\r\n").encode("utf-8"), (secret + "\n").encode("utf-8")):
        path = tmp_path / "pw.txt"
        path.write_bytes(raw)
        assert cli._read_password(types.SimpleNamespace(password_file=str(path), password_stdin=False)) == [secret]
    path.write_bytes("café".encode("cp1252"))                       # Set-Content's ANSI: not UTF-8
    with pytest.raises(SystemExit, match="not readable as UTF-8"):
        cli._read_password(types.SimpleNamespace(password_file=str(path), password_stdin=False))
    monkeypatch.setattr("sys.stdin", types.SimpleNamespace(buffer=io.BytesIO((secret + "\r\n").encode("utf-8"))))
    assert cli._read_password(types.SimpleNamespace(password_file=None, password_stdin=True)) == [secret]
