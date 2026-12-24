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
    # an offset with no encrypted volume is refused (an APFS container or ZFS pool there: tests/test_at_offset.py)
    with pytest.raises(SystemExit, match="volume at:0 is not BitLocker or LUKS encrypted$"):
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


def _without_first_header(luks_image, tmp_path, change=None):
    """The volume with its first LUKS2 header (16 KiB: the binary part and the JSON) written over with zeros."""
    data = bytearray(luks_image.read_bytes())
    data[:16384] = bytes(16384)
    if change:
        change(data)
    image = tmp_path / "no-first-header.img"
    image.write_bytes(data)
    return image


def test_a_luks2_volume_is_known_and_opened_by_its_second_header(luks_image, tmp_path, capsys):
    """Its first header written over: it was listed as an empty disk. cryptsetup opens it by the second."""
    from cdexp import cli
    from cdexp.disk import encryption_of
    from cdexp.disk import open_source as open_image

    image = _without_first_header(luks_image, tmp_path)
    vol, = volumes(open_image(str(image)))
    assert "known by its second header at byte 16384" in vol.description
    assert encryption_of(vol, [vol]) == ("luks", {})
    locked = get_volume(open_image(str(image)), "0")
    assert locked.encryption == "luks" and not locked.unlocked and locked.fs is None
    opened = get_volume(open_image(str(image)), "0", keys={"0": {"passphrase": PASSPHRASE}})
    assert opened.unlocked and opened.fs_type == "ext"
    assert opened.fs.get("/luks-known.txt").open().read() == b"azvhd luks known content\n"
    cli.main(["info", str(image)])
    assert "luks (locked)" in capsys.readouterr().out


def test_a_second_luks_header_that_is_not_whole_or_is_an_older_volumes_is_not_taken(luks_image, tmp_path):
    from cdexp.disk import luks_by_second_header
    from cdexp.disk import open_source as open_image

    def broken(data):
        data[16384 + 5000] ^= 1                 # in its JSON: the checksum no longer fits

    vol, = volumes(open_image(str(_without_first_header(luks_image, tmp_path, broken))))
    assert "second header" not in vol.description
    # with the first header there, the second is not asked about
    assert luks_by_second_header(io.BytesIO(luks_image.read_bytes())) is None
    # formatted since: the file system there now is what is listed and opened
    old = luks_image.read_bytes()

    def formatted(data):
        plain = get_volume(open_image(str(luks_image)), "0", keys={"0": {"passphrase": PASSPHRASE}}).fh
        plain.seek(0)
        now = bytearray(plain.read(2 << 20))
        data[:len(now)] = now
        data[16384:32768] = old[16384:32768]

    vol = get_volume(open_image(str(_without_first_header(luks_image, tmp_path, formatted))), "0")
    assert vol.fs_type == "ext" and vol.encryption is None and luks_by_second_header(vol.fh) == 16384


def test_a_crafted_luks_header_is_refused_before_its_sizes_are_used(luks_image, tmp_path):
    """crypto-inventory read a header without the check unlock makes: a size of 0 read the whole volume to memory."""
    from cdexp import cryptoinv
    from cdexp.disk import check_luks_header, open_source

    data = bytearray(luks_image.read_bytes())
    image = tmp_path / "size-0.img"

    def rows():
        image.write_bytes(data)
        inv = cryptoinv.Inventory(None)
        cryptoinv.disk_encryption(inv, open_source(str(image)))
        return inv.rows

    whole = rows()
    data[8:16] = bytes(8)                       # the first header's size
    by_second, *more = rows()                      # the second one is whole, and is used, as cryptsetup does
    assert "read by the second" in by_second.pop("note")
    assert [by_second, *more] == [{key: value for key, value in whole[0].items() if key != "note"}, *whole[1:]]
    data[16384 + 8:16384 + 16] = bytes(8)       # and the second's
    assert [row["note"] for row in rows()] == ["its encryption header not read: UnlockError"]

    def decoy(data):                            # one that is not whole, before the one that is
        data[32768:49152] = data[16384:32768]
        data[16384 + 8:16384 + 16] = (1 << 40).to_bytes(8, "big")

    with pytest.raises(UnlockError, match="at byte 16384 is not whole"):
        check_luks_header(io.BytesIO(_without_first_header(luks_image, tmp_path, decoy).read_bytes()))


def test_a_second_luks_header_at_another_place_than_the_first_says_is_refused(luks_image):
    """dissect goes by the second header wherever it finds one: its size was checked only where the first one says it is."""
    from cdexp.disk import check_luks_header

    check_luks_header(io.BytesIO(luks_image.read_bytes()))
    data = bytearray(luks_image.read_bytes())
    data[32768:49152] = data[16384:32768]
    data[8:16] = (32768).to_bytes(8, "big")
    data[16384 + 8:16384 + 16] = bytes(8)       # the decoy's size
    with pytest.raises(UnlockError, match="at byte 16384, and the first one says that its own is at byte 32768"):
        check_luks_header(io.BytesIO(bytes(data)))


def _with_header(data, at, change):
    """Change the 16 KiB LUKS2 header at `at` in place and make its checksum right again."""
    raw = bytearray(data[at:at + 16384])
    change(raw)
    raw[448:512] = bytes(64)
    raw[448:480] = hashlib.sha256(raw).digest()
    data[at:at + 16384] = raw


@pytest.mark.parametrize("damaged, said", [(0, "the first LUKS2 header is not whole: read by the second, at byte 16384"),
                                           (16384, "the second LUKS2 header, at byte 16384, is not whole: read by the first"),
                                           (None, None)])
def test_a_luks2_volume_with_one_damaged_header_opens_by_the_other(luks_image, tmp_path, capsys, monkeypatch, damaged, said):
    """dissect goes by the second header, whole or not: with a damaged one the right key did not unlock the volume."""
    from cdexp import cli, cryptoinv
    from cdexp.disk import open_source

    monkeypatch.setenv("CDEXP_CONFIG_DIR", str(tmp_path / "config"))
    data = bytearray(luks_image.read_bytes())
    if damaged is not None:
        data[damaged + 4096:damaged + 4600] = b"\xFF" * 504
    image = tmp_path / "one.img"
    image.write_bytes(data)
    vol = get_volume(open_source(str(image)), "0", keys={"0": {"passphrase": PASSPHRASE}})
    assert vol.fs_type == "ext" and vol.header_note == said
    assert vol.fs.get("/luks-known.txt").open().read() == b"azvhd luks known content\n"
    inv = cryptoinv.Inventory(None)
    cryptoinv.disk_encryption(inv, open_source(str(image)))
    assert inv.rows[0]["algorithm"] == "LUKS aes-xts-plain64" and inv.rows[0]["note"] == said


def test_the_newer_of_two_whole_luks2_headers_is_taken_and_a_stray_one_is_not(luks_image):
    from cdexp.disk import open_luks

    def newer(raw):
        raw[16:24] = (99).to_bytes(8, "big")
        raw[24:29] = b"newer"

    data = bytearray(luks_image.read_bytes())
    _with_header(data, 16384, newer)
    luks = open_luks(io.BytesIO(bytes(data)))
    assert luks.label == "newer" and "older than the second" in luks.cdexp_note
    data = bytearray(luks_image.read_bytes())
    _with_header(data, 0, newer)
    luks = open_luks(io.BytesIO(bytes(data)))
    assert luks.label == "newer" and luks.cdexp_note is None
    # one at a place that is not its own: an earlier use's, or crafted
    data = _without_magic(luks_image)
    data[32768:49152] = data[16384:32768]
    data[16384:32768] = bytes(16384)
    with pytest.raises(UnlockError):
        open_luks(io.BytesIO(bytes(data)))


def _without_magic(luks_image):
    return bytearray(6) + bytearray(luks_image.read_bytes())[6:]


def test_a_source_that_does_not_answer_is_not_a_damaged_luks_header(luks_image):
    from cdexp.blob import RemoteError
    from cdexp.disk import open_luks

    class Gone(io.BytesIO):
        def read(self, n=-1):
            if self.tell() < 16384:
                raise RemoteError("503 Service Unavailable")
            return super().read(n)

    with pytest.raises(RemoteError):
        open_luks(Gone(luks_image.read_bytes()))
