"""Encrypted AFF4 containers (cdexp/aff4.py's Aff4Decrypted) that pyaff4 0.34 wrote (tests/fixtures/make-aff4-encrypted.py):
an aff4:EncryptedStream of AES-XTS chunks, its key under a password key bag and a certificate key bag, holding a
logical image. one-bevy.aff4's files against pyaff4's reading of them; two-bevies.aff4's (pyaff4 does not read back
its own stream past the first bevy) against what was written."""

import hashlib
import io
import json
import tarfile
import zipfile
from pathlib import Path

import pytest

from cdexp import aff4, cli
from cdexp.archive import open_archive
from test_gui import env, server  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"
EXPECTED = json.loads((FIXTURES / "aff4-encrypted.json").read_text())
PASSWORD = EXPECTED["password"]          # a test password made by the fixture's script, not a secret


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    folder = tmp_path_factory.mktemp("aff4e")
    with tarfile.open(FIXTURES / "aff4-encrypted.tar.gz") as tar:
        tar.extractall(folder, filter="data")
    return folder


@pytest.mark.parametrize("name", ["one-bevy.aff4", "two-bevies.aff4"])
def test_decrypted_with_the_password_the_files_are_what_was_written(made, name):
    with open(made / name, "rb") as fh:
        assert aff4.is_encrypted(fh)
        with pytest.raises(aff4.Aff4Encrypted):
            aff4.Aff4Disk(fh, name)
        for password in (None, "not it"):       # refused by name, never ciphertext read as a container
            with pytest.raises(aff4.Aff4Locked):
                aff4.Aff4Decrypted(fh, name, password)
        inner = aff4.Aff4Decrypted(fh, name, PASSWORD)
        assert inner.describe() == ("encrypted AFF4 container (AES-128-XTS; key bags: certificate, password; "
                                    "unlocked with its password)")
        fs = open_archive(inner)
        got = {m.stored: fs.open(m).read() for m in fs.members()}
        assert {k: {"size": len(v), "sha256": hashlib.sha256(v).hexdigest()} for k, v in got.items()} == EXPECTED[name]


def test_unlock_saves_the_password_and_the_files_open(env, made, capsys, monkeypatch):  # noqa: F811
    path = str(made / "two-bevies.aff4")
    with pytest.raises(SystemExit) as refused:
        cli.main(["info", path])
    assert "its password is needed" in str(refused.value.code)      # said, and a failing exit
    monkeypatch.setattr("sys.stdin", io.StringIO(PASSWORD + "\n"))
    cli.main(["unlock", path, "-v", "image", "--password-stdin"])
    capsys.readouterr()
    cli.main(["info", path])
    out = capsys.readouterr().out
    assert "encrypted AFF4 container (AES-128-XTS" in out and "AFF4 logical image (AFF4-L)" in out
    disk = cli.open_any(path, cli.load_keys(path))
    fs = open_archive(disk)
    data = fs.open(fs.members()[0]).read()
    assert hashlib.sha256(data).hexdigest() == EXPECTED["two-bevies.aff4"]["/evidence/large.bin"]["sha256"]
    disk.close()


def test_gui_unlocks_an_encrypted_aff4(made, env, server):  # noqa: F811
    """The GUI asks for its password as for a LUKS qcow2 (423 image_locked), checks it by opening the container, and
    saves it as `cdexp unlock -v image` does; a wrong one counts against the disk."""
    server.json("POST", "/api/disks", {"name": "gui-aff4", "url": str(made / "one-bevy.aff4")}, expect=201)
    body = server.json("GET", "/api/disks/gui-aff4", expect=423)
    assert body["code"] == "image_locked" and "encrypted AFF4 container" in body["error"]
    assert body["unlock"] == "cdexp unlock gui-aff4 -v image"
    assert server.json("POST", "/api/disks/gui-aff4/unlock-image", {"password": "wrong-guess"},
                       expect=422)["code"] == "bad_key"
    server.json("POST", "/api/disks/gui-aff4/unlock-image", {"password": PASSWORD}, expect=200)
    opened = json.dumps(server.json("GET", "/api/disks/gui-aff4"))
    assert "encrypted AFF4 container (AES-128-XTS" in opened and "AFF4 logical image (AFF4-L)" in opened
    bodies = b"".join(server.bodies)
    assert PASSWORD.encode() not in bodies and b"wrong-guess" not in bodies


def _rewritten(made, tmp_path, change):
    src = zipfile.ZipFile(made / "one-bevy.aff4")
    out_path = tmp_path / "changed.aff4"
    with zipfile.ZipFile(out_path, "w") as out:
        for info in src.infolist():
            data = src.read(info)
            if info.filename == "information.turtle":
                data = change(data.decode()).encode()
            out.writestr(info, data)
        out.comment = src.comment
    return out_path


@pytest.mark.parametrize("change, error", [
    (lambda t: t.replace("aff4:iterations 147256", "aff4:iterations 1000000000"), "past what this reads"),
    (lambda t: t.replace("aff4:keySizeInBytes 32", "aff4:keySizeInBytes 64"), "this reads 32"),
    (lambda t: t.replace("a aff4:PasswordWrappedKeyBag", "a aff4:SomeOtherKeyBag"), "no password key bag"),
    (lambda t: t.replace("aff4:chunkSize 512", "aff4:chunkSize 4096"), "this reads 512-byte ones"),
    (lambda t: t.replace("aff4:keyBag ", "aff4:keyBag " + "".join(
        f"<aff4://bag{n}>, " for n in range(aff4.MAX_PASSWORD_BAGS))) + "".join(
        f"<aff4://bag{n}> a aff4:PasswordWrappedKeyBag .\n" for n in range(aff4.MAX_PASSWORD_BAGS)),
     "this tries at most"),
])
def test_what_is_not_read_is_refused_by_name(made, tmp_path, change, error):
    """More key-derivation work than this does (per key bag, or in key bags), keys other than AES-128-XTS's, only a
    certificate's key bag (its private key is needed), and chunks other than 512 bytes are each refused, not guessed
    at."""
    with open(_rewritten(made, tmp_path, change), "rb") as fh:
        with pytest.raises(aff4.Aff4Error, match=error):
            aff4.Aff4Decrypted(fh, "changed", PASSWORD)


def test_a_container_encrypted_inside_an_encrypted_one_is_refused_by_name(made, monkeypatch):
    """Not asked for a password a second time: the one given opened the outer container."""
    real = aff4.Aff4LogicalImage
    monkeypatch.setattr(aff4, "is_aff4", lambda fh: True)
    calls = []

    def disk(fh, name="", more=()):
        calls.append(fh)
        raise aff4.Aff4Encrypted("an encrypted AFF4 container")
    monkeypatch.setattr(aff4, "Aff4Disk", disk)
    with pytest.raises(SystemExit, match="an encrypted container inside an encrypted container"):
        cli._open_aff4(str(made / "one-bevy.aff4"), open(made / "one-bevy.aff4", "rb"), password=PASSWORD)
    assert len(calls) == 2 and real is aff4.Aff4LogicalImage
