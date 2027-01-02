"""Apple disk images encrypted to a certificate (hdiutil create -certificate; tests/fixtures/make-dmg-certificate.sh):
opened with the certificate's private key (a test key made for these images, kept in dmg-certificate.json),
both-udzo.dmg's disk against macOS's reading of it, cert-udzo.dmg's files against the tree they were made from."""

import base64
import hashlib
import json
import tarfile
from pathlib import Path

import pytest

from cdexp import applecrypt, cli
from test_gui import env, server  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"
EXPECTED = json.loads((FIXTURES / "dmg-certificate.json").read_text(encoding="utf-8"))
KEY = base64.b64decode(EXPECTED["test_private_key_der_base64"])     # a test key made for these images only


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    folder = tmp_path_factory.mktemp("dmgcert")
    with tarfile.open(FIXTURES / "dmg-certificate.tar.xz") as tar:
        tar.extractall(folder, filter="data")
    return folder


def _other_key() -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    return rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def test_the_private_key_opens_both_images(made):
    disk = cli.open_any(str(made / "both-udzo.dmg"), {"image": {"keyfile": KEY}})
    data = disk.read()
    assert {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)} == EXPECTED["both-udzo.dmg"]
    assert "opened with a certificate's private key" in disk.describe()
    disk.close()
    password = cli.open_any(str(made / "both-udzo.dmg"), {"image": {"password": EXPECTED["password"]}})
    assert hashlib.sha256(password.read()).hexdigest() == EXPECTED["both-udzo.dmg"]["sha256"]   # the same key
    password.close()
    with open(made / "cert-udzo.dmg", "rb") as fh:
        header = applecrypt.read_header(fh)
    with pytest.raises(applecrypt.AppleCryptError, match="no passphrase key entry"):
        applecrypt.AppleCipher(header, EXPECTED["password"])
    with pytest.raises(applecrypt.WrongPassword, match="matches none of the image's certificate key entries"):
        applecrypt.AppleCipher(header, None, _other_key())
    with pytest.raises(applecrypt.AppleCryptError, match="not an RSA key|not a private key"):
        applecrypt.AppleCipher(header, None, b"not a key")


def test_unlock_with_a_key_file_and_read_the_files(env, made, tmp_path, capsysbinary):  # noqa: F811
    """cert-udzo.dmg has no password: the private key, given to `cdexp unlock -v image --keyfile`, is saved, and
    its files read as the tree they were made from."""
    key = tmp_path / "key.der"
    key.write_bytes(KEY)
    path = str(made / "cert-udzo.dmg")
    with pytest.raises(SystemExit):
        cli.main(["info", path])                             # locked: no key saved yet
    cli.main(["unlock", path, "-v", "image", "--keyfile", str(key)])
    assert b"private key saved to" in capsysbinary.readouterr().err
    for name, digest in EXPECTED["tree"].items():
        cli.main(["cat", path, "/" + name])
        assert hashlib.sha256(capsysbinary.readouterr().out).hexdigest() == digest, name


def test_gui_unlocks_with_a_key_file(made, env, server):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "gui-dmgcert", "url": str(made / "cert-udzo.dmg")}, expect=201)
    assert server.json("GET", "/api/disks/gui-dmgcert", expect=423)["code"] == "image_locked"
    route = "/api/disks/gui-dmgcert/unlock-image"
    assert server.json("POST", route, {"keyfile_base64": base64.b64encode(_other_key()).decode()},
                       expect=422)["code"] == "bad_key"
    server.json("POST", route, {"keyfile_base64": base64.b64encode(KEY).decode(), "save": False}, expect=200)
    assert "opened with a certificate's private key" in json.dumps(server.json("GET", "/api/disks/gui-dmgcert"))
