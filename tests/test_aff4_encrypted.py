"""Encrypted AFF4 containers (cdexp/aff4.py's Aff4Decrypted) that pyaff4 0.34 wrote (tests/fixtures/make-aff4-encrypted.py):
an aff4:EncryptedStream of AES-XTS chunks, its key under a password key bag and a certificate key bag, holding a
logical image. one-bevy.aff4's files against pyaff4's reading of them; two-bevies.aff4's (pyaff4 does not read back
its own stream past the first bevy) against what was written."""

import base64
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
EXPECTED = json.loads((FIXTURES / "aff4-encrypted.json").read_text(encoding="utf-8"))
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
    assert "its password or its certificate's private key (--keyfile KEY.pem) is needed" in str(refused.value.code)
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


# -- the certificate key bag: the test private key the fixture's script made for these containers ------------------

def _keys():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    der = base64.b64decode(EXPECTED["test_private_key_der_base64"])
    key = serialization.load_der_private_key(der, password=None)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    sealed = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                               serialization.BestAvailableEncryption(b"key passphrase"))
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    curve = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return der, pem, sealed, other, curve


@pytest.mark.parametrize("name", ["one-bevy.aff4", "two-bevies.aff4"])
def test_the_certificates_private_key_opens_it(made, name):
    der, pem, sealed, other, curve = _keys()
    for key in (der, pem):                 # a decrypted container owns its file: one each
        inner = aff4.Aff4Decrypted(open(made / name, "rb"), name, private_key=key)
        assert inner.describe().endswith("unlocked with a certificate's private key)")
        fs = open_archive(inner)
        assert {m.stored: hashlib.sha256(fs.open(m).read()).hexdigest() for m in fs.members()} == \
            {k: v["sha256"] for k, v in EXPECTED[name].items()}
        inner.close()
    with open(made / name, "rb") as fh:
        with pytest.raises(aff4.Aff4Locked, match="opens none of"):
            aff4.Aff4Decrypted(fh, name, private_key=other)
        with pytest.raises(aff4.Aff4Error, match="itself encrypted"):
            aff4.Aff4Decrypted(fh, name, private_key=sealed)
        with pytest.raises(aff4.Aff4Error, match="not an RSA key"):
            aff4.Aff4Decrypted(fh, name, private_key=curve)


def test_a_container_with_only_a_certificate_key_bag_asks_for_the_private_key(made, tmp_path):
    path = _rewritten(made, tmp_path, lambda t: t.replace("a aff4:PasswordWrappedKeyBag", "a aff4:SomeOtherKeyBag"))
    der = _keys()[0]
    with open(path, "rb") as fh:
        with pytest.raises(aff4.Aff4Locked, match=r"its certificate's private key \(--keyfile KEY.pem\) is needed"):
            aff4.Aff4Decrypted(fh, "certificate only")
        with pytest.raises(aff4.Aff4Locked, match="no password key bag"):
            aff4.Aff4Decrypted(fh, "certificate only", PASSWORD)
        assert aff4.Aff4Decrypted(fh, "certificate only", private_key=der).size > 0


def test_unlock_with_a_key_file(env, made, tmp_path, capsys):  # noqa: F811
    der = _keys()[0]
    key_path = tmp_path / "key.der"
    key_path.write_bytes(der)
    path = str(made / "one-bevy.aff4")
    cli.main(["unlock", path, "-v", "image", "--keyfile", str(key_path)])
    assert "private key saved to" in capsys.readouterr().err
    assert cli.load_keys(path)["image"] == {"keyfile": der}
    disk = cli.open_any(path, cli.load_keys(path))
    assert "unlocked with a certificate's private key" in disk.describe()
    disk.close()
    plain = tmp_path / "plain.img"
    plain.write_bytes(bytes(1 << 20))
    with pytest.raises(SystemExit, match="--keyfile with -v image is for an image encrypted to a certificate"):
        cli.main(["unlock", str(plain), "-v", "image", "--keyfile", str(key_path)])


def test_gui_unlocks_with_a_key_file(made, env, server):  # noqa: F811
    der, _, sealed, other, _ = _keys()
    server.json("POST", "/api/disks", {"name": "gui-aff4-key", "url": str(made / "two-bevies.aff4")}, expect=201)
    server.json("GET", "/api/disks/gui-aff4-key", expect=423)
    route = "/api/disks/gui-aff4-key/unlock-image"
    assert server.json("POST", route, {"keyfile_base64": base64.b64encode(other).decode()},
                       expect=422)["code"] == "bad_key"
    assert server.json("POST", route, {"keyfile_base64": base64.b64encode(sealed).decode()},
                       expect=422)["code"] == "unsupported"
    assert server.json("POST", route, {"keyfile_base64": "a", "password": "x"}, expect=400)["code"] == "bad_request"
    server.json("POST", route, {"keyfile_base64": base64.b64encode(der).decode(), "save": False}, expect=200)
    assert "unlocked with a certificate's private key" in json.dumps(server.json("GET", "/api/disks/gui-aff4-key"))
    assert "image" not in cli.load_keys("gui-aff4-key")          # save: false keeps it in memory only


def test_no_part_of_a_refused_key_reaches_the_response_the_case_record_or_stderr(made, env, server, capfd,  # noqa: F811
                                                                                tmp_path):
    """The Codex lead's note on MCP adc7737 (2026-12-12): a key arrives as bytes, and the GUI's redactor holds text, so a
    key's refusal must be fixed text. A key file made to fail parsing, holding a marker, is refused; the marker is in
    none of the GUI's answer, the case record or stderr."""
    from cdexp import case

    marker = "CDEXPKEYMARKER7f3a9c"
    bogus = (f"-----BEGIN PRIVATE KEY-----\n{marker}{'A' * 40}\n-----END PRIVATE KEY-----\n").encode()
    cli.main(["case", "open", str(tmp_path / "case")])
    try:
        server.json("POST", "/api/disks", {"name": "gui-aff4-mark", "url": str(made / "two-bevies.aff4")}, expect=201)
        answer = server.json("POST", "/api/disks/gui-aff4-mark/unlock-image",
                             {"keyfile_base64": base64.b64encode(bogus).decode(), "save": False}, expect=422)
    finally:
        cli.main(["case", "close"])
    assert answer["code"] == "unsupported" and "this key file cannot be used" in answer["error"]
    assert marker not in json.dumps(answer)
    record = (tmp_path / "case" / case.RECORD).read_text(encoding="utf-8")
    assert "unlock-image" in record and marker not in record
    out, err = capfd.readouterr()
    assert marker not in out and marker not in err


@pytest.mark.parametrize("kind", ["ValueError", "UnsupportedAlgorithm"])
def test_a_parsers_own_message_holding_key_bytes_reaches_no_output(made, env, server, capfd, tmp_path,  # noqa: F811
                                                                   monkeypatch, kind):
    """The Codex lead's verdict on 2281d58e (2026-12-12): prove the original leak would be caught. The parser is made
    to raise its own exception carrying a marker (as if its message quoted the key); the marker reaches none of the
    GUI's answer, the case record and stdout/stderr."""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization

    from cdexp import case

    marker = "CDEXPPARSERMARKER51d2e8"
    error = ValueError(marker) if kind == "ValueError" else UnsupportedAlgorithm(marker)

    def parser(data, password=None, *args, **kwargs):
        raise error
    monkeypatch.setattr(serialization, "load_pem_private_key", parser)
    key = b"-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n"
    cli.main(["case", "open", str(tmp_path / "case")])
    try:
        server.json("POST", "/api/disks", {"name": f"gui-aff4-{kind}", "url": str(made / "two-bevies.aff4")},
                    expect=201)
        answer = server.json("POST", f"/api/disks/gui-aff4-{kind}/unlock-image",
                             {"keyfile_base64": base64.b64encode(key).decode(), "save": False}, expect=422)
    finally:
        cli.main(["case", "close"])
    assert answer["code"] == "unsupported" and marker not in json.dumps(answer)
    assert marker not in (tmp_path / "case" / case.RECORD).read_text(encoding="utf-8")
    out, err = capfd.readouterr()
    assert marker not in out and marker not in err


def test_unlock_saves_the_password_of_an_encrypted_aff4_given_as_a_composite(env, made, tmp_path, capsys,
                                                                              monkeypatch):  # noqa: F811
    """The engineering review's D-707 (2026-12-15): `unlock -v image` sniffs qcow2, AFF4 and AD1 only for a plain
    source; through a composite one (parts:, inner:, ...) the keyless open raised Aff4Locked (or QcowLocked,
    Ad1Locked), which it did not catch, so it exited before any password was read or saved. The same loop runs."""
    import zipfile

    held = tmp_path / "held.zip"                                  # an encrypted AFF4 kept in a ZIP: inner:
    with zipfile.ZipFile(held, "w", zipfile.ZIP_STORED) as z:
        z.write(made / "two-bevies.aff4", "case/two-bevies.aff4")
    source = f"inner:{held}#/case/two-bevies.aff4"
    monkeypatch.setattr("sys.stdin", io.StringIO(PASSWORD + "\n"))
    cli.main(["unlock", source, "-v", "image", "--password-stdin"])
    err = capsys.readouterr().err
    assert "unlocked: encrypted AFF4 container" in err and "password saved to" in err
    disk = cli.open_any(source, cli.load_keys(source))
    try:
        assert "unlocked with its password" in disk.describe()
    finally:
        disk.close()


def test_an_encrypted_aff4_opened_transient_or_inner_can_be_unlocked(made, env, server):  # noqa: F811
    """The engineering review's D-808 (2026-12-15): a transient disk or an open-inner image that was encrypted was
    removed on its 423 image_locked, so unlock-image answered 404 no_disk: it could never be unlocked. It stays now."""
    import zipfile

    locked = server.json("POST", "/api/disks", {"name": "mem-aff4", "url": str(made / "one-bevy.aff4"),
                                                "transient": True}, expect=423)
    assert locked["code"] == "image_locked"
    assert "mem-aff4" in {d["name"] for d in server.json("GET", "/api/disks")}
    server.json("POST", "/api/disks/mem-aff4/unlock-image", {"password": PASSWORD, "save": False}, expect=200)
    assert server.json("GET", "/api/disks/mem-aff4")["volumes"]

    # The same inside a ZIP on a saved disk's volume: open-inner keeps it, to be unlocked by the name it says
    evidence = made / "holder.zip"
    with zipfile.ZipFile(evidence, "w") as z:
        z.write(made / "one-bevy.aff4", "images/one-bevy.aff4")
    server.json("POST", "/api/disks", {"name": "holder", "url": str(evidence)}, expect=201)
    label = server.json("GET", "/api/disks/holder")["volumes"][0]["label"]
    job = server.json("POST", f"/api/disks/holder/volumes/{label}/index", {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    locked = server.json("POST", f"/api/disks/holder/volumes/{label}/open-inner", {"path": "/images/one-bevy.aff4"},
                         expect=423)
    inner = next(d["name"] for d in server.json("GET", "/api/disks") if d["name"].startswith("inner-"))
    assert locked["code"] == "image_locked" and inner in locked["error"]
    server.json("POST", f"/api/disks/{inner}/unlock-image", {"password": PASSWORD, "save": False}, expect=200)
    assert server.json("GET", f"/api/disks/{inner}")["volumes"]
