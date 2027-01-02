"""Makes tests/fixtures/aff4-encrypted.tar.gz: encrypted AFF4 containers (AFF4 Standard v1.2) written by pyaff4 0.34
(Apache 2.0; the AFF4 project's Python implementation) with Container.createURN(encryption=True), and
aff4-encrypted.json: their test password (made here; not a secret) and what the files inside hold.

Each holds an aff4:EncryptedStream (512-byte chunks, AES-XTS with each chunk's number as the tweak, stored in bevies
like an ImageStream's) and two key bags for its key: an aff4:PasswordWrappedKeyBag (PBKDF2-HMAC-SHA256 of the
password, salt and iterations; the key wrapped with RFC 3394 AES key wrap) and an aff4:PublicKeyEncryptedKeyBag (RSA
OAEP, SHA-256 with MGF1-SHA-1, to a certificate made here). The decrypted stream is another AFF4 container, a logical
image. The certificate's private key is a test key made by this script for these containers and nothing else: it is
kept in the json, as base64 DER (not PEM), so the tests can open them with it.

  - one-bevy.aff4: three files, the encrypted stream within its first bevy (2,048 chunks of 512 bytes, 1 MiB); what
    the files hold is pyaff4's reading of them back with the password, the same as what was written;
  - two-bevies.aff4: one file of 1.2 MB of random bytes, so the encrypted stream runs into a second bevy. pyaff4 0.34
    does not read this back (its own reading fails to decompress the inner stream past the first bevy: measured,
    every size up to 1.0 MB reads back, 1.2 MB does not), so what it holds is what was written.

    docker run --rm -v "$PWD/tests/fixtures:/out" cdexp-pyaff4 python /out/make-aff4-encrypted.py
"""

import base64
import datetime
import hashlib
import io
import json
import os
import random
import tarfile
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pyaff4 import container, data_store, rdfvalue

PASSWORD = "cdexp-test-aff4-encrypted"
FILES = [("/evidence/note.txt", b"an encrypted container's first file\n" * 30),
         ("/evidence/random.bin", random.Random(20261024).getrandbits(8 * 600000).to_bytes(600000, "little")),
         ("/empty.txt", b"")]
TWO_BEVIES = [("/evidence/large.bin", random.Random(20261025).getrandbits(8 * 1200000).to_bytes(1200000, "little"))]


def certificate(folder):
    """A self-signed certificate's path, and its private key (DER)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cdexp test certificate")])
    now = datetime.datetime(2026, 10, 24)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(4242).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    path = os.path.join(folder, "cert.pem")
    with open(path, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    der = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    return path, der


def make(path, files, cert):
    urn = rdfvalue.URN.FromFileName(path)
    with data_store.MemoryDataStore() as resolver:
        with container.Container.createURN(resolver, urn, encryption=True) as volume:
            volume.setPassword(PASSWORD)
            volume.setPublicKeyCert(cert)
            logical = volume.getChildContainer()
            for name, data in files:
                logical.writeLogical(name, io.BytesIO(data), len(data))
    return urn


def read_back(urn):
    back = {}
    with container.Container.openURNtoContainer(urn) as volume:
        volume.setPassword(PASSWORD)
        child = volume.getChildContainer()
        for image in child.images():
            with child.resolver.AFF4FactoryOpen(image.urn) as fd:
                data = fd.Read(fd.Size())
            back[str(image.name())] = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    return back


def main():
    work = tempfile.mkdtemp()
    cert, private_key = certificate(work)
    one = make(os.path.join(work, "one-bevy.aff4"), FILES, cert)
    back = read_back(one)
    for name, data in FILES:
        assert back[name]["sha256"] == hashlib.sha256(data).hexdigest(), name
    make(os.path.join(work, "two-bevies.aff4"), TWO_BEVIES, cert)
    written = {name: {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()} for name, data in TWO_BEVIES}
    with tarfile.open("/out/aff4-encrypted.tar.gz", "w:gz") as tar:
        for name in ("one-bevy.aff4", "two-bevies.aff4"):
            tar.add(os.path.join(work, name), arcname=name)
    with open("/out/aff4-encrypted.json", "w", encoding="utf-8") as fh:
        json.dump({"password": PASSWORD, "one-bevy.aff4": back, "two-bevies.aff4": written,
                   "test_private_key_der_base64": base64.b64encode(private_key).decode()}, fh, indent=1, sort_keys=True)
        fh.write("\n")
    print(json.dumps(back, indent=1))


main()
