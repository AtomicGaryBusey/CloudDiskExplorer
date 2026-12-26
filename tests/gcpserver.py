"""A Google Cloud reader's block server on this computer, with a certificate like the one a real one makes (gcp.MAKE_KEY)."""

import base64
import datetime
import secrets
import ssl
import tempfile
import threading
from pathlib import Path

from cdexp import gcptls
from cdexp.gcp_reader import make_server, tls_context

PROJECT, ZONE = "case-42", "europe-west1-b"


def make_certificate(vm: str, hours: float, *, name=None, curve=None, ca=False, use=None, begins=-24.0, signer=None):
    """(certificate, private key), both PEM, as gcp.MAKE_KEY makes them; or with one thing about it changed."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key, who = ec.generate_private_key(curve or ec.SECP256R1()), x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cdexp reader")])
    now = datetime.datetime.now(datetime.timezone.utc)
    names = [x509.DNSName(n) for n in name or [gcptls.name_of(vm)]]
    made = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now + datetime.timedelta(hours=begins))
            .not_valid_after(now + datetime.timedelta(hours=hours))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([use or ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(signer or key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    return (made.public_bytes(pem).decode("ascii"),
            key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii"))


def as_published(certificate: str) -> str:
    """A certificate as a reader gives it to Google: base64 of its DER."""
    return base64.b64encode(ssl.PEM_cert_to_DER_cert(certificate)).decode("ascii")


def tls(certificate: str, key: str, client: str):
    """The server's context, made from files as on the VM; the files are gone afterwards."""
    with tempfile.TemporaryDirectory() as folder:
        cert_file, key_file, client_file = (Path(folder) / name for name in ("certificate", "key", "client"))
        cert_file.write_text(certificate, encoding="ascii")
        key_file.write_text(key, encoding="ascii")
        client_file.write_text(client, encoding="ascii")
        return tls_context(str(cert_file), str(key_file), str(client_file))


KEPT = {}       # port: what this computer keeps of the reader served there


def any_server(port):
    """A client's context with the client certificate of the reader served there, that does not look at the server's."""
    reader = KEPT[port]
    made = gcptls.context(reader.certificate, reader.client)
    made.check_hostname, made.verify_mode = False, ssl.CERT_NONE
    return made


def serve(by_id, vm="cdexp-snap-vm", token=None, project=PROJECT, zone=ZONE, number="77", port=0, **options):
    """(the running server, what this computer keeps of it)."""
    token = token or secrets.token_urlsafe(32)
    certificate, key = make_certificate(vm, 8)
    client, client_key = gcptls.make_client(8)
    server = make_server(str(by_id), port, token, tls(certificate, key, client), host="127.0.0.1", **options)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    kept = KEPT[server.server_address[1]] = gcptls.Reader(project, zone, vm, number, token, certificate, client + client_key)
    return server, kept


def stop(server) -> None:
    server.shutdown()
    server.server_close()
