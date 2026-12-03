"""HTTPS sessions share one SSL context (cdexp/blob.py, tls_context). Without it urllib3 made a context per new
connection and loaded the trust store into it each time: on Windows 11 x64 (python.org's build, OpenSSL 3.0) about
0.3 s of CPU a connection, 90% of a new connection's cost (measured by the Windows x86 session, 2026-12-03). Here a
local HTTPS server with a test authority shows that three new sessions verify against the one context and load no
store again."""

import datetime
import http.server
import ssl
import threading

import pytest

from cdexp import blob

x509 = pytest.importorskip("cryptography.x509")


def _authority_and_server_cert(tmp_path):
    import ipaddress

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cdexp test authority")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(1).not_valid_before(now - datetime.timedelta(days=1))
          .not_valid_after(now + datetime.timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                       content_commitment=False, key_encipherment=False, data_encipherment=False,
                                       key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(2)
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                           critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    cert, keyfile = tmp_path / "server.pem", tmp_path / "server.key"
    cert.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    return ca.public_bytes(serialization.Encoding.PEM).decode(), cert, keyfile


class _Hello(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "5")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(b"hello")

    def log_message(self, *args):
        pass


def test_new_sessions_share_one_context_and_load_no_trust_store_again(tmp_path, monkeypatch):
    authority, cert, key = _authority_and_server_cert(tmp_path)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Hello)
    served = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    served.load_cert_chain(cert, key)
    server.socket = served.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    loads = []
    real_default, real_verify = ssl.SSLContext.load_default_certs, ssl.SSLContext.load_verify_locations
    try:
        trusted = ssl.create_default_context(cadata=authority)    # the process's one context, trusting the test CA
        monkeypatch.setattr(blob, "_TLS", trusted)
        monkeypatch.setattr(ssl.SSLContext, "load_default_certs",
                            lambda self, *a, **k: (loads.append("default"), real_default(self, *a, **k))[1])
        monkeypatch.setattr(ssl.SSLContext, "load_verify_locations",
                            lambda self, *a, **k: (loads.append("verify"), real_verify(self, *a, **k))[1])
        for _ in range(3):                                         # as three new reader threads would
            with blob.http_session() as session:
                response = session.get(f"https://127.0.0.1:{server.server_address[1]}/", timeout=10)
                assert response.status_code == 200 and response.content == b"hello"
        assert loads == []                                         # no store loaded per connection
        monkeypatch.setattr(blob, "_TLS", None)                    # the real context: certifi's bundle
        with blob.http_session() as other:                         # and an unknown authority is still refused
            with pytest.raises(Exception, match="(?i)certificate|SSL"):
                other.get(f"https://127.0.0.1:{server.server_address[1]}/", timeout=10)
    finally:
        server.shutdown()
        server.server_close()
