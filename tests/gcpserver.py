"""A Google Cloud reader's block server on this computer, with the certificate a real one gets (cdexp/gcptls.py)."""

import secrets
import ssl
import tempfile
import threading
from pathlib import Path

from cdexp import gcptls
from cdexp.gcp_reader import make_server, tls_context

PROJECT, ZONE = "case-42", "europe-west1-b"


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
    certificate, key = gcptls.make_certificate(vm, 8)
    client, client_key = gcptls.make_client(8)
    server = make_server(str(by_id), port, token, tls(certificate, key, client), host="127.0.0.1", **options)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    kept = KEPT[server.server_address[1]] = gcptls.Reader(project, zone, vm, number, token, certificate, client + client_key)
    return server, kept


def stop(server) -> None:
    server.shutdown()
    server.server_close()
