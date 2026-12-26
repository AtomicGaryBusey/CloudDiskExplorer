"""TLS to a Google Cloud reader (cdexp/gcptls.py): the certificate made for that reader is the only one believed, and
nothing passes in plain text. Real sockets on this computer and no Google Cloud: that the certificate and the key reach
a real VM is not shown here. (The Daybreak review's acf_f0cc9856.)"""

import json
import socket
import ssl
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest

import gcpserver
import portable
from cdexp import account, blob, cli, gcp, gcpmade, gcptls
from cdexp.blob import RemoteDisk, RemoteError

VM = "cdexp-snap-vm"
SOURCE = f"gcp://{gcpserver.PROJECT}/{gcpserver.ZONE}/{VM}/evidence?snapshot=1"
MARK = b"the evidence itself "


class Relay:
    """What takes the tunnel's local port and passes everything on, both ways: it keeps what it sees."""

    def __init__(self, port, change=None):
        self.target, self.change, self.seen, self.connections = port, change, bytearray(), 0
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            self.connections += 1
            server = socket.create_connection(("127.0.0.1", self.target))
            ended = []
            for one, other, answers in ((client, server, False), (server, client, True)):
                threading.Thread(target=self._pass, args=(one, other, answers, ended), daemon=True).start()

    def _pass(self, one, other, answers, ended):
        """One way. Its end is passed on, and both are closed when both ways have ended: closed at once, with bytes of the
        client's unread, the connection was reset, and on Windows the reader's refusal was lost with it (Codex)."""
        try:
            while data := one.recv(65536):
                self.seen += data
                other.sendall(self.change(data) if answers and self.change else data)
            other.shutdown(socket.SHUT_WR)
        except OSError:
            for each in (one, other):       # cut: neither way goes on
                try:
                    each.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        ended.append(1)                     # (list.append is one step: the second to come here sees both)
        if len(ended) == 2:
            one.close()
            other.close()

    def close(self):
        self.listener.close()


@pytest.fixture
def by_id(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.setattr(blob, "RETRIES", 2)
    folder = tmp_path / "by-id"
    folder.mkdir()
    (folder / "google-evidence").write_bytes(MARK * 40000)
    return folder


@pytest.fixture
def reader(by_id):
    server, kept = gcpserver.serve(by_id)
    yield server.server_address[1], kept
    gcpserver.stop(server)


def _open(port, kept, cache=None):
    return RemoteDisk(f"https://127.0.0.1:{port}/disk/evidence", auth=gcp.ReaderAuth(kept), cache_dir=cache)


def _tunnel(monkeypatch, port):
    class Tunnel:
        closed = []

        def __init__(self, vm, zone, project, timeout=240, log=None):
            self.port = port

        def close(self):
            self.closed.append(self)

    monkeypatch.setattr(gcp, "Tunnel", Tunnel)
    return Tunnel


def test_the_readers_own_certificate_is_believed(reader, monkeypatch, tmp_path):
    port, kept = reader
    tunnel = _tunnel(monkeypatch, port)
    assert gcp.wait_until_serving(tunnel(VM, "z", "p"), kept, timeout=30) == len(MARK) * 40000
    gcptls.save(kept)
    disk = gcp.open_reader(SOURCE, cache_dir=tmp_path / "cache")
    assert disk.read(len(MARK)) == MARK
    disk.close()


def test_a_relay_that_passes_everything_on_reads_none_of_it(reader):
    port, kept = reader
    relay = Relay(port)
    try:
        disk = _open(relay.port, kept)
        assert disk.read() == MARK * 40000          # it is let through: it has the port, and learns nothing
        disk.close()
        assert len(relay.seen) > len(MARK) * 40000
        for secret in (MARK, b"HTTP/1.1", b"X-Cdexp", b"/disk/evidence", kept.token.encode()):
            assert secret not in relay.seen, secret
    finally:
        relay.close()


def test_changed_bytes_are_refused_and_not_asked_for_again(reader):
    port, kept = reader
    # a TLS 1.3 application record is type 23; its last byte is of the tag that authenticates it
    relay = Relay(port, change=lambda d: d[:-1] + bytes([d[-1] ^ 1]) if d[0] == 23 else d)
    try:
        with pytest.raises(RemoteError, match="not authenticated"):
            _open(relay.port, kept)
        assert relay.connections == 1
    finally:
        relay.close()


@pytest.mark.parametrize("what", ["another key", "another reader's name"])
def test_another_certificate_is_refused_before_anything_is_asked(by_id, what, monkeypatch):
    server, theirs = gcpserver.serve(by_id)
    try:
        if what == "another key":           # of the same name, and even with the right token
            kept = replace(theirs, certificate=gcpserver.make_certificate(VM, 8)[0])
        else:                               # the very certificate, kept for another reader
            kept = replace(theirs, vm="cdexp-other-vm")
        relay = Relay(server.server_address[1])
        try:
            with pytest.raises(RemoteError, match="not authenticated"):
                _open(relay.port, kept)
            assert relay.connections == 1               # and it is not tried again
            with pytest.raises(gcp.GcpError, match="not authenticated"):
                gcp.wait_until_serving(_tunnel(monkeypatch, relay.port)(VM, "z", "p"), kept, timeout=30)
        finally:
            relay.close()
    finally:
        gcpserver.stop(server)


def _without_client(kept):
    made = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    made.load_verify_locations(cadata=kept.certificate)
    return made


def _another(by_id):
    server, kept = gcpserver.serve(by_id)
    gcpserver.stop(server)
    return kept.client


CLIENTS = {"none": None, "one made by somebody else": lambda _: "".join(gcptls.make_client(8)), "another reader's": _another,
           "an expired one": lambda _: "".join(gcptls.make_client(-30))}


@pytest.mark.parametrize("which", CLIENTS)
def test_only_this_readers_client_is_answered(by_id, which, monkeypatch):
    """Whoever reads the VM's metadata has the token, and signs as the client does."""
    server, kept = gcpserver.serve(by_id)
    asked = []
    monkeypatch.setattr(server.RequestHandlerClass, "parse_request", lambda self: asked.append(self) or False)
    relay = Relay(server.server_address[1])
    try:
        theirs = CLIENTS[which]
        auth = gcp.ReaderAuth(kept)
        auth._tls = gcptls.context(kept.certificate, theirs(by_id)) if theirs else _without_client(kept)
        with pytest.raises(RemoteError, match="does not take this computer's certificate"):
            RemoteDisk(f"https://127.0.0.1:{relay.port}/disk/evidence", auth=auth)
        assert not asked and relay.connections == 1
    finally:
        relay.close()
        gcpserver.stop(server)


def test_the_readers_own_key_opens_no_reader(by_id):
    """The reader's certificate and key, had from the VM itself, shown as the client's."""
    certificate, key = gcpserver.make_certificate(VM, 8)
    client, client_key = gcptls.make_client(8)
    from cdexp.gcp_reader import make_server

    server = make_server(str(by_id), 0, "t" * 43, gcpserver.tls(certificate, key, client), host="127.0.0.1")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        kept = gcptls.Reader("p", "z", VM, "1", "t" * 43, certificate, certificate + key)
        with pytest.raises(RemoteError, match="does not take this computer's certificate"):
            _open(port, kept)
        disk = _open(port, replace(kept, client=client + client_key))
        assert disk.read(len(MARK)) == MARK
        disk.close()
    finally:
        gcpserver.stop(server)


def test_the_clients_key_is_in_no_file_in_the_clear(reader, monkeypatch, tmp_path):
    import tempfile

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    before, seen, real = set(tmp_path.iterdir()), [], ssl.SSLContext.load_cert_chain

    def load(self, path, keyfile=None, password=None):
        seen.append(Path(path).read_text(encoding="ascii"))
        return real(self, path, keyfile, password)

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", load)
    gcp.ReaderAuth(reader[1])
    assert len(seen) == 1 and "BEGIN ENCRYPTED PRIVATE KEY" in seen[0] and "BEGIN PRIVATE KEY" not in seen[0]
    assert set(tmp_path.iterdir()) == before
    assert "PRIVATE" not in repr(reader[1])


def test_the_environment_adds_no_authority_proxy_or_password(by_id, monkeypatch, tmp_path):
    """REQUESTS_CA_BUNDLE naming the impostor's certificate, a proxy, and a .netrc password for the address."""
    server, theirs = gcpserver.serve(by_id)
    try:
        port, kept = server.server_address[1], replace(theirs, certificate=gcpserver.make_certificate(VM, 8)[0])
        bundle, netrc = tmp_path / "bundle.pem", tmp_path / "netrc"
        bundle.write_text(theirs.certificate, encoding="ascii")
        netrc.write_text("machine 127.0.0.1 login someone password pw\n", encoding="ascii")
        netrc.chmod(0o600)
        for name in ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "SSL_CERT_FILE"):
            monkeypatch.setenv(name, str(bundle))
        for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY"):
            monkeypatch.setenv(name, "http://127.0.0.1:9")
        monkeypatch.setenv("NETRC", str(netrc))
        for name in ("NO_PROXY", "no_proxy"):
            monkeypatch.delenv(name, raising=False)
        with pytest.raises(RemoteError, match="not authenticated"):
            _open(port, kept)
        with gcp.ReaderAuth(kept).session() as session:         # nor may a caller turn the check off
            with pytest.raises(Exception) as caught:
                session.get(f"https://127.0.0.1:{port}/disk", verify=False, timeout=10)
            assert gcptls.refused(caught.value)
        disk = _open(port, theirs)
        assert disk.read(len(MARK)) == MARK
        with gcp.ReaderAuth(theirs).session() as session:
            sent = session.get(f"https://127.0.0.1:{port}/disk", timeout=10).request.headers
        assert "Authorization" not in sent
        disk.close()
    finally:
        gcpserver.stop(server)


def test_no_public_authority_is_trusted(reader):
    port, kept = reader
    auth = gcp.ReaderAuth(kept)
    with auth.session() as session:         # a whole request: requests' bundle is loaded as the connection is made
        assert session.get(f"https://127.0.0.1:{port}/disk", timeout=10).status_code == 403
    assert auth._tls.cert_store_stats()["x509"] == 1
    assert auth._tls.check_hostname and auth._tls.verify_mode == ssl.CERT_REQUIRED


def test_nothing_is_sent_in_plain_text():
    certificate, _ = gcpserver.make_certificate(VM, 8)
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.3)
    try:
        with gcp.ReaderAuth(gcptls.Reader("p", "z", VM, "1", "t" * 43, certificate, "".join(gcptls.make_client(8)))).session() as session:
            with pytest.raises(Exception, match="No connection adapters"):
                session.get(f"http://127.0.0.1:{listener.getsockname()[1]}/disk", timeout=5)
        with pytest.raises(TimeoutError):
            listener.accept()
    finally:
        listener.close()


def test_the_reader_answers_no_plain_request(reader):
    port, _ = reader
    with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
        conn.sendall(b"HEAD /disk HTTP/1.1\r\nHost: x\r\n\r\n")
        got = b""
        try:
            while chunk := conn.recv(4096):
                got += chunk
        except ConnectionError:
            pass
    assert b"HTTP" not in got


def test_a_connection_that_never_speaks_holds_nobody_up_and_ends(reader, monkeypatch):
    from cdexp import gcp_reader

    monkeypatch.setattr(gcp_reader, "HANDSHAKE", 0.5)
    port, kept = reader
    with socket.create_connection(("127.0.0.1", port), timeout=10) as silent:
        disk = _open(port, kept)
        assert disk.read(len(MARK)) == MARK
        disk.close()
        try:
            assert silent.recv(1) == b""        # the reader closed it
        except ConnectionError:
            pass


def test_a_reader_that_comes_back_is_read_on(by_id):
    """The tunnel's connections are cut (gcloud does so at its limits): the same certificate is checked again."""
    server, kept = gcpserver.serve(by_id)
    relay = Relay(server.server_address[1])
    try:
        disk = _open(relay.port, kept)
        before = relay.connections
        disk._session.close()
        disk.seek(len(MARK) * 20000)
        assert disk.read(len(MARK)) == MARK
        assert relay.connections > before
        disk.close()
    finally:
        relay.close()
        gcpserver.stop(server)


def test_a_cut_connection_is_tried_again_and_is_no_impostor(reader, monkeypatch):
    port, kept = reader
    listener = socket.create_server(("127.0.0.1", 0))
    count = []

    def cut():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            count.append(1)
            conn.recv(4096)
            conn.close()

    threading.Thread(target=cut, daemon=True).start()
    try:
        with pytest.raises(RemoteError) as caught:
            _open(listener.getsockname()[1], kept)
        assert "not authenticated" not in str(caught.value) and len(count) == 2     # RETRIES
    finally:
        listener.close()


def test_a_listener_that_says_nothing_ends_at_the_time_limit(reader, monkeypatch):
    _, kept = reader
    listener = socket.create_server(("127.0.0.1", 0))
    monkeypatch.setattr(blob, "RETRIES", 1)
    try:
        with gcp.ReaderAuth(kept).session() as session:
            started = time.monotonic()
            with pytest.raises(Exception) as caught:
                session.head(f"https://127.0.0.1:{listener.getsockname()[1]}/disk", timeout=0.5)
            assert time.monotonic() - started < 10 and not gcptls.refused(caught.value)
    finally:
        listener.close()


def test_a_read_that_waits_can_be_cancelled(by_id):
    """The reader takes the request and does not answer: the cancel is heard, and the disk can be read afterwards."""
    server, kept = gcpserver.serve(by_id)
    held, go, cancel, ended = threading.Event(), threading.Event(), threading.Event(), []
    handler, real = server.RequestHandlerClass, server.RequestHandlerClass.do_GET

    def slow(self):
        held.set()
        go.wait(60)
        real(self)

    def read():
        try:
            with account.asked_by(account.Asker(cancel)):
                disk.seek(0)
                ended.append(disk.read(len(MARK)))
        except account.Cancelled as exc:
            ended.append(exc)

    disk = _open(server.server_address[1], kept)
    handler.do_GET = slow
    reading = threading.Thread(target=read, daemon=True)
    try:
        reading.start()
        assert held.wait(30)
        cancel.set()
        reading.join(20)                # the reader is still silent
        assert not go.is_set() and [type(e) for e in ended] == [account.Cancelled]
        handler.do_GET = real
        disk.seek(0)
        assert disk.read(len(MARK)) == MARK
    finally:
        go.set()
        disk.close()
        gcpserver.stop(server)


def test_each_reader_is_shown_another_certificate_of_this_computer():
    (one, key), (two, other) = gcptls.make_client(2), gcptls.make_client(2)
    assert one != two and key != other


# -- what is kept --------------------------------------------------------------------------------

def test_the_record_is_private_whole_and_of_that_reader(reader, monkeypatch):
    _, kept = reader
    gcptls.save(kept)
    path = gcptls.reader_file(VM)
    portable.assert_private(path)
    text = path.read_text(encoding="utf-8")
    assert text.count("BEGIN PRIVATE KEY") == 1 and kept.token not in repr(kept)      # this computer's own, not the reader's
    assert gcptls.load(kept.project, kept.zone, VM) == kept
    tunnel = _tunnel(monkeypatch, 9)
    for project, zone in (("case-43", kept.zone), (kept.project, "us-east1-b")):
        with pytest.raises(RemoteError, match="another project or zone"):
            gcp.open_reader(f"gcp://{project}/{zone}/{VM}/evidence")
    for damage in ("{", "[]", json.dumps({**json.loads(text), "id": None}), json.dumps({**json.loads(text), "certificate": ""}),
                   json.dumps({**json.loads(text), "certificate": "none"}), json.dumps({**json.loads(text), "client": "none"}),
                   json.dumps({**json.loads(text), "client": gcptls.make_client(8)[0]}),            # its key is not there
                   json.dumps({**json.loads(text), "client": gcptls.make_client(8)[0] + gcptls.make_client(8)[1]})):
        path.write_text(damage, encoding="utf-8")
        with pytest.raises(RemoteError, match="cannot be read|damaged"):
            gcp.open_reader(SOURCE)
    path.write_text(json.dumps({**json.loads(text), "key": "made on the reader, and only there"}), encoding="utf-8")
    with pytest.raises(RemoteError, match="earlier version, whose readers start with the evidence attached.*gcp close"):
        gcp.open_reader(SOURCE)
    old = json.loads(text)
    del old["key"]                      # its private key was in the project's metadata
    path.write_text(json.dumps(old), encoding="utf-8")
    with pytest.raises(RemoteError, match="earlier version, whose readers' private keys can be read in the project"):
        gcp.open_reader(SOURCE)
    del old["client"]
    path.write_text(json.dumps(old), encoding="utf-8")
    with pytest.raises(RemoteError, match="earlier version, whose readers do not check which computer"):
        gcp.open_reader(SOURCE)
    gcptls.forget(VM)
    with pytest.raises(RemoteError, match="was not opened with"):
        gcp.open_reader(SOURCE)
    assert tunnel.closed == []          # no tunnel was made for any of them


def test_a_reader_of_an_earlier_version_is_refused(by_id, monkeypatch):
    old = gcptls.reader_file(VM).with_suffix(".token")
    old.parent.mkdir(parents=True)
    old.write_text("t" * 43 + "\n", encoding="ascii")
    tunnel = _tunnel(monkeypatch, 9)
    with pytest.raises(RemoteError, match="earlier version, whose readers do not encrypt"):
        gcp.open_reader(SOURCE)
    assert tunnel.closed == []
    gcptls.forget(VM)                   # what `gcp close` does
    assert not old.exists()


def test_a_disk_is_attached_only_to_the_reader_the_record_is_of(reader, monkeypatch):
    _, kept = reader
    entry = {"project": kept.project, "zone": kept.zone, "vm": VM, "spot": False, "expires": time.time() + 9999}
    monkeypatch.setattr(cli, "_gcp_state", lambda: {"one": entry})
    monkeypatch.setattr(gcp, "reader_running", lambda *_: True)
    monkeypatch.setattr(gcp, "not_the_reader", lambda *_: None)
    assert cli._reusable_reader(kept.project, kept.zone, False) is None         # no record: an earlier version's
    gcptls.save(kept)
    assert cli._reusable_reader(kept.project, kept.zone, False) is None         # its making was not seen
    gcpmade.made("instances", VM, kept.project, kept.zone, "78")
    assert cli._reusable_reader(kept.project, kept.zone, False) is None         # another VM's number
    gcpmade.made("instances", VM, kept.project, kept.zone, kept.number)
    assert cli._reusable_reader(kept.project, kept.zone, False) == entry


def test_what_the_reader_runs_can_read_what_it_is_given(by_id, tmp_path, monkeypatch, capsys):
    """The files as the startup script leaves them, through the reader's own main()."""
    from cdexp import gcp_reader

    certificate, key = gcpserver.make_certificate(VM, 8)
    given = {"token": "t" * 43 + "\n", "certificate": certificate, "key": key, "client": gcptls.make_client(8)[0]}
    for name, text in given.items():
        (tmp_path / name).write_text(text, encoding="ascii")
        folder = "/run/cdexp" if name in ("token", "client") else "/run/cdexp-own"
        assert f"LoadCredential={name}:{folder}/{name}" in gcp.STARTUP
    assert '"$CREDENTIALS_DIRECTORY/token" \\\n  "$CREDENTIALS_DIRECTORY/certificate" "$CREDENTIALS_DIRECTORY/key" "$CREDENTIALS_DIRECTORY/client"' \
        in gcp.startup_script(VM, 8)
    made = []

    def make_server(directory, port, token, tls, allow_from=None):
        assert allow_from == gcp.IAP_RANGE and token == "t" * 43 and isinstance(tls, ssl.SSLContext)
        made.append(tls)

        class Server:
            def serve_forever(self):
                pass

        return Server()

    monkeypatch.setattr(gcp_reader, "make_server", make_server)
    gcp_reader.main([str(by_id), "8443", *(str(tmp_path / n) for n in ("token", "certificate", "key", "client"))])
    assert made[0].verify_mode == ssl.CERT_REQUIRED and made[0].cert_store_stats()["x509"] == 1
    assert len(made) == 1 and made[0].minimum_version == ssl.TLSVersion.TLSv1_3
    with pytest.raises(SystemExit, match="usage"):          # as before TLS: it does not start without a certificate
        gcp_reader.main([str(by_id), "8443", *(str(tmp_path / n) for n in ("token", "certificate", "key"))])
