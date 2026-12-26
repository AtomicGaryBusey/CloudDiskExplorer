"""The reader VM's server against clients that may reach it and hold no token (cdexp/gcp_reader.py): how long, and how many of
them, it lets wait."""

import http.client
import socket
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler

import pytest

import gcpserver
from cdexp import gcp_reader, gcptls
from cdexp.gcp import ReaderAuth

DATA = bytes(range(256)) * 16


@pytest.fixture
def reader(tmp_path):
    (tmp_path / "google-evidence").write_bytes(DATA)
    server, made = gcpserver.serve(tmp_path)
    opened = []

    def connect(tls=True):
        sock = socket.create_connection(server.server_address[:2], timeout=10)
        if tls:
            sock = gcpserver.any_server(connect.port).wrap_socket(sock)
        opened.append(sock)
        return sock
    connect.port, connect.token = server.server_address[1], made
    yield connect
    for sock in opened:
        sock.close()
    gcpserver.stop(server)


def _read(reader, conn=None):
    """(status, body, connection) of a signed request."""
    conn = conn or http.client.HTTPSConnection("127.0.0.1", reader.port, timeout=10, context=gcpserver.any_server(reader.port))
    headers = {"Range": "bytes=0-99"}
    ReaderAuth(reader.token).sign("GET", f"https://127.0.0.1:{reader.port}/disk", headers)
    conn.request("GET", "/disk", headers=headers)
    answer = conn.getresponse()
    return answer.status, answer.read(), conn


def _ends(sock, within: float) -> bool:
    """Whether the server ends the connection in that time."""
    sock.settimeout(within)
    try:
        return sock.recv(1) == b""
    except TimeoutError:
        return False
    except OSError:
        return True


def _threads() -> int:
    return sum("process_request_thread" in thread.name for thread in threading.enumerate())


def _settles(wanted: int) -> bool:
    until = time.monotonic() + 10
    while _threads() > wanted and time.monotonic() < until:
        time.sleep(0.05)
    return _threads() <= wanted


def test_an_answers_body_does_not_wait_for_its_heads_acknowledgement(reader, monkeypatch):
    """Headers and body are two writes; without TCP_NODELAY each read could take 40 ms more (Linux, delayed ACK)."""
    seen = []
    finish = BaseHTTPRequestHandler.finish
    monkeypatch.setattr(BaseHTTPRequestHandler, "finish", lambda self: (
        seen.append(self.connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY)), finish(self))[1])
    status, body, conn = _read(reader)
    conn.close()
    until = time.monotonic() + 10
    while not seen and time.monotonic() < until:
        time.sleep(0.02)
    assert (status, body) == (206, DATA[:100]) and seen and seen[0]


@pytest.mark.parametrize("asks", [1, 20])
def test_one_that_is_refused_can_read_why(reader, asks):
    """With TLS 1.3 a client has asked before it hears that its certificate is not taken. Closed with that unread, the connection
    is reset, and it learns only that."""
    certificate, key = gcptls.make_client(1)
    context = gcptls.context(reader.token.certificate, certificate + key)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", reader.port), timeout=10) as plain, context.wrap_socket(plain) as sock:
        with pytest.raises(ssl.SSLError) as caught:
            for _ in range(asks):
                sock.sendall(b"GET /disk HTTP/1.1\r\n" + b"X: " + b"y" * 4000 + b"\r\n\r\n")
                time.sleep(0.02)
            time.sleep(0.3)
            sock.recv(100)
        assert gcptls.turned_away(caught.value), caught.value


@pytest.mark.parametrize("tls", [False, True])
def test_one_that_says_nothing_is_ended(reader, monkeypatch, tls):
    monkeypatch.setattr(gcp_reader, "HANDSHAKE", 0.5)
    before = _threads()
    assert _ends(reader(tls), 10)
    assert _settles(before)


def test_one_that_sends_a_byte_now_and_then_is_ended_too(reader, monkeypatch):
    """Each byte began the wait again: it was a limit for one read, and after the TLS there was none."""
    monkeypatch.setattr(gcp_reader, "HANDSHAKE", 1.0)
    sock, began = reader(), time.monotonic()
    ended = False
    while not ended and time.monotonic() - began < 15:
        try:
            sock.sendall(b"G")
        except OSError:
            ended = True
        time.sleep(0.1)
    assert ended


def test_refused_requests_buy_no_time(reader, monkeypatch):
    monkeypatch.setattr(gcp_reader, "HANDSHAKE", 1.0)
    conn, began, answers = http.client.HTTPSConnection("127.0.0.1", reader.port, timeout=10,
                                                       context=gcpserver.any_server(reader.port)), time.monotonic(), 0
    with pytest.raises((OSError, http.client.HTTPException)):
        conn.connect()
        conn.auto_open = 0
        while time.monotonic() - began < 15:
            conn.request("GET", "/disk")
            assert conn.getresponse().read() == b""
            answers += 1
            time.sleep(0.1)
    assert answers
    conn.close()


@pytest.mark.skipif(sys.platform == "win32", reason="Windows wakes no read when another thread shuts its socket down (the reader runs on Linux)")
def test_the_client_gets_in_past_any_number_that_wait(reader, monkeypatch):
    """300 connections that said nothing held 302 threads (the Daybreak review, 2026-12-25)."""
    monkeypatch.setattr(gcp_reader, "UNPROVEN", 8)
    before = _threads()
    waiting = [reader(tls=False) for _ in range(40)]
    status, body, conn = _read(reader)
    assert (status, body) == (206, DATA[:100])
    assert _settles(before + 9)
    assert _ends(waiting[0], 5) and not _ends(waiting[-1], 0.2)         # the oldest gave way
    waiting += [reader(tls=False) for _ in range(20)]
    assert _ends(waiting[-10], 5)
    conn.auto_open = 0                          # and the one that proved itself never does: no new connection
    assert _read(reader, conn)[1] == DATA[:100]
    conn.close()


def test_one_that_holds_the_token_stays_until_it_is_idle(reader, monkeypatch):
    monkeypatch.setattr(gcp_reader, "HANDSHAKE", 1.0)
    monkeypatch.setattr(gcp_reader, "IDLE", 3.0)
    conn = _read(reader)[2]
    time.sleep(2)
    assert _read(reader, conn)[0] == 206                # past HANDSHAKE, on the same connection
    assert _ends(conn.sock, 10)
    conn.close()


def test_as_many_as_may_hold_the_token_at_once(reader, monkeypatch):
    monkeypatch.setattr(gcp_reader, "PROVEN", 2)
    conns = [_read(reader)[2], _read(reader)[2]]

    def another() -> int:
        status, _, conn = _read(reader)
        conns.append(conn)
        return status
    assert another() == 503
    assert _read(reader, conns[0])[0] == 206
    conns[0].close()                    # its place is free again, once the server has seen that
    until, status = time.monotonic() + 10, 503
    while status == 503 and time.monotonic() < until:
        time.sleep(0.05)
        status = another()
    assert status == 206
    for conn in conns:
        conn.close()
