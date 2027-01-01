"""The GUI's server keeps a connection open between the session's own requests (feature keep-alive). What must hold: a request
never runs into the next one, nothing of one request is there for the next, and a waiting connection keeps no one out."""

import contextlib
import http.client
import json
import socket
import threading
import time

import pytest

from cdexp.gui import server as gui


@pytest.fixture
def served(monkeypatch, tmp_path):
    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "config"))
    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    httpd, app = gui.make_server()
    worker = threading.Thread(target=httpd.serve_forever, daemon=True)
    worker.start()
    clients = []

    def connect():
        clients.append(socket.create_connection(("127.0.0.1", httpd.server_port), timeout=10))
        return clients[-1]
    yield httpd, app, connect
    for client in clients:
        client.close()
    httpd.shutdown()
    httpd.server_close()
    worker.join(timeout=5)
    app.analyses.close()
    app.library.close()


def ask(httpd, app, line="GET /api/limits HTTP/1.1", *more, token=True, body=b""):
    lines = [line, f"Host: 127.0.0.1:{httpd.server_port}", *([f"X-Cdexp-Token: {app.token}"] if token else []), *more]
    return "\r\n".join([*lines, "", ""]).encode() + body


def answer(client):
    """(status line, headers, body) of the next answer on the connection; None where it is closed."""
    data = b""
    while b"\r\n\r\n" not in data:
        try:
            piece = client.recv(1)
        except ConnectionError:
            return None
        if not piece:
            return None
        data += piece
    head = data.decode("latin-1").split("\r\n")
    headers = {k.lower(): v for k, v in (line.split(": ", 1) for line in head[1:] if line)}
    body = b""
    while len(body) < int(headers["content-length"]):
        body += client.recv(int(headers["content-length"]) - len(body))
    return head[0], headers, body


def closed(client):
    try:
        return client.recv(1) == b""
    except ConnectionError:
        return True


def test_one_connection_carries_many_requests_and_each_is_its_own(served):
    httpd, app, connect = served
    client = connect()
    for n in range(20):
        client.sendall(ask(httpd, app))
        status, headers, body = answer(client)
        assert status == "HTTP/1.1 200 OK" and "connection" not in headers and json.loads(body)
        body = json.dumps({"viewer_max_bytes": (n + 1) << 20}).encode()
        client.sendall(ask(httpd, app, "POST /api/settings HTTP/1.1", "Content-Type: application/json", f"Content-Length: {len(body)}", body=body))
        assert json.loads(answer(client)[2])["viewer_max_bytes"] == (n + 1) << 20
        client.sendall(ask(httpd, app, "GET /api/disks/nothing HTTP/1.1"))
        assert answer(client)[0].startswith("HTTP/1.1 404")
        client.sendall(ask(httpd, app, "HEAD /api/limits HTTP/1.1"))
        assert b"200 OK" in client.recv(65536)
    assert httpd._open == 1
    assert "keep-alive" in gui.FEATURES


def test_requests_sent_together_are_answered_in_their_order(served):
    httpd, app, connect = served
    client = connect()
    body = b'{"viewer_max_bytes": 2097152}'
    client.sendall(ask(httpd, app, "GET /api/disks/a HTTP/1.1") + ask(httpd, app, "POST /api/settings HTTP/1.1", "Content-Type: application/json",
                   f"Content-Length: {len(body)}", body=body) + ask(httpd, app, "GET /api/disks/b HTTP/1.1"))
    assert b"a" in answer(client)[2]
    assert json.loads(answer(client)[2])["viewer_max_bytes"] == 2097152
    assert answer(client)[0].startswith("HTTP/1.1 404")


def test_a_body_that_no_one_read_is_not_the_next_request(served):
    """A request hidden in the body of one that is refused, or of one that reads no body."""
    httpd, app, connect = served
    hidden = ask(httpd, app, "POST /api/settings HTTP/1.1", "Content-Length: 0")
    for line in ("GET /api/limits HTTP/1.1", "POST /api/nothing HTTP/1.1", "DELETE /api/disks/nothing HTTP/1.1", "PUT /api/x HTTP/1.1"):
        client = connect()
        client.sendall(ask(httpd, app, line, f"Content-Length: {len(hidden)}", body=hidden))
        assert answer(client) is not None
        client.sendall(ask(httpd, app))
        following = answer(client)
        assert following is None or following[2].startswith(b"{") and b"viewer_max_bytes" not in following[2]
    client = connect()                                  # a body announced and not sent: the connection ends with the answer
    client.sendall(ask(httpd, app, "GET /api/limits HTTP/1.1", "Content-Length: 50"))
    assert answer(client)[1]["connection"] == "close" and closed(client)
    client = connect()                                  # one whose client stops sending in it
    client.sendall(ask(httpd, app, "GET /api/limits HTTP/1.1", "Content-Length: 50", body=b"half"))
    client.shutdown(socket.SHUT_WR)
    assert answer(client)[1]["connection"] == "close" and closed(client)
    client = connect()                                  # one larger than any that is read
    client.sendall(ask(httpd, app, "GET /api/limits HTTP/1.1", f"Content-Length: {gui.MAX_BODY + 1}"))
    assert answer(client)[1]["connection"] == "close" and closed(client)


@pytest.mark.parametrize("more", [
    ("Content-Length: 5", "Content-Length: 5"), ("Content-Length: 5", "Content-Length: 0"), ("Content-Length: +5",), ("Content-Length: 5, 5",),
    ("Content-Length: -1",), ("Content-Length: 1_0",), ("Content-Length:",), ("Transfer-Encoding: chunked",), ("Transfer-Encoding: identity",),
    ("Transfer-Encoding: chunked", "Content-Length: 5"), ("Content-Length : 5",), ("X: a", "no colon here"), (" folded: first",)])
def test_a_request_whose_end_is_not_sure_is_refused_and_closes(served, more):
    httpd, app, connect = served
    client = connect()
    client.sendall(ask(httpd, app, "POST /api/settings HTTP/1.1", "Content-Type: application/json", *more, body=b"{}   ") + ask(httpd, app))
    status, headers, _ = answer(client)
    assert status.startswith("HTTP/1.1 400") and headers["connection"] == "close"
    assert closed(client)


def test_only_the_sessions_requests_keep_their_connection(served):
    httpd, app, connect = served
    for request in (ask(httpd, app, token=False), ask(httpd, app, "GET / HTTP/1.1"), ask(httpd, app, "GET /api/limits HTTP/1.1", "Connection: close"),
                    ask(httpd, app).replace(b"127.0.0.1", b"example.org"), ask(httpd, app, "GET /api/x?ticket=1 HTTP/1.1", token=False),
                    ask(httpd, app, "GET /api/jobs/1/result/download?ticket=1 HTTP/1.1", token=False)):
        client = connect()
        client.sendall(request)
        assert answer(client)[1]["connection"] == "close" and closed(client)
    for more in ((), ("Connection: keep-alive",)):      # an HTTP/1.0 client is answered as it always was
        client = connect()
        client.sendall(ask(httpd, app, "GET /api/limits HTTP/1.0", *more))
        status, headers, _ = answer(client)
        assert status.startswith("HTTP/1.0 200") and closed(client)


def test_a_connection_waits_for_its_next_request_only_so_long(served, monkeypatch):
    httpd, app, connect = served
    monkeypatch.setattr(gui, "IDLE_SECONDS", 1)
    monkeypatch.setattr(gui, "HEADER_SECONDS", 3)
    client = connect()
    client.sendall(ask(httpd, app))
    assert answer(client)
    started = time.monotonic()
    assert closed(client) and 0.7 < time.monotonic() - started < 2.8    # clocks: real deadlines on a real socket, as in test_secreview_gui
    client = connect()
    client.sendall(ask(httpd, app))
    assert answer(client)
    client.sendall(b"GET /api/")                        # the next has begun: it has the time for headers, from now
    started = time.monotonic()
    assert closed(client) and 2.5 < time.monotonic() - started < 8


def test_waiting_connections_make_room_and_end_with_the_server(served, monkeypatch):
    httpd, app, connect = served
    monkeypatch.setattr(gui, "MAX_CONNECTIONS", 3)
    clients = [connect() for _ in range(3)]
    for client in clients:
        client.sendall(ask(httpd, app))
        assert answer(client)
        time.sleep(0.05)
    client = connect()
    client.sendall(ask(httpd, app))
    assert answer(client)[0].endswith("200 OK")
    assert closed(clients[0]) and (httpd.evicted, httpd.refused) == (1, 0)
    httpd.shutdown()            # first: Windows has a fault when a socket that is waited on is closed
    httpd.server_close()
    for client in clients[1:]:
        client.settimeout(3)
        assert closed(client)


def test_nothing_that_a_request_sets_is_there_for_the_next(served, monkeypatch):
    """Context variables (the cloud account, the limits of an answer) were a new thread's for each request; a stale one on a kept
    connection would be another request's account."""
    import contextvars

    httpd, app, connect = served
    mark = contextvars.ContextVar("mark", default=None)
    seen = []

    def list_disks():
        seen.append(mark.get())
        mark.set("the first request's")
        return []
    monkeypatch.setattr(app, "list_disks", list_disks)
    client = connect()
    for _ in range(3):
        client.sendall(ask(httpd, app, "GET /api/disks HTTP/1.1"))
        assert answer(client)
    assert seen == [None, None, None]


def test_an_error_after_the_answer_has_begun_is_no_second_answer(served, monkeypatch, capsys):
    httpd, app, connect = served

    def half(self, status, payload, extra=None):
        self._headers(status, "application/json", None, 100)
        self.wfile.write(b"[1,")
        raise ValueError("broke")
    with monkeypatch.context() as patch:
        patch.setattr(gui.Handler, "_json", half)
        client = connect()
        client.sendall(ask(httpd, app))
        data = b""
        with contextlib.suppress(ConnectionError):
            while piece := client.recv(65536):
                data += piece
    assert data.count(b"HTTP/1.1") <= 1 and b"broke" not in data

    def refused(self, *args):
        self._headers(200, "application/json", None, 100)
        raise gui.ApiError(404, "too late", "not_found")
    monkeypatch.setattr(gui.Handler, "_json", refused)
    client = connect()
    client.sendall(ask(httpd, app))
    data = b""
    with contextlib.suppress(ConnectionError):
        while piece := client.recv(65536):
            data += piece
    assert data.count(b"HTTP/1.1") <= 1 and b"too late" not in data
    assert "broke" in capsys.readouterr().err


def test_a_later_answer_does_not_wait_for_the_client(served):
    """Headers and body are two writes: with Nagle's algorithm the second waits for the client's delayed acknowledgement."""
    httpd, app, _ = served
    conn = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=10)
    taken = []
    for _ in range(30):
        started = time.monotonic()
        conn.request("GET", "/api/disks/nothing", headers={"X-Cdexp-Token": app.token})
        conn.getresponse().read()
        taken.append(time.monotonic() - started)
    conn.close()
    assert gui.Handler.disable_nagle_algorithm and sorted(taken)[15] < 0.03, taken
