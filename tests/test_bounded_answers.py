"""A server's answer is read no further than what was asked for, and only when it is an answer to that (blob.ask): against
servers that send more, another range, a compressed body, or a byte now and then."""

import gzip
import re
import socketserver
import threading
import time
import tracemalloc

import pytest
import requests

import gcpserver
from cdexp import blob, paced, preserve

DATA = bytes(range(256)) * 4096         # 1 MiB


class Server(socketserver.ThreadingTCPServer):
    """Answers each request with what `answer(method, first, last, headers)` gives: (status, headers, an iterable of bytes); a status of 0: those bytes are the whole answer."""

    daemon_threads = allow_reuse_address = True

    def __init__(self, answer):
        self.answer, self.asked, self.sent, self.connections = answer, [], 0, 0
        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server_address[1]}/disk.img"


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.server.connections += 1
        try:
            while line := self.rfile.readline():
                headers = {}
                while (said := self.rfile.readline().strip()):
                    name, _, value = said.decode().partition(":")
                    headers[name.lower()] = value.strip()
                method = line.split()[0].decode()
                asked = re.fullmatch(r"bytes=(\d+)-(\d+)", headers.get("range", ""))
                first, last = map(int, asked.groups()) if asked else (0, len(DATA) - 1)
                self.server.asked.append((method, first, last, headers))
                status, given, body = self.server.answer(method, first, last, headers)
                self.wfile.write(b"" if not status else f"HTTP/1.1 {status} X\r\n".encode()
                                 + b"".join(f"{k}: {v}\r\n".encode() for k, v in given.items()) + b"\r\n")
                for part in body if method != "HEAD" else ():
                    self.wfile.write(part)
                    self.server.sent += len(part)
        except OSError:
            pass


@pytest.fixture
def serve(monkeypatch):
    made = []

    def make(answer):
        made.append(Server(answer))
        return made[-1]

    monkeypatch.setattr(blob, "RETRIES", 2)
    yield make
    for server in made:
        server.shutdown()
        server.server_close()


def good(method, first, last, headers, **more):
    if method == "HEAD":
        return 200, {"Content-Length": len(DATA), "ETag": '"1"'}, ()
    body = DATA[first:last + 1]
    return 206, {"Content-Length": len(body), "ETag": '"1"', "Content-Range": f"bytes {first}-{last}/{len(DATA)}", **more}, [body]


def endless():
    for _ in range(4096):
        yield bytes(65536)          # 256 MiB in all


def opened(server):
    return blob.RemoteDisk(server.url)


def test_an_ordinary_server_is_read_as_before_on_one_connection(serve):
    server = serve(good)
    disk = opened(server)
    assert disk.pread(5000, 70000) == DATA[70000:75000] and disk.pread(10, len(DATA) - 10) == DATA[-10:]
    assert {h["accept-encoding"] for *_, h in server.asked} == {"identity"}
    session = blob.http_session()
    for _ in range(3):
        assert blob.ask(session, "GET", server.url, 10, (206,), headers={"Range": "bytes=0-9"}).content == DATA[:10]
    assert server.connections <= 3              # an answer read whole leaves its connection for the next request
    disk.close()


@pytest.mark.parametrize("how", ["said", "chunked", "neither"])
def test_no_more_is_read_than_was_asked_for(serve, how):
    def answer(method, first, last, headers):
        if method == "HEAD":
            return good(method, first, last, headers)
        more = {"said": {"Content-Length": 1 << 40}, "chunked": {"Transfer-Encoding": "chunked"},
                "neither": {"Connection": "close"}}[how]
        body = (b"10000\r\n" + part + b"\r\n" for part in endless()) if how == "chunked" else endless()
        return 206, {"Content-Range": f"bytes {first}-{last}/{len(DATA)}", "ETag": '"1"', **more}, body

    server = serve(answer)
    disk = opened(server)
    tracemalloc.start()
    said = f"answered with {1 << 40} bytes where at most" if how == "said" else "sent more than the 65536 bytes that were asked for"
    with pytest.raises(blob.RemoteError, match=said) as caught:
        disk.pread(4096, 0)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 24 << 20 and server.sent < 64 << 20
    ranges = [a[3]["range"] for a in server.asked if "range" in a[3]]
    assert caught.value.retry is False and len(ranges) == len(set(ranges)) <= 2    # the run, then the page: neither again
    disk.close()


def test_the_body_of_an_error_or_of_a_whole_disk_is_not_read(serve):
    for status, said in ((404, "HTTP 404"), (200, "ignored the Range header")):
        def answer(method, first, last, headers, status=status):
            if method == "HEAD":
                return good(method, first, last, headers)
            return status, {"Content-Length": 1 << 40, "ETag": '"1"'}, endless()

        server = serve(answer)
        disk = opened(server)
        with pytest.raises(blob.RemoteError, match=said):
            disk.pread(4096, 0)
        assert server.sent < 64 << 20
        disk.close()


@pytest.mark.parametrize("given, said", [
    ("bytes 512-{last}/1048576", "answered with the bytes 512-"), ("bytes 0-{beyond}/1048577", "were asked for"),
    ("", "did not say which bytes"), ("lines 1-2/3", "gave no byte range"), ("bytes 0-٣/9", "gave no byte range")])
def test_bytes_of_another_range_are_not_taken_for_those_asked_for(serve, given, said):
    def answer(method, first, last, headers):
        status, more, body = good(method, first, last, headers)
        if method == "GET":
            more["Content-Range"] = given.format(last=last, beyond=last + 1).encode().decode("latin-1")
            if not given:
                del more["Content-Range"]
        return status, more, body

    disk = blob.RemoteDisk(serve(answer).url, page=64 << 10)
    with pytest.raises(blob.RemoteError, match=said):
        disk.pread(4096, 0)
    disk.close()


def test_a_blobs_own_content_encoding_is_not_undone(serve):
    """Content-Encoding is kept with a blob (Azure, S3, Google) and sent with each range of it: the bytes are as stored, and a
    small answer cannot become a large one."""
    packed = gzip.compress(bytes(32 << 20))

    def answer(method, first, last, headers):
        if method == "HEAD":
            return 200, {"Content-Length": len(packed), "ETag": '"1"', "Content-Encoding": "gzip"}, ()
        body = packed[first:last + 1]
        return 206, {"Content-Length": len(body), "ETag": '"1"', "Content-Encoding": "gzip",
                     "Content-Range": f"bytes {first}-{last}/{len(packed)}"}, [body]

    disk = opened(serve(answer))
    assert disk.pread(len(packed), 0) == packed
    disk.close()


def _drip(first: bytes, more: bytes, times: int):
    yield first
    for _ in range(times):
        time.sleep(0.05)
        yield more


DRIPS = {
    "body": lambda: _drip(b"HTTP/1.1 206 X\r\nContent-Length: 4000\r\nContent-Range: bytes 0-3999/9999\r\n\r\n", b"x", 4000),
    "status": lambda: _drip(b"HTTP/1.1 206 ", b"X", 60000),
    "headers": lambda: _drip(b"HTTP/1.1 206 X\r\nX-Long: ", b"x", 60000),
    "interim": lambda: _drip(b"", b"HTTP/1.1 100 X\r\n\r\n", 60000),
    "chunk-length": lambda: _drip(b"HTTP/1.1 206 X\r\nTransfer-Encoding: chunked\r\n\r\n1;", b"x", 60000),
}


@pytest.mark.parametrize("limit", ["pace", "until"])
@pytest.mark.parametrize("what", DRIPS)
def test_an_answer_that_drips_is_given_up(serve, monkeypatch, limit, what):
    """Every byte of it counts, not only the body's: http.client reads the rest itself."""
    monkeypatch.setattr(paced, "SLOW_WINDOW", 0.5 if limit == "pace" else 60.0)
    server = serve(lambda *asked: (0, {}, DRIPS[what]()))
    started = time.monotonic()
    with pytest.raises(requests.exceptions.ReadTimeout):
        blob.ask(blob.http_session(), "GET", server.url, 4000, (206,), headers={"Range": "bytes=0-3999"},
                 until=None if limit == "pace" else started + 0.5, timeout=(5, 5))
    assert time.monotonic() - started < 10


def test_an_answer_that_begins_fast_and_then_drips_is_given_up(serve, monkeypatch):
    """What came before the last window does not count for it."""
    monkeypatch.setattr(paced, "SLOW_WINDOW", 0.5)
    head = f"HTTP/1.1 206 X\r\nContent-Length: {len(DATA)}\r\nContent-Range: bytes 0-{len(DATA) - 1}/*\r\n\r\n".encode()
    server = serve(lambda *asked: (0, {}, _drip(head + DATA[:len(DATA) // 2], b"x", 200)))
    started = time.monotonic()
    with pytest.raises(requests.exceptions.ReadTimeout):
        blob.ask(blob.http_session(), "GET", server.url, len(DATA), (206,), headers={"Range": f"bytes=0-{len(DATA) - 1}"},
                 timeout=(5, 5))
    assert time.monotonic() - started < 5


def test_what_is_not_the_body_has_a_limit_too(serve):
    """Interim answers without end, as fast as they come."""
    server = serve(lambda *asked: (0, {}, (b"HTTP/1.1 100 X\r\n\r\n" * 4096 for _ in range(4096))))
    with pytest.raises(requests.exceptions.ConnectionError):
        blob.ask(blob.http_session(), "GET", server.url, 10, (206,), timeout=(5, 5))
    assert server.sent < 32 << 20


@pytest.mark.parametrize("packed", [False, True])
def test_the_body_of_a_redirect_is_not_read(serve, packed):
    bomb = gzip.compress(bytes(256 << 20), 1)
    target = serve(good)

    def answer(method, first, last, headers):
        more = {"Content-Encoding": "gzip", "Content-Length": len(bomb)} if packed else {"Content-Length": 1 << 40}
        return 302, {"Location": target.url, **more}, [bomb] if packed else endless()

    server = serve(answer)
    tracemalloc.start()
    got = blob.ask(blob.http_session(), "GET", server.url, 10, (206,), headers={"Range": "bytes=0-9"})
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert got.content == DATA[:10] and peak < 24 << 20 and server.sent < 64 << 20


def test_a_readers_connection_has_the_same_limits():
    from cdexp import gcptls

    session = gcptls.session(gcptls.context(gcpserver.make_certificate("vm", 1)[0], "".join(gcptls.make_client(1))), "vm")
    pool = session.get_adapter("https://127.0.0.1").poolmanager.connection_from_url("https://127.0.0.1:1")
    assert pool.ConnectionCls.response_class is paced._Answer


def test_a_slow_body_that_moves_is_read_whole(serve, monkeypatch):
    monkeypatch.setattr(paced, "SLOW_WINDOW", 0.2)

    def answer(method, first, last, headers):
        def steps():
            for n in range(0, len(DATA), 1 << 17):
                time.sleep(0.1)
                yield DATA[n:n + (1 << 17)]
        return good(method, first, last, headers)[:2] + (steps(),)

    got = blob.ask(blob.http_session(), "GET", serve(answer).url, len(DATA), (206,), headers={"Range": "bytes=0-1048575"})
    assert got.content == DATA


def test_a_body_cut_short_is_an_error_that_is_tried_again(serve):
    def answer(method, first, last, headers):
        status, more, body = good(method, first, last, headers)
        if method == "GET" and len(server.asked) == 2:
            return status, {**more, "Connection": "close"}, cut(body[0])
        return status, more, body

    def cut(body):
        yield body[:100]
        raise OSError           # the connection ends here

    server = serve(answer)
    disk = opened(server)
    assert disk.pread(4096, 0) == DATA[:4096]
    assert len([a for a in server.asked if "range" in a[3]]) == 2
    disk.close()


@pytest.mark.parametrize("wrong", ["long", "range"])
def test_the_hash_of_a_copy_takes_the_same_care(serve, monkeypatch, wrong):
    monkeypatch.setattr(preserve.time, "sleep", lambda seconds: None)

    def answer(method, first, last, headers):
        status, more, body = good(method, first, last, headers)
        if method == "GET" and first:
            if wrong == "long":
                return status, {**more, "Content-Length": 1 << 40}, endless()
            more["Content-Range"] = f"bytes 0-{last - first}/{len(DATA)}"
        return status, more, body

    server = serve(answer)
    disk = opened(server)
    with pytest.raises(preserve.PreserveError, match="asked for"):
        preserve.digests_of(disk, chunk=1 << 18)
    assert server.sent < 64 << 20
    disk.close()


def test_a_read_without_time_left_still_has_its_one_try(serve):
    """What is there is read: only the tries after the first need time that is left."""
    server = serve(good)
    with blob.FAILED_REQUESTS.counted(patient=True, budget=0):
        far = blob.RemoteDisk(server.url, memory_pages=64)
        far.seek(100)
        assert far.read(50) == DATA[100:150]
