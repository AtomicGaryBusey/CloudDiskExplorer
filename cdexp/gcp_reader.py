"""The block server a Google Cloud reader VM runs (see docs/design/gcp.md).

Google Cloud has no API that reads snapshot data, so `cdexp gcp open` attaches a disk made from the
snapshot, read-only, to a small VM that runs this file and nothing else of Cloud Disk Explorer's. It
serves the raw block device over HTTPS, as an Azure page blob is served over a SAS URL:

- `HEAD /disk/NAME`: the size (`Content-Length`) of /dev/disk/by-id/google-NAME, where NAME is a device name
  Cloud Disk Explorer gave an attached disk (`evidence`, `evidence-2`, ...; nothing else is served);
- `GET /disk/NAME` with one `Range: bytes=A-B`: those bytes (206), at most MAX_RANGE per request;
- `/disk` is `/disk/evidence`;
- the token is never sent. Each request carries `X-Cdexp-Auth: NONCE MAC`, an HMAC with the token over the
  nonce, method, path and range (a nonce is accepted once); anything else gets 403 or 404. Each answer to an
  authenticated request carries `X-Cdexp-Proof`, an HMAC with the token over that nonce, the status, the length,
  the range and the SHA-256 of the body, which the client checks before it believes a byte;
- only TLS 1.3 is spoken, with a certificate made for this one reader, the only one its client trusts (gcptls.py). So
  a program that holds the tunnel's local port instead of gcloud (another user of the computer) cannot read the
  evidence that passes through it, learns no token and cannot serve its own bytes as the evidence;
- it answers only a client that shows the certificate made for this reader's client and has its key, which never leaves the
  computer that made it. So the token, which is in the VM's metadata, opens nothing here;
- only connections from Google's IAP range are served (`main`): not other VMs of the network;
- a connection has HANDSHAKE seconds in all, however slowly it sends, to bring its first request that proves the token. At most
  UNPROVEN of them wait for that at a time, and the oldest gives way to a new one, so that whoever may use IAP but has no
  token does not hold the VM's threads or keep the client out by waiting. One given way takes a moment more to end, so a
  flood of new ones can still have more threads than that and slow the client. One that has proved it is closed when
  unused for IDLE seconds.

It parses nothing on the disk, so hostile evidence runs through no parser on the VM. The device is opened
read-only, and the disk is attached read-only besides. Each request is logged (without the token) to
stderr; on the reader VM the server runs under systemd-run, so that is the cdexp-reader unit's journal
(not checked on a VM; the VM is deleted with its journal when the reader is closed).

Standard library only: it runs on a stock Debian image as `python3 gcp_reader.py DIRECTORY PORT TOKEN_FILE
CERTIFICATE_FILE KEY_FILE CLIENT_FILE` (DIRECTORY holds the devices: /dev/disk/by-id on the VM). Disks attached later are served as they appear.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import re
import socket
import ssl
import sys
import threading
import time
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

MAX_RANGE = 16 << 20
_RANGE = re.compile(r"^bytes=(\d+)-(\d+)$")
_DEVICE = re.compile(r"^evidence(-[0-9]{1,3})?$")
_NONCE = re.compile(r"^[0-9a-f]{32}$")
PREFIX = "google-"
IAP_RANGE = "35.235.240.0/20"  # where IAP TCP forwarding connects from
AUTH_HEADER = "X-Cdexp-Auth"
PROOF_HEADER = "X-Cdexp-Proof"
NONCES_KEPT = 1 << 16
HANDSHAKE = 20.0        # seconds a connection has to become a TLS one and prove that it holds the token
UNPROVEN = 256          # connections that have not yet (cdexp opens 16 for a disk at once)
PROVEN = 1024           # those that have
IDLE = 900.0            # seconds one of these may go without a request (cdexp makes a new one then)


def request_mac(token: str, nonce: str, method: str, path: str, byte_range: str) -> str:
    """What a client proves it holds the token with (the token itself never travels)."""
    message = "\n".join(("cdexp-reader-request", nonce, method, path, byte_range))
    return hmac.new(token.encode(), message.encode(), hashlib.sha256).hexdigest()


def response_mac(token: str, nonce: str, status: int, length: str, content_range: str, body_sha256: str) -> str:
    """What the reader proves an answer is its own with: bound to the request's nonce and to the bytes sent."""
    message = "\n".join(("cdexp-reader-response", nonce, str(status), length, content_range, body_sha256))
    return hmac.new(token.encode(), message.encode(), hashlib.sha256).hexdigest()


def tls_context(certificate_file: str, key_file: str, client_file: str) -> ssl.SSLContext:
    """`client_file`: the only certificate a client may show."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(certificate_file, key_file)
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(client_file)
    context.num_tickets = 0         # no connection rests on an earlier one's proof
    return context


def _say_why(sock: ssl.SSLSocket) -> None:
    """Lets a client that was refused read why: closed with its first request unread, the connection is reset, and the refusal
    is lost with it. A few reads, a second in all but for the last."""
    try:
        socket.socket.shutdown(sock, socket.SHUT_WR)
        sock.settimeout(0.5)
        until = time.monotonic() + 1
        while time.monotonic() < until and socket.socket.recv(sock, 1 << 16):
            pass
    except (OSError, ValueError):
        pass


class _Connection:
    def __init__(self, sock):
        self.sock, self.proven, self.dropped = sock, False, False
        self.until = time.monotonic() + HANDSHAKE

    def drop(self) -> None:
        """Ends whatever its thread waits for. (socket's own shutdown: SSLSocket's takes the TLS state from under the thread.)"""
        self.dropped = True
        try:
            socket.socket.shutdown(self.sock, socket.SHUT_RDWR)
        except OSError:
            pass


def make_server(directory: str, port: int, token: str, tls: ssl.SSLContext, host: str = "0.0.0.0",
                allow_from: str | None = None) -> ThreadingHTTPServer:
    """`allow_from`: the only network clients may connect from (None: any). There is no server without `tls`."""
    devices: dict[str, tuple[int, int]] = {}  # name -> (fd, size), opened read-only on first use
    lock = threading.Lock()
    seen: OrderedDict[str, None] = OrderedDict()   # nonces already used, so a captured request cannot be replayed
    allowed = ipaddress.ip_network(allow_from) if allow_from else None
    held: OrderedDict = OrderedDict()       # the connection as accepted -> _Connection, oldest first
    mine = threading.local()                # .connection: the one that this thread serves

    def device(name: str):
        with lock:
            if name not in devices:
                try:
                    fd = os.open(os.path.join(directory, PREFIX + name), os.O_RDONLY | getattr(os, "O_BINARY", 0))
                except OSError:
                    return None
                devices[name] = (fd, os.lseek(fd, 0, os.SEEK_END))
            return devices[name]

    def proven(connection: _Connection) -> bool:
        """Its request holds the token: it may stay. False when as many as may be here have proved it."""
        with lock:
            if not connection.proven and sum(each.proven for each in held.values()) >= PROVEN:
                return False
            connection.proven, connection.until = True, time.monotonic() + IDLE
        return True

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "cdexp-reader"
        sys_version = ""
        disable_nagle_algorithm = True      # an answer is two writes: the second waited 40 ms for the first's ACK (measured on Linux)

        def log_message(self, *args):  # the default logs the request line, token included
            pass

        def _log(self, status: int, length: int = 0) -> None:
            with lock:
                print(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {self.client_address[0]} "
                      f"{self.command} {self.headers.get('Range', '-')} {status} {length}", file=sys.stderr,
                      flush=True)

        def _reply(self, status: int, body: bytes = b"", headers: dict | None = None) -> None:
            headers = dict(headers or {})
            headers.setdefault("Content-Length", str(len(body)))
            nonce = getattr(self, "nonce", None)
            if nonce:   # an authenticated request: prove the answer is ours
                headers[PROOF_HEADER] = response_mac(
                    token, nonce, status, headers["Content-Length"], headers.get("Content-Range", ""),
                    hashlib.sha256(body if self.command != "HEAD" else b"").hexdigest())
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)
            self._log(status, len(body))

        def _allowed(self):
            """The (fd, size) of the requested device, or None after replying 403 or 404."""
            self.nonce = None
            url = urlsplit(self.path)
            nonce, _, mac = self.headers.get(AUTH_HEADER, "").partition(" ")
            expected = request_mac(token, nonce, self.command, url.path, self.headers.get("Range", ""))
            if not _NONCE.match(nonce) or not hmac.compare_digest(mac.encode(), expected.encode()):
                self._reply(403)
                return None
            with lock:
                if nonce in seen:
                    replayed = True
                else:
                    replayed = False
                    seen[nonce] = None
                    while len(seen) > NONCES_KEPT:
                        seen.popitem(last=False)
            if replayed:
                self._reply(403)
                return None
            self.nonce = nonce
            if not proven(mine.connection):
                self.close_connection = True
                self._reply(503, headers={"Connection": "close"})
                return None
            name = "evidence" if url.path == "/disk" else url.path[len("/disk/"):] if url.path.startswith("/disk/") else ""
            found = device(name) if _DEVICE.match(name) else None
            if found is None:
                self._reply(404)
            return found

        def do_HEAD(self):
            found = self._allowed()
            if found:
                self._reply(200, headers={"Content-Length": str(found[1]), "Accept-Ranges": "bytes"})

        def do_GET(self):
            found = self._allowed()
            if not found:
                return
            fd, size = found
            match = _RANGE.match(self.headers.get("Range", ""))
            if not match:
                self._reply(400, b"one Range: bytes=A-B header is required\n")
                return
            start, end = int(match[1]), int(match[2])
            if start > end or start >= size:
                self._reply(416, headers={"Content-Range": f"bytes */{size}"})
                return
            end = min(end, size - 1)
            if end - start + 1 > MAX_RANGE:
                self._reply(400, f"at most {MAX_RANGE} bytes per request\n".encode())
                return
            if hasattr(os, "pread"):
                data = os.pread(fd, end - start + 1, start)
            else:       # Windows, where the tests run it: one position per device, so one read at a time
                with lock:
                    os.lseek(fd, start, os.SEEK_SET)
                    data = os.read(fd, end - start + 1)
            self._reply(206, data, {"Content-Range": f"bytes {start}-{start + len(data) - 1}/{size}",
                                    "Content-Type": "application/octet-stream"})

        def _refuse(self):
            # The connection closed after it: a refused request's body is never read, so on HTTP/1.1 its bytes were
            # taken for the next request on the connection (still signed, fresh and from the IAP range, so nothing
            # was gained; the engineering review's D-306)
            self.nonce = None
            self.close_connection = True
            self._reply(405, headers={"Connection": "close"})

        do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _refuse

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 128        # with Python's 5, a client waited a second and more behind 300 others (Linux)

        def verify_request(self, request, client_address):
            # Checked before a thread is started for the connection: other VMs of the network are dropped at once.
            if allowed is None:
                return True
            try:
                return ipaddress.ip_address(client_address[0]) in allowed
            except ValueError:
                return False

        def process_request(self, request, client_address):
            with lock:
                waiting = [each for each in held.values() if not each.proven and not each.dropped]
                if len(waiting) >= UNPROVEN:
                    waiting[0].drop()
                held[request] = _Connection(request)
            super().process_request(request, client_address)

        def service_actions(self):          # twice a second (serve_forever)
            super().service_actions()
            now = time.monotonic()
            with lock:
                for connection in held.values():
                    if connection.until < now:
                        connection.drop()

        def finish_request(self, request, client_address):
            # In the connection's own thread, so one that says nothing holds nobody else up
            with lock:
                mine.connection = held[request]
            try:
                self._serve(request, client_address, mine.connection)
            finally:
                with lock:
                    held.pop(request, None)

        def _serve(self, request, client_address, connection):
            request.settimeout(HANDSHAKE)
            try:
                secured = tls.wrap_socket(request, server_side=True, do_handshake_on_connect=False)
                with lock:                  # `request` has given its socket away: this is the one to drop now
                    connection.sock = secured
                    gone = connection.dropped
                try:
                    if gone:
                        raise TimeoutError
                    secured.do_handshake()
                except BaseException:
                    _say_why(secured)
                    secured.close()
                    raise
            except (OSError, ValueError) as exc:    # no TLS, an alert, silence: not one byte of HTTP is answered
                with lock:
                    print(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {client_address[0]} no TLS: "
                          f"{type(exc).__name__}", file=sys.stderr, flush=True)
                return
            with secured:
                secured.settimeout(None)
                try:
                    self.RequestHandlerClass(secured, client_address, self)
                except OSError:             # the client went away, or was dropped
                    pass

    return Server((host, port), Handler)


def main(argv=None):
    argv = argv or sys.argv[1:]
    if len(argv) != 6:
        raise SystemExit("usage: gcp_reader.py DIRECTORY PORT TOKEN_FILE CERTIFICATE_FILE KEY_FILE CLIENT_FILE")
    directory, port, token_file, certificate_file, key_file, client_file = argv
    with open(token_file, encoding="ascii") as fh:
        token = fh.read().strip()
    if len(token) < 32:
        raise SystemExit("the token is too short")
    server = make_server(directory, int(port), token, tls_context(certificate_file, key_file, client_file), allow_from=IAP_RANGE)
    print(f"serving {directory}/{PREFIX}evidence* read-only on port {port}", file=sys.stderr, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
