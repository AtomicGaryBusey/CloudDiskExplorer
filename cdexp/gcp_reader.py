"""The block server a Google Cloud reader VM runs (see docs/design/gcp.md).

Google Cloud has no API that reads snapshot data, so `cdexp gcp open` attaches a disk made from the
snapshot, read-only, to a small VM that runs this file and nothing else of Cloud Disk Explorer's. It
serves the raw block device over HTTP, as an Azure page blob is served over a SAS URL:

- `HEAD /disk/NAME`: the size (`Content-Length`) of /dev/disk/by-id/google-NAME, where NAME is a device name
  Cloud Disk Explorer gave an attached disk (`evidence`, `evidence-2`, ...; nothing else is served);
- `GET /disk/NAME` with one `Range: bytes=A-B`: those bytes (206), at most MAX_RANGE per request;
- `/disk` is `/disk/evidence`;
- every request must carry the token, as `?token=` (Cloud Disk Explorer redacts query strings from its
  logs, as it does SAS tokens); anything else gets 403 or 404.

It parses nothing on the disk, so hostile evidence runs through no parser on the VM. The device is opened
read-only, and the disk is attached read-only besides. Each request is logged (without the token) to
stderr; on the reader VM the server runs under systemd-run, so that is the cdexp-reader unit's journal
(not checked on a VM; the VM is deleted with its journal when the reader is closed).

Standard library only: it runs on a stock Debian image as `python3 gcp_reader.py DIRECTORY PORT TOKEN_FILE`
(DIRECTORY holds the devices: /dev/disk/by-id on the VM). Disks attached later are served as they appear.
"""

from __future__ import annotations

import hmac
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MAX_RANGE = 16 << 20
_RANGE = re.compile(r"^bytes=(\d+)-(\d+)$")
_DEVICE = re.compile(r"^evidence(-[0-9]{1,3})?$")
PREFIX = "google-"


def make_server(directory: str, port: int, token: str, host: str = "0.0.0.0") -> ThreadingHTTPServer:
    devices: dict[str, tuple[int, int]] = {}  # name -> (fd, size), opened read-only on first use
    lock = threading.Lock()
    expected = token.encode()

    def device(name: str):
        with lock:
            if name not in devices:
                try:
                    fd = os.open(os.path.join(directory, PREFIX + name), os.O_RDONLY)
                except OSError:
                    return None
                devices[name] = (fd, os.lseek(fd, 0, os.SEEK_END))
            return devices[name]

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "cdexp-reader"
        sys_version = ""

        def log_message(self, *args):  # the default logs the request line, token included
            pass

        def _log(self, status: int, length: int = 0) -> None:
            with lock:
                print(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {self.client_address[0]} "
                      f"{self.command} {self.headers.get('Range', '-')} {status} {length}", file=sys.stderr,
                      flush=True)

        def _reply(self, status: int, body: bytes = b"", headers: dict | None = None) -> None:
            self.send_response(status)
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            if "Content-Length" not in (headers or {}):
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)
            self._log(status, len(body))

        def _allowed(self):
            """The (fd, size) of the requested device, or None after replying 403 or 404."""
            url = urlsplit(self.path)
            given = (parse_qs(url.query).get("token") or [""])[0].encode()
            if not hmac.compare_digest(given, expected):
                self._reply(403)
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
            data = os.pread(fd, end - start + 1, start)
            self._reply(206, data, {"Content-Range": f"bytes {start}-{start + len(data) - 1}/{size}",
                                    "Content-Type": "application/octet-stream"})

        def _refuse(self):
            self._reply(405)

        do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _refuse

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server


def main(argv=None):
    argv = argv or sys.argv[1:]
    if len(argv) != 3:
        raise SystemExit("usage: gcp_reader.py DIRECTORY PORT TOKEN_FILE")
    directory, port, token_file = argv
    with open(token_file, encoding="ascii") as fh:
        token = fh.read().strip()
    if len(token) < 32:
        raise SystemExit("the token is too short")
    server = make_server(directory, int(port), token)
    print(f"serving {directory}/{PREFIX}evidence* read-only on port {port}", file=sys.stderr, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
