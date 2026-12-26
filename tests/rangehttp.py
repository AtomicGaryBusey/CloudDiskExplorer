"""A file served over HTTP with Range support, standing in for a blob SAS URL (conftest.range_server).

A module of its own, not conftest.py: a test importing `conftest` by name gets whichever conftest.py the run
imported under that name, tests/blackbox's in a whole-suite run (test_vhdx failed so, 2026-11-25)."""

import http.server
import re
from pathlib import Path


class RangeHandler(http.server.BaseHTTPRequestHandler):
    """Minimal HTTP server with Range support, standing in for a blob SAS URL."""

    path_on_disk: Path = None
    requests_seen: list = []

    def log_message(self, *args):
        pass

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", str(self.path_on_disk.stat().st_size))
        self.send_header("ETag", '"test-etag"')
        self.end_headers()

    def do_GET(self):
        match = re.match(r"bytes=(\d+)-(\d+)", self.headers.get("Range", ""))
        if not match:
            self.send_response(400)
            self.end_headers()
            return
        start, end = int(match[1]), int(match[2])
        type(self).requests_seen.append((start, end))
        with open(self.path_on_disk, "rb") as f:
            f.seek(start)
            data = f.read(end - start + 1)
        self.send_response(206)
        self.send_header("Content-Range", f"bytes {start}-{end}/*")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
