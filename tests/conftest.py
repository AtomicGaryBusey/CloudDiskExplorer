import http.server
import os
import re
import shutil
import subprocess
import threading
from pathlib import Path

import pytest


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
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def range_server(tmp_path):
    """Serve a file over HTTP with Range support. Yields a function mapping a Path to a URL."""
    servers = []

    def serve(path: Path) -> str:
        handler = type("Handler", (RangeHandler,), {"path_on_disk": path, "requests_seen": []})
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        serve.handler = handler
        return f"http://127.0.0.1:{server.server_port}/disk.vhd?sv=test&sig=SECRET"

    yield serve
    for server in servers:
        server.shutdown()


@pytest.fixture(scope="session")
def fat_image(tmp_path_factory):
    """A small MBR disk with one FAT32 partition and a couple of files (macOS hdiutil)."""
    if not shutil.which("hdiutil"):
        pytest.skip("needs hdiutil to build the FAT test image")
    work = tmp_path_factory.mktemp("fat")
    dmg = work / "t.dmg"
    subprocess.run(["hdiutil", "create", "-quiet", "-size", "40m", "-fs", "MS-DOS FAT32", "-volname", "TEST",
                    "-layout", "MBRSPUD", "-type", "UDIF", str(dmg)], check=True)
    out = subprocess.run(["hdiutil", "attach", "-nobrowse", str(dmg)], check=True, capture_output=True, text=True, encoding="utf-8")
    mount = [line.split("\t")[-1].strip() for line in out.stdout.splitlines() if "/Volumes/" in line][0]
    try:
        (Path(mount) / "Windows" / "System32").mkdir(parents=True)
        (Path(mount) / "Windows" / "System32" / "hello.txt").write_text("hello from fat\n", encoding="utf-8")
        (Path(mount) / "big.bin").write_bytes(os.urandom(3 * 1024 * 1024 + 123))
    finally:
        subprocess.run(["hdiutil", "detach", "-quiet", mount], check=True)
    subprocess.run(["hdiutil", "convert", "-quiet", str(dmg), "-format", "UDTO", "-o", str(work / "t")], check=True)
    return work / "t.cdr"
