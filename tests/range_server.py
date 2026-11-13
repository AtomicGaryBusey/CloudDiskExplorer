"""A range-serving web server for one file on a given port, as a process of its own, so a test can stop it and
start it again (a real outage of a disk's source: tests/test_outage_real.py).

    python tests/range_server.py FILE PORT [SECONDS-BEFORE-EACH-ANSWER]
"""
import http.server
import os
import re
import sys
import time


def main() -> None:
    path, port = sys.argv[1], int(sys.argv[2])
    delay = float(sys.argv[3]) if len(sys.argv) > 3 else 0.0
    size = os.path.getsize(path)

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_HEAD(self):
            self.send_response(200)
            self.send_header("Content-Length", str(size))
            self.send_header("ETag", '"range-server"')
            self.end_headers()

        def do_GET(self):
            match = re.match(r"bytes=(\d+)-(\d+)", self.headers.get("Range", ""))
            if not match:
                self.send_response(400)
                self.end_headers()
                return
            start, end = int(match[1]), int(match[2])
            time.sleep(delay)
            with open(path, "rb") as source:
                source.seek(start)
                data = source.read(end - start + 1)
            self.send_response(206)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    http.server.ThreadingHTTPServer.allow_reuse_address = True
    http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
