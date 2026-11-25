"""What real browsers do with a GUI download that fails part way, and with one that completes.

The GUI streams a download (chunked) after its headers are sent, so a read error part way (a corrupt compression unit,
a lost connection to the blob) can only end the response early: tests/test_secreview_gui.py checks that the server
does so. This checks what each browser engine then does with it: a failed download must be reported as failed and its
partial file not kept, while the control (the same 3 MiB, completed) is saved whole.

    .venv/bin/python tests/gui/download_failure.py [--browsers chromium,firefox,webkit] [--out DIR]

Needs Playwright with those engines (`python -m playwright install chromium firefox webkit`). WebKit is Safari's engine
in Playwright's build, not the Safari app. Writes report.json under --out (default .cache/download-failure/<time>);
exits 1 if a check fails.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

SIZE = 3 << 20   # what each download sends before it fails or ends


class _VolumeState:
    fs_lock = threading.RLock()

    def open_volume(self):
        return None


def start_server():
    """The GUI server, in this process, on throwaway folders, with two downloads: /fail.bin sends SIZE bytes and then
    fails as a read error would; /ok.bin sends the same and completes."""
    from cdexp import cli
    from cdexp.gui import server as gui_server

    folder = Path(tempfile.mkdtemp(prefix="cdexp-download-failure-"))
    cli.CACHE, cli.CONFIG = folder / "cache", folder / "config"
    httpd, app = gui_server.make_server(0)
    entries = {p: {"name": p[1:], "path": p, "ref": 5, "kind": "file", "size": SIZE, "streams": None}
               for p in ("/fail.bin", "/ok.bin")}
    app.downloadable = lambda name, label, path, *a, **k: (_VolumeState(), entries[path], "")

    def chunks(self, volume, state, entry, size, stream, variant):
        for _ in range(SIZE // (1 << 20)):
            yield bytes([0x41 + len(entry["path"]) % 26]) * (1 << 20)
            time.sleep(0.05)   # as a remote read would: the browser has started writing the file
        if entry["path"] == "/fail.bin":
            raise ValueError("corrupt compression unit (deliberate, download_failure.py)")

    gui_server.Handler._variant_chunks = chunks
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, app


def check(engine: str, app, out: Path) -> dict:
    from playwright.sync_api import sync_playwright

    base = f"http://127.0.0.1:{app.port}"
    result = {}
    with sync_playwright() as p:
        browser = getattr(p, engine).launch(headless=True)
        context = browser.new_context(accept_downloads=True)
        page = context.new_page()
        page.goto(base + "/")   # the GUI's own page: the download is started from its origin, as the GUI does
        for path in ("/fail.bin", "/ok.bin"):
            ticket = app.issue_ticket("d", "0", {"path": path})["ticket"]
            url = f"{base}/api/disks/d/volumes/0/download?ticket={quote(ticket)}"
            with page.expect_download(timeout=60000) as info:
                page.evaluate("url => { const a = document.createElement('a'); a.href = url; a.download = ''; "
                              "document.body.appendChild(a); a.click(); a.remove(); }", url)
            download = info.value
            failure = download.failure()   # waits for the download to finish one way or the other
            saved = None
            if failure is None:
                target = out / f"{engine}-{path[1:]}"
                download.save_as(target)
                saved = target.stat().st_size
            result[path] = {"failure": failure, "saved_bytes": saved, "suggested_filename": download.suggested_filename}
        version = browser.version
        browser.close()
    return {"version": version, "downloads": result}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--browsers", default="chromium,firefox,webkit")
    parser.add_argument("--out", type=Path, default=ROOT / ".cache" / "download-failure" / time.strftime("%Y%m%d-%H%M%S"))
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    httpd, app = start_server()
    report, failed = {}, 0
    try:
        for engine in args.browsers.split(","):
            try:
                got = check(engine, app, out)
            except Exception as exc:
                got = {"error": f"{type(exc).__name__}: {exc}"}
            report[engine] = got
            downloads = got.get("downloads", {})
            fail, ok = downloads.get("/fail.bin", {}), downloads.get("/ok.bin", {})
            checks = [
                ("the download that failed part way is reported as failed", bool(fail) and fail["failure"] is not None),
                ("and no file of it is kept", bool(fail) and fail["saved_bytes"] is None),
                (f"the completed download is saved whole ({SIZE} bytes)", bool(ok) and ok["failure"] is None
                 and ok["saved_bytes"] == SIZE),
            ]
            print(f"{engine} {got.get('version', '')}" + (f": {got['error']}" if "error" in got else ""))
            for text, ok_ in checks:
                failed += not ok_
                print(f"  {'ok  ' if ok_ else 'FAIL'}  {text}")
            if fail:
                print(f"        (failed download: {fail['failure']!r})")
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.library.close()
    (out / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"report: {out / 'report.json'}")
    return 1 if failed else 0


if __name__ == "__main__":
    os.environ.setdefault("PYTHONUNBUFFERED", "1")
    sys.exit(main())
