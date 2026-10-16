"""SEC Consult's "Pentester's Windows NTFS tricks collection", as they look on disk.

tests/fixtures/ntfs-tricks.img.gz is built by tests/fixtures/make-ntfs-tricks.sh (ntfs-3g), and
ntfs-tricks.json holds what Linux reads for every file and stream. Covered: dot-only and
trailing-dot/space names ("...", ". .", ".. ", "b ", "file. ."), streams on directories
(C:\\Windows\\Tracing:test.dll), on "...", on "test. ." and on the root directory (C:\\:abc.txt),
stream names with characters Windows forbids in file names, and links named "..." or chained.
"""

import csv
import gzip
import hashlib
import json
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote

import pytest

from cdexp import cli, files
import fixturecopy

FIX = Path(__file__).parent / "fixtures"
TRUTH = json.loads((FIX / "ntfs-tricks.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    path = tmp_path_factory.mktemp("tricks") / "ntfs-tricks.img"
    with gzip.open(FIX / "ntfs-tricks.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


@pytest.mark.parametrize("path", sorted(TRUTH["files"]) + sorted(TRUTH["streams"]))
def test_every_file_and_stream_reads_as_on_linux(env, image, capfdbinary, path):
    cli.main(["cat", str(image), path])
    want = TRUTH["files"].get(path) or TRUTH["streams"][path]
    assert hashlib.sha256(capfdbinary.readouterr().out).hexdigest() == want


def test_links_show_their_targets_and_are_not_followed(env, image, capsys):
    for path, target in TRUTH["links"].items():
        cli.main(["stat", str(image), path])
        out = capsys.readouterr().out
        assert target in out and "symlink" in out


def test_names_that_hide_from_windows_are_quoted(env, image, capsys):
    cli.main(["ls", str(image), "/"])
    out = capsys.readouterr()
    lines = out.out.splitlines()
    for name in ("'. '/", "'. .'/", "'.. '/", "'...'/", "'....'/", "'b '/", "'file. .'", "'test. .'"):
        assert name in lines
    assert "file" in lines and "test" in lines and "filex x" in lines  # ordinary names stay as they are
    # The root directory's own stream never shows up as a child, so ls says so.
    assert "/ itself has 1 alternate data stream: abc.txt" in out.err


def test_find_matches_stream_names(env, image, capsys):
    cli.main(["find", str(image), "*.dll"])
    assert "/Windows/Tracing:test.dll" in capsys.readouterr().out
    cli.main(["find", str(image), "*.ps1"])
    assert "/uploadedData:foo.ps1" in capsys.readouterr().out
    cli.main(["find", str(image), "foobar.txt"])
    assert "'/test. .:foobar.txt'" in capsys.readouterr().out


def _manifest(out: Path) -> dict:
    with open(out / "cdexp-manifest.csv", newline="", encoding="utf-8") as f:
        return {row["path"]: row for row in csv.DictReader(f)}


def test_recursive_copy_includes_every_stream(env, image):
    out = env / "out"
    cli.main(["cp", str(image), "/", "-r", "-o", str(out)])
    rows = _manifest(out)
    for path, want in {**TRUTH["files"], **TRUTH["streams"]}.items():
        assert rows[path]["sha256"] == want, path
        assert hashlib.sha256(Path(rows[path]["output"]).read_bytes()).hexdigest() == want
    assert (out / "Windows" / "Tracing[test.dll]").exists()
    assert (out / "[abc.txt]").exists()  # the root directory's stream
    # A stream named ".." stays inside the output folder.
    assert Path(rows["/plain.txt:.."]["output"]).resolve().is_relative_to(out.resolve())
    # NTFS system files' streams ($BadClus:$Bad spans the volume) are not exported unless named.
    assert not [p for p in rows if p.startswith("/$") and ":" in p]


def test_copy_without_streams(env, image):
    out = env / "out"
    cli.main(["cp", str(image), "/", "-r", "--no-streams", "-o", str(out)])
    assert not [p for p in _manifest(out) if ":" in p]


def test_copying_one_file_brings_its_streams(env, image):
    out = env / "out"
    cli.main(["cp", str(image), "/plain.txt", "-o", str(out)])
    assert set(_manifest(out)) == {"/plain.txt", "/plain.txt:..", '/plain.txt:<b>x"y*z?|<i>',
                                   "/plain.txt:Zone.Identifier"}


def test_windows_export_names_are_valid_and_distinct(tmp_path):
    """On Windows, "...", ". ." and ".. " all lose their trailing dots and spaces: no overwrites."""
    taken: set = set()
    outputs = []
    for path in sorted(TRUTH["files"]) + [f"{p.rsplit(':', 1)[0] or '/'}[{p.rsplit(':', 1)[1]}]" for p in TRUTH["streams"]]:
        entry = {"path": path, "deleted": 0, "ref": len(outputs) + 100}
        outputs.append(files.safe_destination(tmp_path, entry, taken, windows=True))
    assert len(set(outputs)) == len(outputs)
    for output in outputs:
        for part in output.relative_to(tmp_path.resolve()).parts:
            assert part and not part.endswith((".", " ")) and not set('<>:"|?*') & set(part), part


def test_gui_search_and_export_streams(env, image):
    from test_gui import Client

    from cdexp.gui.server import make_server

    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        client = Client(app.port, app.token)
        client.json("POST", "/api/disks", {"name": "t", "url": str(image)}, expect=201)
        label = next(v["label"] for v in client.json("GET", "/api/disks/t")["volumes"] if v["fs_type"] == "ntfs")
        base = f"/api/disks/t/volumes/{label}"
        job = client.json("POST", f"{base}/index", {}, expect=202)["job"]
        assert client.wait_job(job["id"])["status"] == "done"

        found = client.json("GET", f"{base}/find?pattern={quote('*.dll')}")
        assert [(r["path"], r.get("stream")) for r in found] == [("/Windows/Tracing", "test.dll")]
        root = client.json("GET", f"{base}/entry?path=/")
        assert root["streams"] == {"abc.txt": 11}

        out = env / "gui-out"
        body = {"paths": [{"path": "/Windows/Tracing", "ref": found[0]["ref"], "stream": "test.dll"}], "output": str(out)}
        job = client.json("POST", f"{base}/export", body, expect=202)["job"]
        assert client.wait_job(job["id"])["status"] == "done"
        assert _manifest(out)["/Windows/Tracing:test.dll"]["sha256"] == TRUTH["streams"]["/Windows/Tracing:test.dll"]

        out = env / "gui-all"
        job = client.json("POST", f"{base}/export", {"paths": ["/"], "output": str(out), "recursive": True}, expect=202)["job"]
        assert client.wait_job(job["id"])["status"] == "done"
        rows = _manifest(out)
        for path, want in TRUTH["streams"].items():
            assert rows[path]["sha256"] == want, path
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.library.close()
