"""Emoji and other names past U+FFFF, on every file system, through every layer.

tests/fixtures/emoji.img.gz (built by make-emoji.sh): ext4, XFS, NTFS, exFAT and FAT32, each with a single
emoji, a ZWJ family, a skin tone, a variation selector, a flag, an emoji folder and a 60-emoji name (244
UTF-8 bytes, 124 UTF-16 units); each file holds its own name. Plus the odd names each file system allows:
a lone UTF-16 surrogate on NTFS (stored as the text \\uD83D, names.py) and bytes that are not UTF-8 on ext4
and XFS (\\xff). Checked: index, lookup by exact name, reading, find, export to this machine's file system,
the timeline's CSV, the GUI API (ls, entry, download) and its JSON.
"""

import gzip
import io
import json
from pathlib import Path
from urllib.parse import quote

import pytest

from cdexp import cli, files, index
from cdexp.blob import LocalDisk
from cdexp.disk import get_volume

from test_gui import env, server, vol_url  # noqa: F401 (fixtures)
import fixturecopy

FIXTURES = Path(__file__).parent / "fixtures"
MANIFEST = json.loads((FIXTURES / "emoji.json").read_text(encoding="utf-8"))
VOLUMES = {"0": "ext", "1": "xfs", "2": "ntfs", "3": "exfat", "4": "fat"}
LONE = "/lone-\\uD83DSURRX.txt"         # the text Cloud Disk Explorer stores and shows
BAD_UTF8 = "/bad-\\xff\\xfe.txt"


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    path = tmp_path_factory.mktemp("emoji") / "emoji.img"
    with gzip.open(FIXTURES / "emoji.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


@pytest.fixture(scope="module")
def indexed(image, tmp_path_factory):
    work = tmp_path_factory.mktemp("emoji-index")
    disk = LocalDisk(str(image))
    out = {}
    for label, fs_type in VOLUMES.items():
        volume = get_volume(disk, label)
        assert volume.fs_type == fs_type
        index.build_index(volume, disk, work / f"{label}.db", log=lambda *_: None).db.close()
        out[label] = (volume, index.open_index(work / f"{label}.db"))
    yield disk, out
    for _, ix in out.values():
        ix.db.close()
    disk.close()


@pytest.mark.parametrize("label", list(VOLUMES))
def test_every_name_reads_back(indexed, label):
    disk, volumes = indexed
    volume, idx = volumes[label]
    for path, content in MANIFEST["files"].items():
        entry = idx.lookup(path)
        assert entry is not None, f"{VOLUMES[label]}: {path!r} missing"
        assert entry["name"] == path.rsplit("/", 1)[1]
        out = io.BytesIO()
        files.extract(volume, disk, entry, out)
        assert out.getvalue().decode("utf-8") == content, f"{VOLUMES[label]}: {path!r}"
    names = [row["name"] for row in idx.children("/")]
    assert not any("\x00" in name for name in names), "exFAT: names padded with NULs"
    assert "EMOJIFAT" not in names, "FAT: the volume label listed as a file"


def test_odd_names(indexed):
    disk, volumes = indexed
    volume, idx = volumes["2"]
    entry = idx.lookup(LONE)
    assert entry is not None and b"lone surrogate" in _read(volume, disk, entry)
    for label in ("0", "1"):
        volume, idx = volumes[label]
        entry = idx.lookup(BAD_UTF8)
        assert entry is not None and _read(volume, disk, entry) == b"invalid utf-8 name\n"


def _read(volume, disk, entry) -> bytes:
    out = io.BytesIO()
    files.extract(volume, disk, entry, out)
    return out.getvalue()


@pytest.fixture
def saved(env, image):  # noqa: F811
    cli.main(["add", "emoji", str(image)])
    for label in VOLUMES:
        cli.main(["index", "emoji", "-v", label])
    return image


@pytest.mark.parametrize("label", list(VOLUMES))
def test_cli_cat_find_export_timeline(saved, env, label, capfdbinary):  # noqa: F811
    capfdbinary.readouterr()
    for path, content in MANIFEST["files"].items():
        cli.main(["cat", "emoji", "-v", label, path])
        assert capfdbinary.readouterr().out.decode("utf-8") == content
    # Names are listed with invisible characters escaped (‍ for ZWJ); typing that form back works too.
    cli.main(["cat", "emoji", "-v", label, "/family 👨\\u200d👩\\u200d👧\\u200d👦.txt"])
    assert capfdbinary.readouterr().out.decode("utf-8").startswith("zwj: ")
    cli.main(["find", "emoji", "-v", label, "*🚀*"])
    assert "nested 🚀.txt" in capfdbinary.readouterr().out.decode("utf-8")

    out = env / f"export-{label}"
    cli.main(["cp", "emoji", "-v", label, "-r", "/", "-o", str(out)])
    capfdbinary.readouterr()
    for path, content in MANIFEST["files"].items():
        exported = files.io_path(out / path.lstrip("/"))    # 60 emoji are 120 UTF-16 units: a long path on Windows
        assert exported.read_text(encoding="utf-8") == content, f"export of {path!r}"

    csv_path = env / f"timeline-{label}.csv"
    cli.main(["timeline", "emoji", "-v", label, "-o", str(csv_path)])
    capfdbinary.readouterr()
    # The timeline is a bodyfile ('|'-separated, for mactime): names are written as `ls` shows them, emoji
    # sequences whole and invisible characters escaped, so no name can forge a field or a line.
    text = csv_path.read_text(encoding="utf-8")
    for path in MANIFEST["files"]:
        assert f"|{cli._printable(path)}|" in text, f"timeline lacks {path!r}"
    assert "family \U0001F468\u200d\U0001F469\u200d\U0001F467\u200d\U0001F466.txt" in text


def test_shown_names_keep_emoji_sequences_and_escape_the_rest():
    shown = cli._printable
    assert shown("family \U0001F468\u200d\U0001F469\u200d\U0001F467\u200d\U0001F466.txt") == \
        "family \U0001F468\u200d\U0001F469\u200d\U0001F467\u200d\U0001F466.txt"
    assert shown("\U0001F3F3\ufe0f\u200d\U0001F308") == "\U0001F3F3\ufe0f\u200d\U0001F308"  # rainbow flag
    assert shown("a\u200db") == "a\\u200db"                     # a joiner between letters: hidden, so escaped
    assert shown("x\u200d\U0001F44D") == "x\\u200d\U0001F44D"
    assert shown("\u200d\U0001F44D") == "\\u200d\U0001F44D"      # leading
    assert shown("evil\u202etxt.exe") == "evil\\u202etxt.exe"   # right-to-left override: always escaped


@pytest.mark.parametrize("label", ["2", "0"])
def test_cli_odd_names(saved, label, capfdbinary):
    capfdbinary.readouterr()
    cli.main(["cat", "emoji", "-v", label, LONE if label == "2" else BAD_UTF8])
    assert capfdbinary.readouterr().out in (b"lone surrogate\n", b"invalid utf-8 name\n")


def test_gui_lists_reads_and_downloads(saved, server):  # noqa: F811
    for label in VOLUMES:
        root = server.json("GET", vol_url("emoji", label, "ls", path="/"))
        names = {row["name"] for row in root}
        for path in MANIFEST["files"]:
            if path.count("/") == 1:
                assert path[1:] in names, f"GUI {VOLUMES[label]}: {path!r}"
        for path, content in MANIFEST["files"].items():
            detail = server.json("GET", vol_url("emoji", label, "entry", path=path))
            assert detail["path"] == path
            response, raw = server.request("GET", vol_url("emoji", label, "download", path=path))
            assert response.status == 200 and raw.decode("utf-8") == content
            # The download's file name survives (RFC 6266 filename*).
            assert quote(path.rsplit("/", 1)[1], safe="") in response.getheader("Content-Disposition")
    lone = server.json("GET", vol_url("emoji", "2", "entry", path=LONE))
    assert lone["name"] == LONE[1:]
    for body in server.bodies:
        json.loads(body) if body[:1] in (b"[", b"{") else None  # every JSON reply parses


def test_half_a_surrogate_pair_reads_the_same_everywhere():
    # the Windows session's run of 2026-10-30: the index, listings and the manifest showed \uD83D, cli._printable
    # \ud83d, and a name typed back as _printable showed it did not open (unescape took upper case only)
    from cdexp.cli import _printable
    from cdexp.names import escape_lone_surrogates, unescape_lone_surrogates

    raw = "lone-\ud83dSURRX.txt"
    assert _printable(raw) == escape_lone_surrogates(raw) == "lone-\\uD83DSURRX.txt"
    assert unescape_lone_surrogates("lone-\\ud83dSURRX.txt") == unescape_lone_surrogates("lone-\\uD83DSURRX.txt") == raw
    assert _printable("‮­") == "\\u202e\\xad"                     # other escapes unchanged
