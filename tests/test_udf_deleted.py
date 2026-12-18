"""Deleted UDF file identifiers (cdexp/udf.py): one whose address Windows cleared, or whose file entry now belongs to
another file, is listed by name alone. Reading the entry it points to gave it that entry's times: on CFReDS's Data
Leakage rm#3 disc, ten deleted folders all showed the root directory's (docs/research-log.md)."""

import gzip
import struct
from pathlib import Path

from cdexp import cli
from test_gui import env  # noqa: F401 (fixture)

FIXTURES = Path(__file__).parent / "fixtures"
CHAR_DELETED = 0x04


def _fid(img: bytearray, name: bytes) -> int:
    pos = img.find(b"\x08" + name)
    assert pos > 0 and img.find(b"\x08" + name, pos + 1) == -1
    start = pos - 38 - struct.unpack_from("<H", img, pos - 2)[0]
    assert struct.unpack_from("<H", img, start)[0] == 257          # a file identifier descriptor
    return start


def _rows(path, capsys) -> dict:
    cli.main(["ls", "-l", str(path), "/"])
    return {line.split()[-1]: line for line in capsys.readouterr().out.splitlines()}


def test_deleted_identifiers_never_borrow_another_entrys_times(env, tmp_path, capsys):
    img = bytearray(gzip.decompress((FIXTURES / "optical-udf.img.gz").read_bytes()))
    hello, sub = _fid(img, b"hello.txt"), _fid(img, b"sub")
    path = tmp_path / "intact.img"
    path.write_bytes(img)
    before = _rows(path, capsys)
    assert "-" not in before["hello.txt"].split()[2:4]                # it has its own times
    # Deleted with its address cleared, as Windows leaves it.
    cleared = bytearray(img)
    cleared[hello + 18] |= CHAR_DELETED
    cleared[hello + 20:hello + 36] = bytes(16)
    path = tmp_path / "cleared.img"
    path.write_bytes(cleared)
    row = _rows(path, capsys)["hello.txt"].split()
    assert row[0].endswith("x") and row[2:4] == ["-", "-"] and row[1] == "0B"
    # Deleted, its address now naming another file's entry (the directory sub's): name alone, not sub's times.
    reused = bytearray(img)
    reused[hello + 18] |= CHAR_DELETED
    reused[hello + 20:hello + 30] = img[sub + 20:sub + 30]           # its location; the unique ID stays its own
    path = tmp_path / "reused.img"
    path.write_bytes(reused)
    row = _rows(path, capsys)["hello.txt"].split()
    assert row[2:4] == ["-", "-"]
    # Deleted, its own entry still there (the unique IDs agree): listed with its times and size.
    kept = bytearray(img)
    kept[hello + 18] |= CHAR_DELETED
    path = tmp_path / "kept.img"
    path.write_bytes(kept)
    row = _rows(path, capsys)["hello.txt"].split()
    assert row[2:4] == before["hello.txt"].split()[2:4] and row[0].endswith("x")


def test_the_root_folder_has_its_own_times(env, tmp_path, capsys):  # noqa: F811
    """The MCP server's round r1217 (Data Leakage rm#3): `stat /` gave every time null on a UDF disc; the root's
    file entry holds them, as any folder's does, and the index now keeps them."""
    disc = tmp_path / "disc.img"
    disc.write_bytes(gzip.decompress((FIXTURES / "optical-udf.img.gz").read_bytes()))
    cli.main(["stat", str(disc), "/"])
    out = capsys.readouterr().out
    lines = {line.split()[0]: line for line in out.splitlines() if line.strip()}
    assert "modified" in lines and "None" not in lines["modified"] and "Z" in lines["modified"], out
