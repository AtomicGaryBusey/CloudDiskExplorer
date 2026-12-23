"""Deleted UDF file identifiers (cdexp/udf.py): one whose address Windows cleared, or whose file entry now belongs to
another file, is listed by name alone. Reading the entry it points to gave it that entry's times: on CFReDS's Data
Leakage rm#3 disc, ten deleted folders all showed the root directory's (docs/research-log.md)."""

import gzip
import io
import lzma
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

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


def test_a_deleted_name_listed_alone_says_where_its_times_are(env, tmp_path, capsys):  # noqa: F811
    """The MCP server's round r1217 (DL rm#3): folders renamed then deleted were listed under both names with no times
    and nothing to link them. A name listed alone carries a note (stat's "recovered", the API's recovery_note) saying
    why, and that udf-history reads the earlier directory versions for its times and other names."""
    img = bytearray(gzip.decompress((FIXTURES / "optical-udf.img.gz").read_bytes()))
    hello = _fid(img, b"hello.txt")
    img[hello + 18] |= CHAR_DELETED
    img[hello + 20:hello + 36] = bytes(16)          # its address cleared, as Windows leaves it
    path = tmp_path / "cleared.img"
    path.write_bytes(img)
    cli.main(["stat", str(path), "/hello.txt"])
    out = capsys.readouterr().out
    recovered = next(line for line in out.splitlines() if line.strip().startswith("recovered"))
    assert "deleted, its address cleared: listed by name alone" in recovered and "udf-history" in recovered, out


def test_a_deleted_files_blocks_in_use_again_are_counted(tmp_path):
    """Whether a deleted file's bytes may be a later file's was "unknown" on UDF, though its space bitmap tells."""
    from cdexp import files
    from cdexp.udf import UdfFS

    img = bytearray(gzip.decompress((FIXTURES / "optical-udf.img.gz").read_bytes()))

    def said(raw):
        fs = UdfFS(io.BytesIO(bytes(raw)))
        entry = next(e for e in fs.entries() if e.path == "/random.bin")
        row = {"deleted": 1, "kind": "file", "ref": fs.entries().index(entry) + 1, "size": entry.size, "ntfs": None}
        return fs, entry, files.deleted_clusters(SimpleNamespace(fs_type="udf", fs=fs), row)
    fs, entry, live = said(img)
    blocks = [(at // 2048 - 257 + n) for at, size in entry.runs for n in range(-(-size // 2048))]
    assert len(blocks) > 50 and live == (len(blocks), len(blocks))         # every block of a file in use is in use
    small = next(e for e in fs.entries() if e.path == "/hello.txt")
    assert fs.in_use_again(small) is None                                  # kept in its file entry
    gone = bytearray(img)
    gone[_fid(img, b"random.bin") + 18] |= CHAR_DELETED
    length, at = fs._bitmap_at[0]
    bits = (257 + at) * 2048 + 24
    for block in blocks[3:]:                                               # freed, but for three given to another file
        gone[bits + block // 8] |= 1 << block % 8
    _, entry, answer = said(gone)
    assert entry.deleted and answer == (len(blocks), 3)
    # a packet moved to where some of it is read from: its bit is elsewhere. One moved to another place: no matter
    fs, entry, _ = said(gone)
    first = entry.runs[0][0] // 2048
    for to, expected in ((first - 31, "unknown"), (first - 32, answer), (first + len(blocks) + 64, answer)):
        fs._sparing = {0: (32, {9984: to}, [9984])}
        assert fs.in_use_again(entry) == expected, to - first
    # left open as it was last written: the bitmap may be older than the files
    start, size = fs._integrity_at
    last = max(n for n in range(start, start + size // 2048) if struct.unpack_from("<H", gone, n * 2048)[0] == 9)
    still_open = bytearray(gone)
    struct.pack_into("<I", still_open, last * 2048 + 28, 0)
    assert said(still_open)[2] == "unknown"
    # no bitmap that can be read
    broken = bytearray(gone)
    broken[bits - 24:bits - 22] = b"\0\0"
    assert said(broken)[2] == "unknown"


@pytest.mark.parametrize("name", ["udf-streams-win11-201", "udf-streams-win11-250"])
def test_windows_marks_every_live_files_blocks_in_use(name, tmp_path):
    from cdexp.blob import LocalDisk
    from cdexp.disk import volumes

    path = tmp_path / f"{name}.vhd"
    path.write_bytes(lzma.decompress((FIXTURES / f"{name}.vhd.xz").read_bytes()))
    fs = next(v.fs for v in volumes(LocalDisk(str(path))) if v.fs_type == "udf")
    counted = [fs.in_use_again(e) for e in fs.entries() if e.kind == "file" and e.runs and not e.deleted]
    assert counted and all(c[0] == c[1] > 0 for c in counted), counted


def test_a_disc_with_moved_packets_or_no_bitmap_is_unknown():
    from cdexp.udf import UdfFS

    for name in ("optical-sparable.img", "optical-mac.iso"):
        fs = UdfFS(io.BytesIO(gzip.decompress((FIXTURES / f"{name}.gz").read_bytes())))
        assert {fs.in_use_again(e) for e in fs.entries() if e.kind == "file" and e.runs} == {"unknown"}, name
