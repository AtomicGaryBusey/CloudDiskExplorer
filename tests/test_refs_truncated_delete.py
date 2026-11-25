"""ReFS 3.14 (a Windows 11 Dev Drive) truncates a file before deleting it, as ReFS 1.x does: the deleted record's
data stream says 0 bytes while it keeps its extents, and the directory entry keeps the size. Such a file is read
with its extents and the entry's size (`rebuilt`). tests/fixtures/refs-3.14-truncated-delete.vhdx.xz comes from
tests/windows/make-refs-truncated-delete.ps1: keep.txt, and big.bin (1 MiB) and small.txt (100 bytes, kept in its
record) written, flushed and deleted."""

import hashlib
import json
from pathlib import Path

import pytest

from cdexp import cli
import fixturecopy

FIXTURES = Path(__file__).parent / "fixtures"

BIG = hashlib.sha256((b"BIGFILE-REFS3-DELETED-" * 50000)[:1048576]).hexdigest()
SMALL = hashlib.sha256((b"SMALLFILE-REFS3-" * 7)[:100]).hexdigest()


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    path = tmp_path_factory.mktemp("refs314") / "truncated.vhdx"
    fixturecopy.unpack(FIXTURES / "refs-3.14-truncated-delete.vhdx.xz", path)
    yield path
    fixturecopy.remove(path.parent, "refs314")   # tmp_path_factory's folders stay otherwise


@pytest.fixture(autouse=True)
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")


def test_a_truncated_deleted_file_reads_with_its_extents(image, capsysbinary):
    cli.main(["cat", "-v", "1", str(image), "/big.bin"])
    assert hashlib.sha256(capsysbinary.readouterr().out).hexdigest() == BIG
    cli.main(["cat", "-v", "1", str(image), "/small.txt"])
    assert hashlib.sha256(capsysbinary.readouterr().out).hexdigest() == SMALL
    cli.main(["cat", "-v", "1", str(image), "/keep.txt"])
    assert capsysbinary.readouterr().out == b"kept file"


def test_stat_says_it_was_rebuilt(image, capsys):
    cli.main(["stat", "-v", "1", str(image), "/big.bin"])
    out = capsys.readouterr().out
    assert "deleted             True" in out and "rebuilt: Windows truncated the file before deleting it" in out
    cli.main(["stat", "-v", "1", str(image), "/small.txt"])
    assert "rebuilt" not in capsys.readouterr().out                 # its data is in its record: nothing truncated


def test_index_slack_names_where_the_runs_came_from(image, capsys):
    cli.main(["index-slack", "-v", "1", str(image), "/", "--old-pages", "--format", "json"])
    rows = {r["path"]: r for r in (json.loads(line) for line in capsys.readouterr().out.splitlines()
                                   if line.startswith("{"))}
    assert rows["/big.bin"]["status"] == "deleted" and rows["/big.bin"]["sha256"] == BIG
    assert rows["/big.bin"]["data_runs"] in ("record", "rebuilt from the record's extents")
