import csv
import hashlib

import pytest

from azvhd import cli


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def run(capsys, *argv):
    cli.main(list(argv))
    return capsys.readouterr()


@pytest.mark.parametrize("remote", [False, True])
def test_fat_end_to_end(env, capsys, fat_image, range_server, remote):
    source = range_server(fat_image) if remote else str(fat_image)
    run(capsys, "add", "t", source)
    out = run(capsys, "info", "t").out
    assert "fat" in out
    assert "SECRET" not in out

    listing = run(capsys, "ls", "t", "/Windows/System32").out
    assert "hello.txt" in listing.lower()

    name = next(line for line in listing.split() if line.lower() == "hello.txt")
    assert run(capsys, "cat", "t", f"/Windows/System32/{name}").out == "hello from fat\n"

    big = next(line for line in run(capsys, "ls", "t", "/").out.split() if line.lower() == "big.bin")
    out_dir = env / "case"
    run(capsys, "cp", "t", f"/{big}", "-o", str(out_dir))
    extracted = (out_dir / big).read_bytes()
    assert len(extracted) == 3 * 1024 * 1024 + 123
    with open(out_dir / "azvhd-manifest.csv") as f:
        row = list(csv.DictReader(f))[0]
    assert row["sha256"] == hashlib.sha256(extracted).hexdigest()
    assert "SECRET" not in (out_dir / "azvhd-manifest.csv").read_text()

    tree = run(capsys, "tree", "t").out
    assert "System32" in tree


def test_unknown_disk(env):
    with pytest.raises(SystemExit):
        cli.main(["info", "nope"])
