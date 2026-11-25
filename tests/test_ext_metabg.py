"""ext4 with meta_bg (tests/fixtures/make-ext4-metabg.sh): each metadata group keeps its own group descriptors, and
dissect.extfs read them all from the table after the superblock, so the files past the first metadata group (16
block groups here) read as another group's inodes (cdexp/extfix.py, group_desc_offset)."""

import io
from pathlib import Path

import pytest

from cdexp import cli, extdeleted, extfix
import fixturecopy

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    path = tmp_path_factory.mktemp("metabg") / "metabg.img"
    fixturecopy.gunzip("ext4-metabg.img.gz", path)
    yield path
    fixturecopy.remove(path.parent, "metabg")   # tmp_path_factory's folders stay otherwise


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")


def test_every_file_reads_past_the_first_metadata_group(image):
    extfix.patch()
    from dissect.extfs import ExtFS

    fs = ExtFS(io.BytesIO(image.read_bytes()))
    assert fs.sb.s_feature_incompat & extfix.INCOMPAT_META_BG and fs.groups_count == 38
    assert (fs.get("/f700.txt").inum - 1) // fs.sb.s_inodes_per_group >= 16             # a later metadata group
    assert [fs.get(f"/f{i}.txt").open().read() for i in range(1, 701)] == [f"file {i}\n".encode() for i in range(1, 701)]
    layout = extdeleted.Layout(fs)
    assert len(layout.groups) == 38 and not any("meta_bg" in n for n in layout.notes)
    assert [g["inode_table"] for g in layout.groups] == [
        fs._read_group_desc(n).bg_inode_table_lo for n in range(38)]                   # both read the same places


def test_the_cli_lists_and_reads_them(env, image, capsys):
    cli.main(["cat", str(image), "/f700.txt"])
    assert capsys.readouterr().out == "file 700\n"
    cli.main(["cat", str(image), "/deep/inner/last.txt"])
    assert capsys.readouterr().out == "hidden\n"
    cli.main(["find", str(image), "*.txt"])
    assert len([line for line in capsys.readouterr().out.splitlines() if line.endswith(".txt")]) == 701


def test_a_descriptor_size_ext4_does_not_allow_is_refused(image):
    """The commit security review of 131c728: a crafted descriptor size times a million groups made the table huge;
    ext4 allows only a power of two from 32 to 1024, no larger than a block. Only 64 bytes of each are kept."""
    extfix.patch()
    from dissect.extfs import ExtFS

    fs = ExtFS(io.BytesIO(image.read_bytes()))
    assert len(extdeleted.Layout(fs).groups) == 38
    fs._group_desc_size = 96
    layout = extdeleted.Layout(fs)
    assert layout.groups == [] and any("is not one ext4 allows" in n for n in layout.notes)
