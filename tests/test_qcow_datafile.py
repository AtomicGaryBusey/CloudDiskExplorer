"""qcow2 images whose data is in an external file, against qemu-img's reading of them
(tests/fixtures/make-qcow-datafile.sh)."""

from __future__ import annotations

import hashlib
import io
import struct
import tarfile
import zipfile
from pathlib import Path

import pytest

from cdexp import blob, cli, qcow
from cdexp.sparse import data_ranges

FIXTURES = Path(__file__).parent / "fixtures"
WANT = {name: (digest, int(size)) for digest, size, name in
        (line.split() for line in (FIXTURES / "qcow-datafile.txt").read_text(encoding="utf-8").splitlines())}


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    folder = tmp_path / "ev"
    with tarfile.open(FIXTURES / "qcow-datafile.tar.gz") as t:
        t.extractall(folder, filter="data")
    return folder


def _read(source) -> tuple[str, int]:
    disk = cli.open_any(str(source))
    try:
        return hashlib.sha256(disk.read()).hexdigest(), disk.size
    finally:
        disk.close()


@pytest.mark.parametrize("image", WANT)
def test_images_with_a_data_file_read_as_qemu_reads_them(folder, image):
    assert _read(folder / f"{image}.qcow2") == WANT[image]
    disk = cli.open_any(str(folder / f"{image}.qcow2"))
    data = disk.read()
    if image != "child":
        assert f"its data in the file '{image}.data'" in disk.describe()
    for ranges in (disk.allocated_ranges(), [(a, a + n) for a, n in data_ranges(disk, 0, disk.size)]):
        left = bytearray(data)
        for start, stop in ranges:
            left[start:stop] = bytes(stop - start)
        assert not any(left) and ranges
    disk.close()


def test_without_its_data_file_an_image_is_refused(folder):
    (folder / "plain.data").rename(folder.parent / "plain.data")
    with pytest.raises(SystemExit, match="external data file, 'plain.data', which could not be opened"):
        cli.open_any(str(folder / "plain.qcow2"))
    assert _read(f"parents:{folder.parent}#{folder / 'plain.qcow2'}") == WANT["plain"]
    with pytest.raises(qcow.QcowError, match="could not be opened"):        # (no way to open files given)
        qcow.QcowDisk(io.BytesIO((folder / "raw.qcow2").read_bytes()), str(folder / "raw.qcow2"))


def _renamed(folder, name: bytes) -> Path:
    data = bytearray((folder / "plain.qcow2").read_bytes())
    at = data.index(b"DATA")
    kept = bytes(data[at + 8:at + 8 + 16])
    assert kept.startswith(b"plain.data")
    struct.pack_into(">I", data, at + 4, len(name))
    rest = struct.pack(">II", qcow.EXT_END, 0)
    body = name.ljust(-(-len(name) // 8) * 8, b"\0") + rest
    data[at + 8:at + 8 + len(body)] = body
    (folder / "crafted.qcow2").write_bytes(bytes(data))
    return folder / "crafted.qcow2"


def test_one_that_names_no_data_file_is_refused():
    """Never read as if its clusters were in the image."""
    with tarfile.open(FIXTURES / "qcow-sets.tar.gz") as t:
        data = bytearray(t.extractfile("./v3.qcow2").read())
    data[72:80] = struct.pack(">Q", qcow.INCOMPAT_DATA_FILE)
    with pytest.raises(qcow.QcowError, match="external data file, which it does not name: not read"):
        qcow.QcowDisk(io.BytesIO(bytes(data)), "a.qcow2")


def test_a_data_file_is_found_by_its_name_only(folder):
    """A crafted image could else show any file of this computer as its disk."""
    (folder.parent / "secret").write_bytes(b"SECRET" * 500_000)
    for name in (b"../secret", str(folder.parent / "secret").encode()):
        with pytest.raises(SystemExit, match="could not be opened"):
            cli.open_any(str(_renamed(folder, name)))
    assert _read(_renamed(folder, b"/images/plain.data")) == WANT["plain"]         # the machine's own path: by its name
    for name in (b"..", b""):
        with pytest.raises(SystemExit, match="nowhere to look for it"):
            cli.open_any(str(_renamed(folder, name)))


def test_in_an_archive_it_is_found_beside_the_image_there(folder):
    with zipfile.ZipFile(folder / "both.zip", "w") as z:
        z.write(folder / "plain.qcow2", "plain.qcow2")
        z.write(folder / "plain.data", "plain.data")
    with zipfile.ZipFile(folder / "one.zip", "w") as z:
        z.write(folder / "plain.qcow2", "plain.qcow2")
    assert _read(f"inner:{folder / 'both.zip'}#/plain.qcow2") == WANT["plain"]
    with pytest.raises(SystemExit, match="could not be opened"):        # not the one beside the archive
        cli.open_any(f"inner:{folder / 'one.zip'}#/plain.qcow2")


def test_damage_is_an_error_not_zeros(folder):
    cut = (folder / "plain.data").read_bytes()[:201 * 1024]
    (folder / "plain.data").write_bytes(cut)
    disk = cli.open_any(str(folder / "plain.qcow2"))
    assert disk.read(65536) == b"\x11" * 65536
    disk.seek(200 * 1024)
    with pytest.raises(qcow.QcowReadError, match="past the end of the image's data file"):
        disk.read(5120)
    disk.l1, disk._tables[1 << 20] = (1 << 20,), (qcow.COMPRESSED | 65536,) * disk.l2_entries
    disk.seek(0)
    with pytest.raises(qcow.QcowReadError, match="is compressed, which one in a data file cannot be"):
        disk.read(512)
    disk.close()


def test_an_index_is_not_kept_past_a_change_of_the_data_file(folder):
    for image, data in (("plain", "plain.data"), ("child", "over.data")):       # the image's own, and its parent's
        known = []
        for extra in (b"", b"more"):
            with open(folder / data, "ab") as fh:
                fh.write(extra)
            disk = cli.open_any(str(folder / f"{image}.qcow2"))
            known.append(cli._chain_identity(disk))
            disk.close()
        assert known[0] != known[1]


def test_its_remote_reader_is_found_and_everything_is_closed(folder):
    disk = cli.open_any(str(folder / "over.qcow2"))
    under = disk.data

    class Remote(blob.RemoteDisk):
        def __init__(self):
            pass

        def close(self):
            pass

    disk.data = remote = Remote()
    assert remote in blob.readers_under(disk)
    disk.data = under
    disk.close()
    assert under.closed and disk.parent.closed
    (folder / "below.qcow2").unlink()               # the backing file is gone: the data file is closed again
    opened = []

    def open_raw(path):
        opened.append(open(path, "rb"))
        return opened[-1]

    with open(folder / "over.qcow2", "rb") as fh, pytest.raises(qcow.QcowError, match="backing file") as held:
        qcow.QcowDisk(fh, str(folder / "over.qcow2"), opener=cli._parent_opener(str(folder / "over.qcow2")), open_raw=open_raw)
    assert opened and all(f.closed for f in opened) and held.tb is not None     # (while the refused image is still held)


def test_what_holds_data_is_asked_of_the_data_file(folder):
    disk = cli.open_any(str(folder / "plain.qcow2"))
    under, asked = disk.data, []

    class Sparse:
        size = 2 << 20

        def data_ranges(self, offset, length):
            asked.append(offset)
            return []

    disk.data = Sparse()
    assert data_ranges(disk, 0, 65536) == [] and asked == [0]
    disk.data = under
    disk.close()
