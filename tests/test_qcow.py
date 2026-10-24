"""qcow2 images (cdexp/qcow.py), made by qemu-img and qemu-io 7.2 (tests/fixtures/make-qcow.sh) and each read byte
for byte as qemu-img convert reads it: versions 2 and 3, clusters of 4 KiB to 2 MiB, compressed and zero clusters,
a backing chain over qcow2 and over a raw file, an internal snapshot; zstd-compressed clusters are refused."""

import hashlib
import io
import random
import struct
import tarfile
from pathlib import Path

import pytest

from cdexp import cli, qcow

FIXTURES = Path(__file__).parent / "fixtures"
READ = ["v3", "v2", "packed", "base", "child", "grandchild", "onraw", "snap"]


@pytest.fixture
def sets(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    with tarfile.open(FIXTURES / "qcow-sets.tar.gz") as t:
        t.extractall(tmp_path, filter="data")
    want = {}
    for line in (FIXTURES / "qcow-sets.txt").read_text().splitlines():
        digest, size, name = line.split()
        want[name] = (digest, int(size))
    return tmp_path, want


def _sha(disk) -> str:
    h = hashlib.sha256()
    disk.seek(0)
    while chunk := disk.read(1 << 24):
        h.update(chunk)
    return h.hexdigest()


@pytest.mark.parametrize("name", READ)
def test_images_read_as_qemu_reads_them(sets, name):
    folder, want = sets
    disk = cli.open_any(str(folder / f"{name}.qcow2"))
    try:
        assert isinstance(disk, qcow.QcowDisk) and (_sha(disk), disk.size) == want[f"{name}.qcow2"]
    finally:
        disk.close()


def test_what_describe_says(sets):
    folder, _ = sets
    snap = cli.open_any(str(folder / "snap.qcow2"))
    assert "1 internal snapshot(s) ('before'): the current state is read" in snap.describe()
    snap.close()
    chain = cli.open_any(str(folder / "grandchild.qcow2"))
    assert "backing file 'child.qcow2'" in chain.describe() and "backing file 'base.qcow2'" in chain.describe()
    chain.close()


def test_zstd_clusters_read_as_qemu_img_reads_them(sets):
    """Each zstd-compressed cluster is one Zstandard frame (qemu's compression type 1): the disk reads as qemu-img
    convert reads it. Before (2026-10-23 to 24), these clusters were refused by name."""
    pytest.importorskip("zstandard")
    folder, want = sets
    disk = cli.open_any(str(folder / "zstd.qcow2"))
    assert "zstd compression" in disk.describe()
    assert (_sha(disk), disk.size) == want["zstd.qcow2"]
    disk.close()


def test_a_damaged_zstd_cluster_is_an_error_not_zeros(sets, tmp_path):
    folder, _ = sets
    data = bytearray((folder / "zstd.qcow2").read_bytes())
    at = data.find(b"\x28\xb5\x2f\xfd", 0x30000)          # a cluster's frame (past the header and tables)
    assert at > 0
    data[at:at + 4] = b"XXXX"
    (tmp_path / "bad.qcow2").write_bytes(bytes(data))
    disk = cli.open_any(str(tmp_path / "bad.qcow2"))
    with pytest.raises(qcow.QcowReadError, match="does not decompress"):
        _sha(disk)
    disk.close()


def test_a_missing_backing_file_is_refused_not_zeros(sets):
    folder, _ = sets
    (folder / "base.qcow2").rename(folder / "elsewhere.qcow2")
    with pytest.raises(SystemExit, match="backing file could not be opened"):
        cli.open_any(str(folder / "child.qcow2"))
    (folder / "raw.img").unlink()
    with pytest.raises(SystemExit, match="backing file could not be opened"):
        cli.open_any(str(folder / "onraw.qcow2"))


def test_a_backing_file_naming_itself_is_refused(sets):
    folder, _ = sets
    data = bytearray((folder / "child.qcow2").read_bytes())
    at, size = struct.unpack_from(">QI", data, 8)
    name = b"loop.qcow2"
    data[at:at + len(name)] = name
    struct.pack_into(">I", data, 16, len(name))
    (folder / "loop.qcow2").write_bytes(bytes(data))
    with pytest.raises(SystemExit):
        cli.open_any(str(folder / "loop.qcow2"))


@pytest.mark.parametrize("field,value,message", [
    (20, (">I", 40), "clusters of 2 \\*\\* 40"),                       # cluster_bits
    (36, (">I", 1 << 30), "an L1 table of"),                           # l1_size
    (32, (">I", 2), "encrypted"),                                      # crypt_method LUKS
    (4, (">I", 4), "version 4"),
])
def test_damaged_headers_are_refused(field, value, message):
    data = bytearray((FIXTURES / "qcow-sets.tar.gz").read_bytes())          # any bytes: the header is built below
    raw = bytearray(b"QFI\xfb" + struct.pack(">IQIIQIIQQIIQ", 3, 0, 0, 16, 1 << 20, 0, 1, 0x30000, 0x10000, 1, 0, 0))
    raw += bytes(0x40000 - len(raw))
    struct.pack_into(value[0], raw, field, value[1])
    with pytest.raises(qcow.QcowError, match=message):
        qcow.QcowDisk(io.BytesIO(bytes(raw)))
    del data


@pytest.mark.parametrize("seed", range(16))
def test_damaged_tables_are_errors_not_hangs(sets, seed):
    folder, _ = sets
    rnd = random.Random(seed)
    data = bytearray((folder / ("packed.qcow2" if seed % 2 else "v3.qcow2")).read_bytes())
    disk = qcow.QcowDisk(io.BytesIO(bytes(data)))
    l1 = struct.unpack_from(">Q", data, 40)[0]
    tables = [l1] + [e & qcow.L1_MASK for e in disk.l1 if e & qcow.L1_MASK]
    for _ in range(rnd.randrange(1, 200)):
        data[rnd.choice(tables) + rnd.randrange(4096)] = rnd.randrange(256)
    try:
        disk = qcow.QcowDisk(io.BytesIO(bytes(data)))
        _sha(disk)
    except qcow.QcowError:
        pass


def test_a_backing_search_from_a_signed_url_does_not_show_the_signature(sets):
    """The commit security review (of the same pattern in vmdk.py): candidates' URLs carry the SAS query."""
    folder, _ = sets
    data = (folder / "child.qcow2").read_bytes()

    def opener(candidate):
        raise OSError(f"cannot open {candidate}")
    with pytest.raises(qcow.QcowError) as raised:
        qcow.QcowDisk(io.BytesIO(data), "https://host.example/c/child.qcow2?sv=1&sig=SECRETSIG", opener=opener)
    assert "SECRETSIG" not in str(raised.value) and "base.qcow2" in str(raised.value)



def test_a_raw_backing_file_is_found_by_its_name_only(sets):
    """The commit security review: a raw backing file named by a relative path was opened wherever the path pointed,
    and a raw file is any file: a crafted image could show a file elsewhere on this computer as its data."""
    folder, _ = sets
    outside = folder.parent / "outside"
    outside.mkdir()
    (outside / "secret.img").write_bytes(b"SECRET" * 10_000_000)
    data = bytearray((folder / "onraw.qcow2").read_bytes())
    at, size = struct.unpack_from(">QI", data, 8)
    name = b"../outside/secret.img"
    data[at:at + len(name)] = name
    struct.pack_into(">I", data, 16, len(name))
    (folder / "crafted.qcow2").write_bytes(bytes(data))
    with pytest.raises(SystemExit, match="backing file could not be opened"):     # secret.img is not beside it
        cli.open_any(str(folder / "crafted.qcow2"))
    (folder / "secret.img").write_bytes((folder / "raw.img").read_bytes())       # the same name, beside it: used
    disk = cli.open_any(str(folder / "crafted.qcow2"))
    assert b"SECRET" not in disk.read(1 << 20)
    disk.close()


def test_no_backing_file_is_followed_when_parents_are_not(sets):
    folder, _ = sets
    with pytest.raises(qcow.QcowError, match="is needed"):
        qcow.QcowDisk(io.BytesIO((folder / "onraw.qcow2").read_bytes()), str(folder / "onraw.qcow2"),
                      open_raw=cli._raw_backing_opener)



def test_an_image_inside_an_archive_follows_no_backing_file(sets):
    """inner: opens images without a parent opener: a backing file, raw or qcow2, is never looked for on the host."""
    import zipfile

    folder, _ = sets
    archive = folder / "ev.zip"
    with zipfile.ZipFile(archive, "w") as z:
        for name in ("child.qcow2", "base.qcow2", "onraw.qcow2", "raw.img"):
            z.write(folder / name, name)
    for name in ("child.qcow2", "onraw.qcow2"):
        with pytest.raises(SystemExit, match="is needed"):
            cli.open_any(f"inner:{archive}#/{name}")
