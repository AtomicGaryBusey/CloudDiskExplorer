"""qcow2 images (cdexp/qcow.py), made by qemu-img and qemu-io 7.2 (tests/fixtures/make-qcow.sh) and each read byte
for byte as qemu-img convert reads it: versions 2 and 3, clusters of 4 KiB to 2 MiB, compressed and zero clusters,
a backing chain over qcow2 and over a raw file, an internal snapshot; zstd-compressed clusters are refused."""

import hashlib
import io
import json
import random
import struct
import tarfile
from pathlib import Path

import pytest

from cdexp import cli, qcow
from test_gui import env, server  # noqa: F401 (fixtures)
import fixturecopy

FIXTURES = Path(__file__).parent / "fixtures"
READ = ["v3", "v2", "packed", "base", "child", "grandchild", "onraw", "snap"]


@pytest.fixture
def sets(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    with tarfile.open(FIXTURES / "qcow-sets.tar.gz") as t:
        t.extractall(tmp_path, filter="data")
    want = {}
    for line in (FIXTURES / "qcow-sets.txt").read_text(encoding="utf-8").splitlines():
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


EXT_FORMAT = struct.pack(">I", qcow.EXT_BACKING_FORMAT)


def test_a_backing_file_of_no_stated_format_is_read_as_raw_when_it_is_no_image(sets):
    """Older QEMUs wrote no format, and qcow version 1 has no place for one: refused as "not a VHD or VHDX"."""
    folder, want = sets
    for name, was_raw in (("onraw", True), ("child", False)):
        data = (folder / f"{name}.qcow2").read_bytes()
        assert data.count(EXT_FORMAT) == 1
        (folder / f"{name}.qcow2").write_bytes(data.replace(EXT_FORMAT, b"\0\0\0\x77"))      # an extension of no known kind
        disk = cli.open_any(str(folder / f"{name}.qcow2"))
        assert (_sha(disk), disk.size) == want[f"{name}.qcow2"]
        assert ("read as raw: the image does not say its format" in disk.describe()) is was_raw
        disk.close()
    old = bytearray(1024)           # version 1 over the raw file: nothing of its own
    size = want["onraw.qcow2"][1]
    struct.pack_into(">4sIQIIQBBHIQ", old, 0, qcow.MAGIC, 1, 48, 7, 0, size, 12, 9, 0, 0, 512)
    old[48:55] = b"raw.img"
    (folder / "old.qcow").write_bytes(old)
    disk = cli.open_any(str(folder / "old.qcow"))
    assert disk.read() == (folder / "raw.img").read_bytes()
    disk.close()


def test_a_stated_format_or_a_path_is_not_taken_as_raw(sets):
    folder, _ = sets
    outside = folder.parent / "outside2"
    outside.mkdir()
    (outside / "secret.img").write_bytes(b"SECRET" * 10_000)
    data = (folder / "onraw.qcow2").read_bytes()
    at, _size = struct.unpack_from(">QI", data, 8)
    name = b"../outside2/secret.img"
    crafted = bytearray(data.replace(EXT_FORMAT, b"\0\0\0\x77"))
    crafted[at:at + len(name)] = name
    struct.pack_into(">I", crafted, 16, len(name))
    (folder / "crafted.qcow2").write_bytes(bytes(crafted))
    with pytest.raises(SystemExit, match="backing file could not be opened"):
        cli.open_any(str(folder / "crafted.qcow2"))
    # one that says qcow2 over a raw file, and a known image that is damaged, are refused as before
    (folder / "base.qcow2").write_bytes((folder / "raw.img").read_bytes())
    with pytest.raises(SystemExit, match="backing file could not be opened"):
        cli.open_any(str(folder / "child.qcow2"))
    (folder / "child.qcow2").write_bytes((folder / "child.qcow2").read_bytes().replace(EXT_FORMAT, b"\0\0\0\x77"))
    (folder / "base.qcow2").write_bytes(qcow.MAGIC + b"\0\0\0\x09" + bytes(4096))
    with pytest.raises(SystemExit, match="backing file could not be opened"):
        cli.open_any(str(folder / "child.qcow2"))


def test_no_backing_file_is_followed_when_parents_are_not(sets):
    folder, _ = sets
    with pytest.raises(qcow.QcowError, match="is needed"):
        qcow.QcowDisk(io.BytesIO((folder / "onraw.qcow2").read_bytes()), str(folder / "onraw.qcow2"),
                      open_raw=cli._raw_backing_opener)



def test_an_image_inside_an_archive_follows_no_backing_file_on_this_computer(sets):
    """A backing file, raw or qcow2, is never looked for on the host from inside evidence. From 2026-12-03 an image
    inside another source finds its backing file beside it there (as a snapshot in an ESXi datastore does): read as
    qemu-img reads the chain; with the backing file not in the archive it is refused, though one of that name is
    beside the archive on this computer."""
    import zipfile

    folder, want = sets
    archive = folder / "ev.zip"
    with zipfile.ZipFile(archive, "w") as z:
        for name in ("child.qcow2", "base.qcow2", "onraw.qcow2", "raw.img"):
            z.write(folder / name, name)
    for name in ("child.qcow2", "onraw.qcow2"):
        disk = cli.open_any(f"inner:{archive}#/{name}")
        try:
            assert (_sha(disk), disk.size) == want[name], name
        finally:
            disk.close()
    orphan = folder / "orphan.zip"
    with zipfile.ZipFile(orphan, "w") as z:
        z.write(folder / "child.qcow2", "child.qcow2")
    assert (folder / "base.qcow2").is_file()
    with pytest.raises(SystemExit):
        cli.open_any(f"inner:{orphan}#/child.qcow2")


# tests/fixtures/make-qcow-luks.sh: a LUKS-encrypted qcow2 qemu-img made (LUKS1, aes-xts-plain64), with its test
# password and the SHA-256 of the disk as qemu-img decrypts it
LUKS = json.loads((FIXTURES / "qcow-luks.json").read_text(encoding="utf-8"))


def _luks_image(tmp_path) -> Path:
    path = tmp_path / "luks.qcow2"
    fixturecopy.unpack(FIXTURES / "qcow-luks.qcow2.gz", path)
    return path


def test_a_luks_encrypted_image_reads_as_qemu_img_decrypts_it(tmp_path):
    path = _luks_image(tmp_path)
    disk = qcow.QcowDisk(open(path, "rb"), str(path), password=LUKS["password"])
    data = disk.read()
    assert (hashlib.sha256(data).hexdigest(), len(data)) == (LUKS["sha256"], LUKS["size"])
    assert data.startswith(b"the first sectors of the encrypted disk") and "LUKS-encrypted" in disk.describe()
    disk.close()
    for password in (None, "not it"):           # refused by name, never ciphertext read as the disk
        with pytest.raises(qcow.QcowLocked):
            qcow.QcowDisk(open(path, "rb"), str(path), password=password)


def test_an_encrypted_image_without_its_header_extension_is_refused(tmp_path):
    path = _luks_image(tmp_path)
    data = bytearray(path.read_bytes())
    at = data.find(struct.pack(">I", 0x0537BE77))
    data[at:at + 4] = struct.pack(">I", 0x12345678)        # an extension this does not know, in its place
    path.write_bytes(bytes(data))
    with pytest.raises(qcow.QcowError, match="no encryption header extension"):
        qcow.QcowDisk(open(path, "rb"), str(path), password=LUKS["password"])


def test_unlock_saves_the_password_and_the_disk_opens(env, tmp_path, capsys, monkeypatch):  # noqa: F811
    path = _luks_image(tmp_path)
    with pytest.raises(SystemExit, match="its password is needed"):
        cli.open_any(str(path))
    with pytest.raises(SystemExit) as refused:      # on the command line: said, and a failing exit (it exited 0, silent)
        cli.main(["info", str(path)])
    assert "its password is needed" in str(refused.value.code)
    monkeypatch.setattr("sys.stdin", io.StringIO(LUKS["password"] + "\n"))
    cli.main(["unlock", str(path), "-v", "image", "--password-stdin"])
    disk = cli.open_any(str(path), cli.load_keys(str(path)))
    assert hashlib.sha256(disk.read()).hexdigest() == LUKS["sha256"]
    disk.close()



def test_gui_unlocks_an_encrypted_qcow2(tmp_path, env, server, monkeypatch):  # noqa: F811
    """The GUI asks for a LUKS qcow2's password as for an encrypted Apple image (423 image_locked), checks it by opening
    the image, and saves it as `cdexp unlock -v image` does; a wrong one counts against the disk."""
    path = _luks_image(tmp_path)
    server.json("POST", "/api/disks", {"name": "gui-luks", "url": str(path)}, expect=201)
    body = server.json("GET", "/api/disks/gui-luks", expect=423)
    assert body["code"] == "image_locked" and "qcow2" in body["error"]
    assert body["unlock"] == "cdexp unlock gui-luks -v image"
    # each try runs LUKS1's PBKDF2 (hashlib, the interpreter's OpenSSL): 35 s on uv's CPython for Windows on Arm,
    # whose OpenSSL hashes about 3.8 times slower than python.org's (docs/platforms.md); 30 s timed out there
    wrong = server.json("POST", "/api/disks/gui-luks/unlock-image", {"password": "wrong-guess"}, expect=422,
                        timeout=180)
    assert wrong["code"] == "bad_key"
    server.json("POST", "/api/disks/gui-luks/unlock-image", {"password": LUKS["password"]}, expect=200, timeout=180)
    opens = []
    real = cli.open_any
    monkeypatch.setattr(cli, "open_any", lambda *a, **k: opens.append(a) or real(*a, **k))
    # the page asks for a refresh right after an unlock: the disk the unlock opened is kept all the same, so the key
    # is not derived a second time (it was, for ?refresh=1: 37 s more on Windows 11 ARM64, past the sweep's wait)
    assert server.json("GET", "/api/disks/gui-luks?refresh=1", timeout=180)["size"] == LUKS["size"]
    assert server.json("GET", "/api/disks/gui-luks", timeout=180)["size"] == LUKS["size"]
    assert opens == []
    assert cli.load_keys("gui-luks")["image"] == {"password": LUKS["password"]}
    bodies = b"".join(server.bodies)
    assert LUKS["password"].encode() not in bodies and b"wrong-guess" not in bodies


# tests/fixtures/make-qcow-aes.sh: a qcow2 and a qcow version 1 image in qcow's old AES, as qemu-img 7.2 writes them,
# with their test password and the SHA-256 of the disk as qemu-img decrypts each
OLD_AES = json.loads((FIXTURES / "qcow-aes.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("name, version", [("aes.qcow2", 3), ("aes-v1.qcow", 1)])
def test_an_image_in_qcows_old_aes_reads_as_qemu_img_decrypts_it(tmp_path, name, version):
    with tarfile.open(FIXTURES / "qcow-aes.tar.gz") as tar:
        tar.extractall(tmp_path, filter="data")
    path = tmp_path / name
    with open(path, "rb") as fh, pytest.raises(qcow.QcowLocked, match="old AES"):   # refused by name, no password
        qcow.QcowDisk(fh, str(path))
    with open(path, "rb") as fh:
        assert qcow.is_encrypted(fh)
    password = OLD_AES["password"]
    assert len(password.encode()) > 16
    # the key is the password's first 16 bytes: those alone read the same disk
    for given in (password, password[:16]):
        disk = qcow.QcowDisk(open(path, "rb"), str(path), password=given)
        data = disk.read()
        assert disk.version == version
        assert (hashlib.sha256(data).hexdigest(), len(data)) == (OLD_AES["sha256"], OLD_AES["size"])
        assert data.startswith(b"the first sectors of the old AES disk")
        assert "old AES" in disk.describe() and "cannot check" in disk.describe()
        disk.close()
    # nothing in the format checks the password: a wrong one is not refused, it reads as noise (and that is said)
    disk = qcow.QcowDisk(open(path, "rb"), str(path), password="not it")
    assert not disk.read(64).startswith(b"the first") and "a wrong one reads as noise" in disk.describe()
    disk.close()


def test_unlock_saves_an_old_aes_password_and_says_when_no_file_system_is_found(env, tmp_path, capsys,  # noqa: F811
                                                                                 monkeypatch):
    with tarfile.open(FIXTURES / "qcow-aes.tar.gz") as tar:
        tar.extractall(tmp_path, filter="data")
    path = tmp_path / "aes.qcow2"
    with pytest.raises(SystemExit, match="its password is needed"):
        cli.open_any(str(path))
    monkeypatch.setattr("sys.stdin", io.StringIO("not it\n"))
    cli.main(["unlock", str(path), "-v", "image", "--password-stdin"])
    # this disk holds no file system with any password, so the note is all there is to tell a wrong one by
    assert "does not refuse a wrong password" in capsys.readouterr().err
    monkeypatch.setattr("sys.stdin", io.StringIO(OLD_AES["password"] + "\n"))
    cli.main(["unlock", str(path), "-v", "image", "--password-stdin"])
    disk = cli.open_any(str(path), cli.load_keys(str(path)))
    assert hashlib.sha256(disk.read()).hexdigest() == OLD_AES["sha256"]
    disk.close()


# tests/fixtures/make-qcow1.sh: QEMU's first qcow (version 1), as qemu-img 7.2 writes it, each disk's SHA-256 as
# qemu-img convert reads it
V1 = {line.split()[2]: (line.split()[0], int(line.split()[1]))
      for line in (FIXTURES / "qcow1-sets.txt").read_text(encoding="utf-8").splitlines()}


@pytest.mark.parametrize("name", sorted(V1))
def test_qcow_version_1_reads_as_qemu_img_reads_it(tmp_path, name):
    with tarfile.open(FIXTURES / "qcow1-sets.tar.gz") as tar:
        tar.extractall(tmp_path, filter="data")
    disk = cli.open_any(str(tmp_path / name))
    assert isinstance(disk, qcow.QcowDisk) and disk.version == 1
    data = disk.read()
    assert (hashlib.sha256(data).hexdigest(), len(data)) == V1[name]
    if name == "packed.qcow":            # qemu-io's compressed writes: bit 63 set, the size above the offset
        assert sum(1 for c in range(-(-disk.size // disk.cluster)) if disk.entry(c) & disk.compressed_flag) == 3
        assert data[:4096] == b"A" * 4096 and data[8192:12288] == b"B" * 4096
    if name == "child.qcow":
        assert "backing file 'base.qcow'" in disk.describe() and disk.describe().startswith("qcow version 1")
    disk.close()


def test_a_backing_name_that_climbs_out_of_an_archive_never_reaches_this_computer(sets, monkeypatch):
    """A qcow2 image inside an archive whose qcow2 backing file is named by a relative path of many "..": the parent
    search joins it to the inner: name, and normalised it climbs out of it to a path on this computer (here: a valid
    base image in the current folder). The inner: parent opener (2026-12-03) takes only the last part of each name,
    beside the image inside the archive, so it is refused and the file here is never read."""
    import os
    import shutil
    import struct
    import zipfile

    folder, _ = sets
    monkeypatch.chdir(folder)
    shutil.copy(folder / "base.qcow2", folder / "secret.qcow2")
    archive = folder / "ev.zip"
    inside = f"inner:{archive}#/evil.qcow2"
    depth = len(os.path.normpath(os.path.dirname(inside)).replace("\\", "/").split("/"))
    name = ("../" * depth + "secret.qcow2").encode()
    assert os.path.normpath(os.path.join(os.path.dirname(inside), name.decode())) == "secret.qcow2"
    image = bytearray((folder / "child.qcow2").read_bytes())
    at = 2048                                                          # free room in the first cluster
    image[at:at + len(name)] = name
    struct.pack_into(">QI", image, 8, at, len(name))
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("evil.qcow2", bytes(image))
    with pytest.raises(SystemExit, match="backing file could not be opened"):
        disk = cli.open_any(inside)
        disk.close()
