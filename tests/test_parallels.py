"""Parallels .hdd bundles (cdexp/parallels.py): one Parallels made (parallels-bundle.tar.xz), and bundles built here
for what is too large to commit (a split disk: Parallels splits at 2 GiB) or hostile."""

import hashlib
import json
import lzma
import os
import struct
import tarfile
from pathlib import Path

import pytest

from cdexp import cli, parallels
import portable

FIXTURES = Path(__file__).parent / "fixtures"
FIXTURE = json.loads((FIXTURES / "parallels-bundle.json").read_text(encoding="utf-8"))
ZERO = "{00000000-0000-0000-0000-000000000000}"
G = ["{11111111-1111-1111-1111-111111111111}", "{22222222-2222-2222-2222-222222222222}",
     "{33333333-3333-3333-3333-333333333333}"]


@pytest.fixture(scope="module")
def bundle(tmp_path_factory):
    out = tmp_path_factory.mktemp("parallels")
    with lzma.open(FIXTURES / "parallels-bundle.tar.xz") as src, tarfile.open(fileobj=src) as tar:
        tar.extractall(out, filter="data")
    return out / FIXTURE["bundle"]


def _sha(disk) -> str:
    disk.seek(0)
    return hashlib.sha256(disk.read()).hexdigest()


def test_a_bundle_parallels_made_reads_as_its_disk(bundle):
    disk = cli.open_any(str(bundle))
    assert _sha(disk) == FIXTURE["disk_sha256"]
    assert disk.describe() == "Parallels disk (expanding, 2 snapshots, current state), 0.06 GiB"
    assert disk.chain[0] == FIXTURE["current"] and len(disk.chain) == 3
    # every snapshot reads the same disk: Parallels' deltas are empty (no guest ran)
    for guid, _ in FIXTURE["shots"]:
        assert _sha(cli.open_any(f"{bundle}#{guid}")) == FIXTURE["disk_sha256"], guid


def test_files_and_snapshots_from_the_cli(bundle, capsysbinary):
    for path, sha in FIXTURE["files"].items():
        cli.main(["cat", str(bundle), "-v", FIXTURE["volume"], path])
        assert hashlib.sha256(capsysbinary.readouterr().out).hexdigest() == sha, path
    cli.main(["info", str(bundle)])
    out = capsysbinary.readouterr().out.decode()
    base = next(g for g, parent in FIXTURE["shots"] if parent == ZERO)
    assert f"{FIXTURE['current']}, after " in out and "current state, read here" in out
    assert f"{base}, the base, open as SOURCE#{base}" in out


# -- bundles built here -------------------------------------------------------------------------------------------

def _descriptor(sectors, storages, shots, top=None, extra="", encryption=ZERO) -> str:
    """storages: [(start, end, [(guid, type, file)])]; shots: [(guid, parent)]."""
    parts = "".join(f"<Storage><Start>{a}</Start><End>{b}</End><Blocksize>2048</Blocksize>"
                    + "".join(f"<Image><GUID>{g}</GUID><Type>{t}</Type><File>{f}</File></Image>" for g, t, f in images)
                    + "</Storage>" for a, b, images in storages)
    shot_xml = "".join(f"<Shot><GUID>{g}</GUID><ParentGUID>{p}</ParentGUID></Shot>" for g, p in shots)
    top_xml = f"<TopGUID>{top}</TopGUID>" if top else ""
    return (f"<?xml version='1.0' encoding='UTF-8'?>{extra}<Parallels_disk_image Version=\"1.0\"><Disk_Parameters>"
            f"<Disk_size>{sectors}</Disk_size><LogicSectorSize>512</LogicSectorSize><Encryption><Engine>{encryption}"
            f"</Engine></Encryption><Name>t</Name></Disk_Parameters><StorageData>{parts}</StorageData>"
            f"<Snapshots>{top_xml}{shot_xml}</Snapshots></Parallels_disk_image>")


def _expanding(sectors: int, clusters: dict, cluster: int = 8, ext: bool = False, empty: bool = False) -> bytes:
    """An expanding image: clusters {index: bytes} stored in order after the BAT."""
    entries = -(-sectors // cluster)
    data_off = -(-(64 + 4 * entries) // (cluster * 512)) * cluster   # sectors, aligned to a cluster
    bat, body = [0] * entries, b""
    for n, (index, data) in enumerate(sorted(clusters.items())):
        sector = data_off + n * cluster
        bat[index] = sector // cluster if ext else sector
        body += data.ljust(cluster * 512, b"\0")
    magic = b"WithouFreSpacExt" if ext else b"WithoutFreeSpace"
    header = struct.pack("<16sIIIIIQIIIQ", magic, 2, 16, 32, cluster, entries, sectors, 0x312E3276, data_off,
                         1 if empty else 0, 0)
    return (header + struct.pack(f"<{entries}I", *bat)).ljust(data_off * 512, b"\0") + body


def _write(folder: Path, descriptor: str, files: dict) -> Path:
    folder.mkdir(parents=True)
    (folder / "DiskDescriptor.xml").write_text(descriptor, encoding="utf-8")
    for name, data in files.items():
        (folder / name).write_bytes(data)
    return folder


def _pattern(n: int, size: int) -> bytes:
    return bytes((n + i) % 251 for i in range(size))


def test_a_split_plain_disk_reads_across_its_parts(tmp_path):
    a, b = _pattern(1, 40 * 512), _pattern(2, 24 * 512)
    folder = _write(tmp_path / "s.hdd", _descriptor(64, [(0, 40, [(G[0], "Plain", "s.0.hds")]),
                                                         (40, 64, [(G[0], "Plain", "s.1.hds")])], [(G[0], ZERO)]),
                    {"s.0.hds": a, "s.1.hds": b})
    disk = cli.open_any(str(folder))
    disk.seek(40 * 512 - 100)
    assert disk.read(300) == (a + b)[40 * 512 - 100:40 * 512 + 200]
    assert _sha(disk) == hashlib.sha256(a + b).hexdigest()
    assert disk.describe() == "Parallels disk (plain, split in 2 files), 0.00 GiB"


@pytest.mark.parametrize("ext", [False, True])
def test_expanding_images_and_a_snapshot_chain(tmp_path, ext):
    """Clusters of 8 sectors; the base holds clusters 0 and 2, the snapshot after it rewrote cluster 2 and wrote 3;
    what neither holds is zeros. Read at the base, the later write is not there."""
    base = {0: _pattern(3, 4096), 2: _pattern(4, 4096)}
    delta = {2: _pattern(5, 4096), 3: _pattern(6, 100)}
    folder = _write(tmp_path / "c.hdd", _descriptor(40, [(0, 40, [(G[0], "Compressed", "base.hds"),
                                                                  (G[1], "Compressed", "top.hds")])],
                                                    [(G[0], ZERO), (G[1], G[0])], top=G[1]),
                    {"base.hds": _expanding(40, base, ext=ext), "top.hds": _expanding(40, delta, ext=ext)})
    expected = base[0] + bytes(4096) + delta[2] + delta[3].ljust(4096, b"\0") + bytes(4096)
    assert _sha(cli.open_any(str(folder))) == hashlib.sha256(expected).hexdigest()
    at_base = base[0] + bytes(4096) + base[2] + bytes(8192)
    assert _sha(cli.open_any(f"{folder}#{G[0]}")) == hashlib.sha256(at_base).hexdigest()


def test_an_image_marked_empty_reads_its_parent(tmp_path):
    folder = _write(tmp_path / "e.hdd", _descriptor(16, [(0, 16, [(G[0], "Plain", "p.hds"),
                                                                  (G[1], "Compressed", "d.hds")])],
                                                    [(G[0], ZERO), (G[1], G[0])]),
                    {"p.hds": _pattern(7, 16 * 512), "d.hds": _expanding(16, {0: _pattern(8, 4096)}, empty=True)})
    assert _sha(cli.open_any(str(folder))) == hashlib.sha256(_pattern(7, 16 * 512)).hexdigest()


def test_a_dmg_image_is_looked_for_beside_the_bundle_not_where_the_descriptor_says(tmp_path):
    disk = _pattern(9, 32 * 512)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "src.dmg").write_bytes(b"\x01" * 32 * 512)       # where the descriptor points: never read
    folder = _write(tmp_path / "case" / "d.hdd",
                    _descriptor(32, [(0, 32, [(G[0], "DMG", str(elsewhere / "src.dmg"))])], [(G[0], ZERO)]), {})
    with pytest.raises(SystemExit, match="put src.dmg beside the bundle folder"):
        cli.open_any(str(folder))
    (tmp_path / "case" / "src.dmg").write_bytes(disk)
    opened = cli.open_any(str(folder))
    assert _sha(opened) == hashlib.sha256(disk).hexdigest() and "made from a DMG" in opened.describe()


def test_hostile_bundles_are_refused(tmp_path):
    def refused(name, descriptor, files, match):
        folder = _write(tmp_path / name, descriptor, files)
        with pytest.raises(SystemExit, match=match):
            cli.open_any(str(folder))

    one = [(0, 16, [(G[0], "Plain", "p.hds")])]
    plain = {"p.hds": bytes(16 * 512)}
    refused("dtd.hdd", _descriptor(16, one, [(G[0], ZERO)], extra='<!DOCTYPE x [<!ENTITY a "b">]>'), plain,
            "DTD|unreadable DiskDescriptor")
    refused("enc.hdd", _descriptor(16, one, [(G[0], ZERO)], encryption="{a0000000-0000-0000-0000-000000000001}"),
            plain, "encrypted Parallels disk")
    refused("out.hdd", _descriptor(16, [(0, 16, [(G[0], "Plain", "../p.hds")])], [(G[0], ZERO)]), plain,
            "outside the bundle folder")
    refused("loop.hdd", _descriptor(16, [(0, 16, [(G[0], "Plain", "p.hds"), (G[1], "Plain", "p.hds")])],
                                    [(G[0], G[1]), (G[1], G[0])], top=G[0]), plain, "loops")
    refused("gap.hdd", _descriptor(32, [(0, 16, [(G[0], "Plain", "p.hds")]), (20, 32, [(G[0], "Plain", "p.hds")])],
                                   [(G[0], ZERO)]), plain, "do not cover the disk")
    refused("missing.hdd", _descriptor(16, one, [(G[0], ZERO)]), {}, "missing from the bundle")
    refused("noimage.hdd", _descriptor(16, one, [(G[0], ZERO), (G[1], G[0])]), plain, "no image for snapshot")
    bat = bytearray(_expanding(16, {0: bytes(4096)}))
    struct.pack_into("<I", bat, 64, 10**6)   # cluster 0 far past the end of the file
    folder = _write(tmp_path / "bat.hdd", _descriptor(16, [(0, 16, [(G[0], "Compressed", "x.hds")])], [(G[0], ZERO)]),
                    {"x.hds": bytes(bat)})
    with pytest.raises(parallels.ParallelsError, match="past the end of the file"):
        cli.open_any(str(folder)).read(512)


def test_an_image_that_is_a_link_is_not_followed(tmp_path):
    secret = tmp_path / "examiner-file"
    secret.write_bytes(b"examiner's own data".ljust(16 * 512, b"\0"))
    folder = _write(tmp_path / "l.hdd", _descriptor(16, [(0, 16, [(G[0], "Plain", "p.hds")])], [(G[0], ZERO)]), {})
    portable.symlink(folder / "p.hds", secret)
    with pytest.raises(SystemExit, match="outside the bundle|symbolic link"):
        cli.open_any(str(folder))


def test_writing_an_image_changes_the_cache_identity(tmp_path):
    """A VM writing into its .hds changes neither the bundle folder's size nor its time: the image files are part of
    the identity the index cache is keyed on."""
    folder = _write(tmp_path / "i.hdd", _descriptor(16, [(0, 16, [(G[0], "Plain", "p.hds")])], [(G[0], ZERO)]),
                    {"p.hds": bytes(16 * 512)})
    before = cli._chain_identity(cli.open_any(str(folder)))
    image = folder / "p.hds"
    stat = image.stat()
    image.write_bytes(_pattern(1, 16 * 512))
    os.utime(image, ns=(stat.st_atime_ns, stat.st_mtime_ns + 10**9))
    assert cli._chain_identity(cli.open_any(str(folder))) != before
