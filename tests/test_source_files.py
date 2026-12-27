"""What an index records of its disk's source is the version of every file the disk is made of: when one of them has
changed, whichever, the index made before is not used. Each way of opening a disk of several files is opened here, and
what is opened is heard from Python itself (its audit event "open"), so a reader that opens a file in a way of its own
and does not note it (blob.note_source) fails this."""

import inspect
import io
import os
import re
import struct
import sys
import tarfile
import zipfile
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest

import fixturecopy
from cdexp import ad1, blob, cli, ewf, index
from test_aff import _afd
from test_l01 import _adler, _section
from test_rawcd import raw  # noqa: F401  (fixture)

FIXTURES = Path(__file__).parent / "fixtures"
_HEARD: list[set] = []


def _hear(event, args):
    if event == "open" and _HEARD and isinstance(args[0], (str, os.PathLike)):
        _HEARD[-1].add(os.path.abspath(os.fspath(args[0])))


@pytest.fixture(scope="module", autouse=True)
def _ears():
    sys.addaudithook(_hear)             # (none can be taken away again: it does nothing but in _opened)


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    (tmp_path / "evidence").mkdir()
    return tmp_path / "evidence"


def _taken(folder, archive, *names, into=""):
    """The files `names` (or all) of a fixture archive, written sparsely; their paths."""
    out = []
    with tarfile.open(FIXTURES / archive) as tar:
        for member in tar:
            name = member.name.removeprefix("./")
            if not member.isfile() or Path(name).name.startswith("._") or names and name not in names:
                continue
            path = folder / into / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(member) as src, open(path, "wb") as dst:
                fixturecopy.copyfileobj(src, dst)
            out.append(str(path))
    assert out and len(out) == (len(names) or len(out))
    return sorted(out, key=lambda p: names.index(Path(p).relative_to(folder / into).as_posix())) if names else sorted(out)


def _unpacked(folder, *names):
    return [str(fixturecopy.unpack(FIXTURES / name, folder / Path(name).stem)) for name in names]


def _split(folder, image, pieces):
    size = os.path.getsize(image)
    piece = -(-size // pieces // 512) * 512
    with open(image, "rb") as src:
        for n in range(1, pieces + 1):
            with open(folder / f"t.{n:03d}", "wb") as dst:
                fixturecopy.copyfileobj(io.BytesIO(src.read(piece)), dst)
    return str(folder / "t.001")


def _first_file(folder, source):
    """inner: a file of the file system in `source`."""
    session = cli.Session(SimpleNamespace(disk=source, volume="auto", rebuild=False))
    path = next(r["path"] for r in session.index.db.execute("SELECT path FROM entries WHERE kind = 'file' AND size > 0 "
                                                            "AND deleted = 0 ORDER BY path"))
    session.close()
    return f"inner:{source}#{path}"


def _e01(folder, image, count):
    """The image as an E01 set of `count` segments (EWF as test_l01.py writes it, its chunks compressed)."""
    size, chunk = os.path.getsize(image), 32768
    media = bytearray(1052)
    media[0] = 1
    struct.pack_into("<IIIQ", media, 4, -(-size // chunk), chunk // 512, 512, size // 512)
    media[1048:] = struct.pack("<I", _adler(bytes(media[:1048])))
    each = -(-size // chunk // count)
    names = [folder / "disk.E01", *(folder / Path(n).name for n in ewf.segment_names(str(folder / "disk.E01"))[:count - 1])]
    with open(image, "rb") as src:
        for number, path in enumerate(names, 1):
            out = bytearray(ewf.MAGIC + b"\x01" + struct.pack("<HH", number, 0))
            if number == 1:
                out += _section("volume", len(out), bytes(media))
            chunks, offsets, at = b"", [], len(out) + 76
            for data in iter(lambda: src.read(chunk) if len(offsets) < each else b"", b""):
                offsets.append(at + len(chunks) | 0x80000000)
                chunks += zlib.compress(data.ljust(chunk, b"\0"), 1)
            out += _section("sectors", len(out), chunks)
            head = struct.pack("<IIQI", len(offsets), 0, 0, 0)
            table = struct.pack(f"<{len(offsets)}I", *offsets)
            out += _section("table", len(out), head + struct.pack("<I", _adler(head)) + table + struct.pack("<I", _adler(table)))
            out += _section("done" if number == count else "next", len(out), b"", last=True)
            path.write_bytes(out)
    return str(names[0])


def _ad1(folder):
    """FTK Imager's small.ad1 cut in two segments, each with its number, their count and its size."""
    whole = Path(_taken(folder, "ad1-sets.tar.xz", "small.ad1")[0])
    raw = whole.read_bytes()
    head, data = raw[:ad1.SEGMENT_HEADER], raw[ad1.SEGMENT_HEADER:]
    half = len(data) // 2
    for number, part in ((1, data[:half]), (2, data[half:])):
        said = head[:24] + struct.pack("<IIQ", number, 2, len(head) + len(part)) + head[40:]
        (folder / f"small.ad{number}").write_bytes(said + part)
    return str(whole)


def _aff4(folder):
    """pyaff4's container cut in two, as a striped set is: the map in one, the stream it reads in the other."""
    whole = _taken(folder, "aff4-sets.tar.gz", "stored.aff4")[0]
    with zipfile.ZipFile(whole) as src:
        for number in (1, 2):
            with zipfile.ZipFile(folder / f"disk_{number}.aff4", "w") as dst:
                dst.comment = src.comment[:-1] + b"%d" % number
                for name in src.namelist():
                    if name.startswith("aff4%3A%2F%2F52") == (number == 2) or name in ("version.txt", "information.turtle"):
                        dst.writestr(name, src.read(name))
    os.unlink(whole)
    return str(folder / "disk_1.aff4")


def _member_on_a_parent(folder):
    """md: an array whose first member is a qcow2 snapshot nothing was written to since, on its raw parent."""
    paths = _unpacked(folder, *(f"md/fs-raid5-{n}.img.gz" for n in range(3)))
    size, name = os.path.getsize(paths[0]), os.path.basename(paths[0]).encode()
    tables = -(-size // (65536 * 8192))
    head = struct.pack(">4sIQIIQIIQQIIQ", b"QFI\xfb", 2, 256, len(name), 16, size, 0, tables, 65536, 0, 0, 0, 0)
    head += struct.pack(">II8sII", 0xE2792ACA, 3, b"raw", 0, 0)
    (folder / "member.qcow2").write_bytes(head.ljust(256, b"\0") + name.ljust(65536 - 256, b"\0") + bytes(8 * tables))
    return _joined("md:", [str(folder / "member.qcow2"), *paths[1:]])


def _optical(folder, made):
    for name in ("mixed.bin", "mixed.cue"):
        fixturecopy.copy(made / name, folder / name)
    return f"optical:{folder / 'mixed.bin'}+{folder / 'mixed.cue'}"


def _raw(folder, image):
    return f"raw:{fixturecopy.copy(image, folder / 'one.img')}"


def _afd_folder(folder):
    _afd(folder / "disk.afd")
    return str(folder / "disk.afd")


def _bundle(folder):
    return str(Path(next(p for p in _taken(folder, "dmg-sparse.tar.xz") if p.endswith("Info.plist"))).parent)


def _parallels(folder):
    return str(Path(_taken(folder, "parallels-bundle.tar.xz")[0]).parent)


def _joined(prefix, paths, rest=""):
    return prefix + "+".join(paths) + rest


# name: (how many files the disk is made of, the source made in a folder from (folder, the FAT image, test_rawcd's images))
CASES = {
    "raw: one file": (1, lambda f, fat, raws: _raw(f, fat)),
    "split image": (3, lambda f, fat, raws: _split(f, fat, 3)),
    "split image of 70": (70, lambda f, fat, raws: _split(f, fat, 70)),
    "parts: given": (3, lambda f, fat, raws: (_split(f, fat, 3), _joined("parts:", [str(f / f"t.00{n}") for n in (1, 2, 3)]))[1]),
    "inner: of a split image": (3, lambda f, fat, raws: _first_file(f, _split(f, fat, 3))),
    "E01 set": (2, lambda f, fat, raws: [str(fixturecopy.copy(FIXTURES / "ewf" / n, f / n))
                                         for n in ("encase6-split.E01", "encase6-split.E02")][0]),
    "E01 set of 70": (70, lambda f, fat, raws: _e01(f, fat, 70)),
    "AD1 set": (2, lambda f, fat, raws: _ad1(f)),
    "AFF4 set": (2, lambda f, fat, raws: _aff4(f)),
    "AFD folder": (3, lambda f, fat, raws: _afd_folder(f)),
    "segmented DMG": (4, lambda f, fat, raws: _taken(f, "dmg-sparse.tar.xz", "segmented.dmg", "segmented.002.dmgpart",
                                                     "segmented.003.dmgpart", "segmented.004.dmgpart")[0]),
    "sparse bundle": (None, lambda f, fat, raws: _bundle(f)),
    "Parallels bundle": (None, lambda f, fat, raws: _parallels(f)),
    "inner: of a sparse bundle": (None, lambda f, fat, raws: _first_file(f, _bundle(f))),
    "inner: of a Parallels bundle": (None, lambda f, fat, raws: _first_file(f, _parallels(f))),
    "qcow2 chain": (3, lambda f, fat, raws: _taken(f, "qcow-sets.tar.gz", "grandchild.qcow2", "child.qcow2", "base.qcow2")[0]),
    "snapshot: of a qcow2": (1, lambda f, fat, raws: "snapshot:@1#" + _taken(f, "qcow-snapshots.tar.gz", "many.qcow2")[0]),
    "qcow2 with a data file": (2, lambda f, fat, raws: _taken(f, "qcow-datafile.tar.gz", "plain.qcow2", "plain.data")[0]),
    "qcow2 on a raw file": (2, lambda f, fat, raws: _taken(f, "qcow-sets.tar.gz", "onraw.qcow2", "raw.img")[0]),
    "VDI chain": (3, lambda f, fat, raws: _taken(f, "vdi-chain.tar.xz", "grandchild.vdi", "child.vdi", "base.vdi")[0]),
    "VHDX chain": (None, lambda f, fat, raws: _taken(f, "avhdx-win11.tar.xz")[1]),
    "chain: given": (3, lambda f, fat, raws: _joined("chain:", _taken(
        f, "vdi-chain.tar.xz", "grandchild.vdi", "child.vdi", "base.vdi"))),
    "parents: folder": (3, lambda f, fat, raws: (
        _taken(f, "vdi-chain.tar.xz", "child.vdi", "base.vdi", into="old"),
        f"parents:{f / 'old'}#{_taken(f, 'vdi-chain.tar.xz', 'grandchild.vdi')[0]}")[1]),
    "VHD Set": (None, lambda f, fat, raws: next(p for p in _taken(f, "vhds-server2022.tar.xz")
                                                if p.endswith(os.path.join("vhds-server2022-checkpoint1", "set.vhds")))),
    "VMDK split": (4, lambda f, fat, raws: _taken(f, "vmdk-sets.tar.gz", "split.vmdk", "split-s001.vmdk", "split-s002.vmdk",
                                                  "split-s003.vmdk")[0]),
    "VMDK flat": (2, lambda f, fat, raws: _taken(f, "vmdk-sets.tar.gz", "flat.vmdk", "flat-flat.vmdk")[0]),
    "VMDK chain": (3, lambda f, fat, raws: _taken(f, "vmdk-sets.tar.gz", "grandchild.vmdk", "child.vmdk", "base.vmdk")[0]),
    "optical: with its cue sheet": (2, lambda f, fat, raws: _optical(f, raws)),
    "md: RAID 5": (3, lambda f, fat, raws: _joined("md:", _unpacked(f, *(f"md/fs-raid5-{n}.img.gz" for n in range(3))))),
    "md: a member on a parent": (4, lambda f, fat, raws: _member_on_a_parent(f)),
    "ldm: spanned": (2, lambda f, fat, raws: _joined("ldm:", _taken(
        f, "ldm/ldm-data.tar.xz", "ldm-2008r2-spanned-1.img", "ldm-2008r2-spanned-2.img"))),
    "vg: mirror": (2, lambda f, fat, raws: _joined("vg:", _unpacked(f, "lvm-mirror-1.bin.gz", "lvm-mirror-2.bin.gz"),
                                                   "#lvm-mirror/mirrormirror_mimage_1")),
    "zpool: RAID-Z": (3, lambda f, fat, raws: _joined("zpool:", _unpacked(
        f, "zfs/tank4-sdb.img.xz", "zfs/tank4-sdc.img.xz", "zfs/tank4-sdd.img.xz"))),
    "spaces: of VHDX files": (3, lambda f, fat, raws: _joined("spaces:", _taken(
        f, "spaces-2022-logwrap.tar.xz", "m1.vhdx", "m2.vhdx", "m3.vhdx"), "#Wrap")),
}


def _opened(source, folder):
    """(the version an index of the disk records, the files of `folder` that were opened for it)."""
    _HEARD.append(set())
    try:
        disk = cli.open_any(source)
        version = blob.source_version(disk)
        disk.close()
    finally:
        heard = _HEARD.pop()
    return version, sorted(p for p in heard if p.startswith(str(folder) + os.sep) and os.path.isfile(p))


def _session(source):
    try:
        return cli.Session(SimpleNamespace(disk=source, volume="auto", rebuild=False))
    except SystemExit:
        return None                         # no file system in it: nothing to index


def _changed(path):
    """Written to since: its size and its bytes are as they were, as only the time says it."""
    found = os.stat(path)
    os.utime(path, ns=(found.st_atime_ns, found.st_mtime_ns + 5_000_000_000))


@pytest.mark.parametrize("name", CASES)
def test_every_file_of_a_disk_is_in_its_version(name, folder, fat_image, raw):  # noqa: F811
    count, make = CASES[name]
    source = make(folder, fat_image, raw)
    version, files = _opened(source, folder)
    assert version and len(files) == count or count is None and len(files) > 1, files
    assert _opened(source, folder)[0] == version
    for path in files if len(files) < 20 else files[-2:]:
        _changed(path)
        now = _opened(source, folder)[0]
        assert now and now != version, path
        version = now


@pytest.mark.parametrize("name", CASES)
def test_an_index_is_not_used_when_a_file_of_the_disk_changed(name, folder, fat_image, raw):  # noqa: F811
    source = CASES[name][1](folder, fat_image, raw)
    files = _opened(source, folder)[1]
    session = _session(source)
    if session is None:
        pytest.skip("no file system in this one")

    def used():
        """Whether the index made before is used; the one that is there then has the mark that tells it."""
        session = _session(source)
        marked = "mark" in session.index.meta()
        session.index.db.execute("INSERT OR REPLACE INTO meta VALUES ('mark', '1')")
        session.index.db.commit()
        session.close()
        return marked
    session.close()
    assert not used() and used()
    for path in files if len(files) < 20 else files[-1:]:
        _changed(path)
        assert not used(), path
        assert used(), path


def test_a_band_that_is_written_first_later_is_another_version(folder, fat_image, raw):  # noqa: F811
    bundle = CASES["sparse bundle"][1](folder, fat_image, raw)
    version = _opened(bundle, folder)[0]
    (Path(bundle) / "bands" / "11").write_bytes(b"new")
    assert version and _opened(bundle, folder)[0] not in (None, version)


def test_what_is_opened_later_or_elsewhere_is_not_noted(folder, fat_image):
    with blob.sources_noted() as noted:
        one = blob.LocalDisk(fat_image)
        with blob.sources_noted() as inner:
            blob.LocalDisk(fat_image)
    blob.LocalDisk(fat_image)
    assert inner == [one.opened_version] and noted == [one.opened_version] * 2


def test_the_version_is_that_of_the_file_as_it_was_opened(folder, fat_image):
    """What was read may be of before the change: an index made of it is not one of the file as it is now."""
    image = fixturecopy.copy(fat_image, folder / "one.img")
    session = _session(str(image))
    _changed(image)
    was = session.index.meta()["source_version"]
    session.close()
    session = _session(str(image))
    assert index.other_source({"source_version": was}, session.disk)
    session.close()


def test_every_kind_of_source_is_tried_here():
    """A new PREFIX: of open_any needs a case above."""
    kinds = set(re.findall(r'source\.startswith\("([a-z]+:)"\)', inspect.getsource(cli._open_any)))
    assert len(kinds) >= 10 and kinds <= {name.split()[0] for name in CASES}
