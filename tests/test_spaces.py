"""Storage Spaces reassembly against a synthetic pool built in the on-disk format cdexp reads.

The real-disk check (two Azure data disks, a 2-column simple space with BitLocker inside, files
verified against Windows' SHA-256) is in docs/findings/storage-spaces.md; this test guards the
reader without Azure: it stripes a known disk image across two sparse "member" files.
"""

import gzip
import hashlib
import io
import json
import re
import struct
from pathlib import Path

import pytest

from cdexp import spaces
from cdexp.disk import SubFile

from test_gui import env, server  # noqa: F401 (fixtures)
import fixturecopy

UNIT = spaces.UNIT
FIX = Path(__file__).parent / "fixtures"


def _v(value: int) -> bytes:
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big") if value else b""
    return bytes([len(raw)]) + raw


def _records(entries: list[bytes]) -> bytes:
    out, number = bytearray(), 8
    for data in entries:
        parts = [data[i : i + 48].ljust(48, b"\x00") for i in range(0, len(data), 48)]
        first = number
        for index, part in enumerate(parts):
            out += b"SDBB" + struct.pack(">IIHH", number, first, index, len(parts)) + part
            number += 1
    return bytes(out)


def _metadata(guid: bytes, disk_guids: dict, space_name: str, size: int, slab: int, slabs: list) -> bytes:
    entries = []
    for disk_id, disk_guid in disk_guids.items():
        entries.append(b"\x02\x08" + bytes(6) + _v(disk_id) + b"\x01\x01" + disk_guid + bytes(8))
    name = space_name.encode("utf-16-be")
    entries.append(b"\x03\x0f" + bytes(6) + b"\x01\x05" + _v(2) + bytes(16) + struct.pack(">H", len(space_name))
                   + name + bytes(5) + b"\x02" + _v(size) + b"\x00\x02" + _v(slab) + bytes(8))
    for virtual_units, column, disk_id, physical_units in slabs:
        fields = [21, 0, 2, 0, 0, slab // UNIT, 5, virtual_units, column, 0, 0xFFFFFFFF, disk_id, physical_units, 0, 0, 0]
        entries.append(b"\x04" + b"".join(_v(f) for f in fields))
    meta = bytearray(1 << 20)
    meta[0:8] = b"SPACEDB "
    meta[0x30:0x40] = guid
    meta[4096:4100] = b"SDBC"
    records = _records(entries)
    meta[4608 : 4608 + len(records)] = records
    return bytes(meta)


_UNPACKED: dict = {}        # (the pool fixture that made a folder, its param) -> the folder, deleted when done
_OPENED: list = []          # member files a test opened (_members): closed when it ends, before pools are deleted


@pytest.fixture(scope="module")
def pool(tmp_path_factory):
    d = _UNPACKED[("pool", None)] = tmp_path_factory.mktemp("spaces")
    return build_pool(d)


def build_pool(work: Path):
    """Stripe the multi-fs fixture across two member files in `work`: ({disk id: path}, original bytes)."""
    image = work / "virtual.img"
    with gzip.open(FIX / "multi-fs.img.gz") as src, open(image, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    data = image.read_bytes()
    interleave, columns, slab = 65536, 2, UNIT
    size = len(data) + (-len(data)) % (columns * slab)
    guids = {1: b"\x11" * 16, 2: b"\x22" * 16}
    rows = size // (columns * slab)
    slabs = [(row * columns * slab // UNIT, col, col + 1, 1 + row) for row in range(rows) for col in range(columns)]
    members = {}
    for disk_id, guid in guids.items():
        path = work / f"member{disk_id}.bin"
        with open(path, "wb") as f:
            f.write(_metadata(guid, guids, "TestStripe", size, slab, slabs))
            f.truncate((rows + 3) * UNIT)
        members[disk_id] = path
    handles = {d: open(p, "r+b") for d, p in members.items()}
    for offset in range(0, len(data), interleave):
        row, within = divmod(offset, columns * slab)
        unit = within // interleave
        column = unit % columns
        physical = (1 + row + spaces.DATA_START_UNITS) * UNIT + (unit // columns) * interleave
        handles[column + 1].seek(physical)
        handles[column + 1].write(data[offset : offset + interleave])
    for h in handles.values():
        h.close()
    return members, data


def _members(paths):
    out = []
    for p in paths:
        f = open(p, "rb")
        _OPENED.append(f)          # closed after the test (_free_pools_no_later_test_uses)
        size = p.stat().st_size
        out.append(spaces.parse_member(SubFile(f, 0, size)))
    return out


def test_reassembled_space_matches_original(pool):
    paths, data = pool
    vdisk = spaces.assemble(_members(paths.values()), "TestStripe")
    assert vdisk.interleave == 65536 and vdisk.columns == 2
    vdisk.seek(0)
    assert hashlib.sha256(vdisk.read(len(data))).hexdigest() == hashlib.sha256(data).hexdigest()


def test_member_order_does_not_matter(pool):
    paths, data = pool
    vdisk = spaces.assemble(_members(reversed(list(paths.values()))), None)
    vdisk.seek(len(data) - 4096)
    assert vdisk.read(4096) == data[-4096:]


def test_missing_member_is_reported(pool):
    paths, _ = pool
    with pytest.raises(spaces.SpacesError, match="missing"):
        spaces.assemble(_members([paths[1]]), "TestStripe")


def test_unknown_space_name_is_reported(pool):
    paths, _ = pool
    with pytest.raises(spaces.SpacesError, match="no storage space"):
        spaces.assemble(_members(paths.values()), "Nope")


# -- Mirror and parity spaces Windows made ---------------------------------------------------------------------
# tests/fixtures/spaces-mirror.tar.xz, from tests/azure/seed-spaces-mirror.ps1 on Windows Server 2022: a pool of
# four dynamic VHDX files with a two-way mirror of 1 column (256 KiB interleave), a two-way mirror of 2 columns
# (64 KiB) and a 3-column parity space, each with NTFS and 42 files; manifest.json holds the files' SHA-256 values
# and Get-PhysicalExtent's size, column, copy and disk of every extent (its offsets were not recorded in this run).


@pytest.fixture(scope="module")
def mirror_pool(tmp_path_factory):
    import json
    import tarfile

    d = _UNPACKED[("mirror_pool", None)] = tmp_path_factory.mktemp("spaces-mirror")
    with tarfile.open(FIX / "spaces-mirror.tar.xz") as tar:
        for member in tar:
            assert member.isfile() and "/" not in member.name
            src = tar.extractfile(member)
            with open(d / member.name, "wb") as dst:
                fixturecopy.copyfileobj(src, dst)
    return d, json.loads((d / "manifest.json").read_text(encoding="utf-8"))


def _spec(d, name, skip=None, copy=None):
    members = "+".join(str(d / f"m{i}.vhdx") for i in range(1, 5) if i != skip)
    return f"spaces:{members}#{name}" + (f",copy={copy}" if copy is not None else "")


def _files(disk) -> dict:
    import tempfile

    from cdexp import files, index
    from cdexp.disk import get_volume, volumes

    label = next(v.label for v in volumes(disk) if v.fs_type == "ntfs")
    volume = get_volume(disk, label)
    out = {}
    # A folder of its own, deleted after: mkdtemp's were never removed, and both indexes were left open (Windows run)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as work:
        db = Path(work) / "index.db"
        index.build_index(volume, disk, db, log=lambda *_: None).db.close()
        idx = index.open_index(db)
        try:
            for (path,) in idx.db.execute("SELECT path FROM entries WHERE kind = 'file' AND deleted = 0"):
                if not path.startswith(("/$", "/System Volume Information")):
                    out[path] = hashlib.sha256(b"".join(files.stream(volume, disk, idx.lookup(path)))).hexdigest()
        finally:
            idx.db.close()
    return out


def test_mirror_metadata_matches_windows(mirror_pool):
    from cdexp import cli

    d, manifest = mirror_pool
    disk = cli.open_any(_spec(d, "Mirror1"))
    member = next(iter(disk.members.values()))
    named = {s.name: s for s in member.spaces.values() if s.name}
    assert {n: (s.resiliency, s.copies, s.columns, 1 << s.interleave_log2) for n, s in named.items()} == {
        "Mirror1": (2, 2, 1, 262144), "Mirror2": (2, 2, 2, 65536), "Parity3": (3, 1, 3, 65536)}
    for name, space in named.items():
        want = manifest["spaces"][name]
        assert (space.copies, space.columns, space.interleave_log2) == \
            (want["copies"], want["columns"], want["interleave"].bit_length() - 1)
        # The data slabs are what Get-PhysicalExtent lists apart from the space's side object (the 256 MiB
        # extents of a mirror, the journal of a parity space): same sizes, columns and copies.
        ours = sorted((s.length * spaces.UNIT, s.column, s.copy) for s in space.data_slabs())
        side = sorted((s.length * spaces.UNIT, s.column, s.copy) for s in space.slabs if s not in space.data_slabs())
        theirs = sorted((e["size"], e["column"], e["copy"]) for e in want["extents"])
        assert sorted(ours + side) == theirs and side


@pytest.mark.parametrize("name", ["Mirror1", "Mirror2"])
def test_mirror_files_read_as_windows_wrote_them(mirror_pool, name):
    from cdexp import cli

    d, manifest = mirror_pool
    want = {f["path"]: f["sha256"] for f in manifest["spaces"][name]["files"]}
    disk = cli.open_any(_spec(d, name))
    assert disk.copies == 2 and "two-way mirror" in disk.describe()
    assert _files(disk) == want
    for skip in (1, 3):   # any one member may be missing: the other copy is read
        degraded = cli.open_any(_spec(d, name, skip=skip))
        assert degraded.missing and "1 member disk(s) missing" in degraded.describe()
        assert _files(degraded) == want


def test_mirror_copies_compared_and_chosen(mirror_pool, capsys):
    from cdexp import cli

    d, _ = mirror_pool
    disk = cli.open_any(_spec(d, "Mirror2"))
    # The copies differ only inside NTFS's $LogFile (clusters 171840-171855 of the volume at 16 MiB): one copy has
    # the volume's last log writes. Observed; why one copy lags is not established.
    assert disk.compare_copies() == [(720633856, 65536)]
    reads = []
    for copy in (0, 1):
        one = cli.open_any(_spec(d, "Mirror2", copy=copy))
        assert one.describe().endswith(f"copy {copy} only")
        one.seek(720633856)
        reads.append(one.read(65536))
    assert reads[0] != reads[1]
    with pytest.raises(SystemExit, match="copy 2 is not present"):
        cli.open_any(_spec(d, "Mirror2", copy=2))
    cli.main(["check-disk", _spec(d, "Mirror2")])
    out = capsys.readouterr().out
    assert "mirror copies: 1 range(s) differ, 65536 bytes" in out and "! " in out and "mirror copies differ" in out


def test_parity_files_come_from_the_write_back_cache_as_windows_wrote_them(mirror_pool):
    # Parity3's NTFS and files are partly only in the space's write-back cache (295 cached writes; its boot sector
    # among them): read without the cache the volume is not even found. The cache's two copies differ (one lags by
    # 3 records); the log that runs furthest is read, and with any one member missing the files still match.
    from cdexp import cli

    d, manifest = mirror_pool
    want = {f["path"]: f["sha256"] for f in manifest["spaces"]["Parity3"]["files"]}
    disk = cli.open_any(_spec(d, "Parity3"))
    text = disk.describe()
    assert "single-parity" in text and "295 write(s) read from its write-back cache" in text
    assert "copy 0: 295 writes, copy 1: 292 writes" in text
    assert disk.read(512)[510:] == b"\x55\xaa"   # the boot sector's last bytes: restored from the log's saved bytes
    assert _files(disk) == want
    for skip in (1, 2, 3, 4):
        assert _files(cli.open_any(_spec(d, "Parity3", skip=skip))) == want, f"m{skip} missing"


# tests/fixtures/spaces-spcache.tar.xz, from tests/fixtures/make-spcache-windows.ps1 on Windows 11 build 26300 (pool
# version 29): three dynamic VHDX members of a 3-column parity space "Parity3" with the default 1 GiB write-back
# cache in the SPCACHE format, NTFS and 35 files; manifest.csv holds their SHA-256 values as Windows computed them.


def _uses(item, fixture):
    """The (fixture, param) a test asks for: a parametrized fixture's instances are separate pools."""
    callspec = getattr(item, "callspec", None)
    return fixture, callspec.params.get(fixture) if callspec is not None else None


@pytest.fixture(autouse=True)
def _free_pools_no_later_test_uses(request, close_opened):
    """Delete an unpacked pool once no later test of this file asks for its fixture (with that param). The pools are
    module fixtures, kept to the end of the file, and five of them unpack to 4 to 5 GB of data that is not zeros:
    together they left 28 GB on disk at once (the full run of 2026-11-12, stopped by its disk watcher).

    Each instance of a parametrized fixture is its own pool: the first was the only one deleted before, so dual8's
    folder went and dual9's and dual10's stayed. A folder that cannot be deleted is a warning, not passed over: on
    Windows an open file cannot be removed, and 35 GB stayed behind there unseen (the Windows run of fa88220d).

    Every disk a test opens with cli.open_any (close_opened, in conftest.py), and every member file _members opens,
    is closed when the test ends, before the pools are deleted: the tests drop them unclosed, and before this only
    garbage collection closed them (42 disks and 7 member files in the Windows run of 7bdb6e12)."""
    import gc
    import shutil
    import sys
    import warnings

    yield
    # Closed here, before the deletes: close_opened's own teardown comes after this fixture's (it is a dependency).
    for things in (close_opened, _OPENED):
        while things:
            thing = things.pop()
            try:
                thing.close()
            except Exception as exc:    # said, not passed over
                warnings.warn(f"{type(thing).__name__} the test opened did not close: {exc!r}", stacklevel=1)

    items = request.session.items
    later = set()
    for item in items[items.index(request.node) + 1:]:
        if item.module is request.module:
            later.update(_uses(item, f) for f in item.fixturenames)
    done = [key for key in _UNPACKED if key not in later]
    if not done:
        return
    gc.collect()                # file objects of disks the tests dropped, closed before their files are deleted
    for key in done:
        folder = _UNPACKED.pop(key)
        failed = []
        if sys.version_info >= (3, 12):
            shutil.rmtree(folder, onexc=lambda _f, path, exc: failed.append(f"{path}: {exc}"))
        else:                   # 3.10 and 3.11: onerror, with the exception as exc_info
            shutil.rmtree(folder, onerror=lambda _f, path, info: failed.append(f"{path}: {info[1]}"))
        if failed:
            warnings.warn(f"pool {key} not deleted ({len(failed)} paths): {failed[0]}", stacklevel=1)


def _unpack(tmp_path_factory, name):
    """Unpack tests/fixtures/NAME.tar.xz (flat) into a new folder, leaving its runs of zeros sparse."""
    import sys
    import tarfile

    d = tmp_path_factory.mktemp(name)
    caller = sys._getframe(1)       # the fixture calling: what tests ask for it by, and its param if it has one
    request = caller.f_locals.get("request")
    _UNPACKED.setdefault((caller.f_code.co_name, getattr(request, "param", None)), d)
    with tarfile.open(FIX / f"{name}.tar.xz") as tar:
        for member in tar:
            assert member.isfile() and "/" not in member.name
            src = tar.extractfile(member)
            with open(d / member.name, "wb") as dst:
                fixturecopy.copyfileobj(src, dst)
    return d


def _csv(path):
    import csv

    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


@pytest.fixture(scope="module")
def spcache_pool(tmp_path_factory):
    d = _unpack(tmp_path_factory, "spaces-spcache")
    return d, {"/" + row["path"]: row["sha256"] for row in _csv(d / "manifest.csv")}


def _spcache_spec(d, skip=None, name="Parity3"):
    return "spaces:" + "+".join(str(d / f"m{i}.vhdx") for i in (1, 2, 3) if i != skip) + f"#{name}"


def test_parity_files_come_from_the_spcache_write_back_cache_as_windows_wrote_them(spcache_pool):
    # A version 17 space record (01 00 01 00 00 before the resiliency) and cache extents flagged 0x04: before both
    # were read the space was not even taken for parity. 46 chunks of the space are in the cache only, NTFS's own
    # among them, so the files match Windows' hashes with every member present and with each one missing.
    from cdexp import cli

    d, want = spcache_pool
    disk = cli.open_any(_spcache_spec(d))
    text = disk.describe()
    assert "single-parity" in text and "46 chunk(s) of 512 KiB read from its write-back cache (SPCACHE)" in text
    assert "NOT read" not in text and "differ" not in text
    assert _files(disk) == want
    for skip in (1, 2, 3):
        assert _files(cli.open_any(_spcache_spec(d, skip))) == want, f"m{skip} missing"


def test_without_its_spcache_the_space_holds_no_volume(spcache_pool, monkeypatch):
    # what the cache changes: the members alone hold no NTFS boot sector where the partition starts
    from cdexp import cli
    from cdexp.disk import volumes

    d, _ = spcache_pool
    monkeypatch.setattr(spaces.VirtualDisk, "_open_spcache", lambda self, *a: None)
    assert not [v for v in volumes(cli.open_any(_spcache_spec(d))) if v.fs_type == "ntfs"]


# tests/fixtures/spaces-runs.tar.xz, from tests/fixtures/make-spaces-runs-windows.ps1 on Windows 11 build 26300: one
# pool of three dynamic VHDX members with 3-column parity spaces whose columns are held by more than one extent:
# Frag (fixed, two runs around another space) and Thin (rows allocated as written, the second at row 6), each with
# NTFS and files Windows hashed; RawFix (fixed, two runs) and Raw (thin) with stamped blocks written to the disk.


@pytest.fixture(scope="module")
def runs_pool(tmp_path_factory):
    return _unpack(tmp_path_factory, "spaces-runs")


@pytest.mark.parametrize("name", ["Frag", "Thin"])
def test_parity_spaces_of_several_extent_runs_read_as_windows_wrote_them(runs_pool, name):
    from cdexp import cli

    want = {"/" + row["path"]: row["sha256"] for row in _csv(runs_pool / f"manifest-{name}.csv")}
    disk = cli.open_any(_spcache_spec(runs_pool, name=name))
    assert "2 extent runs" in disk.describe()
    assert _files(disk) == want
    for skip in (1, 2, 3):
        assert _files(cli.open_any(_spcache_spec(runs_pool, skip, name))) == want, f"m{skip} missing"


def _stamps_read_back(disk, checks):
    """Each region Windows wrote and read back: (its SHA-256 matches, every 4 KiB block names its own number)."""
    out = []
    for row in checks:
        at, n = int(row["offset"]), int(row["length"])
        disk.seek(at)
        data = disk.read(n)
        own = all(data[k:k + 4] == b"SPCT" and struct.unpack_from("<q", data, k + 8)[0] == (at + k) // 4096
                  for k in range(0, n, 4096))
        out.append((hashlib.sha256(data).hexdigest() == row["sha256"], own))
    return out


@pytest.mark.parametrize("skip", [None, 1, 2, 3])
def test_the_parity_rotation_restarts_in_each_extent_run(runs_pool, skip):
    # RawFix's second run starts at stripe unit 8192, not a multiple of its 3 columns: counted from the space's start,
    # the rotation puts every block of rows 5 and 6 (written there, on the members) in the wrong place
    from cdexp import cli

    disk = cli.open_any(_spcache_spec(runs_pool, skip, "RawFix"))
    assert "SPCACHE" not in disk.describe()            # all of it from the members
    assert _stamps_read_back(disk, _csv(runs_pool / "rawfix-check.csv")) == [(True, True)] * 4


def test_writes_into_unallocated_thin_rows_are_read_from_the_cache(runs_pool):
    # Windows allocated no row of Raw for them: they are in its write-back cache only
    from cdexp import cli

    disk = cli.open_any(_spcache_spec(runs_pool, name="Raw"))
    assert "thin, 1 of 8 rows" in disk.describe() and "32 chunk(s)" in disk.describe()
    assert _stamps_read_back(disk, _csv(runs_pool / "raw-check.csv")) == [(True, True)] * 4


def test_a_thin_row_allocated_later_belongs_to_its_space(runs_pool):
    # Thin's row 6 was allocated after the space was made, in a later database update: its extents carry a later
    # sequence number than the space's record. Grouped by that number they belonged to no space, and NTFS's $LogFile,
    # which lies in that row, read as zeros.
    from cdexp import cli

    disk = cli.open_any(_spcache_spec(runs_pool, name="Thin"))
    assert "thin, 2 of 16 rows" in disk.describe()
    disk.seek(6 * 2 * spaces.UNIT)
    assert b"RSTR" in disk.read(4 << 20)


# tests/fixtures/spaces-runs-mirror.tar.xz, from tests/fixtures/make-spaces-runs-mirror-windows.ps1 on Windows 11
# build 26300 (research log 91): one pool of three dynamic VHDX members with mirror and simple spaces, each with NTFS
# and files Windows hashed. MFrag (two-way mirror) and SFrag (3-column simple), fixed, each in two runs around another
# space; MThin and SThin, thin, filled, emptied, trimmed and refilled. Windows gave every one an SPCACHE write-back
# cache, and the thin spaces' newest writes, NTFS's own among them, are still there.


@pytest.fixture(scope="module")
def mirror_runs_pool(tmp_path_factory):
    return _unpack(tmp_path_factory, "spaces-runs-mirror")


@pytest.mark.parametrize("name, says", [
    ("MFrag", "two-way mirror space 'MFrag', 1 column"),
    ("SFrag", "simple space 'SFrag', 3 columns"),
    ("MThin", "thin, 3 of 32 rows of 256 MiB allocated (the rest reads as zeros, or from its write-back cache); "
              "59 chunk(s) of 256 KiB read from its write-back cache (SPCACHE)"),
    ("SThin", "thin, 2 of 11 rows of 768 MiB allocated (the rest reads as zeros, or from its write-back cache); "
              "22 chunk(s) of 768 KiB read from its write-back cache (SPCACHE)"),
])
def test_mirror_and_simple_spaces_of_several_runs_read_as_windows_wrote_them(mirror_runs_pool, name, says):
    from cdexp import cli

    want = {"/" + row["path"]: row["sha256"] for row in _csv(mirror_runs_pool / f"manifest-{name}.csv")}
    disk = cli.open_any(_spcache_spec(mirror_runs_pool, name=name))
    text = disk.describe()
    assert says in text and "NOT read" not in text
    assert name.endswith("Thin") == ("thin," in text)     # SFrag's provisioning was once read as thin
    assert _files(disk) == want
    if name.startswith("M"):
        for skip in (1, 2, 3):
            assert _files(cli.open_any(_spcache_spec(mirror_runs_pool, skip, name))) == want, f"m{skip} missing"


@pytest.mark.parametrize("name", ["MFrag", "SFrag"])
def test_fixed_mirror_and_simple_spaces_here_are_in_two_runs(mirror_runs_pool, name):
    # what makes the fixture worth having: each column (and copy) is held by two extents, and they lie apart
    from cdexp import cli

    disk = cli.open_any(_spcache_spec(mirror_runs_pool, name=name))
    slabs = disk.space.data_slabs()
    runs = {}
    for sl in slabs:
        runs.setdefault((sl.column, sl.copy), []).append(sl)
    assert runs and all(len(held) == 2 for held in runs.values())
    assert all(a.physical + a.length != b.physical or a.disk != b.disk
               for a, b in (sorted(held, key=lambda s: s.virtual) for held in runs.values()))


@pytest.mark.parametrize("name", ["MThin", "SThin"])
def test_without_its_spcache_a_thin_mirror_or_simple_space_holds_no_volume(mirror_runs_pool, monkeypatch, name):
    # what the cache changes: NTFS's boot sector and metadata are still in the cache only
    from cdexp import cli
    from cdexp.disk import volumes

    monkeypatch.setattr(spaces.VirtualDisk, "_open_spcache", lambda self, *a: None)
    try:
        disk = cli.open_any(_spcache_spec(mirror_runs_pool, name=name))
    except SystemExit:
        return                  # refused outright: no volume to verify the layout with
    assert not [v for v in volumes(disk) if v.fs_type == "ntfs"]


# tests/fixtures/spaces-spcache-4k.tar.xz, from tests/fixtures/make-spcache-4k-windows.ps1 on Windows 11 build 26300
# (research log 92): one pool of three dynamic VHDX members of 4 KiB logical sectors with P4K (3-column single parity)
# and M4K (one-column two-way mirror), fixed, each with the default 1 GiB SPCACHE cache and NTFS. In each, target.bin
# was written, then 1.25 GiB of filler to push it out of the cache, then target.bin overwritten in place in part.


@pytest.fixture(scope="module")
def spcache_4k_pool(tmp_path_factory):
    return _unpack(tmp_path_factory, "spaces-spcache-4k")


@pytest.mark.parametrize("name, says", [
    ("P4K", "single-parity space 'P4K', 3 columns (2 data + 1 parity), 256 KiB interleave; 2 extent runs; "
            "524 chunk(s) of 512 KiB read from its write-back cache (SPCACHE)"),
    ("M4K", "two-way mirror space 'M4K', 1 column, 256 KiB interleave"),
])
def test_spaces_of_4k_sectors_read_as_windows_wrote_them(spcache_4k_pool, name, says):
    # M4K was refused before the volume check looked for the GPT header in sector 1 of 4096 bytes too (parity spaces
    # skip that check, so P4K was read already)
    from cdexp import cli

    want = {"/" + row["path"]: row["sha256"] for row in _csv(spcache_4k_pool / f"manifest-{name}.csv")}
    disk = cli.open_any(_spcache_spec(spcache_4k_pool, name=name))
    text = disk.describe()
    assert says in text and "NOT read" not in text
    assert _files(disk) == want
    for skip in (1, 2, 3):
        assert _files(cli.open_any(_spcache_spec(spcache_4k_pool, skip, name))) == want, f"m{skip} missing"


def test_a_4k_parity_cache_holds_chunks_written_again_after_they_were_destaged(spcache_4k_pool, monkeypatch):
    # what makes P4K worth having: chunks the cache destaged (block 0xffffffff) and then took again, in part, with
    # their runs of valid sectors counted in 4 KiB sectors; their files match above, read part from the cache and
    # part from the members
    from cdexp import cli

    seen = []
    replay = spaces.SpCache._replay
    monkeypatch.setattr(spaces.SpCache, "_replay", lambda self, events, size: seen.extend(events) or replay(
        self, events, size))
    cache = cli.open_any(_spcache_spec(spcache_4k_pool, name="P4K")).spcache
    history = {}
    for offset, block, state, words in seen:
        history.setdefault(offset, []).append((block == spaces._NO_BLOCK, state, words))
    again = [offset for offset, h in history.items()
             if any(destaged for destaged, _, _ in h[:-1]) and not h[-1][0] and offset // cache.chunk in cache.map]
    assert len(again) >= 10
    partial = [words for offset in again for destaged, state, words in history[offset] if state == 2]
    assert partial and all(sum(w & 0x7FFF for (w,) in struct.iter_unpack("<H", words[:len(words) & ~1])) == 128
                           for words in partial)       # 128 sectors of 4 KiB: one chunk of 512 KiB


def test_the_caches_of_fixed_mirror_spaces_here_were_never_used(spcache_4k_pool, mirror_runs_pool):
    # Windows made the caches (1 GiB each) but wrote these spaces' data straight to the members: the slot log holds
    # its setup slot only, so nothing is read from the cache
    from cdexp import cli

    for pool, name in ((spcache_4k_pool, "M4K"), (mirror_runs_pool, "MFrag")):
        cache = cli.open_any(_spcache_spec(pool, name=name)).spcache
        assert cache is not None and cache.map == {} and cache.checkpoint is None


# tests/fixtures/spaces-moved.tar.xz, from tests/fixtures/make-spaces-moved-windows.ps1 on Windows 11 build 26300: a
# pool of a fixed parity space "Par" and a thin one "ParThin", both NTFS, whose member m1 was pulled while they were
# online; more files were written degraded, m4 was added, m1 retired and both spaces repaired onto m4. Two runs of the
# script, two stages: "repaired" (the lost disk still listed) and "removed" (Remove-PhysicalDisk). Members are named
# <stage>-m<n>.vhdx; m1 is the pulled disk as it was pulled, with the pool configuration of that moment.


@pytest.fixture(scope="module")
def moved_pool(tmp_path_factory):
    return _unpack(tmp_path_factory, "spaces-moved")


def _moved(d, stage, name, members):
    from cdexp import cli

    return cli.open_any("spaces:" + "+".join(str(d / f"{stage}-m{i}.vhdx") for i in members) + f"#{name}")


@pytest.mark.parametrize("stage", ["repaired", "removed"])
@pytest.mark.parametrize("name", ["Par", "ParThin"])
def test_columns_moved_by_a_repair_read_as_windows_wrote_them(moved_pool, stage, name):
    # Each moved column is copy 1 on m4, and the write-back cache's copies moved too (their new extents written in a
    # later update, under the cache object, not the space). Read from the current members, with any one of them
    # missing, and with the pulled disk given as well (first, so a reader that takes the first configuration copy
    # gets the one from before the failure): every file as Windows hashed it, those written degraded included.
    want = {"/" + row["path"]: row["sha256"] for row in _csv(moved_pool / f"manifest-{stage}-{name}.csv")}
    for members in ((2, 3, 4), (1, 2, 3, 4), (3, 4), (2, 4), (2, 3)):
        disk = _moved(moved_pool, stage, name, members)
        assert "SPCACHE" in disk.describe() or len(members) < 3, members
        assert _files(disk) == want, f"{stage} {name} m{members}"


def test_the_newest_configuration_copy_is_used_and_an_older_one_named(moved_pool):
    text = _moved(moved_pool, "repaired", "Par", (1, 2, 3, 4)).describe()
    assert "holds an older copy of the pool configuration (update 4; current 20)" in text
    text = _moved(moved_pool, "removed", "Par", (1, 2, 3, 4)).describe()
    assert "is not in this pool's current disk list" in text
    assert "older copy" not in _moved(moved_pool, "removed", "Par", (2, 3, 4)).describe()


def test_a_space_record_with_a_two_byte_object_id_is_read_in_order():
    # ids above 255 take two bytes: read at fixed offsets, the GUID and the name shifted (a pool of 270 objects
    # showed a space named in garbage, and lost a real space's cache)
    name = "Big".encode("utf-16-be")
    body = (b"\x02\x01\x06" + b"\x01\x05" + bytes(range(16)) + struct.pack(">H", 3) + name + b"\x00\x00"
            + b"\x00\x00\x02" + b"\x04\x80\x00\x00\x00" + b"\x00" + b"\x02" + b"\x04\x40\x00\x00\x00" + b"\x00"
            + b"\x01\x00\x01\x00\x00" + b"\x03" + b"\x01\x01" * 3 + b"\x01\x03" + b"\x12"
            + b"\x00" * 4 + b"\x00" + b"\x01\x01" + b"\x00")
    record = bytes([3, 0x11, 0, 0]) + struct.pack(">I", len(body)) + body
    db = bytearray(1 << 20)
    db[:8], db[4096:4100] = b"SPACEDB ", b"SDBC"
    for k in range(0, len(record), 48):
        part = record[k:k + 48].ljust(48, b"\0")
        n = k // 48
        db[4608 + 64 * n:4608 + 64 * (n + 1)] = (b"SDBB" + struct.pack(">IIHH", 8 + n, 8, n, -(-len(record) // 48))
                                                  + part)
    space = spaces.parse_member(io.BytesIO(bytes(db))).spaces[5]
    assert (space.name, space.object_id, space.guid, space.resiliency, space.interleave_log2) == \
        ("Big", 262, bytes(range(16)), 3, 18)
    assert spaces._parent(record) == (262, 0)


def test_a_cache_object_names_its_parent():
    # records of pool version 29 (Windows 11 build 26300): a cache container (type 3, object 31) under the space
    # (object 6), and the cache space (type 6, object 32) under the container
    container = bytes.fromhex(
        "03 11 00 00 00 00 00 49 01 1f 01 02 f6 e4 22 1e 8d 3f 46 3e 99 26 7d d9 08 48 e9 e9 00 00 00 00 00 01 0b 04"
        " 40 00 00 00 01 01 02 04 10 00 00 00 02 01 00 01 00 00 02 01 01 01 02 01 01 01 01 12 04 40 00 00 00 00 00 00"
        " 00 01 01 01 06 00 00 00 00")
    child = bytes.fromhex(
        "06 05 00 00 00 00 00 48 01 20 01 02 d8 53 4f a6 23 b1 4e 7a b6 13 ff 97 5c 67 6c 46 00 00 00 00 00 00 07 02"
        " 04 10 00 00 00 02 01 00 01 00 00 02 01 01 01 02 01 01 01 01 12 00 01 1f 00 00 00 01")
    assert spaces._parent(container) == (31, 6) and spaces._parent(child) == (32, 31)


# tests/fixtures/spaces-2025-wrap.tar.xz and spaces-2025-stale.tar.xz, from tests/azure/seed-spaces-2025.ps1 on Windows
# Server 2025 (build 26100, pool version 29; an Azure VM): three dynamic VHDX members each.
#   wrap  - a parity space with no file system: 3,000 writes of one stamped 4 KiB block into distinct 512 KiB chunks,
#           so the cache's 1,024-slot log wrapped twice (checkpoints) and most chunks were destaged.
#   stale - a parity space with NTFS: m1 detached while it was online and files written without it ("away"), then
#           all three attached again ("returned"). Windows' SHA-256 of every file at both points.


@pytest.fixture(scope="module")
def wrap_pool(tmp_path_factory):
    return _unpack(tmp_path_factory, "spaces-2025-wrap")


@pytest.fixture(scope="module")
def stale_pool(tmp_path_factory):
    return _unpack(tmp_path_factory, "spaces-2025-stale")


def test_a_write_back_cache_whose_log_wrapped_reads_as_windows_read_it(wrap_pool):
    # Replayed from the newest checkpoint (sequence 2050, going on at slot 0): the 102 chunks still cached come from
    # the cache, the destaged ones from the members, and every block reads back as Windows read it. (Each chunk was
    # written once, so this image cannot tell the replay rules apart; the crafted logs of test_spaces_cache.py do.)
    from cdexp import cli

    disk = cli.open_any("spaces:" + "+".join(str(wrap_pool / f"m{i}.vhdx") for i in (1, 2, 3)) + "#Wrap")
    assert "102 chunk(s) of 512 KiB read from its write-back cache" in disk.describe()
    assert disk.spcache.checkpoint == (2050, 0) and not disk.spcache.unknown
    checks = _csv(wrap_pool / "wrap-check.csv")
    assert len(checks) == 3000 and _stamps_read_back(disk, checks) == [(True, True)] * 3000


# tests/fixtures/spaces-2022-logwrap.tar.xz, from the logwrap-small stage of seed-spaces-2025.ps1 on Windows Server
# 2022 (Azure VM): a raw 3-column parity space with a 64 MB SPACELOG cache, 3,000 writes of 64 KiB into distinct
# stripes, then the first 500 written again: the log went round three times (laps 0 to 3).


def test_a_spacelog_log_that_wrapped_reads_as_windows_read_it(tmp_path_factory):
    import hashlib

    from cdexp import cli

    d = _unpack(tmp_path_factory, "spaces-2022-logwrap")
    disk = cli.open_any("spaces:" + "+".join(str(d / f"m{i}.vhdx") for i in (1, 2, 3)) + "#Wrap")
    # the log's live part: lap 3, sectors 52769 to 58703, the 46 writes not yet destaged (before, nothing was read
    # from it: the header's first LSN, 3 << 32 | 52769, was taken for a position past the end)
    assert disk.cache.end == (0, 58703) and disk.cache.records == 46 and not disk.cache.wrapped
    assert "46 write(s) read from its write-back cache" in disk.describe() and "wrapped" not in disk.describe()
    checks = _csv(d / "wrap-check.csv")
    got = []
    for row in checks:
        disk.seek(int(row["offset"]))
        got.append(hashlib.sha256(disk.read(int(row["length"]))).hexdigest() == row["sha256"])
    assert len(checks) == 3000 and all(got)


def _stale(d, snapshot, members):
    from cdexp import cli

    return cli.open_any("spaces:" + "+".join(str(d / f"{snapshot}-m{i}.vhdx") for i in members) + "#Stale")


def test_a_member_that_missed_writes_is_found_by_its_parity(stale_pool):
    # While m1 was away Windows wrote the space degraded, and wrote nothing to the pool database: m1's configuration
    # copy is as current as the others'. Given with the others, m1's stale cells read back as data, wrong and without
    # a warning; only the parity shows it: the stripes written while it was away do not match.
    want = {"/" + row["path"]: row["sha256"] for row in _csv(stale_pool / "manifest-away.csv")}
    assert _files(_stale(stale_pool, "away", (2, 3))) == want            # m1's column rebuilt from parity
    all_three = _stale(stale_pool, "away", (1, 2, 3))
    got = _files(all_three)
    assert sorted(p for p in want if got[p] != want[p]) == \
        ["/away/f054_1048576.bin", "/away/f055_3000000.bin", "/away/f056_6291456.bin"]
    found = all_three.compare_parity()
    assert len(found.ranges) == 17 and found.checked == 4096
    assert set(found.culprits) == {("not located", None, None)}         # single parity cannot say which member
    assert _stale(stale_pool, "away", (2, 3)).compare_parity() is None    # a rebuilt column matches by construction


def test_a_member_taken_back_is_brought_up_to_date(stale_pool):
    want = {"/" + row["path"]: row["sha256"] for row in _csv(stale_pool / "manifest-returned.csv")}
    disk = _stale(stale_pool, "returned", (1, 2, 3))
    assert _files(disk) == want and not disk.compare_parity().ranges


def test_check_disk_names_the_stripes_that_do_not_match_their_parity(stale_pool):
    import types

    from cdexp import ops

    result = ops.run_check_disk(_stale(stale_pool, "away", (1, 2, 3)),
                                types.SimpleNamespace(extract=None, extract_all=False), lambda *_: None)
    assert result.summary["parity"].startswith("17 of ") and "single parity cannot say which member" in \
        result.summary["parity"]
    assert sum(1 for r in result.rows if r["what"].startswith("stripe does not match its parity")) == 17


def test_every_stripe_of_a_clean_parity_space_matches_its_parity(mirror_pool):
    # stripes whose newer data is in the write-back cache (54 here) included: a cached write has not touched the
    # members, whose data and parity still agree
    from cdexp import cli

    d, _ = mirror_pool
    found = cli.open_any(_spec(d, "Parity3")).compare_parity()
    assert not found.ranges and found.checked == 16384 and found.global_parity is None


# tests/fixtures/spaces-2025-dual7.tar.xz and spaces-2025-lrc11.tar.xz, from the stale7 and stale11 stages of
# tests/azure/seed-spaces-2025.ps1 on Windows Server 2025: the stale-member scenario on a 7-column dual-parity space and
# an 11-column LRC space (two groups of four), members <snapshot>-m<n>.vhdx. Their write-back caches are three-way
# mirrors striped over two columns.


@pytest.fixture(scope="module", params=[("spaces-2025-dual7", 7, 5), ("spaces-2025-lrc11", 11, 3)],
                ids=["dual7", "lrc11"])
def dual_stale(request, tmp_path_factory):
    name, members, flagged = request.param
    return _unpack(tmp_path_factory, name), members, flagged


def _member_disk(path) -> bytes:
    """The pool disk GUID of a member file (its SPACEDB header)."""
    from cdexp import cli
    from cdexp.disk import volumes

    return next(spaces.parse_member(v.fh).disk_guid
                for v in volumes(cli.open_any(str(path)), detect=False) if spaces.is_member(v.fh))


def _dual(d, snapshot, members):
    from cdexp import cli

    return cli.open_any("spaces:" + "+".join(str(d / f"{snapshot}-m{i}.vhdx") for i in members) + "#Stale")


def test_dual_parity_names_the_member_windows_left_behind(dual_stale):
    # m1 was detached while files were written. Given with the others it reads stale; the global (Reed-Solomon)
    # parity names it in every stripe that does not match, whatever its cell held there.
    d, n, flagged = dual_stale
    m1 = _member_disk(d / "away-m1.vhdx")
    found = _dual(d, "away", range(1, n + 1)).compare_parity()
    assert len(found.ranges) == flagged and found.global_parity.startswith("checked")
    assert {guid for _what, _column, guid in found.culprits} == {m1}
    want = {"/" + row["path"]: row["sha256"] for row in _csv(d / "manifest-away.csv")}
    assert _files(_dual(d, "away", range(2, n + 1))) == want            # without it: what Windows read


def test_check_disk_gives_the_source_that_leaves_the_stale_member_out(dual_stale):
    # the source as given, less the member named: opened, it reads what Windows read
    import types

    from cdexp import cli, ops

    d, n, flagged = dual_stale
    result = ops.run_check_disk(_dual(d, "away", range(1, n + 1)),
                                types.SimpleNamespace(extract=None, extract_all=False), lambda *_: None)
    source = "spaces:" + "+".join(str(d / f"away-m{i}.vhdx") for i in range(2, n + 1)) + "#Stale"
    assert result.summary["read without"] == source
    assert f"read without: {source}\n" in "".join(result.render("txt"))
    want = {"/" + row["path"]: row["sha256"] for row in _csv(d / "manifest-away.csv")}
    assert _files(cli.open_any(source)) == want


def test_a_dual_parity_space_after_the_member_came_back_matches_everywhere(dual_stale):
    # every stripe consistent with the global parity too: for 7 columns this verifies the weights of plain dual
    # parity (5 data units: 9, 1, 8, 2, 11, from woffko) on Windows' own data
    d, n, _ = dual_stale
    want = {"/" + row["path"]: row["sha256"] for row in _csv(d / "manifest-returned.csv")}
    disk = _dual(d, "returned", range(1, n + 1))
    found = disk.compare_parity()
    assert not found.ranges and found.global_parity == "checked (GF(16) code over 512-byte sectors)"
    assert "SPCACHE" in disk.describe()                  # the cache, striped over two columns, is read
    for skip in (1, n):
        assert _files(_dual(d, "returned", [i for i in range(1, n + 1) if i != skip])) == want, f"m{skip} missing"


def test_two_missing_members_of_a_real_dual_parity_space_are_rebuilt(dual_stale):
    # every file as Windows hashed it with two members gone (all 21 pairs of 7 columns and 55 of 11 read so when this
    # was written; these include (2, 3), (3, 4) and (4, 5), which once read wrong when the code's sector size was
    # probed in the middle of a read and moved the read position)
    d, n, _ = dual_stale
    want = {"/" + row["path"]: row["sha256"] for row in _csv(d / "manifest-returned.csv")}
    for pair in ((1, 2), (2, 3), (3, 4), (4, 5), (1, n)):
        disk = _dual(d, "returned", [i for i in range(1, n + 1) if i not in pair])
        assert "Reed-Solomon global parity" in disk.describe(), pair
        assert _files(disk) == want, pair


# tests/fixtures/spaces-2025-dual8/9/10.tar.xz, from the dual8, dual9 and dual10 stages of seed-spaces-2025.ps1 on
# Windows Server 2025: clean dual-parity spaces of 8, 9 and 10 columns (6, 7, 8 data units), NTFS, 12 files and
# Windows' hashes. Windows gave each a write-back cache though asked for none (-WriteCacheSize 0), and most file data
# is still in it; the stripes that reached the members check the global parity's weights: with them reversed, 5 to 8
# stripes of each fail the check and every two-missing read below goes wrong.


@pytest.fixture(scope="module", params=[8, 9, 10], ids=["dual8", "dual9", "dual10"])
def clean_dual(request, tmp_path_factory):
    return _unpack(tmp_path_factory, f"spaces-2025-dual{request.param}"), request.param


def test_dual_parity_of_8_to_10_columns_reads_as_windows_wrote_it(clean_dual):
    from cdexp import cli

    d, n = clean_dual
    want = {"/" + row["path"]: row["sha256"] for row in _csv(d / "manifest.csv")}
    spec = lambda members: "spaces:" + "+".join(str(d / f"m{i}.vhdx") for i in members) + "#Dual"  # noqa: E731
    disk = cli.open_any(spec(range(1, n + 1)))
    assert f"{n} columns ({n - 2} data + 2 parity)" in disk.describe() and "SPCACHE" in disk.describe()
    found = disk.compare_parity()
    assert not found.ranges and found.global_parity.startswith("checked")
    assert _files(disk) == want
    for pair in ((1, 2), (2, 3), (n - 3, n - 2), (n - 1, n), (1, n)):
        assert _files(cli.open_any(spec([i for i in range(1, n + 1) if i not in pair]))) == want, pair


def test_lost_mirror_slabs_are_refused(mirror_pool):
    from cdexp import cli

    d, _ = mirror_pool
    two = f"spaces:{d / 'm1.vhdx'}+{d / 'm4.vhdx'}#Mirror1"   # m2 and m3 hold both copies of a slab
    with pytest.raises(SystemExit, match="no other copy holds"):
        cli.open_any(two)


def test_gui_reads_a_mirror_and_checks_its_copies(mirror_pool, env, server):  # noqa: F811
    d, _ = mirror_pool
    server.json("POST", "/api/disks", {"name": "mirror", "url": _spec(d, "Mirror1")}, expect=201)
    layout = server.json("GET", "/api/disks/mirror")
    assert layout["image"].startswith("Storage Spaces two-way mirror space 'Mirror1'")
    job = server.json("POST", "/api/disks/mirror/analysis/check-disk", {}, expect=202)["job"]
    job = server.wait_job(job["id"], timeout=120)
    assert job["status"] == "done", job
    from test_gui_parity import _saved

    text = _saved(server, job, "txt").decode()
    assert "mirror copies: 2 range(s) differ, 524288 bytes" in text


def test_check_disk_names_the_files_in_the_stripes_that_do_not_match(stale_pool, tmp_path, monkeypatch, capsys):
    """The MCP server's eval round 7 (item 5): check-disk's ranges inside the space name the files whose data is
    there, as check-image's do. The three files that read wrong with m1 given are the ones named."""
    from cdexp import cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    spec = "spaces:" + "+".join(str(stale_pool / f"away-m{i}.vhdx") for i in (1, 2, 3)) + "#Stale"
    cli.main(["check-disk", spec, "--json"])
    rows = json.loads(capsys.readouterr().out)["regions"]
    assert all("not indexed" in r["files"] for r in rows if r["what"].startswith("stripe does not match"))
    from cdexp.disk import volumes

    label = next(v.label for v in volumes(cli.open_any(spec)) if v.fs_type == "ntfs")
    cli.main(["index", spec, "-v", label])
    capsys.readouterr()
    cli.main(["check-disk", spec, "--json"])
    rows = [r for r in json.loads(capsys.readouterr().out)["regions"] if r["what"].startswith("stripe does not match")]
    named = {name for r in rows for name in re.findall(r"/away/\S+?\.bin", r["files"])}
    assert len(rows) == 17 and named == {"/away/f054_1048576.bin", "/away/f055_3000000.bin", "/away/f056_6291456.bin"}


# tests/fixtures/spaces-2022-cut.tar.xz, spaces-2025-regen.tar.xz and spaces-2025-repair.tar.xz, from the cut, regen
# and rebuild stages of tests/azure/seed-spaces-2025.ps1 (Azure VMs, 2026-11-09; research log 95): raw 4 GiB 3-column
# parity spaces, every write stamped and logged once Windows completed it (writes-<space>.csv), then the system
# crashed (a bug check). The members are as the crash left them; heads-<space>.bin holds each 4 KiB block's first
# 24 bytes as Windows read it after it recovered (and finished the repair), 32 bytes a block.
#   cut    - Server 2022: Cached and Bare (asked for no cache, given one), 1,024 writes, two minutes idle, then a
#            writer each until the crash.
#   regen  - Server 2025: m1 away while 6,144 writes were made, back, and the crash at 17% of its regeneration.
#   repair - Server 2025: the same, but m1 retired and the space repaired onto m4; the crash at 11% of the repair.


def _blocks_unlike_windows(disk, heads, step=128):
    """How many blocks, one in every `step` (128: one per 512 KiB row, at a different place in each), read otherwise
    than Windows read them after recovering. The whole of each space was compared once, outside the suite."""
    bad = 0
    for i, block in enumerate(range(0, len(heads) // 32, step)):
        block += (i * 37) % step
        disk.seek(block * 4096)
        bad += disk.read(24) != heads[block * 32:block * 32 + 24]
    return bad


def _members_of(d, numbers, name, suffix=""):
    return "spaces:" + "+".join(str(d / f"m{i}.vhdx") for i in numbers) + f"#{name}{suffix}"


@pytest.fixture(scope="module")
def repair_pool(tmp_path_factory):
    d = _unpack(tmp_path_factory, "spaces-2025-repair")
    return d, (d / "heads-Regen.bin").read_bytes()


def test_a_space_cut_off_during_a_repair_reads_as_windows_finished_it(repair_pool):
    # column 1: m1's copy stale (marker 1), m4's being regenerated (flag 0x01, 11% done). Windows read neither;
    # this used to be refused ("two extents for column 1"). Read from the others' parity, every block matches.
    from cdexp import cli

    d, heads = repair_pool
    for members in ((1, 2, 3, 4), (2, 3, 4)):
        disk = cli.open_any(_members_of(d, members, "Regen"))
        assert disk.rebuilt == [1] and _blocks_unlike_windows(disk, heads) == 0
    text = disk.describe()
    assert "columns marked during a repair: column 1 is RECONSTRUCTED from parity" in text
    assert "(stale), copy 1 on disk" in text and "(being regenerated); neither read" in text
    assert "kind 3 for the 2 GiB from 0x0" in text          # its journal's newest slot, written as the repair began


@pytest.mark.parametrize("copy", [0, 1])
def test_the_copies_a_repair_left_read_otherwise(repair_pool, copy):
    # copy 0 missed the writes made while m1 was away, copy 1 holds only what the repair reached
    from cdexp import cli

    d, heads = repair_pool
    disk = cli.open_any(_members_of(d, (1, 2, 3, 4), "Regen", f",copy={copy}"))
    assert disk.rebuilt == [] and f"copy {copy} read as asked" in disk.describe()
    assert _blocks_unlike_windows(disk, heads) > 0
    with pytest.raises(SystemExit, match="no column of this parity space has a copy 2"):
        cli.open_any(_members_of(d, (1, 2, 3, 4), "Regen", ",copy=2"))


def test_a_regeneration_cut_off_is_warned_of(tmp_path_factory):
    # m1 came back and the crash came at 17%: nothing in its extents says so, and read with every member its
    # column returns what m1 held (zeros where it missed writes). The journal's kind-3 slot is the sign.
    from cdexp import cli

    d = _unpack(tmp_path_factory, "spaces-2025-regen")
    heads = (d / "heads-Regen.bin").read_bytes()
    disk = cli.open_any(_members_of(d, (1, 2, 3), "Regen"))
    assert "a member may hold data older than the others" in disk.describe()
    assert _blocks_unlike_windows(disk, heads) > 0
    assert _blocks_unlike_windows(cli.open_any(_members_of(d, (2, 3), "Regen")), heads) == 0


def _logged(d):
    """Each block's newest logged write ((stamp, write number)) from writes-Regen.csv and writes-during.csv (the
    writer's log as the image's shadow copy held it), and the last write number the writer logged."""
    newest, last = {}, -1
    for name in ("writes-Regen.csv", "writes-during.csv"):
        for line in (d / name).read_text().splitlines():
            k, at, length, stamp = map(int, line.split(","))
            for block in range(at // 4096, (at + length) // 4096):
                newest[block] = (stamp, k)
            if stamp == 9:
                last = max(last, k)
    return newest, last


def _blocks_unlike_the_log(disk, logged, step=16):
    """How many blocks, one in every `step`, read otherwise than the log says the image holds. A block holding a
    writer's write newer than its log (completed, not logged yet when the image was taken) is not counted."""
    import struct

    newest, last = logged
    bad = 0
    for i, block in enumerate(range(0, disk.size // 4096, step)):
        block += (i * 7) % step
        disk.seek(block * 4096)
        head = disk.read(24)
        want = newest.get(block)
        if want is None:
            bad += head != bytes(24)
            continue
        magic, stamp, number, k = struct.unpack("<4sIQQ", head)
        if magic == b"SPCT" and number == block and stamp == 9 and k > last:
            continue
        bad += (magic, number, (stamp, k)) != (b"SPCT", block, want)
    return bad


@pytest.fixture(scope="module")
def mirror_regen_pool(tmp_path_factory):
    d = _unpack(tmp_path_factory, "spaces-mirror-regen")
    return d, _logged(d)


def test_a_mirror_imaged_while_a_member_is_brought_back_reads_the_copy_not_marked(mirror_regen_pool, monkeypatch):
    # Windows 11: m1 came back after missing writes; Windows marked its copy of the first 1 GiB stale (marker 2) and
    # was building a new copy on another disk (copy 2, flag 0x01) when a shadow copy of the members was taken. The
    # stale copy 0 used to be read first: 262,144 blocks of older data, said nowhere. A raw space: no volume to check.
    from cdexp import cli, spaces

    d, logged = mirror_regen_pool
    for members in ((1, 2, 3), (2, 3), (1, 3), (1, 2)):
        disk = cli.open_any(_members_of(d, members, "Regen"))
        assert _blocks_unlike_the_log(disk, logged) == 0, members
    text = cli.open_any(_members_of(d, (1, 2, 3), "Regen")).describe()
    assert text.startswith("Storage Spaces two-way mirror space 'Regen'")      # the copy being built is not counted
    # a raw space, one column: opened though no volume inside could confirm the layout, and said (it was refused:
    # the owner's decision of 2026-11-12)
    assert spaces.UNCHECKED_NOTE in text and cli.open_any(_members_of(d, (1, 2, 3), "Regen")).interleave_verified is False
    assert "column 0 of bytes 0x0-0x40000000 of the space: copy 0 on disk" in text
    assert "(stale), copy 1 on disk" in text and "(being regenerated); copy 1 read, the one not marked" in text
    # without the unmarked copy's disk (m3): the copy being regenerated, not the stale one
    assert "copy 2 read, though being regenerated" in cli.open_any(_members_of(d, (1, 2), "Regen")).describe()


@pytest.mark.parametrize("copy, wrong", [(0, True), (1, False), (2, False)])
def test_a_mirror_repair_s_copies_read_as_asked(mirror_regen_pool, monkeypatch, copy, wrong):
    from cdexp import cli, spaces

    d, logged = mirror_regen_pool
    disk = cli.open_any(_members_of(d, (1, 2, 3), "Regen", f",copy={copy}"))
    assert f"copy {copy} read as asked (copy=)" in disk.describe()
    assert (_blocks_unlike_the_log(disk, logged) > 0) is wrong


def test_a_mirror_imaged_while_repaired_onto_a_new_disk(tmp_path_factory, monkeypatch):
    # m1 retired, the space repaired onto m4 (24% when imaged): the data's copies had moved already, its write-back
    # cache's had not. The lost disk's cache copy (stale) is read last, and the description says so.
    from cdexp import cli, spaces

    d = _unpack(tmp_path_factory, "spaces-mirror-rebuild")
    logged = _logged(d)
    for members in ((1, 2, 3, 4), (2, 3, 4)):
        disk = cli.open_any(_members_of(d, members, "Regen"))
        assert _blocks_unlike_the_log(disk, logged) == 0, members
    disk = cli.open_any(_members_of(d, (1, 2, 3, 4), "Regen"))
    assert "a repair of its write-back cache was under way (copy 0 stale, copy 2 being regenerated)" in disk.describe()
    lost = {m.disk_guid for m in disk.members.values() if m.sequence < max(x.sequence for x in disk.members.values())}
    assert len(lost) == 1
    side = disk.spcache.side
    assert side.slabs and all(copies[0][0].disk_guid not in lost for copies in side.slabs.values())


@pytest.fixture(scope="module")
def cut_pool(tmp_path_factory):
    return _unpack(tmp_path_factory, "spaces-2022-cut")


@pytest.mark.parametrize("name", ["Cached", "Bare"])
def test_the_parity_journal_marks_every_row_written_to_the_members(cut_pool, name):
    # Server 2022 keeps it as the second log of the SPACELOG cache object. A written row is marked, or still in the
    # write-back cache; the one marked row never logged is the write the crash cut off (row 7515, the writer's next).
    from cdexp import cli

    disk = cli.open_any(_members_of(cut_pool, (1, 2, 3), name))
    row = disk.interleave * disk.data_columns
    journal = disk.journal
    assert journal.source == "the write-back cache's second log" and journal.unit == row and not journal.unknown
    marked = {(start + k) // row for start, length in journal.marked for k in range(0, length, row)}
    written = set()
    for line in (cut_pool / f"writes-{name}.csv").read_text().splitlines():
        _k, at, length, _stamp = map(int, line.split(","))
        written.update(range(at // row, (at + length - 1) // row + 1))
    cached = set()
    for column, offset, length, run in disk.cache._written.values():
        base = run // row
        cached.update(base + r for r in range(offset // disk.interleave, (offset + length - 1) // disk.interleave + 1))
    assert len(written & marked) == 892 and written - marked <= cached and marked - written == {7515}
    heads = (cut_pool / f"heads-{name}.bin").read_bytes()
    for leave_out in (1, 2, 3):
        rebuilt = cli.open_any(_members_of(cut_pool, [i for i in (1, 2, 3) if i != leave_out], name))
        assert _blocks_unlike_windows(rebuilt, heads) == 0
    assert "its parity journal (the write-back cache's second log" in rebuilt.describe()
    assert "marks 893 row(s) of 512 KiB" in rebuilt.describe()


def test_a_space_that_does_not_open_closes_the_members_it_opened(pool, tmp_path):
    """open_space opens each member disk before it knows the space opens; when it raises, it closes them (on Windows
    a file left open stays locked until garbage collection: the 4k-sector and GUI mirror tests' members, 7bdb6e12)."""
    from cdexp.disk import open_source

    paths, _ = pool
    plain = tmp_path / "plain.img"
    plain.write_bytes(bytes(1 << 20))           # no pool partition
    opened = []

    def open_disk(source, cache_dir=None):
        opened.append(open_source(source, cache_dir=cache_dir))
        return opened[-1]

    for spec, why in ((f"spaces:{paths[1]}+{plain}#TestStripe", "no Storage Spaces pool partition"),
                      (f"spaces:{paths[1]}#TestStripe", "missing"), (f"spaces:{paths[1]}+{paths[2]}#Nope", "no storage")):
        opened.clear()
        with pytest.raises(spaces.SpacesError, match=why):
            spaces.open_space(spec, lambda name: name, open_disk)
        assert opened and all(disk.closed for disk in opened), spec
