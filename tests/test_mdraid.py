"""Linux MD RAID assembly (cdexp/mdraid.py, through dissect.volume.md): on Fox-IT's dissect.volume MD test images
(AGPL; see tests/fixtures/md/SOURCE.txt), which hold a raw pattern, and on arrays Linux's own md driver made under
QEMU (make-mdraid.sh), each holding an ext4 file system whose every file Linux read back (md-fs-files.txt). See
docs/forensics/volume-layer-coverage.md."""

import gzip
import io
import shutil
import struct
from pathlib import Path

import pytest

from cdexp import cli, mdraid
from cdexp.mdraid import describe_member, is_md, member_info

FIXTURES = Path(__file__).parent / "fixtures" / "md"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def _members(tmp_path, *names) -> str:
    """Gunzip the named member images to raw files and return an `md:` spec over them."""
    paths = []
    for name in names:
        out = tmp_path / f"{name}.img"
        with gzip.open(FIXTURES / f"{name}.bin.gz", "rb") as src, open(out, "wb") as dst:
            shutil.copyfileobj(src, dst)
        paths.append(str(out))
    return "md:" + "+".join(paths)


def test_raid1_assembles_from_a_single_member(env):
    disk = cli.open_any(_members(env, "md-raid1-1"))
    assert disk.level == 1 and disk.total == 2 and disk.present == 1
    assert "RAID1" in disk.describe()
    assert disk.size == 2097152 and len(disk.read(4096)) == 4096


def test_raid1_assembles_from_both_members(env):
    disk = cli.open_any(_members(env, "md-raid1-1", "md-raid1-2"))
    assert disk.level == 1 and disk.size == 2097152


def test_raid0_needs_all_members(env):
    disk = cli.open_any(_members(env, "md-raid0-1", "md-raid0-2", "md-raid0-3"))
    assert disk.level == 0 and disk.size == 5242880        # three members striped
    with pytest.raises(SystemExit, match="Missing disks"):
        cli.open_any(_members(env, "md-raid0-1", "md-raid0-2"))


def test_raid5_reconstructs_from_its_members(env):
    disk = cli.open_any(_members(env, "md-raid5-1", "md-raid5-2", "md-raid5-3"))
    # 2 MiB on each of 3 members, one of each stripe parity: 4 MiB (2 MiB until 2026-12-03, dissect.volume's size:
    # one member's, which this test had pinned)
    assert disk.level == 5 and disk.size == 4194304
    disk.seek(1_000_000)
    assert len(disk.read(4096)) == 4096


def test_member_is_recognised_and_described(env):
    out = env / "m.img"
    with gzip.open(FIXTURES / "md-raid5-1.bin.gz", "rb") as src, open(out, "wb") as dst:
        shutil.copyfileobj(src, dst)
    with open(out, "rb") as fh:
        assert is_md(fh)
        assert member_info(fh) == ("fedora:raid5", 5, 3)
    with open(out, "rb") as fh:
        desc = describe_member(fh)
    assert "MD RAID member" in desc and "fedora:raid5" in desc and "RAID5" in desc
    # a non-MD volume is not mistaken for one
    import io
    assert not is_md(io.BytesIO(b"\x00" * 100000))


def test_unknown_array_name_is_an_error(env):
    with pytest.raises(SystemExit, match="no MD array named"):
        cli.open_any(_members(env, "md-raid5-1", "md-raid5-2", "md-raid5-3") + "#nosuch")


def test_an_array_that_does_not_open_closes_its_members(env):
    """Two of a RAID0's three members: the two opened are closed again (on Windows an open file stays locked)."""
    from cdexp import mdraid

    opened = []

    def open_disk(source, cache_dir=None):
        opened.append(cli._open_unwrapped(source, cache_dir=cache_dir))
        return opened[-1]

    with pytest.raises(mdraid.MdError, match="Missing disks"):
        mdraid.open_array(_members(env, "md-raid0-1", "md-raid0-2"), lambda name: name, open_disk)
    assert len(opened) == 2 and all(disk.closed for disk in opened)


def test_a_raid1_member_lists_its_array_beside_it(env):
    """A disk that is a RAID1 member lists the array read from it alone as volume "0:md", the bytes md:DISK reads;
    before 2026-12-03 the listing only said how to open it. A RAID5 member, which needs its other members, does not."""
    from cdexp.disk import volumes

    spec = _members(env, "md-raid1-1")
    path = spec[len("md:"):]
    disk = cli.open_any(path)
    array = cli.open_any(spec)
    try:
        found = {v.label: v for v in volumes(disk)}
        assert "0:md" in found and "RAID1" in found["0:md"].description
        md = found["0:md"]
        assert md.size == array.size
        for offset in (0, 4096, array.size - 4096):
            md.fh.seek(offset)
            array.seek(offset)
            assert md.fh.read(4096) == array.read(4096)
    finally:
        disk.close()
        array.close()
    other = cli.open_any(_members(env, "md-raid5-1")[len("md:"):])
    try:
        assert not any(v.label.endswith(":md") for v in volumes(other))
    finally:
        other.close()


FS_ARRAYS = {"raid5": 3, "raid1": 2, "raid0": 2, "raid6": 4, "raid10": 4}


def _fs_spec(tmp_path, level: str, members=None) -> str:
    paths = []
    for n in members if members is not None else range(FS_ARRAYS[level]):
        out = tmp_path / f"fs-{level}-{n}.img"
        if not out.exists():
            with gzip.open(FIXTURES / f"fs-{level}-{n}.img.gz", "rb") as src, open(out, "wb") as dst:
                shutil.copyfileobj(src, dst)
        paths.append(str(out))
    return "md:" + "+".join(paths)


def _linux_read() -> dict:
    return {path[2:]: digest for digest, path in
            (line.split(" ", 1) for line in (FIXTURES / "md-fs-files.txt").read_text(encoding="utf-8").splitlines())}


@pytest.mark.parametrize("level", sorted(FS_ARRAYS))
def test_every_file_of_an_array_reads_as_linux_reads_it(env, capsys, level):
    """An ext4 file system on each array (made by Linux's md driver): every file cdexp exports has the SHA-256 Linux
    read. Found with these fixtures: a RAID5 read as half its size (dissect.volume took each member's size for the
    array's), every read crossing a chunk of a RAID5 gave back too much from the wrong places (a 700,000-byte file
    came out 3,649,120 bytes), and `info` and `cat` stopped on an array (no stats, allocated or prefetch)."""
    import hashlib

    spec = _fs_spec(env, level)
    cli.main(["info", spec])
    sizes = {"raid5": 14680064, "raid0": 14680064, "raid1": 13631488, "raid6": 14680064, "raid10": 14680064}
    assert f"size:     {sizes[level]} " in capsys.readouterr().out
    out = env / "out"
    cli.main(["cp", spec, "/", "-r", "-o", str(out)])
    got = {p.relative_to(out).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
           for p in out.rglob("*") if p.is_file() and "lost+found" not in p.parts and not p.name.endswith(".csv")}
    assert got == _linux_read()


def test_a_read_across_chunks_of_a_raid5_gives_what_was_asked(env):
    """dissect.volume's RAID4/5/6 (and RAID10) loops read all that was still wanted from each member: cdexp's read
    only to the chunk's end."""
    from dissect.volume.md.md import MD

    from cdexp import mdraid

    spec = _fs_spec(env, "raid5")
    handles = [open(p, "rb") for p in spec[3:].split("+")]
    try:
        vd = MD(handles).configurations[0].virtual_disks[0]
        vd.size = mdraid.array_size(vd)
        assert vd.size == 14680064
        stream = vd.open()
        for offset, length in ((0, 4096), (65_500, 200), (1 << 20, 3 << 20), (5_000_000, 700_000)):
            stream.seek(offset)
            assert len(stream.read(length)) == length
    finally:
        for handle in handles:
            handle.close()


@pytest.mark.parametrize("missing", [0, 1, 2])
def test_a_raid5_missing_a_member_is_rebuilt_from_parity(env, capsys, missing):
    """A seized or failed disk often leaves an array a member short. dissect.volume has no reconstruction (cdexp
    stopped on a KeyError, or listed folders as unreadable); cdexp rebuilds the missing member's chunks as the XOR of
    the others', parity included: with any one member missing, every file reads as Linux read it, and `info` says
    the data was rebuilt."""
    import hashlib

    spec = _fs_spec(env, "raid5", [n for n in range(3) if n != missing])
    cli.main(["info", spec])
    assert "2 of 3 members present; a missing member's data rebuilt from parity" in capsys.readouterr().out
    out = env / "out"
    cli.main(["cp", spec, "/", "-r", "-o", str(out)])
    got = {p.relative_to(out).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
           for p in out.rglob("*") if p.is_file() and "lost+found" not in p.parts and not p.name.endswith(".csv")}
    assert got == _linux_read()


def test_two_members_missing_are_said_not_guessed(env):
    """Parity rebuilds one member, not two: an array two members short is refused when opened, saying so."""
    with pytest.raises(SystemExit, match="Missing disks"):
        cli.open_any(_fs_spec(env, "raid5", [0]))


@pytest.mark.parametrize("missing", [0, 3])
def test_a_raid6_missing_a_member_is_rebuilt_from_p(env, capsys, missing):
    """A RAID6 one member short: the missing chunks rebuilt from P (Q left out), every file as Linux read it."""
    import hashlib

    spec = _fs_spec(env, "raid6", [n for n in range(4) if n != missing])
    out = env / "out"
    cli.main(["cp", spec, "/", "-r", "-o", str(out)])
    got = {p.relative_to(out).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
           for p in out.rglob("*") if p.is_file() and "lost+found" not in p.parts and not p.name.endswith(".csv")}
    assert got == _linux_read()


@pytest.mark.parametrize("missing", [(0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)])
def test_a_raid6_missing_two_members_is_rebuilt_from_p_and_q(env, capsys, missing):
    """The point of RAID6: any two members may be lost. Their data is rebuilt as Linux's lib/raid6/recov.c does
    (GF(2^8), generator 2, polynomial 0x11d): a data member and P from Q, two data members from P and Q. With every
    pair of the 4 missing in turn (each stripe rotates which is data, P or Q), every file reads as Linux read it."""
    import hashlib

    spec = _fs_spec(env, "raid6", [n for n in range(4) if n not in missing])
    cli.main(["info", spec])
    assert "2 of 4 members present; the missing members' data rebuilt from P and Q parity" in capsys.readouterr().out
    out = env / "out"
    cli.main(["cp", spec, "/", "-r", "-o", str(out)])
    got = {p.relative_to(out).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
           for p in out.rglob("*") if p.is_file() and "lost+found" not in p.parts and not p.name.endswith(".csv")}
    assert got == _linux_read()


def test_the_raid6_field_is_linuxs():
    """The tables are lib/raid6's: 2^8 = 0x1d (the polynomial 0x11d), and every element times its inverse is 1."""
    from cdexp import mdraid

    assert mdraid._GF_EXP[8] == 0x1D and mdraid._GF_EXP[255] == 1
    assert all(mdraid._gf_mul(a, mdraid._gf_inv(a)) == 1 for a in range(1, 256))


@pytest.mark.parametrize("missing", [None, 0, 2])
def test_a_ddf_array_reads_as_linux_reads_it(env, capsys, missing):
    """SNIA DDF, the on-disk format of hardware RAID controllers (made by mdadm --metadata=ddf under Linux,
    make-ddf.sh): `md:` takes its members too, assembled by dissect.volume's DDF reader. Every file of the RAID5's
    ext4 reads as Linux read it, also with a member missing (rebuilt from parity)."""
    import hashlib

    members = [n for n in range(3) if n != missing]
    paths = []
    for n in members:
        out = env / f"ddf-{n}.img"
        with gzip.open(FIXTURES / f"ddf-raid5-{n}.img.gz", "rb") as src, open(out, "wb") as dst:
            shutil.copyfileobj(src, dst)
        paths.append(str(out))
    spec = "md:" + "+".join(paths)
    cli.main(["info", spec])
    said = capsys.readouterr().out
    assert "SNIA DDF array 'vol5' (RAID5, " in said
    assert "size:     67108864 " in said         # the virtual disk record's size, not MD's member-based one
    assert ("2 of 3 members present; a missing member's data rebuilt from parity" in said) == (missing is not None)
    out = env / "out"
    cli.main(["cp", spec, "/", "-r", "-o", str(out)])
    got = {p.relative_to(out).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
           for p in out.rglob("*") if p.is_file() and "lost+found" not in p.parts and not p.name.endswith(".csv")}
    linux = {path[2:]: digest for digest, path in
             (line.split(" ", 1) for line in (FIXTURES / "ddf-fs-files.txt").read_text(encoding="utf-8").splitlines())}
    assert got == linux


def test_members_of_md_and_ddf_together_are_refused(env):
    spec = _fs_spec(env, "raid1").split("+")[0]
    ddf = env / "ddf-0.img"
    with gzip.open(FIXTURES / "ddf-raid5-0.img.gz", "rb") as src, open(ddf, "wb") as dst:
        shutil.copyfileobj(src, dst)
    with pytest.raises(SystemExit, match="mix MD RAID and DDF"):
        cli.open_any(f"{spec}+{ddf}")


def test_closing_an_array_closes_its_members(env):
    """The engineering review's D-522 (2026-12-15): MdDisk kept its members open with no close() of its own, unlike
    ldm.LdmDisk, so they stayed open (locked, on Windows) after the array was closed. Closing it closes them."""
    from cdexp import mdraid

    opened = []

    def open_disk(source, cache_dir=None):
        opened.append(cli._open_unwrapped(source, cache_dir=cache_dir))
        return opened[-1]

    disk = mdraid.open_array(_members(env, "md-raid1-1", "md-raid1-2"), lambda name: name, open_disk)
    assert len(opened) == 2 and not any(member.closed for member in opened)
    disk.close()
    assert all(member.closed for member in opened)


def test_a_raid10_member_missing_reads_its_near_copy_or_is_said(env):
    """D-522 too: _raid10_read indexed disk_map by the member and raised KeyError on a degraded array. The near copy on
    the next member is read; with no copy present, an MdError says which member is missing."""
    import types

    from cdexp import mdraid

    class Member:
        def __init__(self, fill):
            self.offset, self.fill = 0, fill
            self.fh = types.SimpleNamespace(seek=lambda at: None, read=lambda n: bytes([fill]) * n)

    array = types.SimpleNamespace(virtual_disk=types.SimpleNamespace(stripe_size=512), size=1024, near_copies=2, far_copies=1,
                                  far_offset=0, raid_disks=4, disk_map={1: (0, Member(1)), 3: (0, Member(3))})
    assert mdraid._raid10_read(array, 0, 512) == bytes([1]) * 512          # member 0 missing: its copy on member 1
    array.disk_map = {3: (0, Member(3))}
    with pytest.raises(mdraid.MdError, match="member 0 is missing"):
        mdraid._raid10_read(array, 0, 512)


def test_a_source_that_fails_is_never_read_as_no_member(tmp_path):
    """Each question asked of a member, with every read failing as a remote source does."""
    from test_volume_layers import _damaged, members

    from cdexp.blob import RemoteError

    path = members(tmp_path, "md-small-raid1-inside")[0]
    failing = _damaged([path], {0: (0, 1 << 40)}, RemoteError("the source answered 503"))
    for asked in (mdraid.is_md, mdraid.is_ddf, mdraid.member_info, mdraid.describe_member, mdraid.raid1_view,
                  lambda fh: mdraid.table_note(fh, [])):
        with pytest.raises(RemoteError):
            asked(failing(path))


def test_a_member_on_a_disk_partitioned_before_is_not_listed_by_the_old_partitions(env):
    """mdadm writes over a disk's first sectors; the backup GPT of an earlier partitioning stays at its end."""
    from test_gptcheck import _gpt

    from cdexp.disk import volumes

    with gzip.open(FIXTURES / "md-raid5-1.bin.gz", "rb") as src:
        member = bytearray(src.read())
    member += bytes(-len(member) % (1 << 20)) + bytes(1 << 20)
    member[-33 * 512:] = _gpt(sectors=len(member) // 512)[-33 * 512:]
    out = env / "member.img"
    out.write_bytes(member)
    opened = cli.open_any(str(out))
    try:
        (whole,) = volumes(opened)
        assert (whole.label, whole.size) == ("0", len(member))
        assert "this is a Linux MD RAID member" in whole.description
    finally:
        opened.close()


def test_a_failed_request_is_not_read_as_no_member():
    import io

    from cdexp.blob import RemoteError

    class Gone(io.BytesIO):
        def read(self, *_):
            raise RemoteError("the disk's source answered 503")

    with pytest.raises(RemoteError):
        is_md(Gone(bytes(1 << 20)))


def test_a_member_that_is_a_differencing_disk_is_no_window_of_its_parent():
    import io

    class Disk(io.BytesIO):
        parent = io.BytesIO(bytes(9000))        # as qcow.QcowDisk has one, with no offset in it
    assert mdraid.end_of(Disk(bytes(5000))) == 5000


def _on_lvm(folder, direct: bool = False) -> Path:
    """The disk make-md-on-lvm.sh made under Linux: two arrays, their members logical volumes. `direct`: after it, a
    second partition that is itself a member of a third array."""
    path = folder / "lvm.img"
    data = bytearray(gzip.open(FIXTURES / "md-on-lvm.img.gz").read())
    if direct:
        member = gzip.open(FIXTURES / "md-raid1-1.bin.gz").read()
        data[446 + 16:446 + 32] = struct.pack("<B3sB3sII", 0, bytes(3), 0xFD, bytes(3), len(data) // 512, len(member) // 512)
        data += member
    path.write_bytes(data)
    return path


NUMBERS = "".join(f"{n}\n" for n in range(1, 60001)).encode()       # what the script wrote into each array


def test_the_array_of_logical_volumes_is_listed_and_read(env, capsysbinary):
    """mdadm takes logical volumes as members. The RAID1's array was not listed (the volumes were only described as its
    members), and md: said that the disk has no member, of the RAID5 too."""
    from cdexp.disk import volumes

    path = _on_lvm(env)
    disk = cli.open_any(str(path))
    try:
        found = {v.label: v for v in volumes(disk)}
        assert [label for label in found if label.endswith(":md")] == ["lvm:vg0/a:md", "lvm:vg0/b:md"]
        assert found["lvm:vg0/a:md"].fs_type == "ext" and found["lvm:vg0/a:md"].offset is None
        for name, vol in found.items():             # the array's reads never move the volume's
            if name.endswith("/a"):
                vol.fh.seek(4096)
                found[f"{name}:md"].fh.seek(3 << 20)        # far from what listing it read, so not from a buffer
                assert found[f"{name}:md"].fh.read(1 << 20)
                assert vol.fh.tell() == 4096 and vol.fh.read(4) == b"\xfc\x4e\x2b\xa9"
    finally:
        disk.close()
    for source, volume, name in ((f"{path}", "lvm:vg0/b:md", "mirror"), (f"md:{path}#mirror", "0", "mirror"),
                                 (f"md:{path}#five", "0", "five")):
        for file, wanted in (("/hello.txt", f"hello from {name}\n".encode()), ("/numbers.txt", NUMBERS)):
            cli.main(["cat", source, file, "-v", volume])
            assert capsysbinary.readouterr().out == wanted
    with pytest.raises(SystemExit, match=r"2 arrays \(any:five, any:mirror\)"):
        cli.open_any(f"md:{path}")


def test_a_disks_own_member_comes_before_those_on_its_logical_volumes(env):
    """A logical volume can be a virtual machine's disk, whose array is not this computer's: md:DISK opens the array of
    the disk's own partition, as before, and one on its volumes by name."""
    path = _on_lvm(env, direct=True)
    for source, name in ((f"md:{path}", "raid1"), (f"md:{path}#five", "five"), (f"md:{path}#any:mirror", "mirror")):
        array = cli.open_any(source)
        try:
            assert array.name.rsplit(":", 1)[-1] == name
        finally:
            array.close()
    with pytest.raises(SystemExit, match="no MD array named 'other'"):
        cli.open_any(f"md:{path}#other")


def test_arrays_on_logical_volumes_are_counted_and_not_looked_for_inside_an_array(env, monkeypatch):
    """Forged metadata can name one member as many volumes, and arrays inside each other without end."""
    from cdexp import disk as disk_module

    disk = cli.open_any(str(_on_lvm(env)))
    try:
        monkeypatch.setattr(disk_module.ArraysOnLvm, "MAX_ARRAYS", 1)
        found = {v.label: v for v in disk_module.volumes(disk)}
        assert "lvm:vg0/a:md" in found and "lvm:vg0/b:md" not in found
        assert "its array is not listed: 1 arrays" in found["lvm:vg0/b"].description
        window = disk_module.SubFile(disk, 0, disk.size)
        window.cdexp_in_array = True
        assert not [v for v in disk_module.volumes(window) if v.label.endswith(":md")]
        # a physical volume with no partition table around it
        bare = disk_module.SubFile(disk, 1 << 20, disk.size - (1 << 20))
        monkeypatch.setattr(disk_module.ArraysOnLvm, "MAX_ARRAYS", 9)
        assert [v.label for v in disk_module.volumes(bare) if v.label.endswith(":md")] == ["lvm:vg0/a:md", "lvm:vg0/b:md"]
    finally:
        disk.close()


@pytest.mark.parametrize("limit", ["MAX_INSIDE", "MAX_LOOKED"])
def test_what_is_inside_arrays_on_logical_volumes_is_counted_too(env, monkeypatch, limit):
    """The commit security review's case (2026-12-28): one member named as many volumes brought all that is inside its
    array each time. The arrays are still listed, the first one's inside too, and what was not looked at is said."""
    from cdexp import disk as disk_module

    path = _on_lvm(env)
    data = bytearray(path.read_bytes())
    table = struct.pack("<B3sB3sII", 0, bytes(3), 0x83, bytes(3), 2048, 2048) + bytes(48) + b"\x55\xaa"
    for member in (2 << 20, 8 << 20):           # vg0/a and vg0/b; their arrays begin 1 MiB on, by the superblock
        start = member + mdraid.Member(io.BytesIO(data[member:member + (6 << 20)])).offset
        data[start + 446:start + 512] = table
        data[start + 1024:start + 2048] = bytes(1024)       # no ext4 at the array's start
    path.write_bytes(data)
    disk = cli.open_any(str(path))
    try:
        labels = [v.label for v in disk_module.volumes(disk)]
        assert "lvm:vg0/a:md:0" in labels and "lvm:vg0/b:md:0" in labels
        monkeypatch.setattr(disk_module.ArraysOnLvm, limit, 1)
        found = {v.label: v for v in disk_module.volumes(disk)}
        assert "lvm:vg0/a:md:0" in found and "lvm:vg0/b:md" in found and "lvm:vg0/b:md:0" not in found
        assert "what is inside it is not looked at: 1 " in found["lvm:vg0/b:md"].description
    finally:
        disk.close()
