"""LVM, md RAID and LUKS as Linux itself reads them: small member images Linux's own tools made in a throwaway VM
(tests/linuxvm/volumes.py; its cases are in volcases.py by the names used here) with the size and SHA-256 Linux read
from each assembled device (fixtures/volumes/linux.json). Every sector of the pattern names itself and who wrote it."""

import hashlib
import io
import itertools
import json
import lzma
import re
import struct
from pathlib import Path

import pytest

from cdexp import cli
from cdexp.disk import volumes

FIXTURES = Path(__file__).parent / "fixtures" / "volumes"
LINUX = json.loads((FIXTURES / "linux.json").read_text(encoding="utf-8"))


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def members(folder: Path, case: str) -> list[str]:
    """The case's disks, unpacked."""
    paths = []
    with lzma.open(FIXTURES / f"{case}.xz") as f:
        for n, size in enumerate(LINUX[case]["disks"]):
            path = folder / f"{case}-{n}.img"
            path.write_bytes(f.read(size))
            paths.append(str(path))
    return paths


def linux(case: str, n: int = 0) -> tuple[int, str]:
    volume = LINUX[case]["volumes"][n]
    return volume["size"], volume["sha256"]


def write_superblock(path, at: int, value: bytes, start: int = 4096, major: int = 1) -> None:
    """Changes a member's superblock as md would have written it: with its checksum made again."""
    from cdexp.mdraid import _sum

    with open(path, "r+b") as f:
        f.seek(start)
        raw = bytearray(f.read(4096))
        raw[at:at + len(value)] = value
        if major:
            raw = raw[:256 + 2 * struct.unpack_from("<I", raw, 220)[0]]
        struct.pack_into("<I", raw, 216 if major else 152, _sum(bytes(raw), major))
        f.seek(start)
        f.write(raw)


def digest(stream) -> tuple[int, str]:
    """(size, SHA-256) read in pieces that cross chunks, extents and thin blocks at odd places."""
    stream.seek(0)
    sha, size = hashlib.sha256(), 0
    while data := stream.read(700_001):
        sha.update(data)
        size += len(data)
    return size, sha.hexdigest()


def opened(source: str) -> tuple[tuple[int, str], str]:
    disk = cli.open_any(source)
    try:
        assert disk.size == digest(disk)[0]
        return digest(disk), disk.describe()
    finally:
        disk.close()


# ---------------------------------------------------------------- md

@pytest.mark.parametrize("case, said", [
    ("md-stale-raid5-1.2", "disk 2 (member 1) is stale"),
    ("md-stale-raid1-first-1.2", "disk 1 (member 0) is stale"),
    ("md-recovering-raid1", "disk 3 (member 0) was still being rebuilt"),
    ("md-journal", "disk 4 is the write journal"),
])
def test_an_array_is_read_from_its_current_members_only(env, case, said):
    """A member that failed or was unplugged, one still being rebuilt, and a write journal: dissect.volume read them
    all as members, so the array gave old, foreign or zero bytes with no word."""
    paths = members(env, case)
    for order in (paths, paths[::-1]):
        got, described = opened("md:" + "+".join(order))
        assert got == linux(case)
    assert said in opened("md:" + "+".join(paths))[1]


def test_a_member_given_twice_is_refused(env):
    paths = members(env, "md-journal")
    with pytest.raises(SystemExit, match="two of the disks are member 0"):
        cli.open_any("md:" + "+".join([paths[0], paths[0], paths[1]]))


@pytest.mark.parametrize("case", ["md-raid5-0.90", "md-raid10-n3-4"])
def test_an_array_has_the_size_linux_gives_it(env, case):
    """Metadata 0.90 counts a member's size in KiB, not sectors (the array was read as half its size); a RAID10 whose
    members do not divide evenly ends at a whole chunk."""
    assert opened("md:" + "+".join(members(env, case)))[0] == linux(case)


def test_a_raid1_ends_where_linux_ends_it(env):
    """Mirrors on disks of different sizes: the larger one's data area goes on past the array's end."""
    paths = members(env, "md-raid1-1.0-unequal")
    assert opened("md:" + paths[0])[0] == linux("md-raid1-1.0-unequal")
    disk = cli.open_any(paths[0])
    try:
        array, = (v for v in volumes(disk) if v.label == "0:md")
        assert digest(array.fh) == (array.size, linux("md-raid1-1.0-unequal")[1])
    finally:
        disk.close()


def test_a_superblock_with_an_impossible_chunk_is_refused(env):
    paths = members(env, "md-raid10-n3-4")
    for path in paths:
        write_superblock(path, 88, bytes(4))    # mdp_superblock_1.chunksize, in sectors
    with pytest.raises(SystemExit, match="a chunk of 0 bytes"):
        cli.open_any("md:" + "+".join(paths))


def test_a_member_whose_size_is_no_multiple_of_4_kib_is_found(env):
    """Metadata 1.0 lies near the end, at a multiple of 4 KiB: the second disk's was looked for in the wrong sector,
    so its listing showed a blank disk and the array could not be opened from it."""
    path = members(env, "md-raid1-1.0-unequal")[1]
    assert opened("md:" + path)[0] == linux("md-raid1-1.0-unequal")


def test_a_superblock_that_counts_too_many_members_is_no_superblock():
    from cdexp.mdraid import find_super_block, is_md

    head = bytearray(1 << 20)
    head[4096:4104] = struct.pack("<2I", 0xA92B4EFC, 1)
    head[4096 + 144] = 8                        # super_offset
    assert find_super_block(io.BytesIO(head)) == (8, 1, 0)
    head[4096 + 220:4096 + 224] = struct.pack("<I", 1921)
    assert not is_md(io.BytesIO(head))
    assert not is_md(io.BytesIO(head[:4100])) and not is_md(io.BytesIO(b""))


@pytest.mark.parametrize("layout", ["la", "ddf-N-continue", "right-asymmetric-6", "left-symmetric-6"])
def test_a_raid6_of_any_layout_is_rebuilt_as_linux_rebuilds_it(env, layout):
    """Each member and each pair of members missing in turn. The rebuild from Q counted the data members in the order
    they are read in, which is Linux's order in the symmetric layouts only: the others gave wrong bytes."""
    case = f"md-small-raid6-{layout}"
    paths = members(env, case)
    for k in (0, 1, 2):
        for gone in itertools.combinations(range(5), k):
            assert opened("md:" + "+".join(p for n, p in enumerate(paths) if n not in gone))[0] == linux(case), gone


@pytest.mark.parametrize("layout, copies", [("n2", 2), ("f2", 2), ("o2", 2), ("f3", 3)])
def test_a_raid10_reads_any_copy_that_is_left(env, layout, copies):
    """5 members, near, far and offset copies: with all but one copy's worth of members missing, every byte is there."""
    case = f"md-small-raid10-{layout}"
    paths = members(env, case)
    for k in range(copies):
        for gone in itertools.combinations(range(5), k):
            assert opened("md:" + "+".join(p for n, p in enumerate(paths) if n not in gone))[0] == linux(case), gone


@pytest.mark.parametrize("layout", ["original", "alternate"])
def test_a_raid0_of_unequal_disks_reads_in_either_layout(env, layout):
    """Members of 3.1, 3.4, 3.4 and 4.2 MiB: three zones. Kernels before 3.14 and after place the chunks past the
    first zone differently, and the superblock says which."""
    case = f"md-small-raid0-{layout}"
    paths = members(env, case)
    got, said = opened("md:" + "+".join(paths))
    assert got == linux(case) and "layout" not in said
    for path in paths:                          # a superblock from before the layout was recorded
        write_superblock(path, 76, bytes(4))
    assert "does not say which" in opened("md:" + "+".join(paths))[1]


def test_a_linear_array_joins_the_members_whole_chunks():
    """Linux 6.8 has no linear arrays any more, so this is md's old linear.c as read, not compared: each member's
    size rounded down to a whole chunk."""
    from cdexp.mdraid import Member, _sum, assemble, open_stream

    disks = []
    for n in range(2):
        image = bytearray(1 << 20)
        struct.pack_into("<3I", image, 4096, 0xA92B4EFC, 1, 0)
        image[4096 + 16:4096 + 32] = b"u" * 16
        struct.pack_into("<iIQII", image, 4096 + 72, -1, 0, 0, 128, 2)          # linear, 64 KiB, 2 members
        struct.pack_into("<QQQ", image, 4096 + 128, 64, 300, 8)                 # 300 sectors: 2 chunks and a rest
        struct.pack_into("<I", image, 4096 + 160, n)
        struct.pack_into("<Q", image, 4096 + 200, 5)
        struct.pack_into("<I", image, 4096 + 220, 2)
        struct.pack_into("<2H", image, 4096 + 256, 0, 1)
        image[64 * 512:64 * 512 + 300 * 512] = bytes([65 + n]) * (256 * 512) + b"!" * (44 * 512)
        struct.pack_into("<I", image, 4096 + 216, _sum(bytes(image[4096:4096 + 260]), 1))
        disks.append(Member(io.BytesIO(image)))
    vd, said = assemble(disks)
    assert open_stream(vd).read() == b"A" * (256 * 512) + b"B" * (256 * 512) and not said


@pytest.mark.parametrize("meta", ["0.90", "1.2"])
def test_two_arrays_on_the_same_disks_are_both_opened(env, meta):
    """A RAID1 for /boot and one for the rest, as installers make them: only the first was reachable, and an answer
    without a choice was that one's."""
    case = f"md-small-two-arrays-{meta}"
    paths = members(env, case)
    with pytest.raises(SystemExit, match="the members hold 2 arrays"):
        cli.open_any("md:" + "+".join(paths))
    for n, volume in enumerate(LINUX[case]["volumes"]):
        name = volume["uuid"] if meta == "0.90" else volume["name"]
        assert opened("md:" + "+".join(paths) + "#" + name)[0] == linux(case, n)


def test_whole_disk_members_with_the_arrays_partition_table_open(env):
    """Metadata 1.0 at the end: the first member begins with the array's own partition table, whose partitions are
    no members."""
    case = "md-small-raid5-whole-1.0"
    assert opened("md:" + "+".join(members(env, case)))[0] == linux(case)


@pytest.mark.parametrize("case", ["md-reshape-small-raid5-grow", "md-reshape-small-raid10-chunk"])
def test_an_array_stopped_while_being_reshaped_reads_both_layouts(env, case):
    """mdadm --grow (a fourth member; another chunk size, with the data's start moved), stopped on the way."""
    got, said = opened("md:" + "+".join(members(env, case)))
    assert got == linux(case)
    place, size = map(int, re.search(r"reshaped, (\d+) bytes of (\d+)", said).groups())
    assert 0 < place < size == got[0]


def test_an_array_being_reshaped_in_place_is_refused(env):
    """The superblock's position stays behind the data that was moved (Linux 6.8: it said 0 with 40 % moved)."""
    paths = members(env, "md-reshape-small-raid10-chunk")
    for path in paths:
        with open(path, "r+b") as f:
            f.seek(4096 + 8)                    # feature_map: the reshape, without a new place for the data
            f.write(struct.pack("<I", 4))
    with pytest.raises(SystemExit, match="reshaped in place"):
        cli.open_any("md:" + "+".join(paths))


def test_a_dirty_array_short_of_a_member_says_so(env):
    paths = members(env, "md-small-raid6-la")[1:]
    assert "not shut down cleanly" not in opened("md:" + "+".join(paths))[1]
    for path in paths:
        with open(path, "r+b") as f:
            f.seek(4096 + 208)                  # resync_offset
            f.write(bytes(8))
    assert "not shut down cleanly" in opened("md:" + "+".join(paths))[1]


@pytest.mark.parametrize("disks, matches", [(0, "of 0 members"), (2, "of 2 members")])
def test_a_raid6_of_too_few_members_is_refused(env, disks, matches):
    paths = members(env, "md-small-raid6-la")
    for path in paths:
        with open(path, "r+b") as f:
            f.seek(4096 + 92)                   # raid_disks
            f.write(struct.pack("<I", disks))
    with pytest.raises(SystemExit, match=matches):
        cli.open_any("md:" + "+".join(paths))


def test_what_is_inside_a_mirror_is_listed(env):
    """A mirror of whole disks holds the partition table (installers do this); its member listed the array as one
    volume, and neither the partitions nor the LVM volumes in it."""
    for n, path in enumerate(members(env, "md-small-raid1-inside")):
        disk = cli.open_any(path)
        try:
            found = {v.label: v for v in volumes(disk)}
            assert list(found) == ["0", "0:md", "0:md:0", "0:md:1", "0:md:lvm:vg0/one"]
            for k, label in enumerate(("0:md", "0:md:0", "0:md:lvm:vg0/one")):
                assert digest(found[label].fh) == linux("md-small-raid1-inside", k)
                assert found[label].size == linux("md-small-raid1-inside", k)[0]
                assert "superblock was last written 2026-12-" in found["0:md"].description
            assert "inside the array 0:md" in found["0:md:lvm:vg0/one"].description
        finally:
            disk.close()
        assert opened(f"vg:{path}#vg0/one")[0] == linux("md-small-raid1-inside", 2)


def test_a_physical_volume_on_the_mirror_itself_and_an_array_in_an_array(env):
    """Without a partition table; then the array's data made to begin with a superblock of its own, which would be
    listed inside itself without end."""
    path, _ = members(env, "md-small-raid1-inside")
    with open(path, "r+b") as f:
        data = f.read()
        start = 512 * struct.unpack_from("<Q", data, 4096 + 128)[0]     # mdp_superblock_1.data_offset
        f.seek(start)
        f.write(data[start + (2 << 20):start + (4 << 20)] + bytes(1 << 20))
    labels = [v.label for v in volumes(cli.open_any(path))]
    assert labels == ["0", "0:md", "0:md:lvm:vg0/one"]
    with open(path, "r+b") as f:
        f.seek(start)
        f.write(data[:64 << 10] + bytes(4 << 20))
    assert [v.label for v in volumes(cli.open_any(path))] == ["0", "0:md"]


def test_a_member_on_a_disk_partitioned_before_is_not_read_by_the_old_partitions(env):
    """mdadm writes over a disk's first sectors, and the backup GPT of an earlier partitioning stays at its end."""
    from test_gptcheck import _gpt

    path = members(env, "md-small-raid6-la")[0]
    with open(path, "r+b") as f:
        f.seek(-33 * 512, io.SEEK_END)
        f.write(_gpt(sectors=(4 << 20) // 512)[-33 * 512:])
    (whole,) = volumes(cli.open_any(path))
    assert (whole.label, whole.size) == ("0", 4 << 20)
    assert "a GPT lists 3 partitions, and this is a Linux MD RAID member: most likely an earlier" in whole.description


def test_a_failed_request_is_not_read_as_no_member():
    from cdexp.blob import RemoteError
    from cdexp.mdraid import is_md

    class Gone(io.BytesIO):
        def read(self, *_):
            raise RemoteError("the disk's source answered 503")

    with pytest.raises(RemoteError):
        is_md(Gone(bytes(1 << 20)))


def test_a_mirror_member_alone_says_it_may_be_the_older_one(env):
    """A disk that dropped out of a mirror calls itself current: alone, nothing on it tells."""
    old, new = members(env, "md-stale-raid1-first-1.2")
    for path in (old, new):
        assert re.search(r"last written 2026-12-\d\dT.*went on without it", opened("md:" + path)[1])
    assert "went on without it" not in opened(f"md:{old}+{new}")[1]


def test_a_member_whose_array_cannot_be_read_says_why(env):
    path = members(env, "md-recovering-raid1")[2]
    volume, = volumes(cli.open_any(path))
    assert "its array not read" in volume.description and "still being rebuilt" in volume.description


def test_a_layout_linux_does_not_have_is_refused(env):
    paths = members(env, "md-small-raid6-la")
    for path in paths:
        with open(path, "r+b") as f:
            f.seek(4096 + 76)                   # layout
            f.write(struct.pack("<I", 7))
    with pytest.raises(SystemExit, match="RAID6 the layout 7"):
        cli.open_any("md:" + "+".join(paths))


def test_data_placed_outside_any_disk_is_refused(env):
    path = members(env, "md-stale-raid1-first-1.2")[1]
    with open(path, "r+b") as f:
        f.seek(4096 + 128)                      # data_offset
        f.write(struct.pack("<Q", 1 << 60))
    with pytest.raises(SystemExit, match="outside any disk"):
        cli.open_any("md:" + path)
    assert "its array not read" in volumes(cli.open_any(path))[0].description


def test_a_truncated_member_image_gives_no_byte_at_a_wrong_place(env):
    """A RAID0 whose fourth image is half there gave what followed each missing chunk in its place, with no word. An
    array that can do without the member is read without it, as Linux does."""
    paths = members(env, "md-small-raid0-original")
    whole = Path(opened_bytes(env, paths)).read_bytes()
    size = Path(paths[3]).stat().st_size // 2
    with open(paths[3], "r+b") as f:
        f.truncate(size)
    disk = cli.open_any("md:" + "+".join(paths))
    assert "disk 4 (member 3) is cut short" in disk.describe()
    read = failed = 0
    for at in range(0, disk.size, 4096):
        disk.seek(at)
        try:
            data = disk.read(4096)
        except OSError as exc:
            assert "is cut short: it ends at" in str(exc)
            failed += 1
        else:
            assert data == whole[at:at + 4096]
            read += 1
    disk.close()
    assert read > failed > 100

    paths = members(env, "md-small-raid6-la")
    for path in paths[1:3]:
        with open(path, "r+b") as f:
            f.truncate(1_200_000)
    data, said = opened("md:" + "+".join(paths))
    assert data == linux("md-small-raid6-la") and said.count("is cut short") == 2


def opened_bytes(env, paths) -> str:
    """The array of whole members, copied out."""
    disk = cli.open_any("md:" + "+".join(paths))
    out = env / "array.img"
    disk.seek(0)
    out.write_bytes(disk.read(disk.size))
    disk.close()
    return str(out)


def test_a_truncated_mirror_member_is_listed_and_its_array_too(env):
    """As any truncated image: what lies before the cut is read, and the listing goes on and says it."""
    path, _ = members(env, "md-small-raid1-inside")
    for size, inside in ((4 << 20, ["0:md", "0:md:0", "0:md:1", "0:md:lvm:vg0/one"]), (1 << 20, ["0:md"])):
        with open(path, "r+b") as f:
            f.truncate(size)
        found = {v.label: v for v in volumes(cli.open_any(path))}
        assert list(found) == ["0", *inside] and "is cut short" in found["0:md"].description
        assert "0:md:0" not in found or digest(found["0:md:0"].fh) == linux("md-small-raid1-inside", 1)
        assert inside == ["0:md"] or "pv0 is cut short" in found["0:md:lvm:vg0/one"].description
        assert [v.label for v in volumes(cli.open_any("md:" + path))][0] == "0"


# ---------------------------------------------------------------- damaged places, and a source that does not answer

def _damaged(paths, bad: dict, error=None):
    """A stand-in for cli's opener: the disks in memory, `bad` {disk number: (first byte, end)} an error to read."""
    from test_damaged_area import Damaged

    return lambda name, cache_dir=None: Damaged(Path(name).read_bytes(), *bad.get(paths.index(name), (0, 0)), error)


def _open_damaged(module, spec, paths, bad, error=None):
    return module(spec, lambda name: name, _damaged(paths, bad, error))


def test_a_member_whose_superblock_cannot_be_read_is_named_and_left_out(env):
    from cdexp.blob import RemoteError
    from cdexp.mdraid import MdError, open_array

    paths = members(env, "md-small-raid6-la")
    spec = "md:" + "+".join(paths)
    data = Path(paths[1]).read_bytes()
    at = next(n for n in range(0, len(data), 4096) if data[n:n + 4] == struct.pack("<I", 0xA92B4EFC))
    for bad in ((at, at + 512), (at + 256, at + 512)):      # what names it a member; the rest of the superblock
        for others in (paths, [paths[1], *paths[:1], *paths[2:]]):
            disk = _open_damaged(open_array, "md:" + "+".join(others), others, {others.index(paths[1]): bad})
            assert digest(disk) == linux("md-small-raid6-la")
            assert f"512 bytes at byte {at} (a damaged cluster) could not be read; no member" in \
                disk.describe() or f"the superblock of disk {others.index(paths[1]) + 1} could not be read whole" in disk.describe()
        with pytest.raises(RemoteError):
            _open_damaged(open_array, spec, paths, {1: bad}, RemoteError("the disk's source answered 503"))
    with pytest.raises(MdError, match="no MD RAID or DDF member found; disk 1: 512 bytes at byte"):
        _open_damaged(open_array, "md:" + paths[1], paths[1:2], {0: (at, at + 512)})


def test_a_damaged_place_in_a_physical_volume_costs_what_lies_in_it(env):
    """Each sector of the label, the metadata area and the metadata's text in turn."""
    from cdexp.blob import RemoteError
    from cdexp.lvmvg import LvmError, open_vg

    [path] = members(env, "lvm-small-snapshot")
    data = Path(path).read_bytes()
    pv = data.index(b"LABELONE") // 4096 * 4096
    text = data.rindex(b"vg0 {\n") // 512 * 512            # the older ones come before it
    want = {v["name"]: (v["size"], v["sha256"]) for v in LINUX["lvm-small-snapshot"]["volumes"]}
    read = set()
    for at in (pv, pv + 512, pv + 1024, pv + 4096, text):
        bad = {0: (at, at + 512)}
        place = f"512 bytes at byte {at} (a damaged cluster)"
        listed = volumes(_damaged([path], bad)(path))
        for name in want:
            row = next((v for v in listed if v.label == f"lvm:{name}"), None)
            if row is not None:
                assert digest(row.fh) == want[name]
                read.add(at)
            else:
                assert place in " ".join(v.description for v in listed)
            try:
                disk = _open_damaged(open_vg, f"vg:{path}#{name}", [path], bad)
            except LvmError as exc:
                assert row is None and place.partition(" (")[0].rpartition(" ")[2] in str(exc)
            else:
                assert row is not None and digest(disk) == want[name] and place in disk.describe()
        with pytest.raises(RemoteError):
            _open_damaged(open_vg, f"vg:{path}#vg0/base", [path], bad, RemoteError("the disk's source answered 503"))
    assert read == {pv, pv + 1024}          # the label is in the second sector; only it and the metadata are needed


def test_a_snapshot_whose_store_cannot_be_read_does_not_hide_the_volumes_after_it(env):
    [path] = members(env, "lvm-small-snapshot")
    data = Path(path).read_bytes()
    at = data.index(b"SnAp")
    rows = {v.label: v for v in volumes(_damaged([path], {0: (at, at + 512)})(path))}
    assert digest(rows["lvm:vg0/base"].fh) == linux("lvm-small-snapshot")
    assert rows["lvm:vg0/snap"].size == 0 and "could not be read: a damaged cluster" in rows["lvm:vg0/snap"].description


def test_a_raid_image_whose_superblock_cannot_be_read_is_left_out_and_named(env):
    from cdexp.lvmvg import open_vg

    paths = members(env, "lvm-small-raid5")
    name = LINUX["lvm-small-raid5"]["volumes"][1]["name"]
    at = Path(paths[1]).read_bytes().index(b"DmRd")
    disk = _open_damaged(open_vg, f"vg:{'+'.join(paths)}#{name}", paths, {1: (at, at + 512)})
    assert digest(disk) == linux("lvm-small-raid5", 1) and "the superblock of image" in disk.describe()


# ---------------------------------------------------------------- a physical volume with no partition table

def test_a_physical_volume_on_a_whole_disk_lists_its_volumes(env):
    """`info` showed "whole disk" and nothing of the group."""
    from cdexp.blob import RemoteError

    case = "lvm-small-snapshot"
    [path] = members(env, case)
    data = Path(path).read_bytes()
    pv = data.index(b"LABELONE") // 4096 * 4096
    Path(path).write_bytes(data[pv:])
    disk = cli.open_any(path)
    listed = {v.label: v for v in volumes(disk)}
    assert list(listed)[0] == "0" and listed["0"].description == "whole disk"
    for volume in LINUX[case]["volumes"]:
        found = listed[f"lvm:{volume['name']}"]
        assert digest(found.fh) == (volume["size"], volume["sha256"])
    base = listed["lvm:vg0/base"]
    disk.seek(base.offset)                  # its place on the disk, for reads planned ahead
    assert hashlib.sha256(disk.read(base.size)).hexdigest() == LINUX[case]["volumes"][0]["sha256"]
    disk.close()
    text = data[pv:].rindex(b"vg0 {\n") // 512 * 512
    [whole] = volumes(_damaged([path], {0: (text, text + 512)})(path))[:1]
    assert f"512 bytes at byte {text} (a damaged cluster)" in whole.description
    with pytest.raises(RemoteError):
        volumes(_damaged([path], {0: (text, text + 512)}, RemoteError("the disk's source answered 503"))(path))


# ---------------------------------------------------------------- partitions on a disk that is an array's member

def test_partitions_of_a_disk_that_is_a_member_are_said_to_be_the_arrays(env):
    """Metadata 1.0 is at the member's end, so the array's partition table looks like the disk's own."""
    import struct

    path = members(env, "md-small-raid5-whole-1.0")[0]
    listed = volumes(cli.open_any(path))
    assert "the disk as a whole is a Linux MD RAID member, set" in listed[0].description
    assert "is not their data, which is spread over the members: open the array with md:" in listed[0].description
    assert not any("Linux MD RAID member" in v.description for v in listed[1:])
    data = bytearray(Path(path).read_bytes())
    at = (len(data) // 512 - 16) // 8 * 8 * 512
    struct.pack_into("<I", data, at + 72, 1)        # the level: a mirror's halves hold the partitions whole
    Path(path).write_bytes(data)
    assert "as this disk last held them" in volumes(cli.open_any(path))[0].description
    data[at:at + 4] = bytes(4)
    Path(path).write_bytes(data)
    assert "RAID" not in volumes(cli.open_any(path))[0].description


def test_the_superblock_of_a_last_partition_is_not_taken_for_the_disks(env):
    """Metadata 0.90 does not say where it belongs, and a partition that ends with the disk ends with it too."""
    import struct

    from cdexp import mdraid

    size = 4 << 20
    disk = bytearray(size)
    struct.pack_into("<B3sB3sII", disk, 446, 0, b"\0\2\0", 0xFD, b"\xff" * 3, 128, size // 512 - 128)
    disk[510:512] = b"\x55\xaa"
    struct.pack_into("<4I", disk, size - 65536, 0xA92B4EFC, 0, 90, 0)
    path = env / "last.img"
    path.write_bytes(disk)
    listed = volumes(cli.open_any(str(path)))
    assert "the disk as a whole" not in listed[0].description and mdraid.is_md(listed[0].fh)


def test_a_source_that_fails_at_a_pools_metadata_is_not_said_to_be_damage(env):
    from cdexp import lvmvg
    from cdexp.blob import RemoteError

    paths = members(env, "lvm-small-thin")
    [tmeta] = [v for v in volumes(cli.open_any(paths[0]), detect=False) if v.label == "lvm:vg0/pool_tmeta"]
    bad = {0: (tmeta.offset, tmeta.offset + tmeta.size)}
    spec = f"vg:{paths[0]}#vg0/t"
    with pytest.raises(lvmvg.LvmError, match="could not be read"):
        _open_damaged(lvmvg.open_vg, spec, paths, bad)
    with pytest.raises(RemoteError):
        _open_damaged(lvmvg.open_vg, spec, paths, bad, RemoteError("the source answered 503"))
