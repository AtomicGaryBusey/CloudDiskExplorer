"""LVM2 as Linux itself reads it (cdexp/lvmread.py): the volume groups of tests/linuxvm/volcases.py (lvm-small-*), and
damaged ones made of them. See test_volume_layers.py, whose fixtures these are."""

import io
import re
import struct

import pytest
from test_volume_layers import LINUX, digest, env, linux, members, opened  # noqa: F401

from cdexp import cli
from cdexp.disk import volumes
from cdexp.lvmread import LvmError, Pv, SnapshotStream, _crc, groups_of, parse_text

PV = 1 << 20                # each fixture's physical volume is a partition from 1 MiB on
MDA = PV + 4096


def listed(path: str) -> dict:
    """{label: (size and SHA-256, or None when it cannot be read, description)} of a disk's logical volumes."""
    disk = cli.open_any(path)
    try:
        return {vol.label: (digest(vol.fh) if vol.size else None, vol.description) for vol in volumes(disk)
                if vol.label.startswith("lvm:")}
    finally:
        disk.close()


def every_volume(paths: list[str], case: str) -> list[str]:
    """Checks each volume Linux read, through vg: with the disks in either order; what vg: says of them."""
    said = []
    for n, volume in enumerate(LINUX[case]["volumes"]):
        for order in (paths, paths[::-1]):
            got, text = opened("vg:" + "+".join(order) + "#" + volume["name"])
            assert got == linux(case, n), volume["name"]
            said.append(text)
    return said


# ---------------------------------------------------------------- what Linux reads

def test_a_striped_volume_is_read_stripe_by_stripe(env):  # noqa: F811
    """Two segments of two 16 KiB stripes. The stripes were read one whole area after another: scrambled."""
    every_volume(members(env, "lvm-small-striped"), "lvm-small-striped")


def test_a_thin_volume_with_holes_and_its_snapshot(env):  # noqa: F811
    """A block never written ended the read, and what came before it in the same read was lost."""
    path, = members(env, "lvm-small-thin")
    every_volume([path], "lvm-small-thin")
    got = listed(path)
    for n, volume in enumerate(LINUX["lvm-small-thin"]["volumes"]):
        assert got["lvm:" + volume["name"]] == (linux("lvm-small-thin", n), "LVM logical volume")


def test_a_thin_volume_shows_its_external_origin_where_nothing_was_written(env):  # noqa: F811
    every_volume(members(env, "lvm-small-thin-external"), "lvm-small-thin-external")


def test_the_newest_metadata_counts(env):  # noqa: F811
    """One disk was away while the group changed. The first disk's metadata was taken, however old."""
    said = every_volume(members(env, "lvm-small-stale-pv"), "lvm-small-stale-pv")
    assert all("changes older than disk" in text for text in said)


def test_a_disk_with_no_metadata_of_its_own_is_found_by_its_id(env):  # noqa: F811
    paths = members(env, "lvm-small-mda-none")
    every_volume(paths, "lvm-small-mda-none")
    (label, (got, said)), = listed(paths[0]).items()
    assert got is None and "no metadata of its own" in said and "vg:DISK1+DISK2" in said


def test_a_volume_being_moved_is_read_from_its_old_place(env):  # noqa: F811
    """pvmove stopped by a pulled plug: the new place is not complete, and is not read when it is all there is."""
    paths = members(env, "lvm-small-pvmove")
    assert "being moved" in every_volume(paths, "lvm-small-pvmove")[0]
    assert listed(paths[1])["lvm:vg0/one"][0] is None


def test_a_volume_moved_in_part_is_read_from_both_places(env):  # noqa: F811
    """pvmove goes segment by segment and was stopped in the second: what was written to the first after that is in its
    new place alone. All of it was read from the old one."""
    case = "lvm-small-pvmove-segments"
    paths = members(env, case)
    said = every_volume(paths, case)[0]
    assert "already moved is read from its new place" in said and "read from its old place" in said
    got, text = listed(paths[0])["lvm:vg0/one"]
    assert got is None and "Physical volume not found: pv1" in text     # not the old place's bytes instead


@pytest.mark.parametrize("moved, why", [(b"9", "9 of 4 extents moved"), (b"-4", "without its extents_moved")])
def test_a_move_that_says_what_cannot_be_is_refused(env, moved, why):  # noqa: F811
    def forge(image):
        assert current(image).count(b"extents_moved = 4") == 1
        rewrite(image, current(image).replace(b"extents_moved = 4", b"extents_moved = " + moved), 512)

    paths = members(env, "lvm-small-pvmove-segments")
    for n in (0, 1):
        paths[n] = patched_disk(paths[n], forge)
    with pytest.raises(SystemExit, match=why):
        cli.open_any(f"vg:{'+'.join(paths)}#vg0/one")


@pytest.mark.parametrize("case", ["lvm-small-reshape-raid5", "lvm-small-reshape-raid10"])
def test_a_raid_volume_after_a_reshape(env, case):  # noqa: F811
    """lvconvert --stripesize. The images keep extents for the next reshape, which are no part of the volume; their data
    begins where the superblock says; and LVM's text then has one copy for a RAID10. The room was read as the volume's
    end, and all of it from the wrong place."""
    paths = members(env, case)
    assert all(text.endswith("(assembled across its physical volumes)") for text in every_volume(paths, case))
    if case.endswith("5"):
        got, said = opened(f"vg:{'+'.join(paths[1:])}#vg0/r")       # and rebuilt from the parity there
        assert got == linux(case) and "1 of its 3 images are not here" in said


def supers_of(path: str, change) -> None:
    """change(sector) for each dm-raid superblock on a disk of 256 KiB extents."""
    with open(path, "r+b") as f:
        for at in range(PV, 9 << 20, 1 << 18):
            f.seek(at)
            sector = bytearray(f.read(512))
            if sector[:4] == b"DmRd":
                change(sector)
                f.seek(at)
                f.write(sector)


@pytest.mark.parametrize("change, why", [
    (lambda sb: struct.pack_into("<I", sb, 56, 32), "in chunks of 16384 bytes over 3 images"),
    (lambda sb: struct.pack_into("<I", sb, 52, 3), "have RAID5 layout 3 .*metadata RAID5 layout 2"),
    (lambda sb: struct.pack_into("<I", sb, 48, 6), "have RAID6"),
    (lambda sb: struct.pack_into("<I", sb, 8, 4), "over 4 images"),
    (lambda sb: struct.pack_into("<I", sb, 60, 1), "stopped while being reshaped"),
    (lambda sb: sb.__setitem__(slice(0, 4), b"none"), "reshaped, and its superblocks.*are lost"),
])
def test_a_raid_volume_whose_superblocks_do_not_have_the_texts_raid_is_refused(env, change, why):  # noqa: F811
    paths = members(env, "lvm-small-reshape-raid5")
    for path in paths:
        supers_of(path, change)
    with pytest.raises(SystemExit, match=why):
        cli.open_any(f"vg:{'+'.join(paths)}#vg0/r")


@pytest.mark.parametrize("old, new, why", [
    (rb"reshape_count = \d+", b"reshape_count = 99", "99 in each image kept"),
    (b"device_count = 3", b"device_count = 3\ndata_offset = 1", "about to be reshaped"),
])
def test_a_reshape_the_text_does_not_say_rightly_is_refused(env, old, new, why):  # noqa: F811
    def forge(image):
        text, changed = re.subn(old, new, current(image), count=1)      # the RAID volume is the first in the text
        assert changed
        rewrite(image, text, 512)

    paths = [patched_disk(path, forge) for path in members(env, "lvm-small-reshape-raid5")]
    with pytest.raises(SystemExit, match=why):
        cli.open_any(f"vg:{'+'.join(paths)}#vg0/r")


def test_the_volume_behind_a_cache_says_so(env):  # noqa: F811
    """The disk's own part of a cached volume is listed too; what was written last can be in the cache alone."""
    got = listed(members(env, "lvm-small-cache")[0])
    assert "slow is this volume with its cache" in got["lvm:vg0/slow_corig"][1]
    assert "is this volume with its cache" not in got["lvm:vg0/slow"][1]


def test_a_thin_pool_with_an_attribute_in_its_type_still_names_its_parts(env):  # noqa: F811
    def change(image):
        assert current(image).count(b'type = "thin-pool"') == 1
        rewrite(image, current(image).replace(b'type = "thin-pool"', b'type = "thin-pool+ERROR_WHEN_FULL"'), 512)

    got = listed(patched(env, "lvm-small-thin", change))
    assert "thin-pool data backing" in got["lvm:vg0/pool_tdata"][1]
    assert "thin-pool metadata backing" in got["lvm:vg0/pool_tmeta"][1]


def test_a_volume_with_the_name_of_a_physical_volume(env):  # noqa: F811
    """LVM names the physical volumes of its text pv0, pv1, and a logical volume can be called pv1 too: a place on "pv1"
    is on the physical one. A stripe there read the volume pv1, and the volume pv1 was made of itself."""
    case = "lvm-small-names-of-pvs"
    paths = members(env, case)
    assert all(text.endswith("(assembled across its physical volumes)") for text in every_volume(paths, case))
    assert listed(paths[0])["lvm:vg0/pv1"] == (linux(case), "LVM logical volume")


def test_two_groups_of_one_name_are_told_apart(env):  # noqa: F811
    """They were mixed into one: the volume asked for could be the other group's."""
    a, = members(env, "lvm-small-thin")
    b, = members(env, "lvm-small-snapshot")
    ids = []
    for path in (a, b):
        with open(path, "rb") as f:
            f.seek(PV)
            ids.append(Pv(io.BytesIO(f.read())).group["id"])
    with pytest.raises(SystemExit, match="2 different volume groups named 'vg0'"):
        cli.open_any(f"vg:{a}+{b}#vg0/base")
    assert opened(f"vg:{a}+{b}#{ids[1]}/base")[0] == linux("lvm-small-snapshot")


# ---------------------------------------------------------------- the metadata areas

def patched(env, case: str, change) -> str:  # noqa: F811
    """The case's first disk, its image changed in place by change(bytearray)."""
    return patched_disk(members(env, case)[0], change)


def patched_disk(path: str, change) -> str:
    with open(path, "r+b") as f:
        image = bytearray(f.read())
        change(image)
        f.seek(0)
        f.write(image)
    return path


def rewrite(image: bytearray, text: bytes, at: int, area: int = MDA) -> None:
    """`text` put at `at` in the circular metadata area, and the area's header made to point to it."""
    whole, = struct.unpack_from("<Q", image, area + 32)
    first = text[:whole - at]
    image[area + at:area + at + len(first)] = first
    image[area + 512:area + 512 + len(text) - len(first)] = text[len(first):]
    struct.pack_into("<QQI", image, area + 40, at, len(text), _crc(text))
    struct.pack_into("<I", image, area, _crc(bytes(image[area + 4:area + 512])))


def current(image: bytearray) -> bytes:
    at, size = struct.unpack_from("<QQ", image, MDA + 40)
    return bytes(image[MDA + at:MDA + at + size])


def test_metadata_that_goes_round_the_end_of_its_area(env):  # noqa: F811
    """The area is a circular buffer: after enough changes a copy begins at its end and goes on after the header.
    (volcases.py's lvm-metadata-wrap has LVM do it, 512 changes on.)"""
    def wrap(image):
        whole, = struct.unpack_from("<Q", image, MDA + 32)
        rewrite(image, current(image), whole - 512)

    path = patched(env, "lvm-small-snapshot", wrap)
    assert listed(path)["lvm:vg0/base"][0] == linux("lvm-small-snapshot")


@pytest.mark.parametrize("change, why", [
    (lambda image: image.__setitem__(MDA + 200, 1), "header is damaged"),
    (lambda image: image.__setitem__(MDA + struct.unpack_from("<Q", image, MDA + 40)[0] + 9, 0), "its checksum"),
    (lambda image: rewrite(image, b"vg0 {\nid = \"x\"\n", 512), "ends in the middle"),
    (lambda image: rewrite(image, b"vg0 {\nid = }\n", 512), "damaged at byte"),
    (lambda image: rewrite(image, b"vg0 {\nid = \"x\"\nseqno = 1\n}\n", 512), "not complete"),
    (lambda image: rewrite(image, b"a {\n" * 9 + b"}\n" * 9, 512), "nested too deep"),
    (lambda image: rewrite(image, b"contents = \"x\"\n", 512), "names 0 volume groups"),
])
def test_damaged_metadata_is_said_and_the_disk_still_listed(env, change, why):  # noqa: F811
    """The disk was listed without a word of LVM."""
    path = patched(env, "lvm-small-snapshot", change)
    (label, (got, said)), = listed(path).items()
    assert got is None and why in said
    with pytest.raises(SystemExit, match=why):
        cli.open_any(f"vg:{path}")


def test_a_group_whose_volumes_go_in_circles_or_lie_about_themselves(env):  # noqa: F811
    """Each is refused with its reason, and the others in the group are read."""
    text = b"""vg0 { id = "g" seqno = 9 extent_size = 512
physical_volumes { pv0 { id = "%s" pe_start = 2048 pe_count = 40 } }
logical_volumes {
good { id = "1" status = ["VISIBLE"] s1 { start_extent = 0 extent_count = 2 type = "striped" stripes = ["pv0", 0] } }
round { s1 { start_extent = 0 extent_count = 1 type = "striped" stripes = ["round", 0] } }
gap { s1 { start_extent = 1 extent_count = 1 type = "striped" stripes = ["pv0", 0] } }
half { s1 { start_extent = 0 extent_count = 1 type = "striped" stripes = ["pv0"] } }
none { s1 { start_extent = 0 extent_count = 2 type = "striped" stripe_size = 0 stripes = ["pv0", 0, "pv0", 1] } }
place { s1 { type = "striped" } }
far { s1 { start_extent = 0 extent_count = 1 type = "striped" stripes = ["pv0", 99999999999999999] } }
many { s1 { start_extent = 0 extent_count = 2 type = "striped" stripe_size = 8 stripes = ["l0", 0, "l0", 0] } }
%s
odd { s1 { start_extent = 0 extent_count = 1 type = "vdo" } }
checked { s1 { start_extent = 0 extent_count = 2 type = "integrity" origin = "good" meta_dev = "half" } }
pool { s1 { start_extent = 0 extent_count = 1 type = "thin" thin_pool = "good" device_id = 1 } }
raid { s1 { start_extent = 0 extent_count = 1 type = "raid5" device_count = 3 raids = ["good", "good"] } }
} }"""

    many = b"".join(b'l%d { s1 { start_extent = 0 extent_count = 2 type = "striped" stripe_size = 8 stripes = '
                    b'["l%d", 0, "l%d", 0] } }' % (n, n + 1, n + 1) for n in range(20))    # 2 to the 20th

    def forge(image):
        rewrite(image, text % (bytes(image[PV + 512 + 32:PV + 512 + 64]), many), 512)

    got = listed(patched(env, "lvm-small-snapshot", forge))
    assert {label.removeprefix("lvm:vg0/"): said.split("readable (")[1].rstrip(")") for label, (data, said)
            in got.items() if data is None and not label.startswith("lvm:vg0/l")} == {
        "round": "the volumes are made of each other without end",
        "gap": "gap: its segments do not follow each other",
        "half": "a segment's list of places is damaged",
        "none": "a striped segment with a stripe_size of 0",
        "place": "place: a segment without its place",
        "odd": "segments of type 'vdo' are not read",
        "pool": "good is no thin pool",
        "many": "the volumes are made of each other without end",
        "far": "an extent far outside physical volume pv0",
        "raid": "RAID raid does not name its 3 images"}
    assert got["lvm:vg0/good"][0][0] == 2 * 512 * 512
    assert "integrity" not in got["lvm:vg0/good"][1]
    assert "its integrity checksums are not checked" in got["lvm:vg0/checked"][1]      # it was read with no word


def test_the_api_says_that_volumes_are_read_so():
    from cdexp.gui.server import FEATURES

    assert "volumes-as-linux" in FEATURES


def test_the_metadata_text():
    assert parse_text('# made by "x" {\na = 1\nb = [ "t#1", 2,\n "q\\"\\\\" ]\nc { d-1.x = "}" }\n\0junk{') == {
        "a": 1, "b": ["t#1", 2, 'q"\\'], "c": {"d-1.x": "}"}}
    for bad in ("a", "a = [", "a = [ [ 1 ] ]", "}", "{", "a = 1 = 2", 'a = "x', "a { b = 1", "= 1", "a [ 1 ]"):
        with pytest.raises(LvmError):
            parse_text(bad)


def test_no_byte_of_the_label_or_the_header_makes_it_stop(env):  # noqa: F811
    """Each damaged label is no physical volume, or one that says why; nothing else is raised."""
    with open(members(env, "lvm-small-snapshot")[0], "rb") as f:
        f.seek(PV)
        whole = f.read()
    for at in [*range(512, 700), *range(4096, 4096 + 80)]:
        image = bytearray(whole)
        image[at] ^= 0xFF
        try:
            groups_of([Pv(io.BytesIO(image))])
        except LvmError:
            pass
    for size in (0, 100, 600, 2048, 4200, 5000):
        with pytest.raises(LvmError):
            pv = Pv(io.BytesIO(whole[:size]))
            raise LvmError("; ".join(pv.problems)) if pv.problems else AssertionError


# ---------------------------------------------------------------- RAID

def test_a_group_with_a_raid_volume_is_listed_and_the_raid_read(env):  # noqa: F811
    """One RAID volume made the whole group vanish from the listing, the volumes beside it too."""
    paths = members(env, "lvm-small-raid5")
    every_volume(paths, "lvm-small-raid5")
    assert listed(paths[0])["lvm:vg0/plain"] == (linux("lvm-small-raid5"), "LVM logical volume")
    got, said = opened("vg:" + "+".join(paths[:2]) + "#vg0/r")      # a disk missing: rebuilt from parity
    assert got == linux("lvm-small-raid5", 1) and "1 of its 3 images are not here" in said


def test_a_raid_volume_is_read_from_its_current_images(env):  # noqa: F811
    paths = members(env, "lvm-small-raid1-stale")
    assert "image 0 is stale" in every_volume(paths, "lvm-small-raid1-stale")[0]
    assert "which may be older" in listed(paths[0])["lvm:vg0/r"][1]


# ---------------------------------------------------------------- classic snapshots

def test_a_snapshot_shows_the_volume_as_it_was(env):  # noqa: F811
    """The snapshot's store itself (it begins with "SnAp") was given as the volume."""
    path, = members(env, "lvm-small-snapshot")
    every_volume([path], "lvm-small-snapshot")
    got, said = listed(path)["lvm:vg0/full"]        # its store ran out: Linux gives no byte of it
    assert got is None and "marked the snapshot as invalid" in said


def test_a_snapshot_store_that_is_damaged_is_refused_and_a_full_one_ends():
    origin = io.BytesIO(bytes(256 * 4096))
    origin.size = 256 * 4096
    for head in (struct.pack("<4I", 0x70416E53, 1, 2, 8), struct.pack("<4I", 0x70416E53, 1, 1, 7), b"x" * 16,
                 struct.pack("<4I", 0x70416E53, 1, 1, 0), b"abc"):
        with pytest.raises(LvmError):
            SnapshotStream(origin, io.BytesIO(head.ljust(4096, b"\1")), 8)
    store = struct.pack("<4I", 0x70416E53, 1, 1, 8).ljust(4096, b"\0")
    store += struct.pack("<2Q", 3, 2).ljust(4096, b"\1")            # an area of pairs with no end, then the store's
    data = SnapshotStream(origin, io.BytesIO(store + b"n" * 4096), 8)
    assert data.read() == bytes(3 * 4096) + b"n" * 4096 + bytes(252 * 4096)
    assert SnapshotStream(origin, io.BytesIO(bytes(8192)), 8).read() == bytes(256 * 4096)   # never activated


# ---------------------------------------------------------------- caches

@pytest.mark.parametrize("case, words", [("lvm-small-cache", "what its cache"),
                                         ("lvm-small-writecache", "what its write cache")])
def test_a_cached_volume_is_read_through_its_cache(env, case, words):  # noqa: F811
    """dm-cache in writeback mode and dm-writecache hold blocks newer than the volume behind them."""
    path, = members(env, case)
    every_volume([path], case)
    assert words in listed(path)["lvm:vg0/slow"][1]


def test_damaged_cache_metadata_is_refused():
    from cdexp.lvmread import CacheStream, WriteCacheStream, _Blocks
    from test_volume_damage import summed

    size = 1 << 16
    head = bytearray(4096)
    struct.pack_into("<Q", head, 32, 0o6142003)
    struct.pack_into("<Q", head, 192, 1)
    struct.pack_into("<III", head, 232, 64, 8, 4)
    head = summed(head, _Blocks.CACHE)

    def node(own, flags, pairs, each=8):
        data = struct.pack("<IIQIIII", 0, flags, own, len(pairs), 8, each, 0)
        return summed(data + b"".join(struct.pack("<Q", k) for k, _ in pairs).ljust(64, b"\0")
                      + b"".join(struct.pack("<Q", v) for _, v in pairs), _Blocks.NODE)

    def blank(*blocks):
        fh = io.BytesIO(b"".join(blocks))
        fh.size = len(fh.getvalue())
        return fh

    origin, data = blank(b"o" * size), blank(b"c" * size * 2)
    array = summed(struct.pack("<IIIIQ", 0, 8, 3, 8, 2) + struct.pack("<3Q", 1 << 16 | 1, 0, 0 << 16 | 2), _Blocks.ARRAY)
    good = CacheStream(origin, blank(head, node(1, 2, [(0, 2)]), array), data, size, [])
    assert good.where == {1: 0} and good.read() == b"o" * 32768 + b"c" * 32768
    twice = summed(struct.pack("<IIIIQ", 0, 8, 2, 8, 2) + struct.pack("<2Q", 1, 1), _Blocks.ARRAY)
    for blocks in ((b"",), (bytes(4095) + b"\1",), (head,), (head, bytes(4096)), (head, node(1, 1, [(0, 1)])),
                   (head, node(1, 2, [(0, 9)])), (head, node(1, 2, [(0, 2)]), bytes(4096)),
                   (head, node(1, 2, [(0, 2)]), twice)):
        with pytest.raises(LvmError):
            CacheStream(origin, blank(*blocks), data, size, []).read()
    circle = _Blocks(blank(bytes(4096), node(1, 1, [(0, 1), (9, 1)])))
    with pytest.raises(LvmError, match="too deep"):
        circle.lookup(1, 5)
    lost: list = []
    assert list(circle.items(1, lost)) == [] and "in circles" in lost[0]
    for bad in (b"", b"\0\0\0\0\1".ljust(64, b"\0"), struct.pack("<IIIIQQ", 0x23489321, 1, 4096, 0, 1 << 40, 1).ljust(4096, b"\0"),
                struct.pack("<IIIIQQ", 0x23489321, 1, 0, 0, 1, 1).ljust(4096, b"\0")):
        with pytest.raises(LvmError):
            WriteCacheStream(origin, blank(bad), size)


def test_a_truncated_image_is_refused_where_it_ends_and_listed_all_the_same(env):  # noqa: F811
    """The volume was given shorter than it is, or, on several disks, with later data moved up."""
    path, = members(env, "lvm-small-snapshot")
    with open(path, "r+b") as f:
        f.truncate(5 << 19)
    disk = cli.open_any(path)
    base = next(v for v in volumes(disk) if v.label == "lvm:vg0/base")
    base.fh.seek(0)
    assert base.size == linux("lvm-small-snapshot")[0] and len(base.fh.read(4096)) == 4096
    with pytest.raises(OSError, match="physical volume pv0 is cut short"):
        digest(base.fh)
    disk.close()
    assert "pv0 is cut short" in cli.open_any(f"vg:{path}#vg0/base").describe()

    path, = members(env, "lvm-small-thin")
    with open(path, "r+b") as f:
        f.truncate(5 << 19)
    assert "is cut short" in " ".join(v.description for v in volumes(cli.open_any(path)))
