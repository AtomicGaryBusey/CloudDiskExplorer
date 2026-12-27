"""Windows dynamic disks (cdexp/ldm.py): the LDM database and its volumes, on disks Windows Server 2003 R2 and 2008 R2
made (libldm's test data, tests/fixtures/ldm/SOURCE.txt). Every volume holds NTFS with test.txt reading
"Filesystem test", as libldm's own test (checkmount.pl) checks after mounting it."""

import struct
import tarfile
from pathlib import Path

import pytest

from cdexp import cli, ldm

FIXTURES = Path(__file__).parent / "fixtures" / "ldm"

# (disk group, volume, its kind, the images it is on)
VOLUMES = [
    ("2003r2", "Volume1", "simple", ["simple-1"]),
    ("2003r2", "Volume2", "spanned", ["spanned-1", "spanned-2"]),
    ("2003r2", "Stripe1", "striped", ["striped-1", "striped-2"]),
    ("2003r2", "Volume4", "spanned", ["striped-1", "striped-2"]),
    ("2003r2", "Volume3", "mirrored", ["mirrored-1", "mirrored-2"]),
    ("2003r2", "Raid1", "RAID-5", ["raid5-1", "raid5-2", "raid5-3"]),
    ("2008r2", "Volume1", "spanned", ["spanned-1", "spanned-2"]),     # an MBR disk and a GPT disk
    ("2008r2", "Volume2", "striped", ["striped-1", "striped-2"]),
    ("2008r2", "Volume3", "mirrored", ["mirrored-1", "mirrored-2"]),
    ("2008r2", "Volume4", "RAID-5", ["raid5-1", "raid5-2", "raid5-3"]),
    ("2008r2", "Volume5", "spanned", ["striped-1", "mirrored-1", "raid5-1"]),
]


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    folder = tmp_path_factory.mktemp("ldm")
    with tarfile.open(FIXTURES / "ldm-data.tar.xz") as tar:
        tar.extractall(folder, filter="data")
    return folder


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def spec(images, group: str, names, volume: str | None = None) -> str:
    return "ldm:" + "+".join(str(images / f"ldm-{group}-{n}.img") for n in names) + (f"#{volume}" if volume else "")


def run(capsys, *argv):
    cli.main(list(argv))
    return capsys.readouterr()


@pytest.mark.parametrize(("group", "volume", "kind", "names"), VOLUMES, ids=[f"{g}-{v}" for g, v, _, _ in VOLUMES])
def test_every_volume_reads_as_windows_wrote_it(images, env, capsys, group, volume, kind, names):
    """Simple, spanned (an MBR and a GPT disk together on 2008 R2), striped, mirrored and RAID-5 (left-symmetric,
    as Windows lays it out): each volume's NTFS opens and test.txt reads as Windows wrote it."""
    source = spec(images, group, names, volume)
    said = run(capsys, "info", source).out
    assert f"Windows dynamic volume {volume!r} ({kind}, disk group " in said and " ntfs " in said
    assert run(capsys, "cat", source, "/test.txt").out == "Filesystem test"


@pytest.mark.parametrize(("group", "names", "volume", "absent"), [
    ("2003r2", ["mirrored-1"], "Volume3", "Disk7"),
    ("2003r2", ["mirrored-2"], "Volume3", "Disk6"),
    ("2008r2", ["mirrored-1"], "Volume3", "Disk6"),
    ("2008r2", ["mirrored-2"], "Volume3", "Disk5"),
])
def test_a_mirror_reads_from_either_side_alone(images, env, capsys, group, names, volume, absent):
    source = spec(images, group, names)
    said = run(capsys, "info", source).out
    assert f"'{volume}' (mirrored, " in said and f"{absent} not given: read from the other side of the mirror" in said
    assert run(capsys, "cat", source, "/test.txt").out == "Filesystem test"


@pytest.mark.parametrize("group", ["2003r2", "2008r2"])
@pytest.mark.parametrize("left_out", [1, 2, 3])
def test_a_raid5_volume_one_disk_short_is_rebuilt_from_parity(images, env, capsys, group, left_out):
    """libldm's partial RAID-5 cases: each disk left out in turn; its column is the XOR of the others'."""
    names = [f"raid5-{n}" for n in (1, 2, 3) if n != left_out]
    source = spec(images, group, names)
    said = run(capsys, "info", source).out
    assert "(RAID-5, " in said and "not given: the missing column rebuilt from parity" in said
    assert run(capsys, "cat", source, "/test.txt").out == "Filesystem test"


def test_the_volume_is_chosen_when_the_disks_hold_more_than_one(images, env, capsys):
    """2003 R2's two striped disks hold Stripe1 and the spanned Volume4: with no #VOLUME both are named, not one
    guessed; a name that is not there is said with the group's names."""
    with pytest.raises(SystemExit, match=r"2 volumes lie wholly on the disks given; choose one with ldm:\.\.\.#VOLUME"):
        cli.open_any(spec(images, "2003r2", ["striped-1", "striped-2"]))
    with pytest.raises(SystemExit, match=r"no volume named 'Nope' .*its volumes: Raid1, Stripe1, Volume1"):
        cli.open_any(spec(images, "2003r2", ["striped-1", "striped-2"], "Nope"))
    with pytest.raises(SystemExit, match="none of its volumes can be read from the disks given"):
        cli.open_any(spec(images, "2008r2", ["striped-1"]))        # Volume2 and Volume5 both need others


def test_disks_of_two_groups_are_refused(images, env):
    with pytest.raises(SystemExit, match="different disk groups"):
        cli.open_any("ldm:" + str(images / "ldm-2003r2-simple-1.img") + "+" + str(images / "ldm-2008r2-spanned-1.img"))


def test_a_disk_that_is_not_dynamic_is_said(env, fat_image):
    with pytest.raises(SystemExit, match="not a dynamic disk"):
        cli.open_any(f"ldm:{fat_image}")


@pytest.mark.parametrize("name", ["2008r2-spanned-1", "2008r2-spanned-2"])
def test_info_describes_a_dynamic_disk_and_its_group(images, env, capsys, name):
    """A member disk named alone: its name in the group and every volume with the disks it needs, on an MBR disk
    (partition type 0x42) and a GPT one (its LDM data partition; once, not on the metadata partition too)."""
    out = run(capsys, "info", str(images / f"ldm-{name}.img")).out
    disk = "Disk1" if name.endswith("-1") else "Disk2"
    line = f"Windows dynamic disk {disk} of disk group 'WIN-ERRDJSBDAVF-Dg0': Volume1 (spanned on Disk1, Disk2)"
    assert out.count(line) == 1 and "open one with `ldm:DISK[+DISK...][#VOLUME]`" in out


# -- a crafted database ---------------------------------------------------------------------------------------------

def _database_parts(images):
    """A disk's bytes, its PRIVHEAD and where its VBLKs are."""
    data = bytearray((images / "ldm-2003r2-simple-1.img").read_bytes())
    import io

    head = ldm.find_privhead(io.BytesIO(bytes(data)))
    base = head.config_start * ldm.SECTOR
    toc = next(base + s * 512 for s in (1, 2) if data[base + s * 512: base + s * 512 + 8] == b"TOCBLOCK")
    vmdb = base + struct.unpack_from(">Q", data, toc + 0x2E)[0] * 512
    slot, first = struct.unpack_from(">II", data, vmdb + 8)
    return data, head, vmdb, slot, first


def test_a_crafted_number_length_is_refused(images):
    """A variable-length number says its own length: one of more than 8 bytes is a crafted record."""
    import io

    data, head, vmdb, slot, first = _database_parts(images)
    at = vmdb + first
    while data[at:at + 4] != b"VBLK" or data[at + 0x13] != ldm.VOLUME:
        at += slot
    data[at + 0x18] = 9                     # the volume's object ID: a 9-byte number
    with pytest.raises(ldm.LdmError, match="a database number of 9 bytes"):
        ldm.read_database(io.BytesIO(bytes(data)), head)


def test_a_record_that_runs_past_its_end_is_refused(images):
    import io

    data, head, vmdb, slot, first = _database_parts(images)
    at = vmdb + first
    while data[at:at + 4] != b"VBLK" or data[at + 0x13] != ldm.VOLUME:
        at += slot
    data[at + 0x19 + data[at + 0x18]] = 200     # the name's length (after the object ID): past the slot
    with pytest.raises(ldm.LdmError, match="ends inside a field"):
        ldm.read_database(io.BytesIO(bytes(data)), head)


def test_a_database_size_beyond_the_bound_is_not_read(images):
    import io

    data, head, *_ = _database_parts(images)
    head.config_size = ldm.MAX_CONFIG_SECTORS + 1
    with pytest.raises(ldm.LdmError, match="a database of"):
        ldm.read_database(io.BytesIO(bytes(data)), head)


def test_a_record_split_over_more_slots_than_allowed_is_left_out(images):
    """A slot claiming a record of more pieces than MAX_FRAGMENTS is not part of a whole record: left out, the rest
    read."""
    import io

    data, head, vmdb, slot, first = _database_parts(images)
    at = vmdb + first
    while data[at:at + 4] != b"VBLK" or data[at + 0x13] != ldm.VOLUME:
        at += slot
    whole = ldm.read_database(io.BytesIO(bytes(data)), head)
    struct.pack_into(">H", data, at + 0x0E, ldm.MAX_FRAGMENTS + 1)
    db = ldm.read_database(io.BytesIO(bytes(data)), head)
    assert len(db.volumes) == len(whole.volumes) - 1 and db.partitions == whole.partitions


def test_a_negative_seek_is_refused(images, env):
    disk = cli.open_any(spec(images, "2003r2", ["simple-1"]))
    try:
        with pytest.raises(OSError, match="negative seek position"):
            disk.seek(-1)
        assert disk.seek(10) == 10
    finally:
        disk.close()


def test_a_damaged_database_is_described_not_raised(images, monkeypatch):
    """describe_member, for a listing, says a database it cannot read, and the listing goes on: here a component
    claims more partitions than MAX_PARTS."""
    import io

    monkeypatch.setattr(ldm, "MAX_PARTS", 0)
    said = ldm.describe_member(io.BytesIO((images / "ldm-2003r2-simple-1.img").read_bytes()))
    assert said.startswith("Windows dynamic disk (its LDM database was not read: ") and "partitions" in said


def test_a_raid5_of_fewer_than_three_columns_is_refused(images):
    """RAID-5 needs a parity column and two of data: a component claiming fewer is crafted (and would divide by
    zero)."""
    import io

    data, head, *_ = _database_parts(images)
    db = ldm.read_database(io.BytesIO(bytes(data)), head)
    raid = next(v for v in db.volumes.values() if v.kind == "raid5")
    (comp, _), = db.layout(raid)
    comp.columns = 1
    with pytest.raises(ldm.LdmError, match="1 columns of"):
        ldm.assemble(db, raid, [ldm.Member(io.BytesIO(bytes(data)), head)])


def test_a_volume_of_more_components_than_a_mirror_allows_is_refused(images):
    import io

    data, head, *_ = _database_parts(images)
    db = ldm.read_database(io.BytesIO(bytes(data)), head)
    mirror = next(v for v in db.volumes.values() if db.describe(v) == "mirrored")
    side = next(c for c in db.components.values() if c.parent == mirror.oid)
    for n in range(ldm.MAX_COMPONENTS):
        db.components[10_000 + n] = ldm.Component(10_000 + n, f"extra{n}", side.kind, mirror.oid)
    db._comps_of = None                     # the records changed: index them again
    with pytest.raises(ldm.LdmError, match=f"{ldm.MAX_COMPONENTS + 2} components"):
        db.layout(mirror)


def test_names_from_the_database_reach_no_output_as_control_characters(images, env, capsys):
    """Every name an LDM database holds is the image's to choose: a volume named with a terminal escape sequence is
    shown escaped, in the member's description, the volume's description and the volume list of an error."""
    import io

    data, head, vmdb, slot, first = _database_parts(images)
    at = vmdb + first
    while data[at:at + 4] != b"VBLK" or data[at + 0x13] != ldm.VOLUME or \
            data[at + 0x1A + data[at + 0x18]:at + 0x21 + data[at + 0x18]] != b"Volume1":
        at += slot
    name_at = at + 0x19 + data[at + 0x18]           # the name's length byte, after the object ID
    assert data[name_at] == 7 and data[name_at + 1:name_at + 8] == b"Volume1"
    data[name_at + 1:name_at + 8] = b"V\x1b[31mX"   # 7 bytes: ESC [ 3 1 m, a colour change
    said = ldm.describe_member(io.BytesIO(bytes(data)))
    assert "\x1b" not in said and "V\\x1b[31mX (simple on" in said
    planted = env / "planted.img"
    planted.write_bytes(bytes(data))
    disk = cli.open_any(f"ldm:{planted}")
    try:
        assert "\x1b" not in disk.describe() and "'V\\\\x1b[31mX'" in disk.describe()
    finally:
        disk.close()
    with pytest.raises(SystemExit) as raised:
        cli.open_any(f"ldm:{planted}#Nope")
    assert "\x1b" not in str(raised.value) and "V\\x1b[31mX" in str(raised.value)


@pytest.mark.parametrize(("name", "label", "volume", "kind", "at_start"), [
    ("2003r2-simple-1", "0:ldm2", "Volume1", "simple", True),      # the volume begins where the partition does
    ("2003r2-mirrored-1", "0:ldm4", "Volume3", "mirrored", True),
    ("2008r2-mirrored-2", "2:ldm2", "Volume3", "mirrored", False),  # a GPT disk: its LDM data partition
])
def test_a_dynamic_disk_named_alone_lists_the_volumes_it_holds(images, env, capsys, name, label, volume, kind,
                                                               at_start):
    """A dynamic disk named alone: each volume readable from it alone (simple, or one side of a mirror) is a volume
    of its own, LABEL:ldmN (N its place among the group's volumes by name), read and indexed like any other. The
    dynamic disk's partition is still probed (nothing is hidden on a type byte or header an image can write): a file
    system found there is listed, flagged as possibly only the first part of a larger volume."""
    image = str(images / f"ldm-{name}.img")
    out = run(capsys, "info", image).out
    line = next(l for l in out.splitlines() if l.strip().startswith(f"[{label}]"))
    assert " ntfs " in line and f"Windows dynamic volume {volume!r} ({kind}, disk group " in line
    container = next(l for l in out.splitlines() if l.strip().startswith(f"[{label.split(':')[0]}]"))
    assert "its volumes readable from it alone are the :ldm volumes" in container
    # the partition probed all the same: a volume beginning where it does shows there too, flagged
    assert (" ntfs " in container) == at_start
    assert ("only the first part of a spanned, striped or RAID-5 one" in container) == at_start
    assert run(capsys, "cat", image, "/test.txt", "-v", label).out == "Filesystem test"
    assert run(capsys, "cat", image, "/test.txt").out == "Filesystem test"      # the largest volume, chosen alone


def test_a_disk_holding_no_volume_alone_lists_none_and_reads_no_half_volume(images, env, capsys):
    """2003 R2's first striped disk holds half of Stripe1 and half of the spanned Volume4: no volume is listed for it
    alone. Its partition begins with Stripe1's first column, an NTFS boot sector, which does not open as a file
    system (its $MFT runs into the other column)."""
    image = str(images / "ldm-2003r2-striped-1.img")
    out = run(capsys, "info", image).out
    assert ":ldm" not in out.replace("the :ldm volumes", "") and " ntfs " not in out
    with pytest.raises(SystemExit, match="no volume with a recognized filesystem"):
        cli.main(["ls", image, "/"])


def test_a_0x42_partition_with_no_private_header_keeps_its_file_system(env, capsys, fat_image):
    """The partition type alone does not make a dynamic disk: an MBR partition of type 0x42 with no PRIVHEAD (here
    the FAT test disk, its type byte changed) is probed and read as before."""
    data = bytearray(fat_image.read_bytes())
    data[446 + 4] = 0x42
    retyped = env / "retyped.img"
    retyped.write_bytes(bytes(data))
    out = run(capsys, "info", str(retyped)).out
    assert " fat " in out and ":ldm" not in out


def test_a_planted_private_header_hides_no_file_system(env, capsys, fat_image):
    """The type byte and the PRIVHEAD are the image's to write: a FAT disk given type 0x42 and a planted private
    header (copied from a real dynamic disk, at sector 6, its database then past this small disk's end) still lists
    its FAT file system. The case where the database is read too is the simple and mirrored disks' above: their
    partitions are probed and flagged."""
    data = bytearray(fat_image.read_bytes())
    data[446 + 4] = 0x42
    with tarfile.open(FIXTURES / "ldm-data.tar.xz") as tar:
        donor = tar.extractfile("ldm-2003r2-simple-1.img").read()
    data[6 * 512:7 * 512] = donor[6 * 512:7 * 512]
    planted = env / "planted.img"
    planted.write_bytes(bytes(data))
    out = run(capsys, "info", str(planted)).out
    assert " fat " in out


@pytest.mark.parametrize("group", ["2003r2", "2008r2"])
def test_each_side_of_a_mirror_can_be_read(images, env, capsys, group):
    """A mirror's sides can disagree (one disk away while the other was written): with both disks given, which side
    is read is said, and #VOLUME:N reads side N; a side that is not there, or needs a disk not given, is refused."""
    both = ["mirrored-1", "mirrored-2"]
    said = run(capsys, "info", spec(images, group, both)).out
    assert "side 1 of 2 read (Volume3-01): the others with #Volume3:N" in said
    for side in (1, 2):
        source = spec(images, group, both, f"Volume3:{side}")
        assert f"side {side} of 2 read (Volume3-0{side})" in run(capsys, "info", source).out
        assert run(capsys, "cat", source, "/test.txt").out == "Filesystem test"
    with pytest.raises(SystemExit, match="Volume3 has 2 sides: side 3 is not one"):
        cli.open_any(spec(images, group, both, "Volume3:3"))
    with pytest.raises(SystemExit, match=r"side 2 of Volume3 \(Volume3-02\) needs disks not given"):
        cli.open_any(spec(images, group, ["mirrored-1"], "Volume3:2"))
    striped = "Stripe1" if group == "2003r2" else "Volume2"
    with pytest.raises(SystemExit, match=f"{striped} is not a mirror"):
        cli.open_any(spec(images, group, ["striped-1", "striped-2"], f"{striped}:1"))


def test_check_disk_compares_the_sides_of_a_mirror(images, env, capsys):
    """check-disk compares a dynamic mirror's sides in 64 KiB units, as it compares a Storage Spaces mirror's copies:
    Windows' two sides agree; 4 KiB written on one side at the volume's 1 MiB is one range there, named with how to
    read each side."""
    import shutil

    both = ["mirrored-1", "mirrored-2"]
    assert "mirror copies: all 2 copies agree" in run(capsys, "check-disk", spec(images, "2003r2", both)).out
    for name in both:
        shutil.copy(images / f"ldm-2003r2-{name}.img", env / f"ldm-2003r2-{name}.img")
    with open(env / "ldm-2003r2-mirrored-2.img", "r+b") as fh:
        head = ldm.find_privhead(fh)
        db = ldm.read_database(fh, head)
        me = next(oid for oid, (_, guid) in db.disks.items() if guid == head.disk_guid)
        part = next(p for p in db.partitions.values() if p.disk == me)
    before = run(capsys, "check-disk", spec(env, "2003r2", both))
    agree = before.out + before.err
    with open(env / "ldm-2003r2-mirrored-2.img", "r+b") as fh:
        fh.seek((head.logical_start + part.start) * ldm.SECTOR + (1 << 20))
        fh.write(b"\xaa" * 4096)
    said = run(capsys, "check-disk", spec(env, "2003r2", both))
    out = said.out + said.err                       # the rows on stdout, the notes on stderr
    assert "mirror copies: 1 range(s) differ, 65536 bytes" in out
    assert "1048576 +65536" in out and "mirror copies differ (Windows dynamic mirror; reads use side 1, Volume3-01" in out
    assert "read each copy with ldm:...#Volume3:N" in out
    # the differing range is inside the mirrored volume: not "written outside partitions" (the engineering review's
    # D-722), which is the same as when the copies agree
    outside = [line for line in out.splitlines() if "written outside partitions" in line]
    assert outside and outside == [line for line in agree.splitlines() if "written outside partitions" in line], outside


def test_the_gui_adds_dynamic_disk_and_raid_sources(images, env):
    """The GUI's Add Disk took spaces: but refused md:, vg: and ldm: ("not a URL, an existing image file...") though
    the CLI reads them: each is now added and opened like any source."""
    import threading

    from cdexp.gui.server import make_server
    from test_gui import Client

    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        client = Client(app.port, app.token)
        source = spec(images, "2008r2", ["mirrored-1", "mirrored-2"])
        client.json("POST", "/api/disks", {"name": "dyn", "url": source}, expect=201)
        volumes = client.json("GET", "/api/disks/dyn")["volumes"]
        assert [v["fs_type"] for v in volumes] == ["ntfs"]
        assert client.json("POST", "/api/disks", {"name": "bad", "url": "ldm: x"}, expect=400)["code"] == "bad_url"
        for kind in ("md", "vg"):
            said = client.json("POST", "/api/disks", {"name": f"x{kind}", "url": f"{kind}:"}, expect=400)
            assert said["code"] == "bad_url" and "the member disks" in said["error"]
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.library.close()


def test_a_member_path_with_a_space_is_a_path_and_other_whitespace_is_refused():
    """Found 2026-12-14: the GUI refused every space in a spaces:/ldm:/md:/vg:/zpool:/chain:/parents:/optical: source,
    so a set whose images were in a folder named with one (a drive named "Agent Backup", C:\\Users\\Jo Smith) could
    not be opened there, though the CLI opened it. A plain space inside a member is the path's; a tab or line break,
    or a member beginning or ending with a space, is still refused."""
    from cdexp.gui.server import _paths_ok

    assert _paths_ok("/Volumes/Agent Backup/a.vhdx+/Volumes/Agent Backup/b.vhdx#My Space")
    assert _paths_ok(r"C:\Users\Jo Smith\pool\1.vhdx+C:\Users\Jo Smith\pool\2.vhdx")
    for bad in ("/a\tb+/c", "/a\nb+/c", " /a+/b", "/a +/b", "/a+/b#Space ", "/a+/b\r"):
        assert not _paths_ok(bad), bad


def test_slots_of_one_record_saying_different_counts_are_left_out(images):
    """The engineering review's D-501 (2026-12-15): read_database kept the last slot's count for a record, so slots
    {0 (count 3), 2 (count 2)} passed the length check and the join raised KeyError for the missing 1. A record whose
    slots disagree is not whole: left out as one with a slot missing is, the rest read."""
    import io

    data, head, vmdb, slot, first = _database_parts(images)
    at = vmdb + first
    while data[at:at + 4] != b"VBLK" or data[at + 0x13] != ldm.VOLUME:
        at += slot
    whole = ldm.read_database(io.BytesIO(bytes(data)), head)
    group = struct.unpack_from(">I", data, at + 8)[0]
    spare = at + slot
    while data[spare:spare + 4] == b"VBLK" and any(data[spare + 16:spare + slot]):
        spare += slot
    # both orders: the first slot's count larger, then smaller (each once read past a missing piece)
    for first_count, later_count in ((3, 2), (2, 3)):
        changed = bytearray(data)
        struct.pack_into(">H", changed, at + 0x0E, first_count)     # the volume's slot 0
        changed[spare:spare + slot] = (b"VBLK" + bytes(4) + struct.pack(">IHH", group, 2, later_count)).ljust(
            slot, b"\x07")
        db = ldm.read_database(io.BytesIO(bytes(changed)), head)     # raised KeyError before
        assert len(db.volumes) == len(whole.volumes) - 1 and db.partitions == whole.partitions


def test_a_storage_spaces_copy_cut_short_or_disagreeing_is_said_not_raised():
    """D-501 too: a Storage Spaces configuration copy shorter than its header raised struct.error, and two parts of a
    record claiming different counts raised IndexError, both past disk-info's SpacesError. Said, or left out."""
    import io

    from cdexp import spaces

    head = b"SPACEDB ".ljust(4096, b"\0") + b"SDBC"
    with pytest.raises(spaces.SpacesError, match="cut short"):
        spaces.parse_member(io.BytesIO(head))
    record = lambda first, part, parts: b"SDBB" + struct.pack(">IIHH", 1, first, part, parts) + bytes(48)  # noqa: E731
    meta = head.ljust(4608, b"\0") + record(7, 0, 2) + record(7, 2, 3) + record(7, 1, 2)
    member = spaces.parse_member(io.BytesIO(meta.ljust(8192, b"\0")))
    assert member.disks == {} and member.spaces == {}


def _damaged(images, tmp_path, name: str, *sectors) -> Path:
    data = bytearray((images / f"ldm-{name}.img").read_bytes())
    for first, count in sectors:
        data[first * 512:(first + count) * 512] = bytes(count * 512)
    path = tmp_path / f"{name}.img"
    path.write_bytes(data)
    return path


@pytest.mark.parametrize("name", ["2003r2-simple-1", "2008r2-mirrored-1", "2008r2-mirrored-2"])     # MBR, MBR, GPT
def test_a_damaged_private_header_gives_way_to_its_copies(images, env, tmp_path, capsys, name):
    import io

    data = bytearray((images / f"ldm-{name}.img").read_bytes())
    first = ldm.find_privhead(io.BytesIO(data))
    copies = [n for n in range(len(data) // 512) if data[n * 512:n * 512 + 8] == b"PRIVHEAD"]
    assert first.note == "" and all(ldm.sound(data[n * 512:n * 512 + 512]) for n in copies)
    at = first.at
    for left in range(len(copies) - 1, 0, -1):
        data[at * 512 + 0x120] ^= 1                         # one bit: the mark still there, its checksum wrong
        head = ldm.find_privhead(io.BytesIO(data))
        assert (head.disk_guid, head.config_start) == (first.disk_guid, first.config_start), left
        assert head.at in copies and head.at != at and f"the copy in sector {head.at} was read" in head.note
        at = head.at
    data[at * 512 + 0x120] ^= 1
    assert "does not hold, and there is no sound copy" in ldm.find_privhead(io.BytesIO(data)).note
    path = _damaged(images, tmp_path, name, (first.at, 1))
    said = run(capsys, "info", str(path)).out
    assert f"its private header in sector {first.at} is damaged" in said and "Windows dynamic volume" in said


def test_a_dynamic_disk_whose_partition_table_is_wiped_is_read_from_its_end(images, env, tmp_path, capsys):
    """`diskpart clean`, or anything that writes over a disk's start, leaves the last MiB's copies."""
    path = _damaged(images, tmp_path, "2003r2-simple-1", (0, 63))
    said = run(capsys, "info", str(path)).out
    assert "'Volume1' (simple, " in said and "0:ldm" in said
    label = said.split("0:ldm")[1].split("]")[0].split()[0]
    assert run(capsys, "cat", str(path), "-v", f"0:ldm{label}", "/test.txt").out == "Filesystem test"
    assert "known only by what is at the end: the start is damaged or was written over" in said
    # with a file system's mark at the start, which anyone can write, they are listed all the same, and it is said
    data = bytearray(path.read_bytes())
    data[1080:1082] = b"\x53\xef"                                       # ext's mark
    path.write_bytes(data)
    said = run(capsys, "info", str(path)).out
    assert "0:ldm" in said and "can be left from an earlier use" in said


def test_a_gpt_dynamic_disk_without_sector_0_keeps_its_partitions(images, env, tmp_path, capsys):
    path = _damaged(images, tmp_path, "2008r2-mirrored-2", (0, 1))
    said = run(capsys, "info", str(path)).out
    assert "sector 0 holds no partition table" in said and ":ldm" in said and "0:ldm" not in said
    assert "known only by what is at the end" not in said


def test_the_database_is_read_from_another_disk_of_the_group(images, env, tmp_path, capsys):
    path = _damaged(images, tmp_path, "2003r2-raid5-1", (100352 + 17, 1))       # its VMDB
    others = [str(images / f"ldm-2003r2-raid5-{n}.img") for n in (2, 3)]
    assert run(capsys, "cat", "ldm:" + "+".join([str(path), *others]), "/test.txt").out == "Filesystem test"


def test_a_damaged_table_of_contents_gives_way_to_its_copies(images):
    import io

    data = bytearray((images / "ldm-2003r2-simple-1.img").read_bytes())
    whole = ldm.describe_member(io.BytesIO(data))
    for sector in (1, 2, 2045):
        data[(100352 + sector) * 512 + 0x2E + 7] ^= 0x40                # where its config region starts: the mark stays
        assert ldm.describe_member(io.BytesIO(data)) == whole, sector


def test_a_gpt_disks_header_is_found_by_the_tables_copy(images):
    """The LDM metadata partition, where the private header is, by the GPT at the disk's end."""
    import io

    data = bytearray((images / "ldm-2008r2-mirrored-2.img").read_bytes())
    data[512:1024] = b"\xa5" * 512
    head = ldm.find_privhead(io.BytesIO(data))
    assert head.at == 2081 and head.note == ""
