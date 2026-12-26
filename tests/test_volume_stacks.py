"""Volumes inside volumes, and what the volume layers meet of the rest of cdexp: a journal replayed in memory
(LABEL@replayed) inside LVM, md RAID and LUKS, and an archive left over the start of a member.

The file systems are the kernel's own (kernel-ext4-cut and kernel-xfs-cut, cut off while mounted). The containers are
made here, by their formats; the volume layers themselves are compared with Linux's in tests/linuxvm/volumes.py."""

import gzip
import hashlib
import io
import lzma
import stat
import struct
import tarfile
from pathlib import Path

import pytest

from cdexp import cli, mdraid
from cdexp.disk import get_volume, volumes
from cdexp.lvmread import _crc
from cdexp.mdraid import _sum
from test_gui import env  # noqa: F401 (a fixture)
from test_luksfix import PASS, luks1
from test_volume_layers import digest

FIXTURES = Path(__file__).parent / "fixtures"
EXTENT = 128 * 512
PV_ID = "abcdef0123456789abcdef0123456789"


def raw(name: str) -> bytes:
    return lzma.decompress((FIXTURES / f"kernel-{name}.img.xz").read_bytes())


def pv(volumes: dict[str, bytes], split: str = "") -> bytes:
    """A physical volume with these logical volumes, each in one piece, but `split` in two, the last one first."""
    data, texts, start = bytearray(), [], 0
    for name, content in volumes.items():
        count = -(-len(content) // EXTENT)
        content = content.ljust(count * EXTENT, b"\0")
        half = count // 2 if name == split else 0
        places = [(0, half, start + count - half), (half, count - half, start)] if half else [(0, count, start)]
        for first, length, at in places:
            data.extend(bytes(max(0, (at + length) * EXTENT - len(data))))
            data[at * EXTENT:(at + length) * EXTENT] = content[first * EXTENT:(first + length) * EXTENT]
        texts.append(f'{name} {{ id = "{name}" status = ["READ", "VISIBLE"] segment_count = {len(places)}\n' + "\n".join(
            f'segment{n + 1} {{ start_extent = {first} extent_count = {length} type = "striped" stripe_count = 1 '
            f'stripes = ["pv0", {at}] }}' for n, (first, length, at) in enumerate(places)) + " }")
        start += count
    text = (f'vg {{ id = "group" seqno = 1 extent_size = 128\nphysical_volumes {{ pv0 {{ id = "{PV_ID}" pe_start = 2048 '
            f'pe_count = {start} }} }}\nlogical_volumes {{ {" ".join(texts)} }} }}\n').encode() + b"\0"
    head = bytearray(1 << 20)
    head[512:544] = struct.pack("<8sQII8s", b"LABELONE", 1, 0, 32, b"LVM2 001")
    head[544:576] = PV_ID.encode()
    struct.pack_into("<Q6Q", head, 576, len(head) + len(data), 1 << 20, 0, 0, 0, 4096, (1 << 20) - 4096)
    struct.pack_into("<I", head, 528, _crc(bytes(head[532:1024])))
    head[4096 + 512:4096 + 512 + len(text)] = text
    struct.pack_into("<16sIQQ", head, 4100, b" LVM2 x[5A%r0N*>", 1, 4096, (1 << 20) - 4096)
    struct.pack_into("<QQI", head, 4096 + 40, 512, len(text), _crc(text))
    struct.pack_into("<I", head, 4096, _crc(bytes(head[4100:4096 + 512])))
    return bytes(head + data)


def raid1(content: bytes, start: int = 1 << 20) -> bytes:
    """The first member of a RAID1 of two, metadata 1.2."""
    sectors = len(content) // 512
    sb = bytearray(4096)
    struct.pack_into("<4I16s32sQ", sb, 0, 0xA92B4EFC, 1, 0, 0, b"u" * 16, b"vm:arr", 1766500000)
    struct.pack_into("<IIQII", sb, 72, 1, 0, sectors, 0, 2)
    struct.pack_into("<QQQ", sb, 128, start // 512, sectors, 8)
    struct.pack_into("<QQQ", sb, 192, 1766500000, 17, (1 << 64) - 1)
    struct.pack_into("<I", sb, 220, 8)
    struct.pack_into("<8H", sb, 256, 0, 1, *[0xFFFF] * 6)
    struct.pack_into("<I", sb, 216, _sum(bytes(sb[:256 + 16]), 1))
    return bytes(4096) + bytes(sb) + bytes(start - 8192) + content


def seen_in(volume) -> dict:
    """Everything the file system shows: path, size, SHA-256 of each file."""
    out = {}

    def walk(entry, path):
        for child in entry.iterdir():
            if child.filename in (".", ".."):
                continue
            here = f"{path}/{child.filename}"
            if stat.S_ISDIR(child.filetype):
                out[here] = None
                walk(child, here)
            elif stat.S_ISREG(child.filetype):
                data = child.open().read()
                out[here] = len(data), hashlib.sha256(data).hexdigest()
    walk(volume.fs.get("/"), "")
    return out


@pytest.fixture(scope="module", params=["ext4-cut", "xfs-cut"])
def plain(request):
    """The replayed view of the volume as an image of its own: its bytes, and what it lists."""
    from cdexp.disk import Volume, detect_into
    from cdexp.replayed import view_of

    data = raw(request.param)
    base = Volume("0", 0, len(data), "", io.BytesIO(data))
    detect_into(base)
    view = view_of(base)
    listed = seen_in(view)
    assert listed != seen_in(base) and len(listed) >= 5      # the kernel lists as many
    return data, digest(view.fh), listed, view.description.removeprefix("volume 0, ")


STACKS = {      # what is made, how it is opened, the volume, where it lies on that disk
    "lvm": (lambda e: pv({"x": bytes(EXTENT), "one": e}), "", "lvm:vg/one", (1 << 20) + EXTENT),
    "lvm-in-pieces": (lambda e: pv({"two": e}, split="two"), "", "lvm:vg/two", None),
    "lvm-by-name": (lambda e: pv({"one": e}), "vg:{}#vg/one", "0", 0),
    "md-member": (raid1, "", "0:md", None),
    "md": (raid1, "md:{}", "0", 0),
    "lvm-on-md-member": (lambda e: raid1(pv({"one": e})), "", "0:md:lvm:vg/one", None),
    "lvm-on-md": (lambda e: raid1(pv({"one": e})), "md:{}", "lvm:vg/one", 1 << 20),
    "luks": (luks1, "", "0", 4 << 20),
    "luks-on-lvm": (lambda e: pv({"x": bytes(EXTENT), "l": bytes(luks1(e))}), "", "lvm:vg/l", (5 << 20) + EXTENT),
    "luks-on-lvm-in-pieces": (lambda e: pv({"l": bytes(luks1(e))}, split="l"), "", "lvm:vg/l", None),
    "luks-on-md": (lambda e: raid1(bytes(luks1(e))), "md:{}", "0", 4 << 20)}
XFS_IN = ("lvm", "lvm-in-pieces", "md-member", "luks")


@pytest.mark.parametrize("stack", STACKS)
def test_the_replayed_view_is_the_same_inside_lvm_md_and_luks(env, plain, stack):  # noqa: F811
    """Its bytes, its files, and where its volume lies on the disk, from which files are fetched ahead: the right place
    or None, never another volume's."""
    make, source, label, lies_at = STACKS[stack]
    data, whole, listed, note = plain
    if len(data) > 16 << 20 and stack not in XFS_IN:
        pytest.skip("the larger volume is tried in some of the stacks")
    image = bytes(make(data))
    path = env / "one.img"
    path.write_bytes(image)
    disk = cli.open_any(source.format(path) if source else str(path))
    keys = {label: {"passphrase": PASS}} if "luks" in stack else {}
    base, view = (get_volume(disk, name, keys) for name in (label, label + "@replayed"))
    assert digest(view.fh) == whole and seen_in(view) == listed
    assert view.description == f"volume {label}, {note}"
    assert view.offset is None and view.fetch_at == base.fetch_at == lies_at
    if lies_at is not None and "luks" not in stack:
        disk.seek(lies_at)
        assert disk.read(len(data)) == data


# ---------------------------------------------------------------- an archive left over a member's start

def tar_of(size: int) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        info = tarfile.TarInfo("inside.txt")
        info.size = 10
        tar.addfile(info, io.BytesIO(b"in the tar"))
    return out.getvalue()[:size]


LEFT = {"tar": tar_of, "gzip": lambda size: gzip.compress(b"an old file\n")[:size],
        "qcow": lambda size: b"QFI\xfb\0\0\0\3"[:size], "vhdx": lambda size: b"vhdxfile"}


@pytest.mark.parametrize("left", LEFT)
@pytest.mark.parametrize("kind", ["lvm", "md"])
def test_what_is_left_over_a_members_start_hides_none_of_its_volumes(env, kind, left):  # noqa: F811
    """LVM's label is in the second sector and md 1.2's superblock at 4 KiB: pvcreate and mdadm leave what is before."""
    file_system = raw("ext4-cut")
    image = bytearray(pv({"one": file_system}) if kind == "lvm" else raid1(file_system))
    old = LEFT[left](512 if kind == "lvm" else 4096)
    image[:len(old)] = old
    path = env / "one.img"
    path.write_bytes(image)
    label = "lvm:vg/one" if kind == "lvm" else "0:md"
    listed = {v.label: v for v in volumes(cli.open_any(str(path)))}
    assert listed[label].fs_type == "ext" and digest(listed[label].fh) == digest(io.BytesIO(file_system))
    assert not listed["0"].beside
    if left in ("tar", "gzip"):
        assert listed[f"0:{left}"].beside and f"volume 0:{left}" in listed["0"].description
    source = f"vg:{path}#vg/one" if kind == "lvm" else f"md:{path}"
    assert digest(cli.open_any(source)) == digest(io.BytesIO(file_system))


# ---------------------------------------------------------------- LVM on the members of a mirror, and vg: without a name

def test_a_physical_volume_on_a_mirror_with_its_superblock_at_the_end(tmp_path):
    """Metadata 1.0: each member begins as the array does, so the disk shows the physical volume twice, as itself and as
    the array. That was "two of the disks are the same physical volume", with one disk named."""
    content = pv({"root": bytes(range(256)) * 256})
    sectors = len(content) // 512
    sb = bytearray(raid1(content)[4096:8192])
    struct.pack_into("<QQQ", sb, 128, 0, sectors, sectors)              # data_offset, data_size, super_offset
    struct.pack_into("<I", sb, 216, 0)
    struct.pack_into("<I", sb, 216, _sum(bytes(sb[:256 + 16]), 1))
    path = tmp_path / "member"
    path.write_bytes(content + bytes(sb) + bytes(4096))
    disk = cli.open_any(str(path))
    assert {"0", "0:md"} <= {vol.label for vol in volumes(disk)}
    disk.close()
    for source in (f"vg:{path}#vg/root", f"vg:{path}"):
        disk = cli.open_any(source)
        assert disk.read(65536) == bytes(range(256)) * 256
        disk.close()


def test_a_physical_volume_and_another_with_its_id_in_the_array_behind_it(tmp_path, monkeypatch):
    """The array begins further on: not the same bytes twice. The one at the start was left out with no word, and the
    array's was read (the Daybreak review, 2026-12-25)."""
    front, array = pv({"root": b"EVIDENCE" * 8192}), pv({"root": b"ANOTHER." * 8192})
    body = front + array
    sb = bytearray(raid1(array)[4096:8192])
    struct.pack_into("<QQQ", sb, 128, len(front) // 512, len(array) // 512, len(body) // 512)
    struct.pack_into("<I", sb, 216, 0)
    struct.pack_into("<I", sb, 216, _sum(bytes(sb[:256 + 16]), 1))
    path = tmp_path / "member"
    path.write_bytes(body + bytes(sb) + bytes(4096))
    with pytest.raises(SystemExit, match=r"two physical volumes with one id.*at the start of volume 0, and in the RAID1 "
                                         r"array in it \(0:md\)"):
        cli.open_any(f"vg:{path}#vg/root")
    with monkeypatch.context() as m:        # a superblock that can not be read again is no array at another place
        m.setattr(mdraid, "array_start", lambda fh: None)
        with pytest.raises(SystemExit, match="Where the array begins could not be read, so whether they are the same"):
            cli.open_any(f"vg:{path}#vg/root")
    disk = cli.open_any(str(path))
    found = {vol.label: vol.fh for vol in volumes(disk)}
    for label, text in (("lvm:vg/root", b"EVIDENCE"), ("0:md:lvm:vg/root", b"ANOTHER.")):     # both can be looked at
        found[label].seek(0)
        assert found[label].read(8) == text
    disk.close()


@pytest.mark.parametrize("level", [1, 5])
@pytest.mark.parametrize("behind", [True, False])
def test_whose_the_partition_table_of_a_member_is(tmp_path, level, behind):
    """Metadata 1.2 puts the array behind the disk's first sectors: the table there was called the array's (the
    Daybreak review, 2026-12-25)."""
    table = bytearray(512)
    table[446:462] = struct.pack("<B3sB3sII", 0, b"\0\2\0", 0x83, b"\0\0\0", 4096, 2048)
    table[510:] = b"\x55\xaa"
    data = bytearray(raid1(bytes(4 << 20)))
    sb = bytearray(data[4096:8192])
    struct.pack_into("<I", sb, 72, level)
    if not behind:                      # 1.0: the array from the disk's first byte, its superblock at the end
        data = bytearray(4 << 20) + bytes(8192)
        struct.pack_into("<QQQ", sb, 128, 0, 8192, 8192)
    struct.pack_into("<I", sb, 216, 0)
    struct.pack_into("<I", sb, 216, _sum(bytes(sb[:256 + 16]), 1))
    at = 4096 if behind else 4 << 20
    data[at:at + 4096] = sb
    data[:512] = table
    path = tmp_path / "member"
    path.write_bytes(data)
    disk = cli.open_any(str(path))
    said = volumes(disk)[0].description
    disk.close()
    assert ("the array begins at byte 1048576 of the disk, so the table is not the array's" in said) is behind
    assert ("the table is most likely the array's" in said) is not behind


def test_the_table_of_a_member_is_told_from_one_reading_of_its_superblock(monkeypatch):
    """It was read a second time for where the array begins, and an error then was taken for byte 0: the table was
    called the array's (Codex, 2026-12-26)."""
    disk, seen = io.BytesIO(raid1(bytes(4 << 20))), []
    member = mdraid.Member

    def once(fh):
        seen.append(fh)
        if len(seen) > 1:
            raise OSError("not readable now")
        return member(fh)
    monkeypatch.setattr(mdraid, "Member", once)
    said = mdraid.table_note(disk, [])
    assert "the array begins at byte 1048576 of the disk, so the table is not the array's" in said and len(seen) == 1


def test_the_only_volume_that_opens_is_chosen_and_the_others_named(tmp_path):
    path = tmp_path / "disk"
    path.write_bytes(retyped(pv({"root": b"r" * 65536, "home": b"h" * 65536}), "home"))
    disk = cli.open_any(f"vg:{path}")
    assert disk.read(3) == b"rrr" and "the only volume of the group that opens: home did not" in disk.describe()
    disk.close()
    path.write_bytes(retyped(pv({"home": b"h" * 65536}), "home"))
    with pytest.raises(SystemExit, match="none of them opens: home"):
        cli.open_any(f"vg:{path}")


def retyped(image: bytes, name: str) -> bytes:
    """A physical volume of `pv` with this volume's segment made of a type that is not read."""
    image = bytearray(image)
    at, size = struct.unpack_from("<QQ", image, 4096 + 40)
    text = bytes(image[4096 + at:4096 + at + size])
    where = text.index(b'type = "striped"', text.index(name.encode() + b" { id"))
    text = text[:where] + b'type = "vdotype"' + text[where + 16:]
    image[4096 + at:4096 + at + size] = text
    struct.pack_into("<I", image, 4096 + 56, _crc(text))
    struct.pack_into("<I", image, 4096, _crc(bytes(image[4100:4096 + 512])))
    return bytes(image)
