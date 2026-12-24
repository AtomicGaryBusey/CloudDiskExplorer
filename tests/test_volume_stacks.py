"""Volumes inside volumes, and what the volume layers meet of the rest of cdexp: a journal replayed in memory
(LABEL@replayed) inside LVM, md RAID and LUKS, and an archive left over the start of a member.

The file system is the kernel's own (kernel-ext4-cut, cut off while it was mounted). The containers are made here, by
their formats; the volume layers themselves are compared with Linux's in tests/linuxvm/volumes.py."""

import gzip
import hashlib
import io
import lzma
import stat
import struct
import tarfile
from pathlib import Path

import pytest

from cdexp import cli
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


@pytest.fixture(scope="module")
def plain():
    """The replayed view of the volume as an image of its own: its bytes, and what it lists."""
    from cdexp.disk import Volume, detect_into
    from cdexp.replayed import view_of

    data = raw("ext4-cut")
    base = Volume("0", 0, len(data), "", io.BytesIO(data))
    detect_into(base)
    view = view_of(base)
    listed = seen_in(view)
    assert listed != seen_in(base) and len(listed) > 5
    return digest(view.fh), listed, view.description.removeprefix("volume 0, ")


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


@pytest.mark.parametrize("stack", STACKS)
def test_the_replayed_view_is_the_same_inside_lvm_md_and_luks(env, plain, stack):  # noqa: F811
    """Its bytes, its files, and where its volume lies on the disk, from which files are fetched ahead: the right place
    or None, never another volume's."""
    make, source, label, lies_at = STACKS[stack]
    image = bytes(make(raw("ext4-cut")))
    path = env / "one.img"
    path.write_bytes(image)
    disk = cli.open_any(source.format(path) if source else str(path))
    keys = {label: {"passphrase": PASS}} if "luks" in stack else {}
    base, view = (get_volume(disk, name, keys) for name in (label, label + "@replayed"))
    whole, listed, note = plain
    assert digest(view.fh) == whole and seen_in(view) == listed
    assert view.description == f"volume {label}, {note}"
    assert view.offset is None and view.fetch_at == base.fetch_at == lies_at
    if lies_at is not None and "luks" not in stack:
        disk.seek(lies_at)
        assert disk.read(len(raw("ext4-cut"))) == raw("ext4-cut")


def test_an_xfs_volume_inside_lvm_says_that_its_log_was_not_replayed(env, capsys):  # noqa: F811
    path = env / "one.img"
    path.write_bytes(pv({"x": raw("xfs-cut")}))
    with pytest.raises(KeyError, match="a replayed view of XFS volumes is not made yet"):
        get_volume(cli.open_any(str(path)), "lvm:vg/x@replayed")
    cli.main(["volinfo", str(path), "-v", "lvm:vg/x"])
    assert "not replayed" in capsys.readouterr().out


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
