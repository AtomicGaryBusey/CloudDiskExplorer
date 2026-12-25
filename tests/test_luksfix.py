"""LUKS volumes as cryptsetup and Linux read them (cdexp/luksfix.py). The fixture is a volume cryptsetup 2 made in a VM
(tests/linuxvm/volcases.py, luks2-small): aes-cbc-plain64be with a 192-bit key, its key slots under 512-bit AES-XTS, and
an unbound key with the same passphrase in the first slot."""

import hashlib
import io
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_volume_layers import digest, linux, members

from cdexp import cli, luksfix
from cdexp.disk import UnlockError, encryption_left, luks_by_second_header, luks_left, unlock, volumes
from cdexp.unread import lost_of

PASS = "correct horse 1"            # invented, volcases.py's


def opened(path: str, key: str = PASS):
    disk = cli.open_any(path)
    volume, = volumes(disk, detect=False)
    volume.encryption = encryption_left(volume.fh)
    unlock(volume, {"passphrase": key})
    return volume.fh


def change(path: str, at: int, data: bytes) -> None:
    with open(path, "r+b") as f:
        f.seek(at)
        f.write(data)


def test_a_volume_whose_key_slots_have_a_cipher_of_their_own_opens(tmp_path):
    """It answered "No valid keyslot found" to the right passphrase, for four reasons one after the other."""
    path, = members(tmp_path, "luks2-small")
    assert digest(opened(path)) == linux("luks2-small")
    with pytest.raises(UnlockError, match="No valid keyslot found"):
        opened(path, "wrong horse 1")


def test_an_unbound_key_tried_first_does_not_end_the_search(tmp_path):
    from dissect.fve.luks import LUKS

    luksfix.patch()
    path, = members(tmp_path, "luks2-small")
    with open(path, "rb") as f:
        luks = LUKS(f)
        luks.metadata.keyslots = dict(sorted(luks.metadata.keyslots.items()))
        assert list(luks.metadata.keyslots) == [1, 3] and not luks.find_digest(1).segments
        luks.unlock_with_passphrase(PASS)
        assert luks._active_keyslot_id == 3 and digest(luks.open()) == linux("luks2-small")
        with pytest.raises(ValueError):
            luks.unlock_with_passphrase(PASS, 1)
        assert not luks.unlocked


def test_a_rest_after_the_last_sector_is_no_part_of_the_volume(tmp_path):
    path, = members(tmp_path, "luks2-small")
    with open(path, "ab") as f:
        f.write(b"x" * 100)
    assert digest(opened(path)) == linux("luks2-small")


def test_the_header_copy_cryptsetup_would_use_is_used(tmp_path):
    """The second copy damaged, then only older than the first, which has another place for the data: the second was
    used without a look at its checksum or its number."""
    path, = members(tmp_path, "luks2-small")
    change(path, 0x4000 + 4096 + 30, b"#" * 8)
    assert digest(opened(path)) == linux("luks2-small")

    for at in (0, 0x4000):
        path, = members(tmp_path, "luks2-small")
        with open(path, "rb") as f:
            f.seek(at)
            head = bytearray(f.read(0x4000))
            assert luksfix.good_header(f)[4096:] == head[4096:]
        sequence, = struct.unpack_from(">Q", head, 16)
        struct.pack_into(">Q", head, 16, sequence + 1)
        text = bytes(head[4096:]).rstrip(b"\0").replace(b'"offset":"917504"', b'"offset":"917505"')
        assert b"917505" in text
        head[4096:] = text.ljust(0x4000 - 4096, b"\0")
        head[448:512] = bytes(64)
        head[448:480] = hashlib.sha256(head).digest()
        change(path, at, bytes(head))
        assert opened(path).offset == 917505


def test_neither_header_copy_whole_is_no_header(tmp_path):
    path, = members(tmp_path, "luks2-small")
    for at in (0, 0x4000):
        change(path, at + 4096 + 30, b"#")
    with open(path, "rb") as f:
        assert luksfix.good_header(f) is None
    for size in (0, 7, 5000, 0x4000 + 100):
        with open(path, "r+b") as f:
            f.truncate(size) if size < 0x4000 + 100 else None
            assert luksfix.good_header(f) is None


@pytest.mark.parametrize("segment, slots, said", [
    ({"integrity": SimpleNamespace(type="hmac(sha256)"), "flags": None}, {}, "integrity protection .hmac.sha256.."),
    ({"integrity": None, "flags": ["in-reencryption"]}, {}, "stopped while being reencrypted"),
    ({"integrity": None, "flags": None}, {1: SimpleNamespace(type="reencrypt")}, "stopped while being reencrypted"),
])
def test_what_is_not_read_is_said(segment, slots, said):
    """As cryptsetup's integrity modes and a reencryption stopped halfway ended in the comparison with Linux."""
    from dissect.fve.luks import LUKS

    luksfix.patch()
    luks = SimpleNamespace(metadata=SimpleNamespace(segments={0: SimpleNamespace(**segment)}, keyslots=slots),
                           find_digest=lambda slot: SimpleNamespace(segments=[0]))
    with pytest.raises(ValueError, match=said):
        LUKS.find_segment(luks, 0)


def test_every_hash_cryptsetup_offers_and_python_has():
    from dissect.fve.luks import af

    luksfix.patch()
    for name, size in (("sha1", 20), ("sha384", 48), ("sha3-256", 32), ("blake2b-512", 64)):
        assert af.DIGEST_SIZE[name] == size and len(af.diffuse(bytes(100), name)) == 100
    with pytest.raises(ValueError):
        af.DIGEST_SIZE["no such hash"]


# ---------------------------------------------------------------- one of the two headers lost

@pytest.mark.parametrize("wiped", [(0, 6), (0, 512), (0, 0x4000), (0x4000, 6), (0x4000, 0x4000)])
def test_a_volume_with_one_header_lost_opens_by_the_other(tmp_path, wiped):
    """What cryptsetup opens: without the first header the volume was listed as nothing, without the second it was
    refused ("declares a header size of 0 bytes")."""
    path, = members(tmp_path, "luks2-small")
    change(path, wiped[0], bytes(wiped[1]))
    listed, = volumes(cli.open_any(path))
    assert encryption_left(listed.fh) == "luks"
    assert ("known by its second header at byte 16384" in listed.description) == (wiped[0] == 0)
    assert digest(opened(path)) == linux("luks2-small")


def test_a_first_header_that_cannot_be_read_is_replaced_and_a_failed_source_is_not(tmp_path):
    from test_volume_layers import _damaged

    from cdexp.blob import RemoteError

    path, = members(tmp_path, "luks2-small")
    disk = _damaged([path], {0: (0, 4096)})(path)
    volume, = volumes(disk)
    volume.encryption = encryption_left(volume.fh)
    assert volume.encryption == "luks" and "could not be read" in volume.description
    unlock(volume, {"passphrase": PASS})
    assert digest(volume.fh) == linux("luks2-small")
    failing = _damaged([path], {0: (0, 4096)}, RemoteError("the source answered 503"))(path)
    for asked in (encryption_left, luksfix.good_header, luksfix.second_copy, luksfix.other_there):
        with pytest.raises(RemoteError):
            asked(failing)


def test_a_second_header_left_under_something_else_is_no_luks_volume(tmp_path):
    """mkfs overwrites the start; a second header further on stays."""
    path, = members(tmp_path, "luks2-small")
    change(path, 0, bytes(0x4000))
    with open(path, "rb") as f:
        assert luks_left(f) == luks_by_second_header(f) == 0x4000
    for at, mark in ((0, b"XFSB"), (1080, b"\x53\xef"), (512, b"LABELONE"), (4086, b"SWAPSPACE2")):
        change(path, 0, bytes(0x4000))
        change(path, at, mark)
        with open(path, "rb") as f:
            assert luks_left(f) is None and luks_by_second_header(f) == 0x4000, mark
        listed, = volumes(cli.open_any(path))
        assert "a LUKS2 volume's second header is whole at byte 16384: left from an earlier use" in listed.description


def test_a_second_header_left_under_what_a_listing_only_names(tmp_path):
    """A Storage Spaces member, a pool or a file system known by its superblock with an old header left in it read as a
    locked LUKS volume, and was not looked at further (the Daybreak review, 2026-12-25)."""
    from cdexp.disk import UNREAD_FILESYSTEMS
    from cdexp.zfs import label

    path, = members(tmp_path, "luks2-small")
    marks = [(0, b"SPACEDB "), *((at, magic) for at, magic, _ in UNREAD_FILESYSTEMS)]
    pool = label.NVLIST_AT + label.NVLIST_SIZE - label.ECK_SIZE, label.ECK_MAGIC.to_bytes(8, "little")
    assert len(marks) > 5
    with open(path, "rb") as f:
        kept = f.read()
    for at, mark in (*marks, pool):
        if 0x4000 <= at < 0x8000:
            continue                    # it would lie in the header itself
        with open(path, "wb") as f:
            f.write(bytes(0x4000) + kept[0x4000:])
        change(path, at, mark)
        with open(path, "rb") as f:
            assert luks_by_second_header(f) == 0x4000 and luks_left(f) is None, mark
            assert encryption_left(f) is None, mark


@pytest.mark.parametrize("at, data", [(6, b"\0\1"), (8, b"\xff" * 8), (8, bytes(8)), (256, b"\1"), (72, b"md5\0\0\0"),
                                      (448, b"\0" * 32), (5000, b"#")])
def test_a_second_header_that_is_not_whole_makes_no_luks_volume(tmp_path, at, data):
    path, = members(tmp_path, "luks2-small")
    change(path, 0, bytes(0x4000))
    change(path, 0x4000 + at, data)
    listed, = volumes(cli.open_any(path))
    assert encryption_left(listed.fh) is None and "LUKS" not in listed.description


def test_a_volume_cut_inside_its_second_header_is_no_luks_volume(tmp_path):
    path, = members(tmp_path, "luks2-small")
    change(path, 0, bytes(0x4000))
    with open(path, "rb") as f:
        data = f.read()
    import io

    for size in (0, 512, 0x4000, 0x4006, 0x4008, 0x5000, 0x7fff):
        assert encryption_left(io.BytesIO(data[:size])) is None
    assert encryption_left(io.BytesIO(data[:0x8000])) == "luks"


def test_of_two_second_headers_the_first_whole_one_is_used(tmp_path):
    """cryptsetup asks the places in order and takes the first valid copy: a later number further on, in the key slots,
    says nothing of this volume."""
    path, = members(tmp_path, "luks2-small")
    image = bytearray(Path(path).read_bytes())
    own = bytes(image[0x4000:0x8000])
    other = bytearray(own.ljust(0x8000, b"\0"))
    struct.pack_into(">QQ", other, 8, 0x8000, 1 << 40)
    struct.pack_into(">Q", other, 256, 0x8000)
    other[448:512] = bytes(64)
    other[448:480] = hashlib.sha256(other).digest()
    image[0:0x4000], image[0x8000:0x10000] = bytes(0x4000), other
    assert luksfix.good_header(io.BytesIO(image)) == own and luks_by_second_header(io.BytesIO(image)) == 0x4000
    image[0x4000 + 5000] ^= 1                   # not whole: the next one is not hidden by it
    assert luksfix.good_header(io.BytesIO(image)) == other and luks_by_second_header(io.BytesIO(image)) == 0x8000


class Asked(io.BytesIO):
    """Says where it was read, and cannot be read at `bad`."""

    def __init__(self, data: bytes, bad: int | None = None):
        super().__init__(data)
        self.bad, self.places = bad, []

    def read(self, n=-1):
        at = self.tell()
        data = super().read(n)
        self.places.append((at, at + len(data)))
        if self.bad is not None and at <= self.bad < at + len(data):
            raise OSError(5, "Input/output error")
        return data


def luks1(text: bytes) -> bytearray:
    """A LUKS1 volume over `text`: aes-xts-plain64, one key slot with one stripe, its data at 4 MiB."""
    from Crypto.Cipher import AES

    def crypt(key: bytes, data: bytes) -> bytes:                # plain64 counts sectors from the start of each part
        ecb, tweaks = AES.new(key[:16], AES.MODE_ECB), AES.new(key[16:], AES.MODE_ECB)
        out = bytearray()
        for sector in range(len(data) // 512):
            tweak = int.from_bytes(tweaks.encrypt(sector.to_bytes(16, "little")), "little")
            for at in range(sector * 512, sector * 512 + 512, 16):
                mask = tweak.to_bytes(16, "little")
                block = ecb.encrypt(bytes(a ^ b for a, b in zip(data[at:at + 16], mask, strict=True)))
                out += bytes(a ^ b for a, b in zip(block, mask, strict=True))
                tweak = tweak << 1 & (1 << 128) - 1 ^ (0x87 if tweak >> 127 else 0)
        return bytes(out)

    key, salt = bytes(range(32)), b"s" * 32
    head = struct.pack(">6sH32s32s32sII20s32sI40s", b"LUKS\xba\xbe", 1, b"aes", b"xts-plain64", b"sha256", 8192, 32,
                       hashlib.pbkdf2_hmac("sha256", key, salt, 1000, 20), salt, 1000,
                       b"00000000-0000-4000-8000-000000000001")
    head += struct.pack(">II32sII", 0xAC71F3, 1000, salt, 8, 1) + struct.pack(">II32sII", 0xDEAD, 0, b"", 8, 1) * 7
    image = bytearray((4 << 20) + len(text))
    image[:len(head)] = head
    slot = hashlib.pbkdf2_hmac("sha256", PASS.encode(), salt, 1000, 32)
    image[4096:4608] = crypt(slot, key.ljust(512, b"\0"))
    image[4 << 20:] = crypt(key, text)
    return image


def test_a_luks1_volume_is_opened_by_its_first_header(tmp_path):
    text = b"what the volume holds\n".ljust(1024, b"-")
    path, = members(tmp_path, "luks2-small")
    image = luks1(text)
    (tmp_path / "one.img").write_bytes(image)
    assert opened(str(tmp_path / "one.img")).read(1024) == text
    image[0x4000:0x8000] = Path(path).read_bytes()[0x4000:0x8000]
    (tmp_path / "one.img").write_bytes(image)
    assert opened(str(tmp_path / "one.img")).read(1024) == text


def test_a_luks1_volume_has_no_second_header(tmp_path):
    """cryptsetup opens such a volume by its first header, as LUKS1."""
    path, = members(tmp_path, "luks2-small")
    assert len(luksfix.good_header(io.BytesIO(Path(path).read_bytes()))) == 0x4000
    change(path, 0, b"LUKS\xba\xbe\0\1")
    data = Path(path).read_bytes()
    assert luksfix.good_header(io.BytesIO(data)) is None and luksfix.choose(io.BytesIO(data)) == (None, None)
    assert encryption_left(io.BytesIO(data)) == "luks"


def test_a_second_header_that_cannot_be_read_is_said(tmp_path):
    """cryptsetup does not open the volume then ("ambiguous signatures"); the first header is whole and opens it."""
    from test_volume_layers import _damaged

    path, = members(tmp_path, "luks2-small")
    for bad, said in (((0x4000, 0x5000), True), ((0x7000, 0x7200), True), ((0x100000, 0x100001), False)):
        disk = _damaged([path], {0: bad})(path)
        volume, = volumes(disk, detect=False)
        volume.encryption = encryption_left(volume.fh)
        unlock(volume, {"passphrase": PASS})
        assert ("cannot be read: read by the first" in volume.description) == said


def test_the_sizes_of_a_second_header_are_not_asked_of_a_luks1_volume(tmp_path, monkeypatch):
    """dissect.fve gives the version of the second one it finds: LUKS1's cipher name was read as a size, and refused."""
    from cdexp.disk import check_luks_header

    monkeypatch.setattr("dissect.fve.luks.luks.find_luks_headers", lambda fh: (0, 0x4000, 2))
    check_luks_header(io.BytesIO(luks1(b"what the volume holds\n".ljust(1024, b"-"))))


def test_a_group_on_a_luks2_volume_with_its_first_header_lost_asks_for_the_passphrase(tmp_path):
    path, = members(tmp_path, "luks2-small")
    change(path, 0, bytes(0x4000))
    with pytest.raises(SystemExit, match="volume 0 of .* is LUKS: "):
        cli.open_any(f"vg:{path}")


def test_no_other_place_is_asked_for_a_header_when_the_first_is_whole(tmp_path):
    """A bad sector at 32 KiB, in the key slots, stopped a volume both of whose headers, of 16 KiB, are whole."""
    path, = members(tmp_path, "luks2-small")
    disk = Asked(Path(path).read_bytes(), 0x8000)
    assert len(luksfix.good_header(disk)) == 0x4000
    assert max(end for _, end in disk.places) == 0x8000 and not lost_of(disk)
    path, = members(tmp_path, "luks2-small")
    change(path, 0, b"x")                           # the first one lost: every place is asked, and a bad one passed over
    assert len(luksfix.good_header(Asked(Path(path).read_bytes(), 0x8000))) == 0x4000


def test_a_volume_whose_headers_both_fail_their_checksums_is_opened_with_the_doubt_said(tmp_path):
    """cryptsetup does not open it. dissect.fve looks at no checksum: it was opened with no word."""
    path, = members(tmp_path, "luks2-small")
    for at in (0, 0x4000):
        change(path, at + 24, b"label")
    disk = cli.open_any(path)
    volume, = volumes(disk, detect=False)
    volume.encryption = encryption_left(volume.fh)
    unlock(volume, {"passphrase": PASS})
    assert digest(volume.fh) == linux("luks2-small")
    assert "neither copy of its LUKS2 header matches its checksum" in volume.description
