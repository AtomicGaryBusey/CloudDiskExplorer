"""Hostile containers and partition tables: crafted VHD, VHDX, DMG, floppy, LUKS, MBR/GPT, VSS, Storage Spaces and
split-set inputs must end in an error or a bounded answer, not a hang, a huge allocation or a silently wrong disk."""

import gzip
import http.server
import io
import json
import os
import plistlib
import struct
import threading
import tracemalloc
import uuid
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from workcount import at_most

from cdexp import cli, disk as disk_mod, floppy, parts, spaces, udif, vhd, vhdx
from cdexp.disk import SubFile, UnlockError, Volume, open_source, shadow_copies, unlock, volumes
from cdexp.refs.minstore import crc32c

from test_gui import env  # noqa: F401 (fixture)

FIXTURES = Path(__file__).parent / "fixtures"
MB = 1 << 20


# -- builders --------------------------------------------------------------------------------------------------

def _vhd_checksum(buf: bytearray, at: int):
    buf[at:at + 4] = b"\0\0\0\0"
    struct.pack_into(">I", buf, at, (~sum(buf)) & 0xFFFFFFFF)


def dynamic_vhd(size=4 * MB, block=2 * MB, unique_id=None, parent_id=None, locators=(), bat=None) -> bytes:
    """A dynamic (or, with parent_id, differencing) VHD: footer copy at 0, header at 512, BAT at 1536, locator text
    from 4096, footer at the end."""
    uid = unique_id or uuid.uuid4().bytes
    entries = -(-size // block)
    footer = bytearray(512)
    footer[0:8] = b"conectix"
    struct.pack_into(">Q", footer, 16, 512)
    struct.pack_into(">QQ", footer, 40, size, size)
    struct.pack_into(">I", footer, 60, 4 if parent_id else 3)
    footer[68:84] = uid
    _vhd_checksum(footer, 64)
    header = bytearray(1024)
    header[0:8] = b"cxsparse"
    struct.pack_into(">Q", header, 8, 0xFFFFFFFFFFFFFFFF)
    struct.pack_into(">Q", header, 16, 1536)
    struct.pack_into(">III", header, 24, 0x00010000, entries, block)
    if parent_id:
        header[40:56] = parent_id
    text = bytearray()
    for i, (code, value) in enumerate(locators):
        raw = value.encode("utf-16-le")
        struct.pack_into(">4sIIIQ", header, 576 + 24 * i, code, len(raw), len(raw), 0, 4096 + len(text))
        text += raw + bytes(-len(raw) % 512)
    _vhd_checksum(header, 36)
    body = bytearray(4096)
    body[0:512] = footer
    body[512:1536] = header
    body[1536:1536 + 4 * entries] = struct.pack(f">{entries}I", *(bat or [0xFFFFFFFF] * entries))
    return bytes(body) + bytes(text) + bytes(footer)


def _crc(buf: bytearray, at: int, length: int):
    buf[at + 4:at + 8] = b"\0\0\0\0"
    buf[at + 4:at + 8] = struct.pack("<I", crc32c(bytes(buf[at:at + length])))


def _locator(entries: dict) -> bytes:
    keys = [(k.encode("utf-16-le"), v.encode("utf-16-le")) for k, v in entries.items()]
    head = bytearray(20 + 12 * len(keys))
    head[0:16] = vhdx.VHDX_LOCATOR_TYPE
    struct.pack_into("<H", head, 18, len(keys))
    blob = bytearray()
    for i, (k, v) in enumerate(keys):
        ko = len(head) + len(blob)
        blob += k
        vo = len(head) + len(blob)
        blob += v
        struct.pack_into("<IIHH", head, 20 + 12 * i, ko, vo, len(k), len(v))
    return bytes(head + blob)


def vhdx_image(size=MB, block=MB, locator=None, bat=None, log=None, log_guid=None, dwg=None,
               blocks: dict | None = None, total=6 * MB, bat_length=MB) -> bytes:
    """A VHDX: metadata at 1 MB, BAT at 2 MB, log at 3 MB (1 MB), payload and sector bitmaps from 4 MB.
    `bat` is {index: entry}; `blocks` is {file offset: bytes}."""
    img = bytearray(total)
    img[0:8] = b"vhdxfile"
    for off, seq in ((64 << 10, 1), (128 << 10, 2)):
        h = bytearray(4096)
        h[0:4] = b"head"
        struct.pack_into("<Q", h, 8, seq)
        h[0x10:0x20] = uuid.uuid4().bytes_le
        h[0x20:0x30] = dwg or bytes(range(16))
        h[0x30:0x40] = log_guid or bytes(16)
        struct.pack_into("<HHIQ", h, 0x40, 0, 1, MB if log is not None else 0, 3 * MB if log is not None else 0)
        _crc(h, 0, 4096)
        img[off:off + 4096] = h
    for off in (192 << 10, 256 << 10):
        r = bytearray(64 << 10)
        r[0:4] = b"regi"
        struct.pack_into("<I", r, 8, 2)
        struct.pack_into("<16sQII", r, 16, vhdx.BAT_GUID, 2 * MB, bat_length, 1)
        struct.pack_into("<16sQII", r, 48, vhdx.METADATA_GUID, MB, MB, 1)
        _crc(r, 0, 64 << 10)
        img[off:off + (64 << 10)] = r
    items = [(vhdx.FILE_PARAMETERS, struct.pack("<II", block, 2 if locator is not None else 0)),
             (vhdx.VIRTUAL_DISK_SIZE, struct.pack("<Q", size)), (vhdx.LOGICAL_SECTOR_SIZE, struct.pack("<I", 512))]
    if locator is not None:
        items.append((vhdx.PARENT_LOCATOR, _locator(locator)))
    md = MB
    img[md:md + 8] = b"metadata"
    struct.pack_into("<H", img, md + 10, len(items))
    at = 64 << 10
    for i, (guid, value) in enumerate(items):
        struct.pack_into("<16sIII", img, md + 32 + 32 * i, guid, at, len(value), 4)
        img[md + at:md + at + len(value)] = value
        at += 4096 * -(-len(value) // 4096)
    for index, value in (bat or {}).items():
        struct.pack_into("<Q", img, 2 * MB + 8 * index, value)
    if log is not None:
        img[3 * MB:3 * MB + len(log)] = log
    for offset, data in (blocks or {}).items():
        img[offset:offset + len(data)] = data
    return bytes(img)


def _guid_text(raw_le: bytes) -> str:
    return "{" + str(uuid.UUID(bytes_le=raw_le)) + "}"


# -- containers-01: differencing chains that loop, or go on and on ---------------------------------------------

def _count_opens(monkeypatch) -> list:
    opened = []
    real = cli.open_source

    def counting(source, *a, **k):
        opened.append(source)
        return real(source, *a, **k)

    monkeypatch.setattr(cli, "open_source", counting)
    return opened


def test_self_referencing_differencing_vhd_is_refused_at_once(env, tmp_path, monkeypatch):  # noqa: F811
    uid = uuid.uuid4().bytes
    path = tmp_path / "self.vhd"
    path.write_bytes(dynamic_vhd(unique_id=uid, parent_id=uid,
                                 locators=[(b"W2ru", "self.vhd"), (b"W2ku", "A" * 100_000)]))
    opened = _count_opens(monkeypatch)
    with pytest.raises(SystemExit, match="already in this differencing chain") as caught:
        cli.open_any(str(path))
    assert len(opened) <= 2
    assert len(str(caught.value)) < 10_000    # the 100,000-character locator is not repeated level after level


def test_self_referencing_differencing_vhdx_is_refused_at_once(env, tmp_path, monkeypatch):  # noqa: F811
    dwg = uuid.uuid4().bytes_le
    path = tmp_path / "self.vhdx"
    path.write_bytes(vhdx_image(dwg=dwg, locator={"parent_linkage": _guid_text(dwg), "relative_path": "self.vhdx"}))
    opened = _count_opens(monkeypatch)
    with pytest.raises(SystemExit, match="already in this differencing chain"):
        cli.open_any(str(path))
    assert len(opened) <= 2


def test_differencing_chain_depth_is_bounded(env, tmp_path, monkeypatch):  # noqa: F811
    ids = [uuid.uuid4().bytes for _ in range(3)]
    (tmp_path / "c.vhd").write_bytes(dynamic_vhd(unique_id=ids[2]))
    (tmp_path / "b.vhd").write_bytes(dynamic_vhd(unique_id=ids[1], parent_id=ids[2], locators=[(b"W2ru", "c.vhd")]))
    (tmp_path / "a.vhd").write_bytes(dynamic_vhd(unique_id=ids[0], parent_id=ids[1], locators=[(b"W2ru", "b.vhd")]))
    assert cli.open_any(str(tmp_path / "a.vhd")).parent.parent is not None    # a real chain still opens
    monkeypatch.setattr(cli, "MAX_CHAIN", 2)
    with pytest.raises(SystemExit, match="deeper than 2"):
        cli.open_any(str(tmp_path / "a.vhd"))


def test_bat_past_the_end_of_the_file_is_refused():
    # A 4 MiB VHDX declaring 64 TiB would otherwise read (and zero-pad) a 512 MiB BAT.
    with pytest.raises(vhdx.VhdxError, match="BAT .* runs past the end"):
        vhdx.VhdxDisk(io.BytesIO(vhdx_image(size=64 << 40, total=4 * MB, bat_length=512 * MB)))
    data = bytearray(dynamic_vhd())
    struct.pack_into(">I", data, 512 + 28, 0x40000000)        # 2^30 entries: a 4 GiB table in a 5 KiB file
    struct.pack_into(">Q", data, 48, 1 << 40)
    with pytest.raises(vhd.VhdError, match="block table .* runs past the end"):
        vhd.VhdDisk(io.BytesIO(bytes(data)))


# -- containers-02 and -03: LUKS headers that ask for too much ------------------------------------------------

LUKS_PASSPHRASE = "azvhd-test-passphrase"


def _luks(tmp_path, edit=None, binary=None):
    data = bytearray(gzip.open(FIXTURES / "luks2.img.gz").read())
    hdr = struct.unpack_from(">Q", data, 8)[0]
    if edit is not None:
        for at in (0, hdr):
            meta = json.loads(bytes(data[at + 4096:at + hdr]).rstrip(b"\0"))
            edit(meta)
            raw = json.dumps(meta).encode()
            data[at + 4096:at + hdr] = raw.ljust(hdr - 4096, b"\0")
    if binary is not None:
        binary(data)
    reads = []

    class Recording(SubFile):
        def read(self, n=-1):
            out = super().read(n)
            reads.append(len(out))
            return out

    vol = Volume("0", 0, len(data), "LUKS", Recording(io.BytesIO(bytes(data)), 0, len(data)))
    vol.encryption = "luks"
    return vol, reads


def _no_kdf(monkeypatch) -> list:
    import hashlib as hashlib_mod

    from dissect.fve.crypto import argon2

    calls = []
    real = hashlib_mod.pbkdf2_hmac

    def pbkdf2(name, password, salt, iterations, *a):
        calls.append(("pbkdf2", iterations))
        if iterations > 1 << 27:
            raise AssertionError("PBKDF2 ran with the header's hostile iteration count")
        return real(name, password, salt, iterations, *a)

    def argon(*a, **k):
        calls.append(("argon2", a))
        raise AssertionError("Argon2 ran with the header's hostile cost")

    monkeypatch.setattr(hashlib_mod, "pbkdf2_hmac", pbkdf2)
    monkeypatch.setattr(argon2, "hash_secret_raw", argon)
    return calls


def test_luks_pbkdf2_iterations_are_bounded(tmp_path, monkeypatch):
    def hostile(meta):
        meta["keyslots"]["0"]["kdf"]["iterations"] = 2 ** 31 - 1

    vol, _ = _luks(tmp_path, hostile)
    calls = _no_kdf(monkeypatch)
    with pytest.raises(UnlockError, match="PBKDF2 iterations .* refused"):
        unlock(vol, {"passphrase": LUKS_PASSPHRASE})
    assert calls == []


def test_luks_argon2_cost_is_bounded(tmp_path, monkeypatch):
    def hostile(meta):
        meta["keyslots"]["0"]["kdf"] = {"type": "argon2id", "salt": meta["keyslots"]["0"]["kdf"]["salt"],
                                        "time": 4, "memory": 4294967295, "cpus": 4}

    vol, _ = _luks(tmp_path, hostile)
    calls = _no_kdf(monkeypatch)
    with pytest.raises(UnlockError, match="Argon2 .* refused"):
        unlock(vol, {"passphrase": LUKS_PASSPHRASE})
    assert calls == []


def test_luks_costs_real_cryptsetup_settings_can_choose_are_accepted():
    from types import SimpleNamespace as NS

    from cdexp.disk import check_luks_costs

    def meta(kdf):
        return NS(keyslots={"0": NS(af=NS(stripes=4000), key_size=64, kdf=kdf)},
                  digests={"0": NS(type="pbkdf2", iterations=40_000_000)})

    check_luks_costs(meta(NS(type="pbkdf2", iterations=40_000_000)))      # a long --iter-time on a fast machine
    check_luks_costs(meta(NS(type="argon2id", memory=32 << 10, time=600, cpus=4)))   # little memory, many passes
    with pytest.raises(UnlockError, match="Argon2"):
        check_luks_costs(meta(NS(type="argon2id", memory=4 << 20, time=33, cpus=4)))


def test_luks_costs_are_bounded_over_all_key_slots():
    from types import SimpleNamespace as NS

    from cdexp.disk import check_luks_costs

    def slot(kdf):
        return NS(af=NS(stripes=4000), key_size=64, kdf=kdf)

    pbkdf2 = NS(type="pbkdf2", iterations=100_000_000)               # each slot passes alone
    with pytest.raises(UnlockError, match="together"):
        check_luks_costs(NS(keyslots={str(n): slot(pbkdf2) for n in range(32)}, digests={}))
    argon = NS(type="argon2id", memory=4 << 20, time=32, cpus=4)
    with pytest.raises(UnlockError, match="together"):
        check_luks_costs(NS(keyslots={str(n): slot(argon) for n in range(8)}, digests={}))
    check_luks_costs(NS(keyslots={"0": slot(pbkdf2), "1": slot(NS(type="pbkdf2", iterations=2_000_000))},
                        digests={"0": NS(type="pbkdf2", iterations=1_000_000)}))      # two real slots
    for bad in ("4000", 4000.0, True, None):
        with pytest.raises(UnlockError):
            check_luks_costs(NS(keyslots={"0": slot(NS(type="pbkdf2", iterations=bad))}, digests={}))


def test_a_key_slots_own_key_size_is_bounded():
    """PBKDF2 makes a longer key at the whole cost again for each piece: a slot of 64 MiB never came to an end."""
    from types import SimpleNamespace as NS

    from cdexp.disk import LUKS_MAX_KEY, check_luks_costs

    def one(key_size, area, iterations=1000):
        slot = NS(af=NS(stripes=1), key_size=key_size, area=NS(key_size=area), kdf=NS(type="pbkdf2", iterations=iterations))
        return NS(keyslots={"0": slot}, digests={"0": NS(type="pbkdf2", iterations=1000)})

    check_luks_costs(one(32, 64, 100_000_000))
    check_luks_costs(one(LUKS_MAX_KEY, 64))                             # a key of another use, bound to no data
    for sizes in ((64, LUKS_MAX_KEY + 1), (LUKS_MAX_KEY + 1, 64)):
        with pytest.raises(UnlockError, match="declares a key of 1025 bytes"):
            check_luks_costs(one(*sizes))
    with pytest.raises(UnlockError, match="together"):
        check_luks_costs(one(32, LUKS_MAX_KEY, 100_000_000))


def test_an_array_of_more_members_than_linux_has_is_refused():
    """A forged RAID10 with 65,025 copies of each chunk counted through them at every read."""
    from types import SimpleNamespace as NS

    from cdexp.mdraid import MdError, _possible

    def array(level, members):
        return NS(level=level, stripe_size=512, num_disks=members, layout=2)

    for level in (0, 5, 6, 10):
        _possible(array(level, 1920))
        with pytest.raises(MdError, match="1921 members"):
            _possible(array(level, 1921))


def test_luks2_header_size_is_checked_before_dissect_reads_it(tmp_path):
    def both(data):                             # with one copy whole, that one is used (test_luksfix.py)
        second = data.index(b"SKUL\xba\xbe")
        for at in (0, second):
            struct.pack_into(">Q", data, at + 8, 0)
    vol, reads = _luks(tmp_path, binary=both)
    with pytest.raises(UnlockError, match="header size of 0 bytes"):
        unlock(vol, {"passphrase": LUKS_PASSPHRASE})
    assert max(reads, default=0) <= 4096       # not the rest of the volume
    # the first alone: the second is whole, and the volume is opened by it, again without the first's size
    vol, reads = _luks(tmp_path, binary=lambda data: struct.pack_into(">Q", data, 8, 0))
    unlock(vol, {"passphrase": LUKS_PASSPHRASE})
    assert vol.unlocked and max(reads) <= 256 << 10


def test_luks_stripes_are_bounded(tmp_path, monkeypatch):
    def hostile(meta):
        meta["keyslots"]["0"]["af"]["stripes"] = 10 ** 9

    vol, reads = _luks(tmp_path, hostile)
    _no_kdf(monkeypatch)
    with pytest.raises(UnlockError, match="key material .* refused"):
        unlock(vol, {"passphrase": LUKS_PASSPHRASE})
    assert max(reads) <= 64 << 10


def test_luks_fixture_still_unlocks(tmp_path):
    vol, _ = _luks(tmp_path)
    unlock(vol, {"passphrase": LUKS_PASSPHRASE})
    assert vol.unlocked


# -- containers-04 and -05: partition tables dissect can't read whole -------------------------------------------

def _entry(kind, lba, count, boot=0):
    return struct.pack("<B3sB3sII", boot, b"\0\0\0", kind, b"\0\0\0", lba, count)


def _mbr(entries) -> bytearray:
    sector = bytearray(512)
    for i, e in enumerate(entries):
        sector[446 + 16 * i:462 + 16 * i] = e
    sector[510:512] = b"\x55\xaa"
    return sector


def test_gpt_with_an_impossible_entry_array_is_refused_quickly(tmp_path):
    img = bytearray(4 * MB)
    img[0:512] = _mbr([_entry(0xEE, 1, 8191)])
    header = bytearray(512)
    header[0:8] = b"EFI PART"
    struct.pack_into("<IIIIQQQQ16sQII", header, 8, 0x10000, 92, 0, 0, 1, 8191, 34, 8158, bytes(16), 2,
                     0xFFFFFFFF, 0)
    img[512:1024] = header
    struct.pack_into("<16s16sQQ", img, 1024, b"\x11" * 16, b"\x22" * 16, 34, 100)
    path = tmp_path / "gpt.img"
    path.write_bytes(img)
    from dissect.volume.disk.schemes import gpt

    from cdexp import partfix

    partfix.patch()
    with at_most(2_000, partfix, gpt):     # a count, not a time: the array refused, not its 4 billion entries read
        vols = volumes(open_source(str(path)), detect=False)
    assert len(vols) == 1 and "4294967295 entries of 0 bytes" in vols[0].description


START = 2048


def _fat_disk(tmp_path, name, extra_entries=(), sectors=None) -> list:
    fat = gzip.open(FIXTURES / "floppy-1440.img.gz").read()
    count = len(fat) // 512
    tail = START + count + 8
    img = bytearray((tail + 256) * 512)
    img[0:512] = _mbr([_entry(0x01, START, count)] + [e(tail) for e in extra_entries])
    img[START * 512:START * 512 + len(fat)] = fat
    for lba, data in (sectors or (lambda t: {}))(tail).items():
        img[lba * 512:lba * 512 + 512] = data
    path = tmp_path / f"{name}.img"
    path.write_bytes(img)
    return volumes(open_source(str(path)))


def test_a_readable_mbr_is_listed_as_before(tmp_path):
    vols = _fat_disk(tmp_path, "baseline")
    assert [(v.label, v.description, v.fs_type) for v in vols] == [("0", "type=0x01 (MBR: FAT12)", "fat")]


@pytest.mark.parametrize("name,extra,sectors", [
    ("bsd", [lambda t: _entry(0xA5, t, 8)], None),
    ("ee", [lambda t: _entry(0xEE, t, 8)], None),
    ("ebr-self", [lambda t: _entry(0x05, t, 64)], lambda t: {t: _mbr([_entry(0x05, 0, 64)])}),
    ("ebr-dag", [lambda t: _entry(0x05, t, 64)],
     lambda t: {t: _mbr([_entry(0x05, 1, 8)] * 4), t + 1: _mbr([_entry(0x05, 2, 8)] * 4), t + 2: _mbr([])}),
])
def test_one_stray_mbr_entry_does_not_hide_the_partitions(tmp_path, name, extra, sectors):
    vols = _fat_disk(tmp_path, name, extra, sectors)
    fat = [v for v in vols if v.fs_type == "fat"]
    assert fat and fat[0].offset == START * 512
    assert all("not fully readable" in v.description for v in vols)


def test_an_ebr_chain_ended_by_an_empty_link_is_read_whole(tmp_path):
    """HTC phones end the extended chain with a type-5 link of start 0 and length 0 (NIST CFReDS's HTC One XL and One
    Mini chip-offs). Linux skips an entry of no sectors; read as a link, it led back to the first EBR, so the chain
    was called a loop and its last partitions (an 11.4 GB userdata) were not listed."""
    vols = _fat_disk(tmp_path, "htc", [lambda t: _entry(0x05, t, 64)],
                     lambda t: {t: _mbr([_entry(0x83, 1, 8), _entry(0x05, 16, 16)]),
                                t + 16: _mbr([_entry(0x83, 1, 8), _entry(0x05, 0, 0)])})
    assert [v.description for v in vols][1:] == ["type=0x83 (MBR: Linux)", "type=0x83 (MBR: Linux)"]
    assert not any("not fully readable" in v.description for v in vols)


def test_a_gpt_whose_protective_entry_starts_at_lba_0_is_read_at_lba_1(tmp_path):
    """The UEFI specification puts the GPT header at LBA 1; a ZTE Z970 chip-off (NIST CFReDS) has its protective MBR
    entry at LBA 0, where dissect looked for the header, so the disk showed no partitions at all."""
    fat = gzip.open(FIXTURES / "floppy-1440.img.gz").read()
    img = bytearray((START + len(fat) // 512 + 64) * 512)
    img[0:512] = _mbr([_entry(0xEE, 0, 0xFFFFFFFF)])
    header = bytearray(512)
    header[0:8] = b"EFI PART"
    struct.pack_into("<IIIIQQQQ16sQII", header, 8, 0x10000, 92, 0, 0, 1, len(img) // 512 - 1, 34,
                     len(img) // 512 - 34, bytes(16), 2, 128, 128)
    img[512:1024] = header
    struct.pack_into("<16s16sQQQ72s", img, 1024, b"\xa2\xa0\xd0\xeb\xe5\xb9\x33\x44\x87\xc0\x68\xb6\xb7\x26\x99\xc7",
                     b"\x01" * 16, START, START + len(fat) // 512 - 1, 0, "userdata".encode("utf-16-le"))
    img[START * 512:START * 512 + len(fat)] = fat
    path = tmp_path / "zte.img"
    path.write_bytes(img)
    vols = volumes(open_source(str(path)))
    assert [(v.offset, v.fs_type) for v in vols] == [(START * 512, "fat")]
    assert "userdata" in vols[0].description and "GPT read at LBA 1" in vols[0].description


@pytest.mark.parametrize("offset,magic,name", [(1024, struct.pack("<I", 0xF2F52010), "F2FS"),
                                               (1024, struct.pack("<I", 0xE0F5E1E2), "EROFS"),
                                               (0, b"hsqs", "SquashFS"), (0x10040, b"_BHRfS_M", "Btrfs"),
                                               (0x10034, b"ReIsEr2Fs\0", "ReiserFS 3.6"),
                                               (0x10034, b"ReIsErFs\0", "ReiserFS 3.5"),
                                               (0x2034, b"ReIsErFs\0", "original layout"),
                                               (0x10000, b"ReIsEr4\0", "Reiser4")])
def test_a_file_system_recognised_but_not_read_is_named(tmp_path, offset, magic, name):
    """Moto-E's userdata (NIST CFReDS) is F2FS: the volume said nothing at all before."""
    data = bytearray(1 * MB)
    data[offset:offset + len(magic)] = magic
    path = tmp_path / "fs.img"
    path.write_bytes(data)
    vol, = volumes(open_source(str(path)))
    assert vol.fs_type is None and f"{name}" in vol.description and "recognised by its superblock" in vol.description


# -- containers-06: VSS block chains that loop -------------------------------------------------------------------

def test_vss_catalog_naming_itself_ends(tmp_path):
    from dissect.volume.vss import VSS_IDENTIFIER

    data = bytearray(gzip.open(FIXTURES / "ntfs-meta.img.gz").read())
    catalog = 0xF00000
    assert len(data) > catalog + 0x4000
    data[0x1E00:0x1E00 + 56] = VSS_IDENTIFIER + struct.pack("<IIQQQQ", 1, 1, 0, 0, 0, catalog)
    data[catalog:catalog + 48] = VSS_IDENTIFIER + struct.pack("<IIQQQ", 1, 2, 0, catalog, catalog)
    result = {}
    worker = threading.Thread(target=lambda: result.update(found=shadow_copies(SubFile(io.BytesIO(bytes(data)), 0,
                                                                                         len(data)))), daemon=True)
    worker.start()
    worker.join(10)
    assert result.get("found") == []


# -- containers-07: negative positions --------------------------------------------------------------------------

def test_negative_positions_are_refused():
    window = SubFile(io.BytesIO(b"M" * MB + b"V" * MB), MB, MB)
    with pytest.raises(OSError):
        window.seek(-512 << 10)
    window.seek(10)
    with pytest.raises(OSError):
        window.seek(-11, io.SEEK_CUR)
    for container in (vhd.VhdDisk(io.BytesIO(dynamic_vhd())), vhdx.VhdxDisk(io.BytesIO(vhdx_image())),
                      parts.ConcatDisk([SubFile(io.BytesIO(b"a" * 512), 0, 512)] * 2, ["a", "b"])):
        with pytest.raises(OSError):
            container.seek(-512)


# -- containers-08: the detached LUKS header file ------------------------------------------------------------------

def test_detached_header_read_is_bounded(monkeypatch):
    asked = []

    class Huge(io.RawIOBase):
        def read(self, n=-1):
            asked.append(n)
            if n is None or n < 0 or n > 1 << 30:
                raise AssertionError("the whole 1 TiB file was read")
            return b"LUKS\xba\xbe" + bytes(n - 6)

    class FS:
        def get(self, path):
            return type("Entry", (), {"open": lambda self: Huge()})()

    monkeypatch.setattr(disk_mod, "detect_filesystem", lambda fh: ("ext", FS()))
    vol = Volume("1", 0, 256 * MB, "boot", io.BytesIO())
    with pytest.raises(UnlockError, match="larger than 256 MiB"):
        disk_mod.read_detached_header([vol], "1:/luks/osluksheader")
    assert asked and all(0 < n <= disk_mod.MAX_DETACHED_HEADER + 1 for n in asked)


# -- containers-09: Storage Spaces metadata ---------------------------------------------------------------------------

def test_spaces_part_counts_do_not_allocate_gigabytes():
    meta = bytearray(MB)
    meta[:8] = b"SPACEDB "
    meta[4096:4100] = b"SDBC"
    for k in range(4000):
        at = 4608 + 64 * k
        meta[at:at + 4] = b"SDBB"
        struct.pack_into(">IIHH", meta, at + 4, k, k, 0, 0xFFFF)
    tracemalloc.start()
    try:
        spaces.parse_member(io.BytesIO(bytes(meta)))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 64 * MB


def test_spaces_gpt_entry_size_is_checked():
    reads = []

    class Space:
        pos = 0

        def seek(self, offset, whence=0):
            self.pos = offset

        def read(self, n):
            reads.append(n)
            if self.pos == 512:
                return b"EFI PART".ljust(72, b"\0") + struct.pack("<QII", 2, 128, 0x80000000)[:20]
            return bytes(min(n, 1 << 20))

    assert spaces._looks_valid(Space()) is False
    assert max(reads) <= 64 << 10


# -- containers-10: a BAT entry past the end of the file -----------------------------------------------------------

def test_data_block_past_the_end_is_an_oserror():
    bad = vhd.VhdDisk(io.BytesIO(dynamic_vhd(bat=[0x7FFFFF00, 0xFFFFFFFF])))
    bad.seek(0)
    with pytest.raises(OSError, match="short read"):
        bad.read(4096)
    badx = vhdx.VhdxDisk(io.BytesIO(vhdx_image(bat={0: (1000 << 20) | vhdx.FULLY_PRESENT})))
    with pytest.raises(OSError, match="short read"):
        badx.read(4096)
    with pytest.raises(vhd.VhdError):        # still the module's own error for callers that catch that
        bad.seek(0)
        bad.read(4096)


# -- containers-11 and -12: where a parent may be, and which parent is accepted ------------------------------------

def test_absolute_and_non_local_parent_locators_are_not_followed():
    for rel in ("/etc/hosts", "C:\\VMs\\base.vhd", "\\\\server\\share\\base.vhd"):
        assert vhd.relative_candidate("/evidence/child.vhd", rel) is None
    assert vhd.relative_candidate("gcp://project/zone/vm", "base.vhd") is None
    assert vhd.relative_candidate("/evidence/child.vhd", "..\\base\\base.vhd") == os.path.normpath("/base/base.vhd")
    assert vhd.relative_candidate("https://h/c/child.vhd?sig=x", "base.vhd") == "https://h/c/base.vhd?sig=x"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
def test_a_parent_that_is_not_a_regular_file_is_not_opened(env, tmp_path):  # noqa: F811
    os.mkfifo(tmp_path / "fifo1")
    (tmp_path / "child.vhd").write_bytes(dynamic_vhd(parent_id=uuid.uuid4().bytes, locators=[(b"W2ru", "fifo1")]))
    result = {}

    def run():
        try:
            cli.open_any(str(tmp_path / "child.vhd"))
        except SystemExit as exc:
            result["error"] = str(exc)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(10)
    if worker.is_alive():      # unblock the open() the old code is stuck in
        with open(tmp_path / "fifo1", "wb"):
            pass
    assert "not a regular file" in result.get("error", "")


def test_vhdx_without_parent_linkage_is_refused(env, tmp_path):  # noqa: F811
    (tmp_path / "other.vhdx").write_bytes(vhdx_image(dwg=uuid.uuid4().bytes_le))
    (tmp_path / "child.vhdx").write_bytes(vhdx_image(locator={"relative_path": "other.vhdx"}))
    with pytest.raises(SystemExit, match="no parent_linkage"):
        cli.open_any(str(tmp_path / "child.vhdx"))


# -- containers-13 and -14: the VHDX log ----------------------------------------------------------------------------

def _log_entry(guid: bytes, seq: int, descriptors: list, data_sectors: list, length: int) -> bytearray:
    e = bytearray(length)
    e[0:4] = b"loge"
    struct.pack_into("<IIQI", e, 8, length, 0, seq, len(descriptors))
    e[32:48] = guid
    struct.pack_into("<QQ", e, 48, 6 * MB, 6 * MB)
    for i, d in enumerate(descriptors):
        e[64 + 32 * i:96 + 32 * i] = d
    for i, sector in enumerate(data_sectors):
        at = 4096 * (1 + i)
        e[at:at + 4] = b"data"
        struct.pack_into("<I", e, at + 4, seq >> 32)
        e[at + 8:at + 4092] = sector[8:4092]
        struct.pack_into("<I", e, at + 4092, seq & 0xFFFFFFFF)
    _crc(e, 0, length)
    return e


def test_log_zero_ranges_are_not_materialized():
    guid = uuid.uuid4().bytes_le
    zero = b"zero" + bytes(4) + struct.pack("<QQQ", 64 << 20, 8 * MB, 1)
    log = bytearray(MB)
    log[0:4096] = _log_entry(guid, 1, [zero], [], 4096)
    disk = vhdx.VhdxDisk(io.BytesIO(vhdx_image(log=bytes(log), log_guid=guid)))
    assert disk.log_replayed == 1
    assert disk.overlay.zeros == [(8 * MB, 8 * MB + (64 << 20))] and not disk.overlay.sectors
    assert disk.overlay.read_at(8 * MB + 4000, 200) == bytes(200)
    unaligned = b"zero" + bytes(4) + struct.pack("<QQQ", 100, 8 * MB, 1)
    log[0:4096] = _log_entry(guid, 1, [unaligned], [], 4096)
    with pytest.raises(vhdx.VhdxError, match="no valid log sequence"):
        vhdx.VhdxDisk(io.BytesIO(vhdx_image(log=bytes(log), log_guid=guid)))


def test_log_entry_longer_than_the_log_is_dropped_at_once():
    guid = uuid.uuid4().bytes_le
    log = bytearray(MB)
    at = MB - 4096
    log[at:at + 4] = b"loge"
    struct.pack_into("<IIQI", log, at + 8, 64 << 20, 0, 1, 0)
    log[at + 32:at + 48] = guid
    with pytest.raises(vhdx.VhdxError, match="no valid log sequence"):
        vhdx.VhdxDisk(io.BytesIO(vhdx_image(log=bytes(log), log_guid=guid)))


def test_a_log_entry_longer_than_the_log_is_not_valid_with_its_crc_right():
    """The CRC refuses the entry above as well, so that test passes with no check of the length. Here the CRC is right:
    an entry of 8 KiB in a log of 4 KiB, whose bytes are the log's twice over, its CRC field covered by its own CRC the
    second time. It is refused for claiming more than the log has."""
    guid = uuid.uuid4().bytes_le

    def crc_of(entry: bytes, crc: int) -> int:
        """The CRC of the entry read round the log, the first copy's field zeroed and `crc` in the second's."""
        return crc32c(entry[:4] + bytes(4) + entry[8:] + entry[:4] + struct.pack("<I", crc) + entry[8:])

    for spare in range(64):                     # some have no CRC that fits itself: another byte, then
        entry = bytearray(4096)
        entry[0:4] = b"loge"
        struct.pack_into("<IIQI", entry, 8, 8192, 0, 1, 0)          # its tail is itself; no descriptors
        entry[32:48] = guid
        entry[4095] = spare
        # a CRC is linear in the bits it covers: the one that fits itself solves 32 equations of 32 bits
        base, rows = crc_of(entry, 0), {}
        for bit in range(32):
            row = (crc_of(entry, 1 << bit) ^ base ^ (1 << bit), 1 << bit)
            while row[0] and row[0].bit_length() in rows:
                other = rows[row[0].bit_length()]
                row = (row[0] ^ other[0], row[1] ^ other[1])
            if row[0]:
                rows[row[0].bit_length()] = row
        left, crc = base, 0
        while left and left.bit_length() in rows:
            row = rows[left.bit_length()]
            left, crc = left ^ row[0], crc ^ row[1]
        if not left:
            break
    struct.pack_into("<I", entry, 4, crc)
    assert vhdx._crc_ok(entry + entry)                              # what is read of it, were it taken
    image = bytearray(vhdx_image(log=bytes(entry), log_guid=guid))
    for at in (64 << 10, 128 << 10):
        struct.pack_into("<I", image, at + 0x44, 4096)              # the log's length, in both headers
        _crc(image, at, 4096)
    with pytest.raises(vhdx.VhdxError, match="no valid log sequence"):
        vhdx.VhdxDisk(io.BytesIO(bytes(image)))


def test_sector_bitmaps_are_read_through_the_log():
    parent_dwg = uuid.uuid4().bytes_le
    parent = vhdx.VhdxDisk(io.BytesIO(vhdx_image(dwg=parent_dwg, bat={0: (4 << 20) | vhdx.FULLY_PRESENT},
                                                 blocks={4 * MB: b"P" * MB})))
    chunk_ratio = (1 << 23) * 512 // MB
    guid = uuid.uuid4().bytes_le
    seq = 0x100000002
    bitmap = bytearray(4096)
    bitmap[0] = 0x01                                   # the log says: sector 0 is the child's
    leading, = struct.unpack_from("<Q", bitmap, 0)
    desc = b"desc" + bytes(bitmap[4092:4096]) + struct.pack("<QQQ", leading, 5 * MB, seq)
    log = bytearray(MB)
    log[0:8192] = _log_entry(guid, seq, [desc], [bytes(bitmap)], 8192)
    child = vhdx.VhdxDisk(io.BytesIO(vhdx_image(
        locator={"parent_linkage": _guid_text(parent_dwg)}, log=bytes(log), log_guid=guid,
        bat={0: (4 << 20) | vhdx.PARTIALLY_PRESENT, chunk_ratio: (5 << 20) | vhdx.SB_PRESENT},
        blocks={4 * MB: b"C" * MB})), parent=parent)
    assert child.log_replayed == 1
    assert child.read(1024) == b"C" * 512 + b"P" * 512


# -- containers-15: DMG chunks that declare gigabytes ----------------------------------------------------------------

def _dmg(kind, sectors, stored=b"A" * 512) -> io.BytesIO:
    mish = bytearray(0xCC + 40 * 2)
    mish[:4] = b"mish"
    struct.pack_into(">QQQ", mish, 8, 0, sectors, 0)
    struct.pack_into(">I", mish, 0xC8, 2)
    struct.pack_into(">IIQQQQ", mish, 0xCC, kind, 0, 0, sectors, 0, len(stored))
    struct.pack_into(">IIQQQQ", mish, 0xCC + 40, udif.END, 0, sectors, 0, len(stored), 0)
    plist = plistlib.dumps({"resource-fork": {"blkx": [{"Name": "x", "Data": bytes(mish)}]}})
    koly = bytearray(512)
    koly[:4] = b"koly"
    struct.pack_into(">II", koly, 0x38, 1, 1)
    struct.pack_into(">QQ", koly, 0xD8, len(stored), len(plist))
    struct.pack_into(">Q", koly, 0x1EC, sectors)
    return io.BytesIO(stored + plist + bytes(koly))


def test_dmg_raw_chunk_is_held_to_the_chunk_limit():
    image = udif.UdifDisk(_dmg(udif.RAW, 1 << 21))       # 1 GiB declared, 512 bytes stored
    with pytest.raises(udif.UdifError, match="refused"):
        image.read(16)


def test_dmg_zero_chunk_is_served_without_building_it():
    image = udif.UdifDisk(_dmg(udif.ZERO, 1 << 21, b""))
    tracemalloc.start()
    try:
        image.seek((1 << 30) - 8)
        assert image.read(16) == bytes(8)
        image.seek(0)
        assert image.read(4096) == bytes(4096)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 8 * MB


# -- containers-17: floppy sectors padded to the track's largest ------------------------------------------------------

def test_imd_padding_counts_toward_the_limit():
    out = bytearray(b"IMD 1.18: test\r\n\x1a")
    for t in range(5):           # 5 tracks x 255 sectors padded to 65535 bytes: 80 MiB from 10 KiB
        out += bytes([0, t, 0, 255, 0xFF]) + bytes(range(255))
        out += struct.pack("<255H", 65535, *[0] * 254)
        out += b"\x02\x41" + bytes(254)
    with pytest.raises(floppy.FloppyError, match="64 MiB"):
        floppy.read_imd(bytes(out))


# -- containers-18, -19 and -20: split sets ---------------------------------------------------------------------------

def test_split_set_cache_identity_includes_where_the_parts_are(tmp_path, monkeypatch):
    paths = {}
    for case, fill in (("caseA", b"A"), ("caseB", b"B")):
        folder = tmp_path / case
        folder.mkdir()
        for n in (1, 2):
            (folder / f"disk.00{n}").write_bytes(fill * 269)
        monkeypatch.chdir(folder)
        disks = [open_source(f"disk.00{n}") for n in (1, 2)]
        paths[case] = parts.ConcatDisk(disks, ["disk.001", "disk.002"], cache_root=tmp_path / "cache").cache_path
    assert paths["caseA"] != paths["caseB"]


def _cab(set_id: int, number: int, nxt: str | None = None, prev: str | None = None) -> bytes:
    flags = (1 if prev else 0) | (2 if nxt else 0)
    head = bytearray(36)
    head[0:4] = b"MSCF"
    struct.pack_into("<HHH", head, 30, flags, set_id, number)
    if prev:
        head += prev.encode() + b"\0\0"
    if nxt:
        head += nxt.encode() + b"\0\0"
    return bytes(head) + bytes(200)


def test_cabinet_set_stops_at_a_loop_and_at_another_set(tmp_path):
    (tmp_path / "a.cab").write_bytes(_cab(7, 0, nxt="a.cab"))
    assert parts.discover(str(tmp_path / "a.cab")) is None
    (tmp_path / "s1.cab").write_bytes(_cab(7, 0, nxt="s2.cab"))
    (tmp_path / "s2.cab").write_bytes(_cab(7, 1, prev="s1.cab", nxt="s3.cab"))
    (tmp_path / "s3.cab").write_bytes(_cab(8, 2, prev="s2.cab"))           # another set's cabinet
    assert parts.discover(str(tmp_path / "s1.cab")) == [str(tmp_path / "s1.cab"), str(tmp_path / "s2.cab")]


def test_split_set_discovery_over_http_is_audited(tmp_path):
    served = tmp_path / "served"
    served.mkdir()
    for n in (1, 2):
        (served / f"img.00{n}").write_bytes(bytes([n]) * 1024)

    class Directory(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_HEAD(self):
            path = served / urlsplit(self.path).path.rsplit("/", 1)[-1]
            if not path.is_file():
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(path.stat().st_size))
            self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Directory)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    cache = tmp_path / "cache"
    try:
        found = parts.discover(f"http://127.0.0.1:{server.server_port}/d/img.001?sig=SECRET", cache_dir=cache)
    finally:
        server.shutdown()
        server.server_close()
    assert [f.rsplit("/", 1)[-1].split("?")[0] for f in found] == ["img.001", "img.002"]
    audits = list(cache.glob("*/audit.jsonl"))      # the sibling found (the first part is opened later, as usual)
    lines = [json.loads(line) for line in audits[0].read_text(encoding="utf-8").splitlines()] if len(audits) == 1 else []
    assert lines[0]["event"] == "session" and lines[1]["method"] == "HEAD"     # the build first, then the requests
    assert json.loads((audits[0].parent / "source.json").read_text(encoding="utf-8"))["url"].endswith("/d/img.002")
    failed = [json.loads(line) for line in (cache / "unopened-requests.jsonl").read_text(encoding="utf-8").splitlines()]
    assert failed and failed[0]["url"].split("?")[0].endswith("/d/img.003") and "SECRET" not in json.dumps(failed)


def test_remote_and_inner_disks_refuse_negative_positions():
    from cdexp.blob import RemoteDisk
    from cdexp.inner import InnerDisk

    remote = RemoteDisk.__new__(RemoteDisk)      # the file-object half only: no network (3.11 refuses object.__new__)
    remote._pos, remote.size, remote.store, remote.audit = 0, 4096, None, None
    inner = InnerDisk(io.BytesIO(b"x" * 4096), 4096, None, None, [], 1, "/a.vhd", "a.vhd")
    for stream in (remote, inner):
        with pytest.raises(OSError):
            stream.seek(-1)
        stream.seek(100)
        with pytest.raises(OSError):
            stream.seek(-101, io.SEEK_CUR)
        assert stream.tell() == 100                  # a refused seek leaves the position alone
        assert stream.seek(-96, io.SEEK_END) == 4000


def test_every_seek_in_cdexp_refuses_a_negative_position():
    """Each file object's seek goes through seeking.position, checks itself, or hands over to one that does."""
    import ast
    import pathlib

    import cdexp

    unguarded = []
    for path in pathlib.Path(cdexp.__file__).parent.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.FunctionDef) and node.name == "seek":
                body = ast.unparse(node)
                if not any(mark in body for mark in ("seeking.position(", "EINVAL", ".seek(offset, whence)")):
                    unguarded.append(f"{path.name}:{node.lineno}")
    assert unguarded == []


def _apm_disk(tmp_path, name, block: int, count: int | None = None):
    """A disk with an Apple partition map in `block`-byte blocks (a driver descriptor, then the map) and the FAT floppy
    as its second partition: as an iPod is laid out (NPS's 2009 iPod160: 4096-byte blocks, its HFS+ volume second)."""
    fat = gzip.open(FIXTURES / "floppy-1440.img.gz").read()
    start = 64 * 4096 // block                      # the volume at byte 262144, as on that iPod
    img = bytearray(start * block + len(fat) + block)
    img[0:8] = struct.pack(">2sHI", b"ER", block, len(img) // block)

    def entry(n, first, blocks, kind, label):
        e = bytearray(512)
        struct.pack_into(">2sHIII32s32s", e, 0, b"PM", 0, count or 2, first, blocks, label, kind)
        img[n * block:n * block + 512] = e

    entry(1, 1, 63 * 4096 // block, b"Apple_partition_map", b"partition map")
    entry(2, start, -(-len(fat) // block), b"Apple_HFS", b"disk")
    img[start * block:start * block + len(fat)] = fat
    path = tmp_path / f"{name}.img"
    path.write_bytes(img)
    return volumes(open_source(str(path)))


@pytest.mark.parametrize("block", [512, 4096])
def test_an_apple_partition_map_is_read_in_its_own_block_size(tmp_path, block):
    """dissect.volume read the entries after the first 512 bytes apart and placed partitions in 512-byte blocks: on an
    iPod (4096-byte blocks) the second entry was garbage and its volume was not found."""
    vols = _apm_disk(tmp_path, f"apm{block}", block)
    assert [(v.label, v.offset, v.fs_type) for v in vols] == [("0", block, None), ("1", 262144, "fat")]
    assert "type=Apple_HFS disk" in vols[1].description


def test_an_apple_partition_map_with_billions_of_entries_is_refused_quickly(tmp_path):
    vols = _apm_disk(tmp_path, "apm-count", 4096, count=0xFFFFFFFF)
    assert len(vols) == 1 and "4294967295 entries" in vols[0].description


def test_a_window_inside_a_set_of_parts_is_not_that_set():
    """The engineering review's D-519 (2026-12-15): boundaries_of measured a set's parts from a window inside it (an
    archive in a partition of a split disk image), so the parts before it began at negative offsets: a split zip's
    disks shifted and a cabinet opened at a negative base. Those parts are the disk image's, not the archive's: a
    window that does not start at the set's start gives None. The set itself, or a window at its start, keeps them."""
    import types

    from cdexp import parts
    from cdexp.disk import SubFile

    concat = types.SimpleNamespace(boundaries=[(0, 100), (100, 100), (200, 100)])
    assert parts.boundaries_of(SubFile(concat, 0, 300)) == [(0, 100), (100, 100), (200, 100)]
    assert parts.boundaries_of(SubFile(concat, 150, 100)) is None
    assert parts.boundaries_of(SubFile(SubFile(concat, 100, 200), 0, 200)) is None
