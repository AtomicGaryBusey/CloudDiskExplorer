"""cdexp's volume list against `sfdisk --json`, on MBR and GPT tables made here from fixed seeds. Skipped where sfdisk
is missing. CDEXP_PARTITION_TOOLS_CASES=N makes N tables of each kind (the default is a few dozen); a failure shows
its `seed`. Only plain files made here are read.

The two are compared as places and sizes (and, for GPT, names, types and the order). Where they are known to differ,
each table carries the difference's name in `known`, and the comparison allows it, in either direction, so that a
change in cdexp that ends a difference does not fail here:

- entry-type-zero: an MBR entry of type 0 with a size is listed by sfdisk; cdexp lists it only where its place is on
  the disk, and names it otherwise
- extra-record-entry: sfdisk lists one data entry per extended boot record, cdexp every one
"""

from __future__ import annotations

import collections
import json
import os
import random
import shutil
import struct
import subprocess
import uuid
import zlib

import pytest

from cdexp import disk
from cdexp.blob import LocalDisk

CASES = int(os.environ.get("CDEXP_PARTITION_TOOLS_CASES", "0")) or 40
SECTOR = 512
SECTORS = 8192
EXTENDED = (0x05, 0x0F, 0x85)
# not extended, not empty, not GPT's protective type, and none that holds a BSD disklabel
PLAIN_TYPES = [t for t in range(1, 256) if t not in (*EXTENDED, 0xEE, 0xA5, 0xA6, 0xA9, 0x6C)]


def _sfdisk(path) -> list[dict]:
    done = subprocess.run(["sfdisk", "--json", str(path)], capture_output=True, timeout=60,
                          env={"PATH": os.environ.get("PATH", ""), "LC_ALL": "C.UTF-8"})
    out = done.stdout.decode("utf-8")
    assert done.returncode == 0 and "{" in out, done.stderr[-500:]
    return json.loads(out[out.index("{"):])["partitiontable"].get("partitions", [])


def _cdexp(path) -> list:
    image = LocalDisk(path)
    try:
        return [v for v in disk.volumes(image, detect=False)]
    finally:
        image.close()


def _write(path, chunks: dict[int, bytes]) -> None:
    with open(path, "wb") as fh:
        fh.truncate(SECTORS * SECTOR)
        for sector, data in chunks.items():
            fh.seek(sector * SECTOR)
            fh.write(data)


def _record(entries: list, signature: bool = True) -> bytes:
    raw = bytearray(SECTOR)
    for slot, entry in enumerate(entries):
        if entry:
            boot, kind, first, count = entry
            struct.pack_into("<B3xB3xII", raw, 446 + 16 * slot, boot, kind, first, count)
    if signature:
        raw[510:512] = b"\x55\xaa"
    return bytes(raw)


def _mbr(rng) -> tuple[dict, set, dict]:
    """(sectors to write, names of the known differences, what each of them is about)."""
    known: set[str] = set()
    about = {"zero": set(), "extra": set()}
    slots: list = [None] * 4

    def data(first_from: int, first_to: int):
        first = rng.randrange(first_from, first_to)
        count = rng.choice([rng.randrange(1, 200), rng.randrange(1, 200), rng.randrange(1, 3 * SECTORS)])
        return rng.choice([0, 0x80]), rng.choice(PLAIN_TYPES), first, count

    free = rng.sample(range(4), 4)
    for _ in range(rng.randrange(1, 4)):
        slot = free.pop()
        slots[slot] = data(1, SECTORS + 500)
        if rng.random() < 0.1:
            boot, _, first, count = slots[slot]
            slots[slot] = (boot, 0, first, count)
            known.add("entry-type-zero")
            about["zero"].add((first * SECTOR, count * SECTOR))
    chunks = {}
    if rng.random() < 0.7:
        base = rng.randrange(1024, 2048)
        places = [base] + rng.sample(range(base + 16, SECTORS - 16, 16), rng.randrange(0, 8))   # in any order
        slots[free.pop()] = (0, rng.choice(EXTENDED), base, SECTORS - base)
        for n, here in enumerate(places):
            entries: list = [None] * 4
            boot, kind, first, count = data(1, 8)
            entries[0] = (boot, kind, first, count)
            if rng.random() < 0.1:
                boot, kind, first, count = data(8, 15)
                entries[2] = (boot, kind, first, count)
                known.add("extra-record-entry")
                about["extra"].add(((here + first) * SECTOR, count * SECTOR))
            if n + 1 < len(places):
                entries[1] = (0, rng.choice(EXTENDED), places[n + 1] - base, 16)
            if rng.random() < 0.1:
                entries[0], entries[1] = entries[1], entries[0]            # the link in the first slot
            signature = rng.random() >= 0.05
            if not signature:
                known.add("record-unsigned")            # said by both, and its entries listed
            chunks[here] = _record(entries, signature)
        if rng.random() < 0.05:
            known.add("link-outside")                   # what can be read is listed by both
            slot = next(i for i, e in enumerate(slots) if e and e[1] in EXTENDED)
            slots[slot] = (0, slots[slot][1], SECTORS + rng.randrange(1, 5000), 100)
    if not any(e for e in slots if e and e[1]):
        slots[free.pop()] = data(1, SECTORS)
    chunks[0] = _record(slots)
    return chunks, known, about


def test_mbr_tables_against_sfdisk(tmp_path):
    if shutil.which("sfdisk") is None:
        pytest.skip("no sfdisk here")
    for seed in range(CASES):
        chunks, known, about = _mbr(random.Random(seed))
        path = tmp_path / "mbr.img"
        _write(path, chunks)
        theirs = collections.Counter(
            (p["start"] * SECTOR, p["size"] * SECTOR) for p in _sfdisk(path)
            if int(p["type"], 16) not in EXTENDED and p["size"])
        ours = collections.Counter((v.offset, v.size) for v in _cdexp(path) if ":" not in v.label)
        del ours[(0, SECTORS * SECTOR)]                                    # the whole disk is no partition
        missing, extra = theirs - ours, ours - theirs
        if not +ours and all(offset >= SECTORS * SECTOR for offset, _ in missing):
            missing = {}                                # no entry starts on the disk: named, taken for boot code
        assert set(missing) <= about["zero"], (seed, known, sorted(missing), sorted(extra))
        assert set(extra) <= about["extra"], (seed, known, sorted(missing), sorted(extra))


def _gpt(rng) -> dict:
    size = rng.choice([128, 128, 128, 256, 512])
    count = rng.choice([4, 8, 56, 128, 128, 200, 512])
    array = rng.choice([2, 2, 2, 34, 500])
    blocks = (count * size + SECTOR - 1) // SECTOR
    first_usable, last_usable = array + blocks, SECTORS - blocks - 2
    table = bytearray(count * size)
    for slot in rng.sample(range(count), rng.randrange(1, min(count, 9) + 1)):
        first = rng.randrange(first_usable, last_usable)
        last = rng.choice([min(last_usable, first + rng.randrange(0, 300)), rng.randrange(first, last_usable + 1)])
        name = "".join(rng.choice("abc XYZ09-_éλ日🙂") for _ in range(rng.randrange(0, 19)))
        struct.pack_into("<16s16sQQQ72s", table, slot * size, uuid.UUID(int=rng.getrandbits(128) | 1).bytes_le,
                         uuid.UUID(int=rng.getrandbits(128)).bytes_le, first, last, rng.getrandbits(64),
                         name.encode("utf-16-le")[:72])

    def header(here: int, other: int, at: int) -> bytes:
        raw = bytearray(92)
        struct.pack_into("<8sIIIIQQQQ16sQIII", raw, 0, b"EFI PART", 0x10000, 92, 0, 0, here, other, first_usable,
                         last_usable, b"D" * 16, at, count, size, zlib.crc32(bytes(table)))
        struct.pack_into("<I", raw, 16, zlib.crc32(bytes(raw)))
        return bytes(raw)

    end = SECTORS - 1 - blocks
    return {0: _record([(0, 0xEE, 1, SECTORS - 1)]), 1: header(1, SECTORS - 1, array), array: bytes(table),
            end: bytes(table), SECTORS - 1: header(SECTORS - 1, 1, end)}


def test_gpt_tables_against_sfdisk(tmp_path):
    if shutil.which("sfdisk") is None:
        pytest.skip("no sfdisk here")
    for seed in range(CASES):
        path = tmp_path / "gpt.img"
        _write(path, _gpt(random.Random(seed)))
        theirs = [(p["start"] * SECTOR, p["size"] * SECTOR, p["type"].lower(), p.get("name", "")) for p in _sfdisk(path)]
        ours = _cdexp(path)
        assert [(v.offset, v.size) for v in ours] == [t[:2] for t in theirs], seed
        for volume, (_, _, kind, name) in zip(ours, theirs):
            assert volume.description.startswith(f"type={kind} {name}".rstrip(" ")), seed
