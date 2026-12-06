"""A ZFS vdev's labels and its uberblocks.

A vdev (here a partition) has four 256 KiB labels: L0 and L1 at its start, L2 and L3 at its end (each label's place
rounded down to 256 KiB). In each: 8 KiB blank, 8 KiB of boot header, 112 KiB holding the configuration as an XDR
name-value list (nvlist.py), then 128 KiB of uberblocks, a ring of slots of 1 << max(10, ashift) bytes. Each slot is
an uberblock (magic 0x00bab10c, version, txg, guid sum, timestamp, the root block pointer, ...) with a checksum
trailer at its end (zio_eck: a magic word, then four 64-bit words). The configuration area has one too.

The checksum is SHA-256 of the area with the trailer's checksum words set to its verifier, the area's byte offset in
the vdev (then three zeros); it is stored as four 64-bit words, each in the pool's byte order, holding the digest's
big-endian words (checked on OpenZFS 2.2.2's own pool: tests/fixtures/zfs). The active uberblock is the valid one
with the highest txg (then the latest timestamp) across every label that verifies.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field

from . import nvlist

LABEL_SIZE = 256 * 1024
NVLIST_AT, NVLIST_SIZE = 16 * 1024, 112 * 1024
RING_AT, RING_SIZE = 128 * 1024, 128 * 1024
UB_MAGIC = 0x00BAB10C
ECK_MAGIC = 0x0210DA7AB10C7A11
ECK_SIZE = 40          # zio_eck_t: magic, then four checksum words


class LabelError(ValueError):
    pass


@dataclass
class Uberblock:
    label: int          # which label (0 to 3)
    slot: int
    offset: int         # its byte offset in the vdev
    txg: int
    guid_sum: int
    timestamp: int      # seconds since 1970, UTC
    version: int
    rootbp: bytes       # the root block pointer (128 bytes), read by the layers above
    byteorder: str


@dataclass
class Labels:
    config: dict                    # the newest verified label's name-value list
    labels_valid: list              # which of the four labels' configurations verified
    uberblocks: list = field(default_factory=list)      # every valid uberblock, newest first
    problems: list = field(default_factory=list)

    @property
    def active(self) -> Uberblock | None:
        return self.uberblocks[0] if self.uberblocks else None


def _verifies(area: bytes, offset: int, order: str) -> bool:
    """Whether an area's SHA-256 trailer holds, its verifier being its offset in the vdev."""
    if len(area) < ECK_SIZE:
        return False
    magic = int.from_bytes(area[-ECK_SIZE:-32], order)
    if magic != ECK_MAGIC:
        return False
    digest = hashlib.sha256(area[:-32] + offset.to_bytes(8, order) + bytes(24)).digest()
    tail = len(area) - 32
    stored = b"".join(int.from_bytes(area[tail + i:tail + i + 8], order).to_bytes(8, "big") for i in range(0, 32, 8))
    return digest == stored


def _label_places(size: int) -> list[int]:
    end = size - size % LABEL_SIZE
    return [0, LABEL_SIZE, end - 2 * LABEL_SIZE, end - LABEL_SIZE]


def read(read_at, size: int) -> Labels:
    """The labels of a vdev `size` bytes long, whose bytes `read_at(offset, length)` gives."""
    if size < 4 * LABEL_SIZE:
        raise LabelError(f"{size} bytes: smaller than four ZFS labels")
    configs, valid, ubs, problems = [], [], [], []
    for number, at in enumerate(_label_places(size)):
        area = read_at(at + NVLIST_AT, NVLIST_SIZE)
        order = None
        for candidate in ("little", "big"):
            if _verifies(area, at + NVLIST_AT, candidate):
                order = candidate
                break
        if order is None:
            problems.append(f"label {number}: its configuration's checksum does not hold")
            continue
        try:
            config = nvlist.unpack(area[:-ECK_SIZE])
        except nvlist.NvlistError as exc:
            problems.append(f"label {number}: configuration not read: {exc}")
            continue
        configs.append((config.get("txg", 0) if isinstance(config.get("txg"), int) else 0, number, config))
        valid.append(number)
        ashift = _ashift(config)
        slot = 1 << max(10, min(ashift, 13))
        ring = read_at(at + RING_AT, RING_SIZE)
        for i in range(RING_SIZE // slot):
            data = ring[i * slot:(i + 1) * slot]
            if len(data) < 168:
                break
            magic = int.from_bytes(data[:8], order)
            if magic != UB_MAGIC:
                continue
            if not _verifies(data, at + RING_AT + i * slot, order):
                continue
            fmt = "<QQQQQ" if order == "little" else ">QQQQQ"
            _, version, txg, guid_sum, timestamp = struct.unpack_from(fmt, data, 0)
            ubs.append(Uberblock(number, i, at + RING_AT + i * slot, txg, guid_sum, timestamp, version,
                                 bytes(data[40:168]), order))
    if not configs:
        raise LabelError("no label's configuration verifies: not a ZFS vdev, or all four are damaged")
    configs.sort(key=lambda c: (c[0], -c[1]), reverse=True)
    ubs.sort(key=lambda u: (u.txg, u.timestamp, -u.label), reverse=True)
    return Labels(configs[0][2], valid, ubs, problems)


def _ashift(config: dict) -> int:
    tree = config.get("vdev_tree")
    value = tree.get("ashift") if isinstance(tree, dict) else None
    return value if isinstance(value, int) and 9 <= value <= 16 else 9
