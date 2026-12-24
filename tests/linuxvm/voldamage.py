"""Cases of volumes.py whose metadata is changed after Linux's tools made it: what does Linux do with a checksum that
does not match, a member another one calls failed, a mapping outside its pool? Each keeps the disks as they are after
the change (`freeze`), then has Linux start them, and records what it said (`info["linux"]`) and, where a device came
up, what it holds and where a read of it failed (`info["errors"]`)."""

from __future__ import annotations

import os
import struct
import time
from pathlib import Path

from volcases import PASS, case, heat, luks_format, lv, on_partition, pvs

NO_CHECK = "--config 'global { thin_check_executable=\"\" cache_check_executable=\"\" }'"
_TABLE = []
for _n in range(256):
    for _ in range(8):
        _n = _n >> 1 ^ (0x82F63B78 if _n & 1 else 0)
    _TABLE.append(_n)


def block_sum(block: bytes, salt: int) -> bytes:
    """dm_bm_checksum of a 4 KiB metadata block, after the 4 bytes it is kept in."""
    crc = 0xFFFFFFFF
    for byte in block[4:]:
        crc = _TABLE[(crc ^ byte) & 0xFF] ^ crc >> 8
    return struct.pack("<I", crc ^ salt)


def read_at(dev: str, at: int, length: int) -> bytes:
    with open(dev, "rb", buffering=0) as f:
        f.seek(at)
        return f.read(length)


def write_at(dev: str, at: int, data: bytes) -> None:
    with open(dev, "r+b", buffering=0) as f:
        f.seek(at)
        f.write(data)
        os.fsync(f.fileno())


def started(g, name: str, dev: str, *commands: str, layer="md") -> None:
    """The commands that start the device, what they and the kernel say, and the bytes of what came up."""
    said = []
    for command in commands:
        g.sh("dmesg -c", ok=None)
        g.sh(command, ok=None, timeout=60)
        said.append(g.log[-1][-900:] + "\n" + g.sh("dmesg -c", ok=None)[-900:])
    g.info.setdefault("linux", {})[name] = said
    if not Path(dev).exists() or not g.size(dev):
        return
    out = Path("/tmp/w") / f"v{len(g.volumes)}.img"
    errors, size = [], g.size(dev)
    with open(dev, "rb", buffering=0) as src, open(out, "wb") as dst:
        for at in range(0, size, 4096):
            try:
                src.seek(at)
                data = src.read(min(4096, size - at))
            except OSError:
                data = b""
            if len(data) < min(4096, size - at):
                errors.append(at)
                data = data.ljust(min(4096, size - at), b"\0")
            dst.write(data)
    g.info.setdefault("errors", {})[name] = errors
    g.volumes.append({"name": name, "size": size, "file": out.name, "layer": layer})
    g.info.setdefault("table", {})[name] = g.sh("dmsetup table; dmsetup status; cat /proc/mdstat", ok=None)[-2500:]


# ---------------------------------------------------------------- md

def md_change(dev: str, change, meta="1.2", right=True) -> None:
    """`change(superblock)` on a member, its checksum made right again or left as it was."""
    if meta == "0.90":
        with open(dev, "rb") as f:
            at = f.seek(0, 2) // 65536 * 65536 - 65536
        sb = bytearray(read_at(dev, at, 4096))
        change(sb)
        if right:
            struct.pack_into("<I", sb, 38 * 4, 0)
            total = sum(struct.unpack("<1024I", sb))
            struct.pack_into("<I", sb, 38 * 4, (total & 0xFFFFFFFF) + (total >> 32) & 0xFFFFFFFF)
    else:
        at = 4096
        sb = bytearray(read_at(dev, at, 4096))
        change(sb)
        if right:
            length = 256 + struct.unpack_from("<I", sb, 220)[0] * 2
            struct.pack_into("<I", sb, 216, 0)
            total = sum(struct.unpack_from(f"<{length // 4}I", sb)) + \
                (struct.unpack_from("<H", sb, length // 4 * 4)[0] if length % 4 else 0)
            struct.pack_into("<I", sb, 216, (total & 0xFFFFFFFF) + (total >> 32) & 0xFFFFFFFF)
    write_at(dev, at, bytes(sb))


def put(form: str, at: int, value):
    return lambda sb: struct.pack_into(form, sb, at, value)


def add(form: str, at: int, more: int):
    return lambda sb: struct.pack_into(form, sb, at, struct.unpack_from(form, sb, at)[0] + more)


def md_damage(name, level, n, extra, change, meta="1.2", given=None, mb=4):
    @case("damage-md-" + name)
    def _(g):
        disks = g.disks(*[mb] * n)
        dev = g.md(disks, level, extra, meta=meta)
        g.settle(dev)
        g.fill(dev)
        g.sh(f"mdadm --stop {dev}")
        change(g, disks)
        g.freeze()
        g.info["given"] = list(range(n)) if given is None else given
        use = " ".join(disks[k] for k in g.info["given"])
        g.info["examine"] = g.sh("mdadm --examine " + " ".join(disks), ok=None)
        started(g, "arr", dev, f"mdadm --assemble --run --verbose {dev} {use}")


md_damage("sum-layout", 6, 5, "--chunk=16 --size=512 --layout=la",
          lambda g, d: md_change(d[2], put("<I", 76, 2), right=False))
md_damage("sum-layout-first", 6, 5, "--chunk=16 --size=512 --layout=la",
          lambda g, d: md_change(d[0], put("<I", 76, 2), right=False))
md_damage("sum-offset", 1, 2, "--bitmap=none", lambda g, d: md_change(d[0], add("<Q", 128, 64), right=False))
md_damage("sum-all", 1, 2, "--bitmap=none",
          lambda g, d: [md_change(x, put("<32s", 32, b"vm:other"), right=False) for x in d])
md_damage("sum-0.90", 5, 3, "--chunk=16", lambda g, d: md_change(d[1], put("<I", 64 * 4, 0), "0.90", right=False), "0.90")
md_damage("sum-two-raid5", 5, 3, "--chunk=16",
          lambda g, d: [md_change(x, add("<Q", 200, 5), right=False) for x in d[:2]])


def faulty_090(ahead: int):
    """Members 0 and 2 `ahead` events on, and calling member 1 failed; its data is old."""
    def change(g, d):
        def newer(sb):
            struct.pack_into("<I", sb, 39 * 4, struct.unpack_from("<I", sb, 39 * 4)[0] + ahead)
            struct.pack_into("<I", sb, (128 + 32 + 4) * 4, 1)       # disks[1].state: faulty
        for x in (d[0], d[2]):
            md_change(x, newer, "0.90")
        g.write(d[1], "old", 64 << 10, 256 << 10)
    return change


for ahead in (0, 1, 2):
    md_damage(f"failed-0.90-{ahead}", 5, 3, "--chunk=16", faulty_090(ahead), "0.90")


def faulty_12(ahead: int):
    def change(g, d):
        def newer(sb):
            struct.pack_into("<Q", sb, 200, struct.unpack_from("<Q", sb, 200)[0] + ahead)
            struct.pack_into("<H", sb, 256 + 2, 0xFFFE)
        for x in (d[0], d[2]):
            md_change(x, newer)
        offset = struct.unpack("<Q", read_at(d[1], 4096 + 128, 8))[0] * 512
        g.write(d[1], "old", offset, 256 << 10)
    return change


for ahead in (0, 1):
    md_damage(f"failed-1.2-{ahead}", 5, 3, "--chunk=16 --bitmap=none", faulty_12(ahead))


def halves(g, disks):
    """Each half of a mirror started and written alone: each then calls the other failed."""
    for n, disk in enumerate(disks):
        g.sh(f"mdadm --assemble --run /dev/md7 {disk}")
        time.sleep(0.5)
        g.scatter("/dev/md7", "only%d" % n, 5, 200)
        g.sh("mdadm --stop /dev/md7")


for meta in ("0.90", "1.2"):
    md_damage(f"halves-{meta}", 1, 2, "--bitmap=none", halves, meta)
md_damage("odd-dev-number", 6, 5, "--chunk=16 --size=512", lambda g, d: md_change(d[2], put("<I", 160, 300)))
md_damage("odd-dev-number-first", 6, 5, "--chunk=16 --size=512", lambda g, d: md_change(d[0], put("<I", 160, 300)))


def dirty_090(g, disks):
    def change(sb):
        state = struct.unpack_from("<I", sb, 33 * 4)[0]
        struct.pack_into("<I", sb, 33 * 4, state & ~1)
    for x in disks:
        md_change(x, change, "0.90")


md_damage("dirty-0.90", 5, 3, "--chunk=16", dirty_090, "0.90", given=[0, 2])
md_damage("dirty-0.90-whole", 5, 3, "--chunk=16", dirty_090, "0.90")
md_damage("dirty-1.2", 5, 3, "--chunk=16 --bitmap=none", lambda g, d: [md_change(x, put("<Q", 208, 0)) for x in d], given=[0, 2])


# ---------------------------------------------------------------- thin pools and caches

class Meta:
    """A pool's metadata, as the partition of the physical volume holds it."""

    def __init__(self, g, dm: str, part: str):
        table = g.sh(f"dmsetup table {dm}").split()
        self.part, self.at = part, int(table[4]) * 512
        g.info["meta_at"] = self.at + (1 << 20)

    def block(self, n: int) -> bytearray:
        return bytearray(read_at(self.part, self.at + n * 4096, 4096))

    def put(self, n: int, block: bytes, salt: int | None) -> None:
        if salt is not None:
            block = block_sum(block, salt) + block[4:]
        write_at(self.part, self.at + n * 4096, bytes(block))

    def leaf(self, root: int, key: int | None = None) -> int:
        """The leaf a key (or the first) is in."""
        while True:
            node = self.block(root)
            flags, entries, most = struct.unpack_from("<I", node, 4)[0], *struct.unpack_from("<II", node, 16)
            if flags == 2:
                return root
            keys = struct.unpack_from(f"<{entries}Q", node, 32)
            n = 0 if key is None else max(i for i, k in enumerate(keys) if k <= key)
            root = struct.unpack_from("<Q", node, 32 + most * 8 + n * 8)[0]


NODE, THIN_SUPER, CACHE_SUPER, ARRAY = 121107, 160774, 9031977, 595846735


def thin_damage(name, change):
    @case("damage-thin-" + name)
    def _(g):
        parts = on_partition(g, 17)
        pvs(g, parts, extent="256k")
        g.sh("lvcreate -y --type thin-pool --chunksize 64k --poolmetadatasize 2m -L 6m -n pool vg0")
        for dev, tag in (("t", "t"), ("u", "u")):
            g.sh(f"lvcreate -y -V 2m -T vg0/pool -n {dev}")
            g.write(f"/dev/vg0/{dev}", tag, 0, 1 << 20)
        lv(g, "plain", 1)
        meta = Meta(g, "vg0-pool_tmeta", parts[0])
        g.drop()
        g.sh("vgchange -an vg0")
        change(meta)
        g.freeze()
        for dev in ("t", "u", "plain"):
            started(g, f"vg0/{dev}", f"/dev/vg0/{dev}", f"lvchange -ay vg0/{dev}", f"lvchange -ay {NO_CHECK} vg0/{dev}",
                    layer="lvm")
        g.info["thin_check"] = g.sh("vgchange -an vg0; lvchange -ay -y vg0/pool_tmeta; thin_check /dev/vg0/pool_tmeta 2>&1", ok=None)


def mappings(meta) -> int:
    """The leaf of the first device's mappings."""
    root = struct.unpack_from("<Q", meta.block(0), 320)[0]
    top = meta.block(meta.leaf(root))
    most = struct.unpack_from("<I", top, 20)[0]
    return meta.leaf(struct.unpack_from("<Q", top, 32 + most * 8)[0])


def swapped(right: bool):
    def change(meta):
        n = mappings(meta)
        leaf = meta.block(n)
        at = 32 + struct.unpack_from("<I", leaf, 20)[0] * 8
        leaf[at:at + 16] = leaf[at + 8:at + 16] + leaf[at:at + 8]
        meta.put(n, leaf, NODE if right else None)
    return change


def past(meta):
    n = mappings(meta)
    leaf = meta.block(n)
    at = 32 + struct.unpack_from("<I", leaf, 20)[0] * 8
    struct.pack_into("<Q", leaf, at + 16, 5000 << 24 | struct.unpack_from("<Q", leaf, at + 16)[0] & 0xFFFFFF)
    meta.put(n, leaf, NODE)


def superblock(meta):
    head = meta.block(0)
    head[60] ^= 1                       # in the uuid's neighbourhood: nothing that is used
    meta.put(0, head, None)


def details(meta):
    n = meta.leaf(struct.unpack_from("<Q", meta.block(0), 328)[0])
    leaf = meta.block(n)
    leaf[-1] ^= 1
    meta.put(n, leaf, None)


thin_damage("leaf-sum", swapped(False))
thin_damage("leaf-zeroed", lambda meta: meta.put(mappings(meta), bytes(4096), None))
thin_damage("past-data", past)
thin_damage("super-sum", superblock)
thin_damage("details-sum", details)


def cache_damage(name, change):
    @case("damage-cache-" + name)
    def _(g):
        parts = on_partition(g, 22)
        pvs(g, parts, extent="256k")
        lv(g, "slow", 4)
        g.sh("lvcreate -y --type cache-pool -L 2m --chunksize 32k --poolmetadatasize 2m -n fast vg0")
        g.sh("lvconvert -y --type cache --cachepool vg0/fast --cachemode writeback vg0/slow")
        heat(g, "slow", [at * 98304 for at in range(12)], 32768)
        for at in range(12):
            g.write("/dev/vg0/slow", "newer", at * 98304, 16384)
        g.drop()
        name = next(line.split()[0] for line in g.sh("dmsetup ls").splitlines() if "cmeta" in line)
        meta = Meta(g, name, parts[0])
        g.sh("vgchange -an vg0")
        change(meta)
        g.freeze()
        started(g, "vg0/slow", "/dev/vg0/slow", "lvchange -ay vg0/slow", f"lvchange -ay {NO_CHECK} vg0/slow", layer="lvm")


def cache_array(meta):
    root = struct.unpack_from("<Q", meta.block(0), 192)[0]
    leaf = meta.block(meta.leaf(root))
    most = struct.unpack_from("<I", leaf, 20)[0]
    n = struct.unpack_from("<Q", leaf, 32 + most * 8)[0]
    array = meta.block(n)
    array[24:40] = array[32:40] + array[24:32]
    meta.put(n, array, None)


def cache_super(meta):
    head = meta.block(0)
    head[60] ^= 1
    meta.put(0, head, None)


cache_damage("array-sum", cache_array)
cache_damage("super-sum", cache_super)


# ---------------------------------------------------------------- LVM's own, and its RAID

@case("damage-lvm-label-sum")
def _(g):
    parts = on_partition(g, 6)
    pvs(g, parts, extent="256k")
    lv(g, "one", 1)
    g.sh("vgchange -an vg0")
    write_at(parts[0], 512 + 400, b"x")        # past what the label uses, inside what its checksum covers
    g.freeze()
    started(g, "vg0/one", "/dev/vg0/one", "pvs -v", "lvchange -ay vg0/one", layer="lvm")


@case("damage-lvm-too-long")
def _(g):
    """What device-mapper says to a target longer than the device under it."""
    disk, = g.disks(4)
    g.sh(f"dmsetup create under --table '0 64 linear {disk} 0'")
    g.freeze()
    started(g, "over", "/dev/mapper/over", "dmsetup create over --table '0 128 linear /dev/mapper/under 0'", layer="lvm")


def lvm_raid_damage(name, kind, change, legs=2, away=None):
    @case("damage-lvm-raid-" + name)
    def _(g):
        parts = on_partition(g, *[8] * (legs + 1))
        pvs(g, parts, extent="256k")
        g.sh(f"lvcreate -y -Wn -n r --type {kind} -L 2m vg0")
        time.sleep(2)
        g.fill("/dev/vg0/r", "R")
        g.drop()
        places = {}
        for line in g.sh("dmsetup table").splitlines():
            word = line.split()
            if "_rmeta_" in word[0]:
                places[int(word[0].rsplit("_", 1)[1].rstrip(":"))] = (word[4], int(word[5]) * 512)
        g.info["rmeta"] = places
        g.sh("vgchange -an vg0")
        nodes = {g.sh(f"cat /sys/class/block/{Path(p).name}/dev").strip(): p for p in parts}
        change(g, {n: (nodes.get(dev, parts[n]), at) for n, (dev, at) in places.items()})
        g.freeze()
        more = ""
        if away is not None:
            g.info["given"] = [n for n in range(len(parts)) if n != away]
            more = """--activationmode degraded --config 'devices { filter=["r|%s|","a|.*|"] global_filter=["r|%s|","a|.*|"] }'""" \
                % ((parts[away],) * 2)
        started(g, "vg0/r", "/dev/vg0/r", f"vgchange -ay {more} vg0", layer="lvm")
        time.sleep(1)
        g.info["after"] = g.sh("dmsetup status", ok=None)


def cleared(*which):
    def change(g, places):
        for n in which or places:
            if n in places:
                write_at(*places[n], bytes(4096))
    return change


lvm_raid_damage("cleared", "raid1 -m1", cleared())
lvm_raid_damage("cleared-one", "raid1 -m1", cleared(0))
lvm_raid_damage("cleared-raid5", "raid5_ls -i2 -I16k", cleared(), legs=3)


@case("damage-lvm-raid-both-cleared-one-old")
def _(g):
    """A mirror whose first image is old and whose two superblocks are gone."""
    parts = on_partition(g, 8, 8)
    pvs(g, parts, extent="256k")
    g.sh("lvcreate -y -Wn -n r --type raid1 -m1 -L 2m vg0")
    time.sleep(2)
    g.fill("/dev/vg0/r", "R")
    table = {line.split()[0].rstrip(":"): int(line.split()[5]) * 512 for line in g.sh("dmsetup table").splitlines()
             if "_r" in line.split()[0] and line.split()[3] == "linear"}
    g.drop()
    g.sh("vgchange -an vg0")
    for n in (0, 1):
        write_at(parts[n], table[f"vg0-r_rmeta_{n}"], bytes(4096))
    g.write(parts[0], "old", table["vg0-r_rimage_0"], 512 << 10)
    g.freeze()
    started(g, "vg0/r", "/dev/vg0/r", "vgchange -ay vg0", layer="lvm")
    time.sleep(1)
    g.info["after"] = g.sh("dmsetup status", ok=None)


def unsynced(g, places):
    for part, at in places.values():
        write_at(part, at + 40, struct.pack("<Q", 0))       # array_resync_offset


lvm_raid_damage("unsynced", "raid5_ls -i2 -I16k", unsynced, legs=3)
lvm_raid_damage("unsynced-degraded", "raid5_ls -i2 -I16k", unsynced, legs=3, away=0)


# ---------------------------------------------------------------- LUKS

@case("damage-luks-one-first")
def _(g):
    """A LUKS1 volume with a LUKS2 second header in the unused part of it: opened by its first header."""
    one, two = g.disks(4, 8)
    luks_format(g, two, 2, "--luks2-metadata-size 1m --luks2-keyslots-size 512k", secret="another 2")
    luks_format(g, one, 1)
    write_at(one, 1 << 20, read_at(two, 1 << 20, 1 << 20))
    g.freeze()
    g.info["dump"] = g.sh(f"cryptsetup luksDump {one}", ok=None)
    for n, secret in enumerate((PASS, "another 2")):
        started(g, f"key {n}", f"/dev/mapper/plain{n}",
                f"printf '%s' '{secret}' | cryptsetup open --key-file - {one} plain{n}", layer="luks")


@case("damage-luks-two-seconds")
def _(g):
    """The first header written over, the volume's own second one whole at 16 KiB, and at 32 KiB another volume's whole
    second one with a later number: which is used. (It lies over key slot 0; the passphrase is in slot 1.)"""
    one, two = g.disks(4, 4)
    luks_format(g, two, 2, "--luks2-metadata-size 32k --luks2-keyslots-size 512k", secret="another 2")
    for _ in range(4):                      # each change raises its number
        g.sh(f"cryptsetup config {two} --label later")
    luks_format(g, one, 2, "--luks2-metadata-size 16k --luks2-keyslots-size 2m", secret="first 1")
    Path("/tmp/new").write_text(PASS)
    g.sh(f"printf '%s' 'first 1' | cryptsetup luksAddKey -q --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file - "
         f"{one} /tmp/new")
    write_at(one, 32768, read_at(two, 32768, 32768))
    write_at(one, 0, bytes(16384))
    g.freeze()
    started(g, "plain", "/dev/mapper/plain",
            f"printf '%s' '{PASS}' | cryptsetup open --key-file - {one} plain", layer="luks")


@case("damage-luks-under-swap")
def _(g):
    """A swap area made over the first header: whether the second is used."""
    disk, = g.disks(4)
    luks_format(g, disk, 2, "--luks2-metadata-size 16k --luks2-keyslots-size 512k")
    write_at(disk, 0, bytes(16384))
    write_at(disk, 1024, struct.pack("<II", 1, 1023) + bytes(4) + b"u" * 16)
    write_at(disk, 4086, b"SWAPSPACE2")
    g.freeze()
    started(g, "plain", "/dev/mapper/plain",
            f"printf '%s' '{PASS}' | cryptsetup open --key-file - {disk} plain", layer="luks")


def luks_bad_sector(name, at):
    @case("damage-luks-" + name)
    def _(g):
        disk, = g.disks(4)
        luks_format(g, disk, 2, "--luks2-metadata-size 16k --luks2-keyslots-size 512k")
        size = g.size(disk) // 512
        g.freeze()
        g.info["bad"] = at
        table = [f"0 {at // 512} linear {disk} 0"] if at else []
        table += [f"{at // 512} 8 error", f"{at // 512 + 8} {size - at // 512 - 8} linear {disk} {at // 512 + 8}"]
        g.sh("dmsetup create holed", feed="\n".join(table).encode())
        started(g, "plain", "/dev/mapper/plain",
                f"printf '%s' '{PASS}' | cryptsetup open --key-file - /dev/mapper/holed plain", layer="luks")


luks_bad_sector("bad-32k", 32768)
luks_bad_sector("bad-second", 16384)
luks_bad_sector("bad-first", 0)
