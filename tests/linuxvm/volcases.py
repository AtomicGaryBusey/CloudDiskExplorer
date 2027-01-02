"""The cases of volguest.py: each makes one layout of LVM, md or LUKS with Linux's own tools, writes through it, and
records what Linux reads. A name is LAYER-WHAT; `names()` lists them all. Passphrases are invented here."""

from __future__ import annotations

import json
import os
import signal
import struct
import subprocess
import time
from pathlib import Path

PASS = "correct horse 1"


class Skip(Exception):
    """The case cannot be made here (a cipher or a target this kernel has not)."""


CASES: dict = {}


def case(name: str):
    def keep(function):
        CASES[name] = function
        return function
    return keep


def names(prefix: str = "") -> list[str]:
    return [n for n in CASES if n.startswith(prefix)]


def make(name: str, g) -> None:
    CASES[name](g)


# ---------------------------------------------------------------- md

def md_case(name, level, n, extra="", meta="1.2", sizes=None):
    def run(g):
        disks = g.disks(*(sizes or [12] * n))
        dev = g.md(disks, level, extra, meta=meta)
        g.settle(dev)
        g.fill(dev)
        g.volume("arr", dev, layer="md")
        g.info["may_miss"] = {"0": 0, "1": n - 1, "4": 1, "5": 1, "6": 2,
                                "10": 2 if "3 " in extra + " " and "=n3" in extra or "=f3" in extra or "=o3" in extra
                                else 1}[str(level)]
    CASES["md-" + name] = run


for meta in ("0.90", "1.0", "1.1", "1.2"):
    md_case(f"raid1-{meta}", 1, 2, meta=meta)
    md_case(f"raid5-{meta}", 5, 3, "--chunk=64", meta)
    if meta != "0.90":                      # mdadm makes no RAID0 with 0.90 metadata any more
        md_case(f"raid0-{meta}", 0, 3, "--chunk=64", meta)
    md_case(f"raid10-{meta}", 10, 4, "--chunk=64", meta)
    md_case(f"raid6-{meta}", 6, 5, "--chunk=64", meta)
for chunk in (4, 16, 128, 512, 1024):
    for level, n in ((0, 2), (4, 3), (5, 4), (6, 4), (10, 4)):
        md_case(f"raid{level}-c{chunk}", level, n, f"--chunk={chunk}")
md_case("raid0-odd-chunk", 0, 3, "--chunk=12")
md_case("raid1-3", 1, 3)
md_case("raid4", 4, 4, "--chunk=64")
for layout in ("la", "ra", "ls", "rs", "parity-first", "parity-last"):
    for n in (3, 5):
        md_case(f"raid5-{layout}-{n}", 5, n, f"--chunk=64 --layout={layout}")
for layout in ("la", "ra", "ls", "rs", "parity-first", "parity-last", "ddf-zero-restart", "ddf-N-restart",
               "ddf-N-continue", "left-asymmetric-6", "right-asymmetric-6", "left-symmetric-6",
               "right-symmetric-6", "parity-first-6"):
    for n in (4, 6):
        md_case(f"raid6-{layout}-{n}", 6, n, f"--chunk=64 --layout={layout}")
for layout, counts in (("n2", (2, 3, 4, 5)), ("n3", (3, 4, 5)), ("f2", (2, 3, 4, 5)), ("f3", (3, 4, 5)),
                       ("o2", (2, 3, 4, 5)), ("o3", (3, 4, 5))):
    for n in counts:
        md_case(f"raid10-{layout}-{n}", 10, n, f"--chunk=64 --layout={layout}")
for kind in ("original", "alternate"):
    md_case(f"raid0-zones2-{kind}", 0, 3, f"--chunk=64 --layout={kind}", sizes=[8, 8, 14])
    md_case(f"raid0-zones3-{kind}", 0, 4, f"--chunk=64 --layout={kind}", sizes=[6, 9, 9, 14])
    md_case(f"raid0-zones2pair-{kind}", 0, 4, f"--chunk=64 --layout={kind}", sizes=[14, 6, 14, 6])
    md_case(f"raid0-zones3b-{kind}", 0, 5, f"--chunk=512 --layout={kind}", sizes=[14, 7.3, 10.1, 14, 10.2])
    md_case(f"raid0-zones-odd-{kind}", 0, 4, f"--chunk=64 --layout={kind}", sizes=[6.07, 9.2, 9.2, 14.4])
    md_case(f"raid0-zones-odd5-{kind}", 0, 5, f"--chunk=128 --layout={kind}", sizes=[14, 7.2, 10.4, 14, 10.4])
    md_case(f"raid0-zones-nearly-{kind}", 0, 3, f"--chunk=64 --layout={kind}", sizes=[8, 8.03, 8.05])
md_case("raid5-unequal", 5, 3, "--chunk=64", sizes=[12, 13.7, 15.2])
md_case("raid1-unequal", 1, 2, sizes=[12, 15.3])
md_case("raid5-size-not-chunk", 5, 3, "--chunk=512 --size=9001", meta="1.2")
md_case("raid10-size-not-chunk", 10, 3, "--chunk=512 --size=9001 --layout=o2", meta="1.2")
md_case("raid5-bitmap", 5, 3, "--chunk=64 --bitmap=internal")
md_case("raid1-bitmap", 1, 2, "--bitmap=internal")
md_case("raid5-ppl", 5, 3, "--chunk=64 --consistency-policy=ppl")
md_case("raid1-1.0-unequal", 1, 2, meta="1.0", sizes=[12, 13.3])
md_case("raid1-odd-end-1.0", 1, 2, meta="1.0", sizes=[12.0009765625, 12.0009765625])


# small ones, for the fixtures of tests/test_volume_layers.py
for layout in ("la", "ddf-N-continue", "right-asymmetric-6", "left-symmetric-6"):
    md_case(f"small-raid6-{layout}", 6, 5, f"--chunk=16 --size=512 --layout={layout}", sizes=[4] * 5)
for layout in ("n2", "f2", "o2", "f3"):
    md_case(f"small-raid10-{layout}", 10, 5, f"--chunk=16 --size=1024 --layout={layout}", sizes=[4] * 5)
for kind in ("original", "alternate"):
    md_case(f"small-raid0-{kind}", 0, 4, f"--chunk=16 --layout={kind}", sizes=[3.1, 3.4, 3.4, 4.2])


@case("md-ddf-two-arrays")
def _(g):
    """Two arrays in one DDF container: the second begins where the first ends on every disk. Without mdmon in the VM
    they stay read-only, so what they hold was on the disks before."""
    disks = g.disks(48, 48, 56)
    for disk, tag in zip(disks, "ABC", strict=True):
        g.fill(disk, tag)
    g.md(disks, "container", "", dev="/dev/md/ddf", meta="ddf")
    for name, level, extra in (("first", 5, "--chunk=64 --size=4096"), ("second", 0, "--chunk=64")):
        g.sh(f"yes | mdadm --create /dev/md/{name} --run --level={level} --raid-devices=3 {extra} /dev/md/ddf")
        g.volume(name, f"/dev/md/{name}", layer="md")
    g.info["may_miss"] = 0


def md_stale(name, level, n, extra, victims, come_back=False, meta="1.2"):
    """Members failed one after another, with writes after each: their superblocks and data are old."""
    def run(g):
        disks = g.disks(*[12] * n)
        dev = g.md(disks, level, extra, meta=meta)
        g.settle(dev)
        g.fill(dev, "A")
        for k, v in enumerate(victims):
            g.sh(f"mdadm {dev} --fail {disks[v]}")
            g.sh(f"mdadm {dev} --remove {disks[v]}", ok=None)
            g.scatter(dev, f"late{k}", 60, 400)
        g.volume("arr", dev, layer="md")
        g.info["stale"] = list(victims)
    CASES["md-stale-" + name] = run


for meta in ("0.90", "1.2"):
    md_stale(f"raid1-first-{meta}", 1, 2, "", [0], meta=meta)
    md_stale(f"raid1-second-{meta}", 1, 2, "", [1], meta=meta)
    md_stale(f"raid5-{meta}", 5, 4, "--chunk=64", [1], meta=meta)
md_stale("raid6-two", 6, 5, "--chunk=64", [0, 3])
md_stale("raid6-la-two", 6, 5, "--chunk=64 --layout=la", [0, 3])
md_stale("raid10-n2", 10, 4, "--chunk=64", [0])
md_stale("raid10-f2", 10, 4, "--chunk=64 --layout=f2", [1])
md_stale("raid10-o2", 10, 4, "--chunk=64 --layout=o2", [2])
md_stale("raid4", 4, 3, "--chunk=64", [0])
md_stale("raid1-bitmap", 1, 2, "--bitmap=internal", [0])


def slow(kb: int = 1000) -> None:
    Path("/proc/sys/dev/raid/speed_limit_min").write_text(str(min(kb, 1000)), encoding="utf-8")
    Path("/proc/sys/dev/raid/speed_limit_max").write_text(str(kb), encoding="utf-8")


def md_recovering(name, level, n, extra="", meta="1.2"):
    """A new member being rebuilt when the plug is pulled: its superblock names its role, its data end part way."""
    def run(g):
        disks = g.disks(*[40] * (n + 1))
        dev = g.md(disks[:n], level, extra, meta=meta)
        g.settle(dev)
        g.fill(dev)
        g.write(disks[n], "old", 0, 32 << 20)
        slow(3000)
        try:
            g.sh(f"mdadm {dev} --fail {disks[0]} --remove {disks[0]}")
            g.sh(f"mdadm {dev} --add {disks[n]}")
            time.sleep(4)
            g.scatter(dev, "during", 20)
            g.info["mdstat"] = Path("/proc/mdstat").read_text(encoding="utf-8")
            # a superblock is written when the array is stopped: recovery_offset says how far the new member got
            g.volume("arr", dev, layer="md")
            g.sh(f"mdadm --stop {dev}")
            g.freeze()
            g.info["examine"] = g.sh("mdadm --examine " + " ".join(disks), ok=None)
        finally:
            slow(200000)
        g.info["order"] = [n] + list(range(1, n)) + [0]
    CASES["md-recovering-" + name] = run


md_recovering("raid1", 1, 2)
md_recovering("raid5", 5, 3, "--chunk=64")
md_recovering("raid10", 10, 4, "--chunk=64")


def md_reshape(name, level, n, extra, grow, spare=1, mb=40, seconds=4, meta="1.2", delay=0):
    def run(g):
        disks = g.disks(*[mb] * (n + spare))
        if delay:                           # each write held, so that it can be stopped on the way
            for k, d in enumerate(disks):
                g.sh(f"dmsetup create slow{k} --table '0 {g.size(d) // 512} delay {d} 0 0 {d} 0 {delay}'")
            disks = [f"/dev/mapper/slow{k}" for k in range(len(disks))]
        dev = g.md(disks[:n], level, extra, meta=meta)
        g.settle(dev)
        g.fill(dev)
        for d in disks[n:]:
            g.sh(f"mdadm {dev} --add {d}")
        g.volume("arr", dev, layer="md")
        slow(2000)
        try:
            g.sh(f"mdadm --grow {dev} {grow} --backup-file=/run/backup{name} > /run/grow.log 2>&1 < /dev/null", ok=None)
            g.info["grow"] = Path("/run/grow.log").read_text(encoding="utf-8")
            time.sleep(seconds)
            g.info["mdstat"] = Path("/proc/mdstat").read_text(encoding="utf-8")
            g.info["size_after"] = g.size(dev)
            if delay:                       # the plug pulled, every member at once
                g.sh("for d in " + " ".join(disks) + "; do dmsetup suspend --noflush --nolockfs $d & done; wait")
                g.freeze(sync=False)
                g.sh("for d in " + " ".join(disks) + "; do dmsetup resume $d; done")
            else:
                g.sh(f"echo frozen > /sys/block/md7/md/sync_action", ok=None)
                time.sleep(0.5)
                g.sh(f"mdadm --stop {dev}")
                g.freeze()
            g.info["examine"] = g.sh("mdadm --examine " + " ".join(disks), ok=None)
        finally:
            slow(200000)
            g.sh("pkill mdadm; rm -f /run/backup*", ok=None)
        if "reshape" not in g.info["mdstat"]:
            raise RuntimeError("no reshape was under way: " + g.info["mdstat"] + g.log[-6])
    CASES["md-reshape-" + name] = run


md_reshape("small-raid5-grow", 5, 3, "--chunk=64 --size=6144", "--raid-devices=4", mb=8, seconds=1)
md_reshape("small-raid10-chunk", 10, 4, "--chunk=64 --size=6144", "--chunk=128", spare=0, mb=8, seconds=1)
md_reshape("raid5-grow", 5, 3, "--chunk=64", "--raid-devices=4")
md_reshape("raid5-grow-0.90", 5, 3, "--chunk=64", "--raid-devices=4", meta="0.90")
md_reshape("raid5-grow-1.0", 5, 3, "--chunk=64", "--raid-devices=4", meta="1.0")
md_reshape("raid5-chunk", 5, 3, "--chunk=64", "--chunk=128", spare=0, seconds=2, delay=10)
md_reshape("raid5-chunk-less", 5, 3, "--chunk=128", "--chunk=32", spare=0, seconds=2, delay=10)
md_reshape("raid5-layout", 5, 3, "--chunk=64", "--layout=la", spare=0, seconds=2, delay=10)
md_reshape("raid5-to-6", 5, 3, "--chunk=64", "--level=6 --raid-devices=4", seconds=1, delay=40)
md_reshape("raid6-chunk", 6, 5, "--chunk=64", "--chunk=32", spare=0, seconds=1, delay=40)
md_reshape("raid10-chunk", 10, 4, "--chunk=64", "--chunk=128", spare=0, seconds=4)
md_reshape("raid10-layout", 10, 4, "--chunk=64 --layout=n2", "--layout=o2", spare=0, seconds=2)
md_reshape("raid6-grow", 6, 4, "--chunk=64", "--raid-devices=5")
md_reshape("raid10-grow", 10, 4, "--chunk=64", "--raid-devices=5")
md_reshape("raid4-grow", 4, 3, "--chunk=64", "--raid-devices=4")


@case("md-journal")
def _(g):
    disks = g.disks(12, 12, 12, 20)
    dev = g.md(disks[:3], 5, f"--chunk=64 --write-journal={disks[3]}")
    g.settle(dev)
    g.fill(dev)
    g.volume("arr", dev, layer="md")


@case("md-journal-writeback")
def _(g):
    disks = g.disks(12, 12, 12, 20)
    dev = g.md(disks[:3], 5, f"--chunk=64 --write-journal={disks[3]}")
    g.settle(dev)
    g.fill(dev)
    g.sh("echo write-back > /sys/block/md7/md/journal_mode")
    g.scatter(dev, "journalled", 40, 20)
    g.volume("arr", dev, layer="md")
    g.freeze()


@case("md-spare")
def _(g):
    disks = g.disks(12, 12, 12, 12)
    dev = g.md(disks[:3], 5, f"--chunk=64 --spare-devices=1 {disks[3]}")
    g.settle(dev)
    g.fill(dev)
    g.volume("arr", dev, layer="md")


@case("md-replaced")
def _(g):
    """A member replaced and gone from the array: its superblock still names its old role."""
    disks = g.disks(12, 12, 12, 12)
    dev = g.md(disks[:3], 5, "--chunk=64")
    g.settle(dev)
    g.fill(dev)
    g.sh(f"mdadm {dev} --fail {disks[1]} --remove {disks[1]}")
    g.sh(f"mdadm {dev} --add {disks[3]}")
    time.sleep(1)
    g.settle(dev)
    g.scatter(dev, "late", 60, 400)
    g.volume("arr", dev, layer="md")


@case("md-badblocks")
def _(g):
    """A member with a bad-block list: Linux reads those places from the other member or parity."""
    disks = g.disks(12, 12, 12)
    dev = g.md(disks, 5, "--chunk=64")
    g.settle(dev)
    g.fill(dev)
    g.sh("echo 6144 128 > /sys/block/md7/md/dev-$(basename %s)/bad_blocks" % disks[1])
    g.scatter(dev, "late", 200, 400)
    g.volume("arr", dev, layer="md")


SFDISK = "label: {label}\nunit: sectors\n{lines}\n"


def partition(g, dev: str, parts: list[tuple[int, int, str]], label: str = "gpt") -> None:
    """(start MiB, size MiB, type) partitions; the kernel makes DEVpN."""
    text = SFDISK.format(label=label, lines="\n".join(
        f"start={int(a * 2048)}, size={int(b * 2048)}, type={t}" for a, b, t in parts))
    g.sh(f"sfdisk --no-reread --force -q {dev}", feed=text.encode())
    g.sh(f"blockdev --rereadpt {dev}", ok=None)
    for _ in range(50):
        if Path(f"{dev}p{len(parts)}").exists():
            return
        time.sleep(0.1)
    g.sh(f"ls -l {dev}*; cat /proc/partitions", ok=None)
    raise RuntimeError("no partition nodes: " + g.log[-1])


LINUX, RAID, LVM = ("0FC63DAF-8483-4772-8E79-3D69D8477DE4", "A19D880F-05FC-4D3B-A006-743F0F84911E",
                    "E6D6D379-F507-44C2-A23C-238F2A3DF928")


def md_on_partitions(meta):
    def run(g):
        """Two arrays on one pair of disks, as installers make them: a RAID1 for /boot, a RAID1 for the rest."""
        disks = g.disks(40, 40)
        for d in disks:
            partition(g, d, [(1, 10, RAID), (12, 24, RAID)])
        one = g.md([d + "p1" for d in disks], 1, dev="/dev/md7", name="boot", meta=meta)
        two = g.md([d + "p2" for d in disks], 1, dev="/dev/md8", name="root", meta=meta)
        g.settle(one)
        g.settle(two)
        g.fill(one, "B")
        g.fill(two, "R")
        g.volume("boot", one, layer="md")
        g.volume("root", two, layer="md")
    CASES[f"md-two-arrays-{meta}"] = run


for meta in ("0.90", "1.0", "1.2"):
    md_on_partitions(meta)


def md_small_two(meta):
    def run(g):
        disks = g.disks(5, 5)
        for d in disks:
            partition(g, d, [(1, 1.5, RAID), (3, 1.5, RAID)])
        devs = [g.md([f"{d}p{n}" for d in disks], 1, "--bitmap=none", dev=f"/dev/md{6 + n}", name=name, meta=meta)
                for n, name in ((1, "boot"), (2, "root"))]
        for dev, tag, name in zip(devs, "BR", ("boot", "root")):
            g.settle(dev)
            g.fill(dev, tag)
        for dev, name in zip(devs, ("boot", "root")):
            g.volume(name, dev, layer="md")
    CASES[f"md-small-two-arrays-{meta}"] = run


def md_whole(name, meta, level, n, mb):
    """Whole disks as members, metadata at their end, and a partition table in the array: it is the first member's too."""
    def run(g):
        disks = g.disks(*[mb] * n)
        dev = g.md(disks, level, "--chunk=64 --bitmap=none" if level != 1 else "--bitmap=none", meta=meta)
        g.settle(dev)
        g.fill(dev)
        partition(g, dev, [(1, 1, LINUX), (2.5, 1, LINUX)])
        g.volume("arr", dev, layer="md")
    CASES[f"md-{name}-{meta}"] = run


for meta in ("0.90", "1.0", "1.2"):
    md_small_two(meta)
    md_whole("small-raid5-whole", meta, 5, 3, 3)
    md_whole("raid1-whole", meta, 1, 2, 8)


@case("md-partition-inside")
def _(g):
    disks = g.disks(24, 24, 24)
    dev = g.md(disks, 5, "--chunk=64")
    g.settle(dev)
    partition(g, dev, [(1, 10, LINUX), (12, 20, LINUX)])
    g.fill(dev + "p1", "P")
    g.fill(dev + "p2", "Q")
    g.volume("arr", dev, layer="md")


@case("md-raid1-partition-inside")
def _(g):
    disks = g.disks(24, 24)
    dev = g.md(disks, 1)
    g.settle(dev)
    partition(g, dev, [(1, 8, LINUX), (10, 8, LINUX)])
    g.sh(f"mkfs.ext4 -q {dev}p1")
    g.fill(dev + "p2", "Q")
    g.volume("arr", dev, layer="md")
    g.volume("arr/0", dev + "p1", layer="md-part")
    g.volume("arr/1", dev + "p2", layer="md-part")


@case("md-small-raid1-inside")
def _(g):
    """For the fixtures: a file system's partition and an LVM one inside a mirror of whole disks."""
    dev = g.md(g.disks(6, 6), 1)
    g.settle(dev)
    partition(g, dev, [(1, 1, LINUX), (2, 2.5, LVM)])
    g.fill(dev + "p1", "Q")
    pvs(g, [dev + "p2"], extent="128k", pvmore="--metadatasize 60k --dataalignment 64k")
    g.sh("lvcreate -qq -y -Wn -Zn -L 1m -n one vg0")
    g.fill("/dev/vg0/one", "O")
    g.volume("arr", dev, layer="md")
    g.volume("arr/0", dev + "p1", layer="md-part")
    g.volume("arr/lvm:vg0/one", "/dev/vg0/one", layer="md-part")


# ---------------------------------------------------------------- LVM

def pvs(g, disks, vg="vg0", extent="1m", more="", pvmore=""):
    g.sh(f"rm -rf /dev/{vg}")
    g.sh(f"pvcreate -ff -y {pvmore} {' '.join(disks)}")
    g.sh(f"vgcreate -s {extent} {more} {vg} {' '.join(disks)}")


def on_partition(g, *sizes):
    """Each disk with one LVM partition from 1 MiB on: cdexp's per-partition listing and `vg:` both see it."""
    out = []
    for d in g.disks(*sizes):
        partition(g, d, [(1, g.size(d) / (1 << 20) - 3, LVM)])
        out.append(d + "p1")
    return out


def delayed(g, part, ms, name="slowpv"):
    """Partition 1 of a disk, each write to it held `ms` milliseconds so that a copy can be stopped on the way. Its own
    node is taken away: LVM would see the physical volume twice. Called again, it changes the time."""
    disk = part.removesuffix("p1")
    known = f"/dev/mapper/{name}"
    size = g.size(known if Path(known).exists() else part)
    table = f"0 {size // 512} delay {disk} 2048 0 {disk} 2048 {ms}"
    if Path(known).exists():
        g.sh(f"dmsetup reload {name} --table '{table}' && dmsetup resume {name}")
    else:
        g.sh(f"partx -d --nr 1 {disk}")
        g.sh(f"dmsetup create {name} --table '{table}'")
    return known


def pull_plug(g, *devs):
    g.sh("for d in " + " ".join(devs) + "; do dmsetup suspend --noflush --nolockfs $d & done; wait")
    g.freeze(sync=False)
    g.sh("for d in " + " ".join(devs) + "; do dmsetup resume $d; done")


def lv(g, name, size, extra="", vg="vg0", fill=True, on=""):
    g.sh(f"lvcreate -y -Wn -Zn -n {name} -L {size}m {extra} {vg} {on}")
    if fill:
        g.fill(f"/dev/{vg}/{name}", name[:4])


@case("lvm-linear")
def _(g):
    pvs(g, on_partition(g, 40))
    lv(g, "one", 8)
    lv(g, "two", 6)
    g.sh("lvextend -L 14m vg0/one")
    g.fill("/dev/vg0/one", "O")
    g.lv("vg0", "one", "two")


@case("lvm-whole-disk")
def _(g):
    pvs(g, g.disks(32))
    lv(g, "one", 8)
    lv(g, "two", 6)
    g.lv("vg0", "one", "two")


@case("lvm-two-pvs")
def _(g):
    pvs(g, on_partition(g, 20, 24))
    lv(g, "span", 30)
    lv(g, "tail", 5)
    g.lv("vg0", "span", "tail")


@case("lvm-one-disk-two-pvs")
def _(g):
    """One disk, two partitions, both PVs of one group: common after a disk was enlarged."""
    d, = g.disks(48)
    partition(g, d, [(1, 16, LVM), (18, 28, LVM)])
    pvs(g, [d + "p1", d + "p2"])
    lv(g, "small", 6)
    lv(g, "span", 20)
    lv(g, "last", 6, on=d + "p2")
    g.lv("vg0", "small", "span", "last")


def lvm_striped(name, n, size_kb, extent="1m"):
    def run(g):
        pvs(g, on_partition(g, *[20] * n), extent=extent)
        lv(g, "str", 4 * n, f"-i {n} -I {size_kb}k")
        lv(g, "lin", 3)
        g.sh(f"lvextend -y -L {8 * n}m vg0/str")
        g.fill("/dev/vg0/str", "S")
        g.lv("vg0", "str", "lin")
    CASES[f"lvm-striped-{name}"] = run


lvm_striped("2-64k", 2, 64)
lvm_striped("3-4k", 3, 4)
lvm_striped("2-512k", 2, 512)
lvm_striped("4-256k", 4, 256)
lvm_striped("2-1m-4m", 2, 1024, "4m")


@case("lvm-striped-one-pv")
def _(g):
    """Two PVs on one disk, striped over both."""
    d, = g.disks(48)
    partition(g, d, [(1, 20, LVM), (22, 20, LVM)])
    pvs(g, [d + "p1", d + "p2"])
    lv(g, "str", 12, "-i 2 -I 64k")
    g.lv("vg0", "str")


@case("lvm-extents")
def _(g):
    pvs(g, on_partition(g, 40), extent="4k", pvmore="--dataalignment 333k --bootloaderareasize 2m")
    lv(g, "one", 7)
    lv(g, "two", 6)
    g.sh("lvreduce -f -y -L 3m vg0/one")
    g.sh("lvextend -L 9m vg0/two")
    g.sh("lvextend -L 5m vg0/one")
    g.fill("/dev/vg0/one", "1")
    g.fill("/dev/vg0/two", "2")
    g.lv("vg0", "one", "two")


@case("lvm-mirror-old")
def _(g):
    pvs(g, on_partition(g, 20, 20, 20))
    lv(g, "mir", 8, "--type mirror -m1 --mirrorlog disk")
    lv(g, "core", 6, "--type mirror -m1 --mirrorlog core")
    g.lv("vg0", "mir", "core")


def lvm_raid(kind, n, extra, meta_only=False):
    def run(g):
        pvs(g, on_partition(g, *[20] * n))
        g.sh(f"lvcreate -y -Wn -n r --type {kind} {extra} -L 8m vg0")
        for _ in range(200):
            if g.sh("lvs --noheadings -o sync_percent vg0/r").strip() in ("100.00", ""):
                break
            time.sleep(0.1)
        g.fill("/dev/vg0/r", "R")
        g.lv("vg0", "r")
    CASES[f"lvm-raid-{kind}-{n}"] = run


lvm_raid("raid0", 3, "-i3 -I64k")
lvm_raid("raid0_meta", 2, "-i2 -I64k")
lvm_raid("raid1", 2, "-m1")
lvm_raid("raid1", 3, "-m2")
lvm_raid("raid4", 3, "-i2 -I64k")
for kind in ("raid5_ls", "raid5_la", "raid5_rs", "raid5_ra", "raid5_n"):
    lvm_raid(kind, 4, "-i3 -I64k")
for kind in ("raid6_zr", "raid6_nr", "raid6_nc", "raid6_ls_6", "raid6_rs_6", "raid6_la_6", "raid6_ra_6", "raid6_n_6"):
    lvm_raid(kind, 5, "-i3 -I64k")
lvm_raid("raid10", 4, "-i2 -m1 -I64k")


@case("lvm-raid1-extended")
def _(g):
    pvs(g, on_partition(g, 30, 30))
    g.sh("lvcreate -y -Wn -n r --type raid1 -m1 -L 6m vg0")
    lv(g, "between", 3)
    g.sh("lvextend -y -L 12m vg0/r")
    time.sleep(1)
    g.fill("/dev/vg0/r", "R")
    g.lv("vg0", "r", "between")


@case("lvm-raid1-stale-leg")
def _(g):
    """A RAID1 volume whose first PV was away while it was written: its leg is old."""
    disks = on_partition(g, 24, 24)
    pvs(g, disks)
    g.sh("lvcreate -y -Wn -n r --type raid1 -m1 -L 8m vg0")
    time.sleep(2)
    g.fill("/dev/vg0/r", "R")
    g.sh("vgchange -an vg0")
    hide = """--config 'devices { filter=["r|%s|","a|.*|"] global_filter=["r|%s|","a|.*|"] }'""" % (disks[0], disks[0])
    g.sh(f"vgchange -ay --activationmode degraded {hide} vg0")
    g.scatter("/dev/vg0/r", "late", 80, 400)
    g.volume("vg0/r", "/dev/vg0/r", layer="lvm")
    g.sh(f"vgchange -an {hide} vg0")


@case("lvm-raid1-integrity")
def _(g):
    pvs(g, on_partition(g, 30, 30))
    g.sh("lvcreate -y -Wn -n r --type raid1 -m1 --raidintegrity y -L 6m vg0")
    time.sleep(3)
    g.fill("/dev/vg0/r", "R")
    g.lv("vg0", "r")


def lvm_thin(name, chunk, extra="", raid=False, room=36):
    def run(g):
        disks = on_partition(g, 60, 60) if raid else on_partition(g, 90)
        pvs(g, disks)
        if raid:
            g.sh("lvcreate -y -n pool --type raid1 -m1 -L 24m vg0")
            g.sh("lvcreate -y -n pmeta --type raid1 -m1 -L 4m vg0")
            time.sleep(2)
            g.sh(f"lvconvert -y --type thin-pool --chunksize {chunk}k --poolmetadata vg0/pmeta vg0/pool")
        else:
            g.sh(f"lvcreate -y --type thin-pool --chunksize {chunk}k --poolmetadatasize 4m -L {room}m -n pool vg0 {extra}")
        g.sh("lvcreate -y -V 40m -T vg0/pool -n t1")
        g.sh("lvcreate -y -V 13m -T vg0/pool -n t2")
        g.scatter("/dev/vg0/t1", "t1", 25, 600)         # holes between
        g.fill("/dev/vg0/t2", "t2")
        g.sh("lvcreate -y -s -n s1 vg0/t1")
        g.sh("lvchange -ay -K vg0/s1")
        g.scatter("/dev/vg0/t1", "after", 15, 200)
        g.scatter("/dev/vg0/s1", "insnap", 10, 200)
        g.sh("lvcreate -y -s -n s2 vg0/s1")
        g.sh("lvchange -ay -K vg0/s2")
        g.scatter("/dev/vg0/s2", "ins2", 10, 100)
        g.sh("lvremove -y vg0/s1")
        g.sh("lvextend -y -L 44m vg0/t1")
        g.lv("vg0", "t1", "t2", "s2")
    CASES[f"lvm-thin-{name}"] = run


lvm_thin("64k", 64)
lvm_thin("128k", 128)
lvm_thin("192k", 192)
lvm_thin("1m", 1024, room=70)
lvm_thin("raid1", 64, raid=True)


@case("lvm-thin-external-origin")
def _(g):
    pvs(g, on_partition(g, 80))
    lv(g, "base", 12)
    g.sh("lvchange -an vg0/base")
    g.sh("lvchange -pr vg0/base")
    g.sh("lvcreate -y --type thin-pool --chunksize 64k --poolmetadatasize 4m -L 24m -n pool vg0")
    g.sh("lvcreate -y -s --thinpool vg0/pool -n over vg0/base")
    g.sh("lvchange -ay -K vg0/over")
    g.scatter("/dev/vg0/over", "over", 15, 100)
    g.sh("lvextend -y -L 16m vg0/over")
    g.sh("lvchange -ay vg0/base")
    g.lv("vg0", "over", "base")


@case("lvm-thin-many")
def _(g):
    """Enough scattered mappings for a mapping tree of more than one level."""
    pvs(g, on_partition(g, 140))
    g.sh("lvcreate -y --type thin-pool --chunksize 64k --poolmetadatasize 4m -L 110m -n pool vg0")
    g.sh("lvcreate -y -V 400m -T vg0/pool -n t1")
    g.scatter("/dev/vg0/t1", "m", 700, 8)
    g.sh("lvcreate -y -s -n s1 vg0/t1")
    g.sh("lvchange -ay -K vg0/s1")
    g.scatter("/dev/vg0/t1", "n", 300, 8)
    g.lv("vg0", "t1", "s1")


def lvm_snapshot(name, chunk, small=False):
    def run(g):
        pvs(g, on_partition(g, 80))
        lv(g, "base", 12)
        g.sh(f"lvcreate -y -s -c {chunk}k -L 14m -n snap vg0/base")
        g.scatter("/dev/vg0/base", "late", 40, 200)
        g.scatter("/dev/vg0/snap", "insnap", 15, 100)
        g.sh(f"lvcreate -y -s -c {chunk}k -L 6m -n snap2 vg0/base")
        g.scatter("/dev/vg0/base", "later", 10, 100)
        g.lv("vg0", "base", "snap", "snap2")
    CASES[f"lvm-snapshot-{name}"] = run


lvm_snapshot("4k", 4)
lvm_snapshot("32k", 32)
lvm_snapshot("512k", 512)


@case("lvm-snapshot-full")
def _(g):
    """A snapshot whose store ran out: Linux marks it invalid and reads fail."""
    pvs(g, on_partition(g, 60))
    lv(g, "base", 12)
    g.sh("lvcreate -y -s -c 4k -L 2m -n snap vg0/base")
    g.write("/dev/vg0/base", "over")
    g.info["invalid"] = ["vg0/snap"]
    g.lv("vg0", "base")
    g.info["dmsetup"] = g.sh("dmsetup status")


@case("lvm-snapshot-merging")
def _(g):
    """lvconvert --merge of a snapshot whose origin is in use: begun at the next activation, stopped part way."""
    part, = on_partition(g, 60)
    slow = delayed(g, part, 0)
    pvs(g, [slow])
    lv(g, "base", 12)
    g.sh("lvcreate -y -s -c 4k -L 14m -n snap vg0/base")
    g.write("/dev/vg0/base", "late")
    g.scatter("/dev/vg0/snap", "insnap", 15, 100)
    with open("/dev/vg0/base", "rb"):
        g.sh("lvconvert --merge vg0/snap")
    g.sh("vgchange -an vg0")
    delayed(g, part, 60)
    g.sh("vgchange -ay vg0", ok=None)
    time.sleep(0.5)
    g.info["dmsetup"] = g.sh("dmsetup status")
    pull_plug(g, slow)
    delayed(g, part, 0)
    g.lv("vg0", "base")


def heat(g, name, places, size):
    """The same places written over and over until dm-cache has taken them in (it looks once a second)."""
    for _ in range(150):
        for at in places:
            g.write(f"/dev/vg0/{name}", "hot", at, size)
        status = g.sh("dmsetup status vg0-" + name)
        if int(status.split()[6].split("/")[0]) >= len(places) // 2:
            return
        time.sleep(0.1)
    raise RuntimeError("nothing went into the cache: " + status)


def lvm_cache(name, mode, pool=True):
    def run(g):
        pvs(g, on_partition(g, 60, 40))
        lv(g, "slow", 24)
        if pool:
            g.sh("lvcreate -y --type cache-pool -L 10m --chunksize 32k --poolmetadatasize 4m -n fast vg0")
            g.sh(f"lvconvert -y --type cache --cachepool vg0/fast --cachemode {mode} vg0/slow")
        else:
            g.sh("lvcreate -y -L 12m -n fast vg0")
            g.sh(f"lvconvert -y --type cache --cachevol vg0/fast --cachemode {mode} vg0/slow")
        g.scatter("/dev/vg0/slow", "hot", 40, 60)
        heat(g, "slow", [at * 65536 * 7 for at in range(24)], 65536)
        g.scatter("/dev/vg0/slow", "last", 40, 60)
        g.info["dmsetup"] = g.sh("dmsetup status")
        g.lv("vg0", "slow")
        g.freeze()
    CASES[f"lvm-cache-{name}"] = run


lvm_cache("writethrough", "writethrough")
lvm_cache("writeback", "writeback")
lvm_cache("writeback-vol", "writeback", False)


@case("lvm-writecache")
def _(g):
    pvs(g, on_partition(g, 60, 40))
    lv(g, "slow", 16)
    g.sh("lvcreate -y -L 12m -n fast vg0")
    g.sh("lvchange -an vg0/slow vg0/fast")
    g.sh("lvconvert -y --type writecache --cachevol vg0/fast vg0/slow")
    g.sh("lvchange -ay vg0/slow")
    g.scatter("/dev/vg0/slow", "hot", 40, 60, step=4096)
    g.lv("vg0", "slow")
    g.freeze()


@case("lvm-tags-names")
def _(g):
    pvs(g, on_partition(g, 60), vg="vg-with.dots_1", more="--addtag 'a.b/c=d:e#f&g'")
    vg = "vg-with.dots_1"
    lv(g, "lv-a--b", 4, "--addtag 'x#y'", vg=vg)
    lv(g, "old", 4, vg=vg)
    lv(g, "gone", 4, vg=vg)
    lv(g, "last", 4, vg=vg)
    g.sh(f"lvrename {vg}/old {vg}/new.name")
    g.sh(f"lvremove -y {vg}/gone")
    lv(g, "again", 7, vg=vg)
    g.sh(f"pvchange --addtag '@pv#1' {g.loops[0]}p1")
    g.sh(f"vgrename {vg} renamed")
    g.lv("renamed", "lv-a--b", "new.name", "last", "again")


@case("lvm-pvmove")
def _(g):
    disks = on_partition(g, 30, 30)
    pvs(g, disks)
    lv(g, "one", 10, on=disks[0])
    lv(g, "two", 6, on=disks[0])
    g.sh(f"pvmove -i1 -n one {disks[0]} {disks[1]}", timeout=120)
    g.scatter("/dev/vg0/one", "late", 30)
    g.lv("vg0", "one", "two")


@case("lvm-pvmove-halfway")
def _(g):
    """The plug pulled in the middle of a pvmove, writes going on."""
    disks = on_partition(g, 40, 40)
    slow = delayed(g, disks[1], 0)
    pvs(g, [disks[0], slow])
    lv(g, "one", 24, on=disks[0])
    lv(g, "two", 6, on=disks[0])
    g.write(slow, "old", 8 << 20, 28 << 20)
    delayed(g, disks[1], 150)
    mover = subprocess.Popen(f"pvmove -i1 {disks[0]} {slow}", shell=True, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    g.scatter("/dev/vg0/one", "during", 5)
    g.info["dmsetup"] = g.sh("dmsetup status")
    g.volume("vg0/one", "/dev/vg0/one", layer="lvm")
    g.volume("vg0/two", "/dev/vg0/two", layer="lvm")
    pull_plug(g, slow)
    mover.send_signal(signal.SIGKILL)


@case("lvm-metadata-wrap")
def _(g):
    """Many changes: the text metadata goes round its circular buffer; stopped where the current copy wraps."""
    part, = on_partition(g, 60)
    pvs(g, [part], pvmore="--metadatasize 32k")
    lv(g, "one", 8)
    lv(g, "two", 6)
    for n in range(900):
        g.sh(f"lvchange --addtag tag{n:03d} vg0/two" if n < 60 else f"lvchange --{'add' if n % 2 else 'del'}tag x vg0/one",
             ok=None)
        with open(part, "rb") as f:
            f.seek(4096 + 40)
            offset, size = (int.from_bytes(f.read(8), "little") for _ in range(2))
            f.seek(4096 + 32)
            whole = int.from_bytes(f.read(8), "little")
        if offset + size > whole:
            g.info["wrapped"] = [n, offset, size, whole]
            break
    else:
        raise RuntimeError("the metadata never wrapped")
    g.lv("vg0", "one", "two")


@case("lvm-mda-none")
def _(g):
    """Two PVs, the first with no metadata area (--metadatacopies 0)."""
    disks = on_partition(g, 24, 24)
    g.sh(f"pvcreate -ff -y --metadatacopies 0 {disks[0]}")
    g.sh(f"pvcreate -ff -y {disks[1]}")
    g.sh(f"vgcreate -s 1m vg0 {' '.join(disks)}")
    lv(g, "one", 10, on=disks[0])
    lv(g, "span", 24)
    g.lv("vg0", "one", "span")


@case("lvm-mda-ignored")
def _(g):
    disks = on_partition(g, 24, 24)
    pvs(g, disks)
    lv(g, "early", 4)
    g.sh("vgchange --vgmetadatacopies 1 vg0")
    lv(g, "one", 10, on=disks[0])
    lv(g, "span", 24)
    g.lv("vg0", "early", "one", "span")


@case("lvm-mda-two-copies")
def _(g):
    pvs(g, on_partition(g, 40), pvmore="--metadatacopies 2")
    lv(g, "one", 10)
    lv(g, "two", 10)
    g.lv("vg0", "one", "two")


def lvm_stale(which):
    def run(g):
        """One PV away while the group was changed: its metadata is older than the other's."""
        disks = on_partition(g, 40, 40)
        pvs(g, disks)
        lv(g, "keep", 6, on=disks[which])
        lv(g, "moved", 8, on=disks[1 - which])
        lv(g, "gone", 6, on=disks[1 - which])
        lv(g, "tail", 4, on=disks[1 - which])
        g.sh("vgchange -an vg0")
        away = disks[which]
        old = Path("/tmp/w/old.meta")
        with open(away, "rb") as f:
            old.write_bytes(f.read(1 << 20))
        g.sh("vgchange -ay vg0")
        g.sh("lvremove -y vg0/gone")
        g.sh("lvextend -L 14m vg0/moved %s" % disks[1 - which])
        lv(g, "new", 5, on=disks[1 - which])
        g.fill("/dev/vg0/moved", "M")
        g.lv("vg0", "keep", "moved", "tail", "new")
        g.sh("vgchange -an vg0")
        with open(away, "r+b") as f:        # as the PV was when it was unplugged
            f.write(old.read_bytes())
    CASES[f"lvm-stale-pv-{which}"] = run


lvm_stale(0)
lvm_stale(1)


@case("lvm-same-name")
def _(g):
    """Two different volume groups of one name, each on its own disk."""
    a, b = on_partition(g, 30, 30)
    pvs(g, [a])
    lv(g, "root", 8)
    lv(g, "onlya", 4)
    g.lv("vg0", "root", "onlya", )
    for v in g.volumes:
        v["disk"] = 0
    g.sh("vgchange -an vg0")
    hide = """--config 'devices { filter=["r|%s|","a|.*|"] global_filter=["r|%s|","a|.*|"] }'""" % (a, a)
    g.sh(f"pvcreate -ff -y {hide} {b}")
    g.sh(f"vgcreate -s 1m {hide} vg0 {b}")
    g.sh(f"lvcreate -y -Wn -Zn -n onlyb -L 3m {hide} vg0")
    g.sh(f"lvcreate -y -Wn -Zn -n root -L 8m {hide} vg0")
    g.fill("/dev/vg0/root", "ROOTB")
    g.fill("/dev/vg0/onlyb", "ONLYB")
    for name in ("root", "onlyb"):
        g.volume(f"vg0/{name}", f"/dev/vg0/{name}", layer="lvm", disk=1)
    g.info["lvs"]["vg0"] = json.loads(g.sh(f"vgs --reportformat json -o vg_uuid {hide} vg0"))["report"][0]["vg"]
    g.sh(f"vgchange -an {hide} vg0")


@case("lvm-pv-missing")
def _(g):
    disks = on_partition(g, 24, 24)
    pvs(g, disks)
    lv(g, "here", 8, on=disks[0])
    lv(g, "there", 4, on=disks[1])
    lv(g, "span", 24)
    g.lv("vg0", "here", "span", "there")


@case("lvm-exported")
def _(g):
    pvs(g, on_partition(g, 30))
    lv(g, "one", 8)
    g.lv("vg0", "one")
    g.sh("vgchange -an vg0")
    g.sh("lvm vgexport vg0")


@case("lvm-shrunk-metadata-left")
def _(g):
    """A group removed and another made over the same PV: old metadata text lies in the buffer still."""
    part, = on_partition(g, 40)
    pvs(g, [part])
    lv(g, "old", 8)
    g.sh("lvm vgremove -ff -y vg0")
    g.sh(f"vgcreate -s 2m vg1 {part}")
    lv(g, "new", 6, vg="vg1")
    g.lv("vg1", "new")


def small(name):
    """A small case for the fixtures of tests/test_volume_layers.py."""
    return case("lvm-small-" + name)


@small("striped")
def _(g):
    pvs(g, on_partition(g, 9, 9), extent="256k")
    lv(g, "str", 2, "-i 2 -I 16k")
    lv(g, "lin", 1)
    g.sh("lvextend -y -L 3m vg0/str")
    g.fill("/dev/vg0/str", "S")
    g.lv("vg0", "str", "lin")


@small("raid5")
def _(g):
    pvs(g, on_partition(g, 10, 10, 10), extent="256k")
    lv(g, "plain", 1)
    g.sh("lvcreate -y -Wn -n r --type raid5_ls -i2 -I16k -L 2m vg0")
    time.sleep(2)
    g.fill("/dev/vg0/r", "R")
    g.lv("vg0", "plain", "r")


@small("raid1-stale")
def _(g):
    disks = on_partition(g, 10, 10)
    pvs(g, disks, extent="256k")
    g.sh("lvcreate -y -Wn -n r --type raid1 -m1 -L 2m vg0")
    time.sleep(2)
    g.fill("/dev/vg0/r", "R")
    g.sh("vgchange -an vg0")
    hide = """--config 'devices { filter=["r|%s|","a|.*|"] global_filter=["r|%s|","a|.*|"] }'""" % (disks[0], disks[0])
    g.sh(f"vgchange -ay --activationmode degraded {hide} vg0")
    g.scatter("/dev/vg0/r", "late", 20, 100)
    g.volume("vg0/r", "/dev/vg0/r", layer="lvm")
    g.sh(f"vgchange -an {hide} vg0")


@small("thin")
def _(g):
    pvs(g, on_partition(g, 14), extent="256k")
    g.sh("lvcreate -y --type thin-pool --chunksize 64k --poolmetadatasize 2m -L 6m -n pool vg0")
    g.sh("lvcreate -y -V 4m -T vg0/pool -n t")
    g.scatter("/dev/vg0/t", "t", 8, 200)
    g.sh("lvcreate -y -s -n s vg0/t")
    g.sh("lvchange -ay -K vg0/s")
    g.scatter("/dev/vg0/t", "after", 5, 100)
    g.lv("vg0", "t", "s")


@small("thin-external")
def _(g):
    pvs(g, on_partition(g, 14), extent="256k")
    lv(g, "base", 2)
    g.sh("lvchange -an vg0/base")
    g.sh("lvchange -pr vg0/base")
    g.sh("lvcreate -y --type thin-pool --chunksize 64k --poolmetadatasize 2m -L 3m -n pool vg0")
    g.sh("lvcreate -y -s --thinpool vg0/pool -n over vg0/base")
    g.sh("lvchange -ay -K vg0/over")
    g.scatter("/dev/vg0/over", "over", 6, 100)
    g.sh("lvextend -y -L 3m vg0/over")
    g.lv("vg0", "over")


@small("snapshot")
def _(g):
    pvs(g, on_partition(g, 14), extent="256k")
    lv(g, "base", 2)
    g.sh("lvcreate -y -s -c 4k -L 3m -n snap vg0/base")
    g.sh("lvcreate -y -s -c 4k -L 256k -n full vg0/base")
    g.scatter("/dev/vg0/base", "late", 15, 200)
    g.scatter("/dev/vg0/snap", "insnap", 6, 100)
    g.info["dmsetup"] = g.sh("dmsetup status")
    g.lv("vg0", "base", "snap")


@small("cache")
def _(g):
    pvs(g, on_partition(g, 22), extent="256k")
    lv(g, "slow", 4)
    g.sh("lvcreate -y --type cache-pool -L 2m --chunksize 32k --poolmetadatasize 2m -n fast vg0")
    g.sh("lvconvert -y --type cache --cachepool vg0/fast --cachemode writeback vg0/slow")
    heat(g, "slow", [at * 98304 for at in range(12)], 32768)
    for at in range(12):
        g.write("/dev/vg0/slow", "newer", at * 98304, 16384)
    g.info["dmsetup"] = g.sh("dmsetup status")
    g.lv("vg0", "slow")
    g.freeze()


@small("writecache")
def _(g):
    pvs(g, on_partition(g, 16), extent="256k")
    lv(g, "slow", 2)
    g.sh("lvcreate -y -L 2m -n fast vg0")
    g.sh("lvchange -an vg0/slow vg0/fast")
    g.sh("lvconvert -y --type writecache --cachevol vg0/fast vg0/slow")
    g.sh("lvchange -ay vg0/slow")
    g.scatter("/dev/vg0/slow", "hot", 20, 6, step=4096)
    g.lv("vg0", "slow")
    g.freeze()


@small("stale-pv")
def _(g):
    """One PV away while the group was changed."""
    disks = on_partition(g, 9, 9)
    pvs(g, disks, extent="256k")
    lv(g, "keep", 1, on=disks[0])
    lv(g, "moved", 1, on=disks[1])
    lv(g, "tail", 1, on=disks[1])
    g.sh("vgchange -an vg0")
    with open(disks[0], "rb") as f:
        old = f.read(1 << 20)
    g.sh("vgchange -ay vg0")
    g.sh("lvextend -L 2m vg0/moved %s" % disks[1])
    lv(g, "new", 1, on=disks[1])
    g.fill("/dev/vg0/moved", "M")
    g.lv("vg0", "keep", "moved", "tail", "new")
    g.sh("vgchange -an vg0")
    with open(disks[0], "r+b") as f:
        f.write(old)


@small("mda-none")
def _(g):
    disks = on_partition(g, 9, 9)
    g.sh(f"pvcreate -ff -y --metadatacopies 0 {disks[0]}")
    g.sh(f"pvcreate -ff -y {disks[1]}")
    g.sh(f"rm -rf /dev/vg0; vgcreate -s 256k vg0 {' '.join(disks)}")
    lv(g, "one", 2, on=disks[0])
    g.lv("vg0", "one")


@small("pvmove")
def _(g):
    disks = on_partition(g, 9, 9)
    slow = delayed(g, disks[1], 0)
    pvs(g, [disks[0], slow], extent="256k")
    lv(g, "one", 4, on=disks[0])
    g.write(slow, "old", 2 << 20, 3 << 20)
    delayed(g, disks[1], 400)
    mover = subprocess.Popen(f"pvmove -i1 {disks[0]} {slow}", shell=True, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
    time.sleep(1)
    g.info["dmsetup"] = g.sh("dmsetup status")
    g.volume("vg0/one", "/dev/vg0/one", layer="lvm")
    pull_plug(g, slow)
    mover.send_signal(signal.SIGKILL)


def lvm_random(seed):
    def run(g):
        """Random creates, extends, reduces, renames, removals and moves of linear and striped volumes."""
        rng = g.rng
        parts = on_partition(g, 60, 50, 40)
        pvs(g, parts, extent=rng.choice(["64k", "512k", "1m", "4m"]))
        have, made = {}, 0
        for _ in range(rng.randint(8, 18)):
            op = rng.choice(["create", "create", "extend", "extend", "reduce", "rename", "remove", "move"])
            if op == "create" or not have:
                stripes = rng.choice([1, 1, 2, 3])
                name = f"v{made}"
                made += 1
                extra = f"-i {stripes} -I {rng.choice([4, 32, 64, 256])}k" if stripes > 1 else ""
                if g.sh(f"lvcreate -y -Wn -Zn -n {name} -L {rng.randint(1, 5) * 4}m {extra} vg0 && echo made",
                        ok=None).find("made") >= 0:
                    have[name] = True
                continue
            name = rng.choice(list(have))
            if op == "extend":
                g.sh(f"lvextend -y -L +{rng.randint(1, 4) * 4}m vg0/{name}", ok=None)
            elif op == "reduce":
                g.sh(f"lvreduce -f -y -L -4m vg0/{name}", ok=None)
            elif op == "rename":
                g.sh(f"lvrename vg0/{name} vg0/{name}r")
                have[name + "r"] = have.pop(name)
            elif op == "remove":
                g.sh(f"lvremove -y vg0/{name}")
                del have[name]
            elif op == "move":
                g.sh(f"pvmove -i1 {rng.choice(parts)}", ok=None)
        for name in have:
            g.fill(f"/dev/vg0/{name}", name)
        g.lv("vg0", *have)
    CASES[f"lvm-random-{seed}"] = run


for seed in range(24):
    lvm_random(seed)


# -- kinds the cases above have none of: shared names, leftovers, moves and reshapes stopped, disks that disagree

def without(*disks) -> str:
    """The option that hides these disks from one LVM command."""
    names = ",".join(f'"r|^{d}$|"' for d in disks)
    return f"""--config 'devices {{ filter=[{names},"a|.*|"] global_filter=[{names},"a|.*|"] }}'"""


def metadata(dev: str) -> str:
    """The metadata text a physical volume's first area points to."""
    with open(dev, "rb") as f:
        f.seek(4096 + 40)
        at, size = struct.unpack("<QQ", f.read(16))
        f.seek(4096 + at)
        return f.read(size).decode(errors="replace")


def settled(g, name="r", vg="vg0") -> None:
    """Until a RAID volume is in step and nothing runs on it."""
    for _ in range(600):
        words = g.sh(f"dmsetup status {vg}-{name}").split()
        done, all_ = words[6].split("/")
        if words[7] == "idle" and done == all_:
            return
        time.sleep(0.1)
    raise RuntimeError("the RAID did not settle: " + " ".join(words))


@case("lvm-names-of-pvs")
def _(g):
    """Logical volumes with the names LVM gives physical volumes in its text."""
    disks = on_partition(g, 24, 24)
    pvs(g, disks)
    lv(g, "pv1", 5, on=disks[0])
    lv(g, "pv0", 4, on=disks[1])
    lv(g, "str", 8, "-i 2 -I 64k")
    lv(g, "tail", 3, on=disks[1])
    g.lv("vg0", "pv1", "pv0", "str", "tail")


@case("lvm-names-odd")
def _(g):
    """Names that look like something else: numbers, keys of the text, the group's own."""
    pvs(g, on_partition(g, 60), vg="a+b")
    names = ["0", "12", "1.5", "0x1f", "segment1", "status", "id", "a+b", "true", "pv0"]
    for name in names:
        lv(g, name, 2, vg="a+b")
    g.lv("a+b", *names)


@small("names-of-pvs")
def _(g):
    disks = on_partition(g, 9, 9)
    pvs(g, disks, extent="256k")
    lv(g, "pv1", 1, on=disks[0])
    lv(g, "str", 2, "-i 2 -I 16k")
    lv(g, "tail", 1, on=disks[1])
    g.lv("vg0", "pv1", "str", "tail")


def lvm_moving(name, first, second, delay, atomic=False, sizes=(40, 40), extent="1m"):
    """A pvmove of a volume in two segments, stopped when the first has been moved and the second not. What is written
    to the first then is in the new place alone."""
    def run(g):
        disks = on_partition(g, *sizes)
        slow = delayed(g, disks[1], 0)
        pvs(g, [disks[0], slow], extent=extent)
        lv(g, "one", first, on=disks[0])
        lv(g, "between", 1, on=disks[0])
        g.sh(f"lvextend -y -L +{second}m vg0/one {disks[0]}")
        g.fill("/dev/vg0/one", "O")
        g.write(slow, "old", 2 << 20, g.size(slow) - (4 << 20))
        delayed(g, disks[1], delay)
        mover = subprocess.Popen(f"pvmove -i1 {'--atomic' if atomic else ''} -n one {disks[0]} {slow}", shell=True,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(300):
            text = metadata(disks[0])
            if atomic and "pvmove0" in text or "extents_moved" in text and any(
                    part.split("extents_moved = ")[1].split()[0] == part.split("extent_count = ")[1].split()[0]
                    for part in text.split("segment")[1:] if "extents_moved = " in part and "extent_count = " in part):
                break
            time.sleep(0.1)
        else:
            mover.send_signal(signal.SIGKILL)
            raise RuntimeError("no segment was finished: " + text[-1500:])
        time.sleep(0.5)
        g.write("/dev/vg0/one", "during", 0, 1 << 19)
        g.info["text"] = metadata(disks[0])
        g.info["dmsetup"] = g.sh("dmsetup status; dmsetup table")
        g.volume("vg0/one", "/dev/vg0/one", layer="lvm")
        g.volume("vg0/between", "/dev/vg0/between", layer="lvm")
        pull_plug(g, slow)
        mover.send_signal(signal.SIGKILL)
    CASES[name] = run


lvm_moving("lvm-pvmove-one-segment-done", 4, 20, 150)
lvm_moving("lvm-pvmove-atomic", 4, 20, 150, atomic=True)
lvm_moving("lvm-small-pvmove-segments", 1, 3, 400, sizes=(9, 9), extent="256k")


@case("lvm-pvmove-under-thin-and-stripes")
def _(g):
    """The volumes under others are moved: a pool's data, one leg of a striped volume."""
    disks = on_partition(g, 60, 30, 60)
    slow = delayed(g, disks[2], 0)
    pvs(g, [disks[0], disks[1], slow])
    g.sh(f"lvcreate -y --type thin-pool --chunksize 64k --poolmetadatasize 4m -L 20m -n pool vg0 {disks[0]}")
    g.sh("lvcreate -y -V 40m -T vg0/pool -n t")
    g.scatter("/dev/vg0/t", "t", 25, 300)
    lv(g, "str", 8, "-i 2 -I 64k", on=f"{disks[0]} {disks[1]}")
    g.write(slow, "old", 2 << 20, 50 << 20)
    delayed(g, disks[2], 150)
    mover = subprocess.Popen(f"pvmove -i1 {disks[0]} {slow}", shell=True, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
    time.sleep(4)
    g.info["text"] = metadata(disks[0])
    g.info["dmsetup"] = g.sh("dmsetup status")
    for name in ("t", "str"):
        g.volume(f"vg0/{name}", f"/dev/vg0/{name}", layer="lvm")
    pull_plug(g, slow)
    mover.send_signal(signal.SIGKILL)


def lvm_reshape(name, disks, make, *steps, size=8, delay=0, mb=40):
    """lvconvert of a RAID volume: another number of stripes, their size or the layout. `delay`: stopped on the way."""
    def run(g):
        parts = on_partition(g, *[mb] * disks)
        first = delayed(g, parts[0], 0) if delay else parts[0]
        pvs(g, [first, *parts[1:]], extent="512k")
        g.sh(f"lvcreate -y -Wn -n r {make} -L {size}m vg0")
        settled(g)
        g.fill("/dev/vg0/r", "R")
        lv(g, "after", 1 if name.startswith("small") else 3)
        for n, step in enumerate(steps):
            last = delay and n == len(steps) - 1
            if last:
                delayed(g, parts[0], delay)
            g.sh(f"lvconvert -y {step} vg0/r", timeout=170)
            if last:
                break
            settled(g)
        if delay:
            for _ in range(100):
                words = g.sh("dmsetup status vg0-r").split()
                if words[7] == "reshape" and int(words[6].split("/")[0]):
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("no reshape was seen: " + " ".join(words))
            time.sleep(0.5)
        else:
            g.sh("lvchange -an vg0/r")          # until then Linux gives the size it had before
            g.info["again"] = g.sh("lvchange -ay vg0/r 2>&1; dmesg | tail -5", ok=None)
            if not Path("/dev/vg0/r").exists():
                g.info["not"] = ["vg0/r"]
                g.info["text"] = metadata(parts[1])
                return g.lv("vg0", "after")
            settled(g)
            g.write("/dev/vg0/r", "end", g.size("/dev/vg0/r") - (1 << 20), 1 << 20)     # what became larger has data
        g.info["text"] = metadata(parts[1])
        g.info["dmsetup"] = g.sh("dmsetup status; dmsetup table")
        if delay:                       # what lies beyond the place reached cannot be read: zeros here
            g.info["errors"] = g.tolerant("vg0/r", "/dev/vg0/r", layer="lvm")
            g.lv("vg0", "after")
        else:
            g.lv("vg0", "r", "after")
        g.info["dmsetup after"] = g.sh("dmsetup status")
        if delay:
            pull_plug(g, first)
            delayed(g, parts[0], 0)
    CASES[f"lvm-{name}"] = run


R5 = "--type raid5_ls -i2 -I64k"
lvm_reshape("small-reshape-raid5", 3, "--type raid5_ls -i2 -I16k", "--stripesize 32k", size=4, mb=9)
lvm_reshape("small-reshape-raid10", 4, "--type raid10 -i2 -m1 -I16k", "--stripesize 32k", size=2, mb=9)
lvm_reshape("reshape-raid5-stripes", 5, R5, "--stripes 3")
lvm_reshape("reshape-raid5-stripes-cleaned", 5, R5, "--stripes 3", "--stripes 3")
lvm_reshape("reshape-raid5-stripes-twice", 6, R5, "--stripes 3", "--stripes 4")
lvm_reshape("reshape-raid5-stripesize", 4, R5, "--stripesize 128k")
lvm_reshape("reshape-raid5-stripesize-twice", 4, R5, "--stripesize 128k", "--stripesize 32k")
lvm_reshape("reshape-raid5-layout", 4, R5, "--type raid5_ra")
lvm_reshape("reshape-raid5-fewer", 5, "--type raid5_ls -i3 -I64k", "-f --stripes 2", size=12)
lvm_reshape("reshape-raid5-fewer-ended", 5, "--type raid5_ls -i3 -I64k", "-f --stripes 2", "--stripes 2", size=12)
lvm_reshape("reshape-raid6-stripes", 6, "--type raid6_zr -i3 -I64k", "--stripes 4", size=9)
lvm_reshape("reshape-raid6-stripesize", 6, "--type raid6_zr -i3 -I64k", "--stripesize 16k", size=9)
lvm_reshape("reshape-raid10-stripes", 6, "--type raid10 -i2 -m1 -I64k", "--stripes 3")
lvm_reshape("reshape-raid10-stripesize", 4, "--type raid10 -i2 -m1 -I64k", "--stripesize 128k")
lvm_reshape("reshape-raid5-stripes-halfway", 5, R5, "--stripes 3", size=24, delay=100)
lvm_reshape("reshape-raid5-stripesize-halfway", 4, R5, "--stripesize 128k", size=24, delay=100)
lvm_reshape("reshape-raid6-stripes-halfway", 6, "--type raid6_zr -i3 -I64k", "--stripes 4", size=24, delay=100)
lvm_reshape("reshape-raid10-stripes-halfway", 6, "--type raid10 -i2 -m1 -I64k", "--stripes 3", size=24, delay=100)
lvm_reshape("takeover-raid1-to-raid5", 4, "--type raid1 -m1", "--type raid5_n")
lvm_reshape("takeover-raid1-to-raid5-stripes", 5, "--type raid1 -m1", "--type raid5_n", "--stripes 3")
lvm_reshape("takeover-raid5-to-raid6", 5, R5, "--type raid6_ls_6")
lvm_reshape("takeover-raid5-to-raid6-zr", 5, R5, "--type raid6_ls_6", "--type raid6_zr")
lvm_reshape("takeover-raid4-to-raid5", 4, "--type raid4 -i2 -I64k", "--type raid5_n")
lvm_reshape("takeover-raid6-to-raid5", 5, "--type raid6_ls_6 -i3 -I64k", "-f --type raid5_ls", size=9)


@case("lvm-raid0-to-raid4")
def _(g):
    pvs(g, on_partition(g, 30, 30, 30), extent="512k")
    g.sh("lvcreate -y -Wn -n r --type raid0 -i2 -I64k -L 8m vg0")
    g.fill("/dev/vg0/r", "R")
    g.sh("lvconvert -y --type raid4 vg0/r")
    settled(g)
    g.scatter("/dev/vg0/r", "late", 10)
    g.lv("vg0", "r")


@case("lvm-raid-upconverted")
def _(g):
    """A linear volume made a mirror, then of three images, one image split off and written to."""
    pvs(g, on_partition(g, 30, 30, 30), extent="512k")
    lv(g, "r", 6)
    for legs in (1, 2):
        g.sh(f"lvconvert -y --type raid1 -m{legs} vg0/r")
        settled(g)
    g.scatter("/dev/vg0/r", "late", 10)
    g.sh("lvconvert -y --splitmirrors 1 -n off vg0/r")
    g.scatter("/dev/vg0/off", "off", 10)
    g.scatter("/dev/vg0/r", "later", 10)
    g.lv("vg0", "r", "off")


@case("lvm-raid1-tracked-image")
def _(g):
    """An image split off to be put back later (--trackchanges): it is no part of the mirror now."""
    pvs(g, on_partition(g, 30, 30, 30), extent="512k")
    g.sh("lvcreate -y -Wn -n r --type raid1 -m2 -L 6m vg0")
    settled(g)
    g.fill("/dev/vg0/r", "R")
    g.sh("lvconvert -y --splitmirrors 1 --trackchanges vg0/r")
    g.write("/dev/vg0/r", "late")
    g.info["text"] = metadata(g.loops[0] + "p1")
    g.lv("vg0", "r")
    g.volume("vg0/r_rimage_2", "/dev/mapper/vg0-r_rimage_2", layer="lvm")


@case("lvm-raid5-extended")
def _(g):
    pvs(g, on_partition(g, 30, 30, 30, 30), extent="512k")
    g.sh("lvcreate -y -Wn -n r --type raid5_ls -i3 -I64k -L 6m vg0")
    settled(g)
    for n in range(3):
        lv(g, f"between{n}", 1)
        g.sh("lvextend -y -L +3m vg0/r")
        settled(g)
    g.fill("/dev/vg0/r", "R")
    g.lv("vg0", "r", "between0", "between1", "between2")


@case("lvm-thin-resized")
def _(g):
    """A thin volume made smaller and larger again, and its pool's two parts extended."""
    pvs(g, on_partition(g, 90))
    g.sh("lvcreate -y --type thin-pool --chunksize 64k --poolmetadatasize 4m -L 16m -n pool vg0")
    g.sh("lvcreate -y -V 30m -T vg0/pool -n t")
    g.scatter("/dev/vg0/t", "t", 25, 200)
    lv(g, "between", 2)
    g.sh("lvreduce -f -y -L 11m vg0/t")
    g.sh("lvextend -y -L 38m vg0/t")
    g.sh("lvextend -y -L +12m vg0/pool")
    g.sh("lvextend -y --poolmetadatasize +4m vg0/pool")
    g.scatter("/dev/vg0/t", "late", 15, 200)
    g.lv("vg0", "t", "between")


@case("lvm-thin-merging")
def _(g):
    """lvconvert --merge of a thin snapshot whose origin is in use: done at the next activation."""
    pvs(g, on_partition(g, 60))
    g.sh("lvcreate -y --type thin-pool --chunksize 64k --poolmetadatasize 4m -L 24m -n pool vg0")
    g.sh("lvcreate -y -V 12m -T vg0/pool -n t")
    g.fill("/dev/vg0/t", "t")
    g.sh("lvcreate -y -s -n s vg0/t")
    g.write("/dev/vg0/t", "late", 0, 4 << 20)
    with open("/dev/vg0/t", "rb"):
        g.sh("lvconvert --merge vg0/s")
    g.lv("vg0", "t")


@case("lvm-snapshot-extended")
def _(g):
    """The snapshot's store in two segments, the group's extents made larger, the disk's space too."""
    disk, = g.disks(60)
    partition(g, disk, [(1, 40, LVM)])
    pvs(g, [disk + "p1"], extent="512k")
    lv(g, "base", 12)
    g.sh("lvcreate -y -s -c 16k -L 4m -n snap vg0/base")
    lv(g, "between", 2)
    g.sh("lvextend -y -L 12m vg0/snap")
    g.sh(f"pvresize -y --setphysicalvolumesize 36m {disk}p1")
    g.sh("vgchange -s 1m vg0")
    g.scatter("/dev/vg0/base", "late", 30, 200)
    g.scatter("/dev/vg0/snap", "insnap", 10, 100)
    g.lv("vg0", "base", "snap", "between")


@case("lvm-cache-resized-and-named")
def _(g):
    """A cached volume in two segments on a disk whose volumes have the names of physical ones."""
    pvs(g, on_partition(g, 60, 40))
    lv(g, "pv1", 6)
    lv(g, "slow", 12)
    lv(g, "pv0", 2)
    g.sh("lvextend -y -L 20m vg0/slow")
    g.fill("/dev/vg0/slow", "slow")
    g.sh("lvcreate -y --type cache-pool -L 10m --chunksize 32k --poolmetadatasize 4m -n fast vg0")
    g.sh("lvconvert -y --type cache --cachepool vg0/fast --cachemode writeback vg0/slow")
    heat(g, "slow", [at * 65536 * 7 for at in range(24)], 65536)
    g.scatter("/dev/vg0/slow", "last", 40, 60)
    g.lv("vg0", "slow", "pv0", "pv1")
    g.freeze()


def lvm_unused_cache(name, *commands):
    """A cache put before a volume that is not active, and never activated since."""
    @case(name)
    def _(g):
        small_one = name.startswith("lvm-small")
        pvs(g, on_partition(g, 22 if small_one else 60), extent="256k")
        lv(g, "slow", 2)
        g.sh("lvchange -an vg0/slow")
        for command in commands:
            g.sh(command)
        g.freeze()
        g.info["text"] = metadata(g.loops[0] + "p1")
        g.sh("lvchange -ay vg0/slow")
        g.info["dmsetup"] = g.sh("dmsetup status")
        g.lv("vg0", "slow")


lvm_unused_cache("lvm-small-cache-unused",
                 "lvcreate -y --type cache-pool -L 2m --chunksize 32k --poolmetadatasize 2m -n fast vg0",
                 "lvconvert -y --type cache --cachepool vg0/fast --cachemode writeback vg0/slow")
lvm_unused_cache("lvm-cachevol-unused", "lvcreate -y -an -L 8m -n fast vg0",
                 "lvconvert -y --type cache --cachevol vg0/fast --cachemode writeback vg0/slow")
lvm_unused_cache("lvm-small-writecache-unused", "lvcreate -y -an -L 2m -n fast vg0",
                 "lvconvert -y --type writecache --cachevol vg0/fast vg0/slow")


def lvm_integrity(mode):
    @case(f"lvm-raid1-integrity-{mode}")
    def _(g):
        """The plug pulled just after writes: with a journal they can lie in it alone."""
        pvs(g, on_partition(g, 220, 220))                   # a small one's journal has two parts and empties at once
        g.sh(f"lvcreate -y -Wn -n r --type raid1 -m1 --raidintegrity y --raidintegritymode {mode} -L 180m vg0")
        settled(g)
        time.sleep(3)
        g.scatter("/dev/vg0/r", "R", 12)
        time.sleep(1)
        g.scatter("/dev/vg0/r", "late", 6, 60, step=4096)
        time.sleep(1)
        g.write("/dev/vg0/r", "last", 1 << 20, 4096)        # less than what makes it empty its journal
        for path in g.files:
            Path(path.with_suffix(".frozen")).write_bytes(path.read_bytes())
        g.frozen = True
        g.info["dmsetup"] = g.sh("dmsetup status; dmsetup table")
        g.lv("vg0", "r")


lvm_integrity("journal")
lvm_integrity("bitmap")


@case("lvm-two-halves-apart")
def _(g):
    """A mirror's two disks, each used without the other and the other taken out of the group: two texts of one group
    with one number."""
    disks = on_partition(g, 24, 24)
    pvs(g, disks)
    g.sh("lvcreate -y -Wn -n r --type raid1 -m1 -L 8m vg0")
    settled(g)
    g.fill("/dev/vg0/r", "R")
    g.sh("vgchange -an vg0")
    for n in (0, 1):
        hide = without(disks[1 - n])
        g.sh(f"vgreduce -y --removemissing --force {hide} vg0", ok=None)
        g.sh(f"vgchange -ay --activationmode degraded {hide} vg0", ok=None)
        g.sh(f"lvcreate -y -Wn -Zn -n only{n} -L {4 + n}m {hide} vg0", ok=None)
        g.info[f"text {n}"] = metadata(disks[n])
        for name in ("r", f"only{n}"):
            if Path(f"/dev/vg0/{name}").exists():
                g.scatter(f"/dev/vg0/{name}", f"H{n}", 10)
                g.volume(f"vg0/{name}", f"/dev/vg0/{name}", layer="lvm", disk=n, half=True)
        g.sh(f"vgchange -an {hide} vg0")
    g.info["both"] = [g.sh("vgs; lvs -a -o +devices; pvs", ok=None), g.log[-1]]
    g.info["not"] = ["vg0/r", "vg0/only0", "vg0/only1"]


@case("lvm-pv-in-another-group-since")
def _(g):
    """A disk taken out of its group while the other was away, and put into a new group: the one that was away still
    says that it is its own."""
    disks = on_partition(g, 24, 24)
    pvs(g, disks)
    lv(g, "a", 5, on=disks[0])
    lv(g, "b", 5, on=disks[1])
    lv(g, "span", 22)
    g.lv("vg0", "a")
    g.volumes[0]["disk"] = 0
    g.sh("vgchange -an vg0")
    hide = without(disks[0])
    g.sh(f"vgreduce -y --removemissing --force {hide} vg0")
    g.sh(f"lvm vgremove -ff -y {hide} vg0")
    g.sh(f"vgcreate {hide} -s 1m vg1 {disks[1]}")           # the physical volume keeps its id
    g.sh(f"lvcreate -y -Wn -Zn -n b -L 5m {hide} vg1")
    g.fill("/dev/vg1/b", "NEW")
    g.volume("vg1/b", "/dev/vg1/b", layer="lvm", disk=1)
    g.sh(f"vgchange -an {hide} vg1")
    g.info["both"] = [g.sh("vgs; lvs -a -o +devices; pvs", ok=None), g.log[-1]]
    g.info["not"] = ["vg0/b", "vg0/span"]


@case("lvm-split-and-merged")
def _(g):
    """vgsplit and vgmerge: volumes and disks that change their group."""
    disks = on_partition(g, 24, 24, 24)
    pvs(g, disks)
    for n, disk in enumerate(disks):
        lv(g, f"v{n}", 4 + n, on=disk)
    g.sh("vgchange -an vg0")
    g.sh(f"vgsplit vg0 vg1 {disks[1]} {disks[2]}")
    g.sh("vgchange -ay vg0; vgchange -ay vg1")
    lv(g, "pv0", 3, vg="vg1", on=disks[2])
    g.sh("vgchange -an vg0; vgchange -an vg1")
    g.sh(f"vgsplit vg1 vg2 {disks[2]}", ok=None)
    g.sh("vgmerge vg0 vg1")
    g.sh("vgchange -ay vg0; vgchange -ay vg2", ok=None)
    g.lv("vg0", "v0", "v1")
    if Path("/dev/vg2/pv0").exists():
        g.lv("vg2", "v2", "pv0")


@case("lvm-disk-of-an-old-group")
def _(g):
    """A disk used again by another group: its old texts lie in the buffer, its old volumes' data on it."""
    a, b = on_partition(g, 24, 24)
    pvs(g, [a, b])
    lv(g, "one", 30)
    g.sh("lvm vgremove -ff -y vg0")
    pvs(g, [a], vg="vg0")
    lv(g, "one", 6)
    pvs(g, [b], vg="vg1", pvmore="--metadatacopies 2")
    lv(g, "pv1", 6, vg="vg1")
    g.lv("vg0", "one")
    g.lv("vg1", "pv1")


def lvm_mixed(seed):
    def run(g):
        """Random work with everything that makes a volume of others, on disks that come and go; the names of the
        volumes are the text's names for physical ones."""
        rng = g.rng
        parts = on_partition(g, 60, 60, 60, 60)
        pvs(g, parts, extent=rng.choice(["256k", "512k", "1m"]))
        have, made = [], 0
        kinds = ["", "-i 2 -I 64k", "-i 3 -I 16k", "--type raid1 -m1", "--type raid5_ls -i2 -I64k",
                 "--type raid10 -i2 -m1 -I64k", "--type mirror -m1 --mirrorlog core", "--type raid0 -i2 -I32k"]
        for _ in range(rng.randint(8, 14)):
            op = rng.choice(["create", "create", "extend", "reduce", "swap", "move", "remove", "convert", "tag"])
            name = rng.choice(have) if have else ""
            if op == "create" or not have:
                name = f"pv{made}"
                made += 1
                if "made" in g.sh(f"lvcreate -y -Wn -Zn -n {name} -L {rng.randint(1, 4) * 3}m {rng.choice(kinds)} vg0 "
                                  "&& echo made", ok=None):
                    have.append(name)
            elif op == "extend":
                g.sh(f"lvextend -y -L +{rng.randint(1, 3) * 3}m vg0/{name}", ok=None)
            elif op == "reduce":
                g.sh(f"lvreduce -f -y -L -3m vg0/{name}", ok=None)
            elif op == "swap" and len(have) > 1:
                other = rng.choice([one for one in have if one != name])
                g.sh(f"lvrename vg0/{name} vg0/tmp && lvrename vg0/{other} vg0/{name} && lvrename vg0/tmp vg0/{other}",
                     ok=None)
            elif op == "move":
                g.sh(f"pvmove -i1 {rng.choice(parts)}", ok=None)
            elif op == "remove":
                if "gone" in g.sh(f"lvremove -y vg0/{name} && echo gone", ok=None):
                    have.remove(name)
            elif op == "convert":
                g.sh(f"lvconvert -y {rng.choice(['-m1', '-m0', '--type raid5', '--type raid1 -m1'])} vg0/{name}", ok=None)
            time.sleep(0.3)
        for name in have:
            g.fill(f"/dev/vg0/{name}", name)
        for name in rng.sample(have, min(2, len(have))):
            if "made" in g.sh(f"lvcreate -y -s -c 16k -L 4m -n {name}_s vg0/{name} && echo made", ok=None):
                g.scatter(f"/dev/vg0/{name}", "late", 6, 60)
                have.append(name + "_s")
        time.sleep(3)
        g.info["text"] = metadata(parts[0])
        g.lv("vg0", *have)
    CASES[f"lvm-mixed-{seed}"] = run


for seed in range(24):
    lvm_mixed(seed)


# ---------------------------------------------------------------- LUKS

KDF = {"pbkdf2": "--pbkdf pbkdf2 --pbkdf-force-iterations 1000",
       "argon2i": "--pbkdf argon2i --pbkdf-force-iterations 4 --pbkdf-memory 65536 --pbkdf-parallel 2",
       "argon2id": "--pbkdf argon2id --pbkdf-force-iterations 4 --pbkdf-memory 65536 --pbkdf-parallel 1"}


def luks_format(g, dev, version, extra="", kdf="pbkdf2", secret=PASS):
    kdf = KDF[kdf] if version == 2 else "--pbkdf-force-iterations 1000"
    try:
        g.sh(f"cryptsetup luksFormat -q --type luks{version} {kdf} {extra} {dev} -", feed=secret.encode())
    except RuntimeError as exc:
        if any(s in str(exc) for s in ("not available", "not supported", "Failed to setup dm-crypt", "No key available",
                                       "not compiled", "Cannot use")):
            raise Skip(str(exc)[-400:]) from None
        raise


def luks_open(g, dev, name="plain", secret=PASS, extra=""):
    g.sh(f"cryptsetup open {extra} --key-file - {dev} {name}", feed=secret.encode())
    return f"/dev/mapper/{name}"


def luks_case(name, version, extra="", kdf="pbkdf2", mb=24, fill=True, sector=512):
    def run(g):
        dev, = g.disks(mb)
        luks_format(g, dev, version, extra, kdf)
        try:
            plain = luks_open(g, dev)
        except RuntimeError as exc:
            raise Skip(str(exc)[-600:]) from None
        if fill:
            g.fill(plain, "L")
        g.volume("plain", plain, layer="luks", key=PASS)
        g.info["dump"] = g.sh(f"cryptsetup luksDump {dev}")
    CASES[f"luks{version}-{name}"] = run


for version in (1, 2):
    for cipher, bits in (("aes-xts-plain64", 256), ("aes-xts-plain64", 512), ("aes-xts-plain", 512),
                         ("aes-xts-essiv:sha256", 256), ("aes-xts-benbi", 256),
                         ("aes-cbc-essiv:sha256", 256), ("aes-cbc-essiv:sha256", 128), ("aes-cbc-plain", 256),
                         ("aes-cbc-plain64", 128), ("aes-cbc-plain64", 192), ("aes-cbc-plain64be", 256),
                         ("aes-ctr-plain64", 256), ("aes-ecb", 256), ("aes-lrw-benbi", 384),
                         ("serpent-xts-plain64", 512), ("twofish-xts-plain64", 512), ("camellia-xts-plain64", 256),
                         ("aria-xts-plain64", 256), ("sm4-xts-plain64", 256), ("xchacha12,aes-adiantum-plain64", 256),
                         ("cipher_null-ecb", 128)):
        luks_case(f"{cipher.replace(':', '.').replace(',', '.')}-{bits}", version,
                  f"--cipher {cipher} --key-size {bits}")
    for digest in ("sha1", "sha224", "sha256", "sha384", "sha512", "sha3-256", "ripemd160", "whirlpool", "blake2b-512",
                   "blake2s-256", "sm3"):
        luks_case(f"hash-{digest}", version, f"--hash {digest}")
    luks_case("offset", version, "--offset 40960")
for size in (512, 1024, 2048, 4096):
    luks_case(f"sector-{size}", 2, f"--sector-size {size}")
    luks_case(f"sector-{size}-cbc", 2, f"--sector-size {size} --cipher aes-cbc-essiv:sha256 --key-size 256")
    luks_case(f"sector-{size}-plain", 2, f"--sector-size {size} --cipher aes-xts-plain --key-size 256")
for kdf in ("argon2i", "argon2id"):
    luks_case(kdf, 2, "", kdf)
luks_case("small-header", 2, "--luks2-metadata-size 16k --luks2-keyslots-size 512k")
luks_case("large-metadata", 2, "--luks2-metadata-size 512k --luks2-keyslots-size 8m --label 'My label' --subsystem sub")
luks_case("other-slot-cipher", 2, "--cipher aes-xts-plain64 --keyslot-cipher aes-cbc-plain64 --keyslot-key-size 256")
for cipher, bits in (("aes-cbc-plain64be", 256), ("aes-cbc-plain64", 192), ("aes-xts-benbi", 256), ("aes-ctr-plain64", 256),
                     ("serpent-xts-plain64", 512), ("aes-cbc-essiv:sha256", 256), ("aes-xts-plain64", 256)):
    luks_case(f"slot-xts-data-{cipher.replace(':', '.')}-{bits}", 2, f"--cipher {cipher} --key-size {bits} "
              "--keyslot-cipher aes-xts-plain64 --keyslot-key-size 512", "argon2id")
for how in ("hmac-sha256", "hmac-sha512", "poly1305", "aead", "hmac-sha256-nojournal"):
    cipher = {"poly1305": "--cipher chacha20-random --key-size 256 --integrity poly1305",
              "aead": "--cipher aes-gcm-random --key-size 256 --integrity aead",
              "hmac-sha256-nojournal": "--cipher aes-xts-plain64 --integrity hmac-sha256 --integrity-no-journal",
              }.get(how, f"--cipher aes-xts-plain64 --integrity {how}")
    luks_case(f"integrity-{how}", 2, cipher)


def luks_slots(version):
    def run(g):
        """Three key slots, one of them removed; any key that is left must open it, each the same bytes."""
        dev, = g.disks(24)
        luks_format(g, dev, version)
        kdf = KDF["argon2id"] if version == 2 else "--pbkdf-force-iterations 1500"
        for k in ("second key", "third key", "\u00fcml\u00e4ut 4"):
            Path("/run/old").write_bytes(PASS.encode())
            Path("/run/new").write_bytes(k.encode())
            g.sh(f"cryptsetup luksAddKey -q {kdf} --key-file /run/old {dev} /run/new")
        Path("/run/new").write_bytes(b"second key")
        g.sh(f"cryptsetup luksRemoveKey -q {dev} /run/new")
        plain = luks_open(g, dev)
        g.fill(plain, "L")
        g.volume("plain", plain, layer="luks", key=PASS, keys=["third key", "\u00fcml\u00e4ut 4"], bad=["second key", "x"])
    CASES[f"luks{version}-slots"] = run


luks_slots(1)
luks_slots(2)


@case("luks2-unbound-slot")
def _(g):
    dev, = g.disks(24)
    Path("/run/old").write_bytes(PASS.encode())
    luks_format(g, dev, 2)
    g.sh(f"cryptsetup luksAddKey -q {KDF['pbkdf2']} --unbound --key-size 512 --key-slot 5 {dev} /run/old")
    g.sh(f"cryptsetup luksAddKey -q {KDF['pbkdf2']} --key-file /run/old --key-slot 7 {dev} /run/old")
    g.sh(f"cryptsetup luksKillSlot -q {dev} 0")
    plain = luks_open(g, dev)
    g.fill(plain, "L")
    g.volume("plain", plain, layer="luks", key=PASS)


def luks_detached(version, extra=""):
    def run(g):
        dev, = g.disks(24)
        header = "/run/header.img"
        g.sh(f"rm -f {header}; truncate -s 20M {header}")
        luks_format(g, dev, version, f"--header {header} {extra}")
        plain = luks_open(g, dev, extra=f"--header {header}")
        g.fill(plain, "L")
        g.info["header"] = zhex(header)
        g.volume("plain", plain, layer="luks", key=PASS, detached=True)
    CASES[f"luks{version}-detached{'-offset' if extra else ''}"] = run


def zhex(path):
    import zlib
    return zlib.compress(Path(path).read_bytes(), 6).hex()


for version in (1, 2):
    luks_detached(version)
    luks_detached(version, "--offset 8192")


def luks_damaged(name, wipe):
    def run(g):
        """The first copy of a LUKS2 header damaged, or older than the second."""
        dev, = g.disks(24)
        luks_format(g, dev, 2)
        plain = luks_open(g, dev)
        g.fill(plain, "L")
        g.volume("plain", plain, layer="luks", key=PASS)
        g.sh("cryptsetup close plain")
        with open(dev, "r+b") as f:
            wipe(f)
        luks_open(g, dev, extra="--readonly")       # Linux still opens it, from the good copy
        g.sh("cryptsetup close plain")
        with open(dev, "r+b") as f:
            wipe(f)
    CASES[f"luks2-{name}"] = run


def _wipe_magic(f):
    f.write(b"\0" * 4096)


def _wipe_json(f):
    f.seek(4096 + 200)
    f.write(b"#" * 64)


luks_damaged("primary-wiped", _wipe_magic)
luks_damaged("primary-json-damaged", _wipe_json)
luks_damaged("secondary-wiped", lambda f: (f.seek(16384), f.write(b"\0" * 4096)))
luks_damaged("secondary-json-damaged", lambda f: (f.seek(16384 + 4096 + 200), f.write(b"#" * 64)))


def luks_older(name, at):
    def run(g):
        """One header copy newer than the other (the plug pulled between the two writes): Linux uses the newer."""
        dev, = g.disks(24)
        luks_format(g, dev, 2)
        plain = luks_open(g, dev)
        g.fill(plain, "L")
        g.volume("plain", plain, layer="luks", key="new key", bad=[PASS])
        g.sh("cryptsetup close plain")
        with open(dev, "rb") as f:
            f.seek(at)
            old = f.read(16384)
        Path("/run/old").write_bytes(PASS.encode())
        Path("/run/new").write_bytes(b"new key")
        g.sh(f"cryptsetup luksAddKey -q {KDF['pbkdf2']} --key-file /run/old {dev} /run/new")
        g.sh(f"cryptsetup luksRemoveKey -q {dev} /run/old")
        with open(dev, "r+b") as f:
            f.seek(at)
            f.write(old)
    CASES[f"luks2-{name}"] = run


luks_older("primary-older", 0)
luks_older("secondary-older", 16384)


@case("luks2-small")
def _(g):
    """For the fixtures: a 192-bit cipher under 512-bit key slots, a big-endian IV, and an unbound key in the first slot."""
    dev, = g.disks(1)
    Path("/run/old").write_bytes(PASS.encode())
    luks_format(g, dev, 2, "--cipher aes-cbc-plain64be --key-size 192 --keyslot-cipher aes-xts-plain64 "
                "--keyslot-key-size 512 --luks2-metadata-size 16k --luks2-keyslots-size 256k --offset 1792 --key-slot 3")
    g.sh(f"cryptsetup luksAddKey -q {KDF['pbkdf2']} --unbound --key-size 128 --key-slot 1 {dev} /run/old")
    plain = luks_open(g, dev)
    g.fill(plain, "L")
    g.volume("plain", plain, layer="luks", key=PASS)


def luks_reencrypt(name, extra, first=True, version=2, mb=70):
    def run(g):
        slow_disk, = g.disks(mb)            # each write and flush held 3 ms, so that it can be stopped on the way
        g.sh(f"dmsetup create slowly --table '0 {g.size(slow_disk) // 512} delay {slow_disk} 0 0 {slow_disk} 0 3'")
        dev = "/dev/mapper/slowly"
        Path("/run/old").write_bytes(PASS.encode())
        if first:
            luks_format(g, dev, version)
            plain = luks_open(g, dev)
            g.fill(plain, "L")
            g.volume("plain", plain, layer="luks", key=PASS)
            g.sh("cryptsetup close plain")
        else:
            g.write(dev, "L", 0, (mb - 32) << 20)
        command = f"exec cryptsetup reencrypt -q --key-file /run/old {extra} {KDF['pbkdf2']} {dev}"
        g.sh(command.replace("exec ", "").replace("reencrypt", "reencrypt --init-only", 1))
        if not first:
            plain = luks_open(g, dev)
            g.volume("plain", plain, layer="luks", key=PASS)
            g.sh("cryptsetup close plain")
        going = subprocess.Popen(f"exec cryptsetup reencrypt -q --resume-only --hotzone-size 1m --key-file /run/old {dev}",
                                 shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=dict(
                                     os.environ, DM_DISABLE_UDEV="1"))
        time.sleep(1.2 if first else 0.4)
        going.send_signal(signal.SIGINT)
        g.info["said"] = going.communicate(timeout=60)[0].decode(errors="replace")[-600:]
        g.info["dump"] = g.sh(f"cryptsetup luksDump {dev}")
        if "reencrypt" not in g.info["dump"]:
            raise RuntimeError("the reencryption was not under way: " + g.info["said"])
        plain = luks_open(g, dev)           # and Linux reads the same through the half-done state
        g.volumes.clear()
        g.volume("plain", plain, layer="luks", key=PASS)
    CASES[f"luks2-reencrypt-{name}"] = run


luks_reencrypt("cipher", "--resilience checksum --cipher aes-cbc-essiv:sha256 --key-size 256")
luks_reencrypt("same", "--resilience journal")


# ---------------------------------------------------------------- stacks

def stack_fill(g, vg="vg0"):
    lv(g, "root", 10, vg=vg)
    lv(g, "home", 6, vg=vg)
    g.lv(vg, "root", "home")


@case("stack-lvm-on-md5")
def _(g):
    dev = g.md(g.disks(24, 24, 24), 5, "--chunk=64")
    g.settle(dev)
    pvs(g, [dev])
    stack_fill(g)


@case("stack-lvm-on-md1")
def _(g):
    dev = g.md(g.disks(40, 40), 1)
    g.settle(dev)
    pvs(g, [dev])
    stack_fill(g)


@case("stack-lvm-on-md1-partition")
def _(g):
    disks = g.disks(40, 40)
    for d in disks:
        partition(g, d, [(1, 36, RAID)])
    dev = g.md([d + "p1" for d in disks], 1)
    g.settle(dev)
    pvs(g, [dev])
    stack_fill(g)


@case("stack-lvm-on-md1-0.90")
def _(g):
    """The superblock at the end: the member itself looks like the PV."""
    dev = g.md(g.disks(40, 40), 1, meta="0.90")
    g.settle(dev)
    pvs(g, [dev])
    stack_fill(g)


@case("stack-lvm-on-md1-1.0")
def _(g):
    """The superblock at the end here too, with a place of its own for the data's size."""
    dev = g.md(g.disks(40, 40), 1, meta="1.0")
    g.settle(dev)
    pvs(g, [dev])
    stack_fill(g)


@case("stack-lvm-on-luks")
def _(g):
    d, = g.disks(64)
    partition(g, d, [(1, 60, LINUX)])
    luks_format(g, d + "p1", 2)
    pvs(g, [luks_open(g, d + "p1")])
    stack_fill(g)
    g.info["key"] = PASS


@case("stack-luks-on-lvm")
def _(g):
    pvs(g, on_partition(g, 64))
    lv(g, "crypt", 40, fill=False)
    luks_format(g, "/dev/vg0/crypt", 2)
    plain = luks_open(g, "/dev/vg0/crypt")
    g.fill(plain, "L")
    g.volume("vg0/crypt", plain, layer="luks-on-lvm", key=PASS)


@case("stack-luks-on-md5")
def _(g):
    dev = g.md(g.disks(24, 24, 24), 5, "--chunk=64")
    g.settle(dev)
    luks_format(g, dev, 2)
    plain = luks_open(g, dev)
    g.fill(plain, "L")
    g.volume("plain", plain, layer="luks-on-md", key=PASS)


@case("stack-lvm-on-luks-on-md5")
def _(g):
    dev = g.md(g.disks(30, 30, 30), 5, "--chunk=64")
    g.settle(dev)
    luks_format(g, dev, 2)
    pvs(g, [luks_open(g, dev)])
    stack_fill(g)
    g.info["key"] = PASS


@case("stack-md-on-lvm")
def _(g):
    pvs(g, on_partition(g, 60))
    lv(g, "a", 14, fill=False)
    lv(g, "b", 14, fill=False)
    dev = g.md(["/dev/vg0/a", "/dev/vg0/b"], 1)
    g.settle(dev)
    g.fill(dev)
    g.volume("arr", dev, layer="md-on-lvm")
