"""Runs in the throwaway VM (volumes.py boots it): makes each case's volumes with Linux's own tools on loop devices,
writes a pattern through them, and hands back the member images and what the assembled devices hold.
Standard library only."""

from __future__ import annotations

import fcntl
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import time
import traceback
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
WORK = Path("/tmp/w")
ENV = dict(os.environ, DM_DISABLE_UDEV="1", MDADM_NO_UDEV="1", LVM_SUPPRESS_FD_WARNINGS="1")
BLOCK = 1 << 20


def sector_text(tag: str, n: int) -> bytes:
    """A sector's contents: its own number and who wrote it, so a wrong sector says where it came from."""
    unit = f"{tag}:{n:09d}|".encode()
    return (unit * (512 // len(unit) + 1))[:512]


class Guest:
    def __init__(self, name: str, seed: int):
        self.name, self.rng, self.log = name, random.Random(f"{name}:{seed}"), []
        self.loops, self.files, self.volumes, self.info = [], [], [], {}
        self.frozen = False
        shutil.rmtree(WORK, ignore_errors=True)
        WORK.mkdir()

    # -- commands and devices

    def sh(self, command: str, ok=(0,), feed: bytes | None = None, timeout: int = 180) -> str:
        done = subprocess.run(command, shell=True, input=feed if feed is not None else b"", capture_output=True,
                              env=ENV, timeout=timeout)
        out = done.stdout.decode(errors="replace")
        self.log.append(f"$ {command}\n[{done.returncode}] {(out + done.stderr.decode(errors='replace')).strip()[-1500:]}")
        if ok is not None and done.returncode not in ok:
            raise RuntimeError(self.log[-1])
        return out

    def disks(self, *sizes_mb, sector: int = 512) -> list[str]:
        made = []
        for mb in sizes_mb:
            path = WORK / f"d{len(self.files)}.img"
            with open(path, "wb") as f:
                f.truncate(int(mb * (1 << 20)))
            self.files.append(path)
            loop = self.sh(f"losetup -f -P --show -b {sector} {path}").strip()
            self.loops.append(loop)
            made.append(loop)
        return made

    def size(self, dev: str) -> int:
        with open(dev, "rb") as f:
            return f.seek(0, 2)

    def drop(self) -> None:
        os.sync()
        Path("/proc/sys/vm/drop_caches").write_text("3", encoding="utf-8")

    def write(self, dev: str, tag: str, offset: int = 0, length: int | None = None) -> None:
        length = self.size(dev) - offset if length is None else length
        with open(dev, "r+b", buffering=0) as f:
            f.seek(offset)
            for at in range(offset, offset + length, BLOCK):
                n = min(BLOCK, offset + length - at)
                f.write(b"".join(sector_text(tag, s) for s in range(at // 512, (at + n) // 512)))
            os.fsync(f.fileno())

    def scatter(self, dev: str, tag: str, count: int = 30, most: int = 300, step: int = 512) -> None:
        """Writes of 1 to `most` steps at random places."""
        size = self.size(dev) // step
        for _ in range(count):
            n = min(self.rng.randint(1, most), size)
            at = self.rng.randint(0, size - n)
            self.write(dev, tag, at * step, n * step)

    def fill(self, dev: str, tag: str = "A") -> None:
        self.write(dev, tag)
        self.scatter(dev, tag.lower() + "s", 12)

    def settle(self, dev: str) -> None:
        md = Path(f"/sys/block/{os.path.basename(os.path.realpath(dev))}/md")
        for _ in range(600):
            if (md / "sync_action").exists() and (md / "sync_action").read_text(encoding="utf-8").strip() in ("idle", "frozen") and \
                    (md / "sync_completed").read_text(encoding="utf-8").strip() in ("none", "delayed"):
                return
            if not (md / "sync_action").exists():
                return
            time.sleep(0.1)
        raise RuntimeError("the array did not settle")

    # -- what the host is told

    def volume(self, name: str, dev: str, **more) -> None:
        """Linux's own bytes of `dev`, kept under `name`."""
        self.drop()
        out = WORK / f"v{len(self.volumes)}.img"
        if more.get("layer") == "md":
            more["uuid"] = next(line[8:] for line in self.sh(f"mdadm --detail --export {dev}").splitlines()
                                if line.startswith("MD_UUID="))
        with open(dev, "rb", buffering=0) as src, open(out, "wb") as dst:
            fcntl.ioctl(src, 0x1261)            # BLKFLSBUF
            size = src.seek(0, 2)
            src.seek(0)
            while data := src.read(BLOCK):
                dst.write(data)
        self.volumes.append(dict(more, name=name, size=size, file=out.name))

    def tolerant(self, name: str, dev: str, **more) -> list[int]:
        """The same of one that Linux gives errors in: the blocks of 4 KiB it cannot read, zeros in the copy."""
        self.drop()
        out, errors = WORK / f"v{len(self.volumes)}.img", []
        size = self.size(dev)
        with open(dev, "rb", buffering=0) as src, open(out, "wb") as dst:
            for at in range(0, size, 4096):
                try:
                    dst.write(os.pread(src.fileno(), 4096, at))
                except OSError:
                    errors.append(at)
                    dst.write(bytes(min(4096, size - at)))
        self.volumes.append(dict(more, name=name, size=size, file=out.name))
        return errors

    def freeze(self, sync: bool = True) -> None:
        """The disks as they lie now, everything still open: a pulled plug after a sync."""
        if sync:
            os.sync()
        time.sleep(0.2)
        for path in self.files:
            shutil.copyfile(path, path.with_suffix(".frozen"))
        self.frozen = True

    def teardown(self) -> None:
        self.sh("for p in $(pidof cryptsetup pvmove lvm); do kill -9 $p; done", ok=None)
        for _ in range(3):
            self.sh("vgchange -an 2>&1", ok=None)
            self.sh("for d in $(dmsetup ls --noheadings 2>/dev/null | cut -f1); do dmsetup remove --retry $d 2>/dev/null; done", ok=None)
            self.sh("for m in /sys/block/md*; do [ -e $m ] && mdadm --stop /dev/$(basename $m); done", ok=None)
            if "No devices" in self.sh("dmsetup ls", ok=None) and not list(Path("/sys/block").glob("md*/md/level")):
                break
            self.sh("dmsetup remove_all --force", ok=None)
        os.sync()

    def detach(self) -> None:
        for loop in self.loops:
            self.sh(f"losetup -d {loop}", ok=None)

    # -- makers

    def md(self, devices: list[str], level, extra: str = "", dev: str = "/dev/md7", n: int | None = None,
           name: str = "arr", meta: str = "1.2") -> str:
        naming = f"--name={name} --homehost=vm" if meta != "0.90" else ""
        self.sh(f"yes | mdadm --create {dev} --run --level={level} --raid-devices={n or len(devices)} "
                f"--metadata={meta} {naming} {extra} {' '.join(devices)}")
        return dev

    def lvs(self, vg: str) -> list[dict]:
        rows = json.loads(self.sh(f"lvs -a --reportformat json -o lv_name,vg_name,lv_attr,lv_size,segtype,lv_uuid,"
                                  f"origin,pool_lv,vg_uuid --units b {vg}"))["report"][0]["lv"]
        self.info.setdefault("lvs", {})[vg] = rows
        return rows

    def lv(self, vg: str, *names, **more) -> None:
        self.lvs(vg)
        for name in names:
            self.volume(f"{vg}/{name}", f"/dev/{vg}/{name}", layer="lvm", **more)


def pack(out, header: dict, path: Path | None) -> None:
    """One record: magic, header, then the file's 1 MiB blocks, each with its place and packed; zero blocks left out."""
    raw = json.dumps(header).encode()
    out.write(struct.pack("<8sQ", b"CDEXPVOL", len(raw)) + raw)
    if path is None:
        return
    with open(path, "rb") as f:
        n = 0
        while data := f.read(BLOCK):
            if data.strip(b"\0"):
                packed = zlib.compress(data, 1)
                out.write(struct.pack("<QQ", n, len(packed)) + packed)
            n += 1
    out.write(struct.pack("<QQ", (1 << 64) - 1, 0))


def main() -> None:
    job = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    time.clock_settime(time.CLOCK_REALTIME, job["now"])
    for module in ("raid0", "raid1", "raid10", "raid456", "dm-crypt", "dm-raid", "dm-mirror", "dm-snapshot",
                   "dm-thin-pool", "dm-cache", "dm-cache-smq", "dm-writecache", "dm-integrity", "dm-zero", "loop",
                   "dm-delay"):
        subprocess.run(["modprobe", module], capture_output=True)
    import volcases
    import voldamage  # noqa: F401 (more cases)

    with open(sys.argv[2], "r+b", buffering=1 << 20) as out:
        for case in job["cases"]:
            started = time.time()
            guest = Guest(case["name"], case.get("seed", 0))
            result = {"case": case["name"], "seed": case.get("seed", 0)}
            try:
                volcases.make(case["name"], guest)
            except volcases.Skip as exc:
                result["skip"] = str(exc)
            except Exception:
                result["error"] = traceback.format_exc()[-3000:]
            try:
                guest.teardown()
            except Exception:
                result.setdefault("error", traceback.format_exc()[-3000:])
            result.update(volumes=guest.volumes, info=guest.info, log=guest.log, disks=[p.name for p in guest.files],
                          sizes=[p.stat().st_size for p in guest.files], seconds=round(time.time() - started, 1))
            pack(out, result, None)
            if "error" not in result and "skip" not in result:
                for path in guest.files:
                    pack(out, {"case": case["name"], "file": path.name, "size": path.stat().st_size},
                         path.with_suffix(".frozen") if guest.frozen else path)
                for v in guest.volumes:
                    pack(out, {"case": case["name"], "file": v["file"], "size": v["size"]}, WORK / v["file"])
            guest.detach()
            out.flush()
        out.write(struct.pack("<8sQ", b"CDEXPEND", 0))
        out.flush()
        os.fsync(out.fileno())


main()
