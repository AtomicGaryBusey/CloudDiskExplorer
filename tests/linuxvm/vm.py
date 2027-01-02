"""Boots the throwaway VM on a batch of cases and reads back what the guest wrote. No network, at most 4 CPUs and
4 GB, a time limit, and nothing of the host's is mounted: the guest is given disks, which are files in WORK."""

from __future__ import annotations

import json
import os
import random
import struct
import subprocess
import tarfile
import tempfile
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
LIMIT = 900         # seconds for a boot, at most


class VmError(Exception):
    pass


def size_of(fs_class, seed: int) -> int:
    low, high = fs_class.size_mb
    return random.Random(f"size:{fs_class.name}:{seed}").randint(low, high) << 20


def boot(build: Path, folder: Path, cases: list[dict], limit: int = LIMIT) -> dict[str, dict]:
    """Run `cases` ({"fs", "seed", ...}) in one VM. Each one's disk is left in `folder` as FS-SEED.img. Gives the
    guest's results by case name; a case the VM never finished is not among them."""
    import filesystems

    drives = []
    for lun, case in enumerate(cases):
        image = folder / f"{case['fs']}-{case['seed']}.img"
        if "size" not in case:
            case["size"] = size_of(filesystems.FILESYSTEMS[case["fs"]], case["seed"])
        case["lun"] = lun
        with open(image, "wb") as f:
            if hasattr(filesystems.FILESYSTEMS[case["fs"]], "given"):
                f.write(filesystems.FILESYSTEMS[case["fs"]].image(case["seed"]))
            f.truncate(max(case["size"], f.tell()))
        drives += ["-drive", f"file={image},format=raw,if=none,id=d{lun},cache=unsafe,discard=unmap",
                   "-device", f"scsi-hd,drive=d{lun},bus=scsi0.0,scsi-id=0,lun={lun}"]
    with tempfile.TemporaryDirectory(dir=folder, prefix="boot-") as tmp:
        tmp = Path(tmp)
        (tmp / "job.json").write_text(json.dumps({"cases": cases}), encoding="utf-8")
        with tarfile.open(tmp / "job.tar", "w") as tar:
            for path in (HERE / "guest.py", HERE / "filesystems.py", HERE / "recipes.py", tmp / "job.json"):
                tar.add(path, arcname=path.name)
        out = tmp / "out.raw"
        with open(out, "wb") as f:
            f.truncate(4 << 30)
        accel = ["-M", "virt,accel=kvm,gic-version=host", "-cpu", "host"]
        command = ["timeout", "-k", "5", str(limit), "qemu-system-aarch64", *accel, "-smp", "4", "-m", "4096",
                   "-nographic", "-no-reboot", "-net", "none", "-kernel", str(build / "vmlinuz"),
                   "-append", "console=ttyAMA0 quiet root=/dev/vda ro panic=-1 init=/usr/sbin/cdexp-init",
                   "-drive", f"file={build / 'root.img'},format=raw,if=virtio,readonly=on",
                   "-drive", f"file={tmp / 'job.tar'},format=raw,if=virtio,readonly=on",
                   "-drive", f"file={out},format=raw,if=virtio,cache=unsafe",
                   "-device", "virtio-scsi-pci,id=scsi0", *drives]
        with open(folder / "console.txt", "ab") as console:
            code = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=console, stderr=console).returncode
        found, ended = {}, False
        with open(out, "rb") as f:
            while len(head := f.read(16)) == 16:
                magic, length = struct.unpack("<8sQ", head)
                if magic != b"CDEXPVM1":
                    ended = magic == b"CDEXPEND"
                    break
                result = json.loads(zlib.decompress(f.read(length)))
                found[result["case"]] = result
    if not ended:
        print(f"the VM ended early (exit {code}): {len(found)} of {len(cases)} cases; see {folder / 'console.txt'}")
    return found
