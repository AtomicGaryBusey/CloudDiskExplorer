"""Compares cdexp's volume layers (LVM, md RAID, LUKS) with Linux's, in the throwaway VM of volumes-root.sh.

    python tests/linuxvm/volumes.py BUILD WORK [PREFIX ...]          make the cases and compare them
    python tests/linuxvm/volumes.py BUILD WORK --again [PREFIX ...]  compare the images already in WORK
    python tests/linuxvm/volumes.py --list

Each case is made with Linux's own tools on small disks (volcases.py, volguest.py). WORK/CASE then holds the member
images (d0.img...), what Linux read from each assembled volume (v0.img...) and case.json. Differences: SILENT (other
bytes and no word), MISSED (a volume cdexp does not mention), WARNED (other bytes, said), REFUSED (said why not)."""

from __future__ import annotations

import argparse
import collections
import errno
import io
import itertools
import json
import multiprocessing
import random
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent))
import volcases  # noqa: E402
import voldamage  # noqa: E402, F401 (more cases)

BLOCK = 1 << 20


def boot(build: Path, work: Path, names: list[str], seed: int, limit: int = 1500) -> None:
    with tempfile.TemporaryDirectory(dir=work, prefix="boot-") as tmp:
        tmp = Path(tmp)
        (tmp / "job.json").write_text(json.dumps({"now": time.time(), "cases": [{"name": n, "seed": seed} for n in names]}), encoding="utf-8")
        with tarfile.open(tmp / "job.tar", "w") as tar:
            for path in (HERE / "volguest.py", HERE / "volcases.py", HERE / "voldamage.py", tmp / "job.json"):
                tar.add(path, arcname=path.name)
        out = tmp / "out.raw"
        with open(out, "wb") as f:
            f.truncate(4 << 30)
        command = ["timeout", "-k", "5", str(limit), "qemu-system-aarch64", "-M", "virt,accel=kvm,gic-version=host",
                   "-cpu", "host", "-smp", "4", "-m", "4096", "-nographic", "-no-reboot", "-net", "none",
                   "-kernel", str(build / "vmlinuz"),
                   "-append", "console=ttyAMA0 quiet root=/dev/vda ro panic=-1 init=/usr/sbin/cdexp-init",
                   "-drive", f"file={build / 'root.img'},format=raw,if=virtio,readonly=on",
                   "-drive", f"file={tmp / 'job.tar'},format=raw,if=virtio,readonly=on",
                   "-drive", f"file={out},format=raw,if=virtio,cache=unsafe"]
        with open(work / "console.txt", "ab") as console:
            subprocess.run(command, stdin=subprocess.DEVNULL, stdout=console, stderr=console)
        unpack(out, work)


def unpack(out: Path, work: Path) -> None:
    with open(out, "rb") as f:
        while len(head := f.read(16)) == 16:
            magic, length = struct.unpack("<8sQ", head)
            if magic != b"CDEXPVOL":
                if magic != b"CDEXPEND":
                    print("the VM ended early; see console.txt")
                return
            header = json.loads(f.read(length))
            folder = work / header["case"]
            folder.mkdir(exist_ok=True)
            if "file" not in header:
                for old in folder.iterdir():
                    old.unlink()
                (folder / "case.json").write_text(json.dumps(header, indent=1), encoding="utf-8")
                continue
            with open(folder / header["file"], "wb") as image:
                image.truncate(header["size"])
                while True:
                    n, packed = struct.unpack("<QQ", f.read(16))
                    if n == (1 << 64) - 1:
                        break
                    image.seek(n * BLOCK)
                    image.write(zlib.decompress(f.read(packed)))


# ---------------------------------------------------------------- comparing

def differs(stream, size: int, linux: Path, seed: str) -> str | None:
    """How `stream` differs from Linux's bytes, read whole and then in scattered reads; None when it does not."""
    want = linux.read_bytes()
    said = []
    if size != len(want):
        said.append(f"size {size}, Linux {len(want)}")
    rng = random.Random(seed)
    got = bytearray()
    stream.seek(0)
    while len(got) < len(want):
        piece = stream.read(rng.choice([4096, 65536, 1 << 20, 700001, 3 << 20]))
        if not piece:
            break
        got += piece
    got = bytes(got)
    if got[:len(want)] != want:
        bad = [i for i in range(0, len(want), 4096) if got[i:i + 4096] != want[i:i + 4096]]
        at = bad[0]
        said.append(f"{len(bad)} of {(len(want) + 4095) // 4096} 4 KiB blocks differ, first at {at}: "
                    f"{got[at:at + 24]!r} for {want[at:at + 24]!r}")
    wrong = 0
    for _ in range(150):
        length = rng.choice([1, 13, 512, 4096, 5000, 70000, 300000, 1500000])
        at = rng.randrange(0, max(1, len(want)))
        stream.seek(at)
        if stream.read(length) != want[at:at + length]:
            wrong += 1
    if wrong:
        said.append(f"{wrong} of 150 scattered reads differ")
    return "; ".join(said) or None


WARNINGS = ("stale", "rebuilt", "not read", "older", "warning", "cannot", "not independently", "missing", "hidden",
            "may differ", "cache", "raw ", "copy-on-write", "newer", "journal", "went on without",
            "overwritten", "linux does not")


class Report:
    def __init__(self, folder: Path):
        self.folder, self.rows, self.checked = folder, [], 0

    def add(self, verdict: str, what: str, text: str = "") -> None:
        self.rows.append((verdict, what, text))

    def compare(self, what: str, stream, size, linux: Path, words: str = "") -> None:
        self.checked += 1
        try:
            found = differs(stream, size, linux, what)
        except Exception as exc:
            self.add("REFUSED", what, f"while reading: {type(exc).__name__}: {exc}"[:300])
            return
        if found is None:
            self.add("ok", what, words)
        else:
            warned = any(w in words.lower() for w in WARNINGS)
            self.add("WARNED" if warned else "SILENT", what, found + (f" [{words}]" if words else ""))

    def opened(self, what: str, source: str, linux: Path) -> None:
        """A source that is one volume (md:, vg:)."""
        from cdexp import cli

        try:
            disk = cli.open_any(source)
        except (SystemExit, Exception) as exc:
            self.checked += 1
            self.add("REFUSED", what, f"{type(exc).__name__}: {exc}"[:300].replace(str(self.folder), ""))
            return
        try:
            self.compare(what, disk, disk.size, linux, disk.describe())
        finally:
            disk.close()


def unlocked(vol, key: str, header: bytes | None = None):
    from cdexp.disk import encryption_left, unlock

    vol.encryption = "luks" if header else encryption_left(vol.fh)
    if vol.encryption != "luks":
        raise ValueError("not seen as LUKS")
    unlock(vol, {"passphrase": key, **({"header": header} if header else {})})
    return vol


def compare(folder: Path) -> Report:
    from cdexp import cli
    from cdexp.disk import volumes

    case = json.loads((folder / "case.json").read_text(encoding="utf-8"))
    report = Report(folder)
    name = case["case"]
    paths = [str(folder / d) for d in case["disks"]]
    info = case["info"]
    if name.startswith("damage-"):
        compare_damage(report, case, paths)
        return report
    if name.startswith("lvm-") or name.startswith("stack-lvm") or name in ("stack-luks-on-lvm", "stack-md-on-lvm"):
        compare_lvm(report, case, paths)
        return report
    if name.startswith("luks"):
        v = case["volumes"][0]
        header = zlib.decompress(bytes.fromhex(info["header"])) if "header" in info else None
        for key in [v["key"], *v.get("keys", [])]:
            disk = cli.open_any(paths[0])
            try:
                vol = unlocked(volumes(disk, detect=False)[0], key, header)
            except Exception as exc:
                report.checked += 1
                report.add("REFUSED", f"key {key!r}", f"{exc}"[:300])
                continue
            report.compare(f"key {key!r}", vol.fh, vol.fh.size, folder / v["file"], vol.description)
        for key in v.get("bad", []):
            disk = cli.open_any(paths[0])
            report.checked += 1
            try:
                unlocked(volumes(disk, detect=False)[0], key, header)
                report.add("SILENT", f"wrong key {key!r}", "opened it")
            except Exception:
                report.add("ok", f"wrong key {key!r}", "refused")
        return report
    if name == "stack-luks-on-md5":
        disk = cli.open_any("md:" + "+".join(paths))
        vol = unlocked(volumes(disk, detect=False)[0], case["volumes"][0]["key"])
        report.compare("luks on md", vol.fh, vol.fh.size, folder / "v0.img")
        return report
    compare_md(report, case, paths)
    return report


def compare_md(report: Report, case: dict, paths: list[str]) -> None:
    from cdexp import cli
    from cdexp.disk import volumes

    folder, info = report.folder, case["info"]
    arrays = [v for v in case["volumes"] if v["layer"] == "md"]
    several = len(arrays) > 1 and case["case"].rsplit("-", 1)[-1]
    for v in arrays:
        pick = f"#{v['name'] if several != '0.90' else v['uuid']}" if several else ""
        report.opened(f"{v['name']}: all members", "md:" + "+".join(paths) + pick, folder / v["file"])
        report.opened(f"{v['name']}: all, other order", "md:" + "+".join(reversed(paths)) + pick, folder / v["file"])
        for k in range(1, info.get("may_miss", 0) + 1):
            for gone in itertools.combinations(range(len(paths)), k):
                left = [p for i, p in enumerate(paths) if i not in gone]
                report.opened(f"{v['name']}: without {gone}", "md:" + "+".join(left) + pick, folder / v["file"])
        if info.get("stale"):
            left = [p for i, p in enumerate(paths) if i not in info["stale"]]
            report.opened(f"{v['name']}: the current members", "md:" + "+".join(left) + pick, folder / v["file"])
    for n, path in enumerate(paths):            # what the listing of one member says and gives
        disk = cli.open_any(path)
        listed = volumes(disk, detect=False)
        for vol in listed:
            if ":md" in vol.label:
                size = vol.size
                inner = vol.label.split(":md:")[1:]
                match = [v for v in case["volumes"] if v["name"] == f"arr/{inner[0]}"] if inner else \
                    [v for v in arrays if v["size"] == size and (len(arrays) == 1 or f"{v['name']}'" in vol.description
                                                                 or v.get("uuid", "-") in vol.description)] or arrays[:1]
                if not match:
                    continue                    # the VM did not say what it holds
                report.compare(f"d{n} lists {vol.label}", vol.fh, size, folder / match[0]["file"], vol.description)
        for v in case["volumes"]:
            if v["layer"] == "md-part":
                report.checked += 1
                want = (folder / v["file"]).read_bytes()
                if not any(vol.size == len(want) and vol.fh.seek(0) == 0 and vol.fh.read(len(want)) == want
                           for vol in listed):
                    report.add("MISSED", f"d{n}: {v['name']}", "; ".join(f"{x.label}: {x.description}" for x in listed)[:400])
        disk.close()


def compare_lvm(report: Report, case: dict, paths: list[str]) -> None:
    from cdexp import cli
    from cdexp.disk import _whole_disk_lvm, volumes

    folder, name = report.folder, case["case"]
    lvs = [v for v in case["volumes"]]
    md = "-md5" in name or "-md1" in name
    sources = ["md:" + "+".join(paths)] if md else paths
    listed = []
    for n, source in enumerate(sources + (paths if "-md1" in name else [])):
        disk = cli.open_any(source)
        for vol in volumes(disk, detect=False):
            from cdexp.disk import encryption_left
            if case["info"].get("key") and encryption_left(vol.fh) == "luks":
                unlocked(vol, case["info"]["key"])
                vol.description += " unlocked"
                listed += [(n, inside) for inside in _whole_disk_lvm(vol)]      # what `info` names, its key saved
            listed.append((n, vol))
    for v in lvs:
        found = [(n, vol) for n, vol in listed if vol.label.split("@p")[0].endswith("lvm:" + v["name"])
                 and v.get("disk", n) == n]
        if not found:
            report.checked += 1
            report.add("MISSED", v["name"], "; ".join(f"d{n} {x.label}: {x.description}" for n, x in listed)[:500])
        for n, vol in found:
            what = f"d{n} {vol.label}"
            if v["layer"] == "luks-on-lvm":
                vol = unlocked(vol, v["key"])
            if vol.size == 0:
                report.checked += 1
                report.add("REFUSED", what, vol.description)
            else:
                report.compare(what, vol.fh, getattr(vol.fh, "size", vol.size), folder / v["file"], vol.description)
        if "disk" in v:                     # two groups of one name: by its disk alone, and by its id among both
            report.opened(f"vg: {v['name']} by its disk", f"vg:{paths[v['disk']]}#{v['name']}", folder / v["file"])
            if v.get("half"):
                pass                        # two texts of one group: which of them is meant is not known (`not`)
            elif name != "lvm-same-name":
                report.opened(f"vg: {v['name']} among both", "vg:" + "+".join(paths) + "#" + v["name"], folder / v["file"])
            elif v["disk"] == 1:
                row = case["info"]["lvs"]["vg0"][0]
                report.opened(f"vg: {v['name']} by the group's id", "vg:" + "+".join(paths) + "#" + row["vg_uuid"] +
                              "/" + v["name"].split("/")[1], folder / v["file"])
        elif not md and v["layer"] == "lvm" and not name.startswith("stack-lvm-on-luks"):
            report.opened(f"vg: {v['name']}",
                          "vg:" + "+".join(paths) + "#" + v["name"], folder / v["file"])
            if len(paths) > 1:
                report.opened(f"vg: other order {v['name']}", "vg:" + "+".join(reversed(paths)) + "#" + v["name"],
                              folder / v["file"])
        if "-md1" in name:                  # its members as they lie: the same bytes in each
            for n, source in enumerate([*paths, "+".join(paths)]):
                report.opened(f"vg: {v['name']} on member {n}", f"vg:{source}#{v['name']}", folder / v["file"])
    for wrong in case["info"].get("not", []):       # what an old text still names, and is another group's now
        report.checked += 1
        try:
            disk = cli.open_any("vg:" + "+".join(paths) + "#" + wrong)
        except (SystemExit, Exception) as exc:
            report.add("ok", f"vg: {wrong}", f"refused: {exc}"[:300].replace(str(folder), ""))
        else:
            words = disk.describe()
            report.add("WARNED" if any(w in words.lower() for w in WARNINGS) else "SILENT", f"vg: {wrong}", words)
            disk.close()
    known = {"lvm:" + v["name"] for v in lvs}
    for n, vol in listed:       # what else is listed as if it were a volume, with no word
        if vol.label.startswith("lvm:") and vol.label.split("@p")[0] not in known and "(" not in vol.description:
            report.add("EXTRA", f"d{n} {vol.label}", vol.description)
    if name == "stack-md-on-lvm":
        report.compare("md on lvm", *next(((vol.fh, vol.size) for _, vol in listed if vol.label.endswith(":md")),
                                          (None, 0)), folder / "v0.img")


class Holed(io.FileIO):
    """An image with 8 sectors that cannot be read, as the VM's dm-error target gives them."""

    def __init__(self, path: str, bad: int):
        super().__init__(path)
        self.bad, self.size = bad, Path(path).stat().st_size

    def read(self, n: int = -1) -> bytes:
        at = self.tell()
        end = self.size if n < 0 else min(self.size, at + n)
        if at < self.bad + 4096 and self.bad < end:
            raise OSError(errno.EIO, "Input/output error")
        return super().read(n)


def compare_damage(report: Report, case: dict, paths: list[str]) -> None:
    """voldamage.py's cases, 4 KiB at a time, with where each of the two gives an error. What Linux does not start or
    gives other bytes for has to come with words; SILENT is what comes without."""
    from cdexp import cli
    from cdexp.disk import encryption_left, unlock, volumes

    info, layer = case["info"], case["case"].split("-")[1]
    chosen = [paths[n] for n in info.get("given", range(len(paths)))]
    given = "+".join(chosen)
    made = {v["name"]: v for v in case["volumes"]}
    for name in info["linux"]:
        ways = [("", lambda: damaged_source(layer, info, name, paths, given))]
        if layer not in ("luks", "md"):
            if len(chosen) > 1:
                back = "+".join(reversed(chosen))
                ways.append((" (other order)", lambda: damaged_source(layer, info, name, paths, back)))
            ways += [(f" (listed on disk {n})", lambda path=path: damaged_listing(path, name))
                     for n, path in enumerate(chosen) if n not in info.get("old", ())]   # an old text knows no better
        for way, opening in ways:
            try:
                found = opening()
            except (SystemExit, Exception) as exc:
                report.checked += 1
                text = f"{exc}"[:400].replace(str(report.folder), "")
                report.add("REFUSED" if name in made else "ok", name + way,
                           text if name in made else f"neither opens it: {text}")
                continue
            compare_blocks(report, name, way, *found, made.get(name), info)


def damaged_source(layer: str, info: dict, name: str, paths: list[str], given: str) -> tuple:
    """(stream, what is said of it) as `md:`, `vg:` or an unlocked volume."""
    from cdexp import cli
    from cdexp.disk import encryption_left, unlock, volumes

    if layer != "luks":
        fh = cli.open_any(f"md:{given}" if layer == "md" else f"vg:{given}#{name}")
        return fh, fh.said
    disk = Holed(paths[0], info["bad"]) if "bad" in info else cli.open_any(paths[0])
    volume, = volumes(disk, detect=False)
    volume.encryption = encryption_left(volume.fh)
    unlock(volume, {"passphrase": volcases.PASS if name in ("plain", "key 0") else "another 2"})
    return volume.fh, [volume.description] if any(
        word in volume.description for word in ("header", "could be read")) else []


def damaged_listing(path: str, name: str) -> tuple:
    """The same for a volume as one disk's listing gives it."""
    from cdexp import cli
    from cdexp.disk import volumes

    for vol in volumes(cli.open_any(path), detect=False):
        if vol.label.split("@p")[0] == "lvm:" + name:
            if not vol.size:
                raise ValueError(vol.description)
            return vol.fh, [vol.description] if "(" in vol.description else []
    raise ValueError("not listed")


def compare_blocks(report: Report, name: str, way: str, fh, said: list[str], volume: dict | None, info: dict) -> None:
    report.checked += 1
    size = getattr(fh, "size", 0) or 0
    want = (report.folder / volume["file"]).read_bytes() if volume else b""
    errors = set(info["errors"][name]) if volume else set()
    count = collections.Counter()
    for at in range(0, max(size, len(want)), 4096):
        try:
            fh.seek(at)
            got = fh.read(4096)
        except OSError:
            got = None
        if not volume:
            count["an error" if got is None else "read"] += 1
        elif at in errors or got is None:
            count["an error in both" if at in errors and got is None else
                  "an error in Linux only" if at in errors else "an error in cdexp only"] += 1
        else:
            count["alike" if got == want[at:at + 4096] else "other bytes"] += 1
    text = ", ".join(f"{n} blocks {what}" for what, n in count.items()) + f"; cdexp says: {'; '.join(said) or 'nothing'}"
    alike = volume and set(count) <= {"alike", "an error in both"}
    report.add("ok" if alike else "WARNED" if said or set(count) <= {"alike", "an error in both", "an error",
                                                                     "an error in cdexp only"} else "SILENT",
               name + way, ("" if volume else "Linux does not start it: ") + text)


def judge(job: tuple) -> tuple:
    """(case, "compared" or why not, the report's rows, text) for one case's folder."""
    work, name = job
    path = work / name / "case.json"
    if not path.exists():
        return name, "not made", [], ""
    if not list(path.parent.glob("*.img")) and not {"skip", "error"} & set(json.loads(path.read_text(encoding="utf-8"))):
        return name, "images dropped (it compared as Linux reads it)", [], ""
    case = json.loads(path.read_text(encoding="utf-8"))
    if "skip" in case:
        return name, "skipped", [], case["skip"].strip()[-160:]
    if "error" in case:
        return name, "failed in the VM", [], case["error"].strip()[-700:]
    try:
        return name, "compared", compare(work / name).rows, ""
    except Exception:
        return name, "comparison stopped", [], traceback.format_exc()[-900:]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("build", nargs="?")
    parser.add_argument("work", nargs="?")
    parser.add_argument("prefix", nargs="*")
    parser.add_argument("--again", action="store_true")
    parser.add_argument("--keep", action="store_true", help="keep the images of cases without a difference too")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--batch", type=int, default=30)
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()
    names = [n for n in volcases.CASES if not args.prefix or any(n.startswith(p) for p in args.prefix)]
    if args.list:
        print("\n".join(names))
        return
    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    from cdexp import cli

    cli.CACHE = work / "cache"
    totals, layers = collections.Counter(), collections.defaultdict(collections.Counter)
    for i in range(0, len(names), args.batch):
        batch = names[i:i + args.batch]
        if not args.again:
            boot(Path(args.build), work, batch, args.seed)
        with multiprocessing.get_context("fork").Pool(4) as pool:
            for name, word, rows, text in pool.imap(judge, [(work, name) for name in batch]):
                count = collections.Counter(verdict for verdict, *_ in rows)
                totals.update(count)
                totals["cases" if word == "compared" else word] += 1
                layers[name.split("-")[0]].update(count)
                print(f"{name}: " + (", ".join(f"{v} {n}" for v, n in sorted(count.items())) if word == "compared"
                                     else f"{word}: {text}"), flush=True)
                for verdict, what, text in rows:
                    if verdict != "ok" or args.verbose:
                        print(f"    {verdict} {what}: {text}")
                if word == "compared" and set(count) == {"ok"} and not args.keep \
                        and not args.again:
                    for image in (work / name).glob("*.img"):
                        image.unlink()
    print(dict(totals))
    for layer, count in layers.items():
        print(layer, dict(count))


if __name__ == "__main__":
    main()
