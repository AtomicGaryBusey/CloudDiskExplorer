"""Compares cdexp with macOS itself: a disk image is made and filled with made-up files at random, macOS says what it sees of each, the image is
detached, and cdexp reads it. Differences are judged by tests/linuxvm/compare.py ("Linux" in its words is macOS here).

    PYTHONPATH=.:tests python tests/macos/compare.py [--seeds 3] [--first 1] [--fs APFS ...] [--keep DIR]

On a Mac only. It mounts its own images, one at a time, and nothing else is read or written."""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import hashlib
import json
import os
import plistlib
import random
import re
import subprocess
import sys
import tempfile
import time
import unicodedata
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for folder in (str(ROOT), str(ROOT / "tests")):
    if folder not in sys.path:
        sys.path.insert(0, folder)

# hdiutil's name of the file system, and what cdexp calls it
KINDS = {"APFS": "apfs", "Case-sensitive APFS": "apfs", "Journaled HFS+": "hfs", "Case-sensitive HFS+": "hfs",
         "MS-DOS FAT12": "fat", "MS-DOS FAT16": "fat", "MS-DOS FAT32": "fat", "ExFAT": "exfat"}
PLAIN = ("fat", "exfat")            # no owner, mode, link or attributes of their own: macOS keeps those in ._ files
# characters that these file systems do not take in a name, as macOS writes them (its kernel's table for Microsoft's names)
STORED = {**{chr(c): chr(0xF000 + c) for c in range(1, 32)}, **dict(zip('"*:<>?\\|', map(chr, range(0xF020, 0xF028)), strict=True))}
NAMES = ["plain.txt", "UPPER and lower", "caf\u00e9 one", "cafe\u0301 two", "\U0001f600 smile", "\u65e5\u672c\u8a9e.txt", ".hidden", "a:b", "x" * 250,
         "tail. ", "new\nline", "\u202ertl.exe", "back\\slash", "\uac00\ub098", "\u1e9b\u0323", "quote'\"", "-dash", "%41"]
OWN = {".fseventsd", ".Spotlight-V100", ".Trashes", ".DS_Store", ".TemporaryItems"}     # what macOS adds by itself

HFS_OWN = ("/\u2400\u2400\u2400\u2400HFS+ Private Data", "/.HFS+ Private Directory Data\r", "/.journal")

_libc = ctypes.CDLL("/usr/lib/libSystem.dylib", use_errno=True)
_libc.listxattr.restype = _libc.getxattr.restype = ctypes.c_ssize_t
_libc.listxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int]
_libc.getxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]
_libc.setxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]
NOFOLLOW = 1
SHOWCOMPRESSION = 0x20


def xattrs_of(path: bytes) -> dict[str, str]:
    size = _libc.listxattr(path, None, 0, NOFOLLOW)
    if size <= 0:
        return {}
    names = ctypes.create_string_buffer(size)
    size = _libc.listxattr(path, names, size, NOFOLLOW)
    out = {}
    for name in names.raw[:size].split(b"\0")[:-1]:
        length = _libc.getxattr(path, name, None, 0, 0, NOFOLLOW)
        value = ctypes.create_string_buffer(max(length, 1))
        length = _libc.getxattr(path, name, value, length, 0, NOFOLLOW)
        out[name.hex()] = value.raw[:max(length, 0)].hex()
    return out


def set_xattr(path: Path, name: str, value: bytes) -> None:
    if _libc.setxattr(os.fsencode(path), name.encode(), value, len(value), 0, NOFOLLOW):
        raise OSError(ctypes.get_errno(), f"setxattr {name}", str(path))


def data(rng: random.Random, size: int) -> bytes:
    return rng.randbytes(size) if rng.random() < 0.5 else (b"made-up text %d\n" % rng.randrange(99) * (size // 12 + 1))[:size]


def fill(top: Path, rng: random.Random, steps: int) -> None:
    """Random work on made-up files. A step that macOS refuses (a name the file system does not take) is left out."""
    folders, files = [top], []

    def name():
        return f"{rng.randrange(10_000)}-{rng.choice(NAMES)}"[:250]

    def write(path):
        with open(path, "wb") as fh:
            if rng.random() < 0.2:
                fh.seek(rng.randrange(1, 3 << 20))      # a hole before it
            fh.write(data(rng, rng.choice([0, 1, 100, 4095, 4096, 4097, 70_000, 300_000])))

    for _ in range(steps):
        act = rng.choice(["file"] * 6 + ["dir", "dir", "link", "hard", "xattr", "xattr", "rsrc", "ditto", "clone", "rename", "delete", "grow", "cut",
                                         "mode", "times", "flags"])
        where = rng.choice(folders) / name()
        some = rng.choice(files) if files else None
        try:
            if act == "file":
                write(where)
                files.append(where)
            elif act == "dir":
                where.mkdir()
                folders.append(where)
            elif act == "link":
                where.symlink_to(rng.choice(["plain.txt", "../no such", "/etc/hosts", "caf\u00e9", "x" * 900]))
            elif some is None:
                continue
            elif act == "hard":
                os.link(some, where)
                files.append(where)
            elif act == "xattr":
                set_xattr(rng.choice([some, rng.choice(folders[1:] or [some])]), f"org.example.{rng.randrange(5)}",
                          rng.randbytes(rng.choice([0, 1, 100, 3800, 3900, 20_000])))
            elif act == "rsrc":
                set_xattr(some, "com.apple.ResourceFork", rng.randbytes(rng.choice([10, 5000, 90_000])))
            elif act == "ditto":
                subprocess.run(["/usr/bin/ditto", "--hfsCompression", some, where], check=True, capture_output=True)
                files.append(where)
            elif act == "clone":
                subprocess.run(["/bin/cp", "-c", some, where], check=True, capture_output=True)
                files.append(where)
            elif act == "rename":
                os.rename(some, where)
                files[files.index(some)] = where
            elif act == "delete":
                some.unlink()
                files.remove(some)
            elif act == "grow":
                with open(some, "ab") as fh:
                    fh.write(data(rng, 9000))
            elif act == "cut":
                os.truncate(some, rng.randrange(some.stat().st_size + 5000))
            elif act == "mode":
                os.chmod(some, rng.choice([0o600, 0o755, 0o4755, 0o444, 0o1666]))
            elif act == "times":
                ns = rng.choice([-86400 * 10**9 * 400, 0, 1, 1_000_000_001, 1_600_000_000_123_456_789, 4_000_000_000_000_000_000])
                os.utime(some, ns=(ns, ns + 7))
            elif act == "flags":
                os.chflags(some, rng.choice([0x8000, 0x8001, 0x8, 0x1, 0x2, 0]))     # hidden, opaque, nodump, locked (which later steps then meet), none
        except (OSError, subprocess.CalledProcessError):
            continue


def nanoseconds(text: str) -> int:
    """stat's seconds with nine digits after the point, -1.250000000 being a second and a quarter before 1970 or not: whole seconds down,
    then nanoseconds up, as the system keeps them."""
    whole, _, part = text.partition(".")
    return int(whole) * 10**9 + int(part or 0)


def seen(top: Path) -> list[dict]:
    """Every file as macOS gives it: first what is in it, then its times, which reading changes."""
    paths = [os.fsencode(top)]
    for folder, folders, files in os.walk(os.fsencode(top)):
        folders[:] = [f for f in folders if not (folder == paths[0] and os.fsdecode(f) in OWN)]
        paths += [os.path.join(folder, n) for n in folders + files if not (folder == paths[0] and os.fsdecode(n) in OWN)]
    out = []
    for path in paths:
        entry = {"path": path[len(paths[0]) + 1:].hex(), "xattrs": xattrs_of(path)}
        if os.path.islink(path):
            entry["link"] = os.readlink(path).hex()
        elif os.path.isfile(path):
            with open(path, "rb") as fh:
                entry["sha256"] = hashlib.file_digest(fh, "sha256").hexdigest()
        out.append(entry)
    births = []
    for start in range(0, len(paths), 200):
        said = subprocess.run(["/usr/bin/stat", "-f", "%FB", *paths[start:start + 200]], check=True, capture_output=True, text=True).stdout.split()
        births += [nanoseconds(s) for s in said]
    for path, entry, birth in zip(paths, out, births, strict=True):
        st = os.lstat(path)
        entry.update(mode=st.st_mode, size=st.st_size, uid=st.st_uid, gid=st.st_gid, ino=st.st_ino, links=st.st_nlink, flags=st.st_flags,
                     mtime=st.st_mtime_ns, ctime=st.st_ctime_ns, atime=st.st_atime_ns, btime=birth)
    return out


def stored(entries: list[dict], fs_type: str) -> list[dict]:
    """The entries as a file system without owners, links and attributes keeps them."""
    out = []
    for entry in entries:
        entry = dict(entry)
        parts = ["".join(STORED.get(c, c) for c in p) for p in unicodedata.normalize("NFC", bytes.fromhex(entry["path"]).decode()).split("/")]
        entry["path"] = "/".join(p[:-1] + {" ": "\uf028", ".": "\uf029"}.get(p[-1:], p[-1:]) for p in parts).encode().hex()
        entry["doubled"] = entry.pop("xattrs")
        for unkept in ("ctime", "uid", "gid", "ino"):
            del entry[unkept]
        if "link" in entry:
            target = bytes.fromhex(entry.pop("link"))
            whole = b"XSym\n%04d\n%s\n%s\n" % (len(target), hashlib.md5(target).hexdigest().encode(), target)
            whole = whole[:-1] if len(whole) == 1068 else whole
            if fs_type == "fat":                # (macOS's FAT driver leaves a zero after the length, and its exFAT one a newline)
                whole = whole[:9] + b"\0" + whole[10:]
            entry.update(mode=0o100000, size=1067, sha256=hashlib.sha256(whole.ljust(1067)).hexdigest())
        if fs_type == "fat":            # the writer's clock, with no zone: macOS counts with the offset of now for every date
            for stamp in ("btime", "mtime", "atime"):
                entry[stamp] += time.localtime().tm_gmtoff * 10**9
        out.append(entry)
    return out


def _hdiutil(*args) -> bytes:
    return subprocess.run(["/usr/bin/hdiutil", *map(str, args)], check=True, capture_output=True).stdout


@contextlib.contextmanager
def mounted(image: Path, mount: Path, *options):
    told = plistlib.loads(_hdiutil("attach", "-nobrowse", "-owners", "on", "-mountpoint", mount, *options, "-plist", image))
    device = next(e["dev-entry"] for e in told["system-entities"] if e.get("mount-point"))
    try:
        yield
    finally:
        _hdiutil("detach", device)


def made(folder: Path, kind: str, seed: int, steps: int) -> tuple[Path, list[dict]]:
    image, rng = folder / f"{kind.replace(' ', '-')}-{seed}.dmg", random.Random(f"{kind}/{seed}")
    _hdiutil("create", "-size", "24m" if "FAT12" in kind else "120m", "-fs", kind, "-volname", "CDEXPCMP", "-type", "UDIF", image)
    mount = folder / "mnt"
    mount.mkdir(exist_ok=True)
    with mounted(image, mount):
        fill(mount, rng, steps)
    with mounted(image, mount, "-readonly"):        # again: a volume in use gives what is in memory, not what was written
        return image, seen(mount)


def _of_macos(difference, session, fs_type: str, entries) -> bool:
    """A difference that the directory entry itself explains, as macOS shows less, or something else, than is in it. Each
    was looked at in the raw entries (2026-12-30)."""
    kind, path = difference[:2]
    if kind == "SILENT mode":                       # DOS attributes, not a mode
        return True
    stamp = kind.split()[-1]
    if stamp not in ("btime", "mtime", "atime"):
        return False
    row = next(iter(session.index.lookup_all(path)))
    said = next(e[stamp] for e in entries if "/" + bytes.fromhex(e["path"]).decode() == path)
    ours, day = row[stamp], 86400 * 10**9
    if fs_type == "exfat":                          # a time before 1980 is written as day 0 of January 1980, which is no date
        return ours is None and (said + time.localtime().tm_gmtoff * 10**9) == 315532800 * 10**9
    if ours is None:
        return False
    if ours >= 4107456000 * 10**9:                  # 2100-02-28: it counts 2100 as a leap year; and 2106, where its 32-bit seconds end
        return True
    return (stamp == "btime" and 0 < ours - said < 2 * 10**9            # the 10 ms field, which macOS does not show
            or stamp == "mtime" and row["kind"] == "dir" and abs(ours - said) < 60 * 10**9      # it shows the folder's own "." entry's
            or stamp == "atime" and ours == said // day * day)          # a date, with no time


def doubled(session, report, entries) -> None:
    """The attributes in ._ files, by cdexp's reader and by macOS's; and the two flags that have a DOS attribute."""
    from cdexp import appledouble

    for entry in entries:
        path = "/" + bytes.fromhex(entry["path"]).decode()
        row = next(iter(session.index.lookup_all(path)), None)
        if row is None or path == "/" or appledouble.is_double(path):
            continue
        held = appledouble.details(session.volume, session.disk, session.index, row) or {"attributes": [], "problems": []}
        ours = {a["name"]: a["sha256"] for a in held["attributes"]}
        want = {bytes.fromhex(n).decode(): hashlib.sha256(bytes.fromhex(v)).hexdigest() for n, v in entry["doubled"].items()}
        if ours != want or held["problems"]:
            report.add("SILENT attributes in ._", path, f"{ {n: ours.get(n) for n in ours.keys() ^ want.keys()} } {held['problems']}")
        if row["attributes"] is None:
            report.add("NOTE no attributes", path)
        elif bool(row["attributes"] & 2) != bool(entry["flags"] & 0x8000):
            report.add("SILENT hidden", path, f"{row['attributes']:#x}, macOS {entry['flags']:#x}")


def compared(image: Path, entries: list[dict]):
    from cdexp import cli, disk
    from linuxvm import compare

    label = next(v.label for v in disk.volumes(cli.open_any(str(image))) if v.fs_type in KINDS.values())
    session, _ = compare.open_session(image, label)
    report, fs_type = compare.Report(), session.volume.fs_type
    if fs_type in PLAIN:
        entries = stored(entries, fs_type)
    compare.compare_live(session, report, entries, strict=False)
    # what the file system keeps for itself, which macOS lists to no one and cdexp shows
    # (some of it by its own choice of the moment: .fseventsd was written where the computer was busy, seen 2026-12-30)
    report.differences = [d for d in report.differences
                          if not (d[0] == "SILENT listed, not in Linux" and (d[1].startswith(HFS_OWN) or d[1].split("/")[1] in OWN))]
    if fs_type in PLAIN:
        doubled(session, report, entries)
        report.differences = [d for d in report.differences if not _of_macos(d, session, fs_type, entries)]
        return report
    held = {r["path"]: json.loads(r["ntfs"] or "{}").get("bsd_flags", 0) for r in session.index.db.execute("SELECT path, ntfs FROM entries")}
    for entry in entries:
        path = compare.shown_path(entry["path"], session.volume.fs_type)
        if path in held and path != "/" and held[path] != entry["flags"]:
            report.add("SILENT flags", path, f"{held[path]:#x}, Linux {entry['flags']:#x}")
    # a date before 1970 on HFS+, which macOS gives as 1970 and cdexp as it is on the disk
    report.differences = [d for d in report.differences
                          if not (session.volume.fs_type == "hfs" and re.fullmatch(r"SILENT [bcma]time", d[0])
                                   and re.match(r"-\d+, Linux 0 ", d[2]))]
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--first", type=int, default=1)
    ap.add_argument("--steps", type=int, default=250)
    ap.add_argument("--fs", action="append", choices=KINDS)
    ap.add_argument("--keep", type=Path, help="a folder for the images, which are otherwise deleted")
    args = ap.parse_args()
    total: Counter = Counter()
    with tempfile.TemporaryDirectory() as temporary:
        os.environ.setdefault("CDEXP_CONFIG", temporary + "/config")
        os.environ.setdefault("CDEXP_CACHE", temporary + "/cache")
        folder = args.keep or Path(temporary)
        for kind in args.fs or KINDS:
            for seed in range(args.first, args.first + args.seeds):
                image, entries = made(folder, kind, seed, args.steps)
                report = compared(image, entries)
                print(f"{kind} {seed}: {len(entries)} entries, {len(report.differences)} differences")
                shown: Counter = Counter()
                for what, path, detail in report.differences:
                    total[kind, what] += 1
                    shown[what] += 1
                    if shown[what] <= 3:
                        print(f"   {what}  {path[:90]!r}  {detail[:230]}")
                if not args.keep:
                    image.unlink()
    for (kind, what), n in sorted(total.items()):
        print(f"{n:6} {kind}: {what}")
    return 1 if total else 0


if __name__ == "__main__":
    raise SystemExit(main())
