"""FAT, exFAT and NTFS volumes that Linux's drivers (vfat, exfat, ntfs3) and ntfs-3g wrote, compared with what Linux lists on them.

    sudo python3 windowsfs.py make FOLDER FIRST LAST       on Linux, as root: SEED-KIND.img and .json for each seed and kind
    python tests/linuxvm/windowsfs.py compare FOLDER       anywhere: cdexp's reading of each against its .json

Needs dosfstools, exfatprogs, ntfs-3g (mkntfs) and the modules of `linux-modules-extra`. Everything comes from the seed but
where the kernel puts what it writes. Each volume is unmounted cleanly, mounted again read-only, and listed then."""

import collections
import json
import os
import random
import subprocess
import unicodedata
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

KINDS = ("fat12", "fat16", "fat32", "exfat", "ntfs", "ntfs-3g", "hfsplus", "udf", "iso", "iso-udf")
LINKS = ("ntfs", "ntfs-3g", "hfsplus", "udf", "iso", "iso-udf")
S = 1_000_000_000
HFS_1970 = 2_082_844_800                  # seconds from 1904, where HFS+ begins, to 1970
HFS_PRIVATE = "\u2400" * 4 + "HFS+ Private Data"      # where the files with several names are kept; Linux hides it
NAMES = ["README.TXT", "readme.md", "Lower.txt", "MIXED.Txt", "a", "A.B.C", "no extension", ".hidden", "x" * 120 + ".dat", "caf\u00e9.txt",
         "\u65e5\u672c\u8a9e.doc", "\U0001f600.png", "plus+comma,;=[].txt", "tilde~1.txt", "LONGFI~1.TXT", "e\u0301.txt", " lead.txt", "#1", "%s%n",
         "12345678.123", "123456789.1234", "\u00df", "\u0130i", "\u202egnp.exe", "x" * 255, "\u65e5" * 85, "\u00e5.TXT", "KANJI\u30bd.TXT"]


def make_one(kind, seed, folder):
    import guest

    rng = random.Random(f"{kind}-{seed}")
    path, mnt = f"{folder}/{seed}-{kind}.img", "/mnt/windowsfs"
    os.makedirs(mnt, exist_ok=True)
    mb = {"fat12": rng.choice([1, 3, 8]), "fat16": rng.choice([17, 40]), "fat32": rng.choice([36, 70]), "exfat": rng.choice([8, 33]),
          "ntfs": rng.choice([12, 40]), "ntfs-3g": rng.choice([12, 40]), "hfsplus": rng.choice([10, 40]), "udf": rng.choice([8, 40])}.get(kind)
    if mb is None:
        return make_disc(rng, kind, seed, folder, path, mnt)
    with open(path, "wb") as fh:
        fh.truncate(mb << 20)
    options = "utf8"
    if kind.startswith("fat"):
        options = "iocharset=utf8,tz=UTC,shortname=" + rng.choice(["mixed", "win95", "winnt", "lower"])
        command = ["mkfs.vfat", "-F", kind[3:], "-S", rng.choice(["512", "512", "2048", "4096"]) if kind == "fat12" else "512"]
        command += ["-s", {"fat12": "4", "fat16": rng.choice(["1", "2"]) if mb == 17 else "4", "fat32": "1"}[kind]]
        if kind != "fat32":
            command += ["-r", rng.choice(["512", "224"])] if command[4] == "512" else []
        command += ["-f", rng.choice(["1", "2"])]
    elif kind == "hfsplus":
        options = "nls=utf8" + rng.choice(["", ",nodecompose"])
        command = ["mkfs.hfsplus", "-v", "vol\u00e9", "-b", rng.choice(["512", "4096", "8192"])] + rng.choice([[], ["-s"]])
    elif kind == "udf":
        size = rng.choice(["512", "1024", "2048", "4096"])
        options = "iocharset=utf8,bs=" + size + rng.choice(["", ",noadinicb", ",shortad"])
        command = ["mkudffs", "--media-type=hd", "-b", size, "--udfrev=" + rng.choice(["1.02", "1.50", "2.01"])]
    elif kind == "exfat":
        options = "iocharset=utf8,time_offset=" + rng.choice(["0", "0", "-300", "330", "765"])
        command = ["mkfs.exfat", "-c", rng.choice(["512", "4K", "32K"])]
    else:
        options = "iocharset=utf8" + rng.choice(["", ",sparse", ",prealloc"]) if kind == "ntfs" else "compression,streams_interface=xattr"
        command = ["mkntfs", "-F", "-q", "-Q", "-c", rng.choice(["512", "4096", "65536"])]
    guest.run(*command, path)
    driver = "vfat" if kind.startswith("fat") else "ntfs3" if kind == "ntfs" else kind
    guest.mount(path, mnt.encode(), driver, "loop," + options)
    work(rng, mnt, kind)
    guest.umount(mnt.encode())
    # "lower" and "win95" show short names in another case than the disk has
    guest.mount(path, mnt.encode(), driver, "loop,ro," + options.split(",shortname=")[0] + (",shortname=winnt" if driver == "vfat" else ""))
    listed = guest.view(mnt.encode())
    guest.umount(mnt.encode())
    with open(f"{folder}/{seed}-{kind}.json", "w", encoding="utf-8") as fh:
        json.dump({"kind": kind, "seed": seed, "mkfs": command, "mount": options, "view": listed}, fh)


def make_disc(rng, kind, seed, folder, path, mnt):
    """An ISO 9660 image of a folder that `work` filled, by the program that Linux distributions make them with."""
    import shutil

    import guest

    source = "/tmp/windowsfs-source"
    shutil.rmtree(source, ignore_errors=True)
    os.makedirs(source)
    work(rng, source, kind)
    for folder_path, folders, files in os.walk(source, topdown=False):      # Linux cuts names longer than its buffers short,
        for name in folders + files:                                        # and genisoimage has no names past U+FFFF
            if len(name.encode()) > 80 or kind == "iso-udf" and max(name) > "\uffff":
                one = os.path.join(folder_path, name)
                shutil.rmtree(one) if os.path.isdir(one) and not os.path.islink(one) else os.remove(one)
    names = rng.choice([["-R"], ["-r", "-J", "-joliet-long"], ["-J", "-joliet-long"], ["-R", "-iso-level", "3"], ["-l", "-allow-lowercase"]])
    if kind == "iso-udf":
        command, driver, options = ["genisoimage", "-quiet", "-input-charset", "utf-8", "-udf", *names], "udf", "iocharset=utf8"
    else:
        command, driver, options = ["xorriso", "-as", "mkisofs", "-quiet", *names], "iso9660", "iocharset=utf8"
    guest.run(*command, "-o", path, source)
    guest.mount(path, mnt.encode(), driver, "loop,ro," + options)
    listed = guest.view(mnt.encode())
    guest.umount(mnt.encode())
    with open(f"{folder}/{seed}-{kind}.json", "w", encoding="utf-8") as fh:
        json.dump({"kind": kind, "seed": seed, "mkfs": command, "mount": options, "view": listed}, fh)


def work(rng, top, kind):
    """A random sequence of what programs do. What the driver refuses (a name, a full volume) is left."""
    folders, files = [top], []
    for step in range(rng.choice([40, 150, 400])):
        what, here = rng.random(), rng.choice(folders)
        name = rng.choice(NAMES) if rng.random() < .4 else f"{rng.choice(['file', 'Longer name of a file ', 'F'])}{step}{rng.choice(['', '.txt', '.JPEG'])}"
        path = f"{here}/{name}"
        try:
            if what < .12 and here.count("/") < 9:
                os.mkdir(path)
                folders.append(path)
                if kind == "ntfs" and rng.random() < .3:
                    subprocess.run(["chattr", "+c", path], capture_output=True)
                elif kind == "ntfs-3g" and rng.random() < .3:       # FILE_ATTRIBUTE_COMPRESSED, for what is made in it
                    os.setxattr(path, "system.ntfs_attrib_be", (0x800).to_bytes(4, "big"))
            elif what < .55 or not files:
                size = rng.choice([0, 1, 100, 511, 512, 513, 700, 4096, 5000, 33000, 120000])
                with open(path, "wb") as fh:
                    fh.write(rng.randbytes(size) if rng.random() < .6 else (b"%d the same words " % step * 9000)[:size])
                if path not in files:
                    files.append(path)
            else:
                old = rng.choice(files)
                if what < .65:
                    with open(old, "ab") as fh:
                        fh.write(rng.randbytes(rng.choice([1, 600, 9000])))
                elif what < .70:
                    os.truncate(old, rng.choice([0, 10, 5000, 40000]))
                elif what < .75:
                    with open(old, "r+b") as fh:
                        fh.seek(rng.choice([3, 70000, 200000]))
                        fh.write(b"after a hole")
                elif what < .83:
                    os.rename(old, path)
                    files = [f for f in files if f not in (old, path)] + [path]
                elif what < .91:
                    os.unlink(old)
                    files.remove(old)
                elif what < .95 and kind in LINKS:
                    if rng.random() < .4:
                        os.link(old, path)
                        files.append(path)
                    elif rng.random() < .4:
                        os.symlink(rng.choice(["target.txt", "../up/caf\u00e9", "/absolute/one", "dir/"]), path)
                    elif kind == "ntfs-3g":
                        os.setxattr(old, "user." + rng.choice(["stream", "Zone.Identifier", "\u65e5"]), rng.randbytes(rng.choice([0, 5, 900, 30000])))
                else:
                    ns = rng.choice([315_532_800, 1_000_000_001, 1_700_000_000, 2_200_000_000, 4_102_444_000]) * S + rng.randrange(S)
                    os.utime(old, ns=(ns, ns - rng.randrange(10 ** 14)))
        except OSError:
            files = [f for f in files if os.path.lexists(f)]


def compare_all(folder):
    from pathlib import Path

    import compare

    total, seen = collections.Counter(), collections.Counter()
    for made in sorted(Path(folder).glob("*.json")):
        result = json.loads(made.read_text(encoding="utf-8"))
        report = compare.Report()
        kind = result["kind"]
        fat = kind.startswith(("fat", "exfat"))
        ntfs, hfs = kind.startswith("ntfs"), kind == "hfsplus"
        for entry in result["view"]:                    # what these file systems do not keep, or name otherwise
            named = {bytes.fromhex(n).decode(): v for n, v in entry.pop("xattrs", {}).items()}
            entry["xattrs"] = {n[5:].encode().hex(): v for n, v in named.items() if n.startswith("user.")}
            if not kind.startswith(("fat", "exfat")) and "link" in entry:                # a link's size is its own data's in cdexp, its target's length in Linux
                entry["size"] = None
        session, _ = compare.open_session(made.with_suffix(".img"))
        db = session.index.db
        if hfs:         # HFS+'s dates end in 2040 (macOS); Linux takes those before 1970 for ones after it. Names are
            for entry in result["view"]:            # stored decomposed, and Linux composes them unless told not to
                if "nodecompose" not in result["mount"]:
                    entry["path"] = unicodedata.normalize("NFD", bytes.fromhex(entry["path"]).decode()).encode().hex()
                for one in ("mtime", "atime", "ctime"):
                    if entry[one] >= (2**32 - HFS_1970) * S:
                        entry[one] -= 2**32 * S
            db.execute("DELETE FROM entries WHERE path LIKE '/' || ? || '%'", (HFS_PRIVATE,))
            db.execute("UPDATE entries SET streams = json_remove(streams, '$.\"com.apple.FinderInfo\"') WHERE streams IS NOT NULL")
        if not hfs:
            db.execute("UPDATE entries SET attributes = NULL")          # DOS attributes, no POSIX mode
        db.execute("UPDATE entries SET size = NULL WHERE kind = 'symlink'")
        db.execute(r"UPDATE entries SET link = replace(link, '\', '/') WHERE kind = 'symlink'")       # ntfs3 writes it as Windows would
        if ntfs:                                        # its own files, which Linux does not list
            db.execute("DELETE FROM entries WHERE path LIKE '/$%' AND (ref < 24 OR path LIKE '/$Extend%')")
        try:
            compare.compare_live(session, report, result["view"])
            wrong = session.index.meta().get("problems")
        finally:
            session.disk.close()
        seen[result["kind"]] += report.live["entries"]
        for what, path, detail in report.differences:
            if what == "NOTE no ctime" and not ntfs or what == "NOTE btime only in cdexp" and not fat:  # not given by Linux
                continue
            total[result["kind"], what] += 1
            if total[result["kind"], what] <= 4:
                print(made.stem, what, ascii(path)[:120], ascii(detail)[:200])
        if wrong and wrong != "[]":
            print(made.stem, "problems:", ascii(wrong)[:300])
    print("entries compared:", dict(seen))
    for (kind, what), n in sorted(total.items()):
        print(f"{n:6} {kind} {what}")
    return total


if __name__ == "__main__":
    if sys.argv[1] == "make":
        for number in range(int(sys.argv[3]), int(sys.argv[4]) + 1):
            for one in sys.argv[5:] or KINDS:
                try:
                    make_one(one, number, sys.argv[2])
                except (RuntimeError, subprocess.SubprocessError) as exc:
                    print(number, one, exc, file=sys.stderr)
                    subprocess.run(["umount", "/mnt/windowsfs"], capture_output=True)
    else:
        sys.exit(1 if any(what.startswith("SILENT") for _, what in compare_all(sys.argv[2])) else 0)
