"""Build the archive fixtures (tests/test_archives.py) into tests/fixtures/archives/, with a manifest of what each holds.

    .venv/bin/python tests/fixtures/make-archives.py

Needs the zstandard package, 7zz (7-Zip 23 or later), Info-ZIP zip (for a split zip) and docker (gcab for cabinets, GNU tar for a sparse member). Python writes the zip,
tar and compressed files itself, with fixed times, owners and contents, so they come out the same on every run.
7-Zip, gcab and GNU tar take times from the files (set first, except creation times) and 7-Zip salts its
encryption at random, so their archives differ from run to run in those bytes only; the committed ones are kept
unless they need to change. archives.json lists, per archive, every member path with its
kind, size, SHA-256 and link target, as the readers are expected to see them.
"""

import gzip
import hashlib
import io
import json
import lzma
import os
import random
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "archives"
WHEN = 1714979289            # 2024-05-06T07:08:09Z
WHEN_NS = WHEN * 1_000_000_000 + 123456789

rng = random.Random(42)
FILES = {
    "readme.txt": b"hello archive\n",
    "docs/notes.txt": b"".join(b"line %06d of the notes, compressible text\n" % i for i in range(600)),
    "docs/\u00fcn\u00efc\u00f6d\u00e9 \u2713.txt": "unicode name \u2713\n".encode(),
    "bin/random.bin": bytes(rng.getrandbits(8) for _ in range(16384)),
    "zero.bin": b"",
}
DIRS = ["docs", "bin", "empty"]
LINK = ("link", "readme.txt")
manifest = {}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def expect(name: str, entries: dict) -> None:
    manifest[name] = entries


def standard(dirs=True, link=True) -> dict:
    out = {f"/{p}": {"kind": "file", "size": len(d), "sha256": sha(d)} for p, d in FILES.items()}
    if dirs:
        out.update({f"/{d}": {"kind": "dir"} for d in DIRS})
    else:
        out.update({f"/{d}": {"kind": "dir"} for d in DIRS if d != "empty"})
    if link:
        out["/" + LINK[0]] = {"kind": "symlink", "link": LINK[1]}
    return out


def tree(root: Path) -> None:
    for d in DIRS:
        (root / d).mkdir(parents=True, exist_ok=True)
    for p, d in FILES.items():
        (root / p).write_bytes(d)
    (root / LINK[0]).symlink_to(LINK[1])
    for p in [*FILES, *DIRS]:
        os.utime(root / p, (WHEN, WHEN))
    os.utime(root / LINK[0], (WHEN, WHEN), follow_symlinks=False)


# -- zip ---------------------------------------------------------------------------------------------------

def zinfo(name, method=zipfile.ZIP_DEFLATED, system=3, mode=0o100644, extra=b"", flags=0):
    info = zipfile.ZipInfo(name, date_time=(2024, 5, 6, 7, 8, 9))
    info.compress_type = method
    info.create_system = system
    info.external_attr = (mode << 16) if system == 3 else mode
    info.extra = extra
    info.flag_bits |= flags
    return info


def ntfs_extra(mtime_ns, atime_ns, btime_ns) -> bytes:
    ft = lambda ns: ns // 100 + 116444736000000000
    body = b"\0" * 4 + (1).to_bytes(2, "little") + (24).to_bytes(2, "little") + \
        ft(mtime_ns).to_bytes(8, "little") + ft(atime_ns).to_bytes(8, "little") + ft(btime_ns).to_bytes(8, "little")
    return (0x000A).to_bytes(2, "little") + len(body).to_bytes(2, "little") + body


def set_flag(data: bytes, name: bytes, bit: int) -> bytes:
    """Set a general purpose flag bit in the local and central headers of the member called `name`."""
    data = bytearray(data)
    for signature, at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        start = 0
        while (start := data.find(signature, start)) >= 0:
            name_at = start + (30 if signature == b"PK\x03\x04" else 46)
            if data[name_at:name_at + len(name)] == name:
                data[start + at] |= bit
            start += 4
    return bytes(data)


def make_zips():
    with zipfile.ZipFile(OUT / "basic.zip", "w") as z:
        for d in DIRS:
            z.writestr(zinfo(d + "/", zipfile.ZIP_STORED, mode=0o040755), b"")
        z.writestr(zinfo("readme.txt", extra=ntfs_extra(WHEN_NS, WHEN_NS + 10**9, WHEN_NS - 86400 * 10**9)),
                   FILES["readme.txt"])
        for p in ("docs/notes.txt", "docs/\u00fcn\u00efc\u00f6d\u00e9 \u2713.txt", "zero.bin"):
            z.writestr(zinfo(p), FILES[p])
        z.writestr(zinfo("bin/random.bin", zipfile.ZIP_STORED), FILES["bin/random.bin"])
        z.writestr(zinfo(LINK[0], zipfile.ZIP_STORED, mode=0o120777), LINK[1].encode())
        z.comment = b"basic fixture"
    expect("basic.zip", standard())

    with zipfile.ZipFile(OUT / "methods.zip", "w") as z:
        z.writestr(zinfo("bzip2.txt", zipfile.ZIP_BZIP2), FILES["docs/notes.txt"])
        z.writestr(zinfo("lzma.txt", zipfile.ZIP_LZMA), FILES["docs/notes.txt"])
        z.writestr(zinfo("stored.bin", zipfile.ZIP_STORED), FILES["bin/random.bin"])
        z.writestr(zinfo("deflate.bin", zipfile.ZIP_DEFLATED), FILES["bin/random.bin"])
    expect("methods.zip", {"/bzip2.txt": {"kind": "file", "sha256": sha(FILES["docs/notes.txt"])},
                           "/lzma.txt": {"kind": "file", "sha256": sha(FILES["docs/notes.txt"])},
                           "/stored.bin": {"kind": "file", "sha256": sha(FILES["bin/random.bin"])},
                           "/deflate.bin": {"kind": "file", "sha256": sha(FILES["bin/random.bin"])}})

    # Names and layouts an investigator meets in hostile or odd archives. Written raw where zipfile would refuse.
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as z:
        z.writestr(zinfo("dup.txt"), b"first copy\n")
        z.writestr(zinfo("dup.txt"), b"second copy\n")
        z.writestr(zinfo("../escape.txt"), b"tries to climb out\n")
        z.writestr(zinfo("/abs.txt"), b"absolute\n")
        z.writestr(zinfo("C:\\win\\path.txt", system=0, mode=0x20), b"backslashes from DOS\n")
        z.writestr(zinfo("secret.txt", flags=0x1), b"not really encrypted bytes\n")
        z.writestr(zinfo("deep/a/b/c.txt"), b"implied directories\n")
    data = set_flag(raw.getvalue(), b"secret.txt", 0x1)   # marked encrypted (zipfile clears flags it writes)
    stub = b"MZ" + b"\0" * 1022   # data in front, as a self-extracting program has
    (OUT / "tricky.zip").write_bytes(stub + bytes(data))
    expect("tricky.zip", {
        "/dup.txt;1": {"kind": "file", "sha256": sha(b"first copy\n")},
        "/dup.txt": {"kind": "file", "sha256": sha(b"second copy\n")},
        "/\\x2E\\x2E/escape.txt": {"kind": "file", "sha256": sha(b"tries to climb out\n")},
        "/\\x2E\\x2E": {"kind": "dir"},
        "/abs.txt": {"kind": "file", "sha256": sha(b"absolute\n")},
        "/win/path.txt": {"kind": "file", "sha256": sha(b"backslashes from DOS\n")},
        "/win": {"kind": "dir"},
        "/secret.txt": {"kind": "file", "encrypted": True},
        "/deep/a/b/c.txt": {"kind": "file", "sha256": sha(b"implied directories\n")},
        "/deep": {"kind": "dir"}, "/deep/a": {"kind": "dir"}, "/deep/a/b": {"kind": "dir"}})

    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as z:
        z.writestr(zinfo("cp437-xx.txt"), b"cp437\n")
        z.writestr(zinfo("utf8-yy.txt"), b"utf8\n")
    data = raw.getvalue().replace(b"cp437-xx", b"cp437-\x81\x81").replace(b"utf8-yy", "utf8-\u00e9".encode())
    (OUT / "names.zip").write_bytes(data)
    expect("names.zip", {"/cp437-\u00fc\u00fc.txt": {"kind": "file", "sha256": sha(b"cp437\n")},
                         "/utf8-\u00e9.txt": {"kind": "file", "sha256": sha(b"utf8\n")}})


# -- tar -----------------------------------------------------------------------------------------------------

def tinfo(name, kind=tarfile.REGTYPE, size=0, mode=0o644, link="", pax=None):
    t = tarfile.TarInfo(name)
    t.type, t.size, t.mode, t.linkname = kind, size, mode, link
    t.mtime, t.uid, t.gid, t.uname, t.gname = WHEN, 1000, 1000, "analyst", "staff"
    if pax:
        t.pax_headers = pax
    return t


def write_tar(fileobj, fmt, extras=True):
    with tarfile.open(fileobj=fileobj, mode="w", format=fmt) as t:
        for d in DIRS:
            t.addfile(tinfo(d, tarfile.DIRTYPE, mode=0o755))
        for p, d in FILES.items():
            pax = {"atime": f"{WHEN + 60}.5", "ctime": f"{WHEN}.25"} if fmt == tarfile.PAX_FORMAT and p == "readme.txt" else None
            t.addfile(tinfo(p, size=len(d), pax=pax), io.BytesIO(d))
        t.addfile(tinfo(LINK[0], tarfile.SYMTYPE, mode=0o777, link=LINK[1]))
        if extras:
            long_name = "long/" + "x" * 120 + ".txt"
            t.addfile(tinfo(long_name, size=5), io.BytesIO(b"long\n"))
            t.addfile(tinfo("hard.txt", tarfile.LNKTYPE, link="readme.txt"))
            t.addfile(tinfo("dev/null", tarfile.CHRTYPE, mode=0o666))


def tar_expect(extras=True):
    out = standard()
    if extras:
        out["/long/" + "x" * 120 + ".txt"] = {"kind": "file", "sha256": sha(b"long\n")}
        out["/long"] = {"kind": "dir"}
        out["/hard.txt"] = {"kind": "file", "sha256": sha(FILES["readme.txt"])}
        out["/dev/null"] = {"kind": "other"}
        out["/dev"] = {"kind": "dir"}
    return out


def make_tars():
    for name, fmt in (("ustar.tar", tarfile.USTAR_FORMAT), ("gnu.tar", tarfile.GNU_FORMAT), ("pax.tar", tarfile.PAX_FORMAT)):
        buf = io.BytesIO()
        write_tar(buf, fmt, extras=fmt != tarfile.USTAR_FORMAT)
        (OUT / name).write_bytes(buf.getvalue())
        expect(name, tar_expect(fmt != tarfile.USTAR_FORMAT))
    pax = (OUT / "pax.tar").read_bytes()
    (OUT / "pax.tar.gz").write_bytes(gzip.compress(pax, mtime=0))
    (OUT / "pax.tar.xz").write_bytes(lzma.compress(pax))
    import bz2

    (OUT / "pax.tar.bz2").write_bytes(bz2.compress(pax))
    half = len(pax) // 2   # two gzip members, as `cat a.gz b.gz` or pigz makes
    (OUT / "concat.tar.gz").write_bytes(gzip.compress(pax[:half], mtime=0) + gzip.compress(pax[half:], mtime=0))
    for n in ("pax.tar.gz", "pax.tar.xz", "pax.tar.bz2", "concat.tar.gz"):
        expect(n, tar_expect())
    buf = io.BytesIO()
    with gzip.GzipFile("notes.txt", "wb", fileobj=buf, mtime=WHEN) as g:
        g.write(FILES["docs/notes.txt"])
    (OUT / "notes.txt.gz").write_bytes(buf.getvalue())
    expect("notes.txt.gz", {"/notes.txt": {"kind": "file", "sha256": sha(FILES["docs/notes.txt"])}})
    import zstandard

    zc = zstandard.ZstdCompressor(level=10, write_checksum=True, write_content_size=False)
    (OUT / "pax.tar.zst").write_bytes(zc.compress(pax))
    (OUT / "concat.tar.zst").write_bytes(zc.compress(pax[:half]) + zc.compress(pax[half:]))   # two frames
    for n in ("pax.tar.zst", "concat.tar.zst"):
        expect(n, tar_expect())
    (OUT / "notes.txt.zst").write_bytes(zc.compress(FILES["docs/notes.txt"]))
    expect("notes.txt.zst", {"/notes.txt": {"kind": "file", "sha256": sha(FILES["docs/notes.txt"])}})
    (OUT / "random.bin.xz").write_bytes(lzma.compress(FILES["bin/random.bin"]))
    expect("random.bin.xz", {"/random.bin": {"kind": "file", "sha256": sha(FILES["bin/random.bin"])}})


# -- 7z, cab, sparse tar (external tools) -------------------------------------------------------------------

def make_external(work: Path):
    src = work / "src"
    tree(src)
    names = sorted([*FILES, *DIRS, LINK[0]])
    for name, args in (("solid.7z", ["-m0=LZMA2", "-ms=on"]), ("nonsolid.7z", ["-ms=off"]),
                       ("deflate.7z", ["-m0=Deflate"]), ("copy.7z", ["-m0=Copy"]),
                       ("bcj-lzma.7z", ["-mf=BCJ", "-m0=LZMA"]), ("ppmd.7z", ["-m0=PPMd"])):
        subprocess.run(["7zz", "a", "-bso0", "-bsp0", "-mmt1", "-snl", "-mtc=on", "-mta=on", *args,
                        str(OUT / name), *names], cwd=src, check=True)
        expect(name, standard())
    subprocess.run(["7zz", "a", "-bso0", "-bsp0", "-mmt1", "-pinfected", "-mhe=on", str(OUT / "encrypted-names.7z"),
                    "readme.txt"], cwd=src, check=True)
    subprocess.run(["7zz", "a", "-bso0", "-bsp0", "-mmt1", "-pinfected", str(OUT / "encrypted.7z"), "readme.txt"],
                   cwd=src, check=True)
    expect("encrypted.7z", {"/readme.txt": {"kind": "file", "encrypted": True}})
    # split sets: a 7z in 20 KiB parts (a byte split), and an Info-ZIP split zip (offsets per part)
    split, payload = OUT / "split", work / "splitsrc"
    split.mkdir(exist_ok=True)
    payload.mkdir()
    big = random.Random(43).randbytes(200 * 1024)
    (payload / "big.bin").write_bytes(big)
    (payload / "readme.txt").write_bytes(FILES["readme.txt"])
    for p in ("big.bin", "readme.txt"):
        os.utime(payload / p, (WHEN, WHEN))
    subprocess.run(["7zz", "a", "-bso0", "-bsp0", "-mmt1", "-v64k", str(split / "set.7z"), "big.bin", "readme.txt"],
                   cwd=payload, check=True)
    subprocess.run(["zip", "-q", "-X", "-s", "64k", str(split / "set.zip"), "big.bin", "readme.txt"], cwd=payload, check=True)
    two = {"/big.bin": {"kind": "file", "sha256": sha(big)}, "/readme.txt": {"kind": "file", "sha256": sha(FILES["readme.txt"])}}
    expect("split/set.7z.001", two)
    expect("split/set.zip", two)
    docker = ["docker", "run", "--rm", "-v", f"{work}:/w", "-w", "/w/src", "cdexp-cab"]
    subprocess.run(["docker", "build", "-q", "-t", "cdexp-cab", "-"], check=True, capture_output=True,
                   input=b"FROM debian:bookworm\nRUN apt-get update -qq && apt-get install -y -qq gcab tar >/dev/null "
                         b"&& rm -rf /var/lib/apt/lists/*\n")
    cab_files = [p for p in FILES if p != "zero.bin"]
    subprocess.run([*docker, "gcab", "-c", "-z", "/w/mszip.cab", *cab_files], check=True)
    subprocess.run([*docker, "gcab", "-c", "/w/stored.cab", *cab_files], check=True)
    sparse = "printf 'start' > /w/sparse.img && truncate -s 3M /w/sparse.img && " \
             "printf 'end' >> /w/sparse.img && touch -d @%d /w/sparse.img && cd /w && " \
             "tar --sparse --format=gnu --owner=0 --group=0 --mtime=@%d -cf /w/sparse.tar sparse.img" % (WHEN, WHEN)
    subprocess.run([*docker, "bash", "-c", sparse], check=True)
    for n in ("mszip.cab", "stored.cab", "sparse.tar"):
        shutil.copy(work / n, OUT / n)
    expect("mszip.cab", {f"/{p}": {"kind": "file", "sha256": sha(FILES[p])} for p in cab_files})
    expect("stored.cab", {f"/{p}": {"kind": "file", "sha256": sha(FILES[p])} for p in cab_files})
    for d in ("docs", "bin"):
        manifest["mszip.cab"][f"/{d}"] = manifest["stored.cab"][f"/{d}"] = {"kind": "dir"}
    sparse_data = b"start" + bytes(3 * 1024 * 1024 - 5) + b"end"
    expect("sparse.tar", {"/sparse.img": {"kind": "file", "size": len(sparse_data), "sha256": sha(sparse_data)}})


def main():
    if OUT.exists():
        shutil.rmtree(OUT / "made", ignore_errors=True)
    OUT.mkdir(exist_ok=True)
    for old in OUT.iterdir():
        if old.is_file() and old.parent == OUT and old.name != "README.md":
            old.unlink()
    shutil.rmtree(OUT / "split", ignore_errors=True)
    make_zips()
    make_tars()
    with tempfile.TemporaryDirectory() as work:
        make_external(Path(work))
    (OUT / "archives.json").write_text(json.dumps(manifest, indent=1, sort_keys=True, ensure_ascii=False) + "\n",
                                       encoding="utf-8")
    for p in sorted(OUT.iterdir()):
        print(f"{p.stat().st_size:>9}  {p.name}")


if __name__ == "__main__":
    main()
