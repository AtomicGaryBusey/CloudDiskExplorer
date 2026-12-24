"""cdexp's archive readers against archives that this machine's own tools write from files made here with a fixed seed:
GNU tar, bsdtar, cpio, zip, 7-Zip, gzip, bzip2, xz and zstd, each with several of its options. Every member's name,
kind, contents, size, time, mode and link must be those of the file it was made from, and reads at random offsets must
equal the whole. A tar with one damaged header is compared with what GNU tar still lists. Each part is skipped where
its tool is missing. CDEXP_ARCHIVE_TOOLS_SEEDS=N runs N seeds of each part (the default is one); a failure shows its
`seed` and the writer. The rules themselves are tested without any tool in test_archive_forms.py."""

from __future__ import annotations

import io
import os
import platform
import random
import shutil
import stat
import subprocess

import pytest

from cdexp import archive
from cdexp.archive.check import check

SEEDS = range(int(os.environ.get("CDEXP_ARCHIVE_TOOLS_SEEDS", "1")))
ENV = {"PATH": os.environ.get("PATH", ""), "TZ": "UTC", "LC_ALL": "C.UTF-8", "HOME": os.environ.get("HOME", "/")}
DAY = 86400
LONG = "n" * 90


def _need(tool):
    if platform.system() != "Linux" or shutil.which(tool) is None:
        pytest.skip(f"no {tool} here")


def _run(*command, cwd=None, data=None, status=(0,)) -> bytes:
    done = subprocess.run([str(c) for c in command], cwd=cwd, input=data, capture_output=True, env=ENV, timeout=300)
    assert done.returncode in status, (command, done.stderr[-500:])
    return done.stdout


def _content(rng, limit: int = 60_000) -> bytes:
    size = rng.choice([0, 1, 511, 512, 513, 4096, rng.randrange(limit)])
    kind = rng.randrange(3)
    if kind == 0:
        return rng.randbytes(size)
    if kind == 1:
        return (b"line %d of some text\n" % rng.randrange(99) * (size // 10 + 1))[:size]
    return b"".join(bytes([n % 7, 0x8B, n % 251, 0]) for n in range(size // 4))


def _tree(rng, root, whole_seconds=False):
    """Files, folders, links and a sparse file under `root`; their paths."""
    root.mkdir()
    names = ["plain.txt", "sp ace", "\u00e9 \u65e5\u672c.txt", "back\\slash", "-dash", "dir/in", "dir/deep/er", "dir/\u00fc",
             f"{LONG}/{'m' * 100}", "k" * 140]
    for name in names:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(_content(rng))
        path.chmod(rng.choice([0o644, 0o600, 0o755, 0o4711, 0o2750]))
    (root / "empty dir").mkdir(mode=0o700)
    with open(root / "sparse", "wb") as fh:
        for _ in range(rng.randint(1, 6)):
            fh.seek(rng.randrange(1, 40) * 65536, 1)
            fh.write(rng.randbytes(rng.randrange(1, 5000)))
        fh.truncate(fh.tell() + rng.choice([0, 4096, 100_000]))
    os.symlink(rng.choice(["plain.txt", "../out/side", "q" * 150]), root / "link")
    for path in root.rglob("*"):
        if not path.is_symlink():
            seconds = rng.choice([rng.randrange(DAY * 3650, 2**31), 2**31 + rng.randrange(2**30)])
            nanos = 0 if whole_seconds else rng.randrange(10**7) * 100
            os.utime(path, ns=(10**18, seconds * 10**9 + nanos))
    os.utime(root / "link", ns=(10**18, 10**18 + (0 if whole_seconds else 123_456_700)), follow_symlinks=False)
    return sorted(str(p.relative_to(root)) for p in root.rglob("*"))


def _compare(rng, data: bytes, root, paths, what, tick=1, skip=(), password=None, statuses=("ok", "unchecked")):
    """The archive in `data` against the files it was made from. `tick`: ns its times are cut to."""
    fs = archive.open_archive(io.BytesIO(data), password=password)
    members = {m.path[1:]: m for m in fs.entries()}
    expected = {p for p in paths if p not in skip}
    assert set(members) == expected and not fs.problems, (what, set(members) ^ expected, fs.problems)
    for name in expected:
        path, member = root / name, members[name]
        found = path.lstat()
        assert member.mtime == found.st_mtime_ns // tick * tick, (what, name, "time")
        assert member.mode == found.st_mode, (what, name, oct(member.mode or 0), oct(found.st_mode))
        if stat.S_ISLNK(found.st_mode):
            assert (member.kind, member.link) == ("symlink", os.readlink(path)), (what, name)
        elif stat.S_ISDIR(found.st_mode):
            assert member.kind == "dir", (what, name)
        else:
            want = path.read_bytes()
            assert member.kind == "file" and member.size == len(want), (what, name, member.size)
            with fs.open(member) as fh:
                assert fh.read() == want, (what, name, "contents")
                for _ in range(4):
                    at, size = rng.randrange(len(want) + 9), rng.randrange(1, 70_000)
                    fh.seek(at)
                    assert fh.read(size) == want[at:at + size], (what, name, at, size)
    wrong = [r for r in check(archive.open_archive(io.BytesIO(data), password=password)) if r["status"] not in statuses]
    assert not wrong, (what, wrong)


@pytest.mark.parametrize("seed", SEEDS)
def test_tar_against_its_writers(tmp_path, seed):
    _need("tar")
    rng = random.Random(seed)
    root = tmp_path / "tree"
    paths = _tree(rng, root)
    os.link(root / "plain.txt", root / "hard link")
    paths.append("hard link")
    for options, tick in ((["--format=gnu"], 10**9), (["--format=gnu", "-S"], 10**9), (["--format=oldgnu", "-S"], 10**9),
                          (["--format=pax"], 1), (["--format=pax", "-S", "--sparse-version=0.0"], 1),
                          (["--format=pax", "-S", "--sparse-version=0.1"], 1),
                          (["--format=pax", "-S", "--sparse-version=1.0"], 1),
                          (["--format=gnu", "-g", tmp_path / "snapshot"], 10**9), (["--format=pax", "-b", "1"], 1)):
        data = _run("tar", "-c", *options, "-f", "-", "-C", root, ".")
        _compare(rng, data, root, paths, options, tick)
    if shutil.which("bsdtar"):
        for form, tick in (("pax", 1), ("gnutar", 10**9)):
            _compare(rng, _run("bsdtar", "-c", "--format", form, "-f", "-", "-C", root, "."), root, paths, form, tick)
    if shutil.which("cpio"):
        skip = {"k" * 140} | ({"link"} if len(os.readlink(root / "link")) > 100 else set())     # ustar's limits
        listed = "\n".join(p for p in paths if p not in skip).encode()
        _compare(rng, _run("cpio", "-o", "-H", "ustar", cwd=root, data=listed), root, paths, "cpio", 10**9, skip)


@pytest.mark.parametrize("seed", SEEDS)
def test_tar_with_a_damaged_header_against_gnu_tar(tmp_path, seed):
    """GNU tar goes on at the next header it finds ("Skipping to next header"): so does cdexp, and it lists no less."""
    _need("tar")
    rng = random.Random(seed)
    root = tmp_path / "tree"
    root.mkdir()
    for n in range(30):
        (root / f"file {n}").write_bytes(_content(rng, 5000))
    whole = _run("tar", "-c", "--format=gnu", "-f", "-", "-C", root, *sorted(os.listdir(root)))
    headers = [at for at in range(0, len(whole), 512) if whole[at:at + 5] == b"file "]
    assert len(headers) == 30
    for _ in range(12):
        data = bytearray(whole)
        for at in rng.sample(headers[1:], rng.randint(1, 3)):
            data[at + rng.choice([110, 130, 150])] ^= 0x15
        path = tmp_path / "damaged.tar"
        path.write_bytes(data)
        listed = _run("tar", "-tf", path, status=(0, 2)).decode().splitlines()
        fs = archive.open_archive(io.BytesIO(bytes(data)))
        members = {m.path[1:]: m for m in fs.entries()}
        assert set(members) >= set(listed) and fs.problems, set(listed) - set(members)
        for name in listed:
            with fs.open(members[name]) as fh:
                assert fh.read() == (root / name).read_bytes(), name


@pytest.mark.parametrize("seed", SEEDS)
def test_zip_against_its_writers(tmp_path, seed):
    if platform.system() != "Linux":     # before the tree: its longest path is more than Windows takes
        pytest.skip("Linux only: zip, 7z and bsdtar")
    rng = random.Random(seed)
    root = tmp_path / "tree"
    paths = _tree(rng, root, whole_seconds=True)
    done = 0
    if platform.system() == "Linux" and shutil.which("zip"):
        for options in ([], ["-0"], ["-Z", "bzip2"], ["-fz"], ["-UN=UTF8"], ["-UN=e"], ["-P", "pw"]):
            path = tmp_path / "x.zip"
            path.unlink(missing_ok=True)
            _run("zip", "-q", "-y", "-r", *options, path, ".", cwd=root)
            _compare(rng, path.read_bytes(), root, paths, ("zip", options), password="pw" if "-P" in options else None)
            done += 1
    if platform.system() == "Linux" and shutil.which("7z"):
        for options in (["-mm=LZMA"], ["-mm=BZip2"], ["-mtc=on"], ["-mcu=on"], ["-mem=AES256", "-ppw"],
                        ["-mem=ZipCrypto", "-ppw"]):
            path = tmp_path / "x.zip"
            path.unlink(missing_ok=True)
            _run("7z", "a", "-bd", "-tzip", "-snl", *options, path, ".", cwd=root)
            _compare(rng, path.read_bytes(), root, paths, ("7z", options), password="pw" if "-ppw" in options else None)
            done += 1
    if platform.system() == "Linux" and shutil.which("bsdtar"):
        for options in ("zip:compression=deflate", "zip:zip64", "zip:compression=store"):
            data = _run("bsdtar", "-c", "--format", "zip", "--options", options, "-f", "-", "-C", root, ".")
            _compare(rng, data, root, paths, ("bsdtar", options))
            done += 1
    if not done:
        pytest.skip("no zip, 7z or bsdtar here")


@pytest.mark.parametrize("seed", SEEDS)
def test_7z_against_7_zip(tmp_path, seed):
    _need("7z")
    rng = random.Random(seed)
    root = tmp_path / "tree"
    paths = _tree(rng, root)
    path = tmp_path / "x.7z"
    chains = [["-m0=" + m] for m in ("Copy", "LZMA", "LZMA2", "BZip2", "Deflate")]
    chains += [["-mf=off", "-m0=" + f, "-m1=LZMA2"] for f in ("BCJ", "ARM", "ARMT", "PPC", "SPARC", "IA64", "Delta:4")]
    chains += [["-mf=off", "-m0=Delta:2", "-m1=BCJ", "-m2=LZMA"], ["-ms=off"], ["-ms=2f"], ["-mhc=off"],
               ["-mhe=on", "-ppw"], ["-ppw", "-ms=off"]]
    for options in chains if len(SEEDS) > 1 else rng.sample(chains, 9):
        path.unlink(missing_ok=True)
        _run("7z", "a", "-bd", "-snl", *options, path, ".", cwd=root)
        _compare(rng, path.read_bytes(), root, paths, options, 100, password="pw" if "-ppw" in options else None)


@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("tool, options", [("gzip", [["-1"], ["-9"], ["-n"]]), ("bzip2", [["-1"], ["-9"]]),
                                           ("xz", [["-0"], ["-6", "--block-size=5000"], ["--check=sha256", "-T2"],
                                                   ["--delta=dist=2", "--lzma2=preset=1"]]),
                                           ("zstd", [["-1"], ["-19", "--check"], ["--long=27"]])])
def test_compressed_files_against_their_tools(tool, options, seed):
    """One stream and several joined, with padding where the format has it; and a tar in them."""
    _need(tool)
    if tool == "zstd":
        try:
            import compression.zstd  # noqa: F401 (Python 3.14)
        except ImportError:
            pytest.importorskip("zstandard")
    rng = random.Random(seed)
    for _ in range(4):
        parts = [_content(rng) for _ in range(rng.randint(1, 4))]
        packed = b"".join(_run(tool, "-q", "-c", *rng.choice(options), data=p)
                          + (bytes(4 * rng.randrange(9)) if tool == "xz" else b"") for p in parts)
        whole = b"".join(parts)
        fs = archive.open_archive(io.BytesIO(packed))
        member, = [m for m in fs.entries() if m.kind == "file"]
        assert member.size == len(whole) and not fs.problems, (member.size, len(whole), fs.problems)
        with fs.open(member) as fh:
            assert fh.read() == whole == _run(tool, "-q", "-d", "-c", data=packed)
            for _ in range(6):
                at, size = rng.randrange(len(whole) + 9), rng.randrange(1, 70_000)
                fh.seek(at)
                assert fh.read(size) == whole[at:at + size], (at, size)


# -- archives cut short ---------------------------------------------------------------------------------------------

def _cuts(rng, size: int, several: int = 5) -> list[int]:
    return sorted({size - 1, size - 5, size - 23, *(rng.randrange(size // 20, size) for _ in range(several))} -
                  {n for n in range(-30, 40)})


@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("tool", ("gzip", "bzip2", "xz", "zstd"))
def test_cut_compressed_files_against_their_tools(tmp_path, tool, seed, monkeypatch):
    """Of a cut file, all that its own tool gives and no byte of anything else; and it is marked."""
    from cdexp.archive import stream

    _need(tool)
    if tool == "zstd":
        try:
            import compression.zstd  # noqa: F401 (Python 3.14)
        except ImportError:
            pytest.importorskip("zstandard")
    rng = random.Random(seed)
    for indexed in (False, True):       # as large files are read, too
        if indexed:
            for name in ("GZIP_INDEX_MIN", "BZIP2_INDEX_MIN", "XZ_INDEX_MIN", "ZSTD_INDEX_MIN"):
                monkeypatch.setattr(stream, name, 1)
        whole = b"".join(_content(rng, 200_000) for _ in range(6))
        packed = _run(tool, "-q", "-c", "-1", data=whole)
        for cut in _cuts(rng, len(packed)):
            data = packed[:cut]
            given = _run(tool, "-q", "-d", "-c", data=data, status=(0, 1, 2))
            fs = archive.open_archive(io.BytesIO(data))
            member, = fs.members()
            with fs.open(member) as fh:
                got = fh.read()
            assert whole.startswith(got) and len(got) >= len(given) and member.size == len(got), (cut, len(got), len(given))
            assert "cut" in member.info and "bad" in [r["status"] for r in check(fs)], cut
            if tool == "bzip2" and shutil.which("bzip2recover"):
                for old in tmp_path.glob("rec*"):
                    old.unlink()
                (tmp_path / "x.bz2").write_bytes(data)
                _run("bzip2recover", "x.bz2", cwd=tmp_path, status=(0, 1))
                blocks = [subprocess.run(["bzip2", "-dc", p], capture_output=True, env=ENV) for p in
                          sorted(tmp_path.glob("rec*"))]
                assert got.startswith(b"".join(b.stdout for b in blocks if not b.returncode)), cut


@pytest.mark.parametrize("seed", SEEDS)
def test_cut_zips_against_bsdtar_and_7z(tmp_path, seed):
    """bsdtar reads a zip from a pipe by its local headers, and 7-Zip a cut one: every member that either lists is
    listed, with its contents, and nothing that is cut or came from the local headers alone goes unsaid."""
    for tool in ("bsdtar", "7z", "zip"):
        _need(tool)
    rng = random.Random(seed)
    root = tmp_path / "tree"
    paths = _tree(rng, root, whole_seconds=True)
    for link in [p for p in paths if (root / p).is_symlink()]:      # writers differ: a link, or the file it leads to
        (root / link).unlink()
        paths.remove(link)
    inner = root / "stored.zip"
    _run("zip", "-q", "-0", inner, *["./" + p for p in paths if (root / p).is_file()][:4], cwd=root)
    paths.append("stored.zip")
    want = {p: (root / p).read_bytes() for p in paths if (root / p).is_file()}
    writers = [("zip", ["zip", "-q", "-r", "-", "."], None), ("zip -0", ["zip", "-q", "-0", "-r", "x.zip", "."], "x.zip"),
               ("7z", ["7z", "a", "-bd", "-tzip", "x.zip", "."], "x.zip"),
               ("bsdtar", ["bsdtar", "-c", "--format", "zip", "-f", "-", "."], None),
               ("bsdtar store", ["bsdtar", "-c", "--format", "zip", "--options", "zip:compression=store", "-f", "-", "."],
                None)]
    for what, command, file in writers:
        whole = _run(*[tmp_path / a if a == file else a for a in command], cwd=root)
        if file:
            whole = (tmp_path / file).read_bytes()
            (tmp_path / file).unlink()
        whole = whole[:whole.rindex(b"PK\x05\x06") + 22]       # bsdtar fills up its last block
        for cut in _cuts(rng, len(whole)):
            data, at = whole[:cut], (what, cut, len(whole))
            fs = archive.open_archive(io.BytesIO(data))
            # by the names as stored: which system wrote them is not known here, so a backslash may be a separator
            members = {m.stored.removeprefix("./"): m for m in fs.members() if m.kind == "file"}
            assert "the end of the archive is missing" in " ".join(fs.problems), at
            assert "bad" in [r["status"] for r in check(fs)], at
            (tmp_path / "cut.zip").write_bytes(data)
            piped = _run("bsdtar", "-tf", "-", data=data, status=(0, 1)).decode()
            seven = _run("7z", "l", "-ba", "-slt", tmp_path / "cut.zip", status=(0, 1, 2)).decode()
            for tool, names in (("bsdtar", piped.splitlines()),
                                ("7z", [n[7:] for n in seven.splitlines() if n.startswith("Path = ")])):
                names = {n.removeprefix("./") for n in names if not n.endswith("/")} & set(want)
                assert names <= set(members), (*at, tool, names - set(members))
            for name, member in members.items():
                if name not in want:                    # of the stored zip, whose end is not known
                    assert "caution" in member.info, (*at, name)
                    continue
                with fs.open(member) as fh:
                    got = fh.read()
                if "cut" not in member.info:
                    assert got == want[name], (*at, name)
                else:                                   # a cut data descriptor's first bytes cannot be told from data
                    short = next((n for n, (a, b) in enumerate(zip(got, want[name])) if a != b), min(len(got), len(want[name])))
                    assert len(got) - short <= 3, (*at, name, len(got), short)
