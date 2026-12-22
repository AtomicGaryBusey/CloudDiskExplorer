"""Fixtures of the black-box test set.

cdexp is driven only as a program: `python -m cdexp ...` in a subprocess (or the program CDEXP_TEST_COMMAND names, as
tools/package.py does with a packaged build), with its own configuration
and cache folders (CDEXP_CONFIG, CDEXP_CACHE) in the test's tmp_path. Nothing here imports cdexp.
Test inputs are unpacked from tests/fixtures/ into temporary folders, never changed in place.
"""

from __future__ import annotations

import gzip
import hashlib
import lzma
import os
import shutil
import subprocess
import sys
import tarfile
from dataclasses import dataclass
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
FIXTURES = REPO / "tests" / "fixtures"
COMMAND = [os.environ["CDEXP_TEST_COMMAND"]] if os.environ.get("CDEXP_TEST_COMMAND") else [sys.executable, "-m", "cdexp"]


@dataclass
class Result:
    args: list
    returncode: int
    stdout: bytes
    stderr: bytes

    @property
    def out(self) -> str:
        return self.stdout.decode("utf-8", "replace")

    @property
    def err(self) -> str:
        return self.stderr.decode("utf-8", "replace")

    def __repr__(self) -> str:  # shown by pytest when an assertion fails
        return (f"Result(args={self.args!r}, rc={self.returncode}, "
                f"stdout={self.out[:2000]!r}, stderr={self.err[-3000:]!r})")


class Cdexp:
    """Runs cdexp with an isolated configuration and cache."""

    def __init__(self, home: Path):
        self.home = home
        self.env = dict(os.environ)
        for k in list(self.env):
            if k.startswith(("CDEXP_", "AZVHD_")):
                del self.env[k]
        self.env["CDEXP_CONFIG"] = str(home / "config")
        self.env["CDEXP_CACHE"] = str(home / "cache")
        self.env["PYTHONIOENCODING"] = "utf-8"

    def __call__(self, *args, timeout: float = 120, input: bytes | None = None, cwd=None) -> Result:
        argv = [*COMMAND, *[str(a) for a in args]]
        p = subprocess.run(argv, env=self.env, capture_output=True, timeout=timeout, input=input,
                           cwd=cwd or self.home)
        return Result(argv[len(COMMAND):], p.returncode, p.stdout, p.stderr)

    def stream_sha256(self, *args, timeout: float = 180) -> tuple[str, int, int]:
        """Run cdexp and hash its stdout as it arrives (for multi-GiB reads): (sha256, bytes, rc)."""
        argv = [*COMMAND, *[str(a) for a in args]]
        h = hashlib.sha256()
        n = 0
        with subprocess.Popen(argv, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              cwd=self.home) as p:
            while True:
                b = p.stdout.read(1 << 22)
                if not b:
                    break
                h.update(b)
                n += len(b)
            rc = p.wait(timeout=timeout)
        return h.hexdigest(), n, rc


@pytest.fixture
def cdexp(tmp_path) -> Cdexp:
    home = tmp_path / "cdexp-home"
    home.mkdir()
    return Cdexp(home)


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def unpack(src: Path, dst: Path) -> Path:
    """Decompress a .gz or .xz fixture to dst (streamed)."""
    opener = gzip.open if src.suffix == ".gz" else lzma.open
    with opener(src, "rb") as fi, open(dst, "wb") as fo:
        shutil.copyfileobj(fi, fo, 1 << 22)
    return dst


def untar(src: Path, dst: Path) -> Path:
    dst.mkdir(parents=True, exist_ok=True)
    with tarfile.open(src) as t:
        t.extractall(dst, filter="data")
    return dst


# Session-wide pristine copies. Tests that alter an input copy it first (see `copy_of`).

@pytest.fixture(scope="session")
def pristine(tmp_path_factory):
    return tmp_path_factory.mktemp("pristine")


@pytest.fixture(scope="session")
def multi_fs(pristine) -> Path:
    return unpack(FIXTURES / "multi-fs.img.gz", pristine / "multi-fs.img")


@pytest.fixture(scope="session")
def floppy(pristine) -> Path:
    return unpack(FIXTURES / "floppy-1440.img.gz", pristine / "floppy-1440.img")


@pytest.fixture(scope="session")
def fat_windows(pristine) -> Path:
    return untar(FIXTURES / "fat-deleted-windows.tar.xz", pristine / "fat-windows")


@pytest.fixture(scope="session")
def ntfs_meta(pristine) -> Path:
    return unpack(FIXTURES / "ntfs-meta.img.gz", pristine / "ntfs-meta.img")


@pytest.fixture
def copy_of(tmp_path):
    def _copy(src: Path, name: str | None = None) -> Path:
        dst = tmp_path / "inputs" / (name or src.name)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        return dst
    return _copy
