"""The optional readers: packages cdexp reads some evidence with that a plain install leaves out (pyproject's extras).

`missing()` says which are absent without importing any of them, so a client can warn before it runs an analysis
whose evidence one of them reads (GET /api/info's `optional_readers`)."""

from __future__ import annotations

import importlib.util
import sys

# (module imported, package installed, the extra that installs it, what cdexp reads with it, what it does without)
READERS = [
    ("pypff", "libpff-python", "mail", "Outlook .pst and .ost mail stores (mail)",
     "the stores are not read: mail lists no message of them"),
    ("yara_x", "yara-x", "yara", "YARA rules (yara)", "yara refuses to run"),
    ("pyfshfs", "libfshfs-python", "apple", "HFS+ volumes", "an HFS+ volume does not open"),
    ("dissect.apfs", "dissect.apfs", "apple", "APFS volumes", "an APFS volume does not open"),
    ("lzfse", "lzfse", "apple", "LZFSE-compressed DMGs; LZFSE and LZVN files on APFS and HFS+ (faster)",
     "an LZFSE DMG does not open; compressed Apple files are read by a slower Python decoder"),
    ("zstandard", "zstandard", "zstd", "Zstandard archives and members (.zst, .tar.zst) before Python 3.14",
     "a Zstandard archive or member is not read"),
    ("psycopg", "psycopg[binary]", "postgres", "hash sets in PostgreSQL (hashsets import, hashset)",
     "a hash set kept in Postgres is not read"),
    ("indexed_gzip", "indexed_gzip", "gzip", "seek points for large .gz and .tar.gz, saved in the cache",
     "a large .gz is decompressed again each time it is opened (slower, nothing missed)"),
]


def _installed(module: str) -> bool:
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):          # a parent package missing (dissect for dissect.apfs)
        return False


def readers() -> list[dict]:
    """Every optional reader, each with `installed` and, when missing, `without` (what cdexp does without it)."""
    out = []
    for module, package, extra, reads, without in READERS:
        installed = _installed(module)
        if module == "zstandard" and sys.version_info >= (3, 14):
            installed = installed or _installed("compression.zstd")     # the standard library's from 3.14
        out.append({"module": module, "package": package, "extra": extra, "reads": reads, "installed": installed,
                    **({} if installed else {"without": without})})
    return out


def missing() -> list[dict]:
    """The optional readers this Python does not have."""
    return [r for r in readers() if not r["installed"]]
