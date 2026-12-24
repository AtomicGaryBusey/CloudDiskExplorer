"""`cdexp doctor`: what this machine's cdexp has and lacks, and what each missing piece costs.

The first step of the platform plan (the owner's choice, 2026-12-04, from the platform-complexity analysis): one
command in place of reading three README sections. It checks the Python build (its version, its OpenSSL and how fast
it hashes, which differs by build: uv's CPython hashes 3.4 to 3.8 times slower than python.org's on Windows ARM64),
the core libraries, the optional extras, the helper programs cdexp runs (bsdtar, 7-Zip, unrar, PhotoRec, git and the
cloud CLIs), and the cache and configuration folders. Each finding says what it means for an examination.

Nothing here changes the machine: it only looks. A helper program's version is the one it reports; "tested with" is
the version the test runs used (docs/platforms.md), not a minimum: no older version is known to fail.
"""

from __future__ import annotations

import hashlib
import importlib
import importlib.metadata
import platform
import re
import shutil
import ssl
import subprocess
import sys
import time
from pathlib import Path

from . import bulkhash, needs

OK, MISSING, WARNING, NOT_HERE = "ok", "missing", "warning", "not on this platform"

HASH_PROBE = 32 << 20               # bytes hashed to measure the build's SHA-256 speed
SLOW_HASH = 250                     # MB/s: below this, say so (Windows ARM64: uv's 125, python.org's 423)
LOW_FREE = 30 << 30                 # bytes free under the cache: below this, say so (exports and indexes are large)

# extra -> (modules it installs, what is lost without it)
EXTRAS = {
    "aws": (("boto3",), "Amazon EBS snapshots"),
    "aws (CRT)": (("awscrt",), "credentials from `aws login` (profiles, SSO and the environment still work)"),
    "apple": (("pyfshfs", "dissect.apfs"), "HFS+ (libfshfs) and APFS (dissect.apfs) volumes"),
    "apple (LZFSE)": (("lzfse",), "LZFSE at the library's speed: DMGs and APFS files compressed with it are decoded "
                                  "in Python instead, about 200 times slower"),
    "yara": (("yara_x",), "`cdexp yara`"),
    "mail": (("pypff",), "Outlook mail stores in `cdexp mail`"),
    "zstd": (("zstandard",), "Zstandard archives and members on Python before 3.14"),
    "gzip": (("indexed_gzip",), "saved gzip seek points: a reopened large .gz is decompressed again"),
    "postgres": (("psycopg",), "hash sets in PostgreSQL"),
}
# extras with no Windows ARM64 build (pyproject's markers leave them out there)
NO_WINDOWS_ARM64 = {"aws (CRT)", "apple (LZFSE)", "gzip"}

# program -> (what cdexp uses it for, the versions the test runs used)
TESTED = {
    "bsdtar": ("archive members in methods cdexp does not decode (part of macOS and Windows 10+)",
               "3.7.2 (Ubuntu 24.04), 3.7.7, 3.8.9 (Windows 11)"),
    "7-Zip": ("the fallback for those members (NanaZip on Windows)",
              "7-Zip 23.01 (Ubuntu 24.04), 26.05; NanaZip 7.0"),
    "unrar": ("RAR 7 compression, which the two above refuse", "7.00 (Ubuntu 24.04), 7.23, 7.30"),
    "PhotoRec": ("`cdexp carve`", "7.1 (Ubuntu 24.04), 7.2; 7.3-WIP on Windows"),
    "git": ("the exact build (`--version` says whether the checkout has changes)", None),
    "az": ("Azure disks and snapshots", None),
    "aws": ("Amazon EBS snapshots (signing in)", None),
    "gcloud": ("Google Cloud snapshots", None),
}


def _finding(area: str, item: str, status: str, found: str | None, means: str | None = None) -> dict:
    return {"area": area, "item": item, "status": status, "found": found, "means": means}


def _windows_arm64() -> bool:
    return sys.platform == "win32" and platform.machine().upper() in ("ARM64", "AARCH64")


def hash_speed(size: int = HASH_PROBE, make=hashlib.sha256) -> float:
    """SHA-256 throughput of this Python's OpenSSL (or of `make`), in MB/s (decimal), over `size` bytes of zeros."""
    data = bytes(1 << 20)
    started = time.perf_counter()
    digest = make()
    for _ in range(max(1, size >> 20)):
        digest.update(data)
    seconds = max(time.perf_counter() - started, 1e-9)
    return size / seconds / 1e6


def python_findings(speed: float | None = None) -> list[dict]:
    """The interpreter: its version (a tarfile fix from 3.12.12 and 3.13.6), its OpenSSL, and its hashing speed."""
    found = []
    version = sys.version_info[:3]
    text = ".".join(map(str, version))
    patched = version >= (3, 13, 6) or (3, 12, 12) <= version < (3, 13)
    found.append(_finding("python", "version", OK if patched else WARNING, f"{text} ({sys.executable})",
                          None if patched else "3.12.12 or later, or 3.13.6 or later, is better: their tarfile ends a "
                                               "damaged header's listing instead of looping"))
    found.append(_finding("python", "OpenSSL", OK, ssl.OPENSSL_VERSION))
    speed = hash_speed() if speed is None else speed
    slow = speed < SLOW_HASH
    bulk = bulk_hash_finding()
    advice = ("hashing is slow in this Python build: every hash, unlock and export check takes longer"
              + (" (but not the SHA-256 of disks and files, which Windows computes: the next line)"
                 if bulk and bulkhash.choice("sha256").cng else "")
              + ("; on Windows ARM64 use python.org's ARM64 build (uv's CPython hashes 3.4 to 3.8 times slower there)"
                 if _windows_arm64() else ""))
    found.append(_finding("python", "SHA-256 speed", WARNING if slow else OK, f"{speed:.0f} MB/s",
                          advice if slow else None))
    return found + ([bulk] if bulk else [])


def bulk_hash_finding() -> dict | None:
    """Which implementation hashes disks, files and exports (bulkhash), where there is a choice: Windows ARM64."""
    if not bulkhash.offered():
        return None
    choices = {name: bulkhash.choice(name) for name in bulkhash.ALGORITHMS}
    label = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}
    ours = [label[name] for name, c in choices.items() if c.cng]
    rest = [label[name] for name, c in choices.items() if not c.cng]
    said = [f"{', '.join(ours)} by Windows (CNG)"] if ours else []
    set_so = " (CDEXP_HASHLIB is set)" if bulkhash.forced() else ""
    said += [f"{', '.join(rest)} by this Python{set_so}"] if rest else []
    if choices["sha256"].cng:
        said.append(f"SHA-256 {hash_speed(make=bulkhash.sha256):.0f} MB/s")
    failed = {f"{label[name]}: {c.why}" for name, c in choices.items() if c.failed}
    if failed:
        means = "Windows' hashing is not used, and this Python's is: " + "; ".join(sorted(failed))
    else:
        means = None
    return _finding("python", "hashes of disks and files", WARNING if failed else OK, "; ".join(said), means)


# The required libraries with compiled code, and the module that loads it
NATIVE = {"cryptography": "cryptography.hazmat.bindings._rust"}


def _core_requirements() -> dict[str, str | None]:
    """The distributions cdexp needs and the lowest release of each it takes, from its installed metadata
    (requirements with no extra)."""
    try:
        requires = importlib.metadata.requires("CloudDiskExplorer") or []
    except importlib.metadata.PackageNotFoundError:
        return {}
    names = {}
    for line in requires:
        if "extra ==" in line:
            continue
        match = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", line)
        if match:
            lowest = re.search(r">=\s*([0-9.]+)", line.split(";")[0])
            names[match.group(0)] = lowest.group(1) if lowest else None
    for name, lowest in needs.NEEDED.items():   # a checkout that moved on since it was installed: its own word counts
        for known in names:
            if re.sub(r"[-_.]+", "-", known).lower() == name.replace(".", "-"):
                names[known] = max(names[known] or lowest, lowest, key=needs.release)
    return names


def library_findings(importer=importlib.import_module, arm64: bool | None = None,
                     stdlib_zstd: bool | None = None) -> list[dict]:
    """The core libraries (each must be installed) and the extras (each optional, with what is lost without it)."""
    found = []
    core = _core_requirements()
    if not core:
        found.append(_finding("libraries", "cdexp's own metadata", WARNING, None,
                              "cdexp is not installed as a package (pip install -e .): its required libraries "
                              "cannot be listed"))
    for name, lowest in core.items():
        try:
            version = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            found.append(_finding("libraries", name, MISSING, None, "required: reinstall cdexp (pip install -e .)"))
            continue
        if old := needs.too_old(name, lowest) if lowest else None:
            stops = " (md:, vg: and LUKS volumes are refused without it)" if name in needs.NEEDED else ""
            found.append(_finding("libraries", name, MISSING, version, f"required: {old}{stops}"))
            continue
        try:                                    # installed is not enough: on a system too old for its build it is there
            if name in NATIVE:                  # and does not load, and no command that needs it runs
                importer(NATIVE[name])
            found.append(_finding("libraries", name, OK, version))
        except Exception as exc:
            found.append(_finding("libraries", name, MISSING, version, f"required: it is installed and does not load: {exc}"))
    arm64 = _windows_arm64() if arm64 is None else arm64
    stdlib_zstd = sys.version_info >= (3, 14) if stdlib_zstd is None else stdlib_zstd
    for extra, (modules, loses) in EXTRAS.items():
        missing, reasons = [], []
        for module in modules:
            try:
                importer(module)
            except Exception as exc:  # an ImportError, or a native library that will not load (libpq for psycopg)
                missing.append(module)
                reasons.append(str(exc))
        if extra == "zstd" and stdlib_zstd:
            # Python 3.14 decodes with its own compression.zstd, which cdexp prefers: the package is never needed
            # there, installed or not (the Linux ARM64 session's doctor run, 2026-12-04)
            found.append(_finding("extras", extra, OK, "compression.zstd (standard library, Python 3.14 or later)"
                                  + ("" if missing else "; zstandard also installed")))
            continue
        if extra == "postgres" and missing and any("libpq" in r or "pq wrapper" in r for r in reasons):
            # psycopg itself is there, its C library is not (Windows ARM64: no psycopg-binary build): pip cannot help
            found.append(_finding("extras", extra, MISSING, "psycopg (without libpq)",
                                  f"without it: {loses}. psycopg is installed but PostgreSQL's client library (libpq) "
                                  f"was not found: install it and put its folder on the PATH"))
        elif not missing:
            found.append(_finding("extras", extra, OK, ", ".join(modules)))
        elif arm64 and extra in NO_WINDOWS_ARM64:
            found.append(_finding("extras", extra, NOT_HERE, None, f"no Windows ARM64 build exists; without it: {loses}"))
        else:
            name = extra.split(" ")[0]
            found.append(_finding("extras", extra, MISSING, None,
                                  f"without it: {loses} (pip install -e \".[{name}]\")"))
    return found


def _first_line(command: list[str]) -> str | None:
    try:
        done = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
                              stdin=subprocess.DEVNULL, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    for line in (done.stdout + "\n" + done.stderr).splitlines():
        if line.strip():
            return line.strip()[:160]
    return None


def program_findings(which=None, first_line=_first_line) -> list[dict]:
    """The helper programs: where each is, the version it reports, and the versions the test runs used."""
    from .archive import external
    from . import carve
    from .winpath import program as find_program

    which = which or (lambda name: find_program(name, scripts=True))     # listed, but a batch file is never run

    found = []

    def add(item, path, version_line):
        use, tested = TESTED[item]
        if path is None:
            found.append(_finding("programs", item, MISSING, None, f"without it: {use}"))
            return
        said = f"{version_line} ({path})" if version_line else path
        found.append(_finding("programs", item, OK, said, f"tested with {tested}" if tested else None))

    tar = external.bsdtar()
    add("bsdtar", tar, first_line([tar, "--version"]) if tar else None)
    seven = external.seven_zip()
    add("7-Zip", seven, first_line([seven]) if seven else None)
    rar = external.unrar()
    add("unrar", rar, first_line([rar]) if rar else None)
    try:
        photorec = carve.photorec()
    except Exception:
        photorec = None
    version = None
    if photorec is not None:
        try:
            version = carve.version(photorec)
        except Exception as exc:     # found, but it does not run: said so, not "missing" (RTX's winget link)
            found.append(_finding("programs", "PhotoRec", WARNING, photorec,
                                  f"found, but it did not run: {str(exc)[:200]}"))
    if photorec is None or version is not None:
        add("PhotoRec", photorec, f"PhotoRec {version}" if version else None)
    from .winpath import script_entry

    for program, args in (("git", ["--version"]), ("az", None), ("aws", ["--version"]), ("gcloud", None)):
        path = which(program)
        script = bool(path) and path.upper().endswith((".BAT", ".CMD"))
        add(program, path, first_line([path, *args]) if path and args and not script else None)
        if script and program in ("az", "gcloud"):
            entry = script_entry(program, path)          # as the batch file found here would run it
            if entry is not None:            # its own Python entry point, run with no batch file
                found[-1].update(found=f"{path}, run as {' '.join(entry)}")
            else:
                found[-1].update(status=WARNING, means=f"a batch file, and no Python for its CLI was found as the "
                                                       f"batch file looks: cdexp does not run a batch file with arguments (cmd.exe "
                                                       f"would read them as commands), so its {program} commands are "
                                                       f"not available here")
    return found


def folder_findings(cache: Path, config: Path) -> list[dict]:
    """The cache and configuration folders: where they are, the space free under the cache, and on Windows whether
    the volume keeps access lists (FAT and exFAT keep none, so nothing private is saved there)."""
    from . import private

    found = []
    for item, folder in (("cache", cache), ("configuration", config)):
        found.append(_finding("folders", item, OK, str(folder)))
    try:
        # not made before the first index: the space where it will be
        there = next((p for p in (cache, *cache.parents) if p.exists()), cache)
        free = shutil.disk_usage(there).free
        found.append(_finding("folders", "free under the cache", WARNING if free < LOW_FREE else OK,
                              f"{free / (1 << 30):.1f} GiB",
                              "under 30 GiB: indexes, page caches and exports may not fit" if free < LOW_FREE else None))
    except OSError as exc:
        found.append(_finding("folders", "free under the cache", WARNING, None, f"not measured: {exc}"))
    for item, folder in (("cache", cache), ("configuration", config)):
        keeps = private.keeps_access_lists(folder)
        if keeps is False:
            found.append(_finding("folders", f"{item} access lists", WARNING, str(folder),
                                  "on a volume without access lists (FAT, exFAT): secrets are not saved there; "
                                  "keep it on NTFS"))
    return found


def draid_findings() -> list[dict]:
    """Whether OpenZFS's dRAID permutation maps were found (docs/design/zfs-draid.md: cdexp ships none, CDDL), and
    where. The maps up to 31 children are regenerated against their checksums here (a fraction of a second); a pool's
    own map is checked whenever one is opened."""
    from .zfs import draid

    item = "OpenZFS (dRAID maps)"
    try:
        found, path = draid.table()
    except draid.DraidError:
        return [_finding("programs", item, MISSING, None, f"without it: ZFS dRAID pools (or name an OpenZFS libzpool "
                                                          f"or zfs.ko with {draid.ENV})")]
    bad = draid.check_table({c: v for c, v in found.items() if c < 32})
    if bad:
        return [_finding("programs", item, WARNING, path, f"maps for {', '.join(map(str, bad))} children do not "
                                                          f"regenerate to their checksums: no dRAID is read with them")]
    return [_finding("programs", item, OK, f"{len(found)} maps in {path}",
                     "those up to 31 children checked here; a pool's own map is checked when it is opened")]


def run(cache: Path, config: Path) -> list[dict]:
    return (python_findings() + library_findings() + program_findings() + draid_findings()
            + folder_findings(cache, config))


def failed(findings: list[dict]) -> bool:
    """Whether cdexp cannot work as installed: a required library missing, or older than it needs."""
    return any(f["area"] == "libraries" and f["status"] == MISSING for f in findings)


def as_text(findings: list[dict]) -> str:
    lines, area = [], None
    required = [f for f in findings if f["area"] == "libraries" and f["status"] == OK]
    if required and all(f["status"] == OK for f in findings if f["area"] == "libraries"):
        # every required library installed: one line, not twenty (--format json lists them)
        summary = _finding("libraries", f"{len(required)} required libraries", OK, "all installed")
        first = findings.index(required[0])
        findings = [f for f in findings if f["area"] != "libraries"]
        findings.insert(first, summary)
    for f in findings:
        if f["area"] != area:
            area = f["area"]
            lines.append(f"{area}:")
        mark = {OK: "ok", MISSING: "MISSING", WARNING: "WARNING", NOT_HERE: "n/a"}[f["status"]]
        line = f"  {mark:<8} {f['item']}" + (f": {f['found']}" if f["found"] else "")
        lines.append(line)
        if f["means"]:
            lines.append(f"           {f['means']}")
    counts = {s: sum(f["status"] == s for f in findings) for s in (OK, MISSING, WARNING, NOT_HERE)}
    lines.append(f"{counts[OK]} ok, {counts[MISSING]} missing, {counts[WARNING]} warning(s), "
                 f"{counts[NOT_HERE]} not on this platform" + ("; cdexp cannot work as installed" if failed(findings)
                                                               else ""))
    return "\n".join(lines)
