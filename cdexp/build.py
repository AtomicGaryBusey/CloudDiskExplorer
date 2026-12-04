"""Which build of Cloud Disk Explorer is running, exactly: stamped on what it writes (the export manifest, analysis
output files, the index, the cloud disks' audit log), so an output alone names the code that made it.

A validated method is one build: a laboratory accredited to ISO/IEC 17025 treats a change to data analysis as a
change of method (ANAB AR 3125, 7.2.2.2), so "0.1.0.dev0" is not enough. The version here is PEP 440 with a local
part: `0.1.0.dev0+g9c8f1be0` from a checkout at that commit, `+g9c8f1be0.dirty` when files the repository tracks
had changes on top of it, and the plain version when no commit is known. The parsers are part of the method too,
so the stamp also lists the installed versions of the libraries cdexp reads data with.

A checkout's commit is read from the .git folder (about.commit). Whether the tree has changes asks git itself
(`git status`), once per process; with no git, or no checkout, it is unknown (None), never assumed clean. An
installed package carries `_build.json`, which the wheel's build hook (hatch_build.py) writes from the checkout it
was built from.
"""

import json
import os
import subprocess
from functools import cache
from importlib import metadata
from pathlib import Path

from . import __version__
from .about import COMMIT, NAME

DISTRIBUTION = "CloudDiskExplorer"
ROOT = Path(__file__).resolve().parent.parent
BUILD_FILE = Path(__file__).resolve().parent / "_build.json"


@cache
def _built() -> dict:
    """What the wheel's build hook recorded ({"commit", "dirty"}), or {} (a checkout, or an older wheel)."""
    try:
        found = json.loads(BUILD_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return found if isinstance(found, dict) else {}


def commit() -> str | None:
    """The 40-hex commit this code was built or runs from, or None."""
    return COMMIT or _built().get("commit")


@cache
def dirty() -> bool | None:
    """True when files git tracks differ from the commit, False when they do not, None when unknown."""
    if COMMIT is None:
        value = _built().get("dirty")
        return value if isinstance(value, bool) else None
    return checkout_dirty(ROOT)


# How long `git status` may take before the tree is called unknown. A cdexp stopped while it ran left git running up to
# this long after it (seen once on Windows 11 ARM64 by the MCP server's lifecycle test, 2026-12-03: 11 s): 20 s was
# the limit before.
GIT_SECONDS = 5


def checkout_dirty(root: Path) -> bool | None:
    """Whether the checkout at `root` has changes to tracked files (untracked files are not counted: a scratch
    file beside the code does not change what runs). None without git, or when git fails."""
    from .winpath import program

    git = program("git")
    if git is None:
        return None
    try:
        done = subprocess.run([git, "-C", str(root), "-c", "core.fsmonitor=false", "status", "--porcelain",
                               "--untracked-files=no"], capture_output=True, text=True, timeout=GIT_SECONDS,
                              encoding="utf-8", errors="replace",
                              stdin=subprocess.DEVNULL,   # never a parent's pipe (on Windows that can hang git)
                              env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"})
    except (OSError, subprocess.SubprocessError):
        return None
    return bool(done.stdout.strip()) if done.returncode == 0 else None


def version() -> str:
    """The exact version: `0.1.0.dev0+g<8 hex>`, `.dirty` added when the tree had changes, `.unknown-tree` when
    that could not be checked; the plain version when no commit is known."""
    found = commit()
    if not found:
        return __version__
    state = dirty()
    return f"{__version__}+g{found[:8]}" + {True: ".dirty", False: "", None: ".unknown-tree"}[state]


@cache
def libraries() -> dict[str, str]:
    """{distribution: version} of what cdexp reads data with: its declared dependencies that are installed (the
    optional readers among them, not the dev extra's test tools) and every dissect package (they depend on each
    other)."""
    names = set()
    try:
        for requirement in metadata.requires(DISTRIBUTION) or []:
            if "extra == 'dev'" in requirement.replace('"', "'"):
                continue        # the test tools (pytest, playwright, cross-checking parsers): not run on evidence
            name = requirement.split(";")[0].strip()
            for stop in "<>=!~[ (":
                name = name.split(stop)[0]
            if name:
                names.add(name)
    except metadata.PackageNotFoundError:
        pass
    wanted = {name.lower().replace("_", "-") for name in names}
    found = {}
    for dist in metadata.distributions():
        name = dist.metadata.get("Name") or ""
        if name.lower().startswith("dissect") or name.lower().replace("_", "-") in wanted:
            found[name] = dist.version
    return dict(sorted(found.items(), key=lambda item: item[0].lower()))


def stamp() -> dict:
    """The build as one JSON-ready record."""
    return {"tool": NAME, "version": version(), "commit": commit(), "dirty": dirty(), "libraries": libraries()}
