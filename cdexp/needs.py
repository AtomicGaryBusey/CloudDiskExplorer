"""The libraries whose release decides whether evidence is read right.

cdexp changes the internals of these where they read a volume wrong, and those changes were compared with Linux on the
release named here. pip keeps to it (pyproject.toml has the same limits), but an older release can be there all the
same: installed with --no-deps, put back later, or a distribution's own package. What rests on it then refuses.
"""

from __future__ import annotations

import importlib.metadata
import re

NEEDED = {"dissect.volume": "3.18", "dissect.fve": "4.6"}


def release(version: str) -> tuple[int, ...]:
    """The numbers a version starts with: 3.18.1.dev2 is (3, 18, 1), and 3.18.0 the same as 3.18."""
    match = re.match(r"\d+(?:\.\d+)*", version)
    numbers = [int(n) for n in match.group(0).split(".")] if match else []
    while numbers and not numbers[-1]:
        numbers.pop()
    return tuple(numbers)


def too_old(name: str, needed: str | None = None) -> str | None:
    """What to say when the installed `name` is older than cdexp needs; None when it is not, or its version is not
    known (a bundle without the packages' metadata)."""
    needed = needed or NEEDED[name]
    try:
        found = importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None
    if not found or release(found) >= release(needed):
        return None
    return f"{name} {found} is installed, and cdexp needs {needed} or later: pip install -U \"{name}>={needed}\""


def check(name: str, error: type[Exception]) -> None:
    """Raise `error` when the installed `name` is too old for what is about to be read with it."""
    problem = too_old(name)
    if problem:
        raise error(f"not read: {problem}")
