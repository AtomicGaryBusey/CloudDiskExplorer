"""Which Google Cloud resources this computer made (`$CDEXP_CONFIG/gcp-made.json`): the only proof a deletion takes.

A label, a name or a firewall rule's description says who made a thing only as long as nobody else writes them, and
anyone who may edit the project can: a disk of someone else's with the reader's label was taken for a leftover and
deleted (the Daybreak review, 2026-12-25). Google gives each resource a number it never uses again and nobody can set.
It is kept here when the resource is made (from Google's record of the operation that made it), with its kind, project, zone and name, and compared with the one there
before anything is deleted. No receipt, a damaged file, or another number: nothing is deleted, and it is said.

A resource is written down before Google is asked for it, with no number (`asked`), so one whose making was cut short
is known to have been asked for. That proves nothing either: it is told, never deleted.
"""

from __future__ import annotations

import time
from pathlib import Path

NOT_HERE = "this computer has no record of making it (another computer or an earlier version did, or somebody else)"
OTHER = "its number is not that of the one this computer made: another now has its name"
NOT_SEEN = "this computer asked for one of this name and did not see it made"


class Damaged(ValueError):
    """gcp-made.json cannot be read, so nothing proves what was made here."""


def path() -> Path:
    from . import cli

    return cli.CONFIG / "gcp-made.json"


def _key(kind: str, name: str, project: str, zone: str | None) -> str:
    return "/".join((kind, project, zone or "", name))


def _id(value) -> str | None:
    """A resource's number as Google gives it (a string of digits; a number is taken too), or None."""
    text = str(value) if isinstance(value, (str, int)) and not isinstance(value, bool) else ""
    return text if text.isascii() and text.isdigit() else None


def _write(kind: str, name: str, project: str, zone: str | None, number: str | None) -> None:
    from . import private

    with private.changing(path()) as made:
        made[_key(kind, name, project, zone)] = {"kind": kind, "project": project, "zone": zone, "name": name,
                                                 "id": number, "at": int(time.time())}


def asked(kind: str, name: str, project: str, zone: str | None = None) -> None:
    """Written before Google is asked to make it; an error here stops it being made."""
    _write(kind, name, project, zone, None)


def made(kind: str, name: str, project: str, zone: str | None, number) -> bool:
    """The receipt, `number` being the one in the operation that made it; False (and none) where that is not one."""
    number = _id(number)
    if number is not None:
        _write(kind, name, project, zone, number)
    return number is not None


def number(kind: str, name: str, project: str, zone: str | None = None) -> str | None:
    """The number kept of the one made here, or None."""
    from . import private

    receipt = private.load(path()).get(_key(kind, name, project, zone))
    return _id(receipt.get("id")) if isinstance(receipt, dict) else None


def forget(kind: str, name: str, project: str, zone: str | None = None) -> None:
    from . import private

    with private.changing(path()) as made:
        made.pop(_key(kind, name, project, zone), None)


def why_not(kind: str, name: str, project: str, zone: str | None, resource: dict) -> str | None:
    """None when `resource` (as Google lists it now) is the one this computer made; else why that is not shown."""
    from . import private

    try:
        receipts = private.load(path())
    except (ValueError, OSError) as exc:
        raise Damaged(f"{path()}, the record of what this computer made, cannot be read ({exc})") from None
    if not isinstance(receipts, dict):
        raise Damaged(f"{path()}, the record of what this computer made, is damaged")
    receipt = receipts.get(_key(kind, name, project, zone))
    if not isinstance(receipt, dict) or any(receipt.get(field) != value for field, value in (
            ("kind", kind), ("project", project), ("zone", zone), ("name", name))):
        return NOT_HERE
    number = _id(receipt.get("id"))
    if number is None:
        return NOT_SEEN
    return None if number == _id(resource.get("id")) else OTHER
