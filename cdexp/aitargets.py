"""The two sets of `collect` for AI agents and AI apps, made from the tables of `ai-agents` (aiplaces.py) and `ai-settings` (aisettings.py, airules.py), so
that a place is written once.

As in those, a place is looked for wherever it is: in the folder of an account on any system, in an older installation, in a copied profile, and
in a project, whose `.claude` or `.cursor` steers an agent there. `ai-agents` has no file whose place is that of sign-ins and keys: these are
a set of their own, `ai-agents-keys`, and what is there and was not taken is named. Programs, models and caches are in neither."""

from __future__ import annotations

import re

from .airules import FOLDERS, KINDS
from .airules import patterns as rules
from .aiplaces import APPS
from .aisettings import SOURCES

TAKEN = {"sessions", "prompts", "copies", "settings", "steering", "schedule", "policy", "logs"}
WHOLE = {"sessions", "session", "projects", "session-state"}        # folders of sessions: also taken with what the table does not count (subagents, attachments)
SECRETS = (".env*", "credentials*", "secrets*", "token*.json", "*.pem", "*.key", "*.p12", "*.pfx", "id_rsa*", "id_ed25519*")      # a skill's own, for what its programs sign in to
STORES = ("Local Storage", "IndexedDB", "Session Storage")          # of an app that is Chromium inside: its conversations can be in them, and `History` has the pages it showed
DATABASE = re.compile(r"\.(?:db|sqlite|vscdb)$")
DESKTOP = ("~/AppData/", "~/Library/Application Support/", "~/.config/")


def _anywhere(path: str) -> str:
    """The pattern of `collect` for a place of the table."""
    path = path.replace("EDITORS/", "globalStorage/", 1).removeprefix("~/").removeprefix("ANYWHERE/").lstrip("/")
    if path.endswith("/"):
        path += "**"
    elif DATABASE.search(path):
        path += "*"                     # with its -wal, -shm and -journal: what was written last can be there alone
    return f"/**/{path}"


def patterns() -> tuple[list[str], list[str]]:
    """(the patterns of `ai-agents`, those of `ai-agents-keys`), each once and in the order of the tables."""
    taken, keys = [], []
    for app in APPS:
        for place in app.places:
            if place.kind == "keys":
                keys.append(_anywhere(place.path))
            elif place.kind in TAKEN:
                taken.append(_anywhere(place.path))
                fixed = place.path.partition("*")[0].rpartition("/")[0]
                if place.kind == "sessions" and "*" in place.path and fixed.rpartition("/")[2] in WHOLE:
                    taken.append(_anywhere(fixed + "/"))
            elif place.kind == "data" and place.path.startswith(DESKTOP):
                taken += [f"{_anywhere(place.path)}/{store}/**" for store in STORES] + [f"{_anywhere(place.path)}/History*"]
    keys += [f"/**/{folder}/**/{name}/**/{secret}" for folder in FOLDERS for name, kind in KINDS.items() if kind == "skill" for secret in SECRETS]
    for source in SOURCES:
        inside = source.inside or ""        # a part of the path, which can begin or end within a name
        taken.append("/**/" + (f"{'' if inside[0] == '/' else '*'}{inside.strip('/')}{'' if inside[-1] == '/' else '*'}/**/" if inside else "") + source.tail)
    return list(dict.fromkeys(taken + rules())), list(dict.fromkeys(keys))
