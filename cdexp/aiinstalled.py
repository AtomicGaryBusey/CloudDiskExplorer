"""What Windows' own lists of installed programs say of AI apps (for `cdexp ai-agents`): the Uninstall keys, for all accounts in SOFTWARE
and for one in its NTUSER.DAT, and the packages in its UsrClass.dat. Both ways to install are looked for, as both can be there at once.
Only these hives are opened, and no file of an app.

An entry is an app's by its key, which the app's installer makes, or by the name that Windows shows. Another program can have the
same name, and an account can write any entry into its own hive: each row says what it goes by, with the name and the publisher
that the entry gives. The keys and package names were seen on two Windows 11 machines, or are in the public list of `winget`,
on 2027-01-01. Most command-line agents have no entry at all: that none is listed does not mean that none is installed."""

from __future__ import annotations

import re
from typing import NamedTuple

from . import registry
from .aiagents import account_of
from .unread import Notes


class Listed(NamedTuple):
    name: str                       # as in aiplaces.APPS, or an app whose places cdexp does not know
    vendor: str
    names: tuple = ()               # the name that Windows shows, without its version
    keys: tuple = ()                # the names of its Uninstall keys
    packages: tuple = ()            # package families: NAME_PUBLISHER


OPENAI, MICROSOFT = "2p2nqsd0c76g0", "8wekyb3d8bbwe"
LISTED = (
    Listed("Claude Desktop", "Anthropic", ("Claude",), ("AnthropicClaude",), ("Claude_pzs8sxrjxfjjc", "AnthropicPBC.Claude_fnn82j28hfe8t", "ClaudeNestBeta_pzs8sxrjxfjjc")),
    Listed("ChatGPT", "OpenAI", ("ChatGPT",), (), (f"OpenAI.Codex_{OPENAI}", f"OpenAI.ChatGPT-Desktop_{OPENAI}")),
    Listed("Antigravity", "Google", ("Antigravity", "Google Antigravity", "Antigravity IDE", "Google Antigravity IDE"), (
        "121a0be4-63bd-531e-acf8-fc3924c7e984", "{AA73B3E3-C6C8-45C8-B1DC-4AE56C751432}_is1", "{057BEF68-E891-4AD8-871C-3C9893C9F8A7}_is1")),
    Listed("Cursor", "Anysphere", ("Cursor",), ("{DBDBDBDB-BDBD-BDBD-BDBD-BDBDBDBDBDBD}}_is1",)),
    Listed("Kimi Code", "Moonshot AI", ("Kimi Code",), ("8e1a5331-d39b-57b9-8da5-3dc7219b2990",)),
    Listed("Mistral Vibe", "Mistral AI", ("Mistral Vibe",), ("102a3a1f-fbe2-52e4-bb21-8e6b977cc08e",)),
    Listed("Microsoft Copilot", "Microsoft", ("Microsoft Copilot",), (), (f"Microsoft.Copilot_{MICROSOFT}",)),
    Listed("Qwen", "Alibaba", ("Qwen",), ("{06DE022E-08DE-420E-A899-51B95EAA709B}_is1",)),
    Listed("DeepSeek Harness", "DeepSeek", ("DeepSeek Harness",), ("1bf39983-50d0-5fe0-9ef4-cece76f67c5e",)),
    Listed("LM Studio", "Element Labs", ("LM Studio",), ("c6dbe996-22a9-5998-b542-7abe33da3b83",)),
    Listed("LM Studio Bionic", "Element Labs", ("Bionic", "LM Studio Bionic")),
    Listed("Ollama", "Ollama", ("Ollama",), ("{44E83376-CE68-45EB-8FC1-393500EB558C}_is1",)),
    Listed("ZCode", "Z.AI", ("ZCode",), ("268ce9e6-a30b-5890-ad18-d4b3ebba5377",)),
    Listed("Zed", "Zed Industries", ("Zed",)),
    Listed("Open WebUI", "Open WebUI", ("Open WebUI",)),
    Listed("Windsurf", "Cognition", ("Windsurf", "Devin")),
    Listed("Kiro", "Amazon", ("Kiro", "Kiro CLI"), (
        "{A2CA08B5-C756-463E-B13D-F051F4F11F0B}_is1", "{C178CB1C-7689-4F22-B8CF-0952EC832496}_is1", "{ECDD7648-5B69-4BDC-9D21-C3452CE76CD2}_is1",
        "{CF58DB1E-C697-42DB-9C64-722B37182E61}_is1")),
)
BY_NAME = {name.casefold(): app for app in LISTED for name in app.names}
BY_KEY = {registry.fold(key): app for app in LISTED for key in app.keys}
BY_PACKAGE = {family.rpartition("_")[0].casefold(): app for app in LISTED for family in app.packages}
FAMILIES = {family.casefold() for app in LISTED for family in app.packages}
SHOWN = 200                         # characters of a name, a publisher or a place in a note
LEFT_OUT = re.compile(r"(?: \((?:user|x64|arm64)\)| (?:version )?v?[0-9][^ ]*)$")      # at the end of a name: whom it is for, its version


def plain(name: str) -> str:
    """A name as Windows shows it, without the version and the scope that installers put after it: `Cursor (User)`, `Ollama version 0.23.2`."""
    name = name.strip().casefold()
    for _ in range(3):
        name = LEFT_OUT.sub("", name)
    return name


def _folder(index, place: str | None) -> tuple[bool, str | None]:
    """(whether the folder that an entry names is on this volume, what to say of it)."""
    if not place:
        return False, None
    shown = place.strip('"')[:SHOWN]
    got = re.match(r"[A-Za-z]:\\+(?=.)", shown) if len(place) <= SHOWN else None
    if got is None:
        return False, f"in {shown}"
    path = "/" + "/".join(part for part in shown[got.end():].split("\\") if part)
    there = any(row["kind"] == "dir" and not row["deleted"] for row in index.lookup_all(path, case_insensitive=True))
    return there, f"in {shown}" + ("" if there else ", which is not on this volume")


def _row(index, app: Listed, hive: str, version, written, place, said: list[str]) -> dict:
    there, where = _folder(index, place)
    user = "systemprofile" if hive.lower().endswith("/config/default") else account_of(hive)
    return {"application": app.name, "vendor": app.vendor, "kind": "installed", "user": user, "path": hive, "version": version, "state": "there", "files": None,
            "deleted_files": None, "size": None, "first_written": None, "last_written": written, "note": "; ".join([*said, *([where] if where else [])]), "folder_there": there}


def _program(index, program: dict, hive: str, windows_own: bool = True) -> dict | None:
    """The row of an Uninstall key, where it is an AI app's. `windows_own`: whether a SOFTWARE hive is that of the Windows on the volume."""
    app = BY_KEY.get(registry.fold(program["key"].rpartition("\\")[2]))
    named = BY_NAME.get(plain(program["name"]))
    if app is None and named is None:
        return None
    said = ["installed for all accounts" if program["hive"] is None else "installed for this account alone",
            f"listed as {program['name'][:SHOWN]}, by " + (program["publisher"][:SHOWN] if program["publisher"] else "no publisher")]
    if app is None:
        said.append("known by its name alone, which another program can have")
    elif named is not app:
        said.append("known by its Uninstall key: it has another name here")
    if program["hive"] is not None and program["profile"] is None:
        said.append("its hive is not where Windows keeps an account's: a copy, or an older installation's")
    elif not windows_own:
        said.append("its hive is not where Windows keeps its own: a copy, or an older installation's")
    return _row(index, app or named, hive, program["version"], program["written"], program["install_location"], said)


def _package(index, package: dict) -> dict | None:
    """The row of a package, where it is an AI app's."""
    app = BY_PACKAGE.get(package["name"].casefold())
    if app is None:
        return None
    said = ["a package, registered for this account"]
    if f"{package['name']}_{package['publisher_id']}".casefold() not in FAMILIES:
        said.append(f"its publisher is not the one that cdexp knows for this app: {(package['publisher_id'] or 'none')[:SHOWN]}")
    if package["profile"] is None:
        said.append("its hive is not where Windows keeps an account's: a copy, or an older installation's")
    return _row(index, app, package["hive"], package["version"], package["written"], package["location"], said)


def find(volume, disk, index) -> tuple[list[dict], list[str], Notes]:
    """(a row for each entry of an AI app, the hives that were not read or not whole, the notes)."""
    from . import timezone, winsys

    rows, not_read, notes = [], [], Notes()

    def missing(hive: str, why: str) -> None:
        not_read.append(hive)
        notes.append(f"{hive}: {why}: AI apps in its list of installed programs can be missing")

    machine, more = winsys._each_installation(index, "software")
    if more:
        notes.append("more SOFTWARE hives than are read: programs installed for all accounts of some installations are missing")
    for row, where in machine:
        try:
            hive, _, _ = timezone.load_hive(volume, disk, index, row)
            cut: list = []
            programs, _, _ = winsys._programs(hive, cut=cut)
        except Exception as exc:
            missing(row["path"], winsys._hive_error(row["path"], exc))
            continue
        if cut:
            missing(row["path"], "not all of it was read")
        rows += filter(None, (_program(index, program, row["path"], where == "system") for program in programs))
    for read, one, what in ((winsys._accounts_programs, lambda p: _program(index, p, p["hive"]), "NTUSER.DAT"),
                            (winsys._accounts_packages, lambda p: _package(index, p), "UsrClass.dat")):
        theirs, more = read(volume, disk, index)
        if more:
            notes.append(f"more {what} files than are read: programs installed for some accounts alone are missing")
        for _, held, path in theirs:
            got = held[1]
            if isinstance(got, str):
                missing(path, got)
                continue
            if not (held[2] if len(held) > 2 else got[2]):
                missing(path, "not all of it was read")
            rows += filter(None, map(one, got[0]))
    return rows, not_read, notes


def join(places: list[dict], summary: dict, listed: list[dict], not_read: list[str]) -> list[dict]:
    """The rows of both, each app's together, and the summary of both."""
    order = {name: n for n, name in enumerate(dict.fromkeys(row["application"] for row in [*places, *listed]))}
    rows = sorted([*listed, *places], key=lambda row: order[row["application"]])
    programs = set(summary["with_a_program"]) | {row["application"] for row in listed if row["folder_there"]}
    summary.update(
        applications=sorted(order), with_a_program=sorted(programs), without_a_program=sorted(set(order) - programs),
        users=sorted({row["user"] for row in rows if row["user"]}), installed=sorted({row["application"] for row in listed}), installed_not_read=not_read)
    if listed:
        summary["kinds"] = dict(sorted({**summary["kinds"], "installed": len(listed)}.items()))
    return rows
