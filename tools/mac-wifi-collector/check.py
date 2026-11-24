"""Compare cdexp's reading of a Mac's remembered Wi-Fi networks (cdexp/macsys.py) with what Apple's own
`networksetup -listpreferredwirelessnetworks` said, from the folder the Wi-Fi collector filled. Prints counts and
mismatches, never a network's name.

    .venv/bin/python tools/mac-wifi-collector/check.py OUT
"""

from __future__ import annotations

import collections
import sys
from pathlib import Path

from cdexp import macsys as M, plists


def networks_read(files: Path) -> tuple[list[dict], list[str], list[str]]:
    """(networks, files read, notes): macsys's reading of the copies, through its own _wifi."""

    def live(_index, path):
        local = files / path.lstrip("/")
        if not local.is_file():
            return None
        return {"path": path, "name": local.name, "kind": "file", "size": local.stat().st_size, "deleted": 0,
                "local": str(local)}

    def plist(_volume, _disk, row, notes):
        if row is None:
            return None
        try:
            return plists.loads(Path(row["local"]).read_bytes())
        except Exception as exc:
            notes.append(f"{row['path']}: not read: {type(exc).__name__}")
            return None

    M._live, M._plist = live, plist
    notes: list[str] = []
    networks, read = M._wifi(None, None, None, notes)
    return networks, read, notes


def main(out: Path) -> int:
    problems: list[str] = []
    networks, read, notes = networks_read(out / "files")
    current = [n for n in networks if not n.get("from_update_history")]
    by_file = collections.Counter(n["file"] for n in current)
    print(f"files read: {len(read)}; networks: {len(networks)} "
          f"({len(networks) - len(current)} from UpdateHistory)")
    for path, count in sorted(by_file.items()):
        print(f"  {path}: {count}")
    print(f"notes: {len(notes)}")
    passpoint = [n for n in current if not n.get("name") and n.get("passpoint")]
    unnamed = [n for n in current if not n.get("name") and not n.get("passpoint")]
    if passpoint:   # Hotspot 2.0 profiles have no SSID, and networksetup does not list them
        print(f"Passpoint profiles: {len(passpoint)} ({sum(bool(n['passpoint'].get('display_name')) for n in passpoint)}"
              f" with a display name)")
    if unnamed:
        problems.append(f"{len(unnamed)} network(s) cdexp read with no name")
    preferred = out / "truth" / "preferred.txt"
    listed: set = set()
    if not preferred.exists():
        problems.append("no networksetup list (no Wi-Fi device found)")
    else:
        lines = preferred.read_text(encoding="utf-8", errors="replace").splitlines()
        # a heading, then one per line after a tab: only the tab is taken off, since a name may end in spaces
        apple = [line[1:] for line in lines[1:] if line.startswith("\t")]
        listed = set(apple)
        known = [n["name"] for n in current if n["file"] == M.WIFI_KNOWN and n.get("name") is not None]
        ours = set(known) if known else {n["name"] for n in current if n.get("name") is not None}
        print(f"networksetup lists {len(apple)} ({len(set(apple))} distinct); cdexp read {len(ours)} distinct names from "
              f"{'the newer list' if known else 'the older list'}")
        missing, extra = set(apple) - ours, ours - set(apple)
        if missing:
            problems.append(f"{len(missing)} network(s) networksetup lists that cdexp did not read")
        if extra:
            print(f"  {len(extra)} name(s) cdexp read that networksetup does not list (not a mismatch by itself: "
                  f"networksetup may leave some out)")
    fields = ("hidden", "captive", "captive_login", "private_mac", "last_disconnect", "auto_join_disabled", "public",
              "moving", "system_mode", "joined_by_system_week", "two_ghz_seen", "broken_backhaul", "network_id",
              "profile_uuid", "roaming_profile")
    print("fields set: " + ", ".join(f"{f} {sum(n.get(f) is not None for n in current)}" for f in fields))
    lists = ("user_preferred_names", "seamless_ssids", "collocated")
    print("lists set: " + ", ".join(f"{f} {sum(bool(n.get(f)) for n in current)}" for f in lists))
    aps = [a for n in current for a in n["access_points"]]
    print(f"access points: {len(aps)}; " + ", ".join(
        f"{f} {sum(a.get(f) is not None for a in aps)}" for f in ("channel", "dhcp_server", "ipv4_signature")))
    more = collections.Counter(m["key"] + ":" + m["type"] for n in current for m in n.get("more") or [])
    print(f"more (CoreWiFi key: type found): {dict(sorted(more.items()))}")
    not_read = collections.Counter(k for n in current for k in n["keys_not_read"])
    print(f"not read: {dict(sorted(not_read.items()))}")
    airport = out / "files" / M.AIRPORT.lstrip("/")
    if airport.is_file():
        print(f"settings read: {sorted(M._wifi_settings(plists.loads(airport.read_bytes())))}")
    tracer = out / "files" / M.MESSAGE_TRACER.lstrip("/")
    if tracer.is_file():
        counts = M._message_tracer(plists.loads(tracer.read_bytes()))
        print(f"message tracer: {len(counts['counts'])} network(s), keys {counts['keys']}")
        rows = counts["counts"]
        whole = [r for r in rows if not r["partial"]]
        shortened = [r for r in rows if r["partial"]]
        def listed_match(r):   # by bytes: macOS may cut a name inside a character
            head, tail = (bytes.fromhex(x) for x in r["hex"].split("..."))
            return any(n.startswith(head) and n.endswith(tail) and len(n) == r["length"]
                       for n in (x.encode() for x in listed))
        print(f"  whole names: {len(whole)}, {sum(r['name'] in listed for r in whole)} in networksetup's list; "
              f"shortened: {len(shortened)}, {sum(map(listed_match, shortened))} match the start, end and length of "
              f"a listed name; not a known form: {sum(r['length'] is None for r in rows)}")
        for field in ("associations", "internal_associations", "roams", "failed_joins"):
            print(f"  {field}: {sum(r[field] is not None for r in rows)}")
    else:
        print("message tracer: not on this Mac")
    print(f"{len(problems)} problem(s)")
    for p in problems:
        print("  " + p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
