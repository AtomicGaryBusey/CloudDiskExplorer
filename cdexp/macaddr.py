"""What a MAC address says by itself, and which vendor its prefix was assigned to.

By itself (no list needed), from its first octet: whether it is a group (multicast) address, and whether it is
universally administered (a prefix the IEEE assigned to a vendor) or locally administered (set by software: Windows,
macOS, iOS and Android give a random one per network for privacy, and virtual machines and containers make their
own). A locally administered address names no vendor, whatever a list says of its first three octets.

The vendor: from an OUI list cdexp does not ship (the IEEE's registry is the IEEE's), read from the file named by
CDEXP_OUI or the first of the copies other tools install (Linux's hwdata and ieee-data, Wireshark's manuf, nmap's
nmap-mac-prefixes). The IEEE's own oui.txt and oui.csv, Wireshark's manuf (with its /28 and /36 blocks) and nmap's
list are read. With none found, vendor is None and the result says why."""

from __future__ import annotations

import os
import re
from functools import cache
from pathlib import Path

# where other tools install a copy; the first that exists is used (CDEXP_OUI names one)
KNOWN_LISTS = (
    "/usr/share/hwdata/oui.txt",
    "/usr/share/ieee-data/oui.txt",
    "/usr/share/ieee-data/oui.csv",
    "/usr/share/misc/oui.txt",
    "/usr/share/wireshark/manuf",
    "/usr/local/share/wireshark/manuf",
    "/opt/homebrew/share/wireshark/manuf",
    "/Applications/Wireshark.app/Contents/Resources/share/wireshark/manuf",
    "C:/Program Files/Wireshark/manuf",
    "/usr/share/nmap/nmap-mac-prefixes",
    "/opt/homebrew/share/nmap/nmap-mac-prefixes",
    "C:/Program Files (x86)/Nmap/nmap-mac-prefixes",
)
# the findings' keys that hold a MAC address; router_mac, a macOS DHCP lease's router (macsys), was left out, so its
# vendor was never said (the engineering review's D-433)
KEYS = ("mac", "gateway_mac", "bssid", "router_mac")
MAX_LIST = 64 << 20          # bytes read of a list (the IEEE's oui.txt is about 6 MB)
_HEX = re.compile(r"[0-9a-fA-F]")
_TXT = re.compile(r"^\s*([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})\s+\(hex\)\s+(.+?)\s*$")
_MANUF = re.compile(r"^([0-9A-Fa-f]{2}(?:[:\-.][0-9A-Fa-f]{2}){2,5})(?:/(\d{1,2}))?\s+(\S+)(?:\s+(.+?))?\s*$")
_NMAP = re.compile(r"^([0-9A-Fa-f]{6,9})\s+(.+?)\s*$")


def normal(mac) -> str | None:
    """Twelve hex digits, lower case, from a MAC written with colons, hyphens, dots or nothing; None if it is not one."""
    if not isinstance(mac, str):
        return None
    digits = "".join(ch for ch in mac if ch not in ":-. ")
    if len(digits) != 12 or not all(_HEX.fullmatch(ch) for ch in digits):
        return None
    return digits.lower()


def _parse(text: str) -> dict[tuple[int, str], str]:
    """{(prefix bits, prefix hex): vendor} from any of the four formats, line by line."""
    found: dict[tuple[int, str], str] = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        if "(base 16)" in line:
            continue                    # oui.txt's second line of each entry: the same prefix, unhyphenated
        m = _TXT.match(line)
        if m:
            found[(24, "".join(m.group(1, 2, 3)).lower())] = m.group(4)
            continue
        if line.count(",") >= 2 and line.split(",", 1)[0].strip() in ("MA-L", "MA-M", "MA-S"):
            registry, prefix, rest = line.split(",", 2)
            name = rest.split('",', 1)[0].lstrip('"') if rest.startswith('"') else rest.split(",", 1)[0]
            prefix = prefix.strip().lower()
            if all(_HEX.fullmatch(ch) for ch in prefix) and len(prefix) in (6, 7, 9):
                found[(len(prefix) * 4, prefix)] = name.strip()
            continue
        m = _MANUF.match(line)
        if m:
            digits = re.sub(r"[:\-.]", "", m.group(1)).lower()
            bits = int(m.group(2)) if m.group(2) else len(digits) * 4
            if bits % 4 == 0 and 0 < bits <= len(digits) * 4:
                found[(bits, digits[: bits // 4])] = m.group(4) or m.group(3)
            continue
        m = _NMAP.match(line)
        if m:
            found[(len(m.group(1)) * 4, m.group(1).lower())] = m.group(2)
    return found


def _list_path() -> Path | None:
    named = os.environ.get("CDEXP_OUI")
    if named:
        return Path(named)
    for candidate in KNOWN_LISTS:
        if os.path.isfile(candidate):
            return Path(candidate)
    return None


@cache
def _load(path: str) -> dict[tuple[int, str], str]:
    with open(path, "rb") as fh:
        return _parse(fh.read(MAX_LIST).decode("utf-8", "replace"))


def describe(mac) -> dict | None:
    """{"address", "group", "administered", "vendor", "vendor_from"} for a MAC address, None if `mac` is not one. vendor
    is None for a locally administered or group address (no vendor is named by those), and when no list was found
    or the prefix is not in it; vendor_from says which."""
    digits = normal(mac)
    if digits is None:
        return None
    first = int(digits[:2], 16)
    # "address", not "mac": annotate() describes each dict with a "mac", and this one is put in such a dict
    out = {"address": ":".join(digits[i:i + 2] for i in range(0, 12, 2)), "group": bool(first & 1),
           "administered": "local" if first & 2 else "universal", "vendor": None, "vendor_from": None}
    if digits == "ffffffffffff":
        out["vendor_from"] = "the broadcast address"
        return out
    if first & 1:
        out["vendor_from"] = "a group (multicast) address: no vendor"
        return out
    if first & 2:
        out["vendor_from"] = ("locally administered: set by software (a random per-network address, a virtual "
                              "machine's or a container's), so no vendor")
        return out
    path = _list_path()
    if path is None:
        out["vendor_from"] = "no OUI list found (name one with CDEXP_OUI)"
        return out
    try:
        known = _load(str(path))
    except OSError as exc:
        out["vendor_from"] = f"the OUI list {path} could not be read ({exc.strerror or exc})"
        return out
    for bits in (36, 28, 24):              # the longest block that holds it: MA-S, MA-M, then MA-L
        name = known.get((bits, digits[: bits // 4]))
        if name:
            out["vendor"], out["vendor_from"] = name, f"{path.name} (prefix /{bits})"
            return out
    out["vendor_from"] = f"not in {path.name}"
    return out


def annotate(value):
    """Every dict under `value` with a string key of KEYS ("mac", "gateway_mac", "bssid": an access point's,
    "router_mac") gets its "_info": describe() of it. Returns `value`. Walked with a
    stack and each container once: a finding can hold the same object twice, or one that holds itself."""
    stack, seen = [value], set()
    while stack:
        item = stack.pop()
        if not isinstance(item, (dict, list)) or id(item) in seen:
            continue
        seen.add(id(item))
        if isinstance(item, dict):
            for key in KEYS:
                if isinstance(item.get(key), str) and f"{key}_info" not in item:
                    info = describe(item[key])
                    if info is not None:
                        item[f"{key}_info"] = info
            stack.extend(item.values())
        else:
            stack.extend(item)
    return value
