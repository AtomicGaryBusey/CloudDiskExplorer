"""What a Windows installation's registry says about the system, its accounts and its network, decoded from the hives.

Each finding names the hive it came from and the keys behind it, so it can be checked with `cdexp reg`.

- Accounts (the SAM hive, `SAM\\Domains\\Account`): each local user's name, RID and SID, the times in its F value
  (last logon, password last set, account expiry, last failed logon), its logon and failed-logon counts and account
  flags, the strings in its V value (full name, comments, home folder, profile path, logon script), Windows 8 and
  later's Microsoft account name and password hint, and the local groups (aliases) it belongs to. Password hashes
  are never read: they are credential material, not evidence this needs.
- Network (SYSTEM, and SOFTWARE when present): the computer's name, each adapter's TCP/IP settings (DHCP lease or
  static addresses, gateways, DNS servers, the lease times) with its connection name and description, the earlier
  networks Windows 10 and later kept per adapter, the network profiles Windows Vista and later remembered (names,
  first and last connected, the gateway's MAC address), and Windows XP's preferred wireless networks (SSID, the
  access point's MAC and the mode; never the key).
- System (SOFTWARE, and SYSTEM when present): the product name, version, build, service pack, edition, registered
  owner and organization, install date and system root (`Microsoft\\Windows NT\\CurrentVersion`), the last shutdown
  time (`ControlSetNNN\\Control\\Windows` ShutdownTime), and the installed programs (the Uninstall keys, 64- and
  32-bit).

The SAM layouts (F, V and C values) are the ones regipy's samparse plugin (MIT) reads, which the tests compare against;
the decoder was checked on real XP, 7 and 10 hives (docs/research-log.md).
"""

from __future__ import annotations

import ipaddress
import re
import struct

from . import registry, timezone

FILETIME_EPOCH = 116_444_736_000_000_000     # 1601 to 1970 in 100 ns
NEVER = (0, 0x7FFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF)
V_HEADER = 0xCC
# V value: (offset, length, unknown) entries in its header; data offsets count from V_HEADER.
V_STRINGS = {1: "name", 2: "full_name", 3: "comment", 4: "user_comment", 6: "home_directory",
             7: "home_drive", 8: "logon_script", 9: "profile_path", 10: "workstations"}
ACCOUNT_FLAGS = {0x0001: "disabled", 0x0002: "home folder required", 0x0004: "password not required",
                 0x0008: "temporary duplicate account", 0x0010: "normal account", 0x0020: "MNS logon account",
                 0x0040: "interdomain trust", 0x0080: "workstation trust", 0x0100: "server trust",
                 0x0200: "password does not expire", 0x0400: "locked out", 0x0800: "encrypted text password allowed",
                 0x1000: "smart card required", 0x2000: "trusted for delegation", 0x4000: "not delegated",
                 0x8000: "DES keys only", 0x10000: "preauthentication not required", 0x20000: "password expired"}
MAX_ACCOUNTS = 10_000
MAX_MEMBERS = 10_000
NETWORK_CLASS = "{4D36E972-E325-11CE-BFC1-08002BE10318}"
NAME_TYPES = {6: "wired", 23: "VPN", 71: "wireless", 243: "mobile broadband"}
CATEGORIES = {0: "public", 1: "private", 2: "domain"}
WZC = "Microsoft\\WZCSVC\\Parameters\\Interfaces"
# WZC_WLAN_CONFIG (Windows XP's wireless settings): MAC at 8, SSID length at 16 and SSID at 20 (32 bytes),
# InfrastructureMode at 96. Key material (from 108) and the protected blob after it are never read.
WZC_MODES = {0: "ad hoc", 1: "infrastructure", 2: "automatic"}
CURRENT_VERSION = "Microsoft\\Windows NT\\CurrentVersion"
# The installed programs' keys: 64-bit (or the only ones, on 32-bit Windows), then 32-bit programs on 64-bit Windows.
UNINSTALL = ("Microsoft\\Windows\\CurrentVersion\\Uninstall",
             "WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall")
USER_UNINSTALL = tuple(f"Software\\{base}" for base in UNINSTALL)     # in an account's NTUSER.DAT: installed for it alone
STORE_PACKAGES = "Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages"      # in UsrClass.dat
MAX_ACCOUNT_PACKAGES = 1_000    # of one UsrClass.dat (a Windows 11 laptop had 161)
MAX_PACKAGE_BYTES = 4 << 20     # what the packages of one UsrClass.dat hold in memory: keys can share one large value
MAX_ALL_PACKAGE_BYTES = 128 << 20       # of all of them, in equal parts: no account's can push another's out
PACKAGE_COST = 1024             # of one package's row, beside its texts
MAX_PROGRAMS = 10_000
MAX_ACCOUNT_PROGRAMS = 500      # of one NTUSER.DAT, each its own: no account's entries can push another's out of the list


class WinsysError(Exception):
    pass


def filetime(value: int) -> int | None:
    """A FILETIME as nanoseconds since 1970 (UTC); None for 0 and "never"."""
    if value in NEVER or value < FILETIME_EPOCH // 2:
        return None
    return (value - FILETIME_EPOCH) * 100


def _open(hive, path: str, notes: list | None = None):
    try:
        return registry.open_path(hive, path, notes)
    except Exception:
        return None


def _values(key) -> registry.Values:
    """{name: data} of a key's values, looked up ignoring case as Windows does (XP writes Hostname, Windows 10
    HostName); a value that cannot be read is left out. registry.values: of names that differ only in case, the
    first, with a note on the hive."""
    return registry.values(key)


def _utf16(data: bytes) -> str:
    return data.decode("utf-16-le", "replace").rstrip("\0")


def sid_text(data: bytes) -> tuple[str, int] | None:
    """(S-1-..., its length in bytes) for a binary SID at the start of `data`, or None."""
    if len(data) < 8 or data[0] != 1 or data[1] > 15:
        return None
    count = data[1]
    length = 8 + 4 * count
    if len(data) < length:
        return None
    authority = int.from_bytes(data[2:8], "big")
    subs = struct.unpack_from(f"<{count}I", data, 8)
    return "S-1-" + "-".join(str(n) for n in (authority, *subs)), length


def parse_f(data: bytes) -> dict:
    """A user's F value (fixed-length account data)."""
    if len(data) < 0x44:
        raise WinsysError(f"an F value of {len(data)} bytes; at least 68 expected")
    last_logon, _logoff, password_set, expires, failed = struct.unpack_from("<5Q", data, 0x08)
    rid, = struct.unpack_from("<I", data, 0x30)
    flags, = struct.unpack_from("<H", data, 0x38)
    failed_count, logons = struct.unpack_from("<HH", data, 0x40)
    return {"f_rid": rid, "last_logon": filetime(last_logon), "password_last_set": filetime(password_set),
            "account_expires": filetime(expires), "last_failed_logon": filetime(failed), "flags": flags,
            "flag_names": [text for bit, text in ACCOUNT_FLAGS.items() if flags & bit],
            "logon_count": logons, "failed_logon_count": failed_count}


def parse_v(data: bytes) -> dict:
    """A user's V value: the strings in it (the password hashes in entries 13 and 14 are not read)."""
    if len(data) < V_HEADER:
        raise WinsysError(f"a V value of {len(data)} bytes; at least {V_HEADER} expected")
    found = {}
    for entry, field in V_STRINGS.items():
        offset, length = struct.unpack_from("<II", data, entry * 12)
        start = V_HEADER + offset
        if length and start + length <= len(data):
            found[field] = _utf16(data[start:start + length])
    return found


def parse_c(data: bytes) -> dict:
    """A local group's (alias's) C value: its name, comment and member SIDs."""
    if len(data) < 0x34:
        raise WinsysError(f"a C value of {len(data)} bytes; at least 52 expected")
    rid, = struct.unpack_from("<I", data, 0)
    name_offset, name_length = struct.unpack_from("<II", data, 0x10)
    comment_offset, comment_length = struct.unpack_from("<II", data, 0x1C)
    members_offset, = struct.unpack_from("<I", data, 0x28)
    count, = struct.unpack_from("<I", data, 0x30)
    body = data[0x34:]
    members, at = [], members_offset
    for _ in range(min(count, MAX_MEMBERS)):
        sid = sid_text(body[at:])
        if sid is None:
            break
        members.append(sid[0])
        at += sid[1]
    return {"rid": rid, "name": _utf16(body[name_offset:name_offset + name_length]),
            "comment": _utf16(body[comment_offset:comment_offset + comment_length]), "members": members,
            "member_count": count}


def machine_sid(hive) -> str | None:
    """The computer's SID (S-1-5-21-a-b-c), from the end of SAM\\Domains\\Account's V value."""
    key = _open(hive, "SAM\\Domains\\Account")
    data = _values(key).get("V") if key is not None else None
    if not isinstance(data, (bytes, bytearray)) or len(data) < 24:
        return None
    found = sid_text(bytes(data[-24:]))
    return found[0] if found and found[0].startswith("S-1-5-21-") else None


def accounts(hive) -> dict:
    """The local accounts and groups in a SAM hive."""
    notes: list = []
    users_key = _open(hive, "SAM\\Domains\\Account\\Users", notes)
    if users_key is None:
        raise WinsysError("no SAM\\Domains\\Account\\Users key: not a SAM hive, or damaged")
    domain = machine_sid(hive)
    names = {}
    names_key = _open(hive, "SAM\\Domains\\Account\\Users\\Names", notes)
    for sub in names_key.subkeys() if names_key is not None else ():
        for value in sub.values():
            if value.name == "":        # the default value's TYPE is the account's RID
                names.setdefault(value.type, {"name": sub.name, "written": registry.key_written_ns(sub)})
                break
    groups = []
    for path in ("SAM\\Domains\\Builtin\\Aliases", "SAM\\Domains\\Account\\Aliases"):
        key = _open(hive, path, notes)
        for sub in key.subkeys() if key is not None else ():
            data = _values(sub).get("C")
            if isinstance(data, (bytes, bytearray)):
                try:
                    groups.append({**parse_c(bytes(data)), "key": f"{path}\\{sub.name}"})
                except (WinsysError, struct.error):
                    continue
    users = []
    for i, sub in enumerate(users_key.subkeys()):
        if i >= MAX_ACCOUNTS:
            notes.append(f"more than {MAX_ACCOUNTS} accounts; the rest were not read")
            break
        if sub.name == "Names":
            continue
        try:
            rid = int(sub.name, 16)
        except ValueError:
            continue
        values = _values(sub)
        user = {"rid": rid, "sid": f"{domain}-{rid}" if domain else None,
                "key": f"SAM\\Domains\\Account\\Users\\{sub.name}", "written": registry.key_written_ns(sub),
                "notes": []}
        for name, parse in (("F", parse_f), ("V", parse_v)):
            data = values.get(name)
            if not isinstance(data, (bytes, bytearray)):
                user["notes"].append(f"no {name} value")
                continue
            try:
                user.update(parse(bytes(data)))
            except (WinsysError, struct.error) as exc:
                user["notes"].append(f"{name} value: {exc}")
        if user.get("f_rid") not in (None, rid):
            user["notes"].append(f"the F value names RID {user['f_rid']}, not the key's {rid}")
        user.pop("f_rid", None)
        listed = names.get(rid)
        user["names_key"] = listed["name"] if listed else None
        user["names_key_written"] = listed["written"] if listed else None
        if listed and user.get("name") is not None and listed["name"] != user["name"]:
            user["notes"].append(f"the Names key calls it {listed['name']!r}, the V value {user['name']!r}")
        for field, value_name in (("microsoft_account", "InternetUserName"), ("given_name", "GivenName"),
                                  ("surname", "Surname"), ("password_hint", "UserPasswordHint")):
            data = values.get(value_name)
            if isinstance(data, (bytes, bytearray)) and data:
                user[field] = _utf16(bytes(data))
        user["groups"] = [g["name"] for g in groups if user["sid"] and user["sid"] in g["members"]]
        if user.get("microsoft_account") and not user.get("logon_count") and not user.get("last_logon"):
            user["notes"].append("a Microsoft account with no logon time or count in its F value; Windows may not "
                                 "record Microsoft-account sign-ins there, so check the Security event log")
        users.append(user)
    for rid in sorted(set(names) - {u["rid"] for u in users}):
        notes.append(f"the Names key lists {names[rid]['name']!r} (RID {rid}) with no account key")
    return {"machine_sid": domain, "users": users, "groups": groups, "notes": notes}


def _strings(value) -> list[str]:
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple)):
        return [v for v in value if isinstance(v, str) and v]
    return []


def _address_list(value) -> list[str]:
    """REG_SZ addresses separated by spaces or commas, or a REG_MULTI_SZ; 0.0.0.0 and empty entries left out."""
    found = []
    for text in _strings(value):
        for part in text.replace(",", " ").split():
            if part != "0.0.0.0":
                found.append(part)
    return found


def _lease_time(value) -> int | None:
    return value * 1_000_000_000 if isinstance(value, int) and value > 0 else None


def _tcpip(values: dict) -> dict:
    """An interface key's TCP/IP settings."""
    dhcp = bool(values.get("EnableDHCP"))
    found = {"dhcp": dhcp,
             "addresses": _address_list(values.get("DhcpIPAddress")) if dhcp else _address_list(values.get("IPAddress")),
             "subnet_masks": _address_list(values.get("DhcpSubnetMask" if dhcp else "SubnetMask")),
             "gateways": _address_list(values.get("DhcpDefaultGateway" if dhcp else "DefaultGateway")),
             "dns_servers": _address_list(values.get("NameServer")) or _address_list(values.get("DhcpNameServer")),
             "domain": values.get("Domain") or values.get("DhcpDomain") or None,
             "dhcp_server": next(iter(_address_list(values.get("DhcpServer"))), None) if dhcp else None,
             "lease_obtained": _lease_time(values.get("LeaseObtainedTime")) if dhcp else None,
             "lease_expires": _lease_time(values.get("LeaseTerminatesTime")) if dhcp else None}
    if not dhcp and _address_list(values.get("DhcpIPAddress")):
        found["earlier_dhcp_address"] = _address_list(values.get("DhcpIPAddress"))
    found["notes"] = []
    if dhcp and not found["addresses"] and found["dhcp_server"] == "255.255.255.255":
        found["notes"].append("no DHCP lease recorded: no DhcpIPAddress, and DhcpServer is the broadcast address "
                              "255.255.255.255")
    return found


def _usable(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return not (ip.is_unspecified or ip.is_loopback or ip.is_link_local)


def _systemtime(data) -> str | None:
    """A 16-byte SYSTEMTIME as "YYYY-MM-DD HH:MM:SS" (the NetworkList dates are local time)."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 16:
        return None
    year, month, _dow, day, hour, minute, second, _ms = struct.unpack_from("<8H", data)
    if not (1601 <= year <= 30827 and 1 <= month <= 12 and 1 <= day <= 31 and hour < 24 and minute < 60
            and second < 60):
        return None
    return f"{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}"


def _mac(data) -> str | None:
    if isinstance(data, (bytes, bytearray)) and len(data) == 6:
        return ":".join(f"{b:02x}" for b in data)
    return None


def network(system, software=None) -> dict:
    """The computer's name, its network adapters and the networks it remembered, from SYSTEM (and SOFTWARE)."""
    try:
        current = int(_values(registry.open_path(system, "Select"))["Current"])
    except Exception:
        raise WinsysError("no Select\\Current value: not a SYSTEM hive, or damaged") from None
    control_set = f"ControlSet{current:03}"
    found = {"control_set": current, "notes": []}
    key = _open(system, f"{control_set}\\Control\\ComputerName\\ComputerName", found["notes"])
    found["computer_name"] = _values(key).get("ComputerName") if key is not None else None
    params = _open(system, f"{control_set}\\Services\\Tcpip\\Parameters", found["notes"])
    params_values = _values(params) if params is not None else {}
    found["host_name"] = params_values.get("Hostname") or None
    found["domain"] = params_values.get("Domain") or params_values.get("DhcpDomain") or None
    cards = {}
    cards_key = _open(software, "Microsoft\\Windows NT\\CurrentVersion\\NetworkCards", found["notes"]) if software else None
    for sub in cards_key.subkeys() if cards_key is not None else ():
        values = _values(sub)
        if isinstance(values.get("ServiceName"), str):
            cards[values["ServiceName"].upper()] = values.get("Description")
    adapters = []
    interfaces = _open(system, f"{control_set}\\Services\\Tcpip\\Parameters\\Interfaces", found["notes"])
    for sub in interfaces.subkeys() if interfaces is not None else ():
        guid = sub.name
        adapter = {"guid": guid, "key": f"{control_set}\\Services\\Tcpip\\Parameters\\Interfaces\\{guid}",
                   "written": registry.key_written_ns(sub), **_tcpip(_values(sub))}
        connection = _open(system, f"{control_set}\\Control\\Network\\{NETWORK_CLASS}\\{guid}\\Connection", found["notes"])
        adapter["connection_name"] = _values(connection).get("Name") if connection is not None else None
        adapter["description"] = cards.get(guid.upper())
        adapter["has_address"] = any(_usable(a) for a in adapter["addresses"])
        earlier = []
        for past in sub.subkeys():                       # Windows 10 and later: one subkey per network joined
            values = _values(past)
            if values:
                earlier.append({"key": f"{adapter['key']}\\{past.name}", "written": registry.key_written_ns(past),
                                **_tcpip(values)})
        adapter["earlier_networks"] = earlier
        adapters.append(adapter)
    adapters.sort(key=lambda a: (not a["has_address"], -(a["lease_obtained"] or 0), -(a["written"] or 0)))
    found["adapters"] = adapters
    found["profiles"] = _profiles(software) if software else []
    wireless = _wzc_profiles(software) if software else []
    if wireless:
        found["profiles"] += wireless
        found["notes"].append("Windows XP's wireless networks are Wireless Zero Configuration's preferred list "
                              "(WZCSVC): it keeps the access point's MAC (BSSID) but no first or last connected "
                              "times, and XP keeps no gateway MAC addresses")
    if software is None:
        found["notes"].append("no SOFTWARE hive: adapter descriptions and remembered networks are not shown")
    return found


def _profiles(software) -> list[dict]:
    """The networks Windows Vista and later remembered (NetworkList), with the gateway MAC addresses seen."""
    base = "Microsoft\\Windows NT\\CurrentVersion\\NetworkList"
    gateways = {}
    for kind in ("Managed", "Unmanaged"):
        key = _open(software, f"{base}\\Signatures\\{kind}")
        for sub in key.subkeys() if key is not None else ():
            values = _values(sub)
            guid = values.get("ProfileGuid")
            if isinstance(guid, str):
                gateways.setdefault(guid.upper(), []).append(
                    {"gateway_mac": _mac(values.get("DefaultGatewayMac")), "dns_suffix": values.get("DnsSuffix"),
                     "first_network": values.get("FirstNetwork"), "managed": kind == "Managed"})
    profiles = []
    key = _open(software, f"{base}\\Profiles")
    for sub in key.subkeys() if key is not None else ():
        values = _values(sub)
        profiles.append({"guid": sub.name, "key": f"{base}\\Profiles\\{sub.name}",
                         "written": registry.key_written_ns(sub), "name": values.get("ProfileName"),
                         "description": values.get("Description"),
                         "type": NAME_TYPES.get(values.get("NameType"), values.get("NameType")),
                         "category": CATEGORIES.get(values.get("Category"), values.get("Category")),
                         "created_local": _systemtime(values.get("DateCreated")),
                         "last_connected_local": _systemtime(values.get("DateLastConnected")),
                         "signatures": gateways.get(sub.name.upper(), []), "source": "NetworkList",
                         "value": None, "bssid": None, "mode": None, "active": None})
    return profiles


def _wzc_config(data) -> dict | None:
    """The SSID, MAC and mode of a WZC_WLAN_CONFIG; None when the data is too short to be one."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 100:
        return None
    length = struct.unpack_from("<I", data, 16)[0]
    if length > 32:
        return None
    mode = struct.unpack_from("<I", data, 96)[0]
    return {"name": bytes(data[20:20 + length]).decode("utf-8", "replace") or None,
            "bssid": _mac(bytes(data[8:14])) if any(data[8:14]) else None, "mode": WZC_MODES.get(mode, mode)}


def _wzc_profiles(software) -> list[dict]:
    """Windows XP's preferred wireless networks (WZCSVC Static#NNNN values) per interface, and the settings in use
    (ActiveSettings, the settings last in use) when they are not one of them."""
    profiles = []
    key = _open(software, WZC)
    for sub in key.subkeys() if key is not None else ():
        values = registry.values(sub)
        active = _wzc_config(values.get("ActiveSettings"))
        rows = []
        for name in sorted(n for n in values if n.lower().startswith("static#")):
            config = _wzc_config(values[name])
            if config is not None:
                rows.append((name, config))
        if active is not None and not any(c == active for _, c in rows):
            rows.append(("ActiveSettings", active))
        for name, config in rows:
            profiles.append({"guid": sub.name, "key": f"{WZC}\\{sub.name}", "value": name,
                             "written": registry.key_written_ns(sub), **config, "description": None,
                             "type": "wireless", "category": None, "created_local": None,
                             "last_connected_local": None, "signatures": [], "source": "WZC",
                             "active": active is not None and config == active})
    return profiles


def _text(values: dict, name: str) -> str | None:
    """A string value, or None when it is missing, empty or not a string (a damaged or retyped value)."""
    value = values.get(name)
    return value.strip("\0") or None if isinstance(value, str) else None


def _shutdown(system) -> dict:
    """The last shutdown time SYSTEM recorded: ShutdownTime, a FILETIME in REG_BINARY, in the current control set."""
    try:
        current = int(_values(registry.open_path(system, "Select"))["Current"])
    except Exception:
        return {"control_set": None, "shutdown_key": None, "shutdown_time": None,
                "notes": ["the SYSTEM hive has no Select\\Current value: last shutdown not shown"]}
    path = f"ControlSet{current:03}\\Control\\Windows"
    found = {"control_set": current, "shutdown_key": path, "shutdown_time": None, "notes": []}
    key = _open(system, path)
    data = _values(key).get("ShutdownTime") if key is not None else None
    if isinstance(data, (bytes, bytearray)) and len(data) == 8:
        found["shutdown_time"] = filetime(struct.unpack("<Q", data)[0])
    elif data is not None:
        found["notes"].append(f"{path} ShutdownTime is not an 8-byte FILETIME: not decoded")
    return found


def code_pages(system) -> dict | None:
    """The code pages of a Windows, from the control set of its SYSTEM hive that was last in use: {"ansi", "oem", "mac", "key"}, each page a number or
    None. ANSI is that of programs with no Unicode, OEM that of the command line and of short names on FAT. None where the hive has none of them."""
    try:
        current = int(_values(registry.open_path(system, "Select"))["Current"])
    except Exception:
        return None
    path = f"ControlSet{current:03}\\Control\\Nls\\CodePage"
    key = _open(system, path)
    values = _values(key) if key is not None else {}
    found = {}
    for name, value in (("ansi", "ACP"), ("oem", "OEMCP"), ("mac", "MACCP")):
        text = (_text(values, value) or "").strip()
        found[name] = int(text) if re.fullmatch("[0-9]{1,5}", text) else None
    return {**found, "key": path} if any(found.values()) else None


UNNAMED = "have no DisplayName (updates, components): not listed"      # every Windows has some: nothing is missing


def _programs(software, bases=UNINSTALL, user=None, hive=None, profile=None, room=None, cut=None) -> tuple[list[dict], list[str], int]:
    """The installed programs in the Uninstall keys: (programs, notes, subkeys with no DisplayName). Such a subkey (an
    update, a component, a leftover) is counted, not listed, as Windows' own list leaves it out. `user` and `hive`: the
    account whose NTUSER.DAT this is, and its path; None for SOFTWARE, whose programs are for all accounts. `profile`:
    _profile_of's answer. `cut`: a list that gets an item when the programs are not all here: more than `room`, or a key that
    cannot be read."""
    programs, notes, unnamed_total = [], [], 0
    room = MAX_PROGRAMS if room is None else room
    of = f"{hive}: " if hive else ""
    cut = [] if cut is None else cut
    for base in bases:
        unnamed = 0
        try:
            key, whole = registry.open_whole(software, base, notes)
            if not whole:
                cut.append(base)
        except Exception as exc:
            cut.append(base)
            notes.append(f"{of}{base}: the key cannot be read: {type(exc).__name__}")
            continue
        try:
            subkeys = list(key.subkeys()) if key is not None else []
        except Exception as exc:
            cut.append(base)
            notes.append(f"{of}{base}: the subkey list cannot be read: {type(exc).__name__}")
            continue
        for sub in subkeys:
            lost: list = []
            values = registry.values(sub, unreadable=lost)
            name = _text(values, "DisplayName")
            if sub.problems.values or sub.cell.ValueList.Count > registry.MAX_VALUES or any(
                    registry.fold(n) == "DISPLAYNAME" for n in lost):       # its name can be among what is lost
                cut.append(base)
            if name is None:
                unnamed += 1
                continue
            if len(programs) >= room:
                notes.append(f"{of}more than {room} installed programs: only the first {room} are listed")
                cut.append(base)
                return programs, notes, unnamed_total + unnamed
            date = values.get("InstallDate")
            programs.append({"name": name, "version": _text(values, "DisplayVersion"),
                             "publisher": _text(values, "Publisher"),
                             "install_date": date.strip("\0") or None if isinstance(date, str) else None,
                             "install_location": _text(values, "InstallLocation"),
                             "uninstall_command": _text(values, "UninstallString"),
                             "display_icon": _text(values, "DisplayIcon"),
                             "system_component": values.get("SystemComponent") == 1,      # Windows leaves it out of its own list
                             "parent_key": _text(values, "ParentKeyName"), "release_type": _text(values, "ReleaseType"),
                             "written": registry.key_written_ns(sub), "key": f"{base}\\{sub.name}",
                             "wow64": "WOW6432Node" in base, "user": user, "hive": hive, "profile": profile})
        if unnamed:
            notes.append(f"{of}{unnamed} subkeys of {base} {UNNAMED}")
        unnamed_total += unnamed
    return programs, notes, unnamed_total


LOGONUI = "Microsoft\\Windows\\CurrentVersion\\Authentication\\LogonUI"
WINLOGON = "Microsoft\\Windows NT\\CurrentVersion\\Winlogon"


def last_logon(software) -> dict | None:
    """The account that last logged on, as the logon screen keeps it (the cdexp MCP server's round 30): Vista and
    later's LogonUI key (LastLoggedOnUser, LastLoggedOnSAMUser, LastLoggedOnUserSID, LastLoggedOnDisplayName; the
    key is written at each logon, so its time dates the last), or else XP's Winlogon DefaultUserName and
    DefaultDomainName (the name the logon screen offers: the last to log on interactively, unless set by hand)."""
    key = _open(software, LOGONUI)
    if key is not None:
        values = _values(key)
        user = _text(values, "LastLoggedOnUser") or _text(values, "LastLoggedOnSAMUser")
        if user:
            return {"source": LOGONUI, "user": user, "sam_user": _text(values, "LastLoggedOnSAMUser"),
                    "sid": _text(values, "LastLoggedOnUserSID"), "display_name": _text(values, "LastLoggedOnDisplayName"),
                    "written": registry.key_written_ns(key)}
    key = _open(software, WINLOGON)
    if key is not None:
        values = _values(key)
        user = _text(values, "DefaultUserName")
        if user:
            domain = _text(values, "DefaultDomainName")
            note = ("DefaultUserName: the name the logon screen offers, the last to log on interactively unless it was "
                    "set by hand; the key's time is any change to Winlogon, not the logon")
            # XP keeps no SID with the name: the profile whose folder is the user's gives it (the cdexp MCP server's
            # round 31), where exactly one does
            sids = _profile_sids(software, user)
            if len(sids) == 1:
                note += f"; sid from the ProfileList entry whose folder is {user!r}"
            elif sids:
                note += f"; {len(sids)} ProfileList entries have a folder named {user!r}: no sid given"
            return {"source": WINLOGON, "user": f"{domain}\\{user}" if domain else user,
                    "sam_user": f"{domain}\\{user}" if domain else None,
                    "sid": sids[0] if len(sids) == 1 else None, "display_name": None,
                    "written": registry.key_written_ns(key), "note": note}
    return None


LOGON_AGREE_SECONDS = 60    # LogonUI's key and the SAM's last logon of the same user this close: the same logon


def compare_logons(logon: dict, users: list[dict], notes: list) -> None:
    """The last logon the logon screen keeps against the SAM's (the cdexp MCP server's round 32): that user's own last
    logon in the SAM, and the user the SAM has as the latest to log on, in logon["sam"]; a note where they disagree.
    Only LogonUI's key time is the logon's (Winlogon's is any change to it)."""
    sid = logon.get("sid")
    own = next((u for u in users if sid and u.get("sid") == sid), None)
    if own is None and not sid:         # Windows 7's LogonUI keeps no SID: a local account (".\\NAME") by its name
        domain, _, name = (logon.get("user") or "").rpartition("\\")      # ".\\NAME": a local account
        named = [u for u in users if domain in ("", ".") and (u.get("name") or "").casefold() == name.casefold()]
        if len(named) == 1:
            own = named[0]
            sid = own.get("sid")
    timed = [u for u in users if u.get("last_logon")]
    latest = max(timed, key=lambda u: u["last_logon"]) if timed else None
    logon["sam"] = {"user_last_logon": own.get("last_logon") if own else None,
                    "latest_user": latest.get("name") if latest else None,
                    "latest_sid": latest.get("sid") if latest else None,
                    "latest_last_logon": latest["last_logon"] if latest else None}
    if latest is not None and sid and latest.get("sid") != sid:
        notes.append(f"the SAM's latest logon is {latest.get('name')!r} ({latest.get('sid')}), not the logon "
                     f"screen's last user ({logon.get('user')}, {sid}): a later logon by another account, or a logon "
                     f"the logon screen does not keep (a network or service logon)")
    if own is not None and logon.get("source") == LOGONUI and own.get("last_logon") and logon.get("written"):
        apart = abs(own["last_logon"] - logon["written"]) // 1_000_000_000
        if apart > LOGON_AGREE_SECONDS:
            notes.append(f"the SAM's last logon of {own.get('name')!r} and the LogonUI key's time are {apart} s apart: "
                         f"a logon one of them did not record (the SAM's counts network logons too; LogonUI's key "
                         f"can be written without a logon)")


PROFILE_LIST = "Microsoft\\Windows NT\\CurrentVersion\\ProfileList"


def _profile_sids(software, user: str) -> list[str]:
    """The SIDs of the ProfileList entries whose profile folder (ProfileImagePath's last part) is `user`."""
    key = _open(software, PROFILE_LIST)
    found = []
    for i, sub in enumerate(key.subkeys() if key is not None else ()):
        if i >= 10_000:
            break
        path = _text(_values(sub), "ProfileImagePath") or ""
        if path.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1].casefold() == user.casefold():
            found.append(sub.name)
    return found


MAX_PROFILES = 10_000
WINDOWS_11_BUILD = 22000     # the first build of Windows 11
SERVICE_SIDS = {"S-1-5-18": "LocalSystem", "S-1-5-19": "LocalService", "S-1-5-20": "NetworkService"}


def _dword_pair(values, name: str) -> int | None:
    """A FILETIME kept as two REG_DWORDs, NAMEHigh and NAMELow (ProfileList's LocalProfileLoadTime and Unload); None
    when either is missing or not a DWORD."""
    high, low = values.get(name + "High"), values.get(name + "Low")
    if not isinstance(high, int) or not isinstance(low, int) or not 0 <= high < 1 << 32 or not 0 <= low < 1 << 32:
        return None
    return filetime(high << 32 | low)


def profiles(software) -> list[dict]:
    """Each user profile ProfileList keeps (the cdexp MCP server's round 12: profiles' last logon): its SID and folder,
    when it was last loaded (LocalProfileLoadTime: a logon) and unloaded (LocalProfileUnloadTime: a logoff), Windows 7
    and later, and the key's time. Domain accounts, which the SAM does not hold, are here too."""
    key = _open(software, PROFILE_LIST)
    found = []
    for i, sub in enumerate(key.subkeys() if key is not None else ()):
        if i >= MAX_PROFILES:
            break
        values = _values(sub)
        path = _text(values, "ProfileImagePath")
        found.append({"sid": sub.name, "path": path, "written": registry.key_written_ns(sub),
                      "loaded": _dword_pair(values, "LocalProfileLoadTime"),
                      "unloaded": _dword_pair(values, "LocalProfileUnloadTime"),
                      "service": SERVICE_SIDS.get(sub.name.upper()),
                      "backup": sub.name.lower().endswith(".bak"), "user": None})
    return found


def summary(software, system=None) -> dict:
    """The product, version, owner and install date from SOFTWARE, the last shutdown from SYSTEM, and the installed
    programs."""
    opened: list = []          # notes on a key name more than one subkey has
    key = _open(software, CURRENT_VERSION, opened)
    if key is None:
        raise WinsysError(f"no {CURRENT_VERSION} key: not a SOFTWARE hive, or damaged")
    values = _values(key)
    found = {"key": CURRENT_VERSION, "product_name": _text(values, "ProductName"),
             "current_version": _text(values, "CurrentVersion"),
             # XP's CurrentBuild reads "1.511.1 () (Obsolete data - do not use)": CurrentBuildNumber first.
             "build": _text(values, "CurrentBuildNumber") or _text(values, "CurrentBuild"),
             "update_build": values.get("UBR") if isinstance(values.get("UBR"), int) else None,
             "service_pack": _text(values, "CSDVersion"),
             "display_version": _text(values, "DisplayVersion") or _text(values, "ReleaseId"),
             "edition": _text(values, "EditionID"), "registered_owner": _text(values, "RegisteredOwner"),
             "registered_organization": _text(values, "RegisteredOrganization"),
             "system_root": _text(values, "SystemRoot"), "install_date": None, "install_time": None, "notes": opened}
    # Windows 11 keeps "Windows 10" in ProductName (the comparison with Windows' own answers, 2026-12-30): said, not
    # corrected, since the name and the build are both what the hive has. A server's name does not say Windows 10.
    build = found["build"] or ""
    if "windows 10" in (found["product_name"] or "").lower() and build.isascii() and build.isdigit() \
            and len(build) <= 9 and int(build) >= WINDOWS_11_BUILD:
        found["notes"].append(f"product_name is the registry's own text: Windows 11 keeps the name Windows 10 there, "
                              f"and build {WINDOWS_11_BUILD} or later is Windows 11")
    # Why service_pack is empty, where it is (the MCP server's round r1221: null read as either "none" or "not read")
    if found["service_pack"] is None:
        raw = values.get("CSDVersion")
        found["notes"].append(
            "service_pack: no CSDVersion value in the key: no service pack recorded (installing one writes it), not "
            "a value that could not be read" if raw is None else
            "service_pack: CSDVersion is empty: no service pack recorded" if isinstance(raw, str) else
            f"service_pack: CSDVersion is not text ({type(raw).__name__}): not read")
    date = values.get("InstallDate")                     # REG_DWORD, seconds since 1970 (UTC)
    if isinstance(date, int) and date > 0:
        found["install_date"] = date * 1_000_000_000
    elif date is not None:
        found["notes"].append(f"InstallDate is not a positive REG_DWORD ({type(date).__name__}): not decoded")
    when = values.get("InstallTime")                     # REG_QWORD FILETIME, Windows 10 and later
    if isinstance(when, int):
        found["install_time"] = filetime(when)
    elif when is not None:
        found["notes"].append(f"InstallTime is not a REG_QWORD ({type(when).__name__}): not decoded")
    if found["install_time"] is not None:
        found["notes"].append("Windows 10 and later rewrite InstallDate and InstallTime at each feature update: "
                              "they can be the last upgrade, not the first installation")
        if found["install_date"] is not None and abs(found["install_date"] - found["install_time"]) >= 1_000_000_000:
            found["notes"].append("InstallDate and InstallTime differ by a second or more")
    found["last_logon"] = last_logon(software)
    found["profiles"] = profiles(software)
    if system is not None:
        found["code_pages"] = code_pages(system)
        shutdown = _shutdown(system)
        found["notes"] += shutdown.pop("notes")
        found.update(shutdown)
    else:
        found.update(control_set=None, shutdown_key=None, shutdown_time=None, code_pages=None)
        found["notes"].append("no SYSTEM hive read: last shutdown not shown")
    cut: list = []
    found["programs"], notes, found["programs_unnamed"] = _programs(software, cut=cut)
    found["programs_for_all_not_whole"] = bool(cut)
    found["notes"] += notes
    if cut:
        found["notes"].append("the list of the programs for all accounts is not whole: the hive is damaged there, or has more than are read")
    # programs are what the Uninstall keys list now: one uninstalled since has none, and gives no time here (the MCP
    # server's round r1221: CCleaner, installed, run and uninstalled, was found only through launched)
    found["notes"].append("programs are those the Uninstall keys list now: a program uninstalled since (or one that "
                          "never wrote a key: a portable one) is not here, and Microsoft Store packages are in store_packages; launched's ran_not_installed lists the "
                          "programs that ran with no Uninstall key, with what Windows recorded of their runs, and "
                          "system compared with a shadow copy shows the keys since removed")
    return found


PROGRAM_FIELDS = ("name", "version", "publisher", "install_date", "install_location", "system_component", "written")


def not_comparable(now: dict, then: dict) -> dict:
    """{NTUSER.DAT's path, lower case ("": SOFTWARE, the programs for all): why} of the accounts whose programs two find_system findings cannot compare: a hive not
    read, or not in full, on either side would make each of its programs look added or removed."""
    out = {}
    for side, finding in (("here", now), ("there", then)):
        if finding.get("programs_for_all_not_whole"):
            out.setdefault("", f"not read in full {side}")
        for path in finding.get("programs_hives_not_read") or ():
            out.setdefault(path.lower(), f"not read, or not in full, {side}")
    for side, finding, other in (("here", now, then), ("there", then, now)):
        if finding.get("programs_accounts_left_out"):       # more hives than are read: one with no program here may be one of them
            held = {(p.get("hive") or "").lower() for p in finding.get("programs") or ()}
            for p in other.get("programs") or ():
                if p.get("hive") and p["hive"].lower() not in held:
                    out.setdefault(p["hive"].lower(), f"perhaps one of the accounts left out {side}")
    return out


def compare_programs(now: list[dict], then: list[dict]) -> dict:
    """The installed programs of one volume against another's (a shadow copy, an earlier image): matched by their
    Uninstall key's path, and the NTUSER.DAT it is in for one account's: the entry's own name in the registry (the MCP server's eval round r1205: programs installed
    and removed between the shadow copy and the image). {"added": programs only now, "removed": only then,
    "changed": [{"key", "fields": {field: [then, now]}}], "duplicates": [{"side", "program"}]}; programs whose key and
    fields are the same are left out. Windows keeps subkey names unique whatever their case, but a hive can be made
    otherwise: a key held by more than one entry on either side is not matched, and every entry under it is listed in
    duplicates, so none is dropped (the commit security review of bfeb0c37)."""
    def by_key(programs):
        out: dict = {}
        for p in programs:
            out.setdefault(((p.get("hive") or "").lower(), p["key"].lower()), []).append(p)
        return out
    a_all, b_all = by_key(then), by_key(now)
    clash = {k for k in set(a_all) | set(b_all) if len(a_all.get(k, ())) > 1 or len(b_all.get(k, ())) > 1}
    duplicates = [{"side": side, "program": p} for side, grouped in (("then", a_all), ("now", b_all))
                  for k in sorted(clash) for p in grouped.get(k, ())]
    a = {k: v[0] for k, v in a_all.items() if k not in clash}
    b = {k: v[0] for k, v in b_all.items() if k not in clash}
    changed = []
    for key in sorted(set(a) & set(b)):
        fields = {f: [a[key].get(f), b[key].get(f)] for f in PROGRAM_FIELDS if a[key].get(f) != b[key].get(f)}
        if fields:
            changed.append({"key": b[key]["key"], "name": b[key]["name"], "fields": fields})
    return {"added": [b[k] for k in sorted(set(b) - set(a))], "removed": [a[k] for k in sorted(set(a) - set(b))],
            "changed": changed, "duplicates": duplicates}


def _hive_error(path: str, exc: Exception) -> str:
    known = (WinsysError, timezone.TimezoneError, registry.HiveError, timezone.files.ContentsUnavailable)
    return str(exc) if isinstance(exc, known) else f"the hive cannot be read: {type(exc).__name__}: {exc}"


def _each_installation(index, name: str):
    """(row, location) for every hive called `name`, Windows' own places first (timezone.config_hives)."""
    rows, more = timezone.config_hives(index, name)
    return [(row, timezone.location(row["path"])) for row in rows], more


def _macos(name: str, volume, disk, index) -> list[dict]:
    """The macOS on the same volume, if any (macsys.py): its system, accounts or network. A failure is one error
    finding, as an unreadable hive is."""
    from . import macsys

    try:
        return getattr(macsys, f"find_{name}")(volume, disk, index)
    except Exception as exc:   # a crafted plist can fail anywhere in the parser
        return [{"system": "macos", "artifact": macsys.DSLOCAL if name == "accounts" else macsys.PREFERENCES,
                 "location": None, "error": f"{type(exc).__name__}: {str(exc)[:200]}"}]


def find_accounts(volume, disk, index) -> list[dict]:
    """The accounts in every SAM hive on the volume, and of a Linux root's /etc/passwd (linuxusers.py); an unreadable
    hive is one error finding, not a failure."""
    found = []
    rows, more = _each_installation(index, "sam")
    for row, where in rows:
        finding = {"artifact": row["path"], "location": where}
        try:
            hive, replayed, logs = timezone.load_hive(volume, disk, index, row)
            finding.update(logs=logs, replay=timezone.replay_json(replayed), **accounts(hive))
            registry.add_lookup_notes(finding["notes"], hive)
        except Exception as exc:   # a crafted hive can fail anywhere in the parser
            finding["error"] = _hive_error(row["path"], exc)
        found.append(finding)
    if more:
        found.append({"artifact": None, "location": "elsewhere",
                      "error": f"more than {timezone.MAX_HIVES} files are named .../System32/config/SAM; only the "
                               f"first {timezone.MAX_HIVES} (Windows' own locations first) were read"})
    from . import linuxusers

    try:   # a Linux root on the same volume: /etc/passwd, shadow, group, sudoers (never the hashes)
        found += linuxusers.find_accounts(volume, disk, index)
    except Exception as exc:   # crafted text can fail anywhere in the parser
        found.append({"system": "linux", "artifact": "/etc/passwd", "location": None,
                      "error": f"/etc/passwd: {type(exc).__name__}: {str(exc)[:200]}"})
    return found + _macos("accounts", volume, disk, index)


def find_network(volume, disk, index) -> list[dict]:
    """The network settings from every SYSTEM hive on the volume, with the SOFTWARE hive beside it, and of a Linux
    root's own files (linuxnet.py)."""
    found = []
    rows, more = _each_installation(index, "system")
    for row, where in rows:
        finding = {"artifact": row["path"], "location": where, "software": None}
        try:
            system, replayed, logs = timezone.load_hive(volume, disk, index, row)
            software = None
            software_row = timezone._lookup(index, row["path"].rpartition("/")[0] + "/SOFTWARE")
            if software_row is not None and software_row["kind"] == "file":
                try:
                    software, _, _ = timezone.load_hive(volume, disk, index, software_row)
                    finding["software"] = software_row["path"]
                except Exception as exc:
                    finding["software_error"] = _hive_error(software_row["path"], exc)
            finding.update(logs=logs, replay=timezone.replay_json(replayed), **network(system, software))
            registry.add_lookup_notes(finding["notes"], system, software)
        except Exception as exc:
            finding["error"] = _hive_error(row["path"], exc)
        found.append(finding)
    if more:
        found.append({"artifact": None, "location": "elsewhere",
                      "error": f"more than {timezone.MAX_HIVES} files are named .../System32/config/SYSTEM; only "
                               f"the first {timezone.MAX_HIVES} (Windows' own locations first) were read"})
    from . import linuxnet

    try:   # a Linux root on the same volume: its host name, interfaces, DHCP leases, resolvers (linuxnet.py)
        found += linuxnet.find_network(volume, disk, index)
    except Exception as exc:   # crafted text can fail anywhere in the parser
        found.append({"system": "linux", "artifact": "/etc", "location": None,
                      "error": f"/etc: {type(exc).__name__}: {str(exc)[:200]}"})
    try:   # file transfer clients' servers (FileZilla; the MCP server's round r1219)
        found += find_file_transfer(volume, disk, index)
    except Exception as exc:   # crafted XML can fail anywhere
        found.append({"system": "file-transfer", "artifact": None, "location": None,
                      "error": f"FileZilla: {type(exc).__name__}: {str(exc)[:200]}"})
    from . import macaddr

    # each MAC address with what it says by itself and its vendor, where an OUI list is found (macaddr.py: the MCP
    # server's round r1205, item 12)
    return macaddr.annotate(found + _macos("network", volume, disk, index))


MAX_FTP_PROFILES = 50          # FileZilla profile folders read from one volume


def find_file_transfer(volume, disk, index) -> list[dict]:
    """Each FileZilla profile folder on the volume (Windows' AppData/Roaming/FileZilla, Linux and macOS's
    .config/filezilla): its user, the servers it connected to and saved, and its tabs when it last closed
    (filezilla.py). A stored password's value is never given, only that one is there."""
    from . import filezilla

    folders: dict = {}
    for name in filezilla.FILES:
        for row in index.find(name):
            parent = row["path"].rsplit("/", 1)[0]
            if row["kind"] != "file" or row["deleted"] or parent.rsplit("/", 1)[-1].lower() != "filezilla":
                continue
            if parent not in folders and len(folders) >= MAX_FTP_PROFILES:
                continue
            folders.setdefault(parent, {})[name.lower()] = row
    found = []
    for folder, rows in sorted(folders.items()):
        parts = folder.split("/")
        home = next((i for i, p in enumerate(parts) if p.lower() in ("users", "home", "documents and settings")),
                    None)
        finding = {"system": "file-transfer", "client": "FileZilla", "artifact": folder, "location": None,
                   "user": parts[home + 1] if home is not None and home + 1 < len(parts) else None,
                   "servers": [], "tabs": [], "queue": None, "notes": []}
        for name, source in (("recentservers.xml", "recent"), ("sitemanager.xml", "saved")):
            row = rows.get(name)
            if row is None:
                continue
            try:
                finding["servers"] += filezilla.servers(timezone._read(volume, disk, row, filezilla.MAX_XML), source)
            except Exception as exc:
                finding["notes"].append(f"{row['path']}: not read: {str(exc)[:200]}")
        row = rows.get("filezilla.xml")
        if row is not None:
            try:
                finding["tabs"] = filezilla.last_tabs(timezone._read(volume, disk, row, filezilla.MAX_XML))
            except Exception as exc:
                finding["notes"].append(f"{row['path']}: not read: {str(exc)[:200]}")
        row = rows.get(filezilla.QUEUE)
        if row is None:
            finding["notes"].append(f"no {filezilla.QUEUE} here: whether transfers were waiting is not known")
        else:
            try:
                wal = next((r for r in index.find(filezilla.QUEUE + "-wal") if r["kind"] == "file" and not r["deleted"]
                            and r["path"].rsplit("/", 1)[0] == folder), None)
                queue = filezilla.queue(timezone._read(volume, disk, row, filezilla.MAX_QUEUE),
                                        timezone._read(volume, disk, wal, filezilla.MAX_QUEUE) if wal else None)
                finding["queue"] = {"path": row["path"], "said": filezilla.queue_said(queue), **queue}
            except Exception as exc:
                finding["notes"].append(f"{row['path']}: not read: {str(exc)[:200]}")
        found.append(finding)
    if len(folders) >= MAX_FTP_PROFILES:
        found.append({"system": "file-transfer", "artifact": None, "location": None,
                      "error": f"more than {MAX_FTP_PROFILES} FileZilla profile folders: the first read"})
    return found


def _profile_of(path: str) -> str | None:
    """The profile folder, as Windows' paths name it in lower case (\\users\\ann), of a hive that is where Windows keeps an account's:
    an NTUSER.DAT in Users or Documents and Settings at the volume's root, or a service's in Windows' ServiceProfiles, and SYSTEM's
    own. None for a hive anywhere else: a copy that anyone can make in a folder named for another account, or an older installation's (Windows.old, a folder that can be made too). Its
    programs are listed, but say nothing of that account today."""
    got = re.fullmatch(r"/(users|documents and settings)/([^/]+)/ntuser\.dat", path.lower())
    if got:
        return f"\\{got[1]}\\{got[2]}"
    if got := re.fullmatch(r"/(windows|winnt)/system32/config/default", path.lower()):
        return f"\\{got[1]}\\system32\\config\\systemprofile"
    got = re.fullmatch(r"/windows/serviceprofiles/([^/]+)/ntuser\.dat", path.lower())
    return f"\\windows\\serviceprofiles\\{got[1]}" if got else None


def _accounts_programs(volume, disk, index) -> tuple[list, bool]:
    """(for each NTUSER.DAT: (the profile folder's name, (what its Uninstall keys give, whether that is all), its path), whether more
    were left out). What they give is _programs' answer, or why the hive was not read."""
    from . import execution

    hives, more = execution.user_hives(index)
    found = []
    for row in hives:
        user = execution.hive_account(row["path"]) or row["path"]
        try:
            hive, _, _ = timezone.load_hive(volume, disk, index, row)
            cut: list = []
            got = _programs(hive, USER_UNINSTALL, user, row["path"], _profile_of(row["path"]), MAX_ACCOUNT_PROGRAMS, cut)
            registry.add_lookup_notes(got[1], hive)
            found.append((user, (row["path"], got, not cut), row["path"]))
        except Exception as exc:
            found.append((user, (row["path"], _hive_error(row["path"], exc), False), row["path"]))
    return found, more


def _add_accounts_programs(finding: dict, its: list, more: bool) -> None:
    """Put the programs installed for one account into a finding's list, after those for all. Until 2027-01-01 only SOFTWARE's
    were listed, and nothing said so: an app that installs itself for one account was missing, and `launched` called it run with
    no Uninstall key."""
    finding.update(programs_not_read=[], programs_hives_not_read=[], programs_accounts_left_out=more)
    own = elsewhere = 0
    for user, (path, got, whole) in its:
        if not whole:
            finding["programs_not_read"].append(user)
            finding["programs_hives_not_read"].append(path)
        if isinstance(got, str):
            finding["notes"].append(f"the programs installed for the account of {user} alone are missing: {got}")
            continue
        programs, notes, unnamed = got
        finding["programs"] += programs
        finding["programs_unnamed"] += unnamed
        finding["notes"] += notes
        own += len(programs)
        elsewhere += sum(1 for p in programs if p["profile"] is None)
    if elsewhere:
        finding["notes"].append(f"{elsewhere} of the programs are in an NTUSER.DAT that is not where Windows keeps an account's (hive): a copy, an older "
                                "installation's, or a profile on another path; user is only the name of the folder it is in")
    if all(path.lower().endswith("/config/default") for _, (path, _, _) in its):
        finding["notes"].append("no NTUSER.DAT of this installation was found: programs installed for one account alone are not here")
    elif own:
        finding["notes"].append(f"{own} of the programs are installed for one account alone (user): their Uninstall keys are in its NTUSER.DAT"
                                + (", or SYSTEM's DEFAULT" if any(p["user"] and p["hive"].lower().endswith("/config/default")
                                                                  for p in finding["programs"]) else "") + " (hive), which the account itself can write to")
    if more:
        finding["notes"].append("more NTUSER.DAT files than are read: programs installed for some accounts alone are missing")


CLASS_TAIL = "/appdata/local/microsoft/windows/usrclass.dat"


def _class_owner(path: str) -> tuple[str, str | None]:
    """(the name of the account's folder, its profile as _profile_of gives it) of a UsrClass.dat. A hive that is not where Windows
    keeps one has the name of the folder it is in, and no profile."""
    if not path.lower().endswith(CLASS_TAIL):
        return path.rsplit("/", 2)[-2] or path, None
    folder = path[:-len(CLASS_TAIL)]
    return folder.rpartition("/")[2] or path, _profile_of(folder + "/ntuser.dat")


def _packages(hive, user: str, path: str, profile: str | None, room: int = MAX_PACKAGE_BYTES) -> tuple[list[dict], list[str], bool]:
    """(the packages registered for the account whose UsrClass.dat this is, notes, whether that is all of them). A package is what
    the Microsoft Store installs, and any other MSIX package, a part of Windows or a shared library among them."""
    notes: list = []
    key, whole = registry.open_whole(hive, STORE_PACKAGES, notes)
    found = []
    for sub in key.subkeys() if key is not None else ():
        if len(found) >= MAX_ACCOUNT_PACKAGES:
            notes.append(f"{path}: more than {MAX_ACCOUNT_PACKAGES} packages: only the first {MAX_ACCOUNT_PACKAGES} are listed")
            whole = False
            break
        values = registry.values(sub, max_bytes=max(0, room))      # (one that is too large is said in the hive's notes)
        room -= values.held + registry.held_bytes(sub.name) + PACKAGE_COST
        if room < 0:
            notes.append(f"{path}: its packages hold more than is read of one account: only the first {len(found)} are listed")
            whole = False
            break
        whole &= not sub.problems.values
        # NAME_VERSION_ARCHITECTURE_RESOURCE_PUBLISHER, its full name; one made otherwise is given whole, and not taken apart
        parts = sub.name.split("_")
        name, version, architecture, _, publisher = parts if len(parts) == 5 else (sub.name, None, None, None, None)
        shown = _text(values, "DisplayName")
        found.append({"name": name, "display_name": None if shown and shown.startswith("@{") else shown,        # (a resource's address)
                      "version": version, "architecture": architecture, "publisher_id": publisher, "package": sub.name,
                      "location": _text(values, "PackageRootFolder"), "written": registry.key_written_ns(sub), "user": user, "hive": path,
                      "profile": profile})
    return found, notes, whole


def _accounts_packages(volume, disk, index) -> tuple[list, bool]:
    """_accounts_programs for the packages of each UsrClass.dat: [(user, (path, _packages' answer or why there is none), path)]."""
    from . import execution

    hives, more = execution.class_hives(index)
    room = min(MAX_PACKAGE_BYTES, MAX_ALL_PACKAGE_BYTES // max(1, len(hives)))
    found = []
    for row in hives:
        path = row["path"]
        user, profile = _class_owner(path)
        try:
            hive, _, _ = timezone.load_hive(volume, disk, index, row)
            got = _packages(hive, user, path, profile, room)
            registry.add_lookup_notes(got[1], hive)
        except Exception as exc:
            got = _hive_error(path, exc)
        found.append((user, (path, got), path))
    return found, more


def _add_packages(finding: dict, its: list, more: bool) -> None:
    """Put the accounts' packages into a finding. Until 2027-01-01 a note said only that they are not listed: on a Windows 11 laptop
    161 apps, libraries and parts of Windows."""
    finding.update(store_packages=[], store_packages_not_read=[], store_packages_accounts_left_out=more)
    for user, (path, got) in its:
        if isinstance(got, str):
            finding["store_packages_not_read"].append(user)
            finding["notes"].append(f"the packages registered for the account of {user} are missing: {got}")
            continue
        packages, notes, whole = got
        finding["store_packages"] += packages
        finding["notes"] += notes
        if not whole:
            finding["store_packages_not_read"].append(user)
            finding["notes"].append(f"{path}: the list of its packages is not whole")
    if finding["store_packages"]:
        finding["notes"].append("store_packages are those registered for an account now, in its UsrClass.dat (hive), which the account itself can "
                                "write to: apps of the Microsoft Store and others, parts of Windows, and libraries. One removed since is not here")
        if apart := sum(1 for p in finding["store_packages"] if p["profile"] is None):
            finding["notes"].append(f"{apart} of the packages are in a UsrClass.dat that is not where Windows keeps an account's (hive): user is only "
                                    "the name of a folder")
    elif not its:
        finding["notes"].append("no UsrClass.dat of this installation was found: packages of the Microsoft Store are not listed")
    if more:
        finding["notes"].append("more UsrClass.dat files than are read: the packages of some accounts are missing")


def find_system(volume, disk, index) -> list[dict]:
    """The system summary and installed programs from every SOFTWARE hive on the volume, with the SYSTEM hive beside
    it for the last shutdown, and the programs that its accounts' NTUSER.DAT have for one account alone."""
    found = []
    rows, more = _each_installation(index, "software")
    theirs, more_users = _accounts_programs(volume, disk, index) if rows else ([], False)
    packaged, more_packaged = _accounts_packages(volume, disk, index) if rows else ([], False)
    installations = [row["path"].rsplit("/", 3)[0] for row, _ in rows]      # .../System32/config/SOFTWARE: the Windows folder
    for row, where in rows:
        finding = {"artifact": row["path"], "location": where, "system": None}
        try:
            software, replayed, logs = timezone.load_hive(volume, disk, index, row)
            system = None
            system_row = timezone._lookup(index, row["path"].rpartition("/")[0] + "/SYSTEM")
            if system_row is not None and system_row["kind"] == "file":
                try:
                    system, _, _ = timezone.load_hive(volume, disk, index, system_row)
                    finding["system"] = system_row["path"]
                except Exception as exc:
                    finding["system_error"] = _hive_error(system_row["path"], exc)
            finding.update(logs=logs, replay=timezone.replay_json(replayed), **summary(software, system))
            registry.add_lookup_notes(finding["notes"], software, system)
            its, unsure = _users_of(row["path"].rsplit("/", 3)[0], installations, theirs) if len(rows) > 1 else (
                [(user, got) for user, got, _ in theirs], None)
            _add_accounts_programs(finding, its, more_users)
            if unsure:
                finding["notes"].append(unsure)
            held, unsure = _users_of(row["path"].rsplit("/", 3)[0], installations, packaged) if len(rows) > 1 else (
                [(user, got) for user, got, _ in packaged], None)
            _add_packages(finding, held, more_packaged)
            if unsure and unsure not in finding["notes"]:
                finding["notes"].append(unsure)
            if finding.get("last_logon") or finding.get("profiles"):
                sam_row = timezone._lookup(index, row["path"].rpartition("/")[0] + "/SAM")
                if sam_row is not None and sam_row["kind"] == "file":
                    try:
                        sam, _, _ = timezone.load_hive(volume, disk, index, sam_row)
                        users = accounts(sam)["users"]
                        if finding.get("last_logon"):
                            compare_logons(finding["last_logon"], users, finding["notes"])
                        named = {u.get("sid"): u.get("name") for u in users if u.get("sid")}
                        for profile in finding["profiles"]:
                            profile["user"] = named.get(profile["sid"].removesuffix(".bak"))
                        registry.add_lookup_notes(finding["notes"], sam)
                    except Exception as exc:
                        finding["notes"].append(f"SAM hive not read for its last logons: {_hive_error(sam_row['path'], exc)}")
        except Exception as exc:
            finding["error"] = _hive_error(row["path"], exc)
            finding["programs_for_all_not_whole"] = True
        found.append(finding)
    if more:
        found.append({"artifact": None, "location": "elsewhere", "programs_for_all_not_whole": True,
                      "error": f"more than {timezone.MAX_HIVES} files are named .../System32/config/SOFTWARE; only "
                               f"the first {timezone.MAX_HIVES} (Windows' own locations first) were read"})
    from . import linuxsys

    try:   # a Linux root on the same volume (linuxsys.py; the MCP server's round r1212)
        found += linuxsys.find_system(volume, disk, index)
    except Exception as exc:   # crafted text can fail anywhere in the parser
        found.append({"system": "linux", "artifact": "/etc/os-release", "location": None,
                      "error": f"/etc/os-release: {type(exc).__name__}: {str(exc)[:200]}"})
    return found + _macos("system", volume, disk, index)


def setupapi_note(windows: str, log_row, xp_row) -> str:
    """Why a finding's setupapi is null (the MCP server's round r1219: "setupapi: null" with no reason on XP): the
    Vista-on log, or with none Windows XP's Windows/setupapi.log, could not be read; else neither is there."""
    for row in (log_row, xp_row):
        if row is not None and row["kind"] == "file":
            return f"{row['path']} could not be read"
    return f"no setupapi.dev.log found at {windows}/inf/setupapi.dev.log, nor Windows XP's {windows}/setupapi.log"


def _users_of(windows: str, installations: list[str], users: list) -> tuple[list, str | None]:
    """Of `users` (name, hive, path), those of the installation whose Windows folder is `windows`, and what is not
    certain: a profile is the installation's whose own folder (the one that holds its Windows folder) is the nearest
    above it. One no installation's folder is above is given with each, said."""
    def root(folder):
        return folder.rsplit("/", 1)[0].casefold() + "/"
    roots = [root(folder) for folder in installations]
    mine, kept, unplaced = root(windows), [], 0
    for name, hive, path in users:
        above = [r for r in roots if path.casefold().startswith(r)]
        if not above or max(above, key=len) == mine:
            kept.append((name, hive))
            unplaced += not above
    notes = []
    if roots.count(mine) > 1:
        notes.append("more than one Windows folder is in this installation's folder: the users listed can be the other's")
    if unplaced:
        notes.append(f"{unplaced} user hive(s) outside every installation's folder are listed with each installation: "
                     f"whose they are is not known")
    return kept, "; ".join(notes) or None


def find_usb(volume, disk, index) -> list[dict]:
    """The USB storage devices from every SYSTEM hive on the volume, with the SOFTWARE hive beside it, its users'
    NTUSER.DAT and the installation's setupapi.dev.log, or Windows XP's setupapi.log (usb.py)."""
    from . import execution, usb

    users = []
    hives, more_users = execution.user_hives(index)
    for row in hives:
        try:
            users.append((execution.hive_account(row["path"]) or row["path"], timezone.load_hive(volume, disk, index, row)[0],
                          row["path"]))
        except Exception:
            continue
    found = []
    try:
        own = usb.examined_disk(disk)
    except Exception:           # an image of one volume, or a table not read: said in the notes
        own = None
    rows, more = _each_installation(index, "system")
    installations = [row["path"].rsplit("/", 3)[0] for row, _ in rows]      # .../System32/config/SYSTEM: the Windows folder
    for row, where in rows:
        finding = {"artifact": row["path"], "location": where, "software": None, "setupapi": None}
        its_users, unsure = _users_of(row["path"].rsplit("/", 3)[0], installations, users) if len(rows) > 1 else (
            [(name, hive) for name, hive, _ in users], None)
        try:
            system, replayed, logs = timezone.load_hive(volume, disk, index, row)
            software = None
            folder = row["path"].rpartition("/")[0]
            software_row = timezone._lookup(index, folder + "/SOFTWARE")
            if software_row is not None and software_row["kind"] == "file":
                try:
                    software, _, _ = timezone.load_hive(volume, disk, index, software_row)
                    finding["software"] = software_row["path"]
                except Exception as exc:
                    finding["software_error"] = _hive_error(software_row["path"], exc)
            windows = folder.rsplit("/", 2)[0]          # .../System32/config -> the Windows folder
            log_row = timezone._lookup(index, windows + "/inf/setupapi.dev.log")
            xp_row, log_name = None, "setupapi.dev.log"
            if log_row is None or log_row["kind"] != "file":     # XP's log only where there is no Vista-on one
                xp_row = timezone._lookup(index, windows + "/setupapi.log")
                if xp_row is not None and xp_row["kind"] == "file":
                    log_name = "setupapi.log"
            read_row = xp_row if log_name == "setupapi.log" else log_row
            text = None
            if read_row is not None and read_row["kind"] == "file":
                try:
                    data = timezone._read(volume, disk, read_row, usb.MAX_SETUPAPI)
                    text = (usb.setupapi_xp_text(data) if log_name == "setupapi.log"
                            else data.decode("utf-8", "replace"))
                    finding["setupapi"] = read_row["path"]
                except Exception:
                    pass
            if text is None:
                finding["setupapi_note"] = setupapi_note(windows, log_row, xp_row)
            finding.update(logs=logs, replay=timezone.replay_json(replayed),
                           **usb.summary(system, software, its_users, text, log_name, own))
            registry.add_lookup_notes(finding["notes"], system, software, *(hive for _, hive in its_users))
            if unsure:
                finding["notes"].append(unsure)
            if more_users:
                finding["notes"].append("more NTUSER.DAT files than are read: some users' mount points are missing")
        except Exception as exc:
            finding["error"] = _hive_error(row["path"], exc)
        found.append(finding)
    if more:
        found.append({"artifact": None, "location": "elsewhere",
                      "error": f"more than {timezone.MAX_HIVES} files are named .../System32/config/SYSTEM; only "
                               f"the first {timezone.MAX_HIVES} (Windows' own locations first) were read"})
    return found
