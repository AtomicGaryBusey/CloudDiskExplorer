"""macOS's own record of the computer, its accounts and its network: what `system`, `accounts` and `network` read on a
Mac volume, as winsys.py reads Windows' registry and linuxusers.py and linuxnet.py a Linux root's /etc.

- System: /System/Library/CoreServices/SystemVersion.plist (product, version, build); the computer name and the
  local host name in /Library/Preferences/SystemConfiguration/preferences.plist (`System/System/ComputerName`,
  `System/Network/HostNames/LocalHostName`, and `System/System/HostName` when one was set), and the model; when
  Setup Assistant finished (the birth time of /private/var/db/.AppleSetupDone, which it makes); the macOS
  installs and updates in /Library/Receipts/InstallHistory.plist; and the login window's last user
  (/Library/Preferences/com.apple.loginwindow.plist).
- Accounts: the local directory, /private/var/db/dslocal/nodes/Default: each users/NAME.plist (every attribute an
  array) and groups/NAME.plist. A user's creation time, last password change and failed logins are in its
  `accountPolicyData`, a plist of its own. Its password is in `ShadowHashData`, which is never shown: only the kinds
  of hash it holds (SALTED-SHA512-PBKDF2, SRP-...), as `authentication_authority` lists them.
- Network: the network services of preferences.plist (each one's name, interface, IPv4 and IPv6 methods and any
  manual addresses, DNS servers), in the current set's order; each interface's MAC address
  (/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist); and the DHCP leases
  (/private/var/db/dhcpclient/leases/INTERFACE.plist: the address, when the lease began and for how long, the
  router's address and MAC); and the remembered Wi-Fi networks: /Library/Preferences/com.apple.wifi.known-networks.plist
  (macOS 11 and later: each network's SSID, security, when it was added, updated, last joined by the user and by the
  system, and its access points with when each was last joined and where the Mac was), and the older
  /Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist (`KnownNetworks` and its
  `PreferredOrder`, or the oldest `RememberedNetworks`), and its .backup copy. The key names are as mac_apt's airport_preferences plugin
  (Yogesh Khatri) reads them.

Times in a plist are UTC. Checked on a macOS 27.0.1 virtual Mac against sw_vers, scutil, dscl, id, networksetup and
ipconfig (docs/research-log.md 99). A user's groups are worked out as `id` gives them: the groups naming it, its
primary group, the built-in everyone and localaccounts, and the groups nesting those (`nestedgroups`). The Wi-Fi
lists were checked on a real Mac running macOS 27.2.1 (research log 102, tools/mac-wifi-collector): every name
`networksetup -listpreferredwirelessnetworks` gives is read, byte for byte, and one Passpoint profile it does not list.
There macOS writes Hidden and a top-level CaptiveProfile, not mac_apt's HiddenNetwork and __OSSpecific__ one, so both
are read. No Apple tool shows the times, access points or places, so they are not checked (limits.py,
macos-wifi-unchecked).
"""

from __future__ import annotations

import itertools
import re
from datetime import datetime, timezone

from . import files, plists

SYSTEM_VERSION = "/System/Library/CoreServices/SystemVersion.plist"
PREFERENCES = "/Library/Preferences/SystemConfiguration/preferences.plist"
INTERFACES = "/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist"
SETUP_DONE = "/private/var/db/.AppleSetupDone"
INSTALL_HISTORY = "/Library/Receipts/InstallHistory.plist"
LOGIN_WINDOW = "/Library/Preferences/com.apple.loginwindow.plist"
DSLOCAL = "/private/var/db/dslocal/nodes/Default"
LEASES = "/private/var/db/dhcpclient/leases"
WIFI_KNOWN = "/Library/Preferences/com.apple.wifi.known-networks.plist"
AIRPORT = "/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist"
AIRPORT_BACKUP = AIRPORT + ".backup"    # an earlier copy macOS keeps beside it (the virtual Mac has both)
# per-network counts of joins, roams and failed joins (osxripper and MARS read it; documented to macOS 11)
MESSAGE_TRACER = "/Library/Preferences/SystemConfiguration/com.apple.wifi.message-tracer.plist"
MAX_PLIST = 4 << 20             # one plist read (a user's holds its picture: 700 KB on the test Mac)
MAX_RECORDS = 2000              # user or group records read from the local directory
MAX_LEASES = 64
MAX_NETWORKS = 2000             # remembered Wi-Fi networks listed from one file (all are counted)
MAX_BSS = 100                   # a network's access points, or channels, listed (all are counted)
MAX_HISTORY = 32                # earlier versions of the older Wi-Fi list read from its UpdateHistory
MAX_WIFI_ITEMS = 20_000         # access points and channels listed from one Wi-Fi file in all (all are counted)
MAX_WIFI_KEYS = 1000            # a network's keys looked at for ones not read
MAX_OTHER_MEMBERS = 1000        # a group's names that are no local account, listed (all are counted)
SERVICE_ACCOUNT_UID = 500       # below it, and names starting with "_": macOS's own accounts
# everyone and localaccounts: their records name no member; opendirectoryd puts every local account in both
BUILT_IN = {"ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C", "ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000003D"}


def _live(index, path: str):
    rows = [row for row in index.lookup_all(path, case_insensitive=True) if not row["deleted"]]
    return rows[0] if rows else None


def _children(index, folder: str, limit: int, notes: list) -> tuple[list, list]:
    """(live, deleted) entries of a folder, by name; past `limit` the rest are said, not read."""
    row = _live(index, folder)
    if row is None or row["kind"] != "dir":
        return [], []
    found = list(index.db.execute("SELECT * FROM entries WHERE parent_path = ? ORDER BY deleted, name LIMIT ?",
                                  (row["path"], limit + 1)))
    if len(found) > limit:
        notes.append(f"{row['path']}: more than {limit} entries: only the first {limit} are read")
        found = found[:limit]
    return [r for r in found if not r["deleted"]], [r for r in found if r["deleted"]]


def _plist(volume, disk, row, notes: list):
    """A plist file's contents, or None (said in `notes` when it exists and cannot be read)."""
    if row is None or row["kind"] != "file":
        return None
    if (row["size"] or 0) > MAX_PLIST:
        notes.append(f"{row['path']}: {row['size']} bytes, larger than {MAX_PLIST}: not read")
        return None
    try:
        return plists.loads(b"".join(files.stream(volume, disk, row)))   # a large XML one's parser freed (plists.py)
    except Exception as exc:
        notes.append(f"{row['path']}: not read: {type(exc).__name__}: {str(exc)[:200]}")
        return None


def _str(value) -> str | None:
    return value if isinstance(value, str) and value else None


def _first(record: dict, key: str) -> str | None:
    """A local directory attribute's first value (each is an array of strings)."""
    value = record.get(key)
    if isinstance(value, list) and value:
        value = value[0]
    return _str(value)


def _int(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


_YEAR_10000 = 253402300800      # seconds since 1970


def _ns(value) -> int | None:
    """A plist date (UTC, naive) or a time in seconds since 1970 (accountPolicyData's reals) as ns since 1970."""
    if isinstance(value, datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        delta = moment - datetime(1970, 1, 1, tzinfo=timezone.utc)
        return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000
    # before the year 10000 (which leaves out inf and NaN too): inf raised OverflowError out of round(), and the
    # macOS account listing became one error row (the engineering review's D-422)
    if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value < _YEAR_10000:
        return round(value * 1_000_000) * 1000      # a double: microseconds are all it holds at present-day times
    return None


def _mac(value) -> str | None:
    if isinstance(value, (bytes, bytearray)) and len(value) == 6:
        return ":".join(f"{b:02x}" for b in value)
    return None


def is_macos(index) -> bool:
    """Whether the volume holds macOS (its system volume, its Data volume, or both merged)."""
    return any(_live(index, p) is not None for p in (SYSTEM_VERSION, DSLOCAL, PREFERENCES))


def _names(prefs) -> dict:
    system = prefs.get("System") if isinstance(prefs, dict) else None
    system = system if isinstance(system, dict) else {}
    own = system.get("System") if isinstance(system.get("System"), dict) else {}
    network = system.get("Network") if isinstance(system.get("Network"), dict) else {}
    hosts = network.get("HostNames") if isinstance(network.get("HostNames"), dict) else {}
    return {"computer_name": _str(own.get("ComputerName")), "local_host_name": _str(hosts.get("LocalHostName")),
            "host_name": _str(own.get("HostName"))}


def find_system(volume, disk, index) -> list[dict]:
    """The macOS on the volume: [] when there is none."""
    if not is_macos(index):
        return []
    notes: list = []
    version = _plist(volume, disk, _live(index, SYSTEM_VERSION), notes)
    version = version if isinstance(version, dict) else {}
    prefs = _plist(volume, disk, _live(index, PREFERENCES), notes)
    setup = _live(index, SETUP_DONE)
    history = _plist(volume, disk, _live(index, INSTALL_HISTORY), notes)
    installs = []
    for entry in history if isinstance(history, list) else []:
        name = _str(entry.get("displayName")) if isinstance(entry, dict) else None
        if name and (name.startswith(("macOS", "Mac OS X", "OS X")) or name.endswith(" Update")):
            installs.append({"name": name, "version": _str(entry.get("displayVersion")), "time": _ns(entry.get("date")),
                             "process": _str(entry.get("processName"))})
    login = _plist(volume, disk, _live(index, LOGIN_WINDOW), notes)
    login = login if isinstance(login, dict) else {}
    if not version:
        notes.append(f"no {SYSTEM_VERSION}: the system volume is not part of this one (a Data volume alone?); the "
                     "version is not known from it")
    return [{"system": "macos", "artifact": SYSTEM_VERSION if version else PREFERENCES,
             "product": _str(version.get("ProductName")),
             "version": _str(version.get("ProductUserVisibleVersion")) or _str(version.get("ProductVersion")),
             "build": _str(version.get("ProductBuildVersion")), **_names(prefs),
             "model": _str(prefs.get("Model")) if isinstance(prefs, dict) else None,
             "setup_done": setup["btime"] if setup is not None else None,
             "os_installs": installs, "last_user": _str(login.get("lastUserName")),
             "notes": notes}]


def _policy(record: dict, notes: list, name: str) -> dict:
    """A user's accountPolicyData: creation, last password change, failed logins."""
    raw = record.get("accountPolicyData")
    raw = raw[0] if isinstance(raw, list) and raw else raw
    if not isinstance(raw, (bytes, bytearray)):
        return {}
    try:
        data = plists.loads(bytes(raw))
    except Exception as exc:
        notes.append(f"{name}: accountPolicyData not read: {type(exc).__name__}")
        return {}
    if not isinstance(data, dict):
        return {}
    return {"created": _ns(data.get("creationTime")), "password_set": _ns(data.get("passwordLastSetTime")),
            "failed_logins": _int(data.get("failedLoginCount")),
            "last_failed_login": _ns(data.get("failedLoginTimestamp"))}


def _hash_kinds(record: dict) -> list[str]:
    """The kinds of password hash an account holds, from authentication_authority's ShadowHash entry; the hashes
    themselves (ShadowHashData) are never read out."""
    for item in record.get("authentication_authority") or []:
        if isinstance(item, str) and item.startswith(";ShadowHash;"):
            listed = item.partition("HASHLIST:<")[2].partition(">")[0]
            return [k for k in listed.split(",") if k] if listed else ["ShadowHash"]
    return []


def _containing(groups: list, nesting: list[set]) -> list[int]:
    """For each group, the groups an account in it is also in, as a bitset over `groups`: itself, and every group
    nesting it to any depth. Worked out once for all accounts, a strongly connected component at a time (Tarjan,
    without recursion), so it costs the nesting edges once, and a nesting loop shares one set (the commit security
    reviews of 834437fa and 6c351aa5: a walk per account multiplied the edges by the accounts)."""
    n = len(groups)
    order, low, on_stack, stack, component = [-1] * n, [0] * n, [False] * n, [], [-1] * n
    closures: list[int] = []
    counter = 0
    for root in range(n):
        if order[root] != -1:
            continue
        work = [(root, iter(nesting[root]))]
        order[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on_stack[root] = True
        while work:
            node, outers = work[-1]
            advanced = False
            for outer in outers:
                if order[outer] == -1:
                    order[outer] = low[outer] = counter
                    counter += 1
                    stack.append(outer)
                    on_stack[outer] = True
                    work.append((outer, iter(nesting[outer])))
                    advanced = True
                    break
                if on_stack[outer]:
                    low[node] = min(low[node], order[outer])
            if advanced:
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[node])
            if low[node] == order[node]:        # a component, emitted after every component it reaches
                members = []
                while True:
                    top = stack.pop()
                    on_stack[top] = False
                    component[top] = len(closures)
                    members.append(top)
                    if top == node:
                        break
                bits = 0
                for member in members:
                    bits |= 1 << member
                for member in members:
                    for outer in nesting[member]:
                        if component[outer] != len(closures):
                            bits |= closures[component[outer]]
                closures.append(bits)
    return [closures[component[i]] for i in range(n)]


def find_accounts(volume, disk, index) -> list[dict]:
    """The local accounts and groups of the macOS on the volume: [] when it has no local directory."""
    if _live(index, DSLOCAL) is None:
        return []
    notes: list = []
    user_rows, gone_users = _children(index, DSLOCAL + "/users", MAX_RECORDS, notes)
    users = []
    for row in user_rows:
        if not row["name"].endswith(".plist"):
            continue
        record = _plist(volume, disk, row, notes)
        if not isinstance(record, dict):
            if record is not None:
                notes.append(f"{row['path']}: not a directory record (no dictionary): not read")
            continue
        # cut to what is shown at once: a record holds the account's picture (700 KB on the test Mac), and 2,000 of
        # them held to the end was gigabytes (the commit security review of 0c1b764a)
        name = _first(record, "name") or row["name"][:-6]
        uid, gid = _int(_first(record, "uid")), _int(_first(record, "gid"))
        authority = [a for a in record.get("authentication_authority") or [] if isinstance(a, str)]
        users.append({
            "name": name, "aliases": [n for n in (record.get("name") or [])[1:] if isinstance(n, str)],
            "uid": uid, "gid": gid, "primary_group": None,
            "real_name": _first(record, "realname"), "home": _first(record, "home"), "shell": _first(record, "shell"),
            "generated_uid": _first(record, "generateduid"),
            "service": uid is not None and uid < SERVICE_ACCOUNT_UID and uid != 0 or name.startswith("_"),
            "hidden": _first(record, "IsHidden") in ("1", "YES", "true"),
            "password_hashes": _hash_kinds(record), "secure_token": ";SecureToken;" in authority,
            "disabled": any(a.startswith(";DisabledUser;") for a in authority),
            "hint": _first(record, "hint"), "groups": [], "groups_direct": [],
            "file": row["path"], "file_written": row["mtime"], **_policy(record, notes, name)})
        del record
    # Every entry of a group naming one of these accounts is kept; the others (a directory server's users, names
    # since removed) are listed up to MAX_OTHER_MEMBERS and counted, so no cap can hide an account's membership
    # (the commit security review of 6c351aa5)
    account_names = {u["name"] for u in users}
    account_guids = {u["generated_uid"] for u in users if u["generated_uid"]}
    group_rows, gone_groups = _children(index, DSLOCAL + "/groups", MAX_RECORDS, notes)
    group_rows = [r for r in group_rows if r["name"].endswith(".plist")]
    # the groups' own GeneratedUIDs first, so that of each group's nestedgroups only the entries naming a group here
    # are kept (the commit security review of 0c1b764a: every list held whole until all were read)
    group_guids = set()
    for row in group_rows:
        record = _plist(volume, disk, row, [])
        if isinstance(record, dict) and _first(record, "generateduid"):
            group_guids.add(_first(record, "generateduid"))
    groups = []
    for row in group_rows:
        record = _plist(volume, disk, row, notes)
        if not isinstance(record, dict):
            if record is not None:
                notes.append(f"{row['path']}: not a directory record (no dictionary): not read")
            continue
        names = list(dict.fromkeys(u for u in record.get("users") or [] if isinstance(u, str)))
        uids = list(dict.fromkeys(u for u in record.get("groupmembers") or [] if isinstance(u, str)))
        others = [u for u in names if u not in account_names]
        other_uids = [u for u in uids if u not in account_guids]
        if len(others) > MAX_OTHER_MEMBERS:
            notes.append(f"{row['path']}: {len(others)} names that are no local account: the first "
                         f"{MAX_OTHER_MEMBERS} listed (other_users), the rest counted")
        nested = {u for u in record.get("nestedgroups") or [] if isinstance(u, str)}
        known = sorted(nested & group_guids)
        groups.append({"name": _first(record, "name") or row["name"][:-6], "gid": _int(_first(record, "gid")),
                       "users": [u for u in names if u in account_names],
                       "member_uids": [u for u in uids if u in account_guids],
                       "other_users": others[:MAX_OTHER_MEMBERS], "other_users_count": len(others),
                       "other_member_uids_count": len(other_uids),
                       "nested": known, "nested_unknown_count": len(nested) - len(known),
                       "generated_uid": _first(record, "generateduid"), "file": row["path"]})
        del record, names, uids, others, other_uids, nested
    by_guid: dict = {}
    for i, g in enumerate(groups):
        if g["generated_uid"]:
            by_guid.setdefault(g["generated_uid"], []).append(i)
    nesting: list[set] = [set() for _ in groups]       # a group: the groups that nest it (only groups that are here)
    for outer, g in enumerate(groups):
        for inner_guid in g["nested"]:
            for inner in by_guid.get(inner_guid, ()):
                nesting[inner].add(outer)
    containing = _containing(groups, nesting)
    named: dict = {}            # an account name or GeneratedUID: the groups that list it
    for i, g in enumerate(groups):
        for member in g["users"] + g["member_uids"]:
            named.setdefault(member, set()).add(i)
    by_gid: dict = {}
    for i, g in enumerate(groups):
        if g["gid"] is not None:
            by_gid.setdefault(g["gid"], []).append(i)
    built_in = 0
    for uid in BUILT_IN:
        for i in by_guid.get(uid, ()):
            built_in |= containing[i]

    def names_of(bits: int) -> list[str]:
        return sorted({groups[i]["name"] for i in range(len(groups)) if bits >> i & 1})

    for user in users:
        name, guid, gid = user["name"], user["generated_uid"], user["gid"]
        direct = named.get(name, set()) | (named.get(guid, set()) if guid else set())
        # as `id` gives them: the groups naming it or its GeneratedUID, its primary group, the built-in everyone and
        # localaccounts (they name no one; opendirectoryd puts each local account in them), and every group nesting
        # one of those, through any depth
        bits = built_in
        for i in list(direct) + by_gid.get(gid, []):
            bits |= containing[i]
        user["primary_group"] = groups[by_gid[gid][0]]["name"] if by_gid.get(gid) else None
        user["groups"] = names_of(bits)
        user["groups_direct"] = sorted({groups[i]["name"] for i in direct})
    deleted = [r["path"] for r in gone_users + gone_groups if r["name"].endswith(".plist")]
    if deleted:
        notes.append(f"{len(deleted)} deleted record file(s) in the local directory (an account or group removed; "
                     "read where their data still is with cat --deleted): " + ", ".join(deleted[:20])
                     + (" and more" if len(deleted) > 20 else ""))
    return [{"system": "macos", "artifact": DSLOCAL, "users": users, "groups": groups, "deleted_records": deleted,
             "notes": notes}]


def _service(service_id: str, service: dict) -> dict:
    interface = service.get("Interface") if isinstance(service.get("Interface"), dict) else {}
    ipv4 = service.get("IPv4") if isinstance(service.get("IPv4"), dict) else {}
    ipv6 = service.get("IPv6") if isinstance(service.get("IPv6"), dict) else {}
    dns = service.get("DNS") if isinstance(service.get("DNS"), dict) else {}

    def strings(d, key):
        return [v for v in d.get(key) or [] if isinstance(v, str)]
    return {"id": service_id, "name": _str(service.get("UserDefinedName")) or _str(interface.get("UserDefinedName")),
            "device": _str(interface.get("DeviceName")), "type": _str(interface.get("Type")),
            "hardware": _str(interface.get("Hardware")), "hidden": interface.get("HiddenConfiguration") is True,
            "ipv4": _str(ipv4.get("ConfigMethod")), "ipv4_addresses": strings(ipv4, "Addresses"),
            "ipv4_masks": strings(ipv4, "SubnetMasks"), "ipv4_router": _str(ipv4.get("Router")),
            "ipv6": _str(ipv6.get("ConfigMethod")), "ipv6_addresses": strings(ipv6, "Addresses"),
            "dns": strings(dns, "ServerAddresses"), "search": strings(dns, "SearchDomains")}


UNCHECKED_WIFI = ("Wi-Fi networks: the names are checked against networksetup on a real Mac (macOS 27.2.1); the times, "
                  "access points, places and private MAC addresses are read by key name and not checked against an "
                  "Apple tool (none shows them); the keys under `more` are named by Apple's CoreWiFi and given as the "
                  "type found")
UNCHECKED_WIFI_COUNTS = ("Wi-Fi counts: com.apple.wifi.message-tracer.plist's network names are checked against "
                         "networksetup on a real Mac (macOS 27.2.1), which wrote joins only; the counts, and the roams "
                         "and failed joins osxripper and MARS read (documented to macOS 11), are not checked against an "
                         "Apple tool; a name macOS shortened (over 24 bytes) is given as its start ... its end")
WIFI_KEYS = {"SSID", "SSIDString", "SupportedSecurityTypes", "SecurityType", "AddedAt", "UpdatedAt", "JoinedByUserAt",
             "JoinedBySystemAt", "LastDiscoveredAt", "LastConnected", "LastAutoJoinAt", "LastManualJoinAt",
             "AddReason", "HiddenNetwork", "PossiblyHiddenNetwork", "PersonalHotspot", "Disabled",
             "TemporarilyDisabled", "Captive", "BSSList", "BSSIDHistory", "ChannelHistory", "__OSSpecific__",
             # what macOS 27.2.1 writes beside them (checked on a real Mac: research log 102)
             "Hidden", "CaptiveProfile", "AutoJoinDisabled", "Public", "Moving", "ManagedByMDM",
             "CachedPrivateMACAddress", "CachedPrivateMACAddressUpdatedAt", "LastDisconnectTimestamp",
             "LastDisconnectReason", "PasspointDisplayName", "PasspointDomain", "PasspointNAIRealmList",
             "SystemMode", "JoinedBySystemAtWeek", "is2GHzBssPresent", "BrokenBackhaulState",
             "BrokenBackhaulStateUdatedAt", "CachedNetworkID", "PayloadUUID", "PrivateMACAddressEvaluatedAt",
             "UserPreferredNetworkNames", "SeamlessSSIDList", "CollocatedGroup", "RoamingProfileType"}
# The other keys Apple's CoreWiFi (CWFNetworkProfile) names for a network record, by their names only: their types
# were not seen on a real Mac, so each is given as the type found (_plain), never assumed (research log 102).
WIFI_MORE_KEYS = (
    # where the network came from
    "AddedByVersion", "RemovedAt", "RemovedByVersion", "ReceivedFromDeviceAt", "ReceivedFromDeviceID",
    "ReceivedFromDeviceName", "ReceivedFromDeviceFlags", "BundleID", "PayloadIdentifier",
    "PayloadIdentifierTelemetryApproved", "WalletIdentifier", "CarPlayNetwork", "CarPlayUUID", "ExpirationDate",
    "SIMIdentifiers",
    # places and use
    "NetworkOfInterestHomeState", "NetworkOfInterestHomeStateUpdatedAt", "NetworkOfInterestWorkState",
    "NetworkOfInterestWorkStateUpdatedAt", "LocationOfInterestType", "NetworkAtLocationOfInterestType",
    "TotalNetworkUsage", "LowDataMode", "DiscoveredDevices", "HomeForceFixDate",
    # joining
    "NetworkDisabledUntilDate", "DisableAutojoinUntilFirstUserJoin", "PasswordSharingDisabled", "WasHiddenBefore",
    "PotentiallyCaptive", "PotentiallyMoving", "PublicAirPlayNetwork", "ProminentDisplay", "NearbyShareableStatus",
    "Standalone6G", "Was6GHzOnlyAt", "Was6GHzOnlyAtWeek", "Disable6EMode", "Disable6EModeTimestamp",
    "TransitionDisabledFlags", "NetworkGroupID", "NetworkGroupPriority", "NANServiceID", "BlueAtlasNetwork",
    "SSIDHarvestStatus", "OTASystemInfoBeaconProbeList",
    # quality, as macOS judged it
    "NetworkQualityDate", "NetworkQualityResponsiveness", "QualityScore", "HighQuality", "LowQuality",
    "PopularityScore", "HighPopularity", "LowPopularity", "DNSFailures", "TCPGood", "DeploymentIssues",
    "DNSHeuristicsFailureStateInfo", "DNSHeuristicsFilteredNetwork", "FilteredNetwork",
    # privacy
    "PrivateMACAddressModeUserSetting", "PrivateMACAddressModeUserSettingUpdatedAt",
    "PrivateMACAddressModeConfigurationProfileSetting", "PrivateMACAddressEvaluationState", "PrivacyProxyEnabled",
    "PrivacyProxyBlockedReason",
    # Passpoint and enterprise (EAP) settings: a dictionary is given by its key names only
    "PasspointAccountName", "PasspointHomeOperatorNetwork", "PasspointProvisionedNetwork", "PasspointRCList",
    "PasspointSPRoamingEnabled", "PasspointCellularNetworkInfo", "UserPreferredPasspointDomains", "EAPProfile",
    "EAPClientConfiguration", "AcceptEAPTypes", "InnerAcceptEAPTypes", "TLSTrustedServerNames",
    "TLSCertificateIsRequired", "EAPSIMAKAEncryptedIdentityEnabled", "WEPSubtype", "WAPISubtype",
)
WIFI_MORE_SET = frozenset(WIFI_MORE_KEYS)
MAX_WIFI_TEXT = 256             # characters of one text value given in `more`
MAX_WIFI_LIST = 20              # items of one list value given in `more` (all are counted)


def _ssid(value, key: str) -> tuple[str | None, str | None]:
    """(name, hex): a network's SSID as text, with its bytes in hex when they are not UTF-8 (an SSID is any 32
    bytes). Without an SSID value, the name is taken from the key: wifi.ssid.HEX, wifi.ssid.<HE X> or
    wifi.network.ssid.NAME."""
    if isinstance(value, (bytes, bytearray)):
        try:
            return bytes(value).decode("utf-8"), None
        except UnicodeDecodeError:
            return bytes(value).decode("utf-8", "backslashreplace"), bytes(value).hex()
    if isinstance(value, str):
        return value, None
    for prefix in ("wifi.network.ssid.", "wifi.ssid."):
        if key.startswith(prefix):
            rest = key[len(prefix):]
            if prefix == "wifi.ssid.":
                try:
                    return _ssid(bytes.fromhex(rest.strip("<>").replace(" ", "")), "")
                except ValueError:
                    pass
            return rest, None
    return None, None


def _flag(value) -> bool | None:
    return value if isinstance(value, bool) else None


def _security(value):
    if isinstance(value, (str, int)) and not isinstance(value, bool):
        return value
    if isinstance(value, list):
        return [v for v in value if isinstance(v, (str, int)) and not isinstance(v, bool)] or None
    return None


def _list(value) -> list:
    return value if isinstance(value, list) else []


def _real(value) -> float | None:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _scalar(value):
    """A plist value that is not a list or a dictionary, as JSON: (type, value)."""
    if isinstance(value, bool):
        return "flag", value
    if isinstance(value, (int, float)):
        return "number", value
    if isinstance(value, datetime):
        return "time", _ns(value)
    if isinstance(value, str):
        return "text", value[:MAX_WIFI_TEXT]
    if isinstance(value, (bytes, bytearray)):
        return "bytes", bytes(value[:64]).hex()
    return type(value).__name__[:32], None


def _plain(value) -> dict:
    """{"type", "value"[, "count"]}: a value of a key whose type was not seen on a real Mac, as it is found. A list
    gives its first items that are not lists or dictionaries; a dictionary gives only its key names."""
    if isinstance(value, list):
        return {"type": "list", "count": len(value),
                "value": [_scalar(v)[1] for v in value[:MAX_WIFI_LIST] if not isinstance(v, (list, dict))]}
    if isinstance(value, dict):
        return {"type": "dictionary", "count": len(value),
                "value": sorted(str(k)[:64] for k in itertools.islice(value, MAX_WIFI_LIST))}
    kind, plain = _scalar(value)
    return {"type": kind, "value": plain}


def _ipv4(value) -> str | None:
    """A DHCP server identifier: four bytes of an IPv4 address (as MARS reads it)."""
    if isinstance(value, (bytes, bytearray)) and len(value) == 4:
        return ".".join(str(b) for b in value)
    return bytes(value[:64]).hex() if isinstance(value, (bytes, bytearray)) else _str(value)


def _wifi_network(key: str, net: dict, source: str, budget: list) -> dict:
    """One remembered network, from either file. `budget` ([n]) is the entries the file may still list."""
    # The SSID's own bytes first (the newer file's SSID; the older file's SSID too, beside its SSIDString text)
    name, raw = _ssid(net.get("SSID") if net.get("SSID") is not None else net.get("SSIDString"), key)
    specific = net.get("__OSSpecific__") if isinstance(net.get("__OSSpecific__"), dict) else {}
    # Each list is cut at the cap before anything is built from it, and counted by its length: a binary plist can
    # point every network at one shared list of any length (the commit security review of e71c43d8). `budget` is
    # what is left of the whole file's allowance, shared by every network in it.
    listed, located, joined = _list(net.get("BSSList")), _list(net.get("BSSIDHistory")), \
        _list(specific.get("BSSIDList"))
    channel_lists = (_list(net.get("ChannelHistory")), _list(specific.get("ChannelHistory")))
    room = min(MAX_BSS, max(budget[0], 0))
    bss, history, channels = [], [], []
    for item in listed[:room]:
        if isinstance(item, dict):
            where = item.get("Location") if isinstance(item.get("Location"), dict) else {}
            bss.append({"bssid": _str(item.get("BSSID")), "last_associated": _ns(item.get("LastAssociatedAt")),
                        "latitude": _real(where.get("LocationLatitude")),
                        "longitude": _real(where.get("LocationLongitude")),
                        "location_accuracy": _real(where.get("LocationAccuracy")),
                        "location_time": _ns(where.get("LocationTimestamp")), "channel": _int(item.get("Channel")),
                        "channel_flags": _int(item.get("ChannelFlags")),
                        "dhcp_server": _ipv4(item.get("DHCPServerID")),
                        "dhcpv6_server": bytes(item["DHCPv6ServerID"][:64]).hex()
                        if isinstance(item.get("DHCPv6ServerID"), (bytes, bytearray)) else None,
                        "ipv4_signature": (_str(item.get("IPv4NetworkSignature")) or "")[:MAX_WIFI_TEXT] or None,
                        "ipv6_signature": (_str(item.get("IPv6NetworkSignature")) or "")[:MAX_WIFI_TEXT] or None,
                        "awdl_time": _ns(item.get("AWDLRealTimeModeTimestamp"))})
    for item in located[:max(room - len(listed), 0)]:
        if isinstance(item, dict):            # the older file: an access point and when it was joined
            bss.append({"bssid": _str(item.get("BSSID")), "last_associated": _ns(item.get("Timestamp")),
                        "latitude": None, "longitude": None, "location_accuracy": None, "location_time": None,
                        "channel": None, "channel_flags": None, "dhcp_server": None, "dhcpv6_server": None,
                        "ipv4_signature": None, "ipv6_signature": None, "awdl_time": None})
    for item in joined[:room]:
        if isinstance(item, dict) and _str(item.get("LEAKY_AP_BSSID")):
            history.append(item["LEAKY_AP_BSSID"])
    for item in [*channel_lists[0][:room], *channel_lists[1][:room]][:room]:
        if isinstance(item, dict):
            channels.append({"channel": _int(item.get("Channel")), "time": _ns(item.get("Timestamp"))})
    preferred_names = net.get("UserPreferredNetworkNames") if isinstance(net.get("UserPreferredNetworkNames"),
                                                                         dict) else {}
    seamless = _list(net.get("SeamlessSSIDList"))
    collocated = _list(specific.get("CollocatedGroup", net.get("CollocatedGroup")))
    more_room = max(min(MAX_BSS, budget[0] - len(bss) - len(history) - len(channels)), 0)
    user_preferred = [{"name": str(k)[:MAX_WIFI_TEXT], "time": _ns(v)}
                      for k, v in itertools.islice(preferred_names.items(), more_room)]
    seamless_ssids = [(_ssid(v[:64], "")[0] or "")[:MAX_WIFI_TEXT] for v in seamless[:more_room]
                      if isinstance(v, (bytes, bytearray, str))]
    # CollocatedGroup: the keys of other networks at the same place (WiFiCheck decodes them so)
    collocated_names = [(_ssid(None, v[:MAX_WIFI_TEXT])[0] or v)[:MAX_WIFI_TEXT] for v in collocated[:more_room]
                        if isinstance(v, str)]
    budget[0] -= len(bss) + len(history) + len(channels) + len(user_preferred) + len(seamless_ssids) + \
        len(collocated_names)
    # `more` shares the file's allowance too: a binary plist can point every network's keys at one long list
    more = []
    for k in WIFI_MORE_KEYS:
        if k in net and budget[0] > 0:
            item = {"key": k, **_plain(net[k])}
            budget[0] -= 1 + (len(item["value"]) if isinstance(item["value"], list) else 0)
            more.append(item)
    # CaptiveProfile: in __OSSpecific__ as mac_apt documents it, at the top level on macOS 27.2.1
    captive = next((c for c in (specific.get("CaptiveProfile"), net.get("CaptiveProfile")) if isinstance(c, dict)), {})
    realms = _list(net.get("PasspointNAIRealmList"))
    passpoint = None
    if any(k in net for k in ("PasspointDisplayName", "PasspointDomain", "PasspointNAIRealmList")):
        # a Passpoint (Hotspot 2.0) profile: no SSID of its own; networksetup does not list it
        passpoint = {"display_name": _str(net.get("PasspointDisplayName")), "domain": _str(net.get("PasspointDomain")),
                     "realms": [r for r in realms[:MAX_BSS] if isinstance(r, str)], "realms_count": len(realms)}
    return {"name": name, "ssid_hex": raw, "key": key, "file": source,
            "security": _security(net.get("SupportedSecurityTypes", net.get("SecurityType"))),
            "added": _ns(net.get("AddedAt")), "updated": _ns(net.get("UpdatedAt")),
            "joined_by_user": _ns(net.get("JoinedByUserAt")), "joined_by_system": _ns(net.get("JoinedBySystemAt")),
            "last_connected": _ns(net.get("LastConnected")), "last_auto_join": _ns(net.get("LastAutoJoinAt")),
            "last_manual_join": _ns(net.get("LastManualJoinAt")), "last_discovered": _ns(net.get("LastDiscoveredAt")),
            "add_reason": _str(net.get("AddReason")),
            "hidden": _flag(net.get("HiddenNetwork", net.get("Hidden"))),
            "possibly_hidden": _flag(net.get("PossiblyHiddenNetwork")),
            "personal_hotspot": _flag(net.get("PersonalHotspot")),
            "captive": _flag(captive.get("CaptiveNetwork")) if captive else _flag(net.get("Captive")),
            "captive_login": _ns(captive.get("CaptiveWebSheetLoginDate")),
            "disabled": _flag(net.get("Disabled")), "auto_join_disabled": _flag(net.get("AutoJoinDisabled")),
            "public": _flag(net.get("Public")), "moving": _flag(net.get("Moving")),
            "managed_by_mdm": _flag(net.get("ManagedByMDM")),
            "private_mac": _str(net.get("CachedPrivateMACAddress")),
            "private_mac_updated": _ns(net.get("CachedPrivateMACAddressUpdatedAt")),
            "last_disconnect": _ns(net.get("LastDisconnectTimestamp")),
            "last_disconnect_reason": _int(net.get("LastDisconnectReason")), "passpoint": passpoint,
            "system_mode": _flag(net.get("SystemMode")), "joined_by_system_week": _int(net.get("JoinedBySystemAtWeek")),
            "two_ghz_seen": _flag(net.get("is2GHzBssPresent")),
            "broken_backhaul": _str(net.get("BrokenBackhaulState")),
            "broken_backhaul_updated": _ns(net.get("BrokenBackhaulStateUdatedAt")),   # sic: Apple's spelling
            "network_id": bytes(net["CachedNetworkID"][:64]).hex()
            if isinstance(net.get("CachedNetworkID"), (bytes, bytearray)) else None,
            "profile_uuid": _str(net.get("PayloadUUID")),
            "private_mac_evaluated": _ns(net.get("PrivateMACAddressEvaluatedAt")),
            "roaming_profile": _str(specific.get("RoamingProfileType", net.get("RoamingProfileType"))),
            "user_preferred_names": user_preferred, "user_preferred_names_count": len(preferred_names),
            "seamless_ssids": seamless_ssids, "seamless_ssids_count": len(seamless),
            "collocated": collocated_names, "collocated_count": len(collocated),
            "more": more,
            "temporarily_disabled": _flag(specific.get("TemporarilyDisabled", net.get("TemporarilyDisabled"))),
            "preferred": None, "same_record_as": None, "from_update_history": False, "archived": None,
            "archived_version": None,
            "access_points": bss, "access_points_count": len(listed) + len(located),
            "other_bssids": history, "other_bssids_count": len(joined),
            "channels": channels, "channels_count": len(channel_lists[0]) + len(channel_lists[1]),
            "keys_not_read": sorted(k[:64] for k in itertools.islice(net, MAX_WIFI_KEYS)
                                    if isinstance(k, str) and k not in WIFI_KEYS and k not in WIFI_MORE_SET)[:50]}


def _utc_text(ns: int) -> str:
    import datetime

    try:
        return datetime.datetime.fromtimestamp(ns // 10**9, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError, OSError):
        return f"{ns} ns since 1970"


def _airport_entries(plist: dict) -> tuple[list, list]:
    """(key, network) entries and PreferredOrder of the older list, or of an earlier version of it."""
    known, remembered = plist.get("KnownNetworks"), plist.get("RememberedNetworks")
    if isinstance(known, dict):
        entries = list(known.items())
    elif isinstance(remembered, list):          # Mac OS X 10.9 and before
        entries = [("", item) for item in remembered]
    else:
        entries = []
    order = plist.get("PreferredOrder")
    return entries, [k for k in order if isinstance(k, str)] if isinstance(order, list) else []


# The older list's own settings (seen on macOS 27.2.1). The private address keys are key material: only their size.
WIFI_SETTINGS = (("RememberJoinedNetworks", "remember_joined"), ("RequireAdminIBSS", "admin_for_computer_to_computer"),
                 ("RequireAdminNetworkChange", "admin_for_network_change"),
                 ("RequireAdminPowerToggle", "admin_for_power"), ("PowerEnabled", "power"),
                 ("AutoHotspotMode", "auto_hotspot"), ("PrivateMACAddressModeSystemSetting", "private_mac_mode"),
                 ("DeviceUUID", "device_uuid"), ("Version", "version"), ("Counter", "counter"))
WIFI_KEY_MATERIAL = ("PrivateMACAddressDeviceKey", "PrivateMACAddressRotationKey")


def _wifi_settings(plist: dict) -> dict:
    out = {}
    for key, name in WIFI_SETTINGS:
        if key in plist:
            out[name] = _plain(plist[key])["value"]
    for key in WIFI_KEY_MATERIAL:
        if key in plist:
            value = plist[key]
            out[key] = {"present": True, "size": len(value) if isinstance(value, (bytes, bytearray, str)) else None}
    if "PrivateMACAddressRotationKeyTimestamp" in plist:
        out["private_mac_rotation_key_time"] = _ns(plist["PrivateMACAddressRotationKeyTimestamp"])
    return out


_NSDATA = re.compile(r"\{length = (\d{1,6}), bytes = 0x([0-9a-f ]*?)( \.\.\. ([0-9a-f ]*?))? ?\}")


def _ssid_token(key) -> dict:
    """A message tracer map's key as {name, length, partial, hex}. macOS 27.2.1 writes an SSID as the description
    of its bytes, `{length = N, bytes = 0x4578...}`; for more than 24 bytes that description keeps only the first 16
    and the last 8, with ` ... ` between them, so the name is `partial`. Older Macs wrote `<4578 ...>` (osxripper
    and MARS read it so). Anything else is given as text."""
    text = str(key)[:MAX_WIFI_TEXT]                 # an SSID is at most 32 bytes: 64 hex digits and spaces
    found = _NSDATA.fullmatch(text)
    try:
        if found:
            head = bytes.fromhex(found[2].replace(" ", ""))
            tail = bytes.fromhex((found[4] or "").replace(" ", ""))
            partial = found[3] is not None
            if partial:
                name = head.decode("utf-8", "backslashreplace") + " ... " + tail.decode("utf-8", "backslashreplace")
                return {"name": name[:MAX_WIFI_TEXT], "length": int(found[1]), "partial": True,
                        "hex": head.hex() + "..." + tail.hex()}
            name, hexed = _ssid(head, "")
            return {"name": (name or "")[:MAX_WIFI_TEXT], "length": int(found[1]), "partial": False, "hex": hexed}
        if text.startswith("<") and text.endswith(">"):
            raw = bytes.fromhex(text[1:-1].replace(" ", ""))
            name, hexed = _ssid(raw, "")
            return {"name": (name or "")[:MAX_WIFI_TEXT], "length": len(raw), "partial": False, "hex": hexed}
    except ValueError:
        pass
    return {"name": text, "length": None, "partial": False, "hex": None}


def _message_tracer(plist: dict) -> dict:
    """Counts by network: associations (and Apple-internal ones), roams and failed joins."""
    rows: dict = {}
    for key, field in (("AssociationSSIDMap", "associations"), ("InternalAssociationSSIDMap", "internal_associations"),
                       ("RoamSSIDMap", "roams"), ("FailedJoinSSIDMap", "failed_joins")):
        mapping = plist.get(key) if isinstance(plist.get(key), dict) else {}
        for ssid, count in itertools.islice(mapping.items(), MAX_NETWORKS):
            token = _ssid_token(ssid)
            row = rows.setdefault((token["name"], token["partial"], token["hex"]),
                                  {**token, "associations": None, "internal_associations": None, "roams": None,
                                   "failed_joins": None})
            row[field] = _int(count)
    pending = plist.get("PendingList")
    return {"counts": list(rows.values()), "last_submitted": _ns(plist.get("LastSubmissionTimestamp")),
            "pending": len(pending) if isinstance(pending, list) else 0,
            "keys": sorted(str(k)[:64] for k in itertools.islice(plist, 50))}


def _wifi(volume, disk, index, notes: list, settings: dict | None = None) -> tuple[list, list]:
    """(networks, files read): the remembered Wi-Fi networks of both lists, the newer first. `settings`, when given,
    gets the older list's settings."""
    networks, read = [], []
    for path in (WIFI_KNOWN, AIRPORT, AIRPORT_BACKUP):
        row = _live(index, path)
        plist = _plist(volume, disk, row, notes)
        if row is None:
            continue
        if not isinstance(plist, dict):
            if plist is not None:
                notes.append(f"{row['path']}: not a dictionary: not read")
            continue
        read.append(row["path"])
        if path == AIRPORT and settings is not None:
            settings.update(_wifi_settings(plist))
        if path == WIFI_KNOWN:
            lists = [(list(plist.items()), [], None, None)]
        else:
            # the list, then each earlier version UpdateHistory keeps (its Previous, archived when the file was
            # upgraded to a newer format, at its Timestamp: mac_apt reads them so too)
            lists = [(*_airport_entries(plist), None, None)]
            updates = plist.get("UpdateHistory")
            updates = updates if isinstance(updates, list) else []
            if len(updates) > MAX_HISTORY:
                notes.append(f"{row['path']}: UpdateHistory holds {len(updates)} earlier versions of the list: the "
                             f"first {MAX_HISTORY} are read")
            for item in updates[:MAX_HISTORY]:
                previous = item.get("Previous") if isinstance(item, dict) else None
                if isinstance(previous, dict) and previous:
                    lists.append((*_airport_entries(previous), _ns(item.get("Timestamp")) or 0,
                                  _int(previous.get("Version"))))
        listed, budget, seen, repeated = 0, [MAX_WIFI_ITEMS], {}, 0
        for entries, order, archived, version in lists:
            found = [(str(k), v) for k, v in entries if isinstance(v, dict)]
            what = row["path"] if archived is None else f"{row['path']} (an earlier version in its UpdateHistory)"
            if len(found) < len(entries):
                notes.append(f"{what}: {len(entries) - len(found)} entries are not networks: not read")
            room = max(0, MAX_NETWORKS - listed)        # one cap for the file, its earlier versions included
            if len(found) > room:
                notes.append(f"{what}: {len(found)} networks: only the first {room} are listed (at most "
                             f"{MAX_NETWORKS} from one file)")
            rank = {k: i + 1 for i, k in reversed(list(enumerate(order)))}
            before = len(networks)
            for key, net in found[:room]:
                listed += 1
                first = seen.get(id(net))
                if first is not None:
                    # One record under several keys (a binary plist can share objects). Every key is still its own
                    # row, never left out (the commit security review of 7e3534f7); its lists are the first key's,
                    # said by count only, so nothing is built again.
                    repeated += 1
                    name, raw = _ssid(net.get("SSID") if net.get("SSID") is not None else net.get("SSIDString"), key)
                    network = {**first, "name": name, "ssid_hex": raw, "key": key, "same_record_as": first["key"],
                               "access_points": [], "other_bssids": [], "channels": [], "user_preferred_names": [],
                               "seamless_ssids": [], "collocated": []}
                else:
                    network = _wifi_network(key, net, row["path"], budget)
                    seen[id(net)] = network
                network["preferred"] = rank.get(key)
                network["from_update_history"] = archived is not None
                network["archived"], network["archived_version"] = archived or None, version
                networks.append(network)
            if archived is not None:
                notes.append(f"{row['path']}: an earlier version of the list (version {version}, archived "
                             f"{_utc_text(archived) if archived else 'at no time given'}) in its UpdateHistory: "
                             f"{len(networks) - before} network(s), each with archived set")
        if repeated:
            notes.append(f"{row['path']}: {repeated} keys share another network's record: each is listed, its access "
                         f"points and channels with the first")
        if budget[0] <= 0:
            notes.append(f"{row['path']}: more than {MAX_WIFI_ITEMS} access points and channels: the networks "
                         f"after that list theirs as counts only")
    if networks:
        notes.append(UNCHECKED_WIFI)
    return networks, read


def find_network(volume, disk, index) -> list[dict]:
    """The network settings of the macOS on the volume: [] when it has none of their files."""
    prefs_row, interfaces_row = _live(index, PREFERENCES), _live(index, INTERFACES)
    lease_rows, _ = _children(index, LEASES, MAX_LEASES, [])
    if prefs_row is None and interfaces_row is None and not lease_rows and \
            all(_live(index, p) is None for p in (WIFI_KNOWN, AIRPORT, AIRPORT_BACKUP, MESSAGE_TRACER)):
        return []
    notes: list = []
    prefs = _plist(volume, disk, prefs_row, notes)
    prefs = prefs if isinstance(prefs, dict) else {}
    services_all = prefs.get("NetworkServices") if isinstance(prefs.get("NetworkServices"), dict) else {}
    order: list = []
    current = _str(prefs.get("CurrentSet")) or ""
    sets = prefs.get("Sets") if isinstance(prefs.get("Sets"), dict) else {}
    chosen = sets.get(current.rpartition("/")[2]) if isinstance(sets.get(current.rpartition("/")[2]), dict) else {}
    try:
        order = [s for s in chosen["Network"]["Global"]["IPv4"]["ServiceOrder"] if isinstance(s, str)]
    except (KeyError, TypeError):
        order = []
    ids = [s for s in order if s in services_all] + sorted(s for s in services_all if s not in order)
    services = [_service(s, services_all[s]) for s in ids if isinstance(services_all[s], dict)]
    interfaces = []
    listed = _plist(volume, disk, interfaces_row, notes)
    for item in (listed.get("Interfaces") or []) if isinstance(listed, dict) else []:
        if not isinstance(item, dict):
            continue
        info = item.get("SCNetworkInterfaceInfo") if isinstance(item.get("SCNetworkInterfaceInfo"), dict) else {}
        interfaces.append({"device": _str(item.get("BSD Name")), "mac": _mac(item.get("IOMACAddress")),
                           "name": _str(info.get("UserDefinedName")), "type": _str(item.get("SCNetworkInterfaceType")),
                           "builtin": item.get("IOBuiltin") is True, "hidden": item.get("HiddenConfiguration") is True})
    leases = []
    for row in lease_rows:
        if row["kind"] != "file" or not row["name"].endswith(".plist"):
            continue
        lease = _plist(volume, disk, row, notes)
        if not isinstance(lease, dict):
            continue
        start, length = _ns(lease.get("LeaseStartDate")), _int(lease.get("LeaseLength"))
        leases.append({"interface": row["name"][:-6].partition("-")[0], "address": _str(lease.get("IPAddress")),
                       "start": start, "length": length,
                       "end": start + length * 1_000_000_000 if start is not None and length is not None else None,
                       "router": _str(lease.get("RouterIPAddress")), "router_mac": _mac(lease.get("RouterHardwareAddress")),
                       "file": row["path"]})
    wifi_settings: dict = {}
    wifi, wifi_files = _wifi(volume, disk, index, notes, wifi_settings)
    tracer_row = _live(index, MESSAGE_TRACER)
    tracer = _plist(volume, disk, tracer_row, notes)
    wifi_counts = None
    if isinstance(tracer, dict):
        wifi_counts = {"file": MESSAGE_TRACER, **_message_tracer(tracer)}
        notes.append(UNCHECKED_WIFI_COUNTS)
    artifact = PREFERENCES if prefs_row is not None else INTERFACES if interfaces_row is not None else \
        (wifi_files[0] if wifi_files else LEASES)
    return [{"system": "macos", "artifact": artifact, **_names(prefs), "services": services,
             "interfaces": interfaces, "leases": leases, "wifi": wifi, "wifi_files": wifi_files,
             "wifi_settings": wifi_settings, "wifi_counts": wifi_counts, "notes": notes}]
