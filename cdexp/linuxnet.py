"""A Linux root's network settings, from its own files (for `network`, beside Windows' SYSTEM hive):

- the host name: /etc/hostname (Debian, systemd), HOSTNAME= in /etc/sysconfig/network (Red Hat), /etc/HOSTNAME (SUSE);
- interfaces as configured: Debian's /etc/network/interfaces and interfaces.d/* (`iface NAME FAMILY METHOD` and the
  options under it), Red Hat's /etc/sysconfig/network-scripts/ifcfg-* (KEY=VALUE), NetworkManager's keyfiles in
  /etc/NetworkManager/system-connections (INI). netplan's YAML (/etc/netplan/*.yaml) and systemd-networkd's .network
  files are named, not parsed;
- DHCP leases, which say what addresses the machine actually had and when: dhclient's lease files in /var/lib/dhcp,
  /var/lib/dhclient and /var/lib/NetworkManager (`lease { ... }` blocks; renew, rebind and expire are written in UTC,
  as `W YYYY/MM/DD HH:MM:SS`, by dhclient's default; a server's time zone can differ and `epoch N` is read too). A
  lease's start is not written: it is expire less dhcp-lease-time;
- resolvers and static hosts: /etc/resolv.conf (often a symlink into /run, which a disk image does not hold: said)
  and /etc/hosts;
- interface names by MAC: udev's /etc/udev/rules.d/70-persistent-net.rules.

Every file is evidence: sizes are capped, every list is bounded, and a line in no known form is left out, never
guessed at.
"""

from __future__ import annotations

import datetime
import re

from . import files

MAX_FILE = 1 << 20              # a configuration file, or the part of a lease file read (its end: the newest leases)
MAX_FILES = 64                  # files read from one folder
MAX_LEASES = 2000               # leases kept (the newest, as the files end with them)
MAX_INTERFACES = 256
MAX_HOSTS = 500
LEASE_FOLDERS = ("/var/lib/dhcp", "/var/lib/dhcp3", "/var/lib/dhclient", "/var/lib/NetworkManager")
LEASE_NAME = re.compile(r"(?i)^(?:dhclient.*\.leases?|.*\.lease)$")
LEASE_TIME = re.compile(r"^\d \d{4}/\d\d/\d\d \d\d:\d\d:\d\d$")
UDEV_MAC = re.compile(r'ATTR\{address\}=="([0-9A-Fa-f:]{17})"')
UDEV_NAME = re.compile(r'\bNAME="([^"]{1,32})"')
MAX_LINE = 4096                 # a rule line longer than this is not one udev wrote
HOOKS = ("pre-up", "up", "post-up", "pre-down", "down", "post-down")
# A hook's command is shown as written (it is where a planted command would be) unless it names a key or a password
# by any of these words. This is a word list, so it is not complete: the docs say so.
# The stems are matched anywhere in a word (api_key, --auth-token, wpa_passphrase): whole-word matching let those
# through (the commit security review of 6215081). `enc` alone is a word (iwconfig's), and a user:password pair is
# matched by its shape (-u NAME:PW, NAME:PW@host). authorized_keys is taken out first: a hook that writes it names
# no key, and is the line an examiner most needs to see.
SECRET_WORD = re.compile(r"(?i)(?:key|psk|pass|secret|token|cred|auth|wpa|wep|cak|login|(?<![A-Za-z0-9])enc(?![A-Za-z0-9])"
                         r"|-u[ =]?\S+:\S|--user(?:name)?[ =]\S|://[^/\s:@]+:[^/\s@]+@)")
NOT_SECRET = re.compile(r"(?i)authorized_keys2?")


PLAIN_PROGRAM = re.compile(r"^[\w./+-]{1,300}$")


def hook_shown(command: str) -> str:
    """A hook's command that may name a key or a password, as it is shown: the program it runs, and nothing of
    its arguments. Assignments before the program (VAR=value) are named with their values masked, as a value can be
    the secret; and the program is given only when it is a plain path (letters, digits, . / + - _), since any other
    first word can hold one too (the commit security review of a8fe9d0: `up PSK=... /bin/x` showed the key as the
    "program")."""
    words = command.split()
    names = []
    while words and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0]) and len(names) < 8:
        names.append(words.pop(0).split("=", 1)[0][:64] + "=(not shown)")
    program = words[0] if words and PLAIN_PROGRAM.match(words[0]) else None
    shown = " ".join(names + [program]) if program else " ".join(names)
    rest = ("its arguments are not shown" if program else
            "the command is not shown (its first word is not a plain program path)")
    return f"{shown + ' ' if shown else ''}({rest}: they may name a key or password; read the file with cat)"


def names_a_secret(command: str) -> bool:
    """Whether a hook's command names a key or a password by SECRET_WORD (a word list: not complete)."""
    return SECRET_WORD.search(NOT_SECRET.sub(" ", command)) is not None
NOT_SHOWN = "(not shown: not a setting known to hold no key or password; read the file with cat)"
# Settings are kept by name, from lists of the ones known to hold no key or password; any other is named and not
# shown. A list of secret names was tried first and missed wireless-enc, a key on a continuation line, a hook naming a
# key by another word, and a keyfile's [macsec] mka-cak (the adversarial review of 2026-11-12).
IFACE_SHOWN = re.compile(r"^(?:address|netmask|gateway|broadcast|network|pointopoint|metric|mtu|hwaddress|hostname|"
                         r"dns-(?:nameservers?|search|domain)|slaves|provider|bridge[_-]\w+|bond[_-]\w+|vlan[_-]raw[_-]device|"
                         r"wpa-(?:ssid|driver|ap-scan|scan-ssid|key-mgmt|proto|pairwise|group|conf|roam|iface)|"
                         r"wireless-(?:essid|mode|channel|ap|freq|rate|power)|accept_ra|autoconf|privext|scope|"
                         r"leasehours|leasetime|vendor|client|media|ttl|local|endpoint|mode)$")
IFCFG_SHOWN = re.compile(r"^(?:DEVICE|NAME|TYPE|UUID|BOOTPROTO|ONBOOT|HOTPLUG|IPADDR\d*|NETMASK\d*|PREFIX\d*|"
                         r"GATEWAY\d*|BROADCAST|NETWORK|DNS\d+|DOMAIN|SEARCH|PEERDNS|PEERROUTES|DEFROUTE|HWADDR|"
                         r"MACADDR|MTU|ESSID|MODE|CHANNEL|KEY_MGMT|NM_CONTROLLED|USERCTL|ZONE|BRIDGE|MASTER|SLAVE|"
                         r"VLAN|VLAN_ID|PHYSDEV|BONDING_OPTS|BONDING_MASTER|ETHTOOL_OPTS|LINKDELAY|METRIC|ONPARENT|"
                         r"DHCPV6C|GATEWAYDEV|SRCADDR|IPV6INIT|IPV6ADDR|IPV6ADDR_SECONDARIES|IPV6_AUTOCONF|"
                         r"IPV6_DEFROUTE|IPV6_FAILURE_FATAL|IPV6_PEERDNS|IPV6_PEERROUTES|IPV6_DEFAULTGW|"
                         r"IPV6_ADDR_GEN_MODE|IPV6_PRIVACY|IPV6FORWARDING|IPV6_MTU|"
                         r"IPV4_FAILURE_FATAL|PROXY_METHOD|BROWSER_ONLY|DHCP_HOSTNAME|STP|DELAY)$")
KEYFILE_SHOWN = re.compile(r"^(?:connection\.(?:id|uuid|type|interface-name|autoconnect|autoconnect-priority|"
                           r"timestamp|permissions|zone|master|slave-type|metered|stable-id)|"
                           r"ipv[46]\.(?:method|address\d*|addresses|gateway|dns|dns-search|dns-priority|routes|"
                           r"route\d*|route-metric|never-default|may-fail|ignore-auto-dns|ignore-auto-routes|"
                           r"dhcp-hostname|dhcp-client-id|addr-gen-mode|ip6-privacy)|proxy\.(?:method|browser-only)|"
                           r"(?:ethernet|802-3-ethernet|wifi|802-11-wireless|bridge|bond|vlan)\."
                           r"(?:mac-address|cloned-mac-address|mtu|ssid|mode|bssid|band|channel|hidden|id|parent|"
                           r"interface-name|stp|auto-negotiate|duplex|speed)|"
                           r"(?:wifi-security|802-11-wireless-security)\.(?:key-mgmt|auth-alg|proto|pairwise|group)|"
                           r"vpn\.service-type)$")


def _live(index, path: str):
    rows = [row for row in index.lookup_all(path) if not row["deleted"]]
    return rows[0] if rows else None


def _children(index, folder: str, notes: list | None = None) -> list:
    row = _live(index, folder)
    if row is None or row["kind"] != "dir":
        return []
    found = [r for r in index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND parent_path = ? ORDER BY name "
                                         "LIMIT ?", (row["path"], MAX_FILES + 1))]
    if len(found) > MAX_FILES:      # said, never silent: files past the cap can be the ones that matter
        if notes is not None:
            notes.append(f"{row['path']}: more than {MAX_FILES} entries: only the first {MAX_FILES} by name are read")
        found = found[:MAX_FILES]
    return found


def _text(volume, disk, row, notes: list, tail: bool = False) -> str | None:
    """A file's text, at most MAX_FILE bytes (with `tail`, its last ones: a lease file's newest leases)."""
    if row is None:
        return None
    if row["kind"] == "symlink":
        notes.append(f"{row['path']} is a symbolic link to {row['link']}: not followed (under /run it is made at "
                     f"boot and is not in a disk image)")
        return None
    if row["kind"] != "file":
        return None
    size = row["size"] or 0
    try:
        if size > MAX_FILE:
            # only the part wanted is read, never the whole file (the commit security review of 4256777: a lease
            # file of gigabytes was read whole before it was cut)
            notes.append(f"{row['path']}: {size} bytes: only the {'last' if tail else 'first'} {MAX_FILE} read")
            data = b"".join(files.stream(volume, disk, row, start=size - MAX_FILE if tail else 0, length=MAX_FILE))
        else:
            data = b"".join(files.stream(volume, disk, row))
    except Exception as exc:
        notes.append(f"{row['path']}: not read: {str(exc)[:200]}")
        return None
    return data[:MAX_FILE].decode("utf-8", "replace")


def parse_interfaces(text: str, source: str) -> list[dict]:
    """Debian's interfaces(5): one dict per `iface` stanza, with its options and whether `auto` or `allow-hotplug`
    brings it up."""
    found, current = [], None
    auto: set = set()
    held = ""               # a line ending in a backslash goes on in the next (interfaces(5))
    lines = text.splitlines()
    for number, raw in enumerate(lines + [""], 1):      # (one more turn: a line continued to the file's end is read)
        last = number > len(lines)
        if not last and raw.lstrip().startswith("#"):
            continue        # a comment is a line that begins with #: skipped whole, a continuation mark in it too
        if not last and raw.endswith("\\") and len(held) < MAX_LINE:     # the line's very last character
            held += raw[:-1] + " "
            continue
        line, held = (held + raw).strip(), ""
        if not line:
            continue
        words = line.split()
        if words[0] in ("auto", "allow-auto", "allow-hotplug"):
            auto.update(words[1:])
            current = None
        elif words[0] == "iface" and len(words) >= 4:
            current = {"name": words[1], "family": words[2], "method": words[3], "source": source, "line": number,
                       "options": {}}
            found.append(current)
            if len(found) >= MAX_INTERFACES:
                break
        elif words[0] in ("source", "source-directory", "mapping"):
            current = None
        elif current is not None and len(current["options"]) < 64:
            value = " ".join(words[1:])[:500]
            if words[0] in HOOKS:
                if names_a_secret(value):
                    # a hook's command can carry a key (up iwconfig wlan0 key s:...). The program it runs is
                    # always shown, and only its arguments withheld: hiding the whole command let a planted one
                    # hide itself by naming a key (the commit security review of f3ab1c5)
                    value = hook_shown(value)
                before = current["options"].get(words[0])       # a hook can be given more than once: all are kept
                value = f"{before} ; {value}"[:2000] if before else value
            elif not IFACE_SHOWN.match(words[0]):
                value = NOT_SHOWN
            current["options"][words[0][:64]] = value
    for item in found:
        options = item["options"]
        item.update(address=options.get("address"), netmask=options.get("netmask"), gateway=options.get("gateway"),
                    dns=options.get("dns-nameservers"), mac=options.get("hwaddress"),
                    at_boot=item["name"] in auto)
    return found


def parse_ifcfg(text: str, source: str) -> dict | None:
    """Red Hat's ifcfg-NAME: KEY=VALUE lines, as one interface."""
    values = {}
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("#"):
            continue
        key, eq, value = line.partition("=")
        if eq and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key) and len(values) < 128:
            value = value.strip()
            if value and value[0] in "\"'" and value.find(value[0], 1) > 0:    # a quoted value, then a comment
                value = value[1:value.find(value[0], 1)]
            else:
                value = re.split(r"\s#", value, maxsplit=1)[0].strip()
            values[key.upper()] = value[:500] if IFCFG_SHOWN.match(key.upper()) else NOT_SHOWN
    name = values.get("DEVICE") or values.get("NAME")
    if not name:
        return None
    return {"name": name, "family": "inet", "method": (values.get("BOOTPROTO") or "none").lower(), "source": source,
            "line": None, "address": values.get("IPADDR") or values.get("IPADDR0"),
            "netmask": values.get("NETMASK") or values.get("PREFIX"), "gateway": values.get("GATEWAY"),
            "dns": " ".join(filter(None, (values.get("DNS1"), values.get("DNS2")))) or None,
            "mac": values.get("HWADDR") or values.get("MACADDR"),
            # ONBOOT defaults to yes: only "no" keeps an interface down at boot
            "at_boot": (values.get("ONBOOT") or "yes").lower() != "no", "options": values}


def parse_keyfile(text: str, source: str) -> dict | None:
    """A NetworkManager keyfile (INI): its connection's interface, method and addresses. A Wi-Fi key (psk) and other
    secrets are never kept."""
    section, values = None, {}
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].lower()
        elif "=" in line and not line.startswith(("#", ";")) and section and len(values) < 256:
            key, _, value = line.partition("=")
            values[f"{section}.{key.strip().lower()}"] = value.strip()[:500]
    if not any(k.startswith("connection.") for k in values):
        return None
    # only settings known to hold no key (KEYFILE_SHOWN); the rest are named, their values not shown
    kept = {k: (v if KEYFILE_SHOWN.match(k) else NOT_SHOWN) for k, v in values.items()}
    return {"name": values.get("connection.interface-name") or values.get("connection.id"), "family": "inet",
            "method": values.get("ipv4.method"), "source": source, "line": None,
            "address": values.get("ipv4.address1") or values.get("ipv4.addresses"), "netmask": None,
            "gateway": values.get("ipv4.gateway"), "dns": values.get("ipv4.dns"),
            "mac": values.get("ethernet.mac-address") or values.get("wifi.mac-address"),
            "at_boot": values.get("connection.autoconnect", "true").lower() != "false",
            "ssid": values.get("wifi.ssid"), "connection_type": values.get("connection.type"), "options": kept}


def _lease_time(value: str) -> str | None:
    """dhclient's `W YYYY/MM/DD HH:MM:SS` (UTC), `epoch N`, or `never`, as ISO 8601 UTC; None for anything else."""
    value = value.strip()
    try:
        if value.startswith("epoch "):
            when = datetime.datetime.fromtimestamp(int(value[6:]), datetime.timezone.utc)
        elif LEASE_TIME.match(value):
            when = datetime.datetime.strptime(value[2:], "%Y/%m/%d %H:%M:%S").replace(tzinfo=datetime.timezone.utc)
        else:
            return None
    except (ValueError, OverflowError, OSError):
        return None
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_leases(text: str, source: str) -> list[dict]:
    """dhclient.leases(5): one dict per `lease { ... }` block, in the file's order (oldest first)."""
    found = []
    for block in re.finditer(r"lease\s*\{([^{}]{0,8192})\}", text):
        lease = {"source": source, "interface": None, "address": None, "netmask": None, "routers": None, "dns": None,
                 "server": None, "domain": None, "host_name": None, "lease_seconds": None, "renew": None,
                 "rebind": None, "expire": None, "start": None}
        # a comment runs from # to the line's end (dhclient writes one after each `epoch N;` time)
        body = "\n".join(line.split("#", 1)[0] for line in block.group(1).splitlines())
        for statement in body.split(";"):
            words = statement.strip().split(None, 1)
            if len(words) != 2:
                continue
            key, value = words[0], words[1].strip()
            if key == "option":
                name, _, value = value.partition(" ")
                value = value.strip().strip('"')[:300]
                field = {"subnet-mask": "netmask", "routers": "routers", "domain-name-servers": "dns",
                         "dhcp-server-identifier": "server", "domain-name": "domain", "host-name": "host_name"}.get(name)
                if field:
                    lease[field] = value
                elif name == "dhcp-lease-time" and value.isascii() and value.isdigit() and len(value) < 11:
                    lease["lease_seconds"] = int(value)
            elif key == "interface":
                lease["interface"] = value.strip('"')[:64]
            elif key == "fixed-address":
                lease["address"] = value[:64]
            elif key in ("renew", "rebind", "expire"):
                lease[key] = _lease_time(value)
        if lease["expire"] and lease["lease_seconds"] is not None:
            # not written: the lease was given dhcp-lease-time before it expires
            try:
                end = datetime.datetime.strptime(lease["expire"], "%Y-%m-%dT%H:%M:%SZ")
                lease["start"] = (end - datetime.timedelta(seconds=lease["lease_seconds"])).strftime(
                    "%Y-%m-%dT%H:%M:%SZ")
            except (ValueError, OverflowError):
                pass
        if lease["address"]:
            found.append(lease)
    return found


def parse_internal_lease(text: str, source: str) -> list[dict]:
    """NetworkManager's own DHCP client's lease file (internal-UUID-IFACE.lease): KEY=VALUE lines, one lease, with
    no time in it (the file's own modified time is when it was written)."""
    values = {}
    for raw in text.splitlines()[:200]:
        key, eq, value = raw.strip().partition("=")
        if eq and key.isascii() and key.replace("_", "").isalnum():
            values[key.upper()] = value.strip()[:300]
    if not values.get("ADDRESS"):
        return []
    seconds = values.get("LIFETIME", "")
    named = re.match(r"^internal-[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}-(.{1,64})\.lease$",
                     source.rsplit("/", 1)[-1])
    interface = named[1] if named else None           # after the connection's UUID: an interface name can hold a -
    return [{"source": source, "interface": interface, "address": values["ADDRESS"][:64],
             "netmask": values.get("NETMASK"), "routers": values.get("ROUTER"), "dns": values.get("DNS"),
             "server": values.get("SERVER_ADDRESS"), "domain": values.get("DOMAINNAME"),
             "host_name": values.get("HOSTNAME"),
             "lease_seconds": int(seconds) if seconds.isascii() and seconds.isdigit() and len(seconds) < 11 else None,
             "renew": None, "rebind": None, "expire": None, "start": None}]


def find_network(volume, disk, index) -> list[dict]:
    """The network settings of a Linux root on the volume; [] when it has no /etc of one."""
    if all(_live(index, p) is None for p in ("/etc/hostname", "/etc/network/interfaces", "/etc/sysconfig/network",
                                             "/etc/passwd", "/etc/hosts", "/etc/HOSTNAME")):
        return []
    notes: list = []
    host_name, host_from = None, None
    for path in ("/etc/hostname", "/etc/HOSTNAME"):
        text = _text(volume, disk, _live(index, path), notes)
        if text and text.strip():
            host_name, host_from = text.strip().splitlines()[0][:255], path
            break
    if host_name is None:
        text = _text(volume, disk, _live(index, "/etc/sysconfig/network"), notes)
        match = re.search(r"(?m)^[ \t]*HOSTNAME[ \t]*=[ \t]*\"?([^\"\s#]+)", text or "")
        if match:
            host_name, host_from = match[1][:255], "/etc/sysconfig/network"

    def parsed(parse, text, row):
        """One file's parse: a failure is a note, and the other files are still read (the commit security review
        of ca8e3a8: an empty value raised, and the whole finding was lost)."""
        try:
            return parse(text, row["path"])
        except Exception as exc:
            notes.append(f"{row['path']}: not parsed: {type(exc).__name__}: {str(exc)[:200]}")
            return None

    interfaces: list = []
    sources = [_live(index, "/etc/network/interfaces")] + _children(index, "/etc/network/interfaces.d", notes)
    for row in sources:
        text = _text(volume, disk, row, notes) if row is not None and row["kind"] == "file" else None
        if text:
            interfaces += parsed(parse_interfaces, text, row) or []
    for row in _children(index, "/etc/sysconfig/network-scripts", notes):
        if row["kind"] == "file" and row["name"].startswith("ifcfg-") and not row["name"].endswith((".bak", ".orig",
                                                                                                    ".rpmsave", "~")):
            text = _text(volume, disk, row, notes)
            found = parsed(parse_ifcfg, text, row) if text else None
            if found:
                interfaces.append(found)
    for row in _children(index, "/etc/NetworkManager/system-connections", notes):
        if row["kind"] == "file":
            text = _text(volume, disk, row, notes)
            found = parsed(parse_keyfile, text, row) if text else None
            if found:
                interfaces.append(found)
    not_parsed = [row["path"] for folder in ("/etc/netplan", "/etc/systemd/network")
                  for row in _children(index, folder, notes) if row["kind"] == "file"
                  and row["name"].endswith((".yaml", ".yml", ".network"))]
    if not_parsed:
        notes.append("not parsed here (netplan's YAML, systemd-networkd's files); read them with cat: "
                     + ", ".join(not_parsed[:20]))

    leases: list = []
    for folder in LEASE_FOLDERS:
        for row in _children(index, folder, notes):
            if row["kind"] == "file" and LEASE_NAME.match(row["name"]):
                text = _text(volume, disk, row, notes, tail=True)
                if text:
                    got = parsed(parse_leases, text, row) or parsed(parse_internal_lease, text, row) or []
                    if not got and text.strip():
                        notes.append(f"{row['path']}: no lease read from it (not dhclient's lease blocks, nor "
                                     f"NetworkManager's KEY=VALUE form)")
                    leases += got
    if len(leases) > MAX_LEASES:
        notes.append(f"{len(leases)} leases: the last {MAX_LEASES} read are kept")
        leases = leases[-MAX_LEASES:]
    leases.sort(key=lambda lease: (lease["expire"] or "", lease["source"]))

    names = []          # interface names udev tied to a MAC address
    text = _text(volume, disk, _live(index, "/etc/udev/rules.d/70-persistent-net.rules"), notes)
    for line in (text or "").splitlines():      # a line at a time, each pattern on its own: nothing to backtrack over
        if len(line) > MAX_LINE or len(names) >= MAX_INTERFACES:
            continue
        mac, name = UDEV_MAC.search(line), UDEV_NAME.search(line)
        if mac and name:
            names.append({"name": name[1], "mac": mac[1].lower()})

    resolvers, search = [], None
    text = _text(volume, disk, _live(index, "/etc/resolv.conf"), notes)
    for raw in (text or "").splitlines():
        words = raw.split("#", 1)[0].split()
        if len(words) >= 2 and words[0] == "nameserver" and len(resolvers) < 16:
            resolvers.append(words[1][:64])
        elif len(words) >= 2 and words[0] in ("search", "domain"):
            search = " ".join(words[1:])[:300]
    hosts = []
    text = _text(volume, disk, _live(index, "/etc/hosts"), notes)
    for number, raw in enumerate((text or "").splitlines(), 1):
        words = raw.split("#", 1)[0].split()
        if len(words) >= 2 and len(hosts) < MAX_HOSTS:
            hosts.append({"address": words[0][:64], "names": [w[:255] for w in words[1:9]], "line": number})

    addresses = sorted({lease["address"] for lease in leases})
    notes.append("times are UTC, as dhclient writes them; a lease's start is its expiry less its dhcp-lease-time (it is "
                 "not written). Interfaces are the configuration files' (what was to happen at boot); leases are what "
                 "the DHCP client was given: the addresses the machine had")
    return [{"system": "linux", "artifact": host_from or "/etc", "location": None, "host_name": host_name,
             "host_name_from": host_from, "interfaces": interfaces[:MAX_INTERFACES], "interface_names": names,
             "leases": leases, "lease_addresses": addresses, "resolvers": resolvers, "search": search, "hosts": hosts,
             "notes": notes}]
