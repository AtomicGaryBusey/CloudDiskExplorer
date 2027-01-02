"""A Linux root's network settings, from its own files (for `network`, beside Windows' SYSTEM hive):

- the host name: /etc/hostname (Debian, systemd), HOSTNAME= in /etc/sysconfig/network (Red Hat), /etc/HOSTNAME (SUSE);
- interfaces as configured: Debian's /etc/network/interfaces and interfaces.d/* (`iface NAME FAMILY METHOD` and the
  options under it), Red Hat's /etc/sysconfig/network-scripts/ifcfg-* (KEY=VALUE), NetworkManager's keyfiles in
  /etc/NetworkManager/system-connections (INI), systemd-networkd's .network files (INI). netplan's YAML
  (/etc/netplan/*.yaml) and systemd-networkd's .netdev and .link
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

from . import bounded, unixtext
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
SECRET_WORD = re.compile(r"(?i)(?:key|psk|pmk|pass|secret|token|cred|auth|wpa|wep|cak|login|cookie|aead"
                         r"|(?<![A-Za-z0-9])enc(?![A-Za-z0-9])"
                         # -uUSER:PASSWORD. From a word's first -u alone, which has all that a later one has: from each, a long
                         # word of them took the square of its length (the commit security review of 903274f0)
                         r"|(?<!\S)(?>\S*?-u)\S+[:,%]\S|-u \S+[:,%]\S|--user(?:name)?[ =]\S|(?<![A-Za-z0-9])-p\S|://[^/\s:@]*:[^/\s@]+@)")
NOT_SECRET = re.compile(r"(?i)authorized_keys2?")


PLAIN_PROGRAM = re.compile(r"^[\w./+~$-]{1,300}$")      # ~ and $HOME name a place, and hold no value
PLAIN_PATH = re.compile(r"^/[\w./+-]{1,300}$")
SEGMENTS = re.compile(r"\|\||&&|[;|&\n`]|\$\(")       # where sh begins another command
WRAPPERS = {"exec", "sh", "bash", "dash", "env", "nohup", "sudo", "eval", "command", "-c", "nice", "setsid"}
MAX_HOOK = 4096                 # characters of one hook kept (a line of interfaces(5) has no limit of its own)
MAX_HOOKS = 16 * 1024           # of every hook of one kind of an interface, joined
CUT = " ... (cut here: read the file with cat)"


def _unquoted(command: str) -> str:
    """A command as sh reads its words: quotes and backslashes taken out (k''ey and ke\\y are `key`)."""
    return re.sub(r"['\"\\]", "", command)


def _commands(command: str) -> list[str]:
    """A command line cut where sh begins another command, outside quotes only: inside them a `;` is text, and the
    word after it would be shown as a program (`--pass 'a; hunter2'`)."""
    found, start, quote, at = [], 0, "", 0
    while at < len(command):
        char = command[at]
        if char == "\\" and quote != "'":
            at += 2
            continue
        if quote:
            quote = "" if char == quote else quote
        elif char in "'\"":
            quote = char
        else:
            hit = SEGMENTS.match(command, at)
            if hit:
                found.append(command[start:at])
                start = at = hit.end()
                continue
        at += 1
    found.append(command[start:])
    return found


def hook_shown(command: str) -> str:
    """A hook's command that may name a key or a password, as it is shown: the program of every command in it, and
    nothing of their arguments but the plain absolute paths among them. Assignments before a program (VAR=value)
    are named with their values masked, as a value can be the secret; a program is given only when it is a plain
    path (letters, digits, . / + - _ ~ $), since any other first word can hold one too (the commit security review
    of a8fe9d0: `up PSK=... /bin/x` showed the key as the "program").

    Every command, not the first alone: `/bin/true && /tmp/x --key k`, `exec /tmp/x`, and `sh -c '/tmp/x'` showed a
    harmless program and called the planted one an argument (the adversarial review of 2026-11-12). A word that is
    a plain absolute path is a program or a file, and is shown, except right after a word that names a secret."""
    parts, withheld = [], 0
    for segment in _commands(command):
        words = _unquoted(segment).split()
        if not words:
            continue
        names = []
        while words and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0]) and len(names) < 8:
            names.append(words.pop(0).split("=", 1)[0][:64] + "=(not shown)")
        shown = list(names)
        if words:
            if PLAIN_PROGRAM.match(words[0]):
                shown.append(words[0])
            else:
                shown.append("(a program not shown: not a plain path)")
            before = words[0]
            for word in words[1:]:
                if (PLAIN_PATH.match(word) or word in WRAPPERS) and not SECRET_WORD.search(before):
                    shown.append(word)
                else:
                    withheld += 1
                before = word
        parts.append(" ".join(shown))
        if len(parts) >= 32:
            parts.append("(more commands not shown)")
            break
    return (" ; ".join(parts) + f" ({withheld} argument(s) not shown: they may name a key or password; read the "
                                f"file with cat)")


def names_a_secret(command: str) -> bool:
    """Whether a hook's command names a key or a password by SECRET_WORD (a word list: not complete), read as sh
    reads it (quotes and backslashes out)."""
    return SECRET_WORD.search(NOT_SECRET.sub(" ", _unquoted(command))) is not None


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
    return unixtext.text(data[:MAX_FILE])


def parse_interfaces(text: str, source: str) -> list[dict]:
    """Debian's interfaces(5): one dict per `iface` stanza, with its options and whether `auto` or `allow-hotplug`
    brings it up."""
    found, current = [], None
    auto: set = set()
    held = ""               # a line ending in a backslash goes on in the next (interfaces(5))
    dropped = False         # a continued line past MAX_LINE: the rest of it is not read as settings of its own
    # ifupdown ends a line at a newline only: splitlines() also broke at a form feed, a vertical tab, U+2028 and
    # the like, and the rest of a hook's line (its key) became a setting's name, which is shown (the adversarial
    # review of 2026-11-12)
    lines = [raw.rstrip("\r") for raw in text.split("\n")]
    for number, raw in enumerate(lines + [""], 1):      # (one more turn: a line continued to the file's end is read)
        last = number > len(lines)
        if not last and raw.lstrip().startswith("#"):
            continue        # a comment is a line that begins with #: skipped whole, a continuation mark in it too
        if not last and raw.endswith("\\"):                # the line's very last character
            if len(held) < MAX_LINE:
                held += raw[:-1] + " "
            else:
                dropped = True
            continue
        line, held = (held + ("" if dropped else raw)).strip(), ""
        cut, dropped = dropped, False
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
        elif current is not None and words[0] in HOOKS:
            # hooks are kept past the cap on settings, each one, and a cut is marked: 64 settings before a hook, or
            # four long hooks before it, left a planted one out with nothing said (the same review)
            command = " ".join(words[1:])
            # the whole command is looked at before it is cut: a naming word past the cut showed the key before it
            value = hook_shown(command) if names_a_secret(command) else command
            if len(value) > MAX_HOOK or cut:
                value = value[:MAX_HOOK] + CUT
            before = current["options"].get(words[0])       # a hook can be given more than once: all are kept
            if before and len(before) + len(value) > MAX_HOOKS:
                value = before if before.endswith(CUT) else before + " ;" + CUT
            elif before:
                value = f"{before} ; {value}"
            current["options"][words[0]] = value
        elif current is not None:
            options = current["options"]
            # a setting's name is shown, so it must look like one: anything else is counted, not named
            name = words[0] if re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", words[0]) else "(settings whose names are not shown)"
            if name not in options and sum(1 for key in options if key not in HOOKS) >= 64:
                name = "(more settings not shown)"
            if name.startswith("("):
                options[name] = str(int(options.get(name) or 0) + 1)
            else:
                options[name] = " ".join(words[1:])[:500] if IFACE_SHOWN.match(name) else NOT_SHOWN
    for item in found:
        options = item["options"]
        item.update(address=options.get("address"), netmask=options.get("netmask"), gateway=options.get("gateway"),
                    dns=options.get("dns-nameservers"), mac=options.get("hwaddress"),
                    at_boot=item["name"] in auto)
    return found


def parse_ifcfg(text: str, source: str) -> dict | None:
    """Red Hat's ifcfg-NAME: KEY=VALUE lines, as one interface."""
    values = {}
    for raw in unixtext.lines(text):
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


# The canonical setting names older NetworkManager versions wrote as section names, which its keyfile reader still
# takes: read as their short names, so their MAC address and SSID are not lost (the engineering review's D-428)
KEYFILE_SECTION_ALIASES = {"802-3-ethernet": "ethernet", "802-11-wireless": "wifi",
                           "802-11-wireless-security": "wifi-security"}


def parse_keyfile(text: str, source: str) -> dict | None:
    """A NetworkManager keyfile (INI): its connection's interface, method and addresses. A Wi-Fi key (psk) and other
    secrets are never kept."""
    section, values = None, {}
    for raw in unixtext.lines(text):
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].lower()
            section = KEYFILE_SECTION_ALIASES.get(section, section)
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


# systemd-networkd's .network settings shown with their values: the ones that name or address an interface. Any other
# is named with its value not shown, as elsewhere, free text such as Description too (a .network file holds no key as
# a rule; a .netdev does: WireGuard's
# PrivateKey and PresharedKey, MACsec's keys, which is why .netdev files are named and not read)
NETWORKD_SHOWN = re.compile(r"^(?:match\.(?:name|macaddress|type|driver|path)|network\.(?:dhcp|address|gateway|dns|"
                            r"domains|ntp|bridge|bond|vlan|ipforward|linklocaladdressing|ipv6acceptra)|"
                            r"address\.(?:address|peer|label)|route\.(?:gateway|destination|metric)|"
                            r"link\.(?:mtubytes|macaddress|requiredforonline)|dhcp\.(?:usedns|usehostname|hostname|"
                            r"routemetric)|dhcpv4\.(?:usedns|usehostname|hostname|routemetric))$")


def parse_networkd(text: str, source: str) -> dict | None:
    """A systemd-networkd .network file (systemd.network(5): INI, a setting may be given more than once): the
    interface it matches, whether it takes DHCP, its addresses, gateway and DNS. None when it has no [Match] or
    [Network] section (not a .network file's shape)."""
    section, values = None, {}
    for raw in unixtext.systemd_lines(text):
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
        elif "=" in line and not line.startswith(("#", ";")) and section:
            key, _, value = line.partition("=")
            name = f"{section}.{key.strip().lower()}"
            if not re.fullmatch(r"[a-z0-9]{1,32}\.[a-z0-9]{1,48}", name):
                name = "(settings whose names are not shown)"       # a name that is no setting's can hold anything
            if name in values or len(values) < 256:
                values.setdefault(name, []).append(value.strip()[:300])
    if not any(k.startswith(("match.", "network.")) for k in values):
        return None

    def first(key):
        return (values.get(key) or [None])[0]

    def every(*keys):
        found = [v for key in keys for v in values.get(key, []) if v]
        return ", ".join(found[:16]) or None
    dhcp = (first("network.dhcp") or "").lower()
    addresses = every("network.address", "address.address")
    kept = {k: (", ".join(v[:16])[:500] if NETWORKD_SHOWN.match(k) else NOT_SHOWN) if not k.startswith("(")
            else str(len(v)) for k, v in values.items()}
    return {"name": every("match.name") or every("match.macaddress") or "(any interface: no Name in [Match])",
            "family": "inet", "method": "dhcp" if dhcp in ("yes", "true", "ipv4", "ipv6", "both", "1", "on") else
            "static" if addresses else None, "source": source, "line": None, "address": addresses, "netmask": None,
            "gateway": every("network.gateway", "route.gateway"), "dns": every("network.dns"),
            "mac": every("match.macaddress", "link.macaddress"), "at_boot": True, "options": kept}


def _lease_time(value: str) -> str | None:
    """dhclient's `W YYYY/MM/DD HH:MM:SS` (UTC), `epoch N`, or `never`, as ISO 8601 UTC; None for anything else."""
    value = value.strip()
    try:
        if value.startswith("epoch "):
            when = bounded.utc(int(value[6:]))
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
        body = "\n".join(line.split("#", 1)[0] for line in unixtext.lines(block.group(1)))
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
    for raw in unixtext.lines(text)[:200]:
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
            host_name, host_from = unixtext.lines(text.strip())[0][:255], path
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
    not_parsed = []
    for folder in ("/etc/systemd/network", "/usr/lib/systemd/network", "/lib/systemd/network", "/run/systemd/network"):
        for row in _children(index, folder, notes):
            if row["kind"] != "file":
                continue
            if row["name"].endswith(".network"):        # systemd-networkd: read (INI)
                text = _text(volume, disk, row, notes)
                found = parsed(parse_networkd, text, row) if text else None
                if found:
                    interfaces.append(found)
            elif row["name"].endswith((".netdev", ".link")) and folder == "/etc/systemd/network":
                not_parsed.append(row["path"])          # a .netdev can hold a WireGuard or MACsec key: named only
    not_parsed += [row["path"] for row in _children(index, "/etc/netplan", notes)
                   if row["kind"] == "file" and row["name"].endswith((".yaml", ".yml"))]
    if not_parsed:
        notes.append("not parsed here (netplan's YAML; systemd-networkd's .netdev and .link files, of which a "
                     ".netdev can hold a key); read them with cat: " + ", ".join(not_parsed[:20]))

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
    for line in unixtext.lines(text or ""):      # a line at a time, each pattern on its own: nothing to backtrack over
        if len(line) > MAX_LINE or len(names) >= MAX_INTERFACES:
            continue
        mac, name = UDEV_MAC.search(line), UDEV_NAME.search(line)
        if mac and name:
            names.append({"name": name[1], "mac": mac[1].lower()})

    resolvers, search = [], None
    text = _text(volume, disk, _live(index, "/etc/resolv.conf"), notes)
    for raw in unixtext.lines(text or ""):
        words = raw.split("#", 1)[0].split()
        if len(words) >= 2 and words[0] == "nameserver" and len(resolvers) < 16:
            resolvers.append(words[1][:64])
        elif len(words) >= 2 and words[0] in ("search", "domain"):
            search = " ".join(words[1:])[:300]
    hosts = []
    text = _text(volume, disk, _live(index, "/etc/hosts"), notes)
    for number, raw in enumerate(unixtext.lines(text or ""), 1):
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
