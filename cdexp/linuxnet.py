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
SECRET_WORD = re.compile(r"(?i)(key|psk|pass|secret|credential|token)")
# Option names that hold a key or a password (wpa-psk, wireless-key, WPA_PSK, KEY1, password ...): never kept
SECRET_NAME = re.compile(r"(?i)(psk|pass(?:word|phrase)?|secret|private[-_]?key|wep|(?:^|[-_.])key\d*$|pin$|"
                         r"identity|credential)")


def _live(index, path: str):
    rows = [row for row in index.lookup_all(path) if not row["deleted"]]
    return rows[0] if rows else None


def _children(index, folder: str) -> list:
    row = _live(index, folder)
    if row is None or row["kind"] != "dir":
        return []
    found = [r for r in index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND parent_path = ? ORDER BY name "
                                         "LIMIT ?", (row["path"], MAX_FILES + 1))]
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
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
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
            # a Wi-Fi key in the file (wpa-psk, wireless-key) is never kept: only that the option is there
            value = " ".join(words[1:])[:500]
            if SECRET_NAME.search(words[0]):
                value = "(not shown: a key or password)"
            elif words[0] in HOOKS and SECRET_WORD.search(value):
                # a hook's command can carry a key (up iwconfig wlan0 key s:...): that it is there, not its text
                # (the commit security review of a6fed61)
                value = "(not shown: a command that names a key or password; read the file with cat)"
            current["options"][words[0]] = value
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
        line = raw.split("#", 1)[0].strip()
        key, eq, value = line.partition("=")
        if eq and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key) and len(values) < 128:
            values[key.upper()] = "(not shown: a key or password)" if SECRET_NAME.search(key) \
                else value.strip().strip("\"'")[:500]
    name = values.get("DEVICE") or values.get("NAME")
    if not name:
        return None
    return {"name": name, "family": "inet", "method": (values.get("BOOTPROTO") or "none").lower(), "source": source,
            "line": None, "address": values.get("IPADDR") or values.get("IPADDR0"),
            "netmask": values.get("NETMASK") or values.get("PREFIX"), "gateway": values.get("GATEWAY"),
            "dns": " ".join(filter(None, (values.get("DNS1"), values.get("DNS2")))) or None,
            "mac": values.get("HWADDR") or values.get("MACADDR"),
            "at_boot": (values.get("ONBOOT") or "").lower() == "yes", "options": values}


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
    # no key of a secrets section (vpn-secrets, 802-1x secrets ...), whatever its name (the review of a6fed61)
    kept = {k: v for k, v in values.items() if not k.split(".", 1)[0].endswith("-secrets")
            and not SECRET_NAME.search(k.split(".", 1)[1])}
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
        for statement in block.group(1).split(";"):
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
                elif name == "dhcp-lease-time" and value.isdigit() and len(value) < 11:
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

    interfaces: list = []
    sources = [_live(index, "/etc/network/interfaces")] + _children(index, "/etc/network/interfaces.d")
    for row in sources:
        text = _text(volume, disk, row, notes) if row is not None and row["kind"] == "file" else None
        if text:
            interfaces += parse_interfaces(text, row["path"])
    for row in _children(index, "/etc/sysconfig/network-scripts"):
        if row["kind"] == "file" and row["name"].startswith("ifcfg-") and not row["name"].endswith((".bak", ".orig",
                                                                                                    ".rpmsave", "~")):
            text = _text(volume, disk, row, notes)
            found = parse_ifcfg(text, row["path"]) if text else None
            if found:
                interfaces.append(found)
    for row in _children(index, "/etc/NetworkManager/system-connections"):
        if row["kind"] == "file":
            text = _text(volume, disk, row, notes)
            found = parse_keyfile(text, row["path"]) if text else None
            if found:
                interfaces.append(found)
    not_parsed = [row["path"] for folder in ("/etc/netplan", "/etc/systemd/network")
                  for row in _children(index, folder) if row["kind"] == "file"
                  and row["name"].endswith((".yaml", ".yml", ".network"))]
    if not_parsed:
        notes.append("not parsed here (netplan's YAML, systemd-networkd's files); read them with cat: "
                     + ", ".join(not_parsed[:20]))

    leases: list = []
    for folder in LEASE_FOLDERS:
        for row in _children(index, folder):
            if row["kind"] == "file" and LEASE_NAME.match(row["name"]):
                text = _text(volume, disk, row, notes, tail=True)
                if text:
                    leases += parse_leases(text, row["path"])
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
