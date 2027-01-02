"""Windows accounts (SAM) and network settings (SYSTEM, SOFTWARE) decoded from hives (cdexp/winsys.py).

Hives come from tests/hivewriter.py, with values laid out as Windows lays them out; regipy's samparse plugin, an
independent reader, decodes the same SAM. The decoder was checked on real hives: NIST CFReDS's Hacking Case
(Windows XP: "Mr. Evil", 15 logons, last 2004-08-27 15:08:23 UTC), Digital Corpora's NPS 2011 Drug Traffic image
(Windows 7) and the Magnet Virtual Summit 2023 image (Windows 10, a Microsoft account); see docs/research-log.md.
"""

import json
import struct

import pytest

import hivewriter as hw
from cdexp import cli, winsys

DOMAIN = (2000478354, 688789844, 1708537768)          # the Hacking Case computer's SID
FT = 127380929034744736                                # 2004-08-27 15:08:23.474 UTC, Mr. Evil's last logon
NT_HASH = bytes(range(0xA0, 0xB0))                     # stands in for a password hash: must never be read


def _ns(filetime: int) -> int:
    return (filetime - 116444736000000000) * 100


def _sid(*subs: int, authority: int = 5) -> bytes:
    return bytes([1, len(subs)]) + authority.to_bytes(6, "big") + struct.pack(f"<{len(subs)}I", *subs)


def _f(rid: int, flags: int, last_logon=0, password_set=0, logons=0, bad=0, expires=0x7FFFFFFFFFFFFFFF) -> bytes:
    data = bytearray(0x50)
    struct.pack_into("<HH", data, 0, 2, 1)
    struct.pack_into("<5Q", data, 0x08, last_logon, 0, password_set, expires, 0)
    struct.pack_into("<I", data, 0x30, rid)
    struct.pack_into("<H", data, 0x38, flags)
    struct.pack_into("<HH", data, 0x40, bad, logons)
    return bytes(data)


def _v(**strings) -> bytes:
    """A V value: 17 (offset, length, 0) entries, then the data; entries 13 and 14 hold the password hashes."""
    fields = {"name": 1, "full_name": 2, "comment": 3, "profile_path": 9}
    header, body = bytearray(0xCC), bytearray()
    for field, text in strings.items():
        raw = text.encode("utf-16-le")
        struct.pack_into("<II", header, fields[field] * 12, len(body), len(raw))
        body += raw + bytes(-len(raw) % 4)
    struct.pack_into("<II", header, 14 * 12, len(body), len(NT_HASH))
    body += NT_HASH
    return bytes(header + body)


def _c(rid: int, name: str, members: list[bytes]) -> bytes:
    raw = name.encode("utf-16-le")
    header = bytearray(0x34)
    struct.pack_into("<I", header, 0, rid)
    struct.pack_into("<II", header, 0x10, 0, len(raw))
    struct.pack_into("<II", header, 0x1C, len(raw), 0)
    struct.pack_into("<I", header, 0x28, len(raw))
    struct.pack_into("<I", header, 0x30, len(members))
    return bytes(header) + raw + b"".join(members)


def _sam(rename: bool = False) -> bytes:
    root = hw.Key("ROOT")
    domains = root.key("SAM").key("Domains")
    account = domains.key("Account")
    account.value("V", hw.REG_BINARY, bytes(40) + _sid(21, *DOMAIN))
    users = account.key("Users")
    users.key("000001F4", FT).value("F", hw.REG_BINARY, _f(500, 0x0210, password_set=FT - 10 ** 12)) \
        .value("V", hw.REG_BINARY, _v(name="Administrator", comment="Built-in account"))
    evil = users.key("000003EB", FT)
    evil.value("F", hw.REG_BINARY, _f(1003, 0x0210, last_logon=FT, password_set=FT - 10 ** 13, logons=15))
    evil.value("V", hw.REG_BINARY, _v(name="Mr. Evil", full_name="Greg", profile_path="C:\\Users\\evil"))
    evil.value("UserPasswordHint", hw.REG_BINARY, "the usual".encode("utf-16-le"))
    ms = users.key("000003E9", FT)
    ms.value("F", hw.REG_BINARY, _f(1001, 0x0210, password_set=FT))
    ms.value("V", hw.REG_BINARY, _v(name="borch"))
    ms.value("InternetUserName", hw.REG_BINARY, "someone@example.com".encode("utf-16-le"))
    names = users.key("Names")
    names.key("Administrator", FT - 10 ** 12).value("", 500, b"")
    names.key("Mr. Evil" if not rename else "Greg", FT - 10 ** 13).value("", 1003, b"")
    names.key("borch").value("", 1001, b"")
    names.key("ghost").value("", 1010, b"")                    # a name with no account key
    aliases = domains.key("Builtin").key("Aliases")
    aliases.key("00000220").value("C", hw.REG_BINARY, _c(544, "Administrators", [
        _sid(21, *DOMAIN, 500), _sid(21, *DOMAIN, 1003)]))
    aliases.key("00000221").value("C", hw.REG_BINARY, _c(545, "Users", [_sid(4), _sid(11), _sid(21, *DOMAIN, 1001)]))
    return hw.hive(root)


def test_accounts_decode_names_sids_times_flags_and_groups():
    from cdexp import registry

    hive, _ = registry.open_hive(_sam())
    found = winsys.accounts(hive)
    assert found["machine_sid"] == "S-1-5-21-2000478354-688789844-1708537768"
    users = {u["rid"]: u for u in found["users"]}
    evil = users[1003]
    assert evil["name"] == "Mr. Evil" and evil["full_name"] == "Greg" and evil["profile_path"] == "C:\\Users\\evil"
    assert evil["sid"] == "S-1-5-21-2000478354-688789844-1708537768-1003"
    assert evil["last_logon"] == _ns(FT) and evil["logon_count"] == 15 and evil["account_expires"] is None
    assert evil["flag_names"] == ["normal account", "password does not expire"]
    assert evil["groups"] == ["Administrators"] and evil["password_hint"] == "the usual" and evil["notes"] == []
    assert users[500]["groups"] == ["Administrators"] and users[500]["comment"] == "Built-in account"
    assert users[1001]["microsoft_account"] == "someone@example.com" and users[1001]["groups"] == ["Users"]
    assert any("Microsoft account" in n for n in users[1001]["notes"])
    assert found["groups"][1]["members"][:2] == ["S-1-5-4", "S-1-5-11"]
    assert found["notes"] == ["the Names key lists 'ghost' (RID 1010) with no account key"]


def test_password_hashes_are_never_read():
    from cdexp import registry

    hive, _ = registry.open_hive(_sam())
    text = json.dumps(winsys.accounts(hive), default=str)
    assert NT_HASH.hex() not in text and NT_HASH.decode("latin-1") not in text


def test_a_renamed_account_shows_both_names():
    """The Names subkey and the V value can disagree (a rename, or an edited hive): both are shown, with a note."""
    from cdexp import registry

    hive, _ = registry.open_hive(_sam(rename=True))
    evil = next(u for u in winsys.accounts(hive)["users"] if u["rid"] == 1003)
    assert evil["name"] == "Mr. Evil" and evil["names_key"] == "Greg"
    assert any("Names key calls it 'Greg'" in n for n in evil["notes"])


def test_regipy_reads_the_same_accounts(tmp_path):
    from regipy.plugins.sam.samparse import SAMParsePlugin
    from regipy.registry import RegistryHive

    from cdexp import registry

    path = tmp_path / "SAM"
    path.write_bytes(_sam())
    plugin = SAMParsePlugin(RegistryHive(str(path)), as_json=True)
    plugin.run()
    theirs = {e["rid"]: e for e in plugin.entries}
    ours = {u["rid"]: u for u in winsys.accounts(registry.open_hive(_sam())[0])["users"]}
    assert set(theirs) == set(ours)
    for rid, entry in theirs.items():
        assert (entry["login_count"], entry["account_flags"]) == (ours[rid]["logon_count"], ours[rid]["flags"])
    assert theirs[1003]["last_login"].startswith("2004-08-27T15:08:23")


def _system_and_software():
    control = 1
    system = hw.Key("SYSTEM")
    system.key("Select").value("Current", hw.REG_DWORD, control)
    cs = system.key(f"ControlSet{control:03}")
    control_key = cs.key("Control")
    control_key.key("ComputerName").key("ComputerName").value("ComputerName", hw.REG_SZ, "DESKTOP-1")
    tcpip = cs.key("Services").key("Tcpip").key("Parameters")
    tcpip.value("HostName", hw.REG_SZ, "desktop-1")                       # Windows 10 spells it HostName
    interfaces = tcpip.key("Interfaces")
    wifi = interfaces.key("{AAAA}", FT)
    wifi.value("EnableDHCP", hw.REG_DWORD, 1).value("DhcpIPAddress", hw.REG_SZ, "192.168.1.19")
    wifi.value("DhcpSubnetMask", hw.REG_SZ, "255.255.255.0").value("DhcpDefaultGateway", 7,
                                                                     "192.168.1.1\0\0".encode("utf-16-le"))
    wifi.value("DhcpNameServer", hw.REG_SZ, "192.168.1.1 8.8.8.8").value("DhcpServer", hw.REG_SZ, "192.168.1.1")
    wifi.value("LeaseObtainedTime", hw.REG_DWORD, 1673023106).value("LeaseTerminatesTime", hw.REG_DWORD, 1673109506)
    wifi.key("6e6574").value("EnableDHCP", hw.REG_DWORD, 1).value("DhcpIPAddress", hw.REG_SZ, "10.0.0.7")
    lan = interfaces.key("{BBBB}")
    lan.value("EnableDHCP", hw.REG_DWORD, 1).value("DhcpServer", hw.REG_SZ, "255.255.255.255")
    lan.value("IPAddress", 7, "0.0.0.0\0\0".encode("utf-16-le")).value("LeaseObtainedTime", hw.REG_DWORD, 1093621578)
    static = interfaces.key("{CCCC}")
    static.value("EnableDHCP", hw.REG_DWORD, 0).value("IPAddress", 7, "10.1.2.3\0\0".encode("utf-16-le"))
    network = control_key.key("Network").key(winsys.NETWORK_CLASS)
    network.key("{AAAA}").key("Connection").value("Name", hw.REG_SZ, "Wi-Fi")
    network.key("{BBBB}").key("Connection").value("Name", hw.REG_SZ, "Local Area Connection")
    software = hw.Key("SOFTWARE")
    nt = software.key("Microsoft").key("Windows NT").key("CurrentVersion")
    nt.key("NetworkCards").key("2").value("ServiceName", hw.REG_SZ, "{aaaa}").value("Description", hw.REG_SZ,
                                                                                    "Intel Wireless")
    lists = nt.key("NetworkList")
    profile = lists.key("Profiles").key("{P1}")
    profile.value("ProfileName", hw.REG_SZ, "NETGEAR91").value("NameType", hw.REG_DWORD, 71)
    profile.value("Category", hw.REG_DWORD, 0)
    profile.value("DateCreated", hw.REG_BINARY, struct.pack("<8H", 2022, 11, 5, 11, 8, 16, 5, 0))
    profile.value("DateLastConnected", hw.REG_BINARY, struct.pack("<8H", 2023, 1, 5, 6, 9, 37, 28, 0))
    lists.key("Signatures").key("Unmanaged").key("0102").value("ProfileGuid", hw.REG_SZ, "{P1}") \
        .value("DefaultGatewayMac", hw.REG_BINARY, bytes.fromhex("bca511bc8f4f"))
    return hw.hive(system), hw.hive(software)


def test_network_adapters_leases_and_remembered_networks():
    from cdexp import registry

    system, software = (registry.open_hive(h)[0] for h in _system_and_software())
    found = winsys.network(system, software)
    assert (found["computer_name"], found["host_name"]) == ("DESKTOP-1", "desktop-1")
    wifi, *rest = found["adapters"]
    assert wifi["connection_name"] == "Wi-Fi" and wifi["description"] == "Intel Wireless" and wifi["has_address"]
    assert wifi["addresses"] == ["192.168.1.19"] and wifi["gateways"] == ["192.168.1.1"]
    assert wifi["dns_servers"] == ["192.168.1.1", "8.8.8.8"] and wifi["lease_obtained"] == 1673023106 * 10 ** 9
    assert wifi["earlier_networks"][0]["addresses"] == ["10.0.0.7"]
    by_guid = {a["guid"]: a for a in rest}
    assert by_guid["{CCCC}"]["addresses"] == ["10.1.2.3"] and not by_guid["{CCCC}"]["dhcp"]
    lan = by_guid["{BBBB}"]
    assert lan["addresses"] == [] and not lan["has_address"] and "no DHCP lease recorded" in lan["notes"][0]
    profile, = found["profiles"]
    assert (profile["name"], profile["type"], profile["category"]) == ("NETGEAR91", "wireless", "public")
    assert profile["created_local"] == "2022-11-11 08:16:05" and profile["last_connected_local"] == "2023-01-06 09:37:28"
    assert profile["signatures"][0]["gateway_mac"] == "bc:a5:11:bc:8f:4f"
    without = winsys.network(system)
    assert without["profiles"] == [] and without["adapters"][0]["description"] is None and without["notes"]


def _wzc(ssid: bytes, mac: str, mode: int, length: int | None = None) -> bytes:
    """A WZC_WLAN_CONFIG as XP writes it (Static#NNNN, ActiveSettings): 338 bytes, the key material at 116."""
    data = bytearray(338)
    struct.pack_into("<I", data, 0, 160)
    data[8:14] = bytes.fromhex(mac)
    struct.pack_into("<I", data, 16, len(ssid) if length is None else length)
    data[20:20 + len(ssid)] = ssid
    struct.pack_into("<I", data, 96, mode)
    data[116:126] = b"SECRETWEPK"
    data[160:180] = b"DPAPIBLOBDPAPIBLOB!!"
    return bytes(data)


def test_xp_wireless_networks_from_wzc():
    from cdexp import cli, registry

    system, _ = _system_and_software()
    software = hw.Key("SOFTWARE")
    interfaces = software.key("Microsoft").key("WZCSVC").key("Parameters").key("Interfaces")
    card = interfaces.key("{AAAA}", FT)
    card.value("Static#0000", hw.REG_BINARY, _wzc(b"SpeedStreamream", "00c002b90078", 1, length=11))
    card.value("Static#0001", hw.REG_BINARY, _wzc(b"cafe", "000000000000", 0))
    card.value("Static#0002", hw.REG_BINARY, b"short")
    card.value("ActiveSettings", hw.REG_BINARY, _wzc(b"hotel", "0a0b0c0d0e0f", 2))
    other = interfaces.key("{DDDD}")
    other.value("ActiveSettings", hw.REG_BINARY, _wzc(b"home", "010203040506", 1))
    other.value("Static#0000", hw.REG_BINARY, _wzc(b"home", "010203040506", 1))
    system, software = (registry.open_hive(h)[0] for h in (system, hw.hive(software)))
    found = winsys.network(system, software)
    rows = [(p["guid"], p["value"], p["name"], p["bssid"], p["mode"], p["active"]) for p in found["profiles"]]
    assert rows == [("{AAAA}", "Static#0000", "SpeedStream", "00:c0:02:b9:00:78", "infrastructure", False),
                    ("{AAAA}", "Static#0001", "cafe", None, "ad hoc", False),
                    ("{AAAA}", "ActiveSettings", "hotel", "0a:0b:0c:0d:0e:0f", "automatic", True),
                    ("{DDDD}", "Static#0000", "home", "01:02:03:04:05:06", "infrastructure", True)]
    assert all(p["source"] == "WZC" and p["type"] == "wireless" for p in found["profiles"])
    assert found["profiles"][0]["key"] == "Microsoft\\WZCSVC\\Parameters\\Interfaces\\{AAAA}"
    assert "XP keeps no gateway MAC" in found["notes"][0]
    text = "\n".join(cli.network_lines({"artifact": "/WINDOWS/system32/config/system", "logs": [],
                                         "replay": {"dirty": False, "format": "old", "applied": 0, "notes": []},
                                         **found}))
    assert "wireless network SpeedStream (WZC Static#0000): BSSID 00:c0:02:b9:00:78, infrastructure, on Wi-Fi" in text
    assert "wireless network home (WZC Static#0000, last in use)" in text and "on {DDDD}" in text
    assert b"SECRET" not in repr(found).encode() and "DPAPI" not in repr(found) and "SECRET" not in text
    vista = winsys.network(*(registry.open_hive(h)[0] for h in _system_and_software()))
    assert vista["profiles"][0]["source"] == "NetworkList" and vista["profiles"][0]["bssid"] is None


def _index(tmp_path, files):
    from cdexp.index import Index

    index = Index(tmp_path / f"w-{len(list(tmp_path.iterdir()))}.sqlite")
    blank = (None,) * 7
    rows, dirs = [], {"/"}
    for path in files:
        parts = path.split("/")
        for i in range(2, len(parts)):
            dirs.add("/".join(parts[:i]))
    for d in sorted(dirs):
        parent = d.rsplit("/", 1)[0] or "/" if d != "/" else None
        rows.append((d, parent, d.rsplit("/", 1)[-1], "dir", 0, len(rows) + 5, 0, *blank))
    for path, data in files.items():
        rows.append((path, path.rsplit("/", 1)[0], path.rsplit("/", 1)[-1], "file", len(data), len(rows) + 5, 0,
                     *blank))
    index._insert(rows)
    index._finish({"fs_type": "ntfs"})
    index.db.row_factory = __import__("sqlite3").Row
    return index


def test_every_installation_and_a_damaged_hive(monkeypatch, tmp_path):
    from types import SimpleNamespace

    system, software = _system_and_software()
    files = {"/u/System32/config/SAM": b"regf" + bytes(5000), "/Windows/System32/config/SAM": _sam(),
             "/Windows/System32/config/SYSTEM": system, "/Windows/System32/config/SOFTWARE": software,
             "/Windows.old/Windows/System32/config/SYSTEM": system}
    monkeypatch.setattr(winsys.timezone.files, "stream", lambda vol, disk, row: iter([files[row["path"]]]))
    index = _index(tmp_path, files)
    volume = SimpleNamespace(fs_type="ntfs")
    accounts = winsys.find_accounts(volume, None, index)
    assert [(f["artifact"], f["location"]) for f in accounts] == [("/Windows/System32/config/SAM", "system"),
                                                                 ("/u/System32/config/SAM", "elsewhere")]
    assert len(accounts[0]["users"]) == 3 and accounts[1]["error"] and "users" not in accounts[1]
    network = winsys.find_network(volume, None, index)
    assert [f["location"] for f in network] == ["system", "older installation"]
    assert network[0]["software"] == "/Windows/System32/config/SOFTWARE" and network[0]["profiles"]
    assert network[1]["software"] is None and network[1]["adapters"]
    from cdexp.cli import accounts_lines, network_lines

    text = "\n".join(accounts_lines(accounts[0]) + accounts_lines(accounts[1]) + network_lines(network[0]))
    assert "Mr. Evil" in text and "logons: 15" in text and "error:" in text and "NETGEAR91" in text


def test_network_text_from_the_hive_is_escaped(monkeypatch, capsys):
    """Addresses, GUIDs and profile types are strings from the hive too (automated security review)."""
    from types import SimpleNamespace

    from cdexp import cli

    finding = {"artifact": "/Windows/System32/config/SYSTEM", "location": "system", "computer_name": "PC",
               "host_name": None, "domain": None, "notes": [], "logs": [], "software": None,
               "replay": {"dirty": False, "format": None, "applied": 0, "notes": []},
               "adapters": [{"guid": "{G}\x1b[2J", "connection_name": "x", "description": None, "dhcp": True,
                             "addresses": ["1.2.3.4\x1b]0;t\x07"], "subnet_masks": [], "gateways": ["\x1b[H"],
                             "dns_servers": [], "dhcp_server": "\x1b[1m", "lease_obtained": 1, "lease_expires": 2,
                             "has_address": True, "notes": [], "earlier_networks": []}],
               "profiles": [{"name": "n", "type": "\x1b[31m", "category": "\x1b[0m", "created_local": None,
                             "last_connected_local": None, "signatures": []}]}
    session = SimpleNamespace(volume=SimpleNamespace(label="0", fs_type="ntfs"), disk=None, index=None,
                              close=lambda: None)
    monkeypatch.setattr(cli, "Session", lambda args: session)
    cli._registry_view(SimpleNamespace(json=False), lambda *a: [finding], cli.network_lines, "x")
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out and "1.2.3.4" in out


def test_evidence_text_is_escaped():
    from cdexp.cli import accounts_lines

    finding = {"artifact": "/Windows/System32/config/SAM", "location": "system", "machine_sid": None, "notes": [],
               "logs": [], "replay": {"dirty": False, "format": None, "applied": 0, "notes": []},
               "users": [{"rid": 1003, "name": "evil\x1b[2J", "sid": None, "flag_names": [], "groups": [],
                          "notes": [], "comment": "\x1b]0;title\x07"}]}
    text = "\n".join(accounts_lines(finding))
    assert "\x1b" not in text and "\x07" not in text


def test_gui_routes(tmp_path, monkeypatch):
    import threading
    from types import SimpleNamespace

    from cdexp.gui import server as gui_server
    from cdexp.gui.state import SharedIndex

    system, software = _system_and_software()
    files = {"/Windows/System32/config/SAM": _sam(), "/Windows/System32/config/SYSTEM": system,
             "/Windows/System32/config/SOFTWARE": software}
    _index(tmp_path, files).db.close()
    shared = SharedIndex(next(tmp_path.glob("w-*.sqlite")))
    monkeypatch.setattr(winsys.timezone.files, "stream", lambda vol, disk, row: iter([files[row["path"]]]))
    state = SimpleNamespace(fs_lock=threading.RLock(), index_lock=threading.Lock(), require_index=lambda: shared,
                            open_volume=lambda: SimpleNamespace(fs_type="ntfs"), disk_state=SimpleNamespace(disk=None))
    app = gui_server.App.__new__(gui_server.App)
    app.volume = lambda name, label: state
    found = app.windows_view("d", "0", "accounts")["found"]
    assert {u["name"] for u in found[0]["users"]} == {"Administrator", "Mr. Evil", "borch"}
    found = app.windows_view("d", "0", "network")["found"]
    assert found[0]["adapters"][0]["addresses"] == ["192.168.1.19"]
    assert {"accounts", "network"} <= set(gui_server.FEATURES)


SHUTDOWN = 127380951931092164                          # 2004-08-27 15:46:33.109 UTC, the Hacking Case's ShutdownTime


def _xp_software(damaged: bool = False, csd=(hw.REG_SZ, "Service Pack 2")):
    """A SOFTWARE hive with CurrentVersion as Windows XP writes it (the Hacking Case's values), Uninstall subkeys with
    and without a DisplayName, and a 32-bit program under WOW6432Node."""
    software = hw.Key("SOFTWARE")
    microsoft = software.key("Microsoft")
    nt = microsoft.key("Windows NT").key("CurrentVersion")
    nt.value("CurrentBuild", hw.REG_SZ, "1.511.1 () (Obsolete data - do not use)")
    nt.value("InstallDate", hw.REG_SZ if damaged else hw.REG_DWORD, "soon" if damaged else 1092955707)
    nt.value("ProductName", hw.REG_DWORD if damaged else hw.REG_SZ, 7 if damaged else "Microsoft Windows XP")
    nt.value("RegisteredOrganization", hw.REG_SZ, "N/A").value("RegisteredOwner", hw.REG_SZ, "Greg Schardt")
    nt.value("CurrentVersion", hw.REG_SZ, "5.1").value("CurrentBuildNumber", hw.REG_SZ, "2600")
    if csd is not None:
        nt.value("CSDVersion", *csd)
    nt.value("SystemRoot", hw.REG_SZ, "C:\\WINDOWS")
    if damaged:
        nt.value("InstallTime", hw.REG_BINARY, b"\x01\x02")
    uninstall = microsoft.key("Windows").key("CurrentVersion").key("Uninstall")
    uninstall.key("WinPcapInst", FT).value("DisplayName", hw.REG_SZ, "WinPcap 3.01 alpha") \
        .value("Publisher", hw.REG_SZ, "Politecnico di Torino").value("InstallDate", hw.REG_SZ, "08/27/2004") \
        .value("InstallLocation", hw.REG_SZ, "C:\\Program Files\\WinPcap")
    uninstall.key("{350C97B0}").value("DisplayName", hw.REG_SZ, "WebFldrs XP") \
        .value("DisplayVersion", hw.REG_SZ, "9.50.5318").value("InstallDate", hw.REG_SZ, "20040819")
    uninstall.key("KB823980").value("ParentKeyName", hw.REG_SZ, "OperatingSystem")      # an update: no DisplayName
    uninstall.key("Empty")
    wow = software.key("WOW6432Node").key("Microsoft").key("Windows").key("CurrentVersion").key("Uninstall")
    wow.key("7-Zip").value("DisplayName", hw.REG_SZ, "7-Zip 9.20").value("InstallDate", hw.REG_DWORD, 20101118)
    return hw.hive(software)


def _xp_system(shutdown=struct.pack("<Q", SHUTDOWN)):
    system = hw.Key("SYSTEM")
    system.key("Select").value("Current", hw.REG_DWORD, 2)
    system.key("ControlSet001").key("Control").key("Windows").value("ShutdownTime", hw.REG_BINARY, bytes(8))
    windows = system.key("ControlSet002").key("Control").key("Windows")
    if shutdown is not None:
        windows.value("ShutdownTime", hw.REG_BINARY, shutdown)
    return hw.hive(system)


def test_an_empty_service_pack_says_why():
    """The MCP server's round r1221 (the Hacking Case): service_pack came back null, read either as "no service pack"
    or "not read". A note says which: no CSDVersion value (none recorded), an empty one, or one not text."""
    from cdexp import registry

    for csd, said in ((None, "service_pack: no CSDVersion value in the key: no service pack recorded"),
                      ((hw.REG_SZ, ""), "service_pack: CSDVersion is empty: no service pack recorded"),
                      ((hw.REG_DWORD, 2), "service_pack: CSDVersion is not text (")):
        found = winsys.summary(registry.open_hive(_xp_software(csd=csd))[0], None)
        assert found["service_pack"] is None and any(n.startswith(said) for n in found["notes"]), found["notes"]
    found = winsys.summary(registry.open_hive(_xp_software())[0], None)
    assert found["service_pack"] == "Service Pack 2" and not any("CSDVersion" in n for n in found["notes"])
    # where a program with no Uninstall key is found (the MCP server's round r1221: CCleaner, uninstalled)
    assert any(n.startswith("programs are those the Uninstall keys list now") and "ran_not_installed" in n
               for n in found["notes"])


def test_system_summary_shutdown_and_programs():
    from cdexp import registry

    software, system = (registry.open_hive(h)[0] for h in (_xp_software(), _xp_system()))
    found = winsys.summary(software, system)
    assert (found["product_name"], found["current_version"], found["build"], found["service_pack"]) == \
        ("Microsoft Windows XP", "5.1", "2600", "Service Pack 2")
    assert (found["registered_owner"], found["registered_organization"], found["system_root"]) == \
        ("Greg Schardt", "N/A", "C:\\WINDOWS")
    assert found["install_date"] == 1092955707 * 10 ** 9 and found["install_time"] is None
    assert found["key"] == "Microsoft\\Windows NT\\CurrentVersion"
    assert found["control_set"] == 2 and found["shutdown_key"] == "ControlSet002\\Control\\Windows"
    assert found["shutdown_time"] == _ns(SHUTDOWN) == 1093621593109216400       # the current set's, not ControlSet001's
    programs = {p["name"]: p for p in found["programs"]}
    assert set(programs) == {"WinPcap 3.01 alpha", "WebFldrs XP", "7-Zip 9.20"}
    pcap = programs["WinPcap 3.01 alpha"]
    assert (pcap["publisher"], pcap["install_date"], pcap["install_location"], pcap["written"], pcap["wow64"]) == \
        ("Politecnico di Torino", "08/27/2004", "C:\\Program Files\\WinPcap", 1093619303474473600, False)
    assert "uninstall_command" in pcap and "display_icon" in pcap
    assert pcap["key"] == "Microsoft\\Windows\\CurrentVersion\\Uninstall\\WinPcapInst"
    assert programs["WebFldrs XP"]["version"] == "9.50.5318" and programs["WebFldrs XP"]["install_date"] == "20040819"
    zip_ = programs["7-Zip 9.20"]
    assert zip_["wow64"] and zip_["key"] == "WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\7-Zip"
    assert zip_["install_date"] is None                  # a REG_DWORD, not the string Windows' list reads
    assert found["programs_unnamed"] == 2          # (the cdexp MCP server's round 16 asked for the count)
    assert found["notes"][0] == ("2 subkeys of Microsoft\\Windows\\CurrentVersion\\Uninstall have no DisplayName "
                                 "(updates, components): not listed")
    assert len(found["notes"]) == 2 and found["notes"][1].startswith("programs are those the Uninstall keys")


@pytest.mark.parametrize(("values", "found"), [
    ({"ACP": "1251", "OEMCP": "866", "MACCP": "10007"}, (1251, 866, 10007)), ({"ACP": "65001", "OEMCP": "65001", "MACCP": "65001"}, (65001,) * 3),
    ({"ACP": "932"}, (932, None, None)), ({"ACP": "x", "OEMCP": "123456", "MACCP": "\u0661"}, None), ({}, None)])
def test_the_code_pages_of_a_windows(values, found):
    from cdexp import registry

    root = hw.Key("SYSTEM")
    root.key("Select").value("Current", hw.REG_DWORD, 2)
    root.key("ControlSet001").key("Control").key("Nls").key("CodePage").value("ACP", hw.REG_SZ, "1252")         # not the set in use
    page = root.key("ControlSet002").key("Control").key("Nls").key("CodePage").value("10000", hw.REG_SZ, "c_10000.nls")
    for name, value in values.items():
        page.value(name, hw.REG_SZ, value)
    got = winsys.code_pages(registry.open_hive(hw.hive(root))[0])
    assert got == (found and dict(zip(("ansi", "oem", "mac"), found), key="ControlSet002\\Control\\Nls\\CodePage"))
    software = registry.open_hive(_xp_software())[0]
    assert winsys.summary(software, registry.open_hive(hw.hive(root))[0])["code_pages"] == got and winsys.summary(software)["code_pages"] is None
    lines = [line for line in cli.system_lines({**winsys.summary(software), "code_pages": got, "artifact": "/a", "location": None, "logs": [], "replay": {"dirty": False, "applied": 0, "format": "new", "notes": []}}) if "code pages" in line]
    assert bool(lines) == bool(found) and (not found or f"ANSI {found[0]}, OEM {found[1] or '-'}" in lines[0])


def _account(*programs):
    """An NTUSER.DAT with these (key, DisplayName, InstallLocation) under its Uninstall key."""
    user = hw.Key("ROOT")
    uninstall = user.key("Software").key("Microsoft").key("Windows").key("CurrentVersion").key("Uninstall")
    for key, name, place in programs:
        entry = uninstall.key(key).value("DisplayName", hw.REG_SZ, name)
        if place:
            entry.value("InstallLocation", hw.REG_SZ, place)
    uninstall.key("an update")
    return hw.hive(user)


def _windows(monkeypatch, files: dict):
    """find_system over made-up hives: {path: its bytes, or an exception to raise}."""
    from cdexp import execution, registry, timezone

    rows = [{"path": path, "kind": "file"} for path in files]

    def load(_volume, _disk, _index, row):
        held = files[row["path"]]
        if isinstance(held, Exception):
            raise held
        hive, replayed = registry.open_hive(held)
        return hive, replayed, []

    monkeypatch.setattr(timezone, "load_hive", load)
    monkeypatch.setattr(timezone, "_lookup", lambda _index, path: None)
    monkeypatch.setattr(winsys, "_each_installation", lambda _index, name: (
        [(row, "system") for row in rows if row["path"].lower().endswith("/config/software")], False))
    monkeypatch.setattr(execution, "user_hives", lambda _index: (
        [r for r in rows if r["path"].lower().endswith(("ntuser.dat", "/config/default"))], False))
    monkeypatch.setattr(execution, "class_hives", lambda _index: ([r for r in rows if r["path"].lower().endswith("usrclass.dat")], False))
    monkeypatch.setattr(winsys, "_macos", lambda *_: [])
    return [f for f in winsys.find_system(None, None, None) if f.get("system") != "linux"]


def test_the_program_that_system_installed_for_itself_is_listed(monkeypatch):
    """The Windows audit of 2027-01-01: SYSTEM's own hive is config/DEFAULT, which no reader of the accounts' hives read."""
    place = "C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Programs\\agent"
    found, = _windows(monkeypatch, {
        "/Windows/System32/config/SOFTWARE": _xp_software(), "/Windows/System32/config/DEFAULT": _account(("{1}", "Agent", place)),
        "/Windows/ServiceProfiles/LocalService/NTUSER.DAT": _account(("{2}", "Helper", None))})
    held = {p["user"]: (p["name"], p["hive"], p["profile"]) for p in found["programs"] if p["user"]}
    assert held == {"SYSTEM": ("Agent", "/Windows/System32/config/DEFAULT", "\\windows\\system32\\config\\systemprofile"),
                    "LocalService": ("Helper", "/Windows/ServiceProfiles/LocalService/NTUSER.DAT", "\\windows\\serviceprofiles\\localservice")}
    assert not any("is not where Windows keeps" in n for n in found["notes"])
    assert any("in its NTUSER.DAT, or SYSTEM's DEFAULT (hive)" in n for n in found["notes"])
    found, = _windows(monkeypatch, {"/Windows/System32/config/SOFTWARE": _xp_software(), "/Windows/System32/config/DEFAULT": _account()})
    assert any(n.startswith("no NTUSER.DAT of this installation was found") for n in found["notes"])
    assert winsys._profile_of("/Windows.old/Windows/System32/config/DEFAULT") is None and winsys._profile_of("/x/config/DEFAULT") is None


def test_programs_installed_for_one_account_are_listed_with_it(monkeypatch):
    """The owner, 2027-01-01: on Windows an app can be installed for all or for one account; the second kind was not read, and
    nothing said so."""
    from cdexp import cli, timezone

    place = "C:\\Users\\ann\\AppData\\Local\\Programs\\cursor"
    found, = _windows(monkeypatch, {
        "/Windows/System32/config/SOFTWARE": _xp_software(),
        "/Users/ann/NTUSER.DAT": _account(("{1}", "Cursor (User)", place)),
        "/Users/bob/NTUSER.DAT": _account(("{1}", "Cursor (User)", None), ("Discord", "Discord", None)),
        "/Users/kim/NTUSER.DAT": timezone.TimezoneError("not a hive")})
    by_user = {}
    for program in found["programs"]:
        by_user.setdefault(program["user"], []).append(program)
    assert {user: [p["name"] for p in held] for user, held in by_user.items()} == {
        None: ["WinPcap 3.01 alpha", "WebFldrs XP", "7-Zip 9.20"], "ann": ["Cursor (User)"], "bob": ["Discord", "Cursor (User)"]}
    ann, = by_user["ann"]
    assert (ann["hive"], ann["install_location"], ann["wow64"]) == ("/Users/ann/NTUSER.DAT", place, False)
    assert ann["key"] == "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{1}"
    assert found["programs_not_read"] == ["kim"] and found["programs_unnamed"] == 4
    notes = "\n".join(found["notes"])
    assert "the account of kim alone are missing: not a hive" in notes and "3 of the programs are installed for one account alone" in notes
    text = "\n".join(cli.system_lines(found))
    assert "programs:        6 (Uninstall keys with a DisplayName), 3 of them for one account alone" in text
    assert "Cursor (User)  [for ann alone]" in text and "in /Users/bob/NTUSER.DAT" in text
    # one key name in two accounts is two programs: neither hides the other when volumes are compared
    against = winsys.compare_programs(found["programs"], [p for p in found["programs"] if p["user"] != "bob"])
    assert [(p["user"], p["name"]) for p in against["added"]] == [("bob", "Discord"), ("bob", "Cursor (User)")]
    assert against["duplicates"] == against["removed"] == against["changed"] == []
    assert "in /Users/bob/NTUSER.DAT" in "\n".join(cli.programs_against_lines({"volume": "1@vss1", **against}))


def _classes(*packages):
    """A UsrClass.dat with these (full name, DisplayName, PackageRootFolder) registered."""
    hive = hw.Key("ROOT")
    held = hive
    for part in winsys.STORE_PACKAGES.split("\\"):
        held = held.key(part)
    for full, name, place in packages:
        package = held.key(full)
        for value, text in (("DisplayName", name), ("PackageRootFolder", place)):
            if text:
                package.value(value, hw.REG_SZ, text)
    return hw.hive(hive)


CLASSES = "/Users/{}/AppData/Local/Microsoft/Windows/UsrClass.dat"
SKYPE = "Microsoft.SkypeApp_15.68.96.0_x86__kzf8qxf38zg5c"
PHOTOS = "Microsoft.Windows.Photos_2020.20120.4004.0_x64__8wekyb3d8bbwe"


def test_store_packages_are_listed_for_each_account(monkeypatch):
    """Names and values as a real Windows 10 has them. Until 2027-01-01 a note said only that packages are not listed."""
    from cdexp import cli, timezone
    from cdexp.gui import server

    store, aside = "C:\\Program Files\\WindowsApps\\", "C:\\Users\\bob\\made\\app"
    found, = _windows(monkeypatch, {
        "/Windows/System32/config/SOFTWARE": _xp_software(),
        CLASSES.format("ann"): _classes((SKYPE, "Skype", store + SKYPE),
                                        (PHOTOS, "@{" + PHOTOS + "?ms-resource://Microsoft.Windows.Photos/Resources/AppStoreName}", store + PHOTOS)),
        CLASSES.format("bob"): _classes((SKYPE, "Skype", aside), ("odd name", None, None), ("a_b_c_d_e_f", None, None)),
        CLASSES.format("kim"): timezone.TimezoneError("not a hive"),
        "/copies/UsrClass.dat": _classes((SKYPE, None, None))})
    rows = {(p["user"], p["package"]): p for p in found["store_packages"]}
    assert set(rows) == {("ann", SKYPE), ("ann", PHOTOS), ("bob", SKYPE), ("bob", "odd name"), ("bob", "a_b_c_d_e_f"), ("copies", SKYPE)}
    skype = dict(rows["ann", SKYPE])
    assert skype.pop("written") is not None
    assert skype == {"name": "Microsoft.SkypeApp", "display_name": "Skype", "version": "15.68.96.0", "architecture": "x86",
                     "publisher_id": "kzf8qxf38zg5c", "package": SKYPE, "location": store + SKYPE, "user": "ann", "hive": CLASSES.format("ann"),
                     "profile": "\\users\\ann"}
    assert rows["ann", PHOTOS]["display_name"] is None and rows["ann", PHOTOS]["name"] == "Microsoft.Windows.Photos"
    odd = rows["bob", "odd name"]
    assert (odd["name"], odd["version"], odd["publisher_id"], odd["location"]) == ("odd name", None, None, None)
    assert (rows["bob", "a_b_c_d_e_f"]["name"], rows["bob", "a_b_c_d_e_f"]["version"]) == ("a_b_c_d_e_f", None)
    assert rows["copies", SKYPE]["profile"] is None
    assert found["store_packages_not_read"] == ["kim"] and found["store_packages_accounts_left_out"] is False
    notes = "\n".join(found["notes"])
    assert "the packages registered for the account of kim are missing: not a hive" in notes and "the account itself can write to" in notes
    assert "1 of the packages are in a UsrClass.dat that is not where Windows keeps" in notes
    text = "\n".join(cli.system_lines(found))
    assert "store packages:  6, each for one account" in text and "  Skype  (15.68.96.0, x86)  [for ann]" in text
    assert "  Microsoft.Windows.Photos  (2020" in text and f"in {aside}" in text and f"in {store}" not in text     # only an unusual place is said
    assert "  Microsoft.SkypeApp  (15.68.96.0, x86)  [in /copies/UsrClass.dat, not where Windows keeps an account's]" in text and "[for copies]" not in text
    assert f"{SKYPE}, no folder given" in text
    assert "store-packages" in server.FEATURES


@pytest.mark.parametrize("place", ["C:\\Users\\ann\\AppData\\Local\\Temp\\WindowsApps\\", "\\\\server\\share\\WindowsApps\\",
                                   "D:\\Program Files\\WindowsApps\\", "C:\\Program Files\\WindowsApps\\..\\WindowsApps\\"])
def test_a_packages_place_is_left_out_only_where_it_is_windows_own(monkeypatch, place):
    """The commit security review of 062b9348: a folder of the account named WindowsApps was not shown."""
    from cdexp import cli

    found, = _windows(monkeypatch, {"/Windows/System32/config/SOFTWARE": _xp_software(), CLASSES.format("ann"): _classes((SKYPE, None, place + SKYPE))})
    assert f", in {place + SKYPE}" in "\n".join(cli.system_lines(found))


def test_large_values_of_one_account_take_no_ones_room(monkeypatch):
    """The same review: a small hive whose keys share one large value."""
    monkeypatch.setattr(winsys, "MAX_PACKAGE_BYTES", 40_000)
    many = [(f"App{i}_1.0_x64__p", "n" * 5_000, None) for i in range(20)]
    files = {"/Windows/System32/config/SOFTWARE": _xp_software(), CLASSES.format("ann"): _classes(*many), CLASSES.format("bob"): _classes((SKYPE, "Skype", None))}
    found, = _windows(monkeypatch, files)
    users = [p["user"] for p in found["store_packages"]]
    assert 0 < users.count("ann") < 20 and users.count("bob") == 1 and found["store_packages_not_read"] == ["ann"]
    assert any("its packages hold more than is read of one account" in n for n in found["notes"])
    monkeypatch.setattr(winsys, "MAX_ALL_PACKAGE_BYTES", 30_000)         # in equal parts
    less, = _windows(monkeypatch, files)
    assert [p["user"] for p in less["store_packages"]].count("ann") < users.count("ann") and less["store_packages"][-1]["user"] == "bob"


def test_an_accounts_packages_go_to_its_own_installation_and_have_a_limit_each(monkeypatch):
    monkeypatch.setattr(winsys, "MAX_ACCOUNT_PACKAGES", 1)
    old = "/Windows.old" + CLASSES.format("ann")
    found = _windows(monkeypatch, {
        "/Windows/System32/config/SOFTWARE": _xp_software(), "/Windows.old/Windows/System32/config/SOFTWARE": _xp_software(),
        CLASSES.format("ann"): _classes((PHOTOS, None, None), (SKYPE, None, None)), CLASSES.format("bob"): _classes((SKYPE, None, None)),
        old: _classes((SKYPE, None, None))})
    assert [[(p["user"], p["hive"]) for p in f["store_packages"]] for f in found] == [
        [("ann", CLASSES.format("ann")), ("bob", CLASSES.format("bob"))], [("ann", old)]]
    assert [f["store_packages_not_read"] for f in found] == [["ann"], []]
    assert any("more than 1 packages: only the first 1 are listed" in n for n in found[0]["notes"])
    assert found[1]["store_packages"][0]["profile"] is None         # an older installation's: not that account today
    none, = _windows(monkeypatch, {"/Windows/System32/config/SOFTWARE": _xp_software()})
    assert none["store_packages"] == [] and any(n.startswith("no UsrClass.dat of this installation was found") for n in none["notes"])
    empty, = _windows(monkeypatch, {"/Windows/System32/config/SOFTWARE": _xp_software(), CLASSES.format("ann"): hw.hive(hw.Key("ROOT"))})
    assert empty["store_packages"] == empty["store_packages_not_read"] == []       # Windows 7: no such key, and nothing missing


def test_an_accounts_programs_go_to_its_own_installation(monkeypatch):
    found = _windows(monkeypatch, {
        "/Windows/System32/config/SOFTWARE": _xp_software(), "/Windows.old/Windows/System32/config/SOFTWARE": _xp_software(),
        "/Users/ann/NTUSER.DAT": _account(("A", "New", None)), "/Windows.old/Users/ann/NTUSER.DAT": _account(("A", "Old", None))})
    assert [[p["name"] for p in f["programs"] if p["user"]] for f in found] == [["New"], ["Old"]]
    alone, = _windows(monkeypatch, {"/Windows/System32/config/SOFTWARE": _xp_software()})
    assert any(n.startswith("no NTUSER.DAT of this installation was found") for n in alone["notes"])


def test_no_accounts_programs_push_out_anothers(monkeypatch):
    """The commit security review of c806b67f: one cap for all accounts let the first fill it."""
    monkeypatch.setattr(winsys, "MAX_ACCOUNT_PROGRAMS", 2)
    found, = _windows(monkeypatch, {
        "/Windows/System32/config/SOFTWARE": _xp_software(),
        "/Users/ann/NTUSER.DAT": _account(("A", "1", None), ("B", "2", None), ("C", "3", None)),
        "/Users/bob/NTUSER.DAT": _account(("A", "4", None), ("B", "5", None))})
    assert [p["name"] for p in found["programs"] if p["user"]] == ["1", "2", "4", "5"]
    assert any(n.startswith("/Users/ann/NTUSER.DAT: more than 2 installed programs: only the first 2") for n in found["notes"])
    assert (found["programs_not_read"], found["programs_hives_not_read"]) == (["ann"], ["/Users/ann/NTUSER.DAT"])
    assert found["programs_accounts_left_out"] is False


def test_an_account_not_read_on_one_side_is_not_compared(monkeypatch):
    """The commit security review of c806b67f: a hive that could not be read on one side made its programs look added or removed."""
    from cdexp import cli, timezone

    base = {"/Windows/System32/config/SOFTWARE": _xp_software(), "/Users/bob/NTUSER.DAT": _account(("B", "Bob's", None))}
    whole = {**base, "/Users/ann/NTUSER.DAT": _account(("A", "Ann's", None))}
    broken = {**base, "/Users/ann/NTUSER.DAT": timezone.TimezoneError("not a hive")}
    for here, there, side in ((whole, broken, "there"), (broken, whole, "here")):
        now, then = _windows(monkeypatch, here), _windows(monkeypatch, there)
        cli.programs_against(now, then, "1@vss1")
        against = now[0]["programs_against"]
        assert against["added"] == against["removed"] == against["changed"] == []
        assert against["not_compared"] == [{"hive": "/users/ann/ntuser.dat", "why": f"not read, or not in full, {side}"}]
        assert "NOT COMPARED: the programs of /users/ann/ntuser.dat" in "\n".join(cli.programs_against_lines(against))
    # accounts left out there: one with no program there can be one of them; without that it is an addition
    now, then = _windows(monkeypatch, whole), _windows(monkeypatch, base)
    cli.programs_against(now, then, "1@vss1")
    assert [p["name"] for p in now[0]["programs_against"]["added"]] == ["Ann's"] and now[0]["programs_against"]["not_compared"] == []
    then[0]["programs_accounts_left_out"] = True
    cli.programs_against(now, then, "1@vss1")
    assert now[0]["programs_against"]["added"] == [] and "left out there" in now[0]["programs_against"]["not_compared"][0]["why"]


def test_an_account_read_in_part_is_named_as_not_read(monkeypatch):
    """The commit security review of 979f3812: a damaged key, or one not looked for to the end, left the account as fully read."""
    from cdexp import cli, registry

    files = {"/Windows/System32/config/SOFTWARE": _xp_software(), "/Users/ann/NTUSER.DAT": _account(("A", "1", None))}
    assert _windows(monkeypatch, files)[0]["programs_not_read"] == []            # no WOW6432Node there: nothing is missing
    real = registry.open_whole

    def broken(hive, path, notes=None):
        if path.startswith("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall"):
            raise ValueError("damaged")
        return real(hive, path, notes)

    with monkeypatch.context() as patch:
        patch.setattr(registry, "open_whole", broken)
        found, = _windows(patch, files)
    assert found["programs_not_read"] == ["ann"] and any("Uninstall: the key cannot be read: ValueError" in n for n in found["notes"])
    assert found["programs_for_all_not_whole"] is False

    def _damaged(data: bytes, name: bytes) -> bytes:
        """The hive with the list of subkeys of the key `name` pointing past its end."""
        data = bytearray(data)
        nk = data.index(name) - 76
        assert data[nk:nk + 2] == b"nk"
        data[nk + 28:nk + 32] = struct.pack("<I", 0x7FFFFF0)
        return bytes(data)

    # the reader gives no subkeys where their list cannot be read, and raises nothing (the same review of d542a7f4): of the key
    # itself, and of one on the way to it
    for name in (b"Uninstall", b"Microsoft", b"CurrentVersion"):
        found, = _windows(monkeypatch, {**files, "/Users/ann/NTUSER.DAT": _damaged(files["/Users/ann/NTUSER.DAT"], name)})
        assert found["programs_not_read"] == ["ann"] and not found["programs_for_all_not_whole"], name
    found, = _windows(monkeypatch, {**files, "/Windows/System32/config/SOFTWARE": _damaged(_xp_software(), b"Uninstall")})
    assert found["programs_not_read"] == [] and found["programs_for_all_not_whole"] is True
    assert any("the programs for all accounts is not whole" in n for n in found["notes"])
    now, then = _windows(monkeypatch, files), [found]
    cli.programs_against(now, then, "1@vss1")
    assert now[0]["programs_against"]["added"] == [] and now[0]["programs_against"]["not_compared"] == [
        {"hive": "/Windows/System32/config/SOFTWARE", "why": "not read in full there"}]
    # a name that is there and cannot be read, or is past the values read: the program is lost from the list (the review of 9d4b06fd)
    ann = bytearray(_account(("A", "a name too long to be in the record itself", None)))
    value = ann.index(b"DisplayName") - 20
    assert ann[value:value + 2] == b"vk"
    ann[value + 8:value + 12] = struct.pack("<I", 0x7FFFFF0)
    found, = _windows(monkeypatch, {**files, "/Users/ann/NTUSER.DAT": bytes(ann)})
    assert found["programs_not_read"] == ["ann"]
    with monkeypatch.context() as patch:
        patch.setattr(registry, "MAX_VALUES", 0)
        found, = _windows(patch, files)
        assert found["programs_not_read"] == ["ann"] and found["programs_for_all_not_whole"] is True
    found, = _windows(monkeypatch, {**files, "/Windows/System32/config/SOFTWARE": ValueError("damaged")})
    assert "damaged" in found["error"] and found["programs_for_all_not_whole"] is True
    with monkeypatch.context() as patch:
        patch.setattr(registry, "MAX_SIBLINGS", 0)
        hive, _ = registry.open_hive(files["/Users/ann/NTUSER.DAT"])
        assert registry.open_whole(hive, winsys.USER_UNINSTALL[0]) == (None, False)
    hive, _ = registry.open_hive(files["/Users/ann/NTUSER.DAT"])
    assert registry.open_whole(hive, winsys.USER_UNINSTALL[0])[1] and registry.open_whole(hive, winsys.USER_UNINSTALL[1]) == (None, True)


def test_a_hive_outside_a_profile_speaks_for_no_account(monkeypatch):
    """The commit security review of c806b67f: an NTUSER.DAT put into a folder called ann, anywhere, was taken as ann's."""
    found, = _windows(monkeypatch, {
        "/Windows/System32/config/SOFTWARE": _xp_software(), "/Users/ann/NTUSER.DAT": _account(("A", "Real", None)),
        "/Users/bob/Documents/ann/NTUSER.DAT": _account(("A", "Planted", None))})
    assert {p["name"]: (p["user"], p["profile"]) for p in found["programs"] if p["user"]} == {
        "Real": ("ann", "\\users\\ann"), "Planted": ("ann", None)}
    assert any(n.startswith("1 of the programs are in an NTUSER.DAT that is not where Windows keeps an account's") for n in found["notes"])
    for path, profile in (("/Documents and Settings/Ann/NTUSER.DAT", "\\documents and settings\\ann"), ("/Windows.old/Users/ann/ntuser.dat", None),
                          ("/Users/NTUSER.DAT", None), ("/x/Users/ann/NTUSER.DAT", None), ("/Users/a/b/NTUSER.DAT", None)):
        assert winsys._profile_of(path) == profile, path


def test_damaged_and_missing_values_do_not_raise():
    from cdexp import registry

    software = registry.open_hive(_xp_software(damaged=True))[0]
    found = winsys.summary(software, registry.open_hive(_xp_system(shutdown=b"\xff" * 5))[0])
    assert found["product_name"] is None and found["install_date"] is None and found["install_time"] is None
    assert found["shutdown_time"] is None and found["registered_owner"] == "Greg Schardt"
    assert any("InstallDate is not" in n for n in found["notes"])
    assert any("InstallTime is not" in n for n in found["notes"])
    assert any("ShutdownTime is not an 8-byte FILETIME" in n for n in found["notes"])
    missing = winsys.summary(software, registry.open_hive(_xp_system(shutdown=None))[0])
    assert missing["shutdown_key"] == "ControlSet002\\Control\\Windows" and missing["shutdown_time"] is None
    alone = winsys.summary(software)
    assert alone["shutdown_time"] is None and "no SYSTEM hive read: last shutdown not shown" in alone["notes"]
    no_select = winsys.summary(software, registry.open_hive(hw.hive(hw.Key("SYSTEM")))[0])
    assert no_select["control_set"] is None and any("Select" in n for n in no_select["notes"])
    try:
        winsys.summary(registry.open_hive(hw.hive(hw.Key("SOFTWARE")))[0])
    except winsys.WinsysError as exc:
        assert "CurrentVersion" in str(exc)
    else:
        raise AssertionError("a hive with no CurrentVersion key is not a SOFTWARE hive")


def test_windows_10_install_time_and_the_program_cap(monkeypatch):
    from cdexp import registry

    software = hw.Key("SOFTWARE")
    microsoft = software.key("Microsoft")
    nt = microsoft.key("Windows NT").key("CurrentVersion")
    nt.value("ProductName", hw.REG_SZ, "Windows 10 Pro").value("CurrentBuild", hw.REG_SZ, "19045")
    nt.value("UBR", hw.REG_DWORD, 2965).value("DisplayVersion", hw.REG_SZ, "22H2")
    nt.value("EditionID", hw.REG_SZ, "Professional")
    nt.value("InstallDate", hw.REG_DWORD, 1673023106).value("InstallTime", 11, struct.pack("<Q", FT))
    uninstall = microsoft.key("Windows").key("CurrentVersion").key("Uninstall")
    for n in range(3):
        uninstall.key(f"P{n}").value("DisplayName", hw.REG_SZ, f"Program {n}")
    monkeypatch.setattr(winsys, "MAX_PROGRAMS", 2)
    found = winsys.summary(registry.open_hive(hw.hive(software))[0])
    assert (found["build"], found["update_build"], found["display_version"], found["edition"]) == \
        ("19045", 2965, "22H2", "Professional")
    assert found["install_time"] == _ns(FT) and found["install_date"] == 1673023106 * 10 ** 9
    assert any("rewrite InstallDate and InstallTime at each feature update" in n for n in found["notes"])
    assert "InstallDate and InstallTime differ by a second or more" in found["notes"]
    assert [p["name"] for p in found["programs"]] == ["Program 0", "Program 1"]
    assert "more than 2 installed programs: only the first 2 are listed" in found["notes"]


def test_windows_11_keeps_the_name_windows_10_and_a_note_says_so():
    """Found on a real Windows 11 by comparing with Windows' own answers (2026-12-30): ProductName says Windows 10. The
    name stays as the hive has it; only a build of Windows 11 with that name gets the note."""
    from cdexp import registry

    for name, build, said in (("Windows 10 Pro", "22000", True), ("Windows 10 Pro", "28000", True),
                              ("Windows 10 Pro", "21999", False), ("Windows 10 Pro", "19045", False),
                              ("Windows Server 2025 Datacenter", "26100", False), ("Windows 11 Pro", "26100", False),
                              ("Windows 10 Pro", "\u0662\u0666\u0661\u0660\u0660", False),
                              ("Windows 10 Pro", "26100 (x)", False), ("Windows 10 Pro", "9" * 5000, False),
                              ("Windows 10 Pro", None, False), (None, "26100", False)):
        software = hw.Key("ROOT")
        nt = software.key("Microsoft").key("Windows NT").key("CurrentVersion")
        if name is not None:
            nt.value("ProductName", hw.REG_SZ, name)
        if build is not None:
            nt.value("CurrentBuild", hw.REG_SZ, build)
        found = winsys.summary(registry.open_hive(hw.hive(software))[0])
        assert found["product_name"] == name
        assert any("Windows 11 keeps the name Windows 10" in n for n in found["notes"]) is said, (name, build)


def test_system_every_installation_text_and_escaping(monkeypatch, tmp_path):
    from types import SimpleNamespace

    from cdexp import cli

    files = {"/Windows/System32/config/SOFTWARE": _xp_software(), "/Windows/System32/config/SYSTEM": _xp_system(),
             "/Windows.old/Windows/System32/config/SOFTWARE": _xp_software(),
             "/Windows.old/Windows/System32/config/SYSTEM": b"regf" + bytes(5000)}
    monkeypatch.setattr(winsys.timezone.files, "stream", lambda vol, disk, row: iter([files[row["path"]]]))
    found = winsys.find_system(SimpleNamespace(fs_type="ntfs"), None, _index(tmp_path, files))
    assert [(f["location"], f["system"]) for f in found] == [("system", "/Windows/System32/config/SYSTEM"),
                                                             ("older installation", None)]
    assert found[0]["shutdown_time"] == _ns(SHUTDOWN) and len(found[1]["programs"]) == 3
    assert found[1]["system_error"] and found[1]["shutdown_time"] is None
    text = "\n".join(cli.system_lines(found[0]) + cli.system_lines(found[1]))
    assert "product:         Microsoft Windows XP (version 5.1, build 2600, Service Pack 2)" in text
    assert "owner:           Greg Schardt, organization N/A" in text
    assert "installed:       2004-08-19T22:48:27Z (InstallDate)" in text
    assert "last shutdown:   2004-08-27T15:46:33Z (/Windows/System32/config/SYSTEM, ControlSet002\\Control\\Windows " \
           "ShutdownTime)" in text
    assert "7-Zip 9.20  [32-bit]" in text and "note:            SYSTEM hive:" in text
    found[0]["programs"][0].update(name="evil\x1b[2J", publisher="\x1b]0;t\x07", install_date="\x1b[H")
    found[0]["registered_owner"] = "\x1b[31m"
    text = "\n".join(cli.system_lines(found[0]))
    assert "\x1b" not in text and "\x07" not in text


def test_system_gui_route(tmp_path, monkeypatch):
    import threading
    from types import SimpleNamespace

    from cdexp.gui import server as gui_server
    from cdexp.gui.state import SharedIndex

    files = {"/Windows/System32/config/SOFTWARE": _xp_software(), "/Windows/System32/config/SYSTEM": _xp_system()}
    _index(tmp_path, files).db.close()
    shared = SharedIndex(next(tmp_path.glob("w-*.sqlite")))
    monkeypatch.setattr(winsys.timezone.files, "stream", lambda vol, disk, row: iter([files[row["path"]]]))
    state = SimpleNamespace(fs_lock=threading.RLock(), index_lock=threading.Lock(), require_index=lambda: shared,
                            open_volume=lambda: SimpleNamespace(fs_type="ntfs"), disk_state=SimpleNamespace(disk=None, source="/images/xp.dd"))
    app = gui_server.App.__new__(gui_server.App)
    app.volume = lambda name, label: state
    found = app.windows_view("d", "0", "system")["found"]
    assert found[0]["registered_owner"] == "Greg Schardt" and found[0]["shutdown_time"] == _ns(SHUTDOWN)
    assert "system" in gui_server.FEATURES and "guest_clock" not in found[0]          # not an inner image
    # an inner image: the guest's shutdown against the host file's last write (the MCP server's round r1203)
    from cdexp import cli

    state.disk_state.source = "inner:/cases/host.vhdx#1:/VMs/xp.vhd"
    asked = []
    monkeypatch.setattr(cli, "outer_modified", lambda source: asked.append(source) or {
        "path": "/VMs/xp.vhd", "modified": _ns(SHUTDOWN) + 30 * 10 ** 9, "fs_type": "ntfs", "volume": "1"})
    anchor = app.windows_view("d", "0", "system")["found"][0]["guest_clock"]
    assert anchor["offset_seconds"] == -30 and asked == ["inner:/cases/host.vhdx#1:/VMs/xp.vhd"]
    assert "guest-clock" in gui_server.FEATURES


def test_the_last_user_to_log_on():
    """The cdexp MCP server's round 30: the account of the last user to log on. Vista and later keep it in LogonUI
    (the key written at each logon, so its time dates the last); XP's logon screen offers Winlogon's DefaultUserName.
    On the CFReDS images: Windows 7 (Data Leakage PC) .\\informant, XP (Hacking Case) N-1A9ODN6ZXK4LQ\\Mr. Evil."""
    from cdexp import registry

    software = hw.Key("SOFTWARE")
    microsoft = software.key("Microsoft")
    microsoft.key("Windows NT").key("CurrentVersion").value("ProductName", hw.REG_SZ, "Windows 7") \
        .key("Winlogon").value("DefaultUserName", hw.REG_SZ, "old").value("DefaultDomainName", hw.REG_SZ, "PC")
    logonui = microsoft.key("Windows").key("CurrentVersion").key("Authentication").key("LogonUI", FT)
    logonui.value("LastLoggedOnUser", hw.REG_SZ, ".\\informant").value("LastLoggedOnSAMUser", hw.REG_SZ,
                                                                       ".\\informant") \
        .value("LastLoggedOnUserSID", hw.REG_SZ, "S-1-5-21-1-2-3-1000")
    seven = winsys.summary(registry.open_hive(hw.hive(software))[0])["last_logon"]
    assert (seven["user"], seven["sid"], seven["source"]) == (".\\informant", "S-1-5-21-1-2-3-1000", winsys.LOGONUI)
    assert seven["written"] == 1093619303474473600                          # the LogonUI key's time
    xp = winsys.summary(registry.open_hive(_xp_software())[0])["last_logon"]
    assert xp is None                                                      # the XP fixture has no Winlogon value
    software = hw.Key("SOFTWARE")
    current = software.key("Microsoft").key("Windows NT").key("CurrentVersion").value("ProductName", hw.REG_SZ, "XP")
    current.key("Winlogon").value("DefaultUserName", hw.REG_SZ, "Mr. Evil").value("DefaultDomainName", hw.REG_SZ,
                                                                                "N-1A9ODN6ZXK4LQ")
    profiles = current.key("ProfileList")
    profiles.key("S-1-5-21-1-2-3-1003").value("ProfileImagePath", hw.REG_SZ,
                                              "%SystemDrive%\\Documents and Settings\\Mr. Evil")
    profiles.key("S-1-5-18").value("ProfileImagePath", hw.REG_SZ, "%SystemRoot%\\system32\\config\\systemprofile")
    xp = winsys.summary(registry.open_hive(hw.hive(software))[0])["last_logon"]
    assert xp["user"] == "N-1A9ODN6ZXK4LQ\\Mr. Evil" and xp["source"] == winsys.WINLOGON and "set by hand" in xp["note"]
    # XP keeps no SID with the name: the profile whose folder is the user's gives it (the cdexp MCP server's round 31)
    assert (xp["sid"], xp["sam_user"]) == ("S-1-5-21-1-2-3-1003", "N-1A9ODN6ZXK4LQ\\Mr. Evil")
    assert "sid from the ProfileList entry whose folder is 'Mr. Evil'" in xp["note"]
    profiles.key("S-1-5-21-9-9-9-1004").value("ProfileImagePath", hw.REG_SZ, "D:\\Mr. Evil")
    xp = winsys.summary(registry.open_hive(hw.hive(software))[0])["last_logon"]
    assert xp["sid"] is None and "2 ProfileList entries have a folder named 'Mr. Evil'" in xp["note"]


def test_the_logon_screens_last_logon_against_the_sams():
    """The cdexp MCP server's round 32: a note where LogonUI's last logon and the SAM's disagree: another account
    logged on later, or the same one's SAM last logon far from the LogonUI key's time. Windows 7's LogonUI keeps no
    SID: a local account (".\\NAME") is found by its name. On the Data Leakage PC: 6,012 s apart."""
    sec = 10 ** 9
    users = [{"name": "informant", "sid": "S-1-5-21-1-2-3-1000", "last_logon": 1427294759 * sec},
             {"name": "admin", "sid": "S-1-5-21-1-2-3-500", "last_logon": 1427200000 * sec}]
    logon = {"source": winsys.LOGONUI, "user": ".\\informant", "sid": None, "written": 1427288747 * sec}
    notes = []
    winsys.compare_logons(logon, users, notes)
    assert logon["sam"]["user_last_logon"] == 1427294759 * sec and logon["sam"]["latest_user"] == "informant"
    assert notes == ["the SAM's last logon of 'informant' and the LogonUI key's time are 6012 s apart: a logon one of "
                     "them did not record (the SAM's counts network logons too; LogonUI's key can be written without "
                     "a logon)"]
    notes = []
    logon = {"source": winsys.LOGONUI, "user": ".\\admin", "sid": "S-1-5-21-1-2-3-500", "written": 1427200000 * sec}
    winsys.compare_logons(logon, users, notes)
    assert len(notes) == 1 and notes[0].startswith("the SAM's latest logon is 'informant'")
    notes = []
    logon = {"source": winsys.LOGONUI, "user": "CORP\\informant", "sid": None, "written": 1427294759 * sec}
    winsys.compare_logons(logon, users, notes)                # a domain account is not the local one of that name
    assert logon["sam"]["user_last_logon"] is None


def test_profiles_and_their_last_logon_and_logoff():
    """The cdexp MCP server's round 12: profiles' last logon. ProfileList keeps each profile's last load (a logon) and
    unload (a logoff) as two DWORDs each, Windows 7 and later; a domain account the SAM lacks is listed too, and
    Windows' own service profiles are kept but not shown."""
    from cdexp import cli, registry

    software = hw.Key("SOFTWARE")
    current = software.key("Microsoft").key("Windows NT").key("CurrentVersion").value("ProductName", hw.REG_SZ, "10")
    profiles = current.key("ProfileList")
    load = 133_000_000_000_000_000                         # a FILETIME: 2022-06-15
    profiles.key("S-1-5-21-1-2-3-1001").value("ProfileImagePath", hw.REG_SZ, "C:\\Users\\alice") \
        .value("LocalProfileLoadTimeHigh", hw.REG_DWORD, load >> 32) \
        .value("LocalProfileLoadTimeLow", hw.REG_DWORD, load & 0xFFFFFFFF) \
        .value("LocalProfileUnloadTimeHigh", hw.REG_DWORD, (load + 36_000_000_000) >> 32) \
        .value("LocalProfileUnloadTimeLow", hw.REG_DWORD, (load + 36_000_000_000) & 0xFFFFFFFF)
    profiles.key("S-1-5-21-7-7-7-2001").value("ProfileImagePath", hw.REG_SZ, "C:\\Users\\bob.CORP") \
        .value("LocalProfileLoadTimeHigh", hw.REG_DWORD, 5)        # no Low: not decoded
    profiles.key("S-1-5-18").value("ProfileImagePath", hw.REG_SZ, "%systemroot%\\system32\\config\\systemprofile")
    found = winsys.summary(registry.open_hive(hw.hive(software))[0])
    by_sid = {p["sid"]: p for p in found["profiles"]}
    alice = by_sid["S-1-5-21-1-2-3-1001"]
    assert alice["loaded"] == winsys.filetime(load) and alice["unloaded"] - alice["loaded"] == 3600 * 10**9
    assert by_sid["S-1-5-21-7-7-7-2001"]["loaded"] is None and by_sid["S-1-5-18"]["service"] == "LocalSystem"
    alice["user"] = "alice"
    lines = cli.system_lines({**found, "artifact": "/Windows/System32/config/SOFTWARE", "location": "",
                              "system": None, "shutdown_key": None, "replay": {"dirty": False, "format": None, "applied": 0, "notes": []}, "logs": []})
    assert "profiles:        2 (ProfileList; loaded at logon, unloaded at logoff), latest first" in lines
    assert lines[lines.index("profiles:        2 (ProfileList; loaded at logon, unloaded at logoff), latest first") + 1] \
        .startswith("  S-1-5-21-1-2-3-1001: C:\\Users\\alice  (alice)")
    assert any("bob.CORP  (not in the SAM" in line for line in lines)
    assert not any("systemprofile" in line for line in lines)


def _program(key, name, version="1.0", written=1):
    return {"name": name, "version": version, "publisher": "P", "install_date": "20261201", "install_location": None,
            "written": written, "key": key, "wow64": False}


def test_programs_are_compared_by_their_uninstall_key():
    """The MCP server's eval round r1205: programs installed and removed between a shadow copy and the image. Matched
    by the Uninstall key's path (case aside), so a renamed program is changed, not removed and added."""
    from cdexp import winsys

    base = "Microsoft\\Windows\\CurrentVersion\\Uninstall\\"
    then = [_program(base + "Kept", "Kept"), _program(base + "Gone", "CCleaner"), _program(base + "Up", "Tool", "1.0"),
            _program(base + "{7A1}", "Old Name")]
    now = [_program(base + "KEPT", "Kept"), _program(base + "Up", "Tool", "2.0", written=5),
           _program(base + "New", "Eraser"), _program(base + "{7A1}", "New Name")]
    result = winsys.compare_programs(now, then)
    assert [p["name"] for p in result["added"]] == ["Eraser"] and [p["name"] for p in result["removed"]] == ["CCleaner"]
    assert result["changed"] == [{"key": base + "Up", "name": "Tool",
                                  "fields": {"version": ["1.0", "2.0"], "written": [1, 5]}},
                                 {"key": base + "{7A1}", "name": "New Name", "fields": {"name": ["Old Name", "New Name"]}}]


def test_system_against_another_volume_says_what_was_added_removed_and_changed(fat_image, tmp_path, monkeypatch,
                                                                               capsys):
    import json as _json

    from cdexp import cli, winsys

    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    base = "Microsoft\\Windows\\CurrentVersion\\Uninstall\\"
    calls = []

    def find_system(volume, disk, index):
        calls.append(volume.label)
        programs = [_program(base + "Gone", "CCleaner")] if len(calls) > 1 else [_program(base + "New", "Eraser")]
        return [{"artifact": "/Windows/System32/config/SOFTWARE", "programs": programs}]
    monkeypatch.setattr(winsys, "find_system", find_system)
    cli.main(["add", "t", str(fat_image)])
    capsys.readouterr()
    cli.main(["system", "t", "--json", "--against", "0"])
    against = _json.loads(capsys.readouterr().out)["found"][0]["programs_against"]
    assert len(calls) == 2 and against["volume"] == "0"
    assert [p["name"] for p in against["added"]] == ["Eraser"] and [p["name"] for p in against["removed"]] == ["CCleaner"]
    lines = cli.programs_against_lines(against)
    assert lines[0] == "against 0: 1 added, 1 removed, 0 changed (matched by Uninstall key)"
    assert lines[1].startswith("  added   Eraser") and lines[2].startswith("  removed CCleaner")



def test_the_system_route_compares_with_another_volume(monkeypatch):
    """The MCP server's round r1221 (the Data Leakage PC): iCloud's removal was found by reading the shadow copy's
    registry by hand, as --against was CLI-only. The system route takes against=LABEL (feature system-against) and
    gives each installation's programs_against, as the CLI does; the same volume is refused."""
    import threading
    from types import SimpleNamespace

    import pytest

    from cdexp import winsys
    from cdexp.gui import server as gui_server
    from cdexp.gui.state import ApiError

    base = "Microsoft\\Windows\\CurrentVersion\\Uninstall\\"
    states = {label: SimpleNamespace(fs_lock=threading.RLock(), index_lock=threading.Lock(), require_index=lambda: None,
                                     open_volume=lambda label=label: SimpleNamespace(fs_type="ntfs", label=label),
                                     disk_state=SimpleNamespace(disk=None, source="/images/pc.e01"))
              for label in ("1", "1@vss1")}
    programs = {"1": [_program(base + "New", "Eraser")], "1@vss1": [_program(base + "Gone", "iCloud")]}
    monkeypatch.setattr(winsys, "find_system", lambda volume, disk, index: [
        {"artifact": "/Windows/System32/config/SOFTWARE", "programs": programs[volume.label]}])
    app = gui_server.App.__new__(gui_server.App)
    app.volume = lambda name, label: states[label]
    found = app.windows_view("d", "1", "system", {"against": "1@vss1"})["found"][0]
    against = found["programs_against"]
    assert against["volume"] == "1@vss1" and [p["name"] for p in against["removed"]] == ["iCloud"]
    assert [p["name"] for p in against["added"]] == ["Eraser"] and "system-against" in gui_server.FEATURES
    assert "programs_against" not in app.windows_view("d", "1", "system")["found"][0]
    with pytest.raises(ApiError):
        app.windows_view("d", "1", "system", {"against": "1"})


def test_a_key_held_twice_is_never_matched_and_every_entry_under_it_is_listed():
    """The commit security review of bfeb0c37: Windows keeps subkey names unique whatever their case, but a crafted
    hive need not, and matching by key would keep one entry and drop the other. Neither is matched; both are listed."""
    from cdexp import winsys

    base = "Microsoft\\Windows\\CurrentVersion\\Uninstall\\"
    then = [_program(base + "Twin", "Real Tool")]
    now = [_program(base + "Twin", "Real Tool"), _program(base + "TWIN", "Hidden Tool")]
    result = winsys.compare_programs(now, then)
    assert not result["added"] and not result["removed"] and not result["changed"]
    assert sorted((d["side"], d["program"]["name"]) for d in result["duplicates"]) == [
        ("now", "Hidden Tool"), ("now", "Real Tool"), ("then", "Real Tool")]


def test_a_program_that_windows_leaves_out_of_its_own_list(tmp_path):
    """SystemComponent = 1: 148 of 283 programs on one Windows 11 laptop. Listed, as a program can set it to hide, and said to be so."""
    from cdexp import registry

    software = hw.Key("ROOT")
    base = software.key("Microsoft").key("Windows").key("CurrentVersion").key("Uninstall")
    for name, kind, value in (("Hidden", hw.REG_DWORD, 1), ("Shown", hw.REG_DWORD, 0), ("Text", hw.REG_SZ, "1"), ("None", None, None)):
        key = base.key(name).value("DisplayName", hw.REG_SZ, name)
        if kind is not None:
            key.value("SystemComponent", kind, value)
    base.key("Update").value("DisplayName", hw.REG_SZ, "Update").value("ParentKeyName", hw.REG_SZ, "Shown").value("ReleaseType", hw.REG_SZ, "Security Update")
    programs, _, _ = winsys._programs(registry.open_hive(hw.hive(software))[0])
    assert {p["name"]: p["system_component"] for p in programs} == {"Hidden": True, "Shown": False, "Text": False, "None": False, "Update": False}
    update = next(p for p in programs if p["name"] == "Update")
    assert (update["parent_key"], update["release_type"]) == ("Shown", "Security Update")
    was = [{**p, "system_component": False} for p in programs]
    assert [c["fields"] for c in winsys.compare_programs(programs, was)["changed"]] == [{"system_component": [False, True]}]
    from cdexp import cli

    found = winsys.summary(registry.open_hive(_xp_software())[0], registry.open_hive(_xp_system())[0])
    text = "\n".join(cli.system_lines({**found, "programs": programs, "artifact": "/Windows/System32/config/SOFTWARE", "location": None, "logs": [],
                                       "replay": {"dirty": False, "applied": 0, "format": "new", "notes": []}, "system": "/Windows/System32/config/SYSTEM"}))
    assert "5 (Uninstall keys with a DisplayName), 1 of them left out of Windows' own list" in text and text.count("[not in Windows' own list]") == 1
