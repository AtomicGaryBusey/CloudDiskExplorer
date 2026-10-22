"""Windows accounts (SAM) and network settings (SYSTEM, SOFTWARE) decoded from hives (cdexp/winsys.py).

Hives come from tests/hivewriter.py, with values laid out as Windows lays them out; regipy's samparse plugin, an
independent reader, decodes the same SAM. The decoder was checked on real hives: NIST CFReDS's Hacking Case
(Windows XP: "Mr. Evil", 15 logons, last 2004-08-27 15:08:23 UTC), Digital Corpora's NPS 2011 Drug Traffic image
(Windows 7) and the Magnet Virtual Summit 2023 image (Windows 10, a Microsoft account); see docs/research-log.md.
"""

import json
import struct

import hivewriter as hw
from cdexp import winsys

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
