"""cdexp/macsys.py: `system`, `accounts` and `network` on a macOS volume.

The plists here are made in the shapes a macOS 27.0.1 virtual Mac wrote (docs/research-log.md 99, where the reader
was checked against sw_vers, scutil, dscl, id, networksetup and ipconfig on that Mac); the names and values are made
up."""

import json
import plistlib
import types
from datetime import datetime

import pytest
from workcount import at_most

from cdexp import cli, files, macsys, winsys
from cdexp.index import Index

DS = macsys.DSLOCAL
ADMIN_GUID, STAFF_GUID = "ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000050", "ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000014"
EVERYONE, LOCAL = sorted(macsys.BUILT_IN)
USER_GUID = "11111111-2222-3333-4444-555555555555"
SECRET = b"\x01\x02not-a-real-hash\x03"
SETUP_NS = 1_792_520_578_509_769_719


def _user(name, uid, gid=20, guid=USER_GUID, **extra):
    policy = plistlib.dumps({"creationTime": 1792520577.305479, "passwordLastSetTime": 1792520578.64834,
                             "failedLoginCount": 2, "failedLoginTimestamp": 1792600000.0}, fmt=plistlib.FMT_BINARY)
    record = {"name": [name], "uid": [str(uid)], "gid": [str(gid)], "realname": [name.title()],
              "home": [f"/Users/{name}"], "shell": ["/bin/zsh"], "generateduid": [guid],
              "authentication_authority": [";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2,SRP-RFC5054-4096-SHA512-PBKDF2>",
                                           ";SecureToken;"],
              "ShadowHashData": [SECRET], "accountPolicyData": [policy], "passwd": ["********"]}
    record.update(extra)
    return plistlib.dumps(record, fmt=plistlib.FMT_BINARY)


def _group(name, gid, guid, users=(), members=(), nested=()):
    record = {"name": [name], "gid": [str(gid)], "generateduid": [guid], "users": list(users),
              "groupmembers": list(members)}
    if nested:
        record["nestedgroups"] = list(nested)
    return plistlib.dumps(record)


CONTENTS = {
    macsys.SYSTEM_VERSION: plistlib.dumps({"ProductName": "macOS", "ProductUserVisibleVersion": "27.0.1",
                                           "ProductVersion": "27.0.1", "ProductBuildVersion": "26A434"}),
    macsys.PREFERENCES: plistlib.dumps({
        "Model": "VirtualMac2,1", "CurrentSet": "/Sets/SET",
        "System": {"System": {"ComputerName": "Example’s Mac"}, "Network": {"HostNames": {"LocalHostName": "Examples-Mac"}}},
        "Sets": {"SET": {"Network": {"Global": {"IPv4": {"ServiceOrder": ["B", "A"]}}}}},
        "NetworkServices": {
            "A": {"UserDefinedName": "Ethernet", "Interface": {"DeviceName": "en0", "Type": "Ethernet"},
                  "IPv4": {"ConfigMethod": "DHCP"}, "IPv6": {"ConfigMethod": "Automatic"}},
            "B": {"UserDefinedName": "Office", "Interface": {"DeviceName": "en1", "Type": "Ethernet",
                                                             "HiddenConfiguration": True},
                  "IPv4": {"ConfigMethod": "Manual", "Addresses": ["192.0.2.10"], "SubnetMasks": ["255.255.255.0"],
                           "Router": "192.0.2.1"}, "DNS": {"ServerAddresses": ["192.0.2.53"]}}}}),
    macsys.INTERFACES: plistlib.dumps({"Interfaces": [
        {"BSD Name": "en0", "IOMACAddress": bytes.fromhex("001c4244816a"), "IOBuiltin": True,
         "SCNetworkInterfaceInfo": {"UserDefinedName": "Ethernet"}, "SCNetworkInterfaceType": "Ethernet"},
        {"BSD Name": "en2", "IOMACAddress": bytes.fromhex("92b77e2373bf"),
         "SCNetworkInterfaceInfo": {"UserDefinedName": "Thunderbolt"}}]}),
    macsys.LEASES + "/en0.plist": plistlib.dumps({"IPAddress": "10.211.55.14", "LeaseLength": 1800,
                                                  "LeaseStartDate": datetime(2026, 11, 23, 0, 35, 38),
                                                  "RouterIPAddress": "10.211.55.1",
                                                  "RouterHardwareAddress": bytes.fromhex("001c42000018")}),
    macsys.INSTALL_HISTORY: plistlib.dumps([
        {"displayName": "macOS 27.0.1", "displayVersion": "27.0.1", "date": datetime(2026, 10, 20, 17, 46, 25),
         "processName": "softwareupdated"},
        {"displayName": "XProtectPayloads", "date": datetime(2026, 10, 20, 23, 13, 8)}]),
    macsys.LOGIN_WINDOW: plistlib.dumps({"lastUserName": "examiner"}),
    macsys.SETUP_DONE: b"",
    DS + "/users/examiner.plist": _user("examiner", 501, hint=["the usual"]),
    DS + "/users/root.plist": plistlib.dumps({"name": ["root"], "uid": ["0"], "gid": ["0"],
                                              "generateduid": ["FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000000"]}),
    DS + "/users/_spotlight.plist": plistlib.dumps({"name": ["_spotlight"], "uid": ["89"], "gid": ["89"]}),
    DS + "/groups/admin.plist": _group("admin", 80, ADMIN_GUID, users=["root", "examiner"]),
    DS + "/groups/staff.plist": _group("staff", 20, STAFF_GUID, users=["root"]),
    DS + "/groups/everyone.plist": _group("everyone", 12, EVERYONE),
    DS + "/groups/localaccounts.plist": _group("localaccounts", 61, LOCAL),
    DS + "/groups/access_ssh.plist": _group("com.apple.access_ssh", 399, "G-SSH", nested=[ADMIN_GUID]),
    DS + "/groups/lpoperator.plist": _group("_lpoperator", 100, "G-LPOP", nested=["G-LPADMIN"]),
    DS + "/groups/lpadmin.plist": _group("_lpadmin", 98, "G-LPADMIN", nested=[ADMIN_GUID, "G-LPOP"]),   # a loop
    DS + "/groups/sharepoint.plist": _group("com.apple.sharepoint.group.1", 701, "G-SP", nested=[EVERYONE]),
    DS + "/groups/other.plist": _group("other", 900, "G-OTHER", users=["somebody"]),
}
DELETED = {DS + "/users/leaver.plist": _user("leaver", 502, guid="99999999-2222-3333-4444-555555555555")}


def _index(tmp_path, contents, deleted=None):
    rows, made = [("/", None, "", "dir", 0, 1, 0)], {"/"}
    for path, data, gone in [(p, d, 0) for p, d in contents.items()] + [(p, d, 1) for p, d in (deleted or {}).items()]:
        parts = path.strip("/").split("/")
        for i in range(1, len(parts)):
            folder = "/" + "/".join(parts[:i])
            if folder not in made:
                made.add(folder)
                rows.append((folder, "/" + "/".join(parts[:i - 1]) if i > 1 else "/", parts[i - 1], "dir", 0,
                             len(rows) + 10, 0))
        rows.append((path, path.rpartition("/")[0] or "/", parts[-1], "file", len(data), len(rows) + 10, gone,
                     SETUP_NS if path == macsys.SETUP_DONE else None, 1_793_000_000_000_000_000))
    ix = Index(tmp_path / f"index-{len(contents)}")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    return ix


@pytest.fixture
def mac(tmp_path, monkeypatch):
    every = {**CONTENTS, **DELETED}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([every[row["path"]]]))
    return _index(tmp_path, CONTENTS, DELETED)


def test_the_system_is_named_from_its_own_files(mac):
    (found,) = macsys.find_system(None, None, mac)
    assert (found["system"], found["product"], found["version"], found["build"]) == ("macos", "macOS", "27.0.1",
                                                                                   "26A434")
    assert (found["computer_name"], found["local_host_name"], found["host_name"]) == ("Example’s Mac", "Examples-Mac",
                                                                                      None)
    assert found["model"] == "VirtualMac2,1" and found["setup_done"] == SETUP_NS and found["last_user"] == "examiner"
    assert found["os_installs"] == [{"name": "macOS 27.0.1", "version": "27.0.1", "time": 1_792_518_385_000_000_000,
                                     "process": "softwareupdated"}]          # the XProtect data update is not one
    assert not found["notes"]


def test_each_account_with_its_times_and_hash_kinds_never_the_hash(mac):
    (found,) = macsys.find_accounts(None, None, mac)
    users = {u["name"]: u for u in found["users"]}
    me = users["examiner"]
    assert (me["uid"], me["gid"], me["primary_group"], me["home"], me["shell"]) == (501, 20, "staff",
                                                                                    "/Users/examiner", "/bin/zsh")
    assert me["created"] == 1_792_520_577_305_479_000 and me["password_set"] == 1_792_520_578_648_340_000
    assert me["failed_logins"] == 2 and me["last_failed_login"] == 1_792_600_000_000_000_000
    assert me["password_hashes"] == ["SALTED-SHA512-PBKDF2", "SRP-RFC5054-4096-SHA512-PBKDF2"] and me["secure_token"]
    assert me["hint"] == "the usual" and not me["service"] and not me["disabled"]
    assert SECRET.hex() not in json.dumps(found, default=str) and "not-a-real-hash" not in json.dumps(found, default=str)
    assert users["_spotlight"]["service"] and not users["root"]["service"]
    assert found["deleted_records"] == [DS + "/users/leaver.plist"]
    assert any("1 deleted record file(s)" in n for n in found["notes"])


def test_groups_are_worked_out_as_id_gives_them(mac):
    """Direct, primary, built-in (everyone, localaccounts: they name no one) and nested to any depth, a loop of
    nesting followed once: as `id` gave the 16 groups of the account on the test Mac."""
    (found,) = macsys.find_accounts(None, None, mac)
    me = next(u for u in found["users"] if u["name"] == "examiner")
    assert me["groups_direct"] == ["admin"]
    assert me["groups"] == sorted(["admin", "staff", "everyone", "localaccounts", "com.apple.access_ssh", "_lpadmin",
                                   "_lpoperator", "com.apple.sharepoint.group.1"])
    assert "other" not in me["groups"]


def test_network_services_in_macos_order_with_their_interfaces_and_leases(mac):
    (found,) = macsys.find_network(None, None, mac)
    assert [s["name"] for s in found["services"]] == ["Office", "Ethernet"]          # the current set's order
    office = found["services"][0]
    assert (office["device"], office["ipv4"], office["ipv4_addresses"], office["ipv4_router"], office["dns"],
            office["hidden"]) == ("en1", "Manual", ["192.0.2.10"], "192.0.2.1", ["192.0.2.53"], True)
    assert {i["device"]: i["mac"] for i in found["interfaces"]} == {"en0": "00:1c:42:44:81:6a",
                                                                    "en2": "92:b7:7e:23:73:bf"}
    (lease,) = found["leases"]
    assert (lease["interface"], lease["address"], lease["router"], lease["router_mac"]) == (
        "en0", "10.211.55.14", "10.211.55.1", "00:1c:42:00:00:18")
    assert lease["start"] == 1_795_394_138_000_000_000 and lease["end"] - lease["start"] == 1800 * 10 ** 9


def test_a_volume_without_macos_gives_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(files, "stream", lambda *a, **k: iter([b""]))
    ix = _index(tmp_path, {"/etc/hostname": b"box\n"})
    assert macsys.find_system(None, None, ix) == macsys.find_accounts(None, None, ix) == \
        macsys.find_network(None, None, ix) == [] and not macsys.is_macos(ix)


@pytest.mark.parametrize("damage", ["not a plist", "an array", "policy", "huge"])
def test_damaged_records_are_notes_not_failures(tmp_path, monkeypatch, damage):
    contents = dict(CONTENTS)
    if damage == "not a plist":
        contents[DS + "/users/examiner.plist"] = b"<?xml version='1.0'?><plist><dict><key>name"
        contents[macsys.PREFERENCES] = b"bplist00\xff\xff"
    elif damage == "an array":
        contents[DS + "/users/examiner.plist"] = plistlib.dumps(["x"])
        contents[macsys.PREFERENCES] = plistlib.dumps({"NetworkServices": ["x"], "Sets": 3, "System": "y"})
    elif damage == "policy":
        contents[DS + "/users/examiner.plist"] = _user("examiner", 501, accountPolicyData=[b"garbage"])
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    ix = _index(tmp_path, contents)
    if damage == "huge":
        ix.db.execute("UPDATE entries SET size = ? WHERE path = ?", (macsys.MAX_PLIST + 1, DS + "/users/examiner.plist"))
    for find in (macsys.find_system, macsys.find_accounts, macsys.find_network):
        (found,) = find(None, None, ix)
        assert found["system"] == "macos"
    (accounts,) = macsys.find_accounts(None, None, ix)
    names = {u["name"] for u in accounts["users"]}
    if damage == "policy":
        assert "examiner" in names and any("accountPolicyData not read" in n for n in accounts["notes"])
    else:
        assert "examiner" not in names and any("examiner.plist" in n for n in accounts["notes"])


def test_the_commands_give_macos_beside_windows_and_linux(mac, capsys, monkeypatch):
    """winsys's finders add the macOS finding; `usb` on a Mac says where USB devices are recorded instead."""
    monkeypatch.setattr(winsys, "_each_installation", lambda index, name: ([], False))
    assert [f["system"] for f in winsys.find_accounts(None, None, mac)] == ["macos"]
    assert [f["system"] for f in winsys.find_network(None, None, mac)] == ["macos"]
    assert [f["system"] for f in winsys.find_system(None, None, mac)] == ["macos"]
    session = types.SimpleNamespace(volume=types.SimpleNamespace(label="1", fs_type="apfs"), disk=None, index=mac,
                                    close=lambda: None, source="/images/mac.img")   # as Session sets it
    monkeypatch.setattr(cli, "Session", lambda args: session)
    for command, expect in (("system", "product:         macOS 27.0.1 (build 26A434)"),
                            ("accounts", "password hashes: SALTED-SHA512-PBKDF2, SRP-RFC5054-4096-SHA512-PBKDF2 (never"),
                            ("network", "Office: en1, IPv4 Manual; address 192.0.2.10; router 192.0.2.1"),
                            ("usb", "macOS keeps no registry of the USB devices it saw")):
        getattr(cli, f"cmd_{command}")(types.SimpleNamespace(json=False))
        out = capsys.readouterr().out
        assert expect in out, (command, out)
    cli.cmd_accounts(types.SimpleNamespace(json=True))
    assert json.loads(capsys.readouterr().out)["found"][0]["system"] == "macos"


def test_the_api_says_it_reads_macos():
    from cdexp.gui import server

    assert "macos-system" in server.FEATURES


def test_a_failing_reader_is_an_error_finding(mac, monkeypatch):
    monkeypatch.setattr(macsys, "find_network", lambda *a: 1 / 0)
    (found,) = winsys._macos("network", None, None, mac)
    assert found["system"] == "macos" and found["error"].startswith("ZeroDivisionError")
    assert cli.network_lines(found)[1] == "  error: ZeroDivisionError: division by zero"


def test_a_long_nesting_chain_is_worked_out_in_linear_time(tmp_path, monkeypatch):
    """The commit security reviews of 834437fa and 6c351aa5: a crafted directory of many groups nested in a chain,
    every account in the first, made the membership search groups^2 per account (62 s here before the first fix),
    then a walk per account. Each group's containing groups are worked out once now."""

    contents = {k: v for k, v in CONTENTS.items() if "/groups/" not in k}
    n = 1500
    for i in range(n):
        contents[f"{DS}/groups/g{i:04}.plist"] = _group(f"g{i}", 1000 + i, f"G{i}",
                                                       users=["examiner"] + [f"u{j}" for j in range(400)]
                                                       if i == 0 else (), nested=[f"G{i - 1}"] if i else ())
    for i in range(400):
        contents[f"{DS}/users/u{i:03}.plist"] = _user(f"u{i}", 600 + i, guid=f"U{i}")
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    ix = _index(tmp_path, contents)
    with at_most(3_000_000, macsys):         # a count, not a time: each group's containing groups are worked out once
        (found,) = macsys.find_accounts(None, None, ix)
    me = next(u for u in found["users"] if u["name"] == "examiner")
    assert len(me["groups"]) == n and me["groups_direct"] == ["g0"]          # every group of the chain, once


def test_dense_nesting_with_loops_is_worked_out_once(tmp_path, monkeypatch):
    """Every group nesting many others, loops among them: each account still costs only its own groups."""
    import random

    random.seed(5)
    contents = {k: v for k, v in CONTENTS.items() if "/groups/" not in k}
    n = 600
    for i in range(n):
        contents[f"{DS}/groups/g{i:04}.plist"] = _group(
            f"g{i}", 1000 + i, f"G{i}", users=[f"u{j}" for j in range(300)] if i % 50 == 0 else (),
            nested=[f"G{random.randrange(n)}" for _ in range(200)] + ["NO-SUCH-GROUP"])
    for i in range(300):
        contents[f"{DS}/users/u{i:03}.plist"] = _user(f"u{i}", 600 + i, guid=f"U{i}")
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    ix = _index(tmp_path, contents)
    with at_most(5_000_000, macsys):         # a count, not a time: each group's containing groups are worked out once
        (found,) = macsys.find_accounts(None, None, ix)
    u0 = next(u for u in found["users"] if u["name"] == "u0")
    assert len(u0["groups"]) == n                                    # 200 random nestings each reach every group
    g = next(g for g in found["groups"] if g["name"] == "g1")
    assert g["nested_unknown_count"] == 1 and "NO-SUCH-GROUP" not in g["nested"]


def test_no_cap_hides_an_accounts_membership(tmp_path, monkeypatch):
    """The commit security review of 6c351aa5: a group padded with names that are no account must not push a real
    account out of it. Every entry naming an account is kept; the others are listed to MAX_OTHER_MEMBERS and
    counted, said so."""
    contents = dict(CONTENTS)
    padding = [f"x{i}" for i in range(macsys.MAX_OTHER_MEMBERS + 5)]
    contents[DS + "/groups/admin.plist"] = _group("admin", 80, ADMIN_GUID, users=padding + ["examiner"])
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    (found,) = macsys.find_accounts(None, None, _index(tmp_path, contents))
    me = next(u for u in found["users"] if u["name"] == "examiner")
    assert "admin" in me["groups_direct"]
    admin = next(g for g in found["groups"] if g["name"] == "admin")
    assert admin["users"] == ["examiner"] and admin["other_users_count"] == len(padding)
    assert len(admin["other_users"]) == macsys.MAX_OTHER_MEMBERS
    assert any(f"{len(padding)} names that are no local account" in n for n in found["notes"])


def test_memory_holds_one_record_at_a_time(tmp_path, monkeypatch):
    """The commit security review of 0c1b764a: every user's whole record (its picture too) and every group's whole
    nestedgroups list were held until the end, and plistlib's XML parser keeps each value it parsed until a cycle
    collection. Each is now cut to what is shown as it is read, and a large XML plist's parser is collected."""
    import tracemalloc

    contents = dict(CONTENTS)
    for i in range(30):
        contents[f"{DS}/users/p{i:02}.plist"] = _user(f"p{i}", 700 + i, guid=f"P{i}", jpegphoto=[bytes(1 << 20)])
    for i in range(10):
        contents[f"{DS}/groups/n{i:02}.plist"] = _group(f"n{i}", 3000 + i, f"N{i}",
                                                       nested=[f"UNKNOWN-{i}-{j}" for j in range(20_000)])
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    ix = _index(tmp_path, contents)
    tracemalloc.start()
    try:
        (found,) = macsys.find_accounts(None, None, ix)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 20 << 20, peak      # 30 MiB of pictures, 200,000 nesting entries: 63 MiB before, 4 MiB now
    assert next(g for g in found["groups"] if g["name"] == "n0")["nested_unknown_count"] == 20_000
    assert next(u for u in found["users"] if u["name"] == "p0")["groups"]


def test_a_large_plist_that_fails_part_way_is_not_kept(tmp_path, monkeypatch):
    """The commit security review of 557c30b7: the collection after a large XML plist was skipped when the parse
    failed, so a directory of large plists cut short kept every value parsed before the error."""
    import tracemalloc

    contents = dict(CONTENTS)
    whole = _group("cut", 1, "G-CUT", nested=[f"UNKNOWN-{j}" for j in range(20_000)])
    for i in range(10):
        contents[f"{DS}/groups/cut{i}.plist"] = whole[:-200]              # no closing tags: the parse fails at the end
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    ix = _index(tmp_path, contents)
    tracemalloc.start()
    try:
        (found,) = macsys.find_accounts(None, None, ix)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 12 << 20, peak
    assert sum("cut" in n and "not read" in n for n in found["notes"]) == 10


def _ns_of(*when):
    return int((datetime(*when) - datetime(1970, 1, 1)).total_seconds()) * 10 ** 9


KNOWN = {   # the newer list, in the shape mac_apt reads (macOS 11 and later); every name and place is made up
    "wifi.network.ssid.Example Cafe": {
        "SSID": b"Example Cafe", "SupportedSecurityTypes": "WPA2 Personal", "AddReason": "Manual",
        "AddedAt": datetime(2026, 1, 2, 3, 4, 5), "UpdatedAt": datetime(2026, 2, 1, 0, 0, 0),
        "JoinedByUserAt": datetime(2026, 1, 2, 3, 4, 6), "JoinedBySystemAt": datetime(2026, 3, 1, 8, 0, 0),
        "LastDiscoveredAt": datetime(2026, 3, 2, 9, 0, 0),
        "BSSList": [{"BSSID": "02:00:5e:10:00:01", "LastAssociatedAt": datetime(2026, 3, 1, 8, 0, 1),
                     "Location": {"LocationLatitude": 51.5, "LocationLongitude": -0.12, "LocationAccuracy": 35.0,
                                  "LocationTimestamp": datetime(2026, 3, 1, 7, 59, 0)}}],
        "__OSSpecific__": {"ChannelHistory": [{"Channel": 36, "Timestamp": datetime(2026, 3, 1, 8, 0, 2)}],
                           "BSSIDList": [{"LEAKY_AP_BSSID": "02:00:5e:10:00:02"}],
                           "CaptiveProfile": {"CaptiveNetwork": True}, "TemporarilyDisabled": False},
        "SomethingNew": 1},
    "wifi.network.ssid.\\xff": {"SSID": b"\xffnet\x1b[31m", "AddedAt": datetime(2026, 4, 1)},
}
AIRPORT_PLIST = {"Version": 2500, "PreferredOrder": ["wifi.ssid.486f6d65", "wifi.ssid.4f6c64"],
                 "KnownNetworks": {
                     "wifi.ssid.4f6c64": {"SSIDString": "Old", "SecurityType": "Open",
                                          "LastConnected": datetime(2019, 5, 6, 7, 8, 9),
                                          "PossiblyHiddenNetwork": True,
                                          "BSSIDHistory": [{"BSSID": "02:00:5e:10:00:03",
                                                            "Timestamp": datetime(2019, 5, 6, 7, 8, 10)}]},
                     "wifi.ssid.486f6d65": {"SSID": b"Home", "SSIDString": "Home", "SecurityType": "WPA2 Personal",
                                            "AddedAt": datetime(2018, 1, 1)}},
                 # earlier versions: one as Mac OS X 10.9 kept it, one empty (nothing to read)
                 "UpdateHistory": [{"Timestamp": datetime(2019, 1, 1), "Previous": {
                     "Version": 14, "RememberedNetworks": [{"SSIDString": "Gone", "SecurityType": "WEP",
                                                            "LastConnected": datetime(2017, 2, 3, 4, 5, 6)}]}},
                                   {"Timestamp": datetime(2019, 6, 1), "Previous": {}}]}


def _wifi_mac(tmp_path, monkeypatch, extra, base=CONTENTS):
    contents = {**base, **extra}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    return _index(tmp_path, contents)


def test_remembered_wifi_networks_from_both_lists(tmp_path, monkeypatch):
    ix = _wifi_mac(tmp_path, monkeypatch, {macsys.WIFI_KNOWN: plistlib.dumps(KNOWN, fmt=plistlib.FMT_BINARY),
                                           macsys.AIRPORT: plistlib.dumps(AIRPORT_PLIST)})
    (found,) = macsys.find_network(None, None, ix)
    assert found["wifi_files"] == [macsys.WIFI_KNOWN, macsys.AIRPORT]
    by = {n["name"][:4]: n for n in found["wifi"]}                     # plistlib writes keys sorted
    cafe, odd, old, home = by["Exam"], by["\\xff"], by["Old"], by["Home"]
    assert [n["file"] for n in found["wifi"]] == [macsys.WIFI_KNOWN] * 2 + [macsys.AIRPORT] * 3   # one archived
    assert (cafe["name"], cafe["security"], cafe["add_reason"], cafe["captive"], cafe["temporarily_disabled"]) == (
        "Example Cafe", "WPA2 Personal", "Manual", True, False)
    assert (cafe["added"], cafe["joined_by_user"], cafe["joined_by_system"], cafe["last_discovered"]) == (
        _ns_of(2026, 1, 2, 3, 4, 5), _ns_of(2026, 1, 2, 3, 4, 6), _ns_of(2026, 3, 1, 8), _ns_of(2026, 3, 2, 9))
    assert cafe["access_points"] == [{"bssid": "02:00:5e:10:00:01", "last_associated": _ns_of(2026, 3, 1, 8, 0, 1),
                                      "latitude": 51.5, "longitude": -0.12, "location_accuracy": 35.0,
                                      "location_time": _ns_of(2026, 3, 1, 7, 59), "channel": None,
                                      "channel_flags": None, "dhcp_server": None, "dhcpv6_server": None,
                                      "ipv4_signature": None, "ipv6_signature": None, "awdl_time": None}]
    assert cafe["other_bssids"] == ["02:00:5e:10:00:02"]
    assert cafe["channels"] == [{"channel": 36, "time": _ns_of(2026, 3, 1, 8, 0, 2)}]
    assert cafe["keys_not_read"] == ["SomethingNew"]                     # a key no reader knows is named, not dropped
    assert odd["ssid_hex"] == "ff6e65741b5b33316d" and odd["name"].startswith("\\xffnet")
    assert (old["name"], old["preferred"], old["hidden"], old["possibly_hidden"], old["last_connected"]) == (
        "Old", 2, None, True, _ns_of(2019, 5, 6, 7, 8, 9))
    assert old["access_points"][0]["bssid"] == "02:00:5e:10:00:03"
    assert (home["name"], home["preferred"], home["security"]) == ("Home", 1, "WPA2 Personal")
    gone = next(n for n in found["wifi"] if n["name"] == "Gone")          # from the list as it was before 2019
    assert (gone["security"], gone["last_connected"], gone["archived"], gone["archived_version"]) == \
        ("WEP", _ns_of(2017, 2, 3, 4, 5, 6), _ns_of(2019, 1, 1), 14)
    assert old["archived"] is None and home["archived_version"] is None and gone["from_update_history"] is True
    assert old["from_update_history"] is False
    assert any("an earlier version of the list (version 14, archived 2019-01-01T00:00:00Z) in its UpdateHistory: "
               "1 network(s)" in n for n in found["notes"])
    assert macsys.UNCHECKED_WIFI in found["notes"]                       # the reading is said to be unchecked


def test_the_older_keys_and_the_oldest_list(tmp_path, monkeypatch):
    """The older file's keys before version 2500 (wifi.ssid.<HEX>), and RememberedNetworks (10.9 and before)."""
    older = {"Version": 2200, "KnownNetworks": {"wifi.ssid.<4e6574>": {"SecurityType": "Open"}}}
    ix = _wifi_mac(tmp_path, monkeypatch, {macsys.AIRPORT: plistlib.dumps(older)})
    (found,) = macsys.find_network(None, None, ix)
    assert [n["name"] for n in found["wifi"]] == ["Net"]
    oldest = {"Version": 14, "RememberedNetworks": [{"SSIDString": "Lab", "SecurityType": "WEP",
                                                     "LastConnected": datetime(2013, 1, 1)}, "junk"]}
    (tmp_path / "b").mkdir()
    ix = _wifi_mac(tmp_path / "b", monkeypatch, {macsys.AIRPORT: plistlib.dumps(oldest)})
    (found,) = macsys.find_network(None, None, ix)
    assert [(n["name"], n["last_connected"]) for n in found["wifi"]] == [("Lab", _ns_of(2013, 1, 1))]
    assert any("1 entries are not networks" in n for n in found["notes"])


def test_a_volume_with_only_a_wifi_list_and_damaged_lists(tmp_path, monkeypatch):
    ix = _wifi_mac(tmp_path, monkeypatch, {macsys.WIFI_KNOWN: plistlib.dumps(KNOWN)}, base={})
    (found,) = macsys.find_network(None, None, ix)
    assert found["artifact"] == macsys.WIFI_KNOWN and len(found["wifi"]) == 2 and found["services"] == []
    (tmp_path / "b").mkdir()
    ix = _wifi_mac(tmp_path / "b", monkeypatch, {macsys.WIFI_KNOWN: plistlib.dumps(["x"]),
                                                 macsys.AIRPORT: b"bplist00\xff"})
    (found,) = macsys.find_network(None, None, ix)
    assert found["wifi"] == [] and found["wifi_files"] == []
    assert any("known-networks.plist: not a dictionary" in n for n in found["notes"])
    assert any("airport.preferences.plist: not read" in n for n in found["notes"])


def test_a_network_lists_a_bounded_number_of_access_points(tmp_path, monkeypatch):
    many = {"wifi.network.ssid.Busy": {"SSID": b"Busy", "BSSList": [
        {"BSSID": f"02:00:5e:00:{i // 256:02x}:{i % 256:02x}"} for i in range(macsys.MAX_BSS + 5)]}}
    ix = _wifi_mac(tmp_path, monkeypatch, {macsys.WIFI_KNOWN: plistlib.dumps(many)})
    (found,) = macsys.find_network(None, None, ix)
    (busy,) = found["wifi"]
    assert len(busy["access_points"]) == macsys.MAX_BSS and busy["access_points_count"] == macsys.MAX_BSS + 5
    assert f"... {macsys.MAX_BSS + 5} access points in all" in "\n".join(cli.mac_network_lines(found))


def test_the_network_command_shows_wifi_safely(tmp_path, monkeypatch, capsys):
    ix = _wifi_mac(tmp_path, monkeypatch, {macsys.WIFI_KNOWN: plistlib.dumps(KNOWN)})
    monkeypatch.setattr(winsys, "_each_installation", lambda index, name: ([], False))
    session = types.SimpleNamespace(volume=types.SimpleNamespace(label="1", fs_type="apfs"), disk=None, index=ix,
                                    close=lambda: None)
    monkeypatch.setattr(cli, "Session", lambda args: session)
    cli.cmd_network(types.SimpleNamespace(json=False))
    out = capsys.readouterr().out
    assert f"Wi-Fi networks:  2 remembered ({macsys.WIFI_KNOWN})" in out
    assert "'Example Cafe': security WPA2 Personal  [captive portal]" in out
    assert "access point 02:00:5e:10:00:01, last joined 2026-03-01T08:00:01Z" in out
    assert "the Mac at 51.5, -0.12 (within 35.0 m)" in out
    assert "\x1b" not in out and "SSID bytes ff6e65741b5b33316d" in out     # a crafted name prints no escape code


def test_the_network_command_marks_an_earlier_version(tmp_path, monkeypatch, capsys):
    ix = _wifi_mac(tmp_path, monkeypatch, {macsys.AIRPORT: plistlib.dumps(AIRPORT_PLIST)})
    monkeypatch.setattr(winsys, "_each_installation", lambda index, name: ([], False))
    session = types.SimpleNamespace(volume=types.SimpleNamespace(label="1", fs_type="apfs"), disk=None, index=ix,
                                    close=lambda: None)
    monkeypatch.setattr(cli, "Session", lambda args: session)
    cli.cmd_network(types.SimpleNamespace(json=False))
    out = capsys.readouterr().out
    assert "'Gone': security WEP; from an earlier version of the list (its UpdateHistory, version 14, archived " \
           "2019-01-01T00:00:00Z)" in out
    assert "'Old': security Open; preferred #2  [possibly hidden]" in out          # the list itself: no such mark


KNOWN_27 = {   # the keys macOS 27.2.1 writes (research log 102); every value is made up
    "wifi.network.ssid.Example Train": {
        "SSID": b"Example Train", "SupportedSecurityTypes": "Open", "AddedAt": datetime(2026, 5, 1),
        "Hidden": True, "Public": True, "Moving": True, "AutoJoinDisabled": True, "ManagedByMDM": False,
        "CaptiveProfile": {"CaptiveNetwork": True, "CaptiveWebSheetLoginDate": datetime(2026, 5, 1, 9, 30)},
        "CachedPrivateMACAddress": "06:00:5e:10:00:09", "CachedPrivateMACAddressUpdatedAt": datetime(2026, 5, 1, 9),
        "LastDisconnectTimestamp": datetime(2026, 5, 1, 11), "LastDisconnectReason": 8,
        "BSSList": [{"BSSID": "02:00:5e:10:00:07", "Channel": 149, "LastAssociatedAt": datetime(2026, 5, 1, 9, 1)}],
        "__OSSpecific__": {"ChannelHistory": [], "CollocatedGroup": [], "RoamingProfileType": "Single",
                           "TemporarilyDisabled": False},
        "SystemMode": True},
    "wifi.network.passpoint.example": {
        "SupportedSecurityTypes": "WPA2 Enterprise", "AddedAt": datetime(2026, 6, 1),
        "PasspointDisplayName": "Example\x1b[31m", "PasspointDomain": "hotspot.example",
        "PasspointNAIRealmList": ["realm.example", 7], "Hidden": False, "__OSSpecific__": {}},
}


def test_the_keys_macos_27_writes(tmp_path, monkeypatch, capsys):
    """On a real Mac (macOS 27.2.1) Hidden and CaptiveProfile are top-level keys, and a Passpoint profile has no
    SSID: each is read, and the Passpoint profile is named by its display name and domain."""
    ix = _wifi_mac(tmp_path, monkeypatch, {macsys.WIFI_KNOWN: plistlib.dumps(KNOWN_27, fmt=plistlib.FMT_BINARY)})
    (found,) = macsys.find_network(None, None, ix)
    train, hotspot = sorted(found["wifi"], key=lambda n: n["key"], reverse=True)
    assert (train["hidden"], train["public"], train["moving"], train["auto_join_disabled"], train["captive"]) == \
        (True, True, True, True, True)
    assert (train["managed_by_mdm"], train["captive_login"]) == (False, _ns_of(2026, 5, 1, 9, 30))
    assert (train["private_mac"], train["private_mac_updated"]) == ("06:00:5e:10:00:09", _ns_of(2026, 5, 1, 9))
    assert (train["last_disconnect"], train["last_disconnect_reason"]) == (_ns_of(2026, 5, 1, 11), 8)
    assert train["access_points"][0]["channel"] == 149 and train["passpoint"] is None
    assert train["keys_not_read"] == [] and train["system_mode"] is True
    assert hotspot["name"] is None and hotspot["hidden"] is False
    assert hotspot["passpoint"] == {"display_name": "Example\x1b[31m", "domain": "hotspot.example",
                                    "realms": ["realm.example"], "realms_count": 2}
    monkeypatch.setattr(winsys, "_each_installation", lambda index, name: ([], False))
    session = types.SimpleNamespace(volume=types.SimpleNamespace(label="1", fs_type="apfs"), disk=None, index=ix,
                                    close=lambda: None)
    monkeypatch.setattr(cli, "Session", lambda args: session)
    cli.cmd_network(types.SimpleNamespace(json=False))
    out = capsys.readouterr().out
    assert "'Example Train': security Open  [hidden]  [captive portal]  [auto-join off]  [public]  [moving]" in out
    assert "last disconnected 2026-05-01T11:00:00Z; captive portal login 2026-05-01T09:30:00Z; disconnect reason 8" \
        in out
    assert "private MAC address 06:00:5e:10:00:09, since 2026-05-01T09:00:00Z" in out
    assert "access point 02:00:5e:10:00:07, channel 149, last joined" in out
    assert "(Passpoint 'Example" in out and "domain hotspot.example): security WPA2 Enterprise" in out
    assert "Passpoint realms: realm.example (2 in all)" in out and "\x1b" not in out


KNOWN_RICH = {   # every key CoreWiFi names that a real Mac's file did not have, and the rest it had; made up
    "wifi.network.ssid.Example Home": {
        "SSID": b"Example Home", "SupportedSecurityTypes": "WPA3 Personal", "AddedAt": datetime(2026, 7, 1),
        "SystemMode": True, "JoinedBySystemAtWeek": 1350, "is2GHzBssPresent": True,
        "BrokenBackhaulState": "not broken", "BrokenBackhaulStateUdatedAt": datetime(2026, 7, 2),
        "CachedNetworkID": bytes(range(32)), "PayloadUUID": "00000000-0000-4000-8000-000000000001",
        "PrivateMACAddressEvaluatedAt": datetime(2026, 7, 3),
        "UserPreferredNetworkNames": {"Example Phone\x1b[2J": datetime(2026, 7, 4)},
        "SeamlessSSIDList": [b"Example Home 5G", b"\xff\x1b"],
        "__OSSpecific__": {"RoamingProfileType": "Multi", "CollocatedGroup": ["wifi.network.ssid.Example Shed"],
                           "ChannelHistory": [], "TemporarilyDisabled": False},
        "ReceivedFromDeviceName": "Example's iPad\x1b[31m", "ReceivedFromDeviceAt": datetime(2026, 7, 5),
        "RemovedAt": datetime(2026, 8, 1), "TotalNetworkUsage": 12.5, "LowDataMode": False,
        "NetworkOfInterestHomeState": 1, "CachedNetworkIDx": 1,
        "EAPClientConfiguration": {"UserName": "secret-user", "TLSTrustedServerNames": ["a"]},
        "DiscoveredDevices": [{"x": 1}, "dev", b"\x01"],
        "BSSList": [{"BSSID": "02:00:5e:10:00:08", "Channel": 36, "ChannelFlags": 1040,
                     "DHCPServerID": bytes([192, 0, 2, 1]), "DHCPv6ServerID": b"\x00\x01",
                     "IPv4NetworkSignature": "IPv4.Router=192.0.2.1;IPv4.RouterHardwareAddress=02:00:5e:10:00:08",
                     "AWDLRealTimeModeTimestamp": datetime(2026, 7, 6)}]},
}
AIRPORT_27 = {"Version": 7200, "Counter": 3, "PreferredOrder": [], "RememberJoinedNetworks": True,
              "RequireAdminNetworkChange": False, "PrivateMACAddressModeSystemSetting": 1,
              "DeviceUUID": "00000000-0000-4000-8000-000000000002",
              "PrivateMACAddressDeviceKey": b"k" * 32, "PrivateMACAddressRotationKey": b"r" * 16,
              "PrivateMACAddressRotationKeyTimestamp": datetime(2026, 6, 1)}
def _nsdata(raw: bytes) -> str:
    """The description macOS 27.2.1 writes for an SSID's bytes: over 24 bytes, the first 16 and the last 8 only."""
    if len(raw) <= 24:
        return f"{{length = {len(raw)}, bytes = 0x{raw.hex()}}}"
    groups = lambda b: " ".join(b[i:i + 4].hex() for i in range(0, len(b), 4))
    return f"{{length = {len(raw)}, bytes = 0x{groups(raw[:16])} ... {groups(raw[-8:])} }}"


LONG_NAME = "Example Coffee Shop Guest WiFi".encode()
TRACER = {"AssociationSSIDMap": {"<4578616d706c65>": 4, "Plain\x1b[1m": 1, _nsdata(b"Example Cafe"): 7,
                                 _nsdata(LONG_NAME): 2, _nsdata(b"\xffExample"): 1},
          "InternalAssociationSSIDMap": {_nsdata(b"Example Cafe"): 1},
          "RoamSSIDMap": {"<4578616d706c65>": 2},
          "FailedJoinSSIDMap": {"<4f74686572>": 3}, "LastSubmissionTimestamp": datetime(2026, 7, 7),
          "PendingList": [{}, {}]}


def test_every_key_corewifi_names_is_read(tmp_path, monkeypatch, capsys):
    """The keys a real Mac had are named fields; the others Apple's CoreWiFi names are given in `more` as the type
    found (a dictionary by its key names only); the older list's key material by its size only; and the message
    tracer's counts by network."""
    ix = _wifi_mac(tmp_path, monkeypatch, {
        macsys.WIFI_KNOWN: plistlib.dumps(KNOWN_RICH, fmt=plistlib.FMT_BINARY),
        macsys.AIRPORT: plistlib.dumps(AIRPORT_27), macsys.MESSAGE_TRACER: plistlib.dumps(TRACER, fmt=plistlib.FMT_BINARY)})
    (found,) = macsys.find_network(None, None, ix)
    home = next(n for n in found["wifi"] if n["name"] == "Example Home")
    assert (home["system_mode"], home["joined_by_system_week"], home["two_ghz_seen"], home["roaming_profile"]) == \
        (True, 1350, True, "Multi")
    assert (home["broken_backhaul"], home["broken_backhaul_updated"]) == ("not broken", _ns_of(2026, 7, 2))
    assert home["network_id"] == bytes(range(32)).hex() and home["profile_uuid"].endswith("0001")
    assert home["private_mac_evaluated"] == _ns_of(2026, 7, 3)
    assert home["user_preferred_names"] == [{"name": "Example Phone\x1b[2J", "time": _ns_of(2026, 7, 4)}]
    assert home["seamless_ssids"][0] == "Example Home 5G" and home["seamless_ssids_count"] == 2
    assert home["collocated"] == ["Example Shed"]
    more = {m["key"]: m for m in home["more"]}
    assert more["ReceivedFromDeviceName"] == {"key": "ReceivedFromDeviceName", "type": "text",
                                              "value": "Example's iPad\x1b[31m"}
    assert more["RemovedAt"]["type"] == "time" and more["RemovedAt"]["value"] == _ns_of(2026, 8, 1)
    assert more["TotalNetworkUsage"]["value"] == 12.5 and more["LowDataMode"]["value"] is False
    assert more["EAPClientConfiguration"] == {"key": "EAPClientConfiguration", "type": "dictionary", "count": 2,
                                              "value": ["TLSTrustedServerNames", "UserName"]}   # no value given
    assert more["DiscoveredDevices"] == {"key": "DiscoveredDevices", "type": "list", "count": 3, "value": ["dev", "01"]}
    assert home["keys_not_read"] == ["CachedNetworkIDx"]
    ap = home["access_points"][0]
    assert (ap["channel"], ap["channel_flags"], ap["dhcp_server"], ap["dhcpv6_server"]) == (36, 1040, "192.0.2.1", "0001")
    assert ap["ipv4_signature"].startswith("IPv4.Router=192.0.2.1") and ap["awdl_time"] == _ns_of(2026, 7, 6)
    settings = found["wifi_settings"]
    assert (settings["remember_joined"], settings["admin_for_network_change"], settings["private_mac_mode"]) == \
        (True, False, 1)
    assert settings["PrivateMACAddressDeviceKey"] == {"present": True, "size": 32}           # never its bytes
    assert settings["private_mac_rotation_key_time"] == _ns_of(2026, 6, 1)
    counts = {r["name"]: r for r in found["wifi_counts"]["counts"]}
    assert (counts["Example"]["associations"], counts["Example"]["roams"], counts["Other"]["failed_joins"]) == (4, 2, 3)
    assert (counts["Example Cafe"]["associations"], counts["Example Cafe"]["internal_associations"],
            counts["Example Cafe"]["length"], counts["Example Cafe"]["partial"]) == (7, 1, 12, False)
    shortened = counts["Example Coffee S ... est WiFi"]
    assert (shortened["partial"], shortened["length"], shortened["associations"]) == (True, 30, 2)
    assert counts["\\xffExample"]["hex"] == "ff4578616d706c65"                    # not UTF-8: its bytes too
    assert counts["Plain\x1b[1m"]["length"] is None                              # not a form macOS writes: as text
    assert found["wifi_counts"]["pending"] == 2 and found["wifi_counts"]["last_submitted"] == _ns_of(2026, 7, 7)
    monkeypatch.setattr(winsys, "_each_installation", lambda index, name: ([], False))
    session = types.SimpleNamespace(volume=types.SimpleNamespace(label="1", fs_type="apfs"), disk=None, index=ix,
                                    close=lambda: None)
    monkeypatch.setattr(cli, "Session", lambda args: session)
    cli.cmd_network(types.SimpleNamespace(json=False))
    out = capsys.readouterr().out
    assert "\x1b" not in out and "secret-user" not in out and "kkkk" not in out
    assert "roaming profile Multi; JoinedBySystemAtWeek 1350; backhaul not broken (2026-07-02T00:00:00Z)" in out
    assert "other networks at the same place: 'Example Shed'" in out
    assert "seamless with: 'Example Home 5G', '\\xff" in out
    assert "RemovedAt: 2026-08-01T00:00:00Z" in out and "ReceivedFromDeviceName: \"Example's iPad" in out
    assert "EAPClientConfiguration: dictionary of 2: TLSTrustedServerNames, UserName" in out
    assert "channel 36, DHCP server 192.0.2.1, IPv4 signature IPv4.Router=192.0.2.1" in out
    assert "PrivateMACAddressDeviceKey present (32 bytes)" in out and "remember joined True" in out
    assert "'Example Coffee S ... est WiFi' (shortened by macOS; 30 bytes): joined 2" in out
    assert "'Example Cafe': joined 7, joined (internal) 1" in out
    assert "Wi-Fi counts:    6 network(s)" in out and "'Example': joined 4, roamed 2" in out
    assert "'Other': failed to join 3" in out


def test_no_wifi_list_gives_an_empty_list(mac):
    (found,) = macsys.find_network(None, None, mac)
    assert found["wifi"] == [] and found["wifi_files"] == [] and macsys.UNCHECKED_WIFI not in found["notes"]


def test_the_backup_copy_of_the_older_list_is_read(tmp_path, monkeypatch):
    """The virtual Mac keeps com.apple.airport.preferences.plist.backup beside the list: an earlier copy."""
    ix = _wifi_mac(tmp_path, monkeypatch, {macsys.AIRPORT: plistlib.dumps({"Version": 7200, "PreferredOrder": []}),
                                           macsys.AIRPORT_BACKUP: plistlib.dumps(AIRPORT_PLIST)})
    (found,) = macsys.find_network(None, None, ix)
    assert found["wifi_files"] == [macsys.AIRPORT, macsys.AIRPORT_BACKUP]
    assert {n["name"] for n in found["wifi"]} == {"Home", "Old", "Gone"}       # Gone: its UpdateHistory
    assert {n["file"] for n in found["wifi"]} == {macsys.AIRPORT_BACKUP}


def test_a_shared_list_in_a_binary_plist_is_not_built_again_for_every_network(tmp_path, monkeypatch):
    """The commit security review of e71c43d8: a binary plist stores a list once however often it is referred to, so a
    small file could give 1,500 networks one list of 200,000 access points, and every entry was built before the cap
    (900 million here: three lists each). Each list is cut before it is read, the file has one allowance, and a record under many keys
    is listed with the first's lists as counts."""

    point = {"BSSID": "02:00:5e:00:00:01", "LastAssociatedAt": datetime(2026, 1, 1)}
    shared = [point] * 200_000
    nets = {f"wifi.network.ssid.n{i}": {"SSID": f"n{i}".encode(), "BSSList": shared,
                                        "__OSSpecific__": {"ChannelHistory": shared, "BSSIDList": shared}}
            for i in range(1500)}
    one = {"SSID": b"same"}
    nets.update({f"wifi.network.ssid.same{i}": one for i in range(500)})
    data = plistlib.dumps(nets, fmt=plistlib.FMT_BINARY)
    assert len(data) < macsys.MAX_PLIST
    ix = _wifi_mac(tmp_path, monkeypatch, {macsys.WIFI_KNOWN: data})
    with at_most(6_000_000, macsys):       # a count: a list built whole, then cut, gives the same rows
        (found,) = macsys.find_network(None, None, ix)
    listed = sum(len(n["access_points"]) + len(n["other_bssids"]) + len(n["channels"]) for n in found["wifi"])
    assert listed <= macsys.MAX_WIFI_ITEMS + 3 * macsys.MAX_BSS
    assert found["wifi"][0]["access_points_count"] == 200_000 and len(found["wifi"][0]["access_points"]) == macsys.MAX_BSS
    same = [n for n in found["wifi"] if n["name"] == "same"]
    assert len(found["wifi"]) == 2000 and len(same) == 500                # every key listed (the review of 7e3534f7)
    assert {n["key"] for n in same} == {f"wifi.network.ssid.same{i}" for i in range(500)}
    assert sum(n["same_record_as"] is None for n in same) == 1
    assert {n["same_record_as"] for n in same} - {None} == {same[0]["key"]}
    assert any("499 keys share another network's record: each is listed" in n for n in found["notes"])
    assert any(f"more than {macsys.MAX_WIFI_ITEMS} access points" in n for n in found["notes"])


def test_the_newer_fields_share_the_file_s_allowance(tmp_path, monkeypatch):
    """The same for the fields added from CoreWiFi's key names: every network can point every one of them at one
    long list or dictionary, and only the file's allowance of items is built."""

    long_list = [b"x" * 32] * 200_000
    long_dict = {f"n{i}": datetime(2026, 1, 1) for i in range(30_000)}
    record = {k: long_list for k in macsys.WIFI_MORE_KEYS}
    record.update({"UserPreferredNetworkNames": long_dict, "SeamlessSSIDList": long_list,
                   "__OSSpecific__": {"CollocatedGroup": ["wifi.network.ssid." + "y" * 10_000] * 200_000}})
    nets = {f"wifi.network.ssid.n{i}": {**record, "SSID": f"n{i}".encode()} for i in range(1500)}
    data = plistlib.dumps(nets, fmt=plistlib.FMT_BINARY)
    assert len(data) < macsys.MAX_PLIST
    ix = _wifi_mac(tmp_path, monkeypatch, {macsys.WIFI_KNOWN: data})
    with at_most(6_000_000, macsys):       # a count: a list built whole, then cut, gives the same rows
        (found,) = macsys.find_network(None, None, ix)
    built = sum(len(n["user_preferred_names"]) + len(n["seamless_ssids"]) + len(n["collocated"])
                + sum(1 + len(m["value"]) for m in n["more"]) for n in found["wifi"])
    assert built <= macsys.MAX_WIFI_ITEMS + 3 * macsys.MAX_BSS + macsys.MAX_WIFI_LIST + 1
    first = found["wifi"][0]
    assert first["user_preferred_names_count"] == 30_000 and len(first["user_preferred_names"]) == macsys.MAX_BSS
    assert 0 < len(first["collocated"][0]) <= macsys.MAX_WIFI_TEXT
    assert all(m["count"] == 200_000 for m in first["more"])


def test_earlier_versions_share_the_file_s_caps(tmp_path, monkeypatch):
    """UpdateHistory could repeat one earlier list many times (a binary plist stores it once): the file's network cap
    covers its earlier versions too, so they cost no more than the list itself could."""

    previous = {"Version": 14, "RememberedNetworks": [{"SSIDString": f"n{i}", "BSSIDHistory": [
        {"BSSID": "02:00:5e:00:00:01"}] * 50} for i in range(1500)]}
    plist = {"Version": 2500, "KnownNetworks": {}, "PreferredOrder": [],
             "UpdateHistory": [{"Timestamp": datetime(2019, 1, 1), "Previous": previous}] * 40}
    ix = _wifi_mac(tmp_path, monkeypatch, {macsys.AIRPORT: plistlib.dumps(plist, fmt=plistlib.FMT_BINARY)})
    read: list = []                 # lists read: the file's own, then the earlier versions, to their cap
    entries = macsys._airport_entries
    monkeypatch.setattr(macsys, "_airport_entries", lambda plist: read.append(1) or entries(plist))
    (found,) = macsys.find_network(None, None, ix)
    assert len(read) == 1 + macsys.MAX_HISTORY
    assert len(found["wifi"]) == macsys.MAX_NETWORKS
    assert any(f"the first {macsys.MAX_HISTORY} are read" in n for n in found["notes"])
    assert any("only the first 500 are listed" in n for n in found["notes"])


def test_a_policy_time_that_is_no_time_is_none_not_an_error():
    """The engineering review's D-422 (2026-12-15): _ns took any positive number, so an accountPolicyData time of inf
    raised OverflowError out of round(), and the whole macOS account listing became one error row. A time is taken
    only before the year 10000, which leaves out inf and NaN too."""
    assert macsys._ns(float("inf")) is None and macsys._ns(float("nan")) is None and macsys._ns(1e300) is None
    assert macsys._ns(1788155040.5) == 1788155040500000000 and macsys._ns(0) is None
