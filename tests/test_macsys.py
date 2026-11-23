"""cdexp/macsys.py: `system`, `accounts` and `network` on a macOS volume.

The plists here are made in the shapes a macOS 27.0.1 virtual Mac wrote (docs/research-log.md 99, where the reader
was checked against sw_vers, scutil, dscl, id, networksetup and ipconfig on that Mac); the names and values are made
up."""

import json
import plistlib
import types
from datetime import datetime

import pytest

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
                                    close=lambda: None)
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
    import time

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
    start = time.monotonic()
    (found,) = macsys.find_accounts(None, None, ix)
    assert time.monotonic() - start < 10
    me = next(u for u in found["users"] if u["name"] == "examiner")
    assert len(me["groups"]) == n and me["groups_direct"] == ["g0"]          # every group of the chain, once


def test_dense_nesting_with_loops_is_worked_out_once(tmp_path, monkeypatch):
    """Every group nesting many others, loops among them: each account still costs only its own groups."""
    import random
    import time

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
    start = time.monotonic()
    (found,) = macsys.find_accounts(None, None, ix)
    assert time.monotonic() - start < 10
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
