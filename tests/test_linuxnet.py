"""A Linux root's network settings (cdexp/linuxnet.py; `cdexp network`): the host name, interfaces as configured
(Debian, Red Hat, NetworkManager), dhclient's leases, resolvers and hosts. The MCP server's round r1110c, item 3:
`network` read only Windows hives and said nothing on a Linux volume. Addresses are documentation ranges."""

import json
import types

from cdexp import cli, files, linuxnet, winsys
from test_linux import _index

INTERFACES = ("# the loopback\nauto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n\n"
              "iface eth1 inet static\n    address 192.0.2.10\n    netmask 255.255.255.0\n    gateway 192.0.2.1\n"
              "    dns-nameservers 192.0.2.53 192.0.2.54\n")
LEASES = ('lease {\n  interface "eth0";\n  fixed-address 198.51.100.7;\n  option subnet-mask 255.255.255.0;\n'
          "  option routers 198.51.100.1;\n  option dhcp-lease-time 1800;\n  option domain-name-servers 198.51.100.1;\n"
          '  option dhcp-server-identifier 198.51.100.254;\n  option domain-name "example.test";\n'
          "  renew 6 2019/10/05 09:53:09;\n  rebind 6 2019/10/05 10:08:00;\n  expire 6 2019/10/05 10:11:53;\n}\n"
          'lease {\n  interface "eth0";\n  fixed-address 198.51.100.8;\n  option dhcp-lease-time 60;\n'
          "  expire epoch 1570270313;\n}\nlease {\n  interface \"eth0\";\n  expire never;\n}\n")
IFCFG = 'DEVICE="ens33"\nBOOTPROTO=static\nONBOOT=yes\nIPADDR=203.0.113.5\nPREFIX=24\nGATEWAY=203.0.113.1\nDNS1=203.0.113.53\n'
KEYFILE = ("[connection]\nid=Cafe\ntype=wifi\ninterface-name=wlan0\n\n[wifi]\nssid=CafeNet\n\n[wifi-security]\n"
           "key-mgmt=wpa-psk\npsk=hunter2secret\n\n[ipv4]\nmethod=auto\n")


def test_the_parsers():
    lo, eth0, eth1 = linuxnet.parse_interfaces(INTERFACES, "/etc/network/interfaces")
    assert (eth0["name"], eth0["method"], eth0["at_boot"], eth0["line"]) == ("eth0", "dhcp", True, 6)
    assert (eth1["address"], eth1["gateway"], eth1["dns"], eth1["at_boot"]) == (
        "192.0.2.10", "192.0.2.1", "192.0.2.53 192.0.2.54", False)
    first, second = linuxnet.parse_leases(LEASES, "x")          # the lease with no address is not one
    assert first["address"] == "198.51.100.7" and first["server"] == "198.51.100.254"
    assert (first["start"], first["expire"]) == ("2019-10-05T09:41:53Z", "2019-10-05T10:11:53Z")   # expire less 1800 s
    assert second["expire"] == "2019-10-05T10:11:53Z" and second["start"] == "2019-10-05T10:10:53Z"
    red = linuxnet.parse_ifcfg(IFCFG, "y")
    assert (red["name"], red["method"], red["address"], red["at_boot"]) == ("ens33", "static", "203.0.113.5", True)
    wifi = linuxnet.parse_keyfile(KEYFILE, "z")
    assert wifi["ssid"] == "CafeNet" and wifi["name"] == "wlan0" and "hunter2secret" not in json.dumps(wifi)
    assert linuxnet.parse_keyfile("not a keyfile", "z") is None and linuxnet.parse_ifcfg("# nothing", "y") is None
    assert linuxnet.parse_leases("lease { " + "x" * 100_000, "x") == []         # an unclosed block: nothing


def test_network_finds_a_linux_root(tmp_path, monkeypatch):
    contents = {"/etc/hostname": b"web01\n", "/etc/network/interfaces": INTERFACES.encode(),
                "/var/lib/dhcp/dhclient.eth0.leases": LEASES.encode(),
                "/etc/hosts": b"127.0.0.1 localhost\n192.0.2.10 web01 web01.example.test # self\n",
                "/etc/resolv.conf": b"nameserver 192.0.2.53\nsearch example.test\n",
                "/etc/udev/rules.d/70-persistent-net.rules":
                    b'SUBSYSTEM=="net", ACTION=="add", ATTR{address}=="00:0C:29:AA:BB:CC", NAME="eth0"\n',
                "/etc/sysconfig/network-scripts/ifcfg-ens33": IFCFG.encode(),
                "/etc/NetworkManager/system-connections/Cafe.nmconnection": KEYFILE.encode(),
                "/etc/netplan/01.yaml": b"network: {}\n"}
    dirs = ("/etc", "/etc/network", "/var", "/var/lib", "/var/lib/dhcp", "/etc/udev", "/etc/udev/rules.d",
            "/etc/sysconfig", "/etc/sysconfig/network-scripts", "/etc/NetworkManager",
            "/etc/NetworkManager/system-connections", "/etc/netplan")
    ix = _index(tmp_path, contents, dirs=dirs)
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    (finding,) = winsys.find_network(types.SimpleNamespace(fs_type="ext"), None, ix)
    assert finding["system"] == "linux" and finding["host_name"] == "web01"
    assert [i["name"] for i in finding["interfaces"]] == ["lo", "eth0", "eth1", "ens33", "wlan0"]
    assert finding["lease_addresses"] == ["198.51.100.7", "198.51.100.8"]
    assert finding["interface_names"] == [{"name": "eth0", "mac": "00:0c:29:aa:bb:cc"}]
    assert finding["resolvers"] == ["192.0.2.53"] and finding["search"] == "example.test"
    assert finding["hosts"][1] == {"address": "192.0.2.10", "names": ["web01", "web01.example.test"], "line": 2}
    assert any("/etc/netplan/01.yaml" in n and "not parsed" in n for n in finding["notes"])
    text = "\n".join(cli.network_lines(finding)) + json.dumps(finding)
    assert "hunter2secret" not in text and "host name:       web01" in text
    assert "eth0: 198.51.100.7/255.255.255.0 from server 198.51.100.254" in text
    # no Linux root: nothing, and a Windows-less volume stays empty
    empty = _index(tmp_path / "e", {"/data.bin": b"x"}) if (tmp_path / "e").mkdir() is None else None
    assert winsys.find_network(types.SimpleNamespace(fs_type="ext"), None, empty) == []


def test_keys_are_never_kept_and_big_files_are_read_in_part(tmp_path, monkeypatch):
    """The commit security review of 4256777: a Wi-Fi key in Debian's interfaces (wpa-psk, wireless-key) or Red Hat's
    ifcfg (WPA_PSK, KEY1) was kept in `options`; a huge lease file was read whole before it was cut; and one pattern
    spanned a udev file with `.*?`."""
    (wifi,) = linuxnet.parse_interfaces("iface wlan0 inet dhcp\n  wpa-ssid Home\n  wpa-psk hunter2secret\n"
                                        "  wireless-key s:hunter2secret\n", "x")
    assert wifi["options"]["wpa-ssid"] == "Home" and "hunter2secret" not in json.dumps(wifi)
    red = linuxnet.parse_ifcfg("DEVICE=wlan0\nESSID=Home\nKEY1=hunter2secret\nWPA_PSK=hunter2secret\n"
                               "IPADDR=192.0.2.9\n", "y")
    assert red["address"] == "192.0.2.9" and "hunter2secret" not in json.dumps(red)
    asked = []
    big = {"path": "/var/lib/dhcp/dhclient.leases", "kind": "file", "size": 5 << 30, "link": None}

    def stream(volume, disk, row, start=0, length=None):
        asked.append((start, length))
        return iter([b"x" * 10])
    monkeypatch.setattr(files, "stream", stream)
    notes = []
    linuxnet._text(None, None, big, notes, tail=True)
    assert asked == [((5 << 30) - linuxnet.MAX_FILE, linuxnet.MAX_FILE)] and "only the last" in notes[0]
    import time

    began = time.monotonic()
    hostile = 'ATTR{address}=="00:11:22:33:44:55"' * 20000            # no NAME: one long line, skipped
    assert not linuxnet.UDEV_NAME.search(hostile) and time.monotonic() - began < 2


def test_secrets_sections_and_hook_commands_are_not_kept():
    """The commit security review of a6fed61: a keyfile's [vpn-secrets] values, under any key name, and a hook
    command that carries a key (up iwconfig wlan0 key s:...) were still kept."""
    vpn = linuxnet.parse_keyfile("[connection]\nid=Work\ntype=vpn\n[vpn]\ngateway=vpn.example.test\n"
                                 "[vpn-secrets]\nXauth=hunter2secret\ncert-pass=hunter2secret\n", "z")
    assert vpn["options"]["vpn.gateway"] == "vpn.example.test" and "hunter2secret" not in json.dumps(vpn)
    (wifi,) = linuxnet.parse_interfaces("iface wlan0 inet dhcp\n  up iwconfig wlan0 key s:hunter2secret\n"
                                        "  post-up /usr/local/bin/beacon --quiet\n", "x")
    assert "hunter2secret" not in json.dumps(wifi) and wifi["options"]["up"].startswith("(not shown")
    assert wifi["options"]["post-up"] == "/usr/local/bin/beacon --quiet"         # a plain hook is evidence: kept
