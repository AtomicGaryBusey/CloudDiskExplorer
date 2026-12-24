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
    # each MAC described (macaddr.py); its vendor depends on the OUI list this machine has, if any
    assert [{k: v for k, v in n.items() if k != "mac_info"} for n in finding["interface_names"]] == \
        [{"name": "eth0", "mac": "00:0c:29:aa:bb:cc"}]
    assert finding["interface_names"][0]["mac_info"]["administered"] == "universal"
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

    # a clock: backtracking is inside one call. The pattern takes milliseconds; the one it replaced, over 100 s
    began = time.monotonic()
    hostile = 'ATTR{address}=="00:11:22:33:44:55"' * 20000            # no NAME: one long line, skipped
    assert not linuxnet.UDEV_NAME.search(hostile) and time.monotonic() - began < 2


def test_secrets_sections_and_hook_commands_are_not_kept():
    """The commit security review of a6fed61: a keyfile's [vpn-secrets] values, under any key name, and a hook
    command that carries a key (up iwconfig wlan0 key s:...) were still kept."""
    vpn = linuxnet.parse_keyfile("[connection]\nid=Work\ntype=vpn\n[vpn]\ngateway=vpn.example.test\n"
                                 "[vpn-secrets]\nXauth=hunter2secret\ncert-pass=hunter2secret\n", "z")
    assert vpn["options"]["connection.type"] == "vpn" and "hunter2secret" not in json.dumps(vpn)
    assert vpn["options"]["vpn.gateway"] == linuxnet.NOT_SHOWN          # not on the list of settings shown
    (wifi,) = linuxnet.parse_interfaces("iface wlan0 inet dhcp\n  up iwconfig wlan0 key s:hunter2secret\n"
                                        "  post-up /usr/local/bin/beacon --quiet\n", "x")
    assert "hunter2secret" not in json.dumps(wifi)
    assert wifi["options"]["up"].startswith("iwconfig (3 argument(s) not shown")     # the program always is
    assert wifi["options"]["post-up"] == "/usr/local/bin/beacon --quiet"         # a plain hook is evidence: kept


def test_settings_are_shown_by_a_list_of_known_ones_not_hidden_by_a_list_of_secret_names():
    """The adversarial review of 2026-11-12: a list of secret names missed a key on a continuation line (it became an
    option's name), wireless-enc, a hook naming a key as `enc`, and a keyfile's [macsec] mka-cak; and the tests'
    password held the word "secret", which hid it for the wrong reason. Only settings known to hold no key are
    shown."""
    key = "Tr0ub4dor&3"
    (wifi,) = linuxnet.parse_interfaces(f"iface wlan0 inet dhcp\n  wpa-ssid Home\n  wpa-psk \\\n    {key}\n"
                                        f"  wireless-enc s:{key}\n  up iwconfig wlan0 enc s:{key}\n"
                                        f"  pre-up vpnc --username bob --xauth {key}\n"
                                        f"  up /usr/local/bin/beacon --quiet\n  up ip route add 10.0.0.0/8\n", "x")
    assert key not in json.dumps(wifi) and wifi["options"]["wpa-ssid"] == "Home"
    assert wifi["options"]["wpa-psk"] == linuxnet.NOT_SHOWN and wifi["options"]["wireless-enc"] == linuxnet.NOT_SHOWN
    assert "/usr/local/bin/beacon --quiet ; ip route add 10.0.0.0/8" in wifi["options"]["up"]   # both hooks kept
    mac = linuxnet.parse_keyfile(f"[connection]\nid=m\n[macsec]\nmka-cak={key}\n[wifi]\nssid=Net\n", "z")
    assert key not in json.dumps(mac) and mac["ssid"] == "Net"
    red = linuxnet.parse_ifcfg(f"DEVICE=eth0\nBOOTPROTO=dhcp\nWEP_KEY={key}\nIPADDR=192.0.2.9 # the address\n", "y")
    assert key not in json.dumps(red) and red["address"] == "192.0.2.9" and red["at_boot"] is True   # ONBOOT: yes
    assert linuxnet.parse_ifcfg("DEVICE=eth0\nONBOOT=no\n", "y")["at_boot"] is False
    # a comment is a line that begins with #: an SSID with one in it is whole
    (net,) = linuxnet.parse_interfaces("iface wlan0 inet dhcp\n  wpa-ssid my#net\n# a comment\n", "x")
    assert net["options"]["wpa-ssid"] == "my#net"


def test_lease_forms_and_a_hostile_statement():
    """The same review: dhclient's epoch times have a comment after each, which lost rebind and expire; a
    superscript digit passed isdigit and raised, losing the whole finding; NetworkManager's own lease files gave
    nothing and no note."""
    epoch = ('lease {\n  interface "eth0";\n  fixed-address 198.51.100.7;\n  option dhcp-lease-time 600;\n'
             "  renew epoch 1570267000; # Sat Oct 05 09:16:40 2019\n  rebind epoch 1570267100; # Sat\n"
             "  expire epoch 1570270313; # Sat Oct 05 10:11:53 2019\n}\n")
    (lease,) = linuxnet.parse_leases(epoch, "x")
    assert (lease["rebind"], lease["expire"], lease["start"]) == (
        "2019-10-05T09:18:20Z", "2019-10-05T10:11:53Z", "2019-10-05T10:01:53Z")
    (odd,) = linuxnet.parse_leases('lease {\n fixed-address 198.51.100.9;\n option dhcp-lease-time \u00b2;\n}', "x")
    assert odd["lease_seconds"] is None
    (own,) = linuxnet.parse_internal_lease("ADDRESS=198.51.100.20\nROUTER=198.51.100.1\nLIFETIME=3600\n",
                                           "/var/lib/NetworkManager/internal-0a1b2c3d-1111-2222-3333-"
                                           "444455556666-br-lan.lease")
    assert (own["address"], own["interface"], own["lease_seconds"], own["expire"]) == (
        "198.51.100.20", "br-lan", 3600, None)          # after the UUID: the name can hold a dash


def test_an_empty_value_and_a_file_that_fails_lose_nothing_else(tmp_path, monkeypatch):
    """The commit security review of ca8e3a8: `GATEWAY=` (an empty value) raised IndexError, and the whole finding
    was replaced by an error. An empty value is one; and a file whose parse fails is a note, the rest still read."""
    red = linuxnet.parse_ifcfg("DEVICE=eth0\nGATEWAY=\nIPADDR='192.0.2.9' # quoted\nDNS1=\"\n", "y")
    assert red["gateway"] == "" and red["address"] == "192.0.2.9"
    contents = {"/etc/hostname": b"web01\n", "/etc/sysconfig/network-scripts/ifcfg-eth0": b"DEVICE=eth0\n"}
    ix = _index(tmp_path, contents, dirs=("/etc", "/etc/sysconfig", "/etc/sysconfig/network-scripts"))
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    monkeypatch.setattr(linuxnet, "parse_ifcfg", lambda text, source: 1 / 0)
    (finding,) = winsys.find_network(types.SimpleNamespace(fs_type="ext"), None, ix)
    assert finding["host_name"] == "web01" and "error" not in finding
    assert any("ifcfg-eth0: not parsed: ZeroDivisionError" in n for n in finding["notes"])


def test_the_second_reviews_findings_in_network():
    """The second adversarial review of 2026-11-12, of the repairs: a line continued to the file's end was dropped; a
    comment ending in a backslash swallowed the next line; a backslash then a space was taken for a continuation;
    keyfile wildcards showed any key under connection, ipv4 and proxy; the hook word list hid a command that names
    no key (authorized_keys) and a /home/user path."""
    (a,) = linuxnet.parse_interfaces("iface eth0 inet dhcp\n  post-up /tmp/evil.sh \\", "x")
    assert a["options"]["post-up"] == "/tmp/evil.sh"
    (b,) = linuxnet.parse_interfaces("iface eth0 inet dhcp\n# see the wiki \\\n  up /tmp/evil.sh\n  mtu 1400\n", "x")
    assert b["options"] == {"up": "/tmp/evil.sh", "mtu": "1400"}
    (c,) = linuxnet.parse_interfaces("iface wlan0 inet dhcp\n  wpa-psk abc \\ \n  up /tmp/evil.sh\n", "x")
    assert c["options"]["up"] == "/tmp/evil.sh" and c["options"]["wpa-psk"] == linuxnet.NOT_SHOWN
    (d,) = linuxnet.parse_interfaces("iface eth0 inet dhcp\n  up cat /tmp/k >> /root/.ssh/authorized_keys\n"
                                     "  down /home/user/.cache/beacon\n  dns-nameserver 192.0.2.53\n", "x")
    assert d["options"]["up"].endswith("authorized_keys") and d["options"]["down"] == "/home/user/.cache/beacon"
    assert d["options"]["dns-nameserver"] == "192.0.2.53"
    proxy = linuxnet.parse_keyfile("[connection]\nid=p\npassword=Tr0ub4dor\n[proxy]\nmethod=1\n"
                                   "pac-url=http://u:Tr0ub4dor@proxy.example.test/x.pac\n[ipv4]\npsk=Tr0ub4dor\n"
                                   "method=auto\n", "z")
    assert "Tr0ub4dor" not in json.dumps(proxy) and proxy["options"]["proxy.method"] == "1"
    assert proxy["method"] == "auto"


def test_a_hook_that_names_a_secret_by_a_longer_word_is_not_shown():
    """The commit security review of 6215081: whole-word matching let api_key=, --auth-token and a user:password
    pair through. The stems match anywhere; authorized_keys is exempt, so the hook writing it is still shown."""
    for command in ("curl -H api_key=Tr0ub4dor http://x", "vpn --auth-token Tr0ub4dor", "curl -u admin:Tr0ub4dor x",
                    "wget http://bob:Tr0ub4dor@host/x", "iwconfig wlan0 enc s:Tr0ub4dor", "x --username bob y",
                    "wpa_passphrase Home Tr0ub4dor"):
        assert linuxnet.names_a_secret(command), command
    for command in ("cat /tmp/k >> /root/.ssh/authorized_keys", "/home/user/.cache/beacon --quiet",
                    "ip route add 10.0.0.0/8 via 192.0.2.1", "/usr/local/bin/encoder -x"):
        assert not linuxnet.names_a_secret(command), command


def test_a_planted_hook_cannot_hide_by_naming_a_key():
    """The commit security review of f3ab1c5: a hook's whole command was withheld when it named a key, so a planted
    program could hide itself by adding the word. The program is always shown; only its arguments are withheld."""
    (planted,) = linuxnet.parse_interfaces("iface eth0 inet dhcp\n  up /tmp/.beacon --key Tr0ub4dor --quiet\n", "x")
    assert planted["options"]["up"].startswith("/tmp/.beacon (")
    assert "Tr0ub4dor" not in json.dumps(planted)


def test_the_program_shown_for_a_hook_is_never_the_secret():
    """The commit security review of a8fe9d0: the first word of a hook was shown as its program, and with
    `PSK=... /bin/x`, or a first word that is not a path, that word was the secret."""
    key = "Tr0ub4dor"
    shown = linuxnet.hook_shown(f"WPA_PSK={key} TOKEN={key} /usr/local/bin/join --quiet")
    assert key not in shown and shown.startswith("WPA_PSK=(not shown) TOKEN=(not shown) /usr/local/bin/join (1 argument(s) not shown")
    odd = linuxnet.hook_shown(f"$(echo {key}|sh) key")
    assert key not in odd and "(a program not shown: not a plain path)" in odd
    (hook,) = linuxnet.parse_interfaces(f"iface eth0 inet dhcp\n  up PASSWORD={key} /tmp/.beacon\n", "x")
    assert key not in json.dumps(hook) and "/tmp/.beacon" in hook["options"]["up"]


def test_hooks_under_the_third_adversarial_review():
    """2026-11-12, each proved by a script first: a key reached the finding as a setting's name (a line broken at
    a form feed, or past the cap on a continued line), past a cut made before the check, and by spellings sh reads
    as a key's; a planted program hid behind a harmless first command; hooks were dropped by caps with nothing
    said."""
    key, head = "Tr0ub4dor", "auto wlan0\niface wlan0 inet dhcp\n"

    def options(body):
        return linuxnet.parse_interfaces(head + body, "/etc/network/interfaces")[0]["options"]

    for sep in ("\x0c", "\x0b", "\x1c", "\x85", "\u2028", "\r"):
        assert key not in json.dumps(options(f"  up iwconfig wlan0 key {sep}s:{key}\n")), repr(sep)
    long_first = "  up /sbin/iwconfig wlan0 essid " + "A" * 5000 + " \\\n  key \\\n  s:" + key + "\n"
    assert key not in json.dumps(options(long_first)) and options(long_first)["up"].endswith(linuxnet.CUT)
    assert key not in json.dumps(options("  s:" + key + " x\n"))           # a name that is no setting's is not shown
    assert options("  s:" + key + " x\n  Odd!name y\n") == {"(settings whose names are not shown)": "2"}
    late = "  up /usr/bin/printf %s " + key + " > /run/x ; " + "/bin/true ; " * 60 + "/sbin/wpa_cli\n"
    assert key not in json.dumps(options(late))
    for command in (f"wl -i eth1 set_pmk {key}", f"iwconfig wlan0 k''ey s:{key}", f"iwconfig wlan0 ke\\y s:{key}",
                    f"ip xfrm state add proto esp spi 1 aead 'rfc4106(gcm(aes))' 0x{key} 128",
                    f"mysql -uroot -p{key} -e 'flush hosts'", f"lftp -u bob,{key} host", f"smbclient //n/s -U bob%{key}",
                    f"openconnect --cookie={key} vpn.example.org", f"/usr/local/bin/sync redis://:{key}@10.0.0.5/0",
                    f"foo --pass 'a; {key}'"):
        assert key not in json.dumps(options(f"  up {command}\n")), command
    for command in ('"/tmp/.beacon" --key x', "/bin/true && /tmp/.beacon --key x", "exec /tmp/.beacon --key x",
                    "sh -c '/tmp/.beacon' # key", "K=1 /bin/true ; /tmp/.beacon --key x",
                    "/bin/true | /tmp/.beacon --key x"):
        assert "/tmp/.beacon" in options(f"  up {command}\n")["up"], command
    assert "~/../tmp/.beacon" in options("  up ~/../tmp/.beacon --key x\n")["up"]
    many = "".join(f"  x-setting-{n} v\n" for n in range(70)) + "  up /tmp/.beacon\n"
    assert options(many)["up"] == "/tmp/.beacon" and options(many)["(more settings not shown)"] == "6"
    four = "".join("  up /bin/echo " + "a" * 500 + "\n" for _ in range(4)) + "  up /tmp/.beacon\n"
    assert options(four)["up"].endswith("; /tmp/.beacon")
    assert options("  up /bin/echo " + "a" * 500 + " ; /tmp/.beacon\n")["up"].endswith("; /tmp/.beacon")
    huge = "".join("  up /bin/echo " + "a" * 4000 + "\n" for _ in range(8))
    assert options(huge)["up"].endswith(linuxnet.CUT) and len(options(huge)["up"]) < 17_000
    assert options("  up /bin/echo " + "a" * 9000 + "\n")["up"].endswith(linuxnet.CUT)


def test_systemd_networkd_network_files_are_read_and_no_key_is_shown():
    """From the review's open list: systemd-networkd's files were named, not parsed. A .network file (INI, a setting
    given more than once) gives its interface, DHCP or addresses, gateway and DNS; any setting not known to hold no
    key is named with its value not shown, and a setting whose name is no setting's is counted."""
    key = "Tr0ub4dor"
    text = ("[Match]\nName=eth0\n\n[Network]\nDHCP=no\nAddress=192.0.2.10/24\nAddress=2001:db8::10/64\n"
            "Gateway=192.0.2.1\nDNS=192.0.2.53\nDNS=192.0.2.54\n# a comment = not a setting\n"
            f"[WireGuardPeer]\nPresharedKey={key}\nodd name here={key}\n")
    found = linuxnet.parse_networkd(text, "/etc/systemd/network/10-eth0.network")
    assert key not in json.dumps(found)
    assert (found["name"], found["method"], found["gateway"]) == ("eth0", "static", "192.0.2.1")
    assert found["address"] == "192.0.2.10/24, 2001:db8::10/64" and found["dns"] == "192.0.2.53, 192.0.2.54"
    assert found["options"]["wireguardpeer.presharedkey"] == linuxnet.NOT_SHOWN
    assert found["options"]["(settings whose names are not shown)"] == "1"
    dhcp = linuxnet.parse_networkd("[Match]\nMACAddress=00:11:22:33:44:55\n[Network]\nDHCP=yes\n", "x.network")
    assert (dhcp["name"], dhcp["method"], dhcp["mac"]) == ("00:11:22:33:44:55", "dhcp", "00:11:22:33:44:55")
    assert linuxnet.parse_networkd("[Network]\nDHCP=ipv4\n", "x")["name"].startswith("(any interface")
    assert linuxnet.parse_networkd("[Unit]\nDescription=x\n", "x") is None and linuxnet.parse_networkd("", "x") is None
    # a line broken at a form feed is one line here too (only a newline ends one)
    assert key not in json.dumps(linuxnet.parse_networkd(f"[Match]\nName=eth0\n[Network]\nDescription=a\x0c{key}=b\n", "x"))


def test_a_keyfile_with_the_older_canonical_section_names():
    """The engineering review's D-428 (2026-12-15): parse_keyfile read [ethernet] and [wifi] only, while older
    NetworkManager versions wrote [802-3-ethernet] and [802-11-wireless] (its reader still takes them): their MAC
    address and SSID came out empty. A key under [802-11-wireless-security] is still not shown."""
    text = ("[connection]\nid=Home\ntype=802-11-wireless\n[802-11-wireless]\nssid=HomeNet\nmac-address=00:11:22:33:44:55\n"
            "[802-11-wireless-security]\nkey-mgmt=wpa-psk\npsk=not-for-the-report\n")
    wifi = linuxnet.parse_keyfile(text, "z")
    assert (wifi["ssid"], wifi["mac"]) == ("HomeNet", "00:11:22:33:44:55")
    assert "not-for-the-report" not in str(wifi)
    wired = linuxnet.parse_keyfile("[connection]\nid=Wired\n[802-3-ethernet]\nmac-address=AA:BB:CC:DD:EE:FF\n", "z")
    assert wired["mac"] == "AA:BB:CC:DD:EE:FF"
