"""MAC addresses: what one says by itself, and its vendor from an OUI list (macaddr.py; the MCP server's round r1205,
item 12)."""

from cdexp import macaddr

IEEE_TXT = """OUI/MA-L                                                    Organization
company_id                                                  Organization
                                                            Address

00-1C-42   (hex)\t\tParallels, Inc.
001C42     (base 16)\t\tParallels, Inc.
\t\t\t\t9 Something Street

3C-22-FB   (hex)\t\tApple, Inc.
"""
IEEE_CSV = '''Registry,Assignment,Organization Name,Organization Address
MA-L,08002B,"Digital Equipment Corporation","Somewhere, MA US 01754"
MA-M,70B3D51,Example Block Maker,"A Road, Town"
'''
MANUF = """# Wireshark's manuf
00:50:56\tVMware\tVMware, Inc.
70:B3:D5\tIEEERegi\tIEEE Registration Authority
00:1B:C5:00:00:00/36\tConverge\tConverging Systems Inc.
70:B3:D5:20:00:00/28\tAcme\tAcme Corp, a /28 block
"""
NMAP = "080027 PCS Systemtechnik/Oracle VirtualBox virtual NIC\n"


def test_what_an_address_says_by_itself(monkeypatch):
    monkeypatch.setenv("CDEXP_OUI", "/no/such/list")
    random_one = macaddr.describe("DA-A1-19-12-34-56")         # a per-network random address
    assert random_one["administered"] == "local" and random_one["group"] is False and random_one["vendor"] is None
    assert "locally administered" in random_one["vendor_from"]
    assert macaddr.describe("01:00:5e:00:00:fb")["group"] is True      # multicast
    assert macaddr.describe("ff:ff:ff:ff:ff:ff")["vendor_from"] == "the broadcast address"
    plain = macaddr.describe("001c.4211.2233")
    assert plain["address"] == "00:1c:42:11:22:33" and plain["administered"] == "universal"
    assert plain["vendor"] is None and "could not be read" in plain["vendor_from"]
    for bad in ("00:1c:42:11:22", "zz:1c:42:11:22:33", None, 5, "00:1c:42:11:22:33:44"):
        assert macaddr.describe(bad) is None


def test_the_four_list_formats_and_the_longest_block_wins(tmp_path, monkeypatch):
    for name, text, mac, vendor, bits in (
            ("oui.txt", IEEE_TXT, "00:1c:42:aa:bb:cc", "Parallels, Inc.", 24),
            ("oui.txt", IEEE_TXT, "3c:22:fb:00:00:01", "Apple, Inc.", 24),
            ("oui.csv", IEEE_CSV, "08:00:2b:01:02:03", "Digital Equipment Corporation", 24),
            ("oui.csv", IEEE_CSV, "70:b3:d5:1f:00:00", "Example Block Maker", 28),
            ("manuf", MANUF, "00:50:56:c0:00:08", "VMware, Inc.", 24),
            ("manuf", MANUF, "00:1b:c5:00:00:07", "Converging Systems Inc.", 36),
            ("manuf", MANUF, "70:b3:d5:2a:bc:de", "Acme Corp, a /28 block", 28),
            ("nmap-mac-prefixes", NMAP, "08:00:27:12:34:56", "PCS Systemtechnik/Oracle VirtualBox virtual NIC", 24)):
        path = tmp_path / name
        path.write_text(text, encoding="utf-8")
        monkeypatch.setenv("CDEXP_OUI", str(path))
        macaddr._load.cache_clear()
        found = macaddr.describe(mac)
        assert found["vendor"] == vendor and found["vendor_from"] == f"{name} (prefix /{bits})", (name, found)
    monkeypatch.setenv("CDEXP_OUI", str(tmp_path / "manuf"))             # (the loop ended on nmap's list)
    assert macaddr.describe("00:1b:c5:00:10:07")["vendor"] is None     # outside the /36 block, no /24 for it
    # a /24 the IEEE holds with smaller blocks in it: the block's holder, not the IEEE, where a block covers it
    assert macaddr.describe("70:b3:d5:2a:bc:de")["vendor"] == "Acme Corp, a /28 block"
    assert macaddr.describe("70:b3:d5:99:00:00")["vendor"] == "IEEE Registration Authority"
    assert macaddr.describe("12:50:56:c0:00:08")["vendor"] is None      # local bit set: never VMware's


def test_every_mac_in_a_finding_is_annotated(tmp_path, monkeypatch):
    path = tmp_path / "manuf"
    path.write_text(MANUF, encoding="utf-8")
    monkeypatch.setenv("CDEXP_OUI", str(path))
    macaddr._load.cache_clear()
    found = macaddr.annotate([{"interfaces": [{"device": "en0", "mac": "00:50:56:c0:00:08"},
                                               {"device": "en1", "mac": "not a mac"}]},
                              {"interface_names": [{"name": "eth0", "mac": "da:a1:19:12:34:56"}]},
                              {"networks": [{"gateway_mac": "00:50:56:00:00:01", "bssid": None},
                                            {"bssid": "00-50-56-00-00-02"}]},
                              {"leases": [{"router": "10.0.0.1", "router_mac": "00:50:56:00:00:03"}]}])
    # a macOS DHCP lease's router (the engineering review's D-433): it was not among the keys, so never described
    assert found[3]["leases"][0]["router_mac_info"]["vendor"] == "VMware, Inc."
    assert found[2]["networks"][0]["gateway_mac_info"]["vendor"] == "VMware, Inc."
    assert found[2]["networks"][1]["bssid_info"]["address"] == "00:50:56:00:00:02"
    assert "bssid_info" not in found[2]["networks"][0]
    assert found[0]["interfaces"][0]["mac_info"]["vendor"] == "VMware, Inc."
    assert "mac_info" not in found[0]["interfaces"][1]
    assert found[1]["interface_names"][0]["mac_info"]["administered"] == "local"
    assert "mac_info" not in found[0]["interfaces"][0]["mac_info"]          # described once, not again inside
