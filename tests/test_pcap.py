"""`cdexp pcap`: conversations in packet captures, and the names in them (pcap.py).

tests/fixtures/pcap-loopback.pcap is real traffic: dnsmasq asked for two names, curl's GET, and openssl's ClientHello
naming a server, captured by tcpdump; the .pcapng is editcap's copy of it, and pcap-loopback.json is tshark's reading
(make-pcap.sh). The capture tool, the converter and the reference reader are three programs other than ours.
"""

import json
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from cdexp import cli, pcap

FIX = Path(__file__).parent / "fixtures"
TSHARK = json.loads((FIX / "pcap-loopback.json").read_text(encoding="utf-8"))


def _read(name: str):
    return pcap.read([(FIX / name).read_bytes()])


@pytest.mark.parametrize("name", ["pcap-loopback.pcap", "pcap-loopback.pcapng"])
def test_what_tshark_reads(name):
    capture, names = _read(name)
    assert capture.packets == TSHARK["packets"] and capture.undecoded == 0 and capture.problems == []
    protocols = [f.protocol for f in capture.flows.values()]
    assert (protocols.count("TCP"), protocols.count("UDP")) == (TSHARK["tcp_conversations"],
                                                               TSHARK["udp_conversations"])
    assert [n[4] for n in names if n[1] == "dns query"] == TSHARK["dns_queries"]
    assert [f"{n[4]}\t{n[5].split(' ', 1)[1]}" for n in names if n[1] == "http request"] == TSHARK["http_hosts"]
    assert [n[4] for n in names if n[1] == "tls server name"] == TSHARK["tls_sni"]
    answers = {n[4]: n[5] for n in names if n[1] == "dns answer"}
    assert answers["web.example.test"] == "web.example.test -> 10.1.2.3"
    flows = sorted(capture.flows.values(), key=lambda f: f.first)
    assert all(f.a_port > 1024 and f.b_port in (53, 8080, 4433) for f in flows)   # the opener is the source
    # Round 28: each side's Ethernet address (lo's are zeros) and the HTTP requests' User-Agent per conversation
    assert all(f.a_mac == f.b_mac == "00:00:00:00:00:00" for f in flows)
    (web,) = [f for f in flows if f.b_port == 8080]
    assert len(web.user_agents) == 1 and web.user_agents[0].startswith("curl/")
    assert [n for n in names if n[1] == "http request"][0][6] == web.user_agents[0]
    assert sum(f.packets for f in flows) == capture.packets


def test_the_two_formats_agree():
    assert _read("pcap-loopback.pcap")[1] == _read("pcap-loopback.pcapng")[1]
    assert _read("pcap-loopback.pcap")[0].flows == _read("pcap-loopback.pcapng")[0].flows


def test_cut_short_and_garbage():
    import random

    whole = (FIX / "pcap-loopback.pcap").read_bytes()
    capture, _ = pcap.read([whole[:len(whole) - 30]])
    assert capture.packets == TSHARK["packets"] - 1 and "cut short" in capture.problems[0]
    with pytest.raises(pcap.PcapError, match="not a pcap"):
        pcap.read([b"MZ\x90\x00" + bytes(100)])
    rng = random.Random(5)
    for source in (whole, (FIX / "pcap-loopback.pcapng").read_bytes()):
        for _ in range(300):
            data = bytearray(source)
            for _ in range(rng.randrange(1, 30)):
                at = rng.randrange(4, len(data))
                data[at:at + 4] = struct.pack("<I", rng.choice([0, 0xFFFFFFFF, rng.randrange(1 << 32), 12, 28]))
            pcap.read([bytes(data[i:i + 997]) for i in range(0, len(data), 997)])   # chunks of odd sizes


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


@pytest.fixture(scope="module")
def disk(tmp_path_factory):
    """A FAT disk with both captures in a folder, and a .cap and a .dmp that are not captures."""
    if not shutil.which("hdiutil"):
        pytest.skip("needs hdiutil to build the FAT test image")
    work = tmp_path_factory.mktemp("pcapdisk")
    dmg = work / "p.dmg"
    subprocess.run(["hdiutil", "create", "-quiet", "-size", "40m", "-fs", "MS-DOS FAT32", "-volname", "PCAP",
                    "-layout", "MBRSPUD", "-type", "UDIF", str(dmg)], check=True)
    out = subprocess.run(["hdiutil", "attach", "-nobrowse", str(dmg)], check=True, capture_output=True, text=True,
                         encoding="utf-8")
    mount = Path([line.split("\t")[-1].strip() for line in out.stdout.splitlines() if "/Volumes/" in line][0])
    try:
        (mount / "captures").mkdir()
        shutil.copyfile(FIX / "pcap-loopback.pcap", mount / "captures" / "lo.pcap")
        shutil.copyfile(FIX / "pcap-loopback.pcapng", mount / "captures" / "lo.pcapng")
        (mount / "screen.cap").write_bytes(b"not a capture" * 10)
        shutil.copyfile(FIX / "pcap-loopback.pcap", mount / "interception")       # no extension: found by content
        (mount / "README").write_bytes(b"not a capture either" * 3)
        (mount / "memory.dmp").write_bytes(b"PAGEDU64" + bytes(100))
    finally:
        subprocess.run(["hdiutil", "detach", "-quiet", str(mount)], check=True)
    subprocess.run(["hdiutil", "convert", "-quiet", str(dmg), "-format", "UDTO", "-o", str(work / "p")], check=True)
    return work / "p.cdr"


def test_the_command_finds_every_capture(env, disk, capsys):
    cli.main(["pcap", str(disk), "--format", "json"])
    captured = capsys.readouterr()
    rows = [json.loads(line) for line in captured.out.splitlines()]
    assert {r["file"] for r in rows} == {"/captures/lo.pcap", "/captures/lo.pcapng", "/interception"}
    one = [r for r in rows if r["file"] == "/captures/lo.pcap"]
    assert [r["kind"] for r in one].count("flow") == 4
    assert {(r["kind"], r["name"]) for r in one if r["kind"] != "flow"} == {
        ("dns query", "web.example.test"), ("dns answer", "web.example.test"), ("dns query", "missing.example.test"),
        ("dns answer", "missing.example.test"), ("http request", "web.example.test"),
        ("tls server name", "tls.example.test")}
    assert "3 capture(s), 102 packets, 12 conversation(s), 18 name(s)" in captured.err
    assert "found by their contents, with no extension: /interception" in captured.err and "README" not in \
        captured.err.split("found by their contents")[1].split("\n")[0]
    assert {r["source_mac"] for r in one if r["kind"] == "flow"} == {"00:00:00:00:00:00"}
    assert "screen.cap" not in captured.err and "memory.dmp" not in captured.err   # not captures: skipped quietly
    cli.main(["pcap", str(disk), "/screen.cap", "--format", "json"])
    assert "screen.cap: not a pcap or pcapng capture" in capsys.readouterr().err   # named: said why


def test_a_dns_name_cannot_outgrow_its_message():
    """The commit security review (2026-10-23): compression pointers (up to 20 followed) let one packet's name grow far
    past the packet, and every name was kept whole. Now a pointer must point backwards, a name past 255 bytes is
    damage, and names and details kept are capped."""
    label = b"\x3f" + b"a" * 63
    # A question whose name is four 63-byte labels, then a pointer back to its own start: a loop of 256-byte names
    question = label * 4 + b"\xc0\x0c"
    message = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0) + question + struct.pack(">HH", 1, 1)
    assert pcap.dns(message) == []
    # A pointer forward, or to itself
    assert pcap._dns_name(b"\x00" * 12 + b"\xc0\x0e\x01a\x00", 12) == (None, 12)
    assert pcap._dns_name(b"\x00" * 12 + b"\xc0\x0c", 12) == (None, 12)
    # A real backward pointer still reads
    ok = struct.pack(">HHHHHH", 1, 0x0100, 2, 0, 0, 0) + b"\x03web\x07example\x00" + struct.pack(">HH", 1, 1) \
        + b"\x03www\xc0\x10" + struct.pack(">HH", 1, 1)
    assert [t for _, t in pcap.dns(ok)] == ["web.example (type 1)", "www.example (type 1)"]


def test_a_chain_of_pointers_is_cut_short():
    """The second commit review (2026-10-23): pointers that each point two bytes back could be followed thousands of
    times in one name. At most 127 are."""
    # The root name at 12, then pointers at 13, 15, 17, ... each to the one before it (the first to the root)
    pointers = [struct.pack(">H", 0xC000 | (12 if k == 0 else 13 + 2 * (k - 1))) for k in range(400)]
    message = b"\x00" * 12 + b"\x00" + b"".join(pointers)
    at = len(message) - 2
    assert pcap._dns_name(message, at) == (None, at - 2 * 127)
    assert pcap._dns_name(message, 13 + 2 * 100) == ("", 13 + 2 * 100 + 2)       # 101 hops: within the cap
    assert pcap._dns_name(b"\x00" * 12 + b"\x00" + b"\xc0\x0c", 13) == ("", 15)      # one hop to a root name: fine
