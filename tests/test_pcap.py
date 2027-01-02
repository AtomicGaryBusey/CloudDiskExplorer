"""`cdexp pcap`: conversations in packet captures, and the names in them (pcap.py).

tests/fixtures/pcap-loopback.pcap is real traffic: dnsmasq asked for two names, curl's GET, and openssl's ClientHello
naming a server, captured by tcpdump; the .pcapng is editcap's copy of it, and pcap-loopback.json is tshark's reading
(make-pcap.sh). The capture tool, the converter and the reference reader are three programs other than ours.
"""

import hashlib
import json
import struct
from pathlib import Path

import pytest

from cdexp import cli, ops, pcap
import fixturecopy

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
    # tests/fixtures/fat32-pcap.img.gz (make-fat-images.sh)
    return fixturecopy.gunzip("fat32-pcap.img.gz", tmp_path_factory.mktemp("pcapdisk") / "p.cdr")


def test_the_command_finds_every_capture(env, disk, capsys):
    cli.main(["pcap", str(disk), "--format", "json"])
    captured = capsys.readouterr()
    rows = [json.loads(line) for line in captured.out.splitlines()]
    assert {r["file"] for r in rows} == {"/captures/lo.pcap", "/captures/lo.pcapng", "/interception"}
    one = [r for r in rows if r["file"] == "/captures/lo.pcap"]
    assert [r["kind"] for r in one].count("flow") == 4
    assert {(r["kind"], r["name"]) for r in one if r["kind"] != "flow"} == {
        ("dns query", "web.example.test"), ("dns answer", "web.example.test"), ("dns query", "missing.example.test"),
        ("dns answer", "missing.example.test"),
        ("tls server name", "tls.example.test"), ("tls server hello", ""), ("http exchange", "web.example.test")}
    # the hellos read whole (2026-12-11), as tshark reads them: versions, key share, groups; post-quantum or not
    hellos = {r["kind"]: r["detail"] for r in one if r["kind"].startswith("tls")}
    assert hellos["tls server name"].startswith("TLS ClientHello: offers TLS 1.3, TLS 1.2, TLS 1.1, TLS 1.0; ")
    assert "key shares x25519; groups x25519, secp256r1, x448, secp521r1, secp384r1, ffdhe2048" in \
        hellos["tls server name"] and hellos["tls server name"].endswith("post-quantum: not offered")
    assert hellos["tls server hello"].startswith("TLS ServerHello: TLS 1.3, key exchange x25519; post-quantum: no")
    # its request's own row is left out: the exchange row carries it (the cdexp MCP server's round 32)
    assert "HTTP request row(s) left out" in captured.err
    assert "3 capture(s), 102 packets, 12 conversation(s), 21 name(s), 3 HTTP exchange(s)" in captured.err
    # r1205, item 13: the rows by kind, so the names counted can be found among them (21 names: every kind but flow
    # and http exchange, plus the http requests kept in their exchange rows)
    kinds = __import__("collections").Counter(r["kind"] for r in rows)
    said = captured.err.split("rows by kind: ")[1].split("\n")[0]
    assert said.startswith(", ".join(f"{n} {k}" for k, n in sorted(kinds.items())) + "; the names are the rows")
    inside = int(captured.err.split(" HTTP request row(s) left out")[0].rsplit("\n", 1)[-1])
    assert sum(n for k, n in kinds.items() if k not in ("flow", "http exchange")) + inside == 21
    assert kinds["flow"] == 12
    assert "found by their contents, with no extension: /interception" in captured.err and "README" not in \
        captured.err.split("found by their contents")[1].split("\n")[0]
    assert {r["source_mac"] for r in one if r["kind"] == "flow"} == {"00:00:00:00:00:00"}
    # METHOD path and the status line in columns of their own (the cdexp MCP server's round 31)
    exchange = next(r for r in one if r["kind"] == "http exchange")
    assert exchange["request"] + " -> " + exchange["status"] == exchange["detail"]
    assert exchange["request"].split(" ")[0] == "GET" and exchange["status"].startswith("HTTP/1.")
    assert all(r["request"] is None for r in one if r["kind"] in ("flow", "dns query", "tls server name"))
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



def test_http_exchanges_are_reassembled():
    """The cdexp MCP server's round 29: HTTP bodies. The loopback capture's GET /evidence.txt (curl, against Python's
    http.server) answers "evidence\\n", the file make-pcap.sh served."""
    capture, _ = _read("pcap-loopback.pcap")
    (exchange,) = pcap.http_exchanges(capture)
    _when, client, server, host, line, agent, bodies = exchange
    assert host == "web.example.test" and line == "GET /evidence.txt -> HTTP/1.0 200 OK" and agent.startswith("curl/")
    assert server.endswith(":8080") and bodies["request"]["size"] == 0
    response = bodies["response"]
    assert response["size"] == 9 and response["sha256"] == hashlib.sha256(b"evidence\n").hexdigest()
    assert response["preview"] == "evidence\n" and response["type"] == "text/plain"


def test_out_of_order_continue_chunked_and_gaps():
    """Segments out of order (a response's first after its second, as on the CFReDS Hacking Case), an interim
    100 Continue before the final response, a chunked body, and a gap that stops the reassembly."""
    request = b"POST /send HTTP/1.1\r\nHost: h\r\nContent-Length: 11\r\n\r\nto=x&body=y"
    head = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    body = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
    told = head + body
    segments = [(1000 + len(head), 2, body), (1000, 1, head)]          # the second segment first
    data, _times, gap = pcap._stream(segments)
    assert data == told and not gap
    asked = pcap._messages(request, True)
    answers = [m for m in pcap._messages(told, False, ["POST"]) if not m["line"].split(" ")[1].startswith("1")]
    assert asked[0]["body"] == b"to=x&body=y" and answers[0]["body"] == b"hello world"
    assert pcap._entity(asked[0])["size"] == 11
    # A gap: the bytes after it are not joined on
    data, _, gap = pcap._stream([(0, 1, b"abc"), (10, 2, b"xyz")])
    assert data == b"abc" and gap
    # 32-bit wrap: sequence numbers past 2**32 continue the stream
    data, _, gap = pcap._stream([((1 << 32) - 2, 1, b"ab"), (0, 2, b"cd")])
    assert data == b"abcd" and not gap


def test_hostile_http_numbers_neither_raise_nor_loop():
    """The commit security review (2026-10-24): a status or Content-Length of Unicode digits ("²") passed isdigit and
    then failed int(); a chunk size of "-5" sent the parser backwards for ever. Now each is taken as not a number."""
    told = b"HTTP/1.1 2\xc2\xb2 OK\r\nContent-Length: \xc2\xb2\r\n\r\nbody"
    (message,) = pcap._messages(told, False, ["GET"])
    assert message["body"] == b"body"                       # no length it can read: to the end of the stream
    chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-5\r\nabc\r\n0\r\n\r\n"
    (message,) = pcap._messages(chunked, False, ["GET"])
    assert message["complete"] is False and message["body"] == b""



def test_requests_with_bodies_are_named_in_a_note(env, disk, capsys, monkeypatch):
    """The cdexp MCP server's round 30: an agent that hid the http column missed the Hotmail compose POST. A note now
    names every request that carries a body. The test capture has none, so one is given its body here."""
    real = pcap.http_exchanges

    def with_a_post(capture):
        out = real(capture)
        return [(w, c, s, h, "POST /send -> HTTP/1.1 200 OK", a, dict(b, request={"size": 11, "type":
                 "application/x-www-form-urlencoded"})) for w, c, s, h, _, a, b in out]
    monkeypatch.setattr(pcap, "http_exchanges", with_a_post)
    cli.main(["pcap", str(disk), "/captures/lo.pcap", "--format", "json"])
    err = capsys.readouterr().err
    assert "1 request(s) carry a body" in err and "web.example.test POST /send (11 bytes, " \
        "application/x-www-form-urlencoded)" in err


def test_a_request_with_no_exchange_keeps_its_row(env, disk, capsys, monkeypatch):
    """Only a request an exchange row covers is left out: one whose exchange was not reassembled stays."""
    monkeypatch.setattr(pcap, "http_exchanges", lambda capture: [])
    cli.main(["pcap", str(disk), "/captures/lo.pcap", "--format", "json"])
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    asked = next(r for r in rows if r["kind"] == "http request")
    assert asked["request"] == asked["detail"] and asked["status"] is None


def test_a_bodys_decoding_says_how_much_was_undone():
    """The zlib truncation audit (2026-10-24): a gzip or deflate body cut short was hashed as the entity, and one that
    did not decode was hashed still encoded, with nothing said of either."""
    import gzip
    import zlib

    text = b"the whole entity, " * 50

    def said(body, coding="gzip"):
        return pcap._entity({"body": body, "headers": {"content-encoding": coding}, "complete": True})

    whole = said(gzip.compress(text))
    assert whole["decoded"] == "whole" and whole["size"] == len(text)
    assert said(zlib.compress(text), "deflate")["decoded"] == "whole"
    assert said(zlib.compress(text)[2:-4], "deflate")["decoded"] == "whole"       # raw deflate, as some servers send
    cut = said(gzip.compress(text)[:-8])                                          # its CRC-32 and size lost
    assert cut["decoded"] == "in part: its stream is cut short"
    assert said(b"not gzip at all")["decoded"].startswith("no: the size and sha256 are of the encoded bytes")
    assert "decoded" not in pcap._entity({"body": text, "headers": {}, "complete": True})


def _pcapng_with_interface(packets, options=True):
    """A pcapng whose interface block records its own name, IPv4 address and MAC (if_name, if_IPv4addr, if_MACaddr),
    and one Ethernet/IPv4/UDP packet per (source, destination, source MAC)."""
    import ipaddress
    import struct

    def block(kind, body):
        body += b"\x00" * (-len(body) % 4)
        return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)

    def option(code, value):
        return struct.pack("<HH", code, len(value)) + value + b"\x00" * (-len(value) % 4)
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    opts = (option(2, b"eth0") + option(4, ipaddress.IPv4Address("10.0.0.5").packed + bytes([255, 255, 255, 0]))
            + option(6, bytes.fromhex("020000000005")) + option(0, b"")) if options else b""
    out += block(1, struct.pack("<HHI", 1, 0, 65535) + opts)
    for n, (src, dst, mac) in enumerate(packets):
        udp = struct.pack(">HHHH", 5000, 9999, 10, 0) + b"hi"
        ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), n, 0, 64, 17, 0, ipaddress.IPv4Address(src).packed,
                         ipaddress.IPv4Address(dst).packed) + udp
        frame = bytes.fromhex("020000000009") + bytes.fromhex(mac) + b"\x08\x00" + ip
        out += block(6, struct.pack("<IIIII", 0, 0, 1_000_000 + n, len(frame), len(frame)) + frame)
    return out


def test_which_end_is_this_machine(monkeypatch):
    """The cdexp MCP server's eval runs of 2026-11-04: which addresses are the capturing host's. From the capture's
    own record of its interface (pcapng), or an address this volume's Windows recorded for an adapter; never guessed
    from the busiest address, as a capture can hold only other machines' traffic."""
    import types

    from cdexp import files, ops, winsys

    capture, _ = pcap.read([_pcapng_with_interface([("10.0.0.5", "10.0.0.9", "020000000005")])])
    assert capture.interfaces == [{"name": "eth0", "addresses": ["10.0.0.5"], "mac": "02:00:00:00:00:05"}]
    data = {"/a.pcapng": _pcapng_with_interface([("10.0.0.5", "10.0.0.9", "020000000005"),
                                                 ("192.168.1.111", "10.0.0.9", "020000000111"),
                                                 ("10.9.9.9", "10.0.0.9", "020000000999")])}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **kw: iter([data[row["path"]]]))
    monkeypatch.setattr(winsys, "find_network", lambda volume, disk, index: [
        {"artifact": "/WINDOWS/system32/config/system", "adapters": [
            {"description": "Xircom CardBus", "addresses": ["192.168.1.111"], "earlier_networks": []}]}])
    index = types.SimpleNamespace(lookup_all=lambda path, case_insensitive=False: [
        {"path": path, "name": path[1:], "kind": "file", "deleted": 0}])
    session = types.SimpleNamespace(index=index, case_insensitive=True, volume=None, disk=None)
    result = ops.run_pcap(session, types.SimpleNamespace(path=["/a.pcapng"]), lambda m: None)
    flows = {r["source"]: r for r in result.rows if r["kind"] == "flow"}
    assert (flows["10.0.0.5"]["local_side"], flows["10.0.0.5"]["local_from"]) == (
        "source", "the capture's own record of its interface eth0 (pcapng)")
    assert flows["192.168.1.111"]["local_side"] == "source"
    assert flows["192.168.1.111"]["local_from"].startswith("this volume's Windows recorded 192.168.1.111 for its "
                                                           "adapter Xircom CardBus")
    assert flows["10.9.9.9"]["local_side"] is None and flows["10.9.9.9"]["local_from"] is None
    assert any("2 of 3 conversations have an end that is this machine's" in n for n in result.notes)
    assert result.summary["flows_local"] == 2
    # nothing recorded, nothing guessed: the busiest address is not marked
    data["/a.pcapng"] = _pcapng_with_interface([("10.0.0.5", "10.0.0.9", "020000000005")] * 3, options=False)
    monkeypatch.setattr(winsys, "find_network", lambda volume, disk, index: [])
    result = ops.run_pcap(session, types.SimpleNamespace(path=["/a.pcapng"]), lambda m: None)
    assert all(r["local_side"] is None for r in result.rows)
    assert any("the capturing machine's addresses are not known" in n for n in result.notes)


def test_the_system_logs_own_address_marks_or_explains(monkeypatch):
    """After cff9188 the Hacking Case laptop had no adapter address in its registry; its System log's W32Time 35 has
    the machine's own (192.168.1.111, 11 minutes before its interception capture, which holds only 192.168.254.x).
    That address marks a conversation it is in, with both times; absent from every one, a note says so."""
    import datetime
    import types

    from cdexp import evt, evtx, files, ops, winsys

    when = datetime.datetime(1970, 1, 1, 0, 0, 1, tzinfo=datetime.timezone.utc)
    record = evtx.Record(record=1, time_created=when, event_id=35, level=4, provider="W32Time", channel="System",
                         computer=None, user_sid=None, chunk=0,
                         data={"Data": ["time.windows.com (ntp.m|0x1|10.9.9.9:123->207.46.130.100:123)"]})
    data = {"/a.pcapng": _pcapng_with_interface([("10.9.9.9", "10.0.0.9", "020000000999")], options=False),
            "/WINDOWS/system32/config/SysEvent.Evt": b"an evt log"}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **kw: iter([data[row["path"]]]))
    monkeypatch.setattr(winsys, "find_network", lambda volume, disk, index: [])
    monkeypatch.setattr(evt, "is_evt", lambda d: d == b"an evt log")
    monkeypatch.setattr(evt, "read", lambda d, problems, channel="": [record])
    index = types.SimpleNamespace(lookup_all=lambda path, case_insensitive=False: [
        {"path": path, "name": path.rsplit("/", 1)[1], "kind": "file", "deleted": 0, "size": 10}]
        if path in data else [])
    session = types.SimpleNamespace(index=index, case_insensitive=True, volume=None, disk=None)
    result = ops.run_pcap(session, types.SimpleNamespace(path=["/a.pcapng"]), lambda m: None)
    flow = next(r for r in result.rows if r["kind"] == "flow")
    assert flow["local_side"] == "source" and flow["local_from"].startswith(
        "this volume's System log recorded 10.9.9.9 as this machine's address when it reached its time source "
        "(W32Time 35, 1970-01-01T00:00:01")
    assert "and an address (a DHCP lease) can change between" in flow["local_from"]
    data["/a.pcapng"] = _pcapng_with_interface([("192.168.254.2", "10.0.0.9", "020000000002")], options=False)
    result = ops.run_pcap(session, types.SimpleNamespace(path=["/a.pcapng"]), lambda m: None)
    assert all(r["local_side"] is None for r in result.rows)
    assert any("this volume's System log recorded 10.9.9.9 as this machine's address" in n and
               "the capture holds other machines' traffic, unless the address changed in between" in n
               for n in result.notes)


def test_more_captures_than_are_read_is_said(env, disk, capsys, monkeypatch):
    """The limitations register (cap-pcap-files): past MAX_PCAP_FILES capture files, the first by path are read and
    a problem says so."""
    monkeypatch.setattr(ops, "MAX_PCAP_FILES", 1)
    cli.main(["pcap", str(disk), "--format", "json"])
    captured = capsys.readouterr()
    assert len({json.loads(line)["file"] for line in captured.out.splitlines()}) == 1
    assert "more than 1 capture files: the first 1 by path read" in captured.err


def test_post_quantum_key_exchange_is_read_from_real_openssl_hellos():
    """tests/fixtures/tls-hellos.json (make-tls-hellos.py): OpenSSL 3.5's s_client and s_server, their first flights
    kept by a relay. Each case's ServerHello names the group OpenSSL itself reported negotiating, and says whether it
    is post-quantum (a recorded session's exposure to "harvest now, decrypt later"); a ClientHello cut at a 1448-byte
    segment, as a large post-quantum key share is on the wire, says it was read only that far."""
    data = json.loads((Path(__file__).parent / "fixtures" / "tls-hellos.json").read_text(encoding="utf-8"))
    assert data["openssl"].startswith("OpenSSL 3.5")
    expect = {"default": ("X25519MLKEM768 (post-quantum hybrid)", "yes"), "classical": ("x25519", "no"),
              "mlkem-p384": ("SecP384r1MLKEM1024 (post-quantum hybrid)", "yes"),
              "pure-mlkem": ("MLKEM768 (post-quantum)", "yes")}
    for case, (group, pq) in expect.items():
        sample = data["cases"][case]
        client = pcap.hello(bytes.fromhex(sample["client_hello"]))
        server = pcap.hello(bytes.fromhex(sample["server_flight"]))
        assert client["kind"] == "client" and client["server_name"] == f"{case}.example" and not client["cut"]
        assert group in client["key_shares"] and server["key_shares"] == [group], case
        assert sample["openssl_said"].split(",")[0].lower() == group.split(" ")[0].lower(), case
        assert pcap.describe_hello(server).endswith(f"post-quantum: {pq}" + (
            ": recorded traffic could be decrypted by a future quantum computer" if pq == "no" else "")), case
        assert pcap.describe_hello(client).split("post-quantum: ")[1].startswith("offered" if pq == "yes" else "not")
    cut = pcap.hello(bytes.fromhex(data["cases"]["default"]["client_hello"])[:1448])
    assert cut["cut"] and cut["server_name"] == "default.example" and cut["key_shares"][0].startswith("X25519MLKEM768")
    assert pcap.hello(b"\x16\x03\x01\x00\x05\x01" + bytes(37)) is not None and pcap.hello(b"GET / HTTP/1.1") is None


def test_grease_values_in_a_hello_are_not_listed():
    """RFC 8701's GREASE values (0x0a0a, 0x1a1a, ... 0xfafa), which browsers put among their groups and key shares to
    keep servers tolerant, are not groups: they are left out of what a hello is said to offer."""
    import json as _json

    data = _json.loads((Path(__file__).parent / "fixtures" / "tls-hellos.json").read_text(encoding="utf-8"))
    hello = bytearray.fromhex(data["cases"]["classical"]["client_hello"])
    share = hello.find(bytes.fromhex("0033"))           # the key_share extension: type, length, list length, group
    assert hello[share + 6:share + 8] == bytes.fromhex("001d")
    hello[share + 6:share + 8] = bytes.fromhex("3a3a")  # its x25519 share now a GREASE one
    assert pcap.hello(bytes(hello))["key_shares"] == []
    assert [pcap._grease(c) for c in (0x0A0A, 0xFAFA, 0x0A1A, 0x001D)] == [True, True, False, False]


def test_the_summary_counts_each_user_agent_by_conversations(monkeypatch):
    """The MCP server's round r1212: one agent repeated on every flow row. The summary lists each distinct User-Agent
    with how many conversations sent it, across the captures; the rows keep their own."""
    import types

    from cdexp import files, ops, winsys

    raw = (FIX / "pcap-loopback.pcap").read_bytes()
    data = {"/a.pcap": raw, "/b.pcap": raw}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **kw: iter([data[row["path"]]]))
    monkeypatch.setattr(winsys, "find_network", lambda volume, disk, index: [])
    index = types.SimpleNamespace(lookup_all=lambda path, case_insensitive=False: [
        {"path": path, "name": path[1:], "kind": "file", "deleted": 0}])
    session = types.SimpleNamespace(index=index, case_insensitive=True, volume=None, disk=None)
    result = ops.run_pcap(session, types.SimpleNamespace(path=["/a.pcap", "/b.pcap"]), lambda m: None)
    rows = list(result.rows)
    (agent,) = result.summary["user_agents"]
    assert agent["agent"].startswith("curl/") and agent["flows"] == 2
    assert sum(1 for r in rows if r["kind"] == "flow" and r["user_agents"]) == 2   # the rows keep theirs


def test_a_dns_answer_cut_short_keeps_the_answers_before_it():
    """The engineering review's D-406 (2026-12-15): an A record whose four address bytes were cut short (a capture's
    snap length) raised AddressValueError, and the whole capture file was 'not read'. The answers before the cut are
    kept; the cut one is not read."""
    import struct

    from cdexp import pcap

    name = b"\x07example\x03com\x00"
    header = struct.pack(">HHHHHH", 1, 0x8180, 1, 2, 0, 0)
    question = name + struct.pack(">HH", 1, 1)
    first = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 1])
    cut = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([192, 0])          # 2 of its 4 bytes
    assert pcap.dns(header + question + first + cut) == [("dns answer", "example.com -> 192.0.2.1")]


def test_a_capture_mac_that_is_a_remembered_networks_access_point_is_said(monkeypatch):
    """The MCP server's round r1221 (the Hacking Case, three runs): the capture's gateway MAC (00:c0:02:b9:00:78)
    was matched to the remembered SpeedStream network's BSSID by hand. A flow MAC that is a remembered wireless
    network's BSSID (WZC) or a remembered network's gateway (NetworkList) is said, as likely the capture's network."""
    import types

    from cdexp import files, ops, winsys

    data = {"/a.pcapng": _pcapng_with_interface([("192.168.254.2", "10.0.0.9", "020000000002")], options=False)}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **kw: iter([data[row["path"]]]))
    index = types.SimpleNamespace(lookup_all=lambda path, case_insensitive=False: [
        {"path": path, "name": path[1:], "kind": "file", "deleted": 0}])
    session = types.SimpleNamespace(index=index, case_insensitive=True, volume=None, disk=None)
    for profile, said in (({"name": "SpeedStream", "bssid": "02:00:00:00:00:09", "source": "WZC", "signatures": []},
                           "02:00:00:00:00:09: the BSSID of the wireless network SpeedStream this volume's Windows "
                           "remembered (WZC)"),
                          ({"name": "Home", "bssid": None, "source": "NetworkList",
                            "signatures": [{"gateway_mac": "02:00:00:00:00:09"}]},
                           "02:00:00:00:00:09: the gateway MAC of the network Home this volume's Windows remembered"),
                          ({"name": "Elsewhere", "bssid": "02:00:00:00:00:77", "source": "WZC", "signatures": []},
                           None)):
        monkeypatch.setattr(winsys, "find_network", lambda volume, disk, index, p=profile: [
            {"artifact": "/WINDOWS/system32/config/software", "adapters": [], "profiles": [p]}])
        flow = next(r for r in ops.run_pcap(session, types.SimpleNamespace(path=["/a.pcapng"]), lambda m: None).rows
                    if r["kind"] == "flow")
        if said is None:
            assert flow["mac_known_as"] is None
        else:
            assert flow["mac_known_as"].startswith(said), flow["mac_known_as"]
