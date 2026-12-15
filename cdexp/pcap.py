"""Packet captures (pcap and pcapng): conversations, and the names in them.

Written from the formats' specifications (the pcap file format, draft-ietf-opsawg-pcap; pcapng,
draft-ietf-opsawg-pcapng) and the link-layer header types tcpdump.org lists, read as a stream. Each packet is decoded
far enough to put it in a conversation (a flow: protocol and the two ends, either direction) and to take the names it
carries: DNS questions (and answers' addresses), HTTP requests' Host and path, and TLS ClientHello's server name (SNI).
Nothing is reassembled: a request split over two TCP segments gives only what its first one holds.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field

MAX_PACKET = 1 << 18            # a packet longer than this is taken as damage (snap lengths are at most 256 KiB)
MAX_FLOWS = 200_000             # conversations held; past it new ones are counted, not listed
MAX_NAMES = 200_000
HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")
PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}


SIGNATURES = {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a"}


_DECIMAL = __import__("re").compile(r"[0-9]{1,15}")          # ASCII digits only: str.isdigit takes others
_HEX = __import__("re").compile(rb"[0-9A-Fa-f]{1,15}")      # a chunk size: no sign, no other characters


class PcapError(Exception):
    pass


class Chunks:
    """Exact reads from an iterator of byte chunks."""

    def __init__(self, chunks):
        self.chunks, self.buffer, self.offset = iter(chunks), bytearray(), 0

    def read(self, n: int) -> bytes:
        while len(self.buffer) < n:
            more = next(self.chunks, None)
            if more is None:
                break
            self.buffer += more
        out = bytes(self.buffer[:n])
        del self.buffer[:n]
        self.offset += len(out)
        return out


@dataclass
class Flow:
    protocol: str
    a: str
    a_port: int | None
    b: str
    b_port: int | None
    first: int
    last: int
    packets: int = 0
    bytes: int = 0
    a_mac: str | None = None        # Ethernet addresses each side sent from (the cdexp MCP server's round 28)
    b_mac: str | None = None
    user_agents: list = field(default_factory=list)    # the HTTP requests' User-Agent values, each once


@dataclass
class Capture:
    format: str = ""
    link_types: set = field(default_factory=set)
    packets: int = 0
    undecoded: int = 0              # packets whose link or network layer is not decoded
    flows: dict = field(default_factory=dict)
    names: list = field(default_factory=list)   # (time ns, kind, source, destination, name, detail, User-Agent)
    flows_left_out: int = 0
    problems: list = field(default_factory=list)
    # TCP payloads of the conversations an HTTP request was seen in, from that request on: (flow key, side) ->
    # [(sequence number, time, bytes)], for http_exchanges
    segments: dict = field(default_factory=dict)
    stored: int = 0
    http_sides: dict = field(default_factory=dict)      # flow key -> the side (0: a, 1: b) that sent the request
    # The capturing interfaces' own addresses, as a pcapng file records them (if_name, if_IPv4addr, if_IPv6addr,
    # if_MACaddr): each {"name", "addresses", "mac"}
    interfaces: list = field(default_factory=list)


def _packets(reader: Chunks, capture: Capture):
    """(time ns, link type, packet bytes) of each packet in a pcap or pcapng stream."""
    head = reader.read(4)
    if len(head) < 4:
        raise PcapError("empty")
    if head in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        yield from _pcap(reader, head, capture)
    elif head == b"\x0a\x0d\x0d\x0a":
        yield from _pcapng(reader, capture)
    else:
        raise PcapError(f"not a pcap or pcapng capture (it starts {head.hex()})")


def _pcap(reader: Chunks, magic: bytes, capture: Capture):
    endian = "<" if magic[0] in (0xD4, 0x4D) else ">"
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    rest = reader.read(20)
    if len(rest) < 20:
        raise PcapError("the file header is cut short")
    major, minor, _zone, _sigfigs, _snap, link = struct.unpack(endian + "HHiIII", rest)
    link &= 0x0FFFFFFF
    capture.format = f"pcap {major}.{minor}" + (", nanosecond times" if nano else "")
    capture.link_types.add(link)
    record = struct.Struct(endian + "IIII")
    while True:
        at = reader.offset
        raw = reader.read(16)
        if not raw:
            return
        if len(raw) < 16:
            capture.problems.append(f"a packet header cut short at byte {at}: the capture ends there")
            return
        seconds, fraction, kept, _length = record.unpack(raw)
        if kept > MAX_PACKET:
            capture.problems.append(f"a packet of {kept} bytes at byte {at}: damage; the rest is not read")
            return
        data = reader.read(kept)
        if len(data) < kept:
            capture.problems.append(f"the packet at byte {at} is cut short: the capture ends there")
            return
        yield seconds * 1_000_000_000 + fraction * (1 if nano else 1000), link, data


def _pcapng(reader: Chunks, capture: Capture):
    capture.format = "pcapng"
    endian, interfaces, kind = "<", [], 0x0A0D0D0A
    first = True
    while True:
        at = reader.offset
        if first:
            head = struct.pack("<I", kind)
            first = False
        else:
            head = reader.read(4)
            if not head:
                return
        size_raw = reader.read(4)
        if len(head) < 4 or len(size_raw) < 4:
            capture.problems.append(f"a block cut short at byte {at}: the capture ends there")
            return
        if head == b"\x0a\x0d\x0d\x0a":      # a section header: its byte order mark sets the endianness
            bom = reader.read(4)
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">" if bom == b"\x1a\x2b\x3c\x4d" else None
            if endian is None:
                capture.problems.append(f"a section header at byte {at} with no byte order mark: not read on")
                return
            size = struct.unpack(endian + "I", size_raw)[0]
            if not 28 <= size <= 1 << 20 or size % 4:
                capture.problems.append(f"a section header of {size} bytes at byte {at}: damage; not read on")
                return
            body = bom + reader.read(size - 16)     # the byte order mark is the body's first 4 bytes
            interfaces = []
        else:
            size = struct.unpack(endian + "I", size_raw)[0]
            if not 12 <= size <= MAX_PACKET + 64 or size % 4:
                capture.problems.append(f"a block of {size} bytes at byte {at}: damage; the rest is not read")
                return
            body = reader.read(size - 12)
        tail = reader.read(4)
        if len(body) < size - 12 or len(tail) < 4:
            capture.problems.append(f"the block at byte {at} is cut short: the capture ends there")
            return
        kind = struct.unpack(endian + "I", head)[0]
        if kind == 1 and len(body) >= 8:                      # interface description
            link = struct.unpack_from(endian + "H", body)[0]
            resolution = 1000                                  # microseconds unless if_tsresol says otherwise
            options = body[8:]
            recorded = {"name": None, "addresses": [], "mac": None}
            while len(options) >= 4:
                code, length = struct.unpack_from(endian + "HH", options)
                value = options[4:4 + length]
                if code == 0:
                    break
                if code == 2 and value:                        # if_name
                    recorded["name"] = value.split(b"\x00", 1)[0].decode("utf-8", "replace")[:MAX_TEXT]
                elif code == 4 and len(value) == 8 and len(recorded["addresses"]) < 64:     # if_IPv4addr, and mask
                    recorded["addresses"].append(str(ipaddress.IPv4Address(value[:4])))
                elif code == 5 and len(value) == 17 and len(recorded["addresses"]) < 64:    # if_IPv6addr, prefix
                    recorded["addresses"].append(str(ipaddress.IPv6Address(value[:16])))
                elif code == 6 and len(value) == 6:            # if_MACaddr
                    recorded["mac"] = ":".join(f"{b:02x}" for b in value)
                if code == 9 and value:
                    r = value[0]
                    resolution = None if r & 0x80 else 10 ** max(0, 9 - r) if r <= 9 else None
                    if resolution is None:
                        capture.problems.append("an interface with a time resolution other than 10^-n s: its "
                                                "times are read as microseconds")
                        resolution = 1000
                options = options[4 + length + (-length % 4):]
            interfaces.append((link, resolution))
            capture.link_types.add(link)
            if (recorded["addresses"] or recorded["mac"]) and len(capture.interfaces) < 64:
                capture.interfaces.append(recorded)
        elif kind == 6 and len(body) >= 20:                   # enhanced packet
            iface, high, low, kept, _length = struct.unpack_from(endian + "IIIII", body)
            if iface >= len(interfaces) or 20 + kept > len(body):
                capture.undecoded += 1
                continue
            link, resolution = interfaces[iface]
            yield ((high << 32) | low) * resolution, link, body[20:20 + kept]
        elif kind == 3 and len(body) >= 4 and interfaces:     # simple packet: no time
            link, _ = interfaces[0]
            yield None, link, body[4:]


def _link(link: int, data: bytes) -> tuple[int | None, bytes]:
    """(ethertype or 4/6 for IP, network-layer bytes) for the link types captures use."""
    if link == 1:                                              # Ethernet
        if len(data) < 14:
            return None, b""
        kind, at = struct.unpack_from(">H", data, 12)[0], 14
        while kind in (0x8100, 0x88A8) and len(data) >= at + 4:   # VLAN tags
            kind, at = struct.unpack_from(">H", data, at + 2)[0], at + 4
        return kind, data[at:]
    if link in (101, 12, 14):                                  # raw IP
        return (0x0800 if data[:1] and data[0] >> 4 == 4 else 0x86DD), data
    if link == 228:
        return 0x0800, data
    if link == 229:
        return 0x86DD, data
    if link == 113 and len(data) >= 16:                        # Linux cooked capture
        return struct.unpack_from(">H", data, 14)[0], data[16:]
    if link == 276 and len(data) >= 20:                        # Linux cooked capture v2
        return struct.unpack_from(">H", data, 0)[0], data[20:]
    if link in (0, 108) and len(data) >= 4:                    # BSD loopback: the family in host or network order
        family = struct.unpack_from("<I", data)[0]
        family = family if family < 256 else struct.unpack_from(">I", data)[0]
        return (0x0800 if family == 2 else 0x86DD if family in (10, 24, 28, 30) else None), data[4:]
    return None, b""


def _ip(kind: int | None, data: bytes):
    """(protocol number, source, destination, transport bytes) of an IPv4 or IPv6 packet, or None."""
    if kind == 0x0800 and len(data) >= 20 and data[0] >> 4 == 4:
        header = (data[0] & 0x0F) * 4
        total = struct.unpack_from(">H", data, 2)[0]
        fragment = struct.unpack_from(">H", data, 6)[0] & 0x1FFF
        end = min(len(data), total) if total >= header else len(data)
        body = data[header:end] if not fragment else b""       # a later fragment has no transport header
        return data[9], str(ipaddress.IPv4Address(data[12:16])), str(ipaddress.IPv4Address(data[16:20])), body
    if kind == 0x86DD and len(data) >= 40 and data[0] >> 4 == 6:
        nxt, at = data[6], 40
        while nxt in (0, 43, 60) and len(data) >= at + 8:      # hop-by-hop, routing and destination options
            nxt, at = data[at], at + (data[at + 1] + 1) * 8
        if nxt == 44:                                           # a fragment: the first holds the transport header
            if len(data) < at + 8 or struct.unpack_from(">H", data, at + 2)[0] & 0xFFF8:
                return data[at] if len(data) > at else nxt, str(ipaddress.IPv6Address(data[8:24])), \
                    str(ipaddress.IPv6Address(data[24:40])), b""
            nxt, at = data[at], at + 8
        return nxt, str(ipaddress.IPv6Address(data[8:24])), str(ipaddress.IPv6Address(data[24:40])), data[at:]
    return None


MAX_NAME = 255                  # a DNS name's longest (RFC 1035); longer is damage, not read
MAX_HOPS = 127                  # compression pointers followed in one name
MAX_STREAM = 4 << 20            # bytes of one direction of an HTTP conversation kept for its bodies
MAX_STORED = 64 << 20           # and of all of a capture's
MAX_CHUNKS = 100_000            # chunks of one chunked body
MAX_MESSAGES = 1000             # HTTP messages parsed from one direction
MAX_HEADER = 64 << 10
PREVIEW = 300                   # characters of a text body shown
TEXT_TYPES = ("text/", "application/json", "application/xml", "application/javascript",
              "application/x-www-form-urlencoded", "application/xhtml", "application/x-javascript")
MAX_AGENTS = 8                  # distinct User-Agent values kept per conversation
MAX_TEXT = 2048                 # a name or detail kept, at most (an HTTP path can be long)


def _dns_name(data: bytes, at: int) -> tuple[str | None, int]:
    """The DNS name at `at` and the offset after it. A compression pointer must point before the label it is in (as
    every real one does), so a name cannot loop, and at most 127 are followed (a 255-byte name needs no more); past
    255 bytes it is damage."""
    labels, end, length, floor, hops = [], None, 0, at, 0
    while at < len(data):
        n = data[at]
        if n == 0:
            return ".".join(labels), (end if end is not None else at + 1)
        if n & 0xC0 == 0xC0:
            if at + 1 >= len(data):
                return None, at
            target = ((n & 0x3F) << 8) | data[at + 1]
            hops += 1
            if target >= floor or hops > MAX_HOPS:
                return None, at
            end = end if end is not None else at + 2
            at = floor = target
            continue
        if n & 0xC0:
            return None, at
        length += n + 1
        if length > MAX_NAME:
            return None, at
        labels.append(data[at + 1:at + 1 + n].decode("ascii", "replace"))
        at += 1 + n
    return None, at


def dns(payload: bytes) -> list[tuple[str, str]]:
    """(kind, text) for a DNS message: its questions ("dns query"), and in a response its A and AAAA answers."""
    if len(payload) < 12:
        return []
    flags, questions, answers = struct.unpack_from(">HHH", payload, 2)
    if questions > 16 or answers > 64 or flags & 0x7800:      # not a standard query: not DNS, or not one read
        return []
    out, at, asked = [], 12, []
    for _ in range(questions):
        name, at = _dns_name(payload, at)
        if name is None or at + 4 > len(payload):
            return out
        qtype = struct.unpack_from(">H", payload, at)[0]
        at += 4
        asked.append(name)
        if not flags & 0x8000:
            out.append(("dns query", f"{name} (type {qtype})"))
    if flags & 0x8000:
        found = []
        for _ in range(answers):
            name, at = _dns_name(payload, at)
            if name is None or at + 10 > len(payload):
                break
            rtype, _class, _ttl, length = struct.unpack_from(">HHIH", payload, at)
            if at + 10 + length > len(payload):
                # an answer cut short (a capture's snap length, or damage): the answers before it are kept, this one
                # and the rest are not read, never an error that loses the whole capture (the engineering review's
                # D-406: a cut A record raised AddressValueError and the file was "not read")
                break
            value = payload[at + 10:at + 10 + length]
            at += 10 + length
            if rtype == 1 and length == 4:
                found.append(str(ipaddress.IPv4Address(value)))
            elif rtype == 28 and length == 16:
                found.append(str(ipaddress.IPv6Address(value)))
        rcode = flags & 0x000F
        for name in asked:
            out.append(("dns answer", f"{name} -> {', '.join(found) or ('no address' if not rcode else f'error {rcode}')}"))
    return out


def http(payload: bytes) -> tuple[str, str, str | None] | None:
    """(Host, "METHOD path", User-Agent or None) of an HTTP request's first segment."""
    if not payload.startswith(HTTP_METHODS):
        return None
    head = payload[:4096].split(b"\r\n\r\n", 1)[0].split(b"\r\n")
    request = head[0].decode("latin-1", "replace")

    def header(name: bytes) -> str | None:
        return next((line[len(name) + 1:].strip().decode("latin-1", "replace") for line in head[1:]
                     if line[:len(name) + 1].lower() == name + b":"), None)
    return header(b"host") or "", " ".join(request.split(" ")[:2]), header(b"user-agent")


# TLS named groups (IANA), with the post-quantum ones marked: a hybrid joins ML-KEM to a classical exchange, so it
# holds if either holds; ML-KEM alone holds if ML-KEM does. A capture shows which a client offered and which the
# server chose: whether recorded traffic could be decrypted later by a quantum computer ("harvest now, decrypt later")
GROUPS = {0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001D: "x25519", 0x001E: "x448",
          0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
          0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024", 0x11EB: "SecP256r1MLKEM768",
          0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024", 0x6399: "X25519Kyber768Draft00"}
POST_QUANTUM = {0x0200: "post-quantum", 0x0201: "post-quantum", 0x0202: "post-quantum",
                0x11EB: "post-quantum hybrid", 0x11EC: "post-quantum hybrid", 0x11ED: "post-quantum hybrid",
                0x6399: "post-quantum hybrid, a pre-standard draft"}
VERSIONS = {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0", 0x0300: "SSL 3.0"}


def _group(code: int) -> str:
    name = GROUPS.get(code, f"0x{code:04x}")
    return f"{name} ({POST_QUANTUM[code]})" if code in POST_QUANTUM else name


def _grease(code: int) -> bool:
    return code & 0x0F0F == 0x0A0A and code >> 8 == code & 0xFF          # RFC 8701 values: ignored, not listed


def hello(payload: bytes) -> dict | None:
    """A TLS ClientHello's or ServerHello's first segment read: {"kind": "client" or "server", "server_name",
    "versions", "groups", "key_shares", "cipher_suites", "cut"}: for a ServerHello, "versions" and "key_shares" hold
    what it chose. A hello longer than the segment (a post-quantum key share is over a kilobyte) is read as far as
    the segment goes, and "cut" says so. None for anything else."""
    if len(payload) < 43 or payload[0] != 0x16 or payload[5] not in (0x01, 0x02):
        return None
    client = payload[5] == 0x01
    out = {"kind": "client" if client else "server", "server_name": None, "versions": [], "groups": [],
           "key_shares": [], "cipher_suites": 0, "cut": False}
    record_end = 5 + struct.unpack_from(">H", payload, 3)[0]
    if record_end > len(payload):
        out["cut"] = True
    legacy = struct.unpack_from(">H", payload, 9)[0]
    at = 43 + 1 + payload[43] if len(payload) > 43 else len(payload)             # past the session ID
    if client:
        if at + 2 > len(payload):
            out["cut"] = True
            return out
        suites = struct.unpack_from(">H", payload, at)[0]
        out["cipher_suites"] = sum(1 for i in range(at + 2, min(at + 2 + suites, len(payload) - 1), 2)
                                   if not _grease(struct.unpack_from(">H", payload, i)[0]))
        at += 2 + suites
        if at >= len(payload):
            out["cut"] = True
            return out
        at += 1 + payload[at]                                                       # compression methods
    else:
        at += 3                                                                     # the chosen suite, compression
    if at + 2 > len(payload):
        out["versions"] = [VERSIONS.get(legacy, f"0x{legacy:04x}")]
        out["cut"] = at < record_end
        return out
    end = at + 2 + struct.unpack_from(">H", payload, at)[0]
    if end > len(payload):
        out["cut"] = True
    at += 2
    while at + 4 <= min(end, len(payload)):
        kind, length = struct.unpack_from(">HH", payload, at)
        body = payload[at + 4:at + 4 + length]
        whole = at + 4 + length <= len(payload)
        if kind == 0 and client and len(body) >= 5:                                 # server_name
            n = struct.unpack_from(">H", body, 3)[0]
            out["server_name"] = body[5:5 + n].decode("ascii", "replace")
        elif kind == 0x2B:                                                          # supported_versions
            codes = [struct.unpack_from(">H", body, i)[0] for i in range(1, len(body) - 1, 2)] if client else \
                [struct.unpack_from(">H", body, 0)[0]] if len(body) >= 2 else []
            out["versions"] = [VERSIONS.get(c, f"0x{c:04x}") for c in codes if not _grease(c)]
        elif kind == 0x0A and client:                                               # supported_groups
            out["groups"] = [_group(c) for c in (struct.unpack_from(">H", body, i)[0]
                                                 for i in range(2, len(body) - 1, 2)) if not _grease(c)]
        elif kind == 0x33:                                                          # key_share
            if client:
                i = 2
                while i + 4 <= len(body):
                    code, size = struct.unpack_from(">HH", body, i)
                    if not _grease(code):
                        out["key_shares"].append(_group(code))
                    i += 4 + size
                if not whole and len(body) >= 4:                    # the entry the segment cuts still names its group
                    out["cut"] = True
            elif len(body) >= 2:
                out["key_shares"] = [_group(struct.unpack_from(">H", body, 0)[0])]
        at += 4 + length
    if not out["versions"]:
        out["versions"] = [VERSIONS.get(legacy, f"0x{legacy:04x}")]
    return out


def describe_hello(found: dict) -> str:
    """One line for a hello's row: what was offered or chosen, and whether the key exchange is post-quantum."""
    if found["kind"] == "server":
        chosen = found["key_shares"][0] if found["key_shares"] else None
        line = f"TLS ServerHello: {', '.join(found['versions'])}" + (f", key exchange {chosen}" if chosen else
                                                                     ", no key share (not TLS 1.3)")
        pq = bool(chosen and "post-quantum" in chosen)
        line += "; post-quantum: " + ("yes" if pq else "no: recorded traffic could be decrypted by a future "
                                                         "quantum computer" if chosen else "no")
    else:
        line = (f"TLS ClientHello: offers {', '.join(found['versions'])}; {found['cipher_suites']} cipher suites"
                + (f"; key shares {', '.join(found['key_shares'])}" if found["key_shares"] else "")
                + (f"; groups {', '.join(found['groups'])}" if found["groups"] else ""))
        offered = any("post-quantum" in g for g in found["key_shares"] + found["groups"])
        line += "; post-quantum: " + ("offered" if offered else "not offered")
    return line + ("; the hello runs past this segment: read as far as it goes" if found["cut"] else "")


def read(chunks) -> tuple[Capture, list]:
    """A capture's packets read from `chunks`: (Capture with its flows, and the names found in packet order)."""
    capture = Capture()
    reader = Chunks(chunks)
    for when, link, data in _packets(reader, capture):
        capture.packets += 1
        decoded = _ip(*_link(link, data))
        macs = (":".join(f"{b:02x}" for b in data[6:12]), ":".join(f"{b:02x}" for b in data[0:6])) \
            if link == 1 and len(data) >= 14 else (None, None)          # (source, destination) Ethernet addresses
        if decoded is None:
            capture.undecoded += 1
            continue
        number, source, destination, body = decoded
        protocol = PROTOCOLS.get(number, f"IP protocol {number}")
        sport = dport = None
        payload = b""
        if number in (6, 17) and len(body) >= (20 if number == 6 else 8):
            sport, dport = struct.unpack_from(">HH", body)
            payload = body[(body[12] >> 4) * 4:] if number == 6 else body[8:]
        ends = sorted([(source, sport), (destination, dport)], key=lambda e: (e[0], e[1] or 0))
        key = (protocol, *ends[0], *ends[1])
        flow = capture.flows.get(key)
        if flow is None:
            if len(capture.flows) >= MAX_FLOWS:
                capture.flows_left_out += 1
            else:
                # The first packet's sender is side a: usually the one that opened the conversation.
                flow = capture.flows[key] = Flow(protocol, source, sport, destination, dport, when, when)
        if flow is not None:
            if macs[0] is not None:     # each side's address, from the packets it sent
                if (source, sport) == (flow.a, flow.a_port):
                    flow.a_mac = flow.a_mac or macs[0]
                    flow.b_mac = flow.b_mac or macs[1]
                else:
                    flow.b_mac = flow.b_mac or macs[0]
                    flow.a_mac = flow.a_mac or macs[1]
            flow.packets += 1
            flow.bytes += len(data)
            if when is not None:
                flow.first = when if flow.first is None else min(flow.first, when)
                flow.last = when if flow.last is None else max(flow.last, when)
        if not payload or len(capture.names) >= MAX_NAMES:
            continue
        ends_text = (f"{source}:{sport}", f"{destination}:{dport}")
        if number == 17 and 53 in (sport, dport) or number == 17 and 5353 in (sport, dport):
            for kind, text in dns(payload):
                capture.names.append((when, kind, *ends_text, text.split(" ", 1)[0][:MAX_TEXT], text[:MAX_TEXT], None))
        elif number == 6:
            request = http(payload)
            if request is not None and flow is not None and key not in capture.http_sides:
                capture.http_sides[key] = 0 if (source, sport) == (flow.a, flow.a_port) else 1
            if key in capture.http_sides and flow is not None:
                side = 0 if (source, sport) == (flow.a, flow.a_port) else 1
                held = capture.segments.setdefault((key, side), [])
                size = sum(len(p) for _, _, p in held) if len(held) % 64 == 0 else None
                if capture.stored + len(payload) <= MAX_STORED and (size is None or size < MAX_STREAM):
                    held.append((struct.unpack_from(">I", body, 4)[0], when, payload))
                    capture.stored += len(payload)
                elif capture.stored + len(payload) > MAX_STORED and "stored" not in capture.http_sides:
                    capture.http_sides["stored"] = True
                    capture.problems.append(f"more than {MAX_STORED >> 20} MiB of HTTP conversations: later bytes "
                                            f"are not kept for their bodies")
            if request is not None:
                agent = request[2][:MAX_TEXT] if request[2] else None
                capture.names.append((when, "http request", *ends_text, request[0][:MAX_TEXT], request[1][:MAX_TEXT],
                                      agent))
                if agent and flow is not None and agent not in flow.user_agents and \
                        len(flow.user_agents) < MAX_AGENTS:
                    flow.user_agents.append(agent)
                continue
            found = hello(payload)
            if found is not None and found["kind"] == "client":
                capture.names.append((when, "tls server name", *ends_text, (found["server_name"] or "")[:MAX_TEXT],
                                      describe_hello(found)[:MAX_TEXT], None))
            elif found is not None:
                capture.names.append((when, "tls server hello", *ends_text, "", describe_hello(found)[:MAX_TEXT], None))
    return capture, capture.names



def _stream(segments: list) -> tuple[bytes, list, bool]:
    """One direction's bytes in sequence order from its earliest kept segment: (bytes, [(offset, time)], whether a gap
    stopped it). Retransmitted and overlapping bytes are taken once."""
    if not segments:
        return b"", [], False
    # Offsets from the earliest sequence number, comparing them as signed 32-bit distances from the first kept one:
    # a segment can arrive after the one that follows it (the CFReDS Hacking Case's PPIE.css response did)
    first = segments[0][0]
    signed = [(((seq - first + (1 << 31)) % (1 << 32)) - (1 << 31), when, data) for seq, when, data in segments]
    low = min(rel for rel, _, _ in signed)
    ordered = sorted((rel - low, when, data) for rel, when, data in signed)
    out, times, gap = bytearray(), [], False
    for rel, when, data in ordered:
        if rel > len(out):
            gap = True
            break
        if rel + len(data) <= len(out):
            continue
        times.append((len(out), when))
        out += data[len(out) - rel:]
        if len(out) >= MAX_STREAM:
            break
    return bytes(out), times, gap


def _time_at(times: list, offset: int):
    import bisect

    i = bisect.bisect_right([o for o, _ in times], offset) - 1
    return times[i][1] if i >= 0 else None


def _messages(data: bytes, requests: bool, methods: list | None = None) -> list[dict]:
    """HTTP/1.x messages from one direction's bytes: {start, end, line, headers, body, complete, encoded_size}.
    A body is Content-Length bytes, chunked, none (a request without either; a response to HEAD, 1xx, 204, 304),
    or for a response, the rest of the stream."""
    out, at, final = [], 0, 0
    while at < len(data) and len(out) < MAX_MESSAGES:
        end = data.find(b"\r\n\r\n", at, at + MAX_HEADER)
        if end < 0:
            break
        head = data[at:end].split(b"\r\n")
        line = head[0].decode("latin-1", "replace")
        if requests and not data[at:].startswith(HTTP_METHODS) or not requests and not line.startswith("HTTP/"):
            break
        headers = {}
        for raw in head[1:]:
            name, _, value = raw.partition(b":")
            headers[name.strip().lower().decode("latin-1", "replace")] = value.strip().decode("latin-1", "replace")
        start, body_at = at, end + 4
        code = line.split(" ")[1] if len(line.split(" ")) > 1 else ""
        status = int(code) if not requests and _DECIMAL.fullmatch(code) else 0
        # the request a response answers: interim ones (1xx: 100 Continue) come before the final one, for the same
        method = (methods[final] if methods and final < len(methods) else "") if not requests else ""
        final += requests or not 100 <= status < 200
        body, complete = b"", True
        if "chunked" in headers.get("transfer-encoding", "").lower():
            pos, pieces, kept = body_at, [], 0
            while True:
                eol = data.find(b"\r\n", pos, pos + 64)
                digits = data[pos:eol].split(b";")[0].strip() if eol >= 0 else b""
                if eol < 0 or not _HEX.fullmatch(digits) or len(pieces) >= MAX_CHUNKS or kept >= MAX_STREAM:
                    complete = False
                    break
                size = int(digits, 16)
                if size == 0:
                    trailer = data.find(b"\r\n\r\n", eol, eol + MAX_HEADER)
                    pos = trailer + 4 if trailer >= 0 else eol + 4
                    break
                pieces.append(data[eol + 2:eol + 2 + size])
                kept += len(pieces[-1])
                if eol + 2 + size > len(data):
                    complete = False
                    break
                pos = eol + 2 + size + 2         # always past this chunk's size line: the loop moves forward
            body, next_at = b"".join(pieces), min(pos, len(data))
        elif "content-length" in headers and _DECIMAL.fullmatch(headers["content-length"]):
            n = int(headers["content-length"])
            body, next_at = data[body_at:body_at + n], body_at + n
            complete = body_at + n <= len(data)
        elif requests or method == "HEAD" or status in (204, 304) or 100 <= status < 200:
            next_at = body_at
        else:                                # to the close of the connection
            body, next_at = data[body_at:], len(data)
        out.append({"start": start, "end": min(next_at, len(data)), "line": line, "headers": headers, "body": body,
                    "complete": complete, "encoded_size": len(body)})
        if next_at <= at:
            break
        at = next_at
    return out


def _entity(message: dict) -> dict:
    """What a message's body is: size, SHA-256 of the entity (Content-Encoding gzip or deflate undone, as Wireshark's
    export gives it), its type, and a short preview when it is text."""
    import hashlib
    import zlib

    body, headers = message["body"], message["headers"]
    coding = headers.get("content-encoding", "").lower()
    decoded = None
    if body and coding in ("gzip", "x-gzip", "deflate"):
        # How much of it was undone, said with its hash (the zlib truncation audit, 2026-10-24): a stream cut short
        # gives what it has without an error, and one that is not undone is hashed as it was sent
        decoded = "no: the size and sha256 are of the encoded bytes"
        for wbits in (16 + zlib.MAX_WBITS if "gzip" in coding else zlib.MAX_WBITS, -zlib.MAX_WBITS):
            unpack = zlib.decompressobj(wbits)
            try:
                out = unpack.decompress(message["body"], MAX_STREAM * 4)
            except zlib.error:
                continue
            body = out
            decoded = ("whole" if unpack.eof else f"in part: the first {MAX_STREAM * 4} bytes"
                       if unpack.unconsumed_tail else "in part: its stream is cut short")
            break
    kind = headers.get("content-type", "").split(";")[0].strip().lower() or None
    said = {"size": len(body), "sha256": hashlib.sha256(body).hexdigest() if body else None, "type": kind}
    if coding:
        said["encoding"] = coding
    if decoded:
        said["decoded"] = decoded
    if not message["complete"]:
        said["complete"] = False
    if body and (kind is None and body[:PREVIEW].isascii() or kind and kind.startswith(TEXT_TYPES)):
        said["preview"] = body[:PREVIEW].decode("utf-8", "replace")
    return said


def http_exchanges(capture: Capture) -> list[tuple]:
    """(time, client "address:port", server "address:port", Host, "METHOD path -> status line", User-Agent, the two
    bodies as {request, response}) of each HTTP/1.x request and its response, from the reassembled conversations."""
    out = []
    for key, client in capture.http_sides.items():
        if key == "stored":
            continue
        flow = capture.flows.get(key)
        if flow is None:
            continue
        ends = [(flow.a, flow.a_port), (flow.b, flow.b_port)]
        asked, ask_times, ask_gap = _stream(capture.segments.get((key, client), []))
        told, tell_times, tell_gap = _stream(capture.segments.get((key, 1 - client), []))
        requests = _messages(asked, True)
        responses = [r for r in _messages(told, False, [q["line"].split(" ")[0] for q in requests])
                     if not (r["line"].split(" ") + [""])[1].startswith("1") or r["line"].split(" ")[1] == "101"]
        for i, request in enumerate(requests):
            response = responses[i] if i < len(responses) else None
            line = " ".join(request["line"].split(" ")[:2])
            said = {"request": _entity(request)}
            if response is not None:
                said["response"] = dict(_entity(response), status=response["line"][:MAX_TEXT])
            elif tell_gap or ask_gap:
                said["response"] = {"missing": "the conversation has a gap: bytes not captured"}
            out.append((_time_at(ask_times, request["start"]), f"{ends[client][0]}:{ends[client][1]}",
                        f"{ends[1 - client][0]}:{ends[1 - client][1]}", request["headers"].get("host", "")[:MAX_TEXT],
                        f"{line} -> {response['line'] if response else '(no response captured)'}"[:MAX_TEXT],
                        request["headers"].get("user-agent"), said))
    return out
