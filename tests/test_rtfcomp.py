"""Compressed RTF (cdexp/rtfcomp.py; [MS-OXRTFCP]): the specification's own two worked examples, each with its CRC,
and what is refused; and a message carved from a PST's unused space whose body is only compressed RTF (pstcarve)."""

import struct

import pytest

from cdexp import pstcarve, rtfcomp

# [MS-OXRTFCP] section 4: a simple RTF, and one whose reference overlaps the bytes it is writing
SIMPLE = bytes.fromhex("2d0000002b0000004c5a4675f1c5c7a703000a007263706731323542320af32068656c090020627705b06c647d0a800fa0")
OVERLAP = bytes.fromhex("1a0000001c0000004c5a4675e2d44b51410004205758595a0d6e7d010eb0")


def test_the_specifications_examples_decompress_with_their_crcs():
    assert rtfcomp.decompress(SIMPLE) == b"{\\rtf1\\ansi\\ansicpg1252\\pard hello world}\r\n"
    assert rtfcomp.decompress(OVERLAP) == b"{\\rtf1 WXYZWXYZWXYZWXYZWXYZ}"
    assert rtfcomp.crc(SIMPLE[16:]) == 0xA7C7C5F1


def test_uncompressed_rtf_is_given_as_it_is_and_damage_is_refused():
    rtf = b"{\\rtf1 plain}"
    mela = struct.pack("<IIII", len(rtf) + 12, len(rtf), rtfcomp.MELA, 0) + rtf
    assert rtfcomp.decompress(mela) == rtf
    damaged = SIMPLE[:20] + bytes([SIMPLE[20] ^ 1]) + SIMPLE[21:]
    with pytest.raises(rtfcomp.RtfError, match="CRC does not hold"):
        rtfcomp.decompress(damaged)
    with pytest.raises(rtfcomp.RtfError, match="unknown type"):
        rtfcomp.decompress(SIMPLE[:8] + b"ABCD" + SIMPLE[12:])
    with pytest.raises(rtfcomp.RtfError, match="16-byte header"):
        rtfcomp.decompress(SIMPLE[:10])
    with pytest.raises(rtfcomp.RtfError, match="claims"):
        rtfcomp.decompress(struct.pack("<IIII", 12, rtfcomp.MAX_RAW + 1, rtfcomp.LZFU, 0))


def test_a_carved_messages_compressed_rtf_body_is_read():
    """The TODO's "compressed RTF bodies": a carved message with no plain or HTML body said "kept as compressed RTF,
    not read here"; its RTF is now decompressed and turned into text. One whose RTF is damaged says why."""
    base = {"offset": 1, "how": "raw", "subject": "s", "message_class": "IPM.Note", "node": 5, "missing": [],
            "attachments": []}
    (m,) = pstcarve.as_messages([{**base, "rtf": OVERLAP}], bodies=True)
    assert m["body_format"] == "rtf" and m["body"] == "WXYZWXYZWXYZWXYZWXYZ"
    assert "not recovered" not in m["note"]
    damaged = OVERLAP[:20] + bytes([OVERLAP[20] ^ 1]) + OVERLAP[21:]
    (m,) = pstcarve.as_messages([{**base, "rtf": damaged}], bodies=True)
    assert m["body"] is None and "body (kept as compressed RTF, not read: compressed RTF whose CRC" in m["note"]


def test_decoding_stops_at_the_end_reference_whatever_follows():
    """The reference whose offset is the write position ends the stream: bytes after it (padding, or a block written
    over) are never decoded into the RTF, even when the header claims more."""
    body = OVERLAP[16:] + b"\x00" + b"JUNK"                       # a control byte of literals after the end
    blob = struct.pack("<IIII", len(body) + 12, 100, rtfcomp.LZFU, rtfcomp.crc(body)) + body
    assert rtfcomp.decompress(blob) == b"{\\rtf1 WXYZWXYZWXYZWXYZWXYZ}"


def test_a_recovered_message_has_an_identifier_message_takes():
    """The MCP server's round r1212: recovered messages had no identifier, so `mail --message` could not read one
    alone. Each now has `unused@OFFSET`, the offset it was carved from."""
    (m,) = pstcarve.as_messages([{"offset": 123456, "how": "raw", "subject": "s", "message_class": "IPM.Note"}])
    assert m["identifier"] == "unused@123456" and m["orphan"] is True
    from cdexp.gui import server
    assert "mail-message-unused" in server.FEATURES          # declared, so a caller knows `message` takes it
