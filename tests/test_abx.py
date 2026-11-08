"""Android Binary XML (cdexp/abx.py), from files written here as AOSP's BinaryXmlSerializer writes them, and from a
phone's own file: tests/fixtures/android14-pixel7a-settings_global.xml, /data/system/users/0/settings_global.xml of
Josh Hickman's Android 14 image (a Pixel 7a, build UQ1A.240105.004; Digital Corpora, corpora/mobile/android_14),
taken from its Cellebrite UFED extraction."""

import hashlib
import struct
from pathlib import Path

import pytest

from cdexp import abx


class Writer:
    """BinaryXmlSerializer's encoding, enough for the tests: tokens, interned names, typed attribute values."""

    def __init__(self):
        self.out, self.table = bytearray(abx.MAGIC), {}

    def token(self, token, kind):
        self.out.append(kind << 4 | token)

    def utf(self, text):
        raw = text.encode("utf-16", "surrogatepass").decode("utf-16", "surrogatepass").encode(
            "utf-8", "surrogatepass").replace(b"\x00", b"\xc0\x80")
        self.out += struct.pack(">H", len(raw)) + raw

    def interned(self, text):
        if text in self.table:
            self.out += struct.pack(">H", self.table[text])
        else:
            self.table[text] = len(self.table)
            self.out += b"\xff\xff"
            self.utf(text)

    def start(self, tag, **attributes):
        self.token(abx.START_TAG, abx.T_INTERNED)
        self.interned(tag)
        for name, (kind, value) in attributes.items():
            self.token(abx.ATTRIBUTE, kind)
            self.interned(name)
            if kind == abx.T_STRING:
                self.utf(value)
            elif kind == abx.T_INTERNED:
                self.interned(value)
            elif kind == abx.T_INT:
                self.out += struct.pack(">i", value)
            elif kind == abx.T_LONG_HEX:
                self.out += struct.pack(">Q", value)
            elif kind == abx.T_HEX:
                self.out += struct.pack(">H", len(value)) + value
        return self

    def end(self, tag):
        self.token(abx.END_TAG, abx.T_INTERNED)
        self.interned(tag)
        return self

    def bytes(self):
        return bytes(self.out)


def settings(**values) -> bytes:
    w = Writer()
    w.token(abx.START_DOCUMENT, abx.T_NULL)
    w.start("settings", version=(abx.T_INT, 213))
    for number, (name, value) in enumerate(values.items()):
        w.start("setting", id=(abx.T_INT, number + 5), name=(abx.T_STRING, name), value=(abx.T_STRING, value),
                package=(abx.T_INTERNED, "android"), defaultSysSet=(abx.T_TRUE, None)).end("setting")
    w.end("settings")
    w.token(abx.END_DOCUMENT, abx.T_NULL)
    return w.bytes()


def test_events_with_interned_names_and_typed_values():
    data = settings(auto_time_zone="1", auto_time="0")
    found = list(abx.events(data))
    assert found[0] == ("start", "settings", {"version": "213"})
    assert found[1] == ("start", "setting", {"id": "5", "name": "auto_time_zone", "value": "1", "package": "android",
                                             "defaultSysSet": "true"})
    assert found[2] == ("end", "setting") and found[3][2]["name"] == "auto_time" and found[-1] == ("end", "settings")
    w = Writer()
    w.start("x", big=(abx.T_LONG_HEX, 0x1234_5678_9ABC), raw=(abx.T_HEX, b"\x00\xff"),
            text=(abx.T_STRING, "a\x00b \U0001F600"))
    assert list(abx.events(w.bytes())) == [("start", "x", {"big": "123456789abc", "raw": "00ff",
                                                           "text": "a\x00b \U0001F600"})]


def test_damage_is_an_error_not_a_guess():
    data = settings(auto_time_zone="1")
    with pytest.raises(abx.AbxError, match="cut short"):
        list(abx.events(data[:40]))
    with pytest.raises(abx.AbxError, match="interned string 7 not defined"):
        list(abx.events(abx.MAGIC + bytes([abx.T_INTERNED << 4 | abx.START_TAG]) + b"\x00\x07"))
    with pytest.raises(abx.AbxError, match="no ABX"):
        list(abx.events(b"<?xml"))
    with pytest.raises(abx.AbxError, match="outside a start tag"):
        list(abx.events(abx.MAGIC + bytes([abx.T_TRUE << 4 | abx.ATTRIBUTE]) + b"\xff\xff\x00\x01a"))


def test_bad_utf8_and_a_lone_surrogate_are_replaced_not_raised():
    """Automated security review: invalid UTF-8 in a string raised UnicodeDecodeError out of events(), past
    timezone's AbxError handling."""
    for raw, shown in ((b"\xff\xfeok", "\ufffd\ufffdok"), (b"\xed\xa0\x80", "\ufffd\ufffd\ufffd")):
        data = abx.MAGIC + bytes([abx.T_INTERNED << 4 | abx.START_TAG]) + b"\xff\xff\x00\x01x" + \
            bytes([abx.T_STRING << 4 | abx.ATTRIBUTE]) + b"\xff\xff\x00\x01v" + struct.pack(">H", len(raw)) + raw
        assert list(abx.events(data)) == [("start", "x", {"v": shown})]


REAL = Path(__file__).parent / "fixtures" / "android14-pixel7a-settings_global.xml"
REAL_SHA256 = "3ae8f916b3b4956141ca7a74c5dc7313150cbd5f6555fef6f63ba8de916a1f66"


def test_a_phones_own_settings_file_reads_whole():
    """The first real file: Android 14's settings_global.xml, every token read and every tag closed."""
    data = REAL.read_bytes()
    assert hashlib.sha256(data).hexdigest() == REAL_SHA256 and abx.is_abx(data)
    events = list(abx.events(data))
    assert len(events) == 498 and events[0] == ("start", "settings", {"version": "220"})
    assert sum(e[0] == "start" for e in events) == sum(e[0] == "end" for e in events) == 249
    settings = {e[2]["name"]: e[2] for e in events if e[0] == "start" and e[1] == "setting"}
    assert settings["device_name"]["value"] == "Pixel 7a"           # as the image's documentation gives the phone
    assert settings["carrier_app_names"]["value"] == "com.google.android.apps.tycho:Google Fi"
    assert (settings["auto_time"]["value"], settings["auto_time_zone"]["value"]) == ("1", "1")
    assert settings["auto_time"]["package"] == "android" and settings["auto_time"]["id"].isdigit()


def test_the_time_zone_reads_the_phones_own_settings():
    from cdexp import timezone

    assert timezone._abx_settings(REAL.read_bytes(), ("auto_time_zone", "auto_time")) == {
        "auto_time_zone": "1", "auto_time": "1"}
