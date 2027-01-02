"""Metadata of MP4 and QuickTime videos (ISO/IEC 14496-12 boxes; Apple's QuickTime File Format), for `cdexp exif`:
the movie header's times and duration (mvhd), the video track's size (tkhd), and the camera's own entries, both as
phones write them: the user data's ©xyz location, ©mak, ©mod, ©swr and ©day (Android, and QuickTime's older form),
and the metadata keys of Apple's devices (moov/meta: keys and ilst, com.apple.quicktime.location.ISO6709, .make,
.model, .software, .creationdate). Only the boxes on the way to those are read, each bounded; the media data never.

Times: mvhd's are seconds since 1904-01-01, UTC by the format's definition (some cameras write their local clock
there instead, which nothing in the file says); Apple's creationdate carries the camera's offset."""

from __future__ import annotations

import datetime
import re
import struct

from . import codepages
from .exif import Photo

MAX_BOXES = 4096                # boxes looked at in one file
MAX_BOX_READ = 1 << 20          # bytes of one metadata box read (mvhd, tkhd, udta, meta)
MAX_TEXT = 256                  # characters kept of a string
EPOCH_1904 = datetime.datetime(1904, 1, 1, tzinfo=datetime.timezone.utc)
CONTAINERS = {b"moov", b"trak", b"udta"}
APPLE_KEYS = {"com.apple.quicktime.location.iso6709": "location", "com.apple.quicktime.make": "make",
              "com.apple.quicktime.model": "model", "com.apple.quicktime.software": "software",
              "com.apple.quicktime.creationdate": "creationdate"}
USER_DATA = {b"\xa9xyz": "location", b"\xa9mak": "make", b"\xa9mod": "model", b"\xa9swr": "software",
             b"\xa9too": "software", b"\xa9day": "creationdate"}
# QuickTime's user data: a language below 0x400 is one of Macintosh's, whose text is in the character set of its script; with any other it is UTF-8 or UTF-16
MAC_SCRIPTS = {"cp932": {11}, "mac_greek": {14}, "mac_iceland": {15}, "mac_turkish": {17}, "mac_croatian": {18}, "big5hkscs": {19}, "cp949": {23},
               "mac_latin2": {24, 25, 26, 27, 28, 38, 39}, "mac_cyrillic": {32, 42, 43, 44, 45, 46}, "gb18030": {33}, "mac_romanian": {37}}
NOT_ROMAN = {10, 12, 20, 21, 22, 31}        # Hebrew, Arabic, Urdu, Hindi, Thai, Persian: Python has no such codec but of Arabic, which is right to left
_ISO6709 = re.compile(r"([+-]\d{1,3}(?:\.\d{1,12})?)([+-]\d{1,3}(?:\.\d{1,12})?)([+-]\d{1,6}(?:\.\d{1,6})?)?(?:CRS[^/]{0,40})?/?")
_APPLE_DATE = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?(Z|[+-]\d{2}:?\d{2})?")
VIDEO_EXTENSIONS = ("mp4", "m4v", "mov", "qt", "3gp", "3g2")
VIDEO_TYPES = ("QuickTime movie", "3GP video", "MPEG-4 media")      # filetype.py's
IMAGE_BRANDS = (b"heic", b"heix", b"hevc", b"heim", b"heis", b"mif1", b"msf1", b"avif", b"avis")


def is_video_name(name: str) -> bool:
    return "." in name and name.rsplit(".", 1)[1].lower() in VIDEO_EXTENSIONS


def is_video(head: bytes) -> bool:
    """Whether a file's first bytes are an MP4 or QuickTime movie's (not a HEIC or AVIF image, also ftyp boxes)."""
    if head[4:8] == b"ftyp":
        return head[8:12] not in IMAGE_BRANDS
    return head[4:8] in (b"moov", b"mdat", b"wide", b"free", b"skip") and len(head) >= 8


class _Reader:
    def __init__(self, fh, size: int, notes: list):
        self.fh, self.size, self.notes, self.boxes = fh, size, notes, 0

    def children(self, start: int, end: int):
        """(type, payload start, payload end) of each box between start and end."""
        pos = start
        while pos + 8 <= end:
            self.boxes += 1
            if self.boxes > MAX_BOXES:
                self.notes.append(f"more than {MAX_BOXES} boxes: the rest are not read")
                return
            self.fh.seek(pos)
            head = self.fh.read(16)
            if len(head) < 8:
                return
            size, kind = struct.unpack(">I4s", head[:8])
            body = pos + 8
            if size == 1:
                if len(head) < 16:
                    return
                size, body = struct.unpack(">Q", head[8:16])[0], pos + 16
            elif size == 0:
                size = end - pos
            if size < body - pos or pos + size > end:
                self.notes.append(f"a {kind.decode('latin-1')!r} box at byte {pos} has a size that does not fit "
                                  f"its container ({size}): the rest is not read")
                return
            yield kind, body, pos + size
            pos += size

    def read(self, start: int, end: int) -> bytes:
        self.fh.seek(start)
        return self.fh.read(min(end - start, MAX_BOX_READ))


def _text(raw: bytes, language: int = 0x7FFF) -> str | None:
    if raw[:2] in (b"\xfe\xff", b"\xff\xfe"):
        text = raw.decode("utf-16", "replace").split("\0", 1)[0].strip()
    else:
        raw = raw.split(b"\x00", 1)[0]
        try:
            text = raw.decode("utf-8").strip()          # first: many a camera writes it with the language 0, English
        except ValueError:
            codec = None if language >= 0x400 or language in NOT_ROMAN else next((name for name, of in MAC_SCRIPTS.items() if language in of), "mac_roman")
            text = (codepages.text(raw, codec) if codec else raw.decode("utf-8", "backslashreplace")).strip()
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text)[:MAX_TEXT] or None


def _user_data_text(payload: bytes) -> str | None:
    """A QuickTime user data text item: a 16-bit length, a 16-bit language, the text (or an ilst-style data box)."""
    if payload[4:8] == b"data":
        return _text((b"\xfe\xff" if payload[8:12] == b"\0\0\0\x02" else b"") + payload[16:])        # (a type 2 is UTF-16)
    if len(payload) < 4:
        return None
    length, language = struct.unpack(">HH", payload[:4])
    return _text(payload[4:4 + length], language)


def _1904(seconds: int) -> str | None:
    if not seconds:
        return None
    try:
        return (EPOCH_1904 + datetime.timedelta(seconds=seconds)).isoformat()
    except OverflowError:
        return None


def read(fh, size: int) -> Photo:
    """The metadata of an MP4 or QuickTime file object, as a Photo (media "video"). Never raises."""
    photo = Photo(media="video")
    found: dict = {}
    reader = _Reader(fh, size, photo.notes)
    try:
        _walk(reader, 0, size, found, photo, 0)
    except Exception as exc:     # a damaged file: struct, value, OS errors
        photo.notes.append(f"metadata partly read: {type(exc).__name__}: {str(exc)[:200]}")
    if not found.get("moov"):
        photo.notes.append("no movie header (moov box) found: no metadata")
        return photo
    photo.exif = True
    photo.make, photo.model, photo.software = found.get("make"), found.get("model"), found.get("software")
    created = _creationdate(found.get("creationdate"), photo.notes)
    if created:
        photo.datetime_original = created
        photo.notes.append("datetime_original is the camera's own creation date (Apple's creationdate, or ©day)")
    elif found.get("created"):
        photo.datetime_original = found["created"]
        photo.notes.append("datetime_original is the movie header's creation time (mvhd), UTC by the format's "
                           "definition; some cameras write their local clock there instead")
    if found.get("modified"):
        photo.datetime = found["modified"]
    if found.get("location"):
        _location(found["location"], photo)
    elif found.get("loci"):
        photo.latitude, photo.longitude, photo.altitude = found["loci"]
        photo.notes.append("the position is the video's 3GPP location box (loci), 16.16 fixed-point degrees and "
                           "metres")
    return photo


def _loci(payload: bytes):
    """3GPP TS 26.244's location box: version and flags, a language, a name ending in NUL, a role byte, then
    longitude, latitude and altitude as signed 16.16 fixed point (degrees, degrees, metres). None when unreadable."""
    end = payload.find(b"\x00", 6)
    if end < 0 or len(payload) < end + 2 + 12:
        return None
    longitude, latitude, altitude = (v / 65536 for v in struct.unpack(">iii", payload[end + 2:end + 14]))
    if abs(latitude) > 90 or abs(longitude) > 180:
        return None
    return round(latitude, 6), round(longitude, 6), round(altitude, 3)


def _walk(reader: _Reader, start: int, end: int, found: dict, photo: Photo, depth: int) -> None:
    if depth > 6:
        return
    for kind, body, stop in reader.children(start, end):
        if kind == b"moov":
            found["moov"] = True
        if kind in CONTAINERS:
            _walk(reader, body, stop, found, photo, depth + 1)
            if kind == b"moov":
                return                      # the media data is not metadata
        elif kind == b"mvhd":
            _mvhd(reader.read(body, stop), found, photo)
        elif kind == b"tkhd":
            payload = reader.read(body, stop)
            if len(payload) >= 84:
                width, height = (v >> 16 for v in struct.unpack(">II", payload[-8:]))
                if width and height and not photo.width:       # the first track with a picture: the video's
                    photo.width, photo.height = width, height
        elif kind == b"meta":
            _meta(reader, body, stop, found)
        elif kind == b"loci" and "location" not in found and "loci" not in found:
            found["loci"] = _loci(reader.read(body, stop))
        elif kind in USER_DATA and USER_DATA[kind] not in found:
            value = _user_data_text(reader.read(body, stop))
            if value:
                found[USER_DATA[kind]] = value


def _mvhd(payload: bytes, found: dict, photo: Photo) -> None:
    if len(payload) < 20:
        return
    if payload[0] == 1:
        if len(payload) < 32:
            return
        created, modified, scale, duration = struct.unpack(">QQIQ", payload[4:32])
    else:
        created, modified, scale, duration = struct.unpack(">IIII", payload[4:20])
    found["created"], found["modified"] = _1904(created), _1904(modified)
    if scale and duration not in (0, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
        photo.duration = round(duration / scale, 3)


def _meta(reader: _Reader, start: int, end: int, found: dict) -> None:
    """A meta box: Apple's (keys, then ilst items numbered by them) or iTunes-style (ilst items named ©xyz ...).
    QuickTime's meta has no version and flags; MP4's (a full box) has 4 bytes of them."""
    reader.fh.seek(start)
    head = reader.fh.read(12)
    # MP4's version and flags, or QuickTime's first child: decided by whether a box type follows the first 4 bytes.
    # QuickTime puts hdlr first, but a writer that leads with ilst was read 4 bytes off (the engineering review's D-439)
    if head[4:8] not in (b"hdlr", b"keys", b"ilst", b"free", b"skip", b"uuid", b"xml ", b"pitm", b"iloc", b"iinf"):
        start += 4
    keys: dict = {}
    for kind, body, stop in reader.children(start, end):
        if kind == b"keys":
            payload = reader.read(body, stop)
            count = struct.unpack(">I", payload[4:8])[0] if len(payload) >= 8 else 0
            pos = 8
            for number in range(1, min(count, 1024) + 1):
                if pos + 8 > len(payload):
                    break
                length = struct.unpack(">I", payload[pos:pos + 4])[0]
                if length < 8:
                    break
                keys[number] = payload[pos + 8:pos + length].decode("utf-8", "replace").lower()
                pos += length
        elif kind == b"ilst":
            for item, item_body, item_stop in reader.children(body, stop):
                name = APPLE_KEYS.get(keys.get(int.from_bytes(item, "big"), "")) if keys else None
                name = name or USER_DATA.get(item)
                if not name or name in found:
                    continue
                for data, data_body, data_stop in reader.children(item_body, item_stop):
                    if data == b"data":
                        payload = reader.read(data_body, data_stop)
                        if len(payload) > 8 and struct.unpack(">I", payload[:4])[0] & 0xFFFFFF in (0, 1, 2):
                            value = _text((b"\xfe\xff" if payload[:4] == b"\0\0\0\x02" else b"") + payload[8:])
                            if value:
                                found[name] = value
                        break


def _creationdate(text: str | None, notes: list) -> str | None:
    if not text:
        return None
    found = _APPLE_DATE.fullmatch(text.strip()[:64])
    if not found:
        notes.append(f"the creation date {text[:64]!r} is not an ISO 8601 date and time; not given")
        return None
    year, month, day, hour, minute, second, fraction, offset = found.groups()
    shown = f"{year}-{month}-{day}T{hour}:{minute}:{second}{fraction or ''}"
    if offset == "Z":
        return shown + "+00:00"
    if offset:
        return shown + f"{offset[:3]}:{offset[-2:]}"
    return shown                        # no offset: the camera's local clock


def _location(text: str, photo: Photo) -> None:
    """An ISO 6709 position as phones write it: "+48.8577+002.2950+035.000/", decimal degrees and metres."""
    found = _ISO6709.fullmatch(text.strip()[:96])
    if not found:
        photo.notes.append(f"the location {text[:96]!r} is not ISO 6709 decimal degrees; not given")
        return
    latitude, longitude = float(found[1]), float(found[2])
    if abs(latitude) > 90 or abs(longitude) > 180:
        photo.notes.append(f"the location {text[:96]!r} is out of range; not given")
        return
    photo.latitude, photo.longitude = latitude, longitude
    photo.altitude = float(found[3]) if found[3] else None
    photo.latitude_dms = photo.longitude_dms = None
    photo.notes.append(f"the position is the video's ISO 6709 location as written ({text.strip()[:96]})")
