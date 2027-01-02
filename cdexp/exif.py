"""What a photo's EXIF says: the camera, when the picture was taken, and where.

EXIF (CIPA DC-008) is a TIFF structure: IFD0 (the camera's make and model, the software, DateTime: when the file was
last changed, the orientation), the EXIF IFD (DateTimeOriginal: when the picture was taken, DateTimeDigitized, the
image size, and from EXIF 2.31 OffsetTime, OffsetTimeOriginal and OffsetTimeDigitized: the clock's offset from UTC)
and the GPS IFD (latitude and longitude as degrees, minutes and seconds with an N/S and E/W reference, the altitude
with a reference for below sea level, GPSDateStamp and GPSTimeStamp in UTC, and the map datum). JPEG keeps it in an
APP1 segment; TIFF and most raw formats are TIFF; HEIC, PNG and WebP keep it in a box or a chunk.

The tags are read by ExifRead (BSD-3-Clause, pure Python), which takes a file object and finds the EXIF block in all
of these. What they mean is decided here:

- A DateTime* without an Offset* is the camera's own clock, in no stated zone: it is given as written, without Z,
  and said to be local. With an offset it is an RFC 3339 time with that offset.
- GPS date and time are UTC by the standard: they are given with Z.
- Latitude and longitude become signed decimal degrees (south and west negative). A position outside the globe or
  with a zero denominator is not given; 0, 0 is given with a note (a receiver without a fix often writes it).

The file is read through a window of MAX_EXIF_READ bytes, so counts and offsets in a damaged file cannot make
ExifRead read the whole of a large file, and any exception it raises becomes a note.

Read from the evidence as files; nothing here writes.
"""

from __future__ import annotations

import io
import logging
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime

from . import ansi, seeking
from .browsers import index_ns, iso_ns

MAX_EXIF_READ = 16 << 20       # bytes of one file ExifRead may read: EXIF sits near the start (a JPEG's APP1 is < 64 KiB)
MAX_EXIF_TEXT = 256            # characters kept of a make, model, software or datum string
MAX_EXIF_FILES = 20_000        # image files one folder gives at most
MAX_EXIF_TYPE_CHECKS = 50_000  # files without an image extension whose first bytes are read for their type, at most

IMAGE_EXTENSIONS = ("jpg", "jpeg", "jpe", "jfif", "tif", "tiff", "heic", "heif", "png", "webp", "dng", "cr2", "nef",
                    "nrw", "arw", "srf", "sr2", "orf", "rw2", "raf", "pef", "srw", "x3f", "erf", "kdc", "mrw", "3fr")
IMAGE_TYPES = ("JPEG image", "TIFF image", "PNG image", "HEIC image", "HEIF image", "WebP image")   # filetype.py's

MAX_EXIF_WARNINGS = 10         # ExifRead's own warnings kept as notes, per file


class _Warnings(logging.Handler):
    """ExifRead's warnings ("Possibly corrupted field ...") go to the notes of the file being read on this thread,
    never to stderr."""

    def __init__(self):
        super().__init__(logging.WARNING)
        self.local = threading.local()

    def emit(self, record):
        notes = getattr(self.local, "notes", None)
        if notes is not None and len(notes) < MAX_EXIF_WARNINGS:
            try:
                notes.append("ExifRead: " + record.getMessage()[:200])
            except Exception:
                pass


_WARNINGS = _Warnings()
logging.getLogger("exifread").addHandler(_WARNINGS)
logging.getLogger("exifread").propagate = False

_DATE_TIME = re.compile(r"^(\d{4}):(\d{2}):(\d{2})[ T](\d{2}):(\d{2}):(\d{2})$")
_OFFSET = re.compile(r"^([+-])(\d{2}):(\d{2})$")
_DATE = re.compile(r"^(\d{4})[:-](\d{2})[:-](\d{2})$")


@dataclass
class Photo:
    make: str | None = None
    model: str | None = None
    software: str | None = None
    datetime_original: str | None = None     # RFC 3339 with an offset, or the camera's local clock without one
    datetime_digitized: str | None = None
    datetime: str | None = None              # IFD0 DateTime: when the file was last changed, by the camera or software
    latitude: float | None = None            # decimal degrees, south negative
    longitude: float | None = None           # decimal degrees, west negative
    latitude_dms: str | None = None          # as stored: degrees, minutes, seconds and the reference, then the rationals
    longitude_dms: str | None = None
    altitude: float | None = None            # metres, below sea level negative
    gps_time: str | None = None              # UTC
    map_datum: str | None = None
    orientation: str | None = None
    width: int | None = None
    height: int | None = None
    exif: bool = False                       # an EXIF block was found (for a video: its movie header)
    media: str = "image"                     # image, or video (mp4meta.py)
    duration: float | None = None            # a video's, in seconds
    notes: list[str] = field(default_factory=list)

    @property
    def gps_edit_signs(self) -> list[str]:
        """What says a GPS position may have been put in by hand or by software rather than by the receiver: each a
        sign, not a finding (the Africa DFIR 2021 Windows 10 image's two phone photos show all three)."""
        if self.latitude is None or self.longitude is None:
            return []
        signs = []
        if (self.latitude, self.longitude) != (0, 0) and all(abs(v - round(v)) < 1e-9
                                                              for v in (self.latitude, self.longitude)):
            signs.append(f"the position is in whole degrees ({self.latitude:g}, {self.longitude:g}): as if typed in, not "
                         f"a receiver's fix, which has minutes and seconds")
        if self.media == "video":       # a video's location has no GPS time, nor a DateTime to compare: neither is a sign
            return signs
        if not self.gps_time:
            signs.append("no GPS time: a receiver's fix usually records one")
        later = _seconds_between(self.datetime_original, self.datetime)
        if later is not None and later > 60:        # a camera's own processing takes seconds, not minutes
            signs.append(f"likely saved again after it was taken: DateTime {self.datetime[:19]} is {later // 60} "
                         f"min {later % 60} "
                         f"s after DateTimeOriginal {self.datetime_original[:19]}"
                         + (f", saved by {self.software}" if self.software else ""))
        return signs

    @property
    def local_times(self) -> list[str]:
        """The EXIF names of the times that carry no offset (the camera's local clock)."""
        return [name for name, value in (("DateTimeOriginal", self.datetime_original),
                                         ("DateTimeDigitized", self.datetime_digitized),
                                         ("DateTime", self.datetime))
                if value is not None and not re.search(r"[+-]\d{2}:\d{2}$", value)]


COPY_SECONDS = 3                # a camera ends writing a file this soon after the time it puts in it
MAX_CLOCK_GAP = 14 * 3600 + COPY_SECONDS        # the furthest a zone's clock is from UTC


def kept_time(photo: Photo, created_ns: int | None, modified_ns: int | None) -> dict | None:
    """Whether a photo or video is a copy that kept its source's modification time: {"modified", "odd_second",
    "clock_gap" (seconds, the file's modification time less the camera's), "says"}, or None. Only for NTFS times.

    Seen on a Windows 10 image, where 15 files came from a phone over MTP: created on the volume hours after they were
    taken, each modified at a whole second, that in which the camera wrote it, on the camera's local clock, though NTFS
    keeps UTC to 100 ns. So all three are asked for: created later, a whole second, and the camera's own time a
    multiple of 15 minutes away (a zone's offset), to within COPY_SECONDS."""
    created_ns, modified_ns = index_ns(created_ns), index_ns(modified_ns)
    if created_ns is None or modified_ns is None or modified_ns % 10**9 or created_ns <= modified_ns:
        return None
    seconds = modified_ns // 10**9
    base = _seconds_between(photo.datetime_original, (iso_ns(modified_ns) or "")[:19])
    if base is None:
        return None
    for gap in (base, base - int(photo.duration or 0)):      # a video is written when it ends
        quarter = round(gap / 900) * 900
        if abs(gap - quarter) <= COPY_SECONDS and abs(gap) <= MAX_CLOCK_GAP:
            utc = photo.media == "video" and (photo.datetime_original or "").endswith("+00:00")
            hours = f"{'+' if quarter > 0 else '-'}{abs(quarter) // 3600:02}:{abs(quarter) % 3600 // 60:02}"
            clock = "the camera's own time" + (", as UTC" if utc else "") + (f", {hours} from it" if quarter else "")
            return {"modified": seconds, "odd_second": bool(seconds % 2), "clock_gap": quarter,
                    "says": f"a copy: created on this volume later than it was modified, and modified at {clock}, to the "
                            f"second, which its source gave"}
    return None


def _seconds_between(first: str | None, second: str | None) -> int | None:
    """Whole seconds from one EXIF time to another, on their clocks as written (their first 19 characters)."""
    try:
        a, b = (datetime.strptime(t[:19], "%Y-%m-%dT%H:%M:%S") for t in (first, second))
    except (TypeError, ValueError):
        return None
    return int((b - a).total_seconds())


class _Window(io.RawIOBase):
    """The first `limit` bytes of a file object: reads past it return nothing."""

    def __init__(self, fh, limit: int):
        self.fh, self.limit, self.pos = fh, limit, 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def seek(self, offset, whence=0):
        self.pos = seeking.position(self.pos, self.limit, offset, whence)
        return self.pos

    def tell(self):
        return self.pos

    def read(self, size=-1):
        if size is None or size < 0:
            size = self.limit - self.pos
        size = min(size, self.limit - self.pos)
        if size <= 0:
            return b""
        self.fh.seek(self.pos)
        data = self.fh.read(size)
        self.pos += len(data)
        return data

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)


class _Buffered(io.BufferedReader):
    """A buffered _Window whose reads ask for no more than the window holds. BufferedReader.read(n) allocates n bytes
    before it reads, and ExifRead asks for a tag's count: a crafted count of 4 GiB made 4.1 GB (committed in full on
    Windows, where the suite measured it)."""

    def read(self, size=-1):
        if size is not None and size >= 0:
            size = min(size, max(0, self.raw.limit - self.tell()))
        return super().read(size)


def _text(tag) -> str | None:
    if tag is None:
        return None
    value = tag.values
    if isinstance(value, bytes):
        value = ansi.text(value)            # no UTF-8, as exifread found: a program on this system wrote it, if none of a camera
    if not isinstance(value, str):
        return None
    value = value.split("\0", 1)[0].strip()
    return value[:MAX_EXIF_TEXT] or None


def _number(value) -> float | None:
    """A rational or integer as a float; None for a zero denominator."""
    try:
        if hasattr(value, "denominator") and value.denominator == 0:
            return None
        return float(value)
    except (TypeError, ValueError, ZeroDivisionError, OverflowError):
        return None


def _first(tag) -> int | None:
    if tag is None or not isinstance(tag.values, list) or not tag.values:
        return None
    value = tag.values[0]
    return value if isinstance(value, int) else None


def _time(raw: str | None, offset: str | None, subsec: str | None, name: str, notes: list) -> str | None:
    if raw is None:
        return None
    if raw.strip(" :0") == "":
        notes.append(f"{name} is blank or zero (not set)")
        return None
    found = _DATE_TIME.match(raw)
    if not found:
        notes.append(f"{name} {raw!r} is not an EXIF date and time; not given")
        return None
    year, month, day, hour, minute, second = found.groups()
    if year == "0000" or not ("01" <= month <= "12" and "01" <= day <= "31" and hour <= "23" and minute <= "59"
                              and second <= "60"):
        notes.append(f"{name} {raw!r} is not a valid date and time; not given")
        return None
    shown = f"{year}-{month}-{day}T{hour}:{minute}:{second}"
    if subsec and subsec.strip().isdigit():
        shown += "." + subsec.strip()
    if offset is not None:
        if _OFFSET.match(offset) and offset[1:3] <= "23" and offset[4:] <= "59":
            shown += offset
        else:
            notes.append(f"{name}'s offset {offset!r} is not ±HH:MM; the time is shown as the writer's local clock")
    return shown


def _dms(tag, ref: str | None) -> str | None:
    """A GPS latitude or longitude as stored, beside its decimal form (the cdexp MCP server's round 31): degrees,
    minutes and seconds with the reference, then the three rationals themselves (an edit can show in them)."""
    if tag is None:
        return None
    values = tag.values if isinstance(tag.values, list) else []
    if len(values) != 3:
        return None

    def rational(v):
        num, den = getattr(v, "numerator", None), getattr(v, "denominator", None)
        return f"{num}/{den}" if num is not None and den is not None else str(v)
    parts = [_number(v) for v in values]
    shown = (f"{parts[0]:g}° {parts[1]:g}' {parts[2]:g}\"" if all(p is not None for p in parts) else "?") + \
        (f" {ref}" if ref else "")
    return f"{shown} ({' '.join(rational(v) for v in values)})"[:200]


def _degrees(tag, ref: str | None, name: str, limit: int, positive: str, negative: str, notes: list):
    if tag is None:
        return None
    values = tag.values if isinstance(tag.values, list) else []
    parts = [_number(v) for v in values[:3]]
    if len(parts) != 3 or any(p is None for p in parts):
        notes.append(f"GPS {name} is not three rationals with nonzero denominators; not given")
        return None
    degrees = parts[0] + parts[1] / 60 + parts[2] / 3600
    if ref == negative:
        degrees = -degrees
    elif ref != positive:
        notes.append(f"GPS {name} has no {positive}/{negative} reference ({ref!r}): its sign is unknown")
    if not -limit <= degrees <= limit:
        notes.append(f"GPS {name} {degrees:.6f} is outside ±{limit}; not given")
        return None
    return round(degrees, 7)


def _gps(tags: dict, photo: Photo) -> None:
    notes = photo.notes
    photo.latitude = _degrees(tags.get("GPS GPSLatitude"), _text(tags.get("GPS GPSLatitudeRef")), "latitude", 90,
                              "N", "S", notes)
    photo.longitude = _degrees(tags.get("GPS GPSLongitude"), _text(tags.get("GPS GPSLongitudeRef")), "longitude",
                               180, "E", "W", notes)
    if (photo.latitude is None) != (photo.longitude is None):
        notes.append("only one of GPS latitude and longitude is readable: no position given")
        photo.latitude = photo.longitude = None
    photo.latitude_dms = _dms(tags.get("GPS GPSLatitude"), _text(tags.get("GPS GPSLatitudeRef")))
    photo.longitude_dms = _dms(tags.get("GPS GPSLongitude"), _text(tags.get("GPS GPSLongitudeRef")))
    if photo.latitude == 0 and photo.longitude == 0:
        notes.append("GPS position 0, 0: a receiver without a fix often writes it")
    altitude = tags.get("GPS GPSAltitude")
    if altitude is not None and isinstance(altitude.values, list) and altitude.values:
        metres = _number(altitude.values[0])
        reference = tags.get("GPS GPSAltitudeRef")
        below = reference is not None and (_first(reference) == 1 or reference.values in (b"\x01", "\x01"))
        photo.altitude = None if metres is None else round(-metres if below else metres, 3)
        if photo.altitude is not None and photo.latitude is None:
            # kept as the file has it, and said: with no position, an altitude (most often 0) is what a camera
            # writes when it has no fix, not a measurement (the MCP server's round r1205: "altitude: 0 for photos
            # with no GPS, which looks like a real value")
            notes.append(f"GPS altitude {photo.altitude:g} m with no position (no latitude and longitude): likely "
                         f"not a measurement; cameras write the GPS tags without a fix")
    photo.map_datum = _text(tags.get("GPS GPSMapDatum"))
    date = _text(tags.get("GPS GPSDate"))
    stamp = tags.get("GPS GPSTimeStamp")
    clock = None
    if stamp is not None and isinstance(stamp.values, list) and len(stamp.values) == 3:
        hms = [_number(v) for v in stamp.values]
        if all(v is not None for v in hms) and 0 <= hms[0] < 24 and 0 <= hms[1] < 60 and 0 <= hms[2] < 61:
            # rounded to milliseconds as a whole, then split: 59.9999 gave 59 and ".000" (from "1.000"), a second
            # early (the engineering review's D-442). Kept within its minute (59.999, or 60.999 for a leap second):
            # carrying into the minute could change the hour and the date
            millis = min(round(hms[2] * 1000), 60_999 if hms[2] >= 60 else 59_999)
            whole, part = divmod(millis, 1000)
            fraction = f".{part:03}" if hms[2] != int(hms[2]) else ""
            clock = f"{int(hms[0]):02}:{int(hms[1]):02}:{whole:02}{fraction}"
        else:
            notes.append("GPS time stamp is not a valid time of day; not given")
    found = _DATE.match(date) if date else None
    if date and not found:
        notes.append(f"GPS date {date!r} is not YYYY:MM:DD; not given")
    if found and clock:
        photo.gps_time = f"{found[1]}-{found[2]}-{found[3]}T{clock}Z"
    elif clock:
        photo.gps_time = f"{clock}Z"
        notes.append("GPS time has no GPS date: the time of day only (UTC)")
    elif found:
        photo.gps_time = f"{found[1]}-{found[2]}-{found[3]}"
        notes.append("GPS date has no GPS time stamp")


def read(fh, size: int | None = None) -> Photo:
    """The EXIF of an image file object. Never raises: what cannot be read is in `notes`."""
    import exifread

    photo = Photo()
    limit = MAX_EXIF_READ if size is None else min(size, MAX_EXIF_READ)
    window = f" in its first {MAX_EXIF_READ} bytes (the rest is not read)" if size and size > MAX_EXIF_READ else ""
    warnings = _WARNINGS.local.notes = []
    try:
        fh.seek(0)
        head = fh.read(6)
        tags = exifread.process_file(_Buffered(_Window(fh, limit), 65536), details=False,
                                     extract_thumbnail=False)
    except Exception as exc:   # ExifRead on a damaged file: struct, index, value, recursion, memory errors ...
        photo.notes.append(f"EXIF not read{window}: {type(exc).__name__}: {str(exc)[:200]}")
        return photo
    finally:
        _WARNINGS.local.notes = None
        photo.notes.extend(w for w in warnings if "not recognized" not in w and "No EXIF" not in w)
    if not tags:
        photo.notes.append(f"no EXIF found{window}")
        return photo
    photo.exif = True
    if head[:4] == b"\xff\xd8\xff\xe1" and len(head) == 6 and size is not None and \
            4 + int.from_bytes(head[4:6], "big") > size:
        photo.notes.append("the JPEG's EXIF segment runs past the end of the file (truncated): values may be cut "
                           "short or missing")
    try:
        _fill(tags, photo)
    except Exception as exc:   # a tag of an unexpected type
        photo.notes.append(f"EXIF partly read: {type(exc).__name__}: {str(exc)[:200]}")
    return photo


def _fill(tags: dict, photo: Photo) -> None:
    notes = photo.notes
    photo.make, photo.model, photo.software = (_text(tags.get(k)) for k in ("Image Make", "Image Model",
                                                                             "Image Software"))
    for attr, raw, offset, subsec, name in (
            ("datetime_original", "EXIF DateTimeOriginal", "EXIF OffsetTimeOriginal", "EXIF SubSecTimeOriginal",
             "DateTimeOriginal"),
            ("datetime_digitized", "EXIF DateTimeDigitized", "EXIF OffsetTimeDigitized", "EXIF SubSecTimeDigitized",
             "DateTimeDigitized"),
            ("datetime", "Image DateTime", "EXIF OffsetTime", "EXIF SubSecTime", "DateTime")):
        setattr(photo, attr, _time(_text(tags.get(raw)), _text(tags.get(offset)), _text(tags.get(subsec)), name,
                                   notes))
    if any(key.startswith("GPS ") for key in tags):
        _gps(tags, photo)
    orientation = tags.get("Image Orientation")
    if orientation is not None and _first(orientation) is not None:
        photo.orientation = f"{_first(orientation)} ({orientation.printable})" if 1 <= _first(orientation) <= 8 \
            else str(_first(orientation))
    photo.width = _first(tags.get("EXIF ExifImageWidth")) or _first(tags.get("Image ImageWidth"))
    photo.height = _first(tags.get("EXIF ExifImageLength")) or _first(tags.get("Image ImageLength"))
    local = photo.local_times
    if local:
        notes.append(f"{', '.join(local)}: the writer's local clock (the camera's, or the software that saved it), "
                     f"no offset recorded (not UTC)")


def is_image_name(name: str) -> bool:
    return "." in name and name.rsplit(".", 1)[1].lower() in IMAGE_EXTENSIONS
