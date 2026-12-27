"""Raw CD images: BIN/CUE (CDRWIN), MDF/MDS (Alcohol 120%), NRG (Nero), IMG/CCD (CloneCD), and any image of
raw 2352-byte sectors.

A CD sector is 2352 bytes: a 12-byte sync pattern (00 FF x10 00), a 4-byte header (address and mode),
then mode 1: 2048 bytes of data and error correction; mode 2 (XA): an 8-byte subheader, then form 1:
2048 bytes of data, form 2: 2324. Some images add 96 bytes of subchannel data per sector (2448), or 16
(2368). The ISO 9660 or UDF file system inside sees only the 2048 data bytes of each sector, so this
module presents those as a plain stream ("cooked" sectors), which optical.py and udf.py then read.

A single data track needs no descriptor: the layout is recognized from the sync patterns. For
multi-track discs, the CUE sheet, MDS or CCD descriptor says where the data track starts: open
"optical:DATA+DESCRIPTOR[#TRACK]" (each a saved name, URL or path). An NRG carries its descriptor at its
end, so it opens on its own. The MDS and NRG layouts follow the format notes in CDEmu's libmirage
(GPL-2.0, consulted as documentation); no code was taken from it.

A data track in a later session (CD-Extra, Dreamcast) holds a file system whose sector addresses count from the start of
the disc: such a track is presented as the whole disc's address space (SessionView), so the ISO 9660 reader finds its
descriptors and every directory and file where the addresses say. Its sector on the disc comes from the MDS, the CCD, an
NRG's cue points, or a cue sheet's REM SESSION lines (parse_cue).
"""

from __future__ import annotations

import io
import re
import struct
from dataclasses import dataclass
from pathlib import Path

from . import seeking

SYNC = b"\x00" + b"\xff" * 10 + b"\x00"
DATA = 2048
SIZES = (2352, 2448, 2368)


class RawCdError(Exception):
    pass


@dataclass
class Track:
    number: int
    mode: str                 # "mode1", "mode2", "audio", ...
    offset: int               # byte offset of the track's first (index 1) sector in the data file
    sector_size: int          # bytes per sector in the file (2048, 2352, 2448, ...)
    sectors: int | None       # length in sectors, when known
    data_offset: int = 16     # where the 2048 data bytes start inside a raw sector
    begin: int | None = None  # byte offset where the track's region starts (its pregap, index 0)
    lba: int = 0              # absolute sector address of the track's index 1 on the disc
    session: int = 1


def detect(fh, offset: int = 0) -> Track | None:
    """A raw data track starting at `offset`, recognized from the sync patterns of its first three sectors, or None. Where
    those are damaged (a disc is scratched there first, and a file system does not use them), from sectors 16 to 18: those
    of its first volume descriptors."""
    for first, size in ((first, size) for first in (0, 16) for size in SIZES):
        fh.seek(offset + first * size)
        head = fh.read(size * 3)
        if len(head) < size * 3 or any(head[i * size:i * size + 12] != SYNC for i in range(3)):
            continue
        mode = head[15]
        if mode == 1:
            data_offset = 16
        elif mode == 2:
            if head[16 + 2] & 0x20:  # submode form 2 on the first of them: not a form 1 data track
                return None
            data_offset = 24
        else:
            return None
        fh.seek(0, io.SEEK_END)
        sectors = (fh.tell() - offset) // size
        return Track(1, f"mode{mode}", offset, size, sectors, data_offset)
    return None


class CookedStream(io.RawIOBase):
    """The 2048 data bytes of each raw sector of one track, as one stream."""

    def __init__(self, fh, track: Track):
        self.fh, self.track, self.pos = fh, track, 0
        if track.sectors is None:
            fh.seek(0, io.SEEK_END)
            track.sectors = (fh.tell() - track.offset) // track.sector_size
        self.size = track.sectors * DATA

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.size, offset, whence)
        return self.pos

    def raw_ranges(self, offset: int, length: int):
        """(file offset, length) of the raw sectors holding cooked bytes [offset, offset+length)."""
        t = self.track
        first, last = offset // DATA, (offset + max(length, 1) - 1) // DATA
        return [(t.offset + first * t.sector_size, (last - first + 1) * t.sector_size)]

    def readinto(self, buffer):
        t = self.track
        want = min(len(buffer), max(0, self.size - self.pos))
        if want <= 0:
            return 0
        first = self.pos // DATA
        last = (self.pos + want - 1) // DATA
        if t.sector_size == DATA:
            self.fh.seek(t.offset + self.pos)
            data = self.fh.read(want)
        else:
            self.fh.seek(t.offset + first * t.sector_size)
            raw = self.fh.read((last - first + 1) * t.sector_size)
            data = b"".join(raw[i * t.sector_size + t.data_offset:i * t.sector_size + t.data_offset + DATA]
                            for i in range(len(raw) // t.sector_size))
            skip = self.pos - first * DATA
            data = data[skip:skip + want]
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)


# -- descriptors ------------------------------------------------------------------------------------

_CUE_SIZES = {"MODE1/2048": (2048, "mode1", 0), "MODE1/2352": (2352, "mode1", 16), "MODE2/2336": (2336, "mode2", 8),
              "MODE2/2352": (2352, "mode2", 24), "AUDIO": (2352, "audio", 0), "CDG": (2448, "audio", 0),
              "MODE2/2048": (2048, "mode2", 0), "MODE2/2324": (2324, "mode2", 0), "CDI/2352": (2352, "mode2", 24)}


def _msf(text: str) -> int:
    m, s, f = (int(x) for x in text.split(":"))
    return (m * 60 + s) * 75 + f


# Between sessions, not stored in a cue sheet's files: the lead-out of the session before (6,750 sectors after the
# first, 2,250 after later ones) and the next lead-in (4,500).
_SESSION_GAP = {2: 6750 + 4500}
_LATER_SESSION_GAP = 2250 + 4500


def parse_cue(text: str, sizes=None) -> list[tuple[str, list[Track]]]:
    """FILE groups of tracks, with each track's byte offset inside its file (index 1).

    Several sessions ("REM SESSION n", as redump's dumps of CD-Extra discs have, a FILE per track) also give each
    track its sector on the disc (lba), which a file system in a later session counts from. That needs the size
    of each FILE before: `sizes(name)` returns it in bytes. A session's first track starts after the gap between
    sessions; without an INDEX 00 or PREGAP its 150-sector pregap is not in the file (as libmirage reads it). A
    FILE holding tracks of two sessions is refused: where the gap falls in it is not said."""
    files: list[tuple[str, list]] = []
    current = None
    session = 1
    for line in text.splitlines():
        words = line.strip()
        if not words:
            continue
        upper = words.upper()
        m = re.match(r"REM\s+SESSION\s+(\d+)$", upper)
        if m:
            session = int(m[1])
        elif upper.startswith("FILE "):
            m = re.match(r'FILE\s+"([^"]*)"|FILE\s+(\S+)', words, re.IGNORECASE)
            files.append(((m[1] if m[1] is not None else m[2]) if m else "", []))
        elif upper.startswith("TRACK ") and files:
            parts = words.split()
            kind = parts[2].upper() if len(parts) > 2 else "AUDIO"
            size, mode, data_offset = _CUE_SIZES.get(kind, (2352, kind.lower(), 16))
            current = {"number": int(parts[1]), "mode": mode, "size": size, "data_offset": data_offset, "index": {},
                       "session": session, "pregap": None}
            files[-1][1].append(current)
        elif upper.startswith("PREGAP ") and current is not None:
            current["pregap"] = _msf(words.split()[1])
        elif upper.startswith("INDEX ") and current is not None:
            parts = words.split()
            current["index"][int(parts[1])] = _msf(parts[2])
    out = []
    for name, tracks in files:
        offset_bytes, prev_frame, prev_size = 0, 0, None
        result = []
        for t in tracks:
            begin = t["index"].get(0, t["index"].get(1, prev_frame))
            if prev_size is not None:
                offset_bytes += (begin - prev_frame) * prev_size
            else:
                offset_bytes = begin * t["size"]
            start = offset_bytes + (t["index"].get(1, begin) - begin) * t["size"]
            prev_frame, prev_size = begin, t["size"]
            result.append(Track(t["number"], t["mode"], start, t["size"], None, t["data_offset"], offset_bytes,
                                session=t["session"]))
        for i, track in enumerate(result[:-1]):  # a track ends where the next one's region (pregap) begins
            nxt = result[i + 1]
            track.sectors = max(0, (nxt.begin - track.offset) // track.sector_size)
        out.append((name, result))
    if any(t["session"] > 1 for _, tracks in files for t in tracks):
        _place_sessions(files, out, sizes)
    return out


def _place_sessions(files, out, sizes) -> None:
    """Each track's sector on the disc, for a cue sheet with sessions: FILEs follow one another on the disc, and a
    new session begins after the gap between sessions."""
    if sizes is None:
        raise RawCdError("a cue sheet with several sessions needs the sizes of its files")
    file_start = session_end = None
    session = 0
    for (name, raw), (_, tracks) in zip(files, out):
        if not tracks:
            continue
        if len({t["session"] for t in raw}) > 1:
            raise RawCdError(f"the cue sheet's FILE {name} holds tracks of two sessions: where the gap between them "
                             "falls in it is not said (a FILE per session or per track is read)")
        first, number = raw[0], raw[0]["session"]
        index1 = first["index"].get(1, first["index"].get(0, 0))
        if session_end is None:            # the disc's first track: its index 1 is sector 0
            file_start = -index1
        elif number != session:
            if number != session + 1:
                raise RawCdError(f"the cue sheet's sessions go from {session} to {number}")
            region = session_end + _SESSION_GAP.get(number, _LATER_SESSION_GAP)
            if 0 in first["index"]:
                file_start = region - first["index"][0]
            else:
                file_start = region + (first["pregap"] if first["pregap"] is not None else 150) - index1
        else:
            file_start = session_end
        session = number
        size = sizes(name)
        if size is None:
            raise RawCdError(f"the size of the cue sheet's FILE {name} is not known")
        last = tracks[-1]
        last_frame = raw[-1]["index"].get(0, raw[-1]["index"].get(1, 0))
        for t, track in zip(raw, tracks):
            track.lba = file_start + t["index"].get(1, t["index"].get(0, 0))
        session_end = file_start + last_frame + max(0, size - last.begin) // last.sector_size


_MDS_MODES = {0: "mode2", 1: "audio", 2: "mode1", 3: "mode2", 4: "mode2form1", 5: "mode2form2", 7: "mode2"}


def parse_mds(data: bytes) -> list[Track]:
    """Tracks of an Alcohol 120% MDS descriptor (layout per libmirage's image-mds notes)."""
    if data[:16] != b"MEDIA DESCRIPTOR":
        raise RawCdError("not an MDS file")
    sessions, = struct.unpack_from("<H", data, 0x14)
    session_offset, = struct.unpack_from("<I", data, 0x50)
    tracks = []
    for s in range(sessions):
        base = session_offset + 24 * s
        _start, _end, _number, blocks, _leadin, _first, _last, _x, blocks_offset = struct.unpack_from(
            "<iiHBBHHII", data, base)
        for b in range(blocks):
            pos = blocks_offset + 80 * b
            mode, subchannel, _adrctl, _tno, point = struct.unpack_from("<BBBBB", data, pos)
            if not 0 < point < 99:
                continue  # lead-in entries (A0, A1, A2)
            extra, size = struct.unpack_from("<IH", data, pos + 12)
            start_sector, start_offset, _files, _footer = struct.unpack_from("<IQII", data, pos + 36)
            low = mode & 0x0F
            kind = _MDS_MODES.get(low if low < 8 else low - 8, "unknown")
            sectors = struct.unpack_from("<I", data, extra + 4)[0] if extra else None
            data_offset = 0 if size in (2048, 2048 + 96) else (24 if kind.startswith("mode2") else 16)
            tracks.append(Track(point, kind, start_offset, size, sectors, data_offset, None, start_sector))
    return tracks


# Nero: mode code -> (mode, bytes of sector data per sector, offset of the 2048 data bytes)
_NRG_MODES = {0x00: ("mode1", 2048, 0), 0x02: ("mode2form1", 2048, 0), 0x03: ("mode2form2", 2336, 8),
              0x05: ("mode1", 2352, 16), 0x06: ("mode2", 2352, 24), 0x07: ("audio", 2352, 0),
              0x0F: ("mode1", 2448, 16), 0x10: ("audio", 2448, 0), 0x11: ("mode2", 2448, 24)}


CDI_VERSIONS = {0x80000004: "2", 0x80000005: "3", 0x80000006: "3.5"}


def cdi_version(fh) -> str | None:
    """A DiscJuggler CDI image's version, from the trailer it ends with (the version, then where its session
    descriptors start); None if it is not one. CDI is not read (limit cdi-not-read): its raw sectors could pass for a
    BIN file's first track, so it is refused by name instead."""
    fh.seek(0, io.SEEK_END)
    size = fh.tell()
    if size < 8:
        return None
    fh.seek(size - 8)
    version, offset = struct.unpack("<II", fh.read(8))
    if version not in CDI_VERSIONS or not 0 < offset < size:
        return None
    return CDI_VERSIONS[version]


def nrg_tracks(fh) -> list[Track] | None:
    """The tracks of a Nero image, from the chunk list its footer points to; None if it is not one."""
    fh.seek(0, io.SEEK_END)
    size = fh.tell()
    if size < 12:
        return None
    fh.seek(size - 12)
    tail = fh.read(12)
    if tail[:4] == b"NER5":
        start, end, wide = struct.unpack(">Q", tail[4:])[0], size - 12, True
    elif tail[4:8] == b"NERO":
        start, end, wide = struct.unpack(">I", tail[8:])[0], size - 8, False
    else:
        return None
    if not 0 <= start < end or end - start > 16 << 20:
        raise RawCdError("broken NRG chunk list offset")
    fh.seek(start)
    data = fh.read(end - start)
    tracks, pos = [], 0
    index1: dict[int, int] = {}   # track number -> its index 1's sector on the disc, from CUEX (LBA) or CUES (MSF)
    while pos + 8 <= len(data):
        ident, length = data[pos:pos + 4], struct.unpack_from(">I", data, pos + 4)[0]
        body = data[pos + 8:pos + 8 + length]
        if ident in (b"DAOX", b"DAOI"):
            step = 42 if ident == b"DAOX" else 30
            for k in range((len(body) - 22) // step):
                block = body[22 + k * step:22 + (k + 1) * step]
                size_, mode_code = struct.unpack_from(">HB", block, 12)
                if ident == b"DAOX":
                    _pregap, first, last = struct.unpack_from(">QQQ", block, 18)
                else:
                    _pregap, first, last = struct.unpack_from(">III", block, 18)
                mode, sector_size, data_offset = _NRG_MODES.get(mode_code, ("unknown", size_ or 2352, 16))
                sector_size = size_ or sector_size
                tracks.append(Track(len(tracks) + 1, mode, first, sector_size,
                                    (last - first) // sector_size if sector_size else None, data_offset))
        elif ident in (b"ETN2", b"ETNF"):
            step = 32 if ident == b"ETN2" else 20
            for k in range(len(body) // step):
                block = body[k * step:(k + 1) * step]
                if ident == b"ETN2":
                    offset, length_, mode_code = struct.unpack_from(">QQ", block)[0], struct.unpack_from(">Q", block, 8)[0], block[19]
                else:
                    offset, length_, mode_code = struct.unpack_from(">I", block)[0], struct.unpack_from(">I", block, 4)[0], block[11]
                mode, sector_size, data_offset = _NRG_MODES.get(mode_code, ("unknown", 2352, 16))
                tracks.append(Track(len(tracks) + 1, mode, offset, sector_size, length_ // sector_size, data_offset))
        elif ident in (b"CUEX", b"CUES"):
            for k in range(len(body) // 8):
                cue = body[8 * k:8 * k + 8]
                track_bcd, index_bcd = cue[1], cue[2]
                number = (track_bcd >> 4) * 10 + (track_bcd & 0xF)
                if index_bcd != 1 or not 0 < number < 100:
                    continue
                if ident == b"CUEX":
                    sector, = struct.unpack_from(">i", cue, 4)
                else:
                    sector = (cue[5] * 60 + cue[6]) * 75 + cue[7] - 150
                index1.setdefault(number, sector)
        elif ident == b"END!":
            break
        pos += 8 + length
    for track in tracks:
        track.lba = max(0, index1.get(track.number, 0))
    return tracks or None


def parse_ccd(text: str) -> list[Track]:
    """CloneCD: [Entry N] TOC entries (Point = track number, A0/A2 = session start and lead-out; PLBA = start
    sector on the disc) and [TRACK N] (MODE, INDEX 0/1 relative to the session). The .img holds the tracks'
    raw 2352-byte sectors one after another, without the gaps between sessions, so a track's offset is the
    sum of the lengths before it (the layout CDEmu's libmirage uses)."""
    sections: dict[str, dict] = {}
    current = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            current = sections.setdefault(line[1:-1].strip().upper(), {})
        elif "=" in line and current is not None:
            key, _, value = line.partition("=")
            current[key.strip().upper()] = value.strip()
    entries = []
    for name, fields in sections.items():
        if name.startswith("ENTRY") and "POINT" in fields:
            point = int(fields["POINT"], 0)
            if 0 < point < 100 or point == 0xA2:
                entries.append((int(fields.get("SESSION", "1"), 0), 1000 if point == 0xA2 else point,
                                int(fields.get("PLBA", "0"), 0), int(fields.get("CONTROL", "0"), 0)))
    entries.sort()

    def pregap(point: int, first_in_session: bool) -> int:
        fields = sections.get(f"TRACK {point}", {})
        index0 = int(fields.get("INDEX 0", "0") or 0)
        index1 = int(fields.get("INDEX 1", "0") or 0)
        return index1 - index0 if (first_in_session and index1) or (index0 and index1) else 0

    tracks, running = [], 0
    for i, (session, point, plba, control) in enumerate(entries):
        if point == 1000:
            continue
        first = i == 0 or entries[i - 1][0] != session
        nxt = entries[i + 1] if i + 1 < len(entries) else None
        cur_pregap = pregap(point, first)
        next_pregap = pregap(nxt[1], False) if nxt is not None and nxt[1] != 1000 else 0
        length = (nxt[2] - next_pregap) - (plba - cur_pregap) if nxt is not None else None
        mode_field = sections.get(f"TRACK {point}", {}).get("MODE")
        mode = {"0": "audio", "1": "mode1", "2": "mode2"}.get(mode_field, "mode1" if control & 4 else "audio")
        tracks.append(Track(point, mode, (running + cur_pregap) * 2352, 2352,
                            None if length is None else length - cur_pregap, 24 if mode == "mode2" else 16,
                            running * 2352, plba))
        running += length or 0
    return tracks


class SessionView(io.RawIOBase):
    """A data track in a later session, as the whole disc's address space: sector s >= the track's start
    is the track's sector s - start; sectors 16-79 (the volume descriptor area, which on such a disc
    belongs to the first session) mirror the track's own 16-79, where its descriptors are; others are zeros."""

    def __init__(self, cooked: "CookedStream", start: int):
        self.cooked, self.start, self.pos = cooked, start, 0
        self.size = (start * DATA) + cooked.size

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.size, offset, whence)
        return self.pos

    def readinto(self, buffer):
        want = min(len(buffer), max(0, self.size - self.pos))
        done = 0
        while done < want:
            position = self.pos + done
            sector, inside = divmod(position, DATA)
            n = min(want - done, DATA - inside)
            if sector >= self.start:
                source = (sector - self.start) * DATA + inside
            elif 16 <= sector < 80:
                source = sector * DATA + inside
            else:
                buffer[done:done + n] = bytes(n)
                done += n
                continue
            self.cooked.seek(source)
            chunk = self.cooked.read(n)
            buffer[done:done + len(chunk)] = chunk
            done += len(chunk)
            if len(chunk) < n:
                break
        self.pos += done
        return done


# -- optical:DATA+DESCRIPTOR sources ----------------------------------------------------------------

class CookedDisk(io.RawIOBase):
    """A data track as a disk: what open_any returns for "optical:" sources. A track in a later session is
    presented as the whole disc's address space (SessionView), so its absolute addresses resolve."""

    def __init__(self, disk, track: Track, cache_root=None, key: str = ""):
        self.disk, self.track = disk, track
        self.cooked = CookedStream(disk, track)
        self.view = SessionView(self.cooked, track.lba) if track.lba > 0 else self.cooked
        self.size = self.view.size
        self.allocated = None
        self.cache_path = None
        if getattr(disk, "cache_path", None) is not None:
            self.cache_path = Path(disk.cache_path) / f"track-{track.number}-{track.offset}"
        elif cache_root is not None:  # a local data file: a folder of its own, for the index
            import hashlib

            digest = hashlib.sha256(f"{key}|{track.number}|{track.offset}|{track.sector_size}".encode()).hexdigest()
            self.cache_path = Path(cache_root) / f"optical-{digest[:24]}"
        if self.cache_path is not None:
            self.cache_path.mkdir(parents=True, exist_ok=True)

    @property
    def stats(self):
        return self.disk.stats

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.view.tell()

    def seek(self, offset, whence=io.SEEK_SET):
        return self.view.seek(offset, whence)

    def readinto(self, buffer):
        return self.view.readinto(buffer)

    def prefetch_ranges(self, ranges, progress=None) -> int:
        start = self.track.lba * DATA if self.view is not self.cooked else 0
        raw = [r for offset, length in ranges if offset >= start
               for r in self.cooked.raw_ranges(offset - start, length)]
        return self.disk.prefetch_ranges(raw, progress) if raw and hasattr(self.disk, "prefetch_ranges") else 0

    def close(self):
        try:
            self.disk.close()
        finally:
            super().close()


def _sibling(source: str, name: str) -> str:
    """The file `name` (from a cue sheet) next to `source`: in the same folder, or at the same URL with the last
    path segment replaced (the query, such as a container SAS, kept)."""
    from urllib.parse import quote, urlsplit, urlunsplit

    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    if "://" in source:
        parts = urlsplit(source)
        path = parts.path.rsplit("/", 1)[0] + "/" + quote(name)
        return urlunsplit((parts.scheme, parts.netloc, path, parts.query, parts.fragment))
    return str(Path(source).parent / name)


def open_optical(spec: str, resolve, open_disk, cache_dir=None) -> CookedDisk:
    """Open "optical:DATA[+DESCRIPTOR][#TRACK]": the data file (BIN/MDF), its CUE or MDS, and which track
    (default: the first data track)."""
    body = spec[len("optical:"):]
    body, _, wanted = body.partition("#")
    names = [n for n in body.split("+") if n]
    if not names:
        raise RawCdError("no data file given")
    data_source = resolve(names[0])
    disk = open_disk(data_source, cache_dir=cache_dir)
    tracks: list[Track] = []
    if len(names) > 1:
        descriptor = open_disk(resolve(names[1]), cache_dir=cache_dir)
        try:
            descriptor.seek(0)
            raw = descriptor.read(min(descriptor.size, 4 << 20))
        finally:
            descriptor.close()
        if raw[:16] == b"MEDIA DESCRIPTOR":
            tracks = parse_mds(raw)
        elif b"[CloneCD]" in raw[:64] or b"[Disc]" in raw[:256]:
            tracks = parse_ccd(raw.decode("utf-8", "replace"))
        else:
            def size_of(name: str) -> int | None:
                sibling = _sibling(data_source, name)
                try:
                    other = open_disk(sibling, cache_dir=cache_dir)
                except Exception:
                    return None
                try:
                    return other.size
                finally:
                    other.close()

            groups = parse_cue(raw.decode("utf-8", "replace"), size_of)
            base = Path(data_source.split("?")[0]).name.lower()
            match = [t for name, ts in groups if Path(name).name.lower() == base for t in ts]
            tracks = match or (groups[0][1] if len(groups) == 1 else [])
            if not tracks:
                raise RawCdError(f"the CUE sheet has no FILE entry for {Path(data_source.split('?')[0]).name}")
    else:
        cdi = cdi_version(disk)
        if cdi is not None:
            disk.close()
            raise RawCdError(f"a DiscJuggler CDI image (version {cdi}): CDI images are not read")
        tracks = nrg_tracks(disk) or []
        found = None if tracks else detect(disk)
        if not tracks and found is None:
            disk.close()
            raise RawCdError("no raw CD sectors found at the start of the file; give its CUE, MDS or CCD too")
        tracks = tracks or [found]
    data_tracks = [t for t in tracks if t.mode != "audio"]
    if wanted:
        data_tracks = [t for t in tracks if str(t.number) == wanted]
    if not data_tracks:
        disk.close()
        raise RawCdError("no data track" + (f" {wanted}" if wanted else ""))
    track = data_tracks[0]
    if track.mode == "audio":
        disk.close()
        raise RawCdError(f"track {track.number} is an audio track: it holds no file system to browse")
    if track.sector_size not in (2048,) and track.data_offset == 16:
        found = detect(disk, track.offset)  # confirm mode 1 or 2 from the sector itself
        if found is not None:
            track.data_offset = found.data_offset
    key = data_source
    if Path(data_source).is_file():
        stat = Path(data_source).stat()
        key = f"{Path(data_source).resolve()}|{stat.st_size}|{stat.st_mtime_ns}|{names[1:]}"
    return CookedDisk(disk, track, cache_dir, key)
