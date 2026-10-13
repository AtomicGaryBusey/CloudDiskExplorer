"""Raw CD images: BIN/CUE (CDRWIN), MDF/MDS (Alcohol 120%), and any image of raw 2352-byte sectors.

A CD sector is 2352 bytes: a 12-byte sync pattern (00 FF x10 00), a 4-byte header (address and mode),
then mode 1: 2048 bytes of data and error correction; mode 2 (XA): an 8-byte subheader, then form 1:
2048 bytes of data, form 2: 2324. Some images add 96 bytes of subchannel data per sector (2448), or 16
(2368). The ISO 9660 or UDF file system inside sees only the 2048 data bytes of each sector, so this
module presents those as a plain stream ("cooked" sectors), which optical.py and udf.py then read.

A single data track needs no descriptor: the layout is recognized from the sync patterns. For
multi-track discs, the CUE sheet or MDS descriptor says where the data track starts: open
"optical:DATA+DESCRIPTOR[#TRACK]" (each a saved name, URL or path). The MDS layout follows the format
notes in CDEmu's libmirage (GPL-2.0, consulted as documentation); no code was taken from it.

Not yet: a data track in a second session (CD-Extra), whose file system addresses count from the start
of the disc, and audio-only discs (nothing to browse).
"""

from __future__ import annotations

import io
import re
import struct
from dataclasses import dataclass
from pathlib import Path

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


def detect(fh, offset: int = 0) -> Track | None:
    """A raw data track starting at `offset`, recognized from its sync patterns, or None."""
    for size in SIZES:
        fh.seek(offset)
        head = fh.read(size * 3)
        if len(head) < size * 3 or any(head[i * size:i * size + 12] != SYNC for i in range(3)):
            continue
        mode = head[15]
        if mode == 1:
            data_offset = 16
        elif mode == 2:
            if head[16 + 2] & 0x20:  # submode form 2 on the first sector: not a form 1 data track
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
        self.pos = offset if whence == io.SEEK_SET else self.pos + offset if whence == io.SEEK_CUR else self.size + offset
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


def parse_cue(text: str) -> list[tuple[str, list[Track]]]:
    """FILE groups of tracks, with each track's byte offset inside its file (index 1)."""
    files: list[tuple[str, list]] = []
    current = None
    for line in text.splitlines():
        words = line.strip()
        if not words:
            continue
        upper = words.upper()
        if upper.startswith("FILE "):
            m = re.match(r'FILE\s+"([^"]*)"|FILE\s+(\S+)', words, re.IGNORECASE)
            files.append(((m[1] if m[1] is not None else m[2]) if m else "", []))
        elif upper.startswith("TRACK ") and files:
            parts = words.split()
            kind = parts[2].upper() if len(parts) > 2 else "AUDIO"
            size, mode, data_offset = _CUE_SIZES.get(kind, (2352, kind.lower(), 16))
            current = {"number": int(parts[1]), "mode": mode, "size": size, "data_offset": data_offset, "index": {}}
            files[-1][1].append(current)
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
            result.append(Track(t["number"], t["mode"], start, t["size"], None, t["data_offset"], offset_bytes))
        for i, track in enumerate(result[:-1]):  # a track ends where the next one's region (pregap) begins
            nxt = result[i + 1]
            track.sectors = max(0, (nxt.begin - track.offset) // track.sector_size)
        out.append((name, result))
    return out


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
            tracks.append(Track(point, kind, start_offset, size, sectors, data_offset))
    return tracks


# -- optical:DATA+DESCRIPTOR sources ----------------------------------------------------------------

class CookedDisk(CookedStream):
    """A data track as a disk: what open_any returns for "optical:" sources."""

    def __init__(self, disk, track: Track, cache_root=None, key: str = ""):
        super().__init__(disk, track)
        self.disk = disk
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

    def prefetch_ranges(self, ranges, progress=None) -> int:
        raw = [r for offset, length in ranges for r in self.raw_ranges(offset, length)]
        return self.disk.prefetch_ranges(raw, progress) if hasattr(self.disk, "prefetch_ranges") else 0

    def close(self):
        try:
            self.disk.close()
        finally:
            super().close()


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
        else:
            groups = parse_cue(raw.decode("utf-8", "replace"))
            base = Path(data_source.split("?")[0]).name.lower()
            match = [t for name, ts in groups if Path(name).name.lower() == base for t in ts]
            tracks = match or (groups[0][1] if len(groups) == 1 else [])
            if not tracks:
                raise RawCdError(f"the CUE sheet has no FILE entry for {Path(data_source.split('?')[0]).name}")
    else:
        found = detect(disk)
        if found is None:
            disk.close()
            raise RawCdError("no raw CD sectors found at the start of the file; give its CUE or MDS too")
        tracks = [found]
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
