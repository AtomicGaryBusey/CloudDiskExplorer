#!/usr/bin/env python3
"""Build raw CD test images (tests/test_rawcd.py) from an ISO image:

    python3 tests/fixtures/make-rawcd.py ISO OUTDIR [SESSION2_ISO START]

Writes, per ECMA-130 (sync, BCD address header, EDC, Reed-Solomon P and Q parity):
  single.bin/.cue   one MODE1/2352 track
  mixed.bin/.cue    MODE1/2352 data track 1, then an AUDIO track 2 with a 2-second pregap (one FILE)
  xa.bin/.cue       one MODE2/2352 track of form 1 sectors (CD-XA)
  sub.mdf/.mds      Alcohol 120% layout: MODE1 data with 96 bytes of subchannel per sector (2448), then
                    an audio track
  dvd.mdf/.mds      a DVD: cooked 2048-byte sectors
  raw.nrg           Nero v2 (NER5, DAOX): one raw MODE1/2352 track
  old.nrg           Nero v1 (NERO, DAOI): one 2048-byte MODE1 track
  clone.img/.ccd/.sub  CloneCD: raw data track 1, audio track 2, 96 bytes of subchannel per sector
  extra.img/.ccd/.sub, extra.mdf/.mds, extra.nrg, extra.cue + extra-1.bin, extra-2.bin  CD-Extra (with
                    SESSION2_ISO, mastered for sector START, e.g. by `xorriso -as mkisofs -C 0,START`): session 1
                    an audio track, session 2 the data track, whose addresses count from the start of the disc.
                    extra.cue is laid out as redump's dumps are: a FILE per track and REM SESSION lines; the gap
                    between the sessions and session 2's pregap are not in the files
The MDS layout follows the field notes in CDEmu's libmirage (image-mds.h). tests/rawcd-libmirage.py
reads every image back with libmirage as an independent check.
"""

import struct
import sys
from pathlib import Path

SYNC = b"\x00" + b"\xff" * 10 + b"\x00"

# -- EDC and ECC (ECMA-130 annex A and B) ---------------------------------------------------------
EDC = []
for i in range(256):
    e = i
    for _ in range(8):
        e = (e >> 1) ^ (0xD8018001 if e & 1 else 0)
    EDC.append(e)
ECC_F, ECC_B = [0] * 256, [0] * 256
for i in range(256):
    j = ((i << 1) ^ (0x11D if i & 0x80 else 0)) & 0xFF
    ECC_F[i] = j
    ECC_B[i ^ j] = i


def edc(data: bytes) -> int:
    e = 0
    for b in data:
        e = (e >> 8) ^ EDC[(e ^ b) & 0xFF]
    return e


def ecc_block(src: bytearray, major_count, minor_count, major_mult, minor_inc, out: bytearray, out_at: int):
    size = major_count * minor_count
    for major in range(major_count):
        index = (major >> 1) * major_mult + (major & 1)
        a = b = 0
        for _ in range(minor_count):
            t = src[index]
            index += minor_inc
            if index >= size:
                index -= size
            a ^= t
            b ^= t
            a = ECC_F[a]
        a = ECC_B[ECC_F[a] ^ b]
        out[out_at + major] = a
        out[out_at + major + major_count] = a ^ b


def ecc(sector: bytearray) -> None:
    """P then Q parity over bytes 12..2075 (header, data, EDC, zeros, then P)."""
    region = sector[12:]
    p = bytearray(172)
    ecc_block(region[:2064 + 0], 86, 24, 2, 86, p, 0)
    sector[2076:2076 + 172] = p
    region = sector[12:2076 + 172]
    q = bytearray(104)
    ecc_block(region, 52, 43, 86, 88, q, 0)
    sector[2248:2248 + 104] = q


def bcd(n: int) -> int:
    return (n // 10) << 4 | n % 10


def address(lba: int) -> bytes:
    lba += 150
    return bytes([bcd(lba // 4500), bcd(lba // 75 % 60), bcd(lba % 75)])


def mode1(lba: int, data: bytes) -> bytes:
    s = bytearray(2352)
    s[:12] = SYNC
    s[12:15] = address(lba)
    s[15] = 1
    s[16:2064] = data
    s[2064:2068] = struct.pack("<I", edc(s[:2064]))
    ecc(s)
    return bytes(s)


def mode2_form1(lba: int, data: bytes) -> bytes:
    s = bytearray(2352)
    s[:12] = SYNC
    s[12:15] = address(lba)
    s[15] = 2
    sub = bytes([0, 0, 0x08, 0])  # file 0, channel 0, submode: data, coding 0
    s[16:24] = sub + sub
    s[24:2072] = data
    s[2072:2076] = struct.pack("<I", edc(s[16:2072]))
    header = s[12:16]
    s[12:16] = b"\x00\x00\x00\x00"  # form 1 ECC is computed with the header zeroed
    ecc(s)
    s[12:16] = header
    return bytes(s)


def audio(sectors: int) -> bytes:
    return bytes((i * 7) & 0xFF for i in range(2352)) * sectors


def msf(frames: int) -> str:
    return f"{frames // 4500:02d}:{frames // 75 % 60:02d}:{frames % 75:02d}"


# -- MDS --------------------------------------------------------------------------------------------

def mds(tracks, medium: int, mdf_name: str = "*.mdf") -> bytes:
    """tracks: (number, mode byte, subchannel, sector size, start sector, file offset, length, pregap)."""
    header_len, session_len, block_len = 88, 24, 80
    blocks = 3 + len(tracks)
    blocks_at = header_len + session_len
    extras_at = blocks_at + blocks * block_len
    footer_at = extras_at + 8 * len(tracks)
    name_at = footer_at + 16
    end = max(t[4] + t[6] for t in tracks)
    out = bytearray(name_at + len(mdf_name) + 1)
    out[:16] = b"MEDIA DESCRIPTOR"
    out[16:18] = bytes([1, 3])
    struct.pack_into("<HH", out, 0x12, medium, 1)
    struct.pack_into("<I", out, 0x50, header_len)
    struct.pack_into("<iiHBBHHII", out, header_len, -150, end, 1, blocks, 3, 1, len(tracks), 0, blocks_at)
    lead = [(0xA0, 1), (0xA1, len(tracks)), (0xA2, end)]
    for i, (point, value) in enumerate(lead):
        pos = blocks_at + i * block_len
        struct.pack_into("<BBBBB", out, pos, 0, 0, 0x14, 0, point)
        out[pos + 9] = value if point != 0xA2 else bcd((value + 150) // 4500)
    for i, (number, mode, sub, size, start, offset, length, pregap) in enumerate(tracks):
        pos = blocks_at + (3 + i) * block_len
        adr_ctl = 0x10 if mode == 0xA9 else 0x14
        struct.pack_into("<BBBBB", out, pos, mode, sub, adr_ctl, 0, number)
        m = address(start)
        out[pos + 9:pos + 12] = m
        struct.pack_into("<IH", out, pos + 12, extras_at + 8 * i, size)
        struct.pack_into("<IQII", out, pos + 36, start, offset, 1, footer_at)
        struct.pack_into("<II", out, extras_at + 8 * i, pregap, length)
    struct.pack_into("<IIII", out, footer_at, name_at, 0, 0, 0)
    out[name_at:name_at + len(mdf_name)] = mdf_name.encode("ascii")
    return bytes(out)


def nrg(data: bytes, sector_size: int, mode_code: int, new: bool = True) -> bytes:
    """A Nero image: track 1's 2-second pregap and data (Nero stores the pregap: the DAO block's start offset
    minus its pregap offset), then the chunks (CUEX/CUES, DAOX/DAOI, SINF, MTYP, END!) and the footer."""
    pregap = b"".join(mode1(lba, bytes(2048)) for lba in range(-150, 0)) if sector_size == 2352 else bytes(150 * 2048)
    chunks = bytearray()
    n = len(data) // sector_size
    # CUEX: cue points (ADR/control, track, index, -, start sector): lead-in, track 1 index 0 and 1, lead-out
    cues = [(0x41, 0x00, 0x00, -150), (0x41, 0x01, 0x00, -150), (0x41, 0x01, 0x01, 0), (0x41, 0xAA, 0x01, n)]
    if new:  # CUEX: big-endian LBA
        body = b"".join(struct.pack(">BBBBi", a, tr, ix, 0, s) for a, tr, ix, s in cues)
    else:    # CUES: MSF (binary) of the LBA + 150
        body = b"".join(struct.pack(">BBBBBBBB", a, tr, ix, 0, 0, (s + 150) // 4500, (s + 150) // 75 % 60,
                                    (s + 150) % 75) for a, tr, ix, s in cues)
    chunks += (b"CUEX" if new else b"CUES") + struct.pack(">I", len(body)) + body
    header = struct.pack(">I", 0) + b"0" * 13 + bytes([0, 0, 1, 1, 1])  # 22 bytes: MCN, session type, tracks 1-1
    track = b" " * 12 + struct.pack(">HBBH", sector_size, mode_code, 0, 0)
    track += struct.pack(">QQQ" if new else ">III", 0, len(pregap), len(pregap) + len(data))
    body = header + track
    chunks += (b"DAOX" if new else b"DAOI") + struct.pack(">I", len(body)) + body
    chunks += b"SINF" + struct.pack(">I", 4) + struct.pack(">I", 1)   # one track in the session
    chunks += b"MTYP" + struct.pack(">I", 4) + struct.pack(">I", 1)   # medium: CD
    chunks += b"END!" + struct.pack(">I", 0)
    start = len(pregap) + len(data)
    footer = (b"NER5" + struct.pack(">Q", start)) if new else (b"NERO" + struct.pack(">I", start))
    return pregap + data + bytes(chunks) + footer


def nrg_sessions(music: bytes, data: bytes, start: int) -> bytes:
    """A Nero v2 CD-Extra image: session 1 the audio track, session 2 the data track, each with its 150-sector pregap
    stored before it (Nero stores pregaps). Each session has its own CUEX and DAOX chunk, in order (libmirage finds
    them so); a CUEX gives sectors on the disc: session 2's lead-in at its track's index 0, which libmirage takes to
    end the 11,250 sectors of lead-out and lead-in after session 1's lead-out."""
    n_audio, n_data = len(music) // 2352, len(data) // 2352
    pregap = b"".join(mode1(lba, bytes(2048)) for lba in range(start - 150, start))
    layout = [  # (cue points, mode code, pregap, data); offsets follow in the file
        ([(0x01, 0x00, 0x00, -150), (0x01, 0x01, 0x00, -150), (0x01, 0x01, 0x01, 0), (0x01, 0xAA, 0x01, n_audio)],
         0x07, bytes(150 * 2352), music),
        ([(0x41, 0x00, 0x00, start - 150), (0x41, 0x02, 0x00, start - 150), (0x41, 0x02, 0x01, start),
          (0x41, 0xAA, 0x01, start + n_data)], 0x05, pregap, data)]
    chunks, offset, number = bytearray(), 0, 1
    for cues, mode_code, gap, body_data in layout:
        body = b"".join(struct.pack(">BBBBi", a, tr, ix, 0, sector) for a, tr, ix, sector in cues)
        chunks += b"CUEX" + struct.pack(">I", len(body)) + body
        header = struct.pack(">I", 0) + b"0" * 13 + bytes([0, 0, 1, number, number])  # TOC type, first, last
        track = b" " * 12 + struct.pack(">HBBH", 2352, mode_code, 0, 0)
        track += struct.pack(">QQQ", offset, offset + len(gap), offset + len(gap) + len(body_data))
        body = header + track
        chunks += b"DAOX" + struct.pack(">I", len(body)) + body
        offset += len(gap) + len(body_data)
        number += 1
    for _ in layout:
        chunks += b"SINF" + struct.pack(">I", 4) + struct.pack(">I", 1)
    chunks += b"MTYP" + struct.pack(">I", 4) + struct.pack(">I", 1)
    chunks += b"END!" + struct.pack(">I", 0)
    return bytes(150 * 2352) + music + pregap + data + bytes(chunks) + b"NER5" + struct.pack(">Q", offset)


def ccd(n_data: int, n_audio: int) -> str:
    entries = [(0xA0, 0x04, 1), (0xA1, 0x00, 2), (0xA2, 0x00, n_data + n_audio), (1, 0x04, 0), (2, 0x00, n_data)]
    out = ["[CloneCD]", "Version=3", "", "[Disc]", f"TocEntries={len(entries)}", "Sessions=1", "DataTracksScrambled=0",
           "CDTextLength=0", ""]
    for i, (point, control, plba) in enumerate(entries):
        lba = plba + 150
        out += [f"[Entry {i}]", "Session=1", f"Point=0x{point:02x}", "ADR=0x01", f"Control=0x{control:02x}",
                "TrackNo=0", "AMin=0", "ASec=0", "AFrame=0", "ALBA=-150", "Zero=0",
                f"PMin={lba // 4500}", f"PSec={lba // 75 % 60}", f"PFrame={lba % 75}", f"PLBA={plba}", ""]
    out += ["[TRACK 1]", "MODE=1", "INDEX 1=0", "", "[TRACK 2]", "MODE=0", f"INDEX 1={n_data}", ""]
    return "\n".join(out)


def cd_extra(outdir: Path, iso2: bytes, start: int, audio_sectors: int) -> None:
    """Session 1: audio track 1 at LBA 0; session 2: data track 2 at `start` (after the lead-out, the next
    lead-in and a 150-sector pregap, none of them stored)."""
    sectors = [iso2[i:i + 2048].ljust(2048, b"\0") for i in range(0, len(iso2), 2048)]
    n = len(sectors)
    data = b"".join(mode1(start + i, d) for i, d in enumerate(sectors))
    music = audio(audio_sectors)
    (outdir / "extra.img").write_bytes(music + data)
    (outdir / "extra.sub").write_bytes(bytes(96 * (audio_sectors + n)))
    entries = [(1, 0xA0, 0x00, 1), (1, 0xA1, 0x00, 1), (1, 0xA2, 0x00, audio_sectors), (1, 1, 0x00, 0),
               (2, 0xA0, 0x04, 2), (2, 0xA1, 0x04, 2), (2, 0xA2, 0x04, start + n), (2, 2, 0x04, start)]
    out = ["[CloneCD]", "Version=3", "", "[Disc]", f"TocEntries={len(entries)}", "Sessions=2",
           "DataTracksScrambled=0", "CDTextLength=0", ""]
    for i, (session, point, control, plba) in enumerate(entries):
        lba = plba + 150
        out += [f"[Entry {i}]", f"Session={session}", f"Point=0x{point:02x}", "ADR=0x01", f"Control=0x{control:02x}",
                "TrackNo=0", "AMin=0", "ASec=0", "AFrame=0", "ALBA=-150", "Zero=0",
                f"PMin={lba // 4500}", f"PSec={lba // 75 % 60}", f"PFrame={lba % 75}", f"PLBA={plba}", ""]
    out += ["[TRACK 1]", "MODE=0", "INDEX 1=0", "", "[TRACK 2]", "MODE=1", "INDEX 1=0", ""]
    (outdir / "extra.ccd").write_text("\n".join(out), encoding="utf-8")

    sub = bytes(96)
    raw_audio = b"".join(music[i * 2352:(i + 1) * 2352] + sub for i in range(audio_sectors))
    raw_data = b"".join(data[i * 2352:(i + 1) * 2352] + sub for i in range(n))
    (outdir / "extra.mdf").write_bytes(raw_audio + raw_data)
    (outdir / "extra-1.bin").write_bytes(music)
    (outdir / "extra-2.bin").write_bytes(data)
    (outdir / "extra.cue").write_text(
        'REM SESSION 01\nFILE "extra-1.bin" BINARY\n  TRACK 01 AUDIO\n    INDEX 01 00:00:00\n'
        'REM SESSION 02\nFILE "extra-2.bin" BINARY\n  TRACK 02 MODE1/2352\n    INDEX 01 00:00:00\n', encoding="utf-8")
    (outdir / "extra.nrg").write_bytes(nrg_sessions(music, data, start))
    (outdir / "extra.mds").write_bytes(mds_sessions(
        [[(1, 0xA9, 0x08, 2448, 0, 0, audio_sectors, 150)],
         [(2, 0xAA, 0x08, 2448, start, len(raw_audio), n, 150)]], 0x00))


def mds_sessions(sessions, medium: int, mdf_name: str = "*.mdf") -> bytes:
    """Like mds(), with several sessions: a session block each, then each session's lead-in and track
    blocks, the extra blocks, one footer and the file name."""
    header_len, session_len, block_len = 88, 24, 80
    blocks_at = header_len + session_len * len(sessions)
    counts = [3 + len(s) for s in sessions]
    extras_at = blocks_at + sum(counts) * block_len
    total_tracks = sum(len(s) for s in sessions)
    footer_at = extras_at + 8 * total_tracks
    name_at = footer_at + 16
    out = bytearray(name_at + len(mdf_name) + 1)
    out[:16] = b"MEDIA DESCRIPTOR"
    out[16:18] = bytes([1, 3])
    struct.pack_into("<HH", out, 0x12, medium, len(sessions))
    struct.pack_into("<I", out, 0x50, header_len)
    block, extra = blocks_at, 0
    for number, tracks in enumerate(sessions, 1):
        first, last = tracks[0][0], tracks[-1][0]
        end = max(t[4] + t[6] for t in tracks)
        begin = tracks[0][4] - tracks[0][7]  # the session starts at its first track's index 0
        struct.pack_into("<iiHBBHHII", out, header_len + session_len * (number - 1), begin, end, number,
                         3 + len(tracks), 3, first, last, 0, block)
        for point, value in ((0xA0, first), (0xA1, last), (0xA2, end)):
            struct.pack_into("<BBBBB", out, block, 0, 0, 0x14, 0, point)
            out[block + 9] = value if point != 0xA2 else bcd((value + 150) // 4500)
            block += block_len
        for (tno, mode, sub, size, start, offset, length, pregap) in tracks:
            struct.pack_into("<BBBBB", out, block, mode, sub, 0x10 if mode == 0xA9 else 0x14, 0, tno)
            out[block + 9:block + 12] = address(start)
            struct.pack_into("<IH", out, block + 12, extras_at + 8 * extra, size)
            struct.pack_into("<IQII", out, block + 36, start, offset, 1, footer_at)
            struct.pack_into("<II", out, extras_at + 8 * extra, pregap, length)
            block += block_len
            extra += 1
    struct.pack_into("<IIII", out, footer_at, name_at, 0, 0, 0)
    out[name_at:name_at + len(mdf_name)] = mdf_name.encode("ascii")
    return bytes(out)


def main():
    iso, outdir = Path(sys.argv[1]).read_bytes(), Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    sectors = [iso[i:i + 2048].ljust(2048, b"\0") for i in range(0, len(iso), 2048)]
    n = len(sectors)
    raw1 = b"".join(mode1(i, d) for i, d in enumerate(sectors))

    (outdir / "single.bin").write_bytes(raw1)
    (outdir / "single.cue").write_text('FILE "single.bin" BINARY\n  TRACK 01 MODE1/2352\n    INDEX 01 00:00:00\n', encoding="utf-8")

    pregap, music = 150, 300
    (outdir / "mixed.bin").write_bytes(raw1 + audio(pregap + music))
    (outdir / "mixed.cue").write_text(
        'FILE "mixed.bin" BINARY\n  TRACK 01 MODE1/2352\n    INDEX 01 00:00:00\n'
        f'  TRACK 02 AUDIO\n    INDEX 00 {msf(n)}\n    INDEX 01 {msf(n + pregap)}\n', encoding="utf-8")

    (outdir / "xa.bin").write_bytes(b"".join(mode2_form1(i, d) for i, d in enumerate(sectors)))
    (outdir / "xa.cue").write_text('FILE "xa.bin" BINARY\n  TRACK 01 MODE2/2352\n    INDEX 01 00:00:00\n', encoding="utf-8")

    sub = bytes(96)
    data = b"".join(s + sub for s in (raw1[i * 2352:(i + 1) * 2352] for i in range(n)))
    tail = b"".join(audio(1) + sub for _ in range(music))
    (outdir / "sub.mdf").write_bytes(data + tail)
    (outdir / "sub.mds").write_bytes(mds([(1, 0xAA, 0x08, 2448, 0, 0, n, 150),
                                          (2, 0xA9, 0x08, 2448, n + pregap, len(data), music, pregap)], 0x00))

    (outdir / "dvd.mdf").write_bytes(b"".join(sectors))
    (outdir / "dvd.mds").write_bytes(mds([(1, 0xAA, 0x00, 2048, 0, 0, n, 150)], 0x10))
    (outdir / "raw.nrg").write_bytes(nrg(raw1, 2352, 0x05, new=True))
    (outdir / "old.nrg").write_bytes(nrg(b"".join(sectors), 2048, 0x00, new=False))

    (outdir / "clone.img").write_bytes(raw1 + audio(music))
    (outdir / "clone.sub").write_bytes(bytes(96 * (n + music)))
    (outdir / "clone.ccd").write_text(ccd(n, music), encoding="utf-8")
    if len(sys.argv) > 4:
        cd_extra(outdir, Path(sys.argv[3]).read_bytes(), int(sys.argv[4]), music)
    print(f"{n} data sectors written to {outdir}")


if __name__ == "__main__":
    main()
