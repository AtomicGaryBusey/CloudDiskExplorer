"""Build the floppy container fixtures (tests/test_floppy_containers.py) into tests/fixtures/floppies/.

    .venv/bin/python tests/fixtures/make-floppy-containers.py

Needs docker (libdsk's dsktrans, dosfstools and mtools from Debian). From the 720 KB and 1.44 MB FAT12 floppy
fixtures:

- f720.imd, f1440.imd: ImageDisk files written by libdsk (an implementation independent of ours).
- f720.td0: a Teledisk file written by libdsk (sectors raw or run-length coded, no advanced compression).
- f720-lzhuf.td0: the same file with Teledisk 2.x "advanced compression" (LZHUF), made by the encoder below; it
  is checked here by libdsk's own Teledisk reader, which must give back the 720 KB floppy byte for byte.
- f720-marked.imd: the libdsk ImageDisk file with sector records changed as imaging a worn disk records them: one
  sector with a data error, one marked deleted, and one unavailable (in the last track, which no file uses).
- dos1-160k.img: a 160 KB FAT12 floppy (media byte 0xFE) whose boot sector has no BIOS parameter block, as DOS
  1.x wrote them, holding two files.

floppies.json records the SHA-256 of each image's sectors and of the files on the DOS 1.x floppy.
"""

import gzip
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "floppies"
sys.path.insert(0, str(HERE.parent.parent))

from cdexp.floppy import F, N, N_CHAR, P_CODE, P_LEN, R, T, THRESHOLD, HuffModel, _td_crc  # noqa: E402


# -- an LZHUF encoder (Okumura and Yoshizaki's algorithm; matches found by a plain search) ----------------------

class _Bits:
    def __init__(self):
        self.out, self.buf, self.count = bytearray(), 0, 0

    def put(self, n: int, value: int) -> None:
        self.buf = (self.buf << n) | value
        self.count += n
        while self.count >= 8:
            self.count -= 8
            self.out.append((self.buf >> self.count) & 0xFF)
        self.buf &= (1 << self.count) - 1

    def flush(self) -> bytes:
        if self.count:
            self.out.append((self.buf << (8 - self.count)) & 0xFF)
        return bytes(self.out)


def lzhuf_encode(data: bytes) -> bytes:
    model, bits = HuffModel(), _Bits()
    window = bytes(b" " * (N - F)) + data   # the decoder's ring buffer starts as N - F spaces
    base = N - F

    def code(c: int) -> None:
        path, k = [], model.prnt[c + T]
        while k != R:
            path.append(k & 1)
            k = model.prnt[k]
        for bit in reversed(path):
            bits.put(1, bit)
        model.update(c)

    pos = 0
    while pos < len(data):
        here = base + pos
        best_len, best_at = 0, 0
        limit = min(F, len(data) - pos)
        if limit > THRESHOLD:
            lo = max(0, here - (N - F))
            probe = window[here:here + THRESHOLD + 1]
            at = window.find(probe, lo, here)
            while at >= 0:
                n = THRESHOLD + 1
                while n < limit and window[at + n] == window[here + n] and at + n < here:
                    n += 1
                if n > best_len:
                    best_len, best_at = n, at
                    if n == limit:
                        break
                at = window.find(probe, at + 1, here)
        if best_len > THRESHOLD:
            code(255 - THRESHOLD + best_len)
            position = here - best_at - 1
            i = position >> 6
            bits.put(P_LEN[i], P_CODE[i] >> (8 - P_LEN[i]))
            bits.put(6, position & 0x3F)
            pos += best_len
        else:
            code(data[pos])
            pos += 1
    assert N_CHAR == 314
    return bits.flush()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main():
    OUT.mkdir(exist_ok=True)
    manifest = {}
    with tempfile.TemporaryDirectory() as work:
        w = Path(work)
        for size in (720, 1440):
            (w / f"f{size}.img").write_bytes(gzip.decompress((HERE / f"floppy-{size}.img.gz").read_bytes()))
        subprocess.run(["docker", "build", "-q", "-t", "cdexp-libdsk", "-"], check=True, capture_output=True,
                       input=b"FROM debian:bookworm\nRUN apt-get update -qq && apt-get install -y -qq libdsk-utils "
                             b"dosfstools mtools >/dev/null && rm -rf /var/lib/apt/lists/*\n")
        docker = ["docker", "run", "--rm", "-v", f"{w}:/w", "-w", "/w", "cdexp-libdsk", "bash", "-c"]
        subprocess.run([*docker, "dsktrans -itype raw -format ibm720 -otype imd f720.img f720.imd && "
                                 "dsktrans -itype raw -format ibm1440 -otype imd f1440.img f1440.imd && "
                                 "dsktrans -itype raw -format ibm720 -otype tele f720.img f720.td0"],
                       check=True, capture_output=True)
        floppy720 = (w / "f720.img").read_bytes()
        floppy1440 = (w / "f1440.img").read_bytes()
        # Teledisk advanced compression: the body after the 12-byte header, compressed; "td" and a new header CRC
        plain = (w / "f720.td0").read_bytes()
        header = bytearray(plain[:12])
        header[0:2] = b"td"
        struct.pack_into("<H", header, 10, _td_crc(bytes(header[:10])))
        (w / "f720-lzhuf.td0").write_bytes(bytes(header) + lzhuf_encode(plain[12:]))
        subprocess.run([*docker, "dsktrans -itype tele -format ibm720 -otype raw f720-lzhuf.td0 check720.img"], check=True,
                       capture_output=True)
        check = (w / "check720.img").read_bytes()
        assert check == floppy720, "libdsk does not read the LZHUF Teledisk file back to the floppy"
        # worn-disk records in an ImageDisk file: data error, deleted data, an unavailable sector (last track)
        imd = bytearray((w / "f720.imd").read_bytes())
        records = _imd_records(bytes(imd))
        (_, err_at), (_, del_at) = records[40], records[41]
        imd[err_at] = 5 if imd[err_at] == 1 else 6
        imd[del_at] = 3 if imd[del_at] == 1 else 4
        last_at = records[-1][1]
        kind = imd[last_at]
        lost = 512 if kind in (1, 3, 5, 7) else 1
        imd[last_at:last_at + 1 + lost] = b"\x00"
        (w / "f720-marked.imd").write_bytes(bytes(imd))
        marked = bytearray(floppy720)
        marked[-512:] = bytes(512)   # the unavailable sector reads as zeros
        # a DOS 1.x floppy: 160 KB, media 0xFE, no BIOS parameter block in its boot sector
        subprocess.run([*docker, "mkfs.fat -C -F 12 -M 0xFE -f 2 -r 64 -s 1 -S 512 -h 0 -g 1/8 -n DOS1 dos1.img 160 "
                                 ">/dev/null && printf 'DOS 1.1 era\\r\\n' > README.TXT && "
                                 "head -c 40000 /dev/zero | tr '\\0' 'x' > BIG.DAT && "
                                 "mcopy -i dos1.img README.TXT BIG.DAT ::/"], check=True, capture_output=True)
        dos1 = bytearray((w / "dos1.img").read_bytes())
        assert len(dos1) == 163840 and dos1[512] == 0xFE
        dos1[11:62] = bytes(51)   # DOS 1.x boot sectors hold code there, not a parameter block
        for name in ("f720.imd", "f1440.imd", "f720.td0", "f720-lzhuf.td0", "f720-marked.imd"):
            shutil.copy(w / name, OUT / name)
        (OUT / "dos1-160k.img").write_bytes(bytes(dos1))
        manifest = {
            "f720.imd": sha(floppy720), "f720.td0": sha(floppy720), "f720-lzhuf.td0": sha(floppy720),
            "f1440.imd": sha(floppy1440), "f720-marked.imd": sha(bytes(marked)),
            "dos1-160k.img": {"/README.TXT": sha(b"DOS 1.1 era\r\n"), "/BIG.DAT": sha(b"x" * 40000)},
        }
    (OUT / "floppies.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    for p in sorted(OUT.iterdir()):
        print(f"{p.stat().st_size:>9}  {p.name}")


def _imd_records(data: bytes) -> list[tuple[int, int]]:
    """(track index, offset of the record type byte) of every sector record of an ImageDisk file."""
    pos, out, track = data.index(b"\x1a") + 1, [], 0
    while pos < len(data):
        _, _, head, count, size_code = data[pos:pos + 5]
        pos += 5 + count + (count if head & 0x80 else 0) + (count if head & 0x40 else 0)
        size = 128 << size_code
        for _ in range(count):
            kind = data[pos]
            out.append((track, pos))
            pos += 1 + (size if kind in (1, 3, 5, 7) else 1 if kind else 0)
        track += 1
    return out


if __name__ == "__main__":
    main()
