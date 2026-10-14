"""Build the Amiga and Commodore disk fixtures (tests/test_retro_disks.py) into tests/fixtures/retro/ (gzipped).

    .venv/bin/python tests/fixtures/make-retro-disks.py

Needs docker: Ubuntu 24.04 with VICE's c1541 and amitools' xdftool (implementations independent of ours).

- ofs.adf: an Amiga 880 KB OFS disk "OFS Disk": big.bin (50,000 bytes: 103 data blocks, so an extension block),
  docs/small.txt, docs/deep/again.txt, protection bits on big.bin, and a file written then deleted.
- ffs.adf: FFS with the directory cache and international names, "FFS Disk": big.bin and Ünïcode/fïle.txt.
- test.d64: a 1541 disk "CDEXP TEST", ID 42: README (SEQ), PROG (PRG with a load address), BIG DATA (50,000
  bytes), and GONE, written then scratched (its entry and sectors survive).
- test.d71: a 1571 disk with HUGE (200,000 bytes: more than one side holds, so it continues on the second side).
- test.d81: a 1581 disk with README, BIG DATA and PROG.
- plain.hdf: a 4 MB Amiga hard-disk file without partitions (FFS "HDF Vol"): data/big.bin, small.txt.
- rdb.hdf: an 8 MB Amiga hard disk with a Rigid Disk Block (amitools' rdbtool) and two FFS partitions, DH0
  ("Work": small.txt) and DH1 ("Data": sub/big.bin).
- atari.st: an Atari ST 720 KB disk (mkfs.fat -A: a 68000 boot sector) with README.TXT and SMALL.TXT (mtools);
  atari.msa: the same disk converted to Magic Shadow Archiver format by Hatari's hmsa.

retro.json records the SHA-256 of every file.
"""

import gzip
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "retro"
DOCKERFILE = b"""FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq vice hatari dosfstools mtools python3-pip python3-venv >/dev/null
RUN python3 -m venv /opt/ami && /opt/ami/bin/pip install -q amitools
ENV PATH=/opt/ami/bin:$PATH
"""


def main():
    OUT.mkdir(exist_ok=True)
    files = {"small.txt": b"hello from an amiga\n", "big.bin": bytes((i * 7 + 3) & 0xFF for i in range(50000)),
             "readme.txt": b"cbm dos test file\r" * 10, "prog.prg": bytes([0x01, 0x08]) + bytes(range(256)) * 30,
             "huge.bin": bytes((i * 31 + i // 7) & 0xFF for i in range(200000))}
    subprocess.run(["docker", "build", "-q", "-t", "cdexp-retro", "-"], input=DOCKERFILE, check=True, capture_output=True)
    with tempfile.TemporaryDirectory() as work:
        w = Path(work)
        for name, data in files.items():
            (w / name).write_bytes(data)
        script = (
            'xdftool ofs.adf create + format "OFS Disk" ofs + makedir docs + write small.txt docs/small.txt '
            '+ write big.bin big.bin + protect big.bin rwd + makedir docs/deep + write small.txt docs/deep/again.txt '
            '+ write readme.txt gone.txt + delete gone.txt && '
            'xdftool ffs.adf create + format "FFS Disk" ffs+intl+dc + write big.bin big.bin + makedir Ünïcode '
            '+ write small.txt Ünïcode/fïle.txt && '
            'c1541 -format "cdexp test,42" d64 test.d64 -write readme.txt "readme,s" -write prog.prg prog '
            '-write big.bin "big data" -write small.txt gone -delete gone && '
            'c1541 -format "cdexp 1571,71" d71 test.d71 -write huge.bin huge && '
            'c1541 -format "cdexp 1581,81" d81 test.d81 -write readme.txt "readme,s" -write big.bin "big data" '
            '-write prog.prg prog && '
            'xdftool plain.hdf create size=4M + format "HDF Vol" ffs + makedir data + write big.bin data/big.bin '
            '+ write small.txt small.txt && '
            'rdbtool rdb.hdf create size=8M + init + add size=50% name=DH0 + add size=50% name=DH1 && '
            'xdftool rdb.hdf open part=DH0 + format "Work" ffs + write small.txt small.txt && '
            'xdftool rdb.hdf open part=DH1 + format "Data" ffs + makedir sub + write big.bin sub/big.bin && '
            'mkfs.fat -A -C atari.st 720 >/dev/null && '   # names given on the disk side: the Mac folder ignores case
            'MTOOLS_SKIP_CHECK=1 mcopy -i atari.st readme.txt ::/README.TXT && '
            'MTOOLS_SKIP_CHECK=1 mcopy -i atari.st small.txt ::/SMALL.TXT && cp atari.st atari.msa.st && '
            '(hmsa atari.msa.st || true) && test -s atari.msa.msa && mv atari.msa.msa atari.msa')   # hmsa exits 1 even on success
        subprocess.run(["docker", "run", "--rm", "-v", f"{w}:/w", "-w", "/w", "cdexp-retro", "bash", "-c", script],
                       check=True, capture_output=True)
        for name in ("ofs.adf", "ffs.adf", "test.d64", "test.d71", "test.d81", "plain.hdf", "rdb.hdf", "atari.st",
                     "atari.msa"):   # kept gzipped (mostly empty disks)
            (OUT / f"{name}.gz").write_bytes(gzip.compress((w / name).read_bytes(), 9, mtime=0))
    sha = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
    manifest = {
        "ofs.adf": {"/big.bin": sha["big.bin"], "/docs/small.txt": sha["small.txt"], "/docs/deep/again.txt": sha["small.txt"]},
        "ffs.adf": {"/big.bin": sha["big.bin"], "/Ünïcode/fïle.txt": sha["small.txt"]},
        "test.d64": {"/README": sha["readme.txt"], "/PROG": sha["prog.prg"], "/BIG DATA": sha["big.bin"],
                     "/GONE": sha["small.txt"]},
        "test.d71": {"/HUGE": sha["huge.bin"]},
        "test.d81": {"/README": sha["readme.txt"], "/BIG DATA": sha["big.bin"], "/PROG": sha["prog.prg"]},
        "plain.hdf": {"0:/data/big.bin": sha["big.bin"], "0:/small.txt": sha["small.txt"]},
        "rdb.hdf": {"0:/small.txt": sha["small.txt"], "1:/sub/big.bin": sha["big.bin"]},
        "atari.st": {"0:/README.TXT": sha["readme.txt"], "0:/SMALL.TXT": sha["small.txt"]},
        "atari.msa": {"0:/README.TXT": sha["readme.txt"], "0:/SMALL.TXT": sha["small.txt"]},
    }
    (OUT / "retro.json").write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    for p in sorted(OUT.iterdir()):
        print(f"{p.stat().st_size:>9}  {p.name}")


if __name__ == "__main__":
    main()
