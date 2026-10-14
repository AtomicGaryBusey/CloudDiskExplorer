"""Build the Amiga and Commodore disk fixtures (tests/test_retro_disks.py) into tests/fixtures/retro/ (gzipped).

    .venv/bin/python tests/fixtures/make-retro-disks.py

Needs docker: Ubuntu 24.04 with VICE's c1541 and amitools' xdftool (implementations independent of ours).

- ofs.adf: an Amiga 880 KB OFS disk "OFS Disk": big.bin (50,000 bytes: 103 data blocks, so an extension block),
  docs/small.txt, docs/deep/again.txt, protection bits on big.bin, and a file written then deleted.
- ffs.adf: FFS with the directory cache and international names, "FFS Disk": big.bin and Ünïcode/fïle.txt.
- test.d64: a 1541 disk "CDEXP TEST", ID 42: README (SEQ), PROG (PRG with a load address), BIG DATA (50,000
  bytes), and GONE, written then scratched (its entry and sectors survive).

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
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq vice python3-pip python3-venv >/dev/null
RUN python3 -m venv /opt/ami && /opt/ami/bin/pip install -q amitools
ENV PATH=/opt/ami/bin:$PATH
"""


def main():
    OUT.mkdir(exist_ok=True)
    files = {"small.txt": b"hello from an amiga\n", "big.bin": bytes((i * 7 + 3) & 0xFF for i in range(50000)),
             "readme.txt": b"cbm dos test file\r" * 10, "prog.prg": bytes([0x01, 0x08]) + bytes(range(256)) * 30}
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
            '-write big.bin "big data" -write small.txt gone -delete gone')
        subprocess.run(["docker", "run", "--rm", "-v", f"{w}:/w", "-w", "/w", "cdexp-retro", "bash", "-c", script],
                       check=True, capture_output=True)
        for name in ("ofs.adf", "ffs.adf", "test.d64"):   # kept gzipped (mostly empty disks)
            (OUT / f"{name}.gz").write_bytes(gzip.compress((w / name).read_bytes(), 9, mtime=0))
    sha = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
    manifest = {
        "ofs.adf": {"/big.bin": sha["big.bin"], "/docs/small.txt": sha["small.txt"], "/docs/deep/again.txt": sha["small.txt"]},
        "ffs.adf": {"/big.bin": sha["big.bin"], "/Ünïcode/fïle.txt": sha["small.txt"]},
        "test.d64": {"/README": sha["readme.txt"], "/PROG": sha["prog.prg"], "/BIG DATA": sha["big.bin"],
                     "/GONE": sha["small.txt"]},
    }
    (OUT / "retro.json").write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    for p in sorted(OUT.iterdir()):
        print(f"{p.stat().st_size:>9}  {p.name}")


if __name__ == "__main__":
    main()
