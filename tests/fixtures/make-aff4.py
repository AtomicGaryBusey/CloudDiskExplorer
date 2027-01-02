"""Makes tests/fixtures/aff4-sets.tar.gz: AFF4 Standard v1.0 containers written by pyaff4 0.34 (Apache 2.0; the AFF4
project's Python implementation), one per compression it writes (snappy, zlib, stored), and aff4-sets.txt: the
SHA-256 and size of each disk as the plan here lays it out, every range of it read back by pyaff4 the same. Not LZ4: pyaff4 0.34 writes each LZ4 chunk with the lz4
module's 4-byte size prefix (lz4.block.compress's default) and cannot read it back itself; the standard's LZ4 (and
Evimetry's) is a bare block.

Each holds an aff4:ImageStream of 4 KiB chunks, 8 to a bevy (so several bevies), of a source of text, random bytes
and zeros (chunks that compress, chunks stored as they are, and a short last chunk); an aff4:Map that lays it out of
order over a disk of 1 MiB, with ranges of aff4:Zero, aff4:SymbolicStream61, aff4:UnknownData and
aff4:UnreadableData, and a gap; and an aff4:Image (with a device's make, model and serial) whose data stream is the
map. The source's random bytes come from a fixed seed, so the set is the same each time.

    docker run --rm -v "$PWD/tests/fixtures:/out" cdexp-pyaff4 python /out/make-aff4.py
    (cdexp-pyaff4: python:3.8-slim with gcc, libsnappy-dev, cython<3, pyyaml 5.4 built without build isolation, then
    pip install pyaff4; it does not install on newer Pythons)
"""

import hashlib
import os
import random
import tarfile
import tempfile

from pyaff4 import aff4_image, aff4_map, container, data_store, lexicon, rdfvalue, zip

AFF4 = lexicon.AFF4_NAMESPACE
METHODS = {"snappy": lexicon.AFF4_IMAGE_COMPRESSION_SNAPPY, "zlib": lexicon.AFF4_IMAGE_COMPRESSION_ZLIB,
           "stored": lexicon.AFF4_IMAGE_COMPRESSION_STORED}

rng = random.Random(20261024)
source = b"".join(b"line %05d of the source, text that compresses well\n" % i for i in range(1500))
source += bytes(rng.getrandbits(8) for _ in range(20000)) + bytes(30000) + b"the end, short of a chunk\n"
DISK = 1 << 20
STREAMS = {m: f"aff4://5{n}000000-0000-4000-8000-000000000000" for n, m in enumerate(METHODS)}
TILE = 1 << 20
THIRD = len(source) // 3
PLAN = [  # (disk offset, target, target offset, length); 900000 up to the last 4 KiB is a gap (aff4:Zero)
    (0, "stream", 2 * THIRD, len(source) - 2 * THIRD),            # the source's last third first
    (200000, "stream", 0, 2 * THIRD),                              # then its first two thirds
    (500000, "Zero", 0, 70000),
    (600000, "SymbolicStream61", 0, 5000),
    (700000, "UnknownData", 123, 30000),
    (800000, "UnreadableData", 0, 3000),
    (DISK - 4096, "stream", 0, 4096),                              # the end: the source's start again
]


def make(path, method):
    urn = rdfvalue.URN.FromFileName(path)
    version = container.Version(1, 0, "pyaff4")
    with data_store.MemoryDataStore() as resolver:
        resolver.Set(lexicon.transient_graph, urn, lexicon.AFF4_STREAM_WRITE_MODE, rdfvalue.XSDString("truncate"))
        with zip.ZipFile.NewZipFile(resolver, version, urn) as volume:
            # version.txt and container.description, as pyaff4 writes them for its logical containers (it does not
            # for an image written this way): without version.txt, pyaff4 reads a container as pre-standard
            with volume.CreateMember(volume.urn.Append("version.txt")) as member:
                member.Write(b"major=1\nminor=0\ntool=pyaff4 0.34\n")
            with volume.CreateMember(volume.urn.Append("container.description")) as member:
                member.Write(str(volume.urn).encode())
            stream_urn = rdfvalue.URN(STREAMS[method])
            resolver.Set(volume.urn, stream_urn, lexicon.AFF4_IMAGE_CHUNK_SIZE, rdfvalue.XSDInteger(4096))
            resolver.Set(volume.urn, stream_urn, lexicon.AFF4_IMAGE_CHUNKS_PER_SEGMENT, rdfvalue.XSDInteger(8))
            resolver.Set(volume.urn, stream_urn, lexicon.AFF4_IMAGE_COMPRESSION, rdfvalue.URN(METHODS[method]))
            with aff4_image.AFF4Image.NewAFF4Image(resolver, stream_urn, volume.urn) as stream:
                stream.Write(source)
            map_urn = rdfvalue.URN("aff4://6" + "0" * 7 + "-0000-4000-8000-" + "0" * 12)
            with aff4_map.AFF4Map.NewAFF4Map(resolver, map_urn, volume.urn) as disk:
                for at, target, offset, n in PLAN:
                    urn = stream_urn if target == "stream" else rdfvalue.URN(AFF4 + target)
                    disk.AddRange(at, offset, n, urn)
            resolver.Set(volume.urn, map_urn, lexicon.AFF4_STREAM_SIZE, rdfvalue.XSDInteger(DISK))
            image_urn = rdfvalue.URN("aff4://7" + "0" * 7 + "-0000-4000-8000-" + "0" * 12)
            for kind in ("Image", "DiskImage", "ContiguousImage"):
                resolver.Add(volume.urn, image_urn, lexicon.AFF4_TYPE, rdfvalue.URN(AFF4 + kind))
            resolver.Set(volume.urn, image_urn, rdfvalue.URN(AFF4 + "dataStream"), map_urn)
            resolver.Set(volume.urn, image_urn, lexicon.AFF4_STREAM_SIZE, rdfvalue.XSDInteger(DISK))
            for key, value in (("diskMake", "Test"), ("diskModel", "pyaff4 fixture"), ("diskSerial", method.upper())):
                resolver.Set(volume.urn, image_urn, rdfvalue.URN(AFF4 + key), rdfvalue.XSDString(value))
            resolver.Set(volume.urn, image_urn, lexicon.AFF4_STORED, volume.urn)


def expected() -> bytes:
    """The disk the map lays out, built from the source and the plan here (the symbolic streams as the standard's
    reference implementation repeats them: in tiles of 1 MiB from offset 0)."""
    def tiles(text, offset, n):
        tile = (text * (TILE // len(text) + 1))[:TILE] * 2
        out = b""
        while len(out) < n:
            at = (offset + len(out)) % TILE
            out += tile[at:at + n - len(out)]
        return out
    disk = bytearray(DISK)
    for at, target, offset, n in PLAN:
        if target == "stream":
            piece = source[offset:offset + n]
        elif target == "Zero":
            piece = bytes(n)
        elif target == "SymbolicStream61":
            piece = b"a" * n
        else:
            piece = tiles({"UnknownData": b"UNKNOWN", "UnreadableData": b"UNREADABLEDATA"}[target], offset, n)
        disk[at:at + n] = piece
    return bytes(disk)


def pyaff4_range(path, at, n) -> bytes:
    """Bytes [at, at + n) of the disk as pyaff4 reads them, in a container opened for this read alone (pyaff4 0.34
    read zeros for some chunks past a bevy's end when reading on through one open container)."""
    got = {}
    try:
        with container.Container.openURNtoContainer(rdfvalue.URN.FromFileName(path)) as volume:
            stream = volume.image.dataStream
            stream.SeekRead(at)
            got["data"] = stream.Read(n)
    except RuntimeError:                       # pyaff4's object cache, on closing: after the read, which stands
        if "data" not in got:
            raise
    return got["data"]


work = tempfile.mkdtemp()
want = expected()
lines = []
for method in METHODS:
    path = os.path.join(work, f"{method}.aff4")
    make(path, method)
    for at, target, offset, n in PLAN:          # pyaff4 reads each range as the plan lays it out
        if pyaff4_range(path, at, n) != want[at:at + n]:
            raise SystemExit(f"{method}: pyaff4 reads the range at {at} ({target}) differently from the plan")
    lines.append(f"{hashlib.sha256(want).hexdigest()} {len(want)} {method}.aff4")
with tarfile.open("/out/aff4-sets.tar.gz", "w:gz") as tar:
    for method in METHODS:
        tar.add(os.path.join(work, f"{method}.aff4"), arcname=f"{method}.aff4")
with open("/out/aff4-sets.txt", "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
print("\n".join(lines))
