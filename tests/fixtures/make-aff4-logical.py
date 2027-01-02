"""Makes tests/fixtures/aff4-logical.tar.gz: AFF4-L logical containers (AFF4 Standard v1.1) written by pyaff4 0.34
(Apache 2.0; the AFF4 project's Python implementation), and aff4-logical.json: what each holds, as pyaff4 reads it
back (every file's original name, size, times and SHA-256).

Two containers of the same files, one per way pyaff4 stores a logical file:
  - plain.aff4: WritableLogicalImageContainer.writeLogical: a file of at most 1 MiB as a zip member (deflated) named
    by its URN, a larger one as an aff4:ImageStream (snappy);
  - hashed.aff4: WritableHashBasedImageContainer.writeLogicalStreamHashBased (what Container.createURN writes): each
    file an aff4:Map over 32 KiB blocks named by their SHA-512 (aff4:sha512:...), each block stored once, in one
    shared aff4:ImageStream, its place there given as aff4:dataStream <stream[0xOFFSET:0xLENGTH]>.

The files: text in folders, a name with non-ASCII letters, a Windows path and a UNC path (kept as given, with their
backslashes), an empty file, two files with the same contents (their blocks stored once in hashed.aff4), a file named
information.turtle (pyaff4 names it by a random aff4:// URN, not by its path), a file of 1.1 MiB (an ImageStream in
plain.aff4), and an empty folder (an aff4:Folder). Three files carry an aff4:hash: report.txt's SHA-1 and MD5 and log.txt's SHA-256
right, information.turtle's MD5 wrong on purpose. Times are set here, as pyaff4's logical.py stores a file system's:
aff4:lastWritten, aff4:lastAccessed, aff4:recordChanged, aff4:birthTime, with an offset or Z; and aff4:size.

    docker run --rm -v "$PWD/tests/fixtures:/out" cdexp-pyaff4 python /out/make-aff4-logical.py
"""

import builtins
import hashlib
import io
import json
import os
import random
import tarfile
import tempfile
from datetime import datetime, timedelta, timezone

from pyaff4 import container, data_store, escaping, lexicon, rdfvalue, zip
from pyaff4.container import Version, WritableHashBasedImageContainer, WritableLogicalImageContainer

L11 = lexicon.standard11
rng = random.Random(20261024)
big = b"".join(b"line %06d of the big file, more than a zip member holds\n" % i for i in range(21000))
same = bytes(rng.getrandbits(8) for _ in range(70000))
FILES = [  # (original name, contents, times: written, accessed, changed, born)
    ("/docs/report.txt", b"the quarterly report\n" * 40, (0, 3600, 7200, -86400)),
    ("/docs/notes \u00fcber \u65e5\u672c.txt", "notes, f\u00fcr sp\u00e4ter\n".encode() * 3, (60, 60, 60, 0)),
    ("C:\\Users\\alice\\Desktop\\plan.docx", b"PK\x03\x04 not really a docx", (120, 180, None, -3600)),
    ("\\\\fileserver\\share\\list.csv", b"a,b,c\n1,2,3\n", (240, 240, None, 240)),
    ("/empty.txt", b"", (300, 300, 300, 300)),
    ("/copies/one.bin", same, (360, 360, 360, 360)),
    ("/copies/two.bin", same, (420, 420, 420, 420)),
    ("information.turtle", b"not the container's own turtle\n", (480, 480, 480, 480)),
    ("/big/log.txt", big, (540, 600, 660, 0)),
]
FOLDERS = [("/docs/empty folder", (720, 720, 720, 720))]
# Recorded hashes: report.txt's right, information.turtle's MD5 wrong on purpose (the bytes of another file)
HASHED = {"/docs/report.txt": [(rdfvalue.SHA1Hash, hashlib.sha1), (rdfvalue.MD5Hash, hashlib.md5)],
          "/big/log.txt": [(rdfvalue.SHA256Hash, hashlib.sha256)],
          "information.turtle": [(rdfvalue.MD5Hash, lambda data: hashlib.md5(b"other bytes"))]}
BASE = datetime(2021, 3, 14, 9, 26, 53, tzinfo=timezone(timedelta(hours=10)))


def when(offset):
    """A time `offset` seconds from BASE: in +10:00, or (an odd minute) in UTC with microseconds."""
    t = BASE + timedelta(seconds=offset)
    return t.astimezone(timezone.utc).replace(microsecond=123456) if (offset // 60) % 2 else t


def store_times(resolver, volume, urn, times, size):
    if size is not None:
        resolver.Set(volume, urn, rdfvalue.URN(lexicon.AFF4_STREAM_SIZE), rdfvalue.XSDInteger(size))
    for predicate, offset in zip_times(times):
        resolver.Set(volume, urn, rdfvalue.URN(predicate), rdfvalue.XSDDateTime(when(offset)))


def zip_times(times):
    predicates = (L11.lastWritten, L11.lastAccessed, L11.recordChanged, L11.birthTime)
    return [(p, t) for p, t in builtins.zip(predicates, times) if t is not None]


def create(resolver, path, kind):
    """A new writable logical container, as Container.createURN makes one (which always makes the hash-based kind)."""
    urn = rdfvalue.URN.FromFileName(path)
    resolver.Set(lexicon.transient_graph, urn, lexicon.AFF4_STREAM_WRITE_MODE, rdfvalue.XSDString("truncate"))
    version = Version(1, 1, "pyaff4")
    with zip.ZipFile.NewZipFile(resolver, version, urn) as zip_file:
        with resolver.AFF4FactoryOpen(zip_file.backing_store_urn) as backing_store:
            cls = WritableHashBasedImageContainer if kind == "hashed" else WritableLogicalImageContainer
            return cls(backing_store, zip_file, version, zip_file.urn, resolver, lexicon.standard)


def make(path, kind):
    with data_store.MemoryDataStore() as resolver:
        with create(resolver, path, kind) as volume:
            for name, data, times in FILES:
                if kind == "hashed":
                    image = volume.writeLogicalStreamHashBased(name, io.BytesIO(data), len(data))
                else:
                    image = volume.writeLogical(name, io.BytesIO(data), len(data))
                store_times(resolver, volume.urn, image, times, len(data))
                for hash_class, digest in HASHED.get(name, ()):     # aff4:hash, as Evimetry records a file's
                    resolver.Add(volume.urn, image, rdfvalue.URN(lexicon.standard.hash),
                                 hash_class(digest(data).hexdigest()))
            for name, times in FOLDERS:
                folder = volume.urn.Append(escaping.arnPathFragment_from_path(name), quote=False)
                resolver.Add(volume.urn, folder, rdfvalue.URN(lexicon.AFF4_TYPE), rdfvalue.URN(L11.FolderImage))
                resolver.Add(volume.urn, folder, rdfvalue.URN(L11.pathName), rdfvalue.XSDString(name))
                store_times(resolver, volume.urn, folder, times, None)


def read_back(path):
    """Each file image as pyaff4 reads it back: name -> size, SHA-256, times (as the turtle has them)."""
    out = {}
    with container.Container.openURNtoContainer(rdfvalue.URN.FromFileName(path)) as volume:
        for image in volume.images():
            with volume.resolver.AFF4FactoryOpen(image.urn) as fd:
                data = fd.Read(fd.Size())
            got = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            for key, predicate in (("lastWritten", L11.lastWritten), ("lastAccessed", L11.lastAccessed),
                                   ("recordChanged", L11.recordChanged), ("birthTime", L11.birthTime)):
                value = volume.resolver.Get(volume.urn, image.urn, rdfvalue.URN(predicate))
                value = value[0] if isinstance(value, list) and value else value
                if value is not None and str(value) != "None":
                    got[key] = str(value)
            out[str(image.name())] = got
    return out


def main():
    work = tempfile.mkdtemp()
    expected = {}
    for kind in ("plain", "hashed"):
        path = os.path.join(work, kind + ".aff4")
        make(path, kind)
        back = read_back(path)
        for name, data, _ in FILES:   # pyaff4 reads back what was written
            assert back[name]["sha256"] == hashlib.sha256(data).hexdigest(), (kind, name)
        expected[kind + ".aff4"] = back
    with tarfile.open("/out/aff4-logical.tar.gz", "w:gz") as tar:
        for kind in ("plain", "hashed"):
            tar.add(os.path.join(work, kind + ".aff4"), arcname=kind + ".aff4")
    with open("/out/aff4-logical.json", "w", encoding="utf-8") as fh:
        json.dump(expected, fh, indent=1, sort_keys=True, ensure_ascii=True)
        fh.write("\n")
    print(json.dumps(expected["plain.aff4"], indent=1)[:1500])


main()
