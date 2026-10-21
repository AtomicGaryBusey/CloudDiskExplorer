#!/bin/bash
# Build tests/fixtures/apfs-compressed.tar.xz (tests/test_applecompress.py): a 10 MB APFS disk image whose volume
# "CmpFix" holds files compressed as macOS compresses them (decmpfs), written the way afsctool writes them: an empty
# file, its com.apple.decmpfs attribute and resource fork, then the UF_COMPRESSED flag. The chunks are made by macOS's
# libcompression. Each chunk of lzvn-fork-junk.bin carries bytes after its LZVN end-of-stream opcode, a dozen of them
# copies of that opcode, as macOS's own files can (469 bytes in /usr/lib/dyld's first chunk). apfs-compressed.json has
# each file's SHA-256 as macOS read it (decompressing it) and as written before compression; the two must agree.
# Runs as an ordinary user on any Mac:   bash tests/fixtures/make-apfs-compressed.sh
# The committed fixture was made this way on macOS 27.0 (Apple silicon), 2026-10-20.
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
W=$(mktemp -d)
cd "$W"
hdiutil create -quiet -size 10m -fs APFS -volname CmpFix -type UDIF apfs-compressed.dmg
hdiutil attach -nobrowse -quiet apfs-compressed.dmg
python3 -I - /Volumes/CmpFix "$out/apfs-compressed.json" <<'EOF'
import ctypes, hashlib, json, os, random, stat, struct, subprocess, sys

volume, report = sys.argv[1], sys.argv[2]
libc = ctypes.CDLL(None)
libc.setxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]
comp = ctypes.CDLL("/usr/lib/libcompression.dylib")
comp.compression_encode_buffer.restype = ctypes.c_size_t
comp.compression_encode_buffer.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                                           ctypes.c_void_p, ctypes.c_int]
LZVN, LZFSE = 0x900, 0x801
EOS = b"\x06" + bytes(7)


def encode(data, algorithm):
    out = ctypes.create_string_buffer(len(data) + 4096)
    n = comp.compression_encode_buffer(out, len(out), data, len(data), None, algorithm)
    assert n, "libcompression failed"
    return out.raw[:n]


def setxattr(path, name, value):
    if libc.setxattr(path.encode(), name.encode(), value, len(value), 0, 0) != 0:
        raise OSError(ctypes.get_errno(), f"setxattr {name} on {path}")


def compressed(path, data, kind, junk=False):
    """kind: 7 LZVN in the attribute, 8 LZVN in the resource fork, 11 and 12 the same for LZFSE."""
    algorithm = LZVN if kind in (7, 8) else LZFSE
    header = b"fpmc" + struct.pack("<IQ", kind, len(data))   # "cmpf" as macOS stores it (little-endian)
    open(path, "wb").close()
    if kind in (7, 11):
        setxattr(path, "com.apple.decmpfs", header + encode(data, algorithm))
    else:
        rng = random.Random(len(data))
        chunks = []
        for i in range(0, len(data), 65536):
            chunk = encode(data[i:i + 65536], algorithm)
            if junk:   # bytes after the end of the stream, some of them copies of its end-of-stream opcode
                chunk += b"".join(rng.randbytes(rng.randrange(1, 40)) + EOS for _ in range(12)) + rng.randbytes(25)
            chunks.append(chunk)
        offsets, at = [], 4 * (len(chunks) + 1)
        for chunk in chunks:
            offsets.append(at)
            at += len(chunk)
        offsets.append(at)
        setxattr(path, "com.apple.decmpfs", header)
        setxattr(path, "com.apple.ResourceFork", struct.pack(f"<{len(offsets)}I", *offsets) + b"".join(chunks))
    os.chflags(path, stat.UF_COMPRESSED)


rng = random.Random(20261020)
def sample(n):   # text and random bytes: compressible, but not trivially
    words = [rng.randbytes(rng.randrange(2, 9)).hex() for _ in range(400)]
    return " ".join(rng.choice(words) for _ in range(n // 6)).encode()[:n]

files = {"lzvn-fork-junk.bin": (sample(200000), 8, True), "lzvn-attr.txt": (sample(1500), 7, False),
         "lzfse-fork.bin": (sample(300000), 12, False), "lzfse-attr.txt": (sample(1500), 11, False)}
result = {}
for name, (data, kind, junk) in files.items():
    path = os.path.join(volume, name)
    compressed(path, data, kind, junk)
    flags = os.stat(path).st_flags
    read = subprocess.run(["cat", path], capture_output=True, check=True).stdout   # macOS decompresses it
    result[name] = {"kind": kind, "size": len(data), "sha256": hashlib.sha256(read).hexdigest(),
                    "written_sha256": hashlib.sha256(data).hexdigest(), "compressed_flag": bool(flags & stat.UF_COMPRESSED)}
    print(name, kind, len(read), result[name]["sha256"] == result[name]["written_sha256"], result[name]["compressed_flag"])
json.dump({"volume": "CmpFix", "files": result}, open(report, "w"), indent=1)
EOF
hdiutil detach -quiet /Volumes/CmpFix
tar -cJf "$out/apfs-compressed.tar.xz" apfs-compressed.dmg
rm -rf "$W"
