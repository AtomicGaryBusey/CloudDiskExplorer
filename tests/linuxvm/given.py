"""Images of file systems no tool here makes, written to a case's disk before the VM starts: the kernel only reads them.
CramFS with direct block pointers is built here from include/uapi/linux/cramfs_fs.h; UFS and QNX are the tests' own
fixtures (other tools made them)."""

from __future__ import annotations

import gzip
import random
import struct
import zlib
from pathlib import Path

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def cramfs_direct(seed: int) -> bytes:
    """A root folder of files whose blocks are placed every way the format has, one or more kinds to a file."""
    rng = random.Random(f"cramfs-direct:{seed}")
    count = rng.randint(1, 30)
    names = sorted({(f"f{rng.randint(0, 9999)}" + "x" * rng.randint(0, 40)).encode() for _ in range(count)})
    padded = [n + bytes(-len(n) % 4) for n in names]
    folder = sum(12 + len(n) for n in padded)
    data = bytearray(76 + folder)
    at = 76
    for name in padded:
        data += bytes(-len(data) % 4)
        whole = rng.random() < .3
        blocks = rng.randint(1, 12)
        size = blocks * 4096 - (0 if whole else rng.randint(1, 4095))
        table = len(data)
        data += bytes(4 * blocks)
        kinds = rng.choice([["zlib"], ["direct"], ["direct-stored"], ["zlib", "direct", "direct-stored", "stored", "hole"]])
        for i in range(blocks):
            n = min(4096, size - i * 4096)
            body = rng.randbytes(n) if rng.random() < .4 else (b"%d," % rng.randint(0, 99999) * 2000)[:n]
            how = rng.choice(kinds)
            if how == "stored" and (len(body) < 4096 and i < blocks - 1):
                how = "zlib"
            if how == "direct-stored" and i == blocks - 1 and n == 4096:
                how = "direct"                      # Linux reads zeros there; cdexp refuses it, and says so
            if how.startswith("direct"):
                data += rng.randbytes(-len(data) % 4 + 4 * rng.randint(0, 5))
                pointer = 0x40000000 | len(data) // 4
                if how == "direct":
                    raw = zlib.compress(body)
                    data += struct.pack("<H", len(raw)) + raw
                else:
                    pointer |= 0x80000000
                    data += body
            else:
                data += {"zlib": zlib.compress(body), "stored": body, "hole": b""}[how]
                pointer = len(data) | (0x80000000 if how == "stored" else 0)
            struct.pack_into("<I", data, table + 4 * i, pointer)
        mode = rng.choice([0o100644, 0o100755, 0o100000])
        struct.pack_into("<III", data, at, mode | rng.randint(0, 65535) << 16, size | rng.randint(0, 255) << 24,
                         len(name) // 4 | table // 4 << 6)
        data[at + 12:at + 12 + len(name)] = name
        at += 12 + len(name)
    data += bytes(-len(data) % 4096)
    data[:16] = struct.pack("<IIII", 0x28CD3D45, len(data), 0x803, 0)
    data[16:32] = b"Compressed ROMFS"
    data[32:48] = struct.pack("<IIII", 0, 0, len(data) // 4096, len(names) + 1)
    data[64:76] = struct.pack("<III", 0o40755, folder, 76 // 4 << 6)
    struct.pack_into("<I", data, 32, zlib.crc32(bytes(data)))
    return bytes(data)


def _fixture(name: str) -> bytes:
    return gzip.decompress((FIXTURES / name).read_bytes())


def ufs(seed: int) -> bytes:
    """UFS1 as it is; UFS2 with its superblock (1,376 bytes) also at 64 KiB, the only place Linux looks for it, where
    NetBSD's makefs puts it at 8 KiB on so small a volume. What lay there is lost to both readers alike."""
    image = bytearray(_fixture(("ufs1.img.gz", "ufs2.img.gz", "ufs1-groups.img.gz", "ufs2-groups.img.gz")[seed % 4]))
    if seed % 2:
        image[65536:65536 + 1376] = image[8192:8192 + 1376]
        struct.pack_into("<q", image, 65536 + 1000, 65536)          # fs_sblockloc
        image[8192:8192 + 1376] = bytes(1376)
    return bytes(image)


def f2fs_cluster(seed: int) -> bytes:
    """F2FS with one compressed cluster of /c/text.txt damaged: its blocks zeros (as a trimmed one's), its length cut
    or 0, or a byte of its data changed."""
    import io

    from cdexp.f2fs import BLOCK, F2fsFS, _Cluster

    rng = random.Random(f"f2fs-cluster:{seed}")
    image = bytearray(_fixture(f"f2fs-compressed-{('lz4', 'lzo', 'lzorle', 'zstd')[seed % 4]}.img.gz"))
    fs = F2fsFS(io.BytesIO(bytes(image)))
    entry = next(e for e in fs.entries() if e.path == "/c/text.txt")
    blocks = rng.choice([p[3].blocks for p in fs._pieces(entry.ref, entry.size) if isinstance(p[3], _Cluster)])
    at = blocks[0] * BLOCK
    length, = struct.unpack_from("<I", image, at)
    how = seed // 4 % 4
    if how == 0:
        for block in blocks:
            image[block * BLOCK:(block + 1) * BLOCK] = bytes(BLOCK)
    elif how == 3:
        image[at + 24 + rng.randrange(min(length, BLOCK - 24))] ^= 1 << rng.randrange(8)
    else:
        struct.pack_into("<I", image, at, 0 if how == 1 else rng.randrange(1, length))
    return bytes(image)


def qnx4(seed: int) -> bytes:
    return _fixture("qnx4.bin.gz")


def qnx6(seed: int) -> bytes:
    """Little- and big-endian. Seeds 2 and 3 have the newer superblock (the second) written over the first too."""
    image = bytearray(_fixture(("qnx6-le.bin.gz", "qnx6-be.bin.gz")[seed % 2]))
    if seed & 2:
        image[8192:8192 + 512] = image[520192:520192 + 512]
    return bytes(image)
