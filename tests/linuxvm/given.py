"""Images of file systems no tool here makes, written to a case's disk before the VM starts: the kernel only reads them.
CramFS with direct block pointers is built here from include/uapi/linux/cramfs_fs.h; UFS and QNX are the tests' own
fixtures (other tools made them)."""

from __future__ import annotations

import gzip
import io
import lzma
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


# -- ext journals -----------------------------------------------------------------------------------------------------

JOURNAL_MODES = ("none", "v1", "v2", "v3")          # which checksums: none, journal_checksum, csum v2, csum v3
JOURNAL_DAMAGE = ("", "descriptor", "copy", "commit", "revoke", "descriptor stale", "commit stale", "no commit",
                  "commit tail", "commit pad",
                  "superblock", "random")


def crc32c(data: bytes, crc: int = 0xFFFFFFFF) -> int:
    from dissect.util import crc32c as native

    return native.crc32c(data, crc ^ 0xFFFFFFFF) ^ 0xFFFFFFFF


def crc32_be(data: bytes, crc: int = 0xFFFFFFFF) -> int:
    for byte in data:
        crc ^= byte << 24
        for _ in range(8):
            crc = (crc << 1 ^ (0x04C11DB7 if crc >> 31 else 0)) & 0xFFFFFFFF
    return crc


def journal_blocks(transactions, mode, first, last, start, sequence, wide=False, asynchronous=False, damage="", hit=-1,
                   per=6, times=None):
    """(the journal superblock, {journal block: its bytes}) of `transactions`, [({volume block: data}, [revoked])],
    as jbd2 writes them (fs/jbd2/commit.c), from block `start` of the ring [first, last). `damage`: what is wrong in
    transaction `hit`: one byte of a block its checksum covers; "... stale": and its time is before the last one's."""
    uuid = b"journal of cdexp"
    seed = crc32c(uuid) if mode in ("v2", "v3") else 0
    csum, out, at = mode in ("v2", "v3"), {}, start
    hit %= len(transactions)

    def put(data):
        nonlocal at
        out[at] = data
        at = first if at + 1 == last else at + 1

    def seal(raw):                      # a descriptor's or revoke block's tail
        raw = raw.ljust(1024, b"\0")
        return raw[:-4] + struct.pack(">I", crc32c(raw[:-4] + bytes(4), seed)) if csum else raw

    def spoil(raw, where):
        return raw[:where] + bytes([raw[where] ^ 0x55]) + raw[where + 1:]
    for n, (blocks, revoked) in enumerate(transactions):
        number, crc = (sequence + n) & 0xFFFFFFFF, 0xFFFFFFFF
        bad = damage.split()[0] if damage and n == hit else ""
        items = sorted(blocks.items())
        for i in range(0, len(items), per):
            part, body, copies = items[i:i + per], b"", []
            for k, (block, data) in enumerate(part):
                flags = (2 if k else 0) | (8 if k == len(part) - 1 else 0)
                if data[:4] == struct.pack(">I", 0xC03B3998):
                    flags, data = flags | 1, bytes(4) + data[4:]
                check = crc32c(data, crc32c(struct.pack(">I", number), seed)) if csum else 0
                if mode == "v3":
                    body += struct.pack(">IIII", block & 0xFFFFFFFF, flags, block >> 32, check)
                else:
                    body += struct.pack(">IHH", block & 0xFFFFFFFF, check & 0xFFFF, flags)
                    body += struct.pack(">I", block >> 32) if wide else b""
                    body += b"\0\0" if mode == "v2" else b""
                body += b"" if k else uuid
                copies.append(data)
            raw = seal(struct.pack(">III", 0xC03B3998, 1, number) + body)
            crc = crc32_be(raw, crc) if mode == "v1" else crc
            put(spoil(raw, 700) if bad == "descriptor" and not i else raw)
            for k, data in enumerate(copies):
                crc = crc32_be(data, crc) if mode == "v1" else crc
                put(spoil(data, 900) if bad == "copy" and not i and not k else data)
        if revoked:
            form = ">Q" if wide else ">I"
            body = b"".join(struct.pack(form, b) for b in revoked)
            raw = seal(struct.pack(">IIII", 0xC03B3998, 5, number, 16 + len(body)) + body)
            put(spoil(raw, 800) if bad == "revoke" else raw)
        if bad == "no":
            break
        when = (times or {}).get(n, 1_790_000_000 + n - (1000 if n == hit and "stale" in damage else 0))
        kind = struct.pack(">BB2xI", 1, 4, crc) if mode == "v1" else bytes(8)
        raw = (struct.pack(">III", 0xC03B3998, 2, number) + kind).ljust(48, b"\0") + struct.pack(">QI", when, n)
        raw = raw.ljust(1024, b"\0")
        if csum:
            raw = raw[:16] + struct.pack(">I", crc32c(raw, seed)) + raw[20:]
        where = {"tail": 900, "pad": 62}.get(damage.rpartition(" ")[2], 57) if csum else 17
        put(spoil(raw, where) if bad == "commit" else raw)
    incompat = 1 | (2 if wide else 0) | (4 if asynchronous else 0) | {"v2": 8, "v3": 0x10}.get(mode, 0)
    sb = struct.pack(">IIIIIIIII", 0xC03B3998, 4, 0, 1024, last, first, sequence, start, 0)
    sb += struct.pack(">III", 1 if mode == "v1" else 0, incompat, 0) + uuid + struct.pack(">I", 1)
    sb = sb.ljust(0x50, b"\0") + bytes([4 if csum else 0])
    sb = sb.ljust(1024, b"\0")
    if csum:
        sb = sb[:0xFC] + struct.pack(">I", crc32c(sb)) + sb[0x100:]
    return (spoil(sb, 0x130) if damage == "superblock" else sb), out


def logged(data) -> tuple[list, list]:
    """([({volume block: its copy}, [revoked block])], the runs of the journal) of an ext image not unmounted."""
    from cdexp import disk, replayed

    _, fs = disk.detect_filesystem(io.BytesIO(data))
    runs = fs.get_inode(fs.sb.s_journal_inum).dataruns()
    log, out = replayed._Log(replayed._Blocks(fs.fh, runs, fs.block_size, fs.block_count)), []
    for _, descriptors, revokes in replayed._scan(log)[0]:
        copies = {}
        for at in descriptors:
            for block, position, flags, _ in log.tags(at, log.block(at)):
                copies[block] = (struct.pack(">I", 0xC03B3998) if flags & 1 else b"") + \
                    log.block(position)[4 if flags & 1 else 0:]
        out.append((copies, [b for at in revokes for b in log._revoked(log.block(at))]))
    return out, runs


def two_transactions(data) -> tuple[list, list]:
    """logged() of kernel-ext4-cut, whose second transaction is empty: the first with other contents of one file, which
    the second has as they were. So each state in between is a sound volume, and tells how far a replay went."""
    (first, _), runs = logged(data)[0][0], logged(data)[1]
    contents = {b: c for b, c in first.items() if c[:5] == b"over " or b in (7176, 7177)}
    assert len(contents) == 3
    return [(first | {b: c.replace(b"over", b"once") for b, c in contents.items()}, []), (contents, [])], runs


def ext_journal(seed: int) -> bytes:
    """kernel-ext4-cut with its two transactions written anew, each kind of checksum and of damage by turns, the log
    laid over the ring's end on some; "random": a few bytes of the log changed at random."""
    chance = random.Random(f"ext-journal:{seed}")
    data = bytearray(lzma.decompress((FIXTURES / "kernel-ext4-cut.img.xz").read_bytes()))
    transactions, runs = two_transactions(data)
    mode, damage = JOURNAL_MODES[seed % 4], JOURNAL_DAMAGE[seed // 4 % len(JOURNAL_DAMAGE)]
    if chance.random() < .4:                            # the first one's copies once more: seen if replayed or not
        transactions.append((dict(transactions[0][0]), []))
    place = [b for start, count in runs for b in range(start, start + count)]
    for block in place:
        data[block * 1024:(block + 1) * 1024] = bytes(1024)
    if chance.random() < .5:                            # one revoked, and logged again or not
        block = chance.choice(sorted(transactions[0][0]))
        transactions[1][1].append(block)
        if chance.random() < .5:
            transactions[1][0].pop(block, None)
    start = chance.choice([1, chance.randrange(1, len(place)), len(place) - chance.randrange(1, 12)])
    sb, blocks = journal_blocks(transactions, mode, 1, len(place), start, chance.choice([9, 0xFFFFFFFF, chance.getrandbits(32)]),
                                wide=chance.random() < .5, asynchronous=chance.random() < .3,
                                damage="" if damage == "random" else damage, hit=chance.randrange(len(transactions)))
    for number, raw in {0: sb, **blocks}.items():
        data[place[number] * 1024:(place[number] + 1) * 1024] = raw
    for _ in range(chance.choice([1, 1, 2, 5]) if damage == "random" else 0):
        block = place[chance.choice([0, *blocks, *blocks])]
        data[block * 1024 + chance.choice([chance.randrange(80), chance.randrange(1024)])] = chance.randrange(256)
    return bytes(data)
