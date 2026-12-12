"""ZFS dRAID's permutation maps, read from the examiner's own OpenZFS (docs/design/zfs-draid.md; the owner's decision of
2026-12-12). cdexp ships no copy of OpenZFS's table of seeds (it is CDDL-1.0): it finds the table in an installed
libzpool or zfs.ko by its shape, and a map is used only after it regenerates to the checksum the table gives it.

A map, for a child count, is `nperms` rows, each a permutation of the children: a Fisher-Yates shuffle (from the last
place down) of the row before, the identity first, drawing from xoroshiro128++ seeded with OpenZFS's universal seed and
the map's own. Its checksum is the first word of the Fletcher-4 sum of the rows' bytes. Written from that description
and checked on all 254 maps of OpenZFS 2.2.2's table (Ubuntu 24.04's libzpool, 2026-12-12)."""

from __future__ import annotations

import glob
import os
import platform
import struct

UNIVERSAL_SEED = 0xd7a1d5eed
RECORD = 40                       # child count, rows, seed, checksum, a pointer: five 64-bit words
FIRST, LAST = 2, 255              # the child counts a table covers
MIN_RECORDS = 30                  # records in a row before a match is taken as the table
MAX_FILE = 256 << 20              # bytes of a binary read to look for it
MASK = (1 << 64) - 1
ENV = "CDEXP_ZFS_DRAID_MAPS"


class DraidError(Exception):
    pass


def rows_for(children: int) -> int:
    """How many permutation rows OpenZFS's map has for `children` (256 up to 31, 512 from 32)."""
    return 256 if children < 32 else 512


def generate(children: int, nperms: int, seed: int) -> bytes:
    """The map's rows, `children` bytes each."""
    s0, s1 = UNIVERSAL_SEED, seed & MASK
    row = list(range(children))
    out = bytearray()
    for _ in range(nperms):
        for k in range(children - 1, 0, -1):
            total = (s0 + s1) & MASK
            value = ((((total << 17) | (total >> 47)) & MASK) + s0) & MASK      # xoroshiro128++
            t = s1 ^ s0
            s0 = (((s0 << 49) | (s0 >> 15)) & MASK) ^ t ^ ((t << 21) & MASK)
            s1 = ((t << 28) | (t >> 36)) & MASK
            j = value % (k + 1)
            row[k], row[j] = row[j], row[k]
        out += bytes(row)
    return bytes(out)


def checksum(perms: bytes) -> int:
    from .blkptr import fletcher4

    return fletcher4(perms, True)[0]


def find_table(data: bytes) -> dict | None:
    """{children: (nperms, seed, checksum)} of the table in `data` (either byte order), or None. Records are taken only
    in an unbroken run from 2 children, each with the row count OpenZFS gives that count."""
    for order in "<>":
        start = struct.pack(order + "QQ", FIRST, rows_for(FIRST))
        at = data.find(start)
        while at != -1:
            table = {}
            while at + RECORD * (len(table) + 1) <= len(data):
                children, nperms, seed, check, _ = struct.unpack_from(order + "5Q", data, at + RECORD * len(table))
                if children != FIRST + len(table) or children > LAST or nperms != rows_for(children):
                    break
                table[children] = (nperms, seed, check)
            if len(table) >= MIN_RECORDS:
                return table
            at = data.find(start, at + 1)
    return None


def _read(path: str) -> bytes:
    """A binary's bytes, through its compression for a kernel module (.zst, .xz, .gz)."""
    with open(path, "rb") as fh:
        raw = fh.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise DraidError(f"{path}: over {MAX_FILE >> 20} MiB, not read for dRAID maps")
    if path.endswith(".xz"):
        import lzma

        return lzma.decompress(raw)[:MAX_FILE]
    if path.endswith(".gz"):
        import gzip

        return gzip.decompress(raw)[:MAX_FILE]
    if path.endswith(".zst"):
        try:
            from compression import zstd as module            # Python 3.14
            return module.decompress(raw)[:MAX_FILE]
        except ImportError:
            import zstandard

            return zstandard.ZstdDecompressor().decompressobj().decompress(raw)[:MAX_FILE]
    return raw


def candidates() -> list[str]:
    """Where an installed OpenZFS keeps the table, in the order looked: the file CDEXP_ZFS_DRAID_MAPS names, the
    userland library, then the kernel module."""
    found = []
    named = os.environ.get(ENV)
    if named:
        return [named]
    for pattern in ("/usr/lib/*/libzpool.so*", "/usr/lib/libzpool.so*", "/usr/lib64/libzpool.so*",
                    "/lib/*/libzpool.so*", "/usr/local/lib/libzpool.so*", "/usr/local/zfs/lib/libzpool*.dylib",
                    "/usr/local/lib/libzpool*.dylib", "/opt/homebrew/lib/libzpool*.dylib",
                    f"/lib/modules/{platform.release()}/**/zfs.ko*", "/boot/kernel/zfs.ko",
                    "/boot/modules/openzfs.ko", "/Library/Extensions/zfs.kext/Contents/MacOS/zfs"):
        found += sorted(p for p in glob.glob(pattern, recursive=True) if os.path.isfile(p) and p not in found)
    return found


_loaded: dict = {}


def table() -> tuple[dict, str]:
    """(the table, the file it was read from), from the first candidate holding one; DraidError where none does."""
    if "table" in _loaded:
        return _loaded["table"]
    looked = candidates()
    for path in looked:
        try:
            found = find_table(_read(path))
        except (OSError, ValueError, DraidError, EOFError) as exc:
            if os.environ.get(ENV):
                raise DraidError(f"{ENV}={path}: {exc}") from None
            continue
        if found:
            _loaded["table"] = (found, path)
            return _loaded["table"]
    where = ", ".join(looked) if looked else "no installed OpenZFS library or kernel module"
    raise DraidError(f"dRAID needs OpenZFS's permutation maps, read from an installed OpenZFS (none found in {where}): "
                     f"install OpenZFS, or name a libzpool or zfs.ko with {ENV}")


def maps_found() -> bool:
    """Whether a table can be found here (CDEXP_ZFS_DRAID_MAPS, or an installed OpenZFS), without keeping it: for the
    tests' skip, so the dRAID pool tests run wherever the maps are, not only where the variable names them (the Linux
    ARM64 session's tier 2 of stable-20261212: its own zfs.ko.zst was found, yet the tests skipped)."""
    kept = dict(_loaded)
    try:
        table()
        return True
    except DraidError:
        return False
    finally:
        _loaded.clear()
        _loaded.update(kept)


def permutations(children: int) -> tuple[bytes, int, str]:
    """(the map's rows, how many, the file its seed was read from) for a dRAID vdev of `children`, regenerated and
    checked against the table's checksum: a map that does not check out is never used."""
    found, path = table()
    if children not in found:
        raise DraidError(f"{path}: its dRAID table has no map for {children} children")
    nperms, seed, check = found[children]
    perms = generate(children, nperms, seed)
    if checksum(perms) != check:
        raise DraidError(f"{path}: the dRAID map for {children} children does not regenerate to its checksum: not "
                         f"OpenZFS's table, or a version whose maps differ; no dRAID is read")
    return perms, nperms, path


def check_table(found: dict) -> list[int]:
    """The child counts whose maps do not regenerate to their checksums (all 254: about 7 s)."""
    return [c for c, (nperms, seed, check) in sorted(found.items()) if checksum(generate(c, nperms, seed)) != check]
