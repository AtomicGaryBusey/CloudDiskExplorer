"""MD5 and SHA-1 in cdexp identify data (export rows, hash sets, the hashes an image recorded): they are passed
usedforsecurity=False, so a FIPS-enforcing Python still computes them and a reader sees they are not relied on for
security (the post-quantum evidence review, 2026-12-11). The only ones left are a format's own key derivation, which
is listed here: a new MD5 or SHA-1 elsewhere must say which it is."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "cdexp"
CALL = re.compile(r"(?:hashlib|bulkhash)\.(?:md5|sha1|new)\(")
# a format's key derivation or its key check: the format chose the algorithm (WinZip and PKWARE archives, Apple
# disk images' key check, AD1's password hash), and a FIPS host refuses it, as it should
# (LUKS: the header's checksum, SHA-256 or SHA-512 alone, and the digest size of the hash a key slot names)
FORMAT_CRYPTO = {("archive/crypto.py", 4), ("applecrypt.py", 1), ("ad1.py", 1), ("luksfix.py", 2)}
# hashlib.new("sha512_256") (ZFS), and a timestamp token's digest, whose name only tsp.DIGESTS gives (SHA-2 alone):
# not MD5 or SHA-1
# bulkhash.new() hands its caller's usedforsecurity on, and its callers are looked at here
OTHER = {("zfs/blkptr.py", 1), ("bulkhash.py", 1), ("tsp.py", 2)}     # tsp.py: the token's digest and its ESS v2 hash, SHA-2 both


def test_every_md5_and_sha1_that_identifies_data_says_it_is_not_for_security():
    unmarked: dict = {}
    for path in ROOT.rglob("*.py"):
        for line in path.read_text(encoding="utf-8").splitlines():
            missing = len(CALL.findall(line)) - line.count("usedforsecurity=False")    # per call, not per line
            if missing > 0:
                key = path.relative_to(ROOT).as_posix()
                unmarked[key] = unmarked.get(key, 0) + missing
    assert set(unmarked.items()) == FORMAT_CRYPTO | OTHER, unmarked


def test_the_marked_constructions_compute_as_before():
    import hashlib

    assert hashlib.new("md5", b"abc", usedforsecurity=False).hexdigest() == "900150983cd24fb0d6963f7d28e17f72"
    assert hashlib.sha1(b"abc", usedforsecurity=False).hexdigest() == "a9993e364706816aba3e25717850c26c9cd0d89d"


def test_the_timestamp_digest_is_only_ever_sha2():
    """tsp.py's hashlib.new(dalg, ...) is listed in OTHER: dalg comes from tsp.DIGESTS alone, so it must hold SHA-2 only
    (the x64 candidate run of 5c66cea5, 2026-12-11, found the call unlisted)."""
    from cdexp import tsp

    assert set(tsp.DIGESTS.values()) <= {"sha256", "sha384", "sha512"}
    # the ESS signing-certificate hash too: v2's algorithm from DIGESTS or SHA-256, and v1 (SHA-1) never computed
    # (Windows ARM64's evening run of 3885abf2 found a SHA-1 use there)
    import inspect

    source = inspect.getsource(tsp._ess_binds)
    assert "sha1" not in source.replace("SHA-1", "") and '"sha256"' in source
