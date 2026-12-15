"""ZFS native encryption: a dataset's master key from its passphrase, and its blocks decrypted (research backlog Z-6).

A dataset with encryption has a DSL Crypto Key object (its DSL directory's ZAP names it, `com.datto:crypto_key_obj`):
the master key (32 bytes) and HMAC key (64) wrapped with AES-GCM under the wrapping key, with DSL_CRYPTO_IV, _MAC,
_GUID, _SUITE and _VERSION, and for a passphrase its pbkdf2salt and pbkdf2iters. The wrapping key is PBKDF2-HMAC-SHA1
of the passphrase over the salt's 8 little-endian bytes; the authenticated data is the GUID, suite and version as
little-endian 64-bit words (the GUID alone for version 0). A wrong passphrase fails that tag, and is said so.

A block pointer with the crypt bit is one of three kinds. A level-0 block of an encrypted object type (file data,
directories, the master node, system attributes, dnodes, ...) holds ciphertext: its third DVA's words are its 8-byte
salt and the first 8 bytes of its IV, the upper half of its fill count the IV's last 4, and checksum words 2 and 3 its
GCM tag. Its key is HKDF-SHA512 of the master key with no salt and the block's salt as `info`. Other level-0 blocks
(the object set itself) are only authenticated, and indirect blocks are stored as they are; for all three the checksum
is its first two words. Compression is applied before encryption, so a block is decrypted, then decompressed.

A dnode block is encrypted in part: only the bonus area of each dnode whose bonus type is an encrypted one, taken in
order as one stream; the rest of each dnode is authenticated data (its core with non-portable fields cleared, its
block pointers by their portable properties and MACs, any bonus area not encrypted), rebuilt here as OpenZFS builds
it, so the block's GCM tag is checked over all of it (the commit review of d1a48120: a counter-mode reading left
attributes unauthenticated). A block whose tag fails is refused, never given.

Sources: OpenZFS's design as its headers and comments describe it (zio_crypt.h, dsl_crypt.c's key layout, dmu.c's
table of encrypted types); no code taken.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

from .blkptr import BlockError

# zio_encrypt: 0 inherit, 1 on, 2 off, then the suites
SUITES = {3: ("aes-128-ccm", 16), 4: ("aes-192-ccm", 24), 5: ("aes-256-ccm", 32), 6: ("aes-128-gcm", 16),
          7: ("aes-192-gcm", 24), 8: ("aes-256-gcm", 32)}
# The types written encrypted (dmu.c's dmu_ot[], ot_encrypt): the intent log, dnodes, znodes, ACLs, file and
# directory contents, the unlinked set, zvol data, FUIDs, system attributes and their tables. Checked on tank2/enc:
# 10, 19, 20, 22, 45, 46, 47 hold ciphertext; the ZPL master node (21) is only authenticated (its third DVA is a
# DVA, its IV words zero), which a first table here had wrong. The rest are from the format's description.
LEGACY_ENCRYPTED = frozenset({9, 10, 17, 18, 19, 20, 22, 23, 24, 33, 34, 35, 36, 44, 45, 46, 47})
NEWTYPE, NEWTYPE_ENCRYPTED = 0x80, 0x20
DNODE_TYPE = 10
# PBKDF2 iterations a key object may ask for: OpenZFS writes 350,000 by default (zfs create's minimum 100,000), and
# the count is the evidence's to say, so a dearer one is refused, not run (the commit review of 2d0155af)
WRAPPING_ITERATIONS_MAX = 10_000_000
_UNWRAPPED: dict = {}       # (key object's entries, passphrase) digest -> DatasetKey: a listing re-opens a dataset often
_UNWRAPPED_MAX = 32


class KeyError_(ValueError):
    """The passphrase does not open the key (its tag fails), or the key object is not one this reads."""


def _aead(suite: int, key: bytes):
    """The AEAD a suite names, its 12-byte IV and 16-byte tag as ZFS uses them: AES-GCM, or AES-CCM."""
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM

    return AESGCM(key) if SUITES[suite][0].endswith("gcm") else AESCCM(key, tag_length=16)


def is_encrypted_type(kind: int) -> bool:
    return bool(kind & NEWTYPE_ENCRYPTED) if kind & NEWTYPE else kind in LEGACY_ENCRYPTED


@dataclass
class DatasetKey:
    master: bytes
    hmac: bytes
    guid: int
    suite: int
    version: int = 1

    def block_key(self, salt: bytes) -> bytes:
        """HKDF-SHA512 (RFC 5869) of the master key, no salt, the block's salt as info: the block's AES key."""
        import hmac as hm

        prk = hm.new(bytes(64), self.master, hashlib.sha512).digest()
        return hm.new(prk, salt + b"\x01", hashlib.sha512).digest()[:len(self.master)]


def _u64(value) -> int:
    if not isinstance(value, int):
        raise KeyError_("a key field that is not a number")
    return value & ((1 << 64) - 1)


def _bytes(value, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise KeyError_(f"the key object's {name} is not a byte array")
    return bytes(value)


def unwrap(key_zap: dict, passphrase: bytes) -> DatasetKey:
    """The master and HMAC keys, from the DSL Crypto Key object's entries and the passphrase."""
    from cryptography.exceptions import InvalidTag

    suite = _u64(key_zap.get("DSL_CRYPTO_SUITE"))
    if suite not in SUITES:
        raise KeyError_(f"encryption suite {suite} is not one this reads")
    name, length = SUITES[suite]
    keyformat = _u64(key_zap.get("keyformat", 0))
    if keyformat not in KEYFORMATS:
        raise KeyError_(f"key format {keyformat} is not one ZFS writes")
    if keyformat == 3:
        iterations = _u64(key_zap.get("pbkdf2iters"))
        if not 1 <= iterations <= WRAPPING_ITERATIONS_MAX:
            raise KeyError_(f"{iterations} PBKDF2 iterations: more than this runs ({WRAPPING_ITERATIONS_MAX:,}), "
                            f"not tried")
        salt = struct.pack("<Q", _u64(key_zap.get("pbkdf2salt")))
    guid, version = _u64(key_zap.get("DSL_CRYPTO_GUID")), _u64(key_zap.get("DSL_CRYPTO_VERSION", 0))
    master = _bytes(key_zap.get("DSL_CRYPTO_MASTER_KEY_1"), "master key")
    hmac_key = _bytes(key_zap.get("DSL_CRYPTO_HMAC_KEY_1"), "HMAC key")
    iv, mac = _bytes(key_zap.get("DSL_CRYPTO_IV"), "IV"), _bytes(key_zap.get("DSL_CRYPTO_MAC"), "MAC")
    if version != 1:
        raise KeyError_(f"a key of version {version} (OpenZFS's earliest encryption): not read yet")
    if len(master) != length or len(hmac_key) != 64 or len(iv) != 12 or len(mac) != 16:
        raise KeyError_("the wrapped key's parts are not the sizes the suite gives")
    memo = hashlib.sha256(repr(sorted((k, v) for k, v in key_zap.items() if isinstance(v, (int, bytes)))).encode()
                          + b"\0" + passphrase).digest()
    if memo in _UNWRAPPED:
        return _UNWRAPPED[memo]
    if keyformat == 3:
        wrapping = hashlib.pbkdf2_hmac("sha1", passphrase, salt, iterations, 32)[:length]
    else:
        wrapping = _key_file(keyformat, passphrase)[:length]
    aad = struct.pack("<Q", guid) if version == 0 else struct.pack("<QQQ", guid, suite, version)
    try:
        plain = _aead(suite, wrapping).decrypt(iv, master + hmac_key + mac, aad)
    except InvalidTag:
        what = "passphrase" if keyformat == 3 else "key"
        raise KeyError_(f"the {what} does not open this dataset's key") from None
    key = DatasetKey(plain[:length], plain[length:], guid, suite, version)
    if len(_UNWRAPPED) >= _UNWRAPPED_MAX:
        _UNWRAPPED.clear()
    _UNWRAPPED[memo] = key
    return key


# The tree of pointers, authenticated (zio_crypt.c's scheme, each rule checked on tank2/enc): the object set by two
# HMAC-SHA512s with the dataset's HMAC key (the portable one over its type, as a big-endian word, an empty set of
# portable flags and the meta-dnode; the local one over its flags and the accounting dnodes); each indirect block by a
# SHA-512 over its children as they are authenticated (holes as zeros), whose first 16 bytes are the MAC in the
# pointer above it; each authenticated level-0 block by an HMAC-SHA512 of what is stored. A dnode, for these, is its
# core with non-portable fields cleared, then its block pointers and spill pointer as _bp_auth gives them.
OBJSET_SIZES = (1024, 2048, 4096)


def _dnode_auth(raw: bytes) -> bytes:
    core = bytearray(raw[:64])
    core[7] &= 4
    core[24:32] = bytes(8)
    nblkptr, flags = raw[3], raw[7]
    out = bytes(core) + b"".join(_bp_auth(raw[64 + 128 * j:192 + 128 * j], True) for j in range(min(nblkptr, 3)))
    if flags & 4:
        out += _bp_auth(raw[384:512], True)
    return out


def objset_macs_hold(key: DatasetKey, block: bytes) -> bool:
    """Whether an object set's portable MAC, and its local MAC where one is kept, are its own (little-endian)."""
    import hmac as hm

    if len(block) < 1024:
        return False
    os_type, flags = struct.unpack_from("<QQ", block, 704)
    portable, local = block[720:752], block[752:784]
    body = struct.pack(">Q", os_type) + bytes(8) + _dnode_auth(block[:512])
    if not hm.compare_digest(hm.new(key.hmac, body, hashlib.sha512).digest()[:32], portable):
        return False
    accounting = [block[at:at + 512] for at in (1024, 1536, 2048) if len(block) >= at + 512]
    if not flags & 1 or not any(d[0] for d in accounting):
        return local == bytes(32)
    body = struct.pack("<Q", flags) + b"".join(_dnode_auth(d) for d in accounting if d[0])
    return hm.compare_digest(hm.new(key.hmac, body, hashlib.sha512).digest()[:32], local)


def indirect_mac(block: bytes) -> bytes:
    """The MAC an indirect block's pointer keeps of it: SHA-512 over its children as authenticated, first 16 bytes."""
    return hashlib.sha512(b"".join(_bp_auth(block[i:i + 128], True)
                                   for i in range(0, len(block) - 127, 128))).digest()[:16]


def block_hmac(key: DatasetKey, stored: bytes) -> bytes:
    """An authenticated (not encrypted) level-0 block's MAC: HMAC-SHA512 of its stored bytes, first 16."""
    import hmac as hm

    return hm.new(key.hmac, stored, hashlib.sha512).digest()[:16]


KEYFORMATS = {1: "raw", 2: "hex", 3: "passphrase"}


def keyformat_of(key_zap: dict) -> str:
    value = key_zap.get("keyformat", 0)
    return KEYFORMATS.get(value, f"format {value}") if isinstance(value, int) else "unknown"


def _key_file(keyformat: int, secret: bytes) -> bytes:
    """A raw key file's 32 bytes, or a hex key file's 64 hexadecimal characters (a line end allowed), as ZFS reads
    keylocation=file:// for keyformat=raw and keyformat=hex."""
    if keyformat == 2:
        text = secret.decode("ascii", "replace").strip()
        if len(text) != 64:
            raise KeyError_("a hex key is 64 hexadecimal characters")
        try:
            return bytes.fromhex(text)
        except ValueError:
            raise KeyError_("a hex key is 64 hexadecimal characters") from None
    if len(secret) != 32:
        raise KeyError_("a raw key is 32 bytes")
    return secret


def params(raw: bytes, little: bool) -> tuple[bytes, bytes, bytes]:
    """(salt, IV, tag) of an encrypted block pointer, as stored (its raw 128 bytes)."""
    fill = int.from_bytes(raw[88:96], "little" if little else "big")
    iv_tail = (fill >> 32).to_bytes(4, "little" if little else "big")
    return raw[32:40], raw[40:48] + iv_tail, raw[112:128]


def decrypt(key: DatasetKey, raw_bp: bytes, little: bool, kind: int, data: bytes) -> bytes:
    """A level-0 block of an encrypted type, decrypted (its tag checked; a dnode block's bonus areas only)."""
    from cryptography.exceptions import InvalidTag

    salt, iv, tag = params(raw_bp, little)
    block_key = key.block_key(salt)
    if kind == DNODE_TYPE:
        return _dnode_block(block_key, iv, tag, data, little, key.suite)
    try:
        return _aead(key.suite, block_key).decrypt(iv, data + tag, None)
    except InvalidTag:
        raise BlockError("an encrypted block's tag does not hold (damaged, or not this dataset's key)") from None


def _bp_auth(raw: bytes, little: bool) -> bytes:
    """A block pointer as a dnode block's authenticated data holds it (blkptr_auth_buf_t, version 1): its blk_prop
    with the non-portable fields cleared, little-endian, then its MAC, then 8 zero bytes. A hole is all zero."""
    e = "<" if little else ">"
    words = struct.unpack_from(e + "16Q", raw)
    hole = words[0] == 0 and words[1] == 0
    if hole:
        return bytes(32)
    prop = words[6]
    prop &= ~(1 << 62)                          # dedup
    prop &= ~(0xFF << 40)                       # checksum
    if prop >> 56 & 0x1F:                       # above level 0: byte order, compression and psize cleared
        prop &= ~(1 << 63)
        prop &= ~(0x7F << 32)
        prop &= ~(0xFFFF << 16)
    mac = raw[112:128] if little else struct.pack("<QQ", words[14], words[15])
    return struct.pack("<Q", prop) + mac + bytes(8)


def bonus_room(slots: int, nblkptr: int, flags: int) -> int:
    """A dnode's bonus area, as OpenZFS's DN_MAX_BONUS_LEN gives it: from after its block pointers (64 + nblkptr * 128)
    to its spill block pointer when it has one (flag 4, the last 128 bytes of its slots), else to the end of its slots.
    (The engineering review's D-204: with a spill pointer and two or three block pointers it was 128 or 256 bytes too
    long, so the block's authenticated data was wrong and an encrypted dnode block with such a dnode failed its tag.)"""
    return slots * 512 - 64 - nblkptr * 128 - (128 if flags & 4 else 0)


def _dnode_block(block_key: bytes, iv: bytes, tag: bytes, data: bytes, little: bool, suite: int = 8) -> bytes:
    """The dnodes with their encrypted bonus areas decrypted, the block's GCM tag checked over them and the
    authenticated data OpenZFS builds from the rest (zio_crypt_init_uios_dnode): each dnode's core with only its spill
    flag kept and dn_used zeroed, its block pointers and spill pointer as _bp_auth gives them, and each bonus area that
    is not encrypted."""
    from cryptography.exceptions import InvalidTag

    e = "<" if little else ">"
    out = bytearray(data)
    spans, aad = [], bytearray()
    i, count = 0, len(data) // 512
    while i < count:
        at = i * 512
        kind, _shift, _levels, nblkptr, bonustype, _ck, _comp, flags = data[at:at + 8]
        bonuslen, extra = struct.unpack_from(e + "HB", data, at + 10)
        slots = extra + 1
        if i + slots > count or nblkptr > 3:
            raise BlockError("a dnode block's dnode runs past it, or holds more than three block pointers")
        core = bytearray(data[at:at + 64])
        core[7] = flags & 4                         # DNODE_CRYPT_PORTABLE_FLAGS_MASK: the spill flag
        core[24:32] = bytes(8)                      # dn_used
        aad += core
        for j in range(nblkptr):
            aad += _bp_auth(data[at + 64 + 128 * j:at + 192 + 128 * j], little)
        end = at + slots * 512
        if flags & 4:
            aad += _bp_auth(data[end - 128:end], little)
        room = bonus_room(slots, nblkptr, flags)
        bonus_at = at + 64 + nblkptr * 128
        if room > 0:
            if kind and is_encrypted_type(bonustype) and bonuslen:
                spans.append((bonus_at, room))
            else:
                aad += data[bonus_at:bonus_at + room]
        i += slots
    cipher = b"".join(bytes(data[a:a + n]) for a, n in spans)
    try:
        plain = _aead(suite, block_key).decrypt(iv, cipher + tag, bytes(aad))
    except InvalidTag:
        raise BlockError("a dnode block's tag does not hold (damaged, or not this dataset's key)") from None
    k = 0
    for a, n in spans:
        out[a:a + n] = plain[k:k + n]
        k += n
    return bytes(out)
