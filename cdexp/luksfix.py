"""Faults of dissect.fve 4.6's LUKS reading, corrected (found 2026-12-23 by comparing with Linux 6.8 and cryptsetup;
tests/linuxvm/volumes.py). `patch()` is called by fastcrypto.patch(), as unlocking a volume begins.

- A LUKS2 key slot's area has a cipher and key size of its own (`area.key_size`): the passphrase gives a key of that
  size, not of the volume key's. Every volume whose cipher has another key size than the slot's (cryptsetup 2 keeps the
  slots in aes-xts-plain64 with 512 bits unless told otherwise) said "No valid keyslot found" for the right passphrase.
- Key material is encrypted in whole sectors: with a 192-bit key its last half sector was left as it was, and so no
  slot opened; and CBC refused 192-bit keys.
- plain64be keeps the sector number in the last 8 bytes of the IV (dm-crypt.c, crypt_iv_plain64be_gen), not the first.
- A key slot can hold a key bound to no segment (cryptsetup luksAddKey --unbound). Trying it first ended the search.
- LUKS2 keeps its header twice. Linux uses the one with a right checksum and, of two, the later one; dissect.fve took
  the second whatever its checksum said. cryptsetup writes the first one first, so after a pulled plug the second is
  the old one: a changed passphrase was refused and the one before it asked for.
- The digest sizes of three hashes were known; cryptsetup --hash offers more (sha384, sha3-256, ripemd160, ...).
- An image with a rest after its last whole sector could not be read at its end; Linux's device has no such rest.
- A volume with integrity data, and one stopped while being reencrypted, ended in a message about key sizes or
  segments: neither is read, and now it says so.
"""

from __future__ import annotations

import hashlib
import io
import struct

from . import seeking

_patched = False

LUKS2_MAGIC = (b"LUKS\xba\xbe", b"SKUL\xba\xbe")
SECONDARY = [0x4000 << n for n in range(9)]     # 16 KiB to 4 MiB, a header's possible sizes


def choose(fh) -> tuple[bytes | None, str | None]:
    """(the LUKS2 header, 4 KiB and its JSON area, that cryptsetup would use, what to say of the other copy): the valid
    copy, the later of two valid ones (hdr_read_disk). No header when neither is valid, and dissect.fve then reads what
    is there. A copy that cannot be read is no reason not to use the other.

    A volume that begins as LUKS1 is opened by that header, its first, as cryptsetup does. A valid first copy says where
    the second is, and no other place is asked: it can hold key slots, and a bad sector there says nothing of the
    header."""
    from .unread import soft

    fh = soft(fh)
    fh.seek(0)
    head = fh.read(8)
    if head == LUKS2_MAGIC[0] + b"\0\1":
        return None, None
    if first := _copy(fh, 0):
        at = len(first[1])
        if second := _copy(fh, at):
            if second[0] > first[0]:
                return second[1], "the first LUKS2 header is older than the second: read by the second, as cryptsetup does"
            return first[1], None
        fh.seek(at)
        if len(fh.read(at)) < at:
            return first[1], (f"the second LUKS2 header, at byte {at}, cannot be read: read by the first, which is whole; "
                              "cryptsetup does not open it so")
        return first[1], f"the second LUKS2 header, at byte {at}, is not whole: read by the first"
    for at in SECONDARY:
        if second := _copy(fh, at):
            return second[1], f"the first LUKS2 header is not whole: read by the second, at byte {at}"
    if head != LUKS2_MAGIC[0] + b"\0\2":
        return None, None
    return None, ("neither copy of its LUKS2 header matches its checksum: cryptsetup does not open it, and where the "
                  "header says the data is may be wrong")


def good_header(fh) -> bytes | None:
    """The LUKS2 header cryptsetup would use; None when no copy is valid."""
    return choose(fh)[0]


def _copy(fh, at: int) -> tuple[int, bytes] | None:
    """(its number, the header) of the valid copy at `at`."""
    fh.seek(at)
    head = fh.read(4096)
    if len(head) < 4096 or head[:6] != LUKS2_MAGIC[at > 0] or head[6:8] != b"\0\2":
        return None
    size, sequence = struct.unpack_from(">QQ", head, 8)
    algorithm = head[72:104].rstrip(b"\0").decode("ascii", "replace")
    if size not in SECONDARY or at not in (0, size) or struct.unpack_from(">Q", head, 256)[0] != at \
            or algorithm not in ("sha256", "sha512"):
        return None
    body = fh.read(size - 4096)
    digest = hashlib.new(algorithm, head[:448] + bytes(64) + head[512:] + body).digest()
    if len(body) != size - 4096 or head[448:448 + len(digest)] != digest:
        return None
    return sequence, head + body


def second_copy(fh) -> int | None:
    """The byte of the second LUKS2 header, where there is no first: the first place with a valid one, which is the one
    cryptsetup takes. One that is not whole before it does not hide it."""
    from .unread import soft

    fh = soft(fh)
    fh.seek(0)
    if fh.read(6) == LUKS2_MAGIC[0]:
        return None
    return next((at for at in SECONDARY if _copy(fh, at)), None)


def other_there(fh) -> bool:
    """Whether anything else is known on a volume that has only its second header: that can be left from a LUKS volume
    that was there before. The file system readers were asked already; what a listing names without reading it (a Storage
    Spaces or ZFS member, a file system known by its superblock) was not, and read as a locked LUKS volume (the Daybreak
    review, 2026-12-25)."""
    from . import disk, lvmvg, mdraid, partsaid, spaces
    from .unread import soft
    from .zfs.volume import looks_like_zfs

    fh = soft(fh)
    return bool(partsaid.known_at(fh, 0, fh.seek(0, io.SEEK_END)) or disk.describe_swap(fh) or lvmvg.is_pv(fh)
                or mdraid.is_md(fh) or mdraid.is_ddf(fh) or spaces.is_member(fh) or disk.recognize_unread(fh)
                or looks_like_zfs(fh))


class _WithHeader:
    """The volume with one header in both places, for dissect.fve to parse."""

    def __init__(self, fh, header: bytes):
        self.fh, self.at = fh, 0
        self.head = LUKS2_MAGIC[0] + header[6:] + LUKS2_MAGIC[1] + header[6:]

    def seek(self, at: int, whence: int = 0) -> int:
        self.at = seeking.position(self.at, self.fh.seek(0, whence) if whence == io.SEEK_END else None, at, whence)
        return self.at

    def tell(self) -> int:
        return self.at

    def read(self, size: int = -1) -> bytes:
        data = self.head[self.at:] if size < 0 else self.head[self.at:self.at + size]
        if size < 0 or len(data) < size:
            self.fh.seek(self.at + len(data))
            data += self.fh.read(-1 if size < 0 else size - len(data))
        self.at += len(data)
        return data


class _DigestSizes(dict):
    """af.DIGEST_SIZE, with every hash Python has under cryptsetup's name for it."""

    def __missing__(self, name: str) -> int:
        self[name] = hashlib.new(name).digest_size
        return self[name]


def patch() -> None:
    global _patched
    if _patched:
        return
    from Crypto.Cipher import AES
    from dissect.fve.crypto import _pycryptodome, argon2, base, create_cipher
    from dissect.fve.luks import af
    from dissect.fve.luks import luks as module

    original_headers = module.find_luks_headers
    original_init = module.LUKS.__init__
    original_unlock = module.LUKS.unlock
    original_find = module.LUKS.find_segment
    original_stream = module.CryptStream.__init__
    original_cbc = _pycryptodome.CbcMode.__init__

    def find_luks_headers(fh):
        before = fh.tell()
        fh.seek(0)
        head = fh.read(8)
        fh.seek(before)
        return (0, None, 1) if head == LUKS2_MAGIC[0] + b"\0\1" else original_headers(fh)     # LUKS1 has one header

    def __init__(self, fh) -> None:
        header = good_header(fh)
        fh.seek(0)
        if header is None:                      # LUKS1, or neither copy is whole: as dissect.fve reads it
            original_init(self, fh)
        else:
            original_init(self, _WithHeader(fh, header))
            self.fh = fh

    def unlock(self, key: bytes, keyslot: int) -> None:
        original_unlock(self, key, keyslot)
        if not self.find_digest(keyslot).segments:          # the caller goes on with the next slot on ValueError
            self._active_volume_key = self._active_keyslot_id = None
            raise ValueError(f"key slot {keyslot} holds a key that belongs to no data (unbound)")

    def find_segment(self, keyslot: int):
        parts = [self.metadata.segments.get(n) for n in self.find_digest(keyslot).segments]
        if any(part is not None and part.flags for part in parts) or \
                any(slot.type == "reencrypt" for slot in self.metadata.keyslots.values()):
            raise ValueError("the volume was stopped while being reencrypted: part of it has the old key and part the "
                             "new one, which is not read (cryptsetup reencrypt --resume-only finishes it, on a copy)")
        segment = original_find(self, keyslot)
        if segment.integrity is not None:
            raise ValueError(f"the volume was made with integrity protection ({segment.integrity.type}), which is "
                             "not read")
        return segment

    def derive_passphrase_key(passphrase: bytes, keyslot) -> bytes:
        if keyslot.kdf is None:
            raise ValueError("no key slot of a passphrase")
        kdf, size = keyslot.kdf, keyslot.area.key_size
        if kdf.type == "pbkdf2":
            return hashlib.pbkdf2_hmac(kdf.hash, passphrase, kdf.salt, kdf.iterations, size)
        if kdf.type.startswith("argon2"):
            return argon2.hash_secret_raw(passphrase, kdf.salt, kdf.time, kdf.memory, kdf.cpus, size, kdf.type)
        raise NotImplementedError(f"Unsupported kdf algorithm: {kdf.type}")

    def _unlock_volume_key(self, key: bytes, keyslot: int) -> bytes:
        slot = self.metadata.keyslots[keyslot]
        self.fh.seek(slot.area.offset)
        area = self.fh.read(-(-slot.key_size * slot.af.stripes // 512) * 512)
        cipher = create_cipher(slot.area.encryption, key, slot.area.key_size * 8)
        return af.merge(cipher.decrypt(area), slot.key_size, slot.af.stripes, slot.af.hash)

    def cbc_init(self, factory, key: bytes, key_size: int, *args, **kwargs) -> None:
        original_cbc(self, factory, key, 256 if key_size == 192 else key_size, *args, **kwargs)
        if key_size == 192:
            self.key_size, self.key_size_bytes = 192, 24
            if _pycryptodome.FAST_IV:
                self._cipher = AES.new(key[:24], AES.MODE_CBC, iv=bytes(self.block_size))
                self._iv_view = _pycryptodome.get_iv_view(self._cipher, self.block_size)
            else:
                self._key = key[:24]

    def stream_init(self, fh, cipher, key, key_size=None, offset=0, size=None, iv_tweak=0, sector_size=512) -> None:
        if size in (None, "dynamic"):
            size = max(0, fh.seek(0, io.SEEK_END) - offset)
            size -= size % sector_size
        original_stream(self, fh, cipher, key, key_size, offset, size, iv_tweak, sector_size)

    def plain64be(self, mode: int, iv: bytearray, data: bytearray, sector: int = 0) -> None:
        iv[:] = bytes(self.iv_size - 8) + sector.to_bytes(8, "big")

    module.find_luks_headers = find_luks_headers
    module.LUKS.__init__ = __init__
    module.LUKS.unlock = unlock
    module.LUKS.find_segment = find_segment
    af.DIGEST_SIZE = _DigestSizes(af.DIGEST_SIZE)
    module.LUKS._unlock_volume_key = _unlock_volume_key
    module.CryptStream.__init__ = stream_init
    module.derive_passphrase_key = derive_passphrase_key
    _pycryptodome.CbcMode.__init__ = cbc_init
    base.Plain64BE.generate = plain64be
    _patched = True
