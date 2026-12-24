"""Native AES-XTS for dissect.fve (BitLocker XTS volumes and LUKS aes-xts-plain64).

dissect.fve only uses pycryptodome, which has no XTS mode, so it implements XTS in Python: per
512-byte sector, 32 single-block AES calls plus Python XORs and a big-integer tweak update. Indexing
a LUKS-encrypted Ubuntu root this way took 64 s of pure CPU (research log §15).

`patch()` replaces `XtsMode._crypt_sector` with the `cryptography` package's native XTS (one call
per sector). The result is checked against dissect's own implementation in tests/test_fastcrypto.py.
If `cryptography` is unavailable or rejects the key (it refuses XTS keys whose two halves are
equal), the original implementation is used.
"""

from __future__ import annotations

_patched = False
ORIGINAL = None  # dissect's own XtsMode._crypt_sector, kept for fallback and tests


def patch() -> bool:
    global _patched, ORIGINAL
    from . import luksfix, needs

    if not needs.too_old("dissect.fve"):        # LUKS is refused then (disk.unlock)
        luksfix.patch()     # what dissect.fve reads wrong of LUKS
    if _patched:
        return True
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from dissect.fve.crypto import _pycryptodome
        from dissect.fve.crypto.base import ENCRYPT
    except ImportError:
        return False

    original = ORIGINAL = _pycryptodome.XtsMode._crypt_sector

    def _crypt_sector(self, mode: int, buffer, iv: bytes) -> None:
        native = getattr(self, "_cdexp_native", None)
        if native is None:
            try:
                algorithm = algorithms.AES(bytes(self.key[: 2 * self.block_size]))
                Cipher(algorithm, modes.XTS(bytes(16)))  # validates the key once
                native = algorithm
            except Exception:
                native = False
            self._cdexp_native = native
        if native is False:
            return original(self, mode, buffer, iv)
        context = Cipher(native, modes.XTS(bytes(iv[:16]))).encryptor() if mode == ENCRYPT else \
            Cipher(native, modes.XTS(bytes(iv[:16]))).decryptor()
        buffer[:] = context.update(bytes(buffer))

    _pycryptodome.XtsMode._crypt_sector = _crypt_sector
    _patched = True
    return True
