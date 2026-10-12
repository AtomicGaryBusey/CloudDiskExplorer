"""The native XTS path must produce exactly what dissect.fve's own implementation produces."""

import os
import random

import pytest

from dissect.fve.crypto import _pycryptodome, create_cipher

from azvhd import fastcrypto


@pytest.mark.parametrize("key_bytes", [32, 64])
@pytest.mark.parametrize("sector_size", [512, 4096])
def test_native_xts_matches_dissect(key_bytes, sector_size):
    rng = random.Random(key_bytes + sector_size)
    key = bytes(rng.randrange(256) for _ in range(key_bytes))
    data = os.urandom(sector_size * 8)
    first = rng.randrange(0, 1 << 40)
    assert fastcrypto.patch()
    native = _pycryptodome.XtsMode._crypt_sector
    try:
        _pycryptodome.XtsMode._crypt_sector = fastcrypto.ORIGINAL  # dissect's pure-Python XTS
        slow = create_cipher("aes-xts-plain64", key, sector_size=sector_size, iv_sector_size=sector_size)
        expected_plain, expected_cipher = slow.decrypt(data, first), slow.encrypt(data, first)
    finally:
        _pycryptodome.XtsMode._crypt_sector = native
    fast = create_cipher("aes-xts-plain64", key, sector_size=sector_size, iv_sector_size=sector_size)
    assert fast.decrypt(data, first) == expected_plain
    assert fast.encrypt(data, first) == expected_cipher
