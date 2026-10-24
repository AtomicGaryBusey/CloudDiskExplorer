"""Private key files an encrypted image is opened with (an AFF4 container's certificate key bag, an Apple disk image
encrypted to a certificate): PEM or DER, RSA, not itself encrypted."""

from __future__ import annotations

MAX_KEY_FILE = 1 << 20
MAX_RSA_BITS = 16384


class KeyFileError(ValueError):
    pass


def rsa_private_key(data: bytes):
    """An RSA private key from PEM or DER bytes; KeyFileError says why one cannot be used."""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import load_der_private_key, load_pem_private_key

    if len(data) > MAX_KEY_FILE:
        raise KeyFileError(f"the private key file is {len(data)} bytes, more than a key's")
    try:
        key = (load_pem_private_key if b"-----BEGIN" in data else load_der_private_key)(data, password=None)
    except TypeError:
        raise KeyFileError("the private key file is itself encrypted: give it decrypted (`openssl pkey -in KEY -out "
                           "PLAIN.pem`)") from None
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise KeyFileError(f"not a private key file this reads ({exc})") from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise KeyFileError("the private key is not an RSA key: certificates' keys here are RSA")
    if key.key_size > MAX_RSA_BITS:
        raise KeyFileError(f"a {key.key_size}-bit RSA key: this reads up to {MAX_RSA_BITS}")
    return key
