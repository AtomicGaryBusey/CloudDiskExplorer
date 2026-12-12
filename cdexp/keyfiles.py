"""Private key files an encrypted image is opened with (an AFF4 container's certificate key bag, an Apple disk image
encrypted to a certificate, an AD1 encrypted to a certificate): PEM, DER or PKCS#12 (.pfx, .p12), RSA, not itself
encrypted."""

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
    from cryptography.hazmat.primitives.serialization.pkcs12 import load_key_and_certificates

    if len(data) > MAX_KEY_FILE:
        raise KeyFileError(f"the private key file is {len(data)} bytes, more than a key's")
    try:
        if b"-----BEGIN" in data:
            key = load_pem_private_key(data, password=None)
        else:
            try:
                key = load_der_private_key(data, password=None)
            except ValueError:
                key = _pkcs12_key(data, load_key_and_certificates)
    except TypeError:
        raise KeyFileError("the private key file is itself encrypted: give it decrypted (`openssl pkey -in KEY -out "
                           "PLAIN.pem`)") from None
    except (ValueError, UnsupportedAlgorithm):
        # Fixed text: the library's own message is not passed on, so no part of the key can reach a response, the case
        # record or stderr (the Codex lead's note on MCP adc7737's image_keyfile, 2026-12-12)
        raise KeyFileError("not a private key file this reads (an RSA key as PEM, DER or PKCS#12)") from None
    if key is None:
        raise KeyFileError("the PKCS#12 file holds no private key")
    if not isinstance(key, rsa.RSAPrivateKey):
        raise KeyFileError("the private key is not an RSA key: certificates' keys here are RSA")
    if key.key_size > MAX_RSA_BITS:
        raise KeyFileError(f"a {key.key_size}-bit RSA key: this reads up to {MAX_RSA_BITS}")
    return key


def _pkcs12_key(data: bytes, load):
    """The private key of an unprotected PKCS#12 file (.pfx, .p12); a protected one is refused with how to give it."""
    try:
        key, _, _ = load(data, None)
    except ValueError as exc:
        if "password" in str(exc).lower() or "mac" in str(exc).lower():
            raise KeyFileError("the PKCS#12 file is protected by a password: give its key as PEM (`openssl pkcs12 -in "
                               "FILE.pfx -nocerts -nodes -out KEY.pem`)") from None
        raise
    return key
