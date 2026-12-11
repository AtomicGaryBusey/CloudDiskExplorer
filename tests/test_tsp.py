"""RFC 3161 timestamps (cdexp/tsp.py), checked against OpenSSL's own timestamp authority (tests/fixtures/tsa, made by
make-tsa.sh with `openssl ts`, which verified both replies itself): the request cdexp makes is byte for byte the one
OpenSSL makes; both tokens (RSA, ECDSA P-384) verify, chain to the test root included; and each way a token can be
wrong fails its own check."""

from pathlib import Path

from cryptography import x509

from cdexp import tsp

F = Path(__file__).parent / "fixtures" / "tsa"
DIGEST = bytes.fromhex((F / "digest.txt").read_text().strip())
ROOT = x509.load_pem_x509_certificate((F / "ca.pem").read_bytes())


def _nonce() -> int:
    req = (F / "request.tsq").read_bytes()
    _, cs, ce, _ = tsp._tlv(req)
    kids = tsp._children(req, cs, ce)
    return int.from_bytes(req[kids[2][1]:kids[2][2]], "big")


def _token(kind: str) -> bytes:
    return tsp.token_of((F / f"reply-{kind}.tsr").read_bytes())


def failed(result) -> list[str]:
    return [what for what, held, _ in result["checks"] if held is False]


def test_the_request_is_openssls_and_both_tokens_verify_to_the_root():
    assert "Verification: OK" in (F / "openssl-verify-rsa.txt").read_text()
    assert tsp.request(DIGEST, _nonce())[0] == (F / "request.tsq").read_bytes()
    for kind in ("rsa", "ec"):
        result = tsp.verify_token(_token(kind), DIGEST, _nonce(), [ROOT])
        assert result["ok"] and not failed(result), result["checks"]
        assert result["tsa"] == f"CN=cdexp test TSA {kind}" and result["time"].startswith("2026-")


def test_each_wrong_token_fails_its_own_check():
    nonce = _nonce()
    assert failed(tsp.verify_token(_token("rsa"), bytes(48), nonce, [ROOT])) == ["its digest is the seal's (SHA-384)"]
    assert failed(tsp.verify_token(_token("rsa"), DIGEST, nonce + 1, [ROOT])) == ["its nonce is the one asked with"]
    token = bytearray(_token("ec"))
    token[-10] ^= 0x01                               # inside the signature at the end
    assert "the TSA's signature holds" in failed(tsp.verify_token(bytes(token), DIGEST, nonce, [ROOT]))
    other_root = x509.load_pem_x509_certificate((F / "notsa.pem").read_bytes())
    assert failed(tsp.verify_token(_token("rsa"), DIGEST, nonce, [other_root])) == [
        "its certificate chains to a trusted root"]
    unchecked = tsp.verify_token(_token("rsa"), DIGEST, nonce)        # no roots: said, not failed
    assert unchecked["ok"] and any(h is None and "no roots given" in d for _, h, d in unchecked["checks"])
    assert not tsp.for_timestamping(other_root)                       # codeSigning: not a TSA's
    assert failed(tsp.verify_token(b"\x30\x03\x02\x01\x00", DIGEST, nonce)) == ["the token parses"]


def test_a_refused_reply_has_no_token():
    import pytest

    refused = bytes.fromhex("3005300302 0102".replace(" ", ""))   # status 2: rejection
    with pytest.raises(tsp.TspError, match="refused"):
        tsp.token_of(refused)
