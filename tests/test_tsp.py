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


def test_a_chain_through_a_certificate_that_is_no_ca_does_not_reach_the_root():
    """The background review of 746e9ad5: each issuer must be a CA allowed to sign certificates (BasicConstraints ca,
    KeyUsage keyCertSign), within its path length and valid at the time. The test root is; the TSA's own certificate
    (CA:false) is not, so a certificate it signed could not pass for one under the root."""
    from datetime import datetime, timezone

    token = tsp.verify_token(_token("rsa"), DIGEST, _nonce(), [ROOT])
    assert token["ok"]
    when = datetime(2027, 1, 1, tzinfo=timezone.utc)
    assert tsp._may_issue(ROOT, when, 0)
    not_ca = x509.load_pem_x509_certificate((F / "notsa.pem").read_bytes())
    assert not tsp._may_issue(not_ca, when, 0)                       # CA:false: may not issue
    assert not tsp._may_issue(ROOT, datetime(1999, 1, 1, tzinfo=timezone.utc), 0)    # not valid then


def test_a_timestamp_answer_past_its_cap_is_not_read_whole():
    """The engineering review's D-307 (2026-12-15): tsp.ask read the service's whole answer before checking it against
    MAX_TOKEN, so a service could send any amount. The answer is streamed and read no further than the cap: here a
    service that would send 50 MB gets well under 10 MB out before cdexp stops reading."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    import pytest

    sent = [0]

    class Endless(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.send_response(200)
            self.send_header("Content-Length", str(50 << 20))
            self.end_headers()
            block = b"\x30" * 65536
            try:
                for _ in range(800):
                    self.wfile.write(block)
                    sent[0] += len(block)
            except OSError:
                pass

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Endless)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with pytest.raises(tsp.TspError, match="too large"):
            tsp.ask(f"http://127.0.0.1:{server.server_address[1]}/", b"\x00" * 48, timeout=10)
    finally:
        server.shutdown()
        server.server_close()
    assert sent[0] < 10 << 20, sent[0]
