"""RFC 3161 timestamps for evidence seals: a request for a SHA-384 digest with a nonce, and a reply's token checked.
The `cryptography` library has no time-stamp protocol, so the few DER structures it needs are read here; the tests
check them against replies from OpenSSL's own timestamp authority (tests/fixtures/make-tsa.sh).

What a token is checked for (verify_token): the status granted; the TSTInfo's digest and nonce those asked for; the
signed attributes' content type and message digest; the signature over them by the certificate the signer info names;
that certificate made for timestamping only (extendedKeyUsage critical, timeStamping, RFC 3161 2.3); the time inside
its validity; and, given trusted roots, its chain to one. The owner's decisions (2026-12-11): no service by default,
a request only with --timestamp. A TSA signs with a classical key today: the seal says so.
"""

import datetime as dt
import hashlib
import secrets

SHA384 = "2.16.840.1.101.3.4.2.2"
DIGESTS = {"2.16.840.1.101.3.4.2.1": "sha256", SHA384: "sha384", "2.16.840.1.101.3.4.2.3": "sha512"}
SIGNED_DATA = "1.2.840.113549.1.7.2"
TST_INFO = "1.2.840.113549.1.9.16.1.4"
ATTR_CONTENT_TYPE = "1.2.840.113549.1.9.3"
ATTR_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
TIME_STAMPING = "1.3.6.1.5.5.7.3.8"
ANY_EKU = "2.5.29.37.0"
ATTR_SIGNING_CERT = "1.2.840.113549.1.9.16.2.12"      # ESS signingCertificate (RFC 2634): SHA-1 of the certificate
ATTR_SIGNING_CERT_V2 = "1.2.840.113549.1.9.16.2.47"   # ESS signingCertificateV2 (RFC 5035), SHA-256 by default
MAX_TOKEN = 64 * 1024


class TspError(Exception):
    pass


# -- DER, the little needed ---------------------------------------------------------------------------------------

def _tlv(data: bytes, at: int = 0) -> tuple[int, int, int, int]:
    """(tag, start of content, end of content, end of element) of the element at `at`."""
    if at + 2 > len(data):
        raise TspError("a DER element runs past its data")
    tag, first = data[at], data[at + 1]
    at += 2
    if first < 0x80:
        length = first
    else:
        n = first & 0x7F
        if n == 0 or n > 4 or at + n > len(data):
            raise TspError("a DER length that is not definite or too long")
        length = int.from_bytes(data[at:at + n], "big")
        at += n
    if at + length > len(data):
        raise TspError("a DER element runs past its data")
    return tag, at, at + length, at + length


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int, int]]:
    """(tag, content start, content end, element start) of each element between start and end."""
    out, at = [], start
    while at < end:
        tag, cs, ce, nxt = _tlv(data, at)
        if nxt > end:
            raise TspError("a DER element runs past its parent")
        out.append((tag, cs, ce, at))
        at = nxt
    return out


def _oid(body: bytes) -> str:
    if not body:
        raise TspError("an empty OID")
    parts, value = [str(min(body[0] // 40, 2)), str(body[0] - 40 * min(body[0] // 40, 2))], 0
    for b in body[1:]:
        value = (value << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def _enc_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _enc(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _enc_len(len(body)) + body


def _enc_oid(oid: str) -> bytes:
    nums = [int(x) for x in oid.split(".")]
    body = bytes([40 * nums[0] + nums[1]])
    for n in nums[2:]:
        chunk = [n & 0x7F]
        n >>= 7
        while n:
            chunk.append(0x80 | (n & 0x7F))
            n >>= 7
        body += bytes(reversed(chunk))
    return _enc(0x06, body)


def _enc_int(n: int) -> bytes:
    raw = n.to_bytes(n.bit_length() // 8 + 1, "big", signed=False) if n else b"\0"
    return _enc(0x02, raw)


# -- the request --------------------------------------------------------------------------------------------------

def request(digest: bytes, nonce: int | None = None) -> tuple[bytes, int]:
    """(TimeStampReq DER, its nonce) for a SHA-384 digest, the TSA's certificate asked for (certReq)."""
    if len(digest) != 48:
        raise TspError("a timestamp is asked for a SHA-384 digest")
    nonce = nonce if nonce is not None else secrets.randbits(63) | 1
    imprint = _enc(0x30, _enc(0x30, _enc_oid(SHA384) + b"\x05\x00") + _enc(0x04, digest))
    return _enc(0x30, _enc_int(1) + imprint + _enc_int(nonce) + b"\x01\x01\xff"), nonce


def ask(url: str, digest: bytes, timeout: float = 30) -> tuple[bytes, int]:
    """The token from `url` (an RFC 3161 service, HTTPS or HTTP), and the nonce asked with: only the digest leaves
    this computer (and the service sees the address and the time)."""
    import requests

    from .blob import drop_body, http_session

    body, nonce = request(digest)
    try:
        # streamed, and read no further than MAX_TOKEN and a byte: the whole answer was read before its size was
        # checked, so a service could send any amount (the engineering review's D-307)
        # a redirect is not followed: the service is the one that the examiner named
        with http_session().post(url, data=body, timeout=timeout, stream=True, allow_redirects=False,
                                 hooks={"response": drop_body},
                                 headers={"Content-Type": "application/timestamp-query"}) as reply:
            if reply.leads_to is not None:
                raise TspError("the timestamp service sent the request on to another address, which is not followed: name that one")
            if reply.status_code != 200:
                raise TspError(f"the timestamp service answered HTTP {reply.status_code}")
            content = bytearray()
            for chunk in reply.iter_content(16384):
                content += chunk
                if len(content) > MAX_TOKEN:
                    raise TspError("the timestamp service's answer is too large")
    except requests.RequestException as exc:
        raise TspError(f"the timestamp service did not answer: {type(exc).__name__}") from None
    return token_of(bytes(content)), nonce


def token_of(response: bytes) -> bytes:
    """The TimeStampToken (a CMS ContentInfo) of a TimeStampResp whose status is granted (0 or 1)."""
    tag, cs, ce, _ = _tlv(response)
    if tag != 0x30:
        raise TspError("not a timestamp reply")
    parts = _children(response, cs, ce)
    if not parts or parts[0][0] != 0x30:
        raise TspError("a timestamp reply with no status")
    status = _children(response, parts[0][1], parts[0][2])
    if not status or status[0][0] != 0x02:
        raise TspError("a timestamp reply's status is not read")
    code = int.from_bytes(response[status[0][1]:status[0][2]], "big")
    if code not in (0, 1):
        raise TspError(f"the timestamp service refused (status {code})")
    if len(parts) < 2:
        raise TspError("a granted timestamp reply with no token")
    return response[parts[1][3]:parts[1][2]]


# -- the token ----------------------------------------------------------------------------------------------------

def verify_token(token: bytes, digest: bytes, nonce: int, roots: list | None = None) -> dict:
    """{"ok", "checks": [(what, held, detail)], "time", "tsa", "tsa_sha256"}: the token's TSTInfo for `digest` and
    `nonce`, signed by a timestamping certificate whose time is within its validity and, with `roots` (cryptography
    certificates), whose chain reaches one."""
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

    checks: list = []

    def said(what, held, detail=""):
        checks.append((what, bool(held), detail))
        return held

    out: dict = {"checks": checks, "time": None, "tsa": None, "tsa_sha256": None}
    try:
        tag, cs, ce, _ = _tlv(token)
        info = _children(token, cs, ce)
        if tag != 0x30 or len(info) < 2 or _oid(token[info[0][1]:info[0][2]]) != SIGNED_DATA:
            raise TspError("not a CMS SignedData")
        sd_tag, sd_cs, sd_ce, _ = _tlv(token, info[1][1])
        sd = _children(token, sd_cs, sd_ce)
        encap = next(c for c in sd if c[0] == 0x30 and _children(token, c[1], c[2])[0][0] == 0x06)
        e = _children(token, encap[1], encap[2])
        if _oid(token[e[0][1]:e[0][2]]) != TST_INFO or len(e) < 2:
            raise TspError("its content is not a TSTInfo")
        octet = _tlv(token, e[1][1])
        tst = token[octet[1]:octet[2]]
        certs_el = next((c for c in sd if c[0] == 0xA0), None)
        certs = [x509.load_der_x509_certificate(token[c[3]:c[2]])
                 for c in _children(token, certs_el[1], certs_el[2])] if certs_el else []
        signer = _children(token, sd[-1][1], sd[-1][2])
        if len(signer) != 1:
            raise TspError("not one signer")
        si = _children(token, signer[0][1], signer[0][2])
    except (TspError, StopIteration, IndexError, ValueError) as exc:
        said("the token parses", False, str(exc)[:200])
        out["ok"] = False
        return out
    said("the token parses", True)
    # every field below read inside one guard: a token whose TSTInfo or signer info is cut short or shaped otherwise
    # is a check that fails, never an IndexError or StopIteration (the engineering review's D-203)
    try:
        # the TSTInfo: version, policy, messageImprint, serialNumber, genTime, [accuracy], [ordering], [nonce]
        t_tag, t_cs, t_ce, _ = _tlv(tst)
        fields = _children(tst, t_cs, t_ce)
        imprint = _children(tst, fields[2][1], fields[2][2])
        alg = _oid(tst[_children(tst, imprint[0][1], imprint[0][2])[0][1]:_children(tst, imprint[0][1], imprint[0][2])[0][2]])
        said("its digest is the seal's (SHA-384)", alg == SHA384 and tst[imprint[1][1]:imprint[1][2]] == digest)
        gen = tst[fields[4][1]:fields[4][2]].decode("ascii", "replace")
        try:
            when = dt.datetime.strptime(gen.rstrip("Z").split(".")[0], "%Y%m%d%H%M%S").replace(tzinfo=dt.timezone.utc)
            out["time"] = when.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            when = None
        said("its time reads", when is not None, gen)
        ints_after = [f for f in fields[5:] if f[0] == 0x02]
        said("its nonce is the one asked with", bool(ints_after) and
             int.from_bytes(tst[ints_after[-1][1]:ints_after[-1][2]], "big") == nonce)
        # the signer info: version, sid, digestAlgorithm, [0] signedAttrs, signatureAlgorithm, signature
        sid = si[1]
        dalg = DIGESTS.get(_oid(token[_children(token, si[2][1], si[2][2])[0][1]:_children(token, si[2][1], si[2][2])[0][2]]))
        attrs_el = next((c for c in si if c[0] == 0xA0), None)
        sig_el = next(c for c in reversed(si) if c[0] == 0x04)
        cert = None
        if sid[0] == 0x30:                       # issuerAndSerialNumber
            parts = _children(token, sid[1], sid[2])
            issuer_der, serial = token[parts[0][3]:parts[0][2]], int.from_bytes(token[parts[1][1]:parts[1][2]], "big")
            cert = next((c for c in certs if c.serial_number == serial and c.issuer.public_bytes() == issuer_der), None)
        said("the certificate it names is in it", cert is not None, "the TSA's certificate was not sent (certReq)")
        if cert is None or attrs_el is None or dalg is None:
            out["ok"] = False
            return out
        attrs = {}
        for a in _children(token, attrs_el[1], attrs_el[2]):
            pair = _children(token, a[1], a[2])
            values = _children(token, pair[1][1], pair[1][2])
            attrs[_oid(token[pair[0][1]:pair[0][2]])] = token[values[0][1]:values[0][2]] if values else b""
        # the signed ESS signing-certificate attribute names this certificate by its hash, so another certificate
        # with the same issuer and serial cannot stand in for it (RFC 3161 2.4.1 requires the attribute; RFC 5816
        # allows its v2; the engineering review's D-202)
        bound = _ess_binds(attrs, cert.public_bytes(_der()))
        said("its signed attributes name this certificate (ESS signing-certificate)", bound,
             "" if bound is not None else "only the SHA-1 form (ESSCertID v1): not checked, as this module holds to "
                                           "SHA-2 (signingCertificateV2 is)")
        if bound is None:
            checks[-1] = (checks[-1][0], None, checks[-1][2])
        said("its signed attributes name a TSTInfo and its digest",
             _oid(attrs.get(ATTR_CONTENT_TYPE, b"\x00")) == TST_INFO and
             attrs.get(ATTR_MESSAGE_DIGEST) == hashlib.new(dalg, tst).digest())
        signed = b"\x31" + token[attrs_el[3] + 1:attrs_el[2]]      # signed as a SET, not as the [0] it is stored as
        signature = token[sig_el[1]:sig_el[2]]
        algorithm = {"sha256": hashes.SHA256(), "sha384": hashes.SHA384(), "sha512": hashes.SHA512()}[dalg]
        key = cert.public_key()
        try:
            if isinstance(key, rsa.RSAPublicKey):
                key.verify(signature, signed, padding.PKCS1v15(), algorithm)
            elif isinstance(key, ec.EllipticCurvePublicKey):
                key.verify(signature, signed, ec.ECDSA(algorithm))
            else:
                raise InvalidSignature()
            said("the TSA's signature holds", True, type(key).__name__)
        except (InvalidSignature, ValueError) as exc:
            said("the TSA's signature holds", False, type(exc).__name__)
        out["tsa"] = cert.subject.rfc4514_string()
        out["tsa_sha256"] = hashlib.sha256(cert.public_bytes(_der())).hexdigest()
        said("its certificate is for timestamping only", for_timestamping(cert))
        said("its certificate is not a CA's and has no critical extension cdexp does not process",
             _leaf_ok(cert), "; ".join(_unprocessed_critical(cert)))
        said("its time is within the certificate's validity", when is not None and
             cert.not_valid_before_utc <= when <= cert.not_valid_after_utc)
        if roots:
            said("its certificate chains to a trusted root", _chains(cert, certs, roots, when),
                 "revocation is not checked (no CRL or OCSP is fetched)")
        else:
            said("its certificate chains to a trusted root", False, "no roots given (--tsa-roots): not checked")
            checks[-1] = (checks[-1][0], None, checks[-1][2])
    except (TspError, IndexError, StopIteration, KeyError, ValueError, TypeError) as exc:
        said("its TSTInfo and signer info parse", False, f"{type(exc).__name__}: {str(exc)[:200]}")
        out["ok"] = False
        return out
    out["ok"] = all(held is not False for _, held, _ in checks)
    return out


def for_timestamping(cert) -> bool:
    """RFC 3161 2.3: a TSA's certificate has one extendedKeyUsage, timeStamping, marked critical."""
    from cryptography import x509

    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    except x509.ExtensionNotFound:
        return False
    return eku.critical and [u.dotted_string for u in eku.value] == [TIME_STAMPING]


# Extensions this module acts on, or that change nothing it decides; a critical one outside these (NameConstraints,
# PolicyConstraints, one it does not know) is refused, as RFC 5280 6.1.4 asks of a verifier that cannot process it
PROCESSED_EXTENSIONS = {"2.5.29.19", "2.5.29.15", "2.5.29.37", "2.5.29.14", "2.5.29.35", "2.5.29.17", "2.5.29.32",
                        "1.3.6.1.5.5.7.1.1", "2.5.29.31"}


def _unprocessed_critical(cert) -> list[str]:
    """The critical extensions of `cert` cdexp does not process, by OID (the engineering review's D-202)."""
    return [f"a critical extension not processed: {e.oid.dotted_string}" for e in cert.extensions
            if e.critical and e.oid.dotted_string not in PROCESSED_EXTENSIONS]


def _leaf_ok(cert) -> bool:
    """A TSA's certificate is an end entity: BasicConstraints ca false or absent, and no critical extension cdexp does
    not process."""
    from cryptography import x509

    try:
        if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            return False
    except x509.ExtensionNotFound:
        pass
    return not _unprocessed_critical(cert)


def _ess_binds(attrs: dict, cert_der: bytes) -> bool | None:
    """Whether the signed attributes' ESS signing-certificate names `cert_der` by its hash: signingCertificateV2's
    first ESSCertIDv2 (hashAlgorithm SHA-256 by default, or SHA-384 or SHA-512). None where only signingCertificate
    (v1, SHA-1) is there: not checked, as this module uses SHA-2 alone (test_legacy_hashes; Windows ARM64's evening
    run of 3885abf2 found the SHA-1 use). Absent, or shaped otherwise, is False."""
    if attrs.get(ATTR_SIGNING_CERT_V2) is None and attrs.get(ATTR_SIGNING_CERT) is not None:
        return None
    for oid, default in ((ATTR_SIGNING_CERT_V2, "sha256"),):
        body = attrs.get(oid)
        if body is None:
            continue
        try:
            certs = _children(body, 0, len(body))                     # the SigningCertificate's fields
            ids = _children(body, certs[0][1], certs[0][2])            # certs: SEQUENCE OF ESSCertID(v2)
            first = _children(body, ids[0][1], ids[0][2])
            algorithm = default
            if oid == ATTR_SIGNING_CERT_V2 and first[0][0] == 0x30:    # hashAlgorithm given
                alg = _children(body, first[0][1], first[0][2])
                algorithm = DIGESTS.get(_oid(body[alg[0][1]:alg[0][2]]))
                first = first[1:]
            if algorithm is None or first[0][0] != 0x04:
                return False
            return body[first[0][1]:first[0][2]] == hashlib.new(algorithm, cert_der).digest()
        except (IndexError, ValueError, TspError):
            return False
    return False


def _der():
    from cryptography.hazmat.primitives.serialization import Encoding

    return Encoding.DER


def _may_issue(issuer, when, below: int) -> bool:
    """Whether `issuer` may sign a certificate `below` certificate authorities above the leaf: a CA (BasicConstraints
    ca, its path length not exceeded), allowed to sign certificates (KeyUsage keyCertSign), valid at `when` (the
    background review of 746e9ad5: any certificate under a trusted root could otherwise issue a TSA's)."""
    from cryptography import x509

    try:
        basic = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value
        usage = issuer.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return False
    if not basic.ca or not usage.key_cert_sign:
        return False
    # an issuer's own constraints this module honours or refuses: a critical extension it does not process, and an
    # extendedKeyUsage that leaves timestamping out (the engineering review's D-202)
    if _unprocessed_critical(issuer):
        return False
    try:
        uses = {u.dotted_string for u in issuer.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value}
        if not uses & {TIME_STAMPING, ANY_EKU}:
            return False
    except x509.ExtensionNotFound:
        pass
    if basic.path_length is not None and below > basic.path_length:
        return False
    return when is None or issuer.not_valid_before_utc <= when <= issuer.not_valid_after_utc


def _chains(cert, sent: list, roots: list, when=None, depth: int = 0) -> bool:
    """Whether `cert` is issued, through certificates sent in the token, by one of `roots`: each signature checked,
    and each issuer a CA allowed to sign certificates, valid at the timestamp's time (_may_issue)."""
    if depth > 8:
        return False
    for root in roots:
        if cert.issuer != root.subject or not _may_issue(root, when, depth):
            continue
        try:
            cert.verify_directly_issued_by(root)
            return True
        except Exception:                               # noqa: BLE001 (a failed check is just not this one)
            continue
    for parent in sent:
        if parent is cert or cert.issuer != parent.subject or not _may_issue(parent, when, depth):
            continue
        try:
            cert.verify_directly_issued_by(parent)
        except Exception:                               # noqa: BLE001
            continue
        if _chains(parent, sent, roots, when, depth + 1):
            return True
    return False
