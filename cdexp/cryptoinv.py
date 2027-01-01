"""crypto-inventory: the cryptography an examined system holds or uses, each item classified by what breaks it
(docs/design/pqc-audit.md; the owner's decisions of 2026-12-11: this name, all five sources, every row shown).

This first part reads certificates and private keys in the usual places, and SSH: host and users' public keys,
authorized_keys, and sshd_config and ssh_config's algorithm lines. Private key material is never printed: a private
key file gives its type (from its PEM label or its PKCS#8 algorithm) and nothing else.

Each row's class comes from one fixed table (CLASSES, dated in TABLE_DATE), never from a score:
  broken now            known classical attacks break it (MD5 or SHA-1 signatures, RSA or DSA under 2048 bits)
  quantum-vulnerable    sound today; a large quantum computer would break it (RSA, ECDSA, EdDSA, (EC)DH)
  post-quantum hybrid   a classical and a post-quantum algorithm together (X25519MLKEM768, mlkem768x25519-sha256)
  post-quantum          NIST's post-quantum algorithms alone (ML-KEM, ML-DSA, SLH-DSA)
  symmetric             a quantum computer at most halves its strength (AES, ChaCha20, HMAC)
  unknown               not one this table names: said, with what was found
"""

import base64
import itertools
import re
import struct

from .unread import Notes, answered, failed_because, unread_because

TABLE_DATE = "2026-12-11"
MAX_FILE = 4 << 20                 # bytes of one certificate or key file read
MAX_CERTS = 2000                   # certificates of one file (a CA bundle has a few hundred)
MAX_ROWS = 50_000
CERT_FOLDERS = ("/etc/ssl", "/etc/pki", "/usr/local/share/ca-certificates", "/usr/share/ca-certificates",
                "/etc/ca-certificates", "/private/etc/ssl")
CERT_SUFFIXES = (".pem", ".crt", ".cer", ".der", ".key")
MAX_DEPTH = 4
COLUMNS = ["source", "kind", "algorithm", "size", "class", "detail", "note"]

# OIDs of the post-quantum signature algorithms (FIPS 204 ML-DSA, FIPS 205 SLH-DSA) and KEMs (FIPS 203 ML-KEM)
PQ_OIDS = {"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
           "2.16.840.1.101.3.4.3.19": "ML-DSA-87", "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
           "2.16.840.1.101.3.4.4.2": "ML-KEM-768", "2.16.840.1.101.3.4.4.3": "ML-KEM-1024"}
PQ_OIDS.update({f"2.16.840.1.101.3.4.3.{n}": f"SLH-DSA ({n})" for n in range(20, 32)})
KEY_OIDS = {"1.2.840.113549.1.1.1": "RSA", "1.2.840.10045.2.1": "EC", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
            "1.3.101.110": "X25519", "1.3.101.111": "X448", "1.2.840.10040.4.1": "DSA", **PQ_OIDS}

SSH_KEX = {"mlkem768x25519-sha256": "post-quantum hybrid", "sntrup761x25519-sha512": "post-quantum hybrid",
           "sntrup761x25519-sha512@openssh.com": "post-quantum hybrid"}


def classify(algorithm: str, size: int | None = None, signature_hash: str | None = None) -> str:
    """The class of a key or algorithm by the fixed table (see the module's docstring)."""
    a = algorithm.lower()
    if signature_hash and signature_hash.lower() in ("md5", "sha1"):
        return "broken now"
    if a in SSH_KEX:
        return SSH_KEX[a]
    if any(p in a for p in ("mlkem", "ml-kem", "ml-dsa", "slh-dsa")):
        return "post-quantum hybrid" if any(c in a for c in ("x25519", "secp", "p256", "p384")) else "post-quantum"
    if a.startswith(("3des", "des-", "arcfour", "rc4")) or a in ("des", "3des-cbc", "blowfish-cbc", "cast128-cbc"):
        return "broken now"
    if any(w in a for w in ("rc4", "3des", "des-cbc", "-des-", "null", "export", "-md5")) or a in ("sslv2", "sslv3",
                                                                                         "tlsv1", "tlsv1.1"):
        return "broken now"
    if a.startswith(("aes", "chacha20", "hmac-", "umac-", "tls_aes", "tls_chacha20")):
        return "symmetric"
    if a in ("rsa", "ssh-rsa", "dsa", "ssh-dss") or a.startswith(("rsa-", "ssh-rsa-")):
        if a.startswith(("dsa", "ssh-dss")) or (size is not None and size < 2048):
            return "broken now"
        return "quantum-vulnerable"
    if any(p in a for p in ("ec", "ecdsa", "ed25519", "ed448", "x25519", "x448", "curve25519", "diffie-hellman",
                            "ecdh", "sk-")):
        return "quantum-vulnerable"
    return "unknown"


class Inventory:
    def __init__(self, reader):
        self.reader = reader
        self.rows: list = []
        self.notes = Notes()

    def add(self, source: str, kind: str, algorithm: str, size: int | None = None, detail: str | None = None,
            note: str | None = None, cls: str | None = None) -> None:
        if len(self.rows) >= MAX_ROWS:
            if not any("more than" in n and "rows" in n for n in self.notes):
                self.notes.append(f"more than {MAX_ROWS} rows: the rest not listed")
            return
        self.rows.append({"source": source, "kind": kind, "algorithm": algorithm, "size": size,
                          "class": cls or classify(algorithm, size), "detail": detail, "note": note})

    def data(self, row) -> bytes | None:
        from . import files

        if (row["size"] or 0) > MAX_FILE:
            self.notes.append(f"{row['path']}: larger than {MAX_FILE} bytes: not read")
            return None
        try:
            return b"".join(files.stream(self.reader.volume, self.reader.disk, row))[:MAX_FILE]
        except Exception as exc:                        # noqa: BLE001 (one unreadable file is said, not fatal)
            self.notes.append(f"{row['path']}: " + unread_because(exc, f"not read: {failed_because(exc)}"))
            return None

    def walk(self, folder: str, depth: int = 0):
        for row in self.reader.children(folder):
            if row["kind"] == "dir" and depth < MAX_DEPTH:
                yield from self.walk(row["path"], depth + 1)
            elif row["kind"] == "file":
                yield row


# -- certificates and private keys ---------------------------------------------------------------------------------

BEGIN = re.compile(rb"-----BEGIN ([A-Z0-9 ]{1,64})-----")
MAX_BLOCKS = 4 * MAX_CERTS            # BEGIN markers looked at in one file
MAX_BLOCK = 1 << 20                   # bytes of one PEM block


END = re.compile(rb"-----END ([A-Z0-9 ]{1,64})-----")


def pem_blocks(data: bytes, problems: list | None = None) -> list[tuple[str, bytes]]:
    """(label, base64 body) of each PEM block. Every BEGIN and END marker is found in one pass each, and each BEGIN
    is paired with the next END of its label (bisect): linear, never a backtracking pattern over the file (the commit
    review of 5e44bcd9). A BEGIN with no END, or one past MAX_BLOCK bytes, is skipped and said in `problems`, and the
    blocks after it are still read: a crafted unterminated block cannot hide the certificates that follow (the
    review of a3d83301). Past MAX_BLOCKS markers the rest is not read, and said."""
    import bisect

    ends: dict = {}
    for m in END.finditer(data):
        ends.setdefault(m.group(1), []).append(m.start())
    begins = [m.start() for m in BEGIN.finditer(data)]
    out, skipped, after = [], 0, 0
    for m in BEGIN.finditer(data):
        # the cap counts blocks read, not markers: an unmatched marker costs one bisect, and counting it would let a
        # crafted run of them use up the cap before the real blocks (the test of this change found that)
        if len(out) >= MAX_BLOCKS:
            if problems is not None:
                problems.append(f"more than {MAX_BLOCKS} PEM blocks: those from byte {m.start()} on not read")
            break
        if m.start() < after:                      # inside the block before it: its body, not a new block
            continue
        positions = ends.get(m.group(1), [])
        i = bisect.bisect_left(positions, m.end())
        # another BEGIN before this one's END makes this one the unterminated block: the inner one, closed, is read
        # (the review of a48009d2: an unterminated BEGIN first swallowed the real certificate after it)
        j = bisect.bisect_left(begins, m.end())
        inner = i < len(positions) and j < len(begins) and begins[j] < positions[i]
        if inner or i == len(positions) or positions[i] - m.end() > MAX_BLOCK:
            skipped += 1
            if problems is not None and skipped <= 10:
                problems.append(f"a PEM {m.group(1).decode()} block at byte {m.start()} has no END within "
                                f"{MAX_BLOCK} bytes: skipped")
            continue
        out.append((m.group(1).decode(), data[m.end():positions[i]]))
        after = positions[i]
    if skipped > 10 and problems is not None:
        problems.append(f"{skipped} PEM blocks with no END in all: skipped")
    return out


def certificates(inv: Inventory) -> None:
    seen: set = set()
    for folder in CERT_FOLDERS:
        if inv.reader.live(folder) is None:
            continue
        for row in inv.walk(folder):
            if row["path"] in seen or not row["path"].lower().endswith(CERT_SUFFIXES):
                continue
            seen.add(row["path"])
            data = inv.data(row)
            if data:
                _certificate_file(inv, row["path"], data)


def _certificate_file(inv: Inventory, path: str, data: bytes) -> None:
    problems: list = []
    blocks = pem_blocks(data, problems)
    inv.notes.extend(f"{path}: {p}" for p in problems)
    if not blocks and path.lower().endswith((".der", ".cer", ".crt")):
        blocks = [("CERTIFICATE (DER)", None)]
    for n, (label, body) in enumerate(blocks[:MAX_CERTS]):
        if "PRIVATE KEY" in label:
            _private_key(inv, path, label, body)
            continue
        if "CERTIFICATE" not in label or "REQUEST" in label:
            continue
        try:
            der = data if body is None else base64.b64decode(b"".join(body.split()))
            _certificate(inv, path, der)
        except Exception as exc:                        # noqa: BLE001
            inv.add(path, "certificate", "?", note=f"certificate {n + 1} not read: {type(exc).__name__}",
                    cls="unknown")
    if len(blocks) > MAX_CERTS:
        inv.notes.append(f"{path}: {len(blocks)} PEM blocks: the first {MAX_CERTS} read, the rest not")


def _certificate(inv: Inventory, path: str, der: bytes, store: str | None = None) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

    cert = x509.load_der_x509_certificate(der)
    try:
        key = cert.public_key()
    except Exception:                                   # noqa: BLE001 (an algorithm this library does not load)
        key = None
    oid = cert.public_key_algorithm_oid.dotted_string
    if isinstance(key, rsa.RSAPublicKey):
        algorithm, size = "RSA", key.key_size
    elif isinstance(key, ec.EllipticCurvePublicKey):
        algorithm, size = f"EC {key.curve.name}", key.curve.key_size
    elif isinstance(key, ed25519.Ed25519PublicKey):
        algorithm, size = "Ed25519", 256
    elif isinstance(key, ed448.Ed448PublicKey):
        algorithm, size = "Ed448", 456
    elif isinstance(key, dsa.DSAPublicKey):
        algorithm, size = "DSA", key.key_size
    else:
        algorithm, size = KEY_OIDS.get(oid, oid), None
    hash_name = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None
    sig = cert.signature_algorithm_oid._name if hasattr(cert.signature_algorithm_oid, "_name") else \
        cert.signature_algorithm_oid.dotted_string
    detail = (f"store {store}; " if store else "") + (
              f"subject {cert.subject.rfc4514_string()[:200]}; issuer {cert.issuer.rfc4514_string()[:200]}; "
              f"valid {cert.not_valid_before_utc:%Y-%m-%d} to {cert.not_valid_after_utc:%Y-%m-%d}; signed {sig}")
    note = f"signed with {hash_name.upper()}: broken now" if hash_name in ("md5", "sha1") else None
    inv.add(path, "certificate", algorithm, size, detail[:600], note,
            cls=classify(algorithm, size, signature_hash=hash_name))


def _private_key(inv: Inventory, path: str, label: str, body: bytes) -> None:
    """A private key file: its type only. The key is not printed or kept; an encrypted one is said to be so."""
    if label.startswith("ENCRYPTED"):
        inv.add(path, "private-key", "encrypted PKCS#8", note="a private key, encrypted: its type is inside",
                cls="unknown")
        return
    algorithm = {"RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "EC", "DSA PRIVATE KEY": "DSA",
                 "OPENSSH PRIVATE KEY": "OpenSSH"}.get(label)
    if label == "PRIVATE KEY":                          # PKCS#8: its algorithm OID, the key itself never parsed
        algorithm = _pkcs8_algorithm(body) or "PKCS#8 (algorithm not read)"
    inv.add(path, "private-key", algorithm or label, note="a private key (only its type is given here)")


def _pkcs8_algorithm(body: bytes) -> str | None:
    from .tsp import TspError, _children, _oid, _tlv

    try:
        der = base64.b64decode(b"".join(body.split()))
        _, cs, ce, _ = _tlv(der)
        parts = _children(der, cs, ce)
        alg = _children(der, parts[1][1], parts[1][2])
        return KEY_OIDS.get(_oid(der[alg[0][1]:alg[0][2]]))
    except (TspError, ValueError, IndexError):
        return None


# -- SSH -----------------------------------------------------------------------------------------------------------

SSH_LISTS = ("kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes", "ciphers",
             "macs", "casignaturealgorithms", "hostbasedacceptedalgorithms")


SSH_FOLDERS = ("/etc/ssh", "/private/etc/ssh", "/ProgramData/ssh", "/Windows.old/ProgramData/ssh")       # Linux, macOS, Windows
SYSTEM_PROFILES = ("/Windows/System32/config/systemprofile", "/Windows.old/Windows/System32/config/systemprofile")


def _any_case(inv: Inventory, folder: str) -> list:
    """What is in a folder that Windows or macOS has, whatever the case of its name on this volume."""
    row = next((r for r in inv.reader.index.lookup_all(folder, case_insensitive=True) if r["kind"] == "dir" and not r["deleted"]), None)
    return inv.reader.children(row["path"]) if row is not None else []


def _other_homes(inv: Inventory) -> list[tuple[str, str]]:
    """(home folder, user) of a macOS or Windows system: Users, Windows.old's too, and the accounts of the system itself."""
    homes = [("/private/var/root", "root"), *((folder, "SYSTEM") for folder in SYSTEM_PROFILES)]
    for folder in ("/Users", "/Windows.old/Users", "/Documents and Settings"):
        homes += [(row["path"], row["name"]) for row in _any_case(inv, folder) if row["kind"] == "dir"]
    return homes


def ssh(inv: Inventory, homes: list) -> None:
    from .linuxpersist import key_line

    def authorized(row, user: str) -> None:
        for number, line in enumerate((inv.reader.text(row) or "").splitlines(), 1):
            found = key_line(line.strip()) if line.strip() and not line.startswith("#") else None
            if found:
                _ssh_public(inv, f"{row['path']}:{number}", f"{found[1]} {found[2]}", "ssh-authorized-key", user)

    def named(row, exact: bool) -> str:
        """Its name, as the system that reads it compares it: Windows and macOS open Authorized_Keys too, Linux does not."""
        name = row["path"].rsplit("/", 1)[-1]
        return name if exact else name.lower()

    for folder, row in ((folder, row) for folder in SSH_FOLDERS for row in _any_case(inv, folder)):
        name = named(row, folder == "/etc/ssh")
        if row["kind"] == "file" and name == "administrators_authorized_keys":
            authorized(row, "every administrator")         # Windows' sshd reads it in place of an administrator's own
        elif row["kind"] == "file" and name.startswith("ssh_host_") and name.endswith("_key.pub"):
            _ssh_public(inv, row["path"], (inv.reader.text(row) or "").strip(), "ssh-host-key")
        elif row["kind"] == "file" and name in ("sshd_config", "ssh_config"):
            _ssh_config(inv, row["path"], inv.reader.text(row) or "")
        elif row["kind"] == "dir" and name in ("sshd_config.d", "ssh_config.d"):
            for inner in inv.reader.children(row["path"]):
                if inner["kind"] == "file" and named(inner, folder == "/etc/ssh").endswith(".conf"):
                    _ssh_config(inv, inner["path"], inv.reader.text(inner) or "")
    others = dict(_other_homes(inv))            # what /etc/passwd says of one of these (a file can be planted) changes nothing of it
    linux = {home for home, _ in homes} - set(others)
    given: set = set()              # the index's own numbers of the entries read: a volume can hold /users/ann beside /Users/ann
    everyone = {**others, **{home: user for home, user in homes if home not in others}}
    exact = {home: inv.reader.children(f"{home}/.ssh") for home in everyone}
    # A folder is first its own account's: a line of /etc/passwd with it in other letters gave one account's keys to another (the commit
    # security review of ee70b728). Windows and macOS find it by such letters too; for a home that /etc/passwd alone names, it is said
    for home, rows in [*exact.items(), *((home, _any_case(inv, f"{home}/.ssh")) for home in everyone if not exact[home])]:
        user = everyone[home]
        if home not in others and not exact[home]:
            user = f"{user}, perhaps: /etc/passwd has this folder in other letters"
        for row in rows:
            if row["id"] in given:
                continue
            given.add(row["id"])
            name = named(row, home in linux)
            if row["kind"] != "file":
                continue
            if name.endswith(".pub"):
                _ssh_public(inv, row["path"], (inv.reader.text(row) or "").strip(), "ssh-user-key", user)
            elif name in ("authorized_keys", "authorized_keys2"):
                authorized(row, user)
            elif name in ("config",):
                _ssh_config(inv, row["path"], inv.reader.text(row) or "")


def _ssh_public(inv: Inventory, source: str, line: str, kind: str, user: str | None = None) -> None:
    words = line.split()
    if len(words) < 2:
        return
    algorithm, blob = words[0], words[1]
    size = _ssh_rsa_bits(blob) if algorithm.startswith("ssh-rsa") else {"ssh-dss": 1024}.get(algorithm)
    inv.add(source, kind, algorithm, size, f"user {user}" if user else None)


def _ssh_rsa_bits(blob: str) -> int | None:
    """An ssh-rsa key's modulus size: its body is the type, then e, then n, each with a 4-byte length."""
    try:
        raw = base64.b64decode(blob, validate=True)
        at = 0
        for _ in range(2):
            (n,) = struct.unpack_from(">I", raw, at)
            at += 4 + n
        (n,) = struct.unpack_from(">I", raw, at)
        modulus = raw[at + 4:at + 4 + n].lstrip(b"\0")
        return len(modulus) * 8 - (8 - modulus[0].bit_length()) if modulus else None
    except (ValueError, struct.error, IndexError):
        return None


def _ssh_config(inv: Inventory, path: str, text: str) -> None:
    for number, line in enumerate(text.splitlines(), 1):
        words = line.split(None, 1)
        if len(words) == 2 and words[0].lower() in SSH_LISTS and not line.lstrip().startswith("#"):
            for algorithm in words[1].lstrip("+-^").split(","):
                if algorithm.strip():
                    inv.add(f"{path}:{number}", f"ssh-config {words[0]}", algorithm.strip())


# -- TLS servers ---------------------------------------------------------------------------------------------------

TLS_FOLDERS = ("/etc/nginx", "/etc/apache2", "/etc/httpd", "/usr/local/etc/nginx", "/usr/local/etc/httpd")
GROUPS = {"prime256v1": "secp256r1", "p-256": "secp256r1", "p-384": "secp384r1", "p-521": "secp521r1"}
OLD_PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")
ALL_PROTOCOLS = ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")   # Apache's `all` (SSLv3 too where the OpenSSL still has it)
# OpenSSL cipher-string keywords that enable broken suites; any other keyword (HIGH, DEFAULT) depends on the server's
# OpenSSL version: listed as unknown, not skipped (the commit review of 597ce37b)
WEAK_KEYWORDS = {"rc4", "null", "enull", "anull", "export", "exp", "des", "3des", "md5", "low", "adh", "aecdh",
                 "complementofall", "sslv3", "idea", "seed", "all"}


def suite_class(token: str) -> tuple[str, str | None]:
    """A TLS cipher suite's class (and a note): TLS 1.3's suites are symmetric only; a TLS 1.2 suite's key exchange is
    what breaks it: ECDHE, DHE or (with no prefix) RSA, all quantum-vulnerable, RSA with no forward secrecy."""
    t = token.lower()
    if any(w in t for w in ("rc4", "3des", "des-cbc", "-des-", "null", "export", "exp-", "-md5", "adh-", "aecdh-")):
        return "broken now", None
    if t.startswith(("tls_aes", "tls_chacha20")):
        return "symmetric", "a TLS 1.3 suite: the key exchange is the group's"
    if t.startswith(("ecdhe-", "dhe-", "edh-", "tls_ecdhe", "tls_dhe")):
        return "quantum-vulnerable", None
    if t.startswith(("aes", "camellia", "aria", "chacha20")) or t.startswith("tls_rsa"):
        return "quantum-vulnerable", "RSA key exchange: no forward secrecy"
    return "unknown", None


MAX_TLS_FILES = 2000
MAX_INCLUDES = 20_000                 # include patterns followed in all, and each file's at most 200 (the review of ad30e1e6)
SKIP_WALKED = (".pem", ".crt", ".key", ".csr", ".types", ".png", ".html")
INCLUDE = re.compile(r"^\s*(include|includeoptional)\s+\"?([^\";]+)\"?", re.I | re.M)


def tls_config(inv: Inventory) -> None:
    """nginx's and Apache's TLS directives: old protocols (broken now), each cipher suite and each key-exchange
    group named. A server with TLS but no group directive uses its OpenSSL's defaults: said, not guessed.

    Every file under the servers' folders is read, a link through to its target (Debian enables a site by a link in
    sites-enabled), and each file an include names, wherever it is (glob patterns, to a depth of four): a setting
    in a linked or included file is not missed (the commit review of 83cc37f8). What a link or include leads to
    that is not on the volume is said."""
    from .linuxpersist import _followed

    from collections import deque

    read: dict = {}                                    # target path -> the links that enable it
    queue: deque = deque()                             # (row, depth, named by an include)
    queued: set = set()
    named_by_include: set = set()                      # paths an include names: read whatever their name
    skipped_by_name: dict = {}                         # walked files passed over by name: an include brings them back
    for folder in TLS_FOLDERS:
        if inv.reader.live(folder) is None:
            continue
        for row in _walk_all(inv, folder):
            if row["kind"] == "symlink":
                target, said = _followed(inv.reader, row)
                if target is None:
                    inv.notes.append(f"{row['path']}: {said}")
                    continue
                read.setdefault(target["path"], []).append(row["path"])
                if target["path"] not in queued:
                    queued.add(target["path"])
                    queue.append((target, 0, False))
            else:
                read.setdefault(row["path"], [])
                if row["path"] not in queued:
                    queued.add(row["path"])
                    queue.append((row, 0, False))
    done: set = set()
    followed, stopped = 0, False
    while queue:
        row, depth, named = queue.popleft()
        # a file found by walking a folder and named like a certificate or a page is not a configuration; one an
        # include names is read whatever its name (the review of ad30e1e6)
        if row["path"] in done:
            continue
        if not (named or row["path"] in named_by_include) and row["path"].endswith(SKIP_WALKED):
            skipped_by_name[row["path"]] = row         # an include read later can still name it (the review of 83b74f29)
            continue
        if len(done) >= MAX_TLS_FILES:
            inv.notes.append(f"more than {MAX_TLS_FILES} web server configuration files: the rest not read")
            break
        done.add(row["path"])
        text = inv.reader.text(row) or ""
        links = read.get(row["path"]) or []
        _tls_file(inv, row["path"], text, f"enabled by the link {', '.join(links)}" if links else None)
        patterns = list(dict.fromkeys(p.strip() for _k, p in INCLUDE.findall(text)))    # each once
        if patterns and depth >= 4:
            inv.notes.append(f"{row['path']}: its includes ({', '.join(patterns[:5])}) not followed: four levels "
                             f"of includes deep")
            continue
        if len(patterns) > 200:
            inv.notes.append(f"{row['path']}: {len(patterns)} include lines: the first 200 followed")
        for pattern in patterns[:200]:
            # past the cap no include is followed, but every file already queued (each walked one) is still read
            # (the review of 692e2b04: the cap cleared the queue, dropping walked files unread)
            if stopped:
                break
            followed += 1
            if followed > MAX_INCLUDES:
                inv.notes.append(f"more than {MAX_INCLUDES} includes followed: those after not followed")
                stopped = True
                break
            for target in _glob(inv, pattern, row["path"]):
                named_by_include.add(target["path"])   # also when it was queued already, by the walk
                if target["path"] in skipped_by_name and target["path"] not in done:
                    queue.append((skipped_by_name.pop(target["path"]), depth + 1, True))   # passed over before
                elif target["path"] not in queued:
                    queued.add(target["path"])
                    queue.append((target, depth + 1, True))


def _walk_all(inv: Inventory, folder: str, depth: int = 0):
    """Files and links under `folder` (links not entered)."""
    for row in inv.reader.children(folder):
        if row["kind"] == "dir" and depth < MAX_DEPTH:
            yield from _walk_all(inv, row["path"], depth + 1)
        elif row["kind"] in ("file", "symlink"):
            yield row


def _glob(inv: Inventory, pattern: str, including: str) -> list:
    """The files an include names: a path or a glob, relative to the including server's root folder (where the file
    sits under /etc/nginx or /etc/apache2), links followed. One that names nothing on the volume is said."""
    import fnmatch
    import posixpath

    from .linuxpersist import _followed

    if not pattern.startswith("/"):
        root = next((f for f in TLS_FOLDERS if including.startswith(f + "/")), posixpath.dirname(including))
        pattern = posixpath.join(root, pattern)
    folder, leaf = posixpath.split(posixpath.normpath(pattern))
    if any(c in folder for c in "*?["):
        inv.notes.append(f"{including}: include {pattern}: a pattern in its folder part is not followed")
        return []
    found = []
    for row in inv.reader.children(folder) if any(c in leaf for c in "*?[") else [inv.reader.live(pattern)]:
        if row is None or not fnmatch.fnmatchcase(row["path"].rsplit("/", 1)[-1], leaf):
            continue
        target, said = _followed(inv.reader, row) if row["kind"] == "symlink" else (row, None)
        if target is not None and target["kind"] == "file":
            found.append(target)
        elif said:
            inv.notes.append(f"{row['path']}: {said}")
    if not found and not any(c in leaf for c in "*?["):
        inv.notes.remark(f"{including}: include {pattern}: not on this volume")
    return found


def _tls_file(inv: Inventory, path: str, text: str, enabled_by: str | None = None) -> None:
    before = len(inv.rows)
    tls_on = groups_set = False
    # nginx puts several directives on a line (`server { ssl_protocols TLSv1.2; }`): each statement between ; { } is
    # read; Apache's are one a line, with no braces
    statements = ((number, part.strip()) for number, raw in enumerate(text.splitlines(), 1)
                  for part in re.split(r"[;{}]", raw.split("#", 1)[0]))
    for number, line in statements:
        words = line.split(None, 1)
        if len(words) < 2:
            continue
        # stripped again after the quotes: a value of quoted spaces (" ") was not empty yet had nothing to split
        # (our commit security review of 527f6bdc)
        key, value = words[0].lower(), words[1].strip().strip("\"'").strip()
        if not value:
            continue        # an empty quoted value (ssl_conf_command "";): nothing set, and nothing to split
        where = f"{path}:{number}"
        if key in ("ssl_protocols", "sslprotocol"):
            tls_on = True
            # evaluated as the server does: in order, `all` adding every protocol, +X adding, -X removing, a bare
            # name adding (nginx lists exactly); then each old protocol left is listed (the review of 597ce37b)
            enabled: dict = {}
            for token in value.replace(",", " ").split():
                name = token.lstrip("+-")
                canon = next((p for p in OLD_PROTOCOLS + ALL_PROTOCOLS if p.lower() == name.lower()), name)
                if name.lower() == "all":
                    for p in ALL_PROTOCOLS:
                        enabled[p] = "enabled by `all`"
                elif token.startswith("-"):
                    enabled.pop(canon, None)
                else:
                    enabled[canon] = "enabled"
            for p, how in enabled.items():
                if p in OLD_PROTOCOLS:
                    inv.add(where, f"tls-config {words[0]}", p, note=f"an old protocol, {how}", cls="broken now")
            if key == "sslprotocol" and "all" in value.lower() and "-sslv3" not in value.lower():
                inv.add(where, f"tls-config {words[0]}", "SSLv3", cls="unknown",
                        note="`all` includes SSLv3 where the server's OpenSSL still has it (most no longer do)")
        elif key in ("ssl_ciphers", "sslciphersuite") or key in ("ssl_conf_command", "sslopensslconfcmd") and \
                value.split(None, 1)[0].lower() in ("cipherstring", "ciphersuites"):
            tls_on = True
            # what each takes (the engineering review's D-216: the first word was always dropped where the value had
            # a space, so a quoted list lost its first suite, and Apache's SSLOpenSSLConfCmd CipherString was not
            # read): a conf command (nginx's ssl_conf_command, Apache's SSLOpenSSLConfCmd) its value after the command
            # name; SSLCipherSuite an optional protocol first (SSL, TLSv1.3); ssl_ciphers the whole value
            parts = value.split(None, 1)
            if key in ("ssl_conf_command", "sslopensslconfcmd"):
                suites = parts[1].strip().strip("\"'") if len(parts) == 2 else ""
            elif key == "sslciphersuite" and len(parts) == 2 and parts[0].lower() in ("ssl", "tlsv1.3"):
                suites = parts[1]
            else:
                suites = value
            for token in suites.replace(",", ":").replace(" ", ":").split(":"):
                token = token.strip().lstrip("+")
                if not token or token[0] in "!-":
                    continue                          # an exclusion: not enabled
                if token.lower() in WEAK_KEYWORDS:
                    inv.add(where, f"tls-config {words[0]}", token, cls="broken now",
                            note="an OpenSSL keyword enabling broken suites")
                elif "-" not in token and "_" not in token:
                    inv.add(where, f"tls-config {words[0]}", token, cls="unknown",
                            note="an OpenSSL keyword: the suites it names depend on the server's OpenSSL")
                else:
                    cls, note = suite_class(token)
                    inv.add(where, f"tls-config {words[0]}", token, cls=cls, note=note)
        elif key in ("ssl_ecdh_curve", "sslopensslconfcmd", "ssl_conf_command"):
            body = value
            if key != "ssl_ecdh_curve":
                head = value.split(None, 1)
                if head[0].lower() not in ("groups", "curves") or len(head) < 2:
                    continue
                body = head[1]
            tls_on = groups_set = True
            for token in body.replace(",", ":").split(":"):
                token = token.strip()
                if token and token.lower() != "auto":
                    inv.add(where, f"tls-config {words[0]}", GROUPS.get(token.lower(), token))
        elif key in ("ssl_certificate", "sslcertificatefile", "listen") and ("ssl" in value or key != "listen"):
            tls_on = True
    if tls_on and not groups_set:
        inv.add(path, "tls-config groups", "OpenSSL's defaults", cls="unknown",
                note="TLS is set up here but no key-exchange group is named: the server's OpenSSL chooses (since "
                     "3.5 it offers X25519MLKEM768 first; before, classical groups only)")
    if enabled_by:
        for row in inv.rows[before:]:
            row["note"] = f"{row['note']}; {enabled_by}" if row["note"] else enabled_by


# -- Windows certificate stores -----------------------------------------------------------------------------------

STORE_ROOTS = ("Microsoft\\SystemCertificates", "Policies\\Microsoft\\SystemCertificates",
               "Microsoft\\EnterpriseCertificates")
USER_STORE_ROOTS = ("Software\\Microsoft\\SystemCertificates", "Software\\Policies\\Microsoft\\SystemCertificates")
SERVICES = "Microsoft\\Cryptography\\Services"       # SOFTWARE: SERVICE\\SystemCertificates, the stores of a service
MAX_SERVICES = 2000
CERT_PROP = 32                       # CERT_CERT_PROP_ID: the certificate's DER in a store's serialized property list
MAX_STORE_CERTS = 20_000             # certificates read from one hive
MAX_PROPS = 256                      # properties of one serialized certificate


def store_certificate(blob: bytes) -> bytes | None:
    """The DER certificate in a Windows store's serialized certificate (a registry Blob, or a file of a user's
    store): its properties are (id, 1, length, data) in turn, the certificate the one with id 32."""
    at = 0
    for _ in range(MAX_PROPS):
        if at + 12 > len(blob):
            return None
        prop, _reserved, length = struct.unpack_from("<III", blob, at)
        at += 12
        if at + length > len(blob):
            return None
        if prop == CERT_PROP:
            return blob[at:at + length]
        at += length
    return None


def windows_stores(inv: Inventory, volume, disk, index) -> None:
    """The certificates of Windows' certificate stores: the machine's (SOFTWARE: SystemCertificates, its Group
    Policy copy, EnterpriseCertificates, those of a service), each user's and SYSTEM's own (NTUSER.DAT, config\\DEFAULT: SystemCertificates,
    its Group Policy copy) and each user's store files
    (AppData\\Roaming\\Microsoft\\SystemCertificates). Each store's name is in the row (Root, CA, My, Disallowed...)."""
    from . import execution, registry, timezone

    hives, _more = timezone.config_hives(index, "software")
    users, more_users = execution.user_hives(index)
    if more_users:
        inv.notes.append(f"more than {execution.MAX_USER_HIVES} NTUSER.DAT files: only the first ones read")
    for row, roots in [(h, STORE_ROOTS) for h in hives] + [(u, USER_STORE_ROOTS) for u in users]:
        try:
            hive, _replayed, _logs = timezone.load_hive(volume, disk, index, row)
        except Exception as exc:                        # noqa: BLE001 (a crafted hive can fail anywhere)
            inv.notes.append(f"{row['path']}: " + unread_because(exc, f"not read: {failed_because(exc)}"))
            continue
        notes: list = []
        if roots is STORE_ROOTS:
            services, whole = registry.open_whole(hive, SERVICES)
            names = [sub.name for sub in itertools.islice(services.subkeys(), MAX_SERVICES + 1)] if services is not None else []
            if len(names) > MAX_SERVICES or not whole:
                inv.notes.append(f"{row['path']}: not every service was looked at for certificate stores of its own")
            roots = roots + tuple(f"{SERVICES}\\{name}\\SystemCertificates" for name in names[:MAX_SERVICES])
        _hive_stores(inv, hive, row, roots, notes)
        for said in registry.add_lookup_notes(notes, hive):
            absent = said.startswith("no ") and "read" not in said          # (a key that is not there)
            (inv.notes.remark if absent else inv.notes.append)(f"{row['path']}: {said}")
    for row in index.db.execute(
            "SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND lower(path) LIKE "
            "'%/appdata/roaming/microsoft/systemcertificates/%/certificates/%' LIMIT ?", (MAX_STORE_CERTS,)):
        store = row["path"].split("/")[-3]
        _store_entry(inv, row["path"], store, inv.data(row))


def _hive_stores(inv: Inventory, hive, row, roots, notes: list) -> None:
    """One hive's stores, at most MAX_STORE_CERTS certificates in all: the cap ends the whole walk, said once (the
    review of 8e89aa43: it ended only the innermost loop)."""
    from . import registry

    read = 0
    for root in roots:
        try:
            top = registry.open_path(hive, root, notes)
        except Exception:                               # noqa: BLE001 (no such key in this hive)
            continue
        for store in top.subkeys():
            try:
                certs = registry.open_path(hive, f"{root}\\{store.name}\\Certificates", notes)
            except Exception:                           # noqa: BLE001 (a store with no Certificates key)
                continue
            for cert_key in certs.subkeys():
                read += 1
                if read > MAX_STORE_CERTS:
                    inv.notes.append(f"{row['path']}: more than {MAX_STORE_CERTS} certificates: the rest not read")
                    return
                blob = registry.values(cert_key, notes).get("Blob")
                _store_entry(inv, f"{row['path']}\\{root}\\{store.name}\\{cert_key.name}", store.name, blob)


def _store_entry(inv: Inventory, where: str, store: str, blob) -> None:
    der = store_certificate(bytes(blob)) if isinstance(blob, (bytes, bytearray)) else None
    if der is None:
        inv.add(where, "certificate", "?", cls="unknown", note=f"store {store}: its serialized certificate not read")
        return
    try:
        _certificate(inv, where, der, store)     # the store named as the row is made: a capped row changes none
    except Exception as exc:                            # noqa: BLE001
        inv.add(where, "certificate", "?", cls="unknown", note=f"store {store}: not read: {type(exc).__name__}")


# -- disk encryption -------------------------------------------------------------------------------------------------

def disk_encryption(inv: Inventory, disk_obj) -> None:
    """The cipher each encrypted volume of the disk uses, from its own header (no key needed): LUKS (the segment's
    cipher, the key size, each key slot's key derivation), BitLocker (the FVEK's type), FileVault (AES-XTS, as APFS
    defines it), ZFS native encryption (its suite, once the dataset is unlocked)."""
    from . import disk as diskmod

    try:
        with answered():
            volumes = diskmod.volumes(disk_obj)
    except Exception as exc:                            # noqa: BLE001 (a disk whose volumes do not list is said)
        inv.notes.append("the disk's volumes, whose encryption would be listed here: "
                         + unread_because(exc, f"not listed: {type(exc).__name__}"))
        return
    for vol in volumes:
        where = f"volume {vol.label}"
        raw = diskmod.SubFile(disk_obj, vol.place, vol.size) if vol.place is not None else vol.fh
        try:
            with answered():
                # volumes() leaves it to the unlock
                encryption = vol.encryption or (None if vol.fs_type else diskmod.encryption_left(raw))
                if encryption == "luks":
                    _luks(inv, where, raw)
                elif encryption == "bitlocker":
                    _bitlocker(inv, where, raw)
                elif vol.encryption == "apfs":
                    inv.add(where, "volume-encryption", "aes-xts-128 (FileVault)", 256, vol.description[:200],
                            note="APFS encrypts with AES-XTS, a 256-bit key (two AES-128 keys)", cls="symmetric")
                elif vol.fs_type == "zfs" and getattr(getattr(vol.fs, "dataset", None), "bp", None) is not None and \
                        vol.fs.dataset.bp.encrypted:
                    _zfs(inv, where, vol)
        except Exception as exc:                        # noqa: BLE001 (one unreadable header is said, not fatal)
            inv.add(where, "volume-encryption", vol.encryption or "encrypted", cls="unknown",
                    note="its encryption header " + unread_because(exc, f"not read: {type(exc).__name__}"))


def _aes_note(bits: int | None) -> str | None:
    return ("AES-128: a quantum computer would halve it to about 64 bits (Grover)" if bits == 128 else None)


def _luks(inv: Inventory, where: str, raw) -> None:
    from .disk import open_luks

    from . import needs

    problem = needs.too_old("dissect.fve")
    if problem:
        inv.add(where, "volume-encryption", "LUKS", cls="unknown", note=f"its encryption header not read: {problem}")
        return
    luks = open_luks(raw)           # its sizes checked: they are read lengths, and a crafted one reads the whole volume
    if luks.cipher_name:                                # LUKS1: the header's cipher, mode and key size
        cipher = f"{luks.cipher_name}-{luks.cipher_mode}"
        bits = getattr(luks.header, "key_bytes", 0) * 8 or None
    else:                                               # LUKS2: the first segment's encryption and a key slot's size
        segment = luks.find_segment(0)
        cipher = segment.encryption if segment else "?"
        sizes = [k.key_size for k in luks.keyslots.values() if getattr(k, "key_size", None)]
        bits = sizes[0] * 8 if sizes else None
    aes_bits = bits // 2 if bits and "xts" in cipher else bits     # XTS's key is two AES keys
    inv.add(where, "volume-encryption", f"LUKS {cipher}", bits,
            note="; ".join(filter(None, (luks.cdexp_note, _aes_note(aes_bits)))) or None,
            cls="symmetric" if cipher.startswith(("aes", "twofish", "serpent")) else classify(cipher))
    for number, slot in getattr(luks, "keyslots", {}).items():
        kdf = getattr(slot, "kdf", None)
        if kdf is not None:
            inv.add(f"{where} key slot {number}", "volume-key-slot", f"{kdf.type} ({kdf.hash or 'argon2'})",
                    detail=f"iterations {kdf.iterations}" if kdf.iterations else
                    f"memory {kdf.memory} KiB, time {kdf.time}", cls="symmetric",
                    note="a passphrase's strength is the slot's: its key derivation sets the cost of guessing it")


def _bitlocker(inv: Inventory, where: str, raw) -> None:
    from dissect.fve.bde import BDE
    from dissect.fve.bde.c_bde import CIPHER_MAP

    bde = BDE(raw)
    kind = bde.information.fvek_type
    cipher = CIPHER_MAP.get(kind, str(kind))
    bits = 256 if "-256-" in cipher else 128 if "-128-" in cipher else None
    note = _aes_note(bits)
    if "elephant" in cipher:
        note = "; ".join(filter(None, [note, "the Elephant diffuser of Windows Vista and 7 (AES-CBC)"]))
    inv.add(where, "volume-encryption", f"BitLocker {cipher}", bits, note=note, cls="symmetric")


def _zfs(inv: Inventory, where: str, vol) -> None:
    from .zfs.crypt import SUITES

    key = getattr(vol.fs, "key", None)
    if key is None:
        inv.add(where, "volume-encryption", "ZFS native encryption", cls="unknown",
                note="locked: its suite is read once it is unlocked (cdexp unlock)")
        return
    name, size = SUITES.get(key.suite, (f"suite {key.suite}", None))
    inv.add(where, "volume-encryption", f"ZFS {name}", size * 8 if size else None, note=_aes_note(
        size * 8 if size else None), cls="symmetric")


def find(volume, disk, index) -> tuple[list, list]:
    """(rows, notes) of the volume's inventory."""
    from .linuxpersist import Reader, _homes

    reader = Reader(volume, disk, index)
    inv = Inventory(reader)
    certificates(inv)
    ssh(inv, _homes(reader))
    tls_config(inv)
    windows_stores(inv, volume, disk, index)
    if disk is not None:
        disk_encryption(inv, disk)
    inv.notes.extend(reader.notes)
    return inv.rows, inv.notes
