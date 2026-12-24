"""Evidence seals: a signed statement about one file cdexp wrote (an export manifest, a custody record, or the case
record at a checkpoint), verifiable offline. The design and the owner's decisions are docs/design/evidence-seal-keys.md
and docs/design/evidence-seal-statement.md (2026-12-11):

- two signatures over the same canonical statement, ML-DSA-87 (FIPS 204) and Ed25519, both or neither;
- the keys in one file in cdexp's configuration folder, encrypted under a passphrase (scrypt, then AES-256-GCM),
  asked for by every sealing command and never stored;
- the statement plain canonical JSON (UTF-8, keys sorted, no whitespace, strings and integers only), saved beside its
  subject as NAME.seal.json with the signatures and public keys; trust comes from fingerprints the verifier is given.

A seal says what was observed, never a conclusion: these bytes, of this size and these hashes, written by this build.
"""

import base64
import csv
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from . import bulkhash

FORMAT = "cdexp-seal/1"
FIELDS = {"format", "kind", "subject", "counts", "build", "sealed_at", "clock", "signers"}   # a statement holds these only
KEY_FORMAT = "cdexp-seal-key/1"
CONTEXT = b"cdexp-seal-v1"             # ML-DSA's context string (FIPS 204); Ed25519 signs CONTEXT + NUL + statement
KEY_FILE = "seal-key.json"
SETTINGS = "seal-settings.json"           # the timestamp service, if the examiner named one (none by default)
SUFFIX = ".seal.json"
SCRYPT = {"n": 1 << 17, "r": 8, "p": 1}    # about a second and 128 MiB to derive: slow to guess a stolen file's passphrase
MAX_SUBJECT = 1 << 40                  # a subject is hashed whole; past this it is refused
MAX_SEAL = 64 * 1024                   # a seal file is read whole; past this it is refused


class SealError(Exception):
    pass


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _unb64(text, what: str) -> bytes:
    try:
        return base64.b64decode(str(text), validate=True)
    except ValueError:
        raise SealError(f"{what} is not base64") from None


def canonical(obj) -> bytes:
    """The statement's one encoding: UTF-8 JSON, keys sorted, no whitespace; strings, integers, lists and objects."""
    def check(value):
        if isinstance(value, bool) or value is None or isinstance(value, float):
            raise SealError("a statement holds strings, integers, lists and objects only")
        if isinstance(value, dict):
            for k, v in value.items():
                if not isinstance(k, str):
                    raise SealError("a statement's keys are strings")
                check(v)
        elif isinstance(value, list):
            for v in value:
                check(v)
        elif not isinstance(value, (str, int)):
            raise SealError(f"a statement cannot hold {type(value).__name__}")
    check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def fingerprint(algorithm: str, public: bytes) -> str:
    """A public key's fingerprint: the algorithm's name and the SHA-256 of its raw public key, base64 without padding."""
    return f"{algorithm}:SHA256:" + base64.b64encode(hashlib.sha256(public).digest()).decode().rstrip("=")


# -- the key file ----------------------------------------------------------------------------------------------

def _derive(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, n=SCRYPT["n"], r=SCRYPT["r"], p=SCRYPT["p"],
                          maxmem=256 << 20, dklen=32)


def make_key(config: Path, passphrase: str) -> dict:
    """A new key pair (ML-DSA-87 and Ed25519), saved encrypted in CONFIG/seal-key.json, never over one there.
    Returns the public part: the two fingerprints."""
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from . import build, private

    if len(passphrase) < 12:
        raise SealError("a seal key's passphrase is at least 12 characters")
    pq, classic = mldsa.MLDSA87PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
    secret = json.dumps({"ml-dsa-87": _b64(pq.private_bytes_raw()), "ed25519": _b64(classic.private_bytes_raw())})
    salt, nonce = os.urandom(16), os.urandom(12)
    public = {"ml-dsa-87": _b64(pq.public_key().public_bytes_raw()),
              "ed25519": _b64(classic.public_key().public_bytes_raw())}
    header = {"format": KEY_FORMAT, "kdf": {"name": "scrypt", **SCRYPT, "salt": _b64(salt)}, "aead": "AES-256-GCM",
              "public": public, "made": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "build": build.version()}
    sealed = AESGCM(_derive(passphrase, salt)).encrypt(nonce, secret.encode(), canonical(header))
    path = Path(config) / KEY_FILE
    private.mkdir(Path(config))
    try:
        fd = private.open_new(path, os.O_WRONLY | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0))
    except FileExistsError:
        raise SealError(f"{path} exists: a seal key is never replaced (move it away to make another)") from None
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({**header, "nonce": _b64(nonce), "secret": _b64(sealed)}, f, indent=1)
    return {"path": str(path), "fingerprints": public_fingerprints(public)}


def public_fingerprints(public: dict) -> list[str]:
    return [fingerprint(a, _unb64(public[a], f"the {a} public key")) for a in ("ml-dsa-87", "ed25519")]


def read_public(config: Path) -> dict:
    """The key file's public part, with no passphrase: to name its fingerprints."""
    data = _key_file(config)
    return {"path": str(Path(config) / KEY_FILE), "fingerprints": public_fingerprints(data["public"])}


def _key_file(config: Path) -> dict:
    from . import private

    path = Path(config) / KEY_FILE
    try:
        data = json.loads(private.read_text(path))
    except FileNotFoundError:
        raise SealError(f"no seal key ({path}): make one with `cdexp seal key`") from None
    except (OSError, ValueError) as exc:
        raise SealError(f"{path}: {exc}") from None
    if not isinstance(data, dict) or data.get("format") != KEY_FORMAT:
        raise SealError(f"{path}: not a {KEY_FORMAT} file")
    return data


def check_passphrase(config: Path, passphrase: str) -> None:
    """SealError unless the passphrase opens the seal key: asked before a long command starts."""
    _unlock(config, passphrase)


def _unlock(config: Path, passphrase: str):
    """The two private keys, from the key file and its passphrase."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    data = _key_file(config)
    kdf = data.get("kdf") or {}
    if kdf.get("name") != "scrypt" or {k: kdf.get(k) for k in SCRYPT} != SCRYPT:
        raise SealError("the seal key's key derivation is not the one this build uses")
    header = {k: data[k] for k in ("format", "kdf", "aead", "public", "made", "build") if k in data}
    try:
        secret = AESGCM(_derive(passphrase, _unb64(kdf.get("salt"), "the salt"))).decrypt(
            _unb64(data.get("nonce"), "the nonce"), _unb64(data.get("secret"), "the key"), canonical(header))
    except InvalidTag:
        raise SealError("the passphrase does not open the seal key (or the key file was changed)") from None
    keys = json.loads(secret)
    pq = mldsa.MLDSA87PrivateKey.from_seed_bytes(_unb64(keys["ml-dsa-87"], "the ML-DSA key"))
    classic = ed25519.Ed25519PrivateKey.from_private_bytes(_unb64(keys["ed25519"], "the Ed25519 key"))
    if [_b64(pq.public_key().public_bytes_raw()), _b64(classic.public_key().public_bytes_raw())] != \
            [data["public"]["ml-dsa-87"], data["public"]["ed25519"]]:
        raise SealError("the seal key's public part does not match its private keys")
    return pq, classic


# -- sealing and verifying ---------------------------------------------------------------------------------------

def _digests(path: Path) -> dict:
    size, sha256, sha384 = 0, bulkhash.sha256(), bulkhash.sha384()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            size += len(block)
            if size > MAX_SUBJECT:
                raise SealError(f"{path.name}: over {MAX_SUBJECT} bytes: not sealed")
            sha256.update(block)
            sha384.update(block)
    return {"size": size, "sha256": sha256.hexdigest(), "sha384": sha384.hexdigest()}


def _kind_and_counts(path: Path) -> tuple[str, dict]:
    """What the subject is, and the counts the seal carries for it."""
    from . import case, files

    if path.name == case.RECORD:
        check = case.verify(path.parent)
        if check["problems"]:
            raise SealError(f"the record does not verify ({check['problems'][0]}): a seal would certify a break")
        with path.open("rb") as fh:
            first = fh.readline().rstrip(b"\r\n")
        return "case-checkpoint", {"lines": check["lines"], "last_hash": check["last_hash"] or "",
                                   "first_line_sha256": case.line_hash(first) if first else ""}
    with path.open("rb") as fh:
        head = fh.read(4096)
    if head.startswith(",".join(files.MANIFEST_COLUMNS[:7]).encode()):
        rows = not_exported = partial = 0
        with open(path, encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                rows += 1
                not_exported += (row.get("notes") or "").startswith("NOT EXPORTED")
                partial += bool(files.not_whole(row))
        return "export-manifest", {"rows": rows, "not_exported": not_exported, "not_whole": partial}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError):
        data = None
    if isinstance(data, dict) and "verification" in data:
        return "custody", {"verified": 1 if (data.get("verification") or {}).get("ok") else 0}
    raise SealError(f"{path.name}: not an export manifest, a custody record or the case record: not sealed")


def statement(path: Path) -> dict:
    from . import build

    kind, counts = _kind_and_counts(path)
    return {"format": FORMAT, "kind": kind, "subject": {"name": path.name, **_digests(path)}, "counts": counts,
            "build": build.version(),
            "sealed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "clock": "this computer's clock: not attested"}


def timestamp_service(config: Path) -> str | None:
    from . import private

    try:
        data = json.loads(private.read_text(Path(config) / SETTINGS))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise SealError(f"{SETTINGS}: {exc}") from None
    url = data.get("timestamp_service") if isinstance(data, dict) else None
    return url if isinstance(url, str) and url else None


def set_timestamp_service(config: Path, url: str | None) -> None:
    """Name the RFC 3161 service --timestamp asks (an https:// or http:// URL), or with None forget it."""
    from . import private

    if url is not None and not url.lower().startswith(("https://", "http://")):
        raise SealError("a timestamp service is an https:// (or http://) URL")
    path = Path(config) / SETTINGS
    private.mkdir(Path(config))
    private.write_text(path, json.dumps({"timestamp_service": url} if url else {}))


def timestamp_digest(signatures: dict) -> bytes:
    """What a seal's timestamp covers: SHA-384 of the ML-DSA-87 signature then the Ed25519 one (as stored, decoded),
    so the timestamp shows the seal was made by then."""
    return hashlib.sha384(_unb64(signatures.get("ml-dsa-87", ""), "the ML-DSA signature")
                          + _unb64(signatures.get("ed25519", ""), "the Ed25519 signature")).digest()


def seal(config: Path, path: Path, passphrase: str, timestamp: bool = False) -> Path:
    """Seal `path`: NAME.seal.json beside it, never over one there. With `timestamp`, the configured RFC 3161 service
    is asked for a timestamp of its signatures first (the owner's decision: only when asked, no service by default);
    if it does not give one, nothing is written."""
    from . import private

    path = Path(path)
    pq, classic = _unlock(config, passphrase)
    body = statement(path)
    public = {"ml-dsa-87": pq.public_key().public_bytes_raw(), "ed25519": classic.public_key().public_bytes_raw()}
    body["signers"] = [fingerprint(a, public[a]) for a in ("ml-dsa-87", "ed25519")]
    data = canonical(body)
    out = {"statement": body,
           "signatures": {"ml-dsa-87": _b64(pq.sign(data, CONTEXT)), "ed25519": _b64(classic.sign(CONTEXT + b"\0" + data))},
           "public_keys": {a: _b64(k) for a, k in public.items()}}
    if timestamp:
        from . import tsp

        url = timestamp_service(config)
        if url is None:
            raise SealError("no timestamp service is named: `cdexp seal tsa URL` names one (none by default)")
        try:
            token, nonce = tsp.ask(url, timestamp_digest(out["signatures"]))
        except tsp.TspError as exc:
            raise SealError(f"no timestamp, so no seal: {exc}") from None
        out["timestamp"] = {"service": url, "nonce": str(nonce), "token": _b64(token),
                            "covers": "SHA-384 of the ML-DSA-87 signature then the Ed25519 signature",
                            "note": "an RFC 3161 timestamp; its authority signs with a classical key"}
    # NAME.seal.json, or when that is taken by an earlier seal of this key (a manifest sealed again after a later
    # export into its folder) NAME.seal-TIME.json: a seal is never replaced. Anything else in that place (a file from
    # the evidence, another key's seal) stops it: it is looked at, not stepped round (the commit review of 871375ec)
    first = path.with_name(path.name + SUFFIX)
    if os.path.lexists(first):
        try:
            earlier = json.loads(first.read_text(encoding="utf-8")) if first.is_file() and not first.is_symlink() \
                and first.stat().st_size <= MAX_SEAL else None
            ours = isinstance(earlier, dict) and (earlier.get("statement") or {}).get("signers") == body["signers"]
        except (OSError, ValueError, AttributeError):
            ours = False
        if not ours:
            raise SealError(f"{first.name} exists and is not an earlier seal by this key: not sealed (look at it)")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for target in [path.with_name(path.name + SUFFIX)] + [
            path.with_name(f"{path.name}.seal-{stamp}{f'-{n}' if n else ''}.json") for n in range(100)]:
        try:
            fd = private.open_new(target, os.O_WRONLY | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0))
            break
        except FileExistsError:
            continue
    else:
        raise SealError(f"{path.name}: every seal name is taken")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
    return target


def _names(seal_name: str, subject: str) -> bool:
    """Whether a seal's file name is one this build gives a seal of `subject`: NAME.seal.json or NAME.seal-TIME.json."""
    import re

    return re.fullmatch(re.escape(subject) + r"\.seal(-[0-9]{8}T[0-9]{6}Z(-[0-9]{1,2})?)?\.json", seal_name) is not None


def verify(seal_path: Path, trusted: list[str], tsa_roots: list | None = None) -> dict:
    """{"ok", "checks": [(what, held, detail)], "not_whole": for an export manifest that is as sealed, how many of its
    copies are not the whole files they were copied from}: the seal parses and is canonical, both signatures hold by trusted
    keys, and its subject beside it is what it sealed; a timestamp, if it has one, checked (tsp.verify_token), its
    chain against `tsa_roots` when given. Offline; no key needed. A check that could not be made is None, not False."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

    seal_path = Path(seal_path)
    checks: list = []
    partial: dict = {}

    def said(what, held, detail=""):
        checks.append((what, bool(held), detail))
        return held

    if seal_path.stat().st_size > MAX_SEAL:
        raise SealError(f"{seal_path.name}: over {MAX_SEAL} bytes: not a seal this build reads")
    try:
        data = json.loads(seal_path.read_text(encoding="utf-8"))
        body, sigs, keys = data["statement"], data["signatures"], data["public_keys"]
        message = canonical(body)
    except (ValueError, KeyError, TypeError, UnicodeDecodeError, SealError) as exc:
        said("the seal parses", False, str(exc)[:200])
        return {"ok": False, "checks": checks}
    # each part the shape this format gives it: a crafted seal with a list or a number in one's place is a seal that
    # does not hold, never a traceback (the engineering review's D-203)
    shapes = {"statement": body, "signatures": sigs, "public_keys": keys}
    shapes.update(subject=body.get("subject") if isinstance(body, dict) else None, timestamp=data.get("timestamp"))
    wrong = [k for k, v in shapes.items() if not isinstance(v, dict) and not (k in ("subject", "timestamp") and v is None)]
    if wrong:
        said("the seal parses", False, "not an object: " + ", ".join(wrong))
        return {"ok": False, "checks": checks}
    said("the seal parses and its statement is canonical", body.get("format") == FORMAT and isinstance(body, dict)
         and set(body) <= FIELDS, f"format {body.get('format')!r}" + (
             f"; fields this format does not have: {sorted(set(body) - FIELDS)}" if set(body) - FIELDS else ""))
    try:
        public = {a: _unb64(keys.get(a, ""), f"the {a} public key") for a in ("ml-dsa-87", "ed25519")}
    except (SealError, TypeError, ValueError) as exc:
        # a key that is not base64: a seal that does not hold, from verify itself (the reviewer's note on D-203)
        said("its public keys decode", False, str(exc)[:200])
        return {"ok": False, "checks": checks}
    prints = [fingerprint(a, public[a]) for a in ("ml-dsa-87", "ed25519")]
    said("its signers are the keys it names", body.get("signers") == prints)
    said("both keys are trusted", all(p in trusted for p in prints),
         "trusted: " + ", ".join(p for p in prints if p in trusted) if trusted else "no fingerprint given (--trust)")
    try:
        mldsa.MLDSA87PublicKey.from_public_bytes(public["ml-dsa-87"]).verify(
            _unb64(sigs.get("ml-dsa-87", ""), "the ML-DSA signature"), message, CONTEXT)
        said("the ML-DSA-87 signature holds", True)
    except (InvalidSignature, ValueError, SealError) as exc:
        said("the ML-DSA-87 signature holds", False, type(exc).__name__)
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(public["ed25519"]).verify(
            _unb64(sigs.get("ed25519", ""), "the Ed25519 signature"), CONTEXT + b"\0" + message)
        said("the Ed25519 signature holds", True)
    except (InvalidSignature, ValueError, SealError) as exc:
        said("the Ed25519 signature holds", False, type(exc).__name__)
    subject = body.get("subject") or {}
    name = str(subject.get("name", ""))
    if not name or "/" in name or "\\" in name or name in (".", "..") or not _names(seal_path.name, name):
        said("its subject is the file beside it", False, f"the seal names {name!r}")
    elif not (beside := seal_path.with_name(name)).is_file():
        said("its subject is the file beside it", False, f"{name} not found")
    else:
        now = _digests(beside)
        said("the subject's size, SHA-256 and SHA-384 are as sealed",
             all(now[k] == subject.get(k) for k in ("size", "sha256", "sha384")),
             "" if all(now[k] == subject.get(k) for k in ("size", "sha256", "sha384")) else
             "; ".join(f"{k} now {now[k]}" for k in ("size", "sha256", "sha384") if now[k] != subject.get(k)))
        if body.get("kind") == "export-manifest" and all(now[k] == subject.get(k) for k in now):
            # counted from the manifest, not taken from the seal: one made before 2026-12-23 has no such count
            try:
                partial = {"not_whole": _kind_and_counts(beside)[1]["not_whole"]}
            except (OSError, ValueError, KeyError, csv.Error, SealError):
                pass                                    # a manifest that is as sealed, and cannot be read as one
    # the timestamp's findings are this verifier's, kept apart from the statement (which the seal file gives): a
    # statement cannot make a timestamp look established (the commit review of dc9598d8)
    timestamp = {"present": False, "established": False, "time": None, "authority": None}
    stamp = data.get("timestamp")
    if stamp is not None:
        timestamp["present"] = True
        from . import tsp

        try:
            token = _unb64((stamp or {}).get("token", ""), "the timestamp")
            result = tsp.verify_token(token, timestamp_digest(sigs), int(str(stamp.get("nonce", "0"))), tsa_roots)
            for what, held, detail in result["checks"]:
                checks.append((f"timestamp: {what}", held, detail))
            # its time is established only when every check held, its chain to a trusted root included: without
            # --tsa-roots a self-made authority's token passes the rest, so its time is only claimed (the commit
            # review of 746e9ad5)
            timestamp.update(established=all(held is True for _, held, _ in result["checks"]),
                             time=result["time"], authority=result["tsa"])
        except (SealError, tsp.TspError, ValueError, AttributeError, TypeError, IndexError, KeyError,
                StopIteration) as exc:
            # a token whose ASN.1 is cut short or shaped otherwise: a timestamp that does not hold (D-203)
            said("timestamp: it parses", False, f"{type(exc).__name__}: {str(exc)[:200]}")
    return {"ok": all(held is not False for _, held, _ in checks), "checks": checks, "statement": body,
            "timestamp": timestamp, **partial}
