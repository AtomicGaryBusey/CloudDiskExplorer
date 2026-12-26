"""TLS between this computer and a Google Cloud reader VM, and what this computer keeps of a reader it started.

The requests to a reader were authenticated but in plain text on this computer: gcloud's tunnel ends at a local port,
and whoever took that port could pass a real reader's answers on and read the evidence in them (the Daybreak review's
acf_f0cc9856, 2026-12-25). Now each reader has a certificate and a private key of its own, made here before it is
created. Both reach it as its token does, in the metadata it is created with. The key is not kept here. The
certificate is kept, and it alone is trusted, for that reader's name alone: no public authority, no environment
variable, no proxy and no first use adds another, and there is no plain HTTP to fall back to.

It does not protect from somebody who may read the reader's metadata in the project (compute.instances.get), nor from
a program on the reader itself: both can have the key.
"""

from __future__ import annotations

import datetime
import json
import ssl
from dataclasses import dataclass
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter


@dataclass(frozen=True)
class Reader:
    """What proves a reader is the one made here: kept in CONFIG/gcp/VM.json, private to the user."""

    project: str
    zone: str
    vm: str
    number: str             # Google's own number for the VM, from the operation that made it
    token: str
    certificate: str        # PEM; the only one trusted

    def __repr__(self) -> str:
        return f"Reader({self.project}/{self.zone}/{self.vm}, <redacted>)"


def name_of(vm: str) -> str:
    """The name in a reader's certificate. `.invalid` is reserved (RFC 2606): no authority certifies it."""
    return f"{vm}.reader.cdexp.invalid"


def make_certificate(vm: str, hours: float) -> tuple[str, str]:
    """(certificate, private key), both PEM: a new P-256 key for this one reader, for a day longer than it may run."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    # a common name holds 64 characters at most; the name that is checked is the alternative one
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cdexp reader")])
    now = datetime.datetime.now(datetime.timezone.utc)
    day = datetime.timedelta(days=1)
    public = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - day).not_valid_after(now + datetime.timedelta(hours=hours) + day)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name_of(vm))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(public, critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(public), critical=False)
        .sign(key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    return (certificate.public_bytes(pem).decode("ascii"),
            key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii"))


# -- the client's side --------------------------------------------------------------------------

def context(certificate: str) -> ssl.SSLContext:
    """Trusts `certificate` and nothing else; the name is checked too. The system's authorities are not loaded."""
    made = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)      # CERT_REQUIRED and check_hostname
    made.minimum_version = ssl.TLSVersion.TLSv1_3       # both ends are ours
    made.load_verify_locations(cadata=certificate)
    return made


class _Pinned(HTTPAdapter):
    def __init__(self, tls: ssl.SSLContext, name: str):
        self._tls, self._name = tls, name
        super().__init__()

    def init_poolmanager(self, *args, **kwargs):
        # the address is the tunnel's end on this computer; the name to check is the reader's
        return super().init_poolmanager(*args, ssl_context=self._tls, server_hostname=self._name, **kwargs)

    def cert_verify(self, conn, url, verify, cert):
        """requests has urllib3 load its bundle of public authorities into the context: none is wanted."""
        super().cert_verify(conn, url, True, None)
        conn.ca_certs = conn.ca_cert_dir = None

    def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
        # whatever the session, the environment (REQUESTS_CA_BUNDLE, HTTPS_PROXY) or the caller says
        return super().send(request, stream=stream, timeout=timeout, verify=True, cert=None, proxies={})


def session(tls: ssl.SSLContext, vm: str) -> requests.Session:
    """A session that speaks to that reader only, and only TLS (one per thread: a Session is not thread-safe)."""
    from .blob import user_agent

    made = requests.Session()
    made.trust_env = False      # no proxy, no authorities and no .netrc password from the environment
    made.headers["User-Agent"] = user_agent()
    made.adapters.clear()       # no http://, so nothing is ever sent in plain text, a redirect's request either
    made.mount("https://", _Pinned(tls, name_of(vm)))
    return made


_CUT = (ssl.SSLEOFError, ssl.SSLZeroReturnError, ssl.SSLSyscallError, ssl.SSLWantReadError, ssl.SSLWantWriteError)


def refused(exc: BaseException) -> bool:
    """Whether the other end is not the reader (another certificate or name, no TLS, changed bytes), as opposed to a
    connection that was cut or did not answer: that is tried again, this is not."""
    seen, todo = set(), [exc]
    while todo:
        now = todo.pop()
        if id(now) in seen:
            continue
        seen.add(id(now))
        if isinstance(now, ssl.SSLError) and not isinstance(now, _CUT):
            return True
        todo += [e for e in (now.__cause__, now.__context__, getattr(now, "reason", None), *now.args)
                 if isinstance(e, BaseException)]
    return False


# -- what is kept -------------------------------------------------------------------------------

def _folder() -> Path:
    from . import cli

    return cli.CONFIG / "gcp"


def reader_file(vm: str) -> Path:
    return _folder() / f"{vm}.json"


def _old_token(vm: str) -> Path:
    return _folder() / f"{vm}.token"        # what versions before TLS kept


def save(reader: Reader) -> None:
    from . import private

    private.mkdir(_folder())
    private.write_text(reader_file(reader.vm), json.dumps(
        {"project": reader.project, "zone": reader.zone, "vm": reader.vm, "id": reader.number, "token": reader.token,
         "certificate": reader.certificate}, indent=1) + "\n")


def load(project: str, zone: str, vm: str) -> Reader:
    """GcpError unless this computer has the whole record of that very reader."""
    from . import private
    from .gcp import GcpError

    again = "`cdexp gcp close` it and `gcp open` it again"
    try:
        kept = json.loads(private.read_text(reader_file(vm)))
    except FileNotFoundError:
        if _old_token(vm).exists():
            raise GcpError(f"reader VM {vm} was started by an earlier version, whose readers do not encrypt what they "
                           f"send: {again}") from None
        raise GcpError(f"no record of reader VM {vm}; it was not opened with `cdexp gcp open` here") from None
    except (OSError, ValueError) as exc:
        raise GcpError(f"the record of reader VM {vm} cannot be read ({type(exc).__name__}): {again}") from None
    fields = ("project", "zone", "vm", "id", "token", "certificate")
    if not isinstance(kept, dict) or not all(isinstance(kept.get(f), str) and kept[f] for f in fields):
        raise GcpError(f"the record of reader VM {vm} is damaged: {again}")
    if (kept["project"], kept["zone"], kept["vm"]) != (project, zone, vm):
        raise GcpError(f"the record of reader VM {vm} is of another project or zone, not of {project}/{zone}")
    return Reader(project, zone, vm, kept["id"], kept["token"], kept["certificate"])


def forget(vm: str) -> None:
    reader_file(vm).unlink(missing_ok=True)
    _old_token(vm).unlink(missing_ok=True)
