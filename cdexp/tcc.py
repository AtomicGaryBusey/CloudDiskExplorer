"""macOS privacy grants (TCC, "Transparency, Consent and Control"): which apps and programs the system or a user
allowed, or denied, the camera, the microphone, the screen, Full Disk Access, control of other apps and so on, and
when. Each grant is a row of a TCC.db (SQLite):

- /Library/Application Support/com.apple.TCC/TCC.db: the machine's (Full Disk Access, Accessibility, Screen
  Recording, Input Monitoring: what only an administrator can grant);
- each user's: ~/Library/Application Support/com.apple.TCC/TCC.db, or on macOS 27 (seen on a 27.0.1 VM) a tccd
  container, /private/var/containers/Data/ProtectedSystem/UUID/Data/Library/Application Support/com.apple.TCC/
  TCC.db, whose .com.apple.containermanagerd.metadata.plist names its user (MCMMetadataOwnership uid; one held
  uid 248, Setup Assistant's _mbsetupuser, one the user's 501).

Table access (schema of admin version 36): service (kTCCService...), client (a bundle ID, or a path with
client_type 1), auth_value, auth_reason, auth_version, csreq (the client's code requirement, binary), policy_id (an
MDM profile's, in policies), indirect_object_identifier (for Automation, kTCCServiceAppleEvents: the app controlled),
flags, last_modified (Unix seconds), last_reminded. Table expired: grants that lapsed, with expired_at.

auth_value 0 denied, 1 unknown, 2 allowed, 3 limited. auth_reason as public research reads it (not documented by
Apple): 1 error, 2 user consent (a prompt answered), 3 user set (in System Settings), 4 system set, 5 service policy,
6 MDM policy, 7 override policy, 8 missing usage string, 9 prompt timeout, 10 preflight unknown, 11 entitled, 12 app
type policy. On the 27.0.1 VM: Terminal's Full Disk Access was 2 / 4 (how it was given was not recorded); Parallels
Tools' installer's removable-volumes grant 2 / 2; Apple's own daemons' iCloud grants 2 / 4.

The code requirement is decoded to its text form as `csreq -t` prints it (checked on that VM's four), from the
binary format of Apple's Security framework (requirement blobs, magic 0xfade0c00).
"""

from __future__ import annotations

import struct

from . import plists

SYSTEM_DB = "/Library/Application Support/com.apple.TCC/TCC.db"
SUFFIX = "/Library/Application Support/com.apple.TCC/TCC.db"
IOS_DB = ("/private/var/mobile/Library/TCC/TCC.db", "/mobile/Library/TCC/TCC.db")      # the second: on the Data volume alone
CONTAINERS = "/private/var/containers/Data/ProtectedSystem/"
MAX_DATABASE = 64 << 20

ACCESS = {0: "denied", 1: "unknown", 2: "allowed", 3: "limited"}
REASONS = {1: "error", 2: "user consent", 3: "user set", 4: "system set", 5: "service policy", 6: "MDM policy",
           7: "override policy", 8: "missing usage string", 9: "prompt timeout", 10: "preflight unknown",
           11: "entitled", 12: "app type policy"}
# What System Settings calls each service (Privacy & Security), where it has a name there
SERVICES = {
    "SystemPolicyAllFiles": "Full Disk Access", "Accessibility": "Accessibility", "ScreenCapture": "Screen Recording",
    "ListenEvent": "Input Monitoring", "PostEvent": "posting input events (Accessibility)", "Camera": "Camera",
    "Microphone": "Microphone", "AppleEvents": "Automation (controlling another app)", "AddressBook": "Contacts",
    "Calendar": "Calendars", "Reminders": "Reminders", "Photos": "Photos", "PhotosAdd": "Photos (adding only)",
    "SystemPolicyDesktopFolder": "Desktop folder", "SystemPolicyDocumentsFolder": "Documents folder",
    "SystemPolicyDownloadsFolder": "Downloads folder", "SystemPolicyRemovableVolumes": "removable volumes",
    "SystemPolicyNetworkVolumes": "network volumes", "SystemPolicySysAdminFiles": "administering the computer",
    "SystemPolicyAppBundles": "App Management", "SystemPolicyAppData": "other apps' data",
    "DeveloperTool": "Developer Tools", "EndpointSecurityClient": "Endpoint Security", "MediaLibrary": "Media & Apple Music",
    "SpeechRecognition": "Speech Recognition", "BluetoothAlways": "Bluetooth", "Willow": "Home", "Siri": "Siri",
    "FileProviderDomain": "Files (file provider)", "FileProviderPresence": "file provider presence",
    "Liverpool": "iCloud (CloudKit)", "Ubiquity": "iCloud Drive", "Location": "Location", "UserTracking": "tracking",
    "FocusStatus": "Focus", "RemoteDesktop": "remote desktop", "MotionPersonal": "Motion & Fitness",
}


def service_name(service: str) -> str | None:
    return SERVICES.get(service.removeprefix("kTCCService")) if isinstance(service, str) else None


# -- code requirements (csreq) -------------------------------------------------------------------

_REQ_MAGIC = 0xFADE0C00
_MAX_DEPTH = 64


class _Req:
    def __init__(self, blob: bytes):
        self.b, self.at = blob, 0

    def u32(self) -> int:
        if self.at + 4 > len(self.b):
            raise ValueError("requirement ends early")
        value, = struct.unpack_from(">I", self.b, self.at)
        self.at += 4
        return value

    def i32(self) -> int:
        value = self.u32()
        return value - (1 << 32) if value & 0x80000000 else value

    def data(self) -> bytes:
        n = self.u32()
        if self.at + n > len(self.b):
            raise ValueError("requirement ends early")
        value = self.b[self.at:self.at + n]
        self.at += (n + 3) & ~3
        return value


def _quote(raw: bytes) -> str:
    """A string as csreq writes it: bare when it starts with a letter and holds only ASCII letters and digits,
    hex (0x...) when it holds anything outside printable ASCII, quoted otherwise."""
    if raw and raw[:1].isalpha() and raw.isalnum() and raw.isascii():
        return raw.decode()
    if not all(0x20 <= b < 0x7F for b in raw):
        return "0x" + raw.hex()
    return '"' + raw.decode().replace("\\", "\\\\").replace('"', '\\"') + '"'


def _oid(raw: bytes) -> str:
    """A DER object identifier's contents in dotted form."""
    if not raw:
        return ""
    parts = [raw[0] // 40, raw[0] % 40] if raw[0] < 80 else [2, raw[0] - 80]
    value = 0
    for byte in raw[1:]:
        value = value << 7 | byte & 0x7F
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(map(str, parts))


def _slot(n: int) -> str:
    return {0: "leaf", -1: "root"}.get(n, str(n))


def _match(r: _Req) -> str:
    op = r.u32()
    if op == 0:
        return " /* exists */"
    if op == 14:
        return " /* absent */"
    if op in (9, 10, 11, 12, 13):          # dates: seconds as an int64
        value, = struct.unpack(">q", r.b[r.at:r.at + 8])
        r.at += 8
        return f" {['=', '<', '>', '<=', '>='][op - 9]} timestamp {value}"
    value = _quote(r.data())
    return {1: f" = {value}", 2: f" = *{value}*", 3: f" = {value}*", 4: f" = *{value}", 5: f" < {value}",
            6: f" > {value}", 7: f" <= {value}", 8: f" >= {value}"}.get(op, f" (match {op}) {value}")


def _expr(r: _Req, depth: int = 0) -> tuple[str, int]:
    """(text, precedence: 2 and, 1 or, 3 a term) of the expression at the reader's position."""
    if depth > _MAX_DEPTH:
        raise ValueError("requirement nests too deep")
    op = r.u32() & 0x00FFFFFF
    if op in (6, 7):                        # and, or
        a, pa = _expr(r, depth + 1)
        b, pb = _expr(r, depth + 1)
        mine = 2 if op == 6 else 1
        a = a if pa >= mine else f"({a})"
        b = b if pb >= mine else f"({b})"
        return f"{a} {'and' if op == 6 else 'or'} {b}", mine
    if op == 9:
        inner, p = _expr(r, depth + 1)
        return f"! {inner if p == 3 else f'({inner})'}", 3
    text = {0: "never", 1: "always", 3: "anchor apple", 13: "anchor trusted", 15: "anchor apple generic",
            21: "notarized", 23: "legacy"}.get(op)
    if text is not None:
        return text, 3
    if op == 2:
        return f"identifier {_quote(r.data())}", 3
    if op == 4:
        slot = r.i32()
        return f"certificate {_slot(slot)} = H\"{r.data().hex()}\"", 3
    if op == 5:
        key = r.data()
        return f"info[{key.decode('utf-8', 'replace')}] = {_quote(r.data())}", 3
    if op == 8:
        return f"cdhash H\"{r.data().hex()}\"", 3
    if op == 10:
        key = r.data()
        return f"info[{key.decode('utf-8', 'replace')}]{_match(r)}", 3
    if op == 11:
        slot = r.i32()
        field = r.data()
        return f"certificate {_slot(slot)}[{field.decode('utf-8', 'replace')}]{_match(r)}", 3
    if op == 12:
        return f"certificate {_slot(r.i32())} trusted", 3
    if op in (14, 17, 22):
        slot = r.i32()
        oid = _oid(r.data())
        kind = {14: "field", 17: "policy", 22: "timestamp"}[op]
        return f"certificate {_slot(slot)}[{kind}.{oid}]{_match(r)}", 3
    if op == 16:
        key = r.data()
        return f"entitlement[{_quote(key)}]{_match(r)}", 3
    if op == 18:
        return f"anchor apple {r.data().decode('utf-8', 'replace')}", 3
    if op == 19:
        return f"({r.data().decode('utf-8', 'replace')})", 3
    if op == 20:
        return f"platform = {r.i32()}", 3
    raise ValueError(f"requirement operation {op} not known")


def requirement(blob) -> str | None:
    """A code requirement blob in csreq's text form; None for no blob, a note in brackets for one not decoded."""
    if not blob:
        return None
    blob = bytes(blob)
    try:
        r = _Req(blob)
        if r.u32() != _REQ_MAGIC:
            return "(not a code requirement)"
        length = r.u32()
        r.b = blob[:length]
        if r.u32() != 1:
            return "(a code requirement not in expression form)"
        return _expr(r)[0]
    except (ValueError, struct.error, IndexError) as exc:
        return f"(code requirement not decoded: {exc})"


# -- databases ------------------------------------------------------------------------------------

def is_tcc_db(path: str) -> bool:
    return path.endswith(SUFFIX) or path in IOS_DB


def container_of(path: str) -> str | None:
    """The tccd container folder of a user database on macOS 27 (CONTAINERS + UUID), or None."""
    if not path.startswith(CONTAINERS):
        return None
    uuid = path[len(CONTAINERS):].split("/", 1)[0]
    return CONTAINERS + uuid if uuid else None


def container_uid(metadata: bytes) -> int | None:
    """The uid a tccd container belongs to, from its .com.apple.containermanagerd.metadata.plist."""
    try:
        found = plists.loads(metadata).get("MCMMetadataOwnership", {}).get("uid")
    except Exception:
        return None
    return found if isinstance(found, int) else None


def user_record(raw: bytes) -> tuple[int, str] | None:
    """(uid, name) of a local account, from its /private/var/db/dslocal/nodes/Default/users/NAME.plist."""
    try:
        record = plists.loads(raw)
        name, uid = record.get("name", [None])[0], int(record.get("uid", [None])[0])
    except Exception:
        return None
    return (uid, name) if isinstance(name, str) else None


def read(db, notes: list[str]):
    """Each grant of a TCC database (browsers.open_database) as a dict: table (access or expired), service, what,
    client, client_type, access, reason, auth_version, requirement, indirect_object, policy, flags, last_modified
    and last_reminded (Unix seconds), expired_at."""
    from .browsers import _rows

    policies = {r.get("id"): r.get("display") for r in _rows(db, "policies", notes, ("id", "display"))}
    for r in _rows(db, "access", notes, (
            "service", "client", "client_type", "auth_value", "auth_reason", "auth_version", "csreq", "indirect_object_identifier", "policy_id", "flags",
            "last_modified", "last_reminded")):
        indirect = r.get("indirect_object_identifier")
        yield {"table": "access", "service": r.get("service"), "what": service_name(r.get("service")),
               "client": r.get("client"), "client_type": _client_type(r.get("client_type")),
               "access": ACCESS.get(r.get("auth_value"), r.get("auth_value")),
               "reason": REASONS.get(r.get("auth_reason"), r.get("auth_reason")),
               "auth_version": r.get("auth_version"), "requirement": requirement(r.get("csreq")),
               "indirect_object": None if indirect in (None, "UNUSED") else indirect,
               "policy": policies.get(r.get("policy_id")) if r.get("policy_id") else None, "flags": r.get("flags"),
               "last_modified": r.get("last_modified"), "last_reminded": r.get("last_reminded"),
               "expired_at": None}
    for r in _rows(db, "expired", notes, ("service", "client", "client_type", "csreq", "last_modified", "expired_at")):
        yield {"table": "expired", "service": r.get("service"), "what": service_name(r.get("service")),
               "client": r.get("client"), "client_type": _client_type(r.get("client_type")), "access": None,
               "reason": None, "auth_version": None, "requirement": requirement(r.get("csreq")),
               "indirect_object": None, "policy": None, "flags": None, "last_modified": r.get("last_modified"),
               "last_reminded": None, "expired_at": r.get("expired_at")}


def _client_type(value):
    return {0: "bundle ID", 1: "path"}.get(value, value)
