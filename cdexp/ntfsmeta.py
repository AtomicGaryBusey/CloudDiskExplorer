"""NTFS metadata that the native NT API can set and Explorer never shows.

`NtSetEaFile` (and the EaBuffer of `NtCreateFile`) store extended attributes in $EA; `FSCTL_SET_OBJECT_ID`
and link tracking store $OBJECT_ID; `NtSetInformationFile(FileShortNameInformation)` (SetFileShortName)
sets the 8.3 name to anything; `NtSetSecurityObject` sets the owner. Malware has hidden data in EAs
(Regin, ZeroAccess) because almost no tool lists them. All input here comes from the evidence, so
every length is checked and a malformed structure stops parsing instead of raising.
"""

from __future__ import annotations

import io
import re
import hashlib
import struct
import uuid
from datetime import datetime, timedelta, timezone

FILE_NEED_EA = 0x80
_EA_HEADER = struct.Struct("<IBBH")  # NextEntryOffset, Flags, EaNameLength, EaValueLength
MAX_EAS = 4096


def parse_eas(raw: bytes) -> tuple[list[dict], str | None]:
    """The FILE_FULL_EA_INFORMATION entries in a $EA attribute: ([{name, flags, value}], problem).

    Both chain forms are accepted: on-disk (each entry's next offset is its padded size) and the
    API's (the last next offset is 0).
    """
    eas, offset = [], 0
    while offset + _EA_HEADER.size <= len(raw) and len(eas) < MAX_EAS:
        next_offset, flags, name_length, value_length = _EA_HEADER.unpack_from(raw, offset)
        name_start = offset + _EA_HEADER.size
        value_start = name_start + name_length + 1  # the name is followed by a NUL
        if value_start + value_length > len(raw):
            return eas, f"entry at offset {offset} runs past the end of $EA"
        eas.append({"name": raw[name_start : name_start + name_length].decode("latin-1"),
                    "flags": flags, "value": raw[value_start : value_start + value_length]})
        if next_offset == 0:
            return eas, None
        if next_offset < _EA_HEADER.size or offset + next_offset <= offset:
            return eas, f"bad next-entry offset {next_offset} at offset {offset}"
        offset += next_offset
    if len(eas) >= MAX_EAS:
        return eas, f"more than {MAX_EAS} entries; the rest were not read"
    # On disk every entry, the last one too, points to the next (the API's FILE_FULL_EA_INFORMATION
    # ends with 0 instead), so the chain normally ends exactly at the end of the attribute.
    if offset >= len(raw) or not any(raw[offset:]):
        return eas, None
    return eas, f"entry at offset {offset} runs past the end of $EA"


_GREGORIAN_TO_UNIX_100NS = 0x01B21DD213814000


def describe_guid(raw: bytes) -> dict:
    """A GUID, plus its creation time and node (usually a MAC address) when it is a version 1 UUID."""
    value = uuid.UUID(bytes_le=raw)
    info = {"guid": str(value)}
    if value.version == 1 and value.variant == uuid.RFC_4122:
        ns100 = value.time - _GREGORIAN_TO_UNIX_100NS
        try:
            info["time"] = (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ns100 // 10)).isoformat()
        except OverflowError:
            pass
        node = f"{value.node:012x}"
        info["node"] = ":".join(node[i : i + 2] for i in range(0, 12, 2))
    return info


def parse_object_id(raw: bytes) -> dict:
    """$OBJECT_ID: the object ID, and (64-byte form) the birth volume, birth object and domain IDs.

    Distributed link tracking sets these when a shortcut targets the file. The birth IDs keep the
    volume and object where the file was first tracked, so they survive copies to other machines;
    version 1 UUIDs also carry a timestamp and the MAC address of the machine that made them.
    """
    names = ("object_id", "birth_volume_id", "birth_object_id", "domain_id")
    result = {}
    for i, name in enumerate(names):
        chunk = raw[i * 16 : (i + 1) * 16]
        if len(chunk) < 16:
            break
        if name != "object_id" and not any(chunk):
            continue
        result[name] = describe_guid(chunk)
    return result


MAX_OBJID_ENTRIES = 1_000_000


def birth_ids(fs, object_id: bytes) -> bytes:
    """Birth volume, birth object and domain IDs (48 bytes) for an object ID, from the $ObjId $O index.

    Each $O entry is keyed by the object ID; its data is the file reference (8 bytes) and the three IDs.
    Returns b"" when the index or the entry is missing.
    """
    try:
        index = fs.mft.get("$Extend/$ObjId").index("$O")
        for n, entry in enumerate(index.entries()):
            if n >= MAX_OBJID_ENTRIES:
                break
            if bytes(entry.key)[:16] == object_id:
                data = bytes(entry.data)
                return data[8:56] if len(data) >= 56 else b""
    except Exception:
        pass
    return b""


_SHORT_INVALID = re.compile(r'[ "*+,/:;<=>?\[\\\]|]')


def generated_short_name(long_name: str, short_name: str) -> bool:
    """Whether a DOS 8.3 name looks like one Windows generated from the long name.

    Windows builds BASE~N.EXT from the long name: up to 6 characters of the base, or a hash form (6 hex
    digits for long names; 1-2 characters and 4 hex digits after collisions). A short name set with SetFileShortName can be anything,
    so one that does not follow this pattern is worth a look. This is a heuristic.
    """
    # Characters outside ASCII are dropped (Windows converts to the OEM code page and drops what doesn't fit).
    long_name = long_name.encode("ascii", "ignore").decode()
    base, _, ext = long_name.rpartition(".") if "." in long_name.lstrip(".") else (long_name, "", "")
    clean_base = _SHORT_INVALID.sub("_", base.replace(".", "").replace(" ", "")).upper()
    clean_ext = _SHORT_INVALID.sub("_", ext.replace(" ", "")).upper()[:3]
    short_base, _, short_ext = short_name.upper().partition(".")
    # A rename can keep the old short name, so its extension may come from an earlier part of the
    # name (AppX stages "x.pak" as "x.pak.DATA" with the short name XX1234~1.PAK).
    earlier = {_SHORT_INVALID.sub("_", part.replace(" ", "")).upper()[:3] for part in long_name.split(".")[1:]}
    if short_ext == "" and ext:
        clean_base = _SHORT_INVALID.sub("_", long_name.split(".")[0].replace(" ", "")).upper()  # renamed to add one
    elif short_ext != clean_ext and short_ext not in earlier:
        return False
    stem, tilde, number = short_base.rpartition("~")
    if not tilde or not number.isdigit():
        return short_base == clean_base[:8]
    if clean_base.startswith(stem):
        return True
    hexdigits = "0123456789ABCDEF"
    if len(stem) == 6 and all(c in hexdigits for c in stem):
        return True  # the hash form for long names: DB3A4F~1.CAT
    # The hash form after collisions: up to 2 characters of the name, then 4 hex digits (0F080~1.STA).
    head, tail = stem[:-4], stem[-4:]
    return len(stem) >= 5 and len(head) <= 2 and clean_base.startswith(head) and all(c in hexdigits for c in tail)


WELL_KNOWN_SIDS = {
    "S-1-1-0": "Everyone",
    "S-1-3-0": "CREATOR OWNER",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-18": "SYSTEM",
    "S-1-5-19": "LOCAL SERVICE",
    "S-1-5-20": "NETWORK SERVICE",
    "S-1-5-32-544": "BUILTIN\\Administrators",
    "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": "NT SERVICE\\TrustedInstaller",
}


def sid_label(sid: str | None) -> str | None:
    if sid is None:
        return None
    name = WELL_KNOWN_SIDS.get(sid)
    if name is None and re.fullmatch(r"S-1-5-21-\d+-\d+-\d+-500", sid):
        name = "built-in Administrator account"
    return f"{sid} ({name})" if name else sid


RIGHTS = {0x1F01FF: "full control", 0x1301BF: "modify", 0x1201BF: "read, write and execute", 0x12019F: "read and write",
          0x1200A9: "read and execute", 0x120089: "read", 0x120116: "write", 0x10000000: "all (generic)",
          0x80000000: "read (generic)", 0x40000000: "write (generic)", 0x20000000: "execute (generic)",
          0xA0000000: "read and execute (generic)", 0xE0010000: "modify (generic)"}
MAX_ACES = 100                  # entries of an access list that are shown


def descriptor_fields(raw: bytes) -> list[tuple[str, str]]:
    """What a security descriptor (self-relative) says, for `stat`: the owner, the group, who may do what in the order that
    Windows goes by, and what is audited. A damaged part costs itself only."""
    from dissect.ntfs.c_ntfs import c_ntfs
    from dissect.util.sid import read_sid

    if len(raw) < 20:
        return [("access", f"its security descriptor is damaged ({len(raw)} bytes)")]
    control, owner, group, audited, allowed = struct.unpack_from("<HIIII", raw, 2)
    out = []
    for label, at in (("owner", owner), ("group", group)):
        if at:
            try:
                if at + 8 > len(raw) or at + 8 + 4 * raw[at + 1] > len(raw):
                    raise ValueError
                out.append((label, sid_label(read_sid(io.BytesIO(raw[at:])))))
            except Exception:
                out.append((label, "damaged in its security descriptor"))
    present = c_ntfs.SECURITY_DESCRIPTOR_CONTROL
    if not control & int(present.SE_DACL_PRESENT) or not allowed:
        out.append(("access", "no access list: everybody may do everything"))
    else:
        out.append(("access", _access_list(raw, allowed) or "an empty access list: nobody has access but by owning it"))
    if control & int(present.SE_SACL_PRESENT) and audited and (said := _access_list(raw, audited)):
        out.append(("audited", said))
    return out


def _access_list(raw: bytes, at: int) -> str:
    """An ACL's entries: "allow WHO: what"."""
    from dissect.ntfs.secure import ACE

    if at + 8 > len(raw):
        return "damaged"
    size, count = struct.unpack_from("<HH", raw, at + 2)
    end, at, out = min(at + size, len(raw)), at + 8, []
    for n in range(count):
        if n == MAX_ACES:
            out.append(f"{count - n} more")
            break
        length = struct.unpack_from("<H", raw, at + 2)[0] if at + 4 <= end else 0
        if length < 8 or at + length > end:
            out.append(f"damaged from entry {n + 1} of {count} on")
            break
        try:
            ace = ACE(io.BytesIO(raw[at:at + length]))
            kind = (ace.type.name or f"type {raw[at]}").removeprefix("ACCESS_").replace("_", " ").lower()
            kind = {"allowed": "allow", "denied": "deny", "system audit": "audit"}.get(kind, kind)
            flags = raw[at + 1]
            how = [word for bit, word in ((0x40, "what is done"), (0x80, "what is refused"), (8, "for what is in it only"),
                                          (0x10, "inherited")) if flags & bit]
            out.append(f"{kind} {sid_label(ace.sid) or '?'}: "
                       + (RIGHTS.get(ace.mask, f"{ace.mask:#x}") if ace.mask is not None else "?")
                       + (f" ({', '.join(how)})" if how else ""))
        except Exception:
            out.append(f"entry {n + 1} is damaged")
        at += length
    return "; ".join(out)


# EAs that Windows itself writes. Names starting with $KERNEL. can only be set from kernel mode.
# Matching is by name only: a user-mode program could still use the names that are not $KERNEL.
KNOWN_EAS = {
    "$CI.CATALOGHINT": "code integrity catalog hint",
    "$KERNEL.PURGE.ESBCACHE": "kernel: extended signature cache",
    "$KERNEL.PURGE.SEC.FILEHASH": "kernel: file hash cache",
    "$KERNEL.PURGE.SEC.CODEINTEGRITY": "kernel: code integrity cache",
    "$KERNEL.PURGE.APPXFICACHE": "kernel: AppX file cache",
    "$KERNEL.PURGE.CIPCACHE": "kernel: code integrity policy cache",
    "$LXUID": "WSL: owner user ID", "$LXGID": "WSL: owner group ID",
    "$LXMOD": "WSL: file mode", "$LXDEV": "WSL: device numbers",
}


def known_ea(name: str) -> str | None:
    """What a Windows-written EA is, or None. Any $KERNEL. name counts: only kernel mode can set those."""
    upper = name.upper()
    if upper in KNOWN_EAS:
        return KNOWN_EAS[upper]
    if upper.startswith("$KERNEL."):
        return "kernel-mode cache (only kernel-mode code can set $KERNEL. EAs)"
    return None


def unusual_eas(names) -> list[str]:
    """EA names that Windows does not write itself (see known_ea)."""
    return [name for name in names if known_ea(name) is None]


EA_ATTRIBUTE = 0xE0
MAX_EA_BYTES = 1 << 20  # NTFS limits EAs to 64 KiB; anything far larger is not worth reading


def preview(value: bytes, limit: int = 48) -> str:
    """Printable characters as they are, others as dots, for a quick look at an EA value."""
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in value[:limit])
    return text + ("…" if len(value) > limit else "")


EA_VALUE_SHOWN = 4096     # stat gives a value this long whole (hex); a longer one by its hash (cat --ea for the bytes)


def read_eas(fs, segment: int) -> tuple[list[dict], str | None, bytes]:
    """(EAs, problem, raw $EA bytes) of an MFT record."""
    raw = fs.mft.get(segment).open("", EA_ATTRIBUTE).read(MAX_EA_BYTES)
    eas, problem = parse_eas(raw)
    return eas, problem, raw


def details(fs, row) -> dict:
    """Everything above for one index entry, read on demand (the index only says what is present)."""
    import json

    extra = json.loads(row["ntfs"]) if "ntfs" in row.keys() and row["ntfs"] else {}
    result: dict = {}
    if "short" in extra:
        result["short_name"] = extra["short"]
        result["short_name_generated"] = generated_short_name(row["name"], extra["short"])
    owner = owner_of(fs, extra.get("sec"))
    if owner:
        result.update(owner)
    if "object_id" in extra and row["ref"] is not None:
        try:
            raw = fs.mft.get(row["ref"]).open("", 0x40).read(64)
            if len(raw) < 64:  # usually only the ID itself; the birth IDs are in $Extend/$ObjId
                raw = raw[:16] + birth_ids(fs, raw[:16])
            result["object_id"] = parse_object_id(raw)
        except Exception:
            result["object_id"] = {"object_id": {"guid": str(uuid.UUID(bytes_le=bytes.fromhex(extra["object_id"])))}}
    if "dir_data" in extra:
        result["dir_data"] = extra["dir_data"]
    if "ea" in extra and row["ref"] is not None:
        try:
            eas, problem, _ = read_eas(fs, row["ref"])
        except Exception as exc:
            eas, problem = [], f"could not read $EA: {type(exc).__name__}"
        result["eas"] = [{"name": ea["name"], "flags": ea["flags"], "size": len(ea["value"]),
                          "preview": preview(ea["value"]), "known": known_ea(ea["name"]),
                          "sha256": hashlib.sha256(ea["value"]).hexdigest(),
                          **({"value_hex": ea["value"].hex()} if len(ea["value"]) <= EA_VALUE_SHOWN else {})}
                         for ea in eas]
        result["ea_size"] = extra["ea"]
        if problem:
            result["ea_problem"] = problem
    if extra.get("txf"):
        result["txf"] = True
    times = [row[k] if k in row.keys() else None for k in
             ("btime", "mtime", "ctime", "atime", "fn_btime", "fn_mtime", "fn_ctime", "fn_atime")]
    from .timestamps import pattern

    shown = pattern(tuple(_int(t) for t in times[:4]), tuple(_int(t) for t in times[4:]))
    if shown:
        result["time_pattern"] = shown
    if extra.get("fn_dos"):
        result["fn_dos"] = extra["fn_dos"]  # the 8.3 name's $FILE_NAME times (B, M, C, A), when they differ
    if row["ref"] is not None:
        try:
            record = fs.mft.get(row["ref"])
            result["sequence"] = record.header.SequenceNumber
            result["in_use"] = bool(record.header.Flags & 1)
            slack = record_slack(fs, row["ref"])
            if any(slack):
                result["record_slack"] = {"size": len(slack), "nonzero": sum(1 for b in slack if b),
                                          "names": slack_names(slack)}
        except Exception:
            pass
    return result


def _int(value):
    return None if value is None else int(value)


def record_slack(fs, segment: int) -> bytes:
    """The bytes of an MFT record after its end-of-attributes marker, up to its allocated size.

    NTFS doesn't clear them when a record shrinks, so they often keep fragments of earlier attributes:
    old file names, a directory's index entries from before it grew out of the record (on a clean
    Windows Server 2019 volume, 9.3% of records have some, nearly all with readable names).
    """
    raw = bytes(fs.mft.get(segment).data)
    used, allocated = struct.unpack_from("<II", raw, 0x18)
    if not 0 < used <= allocated <= len(raw):
        return b""
    return raw[used:allocated]


def slack_names(data: bytes, limit: int = 8) -> list[str]:
    """Readable UTF-16 strings (4+ characters) in record slack, such as earlier file names."""
    found = []
    for match in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", data):
        text = match.group(0).decode("utf-16-le")
        if text not in found:
            found.append(text)
        if len(found) >= limit:
            break
    return found


def owner_of(fs, security_id: int | None) -> dict | None:
    """Owner and group SIDs from $Secure for a $STANDARD_INFORMATION security ID (None if unknown)."""
    if not security_id or fs is None or getattr(fs, "secure", None) is None:
        return None
    try:
        descriptor = fs.secure.lookup(security_id)
    except Exception:
        return None
    return {"owner": sid_label(descriptor.owner), "group": sid_label(descriptor.group)}
