"""What Windows was set to write to its Security log: the audit policy, in the SECURITY hive's key Policy\\PolAdtEv.

An empty Security log can be one that was cleared, or one that nothing was ever written to. Windows XP came with auditing
off, so its log is empty on most computers. The policy tells the two apart (the MCP server's evaluation of 2026-12-24).

The key's default value has one of two forms:
- Windows 2000 to Server 2003, 44 bytes: whether auditing is on (one byte), then from byte 4 a 32-bit setting for each of
  the nine categories, and their number.
- From Windows Vista on: 32-bit words with the number of categories at byte 4 and the offset of their table at byte 8;
  from byte 12 a 16-bit setting for each subcategory, category by category; and the table, how many subcategories each
  category has. That number grew from version to version, always at a category's end, so the names below fit them all.
A setting is 0 (none), 1 (success), 2 (failure) or 3 (both).

The names' order is dissect.target's (auditpol.py). RegRipper's puts Special Logon after the IPsec modes for Windows 7 and
10. On two public images, of Windows 7 and Windows 10, the fifth setting is success and the seventh none, as Windows sets
Special Logon and IPsec Extended Mode when it is installed.
"""

from __future__ import annotations

import struct

from .unread import failed_because

KEY = "Policy\\PolAdtEv"
WORDS = ("no auditing", "success", "failure", "success and failure")
CATEGORIES = (
    ("System", ("Security State Change", "Security System Extension", "System Integrity", "IPsec Driver",
                "Other System Events")),
    ("Logon/Logoff", ("Logon", "Logoff", "Account Lockout", "IPsec Main Mode", "Special Logon", "IPsec Quick Mode",
                      "IPsec Extended Mode", "Other Logon/Logoff Events", "Network Policy Server",
                      "User / Device Claims", "Group Membership")),
    ("Object Access", ("File System", "Registry", "Kernel Object", "SAM", "Other Object Access Events",
                       "Certification Services", "Application Generated", "Handle Manipulation", "File Share",
                       "Filtering Platform Packet Drop", "Filtering Platform Connection", "Detailed File Share",
                       "Removable Storage", "Central Policy Staging")),
    ("Privilege Use", ("Sensitive Privilege Use", "Non Sensitive Privilege Use", "Other Privilege Use Events")),
    ("Detailed Tracking", ("Process Creation", "Process Termination", "DPAPI Activity", "RPC Events",
                           "Plug and Play Events", "Token Right Adjusted Events")),
    ("Policy Change", ("Audit Policy Change", "Authentication Policy Change", "Authorization Policy Change",
                       "MPSSVC Rule-Level Policy Change", "Filtering Platform Policy Change",
                       "Other Policy Change Events")),
    ("Account Management", ("User Account Management", "Computer Account Management", "Security Group Management",
                            "Distribution Group Management", "Application Group Management",
                            "Other Account Management Events")),
    ("DS Access", ("Directory Service Access", "Directory Service Changes", "Directory Service Replication",
                   "Detailed Directory Service Replication")),
    ("Account Logon", ("Credential Validation", "Kerberos Service Ticket Operations", "Other Account Logon Events",
                       "Kerberos Authentication Service")),
)
OLD_SIZE = 44
MOST_SUBCATEGORIES = 256        # of one category; Windows 11 has 14 at most


def _word(value: int) -> str:
    return WORDS[value] if value < len(WORDS) else f"unknown setting {value}"


def decode(data: bytes) -> tuple[bool, list[dict]]:
    """(whether auditing is on, [{category, subcategory, setting}]) of PolAdtEv's value; `subcategory` is None in the
    older form. ValueError where the value has neither form."""
    if len(data) == OLD_SIZE and struct.unpack_from("<I", data, 40)[0] == len(CATEGORIES):
        settings = [{"category": name, "subcategory": None, "setting": _word(value)}
                    for (name, _), value in zip(CATEGORIES, struct.unpack_from("<9I", data, 4))]
        return bool(data[0]), settings
    if len(data) < 12 or struct.unpack_from("<I", data, 4)[0] != len(CATEGORIES):
        raise ValueError(f"its value, {len(data)} bytes, has no form that is known")
    table = struct.unpack_from("<I", data, 8)[0]
    if table + 2 * len(CATEGORIES) > len(data):
        raise ValueError("its table of categories lies past its end")
    counts = struct.unpack_from("<9H", data, table)
    if max(counts) > MOST_SUBCATEGORIES or 12 + 2 * sum(counts) > table:
        raise ValueError("its table of categories does not fit its settings")
    settings, at = [], 12
    for (category, names), count in zip(CATEGORIES, counts):
        for n, value in enumerate(struct.unpack_from(f"<{count}H", data, at)):
            settings.append({"category": category, "subcategory": names[n] if n < len(names) else f"number {n + 1}",
                             "setting": _word(value)})
        at += 2 * count
    return True, settings


def config_folder(log_path: str) -> str | None:
    """The config folder of the Windows installation whose own Security log is at `log_path`; None for another file."""
    lower = log_path.lower()
    for end in ("/system32/config/secevent.evt", "/system32/winevt/logs/security.evtx"):
        if lower.endswith(end):
            return log_path[:-len(end)] + "/System32/config"
    return None


def of_log(volume, disk, index, log_path: str) -> dict | None:
    """The audit policy of the installation whose Security log is at `log_path`: {artifact, key, written, enabled,
    settings, error}; None where `log_path` is no installation's own Security log."""
    from . import registry, timezone

    folder = config_folder(log_path)
    if folder is None:
        return None
    found = {"log": log_path, "artifact": f"{folder}/SECURITY", "key": KEY, "written": None, "enabled": None,
             "settings": [], "error": None}
    rows = [row for row in index.lookup_all(f"{folder}/SECURITY", case_insensitive=True)
            if row["kind"] == "file" and not row["deleted"]]
    if not rows:
        return {**found, "error": "there is no such file"}
    found["artifact"] = rows[0]["path"]
    try:
        hive, _, _ = timezone.load_hive(volume, disk, index, rows[0])
        try:
            key = registry.open_path(hive, KEY)
        except KeyError:
            return {**found, "error": f"it has no key {KEY}"}
        found["written"] = registry.key_written_ns(key)
        data = next((value.value for value in key.values() if not value.name or value.name == "(Default)"), None)
        if not isinstance(data, bytes):
            return {**found, "error": f"the key {KEY} has no value that can be read"}
        found["enabled"], found["settings"] = decode(data)
    except Exception as exc:
        found["error"] = failed_because(exc)
    return found


def said(policy: dict, records: int) -> str:
    """One line on a Security log with `records` records: what Windows was set to audit, and what that says of it."""
    from .cli import _printable, _time

    where = f"{_printable(policy['log'])}: "
    if policy["error"]:
        return (f"{where}what Windows was set to audit is not known: {_printable(policy['artifact'])} was not read "
                f"({_printable(policy['error'])})")
    source = (f"by {_printable(policy['artifact'])}, key {KEY}, last written {_time(policy['written'])}; an earlier "
              "setting is not kept there")
    on = [s for s in policy["settings"] if s["setting"] != WORDS[0]] if policy["enabled"] else []
    if not on:
        return (f"{where}Windows was set to audit nothing ({source})" +
                (". That can be why no record was read from the log; it does not show that nobody cleared it" if not records else ""))
    listed = ", ".join(f"{s['subcategory'] or s['category']} ({s['setting']})" for s in on)
    return (f"{where}Windows was set to audit {listed} ({source})" +
            (". So the setting does not explain why no record was read from the log" if not records else ""))
