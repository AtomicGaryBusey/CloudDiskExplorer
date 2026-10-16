"""Built-in artifact collections for `cdexp collect` (in the spirit of KAPE targets).

Patterns are absolute paths matched against the index. Matching is case-insensitive on NTFS and
FAT, and case-sensitive elsewhere. `*` matches within one path component, `**` matches any number
of components, and `PATH:STREAM` selects an NTFS alternate data stream.
"""

from __future__ import annotations

import json
import re

TARGETS: dict[str, dict] = {
    "windows": {
        "description": "Windows triage: registry, event logs, execution artifacts, NTFS metadata, user activity",
        "patterns": [
            # NTFS metadata
            "/$MFT", "/$MFTMirr", "/$LogFile", "/$Boot", "/$Secure:$SDS", "/$Extend/$UsnJrnl:$J", "/$Extend/$UsnJrnl:$Max",
            # Registry
            "/Windows/System32/config/SAM*", "/Windows/System32/config/SECURITY*",
            "/Windows/System32/config/SOFTWARE*", "/Windows/System32/config/SYSTEM*",
            "/Windows/System32/config/DEFAULT*", "/Windows/System32/config/RegBack/*",
            "/Windows/System32/config/systemprofile/NTUSER.DAT*",
            "/Windows/ServiceProfiles/*/NTUSER.DAT*",
            "/Users/*/NTUSER.DAT*", "/Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat*",
            "/Windows/AppCompat/Programs/Amcache.hve*",
            # Event logs
            "/Windows/System32/winevt/Logs/*.evtx",
            # Execution and persistence
            "/Windows/Prefetch/*.pf", "/Windows/System32/sru/*",
            "/Windows/System32/Tasks/**", "/Windows/Tasks/**",
            "/Windows/System32/wbem/Repository/*",
            "/ProgramData/Microsoft/Windows/Start Menu/Programs/Startup/**",
            "/Users/*/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/**",
            # User activity
            "/Users/*/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
            "/Users/*/AppData/Roaming/Microsoft/Windows/Recent/**",
            "/Users/*/AppData/Local/Microsoft/Windows/WebCache/*",
            "/Users/*/AppData/Local/Google/Chrome/User Data/*/History",
            "/Users/*/AppData/Local/Microsoft/Edge/User Data/*/History",
            "/Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/places.sqlite",
            "/Users/*/AppData/Local/ConnectedDevicesPlatform/**",
            "/$Recycle.Bin/**",
            # Remote access and logs
            "/Windows/System32/LogFiles/**", "/inetpub/logs/**", "/Windows/System32/drivers/etc/hosts",
            "/Windows/System32/Microsoft/Protect/**", "/Users/*/AppData/Roaming/Microsoft/Protect/**",
        ],
    },
    "azure-windows": {
        "description": "Azure guest artifacts on Windows: VM agent, extensions (Run Command, Custom Script), provisioning",
        "patterns": [
            "/WindowsAzure/Logs/**", "/WindowsAzure/Config/**",        # guest agent logs and goal state
            "/WindowsAzure/**/*.log", "/WindowsAzure/**/*.json", "/WindowsAzure/**/*.xml",
            # Extensions: the scripts they ran (Run Command, Custom Script), their settings and status.
            # Handler binaries are skipped.
            "/Packages/Plugins/*/*/Downloads/**", "/Packages/Plugins/*/*/RuntimeSettings/**",
            "/Packages/Plugins/*/*/Status/**", "/Packages/Plugins/*/*/*.json", "/Packages/Plugins/*/*/*.log",
            "/AzureData/CustomData.bin",              # custom data passed at provisioning
            "/Windows/Panther/unattend.xml", "/Windows/Panther/*.log", "/Windows/Panther/**/*.xml",
            "/Windows/System32/Sysprep/Panther/**", "/unattend.xml",
        ],
    },
    "linux": {
        "description": "Linux triage: logs, accounts, shell history, SSH, persistence, configuration",
        "patterns": [
            "/var/log/**",
            "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/**",
            "/etc/hostname", "/etc/hosts", "/etc/resolv.conf", "/etc/os-release", "/usr/lib/os-release",
            "/etc/fstab", "/etc/crontab", "/etc/cron.*/**", "/var/spool/cron/**",
            "/etc/systemd/system/**", "/usr/lib/systemd/system/**", "/etc/rc.local", "/etc/init.d/**",
            "/etc/ssh/**", "/etc/profile", "/etc/profile.d/**", "/etc/bash.bashrc", "/etc/ld.so.preload",
            "/root/.bash_history", "/root/.zsh_history", "/root/.ssh/**", "/root/.bashrc", "/root/.profile",
            "/home/*/.bash_history", "/home/*/.zsh_history", "/home/*/.ssh/**", "/home/*/.bashrc",
            "/home/*/.profile", "/home/*/.viminfo", "/home/*/.wget-hsts", "/home/*/.lesshst",
            "/tmp/**", "/var/tmp/**", "/dev/shm/**",
        ],
    },
    "azure-linux": {
        "description": "Azure guest artifacts on Linux: waagent, extensions (Run Command, Custom Script), cloud-init",
        "patterns": [
            "/var/lib/waagent/*.xml", "/var/lib/waagent/*.json",   # goal state, ovf-env.xml (may contain secrets)
            "/var/lib/waagent/*/config/**", "/var/lib/waagent/*/status/**",  # extension settings and status
            "/var/lib/waagent/*/download/**",          # scripts fetched by Run Command / Custom Script
            "/var/lib/waagent/*/*.log", "/var/lib/waagent/*/HandlerEnvironment.json",
            "/var/log/azure/**", "/var/log/waagent.log*",
            "/var/lib/cloud/**", "/var/log/cloud-init*.log", "/etc/cloud/**",
            "/etc/waagent.conf",
        ],
    },
}

# Collect copies files larger than this only when asked (--max-size): /tmp/** and $Recycle.Bin/** are writable by
# any user of the system, and a sparse file there can declare terabytes that would be written out as zeros.
MAX_FILE_SIZE = 16 << 30


def split_oversized(selected: list, max_size: int | None) -> tuple[list, list]:
    """(kept, skipped) (entry, stream) pairs: skipped are those over max_size bytes (None or 0: no limit)."""
    if not max_size:
        return selected, []
    kept, skipped = [], []
    for entry, stream in selected:
        size = (json.loads(entry["streams"] or "{}").get(stream, 0) if stream else entry["size"]) or 0
        (skipped if size > max_size else kept).append((entry, stream))
    return kept, skipped


DEFAULTS = {"ntfs": ["windows", "azure-windows"], "fat": ["windows", "azure-windows"],
            "ext": ["linux", "azure-linux"], "xfs": ["linux", "azure-linux"]}


def compile_pattern(pattern: str, case_insensitive: bool) -> tuple[re.Pattern, str]:
    """Compile a target pattern to (regex over index paths, stream name or "")."""
    stream = ""
    last = pattern.rsplit("/", 1)[-1]
    if ":" in last:
        pattern, stream = pattern.rsplit(":", 1)
    parts = []
    for component in pattern.strip("/").split("/"):
        if component == "**":
            parts.append("(?:[^/]+/)*")
            continue
        regex = "".join("[^/]*" if c == "*" else "[^/]" if c == "?" else re.escape(c) for c in component)
        parts.append(regex + "/")
    body = "".join(parts)
    if body.endswith("/"):
        body = body[:-1]
    elif body.endswith("(?:[^/]+/)*"):
        body += "[^/]+"  # "dir/**" matches everything below dir
    flags = re.IGNORECASE if case_insensitive else 0
    return re.compile("/" + body, flags), stream


def select(index, names: list[str], case_insensitive: bool, include_deleted: bool = False):
    """Yield (entry, stream) for every file matching the named targets, each at most once."""
    compiled = []
    for name in names:
        if name not in TARGETS:
            raise KeyError(f"unknown target {name!r}; available: {', '.join(TARGETS)}")
        compiled.extend(compile_pattern(p, case_insensitive) for p in TARGETS[name]["patterns"])
    from .files import exported_as_file

    seen = set()
    for entry in index.timeline(include_deleted=include_deleted):
        if not exported_as_file(entry):
            continue
        for regex, stream in compiled:
            if regex.fullmatch(entry["path"]):
                key = (entry["id"], stream)
                if key not in seen:
                    seen.add(key)
                    yield entry, stream
