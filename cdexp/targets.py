"""Built-in artifact collections for `cdexp collect` (in the spirit of KAPE targets).

Patterns are absolute paths matched against the index. Matching is case-insensitive but on the file systems
of Linux and Unix (any_case). `*` matches within one path component, `**` matches any number
of components, and `PATH:STREAM` selects an NTFS alternate data stream. A component in braces stands for
the places of GROUPS.
"""

from __future__ import annotations

import json
import re

from . import aitargets, tabs

# The places that one name stands for in a pattern. Windows keeps an account's files in several: a user's, a service's and SYSTEM's
# profile, each of them also in the older installation that an upgrade leaves, and elsewhere on Windows XP. "" is no folder at all
GROUPS = {
    "{system}": ("", "Windows.old*"),
    "{windows}": ("Windows", "WINNT"),
    "{profile}": ("Users/*", "Documents and Settings/*", "Windows/ServiceProfiles/*", "{windows}/System32/config/systemprofile",
                  "Windows/SysWOW64/config/systemprofile"),
    "{documents}": ("Documents", "OneDrive*/Documents", "My Documents"),
    # Linux: an account's folder; where Firefox and Chromium's relatives have their own in it: from a package, a snap and a Flatpak
    "{home}": ("home/*", "root"),
    "{firefox}": (".mozilla/firefox", ".config/mozilla/firefox", "snap/*/common/.mozilla/firefox", ".var/app/*/.mozilla/firefox", ".var/app/*/config/mozilla/firefox",
                  ".var/app/*/.config/mozilla/firefox"),
    "{config}": (".config", "snap/*/common", "snap/*/*/.config", ".var/app/*/config"),
}


TARGETS: dict[str, dict] = {
    "windows": {
        "description": "Windows triage: registry, event logs, execution artifacts, NTFS metadata, user activity",
        "patterns": [
            # NTFS metadata
            "/$MFT", "/$MFTMirr", "/$LogFile", "/$Boot", "/$Secure:$SDS", "/$Extend/$UsnJrnl:$J", "/$Extend/$UsnJrnl:$Max",
            # Registry
            "/{system}/{windows}/System32/config/SAM*", "/{system}/{windows}/System32/config/SECURITY*",
            "/{system}/{windows}/System32/config/SOFTWARE*", "/{system}/{windows}/System32/config/SYSTEM*",
            "/{system}/{windows}/System32/config/DEFAULT*", "/{system}/{windows}/System32/config/RegBack/*",
            "/{system}/{profile}/NTUSER.DAT*", "/{system}/{profile}/AppData/Local/Microsoft/Windows/UsrClass.dat*",
            "/{system}/{profile}/Local Settings/Application Data/Microsoft/Windows/UsrClass.dat*",
            "/{system}/{windows}/AppCompat/Programs/Amcache.hve*", "/{system}/{windows}/AppCompat/Programs/RecentFileCache.bcf",
            # Event logs (XP's too), and what Windows wrote of the devices it installed
            "/{system}/{windows}/System32/winevt/Logs/*.evtx", "/{system}/{windows}/System32/config/*.Evt",
            "/{system}/{windows}/INF/setupapi*.log", "/{system}/{windows}/setupapi*.log",
            # Execution and persistence
            "/{system}/{windows}/Prefetch/*.pf", "/{system}/{windows}/System32/sru/*",
            "/{system}/{windows}/System32/Tasks/**", "/{system}/{windows}/Tasks/**",
            "/{system}/{windows}/System32/wbem/Repository/**",
            "/{system}/ProgramData/Microsoft/Windows/Start Menu/Programs/Startup/**",
            "/{system}/{profile}/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/**",
            "/{system}/{profile}/Start Menu/Programs/Startup/**",
            # User activity: PowerShell (each host has a history of its own, and the profiles run at its start)
            "/{system}/{profile}/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/*",
            "/{system}/{profile}/{documents}/WindowsPowerShell/*profile.ps1", "/{system}/{profile}/{documents}/PowerShell/*profile.ps1",
            "/{system}/{profile}/AppData/Roaming/Microsoft/Windows/Recent/**", "/{system}/{profile}/Recent/**",
            "/{system}/{profile}/AppData/Roaming/Microsoft/Office/Recent/**",
            "/{system}/{profile}/AppData/Local/ConnectedDevicesPlatform/**",
            "/$Recycle.Bin/**", "/RECYCLER/**", "/RECYCLED/**",
            # Browsers: Internet Explorer, each Chromium browser and app (packaged ones too) and Firefox, with the -wal and -journal
            "/{system}/{profile}/AppData/Local/Microsoft/Windows/WebCache/*",
            "/{system}/{profile}/AppData/Local/Microsoft/Windows/History/**", "/{system}/{profile}/Local Settings/History/**",
            "/{system}/{profile}/AppData/Local/**/User Data/*/History*", "/{system}/{profile}/AppData/Local/**/EBWebView/*/History*",
            "/{system}/{profile}/AppData/Roaming/**/EBWebView/*/History*",
            # a profile's older copies, and the profiles that programs keep for an AI agent
            "/{system}/{profile}/AppData/Local/**/User Data/Snapshots/*/*/History*", "/{system}/{profile}/AppData/*/**/EBWebView/Snapshots/*/*/History*",
            "/{system}/{profile}/AppData/Local/ms-playwright-mcp/**/History*", "/{system}/{profile}/AppData/Local/ms-playwright-mcp/**/places.sqlite*",
            "/{system}/{profile}/AppData/Local/ms-playwright/daemon/**/History*", "/{system}/{profile}/.cache/chrome-devtools-mcp/**/History*",
            "/{system}/{profile}/**/antigravity-browser-profile/**/History*",
            "/{system}/{profile}/AppData/Local/Temp/**/cursor-browser-history-*/history.sqlite*",          # a copy of the person's history
            "/{system}/{profile}/AppData/Roaming/Opera Software/*/History*",
            "/{system}/{profile}/Local Settings/Application Data/**/User Data/*/History*",
            "/{system}/{profile}/AppData/Roaming/Mozilla/Firefox/Profiles/*/places.sqlite*",
            "/{system}/{profile}/AppData/Local/Packages/*/LocalCache/Roaming/Mozilla/Firefox/Profiles/*/places.sqlite*",
            "/{system}/{profile}/Application Data/Mozilla/Firefox/Profiles/*/places.sqlite*",
            # Remote access and logs
            "/{system}/{profile}/AppData/Local/Microsoft/Terminal Server Client/Cache/*",
            "/{system}/{profile}/Local Settings/Application Data/Microsoft/Terminal Server Client/Cache/*",
            "/{system}/{profile}/{documents}/Default.rdp",
            "/{system}/{profile}/.ssh/**", "/{system}/ProgramData/ssh/**",
            "/{system}/{windows}/System32/LogFiles/**", "/inetpub/logs/**", "/{system}/{windows}/System32/drivers/etc/hosts",
            "/{system}/{windows}/System32/Microsoft/Protect/**", "/{system}/{profile}/AppData/Roaming/Microsoft/Protect/**",
            "/{system}/{profile}/Application Data/Microsoft/Protect/**",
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
        "description": "Linux triage: logs, accounts, shell history, SSH, persistence, configuration, browser history",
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
            # Browsers: Firefox; Chromium's relatives at BROWSER/PROFILE or VENDOR/BROWSER/PROFILE, and a profile's older copies; the profiles kept for an AI agent
            "/{home}/{firefox}/*/places.sqlite*", "/{home}/{config}/*/*/History*", "/{home}/{config}/*/*/*/History*",
            "/{home}/{config}/*/Snapshots/*/*/History*", "/{home}/{config}/*/*/Snapshots/*/*/History*",
            "/{home}/.cache/ms-playwright-mcp/**/History*", "/{home}/.cache/ms-playwright-mcp/**/places.sqlite*", "/{home}/.cache/ms-playwright/daemon/**/History*",
            "/{home}/.cache/chrome-devtools-mcp/**/History*", "/{home}/.gemini/**/antigravity-browser-profile/**/History*",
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
    # Paths on a Mac's Data volume (macOS 10.15 and later), which holds /Users, /Library and /private; on an older
    # Mac's single volume the same paths apply. Checked against a macOS 27 Data volume (research log 34).
    "macos": {
        "description": "macOS triage: unified logs, FSEvents, accounts, persistence (launchd, login items), privacy "
                       "grants (TCC), usage (KnowledgeC, Biome), downloads (quarantine), browsers, shell history",
        "patterns": [
            # Unified logs (the log command reads them with uuidtext), legacy logs, installs
            "/private/var/db/diagnostics/**", "/private/var/db/uuidtext/**", "/private/var/log/**",
            "/Library/Logs/DiagnosticReports/**", "/Users/*/Library/Logs/DiagnosticReports/**",
            "/Library/Receipts/InstallHistory.plist", "/private/var/db/receipts/*.plist",
            # File system events
            "/.fseventsd/**",
            # Accounts, groups, sudo, SSH, hosts, network and Wi-Fi
            "/private/var/db/dslocal/nodes/Default/users/*.plist", "/private/var/db/dslocal/nodes/Default/groups/*.plist",
            "/private/etc/sudoers", "/private/etc/sudoers.d/**", "/private/etc/hosts", "/private/etc/ssh/**",
            "/Library/Preferences/SystemConfiguration/*.plist", "/Library/Preferences/com.apple.wifi.known-networks.plist",
            "/Library/Preferences/com.apple.loginwindow.plist", "/Library/Preferences/com.apple.TimeMachine.plist",
            # Persistence: launchd jobs, login and background items, cron, periodic, configuration profiles
            "/Library/LaunchAgents/**", "/Library/LaunchDaemons/**", "/Users/*/Library/LaunchAgents/**",
            "/private/var/db/com.apple.backgroundtaskmanagement/**", "/Library/StartupItems/**",
            "/private/var/at/tabs/**", "/private/etc/periodic/**", "/private/etc/*.local",
            "/private/var/db/ConfigurationProfiles/**",
            # Privacy grants (Full Disk Access, camera, screen recording ...)
            "/Library/Application Support/com.apple.TCC/TCC.db*", "/Users/*/Library/Application Support/com.apple.TCC/TCC.db*",
            # macOS 27 keeps each user's TCC database in a tccd container here, its user named by uid in the
            # container's metadata plist (seen on 27.0.1; nothing under ~/Library there)
            "/private/var/containers/Data/ProtectedSystem/*/Data/Library/Application Support/com.apple.TCC/TCC.db*",
            # Usage: KnowledgeC (to macOS 13), Biome (since), notifications, recent items, Finder, Dock
            "/private/var/db/CoreDuet/Knowledge/knowledgeC.db*", "/Users/*/Library/Application Support/Knowledge/knowledgeC.db*",
            "/private/var/db/biome/**", "/Users/*/Library/Biome/**",
            "/Users/*/Library/Group Containers/group.com.apple.usernoted/db2/**",
            "/Users/*/Library/Application Support/com.apple.sharedfilelist/**",
            "/Users/*/Library/Preferences/com.apple.finder.plist", "/Users/*/Library/Preferences/com.apple.dock.plist",
            # Downloads: quarantine events, and every file's com.apple.quarantine attribute (collected with it)
            "/Users/*/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2*",
            # where each download came from: Safari leaves the events' URL empty (macOS 27), the file's xattrs keep it
            "/Users/*/Downloads/**:com.apple.metadata:kMDItemWhereFroms", "/Users/*/Downloads/**:com.apple.quarantine",
            # Browsers: Safari, Firefox, and Chrome and its relatives (Edge, Brave and Vivaldi as on a real Mac, macOS 27.3;
            # Opera, older and newer, not seen on one)
            "/Users/*/Library/Safari/*.db*", "/Users/*/Library/Safari/*.plist",
            "/Users/*/Library/Containers/com.apple.Safari/Data/Library/Safari/**",
            "/Users/*/Library/Application Support/Google/Chrome/*/History*",
            "/Users/*/Library/Application Support/Microsoft Edge/*/History*",
            "/Users/*/Library/Application Support/Google/Chrome/Snapshots/*/*/History*",
            "/Users/*/Library/Application Support/Microsoft Edge/Snapshots/*/*/History*",
            "/Users/*/Library/Caches/ms-playwright-mcp/**/History*", "/Users/*/Library/Caches/ms-playwright-mcp/**/places.sqlite*",
            "/Users/*/Library/Caches/ms-playwright/daemon/**/History*", "/Users/*/.cache/chrome-devtools-mcp/**/History*",
            "/Users/*/.gemini/**/antigravity-browser-profile/**/History*",
            "/private/var/folders/*/*/T/cursor-browser-history-*/history.sqlite*",
            "/Users/*/Library/Application Support/BraveSoftware/*/*/History*",
            "/Users/*/Library/Application Support/Vivaldi/*/History*",
            "/Users/*/Library/Application Support/com.operasoftware.*/History*",
            "/Users/*/Library/Application Support/com.operasoftware.*/*/History*",
            "/Users/*/Library/Application Support/Firefox/Profiles/*/places.sqlite*",
            # Folders' .DS_Store files: names of items that were there, some since deleted
            "/**/.DS_Store",
            # Shell history and SSH, users' and root's; the Trash
            "/Users/*/.zsh_history", "/Users/*/.bash_history", "/Users/*/.zsh_sessions/**", "/Users/*/.ssh/**",
            "/private/var/root/.zsh_history", "/private/var/root/.bash_history", "/private/var/root/.ssh/**",
            "/Users/*/.Trash/**",
        ],
    },
    # The AWS and Google Cloud paths below come from the vendors' documentation and agent source code; each is cited
    # in docs/forensics/aws-artifacts.md and gcp-artifacts.md; guest-artifacts.md says which were seen on real guests (2026-10-16).
    # Paths marked "inferred" follow from the cited code but are not spelled out by the vendor.
    "aws-windows": {
        "description": "AWS guest artifacts on Windows: SSM Agent (Run Command scripts and output, sessions), "
                       "EC2Launch v2/v1, EC2Config, user data, CloudWatch agent, AWS CLI credentials",
        "patterns": [
            # SSM Agent: logs; per-command scripts (_script.ps1), stdout and stderr; session transcripts; hybrid keys
            "/ProgramData/Amazon/SSM/Logs/**",
            "/ProgramData/Amazon/SSM/InstanceData/*/document/**", "/ProgramData/Amazon/SSM/InstanceData/*/session/**",
            "/ProgramData/Amazon/SSM/InstanceData/Vault/**", "/ProgramData/Amazon/SSM/LocalCommands/**",
            "/ProgramData/Amazon/SSM/runtimeconfig/**", "/ProgramData/Amazon/SSM/Update/*",   # identity; agent updates
            "/Program Files/Amazon/SSM/amazon-ssm-agent.json", "/Program Files/Amazon/SSM/seelog.xml",
            "/Program Files/Amazon/SSM/credentials",
            # EC2Launch v2: agent-config.yml (may hold an admin password), logs with user data output, state,
            # sysprep; the user data script as run, with its output
            "/ProgramData/Amazon/EC2Launch/config/**", "/ProgramData/Amazon/EC2Launch/log/**",
            "/ProgramData/Amazon/EC2Launch/state/**", "/ProgramData/Amazon/EC2Launch/sysprep/**",
            "/Windows/System32/config/systemprofile/AppData/Local/Temp/EC2Launch*/**",
            # EC2Launch v1 (LaunchConfig.json may hold an admin password) and EC2Config (before Server 2016)
            "/ProgramData/Amazon/EC2-Windows/Launch/Config/**", "/ProgramData/Amazon/EC2-Windows/Launch/Log/**",
            "/ProgramData/Amazon/EC2-Windows/Launch/Sysprep/**",
            "/Program Files/Amazon/Ec2ConfigService/Settings/**", "/Program Files/Amazon/Ec2ConfigService/Logs/**",
            "/ProgramData/Amazon/Ec2Config/InstanceData/**", "/ProgramData/Amazon/Ec2Config/Update/UpdateContext.json",
            # AWS's own image build (AWSUpdateWindowsInstance): its logs and state
            "/ProgramData/Amazon/AWSUpdateWindowsInstance/**",
            # CloudWatch agent
            "/ProgramData/Amazon/AmazonCloudWatchAgent/Logs/**", "/ProgramData/Amazon/AmazonCloudWatchAgent/*.json",
            "/ProgramData/Amazon/AmazonCloudWatchAgent/*.toml", "/ProgramData/Amazon/AmazonCloudWatchAgent/*.yaml",
            "/Program Files/Amazon/AmazonCloudWatchAgent/config.json",
            # AWS CLI: keys, SSO tokens, cached role credentials (SYSTEM's profile: inferred)
            "/Users/*/.aws/**", "/Windows/System32/config/systemprofile/.aws/**",
        ],
    },
    "aws-linux": {
        "description": "AWS guest artifacts on Linux: SSM Agent (Run Command scripts and output, sessions), "
                       "cloud-init user data, EC2 Instance Connect, CloudWatch agent, AWS CLI credentials",
        "patterns": [
            # SSM Agent: logs; per-command scripts (_script.sh), stdout and stderr; sessions; credentials; config
            "/var/log/amazon/**",
            "/var/lib/amazon/ssm/*/document/**", "/var/lib/amazon/ssm/*/session/**",
            "/var/lib/amazon/ssm/credentials", "/var/lib/amazon/ssm/Vault/**", "/var/lib/amazon/ssm/runtimeconfig/**",
            "/etc/amazon/**",
            # cloud-init: raw user data (kept after the run), its output and state
            "/var/lib/cloud/**", "/var/log/cloud-init*.log", "/etc/cloud/**",
            # EC2 Instance Connect: its scripts and the sshd hook (Amazon Linux 2023: in sshd_config itself). Its log
            # lines go to the authpriv log, which on Amazon Linux 2023 is only the journal
            "/opt/aws/bin/eic_*", "/usr/share/ec2-instance-connect/**",
            "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf",
            "/lib/systemd/system/ssh*.service.d/ec2-instance-connect.conf",
            "/usr/lib/systemd/system/ssh*.service.d/ec2-instance-connect.conf",
            "/var/log/secure*", "/var/log/auth.log*", "/var/log/journal/**",
            # CloudWatch agent
            "/opt/aws/amazon-cloudwatch-agent/logs/**", "/opt/aws/amazon-cloudwatch-agent/etc/**",
            "/opt/aws/amazon-cloudwatch-agent/bin/config.json",
            # AWS CLI: keys, SSO tokens, cached role credentials
            "/root/.aws/**", "/home/*/.aws/**",
        ],
    },
    "gcp-windows": {
        "description": "Google Cloud guest artifacts on Windows: guest agent config and state, metadata scripts, "
                       "sysprep, OS Config, Ops Agent, gcloud credentials",
        "patterns": [
            # Guest agent: config; state, including the metadata server's mTLS client key
            "/Program Files/Google/Compute Engine/instance_configs.cfg", "/ProgramData/Google/Compute Engine/**",
            # Startup and shutdown scripts are downloaded to SYSTEM's temp folder and deleted after they run (use
            # --deleted). Server 2022: C:\Windows\SystemTemp (seen); older Windows: the other two (inferred).
            # Their output goes to the Application event log.
            "/Windows/SystemTemp/metadata-scripts*/**", "/Windows/Temp/metadata-scripts*/**",
            "/Windows/System32/config/systemprofile/AppData/Local/Temp/metadata-scripts*/**",
            "/Windows/System32/winevt/Logs/Application.evtx",
            # Sysprep and specialize; the SOFTWARE hive holds the windows-keys record (HKLM\SOFTWARE\Google)
            "/Program Files/Google/Compute Engine/sysprep/**", "/Windows/Panther/unattend.xml",
            "/Windows/System32/Sysprep/Panther/**", "/Windows/System32/config/SOFTWARE",
            # OS Config agent (state in SYSTEM's profile) and its managed repositories
            "/Windows/System32/config/systemprofile/AppData/Local/Google/OSConfig/**",
            "/Program Files/Google/OSConfig/osconfig_task.state", "/ProgramData/GooGet/repos/osconfig_managed_*",
            # Ops Agent
            "/Program Files/Google/Cloud Operations/Ops Agent/config/**",
            "/ProgramData/Google/Cloud Operations/Ops Agent/log/**",
            # gcloud: refresh and access tokens, application default credentials, command logs (SYSTEM's too: Google's
            # image build leaves its gcloud configuration and logs there)
            "/Users/*/AppData/Roaming/gcloud/**",
            "/Windows/System32/config/systemprofile/AppData/Roaming/gcloud/**",
        ],
    },
    "gcp-linux": {
        "description": "Google Cloud guest artifacts on Linux: guest agent config and state, accounts it made, "
                       "OS Login, metadata script output, OS Config, Ops Agent, gcloud credentials",
        "patterns": [
            # Guest agent: config, state, instance ID, the users it created from metadata ssh-keys, sudo grant
            "/etc/default/instance_configs.cfg*", "/var/lib/google-guest-agent/**", "/etc/google_instance_id",
            "/var/lib/google/google_users", "/etc/sudoers.d/google_sudoers", "/etc/boto.cfg",
            # OS Login
            "/var/google-users.d/**", "/var/google-sudoers.d/**", "/etc/ssh/oslogin_trustedca.pub",
            "/etc/oslogin_passwd.cache*",
            # Startup and shutdown scripts are deleted after they run (use --deleted); their output is in the journal
            "/tmp/metadata-scripts*/**", "/var/log/journal/**",
            # OS Config agent and the repositories it manages
            "/var/lib/google_osconfig_agent/**", "/etc/osconfig/**", "/etc/yum.repos.d/osconfig_managed_*",
            "/etc/zypp/repos.d/osconfig_managed_*", "/etc/apt/sources.list.d/osconfig_managed_*",
            # Ops Agent, including log records not sent yet
            "/etc/google-cloud-ops-agent/**", "/var/log/google-cloud-ops-agent/**",
            "/var/lib/google-cloud-ops-agent/fluent-bit/buffers/**",
            # gcloud: refresh and access tokens, application default credentials, command logs
            "/root/.config/gcloud/**", "/home/*/.config/gcloud/**",
        ],
    },
}

_AI, _AI_KEYS = aitargets.patterns()
TARGETS["ai-agents"] = {
    "description": "AI agents and AI apps on any system: sessions, prompts, copies of changed files, settings, rules and skills, schedules, logs. "
                   "Not their sign-ins and keys",
    "patterns": _AI, "apart": "ai-agents-keys"}
TARGETS["ai-agents-keys"] = {"description": "The files with the sign-ins and keys of AI agents and AI apps", "patterns": _AI_KEYS}
TARGETS["browser-tabs"] = {
    "description": "Open and closed tabs of browsers on any system: the session files of Firefox, Chromium's relatives and Safari. They can hold cookies, and what was "
                   "typed in a form",
    "patterns": list(tabs.PATTERNS)}
MANY = 100                      # patterns: a message counts more than these, and does not write them out

# Collect copies files larger than this only when asked (--max-size): /tmp/** and $Recycle.Bin/** are writable by
# any user of the system, and a sparse file there can declare terabytes that would be written out as zeros.
MAX_FILE_SIZE = 16 << 30


def item_size(entry, stream: str, size_of=None) -> int:
    """An (entry, stream)'s size in bytes: the file's, or the stream's from the index. A stream the index does not
    list (NTFS leaves system files' streams, $UsnJrnl:$J among them, out of `streams`: listed_streams) is asked of
    `size_of(entry, stream)` when given; it counted as 0 bytes, so --max-size never skipped $J and the total left it
    out (the engineering review's D-314)."""
    if not stream:
        return entry["size"] or 0
    listed = json.loads(entry["streams"] or "{}")
    if stream in listed:
        return listed[stream] or 0
    return (size_of(entry, stream) if size_of is not None else 0) or 0


def split_oversized(selected: list, max_size: int | None, size_of=None) -> tuple[list, list]:
    """(kept, skipped) (entry, stream) pairs: skipped are those over max_size bytes (None or 0: no limit)."""
    if not max_size:
        return selected, []
    kept, skipped = [], []
    for entry, stream in selected:
        (skipped if item_size(entry, stream, size_of) > max_size else kept).append((entry, stream))
    return kept, skipped


# A disk image does not always say which cloud it came from, so every cloud's set is collected by default.
_WINDOWS = ["windows", "azure-windows", "aws-windows", "gcp-windows"]
_LINUX = ["linux", "azure-linux", "aws-linux", "gcp-linux"]
# Not as in a lookup of one path: an archive does not say which system its files are from, and a Mac's volumes mostly ignore case
ANY_CASE = ("archive", "iso9660", "udf", "hfs", "apfs")
DEFAULTS = {"ntfs": _WINDOWS, "fat": _WINDOWS, "refs": _WINDOWS, "ext": _LINUX, "xfs": _LINUX, "apfs": ["macos"],
            "hfs": ["macos"]}


def groups_of(patterns) -> dict[str, tuple]:
    """The GROUPS whose names these patterns have, and those that their places have in turn."""
    found: dict[str, tuple] = {}
    left = list(patterns)
    while left:
        for name in re.findall(r"\{[a-z]+\}", left.pop()):
            if name in GROUPS and name not in found:
                found[name] = GROUPS[name]
                left += GROUPS[name]
    return found


def _components(pattern: str) -> str:
    """The regex of a pattern's folders and name, each followed by a slash.

    What is between two `**` is taken where it first matches, and not looked for again: what can follow there can follow a later place no
    better, and a path of thousands of folders would else take time by the cube of its length. Not so a name in braces: its forms differ in length."""
    parts, begins = [], None                        # where the last `**` is, and only plain names came after it
    for component in pattern.strip("/").split("/"):
        if component == "**":
            if begins is not None and len(parts) > begins + 1:
                parts[begins:] = [f"(?>(?:[^/]+/)*?{''.join(parts[begins + 1:])})"]
            begins = len(parts)
            parts.append("(?:[^/]+/)*")
        elif component in GROUPS:
            begins = None
            parts.append("(?:" + "|".join(_components(place) if place else "" for place in GROUPS[component]) + ")")
        else:
            parts.append("".join("[^/]*" if c == "*" else "[^/]" if c == "?" else re.escape(c) for c in component) + "/")
    return "".join(parts)


def any_case(session) -> bool:
    """Whether the sets take a name whose capitals are not those of the pattern."""
    return session.case_insensitive or session.volume.fs_type in ANY_CASE


def unmatched(names: list[str], selected: list, case_insensitive: bool) -> list[str]:
    """What of these targets took none of `selected` ((entry, stream) pairs), in words: one text for each target, with the patterns
    unless it is all of them."""
    said = []
    for name in names:
        patterns = TARGETS[name]["patterns"]
        matcher, met = Matcher(patterns, case_insensitive), set()
        for entry, taken in selected:
            met.update(at for at, stream in matcher.of(entry["path"]) if not stream or stream == taken)
        none = [pattern for at, pattern in enumerate(patterns) if at not in met]
        if none:
            said.append(f"{name}: {len(none)} of its {len(patterns)} patterns" + (
                "" if len(none) == len(patterns) else " (`cdexp collect --list --verbose` shows them)" if len(patterns) > MANY else f" ({', '.join(none)})"))
    return said


class Matcher:
    """The patterns that a path is of. Each pattern waits under the longest name in it that is written out, so that a path is compared with the
    few that it can be of: one set has hundreds of patterns, and a volume millions of paths."""

    def __init__(self, patterns: list[str], case_insensitive: bool):
        self.all = []
        self.ascii = all(pattern.isascii() for pattern in patterns)
        self.by_name: dict[str, list] = {}
        for at, pattern in enumerate(patterns):
            one = (at, *compile_pattern(pattern, case_insensitive))
            self.all.append(one)
            head, _, last = pattern.rpartition("/")
            names = [name for name in (*head.split("/"), last.partition(":")[0]) if name and not re.search(r"[*?{]", name)]
            self.by_name.setdefault(max(names, key=len).lower() if names else "", []).append(one)

    def of(self, path: str):
        """(the number of the pattern, its stream) for each, in their order."""
        if self.ascii and path.isascii():
            one = sorted((one for name in {*path.lower().split("/")} for one in self.by_name.get(name, ())), key=lambda one: one[0])
        else:                           # re takes some letters as equal that lower() does not: K and the Kelvin sign
            one = self.all
        return [(at, stream) for at, regex, stream in one if regex.fullmatch(path)]


def compile_pattern(pattern: str, case_insensitive: bool) -> tuple[re.Pattern, str]:
    """Compile a target pattern to (regex over index paths, stream name or "")."""
    stream = ""
    last = pattern.rsplit("/", 1)[-1]
    if ":" in last:   # at the first colon: an xattr name may hold one (com.apple.metadata:kMDItemWhereFroms)
        pattern, stream = pattern[:len(pattern) - len(last)] + last.split(":", 1)[0], last.split(":", 1)[1]
    body = _components(pattern)
    if body.endswith("/"):
        body = body[:-1]
    elif body.endswith("(?:[^/]+/)*"):
        body += "[^/]+"  # "dir/**" matches everything below dir
    flags = re.IGNORECASE if case_insensitive else 0
    return re.compile("/" + body, flags), stream


def select(index, names: list[str], case_insensitive: bool, include_deleted: bool = False,
           listed_streams: bool = False, apart: list | None = None):
    """Yield (entry, stream) for every file matching the named targets, each at most once.

    What a target leaves to another that was not named (`apart`: the keys of AI apps) is not taken, unless a third one takes it, and its
    entries are put in the list `apart`.

    listed_streams: a pattern's stream is taken only from entries whose index lists it (HFS+ and APFS, where the
    index lists every extended attribute; NTFS leaves system files' streams such as $UsnJrnl:$J out)."""
    wanted, left, others = [], [], set()
    for name in names:
        if name not in TARGETS:
            raise KeyError(f"unknown target {name!r}; available: {', '.join(TARGETS)}")
        if other := TARGETS[name].get("apart"):           # when it is named too, it takes them itself
            left += TARGETS[other]["patterns"]
            others.update(range(len(wanted), len(wanted) + len(TARGETS[name]["patterns"])))
        wanted += TARGETS[name]["patterns"]
    matcher, left = Matcher(wanted, case_insensitive), Matcher(left, case_insensitive)
    from .files import exported_as_file

    seen = set()
    for entry in index.timeline(include_deleted=include_deleted):
        if not exported_as_file(entry):
            continue
        found = [(at, stream) for at, stream in matcher.of(entry["path"]) if not (
            stream and listed_streams and stream not in json.loads(entry["streams"] or "{}"))]
        if left.all and left.of(entry["path"]):
            found = [one for one in found if one[0] not in others]
            if not found and apart is not None:
                apart.append(entry)
        for _, stream in found:
            key = (entry["id"], stream)
            if key not in seen:
                seen.add(key)
                yield entry, stream
