"""What starts by itself on Windows, for `persistence`: Run keys, services and drivers, Winlogon, and the other places of the
registry where Windows finds a program to start; Startup folders; PowerShell profiles; WMI event subscriptions (wmirepo.py);
the COM classes of an account, and the commands that open a program. Each for the machine and for one account.

Three tables (MACHINE, ACCOUNT, SYSTEM) say where to look. Their names were compared with the ForensicArtifacts project's list, and what
they give with three published images (Windows XP, 7 and 10).

Each row says what the registry or folder has, and whether the file that it names is on the volume. What an account or an intruder
can write never takes a row away: a value that Windows sets itself is marked, and is still listed. Left out, and counted, are the
services that start only when something asks for them (Start 3 and no trigger) and the disabled ones, unless all are asked for.

Not read here, and said in a note: see NOT_READ."""

from __future__ import annotations

import itertools
import json
import re
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from . import ansi, bounded, execution, files, registry, shortcuts, timezone, wmirepo
from .unread import Notes, failed_because

# Limits are each place's own, and a key's: what fills one of them must not end the reading of the others
MAX_PLACE_VALUES = 4 << 20      # bytes of values read at one place: values can share one cell, so the hive's size is no limit
MAX_SERVICE_VALUES = 16 << 20   # the same of all services and drivers of one hive
MAX_KEY_VALUES = 1 << 20        # and of one key
VALUE_COSTS = 64                # bytes that a value counts for at least, so that a million empty ones end too
MAX_KEYS = 100_000              # subkeys looked at below one place (Windows has under 2,000 services and drivers)
MAX_KEYS_BELOW = 500            # of those, below one program or service
MAX_PLACE_ROWS = 1_000          # rows of one place
MAX_SERVICE_ROWS = 20_000       # of one SYSTEM hive (a Windows 11 laptop has about 800 services and drivers)
MAX_ALIKE = 20                  # notes of one kind on one hive
MAX_FILE_ROWS = 1_000           # files of one Startup folder; ten times as many PowerShell profiles
MAX_ITEMS = 100                 # programs of one value that holds a list
MAX_TEXT = 4_096                # characters of one command given
MAX_TRIES = 24                  # spaces of a command without quotes at which its program can end
MAX_LINK = 1 << 20              # bytes of a shortcut read
MAX_SCRIPT_LIST = 1 << 20       # bytes of one list of Group Policy scripts
MAX_SCRIPTS = 1_000             # scripts of one event in one list, and as many again of what Windows passes over
MAX_POLICY_LISTS = 500          # lists of scripts of one kind (the computer's, of accounts, of a domain)
MAX_POLICY_ROWS = 24_000        # and the scripts in all of them: each list has an equal part, and in it each event
MAX_NAME = 255                  # characters of the name of a file or folder
MAX_STORES = 20                 # WMI repositories of one volume

NOT_READ = ("Office add-ins, browser extensions, Winsock "
            "providers, credential providers, and the Explorer's own extensions")

RUN = "Microsoft\\Windows\\CurrentVersion\\Run"
CURRENT = "Microsoft\\Windows NT\\CurrentVersion"
# what was installed while a terminal server was in its install mode, for each account at its next sign-in
TERMINAL = CURRENT + "\\Terminal Server\\Install\\Software\\" + RUN
APPROVED = "Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved"
SIGN_IN, ANY_SIGN_IN = "when the account signs in", "when any account signs in"


@dataclass(frozen=True)
class Place:
    """One place in a hive. `names`: the values to read (None: all of them). `each`: the values are in each subkey. `split`: the
    characters that part the programs of one value. `ext`: of a program named without one. `usual`: what Windows has there itself,
    in lower case, without the folder."""
    kind: str
    key: str
    when: str
    names: tuple | None = None
    each: bool = False
    split: str = ""
    ext: str = ".exe"
    usual: tuple = ()


MACHINE = (
    Place("Run key", RUN, ANY_SIGN_IN),
    Place("RunOnce key", RUN + "Once", "once, at the next sign-in"),
    Place("RunOnceEx key", RUN + "OnceEx", "once, at the next sign-in", each=True),
    Place("policy Run key", "Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", ANY_SIGN_IN),
    Place("terminal server Run key", TERMINAL, ANY_SIGN_IN),
    Place("terminal server RunOnce key", TERMINAL + "Once", "once, at the next sign-in"),
    Place("Winlogon", CURRENT + "\\Winlogon", ANY_SIGN_IN, ("Shell",), split=",", usual=("explorer.exe",)),
    Place("Winlogon", CURRENT + "\\Winlogon", ANY_SIGN_IN, ("Userinit",), split=",", usual=("userinit.exe",)),
    Place("Winlogon", CURRENT + "\\Winlogon", ANY_SIGN_IN, ("Taskman", "System", "AppSetup"), split=","),
    Place("Winlogon", CURRENT + "\\Winlogon", "at the sign-in screen (Windows XP)", ("GinaDLL", "UIHost"), ext=".dll",
          usual=("msgina.dll", "logonui.exe")),
    Place("Winlogon notification", CURRENT + "\\Winlogon\\Notify", "at sign-in and sign-out (Windows XP)", ("DLLName",), each=True, ext=".dll"),
    Place("AppInit DLL", CURRENT + "\\Windows", "in each program that has windows", ("AppInit_DLLs",), split=", ", ext=".dll"),
    Place("Active Setup", "Microsoft\\Active Setup\\Installed Components", "once for each account, when it signs in", ("StubPath",), each=True),
    Place("image file debugger", CURRENT + "\\Image File Execution Options", "in place of {}", ("Debugger",), each=True),
    Place("image file verifier", CURRENT + "\\Image File Execution Options", "in {}", ("VerifierDlls",), each=True, split=" ", ext=".dll"),
    Place("silent exit monitor", CURRENT + "\\SilentProcessExit", "when {} ends", ("MonitorProcess",), each=True),
    Place("command prompt AutoRun", "Microsoft\\Command Processor", "when cmd.exe starts", ("AutoRun",)),
    Place("netsh helper", "Microsoft\\NetSh", "when netsh.exe starts", ext=".dll"),
)

ACCOUNT = (
    Place("Run key", "Software\\" + RUN, SIGN_IN),
    Place("RunOnce key", "Software\\" + RUN + "Once", "once, at its next sign-in"),
    Place("RunOnceEx key", "Software\\" + RUN + "OnceEx", "once, at its next sign-in", each=True),
    Place("terminal server Run key", "Software\\" + TERMINAL, SIGN_IN),
    Place("terminal server RunOnce key", "Software\\" + TERMINAL + "Once", "once, at its next sign-in"),
    Place("policy Run key", "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", SIGN_IN),
    Place("Winlogon", f"Software\\{CURRENT}\\Winlogon", SIGN_IN, ("Shell",), split=",", usual=("explorer.exe",)),
    Place("policy shell", "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", SIGN_IN, ("Shell",), split=",",
          usual=("explorer.exe",)),
    Place("Windows load and run", f"Software\\{CURRENT}\\Windows", SIGN_IN, ("Load", "Run"), split=","),
    Place("command prompt AutoRun", "Software\\Microsoft\\Command Processor", "when the account starts cmd.exe", ("AutoRun",)),
    Place("logon script", "Environment", SIGN_IN, ("UserInitMprLogonScript",)),
    Place("screen saver", "Control Panel\\Desktop", "when the account leaves the computer alone", ("SCRNSAVE.EXE",)),
)

SYSTEM = (          # below the control set
    Place("boot program", "Control\\Session Manager", "at boot, before Windows starts",
          ("BootExecute", "BootExecuteNoPnpSync", "SetupExecute", "PlatformExecute", "Execute", "S0InitialCommand"), usual=("autocheck autochk *",)),
    Place("AppCert DLL", "Control\\Session Manager\\AppCertDlls", "in each program that starts another", ext=".dll"),
    Place("LSA package", "Control\\Lsa", "at boot, in lsass.exe", ("Authentication Packages", "Notification Packages", "Security Packages"),
          ext=".dll", usual=("msv1_0", "scecli", "kerberos", "schannel", "wdigest", "tspkg", "pku2u", "cloudap")),
    Place("LSA package", "Control\\Lsa\\OSConfig", "at boot, in lsass.exe", ("Security Packages",), ext=".dll",
          usual=("msv1_0", "kerberos", "schannel", "wdigest", "tspkg", "pku2u", "cloudap")),
    Place("security provider", "Control\\SecurityProviders", "at boot, in lsass.exe", ("SecurityProviders",), split=", ", ext=".dll",
          usual=("credssp.dll", "msapsspc.dll", "schannel.dll", "digest.dll", "msnsspc.dll")),
    Place("print monitor", "Control\\Print\\Monitors", "at boot, in the print spooler", ("Driver",), each=True, ext=".dll"),
    Place("time provider", "Services\\W32Time\\TimeProviders", "with the Windows Time service", ("DllName",), each=True, ext=".dll",
          usual=("w32time.dll",)),
    Place("safe mode shell", "Control\\SafeBoot", "in safe mode with command prompt", ("AlternateShell",), usual=("cmd.exe",)),
    Place("remote desktop program", "Control\\Terminal Server\\Wds\\rdpwd", "when a remote desktop session starts", ("StartupPrograms",),
          split=",", usual=("rdpclip", "rdpclip.exe")),
    Place("remote desktop program", "Control\\Terminal Server\\WinStations\\RDP-Tcp", "when a remote desktop session starts", ("InitialProgram",)),
)

LAST = {"netsh helper": 1, "open command": 2, "COM class": 3, "service failure command": 4, "service": 5, "per-user service": 6, "driver": 7}
# what the kinds of file that are programs are called, each with its command in shell\\open\\command; an account's own goes first
PROGRAM_TYPES = {".exe": "exefile", ".com": "comfile", ".bat": "batfile", ".cmd": "cmdfile", ".pif": "piffile", ".scr": "scrfile", ".msc": "mscfile"}
# what each has itself, and what Windows' Settings are opened as
OPENED_TYPES = {**{name: ('"%1" %*',) for name in ("exefile", "comfile", "piffile")}, **{name: ('"%1" %*', 'cmd.exe /c "%1" %*') for name in ("batfile", "cmdfile")},
                "scrfile": ('"%1" /s',), "mscfile": ('mmc.exe "%1" %*',), "ms-settings": ()}
COM_SERVERS = ("InprocServer32", "InprocHandler32", "LocalServer32", "LocalServer", "InprocServer", "TreatAs", "ScriptletURL")
COM_BASES = ("CLSID", "Wow6432Node\\CLSID")
SETTINGS_CLASS = "{4ed3a719-cea8-4bd9-910d-e252f997afc2}"       # what Windows has in DelegateExecute of ms-settings
MAX_VERBS = 100                 # verbs of one type
MAX_TYPES = 200                 # types of programs of one volume
MAX_TYPE_ROUNDS = 4             # how often the hives are asked for types that another hive has named
MAX_TYPE_NAME = 1_024           # characters of the name of a type (Windows' own have under 40): it is a path of keys, each part of which is looked for
MAX_CLASSES = 20_000            # COM classes of one account, or of the machine (Windows 10 has under 7,000)
MAX_CLASS_ROWS = 20_000
DRIVERS, SERVICES, PER_USER = 0x0F, 0x30, 0xC0          # bits of a service's Type
STARTS = {0: "at boot, by the boot loader", 1: "at boot", 2: "at boot", 3: "when something asks for it", 4: "never"}
SUFFIX = re.compile(r"\.(?:exe|dll|sys|com|bat|cmd|scr|cpl|ocx|vbs|vbe|js|jse|wsf|ps1|hta|msi|drv)(?=$|[\s,\"/])", re.IGNORECASE)
STARTUP_TAIL = "/start menu/programs/startup"
PROFILE_NAMES = ("profile.ps1", "microsoft.powershell_profile.ps1", "microsoft.powershellise_profile.ps1", "microsoft.vscode_profile.ps1")
PROFILE_FOLDER = re.compile(r"(?is).*/(?:(?P<user>documents|my documents)/(?:windows)?powershell|(?:windows|winnt)/(?:system32|syswow64)/"
                            r"windowspowershell/v1\.0|program files(?: \(x86\))?/powershell/[^/]+)")


ACCOUNT_FOLDER = re.compile(r"(?is)(.*?)/(?:users|documents and settings)/([^/]+)/.*")


# where Windows keeps the lists of Group Policy scripts: the computer's own policy, one for an account (by SID), and a domain's, kept here
# \??\, \\?\ and \SystemRoot\: no name of such a path is changed
KERNEL_PATH = re.compile(r'(?i)("?)(\\\?\?\\|\\\\\?\\(?!unc\\)|\\systemroot\\)')
LOCAL_PATH = re.compile(r'(?i)("?)\\\\(?:\.|(?:\?\\unc\\)?(?:localhost|127\.0\.0\.1))\\([a-z])[:$]\\')     # this computer's own drive, as a device or as a share
ADDRESS = re.compile(r'(?i)"?[a-z][a-z0-9+.-]+://')
POLICY_HOME = re.compile(r"(?i)/(?:windows|winnt)/system32(?=/)")
POLICY_LIST = re.compile(r"(?is)/(?:grouppolicy(?:/datastore/.*)?|grouppolicyusers/([^/]+))/(?:machine|user)/scripts")
POLICY_WHEN = {"startup": "at boot", "shutdown": "at shutdown", "logon": ANY_SIGN_IN, "logoff": "when any account signs out"}
WMI_FOLDER = re.compile(r"(?is)(.*?)/(?:windows|winnt)/system32/wbem/repository(\.\d{1,3})?(?:/fs)?")
# what Windows has itself: everything that the consumer says, its class too, and what its one filter says
WMI_USUAL = (
    ({"": "NTEventLogEventConsumer", "Name": "SCM Event Log Consumer", "SourceName": "Service Control Manager", "NameOfUserSIDProperty": "sid"},
     {"Name": "SCM Event Log Filter", "QueryLanguage": "WQL", "Query": "select * from MSFT_SCMEventLogEvent", "EventNamespace": "root\\cimv2"}),
    ({"": "CommandLineEventConsumer", "Name": "BVTConsumer", "CommandLineTemplate": "cscript KernCap.vbs", "WorkingDirectory": "C:\\\\tools\\\\kernrate"},
     {"Name": "BVTFilter", "QueryLanguage": "WQL", "EventNamespace": "root\\cimv2", "Query": "SELECT * FROM __InstanceModificationEvent WITHIN 60 "
      "WHERE TargetInstance ISA \"Win32_Processor\" AND TargetInstance.LoadPercentage > 99"}))
WMI_DOES = {"ActiveScriptEventConsumer": "it runs a script", "NTEventLogEventConsumer": "it starts no program: it writes an event of {SourceName}",
            "LogFileEventConsumer": "it starts no program: it writes to the file {Filename}",
            "SMTPEventConsumer": "it starts no program: it sends mail to {ToLine} by {SMTPServer}"}
SWITCHES = ("LoadAppInit_DLLs", "IsInstalled", "ScreenSaveActive")          # beside what they turn off (Finder._off)
SERVICE_VALUES = ("Type", "Start", "ImagePath", "ServiceDll", "DisplayName", "DelayedAutostart", "ObjectName", "FailureCommand")
NOTED = {"left": "keys", "values": "values", "subkeys": "lists of subkeys", "part": "parts", "rows": "rows", "gone": "files that were deleted", "type": "types of programs"}


def policy_list(folder: str) -> tuple[str, str | None] | None:
    """(the folder that a Windows is in, the account that it is for) of a folder with a list of scripts of Group Policy."""
    for home in itertools.islice(POLICY_HOME.finditer(folder), 20):
        if got := POLICY_LIST.fullmatch(folder, home.end()):
            return folder[:home.start()], got[1]
    return None


def account_of(path: str) -> str | None:
    """The account whose profile folder a path is in, at the volume's root or in the folder of an installation; None for the folder
    of all accounts."""
    got = ACCOUNT_FOLDER.fullmatch(path)
    return got[2] if got and got[2].lower() not in ("all users", "public") else None


@dataclass
class Windows:
    """One installation, as its hives are found: `root` is the folder of the volume that its drive is ("" at the volume's root)."""
    root: str
    drive: str = "c"
    folder: str = "\\windows"
    known: bool = False                 # its SOFTWARE was read: its drive's letter is what it says
    names: dict = field(default_factory=dict)
    classes: dict = field(default_factory=dict)         # {one of COM_BASES: (the machine's classes, whether that is all of them)}


def _cut(text: str) -> str:
    return text if len(text) <= MAX_TEXT else f"{text[:MAX_TEXT]}[cut: {len(text) - MAX_TEXT} more characters]"


class Finder:
    """The rows of one volume."""

    def __init__(self, volume, disk, index, every: bool):
        self.volume, self.disk, self.index, self.every = volume, disk, index, every
        self.notes = Notes()
        self.alike: Counter = Counter()             # (path, kind of note): how many
        self.not_whole: dict[str, None] = {}        # hives and folders with something not read: rows can be missing
        self.rows: list[dict] = []
        self.windows: dict[str, Windows] = {}
        self.seen: dict[str, tuple] = {}            # a path asked for: what was found
        self.approved: dict = {}                    # (hive path, "run" / "run32" / "startupfolder"): {name: (disabled, since)}
        # of programs: what opens them; an extension's own key can have a command too
        self.types = bounded.Table(MAX_TYPES)
        self.types.update((registry.fold(name), (name, usual)) for name, usual in {**OPENED_TYPES, **{ext: () for ext in PROGRAM_TYPES}}.items())
        self.verbs: dict[str, set] = {}             # {a type: the verbs that any hive names for it}
        self.short: dict[str, dict] = {}            # {a folder: {a short name in it: the name}}
        self.now = ""                               # the hive or list that is being read
        self.class_hives: list = []                 # the UsrClass.dat files
        self.startup: dict[str, str | None] = {}    # other Startup folders that a hive names, on the volume: the account
        self.on_request = self.disabled = 0

    # -- the files that commands name --------------------------------------------------------------------------------------

    def _look(self, path: str) -> str:
        """"there", "not there" or why it is not known, of a path of the volume."""
        key = registry.fold(path)           # and not casefold, which joins names that NTFS keeps apart (ß and ss)
        if key not in self.seen:
            path = self._long(path)
            rows = self.index.lookup_all(path, case_insensitive=True)
            if any(not r["deleted"] and r["kind"] != "dir" for r in rows):
                said = "there"
            elif (above := self.index.unread_above(path)) is not None:
                said = f"not known: {above[0]} could not be read"
            elif any(r["deleted"] and r["kind"] != "dir" for r in rows):
                said = "deleted"
            else:
                said = self._look_stream(path) if ":" in path.rpartition("/")[2] else "not there"
            self.seen[key] = said
        return self.seen[key]

    def _look_stream(self, path: str) -> str:
        """Whether a file has the named stream that a path ends in: `a.txt:evil.exe`, and `:$DATA` after it."""
        name, _, stream = re.sub(r"(?i):\$data$", "", path).rpartition(":")
        for row in self.index.lookup_all(name, case_insensitive=True) if "/" in name else ():
            if row["streams"] and registry.fold(stream) in map(registry.fold, json.loads(row["streams"])):
                return "deleted" if row["deleted"] else "there"
        return "not there"

    def _long(self, path: str) -> str:
        """The path with the long names of its short ones (PROGRA~1), where the folder has them."""
        if not re.search(r"~[0-9]", path):
            return path
        done = ""
        for part in path.strip("/").split("/"):
            if re.search(r"~[0-9]", part) and not self.index.lookup_all(f"{done}/{part}", case_insensitive=True):
                rows = self.index.lookup_all(done or "/", case_insensitive=True)
                folder = rows[0]["path"] if rows else done or "/"
                if folder not in self.short:
                    self.short[folder] = {}
                    for name, more in self.index.db.execute("SELECT name, ntfs FROM entries WHERE parent_path = ? AND ntfs LIKE '%~%' ORDER BY deleted DESC", (folder,)):
                        if isinstance(short := json.loads(more).get("short"), str):
                            self.short[folder][registry.fold(short)] = name         # one that is there, over a deleted one
                part = self.short[folder].get(registry.fold(part), part)
            done += "/" + part
        return done

    def _expand(self, text: str, here: Windows, profile: str | None) -> str:
        """The command with the variables that this reader knows put in, and the forms of the kernel's paths made plain."""
        drive, windows = here.drive + ":", here.drive + ":" + here.folder
        home = f"{drive}{profile}" if profile else None
        known = {"systemroot": windows, "windir": windows, "systemdrive": drive, "programfiles": drive + "\\program files",
                 "programw6432": drive + "\\program files", "programfiles(x86)": drive + "\\program files (x86)",
                 "commonprogramfiles": drive + "\\program files\\common files", "programdata": drive + "\\programdata",
                 "allusersprofile": drive + "\\programdata", "public": drive + "\\users\\public", **here.names}
        if home:
            old = profile.startswith("\\documents and settings\\")
            known.update(userprofile=home, appdata=home + ("\\application data" if old else "\\appdata\\roaming"),
                         localappdata=home + ("\\local settings\\application data" if old else "\\appdata\\local"))
            known.setdefault("temp", known["localappdata"] + "\\temp")
        text = re.sub(r"%([^%]{1,40})%", lambda m: known.get(m[1].lower(), m[0]), text)
        text = re.sub(r'(?i)^("?)\\\?\?\\unc\\', r"\1\\\\", text)               # the kernel's form of a share
        if got := KERNEL_PATH.match(text):
            text = got[1] + (windows + "\\" if got[2].lower() == "\\systemroot\\" else "") + text[got.end():]
        return LOCAL_PATH.sub(lambda m: f"{m[1]}{m[2]}:\\", text, count=1) if text.lstrip('"').startswith("\\\\") else text

    def target(self, command: str, here: Windows, profile: str | None = None, ext: str = ".exe", wow: bool = False,
               driver: bool = False) -> tuple[str | None, str | None]:
        """(the file that a command starts, whether it is on the volume). Without quotes a program's name can end at each space:
        they are tried in Windows' order, the shortest first, so a C:\\Program.exe is found before what was meant."""
        raw = driver or KERNEL_PATH.match(command.strip()) is not None
        command = command.lstrip() if raw else command.strip()          # a space at the end is part of a name of the kernel's
        text = self._expand(command[:MAX_TEXT], here, profile).replace("/", "\\") if not ADDRESS.match(command) else ""
        if text.lstrip('"').startswith("%1"):           # what is opened is what starts
            return None, None
        if not text or command.lstrip().startswith("/"):            # an option, and no program: "/UserInstall" of Active Setup
            return None, None
        if text.startswith('"'):
            tries = [text[1:].split('"', 1)[0]]
        elif driver:                                    # a driver has no options
            tries = [text]
        else:
            cuts = [m.start() for m in re.finditer(r"\s+", text)][:MAX_TRIES]
            tries = [text[:at] for at in cuts] + [text]
            tries = [name for name in tries if '"' not in name] or tries[:1]       # no file's name has one: what is quoted is an option
        named = gone = None
        suffix = SUFFIX.search(text) if not text.startswith('"') else None
        for name in tries:
            for full in self._places(name if raw else name.strip().rstrip(","), here, ext, wow, driver, raw):
                if isinstance(full, str):
                    return gone or (name.strip(), full)
                path, shown = full
                said = self._look(path)
                if said == "deleted":           # what it started once: a file that is there, tried after it, is what starts now
                    gone = gone or (shown, said)
                elif said == "there":
                    if gone:
                        self._tell(gone[0], "gone", f"deleted, and Windows tries it before {shown}: it was started in its place, if it was there then", self.now)
                    return shown, said
                elif said != "not there":
                    return gone or (shown, said)
                if named is None or suffix and len(name) <= suffix.end():
                    named = named if named and named[2] == name else (shown, said, name)
        return gone or (named[:2] if named else (None, None))

    def _places(self, name: str, here: Windows, ext: str, wow: bool, driver: bool, raw: bool):
        """(the path on the volume, as Windows writes it) of each file that a program's name can be; or why it is not looked for."""
        if not name:
            return
        if name.startswith("\\\\"):
            yield "not looked for: on another computer"
            return
        if "%" in name:
            yield "not known: it has a variable that cdexp does not know"
            return
        letter = re.match(r"([A-Za-z]):\\?", name)
        if letter and letter[1].lower() != here.drive:
            yield f"not looked for: on drive {letter[1].upper()}:"
            return
        if not here.known:
            yield "not known: the SOFTWARE hive of its Windows is not on this volume"
            return
        system = here.folder + "\\system32"
        if letter:
            bases = [""]
            name = name[letter.end():]
        elif name.startswith("\\"):
            bases, name = [""], name.lstrip("\\")
        elif driver or name.lower().startswith("system32\\"):
            bases = [here.folder]
        elif "\\" in name:
            yield "not known: its path has no beginning"
            return
        else:
            bases = [system, here.folder]
        leaf = name.rpartition("\\")[2]
        if not raw:                     # as Windows opens a path: dots and spaces at its end are no part of it, nor is one dot at the end of a folder's
            *folders, last = name.split("\\")                # name; a space there is: "C:\\Windows \\System32" is another folder than Windows' own
            name = "\\".join([*(p[:-1] if p.endswith(".") and not p.endswith("..") else p for p in folders), last if last == ".." else last.rstrip(". ")])
        for base in bases:
            full = "\\" + "\\".join(p for p in f"{base}\\{name}".split("\\") if p and p != ".")
            if "\\..\\" in full + "\\":
                yield "not known: its path goes up with .."
                return
            forms = [f"{here.folder}\\SysWOW64{full[len(system):]}"] if wow and full.lower().startswith(system.lower() + "\\") else []
            for form in [*forms, full]:
                for tail in ("", ext) if "." in leaf else (ext,):
                    yield here.root + (form + tail).replace("\\", "/"), f"{here.drive.upper()}:{form}{tail}"

    # -- rows -------------------------------------------------------------------------------------------------------------

    def add(self, room: list, **row) -> bool:
        """Whether there was room for the row."""
        if room[0] <= 0:
            return False
        room[0] -= 1
        for name in ("program", "library", "label", "registry_key", "note"):
            if isinstance(row.get(name), str):
                row[name] = _cut(row[name])
        self.rows.append(row)
        return True

    def _tell(self, path: str, kind: str, text: str, among: str | None = None) -> None:
        """A note, of which a crafted hive can need a hundred thousand alike: the first are given, the others counted: of the same path, or `among` others."""
        if kind not in ("values", "gone"):          # a value's note can also be on one that was read (_values says which)
            self.not_whole[path] = None
        self.alike[among or path, kind] += 1
        if self.alike[among or path, kind] <= MAX_ALIKE:
            self.notes.append(f"{path}: {text}")

    def _values(self, key, left: list, path: str, names=None) -> registry.Values:
        said: list = []
        unreadable: list = []
        if left[0] <= 0:
            self._tell(path, "left", f"key {key.name[:255]!r}: not read: the values of the keys before it are more than cdexp reads at one place")
            none = registry.Values()
            none.whole = False
            return none
        most = min(left[0], MAX_KEY_VALUES)
        values = registry.values(key, said, unreadable, limit=most // VALUE_COSTS + 1, max_bytes=most,
                                 only=None if names is None else frozenset(map(registry.fold, names)))
        # each value counts, one that was not read too: a key can name one cell a hundred thousand times
        left[0] -= values.held + VALUE_COSTS * min(key.value_entries(), most // VALUE_COSTS + 1)
        if not values.whole:
            self.not_whole[path] = None
        for text in said[:MAX_ALIKE]:
            self._tell(path, "values", text)
        if not values.whole and len(key.problems):
            self._tell(path, "values", f"key {key.name[:255]!r}: not read whole: {'; '.join(list(key.problems)[:3])[:500]}")
        if unreadable:
            self._tell(path, "values", f"key {key.name[:255]!r}: not read: {len(unreadable)} value(s) ({', '.join(repr(n[:100]) for n in unreadable[:5])})")
        return values

    def _open(self, hive, path: str, name: str):
        said: list = []
        try:
            key, whole = registry.open_whole(hive, name, said)
        except Exception as exc:
            self._tell(path, "part", f"{name}: not read: {failed_because(exc)}")
            return None
        self.notes.extend(f"{path}: {text}" for text in said[:20])
        if not whole:
            self._tell(path, "part", f"{name}: not read, or not whole")
        return key

    def _subkeys(self, key, path: str, name: str, room: list, most: int = MAX_KEYS):
        """A key's subkeys, one at a time: `most` of them, and no more than are left in `room`, which the keys below one place
        share, as keys can have one list of subkeys."""
        count = 0
        try:
            for sub in key.subkeys():
                if room[0] <= 0 or count >= most:
                    self._tell(path, "subkeys", f"{name}: not read: more than {count} subkeys; the rest is not listed")
                    return
                room[0] -= 1
                count += 1
                yield sub
        except Exception as exc:
            self._tell(path, "subkeys", f"{name}: not read: its list of subkeys: {failed_because(exc)}")

    def _part(self, path: str, what: str, read, *args, **more):
        """One part of a hive: a crafted one can fail anywhere, and must not take the other rows with it."""
        before, self.now = self.now, path
        try:
            return read(*args, **more)
        except Exception as exc:
            self._tell(path, "part", f"{what}: not read: {failed_because(exc)}")
            return None
        finally:
            self.now = before

    def _keys_of(self, top, path: str, name: str, place: Place):
        """(key, its path, the program it is for) of each key that a place has."""
        if not place.each:
            yield top, name, None
            return
        for sub in self._subkeys(top, path, name, [MAX_KEYS]):
            yield sub, f"{name}\\{sub.name}", sub.name
        if place.kind.startswith("image file"):         # with a filter, the program is one level down, for one path of it
            room = [MAX_KEYS]                           # after all the others, which these must not push out
            for sub in self._subkeys(top, path, name, [MAX_KEYS]):
                at = f"{name}\\{sub.name}"
                for below in self._subkeys(sub, path, at, room, MAX_KEYS_BELOW):
                    yield below, f"{at}\\{below.name}", sub.name

    def read_place(self, hive, path: str, place: Place, prefix: str, here: Windows, scope: str,
                   user: str | None = None, profile: str | None = None, wow: bool = False) -> None:
        name = prefix + place.key
        top = self._open(hive, path, name)
        if top is None:
            return
        room, left = [MAX_PLACE_ROWS], [MAX_PLACE_VALUES]
        for key, at, of in self._keys_of(top, path, name, place):
            values = self._values(key, left, path, place.names and (*place.names, *SWITCHES))
            for label in [n for n in (values if place.names is None else place.names) if n in values]:
                data = values[label]
                for text, more in self._programs(data, place.split):
                    note = []
                    if more:
                        note.append(f"its value names more than {MAX_ITEMS} programs: the rest is not listed")
                    if place.kind == "boot program":
                        command = re.sub(r"(?i)^autocheck\s+", "", text)        # the kernel's word for a check of the disks, before the program
                    else:
                        command = text
                    if "RunOnce" in place.kind and label[:1] in "!*" and label:
                        note.append({"!": "deleted only after it has run", "*": "runs in safe mode too"}[label[0]])
                    target, state = self.target(command, here, profile, place.ext, wow)
                    row = {"kind": place.kind, "scope": scope, "user": user, "label": of or label or place.key.rpartition("\\shell\\")[0], "program": text,
                           "schedule": place.when.replace("{}", of) if of else place.when, "path": path, "registry_key": at, "value": label,
                           "key_written": registry.key_written_ns(key), "target": target, "target_state": state,
                           "disabled": self._off(place, path, label, values, wow), "windows_value": self._usual(place, self._expand(text, here, None), here) or None,
                           "note": "; ".join(note) or None}
                    if not self.add(room, **row):
                        self._tell(path, "rows", f"not read: more rows than cdexp gives of one place; the rest from {at} on is not listed")
                        return

    @staticmethod
    def _programs(data, split: str) -> list[tuple[str, bool]]:
        """(each program that a value names, whether this is the last of more than are given)."""
        if isinstance(data, str):
            parts = re.split(f"[{re.escape(split)}]+", data.strip("\0 "), maxsplit=MAX_ITEMS) if split else [data.strip("\0 ")]
        elif isinstance(data, (list, tuple)):
            parts = [p for p in data if isinstance(p, str)]
        else:
            return []
        parts = [p.strip() for p in parts if p.strip().strip('"')]
        return [(p, len(parts) > MAX_ITEMS and i == MAX_ITEMS - 1) for i, p in enumerate(parts[:MAX_ITEMS])]

    @staticmethod
    def _usual(place: Place, text: str, here: Windows) -> bool:
        """Whether this is what Windows has there itself, whole: with its own folder, or with none."""
        said = text.lower().strip()
        own = f"{here.drive}:{here.folder}\\system32\\".lower()
        return any(said in (usual, own + usual) for usual in place.usual)

    def _off(self, place: Place, path: str, label: str, values, wow: bool) -> str | None:
        if place.kind == "Run key":
            return self._said_off(path, "run32" if wow else "run", label)
        if place.kind == "AppInit DLL" and values.get("LoadAppInit_DLLs") == 0:
            return "disabled (LoadAppInit_DLLs is 0)"
        if place.kind == "Active Setup" and values.get("IsInstalled") == 0:
            return "disabled (IsInstalled is 0)"
        if place.kind == "screen saver" and values.get("ScreenSaveActive") == "0":
            return "disabled (ScreenSaveActive is 0)"
        return None

    # -- what Task Manager and Settings turned off ---------------------------------------------------------------------------

    def read_approved(self, hive, path: str, prefix: str) -> None:
        for which in ("Run", "Run32", "StartupFolder"):
            key = self._open(hive, path, f"{prefix}{APPROVED}\\{which}")
            if key is None:
                continue
            self.approved[path, which.lower()] = {
                registry.fold(name): (data[0], struct.unpack_from("<Q", data, 4)[0] if len(data) >= 12 else 0)
                for name, data in self._values(key, [MAX_PLACE_VALUES], path).items() if isinstance(data, bytes) and data}

    def _said_off(self, path: str, which: str, name: str) -> str | None:
        from . import cli, winsys

        found = self.approved.get((path, which), {}).get(registry.fold(name))
        if found is None:
            return None
        if not found[0] & 1:
            return "enabled (StartupApproved)"
        since = winsys.filetime(found[1])
        return "disabled (StartupApproved" + (f", since {cli._time_full(since)})" if since else ")")

    # -- services ---------------------------------------------------------------------------------------------------------

    def read_services(self, hive, path: str, base: str, here: Windows, hardware: int | None = None) -> None:
        name = f"{base}\\Services"
        top = self._open(hive, path, name)
        room, left, room_below = [MAX_SERVICE_ROWS], [MAX_SERVICE_VALUES], [MAX_KEYS]
        for sub in self._subkeys(top, path, name, [MAX_KEYS]) if top is not None else ():
            at = f"{name}\\{sub.name}"
            if self._part(path, at, self._service, sub, path, at, here, room, left, room_below, hardware) is False:
                self._tell(path, "rows", f"not read: more services than cdexp gives of one hive; the rest from {at} on is not listed")
                return

    def _service(self, sub, path: str, at: str, here: Windows, room: list, left: list, room_below: list, hardware: int | None) -> bool:
        """One service or driver. False: there is no room for more rows."""
        values = self._values(sub, left, path, SERVICE_VALUES)
        unread = not values.whole
        kind, start, image = values.get("Type"), values.get("Start"), values.get("ImagePath")
        if not isinstance(kind, int) and not isinstance(image, str):
            if unread:                      # a name is more than nothing
                return self.add(room, kind="service", scope="machine", label=sub.name, path=path, registry_key=at,
                                key_written=registry.key_written_ns(sub), note="its values were not read, or not all: whether it is a service is not known")
            return True                     # no service: what programs keep here beside them
        kind = kind if isinstance(kind, int) else 0
        said, start = start, start if isinstance(start, int) else None      # a crafted one can be a list
        below, count = {}, 0
        for count, key in enumerate(self._subkeys(sub, path, at, room_below, MAX_KEYS_BELOW), 1):
            below.setdefault(registry.fold(key.name), key)          # the first of a name, as Windows takes it
        whole = not sub.problems.values and room_below[0] > 0 and count < MAX_KEYS_BELOW
        # None: not known, as its subkeys were not all read. It is then listed, and not taken as one that waits to be asked
        trigger = True if registry.fold("TriggerInfo") in below else False if whole else None
        driver = bool(kind & DRIVERS) and not kind & SERVICES
        other, lost, over = [], False, below.get(registry.fold("StartOverride"))
        if over is not None and driver:         # a start of its own for each hardware configuration, by its number; of a service, Windows 11 passes it over
            held = self._values(over, left, path)
            unread = unread or not held.whole
            own = held.get(str(hardware)) if hardware is not None else None
            lost = not held.whole and not isinstance(own, int)      # the one that Windows takes can be among what was not read: not left out
            if isinstance(own, int) and own != start:
                other = [f"its Start is {said!r:.200}, and its StartOverride for this computer's hardware ({hardware}) is {own}, which Windows takes"]
                said = start = own
            elif hardware is None and (differ := [f"{name[:20]}: {v}" for name, v in held.items() if isinstance(v, int) and v != start]):
                other = [f"its StartOverride has other starts ({', '.join(differ[:5])}), and which of them Windows takes is not known: HardwareConfig has no LastId"]
        if not self.every and not other and not lost and (start == 4 or start == 3 and trigger is False):
            self.disabled += start == 4
            self.on_request += start == 3
            return True
        library, parameters = values.get("ServiceDll"), below.get(registry.fold("Parameters"))
        if not isinstance(library, str) and parameters is not None:
            held = self._values(parameters, left, path, ("ServiceDll",))
            library, unread = held.get("ServiceDll"), unread or not held.whole
        library = library if isinstance(library, str) and library.strip("\0 ") else None
        image = "" if not isinstance(image, str) or not image.strip() else image if driver else image.strip()       # a driver's is a path, whole
        if not image and driver:
            target, state = self.target(f"system32\\drivers\\{sub.name}.sys", here, ext=".sys", driver=True)
        else:
            target, state = self.target(library or image, here, ext=".dll" if library else ".sys" if driver else ".exe", driver=driver)
        note = other if other or start in STARTS else [f"its Start is {said!r:.200}"]
        if unread:
            note.append("not all of its values were read: what it starts can be another program")
        if lost:
            note.append("its StartOverride was not all read: it can start at another time than is given here")
        if not whole:
            note.append("its subkeys were not all read: that it starts on a trigger, or runs a library, can be missing here")
        shown = values.get("DisplayName")
        if isinstance(shown, str) and shown.strip("\0 ") and not shown.startswith("@"):
            note.append(f"called {shown.strip(chr(0) + ' ')[:200]!r}")
        when = STARTS.get(start, "not known")
        if trigger and start in (2, 3):
            when = ("at boot, and " if start == 2 else "") + "on a trigger"
        elif start == 2 and values.get("DelayedAutostart") == 1:
            when = "after boot (delayed)"
        if kind & PER_USER and start == 2:
            when = ANY_SIGN_IN + (", and on a trigger" if trigger else "")
        runs_as = values.get("ObjectName")
        row = {"kind": "driver" if driver else "per-user service" if kind & PER_USER else "service", "scope": "machine",
               "user": _cut(runs_as) if isinstance(runs_as, str) and not driver else None, "label": sub.name,
               "program": image or None, "library": library, "schedule": when,
               "disabled": None if start != 4 else "disabled (StartOverride is 4)" if values.get("Start") != 4 else "disabled (Start is 4)", "path": path, "registry_key": at, "value": "ImagePath" if image else None,
               "key_written": registry.key_written_ns(sub), "target": target, "target_state": state, "note": "; ".join(note) or None}
        whole = self.add(room, **row)
        failure = values.get("FailureCommand")
        if whole and isinstance(failure, str) and failure.strip("\0 "):
            target, state = self.target(failure, here)
            whole = self.add(room, **{**row, "kind": "service failure command", "program": failure.strip("\0 "), "library": None,
                                      "schedule": "when the service fails", "value": "FailureCommand", "target": target,
                                      "target_state": state, "note": None})
        return whole

    # -- hives ------------------------------------------------------------------------------------------------------------

    def _load(self, row):
        try:
            return execution.load(self.volume, self.disk, self.index, row)[0]
        except Exception as exc:                # a crafted hive can fail anywhere in the parser
            self._tell(row["path"], "part", f"not read: {failed_because(exc)}")
            return None

    def read_software(self, row) -> None:
        path = row["path"]
        here = self.at(path)
        hive = self._load(row)
        if hive is None:
            return
        left = [MAX_PLACE_VALUES]
        key = self._open(hive, path, CURRENT)
        root = self._values(key, left, path).get("SystemRoot") if key is not None else None
        if isinstance(root, str) and (got := re.fullmatch(r"([A-Za-z]):(\\[^\\]+)", root.strip("\0 "))):
            here.drive, here.folder = got[1].lower(), got[2]
        here.known = True
        key = self._open(hive, path, "Microsoft\\Windows\\CurrentVersion")
        values = self._values(key, left, path) if key is not None else {}
        for variable, name in (("programfiles", "ProgramFilesDir"), ("programw6432", "ProgramW6432Dir"), ("programfiles(x86)", "ProgramFilesDir (x86)"),
                               ("commonprogramfiles", "CommonFilesDir")):
            if isinstance(text := values.get(name), str) and re.match(r"[A-Za-z]:\\", text):
                here.names[variable] = text.strip("\0 ").rstrip("\\")[:MAX_TEXT]
        self._part(path, "what was turned off", self.read_approved, hive, path, "")
        for place in MACHINE:
            for prefix in ("", "WOW6432Node\\"):
                self._part(path, prefix + place.key, self.read_place, hive, path, place, prefix, here, "machine", wow=bool(prefix))
        self._startup_of(hive, path, "Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders", "Common Startup", here, None, None)
        self._part(path, "how programs are opened", self.read_opened, hive, path, "Classes\\", here, "machine")
        if self.class_hives:
            for base in COM_BASES:
                self._part(path, f"Classes\\{base}", self._machine_classes, hive, path, base, here)

    def _machine_classes(self, hive, path: str, base: str, here: Windows) -> None:
        here.classes[base] = set(), False
        key = self._open(hive, path, f"Classes\\{base}")
        if key is None:
            return
        room = [MAX_CLASSES]
        before = self.alike[path, "subkeys"]
        names = {registry.fold(sub.name) for sub in self._subkeys(key, path, f"Classes\\{base}", room)}
        here.classes[base] = names, self.alike[path, "subkeys"] == before and not key.problems.values

    def _said(self, values, label: str, path: str, at: str) -> str:
        """A value that Windows takes as one text; of another kind, it is said: Windows may pass it over, and may not."""
        said = values.get(label)
        if said is not None and not isinstance(said, str):
            self._tell(path, "part", f"{at}: its value {label or '(default)'!r} is no text, and was not read: {ascii(said)[:200]}")
        return said if isinstance(said, str) else ""

    def _types_of(self, hive, path: str, prefix: str) -> None:
        """The types of programs that a hive names, where they are not Windows' own, and the verbs of each: into `types` and `verbs`, which
        every hive is asked for, as Windows puts the hives together: one can name the type or the verb and another have its command."""
        def add(own: str, text: str) -> None:
            if len(own) > MAX_TYPE_NAME:
                self._tell(path, "type", f"not read: {text} whose name has {len(own)} characters ({_cut(own)[:60]}...): what opens it is not listed")
            elif registry.fold(own) in self.types or self.types.put(registry.fold(own), (own, ())):
                self.notes.append(f"{path}: {text} {own[:255]!r}: what opens that type opens it")
            else:
                self._tell(path, "type", f"not followed: {text} {own[:255]!r}: more than {MAX_TYPES} types")

        for ext, usual in PROGRAM_TYPES.items():
            key = self._open(hive, path, prefix + ext)
            own = self._said(self._values(key, [MAX_PLACE_VALUES], path, ("",)), "", path, prefix + ext) if key is not None else ""        # spaces are part of it
            if own and own.lower() != usual:
                add(own, f"a {ext} file is not of the type {usual}, but of the type")
        for name, _ in list(self.types.values()):
            key = self._open(hive, path, f"{prefix}{name}\\CurVer")
            own = self._said(self._values(key, [MAX_PLACE_VALUES], path, ("",)), "", path, f"{prefix}{name}\\CurVer") if key is not None else ""
            if own and registry.fold(own) != registry.fold(name):
                add(own, f"the type {name} has in its CurVer the type")
            shell = self._open(hive, path, f"{prefix}{name}\\shell")
            if shell is not None:
                self.verbs.setdefault(registry.fold(name), set()).update(map(registry.fold, self._verbs(shell, path, f"{prefix}{name}\\shell")))

    def _verbs(self, shell, path: str, at: str) -> list[str]:
        """The verbs that a type's `shell` key names: Windows takes them before `open`. A name can have a space, and so can a list."""
        said = self._said(self._values(shell, [MAX_PLACE_VALUES], path, ("",)), "", path, at)
        named = [said, *re.split(r"[ ,]+", said)]
        if len(said) > MAX_TYPE_NAME or len(named) > MAX_VERBS:
            self._tell(path, "part", f"{at}: not read: the verbs that it names: {len(said)} characters")
            return []
        return [verb for verb in named if verb]

    def read_types(self, row, prefix: str) -> None:
        if (hive := self._load(row)) is not None:
            self._types_of(hive, row["path"], prefix)

    def read_opened(self, hive, path: str, prefix: str, here: Windows, scope: str, user: str | None = None, profile: str | None = None) -> None:
        """The command by which each kind of program is opened: with another one, every program starts that first."""
        self._types_of(hive, path, prefix)
        for name, usual in list(self.types.values()):
            self._part(path, prefix + name, self._opened, hive, path, prefix, name, usual, here, scope, user, profile)

    def _opened(self, hive, path: str, prefix: str, name: str, usual: tuple, here: Windows, scope: str, user: str | None, profile: str | None) -> None:
        """One type: what opens it, as administrator too, and the verb that its `shell` key names, which Windows takes before `open`."""
        at = f"{prefix}{name}\\shell"
        shell = self._open(hive, path, at)
        if shell is None:
            return
        left, room = [MAX_PLACE_VALUES], [MAX_PLACE_ROWS]
        there = [sub.name for sub in self._subkeys(shell, path, at, [MAX_VERBS], MAX_VERBS)]
        anywhere = self.verbs.get(registry.fold(name), ())
        named = [*self._verbs(shell, path, at), *(verb for verb in there if registry.fold(verb) in anywhere)]
        if "OPEN" not in map(registry.fold, there):
            named += there[:1]                  # with no verb named and no `open`, Windows takes the first
        verbs = {registry.fold(verb): verb for verb in reversed(["open", "runas", *named])}
        for verb in reversed(verbs.values()):
            when = (f"when {'Settings are' if name == 'ms-settings' else f'a program ({name}) is'} opened"
                    + {"OPEN": "", "RUNAS": " as administrator"}.get(registry.fold(verb), f" with the verb {verb}") + (" by the account" if user else ""))
            for below, labels in (("command", ("", "IsolatedCommand", "DelegateExecute")), ("DropTarget", ("CLSID",))):
                key = self._open(hive, path, f"{at}\\{verb}\\{below}")
                if key is None:
                    continue
                values = self._values(key, left, path, labels)
                asked = (texts := {label: self._said(values, label, path, f"{at}\\{verb}\\{below}") for label in labels}).get("DelegateExecute", "").strip().lower()
                own = asked == (SETTINGS_CLASS if name == "ms-settings" else "")
                for label in labels:
                    for text, _ in self._programs(texts[label], ""):
                        com = label in ("DelegateExecute", "CLSID")
                        target, state = (None, None) if com else self.target(text, here, profile)
                        note = [f"{'the COM class that Windows asks to open it' if com else 'for a program that starts as administrator'} ({label})"] if label else []
                        if not com and asked:
                            note.append("DelegateExecute names a COM class: Windows asks that, and not this command")
                        if not values.whole:
                            note.append("not all of its values were read")
                        mark = own and values.whole and (label == "DelegateExecute" or not com and self._usual(
                            Place("open command", "", "", usual=usual), self._expand(text, here, None), here))
                        if not self.add(room, kind="open command", scope=scope, user=user, label=name, program=text, schedule=when, path=path,
                                        registry_key=f"{at}\\{verb}\\{below}", value=label, key_written=registry.key_written_ns(key), target=target,
                                        target_state=state, windows_value=mark or None, note="; ".join(note) or None):
                            self._tell(path, "rows", f"not read: more rows than cdexp gives of one place; the rest from {at} on is not listed")
                            return

    def read_classes(self, row) -> None:
        """A UsrClass.dat: for its account, a class in it goes before the machine's of the same number."""
        from . import winsys

        path = row["path"]
        got = ACCOUNT_FOLDER.fullmatch(path)
        here = self.windows.setdefault(got[1].lower(), Windows(got[1])) if got else Windows(path.rpartition("/")[0])
        user = got[2] if got else path
        profile = winsys._profile_of(re.sub(r"(?is)^((?:/[^/]+){2})/.*", r"\1/ntuser.dat", path[len(here.root):])) if got else None
        hive = self._load(row)
        if hive is None:
            return
        self._part(path, "how programs are opened", self.read_opened, hive, path, "", here, "user", user, profile)
        for base in COM_BASES:
            top = self._open(hive, path, base)
            room, left, below = [MAX_CLASS_ROWS], [MAX_SERVICE_VALUES], [MAX_KEYS]
            for sub in self._subkeys(top, path, base, [MAX_KEYS]) if top is not None else ():
                if self._part(path, f"{base}\\{sub.name}", self._class, sub, path, base, here, user, profile, room, left, below) is False:
                    self._tell(path, "rows", f"not read: more COM classes than cdexp gives of one hive; the rest from {base}\\{sub.name} on is not listed")
                    break

    def _class(self, sub, path: str, base: str, here: Windows, user: str, profile: str | None, room: list, left: list, below: list) -> bool:
        """One COM class. False: there is no room for more rows."""
        at = f"{base}\\{sub.name}"
        servers = {registry.fold(name): name for name in COM_SERVERS}
        machine, whole = here.classes.get(base, (set(), False))
        both = registry.fold(sub.name) in machine
        count = 0
        for count, key in enumerate(self._subkeys(sub, path, at, below, MAX_KEYS_BELOW), 1):
            if (server := servers.pop(registry.fold(key.name), None)) is None:
                continue                        # the first of a name, as Windows takes it
            values = self._values(key, left, path, ("", "ServerExecutable", "CodeBase", "Assembly"))
            program = values.get("").strip("\0 ") if isinstance(values.get(""), str) else ""
            note = ["the machine has a class of this number: for this account, this one goes before it"] if both else []
            if not both and not whole:
                note.append("the machine's own classes were not read, or not all: whether this goes before one of them is not known")
            if not values.whole:
                note.append("not all of its values were read")
            for name in ("ServerExecutable", "CodeBase", "Assembly"):
                if isinstance(said := values.get(name), str) and said.strip("\0 "):
                    note.append(f"{name}: {_cut(said.strip(chr(0) + ' '))[:500]}")
            executable = values.get("ServerExecutable")
            start = f'"{executable.strip(chr(0) + " ")}"' if server == "LocalServer32" and isinstance(executable, str) and executable.strip("\0 ") else program
            target, state = (None, None) if server in ("TreatAs", "ScriptletURL") else self.target(start, here, profile, ".dll" if server.startswith("Inproc") else ".exe",
                                                                                                    base != "CLSID")
            if not self.add(room, kind="COM class in place of the machine's" if both else "COM class", scope="user", user=user, label=sub.name, program=program or None,
                            schedule="when a program of the account asks for the class", path=path, registry_key=f"{at}\\{key.name}", value="",
                            key_written=registry.key_written_ns(key), target=target, target_state=state, note="; ".join(note) or None):
                return False
        if sub.problems.values or below[0] <= 0 or count >= MAX_KEYS_BELOW:
            self._tell(path, "subkeys", f"{at}: not all of its subkeys were read")
            if len(servers) == len(COM_SERVERS):        # a name is more than nothing
                return self.add(room, kind="COM class", scope="user", user=user, label=sub.name, path=path, registry_key=at,
                                key_written=registry.key_written_ns(sub), note="its subkeys were not read, or not all: what it starts is not known")
        return True

    def read_system(self, row) -> None:
        path = row["path"]
        here = self.at(path)
        hive = self._load(row)
        if hive is None:
            return
        select = self._open(hive, path, "Select")
        values = self._values(select, [MAX_PLACE_VALUES], path) if select is not None else {}
        # the next boot takes Default; Current is the one that ran last. Where neither can be read, every one there is
        sets = list(dict.fromkeys(f"ControlSet{n:03}" for n in (values.get("Default"), values.get("Current")) if isinstance(n, int) and 0 < n < 1000))
        there = [key.name for key in self._subkeys(hive.root(), path, "its root", [MAX_KEYS]) if re.fullmatch(r"(?i)ControlSet\d{3}", key.name)]
        chosen = [s for s in sets if s.lower() in {t.lower() for t in there}] or there[:4]
        if others := [t for t in there if t.lower() not in {c.lower() for c in chosen}]:
            self.notes.append(f"{path}: the services and settings of {', '.join(others[:10])} are not listed: Windows starts with {', '.join(chosen)}")
        key = self._open(hive, path, "HardwareConfig")
        hardware = self._values(key, [MAX_PLACE_VALUES], path, ("LastId",)).get("LastId") if key is not None else None
        for base in chosen:
            for place in SYSTEM:
                self._part(path, f"{base}\\{place.key}", self.read_place, hive, path, place, base + "\\", here, "machine")
            self._part(path, f"{base}\\Services", self.read_services, hive, path, base, here, hardware if isinstance(hardware, int) else None)

    def read_account(self, row) -> None:
        from . import winsys

        path = row["path"]
        here = self.at(path)
        hive = self._load(row)
        if hive is None:
            return
        user = execution.hive_account(path) or path
        profile = winsys._profile_of(path[len(here.root):])
        self._part(path, "what was turned off", self.read_approved, hive, path, "Software\\")
        for place in ACCOUNT:
            self._part(path, place.key, self.read_place, hive, path, place, "", here, "user", user, profile)
        place = Place("Run key", "Software\\WOW6432Node\\" + RUN, SIGN_IN)
        self._part(path, place.key, self.read_place, hive, path, place, "", here, "user", user, profile, True)
        self._startup_of(hive, path, shortcuts.SHELL_FOLDERS, "Startup", here, user, profile)

    def at(self, path: str) -> Windows:
        """The installation that a hive belongs to, by the folder that its Windows or its profiles are in."""
        got = re.fullmatch(r"(?is)(.*?)/(?:(?:windows|winnt)/(?:system32/config|serviceprofiles/[^/]+)|(?:users|documents and settings)/[^/]+)/[^/]+", path)
        root = got[1] if got else path.rpartition("/")[0]
        return self.windows.setdefault(root.lower(), Windows(root))

    # -- files ------------------------------------------------------------------------------------------------------------

    def _startup_of(self, hive, path: str, name: str, value: str, here: Windows, user: str | None, profile: str | None) -> None:
        """Keep the Startup folder that a hive names, where it is not the usual one (or has its name in another language)."""
        key = self._open(hive, path, name)
        place = self._values(key, [MAX_PLACE_VALUES], path).get(value) if key is not None else None
        if not isinstance(place, str) or not place.strip("\0 ") or len(place) > MAX_TEXT:
            return
        full = self._expand(place.strip("\0 "), here, profile).replace("/", "\\").rstrip("\\")
        if "%" in full or not here.known:
            if not full.lower().replace("\\", "/").endswith(STARTUP_TAIL):
                self.notes.append(f"{path}: its Startup folder is {_cut(full)!r}: not read, as where that is is not known")
        elif full[:2].lower() != here.drive + ":":
            self.notes.append(f"{path}: its Startup folder is {_cut(full)!r}: not read, as it is not on this volume's drive")
        else:
            self.startup[here.root + full[2:].replace("\\", "/")] = user

    def read_files(self) -> None:
        folders: dict = {}
        for row in self.index.db.execute("SELECT path FROM entries WHERE deleted = 0 AND kind = 'dir' AND name COLLATE NOCASE = 'startup' ORDER BY path"):
            if row["path"].lower().endswith(STARTUP_TAIL):
                folders[row["path"].lower()] = (row["path"], account_of(row["path"] + "/"))
        for place, user in self.startup.items():
            for row in self.index.lookup_all(place, case_insensitive=True):
                if not row["deleted"] and row["kind"] == "dir":
                    folders.setdefault(row["path"].lower(), (row["path"], user))
        aside = 0
        for folder, user in folders.values():
            room = [MAX_FILE_ROWS]                  # each its own: one account's files must not push another's out
            for row in self.index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND parent_path = ? ORDER BY path", (folder,)):
                if row["name"].lower() == "desktop.ini" and not self.every:
                    aside += 1                      # the folder's own settings: it is hidden, and starts nothing
                    continue
                if not self.add(room, **self._startup_row(row, user)):
                    self._tell(folder, "rows", f"not read: more than {MAX_FILE_ROWS} files: the rest is not listed")
                    break
        if aside:
            self.notes.append(f"{aside} desktop.ini file(s) in Startup folders are not listed (the folder's own settings): --all lists them")
        room = [MAX_FILE_ROWS * 10]
        marks = ",".join("?" * len(PROFILE_NAMES))
        for row in self.index.db.execute(f"SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND name COLLATE NOCASE IN ({marks}) ORDER BY path",
                                         PROFILE_NAMES):
            if (got := PROFILE_FOLDER.fullmatch(row["path"].rpartition("/")[0])) is None:
                continue
            user = account_of(row["path"])
            own = bool(got["user"])
            if not self.add(room, kind="PowerShell profile", scope="user" if own else "machine", user=user if own else None, label=row["name"],
                            schedule="when the account starts PowerShell" if own else "when any account starts PowerShell", target_state="there",
                            **self._times(row)):
                self.notes.append(f"not read: more than {MAX_FILE_ROWS * 10} files: the rest of the PowerShell profiles is not listed")
                return

    def read_policy_scripts(self) -> None:
        """scripts.ini (commands) and psscripts.ini (PowerShell) of Group Policy. A name without a folder is in the folder of its event."""
        groups: dict = defaultdict(lambda: bounded.Capped(MAX_POLICY_LISTS))
        for row in self.index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND name COLLATE NOCASE IN ('scripts.ini', 'psscripts.ini') "
                                         "ORDER BY path"):
            if (got := policy_list(row["parent_path"])) is None:
                continue
            # each Windows has its own room, and in it the computer's lists, those of single accounts, and the copies of a domain's: what
            # is put in one of them, or in a folder that no hive speaks for, takes nothing from another
            root, sid = got
            here = self.windows.get(root.lower())
            lists = groups[here and root.lower(), "accounts" if sid else "/datastore/" in row["path"].lower()]
            if not lists.add((row, here or Windows(root), sid)):
                self._tell(row["path"], "part", f"not read: more than {MAX_POLICY_LISTS} lists of scripts of its kind", "lists of scripts")
        for lists in groups.values():
            most = min(MAX_SCRIPTS, max(MAX_POLICY_ROWS // (len(lists) * 6), 1))        # of each event, and of what Windows passes over
            for row, here, sid in lists:
                self._part(row["path"], "its scripts", self._scripts_of, row, here, sid, most)

    def _scripts_of(self, row, here: Windows, sid: str | None, most: int) -> None:
        path = row["path"]
        if (row["size"] or 0) > MAX_SCRIPT_LIST:
            self._tell(path, "part", f"not read: {row['size']} bytes, more than {MAX_SCRIPT_LIST}")
            return
        data = b"".join(files.stream(self.volume, self.disk, row))
        taken = {b"\xff\xfe": "utf-16-le", b"\xfe\xff": "utf-16-be"}.get(data[:2]) or ("utf-16-le" if data[1:2] == b"\0" else "8-bit")
        text_as = lambda form: ansi.text(data) if form == "8-bit" and taken == form else data.decode("latin-1" if form == "8-bit" else form, "replace")   # noqa: E731
        runs, rest, lost = self._script_list(text_as(taken))
        # its form can be made to look like another: a script is listed in whichever it can be read
        others = {form: [*one, *two] for form in ("utf-16-le", "utf-16-be", "8-bit") if form != taken for one, two, _ in [self._script_list(text_as(form))]}
        if lost:
            self._tell(path, "part", f"not read: {lost} line(s) that name a command in a way that cdexp does not know")
        elif not runs and not rest and not any(others.values()) and any(
                line.strip(" \t\0\ufeff")[:1] not in ("", "[") for line in re.split(r"[\r\n]+", text_as(taken))):
            self._tell(path, "part", "not read: it has text, and no script in it was found")
        rooms: dict = defaultdict(lambda: [most])           # of each event; of each other form of text; and of what Windows passes over
        left: Counter = Counter()
        for of, form, (section, number, count, command, parameters) in (
                *(("of an event", None, script) for script in runs), *(("in another form of text", form, script) for form, found in others.items() for script in found),
                *(("that Windows passes over", None, script) for script in rest)):
            room = rooms[of, form or of == "of an event" and section]
            if room[0] <= 0:                    # before its file is looked for
                left[of] += 1
                continue
            note = ["a PowerShell script"] if row["name"].lower() == "psscripts.ini" else []
            if any(others.values()):
                note.append(f"the list can be read in more than one form of text: this is from it as {form or taken}, and cdexp takes it for {taken}")
            if count:
                note.append(f"its number ({number[:40]}) is there more than once: Windows takes the first")
            elif len(number) > 1 and number.startswith("0"):
                note.append(f"its number is written {number[:40]}: Windows does not write it so, and may not run it")
            if len(parameters) > 1:
                note.append("there is more than one line of parameters for its number: the first is given")
            target, state = self._script(command, row["parent_path"], section, here)
            when = POLICY_WHEN.get(section) or f"not known: it is in a section [{section[:200]}], which is none of Windows' events"
            if sid:
                when = when.replace("any account", "an account of the group" if sid.upper().startswith("S-1-5-32-") else "the account")
            self.add(room, kind="Group Policy script", scope="user" if sid else "machine", user=sid, label=command, program=" ".join(
                     p for p in (command, *parameters[:1]) if p), schedule=when, target=target, target_state=state, value=section[:200],
                     **self._times(row), note="; ".join(note) or None)
        for what, count in left.items():
            self._tell(path, "rows", f"not listed: {count} more scripts {what}, after the first {most}")

    @staticmethod
    def _script_list(text: str) -> tuple[list, list, int]:
        """(what Windows runs of a list, what it passes over, how many lines name a command and were not understood): (section, number, how
        many of that number are before it, command, parameters) of each script."""
        section, scripts, lost = "", {}, 0
        for line in re.split(r"[\r\n]+", text):                     # Windows ends a line at these only: not at U+2028 and the like
            line = line.strip(" \t\0\ufeff")
            if line.startswith("["):
                section = line[1:].partition("]")[0].strip(" \t").lower()       # what follows the ] is passed over
            elif got := re.fullmatch(r"(?is)([0-9]+)(cmdline|parameters)[ \t]*=(.*)", line):
                said = got[3].strip(" \t")
                if len(said) > 1 and said[0] == said[-1] and said[0] in "\"'":
                    said = said[1:-1]
                scripts.setdefault((section, got[1]), {}).setdefault(got[2].lower(), []).append(said)
            elif "cmdline" in line.lower():
                lost += 1
        runs, rest = [], []
        for (section, number), found in sorted(scripts.items(), key=lambda one: (one[0][0], len(one[0][1]), one[0][1])):
            usual = section in POLICY_WHEN and (number == "0" or not number.startswith("0"))
            for count, command in enumerate(c for c in found.get("cmdline", ()) if c):
                (rest if count or not usual else runs).append((section, number, count, command, found.get("parameters", [])))
        return runs, rest, lost

    def _script(self, command: str, folder: str, section: str, here: Windows) -> tuple[str | None, str | None]:
        """(a script's file, whether it is there). A bare name is in the folder of its event, or else where Windows looks for programs."""
        command = command.partition("\0")[0]
        if got := re.match(r'"([^"]+)"', command):          # with options after it
            command = got[1]
        elif '"' in command:                                # no name has one: here begin its options, or its own quotes ended (_script_list took the outer ones)
            command = command.partition('"')[0].rstrip()
        if not KERNEL_PATH.match(command):
            command = command.rstrip(". ")                  # as Windows opens a name
        if re.search(r"[\\/%]|^[A-Za-z]:", command):
            return self.target('"' + command.replace("/", "\\") + '"', here, ext="")
        if len(command) > MAX_NAME or len(section) > MAX_NAME or re.search(r"[\\/]", section):
            return None, None                   # no file or folder can have this name
        place = f"{folder}/{section}/{command}"
        state, shown = self._look(place), self._shown(place, here)
        if state in ("not there", "deleted"):
            target, other = self.target(f'"{command}"', here)
            if other == "there" and state == "deleted":
                self._tell(shown, "gone", f"deleted, and Windows tries it before {target}: it was started in its place, if it was there then", self.now)
            if other == "there" or other not in ("there", "not there", None) and state == "not there":       # deleted, or why it is not known
                return target, other
        return shown, state

    @staticmethod
    def _shown(path: str, here: Windows) -> str:
        """A path of the volume, as Windows writes it."""
        return f"{here.drive.upper()}:" + path[len(here.root):].replace("/", "\\")

    # -- WMI --------------------------------------------------------------------------------------------------------------

    def read_wmi(self) -> None:
        """The subscriptions of each WMI repository: an installation's, and the copies of it beside it (Repository.001)."""
        rows = self.index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND name COLLATE NOCASE = 'objects.data' ORDER BY path")
        count = 0
        for row in rows:
            if (got := WMI_FOLDER.fullmatch(row["parent_path"])) is None:
                continue
            count += 1
            if count > MAX_STORES:
                self._tell(row["path"], "part", f"not read, nor those after it: more than {MAX_STORES} WMI repositories")
                return
            self._part(row["path"], "its WMI event subscriptions", self._wmi_of, row, Windows(got[1]) if got[2] else
                       self.windows.get(got[1].lower()) or Windows(got[1]))

    def _wmi_of(self, row, here: Windows) -> None:
        path, maps = row["path"], []
        for beside in self.index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND parent_path = ? AND name COLLATE NOCASE IN "
                                            "('mapping1.map', 'mapping2.map', 'mapping3.map', 'objects.map') ORDER BY name", (row["parent_path"],)):
            if (beside["size"] or 0) > wmirepo.MAX_MAP:
                self._tell(path, "part", f"{beside['name']}: not read: {beside['size']} bytes")
                continue
            maps.append((beside["name"], b"".join(files.stream(self.volume, self.disk, beside))))
        source = files.open_entry(self.volume, row)[0]
        found = wmirepo.read(source, row["size"] or 0, maps)
        for text in found.notes:
            self._tell(path, "part", text)
        if not found.mapped and found.things:
            self.notes.append(f"{path}: no mapping file of it was read: which of its pages are in use is not known, so what is listed of it can be out of use")
        room = [MAX_SERVICE_ROWS]
        for one in wmirepo.subscriptions(found):
            if not self.add(room, **self._wmi_row(path, here, one)):
                self._tell(path, "rows", f"not read: more than {MAX_SERVICE_ROWS} subscriptions: the rest is not listed")
                break

    def _wmi_row(self, path: str, here: Windows, one: wmirepo.Started) -> dict:
        consumer = one.consumer
        values, of = (consumer.values, consumer.of) if consumer else ({}, None)
        program = values.get("CommandLineTemplate") or values.get("ExecutablePath") or values.get("ScriptFilename") or values.get("ScriptText")
        target = state = None
        if start := values.get("ExecutablePath"):           # where it is set, it is what starts, and the template is its arguments
            target, state = self.target(f'"{start}"', here)
        elif start := values.get("CommandLineTemplate"):
            target, state = self.target(start, here)
        elif start := values.get("ScriptFilename"):
            target, state = self.target(f'"{start}"', here, ext="")
        said = [WMI_DOES.get(of, "").format(**{k: _cut(values.get(k) or "?")[:500] for k in ("Filename", "ToLine", "SMTPServer", "SourceName")})]
        if values.get("ExecutablePath") and values.get("CommandLineTemplate"):
            said.append(f"it starts {_cut(values['ExecutablePath'])!r}, with this command line")
        if values.get("WorkingDirectory"):
            said.append(f"in the folder {_cut(values['WorkingDirectory'])!r}")
        queries = one.queries
        if len(queries) > 5:
            said.append(f"{len(queries) - 5} more events start it, which are not given")
        said += one.said
        if sids := list(dict.fromkeys(t.sid for t in (consumer, *one.bindings, *one.filters) if t and t.sid)):
            said.append(f"made by {', '.join(sids[:5])}" + (f" and {len(sids) - 5} more" if len(sids) > 5 else ""))
        usual = (consumer and consumer.live and len(one.filters) == 1 and ({"": of, **values}, one.filters[0].values) in WMI_USUAL)
        return {"kind": "WMI subscription", "scope": "machine", "user": None, "label": consumer.name if consumer else one.label, "program": program,
                "target": target, "target_state": state, "schedule": _cut("at a WMI event: " + " or ".join(queries[:5])) if queries else None,
                "disabled": "no longer in use" if consumer and not consumer.live else None, "path": path,
                "note": "; ".join(s for s in said if s) or None, "windows_value": usual or None}

    @staticmethod
    def _times(row) -> dict:
        from .linuxpersist import _iso

        return {"path": row["path"], "created": _iso(row["btime"]), "modified": _iso(row["mtime"]), "changed": _iso(row["ctime"])}

    def _startup_row(self, row, user: str | None) -> dict:
        root = re.sub(r"(?is)/(?:users|documents and settings|programdata|windows|winnt)/.*", "", row["path"])
        here = self.windows.get(root.lower()) or Windows(root)
        hive = next((path for path, which in self.approved if which == "startupfolder" and self.at(path) is here
                     and (execution.hive_account(path) == user if user else path.lower().endswith("/software"))), None)
        found = {"kind": "Startup folder", "scope": "user" if user else "machine", "user": user, "label": row["name"], "program": None,
                 "schedule": SIGN_IN if user else ANY_SIGN_IN, "target": None, "target_state": "there", "note": None,
                 "disabled": self._said_off(hive, "startupfolder", row["name"]) if hive else None, **self._times(row)}
        if row["name"].lower().endswith(".lnk"):
            try:
                if (row["size"] or 0) > MAX_LINK:
                    raise ValueError(f"{row['size']} bytes, larger than {MAX_LINK}")
                link = shortcuts.parse_lnk(b"".join(files.stream(self.volume, self.disk, row)))
                place = link.target_path or link.environment_path or link.local_path
                found["program"] = " ".join(p for p in (place, link.arguments) if p) or None
                found["target"], found["target_state"] = self.target(f'"{place}"', here) if place else (None, None)
            except Exception as exc:
                found["note"] = f"the shortcut is not read: {failed_because(exc)}"
                found["target_state"] = None
        return found


def find(volume, disk, index, every: bool = False) -> tuple[list[dict], Notes, int, int, list[str], bool]:
    """(rows, notes, services left out that start on request, disabled ones left out, paths of the hives and folders
    that were not read whole, whether there are more hives than are read) of every Windows on the volume: at its root,
    an older installation's, and one in a folder (a collection's zip)."""
    finder, over = Finder(volume, disk, index, every), False
    finder.class_hives, more_classes = execution.class_hives(index)
    scout = Finder(volume, disk, index, every)          # types and verbs that one hive names and another has the command of: found before any is read
    naming = [*((row, "") for row in finder.class_hives), *((row, "Classes\\") for row in timezone.config_hives(index, "software")[0])]
    for _ in range(MAX_TYPE_ROUNDS):
        before = len(scout.types)
        for row, prefix in naming:
            scout._part(row["path"], "types of programs", scout.read_types, row, prefix)
        if len(scout.types) == before:
            break
    else:
        finder.notes.append(f"not followed: types of programs that one hive names after another, past the {MAX_TYPE_ROUNDS}th")
    finder.types, finder.verbs = scout.types, scout.verbs
    for name, read in (("software", finder.read_software), ("system", finder.read_system)):
        hives, more = timezone.config_hives(index, name)
        for row in hives:
            finder._part(row["path"], "the rest of it", read, row)
        over |= more
        if more:
            finder.notes.append(f"not read: more {name.upper()} hives than cdexp reads on one volume")
    hives, more = execution.user_hives(index)
    for row in hives:
        finder._part(row["path"], "the rest of it", finder.read_account, row)
    if more:
        finder.notes.append("not read: more NTUSER.DAT files than cdexp reads on one volume")
    for row in finder.class_hives:
        finder._part(row["path"], "the rest of it", finder.read_classes, row)
    if more_classes:
        finder.notes.append("not read: more UsrClass.dat files than cdexp reads on one volume")
    finder._part("Startup folders and PowerShell profiles", "the rest of them", finder.read_files)
    finder._part("Group Policy scripts", "the rest of them", finder.read_policy_scripts)
    finder._part("WMI repositories", "the rest of them", finder.read_wmi)
    for (path, kind), count in finder.alike.items():
        if count > MAX_ALIKE:
            finder.notes.append(f"{path}: {count - MAX_ALIKE} more notes on its {NOTED[kind]}, not listed")
    finder.rows.sort(key=lambda row: LAST.get(row["kind"], 0))       # what is hundreds of rows, after what is few
    return finder.rows, finder.notes, finder.on_request, finder.disabled, sorted(finder.not_whole), over or more or more_classes
