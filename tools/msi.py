"""Windows Installer packages (.msi), written with what Windows has: msi.dll, makecab.exe and expand.exe. For
tools/package.py, whose Windows package it wraps, and tools/package_install_check_windows.py.

A package here installs one folder for one user: %LOCALAPPDATA%\\Programs\\NAME, with one of its folders on that user's
PATH. No administrator, no custom program or script, nothing outside the user's own folder and registry. Reading and
writing a package installs nothing.

The same folder, name and version always make the same bytes, on one version of Windows: the codes Windows tells
packages apart by come from the contents, and the times are fixed.
"""

from __future__ import annotations

import ctypes
import datetime
import hashlib
import json
import os
import struct
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

NO_MORE_ITEMS = 259
NO_VERSION = 1006           # ERROR_FILE_INVALID: MsiGetFileVersion's answer for a file with no version
# Every file's time in the package, and the package's own: a fixed one, not when it was built
EPOCH = datetime.datetime(2000, 1, 1)
ICON = "product.ico"        # its key in the Icon table; Windows wants the ending of the kind it is
OLE_ROOT_TIMES = 100        # a directory entry's two times, in the compound file an .msi is
PLATFORMS = {"arm64": ("Arm64", 500), "x64": ("x64", 200)}        # the summary's platform, and the oldest installer that knows it

# Windows Installer's own tables, those this uses, with its own column types (s: text, l: text shown to people, i2 and
# i4: numbers, v: bytes; a capital letter: may be empty) and how many columns are the key
TABLES = {
    "Property": (1, "Property s72", "Value l0"),
    "Icon": (1, "Name s72", "Data v0"),
    "Directory": (1, "Directory s72", "Directory_Parent S72", "DefaultDir l255"),
    "Component": (1, "Component s72", "ComponentId S38", "Directory_ s72", "Attributes i2", "Condition S255", "KeyPath S72"),
    "Feature": (1, "Feature s38", "Feature_Parent S38", "Title L64", "Description L255", "Display I2", "Level i2",
                "Directory_ S72", "Attributes i2"),
    "FeatureComponents": (2, "Feature_ s38", "Component_ s72"),
    "File": (1, "File s72", "Component_ s72", "FileName l255", "FileSize i4", "Version S72", "Language S20",
             "Attributes I2", "Sequence i4"),
    "MsiFileHash": (1, "File_ s72", "Options i2", "HashPart1 i4", "HashPart2 i4", "HashPart3 i4", "HashPart4 i4"),
    "Media": (1, "DiskId i2", "LastSequence i4", "DiskPrompt L64", "Cabinet S255", "VolumeLabel S32", "Source S72"),
    "RemoveFile": (1, "FileKey s72", "Component_ s72", "FileName L255", "DirProperty s72", "InstallMode i2"),
    "Environment": (1, "Environment s72", "Name l255", "Value L255", "Component_ s72"),
    "Upgrade": (5, "UpgradeCode s38", "VersionMin S20", "VersionMax S20", "Language S255", "Attributes i4", "Remove S255",
                "ActionProperty s72"),
    "LaunchCondition": (1, "Condition s255", "Description l255"),
    "CustomAction": (1, "Action s72", "Type i2", "Source S64", "Target S255"),
    "InstallExecuteSequence": (1, "Action s72", "Condition S255", "Sequence I2"),
    "InstallUISequence": (1, "Action s72", "Condition S255", "Sequence I2"),
}


class InstallerError(OSError):
    pass


@cache
def _api():
    """msi.dll, each function's types declared (docs/platforms.md: a pointer left to ctypes' int is cut short)."""
    dll = ctypes.WinDLL("msi")
    handle, text, number = ctypes.c_uint32, ctypes.c_wchar_p, ctypes.c_uint32
    out, size = ctypes.POINTER(handle), ctypes.POINTER(number)
    for name, args in {
        "MsiOpenDatabaseW": [text, ctypes.c_void_p, out], "MsiDatabaseCommit": [handle], "MsiCloseHandle": [handle],
        "MsiDatabaseOpenViewW": [handle, text, out], "MsiViewExecute": [handle, handle], "MsiViewFetch": [handle, out],
        "MsiViewClose": [handle], "MsiRecordSetStringW": [handle, number, text],
        "MsiRecordSetInteger": [handle, number, ctypes.c_int], "MsiRecordSetStreamW": [handle, number, text],
        "MsiRecordGetStringW": [handle, number, text, size],
        "MsiRecordReadStream": [handle, number, ctypes.c_void_p, size],
        "MsiGetSummaryInformationW": [handle, text, number, out],
        "MsiSummaryInfoSetPropertyW": [handle, number, number, ctypes.c_int, ctypes.c_void_p, text],
        "MsiSummaryInfoGetPropertyW": [handle, number, size, ctypes.POINTER(ctypes.c_int), ctypes.c_void_p, text, size],
        "MsiSummaryInfoPersist": [handle], "MsiGetFileVersionW": [text, text, size, text, size],
        "MsiGetFileHashW": [text, number, ctypes.c_void_p],
    }.items():
        fn = getattr(dll, name)
        fn.argtypes, fn.restype = args, ctypes.c_uint32
    for name, args in {"MsiCreateRecord": [number], "MsiRecordGetFieldCount": [handle]}.items():
        fn = getattr(dll, name)
        fn.argtypes, fn.restype = args, ctypes.c_uint32
    return dll


class Database:
    """An .msi file: read, or (create=True) written."""

    def __init__(self, path: Path, create: bool = False):
        self.api, self.handle = _api(), ctypes.c_uint32()
        self._do("MsiOpenDatabaseW", str(path), 3 if create else 0, ctypes.byref(self.handle))      # MSIDBOPEN_CREATE, _READONLY

    def _do(self, name: str, *args) -> None:
        code = getattr(self.api, name)(*args)
        if code:
            raise InstallerError(code, f"{name} failed ({code}: {ctypes.FormatError(code).strip()})")

    def __enter__(self) -> Database:
        return self

    def __exit__(self, *exc) -> None:
        self.api.MsiCloseHandle(self.handle)

    def _view(self, sql: str, record: int = 0) -> ctypes.c_uint32:
        view = ctypes.c_uint32()
        self._do("MsiDatabaseOpenViewW", self.handle, sql, ctypes.byref(view))
        try:
            self._do("MsiViewExecute", view, record)
        except InstallerError:
            self.api.MsiCloseHandle(view)
            raise
        return view

    def insert(self, sql: str, values: tuple) -> None:
        record = self.api.MsiCreateRecord(len(values))
        try:
            for k, value in enumerate(values, 1):
                if isinstance(value, Path):
                    self._do("MsiRecordSetStreamW", record, k, str(value))
                elif isinstance(value, int):
                    self._do("MsiRecordSetInteger", record, k, value)
                elif value is not None:
                    self._do("MsiRecordSetStringW", record, k, value)
            self.api.MsiCloseHandle(self._view(sql, record))
        finally:
            self.api.MsiCloseHandle(record)

    def create(self, tables: dict[str, list[tuple]]) -> None:
        for name, rows in tables.items():
            keys, *columns = TABLES[name]
            names = [c.split()[0] for c in columns]
            self.api.MsiCloseHandle(self._view(
                f"CREATE TABLE `{name}` ({', '.join(_sql(c) for c in columns)} PRIMARY KEY "
                + ", ".join(f"`{n}`" for n in names[:keys]) + ")"))
            sql = f"INSERT INTO `{name}` ({', '.join(f'`{n}`' for n in names)}) VALUES ({', '.join('?' * len(names))})"
            for row in rows:
                self.insert(sql, row)

    def _text(self, record: ctypes.c_uint32, k: int) -> str:
        length = ctypes.c_uint32(0)
        self.api.MsiRecordGetStringW(record, k, ctypes.create_unicode_buffer(1), ctypes.byref(length))
        length.value += 1
        buffer = ctypes.create_unicode_buffer(length.value)
        self._do("MsiRecordGetStringW", record, k, buffer, ctypes.byref(length))
        return buffer.value

    def _records(self, sql: str):
        view = self._view(sql)
        try:
            while True:
                record = ctypes.c_uint32()
                code = self.api.MsiViewFetch(view, ctypes.byref(record))
                if code == NO_MORE_ITEMS:
                    return
                if code:
                    raise InstallerError(code, f"MsiViewFetch failed ({code})")
                try:
                    yield record
                finally:
                    self.api.MsiCloseHandle(record)
        finally:
            self.api.MsiCloseHandle(view)

    def rows(self, sql: str) -> list[tuple[str, ...]]:
        """What a SELECT gives, every value as text."""
        return [tuple(self._text(r, k + 1) for k in range(self.api.MsiRecordGetFieldCount(r))) for r in self._records(sql)]

    def stream(self, name: str) -> bytes:
        for record in self._records(f"SELECT `Data` FROM `_Streams` WHERE `Name` = '{name}'"):
            out = bytearray()
            buffer = ctypes.create_string_buffer(1 << 20)
            while True:
                length = ctypes.c_uint32(len(buffer))
                self._do("MsiRecordReadStream", record, 1, buffer, ctypes.byref(length))
                if not length.value:
                    return bytes(out)
                out += buffer.raw[:length.value]
        raise InstallerError(NO_MORE_ITEMS, f"the package holds no stream {name}")

    def summary(self, values: dict[int, str | int | datetime.datetime] | None = None) -> dict[int, str | int]:
        """Set the summary's properties; or, with none given, read its text and numbers."""
        info = ctypes.c_uint32()
        self._do("MsiGetSummaryInformationW", self.handle, None, len(values or ()), ctypes.byref(info))
        try:
            if values is None:
                return self._summary_read(info)
            for key, value in values.items():
                if isinstance(value, datetime.datetime):
                    ticks = int((value - datetime.datetime(1601, 1, 1)).total_seconds()) * 10_000_000
                    moment = ctypes.create_string_buffer(struct.pack("<Q", ticks), 8)
                    self._do("MsiSummaryInfoSetPropertyW", info, key, 64, 0, moment, None)       # VT_FILETIME
                elif isinstance(value, int):
                    self._do("MsiSummaryInfoSetPropertyW", info, key, 2 if key == 1 else 3, value, None, None)   # VT_I2, VT_I4
                else:
                    self._do("MsiSummaryInfoSetPropertyW", info, key, 30, 0, None, value)        # VT_LPSTR
            self._do("MsiSummaryInfoPersist", info)
            return {}
        finally:
            self.api.MsiCloseHandle(info)

    def _summary_read(self, info: ctypes.c_uint32) -> dict[int, str | int]:
        out: dict[int, str | int] = {}
        for key in range(1, 20):
            kind, number, length = ctypes.c_uint32(), ctypes.c_int(), ctypes.c_uint32(1024)
            buffer, moment = ctypes.create_unicode_buffer(1024), ctypes.create_string_buffer(8)
            self._do("MsiSummaryInfoGetPropertyW", info, key, ctypes.byref(kind), ctypes.byref(number), moment, buffer,
                     ctypes.byref(length))
            if kind.value == 30:
                out[key] = buffer.value
            elif kind.value in (2, 3):
                out[key] = number.value
        return out

    def commit(self) -> None:
        self._do("MsiDatabaseCommit", self.handle)


def _sql(column: str) -> str:
    name, kind = column.split()
    letter, size = kind[0], kind[1:]
    what = {"s": f"CHAR({size})" if size != "0" else "LONGCHAR", "i": "LONG" if size == "4" else "SHORT", "v": "OBJECT"}[
        "s" if letter in "slSL" else letter.lower()]
    return f"`{name}` {what}{' NOT NULL' if letter.islower() else ''}{' LOCALIZABLE' if letter in 'lL' else ''}"


def file_version(path: Path) -> tuple[str, str] | None:
    """(version, languages) as Windows Installer reads them from a program or library, or None for a file with none."""
    version, language = ctypes.create_unicode_buffer(64), ctypes.create_unicode_buffer(64)
    size, room = ctypes.c_uint32(64), ctypes.c_uint32(64)
    code = _api().MsiGetFileVersionW(str(path), version, ctypes.byref(size), language, ctypes.byref(room))
    if code == NO_VERSION or not code and not version.value:
        return None
    if code:
        raise InstallerError(code, f"{path}: its version could not be read ({code})")
    return version.value, language.value


def file_hash(path: Path) -> tuple[int, ...]:
    """Windows Installer's own hash of a file, by which a repair knows an unchanged one."""
    answer = ctypes.create_string_buffer(struct.pack("<I", 20), 20)
    code = _api().MsiGetFileHashW(str(path), 0, answer)
    if code:
        raise InstallerError(code, f"{path}: Windows Installer could not hash it ({code})")
    return struct.unpack("<4i", answer.raw[4:])


@dataclass(frozen=True)
class Package:
    """What a package installs and says of itself. `upgrade_code` names the program in every version of it: a new
    version replaces the one installed, and is refused over a newer one."""
    name: str
    version: str            # three numbers: Windows Installer compares no more, and no words
    shown: str              # the version people see
    arch: str
    upgrade_code: str
    on_path: str            # the folder inside it that goes on the user's PATH
    about: str = ""
    icon: Path | None = None        # an .ico: what Settings > Apps shows beside the name
    properties: dict = field(default_factory=dict)


SEQUENCE = {"FindRelatedProducts": 25, "RefuseOlder": 26, "LaunchConditions": 100, "CostInitialize": 800, "FileCost": 900,
            "CostFinalize": 1000, "InstallValidate": 1400, "InstallInitialize": 1500,
            # the older version leaves first, in the same transaction: a failed upgrade brings it back
            "RemoveExistingProducts": 1501, "ProcessComponents": 1600, "UnpublishFeatures": 1800,
            "RemoveEnvironmentStrings": 3300, "RemoveFiles": 3500, "InstallFiles": 4000, "WriteEnvironmentStrings": 5200,
            "RegisterUser": 6000, "RegisterProduct": 6100, "PublishFeatures": 6300, "PublishProduct": 6400,
            "InstallFinalize": 6600}
UI_SEQUENCE = {"FindRelatedProducts": 25, "RefuseOlder": 26, "LaunchConditions": 100, "CostInitialize": 800, "FileCost": 900,
               "CostFinalize": 1000, "ExecuteAction": 1300}


def _name(n: int, letter: str, name: str) -> str:
    """Windows Installer's SHORT|long form. The short one is made up, and only has to be unique: Windows names files
    by the long one."""
    suffix = "".join(c for c in Path(name).suffix[1:4].upper() if c.isalnum()) if letter == "F" else ""
    return f"{letter}{n:07}{'.' if suffix else ''}{suffix}|{name}"


def tables(home: Path, package: Package) -> tuple[dict[str, list[tuple]], list[Path]]:
    """The package's tables, and its files in the order they are packed. Each code is only named, as <name> (no name
    in the folder can look so): write() makes them from everything else."""
    code = "<{}>".format
    # in one order on any system, as tools/package.py's in_order: Windows' own path order ignores case
    found = sorted(home.rglob("*"), key=lambda p: p.relative_to(home).parts)
    folders = [home, *(p for p in found if p.is_dir())]
    files = sorted((p for p in found if p.is_file()), key=lambda p: (folders.index(p.parent), p.name))
    for path in found:
        if not path.name.isascii() or any(c in '\\/:*?"<>|' for c in path.name):
            raise SystemExit(f"{path.relative_to(home)}: a name this package cannot hold")
    ids = {folder: f"d{n:05}" for n, folder in enumerate(folders)}
    first = {folder: next((n for n, f in enumerate(files, 1) if f.parent == folder), 0) for folder in folders}
    main = home / package.on_path
    if not first.get(main):
        raise SystemExit(f"{package.on_path}: no such folder in the package, or an empty one")

    def component(folder: Path) -> str:
        return "c" + ids[folder if first[folder] else main][1:]

    out: dict[str, list[tuple]] = {name: [] for name in TABLES}
    out["Property"] = sorted({
        "ProductCode": code("product"), "ProductName": f"{package.name} {package.shown}", "ProductVersion": package.version,
        "ProductLanguage": "1033", "Manufacturer": package.name, "UpgradeCode": package.upgrade_code,
        "SecureCustomProperties": "NEWERFOUND;OLDERFOUND",
        # every file is written, whatever is there: by the usual rule a library whose version went down between two
        # builds is kept from the old one, then removed with it, and the new version lacks it
        "REINSTALLMODE": "amus",
        "MSIRMSHUTDOWN": "2",           # never stop a running cdexp (an export, say) to replace its files
        "ARPNOMODIFY": "1", **({"ARPURLINFOABOUT": package.about} if package.about else {}),
        **({"ARPPRODUCTICON": ICON} if package.icon else {}), **package.properties}.items())
    out["Icon"] = [(ICON, package.icon)] if package.icon else []
    out["Directory"] = [("TARGETDIR", None, "SourceDir"), ("LocalAppDataFolder", "TARGETDIR", "."),
                        ("ProgramsFolder", "LocalAppDataFolder", "Programs")]
    out["Directory"] += [(ids[f], ids[f.parent] if f != home else "ProgramsFolder",
                          _name(n, "D", f.name if f != home else package.name.replace(" ", "")))
                         for n, f in enumerate(folders)]
    used = [f for f in folders if first[f]]
    # A file is each one's key path, so that a repair sees a missing one. Microsoft's validation (ICE38, ICE91) asks for
    # a registry value instead, for the sake of packages shared between users; this one is never shared
    out["Component"] = [(component(f), code(f"component {f.relative_to(home).as_posix()}"), ids[f], 256, None,
                         f"f{first[f]:05}") for f in used]                  # 256: a 64-bit one
    out["Feature"] = [("Complete", None, package.name, None, None, 1, None, 0)]
    out["FeatureComponents"] = [("Complete", component(f)) for f in used]
    for n, path in enumerate(files, 1):
        version = file_version(path)
        out["File"].append((f"f{n:05}", component(path.parent), _name(n, "F", path.name), path.stat().st_size,
                            *(version or (None, None)), 512, n))            # 512: the install fails without it
        if version is None:
            out["MsiFileHash"].append((f"f{n:05}", 0, *file_hash(path)))
    out["Media"] = [(1, len(files), None, "#files.cab", None, None)]
    # each folder goes when it is empty, those that hold only folders too; a file someone put there stays, with its folder
    out["RemoveFile"] = [(f"r{ids[f][1:]}", component(f), None, ids[f], 2) for f in reversed(folders)]
    out["RemoveFile"].append(("rPrograms", component(main), None, "ProgramsFolder", 2))
    # added at the end of the user's own PATH, and taken out again at removal ("-"); "=": made if there is none
    out["Environment"] = [("PATH", "=-PATH", f"[~];[{ids[main]}]", component(main))]
    out["Upgrade"] = [(package.upgrade_code, "0.0.0", package.version, None, 0x300, None, "OLDERFOUND"),     # both ends included
                      (package.upgrade_code, package.version, None, None, 2, None, "NEWERFOUND")]            # only looked for
    out["LaunchCondition"] = [("NOT ALLUSERS", f"{package.name} installs for one user: leave out ALLUSERS.")]
    out["CustomAction"] = [("RefuseOlder", 19, None, f"A newer {package.name} is installed. Remove it first to install "
                                                     f"{package.shown}.")]
    for table, sequence in (("InstallExecuteSequence", SEQUENCE), ("InstallUISequence", UI_SEQUENCE)):
        out[table] = [(action, "NEWERFOUND" if action == "RefuseOlder" else None, n) for action, n in sequence.items()]
    return out, files


def cabinet(home: Path, files: list[Path], work: Path) -> Path:
    """The files, packed by Windows' makecab under the names the File table gives them, all with one time."""
    moment = time.mktime(EPOCH.timetuple())         # a cabinet holds local times
    lines = [".OPTION EXPLICIT", ".Set Cabinet=on", ".Set Compress=on", ".Set CompressionType=LZX",
             ".Set CompressionMemory=21", ".Set MaxDiskSize=0", ".Set MaxCabinetSize=0", ".Set CabinetFileCountThreshold=0",
             ".Set FolderFileCountThreshold=0", ".Set FolderSizeThreshold=0", ".Set UniqueFiles=off",
             ".Set CabinetNameTemplate=files.cab", '.Set DiskDirectoryTemplate="."', ".Set RptFileName=nul", ".Set InfFileName=nul"]
    for n, path in enumerate(files, 1):
        os.utime(path, (moment, moment))
        lines.append(f'"{path.relative_to(home)}" f{n:05} /attr=')
    work.mkdir(parents=True, exist_ok=True)
    (work / "files.ddf").write_text("\r\n".join(lines) + "\r\n", encoding="ascii", newline="")
    done = subprocess.run([_system("makecab.exe"), "/V0", "/D", f"SourceDir={home}", "/F", "files.ddf"], cwd=work,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    made = work / "files.cab"
    if done.returncode or not made.exists():
        raise SystemExit(f"makecab failed (exit {done.returncode}):\n{done.stdout[-2000:]}")
    return made


def _system(program: str) -> str:
    """One of Windows' own programs, by its full path: never one found on the PATH or in the current folder."""
    return str(Path(os.environ["SystemRoot"]) / "System32" / program)


def write(home: Path, package: Package, out: Path, work: Path) -> Path:
    """The folder `home` as a package at `out`."""
    plain, files = tables(home, package)
    packed = cabinet(home, files, work)
    told = json.dumps([plain, package.arch], default=lambda icon: hashlib.sha256(icon.read_bytes()).hexdigest())
    contents = hashlib.sha256(told.encode() + packed.read_bytes()).hexdigest()

    def code(name: str) -> str:
        return "{" + str(uuid.uuid5(uuid.UUID(package.upgrade_code), f"{contents} {name}")).upper() + "}"

    coded = {table: [tuple(code(v[1:-1]) if isinstance(v, str) and v.startswith("<") else v for v in row) for row in rows]
             for table, rows in plain.items()}
    out.unlink(missing_ok=True)
    platform, oldest = PLATFORMS[package.arch]
    with Database(out, create=True) as db:
        db.create(coded)
        db.insert("INSERT INTO `_Streams` (`Name`, `Data`) VALUES (?, ?)", ("files.cab", packed))
        # 2 | 8: the files are compressed, and no administrator is asked for
        db.summary({1: 1252, 2: "Installation Database", 3: f"{package.name} {package.shown}", 4: package.name,
                    5: "Installer", 6: f"Installs {package.name} for one user", 7: f"{platform};1033", 9: code("package"),
                    12: EPOCH, 13: EPOCH, 14: oldest, 15: 2 | 8, 18: "tools/msi.py", 19: 2})
        db.commit()
    _fix_times(out)
    return out


def _fix_times(path: Path) -> None:
    """The compound file an .msi is holds the time its root was changed: written over, so that two builds are alike."""
    with open(path, "r+b") as fh:
        head = fh.read(76)
        if head[:8] != bytes.fromhex("d0cf11e0a1b11ae1"):
            raise SystemExit(f"{path} is not the compound file Windows Installer writes")
        sector, start = 1 << struct.unpack_from("<H", head, 30)[0], struct.unpack_from("<I", head, 48)[0]
        fh.seek((start + 1) * sector)
        root = bytearray(fh.read(128))
        if root[66] != 5:       # the root's kind; it is always the first entry
            raise SystemExit(f"{path}: its first directory entry is not the root")
        root[OLE_ROOT_TIMES:OLE_ROOT_TIMES + 16] = bytes(16)
        fh.seek((start + 1) * sector)
        fh.write(root)


def unpacked(package: Path, home: Path, work: Path) -> dict[str, str]:
    """A package's files put in the folder `home`, by its own tables, with Windows' expand; and its properties.
    Installs nothing."""
    with Database(package) as db:
        properties = dict(db.rows("SELECT `Property`, `Value` FROM `Property`"))
        parents = {key: (parent, name.split("|")[-1])
                   for key, parent, name in db.rows("SELECT `Directory`, `Directory_Parent`, `DefaultDir` FROM `Directory`")}
        folders = dict(db.rows("SELECT `Component`, `Directory_` FROM `Component`"))
        files = db.rows("SELECT `File`, `Component_`, `FileName` FROM `File`")
        work.mkdir(parents=True)
        (work / "files.cab").write_bytes(db.stream("files.cab"))

    def place(key: str) -> Path:
        parent, name = parents[key]
        return home if parent == "ProgramsFolder" else place(parent) / name

    flat = work / "flat"
    flat.mkdir()
    done = subprocess.run([_system("expand.exe"), "-F:*", work / "files.cab", flat], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    if done.returncode:
        raise SystemExit(f"expand failed (exit {done.returncode}):\n{done.stdout[-2000:]}")
    for key, component, name in files:
        to = place(folders[component]) / name.split("|")[-1]
        to.parent.mkdir(parents=True, exist_ok=True)
        os.replace(flat / key, to)
    if left := [p.name for p in flat.iterdir()]:
        raise SystemExit(f"the package holds files no table names: {', '.join(left[:5])}")
    return properties
