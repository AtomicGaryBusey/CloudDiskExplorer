"""Files and folders only their user can read: saved disk sources and keys, the GUI's launch page and results,
chain-of-custody records, tokens, the cache, exported files. On macOS and Linux that is the mode they are created
with (0600, 0700, umask 077). On Windows the mode means nothing, and a new file takes its folder's access list:
private under %USERPROFILE%, but not where CDEXP_CONFIG, CDEXP_CACHE or a custody folder points elsewhere. There each
one gets an access list of its own, protected from inheritance: full control for this user (by SID), SYSTEM and the
Administrators group, and nobody else. A file is created with it (CreateFileW with the security descriptor), so no
other access list ever applies to it; a secret or record whose list cannot be set (a FAT or exFAT volume) is not
written at all."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from contextlib import contextmanager
from pathlib import Path

_TRUSTEE = re.compile(r"\(A;[^;]*;[^;]*;[^;]*;[^;]*;([^)]+)\)")     # the SID of each allow entry in SDDL
_DENY_OR_OTHER = re.compile(r"\((?!A;)")


# How a private file is kept so, in cdexp's messages
SAID = ("only you can read it: an access list for you, SYSTEM and Administrators" if sys.platform == "win32"
        else "mode 0600")


def is_private(sddl: str | None, user: str) -> bool:
    """Whether an access list (SDDL) is protected and allows only `user` (a SID string), SYSTEM and Administrators."""
    if not sddl or not sddl.startswith("D:P"):
        return False
    dacl = sddl[sddl.index("D:"):].split("S:", 1)[0]
    trustees = set(_TRUSTEE.findall(dacl))
    allowed = {user, "SY", "BA"} | ({"LA"} if user.endswith("-500") else set())    # SDDL's name for that account
    return bool(trustees) and trustees <= allowed and not _DENY_OR_OTHER.search(dacl)


def _api():
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                     wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    # every call declared: a HANDLE or pointer left to ctypes' default int conversion overflows on 64-bit Windows
    # (the pseudo-handle of GetCurrentProcess is -1, 0xFFFFFFFFFFFFFFFF), which stopped every command at 9c3c2f0
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                             ctypes.POINTER(wintypes.DWORD)]
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.ULONG)]
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(wintypes.ULONG)]
    advapi32.GetSecurityDescriptorDacl.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL),
                                                   ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL)]
    advapi32.SetNamedSecurityInfoW.argtypes = [wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p,
                                               ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.GetNamedSecurityInfoW.argtypes = [wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p,
                                               ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                               ctypes.POINTER(ctypes.c_void_p)]
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    return ctypes, wintypes, advapi32, kernel32


_USER: list[str] = []


def user_sid() -> str:
    """This process's user, as a SID string (S-1-5-21-...)."""
    if _USER:
        return _USER[0]
    ctypes, wintypes, advapi32, kernel32 = _api()
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):   # TOKEN_QUERY
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        size = wintypes.DWORD()
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))                         # TokenUser
        buffer = ctypes.create_string_buffer(size.value)
        if not advapi32.GetTokenInformation(token, 1, buffer, size, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]                  # TOKEN_USER.User.Sid
        text = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(ctypes.c_void_p(sid), ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            _USER.append(text.value)
        finally:
            kernel32.LocalFree(text)
    finally:
        kernel32.CloseHandle(token)
    return _USER[0]


def _sddl(folder: bool = False) -> str:
    # D: the DACL; P: protected (nothing inherited from the folder above); each entry full access (FA) for this user,
    # SYSTEM (SY) and the Administrators group (BA); on a folder inherited by the files (OI) and folders (CI) made inside
    inherit = "OICI" if folder else ""
    return f"D:P(A;{inherit};FA;;;{user_sid()})(A;{inherit};FA;;;SY)(A;{inherit};FA;;;BA)"


class _Descriptor:
    """The private security descriptor, freed on exit."""

    def __init__(self, folder: bool = False):
        self.folder = folder

    def __enter__(self):
        ctypes, _, advapi32, _ = _api()
        self.pointer = ctypes.c_void_p()
        if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                _sddl(self.folder), 1, ctypes.byref(self.pointer), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return self.pointer

    def __exit__(self, *_):
        _api()[3].LocalFree(self.pointer)


def access_list(path) -> str | None:
    """The access list of `path` as SDDL (Windows); None elsewhere or where it cannot be read (FAT, exFAT)."""
    if sys.platform != "win32":
        return None
    ctypes, wintypes, advapi32, kernel32 = _api()
    descriptor, text = ctypes.c_void_p(), wintypes.LPWSTR()
    if advapi32.GetNamedSecurityInfoW(str(path), 1, 4, None, None, None, None, ctypes.byref(descriptor)) != 0:
        return None
    try:
        if not advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, 1, 4, ctypes.byref(text),
                                                                             None):
            return None
        try:
            return text.value
        finally:
            kernel32.LocalFree(text)
    finally:
        kernel32.LocalFree(descriptor)


def owner_of(path) -> str | None:
    """The owner of `path` as a SID string (Windows); None elsewhere or where it cannot be read."""
    if sys.platform != "win32":
        return None
    ctypes, wintypes, advapi32, kernel32 = _api()
    owner, descriptor, text = ctypes.c_void_p(), ctypes.c_void_p(), wintypes.LPWSTR()
    if advapi32.GetNamedSecurityInfoW(str(path), 1, 1, ctypes.byref(owner), None, None, None,     # OWNER_SECURITY_INFO
                                      ctypes.byref(descriptor)) != 0:
        return None
    try:
        if not advapi32.ConvertSidToStringSidW(owner, ctypes.byref(text)):
            return None
        try:
            return text.value
        finally:
            kernel32.LocalFree(text)
    finally:
        kernel32.LocalFree(descriptor)


ADMINISTRATORS = "S-1-5-32-544"


def _extended_acl(path) -> str | None:
    """Why `path` has an access control list beyond its mode bits, which can give other accounts access whatever the
    mode says, or None: a macOS extended ACL (acl_get_link_np), a Linux POSIX ACL (its system.posix_acl_* attributes).
    Our commit security review of 9bf68e02."""
    if sys.platform == "darwin":
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        libc.acl_get_link_np.restype = ctypes.c_void_p
        libc.acl_get_link_np.argtypes = (ctypes.c_char_p, ctypes.c_int)
        libc.acl_get_entry.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p))
        libc.acl_free.argtypes = (ctypes.c_void_p,)
        acl = libc.acl_get_link_np(os.fsencode(path), 0x00000100)                    # ACL_TYPE_EXTENDED
        if not acl:
            return None
        try:
            entry = ctypes.c_void_p()
            if libc.acl_get_entry(acl, 0, ctypes.byref(entry)) == 0:                 # ACL_FIRST_ENTRY: one there
                return "an access control list beyond its mode (remove it: chmod -N)"
            return None
        finally:
            libc.acl_free(acl)
    if hasattr(os, "listxattr"):
        try:
            names = os.listxattr(path, follow_symlinks=False)
        except OSError:
            return None
        if {"system.posix_acl_access", "system.posix_acl_default"} & set(names):
            return "a POSIX access control list beyond its mode (remove it: setfacl -b)"
    return None


def restrict(path) -> bool:
    """Give `path` (a file or folder) the private access list on Windows, and say whether it has it now (always True
    outside Windows, where the mode cdexp creates with does this). False where Windows refused or the volume keeps no
    access lists (FAT, exFAT, some network shares)."""
    if sys.platform != "win32":
        return True
    ctypes, wintypes, advapi32, _ = _api()
    present, defaulted, dacl = wintypes.BOOL(), wintypes.BOOL(), ctypes.c_void_p()
    with _Descriptor(os.path.isdir(path)) as descriptor:
        if not advapi32.GetSecurityDescriptorDacl(descriptor, ctypes.byref(present), ctypes.byref(dacl),
                                                  ctypes.byref(defaulted)):
            return False
        # SE_FILE_OBJECT 1; DACL_SECURITY_INFORMATION 4 | PROTECTED_DACL_SECURITY_INFORMATION 0x80000000
        if advapi32.SetNamedSecurityInfoW(str(path), 1, 0x80000004, None, None, dacl, None) != 0:
            return False
    return is_private(access_list(path), user_sid())


def _create(path, flags: int) -> int:
    """os.open for a new private file on Windows: CreateFileW with the private security descriptor, so the file has
    it from the start. A file already there (O_EXCL not given) keeps its own list: it is restricted after."""
    import msvcrt

    ctypes, wintypes, _, kernel32 = _api()

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p),
                    ("bInheritHandle", wintypes.BOOL)]

    access = 0xC0000000 if flags & os.O_RDWR else 0x40000000                  # GENERIC_READ|WRITE, or WRITE
    disposition = 1 if flags & os.O_EXCL else 2 if flags & os.O_TRUNC else 4  # CREATE_NEW, CREATE_ALWAYS, OPEN_ALWAYS
    with _Descriptor() as descriptor:
        attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        handle = kernel32.CreateFileW(str(path), access, 7, ctypes.addressof(attributes), disposition, 0x80, None)
    if handle in (None, wintypes.HANDLE(-1).value):
        error = ctypes.get_last_error()
        raise OSError(0, ctypes.FormatError(error), str(path), error)     # winerror 80: FileExistsError, as os.open
    return msvcrt.open_osfhandle(handle, (flags & (os.O_RDWR | os.O_WRONLY | os.O_APPEND)) | os.O_BINARY)


def _long(path):
    """A long path in the extended form Windows opens whatever LongPathsEnabled says (files.io_path): every private
    file is made here, so no caller can forget it (a 255-unit name under any folder passes 260)."""
    from .winpath import io_path

    return io_path(path)


def open_new(path, flags: int) -> int:
    """os.open(path, flags | O_CREAT, 0o600) for a secret or a record. On Windows it is created with the private
    access list; where the list cannot be set it is not written: the file is removed and PermissionError raised
    (a FAT or exFAT volume has none: put CDEXP_CONFIG, the cache and custody folders on NTFS)."""
    if sys.platform != "win32":
        return os.open(path, flags | os.O_CREAT, 0o600)
    path = _long(path)
    fd = _create(path, flags)
    if is_private(access_list(path), user_sid()) or restrict(path):
        return fd
    os.close(fd)
    os.unlink(path)
    raise PermissionError(f"{path}: cannot be made private here (a volume without access lists, such as FAT or "
                          "exFAT?), so it was not written; keep cdexp's configuration, cache and custody folders on "
                          "NTFS")


def write_text(path, text: str, restricted: bool = True) -> None:
    """`text` as the whole content of the file at `path`, put in place in one step: a reader sees the old file or the
    new one. The temporary file beside it has a name of its own (one shared name failed when two cdexp processes saved
    at once: the second took the first's file away), is made anew, never through a link (O_EXCL), and is removed if
    the write fails. restricted False: a file that is no secret, written on a volume without access lists too."""
    import secrets
    import time

    path = Path(path)
    tmp = path.with_name(f".cdexp-{secrets.token_hex(8)}.tmp")       # not the target's name, which can be 255 long
    target = path
    flags = os.O_WRONLY | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    if sys.platform == "win32":
        tmp, target = _long(tmp), _long(path)
    fd = open_new(tmp, flags) if restricted else os.open(tmp, flags | os.O_CREAT, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        for attempt in range(50):
            try:
                os.replace(tmp, target)
                break
            except PermissionError:
                # Windows refuses while another process has the target open, or replaces it at the same moment
                if sys.platform != "win32" or attempt == 49:
                    raise
                time.sleep(0.02)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


BUSY = sys.platform == "win32"      # a file can be refused for the moment another process replaces it


def read_text(path) -> str:
    """The text of a file that write_text saves. Windows refuses to open it at the moment another process puts a new
    one in its place: tried again for a second, as the save is (the Windows x64 session's run of 33f115b2)."""
    import time

    path = Path(_long(path) if sys.platform == "win32" else path)
    for attempt in range(50):
        try:
            return path.read_text(encoding="utf-8")
        except PermissionError:
            if not BUSY or attempt == 49:
                raise
            time.sleep(0.02)
    raise AssertionError("unreachable")


def setting_key(disk: str) -> str:
    """What a disk is called in a settings file: its saved name or path, and for a source given as a URL a hash of it. The URL itself can be a
    credential (a SAS), which has no place there. The hash leaves out what is known to be one (blob.content_query), so that a renewed SAS has the
    same settings; the snapshot or the version stays in it. A source of several parts cannot be split without doubt (a signature can hold a +), so
    it is hashed whole but for passwords: other evidence never shares a setting."""
    from . import blob

    if "://" not in disk:
        return disk
    if disk.startswith(("http://", "https://")):
        disk = f"{blob.redact(disk)}?{blob.content_query(disk)}"
    else:
        disk = blob.USERINFO.sub(r"\1", disk)
    return "source-" + hashlib.sha256(disk.encode("utf-8", "surrogateescape")).hexdigest()[:32]


def without_urls(found: dict) -> dict:
    """A settings file's {disk: {label: value}} with no URL among its disks (setting_key). Of two values for one, that under the newer form stays."""
    out: dict = {}
    for disk in sorted(found, key=lambda name: "://" in name):
        key, value = setting_key(disk), found[disk]
        out[key] = {**value, **out[key]} if isinstance(value, dict) and isinstance(out.get(key), dict) else out.get(key, value)
    return out


def load(path) -> dict:
    """The JSON in a file of settings; {} where there is none (and only there: a file that cannot be read is an
    error, not an empty list)."""
    try:
        return json.loads(read_text(path))
    except FileNotFoundError:
        return {}


CHANGE_WAIT = 20.0      # seconds: how long a change waits for another process's, each a matter of milliseconds


@contextmanager
def _one_at_a_time(folder: Path):
    """Held while a file of settings in `folder` is read, changed and saved, by one thread of one cdexp process."""
    from . import proclock

    lock = folder / ".changes.lock"
    with os.fdopen(os.open(_long(lock) if sys.platform == "win32" else lock, os.O_RDWR | os.O_CREAT, 0o600), "r+b") as fh:
        try:
            held = proclock.hold(fh, CHANGE_WAIT)
        except OSError:
            held = None         # a home folder on a file system without locks: saved all the same, as before
        if held is False:
            raise OSError(f"another cdexp process is changing the settings in {folder} and does not finish: nothing "
                          f"was saved")
        try:
            yield
        finally:
            if held:
                proclock.release(fh)


@contextmanager
def changing(path):
    """The JSON object in the file at `path` ({} where there is none), to be changed in the `with` block and saved when
    it ends; an error in the block saves nothing. Read, changed and saved under one lock: two cdexp processes that
    each saved a whole list they had read before lost one's change. Keep network calls, and a second change in the
    same folder, out of the block."""
    path = Path(path)
    mkdir(path.parent)
    with _one_at_a_time(path.parent):
        try:
            data = load(path)
        except ValueError as exc:
            raise OSError(f"{path} is damaged ({exc}): nothing was saved; repair it, or move it away") from None
        before = json.dumps(data)
        yield data
        if json.dumps(data) != before:
            write_text(path, json.dumps(data, indent=2))


def create(path):
    """open(path, "xb") for an exported file: on Windows created with the private access list (the umask's 0600). A
    volume without access lists (an exFAT drive) takes it as it is, as it takes a mode on macOS."""
    if sys.platform != "win32":
        return open(path, "xb")
    return os.fdopen(_create(_long(path), os.O_WRONLY | os.O_EXCL), "wb")


def keeps_access_lists(path) -> bool | None:
    """Whether the volume `path` is on keeps access lists (NTFS, ReFS: FILE_PERSISTENT_ACLS), so an exported file is
    private to this user there. False on one that keeps none (FAT, exFAT): every user of the computer can read what
    is written there. None outside Windows (the mode does that job) or when Windows will not say."""
    if sys.platform != "win32":
        return None
    try:
        ctypes, wintypes, _, kernel32 = _api()
        root = ctypes.create_unicode_buffer(1024)
        if not kernel32.GetVolumePathNameW(str(path), root, len(root)):
            return None
        flags = wintypes.DWORD()
        if not kernel32.GetVolumeInformationW(root, None, 0, None, None, ctypes.byref(flags), None, 0):
            return None
        return bool(flags.value & 0x00000008)           # FILE_PERSISTENT_ACLS
    except (OSError, AttributeError, ValueError):
        return None


def keep_private(folder: Path) -> bool:
    """The Windows counterpart of the umask cdexp runs with: `folder` (the cache or the configuration) made, and given
    the private access list, which what is made in it inherits, unless it allows nobody else already (setting a
    folder's list walks everything in it, and a cache can hold many files). False if it cannot be made private."""
    if sys.platform != "win32":
        return True
    folder.mkdir(parents=True, exist_ok=True)
    return is_private(access_list(folder), user_sid()) or restrict(folder)


def make_dirs(path) -> Path:
    """Make the folders of `path` that are missing, each private: mode 0700, and on Windows the private access list on
    every one made (the files in them already had it). A folder there already is left as it is. Under an output
    folder these are named after the evidence's own paths; inherited from a folder other users can read, they let
    those users list the evidence's names (the owner's choice, 2026-12-16, after the Windows x64 session's check of
    D-301). The long path form is used on Windows."""
    path = Path(path)
    missing = []
    probe = path
    while not os.path.isdir(_long(probe) if sys.platform == "win32" else probe):
        missing.append(probe)
        if probe.parent == probe:
            break
        probe = probe.parent
    for folder in reversed(missing):
        target = _long(folder) if sys.platform == "win32" else folder
        try:
            os.mkdir(target, 0o700)
        except FileExistsError:
            continue                            # made meanwhile, or by another: left as it is
        if sys.platform == "win32":
            restrict(target)
    return path


def private_folder_problem(path) -> str | None:
    """Why `path`, a folder cdexp is about to keep evidence in, is not private to this user, after making it so where
    it can: None when it is. A link is refused, never followed. On macOS and Linux: a folder this user owns, with
    no access for group or others (an existing one of this user's is set to 0700). On Windows: not a reparse point,
    and the private access list (given where missing); none where the volume keeps no access lists (FAT, exFAT).
    For carve's staging folder, which holds a copy of the input and the files recovered from it: an existing folder
    was used as it was, so on a permissive cache another account could read both (Codex's staging review,
    2026-12-16, gap 1)."""
    import stat

    target = _long(path) if sys.platform == "win32" else path
    try:
        found = os.lstat(target)
    except OSError as exc:
        return f"{path}: cannot be checked ({exc.strerror or exc})"
    if stat.S_ISLNK(found.st_mode) or not stat.S_ISDIR(found.st_mode):
        return f"{path}: a link or not a folder"
    if sys.platform == "win32":
        if getattr(found, "st_file_attributes", 0) & 0x400:          # FILE_ATTRIBUTE_REPARSE_POINT
            return f"{path}: a reparse point (a junction or link)"
        # a volume keeping no access lists first: exFAT gives every file the owner Everyone (S-1-1-0), and the owner
        # check below then said "owned by another account" (the Windows x64 session, 2026-12-17)
        if keeps_access_lists(target) is False:
            return (f"{path}: cannot be made private here (a volume without access lists, such as FAT or exFAT, or "
                    f"one Windows will not change)")
        # its owner can rewrite its access list whenever it likes: this user's, or the Administrators' (as an elevated
        # process makes them), as the uid is checked elsewhere (our commit security review of 9bf68e02)
        owner = owner_of(target)
        if owner not in (user_sid(), ADMINISTRATORS):
            return f"{path}: owned by another account ({owner or 'its owner cannot be read'})"
        if is_private(access_list(target), user_sid()) or (restrict(target)
                                                            and is_private(access_list(target), user_sid())):
            return None
        return (f"{path}: cannot be made private here (a volume without access lists, such as FAT or exFAT, or "
                f"one Windows will not change)")
    if found.st_uid != os.getuid():
        return f"{path}: owned by another account (uid {found.st_uid})"
    if found.st_mode & 0o077:
        try:
            os.chmod(target, 0o700)
        except OSError as exc:
            return f"{path}: open to other accounts (mode {found.st_mode & 0o777:o}) and cannot be closed ({exc})"
    acl = _extended_acl(target)
    if acl:
        return f"{path}: {acl}"
    return None


def mkdir(path: Path) -> Path:
    """Make the folder (and its parents) private: mode 0700 where it is made, and on Windows the private access list
    unless it has it already."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    keep_private(path)
    return path
