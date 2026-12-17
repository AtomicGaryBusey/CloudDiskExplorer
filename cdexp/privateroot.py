"""Private roots: a folder no other local account can replace, rename or redirect, from the file system's root down.

carve's staging folder holds a copy of the input and the files recovered from it. Its own owner and mode (private.py)
keep others from reading it, but another account that owns or may delete-child in a folder above it could replace it
between the check and its use; and a link anywhere on the way could redirect it. check(root, below) walks from the
file system's root down to `root` without following a link, then over the existing components below it, and refuses
(NotPrivate) any another principal could change (Codex's carve staging second-candidate review, 2026-12-17, gap 1).

Brought over from the cdexp MCP server's privateroot.py and winfs.check_private (its security reviews H2/H3, and the
automated reviews cited in place), with cdexp's own user_sid. The examiner's own account, root and (on Windows)
SYSTEM and Administrators are trusted; any other principal is not. What cannot be established (an owner, an ACL, a
file system's enforcement) is refused, never assumed.

POSIX, every component:
- a directory, never a symbolic link;
- owned by this user or root;
- at or below the root: owned by this user, with no group or other write;
- above it: group or other write only where the directory is sticky, and the next component owned by this user or
  root;
- macOS: no ACL allow entry for another principal granting a write, delete, add-child, permission or ownership right
  (above the root: delete, delete-child, permission and ownership rights only), and not on a volume mounted with
  ownership ignored; apfs or hfs only;
- Linux: a local file system enforcing POSIX permissions (LINUX_FILESYSTEMS).
Windows: the owner SID, the DACL's rights (above the root: delete, delete-child, permission and ownership), no
reparse point, and a volume with persistent ACLs (NTFS or ReFS).
"""
from __future__ import annotations

import ctypes
import ctypes.util
import os
import stat
import sys
from pathlib import Path

LINUX_FILESYSTEMS = frozenset({"ext2", "ext3", "ext4", "xfs", "btrfs", "tmpfs", "f2fs", "zfs"})
MAC_FILESYSTEMS = frozenset({"apfs", "hfs"})


class NotPrivate(Exception):
    """A component of an export path another principal could change, or one whose safety cannot be established."""


def check(root: Path, below: list[str] | None = None) -> None:
    """Refuse (NotPrivate) unless `root` and the existing components `below` it (relative paths, each checked from
    the root down) are private to this user. Raises nothing for a component that does not exist yet below the root:
    it is made private by this server and checked again before use."""
    if sys.platform == "win32":
        _windows_check(root, below or [])
        return
    root = Path(root)
    if not root.is_absolute():
        raise NotPrivate(f"{root}: not an absolute path")
    # Automated review of cba05ab: a "." or ".." component makes the path walked (and the mount found by it) differ
    # from the folder written; such a path is refused, in the root and in what is below it.
    for rel in below or []:
        if Path(rel).is_absolute():  # automated review of 77d41b9: joined to the root, it would replace it
            raise NotPrivate(f"{root}: {rel!r} below it is not a relative path")
    for part in [*root.parts[1:], *(p for rel in below or [] for p in Path(rel).parts)]:
        if part in (".", ".."):
            raise NotPrivate(f"{root}: a '.' or '..' component")
    _filesystem(root)
    uid = os.geteuid()
    parts = root.parts
    path = Path(parts[0])
    previous = None
    for i, part in enumerate(parts[1:], start=1):
        path = path / part
        st = _lstat(path)
        mine = i == len(parts) - 1
        _component(path, st, uid, inside=mine, previous=previous)
        previous = (path, st)
    for rel in below or []:
        path = root
        for part in Path(rel).parts:
            path = path / part
            try:
                st = os.lstat(path)
            except FileNotFoundError:
                break
            _component(path, st, uid, inside=True, previous=None)


def _lstat(path: Path) -> os.stat_result:
    try:
        return os.lstat(path)
    except OSError as exc:
        raise NotPrivate(f"{path}: cannot be examined ({exc.strerror or exc})") from None


def _component(path: Path, st: os.stat_result, uid: int, inside: bool, previous: tuple | None) -> None:
    if stat.S_ISLNK(st.st_mode):
        raise NotPrivate(f"{path}: a symbolic link")
    if not (stat.S_ISDIR(st.st_mode) or (inside and stat.S_ISREG(st.st_mode))):
        raise NotPrivate(f"{path}: not a directory")
    if st.st_uid not in (uid, 0):
        raise NotPrivate(f"{path}: owned by another account (uid {st.st_uid})")
    writable = st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    if inside:
        if st.st_uid != uid:
            raise NotPrivate(f"{path}: not owned by this account")
        if writable:
            # Owner decision (2026-12-04): Ubuntu's umask 0002 makes a new folder group-writable; still refused, with
            # the fix named (ZGX's tier-2 run of mcp-stable-20261204b).
            raise NotPrivate(f"{path}: writable by its group or by others (chmod go-w on it, or chmod 700, makes it "
                             "private; a umask of 0002 makes new folders group-writable)")
    elif writable and not st.st_mode & stat.S_ISVTX:
        raise NotPrivate(f"{path}: writable by its group or by others, and not sticky")
    if previous is not None:
        prev_path, prev_st = previous
        if prev_st.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and st.st_uid not in (uid, 0):
            raise NotPrivate(f"{path}: in a shared folder ({prev_path}) and owned by another account")
    if sys.platform == "darwin":
        _mac_acl(path, inside)


# macOS: the ACL entries that let another principal change what a path names. On a directory, add-file and
# add-subdirectory share bits with write-data and append-data.
_ACL_TYPE_EXTENDED = 0x100
_ACL_EXTENDED_ALLOW = 1
_ACL_WRITE_DATA, _ACL_DELETE, _ACL_APPEND_DATA, _ACL_DELETE_CHILD = 1 << 2, 1 << 4, 1 << 5, 1 << 6
_ACL_WRITE_SECURITY, _ACL_CHANGE_OWNER = 1 << 12, 1 << 13
_ACL_INSIDE = (_ACL_WRITE_DATA, _ACL_DELETE, _ACL_APPEND_DATA, _ACL_DELETE_CHILD, _ACL_WRITE_SECURITY,
               _ACL_CHANGE_OWNER)
_ACL_ABOVE = (_ACL_DELETE, _ACL_DELETE_CHILD, _ACL_WRITE_SECURITY, _ACL_CHANGE_OWNER)
_ID_TYPE_UID = 0
_libc = None


def _mac_libc():
    global _libc
    if _libc is None:
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "/usr/lib/libc.dylib", use_errno=True)
        libc.acl_get_link_np.restype = ctypes.c_void_p
        libc.acl_get_link_np.argtypes = [ctypes.c_char_p, ctypes.c_int]
        libc.acl_get_entry.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)]
        libc.acl_get_tag_type.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
        libc.acl_get_permset.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        libc.acl_get_perm_np.argtypes = [ctypes.c_void_p, ctypes.c_int]
        libc.acl_get_qualifier.restype = ctypes.c_void_p
        libc.acl_get_qualifier.argtypes = [ctypes.c_void_p]
        libc.mbr_uuid_to_id.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_int)]
        libc.acl_free.argtypes = [ctypes.c_void_p]
        _libc = libc
    return _libc


def _mac_acl(path: Path, inside: bool) -> None:
    libc = _mac_libc()
    acl = libc.acl_get_link_np(os.fsencode(path), _ACL_TYPE_EXTENDED)
    if not acl:
        if ctypes.get_errno() in (2, 0):  # ENOENT: no ACL
            return
        raise NotPrivate(f"{path}: its ACL cannot be read")
    try:
        entry = ctypes.c_void_p()
        which = 0  # ACL_FIRST_ENTRY, then ACL_NEXT_ENTRY (-1)
        while libc.acl_get_entry(acl, which, ctypes.byref(entry)) == 0:
            which = -1
            tag = ctypes.c_int()
            if libc.acl_get_tag_type(entry, ctypes.byref(tag)) != 0:
                raise NotPrivate(f"{path}: an ACL entry cannot be read")
            if tag.value != _ACL_EXTENDED_ALLOW:
                continue  # a deny entry takes rights away
            permset = ctypes.c_void_p()
            if libc.acl_get_permset(entry, ctypes.byref(permset)) != 0:
                raise NotPrivate(f"{path}: an ACL entry's rights cannot be read")
            granted = [p for p in (_ACL_INSIDE if inside else _ACL_ABOVE) if libc.acl_get_perm_np(permset, p) == 1]
            if not granted:
                continue
            qualifier = libc.acl_get_qualifier(entry)
            who, kind = ctypes.c_uint32(), ctypes.c_int()
            known = qualifier and libc.mbr_uuid_to_id(ctypes.c_void_p(qualifier), ctypes.byref(who),
                                                     ctypes.byref(kind)) == 0
            if qualifier:
                libc.acl_free(ctypes.c_void_p(qualifier))
            if not (known and kind.value == _ID_TYPE_UID and who.value in (os.geteuid(), 0)):
                raise NotPrivate(f"{path}: an ACL entry lets another principal change it")
    finally:
        libc.acl_free(ctypes.c_void_p(acl))


class _StatFs(ctypes.Structure):  # macOS's struct statfs (64-bit inodes)
    _fields_ = [("f_bsize", ctypes.c_uint32), ("f_iosize", ctypes.c_int32), ("f_blocks", ctypes.c_uint64),
                ("f_bfree", ctypes.c_uint64), ("f_bavail", ctypes.c_uint64), ("f_files", ctypes.c_uint64),
                ("f_ffree", ctypes.c_uint64), ("f_fsid", ctypes.c_int32 * 2), ("f_owner", ctypes.c_uint32),
                ("f_type", ctypes.c_uint32), ("f_flags", ctypes.c_uint32), ("f_fssubtype", ctypes.c_uint32),
                ("f_fstypename", ctypes.c_char * 16), ("f_mntonname", ctypes.c_char * 1024),
                ("f_mntfromname", ctypes.c_char * 1024), ("f_flags_ext", ctypes.c_uint32),
                ("f_reserved", ctypes.c_uint32 * 7)]


_MNT_IGNORE_OWNERSHIP = 0x00200000


def _filesystem(root: Path) -> None:
    """Refuse a root on a filesystem whose permissions this check cannot rely on."""
    if sys.platform == "darwin":
        fs = _StatFs()
        if _mac_libc().statfs(os.fsencode(root), ctypes.byref(fs)) != 0:
            raise NotPrivate(f"{root}: its volume cannot be examined")
        kind = fs.f_fstypename.decode("ascii", "replace")
        if kind not in MAC_FILESYSTEMS:
            raise NotPrivate(f"{root}: on a {kind} volume, whose permissions are not relied on (apfs or hfs only)")
        if fs.f_flags & _MNT_IGNORE_OWNERSHIP:
            raise NotPrivate(f"{root}: on a volume that ignores ownership")
    elif sys.platform.startswith("linux"):
        kind = _linux_fs(root)
        if kind not in LINUX_FILESYSTEMS:
            raise NotPrivate(f"{root}: on a {kind or 'unknown'} filesystem, whose permissions are not relied on "
                             f"({', '.join(sorted(LINUX_FILESYSTEMS))} only)")
    else:
        raise NotPrivate(f"{root}: private roots are not established on this platform")


def _linux_fs(root: Path) -> str | None:
    """The type of the mount holding root: the /proc/self/mountinfo line whose major:minor is root's own device (the
    automated review of cba05ab: matching mount points as strings could pick another mount). None where no line, or
    more than one type, matches: refused."""
    try:
        dev = os.stat(root).st_dev
        wanted = f"{os.major(dev)}:{os.minor(dev)}".encode()
        with open("/proc/self/mountinfo", "rb") as f:
            kinds = {line.split(b" - ", 1)[1].split()[0].decode("ascii", "replace")
                     for line in f if b" - " in line and len(line.split()) > 2 and line.split()[2] == wanted
                     and line.split(b" - ", 1)[1].split()}
    except OSError:
        return None
    return next(iter(kinds)) if len(kinds) == 1 else None


# -- Windows (from the MCP server's winfs.py) --------------------------------------------------------------------------

if sys.platform == "win32":
    from ctypes import wintypes

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    _advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

TRUSTED_SIDS = frozenset({"S-1-5-18", "S-1-5-32-544", "S-1-3-4"})
TRUSTED_ABOVE = frozenset({"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"})  # TrustedInstaller
_DELETE, _WRITE_DAC, _WRITE_OWNER = 0x10000, 0x40000, 0x80000
_GENERIC_ALL, _GENERIC_WRITE = 0x10000000, 0x40000000
_ADD_FILE, _ADD_SUBDIRECTORY, _DELETE_CHILD = 0x2, 0x4, 0x40
_MAX_ALLOWED = 0x02000000
_INHERIT_ONLY = 0x08
_INHERITS = 0x1 | 0x2  # OBJECT_INHERIT, CONTAINER_INHERIT: passed to what is created inside
_ACCESS_ALLOWED, _ACCESS_DENIED = 0, 1
# CREATOR OWNER stands for whoever creates a child, and no other account can create one in a private root: trusted where
# an inheritable ACE names it. CREATOR GROUP is not (automated review of a3c50e0): it stands for the creator's primary
# group, which can hold other accounts.
_CREATORS = frozenset({"S-1-3-0"})


def _dangerous(mask: int, inside: bool) -> bool:
    """Whether an allow ACE's mask lets its principal replace, rename, add to or re-permission the object."""
    if mask & (_GENERIC_ALL | _MAX_ALLOWED | _DELETE | _WRITE_DAC | _WRITE_OWNER | _DELETE_CHILD):
        return True
    return inside and bool(mask & (_GENERIC_WRITE | _ADD_FILE | _ADD_SUBDIRECTORY))


def _ace_refused(ace_type: int, flags: int, mask: int, sid: str | None, trusted: frozenset[str], inside: bool) -> bool:
    """Whether one ACE makes the object not private. A deny ACE takes rights away; an inherit-only ACE does not apply
    to the object itself; an allow ACE for a trusted SID is the examiner's own; any other type is not understood."""
    if ace_type == _ACCESS_DENIED:
        return False
    if flags & _INHERIT_ONLY and not (inside and flags & _INHERITS):
        return False  # applies neither to this object nor, above the root, to anything an export makes
    if ace_type != _ACCESS_ALLOWED or sid is None:
        return True
    # Automated security review of 77d41b9: inside the root, an inheritable ACE (inherit-only or not) is passed to every
    # folder and file an export creates there, so it is judged by the rights it would pass on.
    return sid not in (trusted | _CREATORS if flags & _INHERITS else trusted) and _dangerous(mask, inside)


def _windows_check(root, below: list[str]) -> None:
    """Refuse (NotPrivate) unless the root and its existing components below are private (Windows)."""
    from pathlib import PureWindowsPath
    root = PureWindowsPath(os.fspath(root))
    if not root.is_absolute():
        raise NotPrivate(f"{root}: not an absolute path")
    # Automated security review of 77d41b9, as privateroot: no "." or ".." component, and nothing below the root that
    # is absolute or carries a drive.
    for rel in below:
        if PureWindowsPath(rel).anchor or PureWindowsPath(rel).drive:
            raise NotPrivate(f"{root}: {rel!r} below it is not a relative path")
    for part in [*root.parts[1:], *(p for rel in below for p in PureWindowsPath(rel).parts)]:
        if part in (".", ".."):
            raise NotPrivate(f"{root}: a '.' or '..' component")
    _persistent_acls(root, NotPrivate)
    from .private import user_sid

    me = user_sid()
    parts = root.parts
    path = PureWindowsPath(parts[0])
    for part in parts[1:]:
        path = path / part
        _private_component(str(path), inside=path == root, me=me, error=NotPrivate)
    for rel in below:
        path = root
        for part in PureWindowsPath(rel).parts:
            path = path / part
            if not os.path.lexists(str(path)):
                break
            _private_component(str(path), inside=True, me=me, error=NotPrivate)


def _persistent_acls(root, error: type) -> None:
    _declare_security()
    volume = ctypes.create_unicode_buffer(300)
    if not _k32.GetVolumePathNameW(str(root), volume, 300):
        raise error(f"{root}: its volume cannot be examined")
    flags = wintypes.DWORD()
    name = ctypes.create_unicode_buffer(64)
    if not _k32.GetVolumeInformationW(volume.value, None, 0, None, None, ctypes.byref(flags), name, 64):
        raise error(f"{root}: its volume cannot be examined")
    if not flags.value & 0x8:  # FILE_PERSISTENT_ACLS
        raise error(f"{root}: on a {name.value or 'volume'} volume without persistent ACLs (NTFS or ReFS only)")


def _private_component(path: str, inside: bool, me: str, error: type) -> None:
    _declare_security()
    attributes = _k32.GetFileAttributesW(path)
    if attributes == 0xFFFFFFFF:
        raise error(f"{path}: cannot be examined")
    if attributes & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT: a junction, a symbolic link
        raise error(f"{path}: a reparse point (junction or link)")
    if not attributes & 0x10 and not inside:  # FILE_ATTRIBUTE_DIRECTORY
        raise error(f"{path}: not a directory")
    owner, dacl, sd = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
    # SE_FILE_OBJECT 1; OWNER_SECURITY_INFORMATION 1 | DACL_SECURITY_INFORMATION 4
    if _advapi32.GetNamedSecurityInfoW(path, 1, 0x1 | 0x4, ctypes.byref(owner), None, ctypes.byref(dacl), None,
                                       ctypes.byref(sd)) != 0:
        raise error(f"{path}: its owner and ACL cannot be read")
    try:
        trusted = TRUSTED_SIDS | {me} | (frozenset() if inside else TRUSTED_ABOVE)
        owner_sid = _sid_text(owner)
        if owner_sid is None or owner_sid not in (TRUSTED_SIDS | {me} | TRUSTED_ABOVE):
            raise error(f"{path}: owned by another account")
        if inside and owner_sid not in (me, "S-1-5-32-544"):
            raise error(f"{path}: not owned by this account")
        if not dacl:
            raise error(f"{path}: has no ACL (a null DACL grants everyone full access)")
        info = (wintypes.DWORD * 3)()  # ACL_SIZE_INFORMATION: AceCount, AclBytesInUse, AclBytesFree
        if not _advapi32.GetAclInformation(dacl, info, ctypes.sizeof(info), 2):  # AclSizeInformation
            raise error(f"{path}: its ACL cannot be read")
        for i in range(info[0]):
            ace = ctypes.c_void_p()
            if not _advapi32.GetAce(dacl, i, ctypes.byref(ace)):
                raise error(f"{path}: an ACE cannot be read")
            head = ctypes.cast(ace, ctypes.POINTER(ctypes.c_ubyte))
            ace_type, flags = head[0], head[1]
            mask = ctypes.cast(ace.value + 4, ctypes.POINTER(wintypes.DWORD))[0]
            sid = _sid_text(ctypes.c_void_p(ace.value + 8)) if ace_type in (_ACCESS_ALLOWED, _ACCESS_DENIED) else None
            if _ace_refused(ace_type, flags, mask, sid, trusted, inside):
                raise error(f"{path}: an ACL entry lets another principal change it")
    finally:
        _k32.LocalFree(sd)


def _sid_text(sid: ctypes.c_void_p) -> str | None:
    text = wintypes.LPWSTR()
    if not sid or not _advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
        return None
    try:
        return text.value
    finally:
        _k32.LocalFree(text)


_security_declared = False


def _declare_security() -> None:
    global _security_declared
    if _security_declared:
        return
    _k32.GetVolumePathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    _k32.GetVolumePathNameW.restype = wintypes.BOOL
    _k32.GetVolumeInformationW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD,
                                           ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
                                           ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR, wintypes.DWORD]
    _k32.GetVolumeInformationW.restype = wintypes.BOOL
    _k32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
    _k32.GetFileAttributesW.restype = wintypes.DWORD
    _advapi32.GetNamedSecurityInfoW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD,
                                                ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
                                                ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
                                                ctypes.POINTER(ctypes.c_void_p)]
    _advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    _advapi32.GetAclInformation.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.c_int]
    _advapi32.GetAclInformation.restype = wintypes.BOOL
    _advapi32.GetAce.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    _advapi32.GetAce.restype = wintypes.BOOL
    _k32.LocalFree.argtypes = [ctypes.c_void_p]
    _k32.LocalFree.restype = ctypes.c_void_p
    _security_declared = True
