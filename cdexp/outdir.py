"""An output folder held open, with everything written relative to it (the security review of 2026-12-04, H2/H3).

A caller that has checked a folder (the MCP server, of its private export root) hands cdexp the folder's path. Between
that check and cdexp's writes the path can come to name something else: the folder renamed and another put in its
place, or a link planted. Written by path, the export then lands in a tree nobody checked, parents created on the way.

`OutputDir(path, identity)` closes that: the folder must exist already, is opened once without following a link, and
must be the object the caller named (`identity`: its device and inode, as os.lstat gives them; on Windows the volume
serial and file ID, which Python reports in the same two fields). Every folder and file is then made relative to that
open folder, one component at a time, never through a link. Nothing of the path above it is ever created.

A mismatch, a missing folder, or a link anywhere raises `Changed`; the caller answers it as `output_changed` and has
written nothing. Where the platform or the file system cannot give these properties, it fails closed (`Unsupported`).

POSIX: dir_fd with O_NOFOLLOW and O_DIRECTORY. Windows: NtCreateFile relative to the held handle, reparse points
refused at every component (cdexp/winat.py, ported from the MCP server's winfs.py).
"""

from __future__ import annotations

import collections
import errno
import os
import stat
import sys


class Changed(OSError):
    """The output folder is not the one the caller checked, or a component beneath it is not a plain folder or file
    of this export's own making."""


class Unsupported(OSError):
    """Folder-relative writing cannot be done here (the platform or the file system lacks what it needs)."""


NO_IDENTITY = ("the file system holding {path} gives Windows no file ID or link information for a folder (FAT and "
               "exFAT do not), so an export cannot be tied to a checked folder there: use a folder on NTFS, or export "
               "without the option")


def identity_of(path, windows: bool | None = None) -> dict:
    """A folder's identity as a caller records it: its device and inode, as decimal strings (a Windows file ID can pass
    2^53, which JSON numbers do not carry). On Windows read from the folder's handle as the export reads it (winat):
    there os.lstat answers for a FAT or exFAT folder from another call while the export cannot, so the check passed and
    the export refused; now both refuse, with the same words (TODO's export-identity leftover, 2026-12-12)."""
    windows = sys.platform == "win32" if windows is None else windows
    if not windows:
        found = os.lstat(path)
        return {"device": str(found.st_dev), "inode": str(found.st_ino)}
    from . import winat

    try:
        folder = winat.open_root(os.fspath(path), write=False)
    except OSError as exc:
        if _no_identity(exc):
            raise Unsupported(NO_IDENTITY.format(path=os.fspath(path))) from None
        raise
    try:
        device, inode = winat.identity(folder)
    except OSError as exc:
        if _no_identity(exc):
            raise Unsupported(NO_IDENTITY.format(path=os.fspath(path))) from None
        raise
    finally:
        winat.close_dir(folder)
    return {"device": str(device), "inode": str(inode)}


def parse_identity(value) -> tuple[int, int]:
    """(device, inode) from a request's identity; ValueError names what is wrong with it."""
    if not isinstance(value, dict) or set(value) != {"device", "inode"}:
        raise ValueError('output_identity must be {"device": ..., "inode": ...}')
    out = []
    for key in ("device", "inode"):
        raw = value[key]
        if isinstance(raw, bool) or not isinstance(raw, (int, str)) or (isinstance(raw, str) and not raw.isdecimal()):
            raise ValueError(f"output_identity's {key} must be a whole number, or one written in decimal digits")
        number = int(raw)
        if not 0 <= number < 1 << 128:
            raise ValueError(f"output_identity's {key} is out of range")
        out.append(number)
    return out[0], out[1]


def _component(name: str) -> str:
    """One name of a relative path: never empty, a separator, "." or ".."."""
    if (not isinstance(name, str) or name in ("", ".", "..") or "/" in name or "\\" in name or "\0" in name
            or (sys.platform == "win32" and ":" in name)):
        raise Changed(f"not a single file or folder name: {name!r}")
    return name


def _no_identity(exc: OSError) -> bool:
    """Windows' answer on FAT and exFAT (seen on Windows 11 ARM64, 2026-12-05): asked for a folder's reparse tag or
    its file ID, it says ERROR_INVALID_PARAMETER (87), for the root and for every folder in it. os.lstat still
    gives two numbers there, from another call, so a caller's check can pass while this cannot."""
    return getattr(exc, "winerror", None) == 87


MAX_OPEN_FOLDERS = 64      # folder handles held below the root (the least recently used closed past it)


class OutputDir:
    """The checked output folder, open. `folders` counts the folders it made; `files` the files.

    The root's handle is held for the folder's life; below it at most MAX_OPEN_FOLDERS, the least recently used closed:
    every folder held until close() let an export of more folders than the open-file limit (macOS's default 256)
    fail with EMFILE (the engineering review's D-311). One closed is opened again the same way, each step relative to
    the folder above and never through a link, from the held root: nothing written can leave it.

    `write` False: a folder that is only read from. No right to add to it is asked for, so one made read-only opens too."""

    def __init__(self, path, identity: tuple[int, int], write: bool = True):
        self.write = write
        self.path = os.fspath(path)
        self.identity = tuple(identity)
        self.folders = self.files = 0
        self._open: collections.OrderedDict[tuple, object] = collections.OrderedDict()
        if sys.platform == "win32":
            try:
                from . import winat
            except ImportError:
                raise Unsupported("folder-relative writing is not built for Windows in this build") from None
            self._os = winat
        else:
            self._os = _Posix
        try:
            root = self._os.open_root(self.path, write)
        except FileNotFoundError:
            raise Changed(f"the output folder is not there: {self.path} (no part of its path is created)") from None
        except (NotADirectoryError, Changed) as exc:
            raise Changed(f"the output folder is a link or not a folder: {self.path} ({exc})") from None
        except OSError as exc:
            if _no_identity(exc):
                raise Unsupported(self._no_identity_text()) from None
            if exc.errno != errno.ELOOP:
                raise
            raise Changed(f"the output folder is a link or not a folder: {self.path} ({exc})") from None
        self._open[()] = root
        try:
            found = self._os.identity(root)
        except OSError as exc:
            self.close()
            if _no_identity(exc):
                raise Unsupported(self._no_identity_text()) from None
            raise
        if found != tuple(identity):
            self.close()
            raise Changed(f"the output folder is not the one checked: {self.path} is device {found[0]} inode "
                          f"{found[1]}, not device {identity[0]} inode {identity[1]}")

    def _no_identity_text(self) -> str:
        return NO_IDENTITY.format(path=self.path)

    def _folder(self, parts: tuple, make: bool):
        """The open folder at these names below the root, each step relative to the one above and never a link."""
        parts = tuple(_component(p) for p in parts)
        held = self._open.get(parts)
        if held is not None:
            self._open.move_to_end(parts)
            return held
        above = self._folder(parts[:-1], make)
        try:
            if make and self._os.mkdir_at(above, parts[-1]):
                self.folders += 1
            held = self._os.open_dir_at(above, parts[-1], self.write)
        except (NotADirectoryError, Changed) as exc:
            raise Changed(f"{'/'.join(parts)} under the output folder is a link or not a folder ({exc})") from None
        except OSError as exc:
            if exc.errno != errno.ELOOP:
                raise
            raise Changed(f"{'/'.join(parts)} under the output folder is a link or not a folder ({exc})") from None
        self._open[parts] = held
        while len(self._open) > MAX_OPEN_FOLDERS + 1:               # the root, and the folders below it
            oldest = next(k for k in self._open if k and k != parts)
            try:
                self._os.close_dir(self._open.pop(oldest))
            except OSError:
                pass
        return held

    def create(self, parts):
        """A new file at these names, opened for writing in binary: its folders made as needed, the file itself made
        exclusively (never an existing file, never through a link), private as an exported file is."""
        parts = tuple(parts)
        folder = self._folder(parts[:-1], make=True)
        handle = os.fdopen(self._os.create_file_at(folder, _component(parts[-1])), "wb")
        self.files += 1
        return handle

    def append(self, parts, text: bool = True):
        """A file opened for appending (made if it is not there), never through a link: the manifest."""
        parts = tuple(parts)
        folder = self._folder(parts[:-1], make=True)
        try:
            fd = self._os.open_append_at(folder, _component(parts[-1]))
        except IsADirectoryError as exc:
            raise Changed(f"{'/'.join(parts)} is not a regular file ({exc})") from None
        except OSError as exc:
            if exc.errno != errno.ELOOP:
                raise
            raise Changed(f"{'/'.join(parts)} is a link or not a regular file of one name ({exc})") from None
        return os.fdopen(fd, "a", newline="", encoding="utf-8") if text else os.fdopen(fd, "ab")

    def kind(self, parts) -> str | None:
        """What is at these names in the held folder: "dir", "file", "link" (never followed), "other", or None when
        nothing is. For deciding a file's output name by what the folder holds, not by what its path names now."""
        parts = tuple(parts)
        if not parts:
            return "dir"
        try:
            folder = self._folder(parts[:-1], make=False)
        except FileNotFoundError:
            return None
        except Changed:
            return "link"                # something above it is a link or not a folder: nothing can be made there
        return self._os.kind_at(folder, _component(parts[-1]))

    def names_it(self) -> bool:
        """Whether the path this folder was opened by still names it (the same object, not a link to it)."""
        try:
            found = os.lstat(self.path)
        except OSError:
            return False
        return stat.S_ISDIR(found.st_mode) and (found.st_dev, found.st_ino) == self.identity

    def open_read(self, parts):
        """A file of the held folder open for reading in binary, or None when nothing of that name is there; a link is
        refused. For hashing what this export wrote: by its path, another folder's file could be the one hashed."""
        parts = tuple(parts)
        try:
            folder = self._folder(parts[:-1], make=False)
            fd = self._os.open_read_at(folder, _component(parts[-1]))
        except FileNotFoundError:
            return None
        except IsADirectoryError as exc:
            raise Changed(f"{'/'.join(parts)} is not a regular file ({exc})") from None
        except OSError as exc:
            if exc.errno != errno.ELOOP:
                raise
            raise Changed(f"{'/'.join(parts)} is a link or not a regular file ({exc})") from None
        return os.fdopen(fd, "rb")

    def head(self, parts, limit: int = 1 << 16) -> bytes | None:
        """The first `limit` bytes of a file, or None when nothing of that name is there; a link is refused."""
        handle = self.open_read(parts)
        if handle is None:
            return None
        with handle:
            return handle.read(limit)

    def size(self, parts) -> int | None:
        """A file's size, or None when nothing of that name is there; a link is refused."""
        parts = tuple(parts)
        try:
            folder = self._folder(parts[:-1], make=False)
        except FileNotFoundError:
            return None
        try:
            return self._os.size_at(folder, _component(parts[-1]))
        except IsADirectoryError as exc:
            raise Changed(f"{'/'.join(parts)} is a link or not a regular file ({exc})") from None
        except OSError as exc:
            if exc.errno != errno.ELOOP:
                raise
            raise Changed(f"{'/'.join(parts)} is a link or not a regular file ({exc})") from None

    def remove(self, parts) -> None:
        """Remove a file this export made (a copy cut short); a missing one is not an error."""
        parts = tuple(parts)
        try:
            self._os.unlink_at(self._folder(parts[:-1], make=False), _component(parts[-1]))
        except FileNotFoundError:
            pass

    def close(self) -> None:
        for held in reversed(list(self._open.values())):
            try:
                self._os.close_dir(held)
            except OSError:
                pass
        self._open.clear()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class _Posix:
    """dir_fd operations. Every open carries O_NOFOLLOW; a folder is opened with O_DIRECTORY."""

    DIR = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    FILE = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)

    @staticmethod
    def _needs() -> None:
        if not (os.open in os.supports_dir_fd and os.mkdir in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW")
                and hasattr(os, "O_DIRECTORY")):
            raise Unsupported("this platform cannot open files relative to an open folder without following links")

    @classmethod
    def open_root(cls, path: str, write: bool = True) -> int:
        cls._needs()
        try:
            return os.open(path, cls.DIR)
        except OSError as exc:
            if exc.errno in (getattr(__import__("errno"), "ELOOP", -1), getattr(__import__("errno"), "EMLINK", -1)):
                raise Changed("a link") from None
            raise

    @staticmethod
    def identity(fd: int) -> tuple[int, int]:
        found = os.fstat(fd)
        return found.st_dev, found.st_ino

    @staticmethod
    def mkdir_at(fd: int, name: str) -> bool:
        try:
            os.mkdir(name, 0o700, dir_fd=fd)
            return True
        except FileExistsError:
            return False

    @classmethod
    def open_dir_at(cls, fd: int, name: str, write: bool = True) -> int:
        try:
            return os.open(name, cls.DIR, dir_fd=fd)
        except OSError as exc:
            import errno

            if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
                raise Changed("a link") from None
            raise

    @classmethod
    def create_file_at(cls, fd: int, name: str) -> int:
        return os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | cls.FILE, 0o600, dir_fd=fd)

    @classmethod
    def open_append_at(cls, fd: int, name: str) -> int:
        import errno

        # O_NONBLOCK: a FIFO planted at the name would hold a plain open for writing until someone read it. (ENXIO
        # is what such an open answers with no reader; with one, the type check below refuses it.)
        nonblock = getattr(os, "O_NONBLOCK", 0)
        try:
            opened = os.open(name, os.O_WRONLY | os.O_APPEND | os.O_CREAT | cls.FILE | nonblock, 0o600, dir_fd=fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
                raise Changed(f"{name} is a link") from None
            if exc.errno == errno.ENXIO:
                raise Changed(f"{name} is not a regular file") from None
            raise
        found = os.fstat(opened)
        # One name only: a hard link to a file elsewhere is that file, and an append here would be written there
        # (the commit security review). The folder's own file has one link.
        if not stat.S_ISREG(found.st_mode) or found.st_nlink != 1:
            os.close(opened)
            raise Changed(f"{name} is not a regular file of one name (a link, a device or a pipe is refused)")
        if nonblock:
            os.set_blocking(opened, True)
        return opened

    @classmethod
    def open_read_at(cls, fd: int, name: str) -> int:
        opened = os.open(name, os.O_RDONLY | cls.FILE | getattr(os, "O_NONBLOCK", 0), dir_fd=fd)
        if not stat.S_ISREG(os.fstat(opened).st_mode):
            os.close(opened)
            raise OSError(errno.ELOOP, "not a regular file", name)
        return opened

    @staticmethod
    def size_at(fd: int, name: str) -> int | None:
        try:
            found = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(found.st_mode):
            raise Changed(f"{name} is a link or not a regular file")
        return found.st_size

    @staticmethod
    def kind_at(fd: int, name: str) -> str | None:
        try:
            found = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return None
        return ("link" if stat.S_ISLNK(found.st_mode) else "dir" if stat.S_ISDIR(found.st_mode)
                else "file" if stat.S_ISREG(found.st_mode) else "other")

    @staticmethod
    def unlink_at(fd: int, name: str) -> None:
        os.unlink(name, dir_fd=fd)

    @staticmethod
    def close_dir(fd: int) -> None:
        os.close(fd)
