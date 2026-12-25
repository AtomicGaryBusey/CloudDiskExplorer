"""VMFS (VMware's VMFS5 and VMFS6, the datastore file system an ESXi host puts its virtual machines on), read
through ``dissect.vmfs``: the files and folders of the datastore, their times, mode and contents. A datastore holds
the VM files, so the forensically interesting contents are the VMDKs (``*-flat.vmdk`` and their descriptors), which
this lists and whose bytes it reads; opening a VMDK found here as a nested disk is a separate step (and a follow-up
to do it automatically).

VMFS sits on VMware's own logical-volume manager; ``dissect.vmfs.lvm`` parses that first, then ``dissect.vmfs.VMFS``
the file system on the volume it exposes. v1 reads a single-device datastore (``LVM(fh).volumes[0]``); a datastore
spanned across several devices is a follow-up (see TODO.md). cdexp adapts dissect.vmfs to the reader interface
``index._build_optical`` and ``files.open_entry`` share (``entries()``, ``entry(ref)``, ``open(entry)``). ``ref`` is
the descriptor's on-disk address, which dissect.vmfs derives, so it is unique per descriptor and a read never
returns another file's bytes.
"""

from __future__ import annotations

import datetime
import io
import lzma
import struct
import zlib
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from dissect.vmfs import lvm, vmfs
from dissect.vmfs.c_vmfs import FS3_ZeroLevelAddrType
from dissect.vmfs.exception import Error as _DissectVmfsError

from .names import escape_component
from .unread import reason, unanswered

if TYPE_CHECKING:
    from typing import BinaryIO

LVM_HEADER_OFFSET = 0x100000     # VMware's LVM device header sits 1 MiB into the volume
MAGIC = 0xC001D00D               # its little-endian magic there
MAX_ENTRIES = 10_000_000
MAX_DEPTH = 256
MAX_RUN_BLOCKS = 65_536        # a file's blocks resolved for its place on the volume (64 GiB at 1 MiB blocks)
MAX_LINK = 4096               # a symlink target longer than this (a crafted image) is not read into memory

_READ_ERRORS = (_DissectVmfsError, NotImplementedError, OSError, ValueError, struct.error, EOFError, IndexError,
                KeyError, zlib.error, lzma.LZMAError)


class VmfsError(Exception):
    pass


@dataclass
class Entry:
    path: str
    name: str
    kind: str                     # file | dir | symlink | other
    size: int
    ref: int = 0                  # the descriptor's on-disk address
    runs: list = field(default_factory=list)
    btime: int | None = None
    mtime: int | None = None
    ctime: int | None = None
    atime: int | None = None
    link: str | None = None
    attributes: int | None = None  # the POSIX mode
    uid: int | None = None
    gid: int | None = None


def is_vmfs(fh: BinaryIO) -> bool:
    """True if VMware's LVM magic is at 1 MiB into the volume (the start of both VMFS5 and VMFS6 datastores)."""
    try:
        fh.seek(LVM_HEADER_OFFSET)
        return int.from_bytes(fh.read(4), "little") == MAGIC
    except (OSError, ValueError):
        return False


def _ns(when) -> int | None:
    if isinstance(when, datetime.datetime):
        return int(when.timestamp() * 1_000_000_000)
    if isinstance(when, (int, float)):
        return int(when) * 1_000_000_000
    return None


class VmfsFS:
    tells_no_answer = True      # `unreadable` has an unread.NoAnswer for what the source did not answer for

    def __init__(self, fh: BinaryIO):
        self.problems: list[str] = []
        self.unreadable: dict[str, str] = {}
        try:
            fh.seek(0)
            self._fh = fh
            self.run_unit = 512                     # files.open_entry: runs in 512-byte units from the volume's start
            volumes = lvm.LVM(fh).volumes
            if not volumes:
                raise VmfsError("no VMFS volume in the VMware LVM")
            if len(volumes) > 1:
                self.problems.append(f"the VMware LVM has {len(volumes)} volumes; only the first is read")
            self.fs = vmfs.VMFS(volumes[0].open())
            root = self.fs.get("/")
            self.root_entry = Entry("/", "", "dir", 0, root.address, mtime=_ns(root.mtime), ctime=_ns(root.ctime),
                                    atime=_ns(root.atime), attributes=root.mode)
        except _READ_ERRORS as exc:
            raise VmfsError(str(exc)) from exc
        self._root_fd = root
        self._by_ref: dict[int, Entry] = {root.address: self.root_entry}
        self._fds: dict[int, object] = {root.address: root}
        self._entries: list[Entry] | None = None

    def describe(self) -> str:
        version = "VMFS6" if self.fs.is_vmfs6 else "VMFS5"
        label = getattr(self.fs, "label", None)
        return f"{version} file system" + (f" (datastore {label!r})" if label else "")

    @staticmethod
    def _kind(fd) -> str:
        if fd.is_dir():
            return "dir"
        if fd.is_symlink():
            return "symlink"
        if fd.is_file():
            return "file"
        return "other"

    def _link(self, fd, path: str) -> str | None:
        """A symlink's target, read only if its length is within MAX_LINK (so a crafted huge target is not read)."""
        if (fd.size or 0) > MAX_LINK:
            self.problems.append(f"{path}: symlink target is {fd.size} bytes (over {MAX_LINK}); not read")
            return None
        return fd.link

    def entries(self) -> list[Entry]:
        if self._entries is not None:
            return self._entries
        out: list[Entry] = []
        walked: set[int] = {self._root_fd.address}
        stack: list[tuple[str, object, int]] = [("", self._root_fd, 0)]
        count = 0
        while stack:
            parent_path, fd, depth = stack.pop()
            try:
                listing = fd.listdir()
            except _READ_ERRORS as exc:
                self.unreadable[parent_path or "/"] = reason(exc)
                self.problems.append(f"{parent_path or '/'}: not listed ({exc})")
                continue
            for name, dirent in listing.items():
                if name in (".", ".."):
                    continue
                text = escape_component(name)
                path = f"{parent_path}/{text}"
                try:
                    child = dirent.fd
                    kind = self._kind(child)
                    ref = child.address
                    entry = Entry(path, text, kind, 0 if kind == "dir" else (child.size or 0), ref,
                                  mtime=_ns(child.mtime), ctime=_ns(child.ctime), atime=_ns(child.atime),
                                  link=self._link(child, path) if kind == "symlink" else None, attributes=child.mode)
                except _READ_ERRORS as exc:
                    self.problems.append(f"{path}: not read ({exc})")
                    if unanswered(exc) is not None:         # it may be a folder
                        self.unreadable[path] = reason(exc)
                    # a reference that cannot clash with a real descriptor address, registered with no descriptor so
                    # open() raises rather than returning some other file's bytes
                    stand_ref = -(len(out) + 1)
                    stand = Entry(path, text, "other", 0, stand_ref)
                    out.append(stand)
                    self._by_ref[stand_ref] = stand
                    continue
                out.append(entry)
                self._by_ref.setdefault(entry.ref, entry)
                self._fds.setdefault(entry.ref, child)
                count += 1
                if count > MAX_ENTRIES:
                    self.problems.append(f"more than {MAX_ENTRIES} entries: the rest are not listed")
                    self._entries = out
                    return out
                if kind == "dir":
                    if ref in walked:
                        self.problems.append(f"{path}: a directory already walked at this address; listed but not "
                                             f"descended (a cycle in the image)")
                    elif depth >= MAX_DEPTH:
                        self.problems.append(f"{path}: directories nested deeper than {MAX_DEPTH}; not descended")
                    else:
                        walked.add(ref)
                        stack.append((path, child, depth + 1))
        self._entries = out
        return out

    def entry(self, ref: int) -> Entry:
        if self._entries is None:
            self.entries()
        found = self._by_ref.get(ref)
        if found is None:
            raise VmfsError(f"no descriptor {ref} in the VMFS tree")
        return found

    def open(self, entry: Entry):
        if entry.kind == "dir":
            return io.BytesIO(b"")
        if entry.kind == "symlink":
            return io.BytesIO((entry.link or "").encode("utf-8", "surrogateescape"))
        if self._entries is None:
            self.entries()
        fd = self._fds.get(entry.ref)
        if fd is None:
            raise VmfsError(f"no descriptor {entry.ref} in the VMFS tree")
        try:
            stream = fd.open()
        except _READ_ERRORS as exc:
            raise VmfsError(str(exc)) from exc
        entry.runs = self._runs(fd)
        return _Reader(stream)

    def _runs(self, fd) -> list:
        """Where a file's data lies on this volume, as (byte offset or None, length) in its order, for
        files.open_entry (allocated, owner, nonzero-map --live: none on VMFS before 2026-11-20). Each of the file's
        blocks is resolved as dissect.vmfs reads it (_resolve_offset); a block to be zeroed (TBZ) or not allocated
        reads as zeros and is a hole, as its BlockStream reads it. The VMFS offset is mapped to this volume through
        the LVM's extents. [] where that cannot be done exactly: data inside the descriptor (resident), an extent on
        another device, a raw device mapping, or more than MAX_RUN_BLOCKS blocks (each would be resolved on every
        open of the file: a large flat VMDK's runs are not given)."""
        try:
            size, block = fd.size or 0, fd.block_size
            if not size or not block or -(-size // block) > MAX_RUN_BLOCKS:
                return []
            if fd.zla == FS3_ZeroLevelAddrType.FILE_DESCRIPTOR_RESIDENT or fd.is_rdm():
                return []
            extents = getattr(self.fs.fh, "runs", None)       # the LVM volume's (logical, physical, size, device)
            if not extents:
                return []
            out = []
            for at in range(0, size, block):
                take = min(block, size - at)
                place, tbz = fd._resolve_offset(at)
                if tbz:
                    where = None
                else:
                    where = None
                    for logical, physical, length, device in extents:
                        if logical <= place and place + take <= logical + length:
                            if getattr(device, "fh", None) is not getattr(self, "_fh", None):
                                return []           # on another device of the LVM
                            where = physical + place - logical
                            break
                    else:
                        return []                   # across an extent boundary, or outside the LVM's extents
                if out and (out[-1][0] is None) == (where is None) and (
                        where is None or out[-1][0] + out[-1][1] == where):
                    out[-1] = (out[-1][0], out[-1][1] + take)
                else:
                    out.append((where, take))
            return out
        except (*_READ_ERRORS, AttributeError, TypeError):
            return []           # where the file is, not its contents: never a reason the read fails


class _Reader(io.RawIOBase):
    """Wraps dissect.vmfs's file stream so a read error on a damaged descriptor surfaces as VmfsError (the reader
    family's contract), caught by callers as ContentsUnavailable, not a raw error."""

    def __init__(self, inner):
        self._inner = inner

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._inner.tell()

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        try:
            return self._inner.seek(offset, whence)
        except _READ_ERRORS as exc:
            raise VmfsError(str(exc)) from exc

    def read(self, size: int = -1) -> bytes:
        try:
            return self._inner.read(size)
        except _READ_ERRORS as exc:
            raise VmfsError(str(exc)) from exc

    def readinto(self, buffer) -> int:
        try:
            data = self._inner.read(len(buffer))
        except _READ_ERRORS as exc:
            raise VmfsError(str(exc)) from exc
        buffer[: len(data)] = data
        return len(data)
