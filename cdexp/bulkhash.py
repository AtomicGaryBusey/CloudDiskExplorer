"""The hashes of much data (whole disks, files, exports, manifests), by the faster of two implementations.

Everywhere but on Windows ARM64 this is `hashlib`, unchanged: md5(), sha1(), sha256(), sha384(), sha512() and new()
return hashlib's own objects. On Windows ARM64 the OpenSSL in Python can be far slower than the processor (SHA-256 at
122 MB/s in uv's CPython and 413 in python.org's, against 1,838 for Windows' own; docs/strategy/packaged-builds.md), so
there each algorithm is computed by Windows' CNG (bcrypt.dll) where that is clearly faster than this Python's hashlib.
The two are compared once per algorithm, at its first use, on the same data: a digest that differs, or any error of
CNG's, and hashlib is used, which `cdexp doctor` says. CDEXP_HASHLIB=1 uses hashlib for everything, so a result can be
repeated both ways: the digests are the same.

Once a hash has begun it is never moved to the other implementation: an error of CNG's in the middle raises
BulkHashError, and that object then gives no digest at all, never one of part of the data.

Small data in memory (names, keys, records) stays with hashlib where it is used: the call into Windows costs more there
than it saves."""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import os
import sys
import sysconfig
import threading
import time
from typing import NamedTuple

# name -> (CNG's pseudo-handle for the algorithm (bcrypt.h, Windows 10 and later), digest bytes, block bytes)
ALGORITHMS = {"md5": (0x21, 16, 64), "sha1": (0x31, 20, 64), "sha256": (0x41, 32, 64), "sha384": (0x51, 48, 128),
              "sha512": (0x61, 64, 128)}
PIECE = 1 << 30             # the most bytes given to CNG in one call (its length is a 32-bit number)
PROBE = 1 << 18             # bytes hashed by each implementation, three times, to see which is faster
FASTER = 1.5                # CNG is used where it is at least this many times as fast
SYSTEM32 = 0x800            # LOAD_LIBRARY_SEARCH_SYSTEM32: Windows' own bcrypt.dll and no other


class BulkHashError(RuntimeError):
    """Windows could not go on with a hash. Not an OSError: those are read as evidence that could not be read."""


def _load():
    """bcrypt.dll's functions, typed. A foreign call through ctypes releases the GIL."""
    dll = ctypes.WinDLL("bcrypt.dll", winmode=SYSTEM32)
    pointer, ulong = ctypes.c_void_p, ctypes.c_ulong
    for name, arguments in (("BCryptCreateHash", (pointer, ctypes.POINTER(pointer), pointer, ulong, pointer, ulong, ulong)),
                            ("BCryptHashData", (pointer, pointer, ulong, ulong)),
                            ("BCryptFinishHash", (pointer, pointer, ulong, ulong)),
                            ("BCryptDuplicateHash", (pointer, ctypes.POINTER(pointer), pointer, ulong, ulong)),
                            ("BCryptDestroyHash", (pointer,))):
        function = getattr(dll, name)
        function.argtypes, function.restype = arguments, ctypes.c_long
    return dll


_dll = None


def _bcrypt():
    global _dll
    if _dll is None:
        _dll = _load()
    return _dll


def _checked(status: int, what: str) -> None:
    if status != 0:         # NTSTATUS: these five give 0 or an error
        raise BulkHashError(f"Windows could not {what} (bcrypt.dll, status 0x{status & 0xFFFFFFFF:08X})")


class _Buffer(ctypes.Structure):
    """Py_buffer, in the layout of Python's stable ABI (3.11)."""
    _fields_ = [("buf", ctypes.c_void_p), ("obj", ctypes.c_void_p), ("len", ctypes.c_ssize_t),
                ("itemsize", ctypes.c_ssize_t), ("readonly", ctypes.c_int), ("ndim", ctypes.c_int),
                ("format", ctypes.c_char_p), ("shape", ctypes.c_void_p), ("strides", ctypes.c_void_p),
                ("suboffsets", ctypes.c_void_p), ("internal", ctypes.c_void_p)]


@contextlib.contextmanager
def _held(data):
    """(address, bytes) of any bytes-like object, held until the end: it can be neither freed nor resized meanwhile.
    The same request hashlib makes, so the same objects are taken and refused; nothing is copied."""
    buffer = _Buffer()
    ctypes.pythonapi.PyObject_GetBuffer(ctypes.py_object(data), ctypes.byref(buffer), 0)        # PyBUF_SIMPLE
    try:
        yield buffer.buf, buffer.len
    finally:
        ctypes.pythonapi.PyBuffer_Release(ctypes.byref(buffer))


class CngHash:
    """One hash computed by Windows, with hashlib's interface. Safe to use from several threads, as hashlib's are."""

    def __init__(self, name: str, data=b""):
        self._handle = None
        algorithm, self.digest_size, self.block_size = ALGORITHMS[name]
        self.name = name
        self._broken = None
        self._lock = threading.Lock()
        self._api = _bcrypt()
        handle = ctypes.c_void_p()
        _checked(self._api.BCryptCreateHash(algorithm, ctypes.byref(handle), None, 0, None, 0, 0), f"start a {name} hash")
        self._handle = handle
        if data:
            self.update(data)

    def _usable(self) -> None:
        if self._broken:
            raise BulkHashError(f"no digest: {self._broken}")

    def update(self, data) -> None:
        with _held(data) as (address, size), self._lock:
            self._usable()
            try:
                for at in range(0, size, PIECE):
                    _checked(self._api.BCryptHashData(self._handle, address + at, min(PIECE, size - at), 0),
                             f"go on with a {self.name} hash")
            except BaseException as exc:        # a part of the data may be in: nothing more comes from this object
                self._broken = str(exc) or type(exc).__name__
                raise

    def _duplicate(self):
        with self._lock:
            self._usable()
            handle = ctypes.c_void_p()
            _checked(self._api.BCryptDuplicateHash(self._handle, ctypes.byref(handle), None, 0, 0),
                     f"copy a {self.name} hash")
            return handle

    def copy(self) -> CngHash:
        other = object.__new__(CngHash)
        other._handle = None
        other.name, other.digest_size, other.block_size = self.name, self.digest_size, self.block_size
        other._broken, other._lock, other._api = None, threading.Lock(), self._api
        other._handle = self._duplicate()
        return other

    def digest(self) -> bytes:
        ending = self.copy()        # finishing ends a CNG hash: a copy is finished, and this one can go on
        out = ctypes.create_string_buffer(self.digest_size)
        _checked(self._api.BCryptFinishHash(ending._handle, out, self.digest_size, 0), f"finish a {self.name} hash")
        return out.raw

    def hexdigest(self) -> str:
        return self.digest().hex()

    def __del__(self):
        handle, self._handle = getattr(self, "_handle", None), None
        if handle:
            self._api.BCryptDestroyHash(handle)

    def __repr__(self) -> str:
        return f"<{self.name} cdexp.bulkhash.CngHash object>"


# -- which one ----------------------------------------------------------------------------------------------------

class Choice(NamedTuple):
    cng: bool               # Windows' CNG computes it, else hashlib
    why: str
    failed: bool = False    # CNG gave an error or another digest: worth a warning


_chosen: dict[str, Choice] = {}         # algorithm -> what its first use here found
_choosing = threading.Lock()


def offered() -> bool:
    """Whether this is a native Windows ARM64 Python (one built for x64 runs emulated there, and keeps hashlib)."""
    return sys.platform == "win32" and sysconfig.get_platform() == "win-arm64"


def forced() -> bool:
    return os.environ.get("CDEXP_HASHLIB", "") not in ("", "0")


def _seconds(make, data) -> tuple[float, bytes]:
    started = time.perf_counter()
    digest = make()
    digest.update(data)
    found = digest.digest()
    return max(time.perf_counter() - started, 1e-9), found


def _compare(name: str) -> Choice:
    """Which is to compute `name`, from three turns of each on the same data."""
    data = bytes(range(256)) * (PROBE // 256)
    try:
        theirs, ours = [], []
        for _ in range(3):
            slow, expected = _seconds(lambda: hashlib.new(name, usedforsecurity=False), data)
            fast, found = _seconds(lambda: CngHash(name), data)
            if found != expected:
                return Choice(False, "Windows' digest differs from hashlib's", failed=True)
            theirs.append(slow)
            ours.append(fast)
    except (BulkHashError, OSError, AttributeError) as exc:     # AttributeError: a function bcrypt.dll does not have
        return Choice(False, str(exc), failed=True)
    times = min(theirs) / min(ours)
    return Choice(times >= FASTER, f"{times:.1f} times hashlib's speed")


def choice(name: str) -> Choice:
    """Which implementation computes `name` here, and why."""
    if not offered():
        return Choice(False, "hashlib is used on this platform")
    if forced():
        return Choice(False, "CDEXP_HASHLIB is set")
    with _choosing:
        if name not in _chosen:
            _chosen[name] = _compare(name)
        return _chosen[name]


def _failed(name: str, why: str) -> None:
    with _choosing:
        _chosen[name] = Choice(False, why, failed=True)


def new(name: str, data=b"", *, usedforsecurity: bool = True):
    """A hash for much data, as hashlib's `new` makes one. A name CNG is not used for goes to hashlib."""
    if name in ALGORITHMS and choice(name).cng:
        try:
            digest = CngHash(name)
        except BulkHashError as exc:        # nothing hashed yet: hashlib from the start, for this and later ones
            _failed(name, str(exc))
        else:
            if data:
                digest.update(data)
            return digest
    return hashlib.new(name, data, usedforsecurity=usedforsecurity)


def md5(data=b"", *, usedforsecurity: bool = True):
    return new("md5", data, usedforsecurity=usedforsecurity)


def sha1(data=b"", *, usedforsecurity: bool = True):
    return new("sha1", data, usedforsecurity=usedforsecurity)


def sha256(data=b""):
    return new("sha256", data)


def sha384(data=b""):
    return new("sha384", data)


def sha512(data=b""):
    return new("sha512", data)
