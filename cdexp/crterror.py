"""The Windows error behind an errno: the C runtime (FileIO, os.read, msvcrt) maps the error of a failed call to an errno,
many to one, and keeps the number itself only in _doserrno. Used where the errno does not say enough: a failed read
(blob.LocalDisk) and a lock that was not given (proclock)."""


def _doserrno():
    """Windows: the C runtime's errno function for the Windows error of its last failed call on this thread (None
    where there is none to ask). Looked up once, before any call, so that asking it after a failure calls nothing else
    of the C runtime first."""
    global _DOSERRNO
    if _DOSERRNO is False:
        try:
            import ctypes

            function = ctypes.CDLL("ucrtbase").__doserrno
            function.restype = ctypes.POINTER(ctypes.c_ulong)
            _DOSERRNO = function
        except (OSError, AttributeError):
            _DOSERRNO = None
    return _DOSERRNO


_DOSERRNO = False


def cleared():
    """The number cleared, before a call: a function that gives the one the call left, asked at once after it failed; 0
    where there is none. The number is that of the last call that failed in the C runtime, whenever that was, so it is
    cleared first: an error made elsewhere has none, and with the 2 of a file not found earlier a source that did not
    answer was "file not found"."""
    found = _doserrno()
    if found is None:
        return lambda: 0
    found()[0] = 0
    return lambda: found()[0]
