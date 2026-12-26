"""Windows: a child process that ends when this one does, however this one ends (a job object with
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: the system closes a dead process's handles, and the last one of a job ends what is in
it)."""

from __future__ import annotations

import ctypes
import subprocess
import sys
from ctypes import wintypes

KILL_ON_JOB_CLOSE = 0x2000
EXTENDED_LIMITS = 9         # JobObjectExtendedLimitInformation


class _Basic(ctypes.Structure):
    _fields_ = [("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64), ("flags", ctypes.c_uint32),
                ("least_set", ctypes.c_size_t), ("most_set", ctypes.c_size_t), ("active", ctypes.c_uint32),
                ("affinity", ctypes.c_size_t), ("priority", ctypes.c_uint32), ("scheduling", ctypes.c_uint32)]


class _Extended(ctypes.Structure):
    _fields_ = [("basic", _Basic), ("io", ctypes.c_uint64 * 6), ("process_memory", ctypes.c_size_t),
                ("job_memory", ctypes.c_size_t), ("peak_process", ctypes.c_size_t), ("peak_job", ctypes.c_size_t)]


class Tied:
    """Holds the process `handle` in a job of its own. OSError when Windows refuses."""

    def __init__(self, handle: int):
        api = ctypes.WinDLL("kernel32", use_last_error=True)
        api.CreateJobObjectW.restype = wintypes.HANDLE
        api.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        api.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        api.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        api.CloseHandle.argtypes = [wintypes.HANDLE]
        self._api, self._job = api, api.CreateJobObjectW(None, None)
        if not self._job:
            raise ctypes.WinError(ctypes.get_last_error())
        limits = _Extended()
        limits.basic.flags = KILL_ON_JOB_CLOSE
        if not (api.SetInformationJobObject(self._job, EXTENDED_LIMITS, ctypes.byref(limits), ctypes.sizeof(limits))
                and api.AssignProcessToJobObject(self._job, handle)):
            error = ctypes.WinError(ctypes.get_last_error())
            self.close()
            raise error

    def close(self) -> None:
        """Ends the process too."""
        job, self._job = self._job, None
        if job:
            self._api.CloseHandle(job)


def tie(process: subprocess.Popen) -> Tied | None:
    """`process` ends with this one on Windows; elsewhere nothing is done (None)."""
    return Tied(int(process._handle)) if sys.platform == "win32" else None
