"""Cloud Disk Explorer: browse and extract files from Azure, AWS and Google Cloud VM disk snapshots."""

__version__ = "0.1.1.dev0"

import os as _os
import sys as _sys


def _openssl_loads_from_the_package() -> None:
    """In the Windows package, OpenSSL (Python's) looks for providers and engines named without a path in the
    package's own folder. The folder built into it has no drive letter: it is on the current drive, where another
    user of the computer, or the evidence, may have put one. OpenSSL reads its configuration once, when _hashlib is
    imported; the two variables are then taken out again, since az, aws and gcloud, which inherit them, have their own
    OpenSSL. A value the user set (which the launcher leaves only with CDEXP_KEEP_OPENSSL_CONF=1) is kept."""
    folder = _os.path.dirname(_sys.executable or "")
    if _sys.platform != "win32" or not _os.path.exists(_os.path.join(folder, "..", "bin", "cdexp.exe")):
        return
    ours = [name for name in ("OPENSSL_MODULES", "OPENSSL_ENGINES") if name not in _os.environ]
    for name in ours:
        _os.environ[name] = _os.path.join(folder, "DLLs")
    import _hashlib  # noqa: F401

    for name in ours:
        del _os.environ[name]


_openssl_loads_from_the_package()       # first: before anything imports hashlib or ssl

# dissect.util reads in blocks of this size, fixed when it is first imported, from Python's io.DEFAULT_BUFFER_SIZE
# unless this names one: 8 KiB up to Python 3.13, 128 KiB from 3.14. With 128 KiB one damaged 32 KiB EWF chunk hid
# every file in its 128 KiB window (a floppy's FAT, so a whole folder), and dissect.evidence read past an image's
# last segment (found by the Linux ARM64 session on Python 3.14, 2026-12-03). Pinned to 8 KiB, so what is read of
# damaged evidence does not depend on the Python version; a value the examiner set is kept.
_os.environ.setdefault("DISSECT_STREAM_BUFFER_SIZE", "8192")


def _patch_cstruct() -> None:
    # Before any structure is read, in any thread (cstructfix.py: dissect.cstruct's expression evaluator shares its
    # working lists between threads, which lost event-log records when two jobs decoded at once)
    try:
        from . import cstructfix

        cstructfix.patch()
    except ImportError:     # dissect.cstruct laid out otherwise: nothing to patch
        pass


_patch_cstruct()
