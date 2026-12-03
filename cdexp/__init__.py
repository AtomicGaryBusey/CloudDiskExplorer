"""Cloud Disk Explorer: browse and extract files from Azure, AWS and Google Cloud VM disk snapshots."""

__version__ = "0.1.1.dev0"

import os as _os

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
