"""macOS refuses a program files that its user may read, where its privacy settings do not allow the program: the Desktop,
Documents and Downloads folders, removable and network volumes, other apps' data. The system's own words for it are
"Operation not permitted" (EPERM), which name neither the cause nor the way out. The file's own permissions give another
error, "Permission denied" (EACCES)."""

from __future__ import annotations

import errno
import sys

WAY_OUT = ("Operation not permitted (macOS refused it, most likely by its privacy settings and not the file's own permissions: "
           "allow the app that cdexp runs in, such as Terminal, under System Settings > Privacy & Security > Files & Folders "
           "or Full Disk Access, then quit that app and start it again)")


def explained(exc: OSError) -> OSError:
    """`exc`, or on a Mac an error of the same kind that says what most likely refused the file and what to do."""
    if sys.platform != "darwin" or exc.errno != errno.EPERM:
        return exc
    return PermissionError(errno.EPERM, WAY_OUT, exc.filename)
