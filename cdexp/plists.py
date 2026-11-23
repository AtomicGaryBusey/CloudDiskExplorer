"""One loader for every property list read from evidence.

plistlib's XML parser and its expat handlers refer to each other (`_PlistParser.parse` keeps the expat parser, whose
handlers are its own bound methods), so every value a parse made stays in memory until the cycle collector runs. A
plist of strings allocates almost nothing the collector counts, so nothing prompts it: thirty 4 MiB XML plists held
274 MiB after they were parsed, on the collector's own schedule (measured 2026-11-22; the commit security reviews of
0c1b764a and 557c30b7 found it in macsys first). After an XML plist larger than COLLECT_OVER, `loads` collects at
once, on failure as well as success. A binary plist's parser has no such cycle and is left alone.
"""

from __future__ import annotations

import gc
import plistlib

COLLECT_OVER = 256 << 10        # an XML plist larger than this has its parser's reference cycle collected after it


def loads(raw: bytes):
    """plistlib.loads, with what a large XML plist's parser held freed before it returns or raises."""
    if len(raw) <= COLLECT_OVER or bytes(raw[:8]).startswith(b"bplist"):
        return plistlib.loads(raw)
    failed = None
    try:
        value = plistlib.loads(raw)
    except Exception as exc:
        # The traceback holds the parser's frames, and through them all it parsed: dropped before the collection.
        failed = exc.with_traceback(None)
    gc.collect()
    if failed is not None:
        raise failed
    return value
