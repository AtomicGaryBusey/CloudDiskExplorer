"""Workaround for a dissect.ntfs bug: attributes near the end of an MFT record are dropped.

Reported upstream as fox-it/dissect.ntfs#60.

`AttributeHeader` always reads 72 bytes (the size of a non-resident attribute header), even for a
resident attribute whose header is 24 bytes. When an attribute starts in the last 72 bytes of a
record, that read hits the end of the record and raises EOFError, which `MftRecord.attributes`
treats as "no more attributes": the attribute silently disappears. Found on a file with 1,101 hard
links whose resident $DATA sat at offset 960 of a 1,024-byte record; dissect reported the file as
having no data.

`patch()` pads the header read with zeros when fewer than 72 bytes remain. Fields beyond the real
header are never used for resident attributes, and a genuinely truncated record still fails on the
record length checks.
"""

from __future__ import annotations

import io

_patched = False


def patch() -> None:
    global _patched
    if _patched:
        return
    from .names import patch_wchar

    patch_wchar()  # names with lone UTF-16 surrogates (names.py)
    from dissect.ntfs import attr
    from dissect.ntfs.c_ntfs import c_ntfs

    size = len(c_ntfs._ATTRIBUTE_RECORD_HEADER)

    def __init__(self, fh, offset: int, record=None):
        self.fh = fh
        self.offset = offset
        self.record = record
        fh.seek(offset)
        raw = fh.read(size)
        if len(raw) < 16:  # not even the common header: a real end of data
            raise EOFError
        self.header = c_ntfs._ATTRIBUTE_RECORD_HEADER(io.BytesIO(raw.ljust(size, b"\x00")))

    attr.AttributeHeader.__init__ = __init__
    _patched = True
