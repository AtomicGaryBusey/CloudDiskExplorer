# Finding: dissect.ntfs drops attributes near the end of full MFT records

**Status:** worked around in `azvhd/ntfsfix.py`. Reported upstream as [fox-it/dissect.ntfs#60](https://github.com/fox-it/dissect.ntfs/issues/60).
**Affects:** dissect.ntfs as installed here.
**Impact:** an attribute that starts in the last 72 bytes of an MFT record silently disappears. A
file's `$DATA` can vanish, so the file looks like it has no contents, and other attributes such as
names and streams can be lost the same way.

## Cause

`AttributeHeader.__init__` parses `_ATTRIBUTE_RECORD_HEADER` (72 bytes, the size of a non-resident
header) at every attribute offset. A resident attribute's header is only 24 bytes. When a resident
attribute starts within 72 bytes of the end of the record buffer, the parse runs off the end and
raises `EOFError`. `MftRecord.attributes` treats `EOFError` as the end of the attribute list, so
the remaining attributes are dropped without an error.

## How it was found

On an ntfs-3g volume, one file had 1,101 names (hard links), which filled its base record. Its
resident `$DATA` (4 bytes) sat at offset 960 of the 1,024-byte record, just before the end marker
at 992. dissect listed `STANDARD_INFORMATION`, `ATTRIBUTE_LIST`, `FILE_NAME` and
`SECURITY_DESCRIPTOR`, but no `DATA`, so the file appeared to have no contents. Every one of its
1,101 names read as empty. Cloud Disk Explorer's own MFT parser, which reads each header field by field, found
the `$DATA` attribute.

## Fix

Pad the header read with zeros when fewer than 72 bytes remain. For a resident attribute, the
fields beyond the 24-byte header are never used. A genuinely truncated record still fails on the
record-length checks.

## Lesson

Never turn "the parser says there's no data" into "the file is empty". Cloud Disk Explorer now raises an error
when its own MFT parse found data that the content reader can't see. It writes an empty file only
when both agree that there is no data.
