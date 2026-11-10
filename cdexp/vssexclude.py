"""Files Windows removed from a shadow copy when it made it.

While a shadow copy is being made, Windows deletes from it the files its writers exclude: the ones the registry's
SYSTEM\\CurrentControlSet\\Control\\BackupRestore\\FilesNotToSnapshot names (Outlook's `.ost` files and Remote
Assistance's `RAC` data by default), and others a writer excludes itself. On the CFReDS 2015 Data Leakage PC, Windows
Search's own files (Windows.edb, MSS.log, its CiFiles) were removed from its one shadow copy too, though that key does
not name them: which writer excluded them was not checked.

Such a file is a deleted entry in the shadow copy, its clusters free, so what the copy holds of it is not its contents:
the reader fails or reads zeros ("unsupported index node type: 0x00" from libpff, "no SystemIndex_0A table" from ESE,
on that image's 1@vss1; the cdexp MCP server's round r1109). It can be told apart from a file deleted before the
snapshot: the same MFT record is in use on the volume today with a sequence number one lower than the shadow copy's
freed record. NTFS raises a record's sequence number when it frees it and never lowers it, so the freeing happened in
the shadow copy only. A record freed before the snapshot and used again since has a sequence number at least as high
today.
"""

from __future__ import annotations

from .disk import get_volume


def removed_from_snapshot(session, row) -> str | None:
    """When `row`, a deleted entry on a shadow copy (LABEL@vssN) of an NTFS volume, is a file Windows removed from that
    shadow copy as it made it: why it cannot be read there, and where to read it. None otherwise, or when the volume it
    is a copy of cannot be read."""
    volume = getattr(session, "volume", None)
    label = getattr(volume, "label", None) or ""
    if "@vss" not in label or not row["deleted"] or row["ref"] is None:
        return None
    base_label = label.partition("@vss")[0]
    try:
        number = int(row["ref"]) & 0xFFFFFFFFFFFF
        snapshot = getattr(volume.fs, "ntfs", volume.fs).mft.get(number).header
        base = get_volume(session.disk, base_label, keys=getattr(session, "keys", None))
        today = getattr(base.fs, "ntfs", base.fs).mft.get(number).header
    except Exception:          # not NTFS, a record that cannot be read: nothing shown either way
        return None
    if snapshot.Flags & 1 or not today.Flags & 1 or snapshot.SequenceNumber != today.SequenceNumber + 1:
        return None
    return (f"Windows removed this file from the shadow copy when it made it (as it does for the files "
            f"FilesNotToSnapshot names, Outlook's .ost by default, and those a writer excludes), so the copy does not "
            f"hold its contents: its MFT record is free there with sequence {snapshot.SequenceNumber}, and in use on "
            f"volume {base_label} with {today.SequenceNumber}, and NTFS raises it only when it frees a record. Read the "
            f"file on volume {base_label}, as it is today")
