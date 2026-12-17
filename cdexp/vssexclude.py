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
    """When `row`, a deleted entry on a shadow copy (LABEL@vssN) of an NTFS volume, has the records of a file Windows
    removed from that shadow copy as it made it: the two records' values, and what they are consistent with. None
    otherwise, or when the volume it is a copy of cannot be read. The values are on-disk ones: the text is said as an
    inference, and no caller drops another note on it."""
    volume = getattr(session, "volume", None)
    label = getattr(volume, "label", None) or ""
    if "@vss" not in label or not row["deleted"] or row["ref"] is None:
        return None
    base_label = label.partition("@vss")[0]
    try:
        number = int(row["ref"]) & 0xFFFFFFFFFFFF
        snapshot = getattr(volume.fs, "ntfs", volume.fs).mft.get(number).header
        # opened once a session: each failed database's reader calls this (the engineering review's D-445)
        opened = getattr(session, "_vss_bases", None)
        if opened is None:
            opened = {}
            try:
                session._vss_bases = opened
            except AttributeError:
                pass
        base = opened.get(base_label)
        if base is None:
            base = opened[base_label] = get_volume(session.disk, base_label, keys=getattr(session, "keys", None))
        today = getattr(base.fs, "ntfs", base.fs).mft.get(number).header
    except Exception:          # not NTFS, a record that cannot be read: nothing shown either way
        return None
    # the number after today's, as NTFS counts: past 0xFFFF it goes to 1, not 0 (the engineering review's D-445)
    if snapshot.Flags & 1 or not today.Flags & 1 or snapshot.SequenceNumber != today.SequenceNumber % 0xFFFF + 1:
        return None
    # An inference from two on-disk values, which a crafted image can set: said as one, with the values, and never
    # used to leave out another note (the commit security review of 9928d11)
    return (f"its MFT record is free in this shadow copy with sequence {snapshot.SequenceNumber}, and in use on volume "
            f"{base_label} with sequence {today.SequenceNumber}. NTFS raises the number only when it frees a record, so "
            f"this is consistent with Windows having removed the file from the shadow copy as it made it (as it does "
            f"for the files FilesNotToSnapshot names, Outlook's .ost by default, and those a writer excludes); the "
            f"copy would then not hold its contents. The file on volume {base_label}, as it is today, may be readable")
