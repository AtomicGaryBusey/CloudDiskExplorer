"""What Linux's overlayfs leaves in the upper layer of a container: here, the files that are metadata only.

With `metacopy` on, a change of a file's owner, mode or times copies only its metadata up: the file in the upper layer has
its full size and no block, and the attribute `overlay.metacopy` in the namespace `trusted.` (`user.` where the overlay was mounted with
`userxattr`). Its contents stay in a lower layer. Read as any file with a hole, it gave zeros up to its size, and
those have a hash too, of contents that never were. So it is refused (files.open_entry).

An image of composefs is an EROFS volume of such files alone: their contents are in a store of files named by their digests.

The attribute alone refuses nothing: anyone who can write to the disk can set it, and it must hide no byte that is there. The file must have
no block at all, by what its own inode says: none written, none only reserved, and no contents in the inode itself. Where such a file's attributes cannot be read, it is read,
and that is said beside its hash (not_known_said)."""

from __future__ import annotations

import struct

from . import xattrs

EXT4_EXTENTS, EXT4_INLINE_DATA = 0x80000, 0x10000000
EXTENT_MAGIC = 0xF30A
UNSURE = "cdexp_unsure_of"      # a volume's own set of the inodes that not_known_said speaks of


def _none_ext(node) -> bool:
    flags, own = node.inode.i_flags, bytes(node.inode.i_block)
    if flags & EXT4_INLINE_DATA:
        return False
    if flags & EXT4_EXTENTS:
        magic, entries, _most, depth = struct.unpack_from("<4H", own)
        return magic == EXTENT_MAGIC and not entries and not depth
    return not any(own)


def _none_xfs(node) -> bool:
    return int(node.inode.di_format) == 2 and node.data_extents == 0       # 2: the inode lists its extents itself


def why_not_read(volume, entry, runs, node=None) -> str | None:
    """Why an entry's contents are not to be read, or None. `runs`: the places of its data, None for a hole; `node`: its inode as the
    ext and XFS reader has it. A file with a place, as nearly all have, is told by its first run and costs no read."""
    if any(place is not None for place, _ in runs) or entry["kind"] != "file" or not entry["size"] or entry["ref"] is None:
        return None
    none = (_none_ext(node) if volume.fs_type == "ext" else _none_xfs(node) if volume.fs_type == "xfs" else
            volume.fs.no_block(entry["ref"]))
    if not none:
        return None
    found, problems = xattrs.of_entry(volume, entry["ref"], xattrs.Pass(volume, xattrs.is_metacopy, values=False))
    if not found:
        if problems:
            volume.__dict__.setdefault(UNSURE, set()).add(entry["ref"])
        return None
    return (f"its contents are not in it: overlayfs marks it as metadata only ({found[0]['name']}), and no block of the disk is "
            "recorded for it. They are in a lower layer of the overlay, if they are anywhere")


def not_known_said(volume, entry) -> str:
    """Of a file that was opened: that it has no block, and that the attributes which would say why could not all be read. It
    is read, as a hole is; so its zeros, and their hash, may not be its contents. "" for any other file."""
    if entry["ref"] is None or entry["ref"] not in getattr(volume, UNSURE, ()):
        return ""
    return ("it has no block, and its attributes could not all be read: whether its contents are elsewhere (in a lower layer of an "
            "overlay) is not known, and it is read as zeros")
