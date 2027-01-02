"""What a volume says about itself: labels, serial numbers, identifiers, the software that wrote it and when
(`cdexp volinfo`, the GUI's metadata route).

Read from each file system's own boot sector, superblock or volume descriptors, as their specifications lay them out:

- FAT: the BIOS parameter block and the root directory's volume label entry (Microsoft's FAT specification, "FAT:
  General Overview of On-Disk Format", 1.03); the subtype follows from the cluster count as that document says, not
  from the BPB's type string, which it calls informational only.
- exFAT: the main and backup boot regions and their checksum (Microsoft's exFAT specification, 3.1 to 3.4).
- NTFS: the boot sector, its backup in the volume's last sector, and $Volume's $VOLUME_NAME and $VOLUME_INFORMATION.
- ext2/3/4: the superblock at byte 1024 (the kernel's Documentation/filesystems/ext4, "Super Block").
- XFS: the superblock (XFS Algorithms & Data Structures, "Superblocks").
- UDF: the primary, logical and implementation use volume descriptors and the logical volume integrity descriptor
  (ECMA-167 3/10 and 3/10.10, OSTA UDF 2.60 2.2): the identifiers of the writing software and the last writer.
- ISO 9660: the primary and Joliet volume descriptors (ECMA-119 8.4, 8.5).
- HFS+: the volume header (Apple TN1150); APFS: the volume superblock (Apple File System Reference).

Each reader fills `fields` with what is recorded and `notes` with what disagrees (a hidden-sector count that is not the
partition's place, a backup boot sector that differs, a bad checksum, a dirty flag). Nothing here writes.
"""

from __future__ import annotations

import struct
from datetime import datetime, timedelta, timezone

from .unread import unanswered

MAX_CHAIN = 256
LABEL_WRITTEN_BASIS = ("when the root directory's label entry was last written, by the writer's own clock with no "
                       "zone (not UTC); formatting writes it, so it is often the format's time, but relabelling the "
                       "volume writes it again")          # clusters of a FAT32 root directory read for its label
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
HFS_EPOCH = datetime(1904, 1, 1, tzinfo=timezone.utc)


def read(volume, disk=None) -> dict:
    """{"fs_type", "fields": {key: value}, "notes": [...]} for an opened volume. With `disk`, a volume read at an
    offset (at:OFFSET) also says which listed partitions lie over it, and how much of it they cover."""
    result = {"fs_type": volume.fs_type, "fields": {}, "notes": []}
    if disk is not None and str(volume.label).startswith("at:"):
        _covered_by_partitions(volume, disk, result)
    reader = READERS.get(volume.fs_type)
    if not volume.fs_type and (getattr(volume, "holds", None) or getattr(volume, "trouble", None)):
        # an APFS container or a ZFS pool: what it is, and the labels of the volumes in it
        from .disk import holds_note

        result["fields"]["content"] = volume.description
        result["notes"].append("no file system of its own here" + holds_note(volume))
        return result
    if not volume.fs_type:
        from .disk import describe_swap

        fh = getattr(volume, "fh", None)
        swap = describe_swap(fh) if fh is not None else None
        if swap:
            result["fields"]["content"] = swap
            result["notes"].append(f"no file system: a {swap}; its pages are memory written out, read with `read` "
                                   "or searched with search-bytes")
        else:
            result["notes"].append("no recognized file system here: nothing to read (`read` shows the bytes)")
        return result
    if reader is None:
        result["notes"].append(f"no metadata reader for {volume.fs_type} yet")
        return result
    try:
        reader(volume, result["fields"], result["notes"])
    except Exception as exc:     # a crafted or damaged structure: what was read so far, and why it stopped
        if unanswered(exc) is not None:         # the source did not answer: that says nothing of the volume
            raise
        result["notes"].append(f"stopped reading: {type(exc).__name__}: {exc}")
    return result


def _covered_by_partitions(volume, disk, result: dict) -> None:
    """The partitions the table lists that lie over a volume found at an offset: each one's share of it (the MCP
    server's round r1221: an old FAT at:16384 gave its old free count, and how much of it the current partition had
    written over was worked out from check-disk). Written over or not is not known from this: a partition's
    place is where it may have written, not what it did."""
    from .disk import AT_LABEL, at_place, volumes

    # by its label: a replayed view and a shadow copy have no offset, and an unlocked LUKS volume's is past its header
    start = int(AT_LABEL.fullmatch(at_place(volume.label))[1])
    end = start + volume.size
    over = []
    try:
        listed = [v for v in volumes(disk, detect=False) if v.offset is not None and v.size]
    except Exception:
        return
    for part in listed:
        lo, hi = max(start, part.offset), min(end, part.offset + part.size)
        if lo < hi:
            over.append({"partition": part.label, "from": lo - start, "bytes": hi - lo})
    if not over:
        return
    covered = sum(o["bytes"] for o in over)
    result["fields"]["listed_partitions_over_it"] = over
    result["fields"]["bytes_under_listed_partitions"] = covered
    result["notes"].append(
        f"{covered} of this volume's {volume.size} bytes ({100 * covered / volume.size:.1f}%) lie under "
        f"{len(over)} partition{'s' if len(over) > 1 else ''} the table lists ("
        + ", ".join(f"{o['partition']}: {o['bytes']} bytes from this volume's byte {o['from']}" for o in over)
        + "): where they may have written over it. Which bytes they did write is not known from this (check-disk "
          "and fat-orphans show what is left)")


# -- shared helpers -------------------------------------------------------------------------------

def _at(fh, offset: int, length: int) -> bytes:
    fh.seek(offset)
    return fh.read(length)


def _text(raw: bytes, encoding: str = "latin-1") -> str:
    return raw.decode(encoding, "replace").rstrip("\x00 ")


def _c_text(fields: dict, key: str, raw: bytes, encoding: str = "utf-8") -> None:
    """A C string field (ext's label and last mount point, XFS's label): its text up to the first NUL, and what follows
    that NUL, when anything does, as fields[key + "_residue"]. Writing a shorter value leaves the old one's tail behind
    it ("/\\0arget" from "/target", then "/"): that tail is the earlier value's, evidence kept, not part of this one."""
    head, nul, tail = raw.partition(b"\0")
    fields[key] = _text(head, encoding)
    rest = tail.rstrip(b"\0")
    if nul and rest:
        fields[key + "_residue"] = rest.decode(encoding, "replace")


def _iso(when: datetime | None) -> str | None:
    if when is None:
        return None
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _offset_text(minutes: int) -> str:
    sign = "-" if minutes < 0 else "+"
    return f"{sign}{abs(minutes) // 60:02}:{abs(minutes) % 60:02}"


def _unix(seconds: int) -> str | None:
    return _iso(UNIX_EPOCH + timedelta(seconds=seconds)) if seconds else None


def _place_sectors(volume, sector: int) -> int | None:
    """Where the partition table (or at:OFFSET) puts the volume, in sectors; None for volumes with no disk offset."""
    place = getattr(volume, "place", volume.offset)
    return place // sector if isinstance(place, int) and sector else None


def _hidden_note(volume, hidden: int, sector: int, notes: list) -> None:
    place = _place_sectors(volume, sector)
    if place is not None and hidden != place:
        notes.append(f"the boot sector's hidden sectors ({hidden}) are not where the volume is ({place} sectors of "
                     f"{sector} bytes in): it was formatted elsewhere, copied, or moved (Windows' own boot code "
                     f"uses the field)")


# -- FAT -----------------------------------------------------------------------------------------

def _dos_time(time: int, date: int) -> str | None:
    """A FAT date and time as "YYYY-MM-DD HH:MM:SS" (local, no zone), or None when unset or impossible."""
    if not date:
        return None
    try:
        when = datetime(1980 + (date >> 9), (date >> 5) & 15, date & 31, time >> 11, (time >> 5) & 63,
                        min(59, (time & 31) * 2))
    except ValueError:
        return None
    return when.strftime("%Y-%m-%d %H:%M:%S")


def _fat(volume, fields: dict, notes: list) -> None:
    fh = volume.fh
    encoding = getattr(volume, "name_encoding", None) or "cp437"
    boot = _at(fh, 0, 512)
    bps, spc, reserved, nfats, root_entries, total16, media, fatsz16 = struct.unpack_from("<HBHBHHBH", boot, 11)
    hidden, total32 = struct.unpack_from("<II", boot, 28)
    fatsz = fatsz16 or struct.unpack_from("<I", boot, 36)[0]
    total = total16 or total32
    root_sectors = (root_entries * 32 + bps - 1) // bps if bps else 0
    clusters = (total - (reserved + nfats * fatsz + root_sectors)) // spc if spc else 0
    subtype = "FAT12" if clusters < 4085 else "FAT16" if clusters < 65525 else "FAT32"
    ext = 64 if subtype == "FAT32" else 36       # the extended BPB: after FAT32's own fields
    fields["subtype"] = subtype
    fields["oem_name"] = _text(boot[3:11])
    fields.update(bytes_per_sector=bps, sectors_per_cluster=spc, reserved_sectors=reserved, fats=nfats,
                  sectors_per_fat=fatsz, root_entries=root_entries if subtype != "FAT32" else None,
                  total_sectors=total, clusters=clusters, media=f"0x{media:02x}", hidden_sectors=hidden)
    signature = boot[ext + 2]
    if signature in (0x28, 0x29):
        serial, = struct.unpack_from("<I", boot, ext + 3)
        fields["serial"] = f"{serial >> 16:04X}-{serial & 0xFFFF:04X}"
    if signature == 0x29:
        fields["boot_sector_label"] = _text(boot[ext + 7:ext + 18], encoding)
        fields["boot_sector_label_hex"] = boot[ext + 7:ext + 18].hex(" ")
        fields["type_string"] = _text(boot[ext + 18:ext + 26])
        if fields["type_string"] and fields["type_string"] not in (subtype, "FAT"):
            notes.append(f"the boot sector says {fields['type_string']!r}; by its cluster count ({clusters}) it is "
                         f"{subtype}, which is what every FAT driver reads it as")
    elif signature != 0x28:
        notes.append(f"no extended boot signature (0x{signature:02x}): no serial number or label in the boot sector")
    if boot[510:512] != b"\x55\xaa":
        notes.append("no boot signature 55 AA at the end of the boot sector")
    _hidden_note(volume, hidden, bps, notes)

    data_start = (reserved + nfats * fatsz + root_sectors) * bps
    # Byte offsets in the volume: cluster N starts at data_area_offset + (N - 2) * bytes_per_cluster.
    fields.update(fat_offset=reserved * bps, root_directory_offset=None if subtype == "FAT32" else
                  (reserved + nfats * fatsz) * bps, data_area_offset=data_start, bytes_per_cluster=spc * bps)
    if subtype == "FAT32":
        # BPB_ExtFlags: bit 7 set turns mirroring off, and bits 0-3 then name the one FAT kept current, which cdexp's
        # readers use from 2026-12-03 (fatfix; asked by the MCP server, 2026-11-19)
        ext_flags, = struct.unpack_from("<H", boot, 40)
        mirroring = not ext_flags & 0x80
        fields.update(fat_mirroring=mirroring, active_fat=None if mirroring else ext_flags & 0x0F)
        if not mirroring and ext_flags & 0x0F:
            notes.append(f"FAT mirroring is turned off and FAT {(ext_flags & 0x0F) + 1} is the one kept current: "
                         f"cdexp reads that one (check-volume compares the copies)")
        root_cluster, fsinfo, backup = struct.unpack_from("<IHH", boot, 44)
        fields["root_cluster"] = root_cluster
        chain, seen = [], set()
        cluster = root_cluster
        while 2 <= cluster < 0x0FFFFFF7 and cluster not in seen and len(chain) < MAX_CHAIN:
            seen.add(cluster)
            chain.append(cluster)
            cluster = struct.unpack("<I", _at(fh, reserved * bps + cluster * 4, 4).ljust(4, b"\0"))[0] & 0x0FFFFFFF
        root = b"".join(_at(fh, data_start + (c - 2) * spc * bps, spc * bps) for c in chain)
        if fsinfo and fsinfo != 0xFFFF:
            info = _at(fh, fsinfo * bps, 512)
            if info[:4] == b"RRaA" and info[484:488] == b"rrAa":
                free, next_free = struct.unpack_from("<II", info, 488)
                fields["fsinfo_free_clusters"] = None if free == 0xFFFFFFFF else free
                fields["fsinfo_next_free"] = None if next_free == 0xFFFFFFFF else next_free
                if free != 0xFFFFFFFF and clusters and clusters - free <= max(2, clusters // 1000):
                    notes.append(f"FSInfo says {free} of {clusters} clusters are free: the volume is empty or was "
                                 f"formatted again; what was there before can still be in the free clusters "
                                 f"(`fat-orphans` finds directories there)")
            else:
                notes.append(f"the FSInfo sector ({fsinfo}) has no FSInfo signatures")
        if backup and backup != 0xFFFF:
            fields["backup_boot_sector"] = backup
            copy = _at(fh, backup * bps, 512)
            if copy != boot:
                differ = [i for i in range(min(len(copy), 512)) if copy[i] != boot[i]]
                notes.append(f"the backup boot sector (sector {backup}) differs from the boot sector in "
                             f"{len(differ)} bytes, the first at byte {differ[0] if differ else len(copy)}")
    else:
        root = _at(fh, (reserved + nfats * fatsz) * bps, root_entries * 32)
    if root and not any(root):
        notes.append("the root directory reads as zeros, so nothing names the volume's files: it was overwritten or wiped, or "
                     "the volume was formatted with no label and nothing was written to it since")
    label, raw_label, deleted = None, None, []
    for at in range(0, len(root) - 31, 32):
        entry = root[at:at + 32]
        if entry[0] == 0:
            break
        if entry[11] == 0x0F or not entry[11] & 0x08:     # a long-name piece, or not a volume label
            continue
        name = _text(entry[:11], encoding)
        if entry[0] == 0xE5:
            deleted.append("?" + name[1:])
        elif label is None:
            label, raw_label, label_at = name, entry[:11], at
    fields["label"] = label
    fields["label_hex"] = raw_label.hex(" ") if raw_label is not None else None   # as stored: text can mislead
    # When the label entry was written (formatting writes it): the writer's wall clock, no zone (FAT)
    fields["label_written_local"] = _dos_time(*struct.unpack_from("<HH", root, label_at + 22)) \
        if label is not None else None
    # what the time is, as a field beside it, not a note (notes are findings): the MCP server's round r1224 asked
    # its meaning, the value alone having been read as the volume's creation in UTC
    fields["label_written_basis"] = (LABEL_WRITTEN_BASIS if fields["label_written_local"] else None)
    if label is not None and signature == 0x29 and fields["boot_sector_label"] not in (label, "NO NAME"):
        notes.append(f"the root directory's label {label!r} (the one Windows shows) is not the boot sector's "
                     f"{fields['boot_sector_label']!r}")
    if deleted:
        notes.append(f"deleted volume label entries in the root directory: {', '.join(map(repr, deleted))} (the "
                     f"first character is lost)")


# -- exFAT ---------------------------------------------------------------------------------------

def _exfat_checksum(region: bytes, sector: int) -> int:
    value = 0
    for i, byte in enumerate(region[:11 * sector]):
        if i in (106, 107, 112):         # VolumeFlags and PercentInUse change without a new checksum
            continue
        value = (((value << 31) | (value >> 1)) + byte) & 0xFFFFFFFF
    return value


def _exfat(volume, fields: dict, notes: list) -> None:
    fh = volume.fh
    boot = _at(fh, 0, 512)
    (partition_offset, length, fat_offset, fat_length, heap_offset, clusters, root_cluster, serial, revision,
     flags, sector_shift, cluster_shift, nfats, _drive, percent) = struct.unpack_from("<QQIIIIIIHHBBBBB", boot, 64)
    sector = 1 << sector_shift if 9 <= sector_shift <= 12 else 512
    fields["serial"] = f"{serial >> 16:04X}-{serial & 0xFFFF:04X}"
    fields["label"] = getattr(volume.fs, "label", None)
    fields.update(revision=f"{revision >> 8}.{revision & 0xFF:02}", bytes_per_sector=sector,
                  bytes_per_cluster=sector << cluster_shift if cluster_shift <= 25 else None,
                  volume_length_sectors=length, clusters=clusters, fats=nfats, root_cluster=root_cluster,
                  percent_in_use=None if percent == 0xFF else percent, partition_offset_sectors=partition_offset,
                  active_fat=flags & 1, dirty=bool(flags & 2), media_failure=bool(flags & 4))
    # Byte offsets in the volume: cluster N starts at cluster_heap_offset + (N - 2) * bytes_per_cluster.
    fields.update(fat_offset=fat_offset * sector, fat_length_bytes=fat_length * sector,
                  cluster_heap_offset=heap_offset * sector)
    # whether cdexp could read an allocation bitmap: without one, a deleted contiguous file is read with no free
    # check (asked by the MCP server, 2026-11-19)
    has_bitmap = getattr(volume.fs, "has_bitmap", None)
    try:
        fields["allocation_bitmap"] = bool(has_bitmap()) if has_bitmap is not None else None
    except Exception:       # a damaged bitmap: said as not read, the volume's other fields still given
        fields["allocation_bitmap"] = False
    if fields["allocation_bitmap"] is False:
        notes.append("no allocation bitmap could be read: no cluster is known to be free, so a deleted contiguous "
                     "file is read with no free check (its clusters may be another file's now), and deleted folders "
                     "and fragmented files are not read")
    if flags & 1:
        notes.append("the second FAT is the active one (TexFAT), but cdexp reads the first: its chains can be stale "
                     "here")
    if flags & 2:
        notes.append("the volume is marked dirty: it was not unmounted cleanly (or was in use when imaged)")
    if flags & 4:
        notes.append("the volume records a media failure")
    if partition_offset:
        _hidden_note(volume, partition_offset, sector, notes)
    main = _at(fh, 0, 12 * sector)
    backup = _at(fh, 12 * sector, 12 * sector)
    stored = struct.unpack_from("<I", main, 11 * sector)[0] if len(main) >= 12 * sector else None
    computed = _exfat_checksum(main, sector)
    fields["boot_checksum_ok"] = stored == computed
    if stored != computed:
        notes.append(f"the main boot region's checksum does not check (stored {stored:#010x}, computed "
                     f"{computed:#010x}): the boot sector was edited after formatting")
    # The volume flags and percent in use change in the main boot sector only (they are outside the checksum).
    differ = [i for i, (a, b) in enumerate(zip(backup[:12 * sector], main)) if a != b and i not in (106, 107, 112)]
    if differ or len(backup) < len(main):
        notes.append(f"the backup boot region differs from the main one in {len(differ)} bytes"
                     + (f", the first at byte {differ[0]}" if differ else "") + " (other than the volume flags and "
                     "percent in use, which only the main copy keeps up to date)")


# -- NTFS ----------------------------------------------------------------------------------------

NTFS_VOLUME_FLAGS = {0x0001: "dirty", 0x0002: "resize log file", 0x0004: "upgrade on mount",
                     0x0008: "mounted on NT 4", 0x0010: "deleting change journal", 0x0020: "repair object IDs",
                     0x4000: "chkdsk under way", 0x8000: "modified by chkdsk"}


def _ntfs(volume, fields: dict, notes: list) -> None:
    fh = volume.fh
    boot = _at(fh, 0, 512)
    bps, spc_raw = struct.unpack_from("<HB", boot, 11)
    spc = 1 << (256 - spc_raw) if spc_raw > 0x80 else spc_raw
    media, = struct.unpack_from("<B", boot, 21)
    hidden, = struct.unpack_from("<I", boot, 28)
    total, mft, mirror = struct.unpack_from("<QQQ", boot, 40)
    record_raw, index_raw = struct.unpack_from("<bxxxb", boot, 64)
    serial, = struct.unpack_from("<Q", boot, 72)
    cluster = bps * spc
    fields["oem_name"] = _text(boot[3:11])
    fields["serial"] = f"{serial >> 16 & 0xFFFF:04X}-{serial & 0xFFFF:04X}"     # as Windows' `vol` shows it
    fields["serial_64"] = f"0x{serial:016X}"                                       # as `fsutil fsinfo ntfsinfo`
    fields.update(bytes_per_sector=bps, bytes_per_cluster=cluster, total_sectors=total, media=f"0x{media:02x}",
                  hidden_sectors=hidden, mft_cluster=mft, mftmirr_cluster=mirror,
                  mft_record_size=1 << -record_raw if record_raw < 0 else record_raw * cluster,
                  index_record_size=1 << -index_raw if index_raw < 0 else index_raw * cluster)
    _hidden_note(volume, hidden, bps, notes)
    if boot[510:512] != b"\x55\xaa":
        notes.append("no boot signature 55 AA at the end of the boot sector")
    if bps and total * bps + 512 <= volume.size:
        copy = _at(fh, total * bps, 512)
        fields["backup_boot_sector_matches"] = copy == boot
        if copy != boot:
            differ = [i for i in range(min(len(copy), 512)) if copy[i] != boot[i]]
            notes.append(f"the backup boot sector (sector {total}, the volume's last) differs from the boot sector "
                         f"in {len(differ)} bytes, the first at byte {differ[0] if differ else len(copy)}")
    fs = volume.fs
    fields["label"] = fs.volume_name
    try:
        info = fs.mft.get(3).attributes[0x70][0].data()
        major, minor, flags = struct.unpack_from("<BBH", info, 8)
        fields["version"] = f"{major}.{minor}"
        fields["volume_flags"] = [NTFS_VOLUME_FLAGS.get(1 << b, f"0x{1 << b:04x}") for b in range(16) if flags >> b & 1]
        if flags & 1:
            notes.append("$Volume is marked dirty: Windows did not unmount it cleanly (or it was in use when "
                         "imaged); chkdsk runs at its next mount")
    except Exception as exc:
        notes.append(f"$Volume's $VOLUME_INFORMATION not read: {exc}")


# -- ext2/3/4 ------------------------------------------------------------------------------------

EXT_COMPAT = {0x1: "dir_prealloc", 0x2: "imagic_inodes", 0x4: "has_journal", 0x8: "ext_attr", 0x10: "resize_inode",
              0x20: "dir_index", 0x40: "lazy_bg", 0x200: "sparse_super2", 0x400: "fast_commit",
              0x800: "stable_inodes", 0x1000: "orphan_file"}
EXT_INCOMPAT = {0x2: "filetype", 0x4: "needs_recovery", 0x8: "journal_dev", 0x10: "meta_bg", 0x40: "extents",
                0x80: "64bit", 0x100: "mmp", 0x200: "flex_bg", 0x400: "ea_inode", 0x1000: "dirdata",
                0x2000: "metadata_csum_seed", 0x4000: "large_dir", 0x8000: "inline_data", 0x10000: "encrypt",
                0x20000: "casefold"}
EXT_RO_COMPAT = {0x1: "sparse_super", 0x2: "large_file", 0x8: "huge_file", 0x10: "gdt_csum", 0x20: "dir_nlink",
                 0x40: "extra_isize", 0x100: "quota", 0x200: "bigalloc", 0x400: "metadata_csum", 0x1000: "readonly",
                 0x2000: "project", 0x8000: "verity", 0x10000: "orphan_present"}
EXT_CREATOR = {0: "Linux", 1: "Hurd", 2: "Masix", 3: "FreeBSD", 4: "Lites"}


def _flags(value: int, names: dict) -> list:
    return [names.get(1 << b, f"0x{1 << b:x}") for b in range(32) if value >> b & 1]


def _ext(volume, fields: dict, notes: list) -> None:
    sb = _at(volume.fs.fh, 1024, 1024)      # the copy that the volume was opened by, where its own is lost
    if struct.unpack_from("<H", sb, 56)[0] != 0xEF53:
        raise ValueError("no ext superblock magic at byte 1024")
    inodes, blocks_lo = struct.unpack_from("<II", sb, 0)
    log_block, = struct.unpack_from("<I", sb, 24)
    mtime, wtime, mounts, max_mounts, _magic, state, errors = struct.unpack_from("<IIHhHHH", sb, 44)
    lastcheck, _interval, creator, rev = struct.unpack_from("<IIII", sb, 64)
    compat, incompat, ro_compat = struct.unpack_from("<III", sb, 92)
    mkfs, = struct.unpack_from("<I", sb, 264)
    hi = sb[0x274:0x278] if len(sb) >= 0x278 else b"\0" * 4      # ext4: the times' high bytes (after 2038)
    blocks = blocks_lo | (struct.unpack_from("<I", sb, 0x150)[0] << 32 if incompat & 0x80 else 0)
    uuid = sb[104:120].hex()
    fields["kind"] = "ext4" if incompat & 0x2C0 or ro_compat & 0x458 else "ext3" if compat & 0x4 else "ext2"
    _c_text(fields, "label", sb[120:136])
    fields["uuid"] = f"{uuid[:8]}-{uuid[8:12]}-{uuid[12:16]}-{uuid[16:20]}-{uuid[20:]}"
    _c_text(fields, "last_mounted_on", sb[136:200])
    fields.update(created=_unix(mkfs | hi[2] << 32), last_mount=_unix(mtime | hi[1] << 32),
                  last_write=_unix(wtime | hi[0] << 32), last_check=_unix(lastcheck | hi[3] << 32),
                  mount_count=mounts, max_mount_count=max_mounts,
                  state=[name for bit, name in ((1, "clean"), (2, "errors"), (4, "orphans")) if state & bit] or
                  ["not clean"],
                  creator_os=EXT_CREATOR.get(creator, str(creator)), revision=f"{rev}.{struct.unpack_from('<H', sb, 62)[0]}",
                  block_size=1024 << log_block if log_block <= 6 else None, blocks=blocks, inodes=inodes,
                  features_compat=_flags(compat, EXT_COMPAT), features_incompat=_flags(incompat, EXT_INCOMPAT),
                  features_ro_compat=_flags(ro_compat, EXT_RO_COMPAT))
    # The superblock's free counts (the cdexp MCP server's round 33: free space for an estimate). Linux keeps the
    # group descriptors' counts current and writes these lazily (at unmount, or a sync), so a volume in use when it
    # was imaged can be off by what changed since.
    reserved_lo, free_lo, free_inodes = struct.unpack_from("<III", sb, 8)
    wide = incompat & 0x80 and len(sb) >= 0x15C
    fields.update(free_blocks=free_lo | (struct.unpack_from("<I", sb, 0x158)[0] << 32 if wide else 0),
                  reserved_blocks=reserved_lo | (struct.unpack_from("<I", sb, 0x154)[0] << 32 if wide else 0),
                  free_inodes=free_inodes)
    if fields["block_size"] and fields["free_blocks"] <= blocks:
        fields["free_bytes"] = fields["free_blocks"] * fields["block_size"]
    # as a field, not only the note's words (the MCP server's list of notes it matched by their words, 2026-12-19,
    # item 8): false where the superblock's state is not clean, so its free counts can lag the block groups'
    fields["clean_unmount"] = bool(state & 1)
    by_copy = getattr(volume.fs, "cdexp_by_copy", False)
    if by_copy:
        fields.update(dict.fromkeys(("last_mounted_on", "last_mount", "last_write", "last_check", "mount_count", "state", "free_blocks",
                                     "free_inodes", "free_bytes", "clean_unmount")))
        notes.append("read from a copy of the superblock, in which Linux does not keep the last mount, the state and the free counts "
                     "current: they are not known")
    elif "clean" not in fields["state"]:
        notes.append("free_blocks and free_inodes are the superblock's, which Linux writes at unmount: this volume was "
                     "not unmounted cleanly, so they can be behind its block groups' counts")
    if len(sb) >= 0x180 and not by_copy:
        fields["lifetime_kib_written"] = struct.unpack_from("<Q", sb, 0x178)[0] or None
    if len(sb) >= 0x1D0 and not by_copy:
        error_count, first_error = struct.unpack_from("<II", sb, 0x194)
        last_error, = struct.unpack_from("<I", sb, 0x1CC)
        if error_count:
            fields.update(error_count=error_count, first_error=_unix(first_error), last_error=_unix(last_error))
            notes.append(f"the kernel recorded {error_count} file system errors")
    _not_replayed(volume, fields, notes)
    if not state & 1 and not by_copy:
        notes.append("the superblock does not record a clean unmount")


def _not_replayed(volume, fields: dict, notes: list) -> None:
    """What the journal holds that is not in place (notreplayed.py), in figures and a note; fields for ext, XFS and Btrfs
    alike, None where not known, and none at all on a volume without a journal."""
    from . import notreplayed, replayed

    if replayed.is_view(volume):
        replay = volume.replay
        by_file = volume.fs_type == "btrfs"         # its log tree has files' items, not blocks
        fields.update(journal_replayed_in_memory=True, journal_transactions_replayed=replay.transactions,
                      journal_blocks_read_from_it=replay.blocks,
                      journal_blocks_different_in_place=None if by_file else replay.differs, **replay.unfinished)
        if by_file:
            fields["logged_files_and_folders_different_in_place"] = replay.differs
        notes.append(replay.note)
        return
    found = notreplayed.read(volume)
    if found is None:
        return
    known = found.state != "unknown"
    fields["journal_clean"] = found.state == "clean" if known else None
    if found.state != "clean":
        if volume.fs_type != "btrfs":
            fields["journal_transactions_to_replay"] = found.transactions if known else None
            fields["journal_blocks_not_in_place"] = found.blocks if known else None
        if volume.fs_type in ("xfs", "btrfs"):
            fields["journal_inodes_not_in_place"] = found.inodes if known else None
    note, problem = notreplayed.describe(volume, found)
    if note:
        notes.append(replayed.said_with(volume, note) if problem else note)


# -- XFS -----------------------------------------------------------------------------------------

def _xfs(volume, fields: dict, notes: list) -> None:
    sb = _at(volume.fs.fh, 0, 512)         # the copy that the volume was opened by, where its own is lost
    if sb[:4] != b"XFSB":
        raise ValueError("no XFS superblock magic")
    block, blocks = struct.unpack_from(">IQ", sb, 4)
    uuid = sb[32:48].hex()
    version, = struct.unpack_from(">H", sb, 100)
    _c_text(fields, "label", sb[108:120])
    fields["uuid"] = f"{uuid[:8]}-{uuid[8:12]}-{uuid[12:16]}-{uuid[16:20]}-{uuid[20:]}"
    fields.update(version=version & 0xF, block_size=block, blocks=blocks)
    _not_replayed(volume, fields, notes)


# -- UDF -----------------------------------------------------------------------------------------

UDF_OS_CLASS = {0: "undefined", 1: "DOS", 2: "OS/2", 3: "Mac OS", 4: "UNIX", 5: "Windows 9x", 6: "Windows NT",
                7: "OS/400", 8: "BeOS", 9: "Windows CE"}


def _dstring(field: bytes) -> str:
    """A fixed-length dstring: its last byte is the length used (ECMA-167 1/7.2.12)."""
    from .udf import _dstring_name

    used = field[-1] if field else 0
    return _dstring_name(field[:used]).rstrip("\x00 ") if 0 < used < len(field) else ""


def _regid(raw: bytes, os_suffix: bool = False):
    """An entity identifier: its name, and for an implementation identifier the OS class its suffix records."""
    name = raw[1:24].rstrip(b"\x00 ").decode("latin-1", "replace")
    if not name:
        return None
    if os_suffix and raw[24] in UDF_OS_CLASS and raw[24]:
        return f"{name} ({UDF_OS_CLASS[raw[24]]})"
    return name


def _udf_time(raw: bytes) -> tuple[str | None, str | None]:
    """(the time in UTC, or as recorded when no offset is, the recorded offset or None) of an ECMA-167 timestamp."""
    try:
        type_tz, year, month, day, hour, minute, second, cs, hus, us = struct.unpack("<HhBBBBBBBB", raw[:12])
        if not year or not month or not day:
            return None, None
        local = datetime(year, month, day, hour, minute, second)
    except (ValueError, struct.error, OverflowError):
        return None, None
    kind, tz = type_tz >> 12, type_tz & 0x0FFF
    tz = tz - 4096 if tz & 0x800 else tz
    if kind == 0:            # Coordinated Universal Time
        return _iso(local.replace(tzinfo=timezone.utc)), "+00:00"
    if kind == 1 and tz != -2047 and -1440 <= tz <= 1440:
        return _iso(local.replace(tzinfo=timezone(timedelta(minutes=tz)))), _offset_text(tz)
    return local.strftime("%Y-%m-%dT%H:%M:%S"), None      # local time, offset not recorded


def _put_time(fields: dict, key: str, raw: bytes) -> None:
    """KEY: the time in UTC (Z), or with no offset recorded the recorder's local time (no Z, no offset); KEY_local:
    the recorder's clock as it stamped it, with that offset (RFC 3339), so neither reads as the other (the cdexp MCP
    server's round 31: "with both a Z and an offset, I could not tell whether the time is UTC or local");
    KEY_utc_offset: the offset the recorder stamped."""
    _both_clocks(fields, key, *_udf_time(raw))


def _both_clocks(fields: dict, key: str, when: str | None, offset: str | None) -> None:
    """KEY (UTC with Z, or the recorder's clock alone when no offset is recorded), KEY_utc_offset (the offset the
    recorder stamped) and KEY_local (the recorder's clock with that offset): see _put_time."""
    if not when:
        return
    fields[key] = when
    fields[f"{key}_utc_offset"] = offset
    try:
        stamped = datetime.strptime(when, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) if offset else None
    except ValueError:
        stamped = None
    if stamped is not None:
        sign, hours, minutes = offset[0], int(offset[1:3]), int(offset[4:6])
        shift = timedelta(hours=hours, minutes=minutes) * (-1 if sign == "-" else 1)
        fields[f"{key}_local"] = (stamped + shift).replace(tzinfo=None).isoformat() + offset
    else:
        fields[f"{key}_local"] = when if not offset else None


def _udf_live_counts(volume, fields: dict, notes: list, files: int, dirs: int) -> None:
    """The live files and directories in the tree cdexp reads (the root counted, as writers count it), beside the
    integrity descriptor's own numbers. Deleted names are not counted: the descriptor counts what was live."""
    entries = getattr(volume.fs, "entries", None)
    if entries is None:
        return
    try:
        listed = entries()
    except Exception as exc:          # noqa: BLE001 - the counts are an aside; the rest of volinfo stands
        notes.append(f"the live tree could not be counted beside the recorded counts: {exc}")
        return
    live_files = sum(1 for e in listed if not e.deleted and e.kind != "dir")
    live_dirs = 1 + sum(1 for e in listed if not e.deleted and e.kind == "dir")
    fields.update(live_files=live_files, live_directories=live_dirs)
    if (live_files, live_dirs) != (files, dirs):
        notes.append(f"the integrity descriptor records {files} files and {dirs} directories; the tree has "
                     f"{live_files} live files and {live_dirs} directories (the root counted). The recorded counts are "
                     "whatever the writer last stored, and a writer may leave them out of date: the tree's count is "
                     "the one to use")


def _udf(volume, fields: dict, notes: list) -> None:
    from .udf import TAG_AVDP, _tag

    fh = volume.fh
    block = getattr(volume.fs, "block", None) or 2048
    anchor = getattr(volume.fs, "anchor_at", 256)            # and the sequence: the ones the volume was opened by
    avdp = _at(fh, anchor * block, block)
    if _tag(avdp) != TAG_AVDP:
        raise ValueError(f"no anchor volume descriptor pointer at sector {anchor}")
    length, location = struct.unpack_from("<II", avdp, 16)
    location, length = getattr(volume.fs, "sequence_at", (location, length))
    integrity = None
    for i in range(min(length // block, 64)):
        raw = _at(fh, (location + i) * block, block)
        tag = _tag(raw)
        if tag == 1:     # primary volume descriptor
            fields["volume_identifier"] = _dstring(raw[24:56])
            fields["volume_set_identifier"] = _dstring(raw[72:200])
            fields["application"] = _regid(raw[344:376])
            _put_time(fields, "recorded", raw[376:388])
            fields["implementation"] = _regid(raw[388:420], os_suffix=True)
        elif tag == 4:   # implementation use volume descriptor: the logical volume information (owner, contact)
            if raw[24:24 + 32][1:24].startswith(b"*UDF LV Info"):
                for key, start, size in (("lv_info_1", 248, 36), ("lv_info_2", 284, 36), ("lv_info_3", 320, 36)):
                    fields[key] = _dstring(raw[start:start + size]) or None
                fields["lv_info_implementation"] = _regid(raw[356:388], os_suffix=True)
        elif tag == 6:   # logical volume descriptor
            fields["label"] = _dstring(raw[84:212])
            domain = raw[216:248]
            fields["domain"] = _regid(domain)
            revision, = struct.unpack_from("<H", domain, 24)
            if revision:
                fields["udf_revision"] = f"{revision >> 8:x}.{revision & 0xFF:02x}"
            fields["lvd_implementation"] = _regid(raw[272:304], os_suffix=True)
            integrity = struct.unpack_from("<II", raw, 432)
        elif tag == 8:   # terminating descriptor
            break
    if not integrity or not integrity[0]:
        notes.append("no logical volume integrity descriptor named: the last writer and the counts are unknown")
        return
    lvid = None
    for i in range(min(integrity[0] // block, 64)):
        raw = _at(fh, (integrity[1] + i) * block, block)
        tag = _tag(raw)
        if tag == 9:
            lvid = raw          # the last one in the sequence is the current one
        elif tag in (8, None):
            break
    if lvid is None:
        notes.append(f"no logical volume integrity descriptor at block {integrity[1]}")
        return
    _put_time(fields, "integrity_recorded", lvid[16:28])
    kind, = struct.unpack_from("<I", lvid, 28)
    fields["integrity"] = {0: "open", 1: "closed"}.get(kind, str(kind))
    if kind == 0:
        notes.append("the integrity descriptor says open: the volume was not closed cleanly (or was in use when "
                     "imaged); its counts may be out of date")
    partitions, use_length = struct.unpack_from("<II", lvid, 72)
    use = 80 + 8 * min(partitions, 64)
    if use_length >= 46 and use + 46 <= len(lvid):
        fields["last_writer"] = _regid(lvid[use:use + 32], os_suffix=True)
        files, dirs, min_read, min_write, max_write = struct.unpack_from("<IIHHH", lvid, use + 32)
        fields.update(files=files, directories=dirs, min_udf_read=f"{min_read >> 8:x}.{min_read & 0xFF:02x}",
                      min_udf_write=f"{min_write >> 8:x}.{min_write & 0xFF:02x}",
                      max_udf_write=f"{max_write >> 8:x}.{max_write & 0xFF:02x}")
        # files and directories are what the last writer recorded, not a count (the MCP server's round r1218: DL rm#3
        # says 0 files with 3 live): put the live tree's count beside them, and say when they differ
        fields["counts_from"] = "the last writer's integrity descriptor (LVID), as it recorded them"
        _udf_live_counts(volume, fields, notes, files, dirs)
    fs = volume.fs
    starts, lengths = getattr(fs, "partition_starts", {}) or {}, getattr(fs, "partition_lengths", {}) or {}
    block = getattr(fs, "block", 2048)
    if starts:
        fields["partitions"] = [{"number": n, "start_block": s, "blocks": lengths.get(n)} for n, s in sorted(starts.items())]
    for number, first in sorted(starts.items()):
        end = (first + lengths.get(number, 0)) * block
        if end > volume.size:
            why = ("a write-once disc (it has a Virtual Allocation Table): its partition spans the blank media "
                   "too, never recorded, so nothing is missing unless the disc was imaged short"
                   if getattr(fs, "vat_sector", None) is not None else
                   "imaged short, or a disc still open for writing: what they held cannot be read")
            notes.append(f"partition {number} runs to byte {end}, past the end of the image ({volume.size} bytes): "
                         f"{(end - volume.size) // block} of its blocks are not in the image; {why}")
    if _at(fh, 16 * 2048 + 1, 5) == b"CD001":
        _iso9660(volume, fields, notes, prefix="iso_")


# -- ISO 9660 ------------------------------------------------------------------------------------

def _dec_time(raw: bytes) -> tuple[str | None, str | None]:
    """An ECMA-119 8.4.26.1 date: 16 digits, then the offset from UTC in 15-minute steps."""
    digits = raw[:16].decode("ascii", "replace")
    if not digits.isdigit() or not int(digits[:4]):
        return None, None
    offset = struct.unpack("b", raw[16:17])[0] * 15 if len(raw) > 16 else 0
    try:
        local = datetime(int(digits[:4]), int(digits[4:6]), int(digits[6:8]), int(digits[8:10]), int(digits[10:12]),
                         int(digits[12:14]))
    except ValueError:
        return None, None
    if not -720 <= offset <= 780:
        return local.strftime("%Y-%m-%dT%H:%M:%S"), None
    return _iso(local.replace(tzinfo=timezone(timedelta(minutes=offset)))), _offset_text(offset)


def _iso9660(volume, fields: dict, notes: list, prefix: str = "") -> None:
    fh = volume.fh
    for number in range(16, 16 + 32):
        raw = _at(fh, number * 2048, 2048)
        if raw[1:6] != b"CD001":
            break
        kind = raw[0]
        if kind == 255:
            break
        joliet = kind == 2 and raw[88:90] == b"%/" and raw[90:91] in b"@CE"
        if kind != 1 and not joliet:
            continue
        encoding = "utf-16-be" if joliet else getattr(volume, "name_encoding", None) or "latin-1"
        key = f"{prefix}joliet_" if joliet else prefix
        for name, start, end in (("system_identifier", 8, 40), ("volume_identifier", 40, 72),
                                 ("volume_set_identifier", 190, 318), ("publisher", 318, 446),
                                 ("data_preparer", 446, 574), ("application", 574, 702)):
            value = _text(raw[start:end], encoding).strip()
            if value:
                fields[key + name] = value
        if kind == 1:
            fields[prefix + "volume_blocks"] = struct.unpack_from("<I", raw, 80)[0]
            for name, start in (("created", 813), ("modified", 830), ("expires", 847), ("effective", 864)):
                _both_clocks(fields, prefix + name, *_dec_time(raw[start:start + 17]))
    if "label" not in fields and fields.get(prefix + "volume_identifier"):
        fields["label"] = fields.get(prefix + "joliet_volume_identifier") or fields[prefix + "volume_identifier"]


# -- HFS+ and APFS -------------------------------------------------------------------------------

HFS_ATTRIBUTES = {1 << 7: "hardware lock", 1 << 8: "unmounted cleanly", 1 << 9: "spared blocks",
                  1 << 10: "no cache required", 1 << 11: "boot volume inconsistent", 1 << 12: "catalog IDs reused",
                  1 << 13: "journaled", 1 << 15: "software lock"}
HFS_MOUNTERS = {b"10.0": "Mac OS X", b"HFSJ": "Mac OS X (journaled)", b"FSK!": "fsck_hfs", b"H+Lx": "Linux",
                b"8.10": "Mac OS 8.1 to 9.2.2"}


def _hfs_time(seconds: int) -> str | None:
    return _iso(HFS_EPOCH + timedelta(seconds=seconds)) if seconds else None


# The namespace macOS hashes an HFS+ volume's 64-bit ID in, giving the Volume UUID `diskutil info` shows (an MD5 name
# UUID of the ID's 8 bytes; checked against diskutil on a volume hdiutil made).
HFS_UUID_NAMESPACE = bytes.fromhex("B3E20F39F29211D697A400306543ECAC")


def _hfs_uuid(volume_id: bytes) -> str:
    import hashlib
    import uuid

    return str(uuid.UUID(bytes=hashlib.md5(HFS_UUID_NAMESPACE + volume_id, usedforsecurity=False).digest(), version=3)).upper()


def _hfs(volume, fields: dict, notes: list) -> None:
    header = _at(volume.fh, 1024, 512)
    if header[:2] == b"BD":
        notes.append("an HFS wrapper around an HFS+ volume: these are the wrapper's own fields only")
    if header[:2] not in (b"H+", b"HX"):
        raise ValueError("no HFS+ volume header at byte 1024")
    version, attributes = struct.unpack_from(">HI", header, 2)
    mounter = header[8:12]
    created, modified, backup, checked, files, folders, block, total, free = struct.unpack_from(">9I", header, 16)
    fields["kind"] = "HFSX (case-sensitive possible)" if header[:2] == b"HX" else "HFS+"
    fields["label"] = getattr(volume.fs, "label", None)
    fields.update(version=version, last_mounted_by=HFS_MOUNTERS.get(mounter, mounter.decode("latin-1", "replace")),
                  attributes=[name for bit, name in HFS_ATTRIBUTES.items() if attributes & bit],
                  # TN1150: the creation date alone is in local time, without the offset
                  created_local=(HFS_EPOCH.replace(tzinfo=None) + timedelta(seconds=created)).strftime(
                      "%Y-%m-%dT%H:%M:%S") if created else None,
                  modified=_hfs_time(modified), backed_up=_hfs_time(backup), checked=_hfs_time(checked),
                  files=files, folders=folders, block_size=block, total_blocks=total, free_blocks=free,
                  volume_id=header[80 + 24:80 + 32].hex().upper())
    if any(header[104:112]):
        fields["uuid"] = _hfs_uuid(header[104:112])
    if not attributes & (1 << 8):
        notes.append("the volume header does not record a clean unmount (or it was in use when imaged)")
    if attributes & (1 << 11):
        notes.append("the boot-volume-inconsistent bit is set: macOS was writing to it")


APFS_ROLES = {0: None, 1: "System", 2: "User", 4: "Recovery", 8: "VM", 16: "Preboot", 32: "Installer", 64: "Data",
              128: "Baseband", 192: "Update", 256: "xART", 320: "Hardware", 384: "Backup", 512: "Enterprise",
              576: "Prelogin", 704: "Sidecar"}


def _apfs_one(fs, fields: dict, prefix: str = "") -> None:
    sb = fs.volume.object

    def ns_time(value: int) -> str | None:
        return _iso(UNIX_EPOCH + timedelta(microseconds=value // 1000)) if value else None

    def by(entry) -> dict | None:
        name = bytes(entry.id).split(b"\x00")[0].decode("utf-8", "replace")
        return {"by": name, "time": ns_time(entry.timestamp), "transaction": entry.last_xid} if name else None

    uuid = bytes(sb.apfs_vol_uuid).hex()
    group = bytes(sb.apfs_volume_group_id).hex()
    fields[prefix + "label"] = bytes(sb.apfs_volname).split(b"\x00")[0].decode("utf-8", "replace")
    fields[prefix + "uuid"] = f"{uuid[:8]}-{uuid[8:12]}-{uuid[12:16]}-{uuid[16:20]}-{uuid[20:]}".upper()
    role = sb.apfs_role
    fields[prefix + "role"] = APFS_ROLES.get(role, f"0x{role:x}")
    if int(group, 16):
        fields[prefix + "volume_group"] = f"{group[:8]}-{group[8:12]}-{group[12:16]}-{group[16:20]}-{group[20:]}".upper()
    fields[prefix + "case_sensitive"] = not sb.apfs_incompatible_features & 0x1
    fields[prefix + "encrypted"] = bool(getattr(fs, "encrypted", False))
    fields.update({prefix + "files": sb.apfs_num_files, prefix + "directories": sb.apfs_num_directories,
                   prefix + "symlinks": sb.apfs_num_symlinks, prefix + "snapshots": sb.apfs_num_snapshots,
                   prefix + "last_modified": ns_time(sb.apfs_last_mod_time),
                   prefix + "last_unmounted": ns_time(sb.apfs_unmount_time),
                   prefix + "formatted_by": by(sb.apfs_formatted_by),
                   prefix + "modified_by": [b for b in (by(e) for e in sb.apfs_modified_by) if b]})


def _apfs(volume, fields: dict, notes: list) -> None:
    fs = volume.fs
    if hasattr(fs, "volume"):
        _apfs_one(fs, fields)
        return
    for prefix, part in (("system_", getattr(fs, "system", None)), ("data_", getattr(fs, "data", None))):
        if part is not None and hasattr(part, "volume"):
            _apfs_one(part, fields, prefix)
    if not fields:
        notes.append("this APFS view has no single volume superblock")


# -- Btrfs ----------------------------------------------------------------------------------------

BTRFS_CSUM = {0: "crc32c", 1: "xxhash64", 2: "sha256", 3: "blake2b"}
MAX_SUBVOLUMES_SHOWN = 1000


def _btrfs(volume, fields: dict, notes: list) -> None:
    """The superblock's facts, and each subvolume: its path from the top level (from its back-reference), whether
    it is read-only (as snapshots are) or deleted and not yet cleaned up, and which is the default."""
    reader = volume.fs
    fs = reader.fs
    sb = fs.sb
    _c_text(fields, "label", bytes(sb.label))
    uuid = bytes(sb.fsid).hex()
    fields["uuid"] = f"{uuid[:8]}-{uuid[8:12]}-{uuid[12:16]}-{uuid[16:20]}-{uuid[20:]}"
    fields.update(generation=sb.generation, total_bytes=sb.total_bytes, bytes_used=sb.bytes_used,
                  devices=sb.num_devices, sector_size=sb.sectorsize, node_size=sb.nodesize,
                  checksum=BTRFS_CSUM.get(sb.csum_type, f"type {sb.csum_type}"),
                  default_subvolume=fs.default_subvolume.objectid)
    _not_replayed(volume, fields, notes)
    items = reader.subvolume_items()
    for oid, readonly, deleted in items[:MAX_SUBVOLUMES_SHOWN]:
        # the path (names from the image, escaped as the listing escapes them) and the flags (from the structure)
        # in fields of their own, so no name can pass for a flag
        try:
            fields[f"subvolume_{oid}"] = reader.subvolume_path(oid) if oid != 5 else "/"
        except Exception as exc:              # a crafted or damaged back-reference: said, and the rest still listed
            if unanswered(exc) is not None:
                raise
            fields[f"subvolume_{oid}"] = None
            notes.append(str(exc))
        said = ["top level"] if oid == 5 else []
        said += ["default"] if oid == fs.default_subvolume.objectid else []
        said += ["read-only"] if readonly else []
        said += ["deleted, not yet cleaned up"] if deleted else []
        fields[f"subvolume_{oid}_state"] = ", ".join(said) or "read-write"
    if len(items) > MAX_SUBVOLUMES_SHOWN:
        notes.append(f"{len(items)} subvolumes: the first {MAX_SUBVOLUMES_SHOWN} shown")
    if fs.default_subvolume.objectid != 5:
        notes.append(f"subvolume paths are from the top level; cdexp lists the default subvolume "
                     f"({fs.default_subvolume.objectid}) at /, and the top level and any subvolume no folder of the "
                     f"default leads to under /(subvolume ID)")
    notes.extend(p for p in reader.problems if p.startswith(("subvolume ", "the superblock's", "checksum type")))
    notes.extend(reader.tree_damage())


READERS = {"fat": _fat, "exfat": _exfat, "ntfs": _ntfs, "ext": _ext, "xfs": _xfs, "udf": _udf, "iso9660": _iso9660,
           "hfs": _hfs, "apfs": _apfs, "btrfs": _btrfs}
