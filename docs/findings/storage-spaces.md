# Finding: Windows Storage Spaces on-disk format (simple spaces)

Microsoft does not document the Storage Spaces on-disk format, and dissect has no support for it.
This is what we observed on Windows Server 2022: a pool of two 8 GiB Azure data disks, with one
simple (striped) space of 2 columns and a 64 KiB interleave. Cloud Disk Explorer implements it in
`cdexp/spaces.py`.

## Verification

The space held a BitLocker volume (Azure Disk Encryption), with NTFS inside. Cloud Disk Explorer reassembled the
space from snapshots of the two member disks, unlocked BitLocker with the volume's ADE key, and
read `known.txt` and `random-30M.bin`. Both match the SHA-256 values Windows recorded.

## Member disk

Each member has a GPT partition of type `E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D`. The partition is
named after the pool.

| Offset in the partition | Contents |
|---|---|
| 0 | `SPACEDB ` header; bytes 0x30–0x40 are **this member's disk GUID** |
| 4096 | `SDBC` block |
| 4608… | 64-byte `SDBB` records |
| 512 MiB… | Data: slab *n* starts at (*n* + 2) × 256 MiB |

## `SDBB` records

| Bytes | Field (big-endian) |
|---|---|
| 0–4 | `SDBB` |
| 4–8 | Record number |
| 8–12 | First record of this entry |
| 12–14 | Part index |
| 14–16 | Part count |
| 16–64 | 48 bytes of entry data. An entry is the concatenation of its parts |

Entry data starts with a type byte. Integers are **length-prefixed big-endian** (a length byte,
then that many bytes).

| Type | Meaning | Fields used |
|---|---|---|
| 1 | Pool | Name (UTF-16BE) |
| 2 | Physical disk | ID (length-prefixed, offset 8); disk GUID (offset 12–28, matching the member's `SPACEDB` header) |
| 3 | Storage space | ID (offset 10); GUID (12–28); name (u16 length + UTF-16BE, offset 28); then the space size (15,032,385,536) and the slab size (1 GiB) as length-prefixed integers; a value of 0x10 that matches log2(interleave) |
| 4 | Slab allocation | Fields 2 (space ID), 7 (virtual offset, in 256 MiB units), 8 (column), 11 (disk ID), 12 (physical offset, in 256 MiB units) |

The pool also contains a small internal space (ID 1, no name, 1 column).

## Address translation (simple space)

```
row       = virtual_offset // (columns * slab_size)
within    = virtual_offset %  (columns * slab_size)
unit      = within // interleave
column    = unit % columns
in_slab   = (unit // columns) * interleave + within % interleave
(disk, physical_units) = slab table[(row, column)]
member offset = pool_partition_offset + (physical_units + 2) * 256 MiB + in_slab
```

## Why the interleave is verified, not read

Cloud Disk Explorer does not trust any single metadata field for the interleave. It tries 4 KiB to 16 MiB and
accepts only if exactly one candidate passes these checks:
- **GPT:** the GPT header is valid.
- **BitLocker:** the three metadata-block copies agree.
- **NTFS:** the `$MFT` record 0 equals its `$MFTMirr` copy, and the backup boot sector equals the
  boot sector.
- **MFT self-consistency:** every **in-use** MFT record within the first 4 MiB of the `$MFT`
  stores its own segment number.

The last check matters. Boot sectors, the `$MFT` and the `$MFTMirr` sit at offsets aligned to
large powers of two, and at those offsets every candidate interleave maps to the same physical
location. In the synthetic test pool, five interleaves passed the structural checks. Only the MFT
self-consistency check, which reads across many stripe units, singled out the right one.
(Reserved MFT records 16–23 store segment number 0, so only in-use records count.)

## Not supported yet

- **Mirror, parity and dual parity spaces.** Their slab tables carry copies; the extra fields in
  type-4 entries are probably the copy index.
- **Pools whose members carry different metadata versions,** and thinly provisioned spaces with
  unallocated slabs (these read as zeros).
- **Missing members:** reported, never guessed.
