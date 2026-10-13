# Finding: Windows Storage Spaces on-disk format (simple and mirror spaces)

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
| 4 | Slab allocation | Fields 2 (space ID), 5 (slab length, 256 MiB units), 6 (owning object ID), 7 (virtual offset, in 256 MiB units), 8 (column), 9 (copy), 11 (disk ID), 12 (physical offset, in 256 MiB units) |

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

## Mirror and parity spaces (2026-10-13)

Observed on Windows Server 2022: a pool of four 6 GiB dynamic VHDX files attached inside Windows
(`tests/azure/seed-spaces-mirror.ps1`; Storage Spaces pools attached virtual disks like any other), with a
two-way mirror of 1 column (256 KiB interleave), a two-way mirror of 2 columns (64 KiB) and a single-parity space
of 3 columns (64 KiB), 2 GiB each, NTFS inside. Windows' `Get-PhysicalExtent` gave the ground truth for every
extent (size, column, copy, disk), and the files' SHA-256 values were recorded with the pool online. Fixture:
`tests/fixtures/spaces-mirror.tar.xz`; tests in `tests/test_spaces.py`.

**Two objects per space.** Each space has two type 3 records with the same space ID (offset 10) but different
object IDs (the length-prefixed integer at offset 8). The named one is the space's data. The unnamed one owns
a separate area whose slabs also start at virtual offset 0: 256 MiB per copy for a mirror (probably its
dirty-region tracking; not confirmed), 1792 MiB for the parity space, itself mirrored (probably the parity
journal; not confirmed). Type 4 field 6 names the owner, so the data slabs are those whose field 6 is the
named record's object ID. Before this, both sets were mixed together.

**Type 4 fields** (length-prefixed integers after the type byte, numbered from 0):

| Field | Meaning | Evidence |
|---|---|---|
| 2 | Space ID | |
| 5 | Slab length, 256 MiB units | 4 for the 1 GiB data slabs, 1 for the 256 MiB side slabs, 7 for the 1792 MiB journal: the sizes `Get-PhysicalExtent` lists |
| 6 | Owning object ID | The named or unnamed type 3 record |
| 7 | Virtual offset, 256 MiB units | |
| 8 | Column | 0..columns-1 |
| 9 | Copy | 0 and 1 in a two-way mirror (0..3 in the pool's internal space); `Get-PhysicalExtent`'s CopyNumber |
| 11, 12 | Disk ID, physical offset (256 MiB units) | |

**The named type 3 record**, after the space size and slab size: `00 01 01 00 00`, then the resiliency (2
mirror, 3 parity), four length-prefixed integers (redundancy?, copies, ?, columns), then log2 of the interleave:
0x12 for the 256 KiB mirror, 0x10 for the 64 KiB ones, 0x18 for the pool's internal space. Only the
resiliency and the interleave are used; columns and copies are taken from the slabs.

**Reading a mirror.** Every copy of a slab holds the whole slab, laid out like a simple space's. Reads use
the lowest-numbered copy whose member disk was given, so the space reads with any one of the four members
missing; every file matched with all four members and with each one left out.

**The copies are not identical.** Compared interleave by interleave, the copies of both mirrors differ in one
or two units, all inside NTFS's `$LogFile` (clusters 171,776-171,903 of the 1-column mirror's volume): one copy
holds log writes the other does not. Why (writes in flight when the pool went offline, or something the
dirty-region tracking would resynchronize) was not established. `check-disk` reports such ranges, and
`#NAME,copy=N` reads one copy.

**Parity** is recognized from the resiliency byte and refused. Its data slabs (3 columns, one copy) and its
mirrored journal are decoded, but the parity rotation is not, and nothing is guessed.

## Not supported yet

- **Parity and dual parity spaces** (recognized and refused, see above).
- **Three-way mirrors:** the records are the same, but no three-way mirror was tried.
- **Pools whose members carry different metadata versions,** and thinly provisioned spaces with
  unallocated slabs (these read as zeros).
- **Tiered spaces** (`StorageTierUniqueId` in `Get-PhysicalExtent`): not tried.
