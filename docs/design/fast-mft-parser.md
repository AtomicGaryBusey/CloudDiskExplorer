# Design: the fast MFT parser (`azvhd/mftfast.py`)

## Why

dissect.ntfs parses every attribute of every MFT record with a generic structure engine. We
profiled it at about **400 µs per record**, so a 124,000-record volume takes about 60 s. That was
longer than downloading the `$MFT` itself. The index needs only three attributes:

| Attribute | Type | What the index takes |
|---|---|---|
| `$STANDARD_INFORMATION` | 0x10 | Created, modified, MFT changed, and accessed times |
| `$FILE_NAME` | 0x30 | Name, namespace, parent reference (segment and sequence), `$FILE_NAME` created and modified times |
| `$DATA` | 0x80 | The unnamed stream's size (real size, non-resident with lowest VCN 0, or resident value length), and the names and sizes of named streams (ADS) |

File *contents* are still read through dissect.

## How

For each 1 KiB record:

1. Check the `FILE` signature. Apply the **update sequence array**: the last two bytes of every
   512-byte sector must equal the update sequence number, and are replaced by the saved values. A
   mismatch means a torn write, and the record is skipped.
2. Read the header: sequence number, flags (in use, directory), first attribute offset, bytes in
   use, and base record reference.
3. Walk the attributes until `0xFFFFFFFF`, with bounds checks on every length and offset.
4. **Extension records** (base reference not zero) hold attributes for files with an
   `$ATTRIBUTE_LIST`. Their names and streams are merged into the base record after the pass.

The `$MFT` is read in 16 MiB blocks. Leftover partial records are carried into the next read,
because decrypting streams (BitLocker) can return short reads. Without this, segment numbers
would shift (see the [research log](../research-log.md) §13).

## Validation

| Check | Result |
|---|---|
| Field-by-field comparison with dissect on all 238,734 base records of two real Windows Server volumes: names (non-DOS), parents, sizes, `$SI` modified time, flags | 0 mismatches |
| Unit tests with hand-built records: fixups, torn sectors, extension records, ADS | Pass |
| Fuzz test: 3,000 records with random byte mutations | Never raises; failures are counted |

## Tree construction (`index._build_ntfs`)

- Each record's first non-DOS name gives its primary path, and paths are resolved iteratively.
- A name whose parent record is missing, isn't a directory, or has a different **sequence number**
  is an orphan: its parent was deleted and the segment was reused. Orphans are placed under
  `/$Orphan`. Cycles are broken the same way.
- Hard links appear once per name.
- Deleted records (not in use) stay in the index with `deleted = 1`.

## Performance

| Volume | Records | dissect | mftfast |
|---|---|---|---|
| win2019 | 123,822 | ~60 s | 0.8 s |
| win2016 | 114,912 | ~40 s | 0.9 s |

An index rebuild from cache takes 1.9 s, against 75 s before.
