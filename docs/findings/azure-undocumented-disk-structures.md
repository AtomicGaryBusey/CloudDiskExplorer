# Finding: structures Azure writes on managed disks that Microsoft does not document

Status: **open investigation** (started 2026-10-12). `cdexp check-disk` found them while listing what was
written outside the partitions of seven Azure managed-disk snapshots. Nothing here is from Microsoft
documentation: a web search for the markers found none. Everything below is observation.

## 1. A 16-byte identifier at byte 65,536 (64 KiB, LBA 128)

- On **every** disk tested: Windows Server 2016 (MBR), 2019 and 2022 (GPT), RHEL 9, Ubuntu 20.04 and an
  Ubuntu ADE OS disk (GPT).
- Exactly 16 non-zero bytes at the start of the sector; the rest of the sector is zero. The value differs
  per disk (for example `f5b1c35f748ac848ac5f9bc25ce63fdd`), so it looks like a GUID.
- It lies outside every partition (in the gap before the first one), where neither Windows nor Linux
  writes.

## 2. "VhdePref" data: a `Pref` header and `ferP` blocks

- **Linux images** (RHEL 9, Ubuntu 20.04, Ubuntu ADE): a sector starting `Pref` at byte 131,072 (128 KiB),
  then `ferP` blocks from 131,584, about 900 KiB, before the first partition.
- **Windows OS disks** resized by Azure (2016, 2019, 2022): `ferP` blocks right after a stale VHD footer at
  the disk's earlier 127 GiB end, up to the new end (59 KiB to 2 MiB). The win2016 region contains the
  ASCII string `VhdePref`.
- `ferP` header: `ferP`, a version (1 or 2), then 0x50 at offset 0x10, then counters; the blocks hold
  arrays of small records that look like (length, offset) pairs.

## Hypotheses to test

- The `ferP` records list disk ranges: perhaps a prefetch list the Azure host uses to read the blocks a
  VM needs first ("VHD prefetch"), built when an image or disk is prepared.
- The identifier at 64 KiB may be written by the platform when the disk is created, or baked into the
  marketplace image.

## Experiments (log)

_To be filled in as they run._
