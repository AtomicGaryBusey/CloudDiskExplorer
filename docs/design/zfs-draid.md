# ZFS dRAID: the permutation maps read from the examiner's own OpenZFS

Status: decided by the owner (2026-12-12); built 2026-12-12 (`cdexp/zfs/draid.py`, `raidz.DraidVdev`).

## The problem

A dRAID vdev spreads each redundancy group over its children in rows of 16 MiB, and each row's child order is a
permutation drawn from a fixed map. OpenZFS generates the map for a child count from two seeds: a universal constant
and a per-count seed. The per-count seeds, 254 of them (2 to 255 children), live in a table in OpenZFS's
`module/zfs/vdev_draid.c`, under the CDDL-1.0. cdexp is AGPL-3.0, so it does not copy that table. No license-compatible
reader exists to borrow from: the only one outside OpenZFS, CompressionWorkbench (LGPL-3.0), copies the same table.
Recovering the permutations from a pool's own disks would mean a search per 16 MiB row, slow and fragile.

## The decision

cdexp ships no table. When it meets a dRAID vdev, it reads the table from the examiner's own installed OpenZFS, checks
it, and uses it. Where no OpenZFS is installed, dRAID is refused by name, as it is now, saying where cdexp looked and
how to name a file.

## Finding the table

The table is an array of records, one per child count: the child count, the number of permutation rows (256 up to 31
children, 512 from 32), the seed, the checksum of the generated map, and a pointer, each 64 bits. Distribution builds
strip the symbol (`draid_maps` is not in Ubuntu 24.04's `libzpool.so.5`), so cdexp finds the records by their shape:
consecutive records whose child counts run 2, 3, 4, ... with 256 rows up to 31 and 512 from 32.

Measured on Ubuntu 24.04 ARM64, OpenZFS 2.2.2 (the cdexp-zfs VM, 2026-12-12): the scan finds 254 records at one
place in `libzpool.so.5.0.0` (3.5 MB) and one place in the kernel module `zfs.ko` (read through its zstd compression),
the first seed the same in both.

Where cdexp looks, in order:

1. A file the examiner names: `CDEXP_ZFS_DRAID_MAPS=PATH` (a libzpool, a zfs.ko, or any OpenZFS binary holding it).
2. The userland library: `libzpool.so*` in the system library folders (Linux, FreeBSD), `libzpool*.dylib` (OpenZFS on
   OS X).
3. The kernel module: `/lib/modules/$(uname -r)/**/zfs.ko{,.zst,.xz,.gz}` (Linux), `/boot/kernel/zfs.ko`,
   `/boot/modules/openzfs.ko` (FreeBSD), the OpenZFS on OS X kext, and OpenZFS on Windows' driver.

Each file is opened read-only and read whole (a few MB), never run or loaded. Both byte orders are tried.

## Checking it

A map is used only after it regenerates to the checksum the table carries for it: its rows are made from the two seeds
as OpenZFS makes them (xoroshiro128++, each row a Fisher-Yates shuffle of the one before, the identity first) and
the first word of their Fletcher-4 sum compared. A map that fails is never used: cdexp says which file and which
child count, and reads no dRAID. One map takes about a millisecond, so the pool's own map is checked every time it
is opened; `doctor` checks the maps up to 31 children (0.06 s; all 254 take about 7 s, which the tests do where a table is
named). Measured: all 254 maps of OpenZFS 2.2.2's
table regenerate to their checksums (2026-12-12). So a file that only looks like the table, or a table from an OpenZFS whose maps differ, can
never give a wrong layout silently. The algorithm is written from its description, as for Skein and Edon-R, and the
checksums are the proof it is right.

The table is read once per run and not kept: nothing of it is written to cdexp's cache or config.

## Reading the pool

With the map: a block's offset gives its row and group; the row's permutation (the map row, rotated by the
iteration, `(base[c] + iteration) % children`) gives each column's child; data, parity and distributed spares as the
vdev's configuration (`draid_ndata`, `draid_nparity`, `draid_nspares`, `draid_ngroups` in the label) says. Missing
children are rebuilt from parity as RAID-Z's are (P, Q, R; `cdexp/zfs/raidz.py`'s general solver).

## Tests

The table cannot be in the repository, so:

- The scanner and the checker are tested on a synthetic table: records made by cdexp's own generator with random
  seeds and their computed checksums, put in a byte string at an odd offset, in both byte orders; and a damaged one
  that must be refused.
- The pool tests (a dRAID pool made by OpenZFS 2.2.2 in the cdexp-zfs VM, in `tests/fixtures/zfs`: the pool's bytes
  are test data, not OpenZFS's code) run only where a table is found, else skip, saying so. The Linux ARM64 session
  and the VM have OpenZFS; on the Mac they run when `CDEXP_ZFS_DRAID_MAPS` names a copy of the VM's libzpool kept
  outside the repository.

## What the examiner is told

- `cdexp doctor`: "OpenZFS (dRAID maps)": where the maps were found and how many, or missing with what is lost and how to
  name a copy; a warning naming any child count whose map does not check out.
- On a dRAID pool with none: "dRAID needs OpenZFS's permutation maps, read from an installed OpenZFS (none found in
  ...): install OpenZFS, or name a libzpool or zfs.ko with CDEXP_ZFS_DRAID_MAPS".
- The volume's details name the file the maps were read from, so a report can say so.
