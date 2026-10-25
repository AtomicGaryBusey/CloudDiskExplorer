`GPT._partitions` read `partition_table_count` entries, each at `base + n * partition_entry_size`, as the header gave them, unchecked:
- **An entry size of 0** with a count of `0xFFFFFFFF` read the same entry four billion times.
- **An entry size that is not 128 x 2^n** read entries at the wrong spacing and listed what it found as partitions, with no error.
- **A large count** read as far as the disk went, or ended in a bare `EOFError`.

`GPT.__init__` now checks both values after the signature and raises `DiskError`:
- unless the entry size is 128 x 2^n bytes, the sizes the UEFI specification allows;
- if the entry array is larger than `MAX_PARTITION_ARRAY_SIZE` (4 MiB; the usual array is 16 KiB, 128 entries of 128 bytes).

Linux is stricter and accepts only 128-byte entries (`block/partitions/efi.c`, `is_gpt_valid`). The 4 MiB cap is a choice, not a rule: the specification sets a 16 KiB minimum and no maximum, and I know of no disk with a larger array (the usual tools write 128 entries); it can be raised if one turns up.

A refused header is handled as a bad signature already is: with a 0xEE entry, `Disk` tries the other sector size and then raises. So a header damaged to a size of 0 and a count of 0, which used to give a hybrid disk's MBR partitions, now does not open.

**Testing:**
- `tests/disk/test_gpt.py::test_gpt_entry_array_bounds` takes the existing `gpt.bin` and sets the header to three cases. All three are refused before any entry is read.
  - size 0 with a count of `0xFFFFFFFF` (on `main`, never returns);
  - size 100 (on `main`, accepted);
  - 2^20 entries of 128 bytes (on `main`, `EOFError`).
- `tox -e lint` and `tox -e py3` pass.

Fixes #ISSUE
