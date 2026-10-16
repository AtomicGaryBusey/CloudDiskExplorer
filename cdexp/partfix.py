"""Bounds for dissect.volume's MBR and GPT readers, which trust the partition table on hostile disks.

- MBR: extended partitions are followed into their EBRs with no record of where they have been, so an EBR that
  points to itself recurses until RecursionError, and EBRs naming several extended entries each (a DAG) are
  walked once per path: 4^k partitions from k sectors.
- GPT: the header's entry count and entry size are used as given. A count of 0xFFFFFFFF with an entry size of 0
  re-reads one entry four billion times and keeps every partition it finds.

`patch()` makes the MBR walk visit each EBR once (at most MAX_EBRS of them) and refuses a GPT whose entry array
is not one the specification allows (entries of 128 x 2^n bytes, at most MAX_GPT_TABLE bytes in all). Both raise
DiskError with the reason, which is also left on the disk object as `cdexp_partition_problem` so the volume list
can say why the table was not read.
"""

from __future__ import annotations

MAX_EBRS = 256                # Linux reads at most 256 partitions per disk
MAX_GPT_TABLE = 4 << 20       # bytes of GPT entries (the usual array is 16 KiB: 128 entries of 128 bytes)

_patched = False


def _note(fh, reason: str) -> None:
    try:
        fh.cdexp_partition_problem = reason
    except AttributeError:
        pass


def patch() -> None:
    global _patched
    if _patched:
        return
    from dissect.volume.disk.partition import Partition
    from dissect.volume.disk.schemes import gpt, mbr
    from dissect.volume.exceptions import DiskError

    def _partitions(self, table, offset, num_start=0, ebr_offset=None, _seen=None):
        # dissect.volume.disk.schemes.mbr.MBR._partitions, with each EBR visited once
        seen = set() if _seen is None else _seen
        for num, partition in enumerate(table.part):
            if partition.type == 0x00:
                continue
            part_offset = offset + partition.sector_ofs * self.sector_size
            if partition.type in (0x05, 0x0F, 0x85):  # extended
                if not ebr_offset:
                    ebr_offset = part_offset
                else:   # chained extended entries are relative to the first one
                    part_offset = ebr_offset + partition.sector_ofs * self.sector_size
                if part_offset in seen:
                    reason = f"the extended partition chain comes back to the EBR at byte {part_offset}"
                    _note(self.fh, reason)
                    raise DiskError(reason)
                seen.add(part_offset)
                if len(seen) > MAX_EBRS:
                    reason = f"more than {MAX_EBRS} extended boot records"
                    _note(self.fh, reason)
                    raise DiskError(reason)
                self.fh.seek(part_offset)
                e_mbr = mbr.c_mbr.mbr_s(self.fh)
                yield from _partitions(self, e_mbr, part_offset, num_start + num, ebr_offset, seen)
                continue
            yield Partition(disk=self, number=num_start + num + 1, offset=part_offset,
                            size=partition.sector_size * self.sector_size, type=partition.type,
                            flags=partition.bootable, raw=partition)

    original_gpt = gpt.GPT._partitions

    def _gpt_partitions(self):
        count, size = self.gpt.partition_table_count, self.gpt.partition_entry_size
        if size < 128 or size & (size - 1) or count * size > MAX_GPT_TABLE:
            reason = (f"the GPT header declares {count} entries of {size} bytes (entries are 128 x 2^n bytes, "
                      f"at most {MAX_GPT_TABLE >> 20} MiB of them here)")
            _note(self.fh, reason)
            raise DiskError(reason)
        return original_gpt(self)

    mbr.MBR._partitions = _partitions
    gpt.GPT._partitions = _gpt_partitions
    _patched = True
