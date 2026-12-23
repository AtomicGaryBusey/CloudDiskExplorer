"""Bounds for dissect.volume's MBR, GPT and APM readers, which trust the partition table on hostile disks.

- MBR: extended partitions are followed into their EBRs with no record of where they have been, so an EBR that
  points to itself recurses until RecursionError, and EBRs naming several extended entries each (a DAG) are
  walked once per path: 4^k partitions from k sectors. An entry of zero sectors is skipped, as Linux skips it: HTC
  phones end the chain with an extended link of length 0 (NIST CFReDS's HTC One XL and One Mini chip-offs).
- GPT: the header's entry count and entry size are used as given. A count of 0xFFFFFFFF with an entry size of 0
  re-reads one entry four billion times and keeps every partition it finds.
- APM: entries after the first are read 512 bytes apart and partitions placed in 512-byte blocks, whatever block size
  the driver descriptor gives: on an iPod (4096-byte blocks, NPS's 2009 iPod160) the HFS+ volume was not found. And
  the first entry's count is used as given (a 32-bit number).

`patch()` makes the MBR walk visit each EBR once (at most MAX_EBRS of them) and refuses a GPT whose entry array
is not one the specification allows (entries of 128 x 2^n bytes, at most MAX_GPT_TABLE bytes in all), and reads an
Apple partition map in its driver descriptor's block size, at most MAX_APM_ENTRIES entries. They raise
DiskError with the reason, which is also left on the disk object as `cdexp_partition_problem` so the volume list
can say why the table was not read.
"""

from __future__ import annotations

MAX_EBRS = 256                # Linux reads at most 256 partitions per disk
MAX_GPT_TABLE = 4 << 20       # bytes of GPT entries (the usual array is 16 KiB: 128 entries of 128 bytes)
MAX_APM_ENTRIES = 256         # Apple partition map entries read (a Mac disk has a handful)
APM_BLOCKS = (512, 1024, 2048, 4096)   # driver-descriptor block sizes read (iPods: 4096; Macs: 512)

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
            # An entry of no sectors is empty, as Linux reads it (block/partitions/msdos.c): HTC phones end their EBR
            # chain with a type-5 link of start 0 and length 0, which would otherwise lead back to the first EBR.
            if partition.type == 0x00 or partition.sector_size == 0:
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
        return _whole(self, original_gpt(self))

    def _whole(self, found):
        # dissect.volume makes a GPT partition (last_lba - first_lba) sectors long, but the entry's last LBA is
        # inclusive (UEFI 2.10, 5.3.3), so every partition lost its last sector: the backup of an NTFS boot sector,
        # ZFS's last two labels. Set from the entry itself (not one sector added), it stays right if dissect.volume
        # takes the open fix-up (fox-it/dissect.volume#79, not ours).
        for part in found:
            # A hybrid MBR's own partitions come in the same list, their entries an MBR's, with no last LBA: asking for
            # one raised, and the disk was read as its MBR alone, every GPT partition missing (a Mac with Boot Camp)
            entry = getattr(part, "raw", None)
            if hasattr(entry, "last_lba"):      # one that ends before it starts holds nothing (its size was negative)
                part.size = max(0, entry.last_lba - entry.first_lba + 1) * self.sector_size
            yield part

    mbr.MBR._partitions = _partitions
    gpt.GPT._partitions = _gpt_partitions

    original_gpt_init = gpt.GPT.__init__

    def _gpt_init(self, fh, sector_size: int = 512):
        # dissect.volume reads the GPT header where the protective MBR's 0xEE entry starts; the UEFI specification
        # puts it at LBA 1 whatever that entry says. A ZTE Z970 chip-off (NIST CFReDS) has the entry at LBA 0.
        start = fh.tell()
        try:
            original_gpt_init(self, fh, sector_size)
            return
        except DiskError as exc:
            if "Invalid GPT signature" not in str(exc):
                raise
            fh.seek(start + sector_size)
            if fh.read(8) != b"EFI PART":
                raise
        self.fh, self.sector_size = fh, sector_size
        fh.seek(start)
        self.mbr = mbr.MBR(fh, sector_size=sector_size)
        fh.seek(start + sector_size)
        self.gpt = gpt.c_gpt.GPT_HEADER(fh)
        self.partitions = list(self._partitions())
        try:
            fh.cdexp_partition_note = ("GPT read at LBA 1, where the specification puts it: the protective MBR's 0xEE "
                                       "entry names another sector")
        except AttributeError:
            pass

    gpt.GPT.__init__ = _gpt_init

    from dissect.volume.disk.schemes import apm

    def _apm_init(self, fh, sector_size: int = 512):
        # dissect.volume.disk.schemes.apm.APM.__init__, in the driver descriptor's block size
        self.fh, self.sector_size = fh, sector_size
        start = fh.tell()
        first = apm.c_apm.partition_entry(fh)
        block = sector_size
        if first.signature == b"ER":   # the driver descriptor: its block size is in the field after the signature
            block = first.reserved_1
            if block not in APM_BLOCKS:
                _note(fh, f"an Apple partition map in {block}-byte blocks")
                raise DiskError(f"an Apple partition map in {block}-byte blocks (known: 512 to 4096)")
            fh.seek(start + block)
            first = apm.c_apm.partition_entry(fh)
        if first.signature != b"PM":
            raise DiskError(f"Invalid APM signature, expected 'PM', got {first.signature!r}.")
        if first.partition_count > MAX_APM_ENTRIES:
            reason = f"an Apple partition map of {first.partition_count} entries (at most {MAX_APM_ENTRIES} read)"
            _note(fh, reason)
            raise DiskError(reason)
        self.apm, self.block_size = first, block
        self._partitions_offset = fh.tell() - len(apm.c_apm.partition_entry) + block   # the next entry, a block on
        self.partitions = list(self._partitions())

    def _apm_partitions(self):
        for i in range(self.apm.partition_count):
            if i == 0:
                p = self.apm
            else:
                self.fh.seek(self._partitions_offset + (i - 1) * self.block_size)
                p = apm.c_apm.partition_entry(self.fh)
                if p.signature != b"PM":
                    _note(self.fh, f"entry {i + 1} of the Apple partition map has no PM signature")
                    break
            yield Partition(disk=self, number=i + 1, offset=p.partition_start * self.block_size,
                            size=p.partition_size * self.block_size,
                            type=p.partition_type.rstrip(b"\x00").decode(errors="replace"),
                            name=p.partition_name.rstrip(b"\x00").decode(errors="replace"), raw=p)

    apm.APM.__init__ = _apm_init
    apm.APM._partitions = _apm_partitions
    _patched = True
