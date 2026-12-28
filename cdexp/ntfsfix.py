"""Workarounds for two dissect.ntfs bugs: attributes near the end of an MFT record are dropped, and the last part of some
compressed files is given as it lies on the disk.

Reported upstream as fox-it/dissect.ntfs#60.

`AttributeHeader` always reads 72 bytes (the size of a non-resident attribute header), even for a
resident attribute whose header is 24 bytes. When an attribute starts in the last 72 bytes of a
record, that read hits the end of the record and raises EOFError, which `MftRecord.attributes`
treats as "no more attributes": the attribute silently disappears. Found on a file with 1,101 hard
links whose resident $DATA sat at offset 960 of a 1,024-byte record; dissect reported the file as
having no data.

`patch()` pads the header read with zeros when fewer than 72 bytes remain, the attribute is resident and its 24
bytes are all there: fields beyond them are never used for a resident attribute. A non-resident header cut short
still ends the list, as in dissect (until 2026-10-25 it was padded too, so its run list and sizes read as zeros);
the fix offered upstream does the same.

NTFS compresses a file in units of 16 clusters: one that takes fewer on the disk (clusters, then a hole) is compressed. dissect's
CompressedRunlistStream takes the last unit for one that is not where the clusters hold as many bytes as the file still has: a
file of 4,096 bytes in one cluster, or of 69,632 whose last 4,096 are, was given in its compressed form, with nothing said
(found 2026-12-28 on volumes that ntfs-3g wrote; Windows 11 writes the same, tests/fixtures/ntfs-compressed.vhd.xz). `unit` reads
each by the hole. Clusters of that length that hold no compressed data at all are still given as they are.
"""

from __future__ import annotations

import io
import json
import struct
from bisect import bisect_right

from .unread import failed_because, unanswered

_patched = False

RESIDENT_HEADER_SIZE = 24   # the common header and its Resident form


CHUNK = 4096                # bytes that each LZNT1 chunk of a unit stands for
MAX_UNIT = 4                # a unit is 2 ** 4 clusters on every NTFS volume


class DamagedUnit(OSError):
    pass


def _chunk(body: bytes) -> bytes:
    """An LZNT1 chunk's bytes, at most CHUNK. dissect's decoder gives others for a copy from before the chunk's start, and
    has no end; here each is damage (LookupError or ValueError)."""
    out, at = bytearray(), 0
    while at < len(body):
        flags = body[at]
        at += 1
        for bit in range(8):
            if at >= len(body):
                break
            if not flags >> bit & 1:
                out.append(body[at])
                at += 1
                continue
            token = body[at] | body[at + 1] << 8
            at += 2
            length_bits = 12 - max(0, (len(out) - 1).bit_length() - 4)
            back, length = (token >> length_bits) + 1, (token & (1 << length_bits) - 1) + 3
            if back > len(out):
                raise ValueError("a copy from before the chunk's start")
            if back >= length:
                out += out[len(out) - back:len(out) - back + length]
            else:
                out += (out[-back:] * (length // back + 1))[:length]
    if len(out) > CHUNK:
        raise ValueError("over 4 KiB")
    return bytes(out)


def unit(raw: bytes, size: int) -> bytes:
    """The `size` bytes of a compressed unit from its clusters. A chunk that gives fewer than its 4 KiB, and a unit with
    fewer chunks, go on in zeros."""
    out, at = bytearray(), 0
    while at + 2 <= len(raw) and len(out) < size:
        head, = struct.unpack_from("<H", raw, at)
        if not head:
            break
        end = at + 3 + (head & 0xFFF)
        if head & 0x7000 != 0x3000 or end > len(raw):
            raise DamagedUnit(f"a compressed unit is damaged: its chunk {len(out) // CHUNK} does not begin as one, or goes on past it")
        try:
            chunk = _chunk(raw[at + 2:end]) if head & 0x8000 else raw[at + 2:end]
        except (ValueError, LookupError):
            raise DamagedUnit(f"a compressed unit is damaged: its chunk {len(out) // CHUNK} does not decompress") from None
        out += chunk.ljust(CHUNK, b"\0")
        at = end
    return bytes(out[:size]).ljust(size, b"\0")


def _set_runs(self, runs) -> None:
    """CompressedRunlistStream.runlist: the runs and the cluster of the file each begins at. dissect makes a list of every
    unit, so a size that a crafted record claims filled the memory. A run of a negative length is damage: the file is read as
    far as that, and ends in an error."""
    self._runlist, self._begins, at = runs, [], 0
    for _, count in runs:
        if count < 0:
            break
        self._begins.append(at)
        at += count


def _runs_of(self, number: int):
    """The runs of the unit `number`, (cluster or None for a hole, how many), as far as there are any."""
    at, end = number << self.compression_unit, number + 1 << self.compression_unit
    for one in range(max(0, bisect_right(self._begins, at) - 1), len(self._begins)):
        begin = self._begins[one]
        if begin >= end:
            return
        lcn, count = self._runlist[one]
        first, last = max(at, begin), min(end, begin + count)
        if last > first:
            yield (None if lcn is None else lcn + first - begin), last - first


def given_raw_before(stream) -> bool:
    """Whether dissect alone (cdexp before 2026-12-28) gave the end of this stream still compressed."""
    if not isinstance(stream, _compressed_class()):       # a resident one's is not
        return False
    number = (stream.size - 1) // stream.compression_unit_size
    left, runs = stream.size - number * stream.compression_unit_size, list(_runs_of(stream, number))
    for at, (lcn, count) in enumerate(runs):
        if lcn is None:
            return False
        left -= count * stream.block_size
        if not left:
            return any(lcn is None for lcn, _ in runs[at + 1:])
    return False


def _compressed_class():
    from dissect.ntfs.stream import CompressedRunlistStream

    return CompressedRunlistStream


def compressed_ends(volume, rows, stop_after: int | None = None) -> tuple[dict, str, bool]:
    """`find --with compressed-end`, as xattrs.having gives its rows: the files that hold a stream of which
    `given_raw_before` is true. Only the MFT is read, and only the records of entries with a stream that ends where a cluster
    does. (Not by their mark as compressed, which somebody can clear without changing how the file is read.)"""
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    from .bounded import short
    from .files import ntfs_record

    kept, looked, broken, first = {}, 0, 0, None
    for at, row in enumerate(rows):
        if stop_after is not None and len(kept) > stop_after:
            break
        looked += 1
        sizes = list(json.loads(row["streams"] or "{}").values())
        # a folder's own data, which a junction can have too; a folder's size is none or 0
        sizes += [json.loads(row["ntfs"] or "{}").get("dir_data", 0), row["size"] or 0 if row["kind"] == "dir" else row["size"]]
        if row["ref"] is None or all(size is not None and (not size or size % volume.fs.cluster_size) for size in sizes):
            continue
        try:
            attributes = ntfs_record(volume.fs, row["ref"]).attributes
            for name in dict.fromkeys(a.name for a in attributes.get(ATTRIBUTE_TYPE_CODE.DATA, ())):
                held = attributes.find(name, ATTRIBUTE_TYPE_CODE.DATA)
                if given_raw_before(held.open()):
                    kept[at] = ((), 0)
                    break
        except Exception as exc:        # noqa: BLE001 - a damaged record fails anywhere: counted, and said
            if unanswered(exc) is not None:
                raise
            broken += 1
            first = first or f"{short(row['path'], 200)}: {failed_because(exc)}"
    said = (f"by the end of compressed files: {looked} entries looked at, {len(kept)} whose contents cdexp gave wrong before "
            "2026-12-28 (the last part still compressed); they are read right now")
    if broken:
        said += f"; {broken} more could not be looked at, the first {first}"
    if looked < len(rows):
        said += f"; {len(rows) - looked} more NOT looked at, as the result list is full: narrow with the other filters"
    return kept, said, looked == len(rows)


def _read_units(self, offset: int, length: int) -> bytes:
    """CompressedRunlistStream._read: whole units, from the start of one."""
    if self.compression_unit > MAX_UNIT:
        raise DamagedUnit(f"compressed in units of 2 ** {self.compression_unit} clusters, which NTFS does not have")
    size, out = self.compression_unit_size, []
    for number in range(offset // size, -(-(offset + length) // size)):
        raw, hole = bytearray(), False
        for lcn, count in _runs_of(self, number):
            if lcn is None:
                hole = True
                continue
            self._fh.seek(lcn * self.block_size)
            piece = self._fh.read(count * self.block_size)
            if len(piece) < count * self.block_size:
                raise DamagedUnit("a compressed unit lies past the end of the volume")
            raw += piece
        if not hole and len(raw) < min(size, self.size - number * size):
            raise DamagedUnit("the file's runs end before its size")
        if hole and raw:
            try:
                raw = unit(bytes(raw), size)
            except DamagedUnit:
                if len(raw) != self.size - number * size:
                    raise
        out.append(bytes(raw).ljust(size, b"\0"))
    return b"".join(out)


def patch() -> None:
    global _patched
    if _patched:
        return
    from .names import patch_wchar

    patch_wchar()  # names with lone UTF-16 surrogates (names.py)
    from dissect.ntfs import attr, stream
    from dissect.ntfs.c_ntfs import c_ntfs

    size = len(c_ntfs._ATTRIBUTE_RECORD_HEADER)

    def __init__(self, fh, offset: int, record=None):
        self.fh = fh
        self.offset = offset
        self.record = record
        fh.seek(offset)
        raw = fh.read(size)
        if len(raw) < size and len(raw) >= RESIDENT_HEADER_SIZE and raw[8] == 0:   # resident (FormCode 0)
            raw = raw.ljust(size, b"\x00")
        self.header = c_ntfs._ATTRIBUTE_RECORD_HEADER(io.BytesIO(raw))   # EOFError when cut short otherwise

    attr.AttributeHeader.__init__ = __init__
    stream.CompressedRunlistStream._read = _read_units
    stream.CompressedRunlistStream.runlist = property(lambda self: self._runlist, _set_runs)
    _patched = True
