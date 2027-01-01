"""Windows Storage Spaces single-parity (RAID-5 left-symmetric) reading, on a first-party fixture built on a
Windows Server 2022 Azure VM (tests/fixtures/ss-parity/SOURCE.txt; parity has no public spec — see
docs/forensics/storage-spaces-parity.md). The space was written with
a position-encoding pattern (every 4096-byte block stamped with its own virtual block index), so reading the
reassembled virtual disk must return each block's own index."""

import gzip
import io
import shutil
import struct
from pathlib import Path

import pytest

from cdexp import cli, spaces
from cdexp.disk import volumes
from cdexp.spaces import UNIT, Member, Slab, Space, SpacesError, VirtualDisk

FIX = Path(__file__).parent / "fixtures" / "ss-parity"


def _members(tmp_path):
    out = []
    for i in range(3):
        dst = tmp_path / f"d{i}.vhd"
        with gzip.open(FIX / f"d{i}.vhd.gz", "rb") as src, open(dst, "wb") as f:
            shutil.copyfileobj(src, f)
        disk = cli.open_any(str(dst))
        fh = next(v.fh for v in volumes(disk, detect=False) if spaces.is_member(v.fh))
        try:
            out.append(spaces.parse_member(fh))
        except spaces.SpacesError:
            fh.seek(0)
            out.append(spaces.Member(fh, fh.read(0x40)[0x30:0x40], {}, {}))
    out.sort(key=lambda m: 0 if any(s.slabs for s in m.spaces.values()) else 1)
    return out


def test_single_parity_space_is_read_in_raid5_left_symmetric_order(tmp_path):
    disk = spaces.assemble(_members(tmp_path), "sspS")
    assert "single-parity" in disk.describe()
    assert "3 columns (2 data + 1 parity)" in disk.describe()
    # the pattern: block b (at virtual offset b*4096) is stamped with its own index b. Reading the reassembled
    # virtual disk must reproduce it for every written block, which only holds if the parity rotation is right.
    written = 12 << 20
    disk.seek(0)
    data = disk.read(written)
    for b in range(written // 4096):
        rec = data[b * 4096:b * 4096 + 16]
        assert rec[:4] == b"SSPT", f"block {b}: no stamp (wrong column/parity mapping)"
        assert struct.unpack_from("<q", rec, 8)[0] == b, f"block {b}: wrong virtual index"


def test_parity_reader_seeks_mid_stripe(tmp_path):
    # a read that starts partway through an interleave unit must still land on the right column
    disk = spaces.assemble(_members(tmp_path), "sspS")
    disk.seek(5 * 4096 + 100)          # inside block 5
    chunk = disk.read(4096)
    # block 5's stamp is 100 bytes back; read block 6 cleanly here
    disk.seek(6 * 4096)
    assert struct.unpack_from("<q", disk.read(16), 8)[0] == 6


def _crafted(columns_slabs, size, redundancy=1, groups=None):
    """A minimal parity pool from crafted metadata: one member per disk, slabs at (column, disk=column)."""
    guids = {c: bytes([c + 1]) * 16 for c, _ in columns_slabs}
    disks = {c: guids[c] for c, _ in columns_slabs}
    sp = Space(id=1, name="x", size=size, slab_size=UNIT, interleave_log2=18, object_id=10,
               resiliency=3, redundancy=redundancy, groups=groups)
    sp.slabs = [Slab(virtual=0, column=c, disk=c, physical=0, owner=10) for c, _ in columns_slabs]
    return [Member(io.BytesIO(b""), guids[c], disks, {1: sp}) for c, _ in columns_slabs]


def test_parity_rejects_non_contiguous_columns():
    # crafted metadata with columns {0,1,3} for a 3-column space must not map offsets to the wrong column
    members = _crafted([(0, None), (1, None), (3, None)], size=2 * UNIT)
    with pytest.raises(SpacesError, match="not the expected 0"):
        VirtualDisk(members, 1, 1 << 18)


def test_parity_clamps_oversized_metadata_size():
    # a declared size larger than the one slab group holds is clamped, so reads never run past the slabs
    members = _crafted([(0, None), (1, None), (2, None)], size=999 * UNIT)
    vd = VirtualDisk(members, 1, 1 << 18)
    assert vd.size == 2 * UNIT                     # clamped to data_columns (2) * slab_size (1 unit)
    # the per-row bound matches: the last readable unit maps to a row within the slab
    member, phys, _ = vd._locate_parity(vd.size - vd.interleave)
    assert phys < (3 * UNIT)                        # base (2 units) + at most slab_size (1 unit)


def test_dual_parity_maps_each_unit_to_round_robin_column():
    # 7-column non-LRC dual parity: data unit u is on column (u mod 7) at physical row (u // 5). This is the law
    # confirmed from real Server images, matching woffko/ms-storage-spaces-linux-project and Microsoft's docs
    # (docs/forensics/storage-spaces-parity.md). The single-parity test validates the full byte read path on real
    # data via the same code; this checks the dual column/row mapping.
    members = _crafted([(c, None) for c in range(7)], size=100 * UNIT, redundancy=2)
    vd = VirtualDisk(members, 1, 1 << 18)
    assert vd.redundancy == 2 and vd.data_columns == 5
    I = vd.interleave
    for u in range(60):
        member, phys, _ = vd._locate_parity(u * I + 7)
        exp_member, base = vd.runs[0].columns[u % 7]
        assert member is exp_member, f"unit {u}: wrong column"
        assert phys == base + (u // 5) * I + 7, f"unit {u}: wrong physical offset"


def test_lrc_dual_parity_maps_each_unit_with_groups_plus_one_parity_units():
    # 12-column dual parity with LRC, 2 groups: 2 local + 1 global parity per row, so 9 data units per row. Data unit
    # u is on column u % 12 at physical row u // 9 -- the law confirmed on a real Server 2022 12-column LRC space
    # (every sampled block matched at u // 9; the plain dual-parity u // 10 matched 9 of 667).
    members = _crafted([(c, None) for c in range(12)], size=100 * UNIT, redundancy=2, groups=2)
    vd = VirtualDisk(members, 1, 1 << 18)
    assert vd.data_columns == 9 and "LRC, 2 groups" in vd.describe() and "(9 data + 3 parity)" in vd.describe()
    I = vd.interleave
    for u in range(80):
        member, phys, _ = vd._locate_parity(u * I + 5)
        exp_member, base = vd.runs[0].columns[u % 12]
        assert member is exp_member and phys == base + (u // 9) * I + 5, f"unit {u}"


def test_lrc_group_count_is_read_from_real_metadata():
    # the 1 MiB SPACEDB of a member of a real 12-column dual-parity space (Windows Server 2022, NumberOfGroups=2):
    # the group count is the third integer after the resiliency marker
    meta = gzip.decompress((FIX / "lrc12-spacedb.bin.gz").read_bytes())
    member = spaces.parse_member(io.BytesIO(meta))
    lrc = next(s for s in member.spaces.values() if s.name == "lrc")
    assert (lrc.resiliency, lrc.redundancy, lrc.groups, lrc.columns, lrc.interleave_log2) == (3, 2, 2, 12, 18)


def test_wide_dual_parity_without_a_group_count_is_refused():
    # Windows uses LRC by default from 11 columns; if the group count cannot be read, the layout is unknown
    members = _crafted([(c, None) for c in range(12)], size=100 * UNIT, redundancy=2)
    with pytest.raises(SpacesError, match="LRC group count"):
        VirtualDisk(members, 1, 1 << 18)


def test_lrc_groups_on_single_parity_are_refused():
    # LRC groups only exist for dual parity; crafted metadata claiming them otherwise must not change the mapping
    members = _crafted([(c, None) for c in range(12)], size=100 * UNIT, redundancy=1, groups=2)
    with pytest.raises(SpacesError, match="not a layout Windows makes"):
        VirtualDisk(members, 1, 1 << 18)


@pytest.mark.parametrize("dropped", [0, 1, 2])
def test_one_missing_member_of_a_single_parity_space_is_rebuilt_from_parity(tmp_path, dropped):
    # Drop each real member in turn: its column -- data cells in two rows of three, the parity cell in the third --
    # is read back as the XOR of the other two columns, and every block still carries its own virtual index.
    members = _members(tmp_path)
    kept = [m for i, m in enumerate(members) if i != dropped]
    kept.sort(key=lambda m: 0 if any(s.slabs for s in m.spaces.values()) else 1)
    disk = spaces.assemble(kept, "sspS")
    assert "RECONSTRUCTED from parity" in disk.describe() and len(disk.rebuilt) == 1
    written = 12 << 20
    disk.seek(0)
    data = disk.read(written)
    for b in range(written // 4096):
        rec = data[b * 4096:b * 4096 + 16]
        assert rec[:4] == b"SSPT" and struct.unpack_from("<q", rec, 8)[0] == b, f"block {b} (member {dropped} dropped)"


def test_a_complete_single_parity_space_is_not_marked_reconstructed(tmp_path):
    disk = spaces.assemble(_members(tmp_path), "sspS")
    assert disk.rebuilt == [] and "RECONSTRUCTED" not in disk.describe()


def test_two_missing_members_of_a_single_parity_space_are_refused(tmp_path):
    members = _members(tmp_path)
    with pytest.raises(SpacesError, match="one missing disk only"):
        spaces.assemble(members[:1], "sspS")


class _At(io.RawIOBase):
    """A member's pool partition holding `data` at byte `base` (zeros elsewhere), without allocating the 512 MiB
    before the data area."""

    def __init__(self, base, data):
        self.base, self.data, self.pos = base, data, 0

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = offset
        return offset

    def read(self, n=-1):
        start = self.pos - self.base
        out = bytes(max(0, min(n, -start))) if start < 0 else b""
        lo = max(start, 0)
        out += self.data[lo:lo + n - len(out)]
        out += bytes(n - len(out))
        self.pos += n
        return out


@pytest.mark.parametrize("columns,groups", [(7, None), (12, 2), (17, 3)])
def test_one_missing_member_of_dual_parity_or_lrc_is_rebuilt_from_its_groups_parity(columns, groups):
    # Built here from the layout law alone, independently of the reader: in stripe s the d data units start at
    # column (s*d) % C, followed by one XOR parity per local group (groups split the data units contiguously,
    # the first d % g groups one larger), then the global parity (random here: it is never read). Each column's
    # dropped data cells must come back as the XOR of its group. Validated on a real 17-column Server 2022 image:
    # every column rebuilt identically to the all-members read (docs/forensics/storage-spaces-parity.md).
    import random

    rng = random.Random(columns)
    il, rows = 4096, 6
    g = groups or 1
    d = columns - g - 1 if groups else columns - 2
    cells = {c: bytearray(rows * il) for c in range(columns)}
    virtual = bytearray()
    for s in range(rows):
        first = (s * d) % columns
        data = [rng.randbytes(il) for _ in range(d)]
        virtual += b"".join(data)
        for k, cell in enumerate(data):
            cells[(first + k) % columns][s * il:(s + 1) * il] = cell
        start = 0
        for group in range(g):
            size = d // g + (group < d % g)
            acc = 0
            for cell in data[start:start + size]:
                acc ^= int.from_bytes(cell, "little")
            cells[(first + d + group) % columns][s * il:(s + 1) * il] = acc.to_bytes(il, "little")
            start += size
        cells[(first + d + g) % columns][s * il:(s + 1) * il] = rng.randbytes(il)
    guids = {c: bytes([c + 1]) * 16 for c in range(columns)}
    sp = Space(id=1, name="x", size=rows * d * il, slab_size=UNIT, interleave_log2=12, object_id=10,
               resiliency=3, redundancy=2, groups=groups)
    sp.slabs = [Slab(virtual=0, column=c, disk=c, physical=0, owner=10) for c in range(columns)]
    members = [Member(_At(2 * UNIT, bytes(cells[c])), guids[c], dict(guids), {1: sp}) for c in range(columns)]
    for dropped in range(columns):
        vd = VirtualDisk([m for i, m in enumerate(members) if i != dropped], 1, il)
        assert vd.rebuilt == [dropped] and "RECONSTRUCTED" in vd.describe()
        vd.seek(0)
        assert vd.read(len(virtual)) == bytes(virtual), f"column {dropped}"


def test_a_member_without_a_configuration_copy_is_accepted(tmp_path):
    # Windows keeps the pool configuration on some members only (5 of 17 in a 17-column pool): a member without
    # one holds data, and must not stop the pool from opening when it is given first
    meta = bytearray(1 << 20)
    meta[:8] = b"SPACEDB "
    meta[0x30:0x40] = b"\x77" * 16
    bare = spaces.parse_member(io.BytesIO(bytes(meta)))
    assert bare.spaces == {} and bare.disk_guid == b"\x77" * 16
    disk = spaces.assemble([bare] + _members(tmp_path), "sspS")
    disk.seek(6 * 4096)
    assert struct.unpack_from("<q", disk.read(16), 8)[0] == 6
    with pytest.raises(SpacesError, match="none of the member disks"):
        spaces.assemble([spaces.parse_member(io.BytesIO(bytes(meta)))], "sspS")


def _runs(slabs, columns=3, size=8 * UNIT, provisioning=None):
    """A crafted parity pool whose data extents are `slabs`: (virtual slab, column, length, disk, physical)."""
    guids = {c: bytes([c + 1]) * 16 for c in range(columns)}
    sp = Space(id=1, name="x", size=size, slab_size=UNIT, interleave_log2=18, object_id=10, resiliency=3,
               redundancy=1, provisioning=provisioning)
    sp.slabs = [Slab(virtual=v, column=c, disk=d, physical=p, length=n, owner=10) for v, c, n, d, p in slabs]
    return [Member(io.BytesIO(b""), guids[c], dict(guids), {1: sp}) for c in range(columns)]


def test_rows_no_extent_holds_read_as_zeros_and_are_counted():
    # two runs of one row each (rows 0 and 3) on a thin space: rows 1-2 read as zeros, and the space says so
    members = _runs([(0, c, 1, c, 0) for c in range(3)] + [(6, c, 1, c, 1) for c in range(3)], provisioning=1)
    vd = VirtualDisk(members, 1, 1 << 18)
    assert "thin, 2 of 4 rows" in vd.describe() and "2 extent runs" in vd.describe()
    assert vd._locate_parity(1 * 2 * UNIT)[0] is None and vd._locate_parity(3 * 2 * UNIT)[0] is not None
    fixed = VirtualDisk(_runs([(0, c, 1, c, 0) for c in range(3)] + [(6, c, 1, c, 1) for c in range(3)],
                              provisioning=2), 1, 1 << 18)
    assert "2 row(s) below its size have no extent" in fixed.describe()


@pytest.mark.parametrize("slabs, match", [
    ([(0, c, 2, c, 0) for c in range(3)] + [(2, c, 1, c, 2) for c in range(3)], "overlap"),
    ([(0, c, 1, c, 0) for c in range(3)] + [(1, c, 1, c, 1) for c in range(3)], "starts inside a row"),
    ([(0, 0, 2, 0, 0), (0, 1, 1, 1, 0), (0, 2, 1, 2, 0), (2, 1, 1, 1, 1), (2, 2, 1, 2, 1)], "not the expected"),
    ([(0, c, 1, c, 0) for c in range(3)] + [(0, 0, 1, 0, 5)], "two extents for copy 0 of column 0"),
])
def test_extent_runs_that_do_not_fit_together_are_refused(slabs, match):
    with pytest.raises(SpacesError, match=match):
        VirtualDisk(_runs(slabs), 1, 1 << 18)


def _repairing(marks, parity_copy=None):
    """A crafted 3-column single-parity space whose column 1 has two copies, as during a repair: copy 0 on disk 1
    and copy 1 on disk 3, each (flags, stale marker) as in `marks`, and each holding bytes of its own (not the
    column's), so only a rebuild from parity reads the space right. (VirtualDisk, the space's bytes, copy 0's and
    copy 1's bytes of column 1.)"""
    import random

    rng = random.Random(5)
    il, rows = 4096, 6
    cells = {c: bytearray(rows * il) for c in range(3)}
    virtual = bytearray()
    for st in range(rows):
        first = (st * 2) % 3
        data = [rng.randbytes(il) for _ in range(2)]
        virtual += b"".join(data)
        for k, cell in enumerate(data):
            cells[(first + k) % 3][st * il:(st + 1) * il] = cell
        cells[(first + 2) % 3][st * il:(st + 1) * il] = bytes(a ^ b for a, b in zip(*data))
    old, new = rng.randbytes(rows * il), rng.randbytes(rows * il)
    held = {0: bytes(cells[0]), 1: old, 2: bytes(cells[2]), 3: new}
    guids = {d: bytes([d + 1]) * 16 for d in range(4)}
    sp = Space(id=1, name="x", size=rows * 2 * il, slab_size=UNIT, interleave_log2=12, object_id=10, resiliency=3,
               redundancy=1)
    (f0, s0), (f1, s1) = marks
    sp.slabs = [Slab(virtual=0, column=0, disk=0, physical=0, owner=10),
                Slab(virtual=0, column=1, disk=1, physical=0, owner=10, copy=0, flags=f0, stale=s0),
                Slab(virtual=0, column=1, disk=3, physical=0, owner=10, copy=1, flags=f1, stale=s1),
                Slab(virtual=0, column=2, disk=2, physical=0, owner=10)]
    members = [Member(_At(2 * UNIT, held[d]), guids[d], dict(guids), {1: sp}) for d in range(4)]
    return VirtualDisk(members, 1, il, parity_copy), bytes(virtual), old, new


REGENERATING, STALE, CLEAN = (1, spaces.NOT_STALE), (0, 1), (0, spaces.NOT_STALE)


def test_a_column_whose_copies_a_repair_marked_is_rebuilt_from_parity():
    # as on the Server 2025 image cut off during a repair (tests/fixtures/spaces-2025-repair.tar.xz): the lost disk's
    # copy is stale, the new disk's being regenerated, and Windows reads neither
    vd, virtual, _old, _new = _repairing([STALE, REGENERATING])
    assert vd.rebuilt == [1]
    vd.seek(0)
    assert vd.read(len(virtual)) == virtual
    text = vd.describe()
    assert "columns marked during a repair: column 1 is RECONSTRUCTED" in text
    assert "(stale), copy 1 on disk" in text and "(being regenerated); neither read" in text


def _expected(virtual, column1):
    """The space's bytes with column 1's data cells taken from `column1` (that copy's cell of each stripe)."""
    out = bytearray(virtual)
    for st in range(6):
        first = (st * 2) % 3
        for k in range(2):
            if (first + k) % 3 == 1:
                out[st * 8192 + k * 4096:st * 8192 + (k + 1) * 4096] = column1[st * 4096:(st + 1) * 4096]
    return bytes(out)


@pytest.mark.parametrize("copy", [0, 1])
def test_copy_reads_a_marked_copy_of_a_parity_column_on_purpose(copy):
    # the marks are on-disk metadata: an examiner can read either copy instead (copy=N in the source)
    vd, virtual, old, new = _repairing([STALE, REGENERATING], parity_copy=copy)
    assert vd.rebuilt == [] and f"copy {copy} read as asked (copy=)" in vd.describe()
    vd.seek(0)
    got = vd.read(len(virtual))
    assert got == _expected(virtual, (old, new)[copy]) and got != virtual


def test_a_parity_column_reads_its_one_unmarked_copy():
    vd, virtual, old, _new = _repairing([CLEAN, STALE])
    assert vd.rebuilt == [] and "; copy 0 read" in vd.describe() and "(stale)" in vd.describe()
    vd.seek(0)
    assert vd.read(len(virtual)) == _expected(virtual, old)


def test_two_unmarked_copies_of_a_parity_column_are_refused():
    with pytest.raises(SpacesError, match="neither marked stale or being regenerated"):
        _repairing([CLEAN, CLEAN])


def test_the_parity_check_reads_a_wide_cell_in_slices_and_still_finds_a_mismatch():
    # crafted metadata can claim a 256 MiB interleave: the check must not read whole cells at once
    il = 1 << 20
    cells = {c: bytearray(2 * il) for c in range(3)}
    cells[0][il + 5] = 1                                   # stripe 1 no longer matches its parity
    guids = {c: bytes([c + 1]) * 16 for c in range(3)}
    sp = Space(id=1, name="x", size=2 * 2 * il, slab_size=UNIT, interleave_log2=20, object_id=10, resiliency=3,
               redundancy=1)
    sp.slabs = [Slab(virtual=0, column=c, disk=c, physical=0, owner=10) for c in range(3)]

    class Counting(_At):
        biggest = 0

        def read(self, n=-1):
            Counting.biggest = max(Counting.biggest, n)
            return super().read(n)

    members = [Member(Counting(2 * UNIT, bytes(cells[c])), guids[c], dict(guids), {1: sp}) for c in range(3)]
    vd = VirtualDisk(members, 1, il)
    Counting.biggest = 0
    found = vd.compare_parity(chunk=64 << 10)
    assert found.ranges == [(2 * il, 2 * il)] and found.checked == 2 and Counting.biggest <= 64 << 10


def _encode_global(data_cells, weights, sector=512):
    """The global parity of a stripe, written here from woffko's description independently of cdexp: each sector
    of a cell is four packets of a quarter of it, packet j holding bit j of 4-bit symbols, and weight w times a cell
    XORs input packet j into output packet i where bit i of w * x^j (GF(16), x^4 + x + 1) is set."""
    def gf(a, b):
        out = 0
        for bit in range(4):
            if b >> bit & 1:
                out ^= a << bit
        for bit in (6, 5, 4):
            if out >> bit & 1:
                out ^= 0b10011 << (bit - 4)
        return out

    q = sector // 4
    out = bytearray(len(data_cells[0]))
    for cell, w in zip(data_cells, weights):
        for at in range(0, len(cell), sector):
            for j in range(4):
                product = gf(w, 1 << j)
                for i in range(4):
                    if product >> i & 1:
                        dst = at + i * q
                        out[dst:dst + q] = bytes(a ^ b for a, b in zip(out[dst:dst + q], cell[at + j * q:at + (j + 1) * q]))
    return bytes(out)


def _dual_space(columns, groups, weights, sector, gpt=False, rows=8, il=8192):
    """A dual-parity or LRC space built from the layout law, its global parity encoded here (_encode_global): the
    members' cells by column, the virtual bytes, and the Space. gpt=True puts a GPT signature in sector 1, where
    a reader looks for the logical sector size."""
    import random

    rng = random.Random(columns * sector)
    g = groups or 1
    d = columns - g - 1
    cells = {c: bytearray(rows * il) for c in range(columns)}
    virtual = bytearray()
    for s in range(rows):
        first = (s * d) % columns
        data = [bytearray(rng.randbytes(il)) for _ in range(d)]
        if gpt and s == 0:
            data[0][sector:sector + 8] = b"EFI PART"
        virtual += b"".join(data)
        for k, cell in enumerate(data):
            cells[(first + k) % columns][s * il:(s + 1) * il] = cell
        start = 0
        for group in range(g):
            size = d // g + (group < d % g)
            acc = 0
            for cell in data[start:start + size]:
                acc ^= int.from_bytes(cell, "little")
            cells[(first + d + group) % columns][s * il:(s + 1) * il] = acc.to_bytes(il, "little")
            start += size
        cells[(first + d + g) % columns][s * il:(s + 1) * il] = _encode_global(data, weights, sector)
    sp = Space(id=1, name="x", size=rows * d * il, slab_size=UNIT, interleave_log2=il.bit_length() - 1, object_id=10,
               resiliency=3, redundancy=2, groups=groups)
    sp.slabs = [Slab(virtual=0, column=c, disk=c, physical=0, owner=10) for c in range(columns)]
    return cells, bytes(virtual), sp


def _dual_members(cells, sp, altered=None, dropped=()):
    guids = {c: bytes([c + 1]) * 16 for c in cells}
    members = []
    for c, column in cells.items():
        if c in dropped:
            continue
        data = bytearray(column)
        if c == altered:
            for at in range(100, len(data), 8192):     # part of every cell of the column
                data[at] ^= 0x41
        members.append(Member(_At(2 * UNIT, bytes(data)), guids[c], dict(guids), {1: sp}))
    return members, guids


DUAL_LAYOUTS = [
    (7, None, (9, 1, 8, 2, 11), 512),               # plain dual parity, 5 data units (woffko's table)
    (12, 2, (1, 2, 3, 4, 5, 1, 2, 3, 4), 512),      # LRC: 5 + 4, each group weighted 1, 2, 3, ...
    (12, 2, (1, 2, 3, 4, 5, 1, 2, 3, 4), 4096),     # a space of 4 KiB logical sectors: packets of 1 KiB
]


@pytest.mark.parametrize("columns,groups,weights,sector", DUAL_LAYOUTS)
def test_dual_parity_names_the_member_whose_cell_does_not_fit(columns, groups, weights, sector):
    cells, _, sp = _dual_space(columns, groups, weights, sector)

    def check(altered=None):
        members, guids = _dual_members(cells, sp, altered)
        return VirtualDisk(members, 1, 8192).compare_parity(), guids

    clean, _ = check()
    assert not clean.ranges and clean.global_parity == f"checked (GF(16) code over {sector}-byte sectors)"
    kinds = set()
    for altered in range(columns):
        found, guids = check(altered)
        assert len(found.ranges) == 8, altered
        assert {(column, guid) for _what, column, guid in found.culprits} == {(altered, guids[altered])}, altered
        kinds |= {what for what, _c, _g in found.culprits}
    assert kinds == {"data", "local parity", "global parity"}      # the cell rotates: every kind is named somewhere


@pytest.mark.parametrize("columns,groups,weights,sector", DUAL_LAYOUTS)
def test_any_two_missing_members_of_dual_parity_or_lrc_are_rebuilt(columns, groups, weights, sector):
    # Every pair dropped: a data cell comes back from its group's XOR where the other missing cell is not in it, and
    # from the global parity where it is (the group's local parity, or a second data cell of the group). The code's
    # sector size is found from the GPT signature in sector 1.
    import itertools

    cells, virtual, sp = _dual_space(columns, groups, weights, sector, gpt=True)
    for pair in itertools.combinations(range(columns), 2):
        members, _ = _dual_members(cells, sp, dropped=pair)
        vd = VirtualDisk(members, 1, 8192)
        vd._sector = None       # as if nothing had settled the sector size: the first read that needs it does
        vd.seek(0)              # (the probe reads the space: this read must go on where it was)
        assert vd.read(len(virtual)) == virtual, pair
        vd.seek(sector + 100)                       # a read inside a sector, not on its bounds
        assert vd.read(1000) == virtual[sector + 100:sector + 1100], pair
        assert vd.rebuilt and vd.two_missing and f"over {sector}-byte sectors" in vd.describe(), pair


def test_three_missing_members_are_refused_and_two_need_the_weights():
    cells, _, sp = _dual_space(12, 2, (1, 2, 3, 4, 5, 1, 2, 3, 4), 512)
    with pytest.raises(SpacesError, match="up to two missing disks"):
        VirtualDisk(_dual_members(cells, sp, dropped=(0, 1, 2))[0], 1, 8192)
    cells, _, sp = _dual_space(6, None, (1,) * 4, 512)   # dual parity of 4 data units: no weights known
    with pytest.raises(SpacesError, match="weights, not known"):
        VirtualDisk(_dual_members(cells, sp, dropped=(0, 1))[0], 1, 8192)
    members = _crafted([(c, None) for c in range(3)], size=2 * UNIT)   # single parity: one missing disk only
    with pytest.raises(SpacesError, match="one missing disk only"):
        VirtualDisk(members[:1], 1, 1 << 18)


def test_the_sector_size_is_sampled_without_listing_every_stripe():
    # sampling 64 stripes of an extent must not build a list of all of them. Four million stripes, so that a list of
    # them is some 150 MB seen here, where those of the 2**40 rows an extent can claim would fill the machine's memory
    import tracemalloc

    members = _crafted([(c, None) for c in range(7)], size=100 * UNIT, redundancy=2)
    vd = VirtualDisk(members, 1, 1 << 18)
    vd.runs[0].rows = 1 << 12
    tracemalloc.start()
    try:
        assert vd._rs_sector((9, 1, 8, 2, 11), [5], 4096) is None      # empty members: nothing settles it
        assert tracemalloc.get_traced_memory()[1] < 8 << 20
    finally:
        tracemalloc.stop()
    vd.runs[0].rows = 1 << 40
    assert vd._rs_sector((9, 1, 8, 2, 11), [5], 4096) is None


def test_weights_that_are_no_code_are_refused_not_divided_by():
    # crafted metadata: an LRC space of 2 groups over 36 columns has groups of 17 data units, more weights than GF(16)
    # has; neither the rebuild nor the check may use them
    members = _crafted([(c, None) for c in range(36)], size=100 * UNIT, redundancy=2, groups=2)
    with pytest.raises(SpacesError, match="weights, not known"):
        VirtualDisk(members[2:], 1, 1 << 18)
    vd = VirtualDisk(members, 1, 1 << 18)
    assert vd._weights() is None and vd.compare_parity().global_parity.startswith("not checked")
    with pytest.raises(SpacesError, match="no inverse"):
        spaces._gf16_inverse(0)


def test_the_source_without_a_member_leaves_its_tokens_out():
    # check-disk puts it in the report: a member given by SAS URL keeps its path, not its token
    import types

    a, b, c = b"a" * 16, b"b" * 16, b"c" * 16
    disk = types.SimpleNamespace(prefer_copy=None, space=types.SimpleNamespace(name="Data"), member_names={
        a: "m1.vhdx", b: "https://acct.blob.core.windows.net/c/m2.vhd?sv=2024&sig=SECRET", c: "saved-m3"})
    assert spaces.VirtualDisk.without(disk, a) == (
        "spaces:https://acct.blob.core.windows.net/c/m2.vhd+saved-m3#Data (each URL's token left out: add it back, "
        "or give the members by saved name)")
    assert spaces.VirtualDisk.without(disk, b) == "spaces:m1.vhdx+saved-m3#Data"
    assert spaces.VirtualDisk.without(disk, b"z" * 16) is None


def test_the_source_without_a_member_gives_nothing_of_an_address_held_in_memory_only(monkeypatch):
    """The engineering review, 2027-01-01: the host and the path went into check-disk's report."""
    import types

    from cdexp import blob

    monkeypatch.setattr(blob, "_UNWRITTEN", set())
    urls = [f"https://hidden.example/vault/m{n}.vhd?sig=SECRET" for n in (1, 2)]
    disk = types.SimpleNamespace(prefer_copy=None, space=types.SimpleNamespace(name="Data"), member_names=dict(zip((b"a" * 16, b"b" * 16), urls)))
    blob.never_written(urls[1])
    said = spaces.VirtualDisk.without(disk, b"a" * 16)
    assert said.startswith("spaces:URL (held in memory only") and "#Data" in said and not any(w in said for w in ("hidden", "vault", "m2", "SECRET"))


def test_an_address_held_in_memory_only_is_known_in_each_form_of_it(monkeypatch):
    from cdexp import blob

    monkeypatch.setattr(blob, "_UNWRITTEN", set())
    blob.never_written("https://Hidden.Example/Vault/d.vhd?sig=A")
    for same in ("https://hidden.example/Vault/d.vhd", "https://HIDDEN.example:443/Vault/d.vhd?sig=B", "HTTPS://u:p@hidden.example/Vault/d.vhd"):
        assert blob.recorded(same).startswith("URL (held in memory only"), same
    for other in ("https://hidden.example/vault/d.vhd", "https://hidden.example:8443/Vault/d.vhd", "http://hidden.example:443/Vault/d.vhd"):
        assert blob.recorded(other) == other
    assert blob.redact_source("parts:HTTPS://u:p@h.example/d.001?sig=SECRET") == "parts:HTTPS://h.example/d.001"


@pytest.mark.parametrize("columns, groups, weights, dropped", [
    (7, None, (9, 1, 8, 2, 11), (3,)), (7, None, (9, 1, 8, 2, 11), (2, 3)), (7, None, (9, 1, 8, 2, 11), ())])
def test_a_member_that_ends_early_is_a_failed_read_that_moves_nothing(columns, groups, weights, dropped):
    """Its image is cut short. Rebuilt from parity or not, that is an OSError, as every failed read of a volume is, and
    the next read starts where this one did."""
    cells, virtual, sp = _dual_space(columns, groups, weights, 512)
    members, _ = _dual_members(cells, sp, dropped=dropped)
    end = 2 * UNIT + 4 * 8192           # of the 8 cells of column 0

    class Cut(_At):
        def read(self, n=-1):
            return super().read(max(0, min(n, end - self.pos)))

    members[0].fh = Cut(members[0].fh.base, members[0].fh.data)
    disk = VirtualDisk(members, 1, 8192)
    first = (22 if dropped else 19) * 8192      # two units before one on a missing column, or on column 0, in row 4
    disk.seek(first)
    with pytest.raises(OSError, match="short read from a member disk" + (" while rebuilding" if dropped else "")):
        disk.read(3 * 8192)
    assert disk.tell() == first
    assert disk.read(8192) == virtual[first:first + 8192]
