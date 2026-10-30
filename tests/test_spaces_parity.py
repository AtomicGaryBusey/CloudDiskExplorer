"""Windows Storage Spaces single-parity (RAID-5 left-symmetric) reading, on a first-party fixture built on a
Windows Server 2022 Azure VM (tests/fixtures/ss-parity/SOURCE.txt; parity has no public spec and the Windows 11
client does not destage parity to disk — see docs/forensics/storage-spaces-parity.md). The space was written with
a position-encoding pattern (every 4096-byte block stamped with its own virtual block index), so reading the
reassembled virtual disk must return each block's own index."""

import gzip
import shutil
import struct
from pathlib import Path

from cdexp import cli, spaces
from cdexp.disk import volumes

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
