"""dissect.volume VSS workarounds (cdexp/vssfix.py), each checked against libvshadow's behaviour.

Found on CFReDS's NPS 2011 Drug Traffic image (18 shadow copies): with dissect's code the five newest read zeros for
the boot sector, and most stores lost the bulk of their block descriptors. After the fixes, blocks sampled from all 18
matched libvshadow 20260714 byte for byte.
"""

import io
import struct
from types import SimpleNamespace

import pytest
from dissect.volume import vss

from cdexp import vssfix

B = vss.BLOCK_SIZE
FORWARDER, OVERLAY = 0x1, 0x2


def descriptor(original, relative, store=0, flags=0, bitmap=0):
    return vss.BlockDescriptor(struct.pack("<QQQII", original * B, relative * B, store, flags, bitmap))


def test_store_without_previous_bitmap():
    vssfix.patch()
    store = SimpleNamespace(desc3=SimpleNamespace(store_previous_bitmap_offset=0))
    assert vss.Store.previous_bitmap.func(store) is None


def test_block_list_skips_empty_entries(monkeypatch):
    """A block list with an empty entry in the middle: dissect stopped there and dropped everything after it."""
    vssfix.patch()
    entries = [struct.pack("<QQQII", 5 * B, 1 * B, 0x10000, 0, 0), bytes(32), struct.pack("<QQQII", 9 * B, 2 * B, 0x14000, 0, 0)]
    header = SimpleNamespace(record_type=vss.RECORD_TYPE.STORE_INDEX)
    monkeypatch.setattr(vss, "read_block", lambda fh, offset, struct_: (header, b"".join(entries)))
    block_list = vss.BlockList(SimpleNamespace(fh=None), 0x4000)
    assert sorted(block_list.map.map) == [5, 9]


def test_a_block_a_forwarder_pointed_at_is_filed_under_the_forwarders_original():
    """libvshadow_block_tree_insert: a descriptor whose original offset is a forwarder's relative offset takes the
    forwarder's original offset, and the forwarder leaves the reverse map."""
    vssfix.patch()
    blocks = vss.BlockMap()
    blocks.add(descriptor(100, 7, flags=FORWARDER))      # block 100's data is block 7 in the next store
    assert blocks.reverse[7].original_offset == 100 * B
    blocks.add(descriptor(7, 3, store=0x20000))          # block 7 was then copied to this store
    assert 7 not in blocks.reverse and 7 not in blocks.map
    assert blocks.map[100].store_offset == 0x20000 and blocks.map[100].original_offset == 100 * B


def test_a_forwarder_that_comes_back_to_itself_is_dropped():
    vssfix.patch()
    blocks = vss.BlockMap()
    blocks.add(descriptor(100, 7, flags=FORWARDER))
    blocks.add(descriptor(7, 100, flags=FORWARDER))      # resolves to 100 -> 100
    assert 100 in blocks.map and blocks.map[100].relative_offset == 7 * B and not blocks.reverse


def _store(volume, bitmap_set, previous_set=None, next_store=None, descriptors=()):
    vssfix.patch()
    store = vss.Store.__new__(vss.Store)
    blocks = vss.BlockMap()
    for d in descriptors:
        blocks.add(d)
    # dissect's StoreBitmap: is_set reads the bit, in_use is its inverse
    bitmap = lambda bits: SimpleNamespace(is_set=lambda block: block in bits, in_use=lambda block: block not in bits)  # noqa: E731
    store.__dict__.update(fh=volume, next_store=next_store, block_list=SimpleNamespace(map=blocks),
                          bitmap=bitmap(bitmap_set), previous_bitmap=None if previous_set is None else bitmap(previous_set))
    return store


def test_the_newest_store_zero_fills_only_blocks_free_when_it_was_taken():
    """A set bit means "not in use". dissect zero-filled the clear (in use) blocks and read the free ones."""
    volume = io.BytesIO(b"".join(bytes([n]) * B for n in range(1, 5)))
    newest = _store(volume, bitmap_set={1, 2}, previous_set={1})
    assert newest.read_block(0) == b"\x01" * B   # in use: the volume's block
    assert newest.read_block(1) == bytes(B)      # free in this snapshot and the one before
    assert newest.read_block(2) == b"\x03" * B   # free now, but in use before: the volume's block
    only = _store(volume, bitmap_set={3})        # no previous bitmap: this bitmap alone decides
    assert only.read_block(3) == bytes(B) and only.read_block(0) == b"\x01" * B


def test_an_older_store_never_zero_fills():
    """libvshadow zero-fills only when the newest store is the one being read; an older snapshot whose read falls
    through to it gets the volume's block."""
    volume = io.BytesIO(b"\x07" * B)
    newest = _store(volume, bitmap_set={0}, previous_set={0})
    older = _store(volume, bitmap_set=set(), previous_set=set(), next_store=newest)
    assert newest.read_block(0) == bytes(B)
    assert older.read_block(0) == b"\x07" * B


def test_a_shadow_copy_index_from_the_old_reader_is_built_again(tmp_path):
    """Indexes of shadow copies made before these fixes hold wrong data; other indexes are kept."""
    from cdexp.index import SCHEMA_VERSION, VSS_READER, Index

    def index(volume, **extra):
        built = Index(tmp_path / f"{len(list(tmp_path.iterdir()))}.sqlite")
        meta = {"complete": "1", "schema": SCHEMA_VERSION, "volume": volume, **extra}
        built.db.executemany("INSERT OR REPLACE INTO meta VALUES (?, ?)", meta.items())
        built.db.commit()
        return built

    assert not index("1@vss1").complete
    assert not index("1@vss1", vss_reader="1").complete
    assert index("1@vss1", vss_reader=VSS_READER).complete
    assert index("1").complete and index("0:apfs1@snap2").complete


def test_a_chain_of_blocks_that_overlap_is_refused():
    """Headers 48 bytes apart: each gave its 16 KiB, 340 times what the volume holds (found in a review, 2027-01-01)."""
    vssfix.patch()
    def header(at, following):
        return vss.c_vss.store_header(identifier=vss.VSS_IDENTIFIER, version=1, record_type=vss.RECORD_TYPE.STORE_INDEX, offset=at, next_offset=following).dumps()
    def volume(*chain):
        data = bytearray(64 * B)
        for at, following in zip(chain, [*chain[1:], 0]):
            data[at:at + 48] = header(at, following)[:48]
        return io.BytesIO(bytes(data))
    for chain in ((B, B + 48, B + 96), (4 * B, 6 * B + 48, 5 * B + 49), (4 * B, 6 * B, 4 * B + 48), (4 * B, 6 * B, 5 * B + 1), (4 * B + 48, 5 * B)):
        with pytest.raises(vss.Error, match="comes back to a block"):
            vss.read_block(volume(*chain), chain[0], vss.c_vss.store_header)
    size = len(vss.read_block(volume(B), B, vss.c_vss.store_header)[1])
    for chain in ((B, 2 * B, 5 * B), (5 * B + 48, 4 * B + 48, 6 * B + 48)):          # side by side, in any order, is right
        assert len(vss.read_block(volume(*chain), chain[0], vss.c_vss.store_header)[1]) == 3 * size


def test_a_block_past_every_possible_place_is_refused_where_the_size_is_not_known():
    """`seek` refused it with an OverflowError, which no caller takes for a damaged shadow copy (the engineering review, 2027-01-01)."""
    vssfix.patch()
    header = vss.c_vss.store_header(identifier=vss.VSS_IDENTIFIER, version=1, record_type=vss.RECORD_TYPE.STORE_INDEX, offset=B, next_offset=(1 << 64) - 1)

    class Unsized(io.BytesIO):
        def seek(self, to, whence=0):
            if whence == 2:
                raise OSError("no end")
            return super().seek(to, whence)
    with pytest.raises(vss.Error, match="past the end of the volume"):
        vss.read_block(Unsized(bytes(B) + header.dumps().ljust(B, b"\0")), B, vss.c_vss.store_header)


@pytest.mark.parametrize("offset", [1 << 63, (1 << 64) - B, 64 * B, 63 * B + 1, -B])
def test_a_first_block_past_the_end_is_refused_in_our_words(offset):
    """seek() refuses a place past 2^63 with an error that no reader of a shadow copy expects."""
    vssfix.patch()
    with pytest.raises(vss.Error, match="past the end of the volume"):
        vss.read_block(io.BytesIO(bytes(64 * B)), offset, vss.c_vss.store_header)
