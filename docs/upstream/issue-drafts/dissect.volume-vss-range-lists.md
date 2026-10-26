# VSS: `RangeList` misreads full blocks and every block after the first

**dissect.volume `main`** (d2da189)

`RangeList` reads a store's block range list with `read_block`, which follows the chain of 16 KiB blocks and joins
their payloads, and then reads 24-byte `range_descriptor` entries across the joined bytes. A block's payload is
16,384 - 128 = 16,256 bytes: 677 entries and 8 bytes over (block list descriptors, at 32 bytes, fit exactly). So:

- **A block with all 677 slots used** has its 8 spare bytes read as the start of a 678th entry. Alone, that raises
  `EOFError`.
- **In a list of more than one block,** every entry after the first block is read 8 bytes out of step: the first entry
  of the second block comes out as `(0, store_offset, relative_offset)`.
- It also stops at the first all-zero entry, so entries after a gap are lost.
- And, through `read_block`, a chain whose `next_offset` loops is read forever (see [#76](https://github.com/fox-it/dissect.volume/issues/76)).

libvshadow (`libvshadow_store_descriptor_read_store_block_range_list`) reads each block on its own: entries from the
header's end while a whole entry fits, skipping empty ones, then the next block.

Nothing in dissect.volume reads `Store.range_list` yet, so this shows only to a caller that does.

## Reproduction

Two range list blocks, the first with every slot used:

```python
import io, struct
from types import SimpleNamespace
from dissect.volume import vss

def block(offset, next_offset, entries):
    header = vss.c_vss.store_header(identifier=vss.VSS_IDENTIFIER, version=1,
        record_type=vss.RECORD_TYPE.STORE_BLOCK_RANGE, offset=offset, next_offset=next_offset).dumps()
    data = bytearray(vss.BLOCK_SIZE - len(header))
    for slot, entry in entries.items():
        struct.pack_into("<QQQ", data, slot * 24, *entry)
    return header + bytes(data)

image = bytearray(0x10000)
image[0x4000:0x8000] = block(0x4000, 0xC000, {i: (i + 1,) * 3 for i in range(677)})
image[0xC000:0x10000] = block(0xC000, 0, {0: (1000, 1001, 1002)})
entries = vss.RangeList(SimpleNamespace(fh=io.BytesIO(bytes(image))), 0x4000).entries
print(entries[677])  # store_offset=0, relative_offset=1000, size=1001
```

## Suggested fix

Read range lists block by block, as libvshadow does. A fix is staged; I can open a pull request if that is welcome.
