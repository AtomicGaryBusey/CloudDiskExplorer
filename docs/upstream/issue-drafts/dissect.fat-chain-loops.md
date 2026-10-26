# A cluster chain that loops is followed forever

**dissect.fat `main`** (640424d)

`FAT.chain` follows FAT entries until it meets an end-of-chain, bad or free value. A chain whose entries form a loop
(`FAT[c] = c`, or a longer cycle) never meets one, and `DirectoryEntry.dataruns` turns the chain into a list. So reading
such a file, or listing such a directory, grows memory until the process dies. One changed FAT entry (crafted, or plain
corruption) is enough.

## Reproduction

```python
import io
import struct

from dissect.fat import fat
from dissect.fat.c_fat import Fattype
from dissect.util.stream import RangeStream

table = bytearray(4096 * 2)
struct.pack_into("<H", table, 2 * 2, 2)  # FAT16: cluster 2's next cluster is 2
table_fh = RangeStream(io.BytesIO(bytes(table)), 0, len(table))
list(fat.FAT(table_fh, Fattype.FAT16).chain(2))  # does not return
```

## Suggested fix

Detect the cycle while walking: Brent's algorithm keeps one saved cluster and finds a loop within a few times its
length, in constant memory. Also stop a chain longer than the FAT has entries. Raise an error (a new
`ClusterChainLoopError`, beside `BadClusterError` and `FreeClusterError`). A fix is staged; I can open a pull request if that is welcome.
