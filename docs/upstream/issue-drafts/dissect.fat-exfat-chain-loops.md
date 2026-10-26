# exFAT: a cluster chain that loops is followed forever; free and bad entries are followed as clusters

**dissect.fat `main`** (640424d)

`ExFAT.get_cluster_chain` follows the FAT from a starting cluster until it reads the end-of-chain value `0xFFFFFFFF`:

```python
while next_ != EOC:
    self.fat.seek(starting_cluster * FAT_ENTRY_SIZE)
    next_ = struct.unpack("<L", self.fat.read(FAT_ENTRY_SIZE))[0]
    chain.append(starting_cluster)
    starting_cluster = next_
```

- **A chain that loops** (an entry naming itself, or an earlier cluster of the chain) is followed forever, and `chain`
  grows until memory runs out: listing the directory or reading the file never returns.
- **A free entry (0), a bad-cluster mark (`0xFFFFFFF7`) or any value outside the cluster heap** is taken as the next
  cluster: the walk reads FAT entries 0 and 1, or past the FAT, and adds them to the chain.

This is the exFAT counterpart of the FAT cluster chain loop (`FAT.chain`).

## Reproduction

```python
import io
import struct

from dissect.fat.exfat import ExFAT

fat = bytearray(66 * 4)
struct.pack_into("<I", fat, 2 * 4, 2)  # cluster 2's next cluster is 2
exfat = ExFAT.__new__(ExFAT)
exfat.fat, exfat.cluster_count = io.BytesIO(bytes(fat)), 64
exfat.get_cluster_chain(2)  # does not return
```

## Suggested fix

Refuse a free or bad entry, a cluster outside the heap (2 to `cluster_count + 1`), and one already in the chain. A fix
is ready; I can open a pull request if welcome. (Separately, directory recursion has no cycle guard: a subdirectory entry pointing back at an
ancestor's cluster loops too. Not part of this fix.)
