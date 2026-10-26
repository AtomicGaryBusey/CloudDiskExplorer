# ext2/3 block maps: a file ending in a hole reads its last blocks from block 0 of the volume

**dissect.extfs `main`** (24cb582)

For a file mapped by block pointers (ext2, ext3, or ext4 without extents), `INode.dataruns` builds a list of every
block number (`_parse_indirect` gives 0 for a hole) and then merges it into runs. A hole becomes `(None, 1)` while a
run is being closed, but the **last** run is appended as it is: when the file ends in a hole, its final run is
`(0, n)`, physical block 0. So the end of the file reads the start of the volume: on 4 KiB blocks, block 0 holds the
superblock (at byte 1024). No error.

Files end in a hole whenever they are extended without writing (`truncate -s`, `fallocate`-less preallocation by
applications, sparse writes): an ordinary case on ext2/3.

The list also has one item per block of the declared size, holes included (`[0] * read_blocks`), so a sparse file
of 1 TiB builds a list of 268 million items. A hole followed by physical block 1 is merged with it into one run from
block 0 (`[0, 1]` gives `(0, 2)`); a 0 pointer at the double or triple indirect level makes `_parse_indirect` read
block 0 as a list of block pointers. And an indirect block used twice in one map is not noticed.

## Reproduction

On Linux (Debian 12, e2fsprogs):

```sh
truncate -s 16M ext2.img && mkfs.ext2 -q -F -b 4096 ext2.img
mount -o loop ext2.img /mnt/x
printf 'data at the start\n' > /mnt/x/trailing-hole.bin && truncate -s 163840 /mnt/x/trailing-hole.bin
sha256sum /mnt/x/trailing-hole.bin && umount /mnt/x
# 5540e34546d8b4efe4c3b13ec3efdf2fb3ecdc6b4eff837229e0b65738cc1539
```

```python
from dissect.extfs import ExtFS

node = ExtFS(open("ext2.img", "rb")).get("trailing-hole.bin")
print(node.dataruns()[-2:])  # [(None, 1), (0, 1)]: the last block is block 0 of the volume
data = node.open().read()
print(len(data[16384:]) - data[16384:].count(0))  # 88 non-zero bytes where Linux reads zeros
```

## Suggested fix

Build the runs while walking the map, adding a hole (a 0 pointer at any level) as one sparse run of the blocks it
stands for, and refuse an indirect block met twice. A fix is staged; I can open a pull request if that is welcome.
