# QNX6: a directory listing stops at the first cleared entry

**dissect.qnxfs `main`** (b3a0f3e)

`INode6.iterdir` ends the listing at the first entry whose inode number or name length is 0:

```python
if entry.de_inode == 0 or entry.de_size == 0:
    break
```

Linux's qnx6 driver passes such an entry by and reads on: in `qnx6_readdir` (`fs/qnx6/dir.c`), an entry with
`!no_inode || !size` is skipped with `continue`, and the loop ends only at the directory's size. So when an entry in
the middle of a directory is cleared, every entry after it is missing from `listdir()` and `iterdir()`, and
`get()` of those names raises `FileNotFoundError`, with no error to say anything was left out.

## How this was checked

On `main`, with the repository's own `tests/_data/qnx6-be.bin.gz`, clearing the inode number of `file.txt`'s entry
in the root directory:

```python
import gzip, io, struct
from dissect.qnxfs.qnx6 import QNX6

data = bytearray(gzip.open("tests/_data/qnx6-be.bin.gz").read())
fs = QNX6(io.BytesIO(bytes(data)))
print(sorted(fs.get("/").listdir()))
# ['.', '..', '.boot', 'another_very_long_file_name_...txt', 'dir', 'directory', 'file.txt', 'symlink.txt',
#  'very_long_file_name_that_...txt']

for block, count in fs.root.dataruns():                  # the root directory's own blocks
    for at in range(block * fs.block_size, (block + count) * fs.block_size, 32):
        if data[at + 4] == 8 and data[at + 5:at + 13] == b"file.txt":
            struct.pack_into(">I", data, at, 0)          # de_inode = 0

print(sorted(QNX6(io.BytesIO(bytes(data))).get("/").listdir()))
# ['.', '..', '.boot']
```

The five names after `file.txt`, all still in use, are gone. With `break` changed to `continue`, the listing is the
first one without `file.txt`.

How a QNX6 volume comes to hold such an entry was not checked on a volume QNX wrote: the test image has none. That
removing a file clears its entry this way is an inference, from Linux skipping such entries rather than ending the
directory there.

## Suggested fix

Replace the `break` with `continue`. The loop already ends at the directory's size (`while fh.tell() < self.size`),
as Linux's does.

I can open a pull request with this and a test built the same way, if that is welcome.
