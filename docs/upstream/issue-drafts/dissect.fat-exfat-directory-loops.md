# exFAT: a directory entry pointing back at an ancestor recurses until RecursionError

**dissect.fat `main`** (640424d)

`RootDirectory` parses the whole tree when the volume is opened: `_parse_file_entries` calls `_parse_subdir` for each
directory entry it reads, and `_parse_subdir` calls `_parse_file_entries` on that directory's clusters. Nothing
records which directories have been parsed, so:

- **A directory entry whose first cluster is the root directory's, or an ancestor's,** is parsed again and again.
  `ExFAT(fh)` raises `RecursionError`, so the volume cannot be opened at all.
- **Two directory entries with the same first cluster** have that directory parsed once for each. Together with the
  first case in a subdirectory, the work grows with every level.

A volume damaged this way, or made so on purpose, stops dissect from listing any of it.

## Reproduction

With the `exfat.bin` test image, set the first cluster of the root entry `directory` (its stream entry, offset 0x14)
to the root directory's cluster, 15:

```python
import io

from dissect.fat.exfat import ExFAT

buf = bytearray(open("tests/data/exfat.bin", "rb").read())
e = ExFAT(io.BytesIO(buf))
root = e.root_dir_sector * e.sector_size
stream = buf.index("directory".encode("utf-16-le"), root) - 2 - 32
buf[stream + 0x14 : stream + 0x18] = e.root_dir_cluster.to_bytes(4, "little")
ExFAT(io.BytesIO(buf))  # RecursionError
```

## Suggested fix

Keep the first clusters of the directories already parsed, and do not parse one again, nor one whose first cluster
is outside the cluster heap: keep its entry, with no
entries of its own, and log a warning. A fix is staged; I can open a pull request if that is welcome.

This is separate from the cluster chain loop in `get_cluster_chain` (issue [#46](https://github.com/fox-it/dissect.fat/issues/46)): there each chain ends,
but the tree it describes does not.
