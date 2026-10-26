# VSS: a block chain whose next_offset loops back is followed forever

**dissect.volume `main`** (d2da189; also 3.18)

`vss.read_block` reads a chain of 16 KiB blocks (the catalog, a store's block list, range list and bitmaps) by each
block's `next_offset`, until it is 0, with no record of the blocks already read:

```python
r = [buf]
offset = header.next_offset
while offset != 0:
    nheader, buf = read_block_data(fh, offset, struct)
    offset = nheader.next_offset
    r.append(buf)
```

A block whose `next_offset` names itself, or an earlier block of the chain, is read forever, and `r` grows by 16 KiB a
turn until memory runs out. One changed field in a damaged or crafted volume is enough; opening the volume's shadow
copies never returns.

## Suggested fix

Keep the offsets read (the first included) and raise `vss.Error` when the chain comes back to one, as
`read_block_data` does for a block that is not a VSS block. A fix is staged; I can open a pull request if that is welcome.
