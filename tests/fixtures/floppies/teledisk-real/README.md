# Teledisk images made by Teledisk itself

From Dan Gordon's [retrocompressor](https://github.com/dfgordon/retrocompressor) (`tests/`, commit
`91ca4c3a3411059cf2608fc8def20651a9ff6b88`), whose test README lists them as made by the original programs.
MIT licence: [LICENSE-retrocompressor](LICENSE-retrocompressor). Used unchanged.

| File | Made by | Compression |
|---|---|---|
| td105.adv.td0 | Teledisk 1.05 | "old advanced" (1.x LZW) |
| td105.norm.td0 | Teledisk 1.05 | none |
| td215.adv.td0 | Teledisk 2.15 | advanced (LZHUF) |
| td215.norm.td0 | Teledisk 2.15 | none |

All four hold the same 360 KB disk (41 cylinders were imaged): the compressed files decode to exactly the
bodies of the uncompressed ones, and all four to the same sectors.
