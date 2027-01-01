# Security review: seven fixes for dissect, rebased and offered on 2027-01-01

| | |
|---|---|
| Date | 2027-01-01 |
| Target | dissect.volume, dissect.fat, dissect.extfs and dissect.xfs, each on its `main` of that day |
| Offered as | dissect.volume [#104](https://github.com/fox-it/dissect.volume/pull/104), [#105](https://github.com/fox-it/dissect.volume/pull/105), [#106](https://github.com/fox-it/dissect.volume/pull/106), [#107](https://github.com/fox-it/dissect.volume/pull/107); dissect.fat [#53](https://github.com/fox-it/dissect.fat/pull/53); dissect.extfs [#62](https://github.com/fox-it/dissect.extfs/pull/62); dissect.xfs [#65](https://github.com/fox-it/dissect.xfs/pull/65) |
| Method | A sub-agent that had not seen the earlier reviews read each patch and ran crafted inputs against the code before and after it, each run limited in time and memory |
| Threat model | dissect parses disk images: untrusted, attacker-controlled input |
| Result | **No serious problem that a patch introduces.** Two points led to changes before the pull requests were opened |

The earlier review of each fix (2026-10-25, in this folder) was of the code of that time. dissect.fat's reader has been written anew since, so its fix is new: one check in `FAT.chain` covers FAT and exFAT.

## Changed after this review

- **VSS block chains and range lists.** The loop check compared offsets only, and blocks could overlap. A 609 KB image with headers 48 bytes apart gave 195 MB. A block that overlaps one already read is now refused. cdexp's own workaround (`cdexp/vssfix.py`) had the same gap and has the same fix.
- **GPT.** A header with no entries was refused when its entry size was also 0, so a hybrid disk lost its MBR partitions. The entry size is now checked only when there are entries.

## Examined and found good

- **MBR:** 300 extended MBRs that each name four others end at once.
- **FAT:** 20,000 random chains of 12, 16, 28 and 32 bits gave the clusters and errors of a separate reference. A loop of a million entries stops in under a second.
- **extfs:** trees whose nodes name themselves, or share one child, are refused. Full nodes are read.
- **XFS:** full nodes and leaves are read, with and without checksums. Two spellings of one block address count as one block.

## Left as it is

These are in dissect's `main` and are not made worse by the fixes:

- Many GPT entries can name one BSD disklabel, and the work multiplies (512 entries took about 6 seconds).
- ext2/3 block maps give one list item per block of the declared size.
- An extended MBR link past the end of the disk raises `EOFError`, and the partitions found before it are lost.
