# Replies drafted for libyal/libfshfs#16 and #17 (posted 2027-01-01)

Joachim Metz replied to both on 2026-10-25 (05:37-05:42 UTC, about 40 minutes after filing), asking for test data or a
scenario for dfirlabs/hfs-specimens, "so it can be tested against native Mac OS versions as well", and noting GitHub
collapses the `repro.sh` by default. The specimens scenario is staged as a branch in a local clone of
dfirlabs/hfs-specimens (`.cache/upstream/hfs-specimens`, branch `fragmented-forks-and-decmpfs`, put on its main of 2026-12-12 again on 2027-01-01):
two scripts in the repository's style, run on Mac OS 27.3.1. `shellcheck` gives them the same two notes as the repository's own scripts (SC1091, SC2086).
libfshfs 20260922 is still the newest release; its main has later changes, which were not built.

Checked on the specimens those scripts made (Mac OS 27.3.1, libfshfs 20260922, the HFS+ partition read on its own):

| Specimen | Mac OS | libfshfs 20260922 |
|---|---|---|
| `hfsplus_fragmented_forks`: `fragmented`'s data fork (55 extents) | SHA-256 `496fff43…` | `496fff43…` (the same) |
| `hfsplus_fragmented_forks`: `fragmented`'s resource fork (55 extents) | SHA-256 `e836c6c4…` | `89574f6e…` (differs) |
| `hfsplus_decmpfs_not_compressed`: `empty_with_decmpfs` | empty, not flagged compressed | raises (a size conversion error) |
| `hfsplus_decmpfs_not_compressed`: `data_with_decmpfs` | "plain data\n", not flagged compressed | raises "unsupported non-empty data" |

## Reply on #16

Thanks. I've written it as a specimens scenario: `generate-specimens-fragmented-forks-macos.sh` for
dfirlabs/hfs-specimens, in the style of the other scripts there. It fills an 8 MiB HFS+ volume with 8 KiB files,
removes every other one, and then writes a file whose data fork and resource fork are numbered lines. On Mac OS 27.3.1
each fork takes 55 extents, so most of each is in the extents overflow file.

With libfshfs 20260922, the data fork reads with the same SHA-256 as Mac OS gives, and the resource fork does not
(`89574f6e…` against `e836c6c4…`): past its eighth extent it is read from the data fork's overflow records. Because the
lines are numbered, the first wrong byte shows which fork it came from.

I can open it as a pull request on dfirlabs/hfs-specimens, together with the scenario for #17, if that suits you.

## Reply on #17

Thanks. As a specimens scenario: `generate-specimens-decmpfs-macos.sh` for dfirlabs/hfs-specimens. It sets a
`com.apple.decmpfs` attribute (a type 3 header for 5 bytes, "hello") with `xattr -wx` on an empty file and on a file
with data. Neither is marked compressed (`ls -lO` shows no `compressed` flag).

Mac OS 27.3.1 reads them as an empty file and as "plain data\n", their data forks. libfshfs 20260922 raises on both:
"unsupported non-empty data" for the one with data, and a size conversion error for the empty one. Mac OS goes by the
`UF_COMPRESSED` flag; libfshfs goes by the attribute alone.

I can open it as a pull request on dfirlabs/hfs-specimens, together with the scenario for #16, if that suits you.
