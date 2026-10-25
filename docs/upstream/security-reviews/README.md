# Security reviews of upstream pull requests

Every pull request prepared for an upstream project (Fox-IT's dissect.* and others) gets a security review before
it is opened, recorded here: one file per pull request, `DATE-PROJECT-BRANCH.md`, with what was examined, every
candidate rejected and why, and any follow-up.

| Date | Project | Branch | Issue | Result |
|---|---|---|---|---|
| 2026-10-24 | dissect.apfs | [`fix/empty-btree-node`](2026-10-24-dissect.apfs-fix-empty-btree-node.md) | [#12](https://github.com/fox-it/dissect.apfs/issues/12), [PR #13](https://github.com/fox-it/dissect.apfs/pull/13) | No vulnerabilities found |
| 2026-10-24 | dissect.apfs | [`fix/sparse-file-holes`](2026-10-24-dissect.apfs-fix-sparse-file-holes.md) | [#9](https://github.com/fox-it/dissect.apfs/issues/9), [PR #14](https://github.com/fox-it/dissect.apfs/pull/14) | No vulnerabilities found |
| 2026-10-24 | dissect.xfs | [`fix/directory-block-size`](2026-10-24-dissect.xfs-fix-directory-block-size.md) | [#56](https://github.com/fox-it/dissect.xfs/issues/56), [PR #57](https://github.com/fox-it/dissect.xfs/pull/57) | No vulnerabilities found |
| 2026-10-24 | dissect.evidence | [`fix/ewf-chunk-checksum`](2026-10-24-dissect.evidence-fix-ewf-chunk-checksum.md) | [#63](https://github.com/fox-it/dissect.evidence/issues/63), [PR #64](https://github.com/fox-it/dissect.evidence/pull/64) | No vulnerabilities; a correctness regression in the first version, fixed before opening |
| 2026-10-24 | dissect.apfs | [`fix/decmpfs-size-uncompressed`](2026-10-24-dissect.apfs-fix-decmpfs-size-uncompressed.md) | [#10](https://github.com/fox-it/dissect.apfs/issues/10), not yet opened | No vulnerabilities found |
| 2026-10-24 | dissect.evidence | [`fix/ad1-empty-file`](2026-10-24-dissect.evidence-fix-ad1-empty-file.md) | [#62](https://github.com/fox-it/dissect.evidence/issues/62), not yet opened | No vulnerabilities; two wording corrections |
| 2026-10-24 | dissect.fat | [`fix/8dot3-case-bits`](2026-10-24-dissect.fat-fix-8dot3-case-bits.md) | [#44](https://github.com/fox-it/dissect.fat/issues/44), not yet opened | No vulnerabilities; lower-casing narrowed to A-Z, as Windows does, after the review |
| 2026-10-24 | dissect.xfs | [`fix/unwritten-extents`](2026-10-24-dissect.xfs-fix-unwritten-extents.md) | [#55](https://github.com/fox-it/dissect.xfs/issues/55), not yet opened | No vulnerabilities found |
| 2026-10-24 | dissect.util | [`fix/lzxpress-huffman-last-symbols`](2026-10-24-dissect.util-fix-lzxpress-huffman-last-symbols.md) | [#144](https://github.com/fox-it/dissect.util/issues/144), not yet opened | No vulnerabilities; truncation detection completed and an unintended change reverted after the review |
| 2026-10-25 | dissect.cstruct | [`fix/wchar-lone-surrogate`](2026-10-25-dissect.cstruct-fix-wchar-lone-surrogate.md) | [#173](https://github.com/fox-it/dissect.cstruct/issues/173), not yet opened | No vulnerabilities found |
| 2026-10-25 | dissect.ntfs | [`fix/resident-attribute-at-record-end`](2026-10-25-dissect.ntfs-fix-resident-attribute-at-record-end.md) | [#60](https://github.com/fox-it/dissect.ntfs/issues/60), not yet opened | No vulnerabilities found |
| 2026-10-25 | dissect.fve | [`fix/eow-bitmap-runs`](2026-10-25-dissect.fve-fix-eow-bitmap-runs.md) | [#30](https://github.com/fox-it/dissect.fve/issues/30), not yet opened | No vulnerabilities; a warning added for the plaintext fallback |
| 2026-10-25 | dissect.volume | [`fix/vss-store-bitmaps`](2026-10-25-dissect.volume-fix-vss-store-bitmaps.md) | [#67](https://github.com/fox-it/dissect.volume/issues/67), [#69](https://github.com/fox-it/dissect.volume/issues/69), not yet opened | No vulnerabilities found |
| 2026-10-25 | dissect.volume | [`fix/vss-block-list-empty-entries`](2026-10-25-dissect.volume-fix-vss-block-list-empty-entries.md) | [#68](https://github.com/fox-it/dissect.volume/issues/68), not yet opened | No vulnerabilities; a regression in the range list half, removed |
| 2026-10-25 | dissect.volume | [`fix/vss-block-map-forwarders`](2026-10-25-dissect.volume-fix-vss-block-map-forwarders.md) | [#70](https://github.com/fox-it/dissect.volume/issues/70), not yet opened | No vulnerabilities found |
| 2026-10-25 | dissect.target | [`fix/prefetch-run-count-offsets`](2026-10-25-dissect.target-fix-prefetch-run-count-offsets.md) | [#1944](https://github.com/fox-it/dissect.target/issues/1944), not yet opened | No vulnerabilities found |
| 2026-10-25 | dissect.apfs | [`fix/bounded-keybag-reads`](2026-10-25-dissect.apfs-fix-bounded-keybag-reads.md) | [#11](https://github.com/fox-it/dissect.apfs/issues/11) (part 1), not yet opened | No vulnerabilities; lower bound added after the review |
| 2026-10-25 | dissect.apfs | [`fix/single-xattr-lookup`](2026-10-25-dissect.apfs-fix-single-xattr-lookup.md) | [#11](https://github.com/fox-it/dissect.apfs/issues/11) (part 2), not yet opened | No vulnerabilities; two consistency changes after the review |
| 2026-10-25 | dissect.volume | [`fix/apm-block-size`](2026-10-25-dissect.volume-fix-apm-block-size.md) | not yet filed ([draft](../issue-drafts/dissect.volume-apm-block-size.md)) | No vulnerabilities found |
| 2026-10-25 | dissect.util | [`fix/lzbitmap-end-of-tokens`](2026-10-25-dissect.util-fix-lzbitmap-end-of-tokens.md) | not yet filed ([draft](../issue-drafts/dissect.util-lzbitmap-chunk-end.md)) | No vulnerabilities; four damaged-chunk cases made errors |
| 2026-10-25 | dissect.volume | [`fix/mbr-ebr-loops`](2026-10-25-dissect.volume-fix-mbr-ebr-loops.md) | not yet filed ([draft](../issue-drafts/dissect.volume-mbr-extended-loops.md)) | No vulnerabilities; stops the chain instead of raising, after the review |
| 2026-10-25 | dissect.volume | [`fix/gpt-entry-array-bounds`](2026-10-25-dissect.volume-fix-gpt-entry-array-bounds.md) | not yet filed ([draft](../issue-drafts/dissect.volume-gpt-entry-array.md)) | No vulnerabilities found |
| 2026-10-25 | dissect.volume | [`fix/vss-block-chain-loops`](2026-10-25-dissect.volume-fix-vss-block-chain-loops.md) | not yet filed ([draft](../issue-drafts/dissect.volume-vss-chain-loops.md)) | No vulnerabilities found |
| 2026-10-25 | dissect.fat | [`fix/fat-chain-loops`](2026-10-25-dissect.fat-fix-fat-chain-loops.md) | not yet filed ([draft](../issue-drafts/dissect.fat-chain-loops.md)) | No vulnerabilities found |
| 2026-10-25 | dissect.extfs | [`fix/extent-tree-bounds`](2026-10-25-dissect.extfs-fix-extent-tree-bounds.md) | not yet filed ([draft](../issue-drafts/dissect.extfs-extent-tree-bounds.md)) | No vulnerabilities found |
| 2026-10-25 | dissect.xfs | [`fix/btree-walk-bounds`](2026-10-25-dissect.xfs-fix-btree-walk-bounds.md) | not yet filed ([draft](../issue-drafts/dissect.xfs-btree-walk-bounds.md)) | No vulnerabilities found |
| 2026-10-25 | dissect.fat | [`fix/exfat-chain-loops`](2026-10-25-dissect.fat-fix-exfat-chain-loops.md) | not yet filed ([draft](../issue-drafts/dissect.fat-exfat-chain-loops.md)) | No vulnerabilities; error types aligned after the review |
