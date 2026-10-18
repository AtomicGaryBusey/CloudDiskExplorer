# `hdiutil convert` writes stale bytes into a DMG's trailing free space

Found 2026-10-18 (macOS 27.0.1, build 26A434) while checking sparse and segmented DMGs. In short: `hdiutil convert
-format UDTO` (DMG to raw) can write bytes that are not in the image, where macOS's own attached disk, and Cloud Disk
Explorer, read zeros. It is deterministic, small and outside every partition, but it means a raw conversion is not a
safe reference for a DMG's whole disk.

## What was seen

The UDZO image `segmented.dmg` of `tests/fixtures/dmg-sparse.tar.xz` (25,117 sectors, HFS+ in GPT) is read whole
three ways:

| Read | SHA-256 (first 16) |
|---|---|
| attached without mounting (`hdiutil attach -nomount -readonly`), `/dev/rdiskN` read whole | `c69fe33d3f3f52b9` |
| Cloud Disk Explorer (`cdexp.udif`) | `c69fe33d3f3f52b9` |
| `hdiutil convert -format UDTO`, twice, and again after converting the image to a single UDZO file | `a5d523424f82ad7f` |
| `diskutil image create from --format RAW` of that single UDZO file (it refuses the segmented one) | `c69fe33d3f3f52b9` |

The conversion differs in four sectors, 25,080 to 25,083. Each is a byte-for-byte copy of the sector 8,192 sectors
(4 MiB) earlier, 16,888 to 16,891, which is file data inside the HFS+ volume. Those four sectors are the whole of
blkx partition 5, `(Apple_Free : 5)`: the gap between the HFS+ partition and the backup GPT, stored as a single
chunk of type 2 ("ignored"). Ignored chunks have no stored data, and the attached disk reads them as zeros.

## Only in the deprecated path

`man hdiutil` on macOS 27 opens with a deprecation notice: `diskutil image` is the preferred interface, and new
formats (ASIF) come only through it. `hdiutil convert` maps to `diskutil image create from`. That replacement
converted the same image correctly: its raw output matches the attached disk, with zeros in the trailing gap. So the
defect is in hdiutil's own conversion path, which macOS 27.0.1 still ships (`/usr/bin/hdiutil`) and which scripts,
forensic guides and older tools still call.

## When it happens, as far as checked

- The other ignored chunks of the same image, inside the HFS+ partition at 25,072 to 25,079, convert to zeros, even
  though the sectors 4 MiB before them hold data. So it is not simply "every ignored chunk gets whatever a reused
  4 MiB buffer held".
- In all three images checked, the copied-into blkx was the trailing `Apple_Free` partition, which consists of
  nothing but one ignored chunk. Our working hypothesis, **not proven**, is that hdiutil does not clear its output
  buffer for a blkx partition that has no stored chunks, and that the buffer last held the data 4 MiB earlier.
- The twelve images from 2026-10-13 (`make-dmg.sh`: UDRO, UDCO, UDZO, UDBZ, ULFO, ULMO, each with HFS+ and APFS)
  have the same trailing `Apple_Free` chunk, and their conversions matched the attached disk. That fits the
  hypothesis without proving it. In the HFS+ images the chunk lies in the first 4 MiB, where nothing came before it.
  In the APFS images the sector 4 MiB earlier was zero, so a copy would look like zeros.

## Bug or quirk

We call it a bug in hdiutil, not a quirk of the format:

- A quirk is behavior that is surprising but stays within the contract. Here two Apple paths disagree about the same
  image. `attach` reads zeros, and `convert` writes other bytes, which are copied from elsewhere in the disk, not
  from anything the chunk says. A format conversion that adds content no reader of the source sees is not lossless,
  whatever "ignored" means.
- Bytes copied from a stale position are the mark of a buffer that was not cleared, and that is a defect. A quirk
  would be a documented or at least consistent rule, such as "ignored chunks are left as they were in the target
  file".

In what we saw, the copied bytes came from the same image, so nothing leaked from outside it. We have not tested
whether the stale buffer can ever hold data from outside the image, for example from an earlier image in the same
conversion or from memory hdiutil never initialized. If it could, this would be a disclosure issue worth reporting to
Apple, not just a correctness bug. Not reported to Apple yet: whether to report it is the owner's call.

## Consequences

- **For Cloud Disk Explorer: none.** Its reader matches the attached disk. Tests that compare whole disks
  (`test_sparse_and_segmented_disks_match_hdiutil`, `make-dmg-sparse.sh`) use the attached device's hash. The 2026-10-13
  check of the twelve images against the conversion still holds, since those conversions were byte-identical to what
  the reader gives, but it would not have caught a difference in this region.
- **For examiners:** a raw image made with `hdiutil convert -format UDTO`:
  - has a different hash from the attached disk, from Cloud Disk Explorer's reading of the DMG, and probably from
    other tools that treat ignored chunks as zeros. A mismatch is not proof that either side is wrong;
  - can carry a copy of a 4 MiB-earlier fragment, up to the size of the trailing gap (a few sectors here), outside
    every partition. A carver run over the raw image would "find" data in unpartitioned space that the image does not
    hold there. It is a duplicate, not deleted or hidden data.
- The fixtures `make-floppy.sh` and `tests/conftest.py`'s `fat_image` are converted with UDTO. Those raw files are
  test inputs, read for their files, not references for the DMG, so the conversion cannot make a test pass wrongly.

## Which reference to use

- **The attached disk.** Use `hdiutil attach -nomount -readonly -noverify IMAGE` and read the whole disk's raw
  device (`/dev/rdiskN`, the first line of the output). This is Apple's own driver, and it shows what a Mac shows.
  `make-dmg-sparse.sh` does this. macOS 27 warns that `hdiutil attach` is deprecated in favor of `diskutil image
  attach --noMount --readOnly`, so a later macOS may need that form.
- **A second, independent reader** helps when Apple's own tools are in doubt. dmg2img and libmodi are free UDIF
  readers, and 7-Zip lists and extracts a DMG's partitions and files (`7zz l` read the segmented image's tree). None of
  them has been compared byte for byte here yet.
- **`diskutil image create from --format RAW`** gave the right bytes in the one case tried, so it is a usable raw
  conversion. One case is not a proof, so the attached disk stays the reference.
- **Not** `hdiutil convert -format UDTO`, for whole-disk hashes. Files read from a
  converted image are fine: the stale bytes lie outside every partition.

## Reproduce

```sh
mkdir w && cd w && xz -dc ../tests/fixtures/dmg-sparse.tar.xz | tar -xf -
hdiutil convert -quiet segmented.dmg -format UDTO -o conv     # conv.cdr
dev=$(hdiutil attach -nomount -readonly -noverify segmented.dmg | head -1 | awk '{print $1}')
shasum -a 256 conv.cdr "${dev/disk/rdisk}"; hdiutil detach "$dev"
python3 -c "d = open('conv.cdr', 'rb').read(); print(d[25080*512:25084*512] == d[16888*512:16892*512])"   # True
```
