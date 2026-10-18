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

## How it happens

`hdiutil convert -debug` and a series of crafted images show the mechanism. The images were built by rewriting the
image's chunks with marked sectors (`IMAGE sector N`), so every output sector names where it came from.

- hdiutil does the conversion in its own process, with the old DiskImages framework (`CUDIFDiskImage`,
  `_buildRawImage`), not in the shared `diskimagesiod` daemon. Each run starts fresh.
- The output file is pre-allocated to the full size with `skipZeroing YES`.
- Each blkx partition is decoded into a 4 MiB staging buffer, and each 4 MiB window of the disk is written out in one
  run, from the window's start to the last byte written in it. Ignored and zero chunks inside a data partition are
  written as zeros.
- A blkx partition with no stored chunks (the `Apple_Free` gaps) is "read" but nothing is written into the buffer.
  If such a gap lies inside a window that has data after it (here the backup GPT, 25,084 to 25,116), the window is
  written with the gap included. The gap then carries whatever that buffer position held for the previous window,
  which is exactly 4 MiB earlier on the disk.

Checked:

- With every sector marked, the gap was a copy of that image's own sector 16,888.
- When the chunk holding sector 16,888 was made "ignored", the gap was zeros.
- The trigger needs a real partition map. With the GPT sectors replaced, hdiutil takes another path and the gap is
  zeros. That is why images crafted from scratch without a GPT did not reproduce it.
- In the first window the buffer is new and zeroed. The 34-to-39 gap after the primary GPT has always been zeros.

The twelve images from 2026-10-13 fit this. In the HFS+ images the trailing gap is in the first window. In the APFS
images the position 4 MiB earlier was zero.

## Bug or quirk

We call it a bug in hdiutil, not a quirk of the format:

- A quirk is behavior that is surprising but stays within the contract. Here two Apple paths disagree about the same
  image. `attach` reads zeros, and `convert` writes other bytes, which are copied from elsewhere in the disk, not
  from anything the chunk says. A format conversion that adds content no reader of the source sees is not lossless,
  whatever "ignored" means.
- Bytes copied from a stale position are the mark of a buffer that was not cleared, and that is a defect (see
  How it happens). A quirk
  would be a documented or at least consistent rule, such as "ignored chunks are left as they were in the target
  file".

## Other output formats

The same marked images converted to every format `hdiutil convert` writes, each read back attached:

| Output | Stale bytes |
|---|---|
| UDTO (raw) | the trailing `Apple_Free` gap (25,080 to 25,083) |
| UDRW (read-write UDIF) | that gap, and also the small ignored chunks inside the HFS+ partition in the last window (25,072 to 25,077 and 25,079): unused space inside the file system |
| UDRO, UDCO, UDZO, UDBZ, ULFO, ULMO, UDSP (sparse image), UDSB (sparse bundle) | none: zeros, as attached |

So only the two uncompressed outputs are affected, and UDRW puts the copies inside a partition too. Larger ignored
ranges inside the partition, even ones reaching into the last window, came out as zeros in both. The copies were
always the same image's data from 4 MiB earlier.

## Security: tested, no leak found

The question was whether the stale bytes can come from outside the image being converted, which would make this
a data-disclosure issue rather than a correctness bug. Tested 2026-10-18, macOS 27.0.1:

| Test | Result |
|---|---|
| Nothing in the image ever fills the gap's buffer position (the source chunk ignored; the whole HFS+ partition ignored; everything from sector 8,000 on ignored) | zeros |
| Converted right after other images, repeatedly | zeros or this image's own data; never another image's |
| The image's table (plist) padded with 1, 4, 8 and 32 MiB of a marker string, parsed and freed before the buffer exists; all eleven output formats | marker absent everywhere; first-window gap zeros |
| Encrypted outputs (AES-256; UDRW, UDRO, UDZO, UDSP, UDSB) searched for plaintext | none: no marked sectors, no file text, no plist marker, no passphrase |
| Output (UDTO and UDRW) written to fresh APFS and HFS+ volumes, each holding a deleted 200 MiB file of a marker that is confirmed still on the volume (about 4 million copies), including an image whose whole 4 MiB windows are never written | marker absent; unwritten windows read zeros |
| Output written to exFAT or FAT32 | the conversion fails partway, so there is no output to leak into |

So in every case the stale bytes were the same image's own decoded content from 4 MiB earlier, or zeros. They come
from content that anyone holding the image already has. No trust boundary is crossed, so we treat this as a
correctness (integrity) bug, not a security vulnerability.

Not tested: **encrypted sources.** On macOS 27.0.1, `hdiutil convert` asks for an encrypted source's passphrase in
the system password window (SecurityAgent) and ignores `-stdinpass` and `-passphrase` for it, so it cannot be
scripted. Network destinations (SMB) were not tried either. Not reported to Apple yet: whether to report it is the
owner's call.

## Consequences

- **For Cloud Disk Explorer: none.** Its reader matches the attached disk. Tests that compare whole disks
  (`test_sparse_and_segmented_disks_match_hdiutil`, `make-dmg-sparse.sh`) use the attached device's hash. The 2026-10-13
  check of the twelve images against the conversion still holds, since those conversions were byte-identical to what
  the reader gives, but it would not have caught a difference in this region.
- **For examiners:** a raw image made with `hdiutil convert -format UDTO`:
  - has a different hash from the attached disk, from Cloud Disk Explorer's reading of the DMG, and probably from
    other tools that treat ignored chunks as zeros. A mismatch is not proof that either side is wrong;
  - can carry a copy of a 4 MiB-earlier fragment, up to the size of the trailing gap (a few sectors here), outside
    every partition. A UDRW conversion can also put copies in small unused ranges inside a partition. A carver
    run over the raw image would "find" data in unpartitioned space that the image does not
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
  converted image are fine: the stale bytes lie outside every partition (UDTO) or in ranges the image marks as unused (UDRW).

## Reproduce

```sh
mkdir w && cd w && xz -dc ../tests/fixtures/dmg-sparse.tar.xz | tar -xf -
hdiutil convert -quiet segmented.dmg -format UDTO -o conv     # conv.cdr
dev=$(hdiutil attach -nomount -readonly -noverify segmented.dmg | head -1 | awk '{print $1}')
shasum -a 256 conv.cdr "${dev/disk/rdisk}"; hdiutil detach "$dev"
python3 -c "d = open('conv.cdr', 'rb').read(); print(d[25080*512:25084*512] == d[16888*512:16892*512])"   # True
```
