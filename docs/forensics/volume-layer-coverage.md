# Volume-layer coverage

What Cloud Disk Explorer assembles *below* the file system — partition tables, logical-volume managers, software
RAID, Storage Spaces, shadow copies — and what it does not. A volume that cdexp cannot assemble hides the file
system on it, so this is tracked like file-system coverage. Audited 2026-10-29 (the "volume-layer verification pass"
in TODO.md); grounded in `cdexp/disk.py`, `cdexp/spaces.py`, `cdexp/vss.py` and `dissect.volume`.

`dissect.volume` ships parsers for `disk` (partitions), `lvm`, `dm` (thin pools), `md` (Linux RAID), `ldm` (Windows
dynamic disks), `ddf`, `vinum` and `vss`. cdexp wires only some of them; the gaps below are mostly "the parser
exists upstream, cdexp does not call it yet", which is a wiring job, not a new reader.

## Matrix

| Layer | cdexp | How it is reached / tested | Notes |
|---|---|---|---|
| MBR / GPT / APM partition tables | **yes** | `dissect.volume.disk`; `tests/test_secreview_containers.py`, `partfix` tests | GPT entry-array and APM/MBR hardening fixed upstream (see README upstream reports) |
| BSD disklabel | **yes** | `dissect.volume.disk` | |
| LVM2, single PV, one linear segment | **yes** | `cdexp/disk.py` `_lvm_volumes`; `tests/test_lvm_volume.py` | gets an absolute offset, so the prefetch planners run on it |
| LVM2, single PV, striped / mirrored / multi-segment | **yes** | `_lvm_volumes` (via dissect's LV stream); `tests/test_lvm_volume.py` | read without the prefetch-offset optimisation |
| LVM2 **thin pools** | **no** | — | dissect opens a thin LV only through `open_pool()`; `lv.open()` raises. cdexp now **skips** a thin LV (it no longer aborts the whole volume group — fixed in this pass) but does not read it. Gap. |
| LVM2 **spanning multiple PVs** | **no** | — | `_lvm_volumes` is called per partition with one PV (`LVM2([pv_fh])`), so a VG whose extents span several disks/partitions is incomplete. Gap. |
| Windows Storage Spaces — simple (striped) | **yes** | `cdexp/spaces.py`, `spaces:A+B#SPACE`; `tests/test_spaces.py` | a member disk is detected and the user is told to open with `spaces:` |
| Windows Storage Spaces — mirror (2/3-way) | **yes** | `cdexp/spaces.py`; `tests/test_spaces.py` (`spaces-mirror`) | `compare_copies` checks the copies agree |
| Windows Storage Spaces — **parity** | **no** | — | `spaces.py` raises "parity space: not supported yet". Gap. |
| Linux **MD RAID** (0/1/5/6/10) | **no** | — | `dissect.volume.md` exists, not wired. A member disk is not recognised as MD. Gap. |
| Windows **LDM** (dynamic disks: spanned/striped/mirror/RAID-5) | **no** | — | `dissect.volume.ldm` exists, not wired. Gap. |
| **DDF** on-disk RAID metadata | **no** | — | `dissect.volume.ddf` exists, not wired; niche. Gap. |
| Volume Shadow Copies (VSS) | **yes** | `cdexp/vss.py`; `tests/test_vssfix.py` | each shadow copy is its own volume |
| BitLocker / LUKS (encryption layer) | **yes** | `dissect.fve` / LUKS; `cdexp unlock` | with the key; covered elsewhere |

## Gaps, as backlog items

Each is in TODO.md. All but Storage Spaces parity are "wire an existing `dissect.volume` parser"; the test images
are in dissect.volume's own suite (reused as `tests/fixtures/lvm*.bin.gz` already are), or built via the QEMU route
(`make-erofs.sh`) for LVM/MD, or on a Windows VM for LDM and Storage Spaces parity.

1. **Linux MD RAID** — wire `dissect.volume.md`: detect an MD member (superblock 0.90/1.0/1.1/1.2), assemble the
   array (one disk, or several fed together), present it as a volume. Fixtures: dissect.volume's `md/*.bin.gz`, or
   `mdadm --create` on loop files under QEMU.
2. **Windows LDM / dynamic disks** — wire `dissect.volume.ldm`. Fixtures: dissect.volume's `ldm/*`, or a Windows VM
   converting a disk to dynamic and making spanned/striped/mirror volumes.
3. **LVM thin pools** — read a thin LV through `dissect.volume`'s `open_pool()` / the `dm` thin parser, instead of
   skipping it. Fixture: `tests/fixtures/lvm-thin.bin.gz` (already present).
4. **LVM across multiple PVs** — gather every PV of a VG (across partitions/disks) and feed them to `LVM2` together,
   rather than one PV per partition.
5. **Storage Spaces parity** — `cdexp/spaces.py` reads simple and mirror; add single/dual parity (RAID-5/6-like).
   Fixture: a parity space made on a Windows VM.
6. **DDF RAID metadata** — wire `dissect.volume.ddf` if a case needs it (niche hardware-RAID-on-disk).

## Verified in this pass

- LVM single-PV linear and striped/mirrored-within-one-PV assemble correctly (`tests/test_lvm_volume.py`, against
  dissect.volume's own images).
- A thin-pool LV used to raise out of `_lvm_volumes` and, through the caller's blanket `except`, silently drop
  **every** LV on that PV. `_lvm_volumes` now skips an unopenable LV and keeps the rest; a thin image yields its
  openable LVs. (Fixed 2026-10-29.)
- Storage Spaces simple/mirror and VSS remain covered by their existing tests.
