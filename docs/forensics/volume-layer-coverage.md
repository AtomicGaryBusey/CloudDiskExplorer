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
| LVM2 **thin pools** | **yes** | `cdexp/disk.py` `_lvm_volumes`; `tests/test_lvm_volume.py` | thin volumes are read (dissect's `ThinSegment.open` maps them through the pool); **every** LV is surfaced and labelled, none dropped — a pool's backing (`_tdata`/`_tmeta`) labelled from the pool segment, other non-visible LVs flagged "hidden", the un-openable pool container listed with its reason; nothing is hidden on the editable `VISIBLE` flag |
| LVM2 **spanning multiple PVs** | **yes** | `cdexp/lvmvg.py`, `vg:DISK1+DISK2#vg/lv`; `tests/test_lvmvg.py` | auto-detection is per-partition (one PV); a VG whose extents span PVs on several disks/partitions is assembled by naming them, like `md:` — a single LV is returned, and a per-partition listing points an unreadable spanning LV at `vg:` |
| Windows Storage Spaces — simple (striped) | **yes** | `cdexp/spaces.py`, `spaces:A+B#SPACE`; `tests/test_spaces.py` | a member disk is detected and the user is told to open with `spaces:` |
| Windows Storage Spaces — mirror (2/3-way) | **yes** | `cdexp/spaces.py`; `tests/test_spaces.py` (`spaces-mirror`) | `compare_copies` checks the copies agree |
| Windows Storage Spaces — **single parity** | **yes** | `cdexp/spaces.py` `_locate_parity`; `tests/test_spaces_parity.py` | RAID-5 left-symmetric, reverse-engineered from Server 2022 images ([storage-spaces-parity.md](storage-spaces-parity.md)); one missing member is rebuilt from parity (XOR) and labelled RECONSTRUCTED |
| Windows Storage Spaces — **dual parity, 7–10 columns** | **yes** | `cdexp/spaces.py` `_locate_parity`; `tests/test_spaces_parity.py` | same round-robin law as single (`column = unit mod C`), rotating Reed-Solomon; decoded from Server 2022 images and cross-checked against woffko's RE project + MS docs ([storage-spaces-parity.md](storage-spaces-parity.md)); one missing member is rebuilt (the group's XOR), two with the Reed-Solomon global parity (every pair of a real 7-column Server 2025 space); labelled RECONSTRUCTED |
| Windows Storage Spaces — **dual parity with LRC, 11+ columns** | **yes** | `cdexp/spaces.py` `_init_parity`; `tests/test_spaces_parity.py` | same read law with `columns - groups - 1` data units; `NumberOfGroups` read from the metadata; confirmed on a real 12-column Server 2022 space ([storage-spaces-parity.md](storage-spaces-parity.md)); one missing member is rebuilt (its local group's XOR), checked on a real 17-column space; two with the global parity (every pair of a real 11-column Server 2025 space, three pairs of the 17-column one) |
| Windows Storage Spaces — **write-back cache of parity spaces** | **yes**: SPACELOG (Server 2022) and SPCACHE (Windows 11 24H2 and later) | `cdexp/spaces.py` `WriteCache`, `SpCache`; `tests/test_spaces_cache.py`, `tests/test_spaces.py` (Parity3 of both) | recent writes live only here until the log needs the room; format worked out from Server 2022 images ([storage-spaces-parity.md](storage-spaces-parity.md#the-write-back-cache-spacelog)) |
| Linux **MD RAID** (linear/0/1/4/5/6/10) | **yes** | `cdexp/mdraid.py`, `md:DISK1+DISK2...`; `tests/test_mdraid.py` | members named like `spaces:`; a RAID1 assembles from one member; a member disk is detected and described in the listing; checked 2026-12-03 on arrays Linux's md driver made (RAID5, RAID1, RAID0), every file of an ext4 on each read as Linux reads it; a RAID4/5/6 one member short is rebuilt from parity |
| Windows **LDM** (dynamic disks: spanned/striped/mirror/RAID-5) | **no** | — | `dissect.volume.ldm` is a **WIP stub** (3.18 and upstream `main`): cstruct struct definitions only, no reader/assembler and nothing consumes them. This is *build a parser*, not a wiring job. Gap. |
| **DDF** on-disk RAID metadata | **yes** (2026-12-03) | `cdexp/mdraid.py`, `md:DISK1+DISK2...` (DDF members told apart by the anchor header); `tests/test_mdraid.py` | assembled by `dissect.volume.ddf`; a RAID5 that mdadm --metadata=ddf made under Linux (`make-ddf.sh`) reads every file as Linux reads it, a member missing too |
| Volume Shadow Copies (VSS) | **yes** | `cdexp/vss.py`; `tests/test_vssfix.py` | each shadow copy is its own volume |
| BitLocker / LUKS (encryption layer) | **yes** | `dissect.fve` / LUKS; `cdexp unlock` | with the key; covered elsewhere |

## Gaps, as backlog items

Each is in TODO.md. All but Storage Spaces parity are "wire an existing `dissect.volume` parser"; the test images
are in dissect.volume's own suite (reused as `tests/fixtures/lvm*.bin.gz` already are), or built via the QEMU route
(`make-erofs.sh`) for LVM/MD, or on a Windows VM for LDM and Storage Spaces parity.

1. **Windows LDM / dynamic disks** — **build a parser** (not a wiring job): `dissect.volume.ldm` in 3.18 and
   upstream `main` is a WIP stub, cstruct struct definitions (`PRIVHEAD`, `VMDB`, `VBLK_*`) with no reader,
   assembler or consumer. Needs: read the LDM private region, walk the VMDB database, reassemble disk-group →
   component → volume → partition, and build spanned/striped/mirror/RAID-5 streams. Legacy (superseded by Storage
   Spaces). Fixtures: a Windows VM converting a disk to dynamic and making the volume types (dissect ships none).
2. **DDF RAID metadata** — wire `dissect.volume.ddf` if a case needs it (niche hardware-RAID-on-disk).
3. **Deleted thin volumes** — a thin pool's `_tdata` backing can hold data from thin LVs no longer in the metadata;
   recovering them (reading the pool's `_tmeta` btree for orphaned mappings) is a forensic carving angle, not done.

## Verified in this pass

- LVM single-PV linear and striped/mirrored-within-one-PV assemble correctly (`tests/test_lvm_volume.py`, against
  dissect.volume's own images).
- A thin-pool LV used to raise out of `_lvm_volumes` and, through the caller's blanket `except`, silently drop
  **every** LV on that PV. `_lvm_volumes` now skips an unopenable LV and keeps the rest; a thin image yields its
  openable LVs. (Fixed 2026-10-29.)
- Storage Spaces simple/mirror and VSS remain covered by their existing tests.
- **Storage Spaces single and dual parity read 2026-10-29** (`cdexp/spaces.py` `_locate_parity`): one round-robin law — data unit `u` on column `u mod C`, physical row `u // (C-r)` — covers single parity (validated end-to-end by reading a position pattern back on real Server 2022 data) and non-LRC dual parity, 7–10 columns (the dual column law decoded from real Server images and cross-checked against the woffko RE project and MS docs; `tests/test_spaces_parity.py`). **Dual parity with LRC (11+ columns) read 2026-10-30**: the same law with `columns - groups - 1` data units per row, `NumberOfGroups` read from the metadata (third tail integer); on a real 12-column Server 2022 space, row `u // 9` matched 667/667 sampled units and the plain dual-parity `u // 10` matched 9. See [storage-spaces-parity.md](storage-spaces-parity.md).
- **Storage Spaces write-back cache (SPACELOG) read 2026-10-30** (`cdexp/spaces.py` `WriteCache`): recent writes to a parity space stay in a hidden mirrored log and reach the members only when the log needs the room, so without it they read as zeros. Format worked out from Server 2022 images (column + column-offset records, per-sector tags with a saved-bytes array). Parity3's 42 files match Windows' SHA-256, also with each member missing; a 17-column LRC image's 774 cached cells read back byte-exact. One missing member of dual parity and LRC is now rebuilt too (each group's XOR). The newer SPCACHE format followed the same day (woffko's description; Windows 11 build 26300 images, files against Windows' SHA-256, also with each member missing), with two pool-database fixes it needed: version 17 space records and the extent flags byte. Then parity spaces of several extent runs (fixed spaces in a fragmented pool, thin spaces): the rotation restarts in each run (shown on real data), and extents are grouped with their space by owner, not by the update that wrote them (a thin space's later rows belonged to no space and read as zeros). Then spaces repaired onto another disk (moved columns, a moved cache), the newest of the members' configuration copies (a pulled disk's old copy had been read as current, silently), and object ids above 255. Then, from Windows Server 2025 on Azure: a cache log that wrapped twice (checkpoints, destaging) read right, and a member that missed writes (nothing on disk marks it; cdexp read its stale cells silently) found by the new parity check in `check-disk`. With dual parity and LRC the check also names the member, by decoding the global (Reed-Solomon) parity: shown on Server 2025 spaces of 7 and 11 columns whose detached member it named in every flagged stripe.
- **Multi-PV LVM wired 2026-10-29** (`cdexp/lvmvg.py`): a `vg:DISK1+DISK2#vg/lv` source gathers every PV found across the named disks/partitions, groups them by volume group, assembles the chosen one with `LVM2`, and returns the selected LV's stream (mirrors `md:`). Verified on dissect's two-PV `lvm-mirror` images: the mirror leg on the second PV reads only when both PVs are named, and a per-partition listing now points an unreadable spanning LV at `vg:` (`tests/test_lvmvg.py`, `tests/test_lvm_volume.py`).
- **MD RAID wired 2026-10-29** (`cdexp/mdraid.py`): `md:` source assembles linear/0/1/4/5/6/10 from named members, a RAID1 from a single member, and a member disk is described in the listing. Still open: auto-assembling a single-member array without naming it, and MD RAID on top of partitions vs whole disk.
- **LVM thin pools confirmed read 2026-10-29**: the thin volumes were already read once the pool-skip fix stopped aborting the VG; this pass verified that (`tests/test_lvm_volume.py` reads `lv-1`'s data through the pool). The task was not "wire `open_pool()`" — dissect's `ThinSegment.open` already calls it. After three rounds of background security review of this spot, `_lvm_volumes` now **drops nothing**: every LV is surfaced and labelled in `note`. The `VISIBLE` flag is plaintext LVM metadata an adversary with disk-write access can edit, so no LV is ever hidden on it; a pool's `_tdata`/`_tmeta` backing is only *labelled* (from a thin-pool/cache-pool segment naming it — not a stray `pool`/`data` field on an ordinary segment), and a backing claim that is inconsistent (a VISIBLE LV, a double claim, or a name that is not the claiming pool's own `<pool>_tmeta`/`_tdata`) is labelled "claimed … (unverified)" so tampered metadata cannot pass a real volume off as housekeeping; the role label is kept alongside the "hidden" note, never masking it; other non-visible LVs are flagged "hidden", and the un-openable thin-pool container is listed with fh `None` and the reason.
