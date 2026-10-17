# Finding: structures Azure marketplace images carry outside the partitions, undocumented

Status: **the prefetch list is explained; the identifier's meaning is still open** (investigated 2026-10-12/13
and 2026-10-16). `cdexp check-disk` found them while listing what was written outside the partitions of seven
Azure managed-disk snapshots. Microsoft documents neither structure's format nor that marketplace images carry
them; a web search for the markers and identifiers found nothing. What is public: a Microsoft patent describes
the prefetch mechanism, and Azure VM Image Builder documents an opt-in "VM boot optimization" for gallery images,
which writes the list (tested 2026-10-17). A timing experiment shows the Azure host uses the list (2026-10-16). Everything here is observation and experiment, with the evidence for each conclusion.

## What they are

**1. A 16-byte identifier at byte 65,536 (64 KiB, LBA 128)**, alone in its sector, before the first
partition. It is one constant for a group of images, not per disk. We first read it as one per OS family; the
survey of 2026-10-16 showed that is wrong (the SQL Server image runs Windows Server 2022 but has its own):

| Images (publisher) | Bytes at 64 KiB | As a GUID |
|---|---|---|
| Windows Server 2016, 2019, 2022, 2025 (MicrosoftWindowsServer); Windows 10, 11, and 11 with Microsoft 365 (MicrosoftWindowsDesktop) | `f5b1c35f748ac848ac5f9bc25ce63fdd` | `5fc3b1f5-8a74-48c8-ac5f-9bc25ce63fdd` |
| SQL Server 2019 Developer on Windows Server 2019, SQL Server 2022 Developer on Windows Server 2022 (MicrosoftSQLServer) | `c9c4cd75e6e6dc4eb39efce1cdbe0ccb` | `75cdc4c9-e6e6-4edc-b39e-fce1cdbe0ccb` |
| SQL Server 2022 Standard on Windows Server 2022 (MicrosoftSQLServer) | `eda2446b0311f34190fe8aaf147c3e41` | `6b44a2ed-1103-41f3-90fe-8aaf147c3e41` |
| Ubuntu 20.04, 22.04, 22.04 Minimal, 24.04 (Canonical); Ubuntu HPC 22.04 (microsoft-dsvm) | `5bb815dd4518ca4a8fc8d5ccca0115ec` | `dd15b85b-1845-4aca-8fc8-d5ccca0115ec` |
| RHEL 8 and 9 (RedHat) | `676faa494d04a8448a821c47119447fc` | `49aa6f67-044d-44a8-8a82-1c47119447fc` |
| SLES 15 SP6 (SUSE) | `f68b25da8f9376429b23f3f3bd0976ad` | `da258bf6-938f-4276-9b23-f3f3bd0976ad` |
| Oracle Linux 9.8 (Oracle) | `0b74fdd0581a264883943257de3ecef0` | `d0fd740b-1a58-4826-8394-3257de3ecef0` |
| Debian 11 and 12, CBL-Mariner 2 and Azure Linux 3 (MicrosoftCBLMariner), AlmaLinux 9 | none | |

Data disks and empty disks have none. It is in the image: a disk created from an image and never booted has it.
It does not go with the prefetch list: Debian 12 and Azure Linux 3 have a list and no identifier.

What the survey of 2026-10-17 adds:

- **It travels with the image's bytes.** Microsoft's Ubuntu HPC image (publisher microsoft-dsvm) carries
  Canonical's value, and Windows 11 with Microsoft 365 the Windows value: an image built on top of another
  inherits it, since nothing in the guest writes the gap before the first partition. Capture into a gallery keeps
  it (2026-10-16).
- **It is constant across versions of one product line, not across a publisher or an offer.** All Windows Server
  and client versions share one value; SQL Server Developer shares one across SQL 2019 on Windows Server 2019 and
  SQL 2022 on Windows Server 2022; SQL Server 2022 Standard, in the same offer, has another.
- **It is a random GUID.** All seven values are version-4 GUIDs. None matches the unique ID of the image's
  original VHD footer (kept at the 127 GiB mark on Windows images: creator `wa` 10.0, dated the image's build) or
  of the disk's own footer, nor any GUID in the marketplace image metadata. Oracle's original footer was written
  by qemu-img (`qem2`), so the identifier is not tied to Microsoft's VHD tooling.
- **Azure does not add it for customers**: not when capturing into a gallery, not with Image Builder's VM boot
  optimization (2026-10-17). GitHub code search finds the values, as GUIDs or as bytes, only in this project.

So it looks like the ID of an image build line, written once into a base image and copied into every image made
from it. What reads it, and what it names exactly, cannot be found from outside Azure.

**2. "VhdePref" data: a boot prefetch list for the image**, in three parts:

- a **record list** (`ferP` header): 0x50 bytes of header (magic `ferP`, i.e. the 32-bit value "Pref";
  version 1 or 2; header size 0x50 at 0x10; record count at 0x18; bytes used at 0x20 in version 2), then one
  little-endian 64-bit record per extent: **start sector = value >> 23, length = value & 0x7FFFFF**;
- on Linux images, a **`Pref` header sector** in front of it, holding sizes (0xC0000 or 0x100000) and a
  **big-endian FILETIME that is the image's build time** (Ubuntu image 22.04.202608060: 2026-08-06
  23:18:00 UTC; the RHEL 9 image: 2026-08-04 22:04:41 UTC);
- on Windows images, a **`VhdePref` trailer sector** (the ASCII string, a GUID, then fields like the `Pref`
  header's) at the end of a 2 MiB area. On GPT disks the guest's backup GPT is written over the same place.

Where it is: **Linux images** keep it in the gap before the first partition (`Pref` at 128 KiB, records from
128.5 KiB, about 900 KiB). **Windows images** are a 127 GiB disk followed by 2 MiB: the image's original
VHD footer ("conectix", creator "wa", 127.000 GiB) stays at the 127 GiB mark, and the prefetch area fills the
2 MiB after it.

What it lists: mapped onto the NTFS volume of the Server 2016 image, the 19,237 extents cover 5,230 files and
about 630 MiB, and they are **what Windows reads while booting**: the registry hives (SOFTWARE, COMPONENTS,
SYSTEM, DRIVERS), `ntoskrnl.exe`, `win32kfull.sys`, drivers, core DLLs, `$MFT`, `$Bitmap`. The file versions
(10.0.14393.2848) date it to the image build. So this is a list of the blocks a VM created from the image
reads first, which a host can fetch from storage before the guest asks: a boot accelerator for new VMs.

## How it was established

| Question | Experiment | Result |
|---|---|---|
| Written when a disk is created? | A new empty 4 GiB managed disk | Neither structure; only the VHD footer |
| Part of the image? | Disks created from the Server 2022 Azure Edition and Ubuntu 22.04 images, never attached or booted | Both structures present |
| Changed by booting? | A fresh disk from the **same image version** as a disk that was booted and then encrypted with Azure Disk Encryption (Ubuntu 22.04.202608060; Server 2022 g2 20348.5622.260906) | The 64 KiB identifier and the whole prefetch region are **byte-identical** |
| Same across SKUs? | Server 2022 g2 vs Azure Edition, same build | Different prefetch lists (6,891 vs 7,014 records, 108 in common); same identifier |
| Does anything in the guest use it? | Searched 1,813 Windows drivers, Azure agent, extension and driver-store files (442 MiB) and 2,021 Linux files (Hyper-V modules, Azure Linux agent, cloud-init, systemd, /boot; 141 MiB) for `VhdePref`, the `Pref` magic and the identifiers | **No match**: no guest component refers to it; the consumer is outside the VM |
| What does a resize do? | Grew an empty disk 4 to 5 GiB, and a fresh Server 2022 disk 127 GiB + 2 MiB to 128 GiB | Empty disk: nothing added. Server 2022: Azure **copied the prefetch data, byte-identical, to the new end** (just before the backup GPT) and left the old copy, and the VHD footer of the previous size stays behind as a stale footer. Each resize adds a copy |

`cdexp check-disk` names all of these (and bounds the record list by its own header), so they are not
reported as hidden data; the old copies left by resizes are named too.

## Who uses the prefetch list: the Azure host (2026-10-16)

**A Microsoft patent describes it.** US 10,303,486 B2, *Capturing pre-fetch blocks of an operating system to
improve boot performance in a cloud environment* (Microsoft Technology Licensing; inventors Chandramouleswaran
Ravichandran, Sushant Pramod Rewaskar and Murtaza Muidul Huda Chowdhury; filed 2017-05-10, granted 2019-05-28;
continuation US 10,956,173). An "OS image optimizer" boots a copy of an OS image, records which logical units
(for example, blocks) the boot reads, and stores that as metadata "in a footer of the virtual hard drive". When a
VM is launched, the host first fetches the metadata, then fetches those blocks from remote storage into local
storage and boots from them. The patent does not give a format; the `VhdePref` trailer after the image's VHD
footer on Windows images, and the record list of disk extents, fit its description. The patent's request to the
optimizer carries "an identifier of the type and/or version of the OS", which it maps to how long boot takes;
whether the identifier at 64 KiB is such a value is not known.

**Microsoft documents a matching feature, not the format.** [VM optimization for gallery images with Azure VM
Image Builder](https://learn.microsoft.com/azure/virtual-machines/vm-boot-optimization) is an opt-in setting
(`optimize.vmBoot`) that "improves virtual machine creation time by updating the gallery image to optimize the
image for a faster boot time". The OS VHD is copied to a Microsoft subscription for it, which takes about 20
minutes for a 30 GB Linux image and 34 minutes for a 127 GB Windows image.

**That feature writes the list (2026-10-17).** AlmaLinux 9 from the marketplace has neither the identifier nor a
list. Built into a gallery image by Image Builder with `optimize.vmBoot` enabled and no customization (in
eastus2; the run took 20 minutes), it came out with a `Pref` list of 385 records at 0x20000, whose build time,
2026-10-17 02:38:59 UTC, falls inside the run (02:28-02:48). In the first and last 4 MiB that is the only
difference from a disk made from the marketplace image: 1,828 bytes, all within 0x20000-0x20e55. No identifier
was added, so the identifier comes from somewhere else, perhaps the marketplace publishing pipeline.

**A timing experiment shows the host uses it, for customers' gallery images too.** Ubuntu 24.04
(24.04.202609040) in four forms, each used to create Standard_D2s_v3 VMs (Trusted Launch, Standard SSD) in
eastus2, five or ten times, interleaved in rounds; boot time from `systemd-analyze` inside the guest after
`systemctl is-system-running --wait`, read with Run Command:

| Image | VMs | Boot time, mean (sd; range) | Kernel phase, mean |
|---|---|---|---|
| Marketplace image | 5 | 60.59 s (0.66; 60.0-61.6) | 1.83 s |
| Gallery image of a disk made from it (list intact) | 10 | 61.28 s (0.87; 60.2-63.2) | 1.81 s |
| Gallery image of an uploaded copy of that disk (list intact) | 5 | 62.64 s (1.78; 60.6-64.5) | 1.93 s |
| Gallery image of an uploaded copy with the `Pref` area zeroed | 10 | 74.13 s (0.91; 72.7-75.6) | 3.31 s |

The zeroed copy was checked against its source disk: in the first 4 MiB it differs in 1,698 bytes, all within
the `Pref` area (0x20000-0x20e4d) in the gap before the first partition, which no guest component reads, and the
last 4 MiB are identical. Both uploaded copies were made by the same copy of the same 519 ranges. Every VM from it booted 12-14 s slower (about
22%), and its kernel phase, mostly disk reads, took nearly twice as long; the ranges do not overlap. The
uploaded intact copy boots like the others, so the upload path is not the cause.

**The list survives capture unchanged, and capture does not add one.** A gallery image of a disk made from the
Ubuntu 24.04 image, and a disk made back from that gallery image, are byte-identical to the source in the first
and last 4 MiB, identifier and list included. A gallery image of an AlmaLinux 9 disk (no identifier, no list)
gained neither. (A disk cannot be made from a legacy managed image with `az disk create`, so managed images were
not checked.)

**When the list is made.** The `Pref` header's build time is the image version's date for Ubuntu 22.04, RHEL 8,
Debian 12 and SLES 15 SP6, but two weeks later for Ubuntu 24.04.202609040 (2026-09-18) and eight days later for
Azure Linux 3.20260923.01 (2026-10-01). That fits a list made by Azure after the publisher's image is submitted,
as in the patent; it is an inference.

## Still open

In the project backlog, [TODO.md](../../TODO.md) (Research).

- **The identifier at 64 KiB**: a random GUID per image build line (see above), copied with the image's bytes;
  independent of the prefetch list; not added by any customer-facing Azure tool tried. What writes and reads it is
  not known; only Microsoft can answer that.
- **The prefetch list on Windows images**: the timing experiment used Ubuntu; a Windows image, whose list is
  much larger (8,000 to 19,000 extents), was not timed.

## Experiments (log)

### 2026-10-17: identifier survey, second round

Nine more marketplace images (SQL Server 2019 Developer, SQL Server 2022 Standard, Windows 11 with Microsoft 365,
Ubuntu 22.04 Minimal, Ubuntu HPC 22.04, Oracle Linux 9.8, Debian 11, CBL-Mariner 2, RHEL 9) and Windows Server
2025 were made into disks as before; read: the 16 bytes at 64 KiB and every VHD footer in the last 4 MiB of the
blob (unique ID, creator, time). The marketplace metadata (`az vm image show`) of three images was searched for
GUIDs, and GitHub code search for the values. All disks were deleted.

### 2026-10-17: Azure VM Image Builder's VM boot optimization

An image template in AzureVhdExplorer (eastus2): source AlmaLinux 9 (`almalinux:almalinux-x86_64:9-gen2`, latest),
no customization, `optimize.vmBoot` enabled, distributed to a test gallery; a user-assigned identity with
Contributor on the resource group. The first run failed: Image Builder needs the `Microsoft.ContainerInstance`
provider, which the owner then registered (with `Microsoft.VirtualMachineImages`). A disk from the result and a
disk from the marketplace image were read as in the survey. The template (with Image Builder's staging resource
group), the gallery, the disks, the identity and its role assignment were deleted afterwards.

### 2026-10-16: identifier survey, capture, and boot timing

Ten marketplace images (Ubuntu 24.04, Debian 12, SLES 15 SP6, AlmaLinux 9, Azure Linux 3, RHEL 8, Windows
Server 2025, Windows 11, Windows 10, SQL Server 2022 on Windows Server 2022) were each made into a Standard HDD
managed disk with no VM; the first and last 4 MiB were read over a one-hour read-only SAS and the disk deleted.
Capture: gallery image versions of an Ubuntu 24.04 disk and an AlmaLinux 9 disk, then disks made from them, read
the same way. Timing: the Ubuntu 24.04 disk was copied through the page blob API into two upload-state disks
(2.02 GiB allocated, 519 ranges), one with 0x20000-0x20fff zeroed; gallery images of all three were replicated to
eastus2 (the central US vCPU quota was taken by deallocated VMs) and 30 VMs were made and deleted in 10 rounds.
All resources were deleted afterwards.

### 2026-10-12: the ferP records are a boot prefetch list (offline analysis)

Layout, from the win2016 block (2 MiB after the stale footer) and the rhel9 one (at 128 KiB + 512):

| Offset | Size | win2016 | rhel9 | Meaning (inferred) |
|---|---|---|---|---|
| 0x00 | 4 | `ferP` (0x50726566 little-endian, i.e. "Pref") | same | magic |
| 0x04 | 4 | 2 | 1 | version |
| 0x10 | 4 | 0x50 | 0x50 | header size (records start here) |
| 0x18 | 4 | 0x4b25 (19,237) | 0x1f3 (499) | number of records |
| 0x20 | 4 | 0x25978 (153,976) | 0 | bytes used: 0x50 + 19,237 x 8, exactly |
| 0x28 | 4 | 0x552b | 0 | unknown |

Each record is a little-endian 64-bit value: **start sector in the top 41 bits, a length in the low 23**
(`start = value >> 23`, `length = value & 0x7FFFFF`). Consecutive win2016 records are contiguous runs of the
same length, as a list of disk reads would be.

Mapping all 19,237 win2016 extents (in 512-byte sectors) onto the NTFS volume's clusters and the files that
own them: 5,230 files, about 630 MiB, and they are **what Windows reads while it boots**: the registry hives
(SOFTWARE 68.6 MiB, COMPONENTS 56.4 MiB, SYSTEM 12.5 MiB, DRIVERS 4.8 MiB, SCHEMA.DAT), `ntoskrnl.exe`,
`win32kfull.sys`, drivers (`evbda.sys`), core DLLs (`shell32`, `combase`, `windows.storage`, `setupapi`,
`esent`), `$MFT`, `$Bitmap` and the `System32` directory index. 2,614 extents fall outside the NTFS partition
(the System Reserved partition and partition tables) and 216 on clusters free today.

So: **the ferP blocks are a boot-time prefetch list for the disk image**, and the file versions in it
(10.0.14393.2848, March 2019) date it to when the marketplace image was built, not to this VM's boots. The
name suggests "VHD prefetch". A host that knows which blocks a new VM reads first can fetch them from storage
ahead of the guest, which would speed up the first boot of a VM created from an image. The trailer at the
end of the win2016 region reads `VhdePref` followed by a GUID (`ec1949e0-a331-4996-8b0f-6c14b731757c` as
bytes `e04919ec31a396498b0f6c14b731757c`) and further fields.

Open questions: who writes it and when (image publishing, disk creation, or the first boot); whether the
identifier at 64 KiB belongs to the same mechanism; what the `Pref` sector at 128 KiB on Linux images
(fields 0x100000, 0x100000, a 16-byte value, 0x10000) describes; why it moved past the old end on resized
Windows disks.
