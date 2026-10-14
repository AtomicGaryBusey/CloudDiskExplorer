# ReFS 1.x fixtures from Windows Server 2012 R2 (nested Hyper-V)

Azure and Google Cloud no longer offer Windows Server 2012 or 2012 R2 images (checked 2026-10-13), so the
ReFS 1.2 fixture is made in a 2012 R2 guest on a Hyper-V host in Azure, installed from an ISO without booting it:

1. A Windows Server 2022 VM that supports nested virtualization (Dv3), with the Hyper-V role, a system-assigned
   managed identity with Storage Blob Data Reader on a private storage account (shared keys disabled), no public
   IP and no NSG.
2. The ISO and the payload (this folder and `../seed-refs.ps1`) are uploaded to that account with Azure AD auth;
   `host-fetch.ps1` downloads them on the host with the managed identity.
3. `host-build.ps1` (as SYSTEM, through `../launch-task.py`) checks the ISO (Microsoft's Authenticode signature on setup;
   the SHA-256 comes from `host-fetch.ps1`, which hashed the download), applies the Datacenter Core image from `install.wim` to a Gen2 VHDX with DISM, makes it
   bootable with `bcdboot`, adds `unattend.xml` (a random administrator password, never stored),
   `guest-run.ps1`, `seed-refs.ps1` and `SetupComplete.cmd`, and starts the guest.
4. In the guest, `SetupComplete.cmd` runs `guest-run.ps1` as SYSTEM when setup ends: it runs `seed-refs.ps1`
   (tag 2012r2, 64 KiB clusters: the only size ReFS 1.x formats), copies each progress line into Hyper-V
   key-value exchange (`cdexp-progress`), and shuts the guest down. The guest has no network adapter.
5. The host follows the guest's progress through key-value exchange into `C:\fixtures\host.progress`, then
   mounts the guest's disk read-only, copies `C:\fixtures` out and packs `C:\fixtures\refs12.tgz`. The ReFS VHD
   inside is never attached on the host: Windows upgrades a ReFS volume it mounts.
6. The archive is copied out of a snapshot of the host's disk with `cdexp cp`, as for the other fixtures.

The ISO is the owner's own MSDN download (`en_windows_server_2012_r2_x64_dvd_2707946.iso`); it is not stored in
the repository. No product key is used: Windows runs unactivated for the hour this takes.

**Speed (2026-10-14):** on a D2s_v3 the OS disk is a Premium P10 (500 IOPS, 100 MB/s); reading the ISO from it
ran at about 13 MB/s, IOPS-bound. Put the ISO and the guest's VHDX on the VM's local temporary disk (`D:`, local
SSD, no extra cost; contents lost on deallocation, which does not matter here) by passing `-Iso D:\ws2012r2.iso
-Work D:\refs1x` (and fetching the ISO there).
