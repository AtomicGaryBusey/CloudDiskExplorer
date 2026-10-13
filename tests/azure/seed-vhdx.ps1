# Build VHDX and VHD fixtures with Windows' own virtual disk stack (diskpart and the VirtDisk API; no Hyper-V needed) for
# tests/test_vhdx.py. Run as SYSTEM through tests/azure/launch-task.py:
#   python3 tests/azure/launch-task.py tests/azure/seed-vhdx.ps1 C:\fixtures seed-vhdx "-Dir C:\fixtures\vhdx"
#
# Makes, in $Dir (file contents are text, so the images compress well):
#   base.vhdx   diskpart, dynamic, 1 GiB (32 MiB blocks, 512-byte sectors), GPT + NTFS "BASE": small files and a
#               10 MiB file across the 32 MiB block boundary
#   child.vhdx  diskpart, differencing on base: a 4 KiB overwrite across that boundary (partially present
#               blocks and sector bitmaps), a new file, a deleted file
#   grand.vhdx  diskpart, differencing on child: a new file, an appended file, then live.bin
#   live.vhdx   a copy of grand.vhdx taken while it was attached, after live.bin was written and the volume
#               flushed: Windows had not closed it, so its log holds writes not yet applied
#   fixed.vhdx  diskpart, fixed, 64 MiB, NTFS "FIXED"
#   small.vhdx  VirtDisk API, dynamic, 256 MiB, 4096-byte logical sectors, 1 MiB blocks, NTFS "SMALL"
#   small-child.vhdx  VirtDisk API, differencing on small: a new file, a 6 KiB overwrite
#   vhd-base.vhd   diskpart, dynamic VHD (version 1), 256 MiB, MBR + NTFS "VHDBASE"
#   vhd-child.vhd  diskpart, differencing VHD on vhd-base: a new file, a 3 KiB overwrite (sector bitmaps)
#   manifest.json  for each layer: every file's path, size and SHA-256 as Windows saw it with that layer attached,
#                  and each VHDX's SHA-256 after it was detached
param([string]$Dir = "C:\fixtures\vhdx")
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force $Dir | Out-Null
Get-ChildItem $Dir -Include *.vhdx, *.vhd -Recurse -ErrorAction SilentlyContinue | Remove-Item -Force

function Invoke-DiskPart([string]$text) {
    $f = Join-Path $env:TEMP "dp-$([guid]::NewGuid()).txt"
    Set-Content -Path $f -Value $text -Encoding ascii
    $out = diskpart.exe /s $f
    Remove-Item $f
    if ($LASTEXITCODE -ne 0) { throw "diskpart failed: $out" }
    $out
}

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class Seed {
    // Deterministic text: numbered lines, so every 4 KiB differs but the whole compresses well.
    public static byte[] Text(string tag, int length) {
        var sb = new System.Text.StringBuilder(length + 64);
        for (int i = 0; sb.Length < length; i++) sb.AppendFormat("{0} line {1:D9}\r\n", tag, i);
        var b = System.Text.Encoding.ASCII.GetBytes(sb.ToString());
        Array.Resize(ref b, length);
        return b;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct VIRTUAL_STORAGE_TYPE { public uint DeviceId; public Guid VendorId; }

    // CREATE_VIRTUAL_DISK_PARAMETERS, version 2 (virtdisk.h), laid out for x64
    [StructLayout(LayoutKind.Explicit, Size = 128)]
    struct CREATE_PARAMETERS_V2 {
        [FieldOffset(0)] public int Version;
        [FieldOffset(8)] public Guid UniqueId;
        [FieldOffset(24)] public ulong MaximumSize;
        [FieldOffset(32)] public uint BlockSizeInBytes;
        [FieldOffset(36)] public uint SectorSizeInBytes;
        [FieldOffset(40)] public uint PhysicalSectorSizeInBytes;
        [FieldOffset(48)] public IntPtr ParentPath;
        [FieldOffset(56)] public IntPtr SourcePath;
        [FieldOffset(64)] public int OpenFlags;
        [FieldOffset(68)] public uint ParentDeviceId;
        [FieldOffset(72)] public Guid ParentVendorId;
        [FieldOffset(88)] public uint SourceDeviceId;
        [FieldOffset(92)] public Guid SourceVendorId;
        [FieldOffset(108)] public Guid ResiliencyGuid;
    }

    [DllImport("virtdisk.dll", CharSet = CharSet.Unicode)]
    static extern uint CreateVirtualDisk(ref VIRTUAL_STORAGE_TYPE type, string path, uint access, IntPtr sd,
        uint flags, uint providerFlags, ref CREATE_PARAMETERS_V2 parameters, IntPtr overlapped, out IntPtr handle);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

    public static void Create(string path, ulong size, uint block, uint sector, string parent) {
        if (string.IsNullOrEmpty(parent)) parent = null;   // PowerShell passes `$null as ""
        var type = new VIRTUAL_STORAGE_TYPE { DeviceId = 3, VendorId = new Guid("EC984AEC-A0F9-47e9-901F-71415A66345B") };
        var p = new CREATE_PARAMETERS_V2 { Version = 2, MaximumSize = parent == null ? size : 0,
            BlockSizeInBytes = parent == null ? block : 0, SectorSizeInBytes = parent == null ? sector : 0,
            PhysicalSectorSizeInBytes = parent == null ? 4096u : 0 };
        if (parent != null) p.ParentPath = Marshal.StringToHGlobalUni(parent);
        IntPtr h;
        uint rc = CreateVirtualDisk(ref type, path, 0, IntPtr.Zero, 0, 0, ref p, IntPtr.Zero, out h);
        if (p.ParentPath != IntPtr.Zero) Marshal.FreeHGlobal(p.ParentPath);
        if (rc != 0) throw new System.ComponentModel.Win32Exception((int)rc);
        CloseHandle(h);
    }
}
"@
function Text([string]$tag, [int]$length) { ,[Seed]::Text($tag, $length) }

function Snapshot([string]$root) {
    Write-VolumeCache -DriveLetter $root.Substring(0, 1)
    Get-ChildItem -Recurse -File -Force $root | Where-Object { $_.FullName -notmatch 'System Volume Information' } |
        Sort-Object FullName | ForEach-Object {
            [ordered]@{ path = $_.FullName.Substring(2).Replace('\', '/'); size = $_.Length;
                        sha256 = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower() }
        }
}

function Letter([string]$letter, [long]$min, [long]$max) {
    Start-Sleep 3
    if (-not (Test-Path "${letter}:\")) {
        Get-Partition | Where-Object { $_.Type -eq 'Basic' -and $_.Size -gt $min -and $_.Size -lt $max } |
            Select-Object -First 1 | Set-Partition -NewDriveLetter $letter
        Start-Sleep 2
    }
}

$manifest = [ordered]@{ windows = (Get-CimInstance Win32_OperatingSystem).Caption; layers = [ordered]@{}; files = [ordered]@{} }

# -- base ----------------------------------------------------------------------------------------------------
Invoke-DiskPart @"
create vdisk file="$Dir\base.vhdx" maximum=1024 type=expandable
select vdisk file="$Dir\base.vhdx"
attach vdisk
convert gpt
create partition primary
format fs=ntfs label=BASE quick
assign letter=V
"@ | Out-Null
Letter V 900MB 1GB
Set-Content -Path V:\base.txt -Value "hello from the base layer" -Encoding ascii -NoNewline
New-Item -ItemType Directory V:\docs | Out-Null
[IO.File]::WriteAllBytes("V:\docs\a.txt", (Text "docs-a" 1048576))
[IO.File]::WriteAllBytes("V:\big.txt", (Text "big" 10485760))
$manifest.layers.base = @(Snapshot "V:\")
$extents = fsutil file queryextents V:\big.txt
$manifest.big_extents = "$extents"
$part = Get-Partition -DriveLetter V
$manifest.partition_offset = $part.Offset
Invoke-DiskPart "select vdisk file=`"$Dir\base.vhdx`"`ndetach vdisk" | Out-Null

# -- child ---------------------------------------------------------------------------------------------------
Invoke-DiskPart @"
create vdisk file="$Dir\child.vhdx" parent="$Dir\base.vhdx"
select vdisk file="$Dir\child.vhdx"
attach vdisk
"@ | Out-Null
Letter V 900MB 1GB
# Overwrite 4 KiB of big.txt across the virtual 32 MiB mark (a block boundary for 32 MiB blocks), if it is there.
$lcn0 = [Convert]::ToInt64(([regex]::Match("$extents", 'LCN:\s*0x([0-9a-f]+)').Groups[1].Value), 16)
$fileStart = $part.Offset + $lcn0 * 4096
$within = (32MB - 2048) - $fileStart
if ($within -lt 0 -or $within + 4096 -gt 10485760) { $within = 5MB - 2048 }
$fs = [IO.File]::Open("V:\big.txt", "Open", "ReadWrite")
$fs.Position = $within
$fs.Write((Text "child-overwrite" 4096), 0, 4096)
$fs.Close()
$manifest.child_overwrite = [ordered]@{ file_offset = $within; disk_offset = $fileStart + $within }
Set-Content -Path V:\child.txt -Value "written in the child" -Encoding ascii -NoNewline
Remove-Item V:\docs\a.txt
$manifest.layers.child = @(Snapshot "V:\")
Invoke-DiskPart "select vdisk file=`"$Dir\child.vhdx`"`ndetach vdisk" | Out-Null

# -- grandchild, and a copy taken while it is in use ------------------------------------------------------------
Invoke-DiskPart @"
create vdisk file="$Dir\grand.vhdx" parent="$Dir\child.vhdx"
select vdisk file="$Dir\grand.vhdx"
attach vdisk
"@ | Out-Null
Letter V 900MB 1GB
Set-Content -Path V:\grand.txt -Value "written in the grandchild" -Encoding ascii -NoNewline
Add-Content -Path V:\base.txt -Value " and appended in the grandchild" -Encoding ascii -NoNewline
[IO.File]::WriteAllBytes("V:\live.txt", (Text "live" 3145728))
$manifest.layers.live = @(Snapshot "V:\")
$src = [IO.File]::Open("$Dir\grand.vhdx", "Open", "Read", "ReadWrite")
$dst = [IO.File]::Create("$Dir\live.vhdx")
$src.CopyTo($dst)
$dst.Close(); $src.Close()
Invoke-DiskPart "select vdisk file=`"$Dir\grand.vhdx`"`ndetach vdisk" | Out-Null
$manifest.layers.grand = $manifest.layers.live

# -- fixed ---------------------------------------------------------------------------------------------------
Invoke-DiskPart @"
create vdisk file="$Dir\fixed.vhdx" maximum=64 type=fixed
select vdisk file="$Dir\fixed.vhdx"
attach vdisk
convert gpt
create partition primary
format fs=ntfs label=FIXED quick
assign letter=W
"@ | Out-Null
Letter W 40MB 64MB
[IO.File]::WriteAllBytes("W:\fixed.txt", (Text "fixed" 5242880))
$manifest.layers.fixed = @(Snapshot "W:\")
Invoke-DiskPart "select vdisk file=`"$Dir\fixed.vhdx`"`ndetach vdisk" | Out-Null

# -- 4 KiB sectors, 1 MiB blocks (VirtDisk API) ------------------------------------------------------------------
[Seed]::Create("$Dir\small.vhdx", 256MB, 1MB, 4096, $null)
Invoke-DiskPart @"
select vdisk file="$Dir\small.vhdx"
attach vdisk
convert gpt
create partition primary
format fs=ntfs label=SMALL quick
assign letter=X
"@ | Out-Null
Letter X 200MB 256MB
[IO.File]::WriteAllBytes("X:\small.txt", (Text "small" 3145728))
$manifest.small_sector = (Get-Disk | Where-Object { $_.Size -eq 256MB } | Select-Object -First 1).LogicalSectorSize
$manifest.layers.small = @(Snapshot "X:\")
Invoke-DiskPart "select vdisk file=`"$Dir\small.vhdx`"`ndetach vdisk" | Out-Null
[Seed]::Create("$Dir\small-child.vhdx", 0, 0, 0, "$Dir\small.vhdx")
Invoke-DiskPart @"
select vdisk file="$Dir\small-child.vhdx"
attach vdisk
"@ | Out-Null
Letter X 200MB 256MB
Set-Content -Path X:\small-child.txt -Value "written in the small child" -Encoding ascii -NoNewline
$fs = [IO.File]::Open("X:\small.txt", "Open", "ReadWrite")
$fs.Position = 1MB - 1024
$fs.Write((Text "small-overwrite" 6144), 0, 6144)
$fs.Close()
$manifest.layers.'small-child' = @(Snapshot "X:\")
Invoke-DiskPart "select vdisk file=`"$Dir\small-child.vhdx`"`ndetach vdisk" | Out-Null

# -- VHD (version 1): dynamic, and differencing on it ------------------------------------------------------------
Invoke-DiskPart @"
create vdisk file="$Dir\vhd-base.vhd" maximum=256 type=expandable
select vdisk file="$Dir\vhd-base.vhd"
attach vdisk
convert mbr
create partition primary
format fs=ntfs label=VHDBASE quick
assign letter=Y
"@ | Out-Null
Letter Y 200MB 256MB
[IO.File]::WriteAllBytes("Y:\vhd.txt", (Text "vhd" 3145728))
$manifest.layers.'vhd-base' = @(Snapshot "Y:\")
Invoke-DiskPart "select vdisk file=`"$Dir\vhd-base.vhd`"`ndetach vdisk" | Out-Null
Invoke-DiskPart @"
create vdisk file="$Dir\vhd-child.vhd" parent="$Dir\vhd-base.vhd"
select vdisk file="$Dir\vhd-child.vhd"
attach vdisk
"@ | Out-Null
Letter Y 200MB 256MB
Set-Content -Path Y:\vhd-child.txt -Value "written in the VHD child" -Encoding ascii -NoNewline
$fs = [IO.File]::Open("Y:\vhd.txt", "Open", "ReadWrite")
$fs.Position = 2MB - 1536
$fs.Write((Text "vhd-overwrite" 3072), 0, 3072)
$fs.Close()
$manifest.layers.'vhd-child' = @(Snapshot "Y:\")
Invoke-DiskPart "select vdisk file=`"$Dir\vhd-child.vhd`"`ndetach vdisk" | Out-Null

foreach ($f in Get-ChildItem $Dir -Include *.vhdx, *.vhd -Recurse) {
    $manifest.files[$f.Name] = [ordered]@{ size = $f.Length; sha256 = (Get-FileHash -Algorithm SHA256 $f.FullName).Hash.ToLower() }
}
$manifest | ConvertTo-Json -Depth 6 | Set-Content -Path "$Dir\manifest.json" -Encoding utf8
"done"
