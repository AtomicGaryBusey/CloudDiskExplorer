# Makes the members of tests/fixtures/spaces-runs-mirror.tar.xz: a pool of three dynamic VHDX files with mirror and
# simple spaces whose columns are held by more than one extent each (research backlog SS-6):
#   MFrag - two-way mirror, 1 column, fixed, 2 GiB, made after a 1 GiB space at the start of the pool was deleted,
#           so each copy has a run in the hole and the rest after the space "Mid";
#   SFrag - simple, 3 columns, fixed, 6 GiB, made the same way around "Mid2" (Windows made a 768 MiB simple space
#           3 GiB here, so the hole and Mid2 are 3 GiB);
#   MThin - two-way mirror, 1 column, thin, 8 GiB, and
#   SThin - simple, 3 columns, thin, 8 GiB: each filled with large files (written in turn, so their rows interleave
#           on the members), the files deleted, the volume trimmed (Optimize-Volume -ReTrim, which lets Windows
#           free whole slabs), then refilled with other files, so its rows are allocated, freed and allocated again.
# Each space holds NTFS and files whose SHA-256 values Windows computed after the refill (manifest-NAME.csv); every
# 4 KiB block of a file names the file and the block ("SPCT", file number, block number) and is otherwise a 64-byte
# pattern repeated, so the members compress well. Get-PhysicalExtent's maps go to extents-NAME.csv, and each space's
# allocated size at each step to allocated.csv.
# Run in a Windows 11 VM with Hyper-V's module (New-VHD), as an administrator (Parallels: prlctl exec runs as SYSTEM):
#   powershell -ExecutionPolicy Bypass -File make-spaces-runs-mirror-windows.ps1
# The spaces are taken offline before the VHDX files are dismounted; they are copied to
# \\Mac\Home\AzureVhdExplorer\.cache\spaces-runs-mirror.
$ErrorActionPreference = 'Stop'
$work = 'C:\cdexp-scratch\runs-mirror'
$out = '\\Mac\Home\AzureVhdExplorer\.cache\spaces-runs-mirror'
$pool = 'cdexpRunsMirror'
New-Item -ItemType Directory -Force $work, $out | Out-Null
[Environment]::OSVersion.Version.ToString()
if (Get-StoragePool -FriendlyName $pool -ErrorAction SilentlyContinue) {   # an earlier run's pool
    Set-StoragePool -FriendlyName $pool -IsReadOnly $false -ErrorAction SilentlyContinue
    Get-VirtualDisk -StoragePool (Get-StoragePool $pool) | Remove-VirtualDisk -Confirm:$false
    Remove-StoragePool -FriendlyName $pool -Confirm:$false
}
$vhds = foreach ($i in 1..3) {
    $p = Join-Path $work "m$i.vhdx"
    if (Test-Path $p) {
        if ((Get-VHD $p).Attached) { Dismount-VHD $p }
        Remove-Item $p
    }
    New-VHD -Path $p -SizeBytes 16GB -Dynamic | Out-Null
    Mount-VHD -Path $p
    $p
}
Start-Sleep 3
$disks = Get-PhysicalDisk -CanPool $true | Where-Object { $_.Size -eq 16GB }
if (@($disks).Count -ne 3) { throw "expected 3 poolable disks, found $(@($disks).Count)" }
$sub = Get-StorageSubSystem | Select-Object -First 1
New-StoragePool -FriendlyName $pool -StorageSubSystemFriendlyName $sub.FriendlyName -PhysicalDisks $disks | Out-Null

function NewSpace($name, $kind, $size, $provisioning) {
    $columns = if ($kind -eq 'Mirror') { 1 } else { 3 }
    $extra = if ($kind -eq 'Mirror') { @{ NumberOfDataCopies = 2 } } else { @{} }
    New-VirtualDisk -StoragePoolFriendlyName $pool -FriendlyName $name -ResiliencySettingName $kind `
        -NumberOfColumns $columns -ProvisioningType $provisioning -Size $size @extra
}
NewSpace Pad Mirror 1GB Fixed | Out-Null
NewSpace Mid Mirror 1GB Fixed | Out-Null
Remove-VirtualDisk -FriendlyName Pad -Confirm:$false
$spaces = [ordered]@{ MFrag = (NewSpace MFrag Mirror 2GB Fixed) }
NewSpace Pad2 Simple 3GB Fixed | Out-Null
NewSpace Mid2 Simple 3GB Fixed | Out-Null
Remove-VirtualDisk -FriendlyName Pad2 -Confirm:$false
$spaces.SFrag = NewSpace SFrag Simple 6GB Fixed
$spaces.MThin = NewSpace MThin Mirror 8GB Thin
$spaces.SThin = NewSpace SThin Simple 8GB Thin
Get-VirtualDisk | Format-Table FriendlyName, ResiliencySettingName, NumberOfColumns, ProvisioningType, Size,
    AllocatedSize, WriteCacheSize, Interleave | Out-String

function Stamped([int]$n, [long]$size) {
    $blocks = [long][math]::Ceiling($size / 4096)
    $bytes = New-Object byte[] ($blocks * 4096)
    $pattern = New-Object byte[] 64
    (New-Object System.Random $n).NextBytes($pattern)
    [Buffer]::BlockCopy($pattern, 0, $bytes, 0, 64)
    for ([long]$have = 64; $have -lt $bytes.Length; $have *= 2) {    # the pattern repeated, by doubling
        [Array]::Copy($bytes, 0, $bytes, $have, [math]::Min($have, $bytes.Length - $have))
    }
    $magic = [Text.Encoding]::ASCII.GetBytes('SPCT')
    for ([long]$b = 0; $b -lt $blocks; $b++) {
        [Buffer]::BlockCopy($magic, 0, $bytes, $b * 4096, 4)
        [Buffer]::BlockCopy([BitConverter]::GetBytes($n), 0, $bytes, $b * 4096 + 4, 4)
        [Buffer]::BlockCopy([BitConverter]::GetBytes($b), 0, $bytes, $b * 4096 + 8, 8)
    }
    if ($size -lt $bytes.Length) { [Array]::Resize([ref]$bytes, [int]$size) }
    , $bytes
}

$allocated = New-Object System.Collections.ArrayList
function NoteAllocated($step) {
    foreach ($name in $spaces.Keys) {
        $vd = Get-VirtualDisk -FriendlyName $name
        [void]$allocated.Add([pscustomobject]@{ step = $step; space = $name; allocated = $vd.AllocatedSize })
    }
}

$roots = @{}
$parts = @{}
foreach ($name in $spaces.Keys) {
    $disk = $spaces[$name] | Get-Disk
    Initialize-Disk -Number $disk.Number -PartitionStyle GPT
    $part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
    Format-Volume -Partition $part -FileSystem NTFS -NewFileSystemLabel $name -Confirm:$false | Out-Null
    $roots[$name] = "$($part.DriveLetter):\"
    $parts[$name] = @($disk, $part)
    New-Item -ItemType Directory -Force "$($roots[$name])data\sub" | Out-Null
}
NoteAllocated 'formatted'

$sizes = @(1, 511, 4096, 4097, 65536, 262145, 524288, 1048576, 3000000, 6291456, 12582912)
# the fixed spaces: small files, as for the parity fixture
$first = 0
foreach ($name in 'MFrag', 'SFrag') {
    $root = $roots[$name]
    $n = $first
    foreach ($size in $sizes + $sizes) {
        $n++
        $dir = if ($n % 3 -eq 0) { 'data\sub' } else { 'data' }
        [IO.File]::WriteAllBytes("$root$dir\f$('{0:d3}' -f $n)_$size.bin", (Stamped $n $size))
    }
    $first += 100
}
# the thin spaces: 24 files of 32 MiB each, written in turn, so the two spaces' rows interleave on the members
$n = 500
for ($k = 0; $k -lt 24; $k++) {
    foreach ($name in 'MThin', 'SThin') {
        $n++
        [IO.File]::WriteAllBytes("$($roots[$name])data\fill$('{0:d3}' -f $n).bin", (Stamped $n 32MB))
    }
}
foreach ($name in 'MThin', 'SThin') { Write-VolumeCache -DriveLetter $roots[$name][0] }
NoteAllocated 'filled'
foreach ($name in 'MThin', 'SThin') {
    Remove-Item "$($roots[$name])data\fill*.bin"
    Write-VolumeCache -DriveLetter $roots[$name][0]
    Optimize-Volume -DriveLetter $roots[$name][0] -ReTrim
}
Start-Sleep 10
NoteAllocated 'trimmed'
# the refill: other files, in turn again, then the small ones
$n = 700
for ($k = 0; $k -lt 12; $k++) {
    foreach ($name in 'MThin', 'SThin') {
        $n++
        [IO.File]::WriteAllBytes("$($roots[$name])data\refill$('{0:d3}' -f $n).bin", (Stamped $n (24MB + 4097 * $k)))
    }
}
$first = 200
foreach ($name in 'MThin', 'SThin') {
    $root = $roots[$name]
    $n = $first
    foreach ($size in $sizes) {
        $n++
        $dir = if ($n % 3 -eq 0) { 'data\sub' } else { 'data' }
        [IO.File]::WriteAllBytes("$root$dir\f$('{0:d3}' -f $n)_$size.bin", (Stamped $n $size))
    }
    $first += 100
}
foreach ($name in $spaces.Keys) {
    $root = $roots[$name]
    Set-Content -Path "${root}readme.txt" -Value "cdexp extent runs ground truth: $name" -Encoding ASCII
    Write-VolumeCache -DriveLetter $root[0]
    Get-ChildItem -Recurse -File $root | ForEach-Object {
        [pscustomobject]@{ path = $_.FullName.Substring(3).Replace('\', '/'); size = $_.Length;
            sha256 = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower() }
    } | Export-Csv -NoTypeInformation -Path (Join-Path $work "manifest-$name.csv")
}
NoteAllocated 'refilled'
$allocated | Export-Csv -NoTypeInformation -Path (Join-Path $work 'allocated.csv')
$allocated | Format-Table | Out-String
foreach ($name in @($spaces.Keys) + 'Mid', 'Mid2') {
    Get-PhysicalExtent -VirtualDisk (Get-VirtualDisk $name) | Select-Object ColumnNumber, CopyNumber, `
        PhysicalDiskOffset, Size, VirtualDiskOffset, PhysicalDiskUniqueId |
        Export-Csv -NoTypeInformation -Path (Join-Path $work "extents-$name.csv")
}
foreach ($name in $spaces.Keys) {
    $disk, $part = $parts[$name]
    Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber -AccessPath $roots[$name]
    Set-Disk -Number $disk.Number -IsOffline $true
}
foreach ($name in 'Mid', 'Mid2') { Set-Disk -Number (Get-VirtualDisk $name | Get-Disk).Number -IsOffline $true }
foreach ($p in $vhds) { Dismount-VHD -Path $p }
Get-ChildItem $work | Where-Object { $_.Extension -in '.vhdx', '.csv' } | Copy-Item -Destination $out -Force
'DONE'
