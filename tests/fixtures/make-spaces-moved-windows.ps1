# Makes the members of tests/fixtures/spaces-moved.tar.xz: a pool whose parity columns Windows moved to another disk.
# Three dynamic VHDX members (m1-m3) hold a fixed 3-column single-parity space "Par" (2 GiB) and a thin one "ParThin"
# (8 GiB), each with NTFS and files. Then m1 is pulled (its VHDX dismounted while the spaces are online), more files
# are written to the degraded spaces, a fourth member (m4) is added, the lost disk is retired, and both spaces are
# repaired, which rebuilds m1's columns on m4. -Stage picks where it stops (one run per stage: a pool whose members
# are dismounted and mounted again comes back read-only, so a later step cannot follow a snapshot):
#   repaired - after the repair, with the lost disk still in the pool (m1.vhdx is the pulled disk, as it was pulled)
#   removed  - after Remove-PhysicalDisk took the lost disk out of the pool
# The member files go to <stage>\; manifest-<stage>-<space>.csv holds every file's SHA-256 as Windows computed it at
# the end, extents-<stage>-<space>.csv Get-PhysicalExtent's map (extents-healthy-<stage>-* before m1 was pulled). Every 4 KiB
# block of a file names the file and the block ("SPCT", file number, block number) and is otherwise a 64-byte
# pattern repeated, so the members compress well.
# Run in a Windows 11 VM with Hyper-V's module (New-VHD), as an administrator (Parallels: prlctl exec runs as SYSTEM):
#   powershell -ExecutionPolicy Bypass -File make-spaces-moved-windows.ps1 -Stage repaired
# Output goes to \\Mac\Home\AzureVhdExplorer\.cache\spaces-moved.
param([ValidateSet('repaired', 'removed')][string]$Stage = 'removed')
$ErrorActionPreference = 'Stop'
$work = 'C:\cdexp-scratch\moved'
$out = '\\Mac\Home\AzureVhdExplorer\.cache\spaces-moved'
$pool = 'cdexpMoved'
$names = 'Par', 'ParThin'
New-Item -ItemType Directory -Force $work, $out | Out-Null
Remove-Item (Join-Path $work '*.csv') -ErrorAction SilentlyContinue   # an earlier run's maps and manifests
[Environment]::OSVersion.Version.ToString()
if (Get-StoragePool -FriendlyName $pool -ErrorAction SilentlyContinue) {   # an earlier run's pool
    Get-VirtualDisk -StoragePool (Get-StoragePool $pool) | Remove-VirtualDisk -Confirm:$false
    Remove-StoragePool -FriendlyName $pool -Confirm:$false
}
$vhd = @{}
foreach ($i in 1..4) {
    $p = Join-Path $work "m$i.vhdx"
    if (Test-Path $p) {
        if ((Get-VHD $p).Attached) { Dismount-VHD $p }
        Remove-Item $p
    }
    New-VHD -Path $p -SizeBytes 12GB -Dynamic | Out-Null
    $vhd[$i] = $p
}
foreach ($i in 1..3) { Mount-VHD -Path $vhd[$i] }
Start-Sleep 3
$disks = Get-PhysicalDisk -CanPool $true | Where-Object { $_.Size -eq 12GB }
if (@($disks).Count -ne 3) { throw "expected 3 poolable disks, found $(@($disks).Count)" }
$sub = Get-StorageSubSystem | Select-Object -First 1
New-StoragePool -FriendlyName $pool -StorageSubSystemFriendlyName $sub.FriendlyName -PhysicalDisks $disks | Out-Null
New-VirtualDisk -StoragePoolFriendlyName $pool -FriendlyName Par -ResiliencySettingName Parity -NumberOfColumns 3 `
    -ProvisioningType Fixed -Size 2GB | Out-Null
New-VirtualDisk -StoragePoolFriendlyName $pool -FriendlyName ParThin -ResiliencySettingName Parity -NumberOfColumns 3 `
    -ProvisioningType Thin -Size 8GB | Out-Null

function Stamped([int]$n, [long]$size) {
    $blocks = [long][math]::Ceiling($size / 4096)
    $bytes = New-Object byte[] ($blocks * 4096)
    $pattern = New-Object byte[] 64
    (New-Object System.Random $n).NextBytes($pattern)
    for ($at = 0; $at -lt $bytes.Length; $at += 64) { [Buffer]::BlockCopy($pattern, 0, $bytes, $at, 64) }
    $magic = [Text.Encoding]::ASCII.GetBytes('SPCT')
    for ([long]$b = 0; $b -lt $blocks; $b++) {
        [Buffer]::BlockCopy($magic, 0, $bytes, $b * 4096, 4)
        [Buffer]::BlockCopy([BitConverter]::GetBytes($n), 0, $bytes, $b * 4096 + 4, 4)
        [Buffer]::BlockCopy([BitConverter]::GetBytes($b), 0, $bytes, $b * 4096 + 8, 8)
    }
    if ($size -lt $bytes.Length) { [Array]::Resize([ref]$bytes, [int]$size) }
    , $bytes
}
function Root($name) { "$((Get-VirtualDisk $name | Get-Disk | Get-Partition | Where-Object DriveLetter).DriveLetter):\" }
function WriteFiles($name, [int]$first, [string]$dir) {
    $root = Root $name
    New-Item -ItemType Directory -Force "$root$dir" | Out-Null
    $n = $first
    foreach ($size in 1, 4097, 262145, 1048576, 3000000, 6291456, 12582912) {
        $n++
        [IO.File]::WriteAllBytes("$root$dir\f$('{0:d3}' -f $n)_$size.bin", (Stamped $n $size))
    }
    Write-VolumeCache -DriveLetter $root[0]
}
function Extents($stage) {
    foreach ($name in $names) {
        Get-PhysicalExtent -VirtualDisk (Get-VirtualDisk $name) | Select-Object ColumnNumber, CopyNumber, `
            PhysicalDiskOffset, Size, VirtualDiskOffset, PhysicalDiskUniqueId, OperationalStatus |
            Export-Csv -NoTypeInformation -Path (Join-Path $work "extents-$stage-$name.csv")
    }
}
$first = 0
foreach ($name in $names) {
    $disk = Get-VirtualDisk $name | Get-Disk
    Initialize-Disk -Number $disk.Number -PartitionStyle GPT
    $part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
    Format-Volume -Partition $part -FileSystem NTFS -NewFileSystemLabel $name -Confirm:$false | Out-Null
    WriteFiles $name $first 'before'
    $first += 100
}
Extents "healthy-$Stage"
# pull m1 while the spaces are online, then write to them degraded
Dismount-VHD -Path $vhd[1]
Start-Sleep 5
Get-VirtualDisk | Format-Table FriendlyName, HealthStatus, OperationalStatus | Out-String
$first = 50
foreach ($name in $names) { WriteFiles $name $first 'degraded'; $first += 100 }
# replace it: add m4, retire the lost disk, repair
Mount-VHD -Path $vhd[4]
Start-Sleep 3
$new = Get-PhysicalDisk -CanPool $true | Where-Object { $_.Size -eq 12GB }
Add-PhysicalDisk -StoragePoolFriendlyName $pool -PhysicalDisks $new
$lost = Get-StoragePool $pool | Get-PhysicalDisk | Where-Object { $_.OperationalStatus -ne 'OK' }
Get-StoragePool $pool | Get-PhysicalDisk | Format-Table FriendlyName, UniqueId, OperationalStatus, Usage | Out-String
$lost | Set-PhysicalDisk -Usage Retired
foreach ($name in $names) { Repair-VirtualDisk -FriendlyName $name }
while (Get-StorageJob | Where-Object { $_.JobState -eq 'Running' }) { Start-Sleep 5 }
Get-VirtualDisk | Format-Table FriendlyName, HealthStatus, OperationalStatus | Out-String
if ($Stage -eq 'removed') { Remove-PhysicalDisk -StoragePoolFriendlyName $pool -PhysicalDisks $lost -Confirm:$false }
Get-StoragePool $pool | Get-PhysicalDisk | Format-Table FriendlyName, OperationalStatus, Usage | Out-String
Extents $Stage
foreach ($name in $names) {
    $root = Root $name
    Get-ChildItem -Recurse -File $root | ForEach-Object {
        [pscustomobject]@{ path = $_.FullName.Substring(3).Replace('\', '/'); size = $_.Length;
            sha256 = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower() }
    } | Export-Csv -NoTypeInformation -Path (Join-Path $work "manifest-$Stage-$name.csv")
}
foreach ($name in $names) { Set-Disk -Number (Get-VirtualDisk $name | Get-Disk).Number -IsOffline $true }
foreach ($i in 2..4) { Dismount-VHD -Path $vhd[$i] }
New-Item -ItemType Directory -Force (Join-Path $out $Stage) | Out-Null
foreach ($i in 1..4) { Copy-Item $vhd[$i] (Join-Path $out $Stage) -Force }
Get-ChildItem $work -Filter '*.csv' | Copy-Item -Destination $out -Force
'DONE'
