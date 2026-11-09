# Makes the members of tests/fixtures/spaces-spcache-4k.tar.xz (research backlog SS-3): a pool of three dynamic VHDX
# files of 4 KiB logical sectors with two spaces, each with Windows' default write-back cache (SPCACHE) and NTFS:
#   P4K - single parity, 3 columns, fixed, 4 GiB;
#   M4K - two-way mirror, 1 column, fixed, 4 GiB.
# In each: small files and "data\target.bin" (8 MiB) first, then "data\filler.bin" (1.25 GiB, more than the 1 GiB
# cache), so the cache must destage the first writes, then target.bin overwritten in place at a few places, so chunks
# already destaged are written into the cache again, in part (4 KiB writes, and 300,000 bytes from offset 3,000,000).
# Every 4 KiB block of a file names the file and the block ("SPCT", file number, block number) and is otherwise a
# 64-byte pattern repeated, so the members compress well (filler.bin stamps each MiB only). Windows hashed every file
# afterwards (manifest-NAME.csv). Get-PhysicalExtent's maps go to extents-NAME.csv.
# Run in a Windows 11 VM with Hyper-V's module (New-VHD), as an administrator (Parallels: prlctl exec runs as SYSTEM):
#   powershell -ExecutionPolicy Bypass -File make-spcache-4k-windows.ps1
# The spaces are taken offline and the pool set read-only before the VHDX files are dismounted; they are copied to
# \\Mac\Home\AzureVhdExplorer\.cache\spcache-4k.
$ErrorActionPreference = 'Stop'
$work = 'C:\cdexp-scratch\spc4k'
$out = '\\Mac\Home\AzureVhdExplorer\.cache\spcache-4k'
$pool = 'cdexpSPC4K'
New-Item -ItemType Directory -Force $work, $out | Out-Null
[Environment]::OSVersion.Version.ToString()
# the members grow to about 9 GB; a full C: fails the pool ("Majority Disks Unhealthy") partway through
if ((Get-PSDrive C).Free -lt 12GB) { throw "C: has under 12 GB free" }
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
    New-VHD -Path $p -SizeBytes 20GB -Dynamic -LogicalSectorSizeBytes 4096 -PhysicalSectorSizeBytes 4096 | Out-Null
    Mount-VHD -Path $p
    $p
}
Start-Sleep 3
$disks = Get-PhysicalDisk -CanPool $true | Where-Object { $_.Size -eq 20GB }
if (@($disks).Count -ne 3) { throw "expected 3 poolable disks, found $(@($disks).Count)" }
$disks | Format-Table FriendlyName, LogicalSectorSize, PhysicalSectorSize, Size | Out-String
$sub = Get-StorageSubSystem | Select-Object -First 1
New-StoragePool -FriendlyName $pool -StorageSubSystemFriendlyName $sub.FriendlyName -PhysicalDisks $disks | Out-Null
(Get-StoragePool $pool) | Format-List Version, LogicalSectorSize, PhysicalSectorSize | Out-String
$spaces = [ordered]@{
    P4K = New-VirtualDisk -StoragePoolFriendlyName $pool -FriendlyName P4K -ResiliencySettingName Parity `
        -NumberOfColumns 3 -ProvisioningType Fixed -Size 4GB
    M4K = New-VirtualDisk -StoragePoolFriendlyName $pool -FriendlyName M4K -ResiliencySettingName Mirror `
        -NumberOfColumns 1 -NumberOfDataCopies 2 -ProvisioningType Fixed -Size 4GB
}
Get-VirtualDisk | Format-Table FriendlyName, ResiliencySettingName, NumberOfColumns, Interleave, WriteCacheSize, Size, `
    LogicalSectorSize, PhysicalSectorSize | Out-String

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

$sizes = @(1, 511, 4096, 4097, 65536, 262145, 524288, 1048576, 3000000)
$first = 0
foreach ($name in $spaces.Keys) {
    $disk = $spaces[$name] | Get-Disk
    Initialize-Disk -Number $disk.Number -PartitionStyle GPT
    $part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
    Format-Volume -Partition $part -FileSystem NTFS -NewFileSystemLabel $name -Confirm:$false | Out-Null
    $root = "$($part.DriveLetter):\"
    New-Item -ItemType Directory -Force "${root}data\sub" | Out-Null
    $n = $first
    foreach ($size in $sizes) {
        $n++
        $dir = if ($n % 3 -eq 0) { 'data\sub' } else { 'data' }
        [IO.File]::WriteAllBytes("$root$dir\f$('{0:d3}' -f $n)_$size.bin", (Stamped $n $size))
    }
    [IO.File]::WriteAllBytes("${root}data\target.bin", (Stamped ($first + 50) 8MB))
    Write-VolumeCache -DriveLetter $part.DriveLetter
    # the filler: 1.25 GiB in 1 MiB writes (the VM's disk is short of room for more), each MiB stamped with its number
    $mib = Stamped ($first + 60) 1MB
    $fs = [IO.File]::Open("${root}data\filler.bin", 'CreateNew', 'Write')
    for ($k = 0; $k -lt 1280; $k++) {
        [Buffer]::BlockCopy([BitConverter]::GetBytes([long]$k), 0, $mib, 16, 8)
        $fs.Write($mib, 0, $mib.Length)
    }
    $fs.Close()
    Write-VolumeCache -DriveLetter $part.DriveLetter
    Start-Sleep 30
    # target.bin overwritten in place: 4 KiB at 0 and at 1 MiB + 4 KiB, and 300,000 bytes from 3,000,000
    $fs = [IO.File]::Open("${root}data\target.bin", 'Open', 'ReadWrite')
    foreach ($patch in @(@(0, 4096, 901), @(1052672, 4096, 902), @(3000000, 300000, 903))) {
        $fs.Seek($patch[0], 'Begin') | Out-Null
        $bytes = Stamped ($first + $patch[2]) $patch[1]
        $fs.Write($bytes, 0, $bytes.Length)
    }
    $fs.Flush($true)
    $fs.Close()
    Set-Content -Path "${root}readme.txt" -Value "cdexp SPCACHE 4 KiB ground truth: $name" -Encoding ASCII
    Write-VolumeCache -DriveLetter $part.DriveLetter
    Get-ChildItem -Recurse -File $root | ForEach-Object {
        [pscustomobject]@{ path = $_.FullName.Substring(3).Replace('\', '/'); size = $_.Length;
            sha256 = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower() }
    } | Export-Csv -NoTypeInformation -Path (Join-Path $work "manifest-$name.csv")
    Get-PhysicalExtent -VirtualDisk $spaces[$name] | Select-Object ColumnNumber, CopyNumber, PhysicalDiskOffset, `
        Size, VirtualDiskOffset, PhysicalDiskUniqueId |
        Export-Csv -NoTypeInformation -Path (Join-Path $work "extents-$name.csv")
    Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber -AccessPath $root
    Set-Disk -Number $disk.Number -IsOffline $true
    $first += 100
}
Get-VirtualDisk | Format-Table FriendlyName, WriteCacheSize, LogicalSectorSize, AllocatedSize | Out-String
Set-StoragePool -FriendlyName $pool -IsReadOnly $true
foreach ($p in $vhds) { Dismount-VHD -Path $p }
Get-ChildItem $work | Where-Object { $_.Extension -in '.vhdx', '.csv' } | Copy-Item -Destination $out -Force
'DONE'
