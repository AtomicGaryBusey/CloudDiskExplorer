# Makes the members of tests/fixtures/spaces-spcache.tar.xz: a pool of three dynamic VHDX files with a 3-column
# single-parity space "Parity3" (Windows' default 1 GiB write-back cache, in the SPCACHE format of Windows 11 24H2 and
# later), NTFS, and files whose SHA-256 values Windows computed (manifest.csv). Many of the writes stay in the cache:
# read without it, the volume is not even found. Get-PhysicalExtent's map goes to extents.csv.
# Every 4 KiB block of a file names the file and the block ("SPCT", file number, block number) and is otherwise a
# 64-byte pattern of the file repeated, so the members compress well. One file is partly overwritten afterwards.
# Run in a Windows 11 VM with Hyper-V's module (New-VHD), as an administrator (Parallels: prlctl exec runs as SYSTEM):
#   powershell -ExecutionPolicy Bypass -File make-spcache-windows.ps1
# The space is taken offline (Disconnect-VirtualDisk refuses a space that is not manual-attach) and the pool set
# read-only before the VHDX files are dismounted; they are copied to \\Mac\Home\AzureVhdExplorer\.cache\spcache.
$ErrorActionPreference = 'Stop'
$work = 'C:\cdexp-scratch\spc'
$out = '\\Mac\Home\AzureVhdExplorer\.cache\spcache'
New-Item -ItemType Directory -Force $work, $out | Out-Null
[Environment]::OSVersion.Version.ToString()
if (Get-StoragePool -FriendlyName cdexpSPC -ErrorAction SilentlyContinue) {   # an earlier run's pool
    Set-StoragePool -FriendlyName cdexpSPC -IsReadOnly $false -ErrorAction SilentlyContinue
    Get-VirtualDisk -StoragePool (Get-StoragePool cdexpSPC) | Remove-VirtualDisk -Confirm:$false
    Remove-StoragePool -FriendlyName cdexpSPC -Confirm:$false
}
$vhds = foreach ($i in 1..3) {
    $p = Join-Path $work "m$i.vhdx"
    if (Test-Path $p) {
        if ((Get-VHD $p).Attached) { Dismount-VHD $p }
        Remove-Item $p
    }
    New-VHD -Path $p -SizeBytes 8GB -Dynamic | Out-Null
    Mount-VHD -Path $p
    $p
}
Start-Sleep 3
$disks = Get-PhysicalDisk -CanPool $true | Where-Object { $_.Size -eq 8GB }
if (@($disks).Count -ne 3) { throw "expected 3 poolable disks, found $(@($disks).Count)" }
$sub = Get-StorageSubSystem | Select-Object -First 1
New-StoragePool -FriendlyName cdexpSPC -StorageSubSystemFriendlyName $sub.FriendlyName -PhysicalDisks $disks | Out-Null
# 2 GiB: Windows rounds a smaller parity space up to it (one 1 GiB extent per column)
$vd = New-VirtualDisk -StoragePoolFriendlyName cdexpSPC -FriendlyName Parity3 -ResiliencySettingName Parity `
    -NumberOfColumns 3 -ProvisioningType Fixed -Size 2GB
Get-VirtualDisk Parity3 | Format-List ResiliencySettingName, NumberOfColumns, Interleave, WriteCacheSize, Size, `
    LogicalSectorSize | Out-String
(Get-StoragePool cdexpSPC).Version
$disk = $vd | Get-Disk
Initialize-Disk -Number $disk.Number -PartitionStyle GPT
$part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
Format-Volume -Partition $part -FileSystem NTFS -NewFileSystemLabel SPCACHE -Confirm:$false | Out-Null
$root = "$($part.DriveLetter):\"
New-Item -ItemType Directory -Force "${root}data\sub" | Out-Null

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

$sizes = @(1, 511, 512, 4096, 4097, 65536, 262144, 262145, 524288, 1048576, 3000000)
$n = 0
foreach ($size in $sizes + $sizes + $sizes + @(6291456)) {
    $n++
    $dir = if ($n % 3 -eq 0) { 'data\sub' } else { 'data' }
    [IO.File]::WriteAllBytes("$root$dir\f$('{0:d3}' -f $n)_$size.bin", (Stamped $n $size))
}
# overwrite 300,000 bytes of the last file from offset 1,000,000 with another file's stamps
$fs = [IO.File]::Open("${root}data\f034_6291456.bin", 'Open', 'ReadWrite')
$fs.Seek(1000000, 'Begin') | Out-Null
$patch = Stamped 999 300000
$fs.Write($patch, 0, $patch.Length)
$fs.Close()
Set-Content -Path "${root}readme.txt" -Value 'cdexp SPCACHE ground truth' -Encoding ASCII
Write-VolumeCache -DriveLetter $part.DriveLetter
Get-ChildItem -Recurse -File $root | ForEach-Object {
    [pscustomobject]@{ path = $_.FullName.Substring(3).Replace('\', '/'); size = $_.Length;
        sha256 = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower() }
} | Export-Csv -NoTypeInformation -Path (Join-Path $work 'manifest.csv')
Get-PhysicalExtent -VirtualDisk $vd | Select-Object ColumnNumber, CopyNumber, PhysicalDiskOffset, Size, `
    VirtualDiskOffset, PhysicalDiskUniqueId | Export-Csv -NoTypeInformation -Path (Join-Path $work 'extents.csv')
Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber -AccessPath $root
Set-Disk -Number $disk.Number -IsOffline $true
Set-StoragePool -FriendlyName cdexpSPC -IsReadOnly $true
foreach ($p in $vhds) { Dismount-VHD -Path $p }
foreach ($name in 'm1.vhdx', 'm2.vhdx', 'm3.vhdx', 'manifest.csv', 'extents.csv') {
    Copy-Item (Join-Path $work $name) $out -Force
}
'DONE'
