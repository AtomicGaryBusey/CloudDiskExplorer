# Makes the members of tests/fixtures/spaces-runs.tar.xz: a pool of three dynamic VHDX files with 3-column
# single-parity spaces whose columns are held by more than one extent each:
#   Frag - fixed, 4 GiB, made after a 2 GiB space at the start of the pool was deleted, so each column has a 1 GiB
#          run in the hole and the rest after the space "Mid";
#   Thin - thin, 8 GiB: Windows allocates its rows as they are first written, wherever there is room;
#   RawFix - fixed, 4 GiB, no file system, split in two runs like Frag (around "Mid2"): 4 MiB of stamped blocks
#          written straight to its disk 1 MiB into rows 5, 1, 6 and 2 (in that order), each 4 KiB block holding
#          "SPCT", 0 and its own block number in the space. Full aligned stripes into allocated rows go to the
#          members. The second run starts at stripe unit 8192, not a multiple of the 3 columns, so a reader that
#          counts the parity rotation from the space's start rather than from the run's reads rows 5 and 6 wrong;
#   Raw  - thin, 4 GiB, no file system, the same writes into rows 5, 1, 2 and 4: Windows allocates no row for them
#          and keeps them in the write-back cache.
# raw-check.csv and rawfix-check.csv hold each written region's SHA-256 as Windows reads it back.
# Each holds NTFS and files whose SHA-256 values Windows computed (manifest-Frag.csv, manifest-Thin.csv); every 4 KiB
# block of a file names the file and the block ("SPCT", file number, block number) and is otherwise a 64-byte
# pattern repeated, so the members compress well. Get-PhysicalExtent's maps go to extents-*.csv.
# Run in a Windows 11 VM with Hyper-V's module (New-VHD), as an administrator (Parallels: prlctl exec runs as SYSTEM):
#   powershell -ExecutionPolicy Bypass -File make-spaces-runs-windows.ps1
# The spaces are taken offline before the VHDX files are dismounted; they are copied to
# \\Mac\Home\AzureVhdExplorer\.cache\spaces-runs.
$ErrorActionPreference = 'Stop'
$work = 'C:\cdexp-scratch\runs'
$out = '\\Mac\Home\AzureVhdExplorer\.cache\spaces-runs'
$pool = 'cdexpRuns'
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

function NewParity($name, $size, $provisioning) {
    New-VirtualDisk -StoragePoolFriendlyName $pool -FriendlyName $name -ResiliencySettingName Parity `
        -NumberOfColumns 3 -ProvisioningType $provisioning -Size $size
}
NewParity Pad 2GB Fixed | Out-Null
NewParity Mid 2GB Fixed | Out-Null
Remove-VirtualDisk -FriendlyName Pad -Confirm:$false
$spaces = @{ Frag = (NewParity Frag 4GB Fixed); Thin = (NewParity Thin 8GB Thin) }
NewParity Pad2 2GB Fixed | Out-Null
NewParity Mid2 2GB Fixed | Out-Null
Remove-VirtualDisk -FriendlyName Pad2 -Confirm:$false
$raws = @{ RawFix = (NewParity RawFix 4GB Fixed); Raw = (NewParity Raw 4GB Thin) }
Get-VirtualDisk | Format-Table FriendlyName, ProvisioningType, Size, AllocatedSize, WriteCacheSize, Interleave | Out-String

function WriteStamps($vd, $rows, $csv) {
    # 4 MiB of stamped blocks 1 MiB into each row, straight to the space's disk, then read back through Windows
    $device = "\\.\PhysicalDrive$(($vd | Get-Disk).Number)"
    $fs = New-Object IO.FileStream($device, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::ReadWrite,
        4096, [IO.FileOptions]::WriteThrough)
    $magic = [Text.Encoding]::ASCII.GetBytes('SPCT')
    $checks = foreach ($row in $rows) {
        [long]$at = $row * 512MB + 1MB
        $buffer = New-Object byte[] 4MB
        for ($k = 0; $k -lt 1024; $k++) {
            [Buffer]::BlockCopy($magic, 0, $buffer, $k * 4096, 4)
            [Buffer]::BlockCopy([BitConverter]::GetBytes([long]($at / 4096 + $k)), 0, $buffer, $k * 4096 + 8, 8)
        }
        $fs.Seek($at, 'Begin') | Out-Null
        $fs.Write($buffer, 0, $buffer.Length)
        [pscustomobject]@{ offset = $at; length = $buffer.Length }
    }
    $fs.Flush($true)
    foreach ($c in $checks) {
        $back = New-Object byte[] $c.length
        $fs.Seek($c.offset, 'Begin') | Out-Null
        if ($fs.Read($back, 0, $back.Length) -ne $back.Length) { throw 'short read back' }
        $c | Add-Member sha256 ([BitConverter]::ToString(
            [Security.Cryptography.SHA256]::Create().ComputeHash($back)).Replace('-', '').ToLower())
    }
    $fs.Close()
    $checks | Export-Csv -NoTypeInformation -Path (Join-Path $work $csv)
}
WriteStamps $raws.Raw @(5, 1, 2, 4) 'raw-check.csv'
WriteStamps $raws.RawFix @(5, 1, 6, 2) 'rawfix-check.csv'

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

$sizes = @(1, 511, 4096, 4097, 65536, 262145, 524288, 1048576, 3000000, 6291456, 12582912)
$first = 0
$parts = @{}
foreach ($name in 'Frag', 'Thin') {
    $disk = $spaces[$name] | Get-Disk
    Initialize-Disk -Number $disk.Number -PartitionStyle GPT
    $part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
    Format-Volume -Partition $part -FileSystem NTFS -NewFileSystemLabel $name -Confirm:$false | Out-Null
    $root = "$($part.DriveLetter):\"
    New-Item -ItemType Directory -Force "${root}data\sub" | Out-Null
    $n = $first
    foreach ($size in $sizes + $sizes) {
        $n++
        $dir = if ($n % 3 -eq 0) { 'data\sub' } else { 'data' }
        [IO.File]::WriteAllBytes("$root$dir\f$('{0:d3}' -f $n)_$size.bin", (Stamped $n $size))
    }
    $first += 100
    Set-Content -Path "${root}readme.txt" -Value "cdexp extent runs ground truth: $name" -Encoding ASCII
    Write-VolumeCache -DriveLetter $part.DriveLetter
    Get-ChildItem -Recurse -File $root | ForEach-Object {
        [pscustomobject]@{ path = $_.FullName.Substring(3).Replace('\', '/'); size = $_.Length;
            sha256 = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower() }
    } | Export-Csv -NoTypeInformation -Path (Join-Path $work "manifest-$name.csv")
    $parts[$name] = @($disk, $part, $root)
}
Get-VirtualDisk | Format-Table FriendlyName, Size, AllocatedSize | Out-String
foreach ($name in 'Frag', 'Thin', 'Mid', 'Raw', 'RawFix') {
    Get-PhysicalExtent -VirtualDisk (Get-VirtualDisk $name) | Select-Object ColumnNumber, CopyNumber, `
        PhysicalDiskOffset, Size, VirtualDiskOffset, PhysicalDiskUniqueId |
        Export-Csv -NoTypeInformation -Path (Join-Path $work "extents-$name.csv")
}
foreach ($name in 'Frag', 'Thin') {
    $disk, $part, $root = $parts[$name]
    Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber -AccessPath $root
    Set-Disk -Number $disk.Number -IsOffline $true
}
foreach ($name in 'Mid', 'Mid2', 'Raw', 'RawFix') { Set-Disk -Number (Get-VirtualDisk $name | Get-Disk).Number -IsOffline $true }
# (Set-StoragePool -IsReadOnly is refused on this pool, "Not Supported"; every space is offline instead)
foreach ($p in $vhds) { Dismount-VHD -Path $p }
Get-ChildItem $work | Where-Object { $_.Extension -in '.vhdx', '.csv' } | Copy-Item -Destination $out -Force
'DONE'
