# Build DIR\avhdx-TAG\: a VHDX and the .avhdx files Hyper-V's own checkpoints make of it, and DIR\avhdx-TAG.json,
# Windows' manifest of the files at each step, for tests/test_vhdx.py.
# Run as SYSTEM (or an administrator) on Windows with Hyper-V enabled; the fixtures came from the owner's Windows 11
# Parallels VM (Hyper-V enabled, Parallels' nested virtualization on), through `prlctl exec ... powershell -File`.
#
# Steps (the VM is never started: Hyper-V checkpoints a stopped VM all the same, which is all the chain needs):
#   1. base.vhdx, dynamic, 64 MiB: GPT, NTFS "AVHDX"; a.txt, keep.bin (256 KiB, seeded random), gone.txt
#   2. a generation 2 VM on base.vhdx; checkpoint "first": the VM now writes to base_GUID.avhdx
#   3. through that .avhdx: a.txt rewritten, b.txt added, gone.txt deleted
#   4. checkpoint "second": a second .avhdx, whose parent is the first
#   5. through it: c.bin (1 MiB + 5, seeded random) added, 4 KiB of keep.bin overwritten at 64 KiB
# The manifest gives, for each step's disk (base, first, second), the files with their SHA-256 and each disk's own
# SHA-256 and parent locator as Get-VHD reports it. The three disks are copied to DIR\avhdx-TAG-disks before the VM
# is removed (which merges the checkpoints into base.vhdx).
param([string]$Dir = "C:\cdexp-scratch\fixtures", [string]$Tag = "test")
$ErrorActionPreference = "Stop"
Import-Module Hyper-V
$work = Join-Path $Dir "avhdx-$Tag"
$progress = Join-Path $Dir "avhdx-$Tag.progress"
function Step($what) { Add-Content $progress ("{0} {1}" -f (Get-Date).ToUniversalTime().ToString("o"), $what) }
$vmName = "cdexp-avhdx-$Tag"
if (Get-VM -Name $vmName -ErrorAction SilentlyContinue) { Remove-VM -Name $vmName -Force }
if (Test-Path $work) {
    Get-ChildItem $work -Filter *.*vhdx | ForEach-Object { Dismount-VHD -Path $_.FullName -ErrorAction SilentlyContinue }
    Remove-Item -Recurse -Force $work
}
New-Item -ItemType Directory -Force $work | Out-Null
Remove-Item -ErrorAction SilentlyContinue $progress
Step "start"

function Random-Bytes([int]$seed, [int]$length) {
    $b = New-Object byte[] $length
    (New-Object System.Random $seed).NextBytes($b)
    $b
}

function Sha256File([string]$path) {
    $in = New-Object IO.FileStream($path, "Open", "Read", "ReadWrite", 1MB)
    $sha = [Security.Cryptography.SHA256]::Create()
    $hash = ([BitConverter]::ToString($sha.ComputeHash($in)) -replace "-", "").ToLower()
    $in.Close()
    $hash
}

function Mount-Letter([string]$path) {
    # The disk's only data partition, with a letter: Mount-VHD gives none to a disk it has seen before.
    $disk = Mount-VHD -Path $path -Passthru | Get-Disk
    $part = Get-Partition -DiskNumber $disk.Number | Where-Object Type -eq "Basic"
    if (-not $part.DriveLetter) { $part | Add-PartitionAccessPath -AssignDriveLetter; $part = Get-Partition -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber }
    Start-Sleep -Seconds 2
    "$($part.DriveLetter):"
}

function Current-Disk([string]$previous) {
    # Right after Checkpoint-VM, Get-VMHardDiskDrive can still name the disk before it (seen: base.vhdx), and
    # writing there breaks the chain (the .avhdx no longer matches its parent's identifiers). Wait for the new .avhdx,
    # and check that its parent is the disk before.
    for ($i = 0; $i -lt 30; $i++) {
        $path = (Get-VMHardDiskDrive -VMName $vmName).Path
        if ($path -ne $previous -and $path -like "*.avhdx" -and (Get-VHD -Path $path).ParentPath -eq $previous) {
            return $path
        }
        Start-Sleep -Seconds 1
    }
    throw "the VM's disk is still $path after the checkpoint, not a new .avhdx whose parent is $previous"
}

function Files([string]$letter) {
    @(Get-ChildItem "$letter\" -Recurse -File -Force | Where-Object { $_.FullName -notlike "*System Volume Information*" } |
        Sort-Object FullName | ForEach-Object {
            [ordered]@{ path = $_.FullName.Substring(2).Replace("\", "/"); size = $_.Length; sha256 = (Sha256File $_.FullName) }
        })
}

function Describe([string]$path) {
    $vhd = Get-VHD -Path $path
    [ordered]@{
        file = Split-Path $path -Leaf
        format = "$($vhd.VhdFormat)"; type = "$($vhd.VhdType)"; size = $vhd.Size
        parent = $vhd.ParentPath
        logical_sector = $vhd.LogicalSectorSize; physical_sector = $vhd.PhysicalSectorSize
    }
}

$manifest = [ordered]@{
    tag = $Tag
    windows = (Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture | Out-String)
    steps = [ordered]@{}
}

# 1. The base disk.
$base = Join-Path $work "base.vhdx"
New-VHD -Path $base -SizeBytes 64MB -Dynamic | Out-Null
$disk = Mount-VHD -Path $base -Passthru | Get-Disk
Initialize-Disk -Number $disk.Number -PartitionStyle GPT
$part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
Format-Volume -Partition $part -FileSystem NTFS -NewFileSystemLabel AVHDX -Confirm:$false | Out-Null
$L = "$((Get-Partition -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber).DriveLetter):"
[IO.File]::WriteAllText("$L\a.txt", "first version`r`n")
[IO.File]::WriteAllBytes("$L\keep.bin", (Random-Bytes 31 (256KB)))
[IO.File]::WriteAllText("$L\gone.txt", "deleted after the first checkpoint`r`n")
Write-VolumeCache $L.Substring(0, 1)
$files = Files $L
Dismount-VHD -Path $base
$manifest.steps["base"] = [ordered]@{ disk = (Describe $base); files = $files }
Step "base written"

# 2. A VM on it, and the first checkpoint.
New-VM -Name $vmName -Generation 2 -MemoryStartupBytes 512MB -VHDPath $base -Path $work | Out-Null
Checkpoint-VM -Name $vmName -SnapshotName "first"
$first = Current-Disk $base
Step "checkpoint first: $first"

# 3. Changes through the first .avhdx.
$L = Mount-Letter $first
[IO.File]::WriteAllText("$L\a.txt", "second version, written after the first checkpoint`r`n")
[IO.File]::WriteAllText("$L\b.txt", "added after the first checkpoint`r`n")
Remove-Item "$L\gone.txt"
Write-VolumeCache $L.Substring(0, 1)
$files = Files $L
Dismount-VHD -Path $first
$manifest.steps["first"] = [ordered]@{ disk = (Describe $first); files = $files }
Step "first written"

# 4. The second checkpoint, and 5. changes through it.
Checkpoint-VM -Name $vmName -SnapshotName "second"
$second = Current-Disk $first
Step "checkpoint second: $second"
$L = Mount-Letter $second
[IO.File]::WriteAllBytes("$L\c.bin", (Random-Bytes 32 (1MB + 5)))
$out = [IO.File]::Open("$L\keep.bin", "Open", "Write")
$out.Seek(64KB, "Begin") | Out-Null
$patch = Random-Bytes 33 (4KB)
$out.Write($patch, 0, $patch.Length)
$out.Close()
Write-VolumeCache $L.Substring(0, 1)
$files = Files $L
Dismount-VHD -Path $second
$manifest.steps["second"] = [ordered]@{ disk = (Describe $second); files = $files }
Step "second written"

# Each disk's own hash, then a copy of the chain in DIR\avhdx-TAG-disks: removing the VM merges its checkpoints
# into base.vhdx and deletes the .avhdx files (seen on the first run), so the copy is taken first.
$disks = Join-Path $Dir "avhdx-$Tag-disks"
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $disks
New-Item -ItemType Directory -Force $disks | Out-Null
foreach ($step in @($manifest.steps.Keys)) {
    $file = Join-Path $work $manifest.steps[$step].disk.file
    $manifest.steps[$step].disk["sha256"] = Sha256File $file
    Copy-Item $file $disks
}
Remove-VM -Name $vmName -Force
$manifest | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $Dir "avhdx-$Tag.json") -Encoding UTF8
Step "done"
