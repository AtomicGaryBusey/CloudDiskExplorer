# Build DIR\vhds-TAG\: a VHD Set (.vhds) and the .avhdx files Hyper-V's checkpoints make of it, and DIR\vhds-TAG.json,
# Windows' manifest of the files at each step, for tests/test_vhdx.py.
# Run as SYSTEM (or an administrator) on Windows with Hyper-V enabled: the owner's Windows 11 Parallels VM (Hyper-V
# enabled, Parallels' nested virtualization on), through `prlctl exec ... powershell -File`, made the base step only;
# Windows Server (Azure, nested virtualization, through tests/azure/launch-task.py) makes them all, with Server's
# shared VHDX filter (svhdxflt) attached to the set's volume first, as a standalone host needs it.
#
# Steps (the VM is never started: Hyper-V checkpoints a stopped VM all the same). On storage that cannot share a disk
# (Windows 11's local volumes) only step 1 is made, and the manifest's "checkpoints" says why:
#   1. set.vhds, dynamic, 64 MiB: GPT, NTFS "VHDSET"; a.txt, keep.bin (256 KiB, seeded random), gone.txt
#   2. a generation 2 VM with set.vhds as a shared drive (SCSI, persistent reservations); checkpoint "first"
#   3. through the set (Mount-VHD set.vhds): a.txt rewritten, b.txt added, gone.txt deleted
#   4. checkpoint "second", then 5. through the set: c.bin (1 MiB + 5, seeded random), 4 KiB of keep.bin at 64 KiB
# A VM with a shared drive takes no standard or production checkpoint, only one of a "checkpoint collection": each
# checkpoint is a recovery checkpoint of a VM group holding the VM, as backup software takes it (Hyper-V names it
# after the group and keeps change tracking, .rct and .mrt, beside each .avhdx).
# After each step the manifest has the files with their SHA-256, the set's own view (Get-VHD, Get-VHDSet and each
# snapshot's Get-VHDSnapshot), and the SHA-256 of every file in the folder; each step's files are copied to
# DIR\vhds-TAG-STEP before the next (Hyper-V rewrites set.vhds in place), and before the VM is removed.
param([string]$Dir = "C:\cdexp-scratch\fixtures", [string]$Tag = "test")
$ErrorActionPreference = "Stop"
Import-Module Hyper-V
$work = Join-Path $Dir "vhds-$Tag"
$progress = Join-Path $Dir "vhds-$Tag.progress"
function Step($what) { Add-Content $progress ("{0} {1}" -f (Get-Date).ToUniversalTime().ToString("o"), $what) }
$vmName = "cdexp-vhds-$Tag"
$groupName = "$vmName-group"
if (Get-VM -Name $vmName -ErrorAction SilentlyContinue) { Remove-VM -Name $vmName -Force }
Get-VMGroup -Name $groupName -ErrorAction SilentlyContinue | Remove-VMGroup -Force
if (Test-Path $work) {
    Get-ChildItem $work -Include *.vhds, *.avhdx -Recurse | ForEach-Object { Dismount-VHD -Path $_.FullName -ErrorAction SilentlyContinue }
    Remove-Item -Recurse -Force $work
}
Get-ChildItem $Dir -Directory -Filter "vhds-$Tag-*" -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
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

function Files([string]$letter) {
    @(Get-ChildItem "$letter\" -Recurse -File -Force | Where-Object { $_.FullName -notlike "*System Volume Information*" } |
        Sort-Object FullName | ForEach-Object {
            [ordered]@{ path = $_.FullName.Substring(2).Replace("\", "/"); size = $_.Length; sha256 = (Sha256File $_.FullName) }
        })
}

function SetView([string]$set) {
    # What Windows says the set is: its current file, its snapshots and, for each, the file that holds it.
    $vhd = Get-VHD -Path $set
    $info = Get-VHDSet -Path $set
    $snapshots = @(foreach ($id in @($info.SnapshotIdList)) {
        if (-not $id) { continue }
        $s = Get-VHDSnapshot -Path $set -SnapshotId $id -GetParentPath
        [ordered]@{ id = "$id"; path = ($s.FilePath | Split-Path -Leaf); parent = $s.ParentPathsList; created = "$($s.CreationTime)" }
    })
    [ordered]@{
        size = $vhd.Size; type = "$($vhd.VhdType)"; logical_sector = $vhd.LogicalSectorSize; block = $vhd.BlockSize
        all_paths = @($info.AllPaths | Where-Object { $_ } | ForEach-Object { Split-Path $_ -Leaf })   # none before a checkpoint
        snapshots = $snapshots
    }
}

function Folder([string]$step) {
    # Every file of the set as it stands, hashed, and a copy of them all (Hyper-V rewrites set.vhds in place).
    $copy = Join-Path $Dir "vhds-$Tag-$step"
    New-Item -ItemType Directory -Force $copy | Out-Null
    @(Get-ChildItem $work -File | Where-Object { $_.Extension -in ".vhds", ".avhdx" } | Sort-Object Name | ForEach-Object {
        Copy-Item $_.FullName $copy
        [ordered]@{ file = $_.Name; size = $_.Length; sha256 = (Sha256File $_.FullName) }
    })
}

$manifest = [ordered]@{
    tag = $Tag
    windows = (Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture | Out-String)
    steps = [ordered]@{}
}
$set = Join-Path $work "set.vhds"

# 1. The set, with a file system.
New-VHD -Path $set -SizeBytes 64MB -Dynamic | Out-Null
$disk = Mount-VHD -Path $set -Passthru | Get-Disk
Initialize-Disk -Number $disk.Number -PartitionStyle GPT
$part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
Format-Volume -Partition $part -FileSystem NTFS -NewFileSystemLabel VHDSET -Confirm:$false | Out-Null
$L = "$((Get-Partition -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber).DriveLetter):"
[IO.File]::WriteAllText("$L\a.txt", "first version`r`n")
[IO.File]::WriteAllBytes("$L\keep.bin", (Random-Bytes 41 (256KB)))
[IO.File]::WriteAllText("$L\gone.txt", "deleted after the first checkpoint`r`n")
Write-VolumeCache $L.Substring(0, 1)
$files = Files $L
Dismount-VHD -Path $set
$manifest.steps["base"] = [ordered]@{ files = $files; set = (SetView $set); folder = (Folder "base") }
Step "base written"

# 2. A VM with the set as a shared drive, and the first checkpoint. A set can only be attached shared, which needs
# storage that supports it (a cluster shared volume, or the svhdxflt filter on the volume; Windows 11 has neither):
# where it cannot be, the manifest says why and ends with the base step.
# Server's shared VHDX filter, attached to the set's volume, lets a standalone host share the set (a cluster shared
# volume has it already). Its driver comes with the Failover-Clustering feature (no cluster is made); Windows 11 has
# no such filter. What fltmc said goes in the manifest.
$ErrorActionPreference = "Continue"
& fltmc.exe load svhdxflt 2>&1 | Out-Null   # already loaded, or not installed: the attach says which
$attached = (& fltmc.exe attach svhdxflt (Split-Path $work -Qualifier) 2>&1 | Out-String).Trim()
$manifest["svhdxflt"] = "fltmc exited $LASTEXITCODE" + $(if ($attached) { ": $attached" } else { "" })
$ErrorActionPreference = "Stop"
New-VM -Name $vmName -Generation 2 -MemoryStartupBytes 512MB -NoVHD -Path $work | Out-Null
try {
    Add-VMHardDiskDrive -VMName $vmName -Path $set -SupportPersistentReservations
} catch {
    $manifest["checkpoints"] = "not made: " + (($_.Exception.Message -split "\r?\n" | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique) -join " ")
    Remove-VM -Name $vmName -Force
    $manifest | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $Dir "vhds-$Tag.json") -Encoding UTF8
    Step "done (base only)"
    return
}
$group = New-VMGroup -Name $groupName -GroupType VMCollectionType
Add-VMGroupMember -VMGroup $group -VM (Get-VM -Name $vmName)

function Checkpoint-Set([string]$label) {
    # A recovery checkpoint of the VM group (WMI: Msvm_CollectionSnapshotService.CreateSnapshot, type 32768;
    # Checkpoint-VM refuses a VM with a shared drive, and a collection refuses a full snapshot, type 2).
    $ns = "root\virtualization\v2"
    $svc = Get-CimInstance -Namespace $ns -ClassName Msvm_CollectionSnapshotService
    $collection = Get-CimInstance -Namespace $ns -ClassName Msvm_VirtualSystemCollection | Where-Object ElementName -eq $groupName
    $r = Invoke-CimMethod -InputObject $svc -MethodName CreateSnapshot -Arguments @{ Collection = $collection; SnapshotType = [uint16]32768 }
    if ($r.ReturnValue -eq 4096) {
        $job = Get-CimInstance -InputObject $r.Job
        while ($job.JobState -in 3, 4) { Start-Sleep -Seconds 1; $job = Get-CimInstance -InputObject $r.Job }
        if ($job.JobState -ne 7) { throw "checkpoint ${label}: job state $($job.JobState): $($job.ErrorDescription)" }
    } elseif ($r.ReturnValue -ne 0) {
        throw "checkpoint ${label}: CreateSnapshot returned $($r.ReturnValue)"
    }
}

Checkpoint-Set "first"
Start-Sleep -Seconds 3
$manifest.steps["after-first-checkpoint"] = [ordered]@{ set = (SetView $set); folder = (Folder "checkpoint1") }
Step "checkpoint first"

# 3. Changes through the set.
$L = Mount-Letter $set
[IO.File]::WriteAllText("$L\a.txt", "second version, written after the first checkpoint`r`n")
[IO.File]::WriteAllText("$L\b.txt", "added after the first checkpoint`r`n")
Remove-Item "$L\gone.txt"
Write-VolumeCache $L.Substring(0, 1)
$files = Files $L
Dismount-VHD -Path $set
$manifest.steps["first"] = [ordered]@{ files = $files; set = (SetView $set); folder = (Folder "first") }
Step "first written"

# 4. The second checkpoint, and 5. changes through the set.
Checkpoint-Set "second"
Start-Sleep -Seconds 3
$manifest.steps["after-second-checkpoint"] = [ordered]@{ set = (SetView $set); folder = (Folder "checkpoint2") }
Step "checkpoint second"
$L = Mount-Letter $set
[IO.File]::WriteAllBytes("$L\c.bin", (Random-Bytes 42 (1MB + 5)))
$out = [IO.File]::Open("$L\keep.bin", "Open", "Write")
$out.Seek(64KB, "Begin") | Out-Null
$patch = Random-Bytes 43 (4KB)
$out.Write($patch, 0, $patch.Length)
$out.Close()
Write-VolumeCache $L.Substring(0, 1)
$files = Files $L
Dismount-VHD -Path $set
$manifest.steps["second"] = [ordered]@{ files = $files; set = (SetView $set); folder = (Folder "second") }
Step "second written"

Remove-VM -Name $vmName -Force
Remove-VMGroup -Name $groupName -Force
$manifest | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $Dir "vhds-$Tag.json") -Encoding UTF8
Step "done"
