# Build DIR\dedup-recall-TAG.vhd: a 5 GiB NTFS volume (label RECALL) with deduplicated files written to after
# optimization far into the file, and DIR\dedup-recall-TAG.json, Windows' manifest of it, for tests/test_dedup.py.
# Run as SYSTEM through tests/azure/launch-task.py on Windows Server 2012 R2 or later with a data volume for DIR:
#   python3 tests/azure/launch-task.py tests/azure/seed-dedup-recall.ps1 W:\fixtures seed-dedup-recall "-Dir W:\fixtures -Tag 2016"
#
# Dedup's schedules are disabled first, so no background job optimizes the files again after the writes. Files (one
# random 1 MiB block, from a seeded generator, repeated: the chunk store keeps a few chunks, so the fixture is small):
#   big.bin    300 MiB; after optimization 4 KiB written at 20 MiB and at 200 MiB: past the first page of a recall
#              bitmap (128 MiB of 4 KiB units on 2016; 16 MiB of 512-byte units on 2012 R2)
#   huge.bin   3 GiB: whether Windows splits a large file over several stream references; 4 KiB written at 2.5 GiB
#              after optimization (a far page of the recall bitmap, in a later stream; not in the 2012 R2 and 2016
#              fixtures, made before this write was added)
#   small.txt  a file under the minimum size, as a control
# Phases: "optimized" (every file, its SHA-256 and reparse data, after optimization) and "final" (after the writes).
# The manifest also has Get-DedupStatus, Get-DedupVolume and Get-DedupMetadata, the Windows build, a listing of the
# chunk store's files, and the VHD's SHA-256 after it was detached.
param([string]$Dir = "W:\fixtures", [string]$Tag = "test", [int]$SizeMB = 5120)
$ErrorActionPreference = "Stop"
$progress = Join-Path $Dir "dedup-recall-$Tag.progress"
function Step($what) { Add-Content $progress ("{0} {1}" -f (Get-Date).ToUniversalTime().ToString("o"), $what) }
New-Item -ItemType Directory -Force $Dir | Out-Null
Remove-Item -ErrorAction SilentlyContinue $progress
Step "start"

$feature = Install-WindowsFeature FS-Data-Deduplication
Step "dedup feature: success $($feature.Success), restart needed $($feature.RestartNeeded)"
# Server 2012 R2 needs a restart before the Deduplication module loads: restart the VM and launch again.
if ("$($feature.RestartNeeded)" -eq "Yes") { throw "the dedup feature needs a restart: restart and launch again" }
Import-Module Deduplication
Get-DedupSchedule | ForEach-Object { Set-DedupSchedule -Name $_.Name -Enabled $false }
Step "schedules disabled: $((Get-DedupSchedule | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ', ')"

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
public static class Seed {
    public static byte[] Random(int seed, int length) {
        var b = new byte[length];
        new System.Random(seed).NextBytes(b);
        return b;
    }
    public static byte[] Text(string tag, int length) {
        var sb = new System.Text.StringBuilder(length + 64);
        for (int i = 0; sb.Length < length; i++) sb.AppendFormat("{0} line {1:D9}\r\n", tag, i);
        var b = System.Text.Encoding.ASCII.GetBytes(sb.ToString());
        Array.Resize(ref b, length);
        return b;
    }
}
"@

$vhd = Join-Path $Dir "dedup-recall-$Tag.vhd"
if (Test-Path $vhd) {
    try { Invoke-DiskPart "select vdisk file=`"$vhd`"`r`ndetach vdisk" | Out-Null } catch { }  # not attached
    Remove-Item $vhd
}
Invoke-DiskPart "create vdisk file=`"$vhd`" maximum=$SizeMB type=fixed" | Out-Null
# A new fixed VHD isn't zeroed: write zeros so that unused space compresses to nothing (the footer is left alone).
$stream = [IO.File]::Open($vhd, "Open", "ReadWrite")
$zeros = New-Object byte[] (1MB)
for ($i = 0; $i -lt $SizeMB; $i++) { $stream.Write($zeros, 0, $zeros.Length) }
$stream.Close()
Invoke-DiskPart @"
select vdisk file="$vhd"
attach vdisk
convert gpt
create partition primary
format fs=ntfs quick label=RECALL
assign letter=X
"@ | Out-Null
Start-Sleep -Seconds 3
Step "volume X: ready"

$block = [Seed]::Random(21, 1MB)
function Write-Repeated($path, [int]$count) {
    $out = [IO.File]::Open($path, "Create", "Write")
    for ($i = 0; $i -lt $count; $i++) { $out.Write($block, 0, $block.Length) }
    $out.Close()
}
Write-Repeated "X:\big.bin" 300
Write-Repeated "X:\huge.bin" 3072
[IO.File]::WriteAllText("X:\small.txt", "a file under the 32 KiB minimum`r`n")
Step "files written"

function Files {
    Get-ChildItem X:\ -Recurse -File -Force | Where-Object { $_.FullName -notlike "X:\System Volume Information*" } |
        Sort-Object FullName | ForEach-Object {
            $query = (fsutil reparsepoint query $_.FullName 2>$null | Out-String)
            [ordered]@{
                path = $_.FullName.Substring(2).Replace("\", "/"); size = $_.Length
                sha256 = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
                attributes = [int]$_.Attributes; attributes_text = "$($_.Attributes)"
                reparse = $query
            }
        }
}
function Store {
    Get-ChildItem "X:\System Volume Information\Dedup" -Recurse -File -Force -ErrorAction SilentlyContinue |
        Sort-Object FullName | ForEach-Object { "{0} {1}" -f $_.Length, $_.FullName.Substring(2) }
}
function Status {
    [ordered]@{
        status = (Get-DedupStatus -Volume X: | Select-Object * | Out-String)
        volume = (Get-DedupVolume -Volume X: | Select-Object * | Out-String)
        metadata = (Get-DedupMetadata -Volume X: | Select-Object * | Out-String)
        store = @(Store)
    }
}
function Job($type) {
    $job = Start-DedupJob -Volume X: -Type $type -Wait
    Step "$type job: $($job.State) $($job.Result) $($job.ResultMessage)"
}

$manifest = [ordered]@{
    tag = $Tag
    windows = (Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber | Out-String)
    phases = [ordered]@{}
}
Enable-DedupVolume -Volume X: -UsageType Default | Out-Null
Set-DedupVolume -Volume X: -MinimumFileAgeDays 0 | Out-Null
Job Optimization
$manifest.phases["optimized"] = [ordered]@{ files = @(Files); dedup = Status }

function Write-At($path, [long]$offset, [byte[]]$bytes) {
    $out = [IO.File]::Open($path, "Open", "Write")
    $out.Seek($offset, "Begin") | Out-Null
    $out.Write($bytes, 0, $bytes.Length)
    $out.Close()
}
Write-At "X:\big.bin" (20MB) ([Seed]::Random(22, 4KB))
Write-At "X:\big.bin" (200MB) ([Seed]::Random(23, 4KB))
Write-At "X:\huge.bin" (2560MB) ([Seed]::Random(24, 4KB))
Step "written to after optimization"
$manifest.phases["final"] = [ordered]@{ files = @(Files); dedup = Status }
Step "manifest taken"

Write-VolumeCache X
Invoke-DiskPart "select vdisk file=`"$vhd`"`r`ndetach vdisk" | Out-Null
# In 1 MiB reads: Get-FileHash reads 4 KiB at a time, which a small data disk's IOPS limit may make slow.
$in = New-Object IO.FileStream($vhd, "Open", "Read", "Read", 1MB)
$sha = [Security.Cryptography.SHA256]::Create()
$manifest["vhd_sha256"] = ([BitConverter]::ToString($sha.ComputeHash($in)) -replace "-", "").ToLower()
$in.Close()
Step "VHD hashed"
$manifest | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $Dir "dedup-recall-$Tag.json") -Encoding UTF8
Write-VolumeCache ($Dir.Substring(0, 1))
Step "done"
