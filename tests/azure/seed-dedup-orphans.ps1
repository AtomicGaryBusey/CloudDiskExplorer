# Build DIR\dedup-orphans-TAG.vhd: a 1 GiB NTFS volume (label ORPHANS) whose chunk store still holds files that are
# gone, because garbage collection never ran; and DIR\dedup-orphans-TAG.json, Windows' manifest of it, for
# tests/test_dedup.py. The files are small, so the fixture stays small (their random chunks do not compress).
# Run as SYSTEM through tests/azure/launch-task.py on Windows Server 2012 R2 or later with a data volume
# for DIR:
#   python3 tests/azure/launch-task.py tests/azure/seed-dedup-orphans.ps1 W:\fixtures seed-dedup-orphans "-Dir W:\fixtures -Tag 2022"
#
# Dedup's schedules are disabled first, so no background job (garbage collection above all) runs. Files (contents
# from a seeded generator, so every run writes the same bytes):
#   keep.bin          512 KiB of random bytes: kept
#   gone.bin          384 KiB of random bytes, chunks of its own: deleted after optimization
#   gone-copy.bin     a copy of keep.bin: deleted (its stream goes, its chunks stay in use by keep.bin)
#   gone-text.txt     512 KiB of text (compressed chunks): deleted
#   rewritten.bin     512 KiB of random bytes, then overwritten whole with other random bytes and optimized again:
#                     a new stream; the old one stays
# Phases: "optimized" (every file, its SHA-256 and reparse data, after the first optimization), then the deletes
# and the rewrite and a second optimization without garbage collection: "final". The manifest also has
# Get-DedupStatus, Get-DedupVolume and Get-DedupMetadata after each job, the Windows build, a listing of the chunk
# store's files (System Volume Information is read as SYSTEM), and the VHD's SHA-256 after it was detached.
param([string]$Dir = "W:\fixtures", [string]$Tag = "test", [int]$SizeMB = 1024)
$ErrorActionPreference = "Stop"
$progress = Join-Path $Dir "dedup-orphans-$Tag.progress"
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

$vhd = Join-Path $Dir "dedup-orphans-$Tag.vhd"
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
format fs=ntfs quick label=ORPHANS
assign letter=X
"@ | Out-Null
Start-Sleep -Seconds 3
Step "volume X: ready"

$keep = [Seed]::Random(11, 512KB)
[IO.File]::WriteAllBytes("X:\keep.bin", $keep)
[IO.File]::WriteAllBytes("X:\gone.bin", [Seed]::Random(12, 384KB))
[IO.File]::WriteAllBytes("X:\gone-copy.bin", $keep)
[IO.File]::WriteAllBytes("X:\gone-text.txt", [Seed]::Text("gone text", 512KB))
[IO.File]::WriteAllBytes("X:\rewritten.bin", [Seed]::Random(13, 512KB))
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

Remove-Item X:\gone.bin, X:\gone-copy.bin, X:\gone-text.txt
[IO.File]::WriteAllBytes("X:\rewritten.bin", [Seed]::Random(14, 512KB))
Job Optimization
$manifest.phases["final"] = [ordered]@{ files = @(Files); dedup = Status }
Step "manifest taken"

Write-VolumeCache X
Invoke-DiskPart "select vdisk file=`"$vhd`"`r`ndetach vdisk" | Out-Null
$manifest["vhd_sha256"] = (Get-FileHash $vhd -Algorithm SHA256).Hash.ToLower()
$manifest | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $Dir "dedup-orphans-$Tag.json") -Encoding UTF8
Write-VolumeCache ($Dir.Substring(0, 1))
Step "done"
