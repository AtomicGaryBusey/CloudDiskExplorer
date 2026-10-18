# Build DIR\dedup-TAG.vhd: a 1 GiB NTFS volume (label DEDUP) whose files Windows Data Deduplication has optimized,
# and DIR\dedup-TAG.json: Windows' manifest of it, for tests/test_dedup.py. Run as SYSTEM through
# tests/azure/launch-task.py on Windows Server 2012 R2 or later with a data volume for DIR:
#   python3 tests/azure/launch-task.py tests/azure/seed-dedup.ps1 W:\fixtures seed-dedup "-Dir W:\fixtures -Tag 2022"
#
# Files (contents from a seeded generator, so every run writes the same bytes):
#   random.bin          8 MiB of random bytes (chunks stored as they are: they do not compress)
#   random-copy.bin     the same 8 MiB: every chunk is shared with random.bin
#   random-edited.bin   random.bin with 64 KiB in the middle changed: most chunks shared
#   text.txt            6 MiB of numbered text lines (chunks compressed)
#   repeated.bin        one random 1 MiB block 64 times: a long stream map over few stored chunks
#   small.txt           20 KiB, under the 32 KiB minimum: never optimized
#   sub\nested.txt      2 MiB of text in a subdirectory
#   gone.bin            2 MiB, optimized, then deleted before the second optimization
# Then: random-copy.bin gets 4 KiB rewritten and the volume is optimized again with garbage collection (a new
# stream for the file, chunks no file uses any more removed); last, text.txt gets 4 KiB rewritten after the last
# optimization, so it is part in the chunk store and part recalled into the file itself.
#
# The manifest has each phase's files (size, SHA-256 as Windows reads them, attributes, the reparse data in hex
# from `fsutil reparsepoint query`), Get-DedupStatus, Get-DedupVolume and Get-DedupMetadata after each job, the
# Windows build, and the VHD's SHA-256 after it was detached.
param([string]$Dir = "W:\fixtures", [string]$Tag = "test", [int]$SizeMB = 1024)
$ErrorActionPreference = "Stop"
$progress = Join-Path $Dir "dedup-$Tag.progress"
function Step($what) { Add-Content $progress ("{0} {1}" -f (Get-Date).ToUniversalTime().ToString("o"), $what) }
New-Item -ItemType Directory -Force $Dir | Out-Null
Remove-Item -ErrorAction SilentlyContinue $progress
Step "start"

$feature = Install-WindowsFeature FS-Data-Deduplication
Step "dedup feature: success $($feature.Success), restart needed $($feature.RestartNeeded)"
# Server 2012 R2 needs a restart before the Deduplication module loads: restart the VM and launch again.
if ("$($feature.RestartNeeded)" -eq "Yes") { throw "the dedup feature needs a restart: restart and launch again" }
Import-Module Deduplication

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
    public static byte[] Repeat(byte[] block, int times) {
        var b = new byte[block.Length * times];
        for (int i = 0; i < times; i++) Buffer.BlockCopy(block, 0, b, i * block.Length, block.Length);
        return b;
    }
    public static void Overwrite(string path, long offset, byte[] data) {
        using (var f = new System.IO.FileStream(path, System.IO.FileMode.Open, System.IO.FileAccess.Write)) {
            f.Seek(offset, System.IO.SeekOrigin.Begin);
            f.Write(data, 0, data.Length);
        }
    }
}
"@

$vhd = Join-Path $Dir "dedup-$Tag.vhd"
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
format fs=ntfs quick label=DEDUP
assign letter=X
"@ | Out-Null
Start-Sleep -Seconds 3
Step "volume X: ready"

$random = [Seed]::Random(1, 8MB)
[IO.File]::WriteAllBytes("X:\random.bin", $random)
[IO.File]::WriteAllBytes("X:\random-copy.bin", $random)
$edited = [byte[]]$random.Clone()
[Array]::Copy([Seed]::Random(2, 64KB), 0, $edited, 4MB, 64KB)
[IO.File]::WriteAllBytes("X:\random-edited.bin", $edited)
[IO.File]::WriteAllBytes("X:\text.txt", [Seed]::Text("dedup text", 6MB))
[IO.File]::WriteAllBytes("X:\repeated.bin", [Seed]::Repeat([Seed]::Random(3, 1MB), 64))
[IO.File]::WriteAllBytes("X:\small.txt", [Seed]::Text("small", 20KB))
New-Item -ItemType Directory X:\sub | Out-Null
[IO.File]::WriteAllBytes("X:\sub\nested.txt", [Seed]::Text("nested", 2MB))
[IO.File]::WriteAllBytes("X:\gone.bin", [Seed]::Random(4, 2MB))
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
function Status {
    [ordered]@{
        status = (Get-DedupStatus -Volume X: | Select-Object * | Out-String)
        volume = (Get-DedupVolume -Volume X: | Select-Object * | Out-String)
        metadata = (Get-DedupMetadata -Volume X: | Select-Object * | Out-String)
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

Remove-Item X:\gone.bin
[Seed]::Overwrite("X:\random-copy.bin", 2MB, [Seed]::Random(5, 4KB))
Job Optimization
Job GarbageCollection
$manifest.phases["reoptimized"] = [ordered]@{ files = @(Files); dedup = Status }

[Seed]::Overwrite("X:\text.txt", 3MB, [Seed]::Text("recalled", 4KB))
$manifest.phases["final"] = [ordered]@{ files = @(Files); dedup = Status }
Step "manifest taken"

Write-VolumeCache X
Invoke-DiskPart "select vdisk file=`"$vhd`"`r`ndetach vdisk" | Out-Null
$manifest["vhd_sha256"] = (Get-FileHash $vhd -Algorithm SHA256).Hash.ToLower()
$manifest | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $Dir "dedup-$Tag.json") -Encoding UTF8
Write-VolumeCache ($Dir.Substring(0, 1))
Step "done"
