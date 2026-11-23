# Build DIR\udf-streams-TAG-R.vhd for R in 201 and 250: 64 MiB volumes Windows formatted as UDF 2.01 and 2.50
# (diskpart), with files and a directory carrying named streams (alternate data streams, which Windows' UDF driver
# keeps as UDF named streams), and DIR\udf-streams-TAG.json, Windows' manifest of every stream, for tests/test_optical.py.
# Run as SYSTEM (or an administrator) on Windows 10/Server 2019 or later; tests/fixtures/udf-streams-win11-* came from a
# Windows 11 Pro 25H2 VM under Parallels, run with `prlctl exec VM powershell -File ... -Dir C:\cdexp-scratch\fixtures
# -Tag win11` (the script copied in from the Mac's home share). On Azure, through tests/azure/launch-task.py:
#   python3 tests/azure/launch-task.py tests/azure/seed-udf-streams.ps1 'W:\fixtures' seed-udf "-Dir W:\fixtures -Tag 2025"
#
# Files on each volume:
#   hello.txt          a small file, one named stream "note"
#   random.bin         200 KiB + 3 of random bytes (seeded); streams "big" (100 KiB + 1, random) and "empty" (0 bytes)
#   sub\               a directory with a stream "dirnote"
#   sub\nested.txt     two streams, "Zone.Identifier" (as a browser writes it) and "ström 🚀" (a non-ASCII name)
#   gone.txt           a file whose stream "removed" was deleted again (Remove-Item -Stream)
#   plain.txt          no named streams, as a control
#   U:\ (the root)     a stream "rootnote" on the root directory itself
# The manifest lists, per volume, every file and directory with each stream's name, length and SHA-256 (the unnamed
# stream as ""), and the VHD's SHA-256 after it was detached. Get-Item -Stream * lists no streams of a directory on
# UDF, so sub's stream is read by name. Saved with a UTF-8 BOM: Windows PowerShell 5.1 reads a script without one
# as ANSI, which turned "ström 🚀" into mojibake on the first run.
param([string]$Dir = "W:\fixtures", [string]$Tag = "test", [int]$SizeMB = 64)
$ErrorActionPreference = "Stop"
$progress = Join-Path $Dir "udf-streams-$Tag.progress"
function Step($what) { Add-Content $progress ("{0} {1}" -f (Get-Date).ToUniversalTime().ToString("o"), $what) }
New-Item -ItemType Directory -Force $Dir | Out-Null
Remove-Item -ErrorAction SilentlyContinue $progress
Step "start"

function Invoke-DiskPart([string]$text) {
    $f = Join-Path $env:TEMP "dp-$([guid]::NewGuid()).txt"
    Set-Content -Path $f -Value $text -Encoding ascii
    $out = diskpart.exe /s $f
    Remove-Item $f
    if ($LASTEXITCODE -ne 0) { throw "diskpart failed: $out" }
    $out
}

function Random-Bytes([int]$seed, [int]$length) {
    $b = New-Object byte[] $length
    (New-Object System.Random $seed).NextBytes($b)
    $b
}

function Sha256([byte[]]$bytes) {
    if ($null -eq $bytes) { $bytes = New-Object byte[] 0 }   # PowerShell unrolls an empty array to $null
    $sha = [Security.Cryptography.SHA256]::Create()
    ([BitConverter]::ToString($sha.ComputeHash($bytes, 0, $bytes.Length)) -replace "-", "").ToLower()
}

function Write-Stream([string]$path, [string]$stream, [byte[]]$bytes) {
    # Set-Content -Stream with byte encoding, as PowerShell 5.1 has it; an empty array still makes the stream.
    if ($bytes.Length -eq 0) { Set-Content -LiteralPath $path -Stream $stream -Value $null -NoNewline; return }
    Set-Content -LiteralPath $path -Stream $stream -Value $bytes -Encoding Byte
}

function Streams([string]$root) {
    Get-ChildItem -LiteralPath $root -Recurse -Force | Sort-Object FullName | ForEach-Object {
        $item = $_
        $streams = @(Get-Item -LiteralPath $item.FullName -Stream * -ErrorAction SilentlyContinue | ForEach-Object {
            $name = if ($_.Stream -eq ':$DATA') { "" } else { $_.Stream }
            $bytes = if ($_.Length -gt 0) {
                [byte[]](Get-Content -LiteralPath $item.FullName -Stream $_.Stream -Encoding Byte -Raw)
            } else { [byte[]]@() }
            [ordered]@{ name = $name; length = $_.Length; sha256 = (Sha256 $bytes) }
        })
        if ($item.PSIsContainer -and $item.Name -eq "sub") {   # read by name: not listed for a directory
            $bytes = [byte[]](Get-Content -LiteralPath $item.FullName -Stream "dirnote" -Encoding Byte -Raw)
            $streams += [ordered]@{ name = "dirnote"; length = $bytes.Length; sha256 = (Sha256 $bytes) }
        }
        [ordered]@{
            path = $item.FullName.Substring(2).Replace("\", "/")
            directory = $item.PSIsContainer
            attributes = "$($item.Attributes)"
            streams = $streams
        }
    }
}

$manifest = [ordered]@{
    tag = $Tag
    windows = (Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber | Out-String)
    volumes = [ordered]@{}
}
foreach ($revision in @("2.01", "2.50")) {
    $r = $revision.Replace(".", "")
    $vhd = Join-Path $Dir "udf-streams-$Tag-$r.vhd"
    if (Test-Path $vhd) {
        try { Invoke-DiskPart "select vdisk file=`"$vhd`"`r`ndetach vdisk" | Out-Null } catch { }  # not attached
        Remove-Item $vhd
    }
    Invoke-DiskPart "create vdisk file=`"$vhd`" maximum=$SizeMB type=fixed" | Out-Null
    # A new fixed VHD isn't zeroed: write zeros so unused space compresses to nothing (the footer is left alone).
    $stream = [IO.File]::Open($vhd, "Open", "ReadWrite")
    $zeros = New-Object byte[] (1MB)
    for ($i = 0; $i -lt $SizeMB; $i++) { $stream.Write($zeros, 0, $zeros.Length) }
    $stream.Close()
    Invoke-DiskPart @"
select vdisk file="$vhd"
attach vdisk
convert mbr
create partition primary
format fs=udf revision=$revision quick label=UDF$r
assign letter=U
"@ | Out-Null
    Start-Sleep -Seconds 3
    Step "volume U: UDF $revision ready: $((Get-Volume U).FileSystem)"

    [IO.File]::WriteAllText("U:\hello.txt", "hello udf`r`n")
    Write-Stream "U:\hello.txt" "note" ([Text.Encoding]::ASCII.GetBytes("a named stream`r`n"))
    [IO.File]::WriteAllBytes("U:\random.bin", (Random-Bytes 11 (200KB + 3)))
    Write-Stream "U:\random.bin" "big" (Random-Bytes 12 (100KB + 1))
    Write-Stream "U:\random.bin" "empty" ([byte[]]@())
    New-Item -ItemType Directory U:\sub | Out-Null
    Write-Stream "U:\sub" "dirnote" ([Text.Encoding]::ASCII.GetBytes("a stream on a directory`r`n"))
    [IO.File]::WriteAllText("U:\sub\nested.txt", "nested`r`n")
    Write-Stream "U:\sub\nested.txt" "Zone.Identifier" ([Text.Encoding]::ASCII.GetBytes("[ZoneTransfer]`r`nZoneId=3`r`n"))
    Write-Stream "U:\sub\nested.txt" "ström 🚀" ([Text.Encoding]::UTF8.GetBytes("non-ASCII stream name`r`n"))
    [IO.File]::WriteAllText("U:\gone.txt", "its stream was removed`r`n")
    Write-Stream "U:\gone.txt" "removed" ([Text.Encoding]::ASCII.GetBytes("deleted again`r`n"))
    Remove-Item -LiteralPath "U:\gone.txt" -Stream "removed"
    [IO.File]::WriteAllText("U:\plain.txt", "no streams`r`n")
    Write-Stream "U:\" "rootnote" ([Text.Encoding]::ASCII.GetBytes("a stream on the root directory`r`n"))
    Step "files written on UDF $revision"

    $manifest.volumes[$r] = [ordered]@{
        revision = $revision
        filesystem = ((Get-Volume U | Select-Object * | Out-String) -replace [regex]::Escape($env:COMPUTERNAME), 'WIN11-VM')   # no machine name in a fixture
        fsutil = (fsutil fsinfo volumeinfo U: | Out-String)
        files = @(Streams "U:\")
    }
    $root = [byte[]](Get-Content -LiteralPath "U:\" -Stream "rootnote" -Encoding Byte -Raw)   # read by name, as sub's
    $manifest.volumes[$r]["root_streams"] = @([ordered]@{ name = "rootnote"; length = $root.Length; sha256 = (Sha256 $root) })
    Write-VolumeCache U
    Invoke-DiskPart "select vdisk file=`"$vhd`"`r`ndetach vdisk" | Out-Null
    # In 1 MiB reads: Get-FileHash reads 4 KiB at a time.
    $in = New-Object IO.FileStream($vhd, "Open", "Read", "Read", 1MB)
    $sha = [Security.Cryptography.SHA256]::Create()
    $manifest.volumes[$r]["vhd_sha256"] = ([BitConverter]::ToString($sha.ComputeHash($in)) -replace "-", "").ToLower()
    $in.Close()
    Step "UDF $revision detached and hashed"
}
$manifest | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $Dir "udf-streams-$Tag.json") -Encoding UTF8
Write-VolumeCache ($Dir.Substring(0, 1))
Step "done"
