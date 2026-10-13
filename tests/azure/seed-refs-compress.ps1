# Compressed ReFS volumes (ReFS 3.14, Windows Server 2025) for tests/test_refs_reader.py, plus two questions the
# ReFS plan's phase 5 asks: does EFS work on ReFS, and is ReFS deduplication with compression available.
# Run on a Windows Server 2025 VM as SYSTEM, with run-command or through tests/azure/launch-task.py:
#   python3 tests/azure/launch-task.py tests/azure/seed-refs-compress.ps1 C:\fixtures seed-compress "-Dir C:\fixtures\compress"
#
# Makes, in $Dir:
#   refs-lz4.vhd, refs-zstd.vhd   2 GiB fixed VHDs, GPT + ReFS (4 KiB clusters), the same files on each,
#                                 compressed by ReFS deduplication (`Enable-ReFSDedup -Type Compress`, a full
#                                 `Start-ReFSDedupJob`) with LZ4 (chunk 64 KiB) and ZSTD (chunk 256 KiB);
#                                 refs-lz4 also holds EFS-encrypted files (efs\)
#   refs-dedup.vhd                the same plus duplicate files, with `-Type DedupAndCompress` (LZ4)
#   manifest.json                 every file's SHA-256 before and after compression (they must not change),
#                                 refsutil's and fsutil's reports, and what the EFS and dedup attempts said
param([string]$Dir = "C:\fixtures\compress")
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force $Dir | Out-Null
Start-Transcript -Path "$Dir\transcript.txt" -Force | Out-Null
function Step([string]$what) { Add-Content -Path "$Dir\progress.txt" -Value "$(Get-Date -Format o) $what" }
trap { Step "ERROR: $_ at line $($_.InvocationInfo.ScriptLineNumber)"; Stop-Transcript | Out-Null; break }
Remove-Item "$Dir\progress.txt" -ErrorAction SilentlyContinue
Step "start"

Add-Type -TypeDefinition @"
public static class Seed {
    public static byte[] Text(string tag, int length) {
        var sb = new System.Text.StringBuilder(length + 64);
        for (int i = 0; sb.Length < length; i++) sb.AppendFormat("{0} line {1:D9} of the compressible text\r\n", tag, i);
        var b = System.Text.Encoding.ASCII.GetBytes(sb.ToString());
        System.Array.Resize(ref b, length);
        return b;
    }
    public static byte[] Noise(uint seed, int length) {   // incompressible, deterministic
        var b = new byte[length]; uint x = seed;
        for (int i = 0; i < length; i += 4) { x = unchecked(x * 1664525u + 1013904223u); System.BitConverter.GetBytes(x).CopyTo(b, i); }
        return b;
    }
}
"@

function Run([string]$exe, [string[]]$argv) {
    $out = & $exe @argv 2>&1 | Out-String
    [ordered]@{ command = "$exe $($argv -join ' ')"; exit = $LASTEXITCODE; output = $out.Trim() }
}

function Sha256File([string]$path) {   # streamed, with a progress step every 512 MiB (Get-FileHash hung once)
    $sha = [Security.Cryptography.SHA256]::Create()
    $fs = [IO.File]::Open($path, "Open", "Read", "Read")
    $buf = New-Object byte[] (4MB); $done = 0L
    while (($n = $fs.Read($buf, 0, $buf.Length)) -gt 0) {
        [void]$sha.TransformBlock($buf, 0, $n, $null, 0); $done += $n
        if ($done % 512MB -eq 0) { Step "  hashed $([int]($done / 1MB)) MiB of $path" }
    }
    [void]$sha.TransformFinalBlock($buf, 0, 0); $fs.Close()
    ($sha.Hash | ForEach-Object { $_.ToString("x2") }) -join ""
}

function Snapshot([string]$root) {
    Get-ChildItem -Recurse -File -Force $root | Where-Object { $_.FullName -notmatch 'System Volume Information' } |
        Sort-Object FullName | ForEach-Object {
            [ordered]@{ path = $_.FullName.Substring(2).Replace('\', '/'); size = $_.Length;
                        sha256 = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower() } }
}

$manifest = [ordered]@{ windows = (Get-CimInstance Win32_OperatingSystem).Caption
                        build = [Environment]::OSVersion.Version.ToString(); volumes = [ordered]@{} }

# DedupAndCompress throughout: with -Type Compress the job refuses -FullRun and scans nothing (2026-10-13).
$plans = @(@{ tag = "lz4"; letter = "L"; format = "LZ4"; chunk = 65536; type = "DedupAndCompress" },
           @{ tag = "zstd"; letter = "Z"; format = "ZSTD"; chunk = 262144; type = "DedupAndCompress" },
           @{ tag = "dedup"; letter = "Q"; format = "LZ4"; chunk = 65536; type = "DedupAndCompress" })
foreach ($p in $plans) {
    $vhd = "$Dir\refs-$($p.tag).vhd"
    if (Test-Path $vhd) { Dismount-DiskImage -ImagePath $vhd -ErrorAction SilentlyContinue | Out-Null; Remove-Item $vhd -Force }
    Step "volume $($p.tag)"
    $f = Join-Path $env:TEMP "dp.txt"   # diskpart: the Hyper-V module (New-VHD) is not on a plain server
    Set-Content $f "create vdisk file=`"$vhd`" maximum=2048 type=fixed" -Encoding ascii
    diskpart.exe /s $f | Out-Null
    if (-not (Test-Path $vhd)) { throw "diskpart did not create $vhd" }
    $disk = Mount-DiskImage -ImagePath $vhd -PassThru | Get-Disk
    Step "created $vhd"
    $disk | Initialize-Disk -PartitionStyle GPT -PassThru | New-Partition -DriveLetter $p.letter -UseMaximumSize |
        Format-Volume -FileSystem ReFS -AllocationUnitSize 4096 -NewFileSystemLabel "CMP$($p.tag.ToUpper())" -Confirm:$false | Out-Null
    $root = "$($p.letter):\"
    Step "formatted $($p.tag)"
    New-Item -ItemType Directory "$root\text", "$root\noise", "$root\mixed" | Out-Null
    [IO.File]::WriteAllBytes("$root\text\big.txt", [Seed]::Text("big", 24MB))
    foreach ($n in 1..20) { [IO.File]::WriteAllBytes("$root\text\small-$n.txt", [Seed]::Text("small-$n", 3000 * $n + 17)) }
    [IO.File]::WriteAllBytes("$root\noise\noise.bin", [Seed]::Noise(7, 3MB))
    $mixed = New-Object byte[] (8MB)
    for ($i = 0; $i -lt 8; $i++) {   # alternating compressible and incompressible MiBs
        $part = if ($i % 2) { [Seed]::Noise([uint32](100 + $i), 1MB) } else { [Seed]::Text("mixed-$i", 1MB) }
        [Array]::Copy($part, 0, $mixed, $i * 1MB, 1MB)
    }
    [IO.File]::WriteAllBytes("$root\mixed\mixed.bin", $mixed)
    [IO.File]::WriteAllBytes("$root\mixed\odd-size.txt", [Seed]::Text("odd", 1234567))
    Set-Content -Path "$root\tiny.txt" -Value "tiny" -Encoding ascii -NoNewline
    if ($p.type -eq "DedupAndCompress") {   # duplicates for deduplication: whole copies and a shared prefix
        New-Item -ItemType Directory "$root\dups" | Out-Null
        foreach ($n in 1..3) { Copy-Item "$root\text\big.txt" "$root\dups\big-copy-$n.txt" }
        $half = [Seed]::Text("big", 24MB)[0..(12MB - 1)] + [Seed]::Text("tail", 4MB)
        [IO.File]::WriteAllBytes("$root\dups\half-shared.txt", [byte[]]$half)
    }
    Write-VolumeCache -DriveLetter $p.letter
    $before = @(Snapshot $root)
    Step "files written on $($p.tag)"

    $v = [ordered]@{ refsinfo_before = (Run fsutil @("fsinfo", "refsinfo", "$($p.letter):")) }
    $v.compress = Run refsutil @("compression", "$($p.letter):", "/c", "/f", $p.format, "/cs", "$($p.chunk)")
    # refsutil only sets the parameters (it compressed nothing on 2026-10-13); the dedup service compresses.
    # Change tracking starts when dedup is enabled; files written before it were never scanned, so enable first
    # and rewrite the files (copy and replace) before the job.
    Enable-ReFSDedup -Volume "$($p.letter):" -Type $p.type | Out-Null
    Step "dedup enabled ($($p.type)) on $($p.tag)"
    Get-ChildItem -Recurse -File $root | ForEach-Object { Copy-Item $_.FullName "$($_.FullName).tmp"; Move-Item -Force "$($_.FullName).tmp" $_.FullName }
    Write-VolumeCache -DriveLetter $p.letter
    Step "files rewritten on $($p.tag)"
    try {
        Start-ReFSDedupJob -Volume "$($p.letter):" -FullRun -MinimumLastModifiedTimeHours 0 -CompressionFormat $p.format `
            -CompressionChunkSize $p.chunk -ErrorAction Stop | Out-Null
        Step "dedup job started on $($p.tag)"
    } catch { $v.dedup_job_error = "$_"; Step "dedup job refused on $($p.tag): $_" }
    $deadline = (Get-Date).AddMinutes(5)   # jobs ran about 1 minute on 2026-10-13
    do {
        Start-Sleep 15
        $status = Get-ReFSDedupStatus -Volume "$($p.letter):" | Select-Object * -ExcludeProperty CimClass, CimInstanceProperties, CimSystemProperties
        $text = ($status | Format-List | Out-String) -replace "\s+", " "
        Step "  dedup status $($p.tag): $($text.Substring(0, [Math]::Min(300, $text.Length)))"
    } while (-not $v.dedup_job_error -and ($text -match "Running|InProgress|Queued|Initializing") -and (Get-Date) -lt $deadline)
    $v.dedup_status = $status
    Write-VolumeCache -DriveLetter $p.letter
    $v.query = Run refsutil @("compression", "$($p.letter):", "/q")
    Step "compressed $($p.tag): exit $($v.compress.exit)"
    Write-VolumeCache -DriveLetter $p.letter
    $after = @(Snapshot $root)
    Step "hashed files after compression"
    $v.files = $before
    $v.hashes_unchanged = (($before | ConvertTo-Json -Depth 4) -eq ($after | ConvertTo-Json -Depth 4))
    $v.allocated = @(Get-ChildItem -Recurse -File $root | ForEach-Object {
        [ordered]@{ path = $_.FullName.Substring(2).Replace('\', '/'); extents = (Run fsutil @("file", "queryextents", $_.FullName)).output } })
    $v.refsinfo_after = Run fsutil @("fsinfo", "refsinfo", "$($p.letter):")
    Step "extents listed"
    $v.partition_offset = (Get-Partition -DriveLetter $p.letter).Offset

    if ($p.tag -eq "lz4") {
        # EFS on ReFS (Microsoft's feature comparison lists EFS as NTFS-only; on Server 2025 cipher /e works).
        # Kept on the volume: an encrypted directory with a small file and a multi-cluster one.
        New-Item -ItemType Directory "$root\efs" | Out-Null
        Set-Content -Path "$root\efs\secret-small.txt" -Value "efs on refs: small" -Encoding ascii -NoNewline
        [IO.File]::WriteAllBytes("$root\efs\secret-big.txt", [Seed]::Text("efs-big", 300000))
        $manifest.efs_plaintext = @(Snapshot "$root\efs")
        $manifest.efs_on_refs = Run cipher @("/e", "/s:$root\efs")
        $manifest.efs_attributes = @(Get-ChildItem "$root\efs" | ForEach-Object { "$($_.Name): $($_.Attributes)" })
        $manifest.efs_cipher_c = (Run cipher @("/c", "$root\efs\secret-small.txt")).output
        Step "EFS files written: exit $($manifest.efs_on_refs.exit)"
        # ReFS deduplication with compression (Windows Server 2025): is the module there?
        $manifest.refs_dedup_module = [string](Get-Module -ListAvailable Microsoft.ReFsDedup.Commands | Select-Object -First 1 Name, Version)
    }
    Step "dismounting $($p.tag)"
    Dismount-DiskImage -ImagePath $vhd | Out-Null
    Step "dismounted $($p.tag)"
    $v | ConvertTo-Json -Depth 8 | Set-Content -Path "$Dir\volume-$($p.tag).json" -Encoding utf8
    $v.vhd_sha256 = Sha256File $vhd
    $manifest.volumes[$p.tag] = $v
    $v | ConvertTo-Json -Depth 8 | Set-Content -Path "$Dir\volume-$($p.tag).json" -Encoding utf8
    Step "done with $($p.tag)"
}

# Dev Drive (ReFS) in a VHDX, kept as devdrive.vhdx
$dev = "$Dir\devdrive.vhdx"
if (Test-Path $dev) { Dismount-DiskImage -ImagePath $dev -ErrorAction SilentlyContinue | Out-Null; Remove-Item $dev -Force }
try {
    $f = Join-Path $env:TEMP "dp.txt"
    Set-Content $f "create vdisk file=`"$dev`" maximum=51200 type=expandable" -Encoding ascii
    diskpart.exe /s $f | Out-Null
    $disk = Mount-DiskImage -ImagePath $dev -PassThru | Get-Disk
    $disk | Initialize-Disk -PartitionStyle GPT -PassThru | New-Partition -DriveLetter V -UseMaximumSize |
        Format-Volume -DevDrive -NewFileSystemLabel DEVDRIVE -Confirm:$false | Out-Null
    Set-Content -Path "V:\dev.txt" -Value "written on a Dev Drive" -Encoding ascii -NoNewline
    $manifest.devdrive = [ordered]@{ ok = $true; refsinfo = (Run fsutil @("fsinfo", "refsinfo", "V:")).output
                                    devdrv = (Run fsutil @("devdrv", "query", "V:")).output; files = @(Snapshot "V:\") }
    Dismount-DiskImage -ImagePath $dev | Out-Null
} catch {
    $manifest.devdrive = [ordered]@{ ok = $false; error = "$_" }
    Dismount-DiskImage -ImagePath $dev -ErrorAction SilentlyContinue | Out-Null
}

$manifest | ConvertTo-Json -Depth 8 | Set-Content -Path "$Dir\manifest.json" -Encoding utf8
Step "manifest written"
Stop-Transcript | Out-Null
"done"
