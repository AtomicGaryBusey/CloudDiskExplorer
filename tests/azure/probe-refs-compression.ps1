# Which conditions make ReFS (Windows Server 2025) actually compress data? An experiment, not a fixture seed:
# tests/azure/seed-refs-compress.ps1 compressed nothing on 4 KiB-cluster volumes (docs/design/refs-plan.md).
# Result (2026-10-14): every variant below reported 0 compressible and 0 compressed clusters.
# Run as SYSTEM through tests/azure/launch-task.py:
#   python3 tests/azure/launch-task.py tests/azure/probe-refs-compression.ps1 C:\fixtures probe-compress "-Dir C:\fixtures\probe"
#
# For each variant: a 2 GiB fixed VHD, GPT + ReFS with the variant's cluster size, ReFS dedup enabled with the
# variant's type BEFORE the files are written (change tracking starts at enable), compressible text and
# incompressible noise written, one job run, and then what the dedup service and refsutil report, plus the
# extents of a 24 MiB text file. Writes $Dir\progress.txt (one line per step) and $Dir\results.json; keeps
# each VHD (probe-TAG.vhd) so a compressed one can be studied.
param([string]$Dir = "C:\fixtures\probe")
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force $Dir | Out-Null
Remove-Item "$Dir\progress.txt" -ErrorAction SilentlyContinue
function Step([string]$what) { Add-Content -Path "$Dir\progress.txt" -Value "$(Get-Date -Format o) $what" }
trap { Step "ERROR: $_ at line $($_.InvocationInfo.ScriptLineNumber)"; break }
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
    public static byte[] Noise(uint seed, int length) {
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

function LastJobResult([datetime]$since) {
    Get-WinEvent -LogName "Microsoft-Windows-ReFsDedupSvc/Operational" -MaxEvents 40 -ErrorAction SilentlyContinue |
        Where-Object { $_.Id -eq 4 -and $_.TimeCreated -gt $since } | Select-Object -First 1 -ExpandProperty Message
}

$variants = @(
    @{ tag = "c64-dc";   cluster = 65536; type = "DedupAndCompress"; job = @{ FullRun = $true; MinimumLastModifiedTimeHours = 0; CompressionFormat = "LZ4"; CompressionChunkSize = 65536 } },
    @{ tag = "c64-c";    cluster = 65536; type = "Compress";         job = @{} },
    @{ tag = "c64-zstd"; cluster = 65536; type = "DedupAndCompress"; job = @{ FullRun = $true; MinimumLastModifiedTimeHours = 0; CompressionFormat = "ZSTD"; CompressionChunkSize = 65536 } },
    @{ tag = "c4-tune0"; cluster = 4096;  type = "DedupAndCompress"; job = @{ FullRun = $true; MinimumLastModifiedTimeHours = 0; CompressionFormat = "LZ4"; CompressionChunkSize = 65536; CompressionTuning = 0 } },
    @{ tag = "c4-tune100"; cluster = 4096; type = "DedupAndCompress"; job = @{ FullRun = $true; MinimumLastModifiedTimeHours = 0; CompressionFormat = "LZ4"; CompressionChunkSize = 65536; CompressionTuning = 100 } }
)
$results = [ordered]@{ windows = (Get-CimInstance Win32_OperatingSystem).Caption; build = [Environment]::OSVersion.Version.ToString(); variants = [ordered]@{} }
$letter = "P"
foreach ($v in $variants) {
    $vhd = "$Dir\probe-$($v.tag).vhd"
    if (Test-Path $vhd) { Dismount-DiskImage -ImagePath $vhd -ErrorAction SilentlyContinue | Out-Null; Remove-Item $vhd -Force }
    Step "variant $($v.tag)"
    $f = Join-Path $env:TEMP "dp.txt"
    Set-Content $f "create vdisk file=`"$vhd`" maximum=2048 type=fixed" -Encoding ascii
    diskpart.exe /s $f | Out-Null
    $disk = Mount-DiskImage -ImagePath $vhd -PassThru | Get-Disk
    $disk | Initialize-Disk -PartitionStyle GPT -PassThru | New-Partition -DriveLetter $letter -UseMaximumSize |
        Format-Volume -FileSystem ReFS -AllocationUnitSize $v.cluster -NewFileSystemLabel "P$($v.tag)" -Confirm:$false | Out-Null
    $r = [ordered]@{ cluster = $v.cluster; type = $v.type; job = $v.job }
    try { Enable-ReFSDedup -Volume "${letter}:" -Type $v.type | Out-Null; Step "  enabled $($v.type)" }
    catch { $r.enable_error = "$_"; Step "  enable refused: $_" }
    New-Item -ItemType Directory "${letter}:\text", "${letter}:\noise" | Out-Null
    [IO.File]::WriteAllBytes("${letter}:\text\big.txt", [Seed]::Text("big", 24MB))
    foreach ($n in 1..10) { [IO.File]::WriteAllBytes("${letter}:\text\small-$n.txt", [Seed]::Text("small-$n", 30000 * $n)) }
    [IO.File]::WriteAllBytes("${letter}:\noise\noise.bin", [Seed]::Noise(7, 1MB))
    Write-VolumeCache -DriveLetter $letter
    Step "  files written"
    $r.before = [ordered]@{ big_extents = (Run fsutil @("file", "queryextents", "${letter}:\text\big.txt")).output
                            free = (Run fsutil @("fsinfo", "refsinfo", "${letter}:")).output }
    $t0 = Get-Date
    if (-not $r.enable_error) {
        $job = $v.job
        try { Start-ReFSDedupJob -Volume "${letter}:" @job -ErrorAction Stop | Out-Null; Step "  job started" }
        catch { $r.job_error = "$_"; Step "  job refused: $_" }
        if (-not $r.job_error) {
            $deadline = (Get-Date).AddMinutes(6)
            do { Start-Sleep 10; $s = Get-ReFSDedupStatus -Volume "${letter}:" } while ($s.Running -and (Get-Date) -lt $deadline)
            Step "  job finished (running=$($s.Running))"
            $r.status = $s | Select-Object * -ExcludeProperty CimClass, CimInstanceProperties, CimSystemProperties
            $r.job_result = LastJobResult $t0
        }
    }
    Write-VolumeCache -DriveLetter $letter
    $r.refsutil = (Run refsutil @("compression", "${letter}:", "/q")).output
    $r.after = [ordered]@{ big_extents = (Run fsutil @("file", "queryextents", "${letter}:\text\big.txt")).output
                           free = (Run fsutil @("fsinfo", "refsinfo", "${letter}:")).output }
    $r.hashes = @(Get-ChildItem -Recurse -File "${letter}:\" | Where-Object { $_.FullName -notmatch 'System Volume Information' } |
        ForEach-Object { [ordered]@{ path = $_.FullName.Substring(2).Replace('\', '/'); size = $_.Length; sha256 = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower() } })
    $compressed = if ($r.status) { $r.status.VolumeTotalCompressedClusters } else { $null }
    Step "  compressed clusters: $compressed"
    Dismount-DiskImage -ImagePath $vhd | Out-Null
    $results.variants[$v.tag] = $r
    $results | ConvertTo-Json -Depth 8 | Set-Content -Path "$Dir\results.json" -Encoding utf8
    Step "  done $($v.tag)"
}
Step "PROBEDONE"
