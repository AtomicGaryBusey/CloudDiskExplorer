# Hypothesis test (not a fixture seed): does ReFS compress only data in a capacity (slow) tier? Every single-tier
# volume tried reported 0 "compressible" clusters (tests/azure/probe-refs-compression.ps1, docs/design/refs-plan.md).
# Result (2026-10-14): the slow tier never filled (rotation rate 0); writes ran out of space at 78.6% fast-tier
# fill; 0 compressible clusters. A tiered volume from Storage Spaces on four VHDX files: two marked SSD (performance tier), two HDD (capacity
# tier), ReFS on top, ReFS dedup + compression enabled before writing 1.5 GiB of compressible text into a 1 GiB
# performance tier, so data must land in or rotate to the capacity tier; then a job, and what it reports.
# Run as SYSTEM through tests/azure/launch-task.py:
#   python3 tests/azure/launch-task.py tests/azure/probe-refs-tiered.ps1 C:\fixtures probe-tiered "-Dir C:\fixtures\tiered"
param([string]$Dir = "C:\fixtures\tiered")
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force $Dir | Out-Null
Remove-Item "$Dir\progress.txt" -ErrorAction SilentlyContinue
function Step([string]$what) { Add-Content -Path "$Dir\progress.txt" -Value "$(Get-Date -Format o) $what" }
trap { Step "ERROR: $_ at line $($_.InvocationInfo.ScriptLineNumber)"; break }
Step "start"

function Invoke-DiskPart([string]$text) {
    $f = Join-Path $env:TEMP "dp-$([guid]::NewGuid()).txt"
    Set-Content -Path $f -Value $text -Encoding ascii
    $out = diskpart.exe /s $f
    Remove-Item $f
    if ($LASTEXITCODE -ne 0) { throw "diskpart failed: $out" }
}

function TierInfo([string]$letter) { (fsutil fsinfo refsinfo "${letter}:" | Select-String "Tier|Clusters") -join " | " }

if (Get-StoragePool -FriendlyName TierPool -ErrorAction SilentlyContinue) {
    Get-VirtualDisk -StoragePool (Get-StoragePool -FriendlyName TierPool) | Remove-VirtualDisk -Confirm:$false
    Get-StorageTier | Where-Object FriendlyName -in "Perf", "Cap" | Remove-StorageTier -Confirm:$false -ErrorAction SilentlyContinue
    Remove-StoragePool -FriendlyName TierPool -Confirm:$false
}
foreach ($i in 1..4) {
    $f = "$Dir\t$i.vhdx"
    if (Test-Path $f) { Dismount-DiskImage -ImagePath $f -ErrorAction SilentlyContinue | Out-Null; Remove-Item $f -Force }
    Invoke-DiskPart "create vdisk file=`"$f`" maximum=6144 type=expandable`nselect vdisk file=`"$f`"`nattach vdisk"
}
Start-Sleep 5
$pds = @(Get-PhysicalDisk -CanPool $true | Where-Object { $_.Size -eq 6GB })
if ($pds.Count -ne 4) { throw "expected 4 poolable 6 GiB disks, found $($pds.Count)" }
$sub = (Get-StorageSubSystem | Select-Object -First 1).FriendlyName
New-StoragePool -FriendlyName TierPool -StorageSubSystemFriendlyName $sub -PhysicalDisks $pds | Out-Null
$members = @(Get-StoragePool -FriendlyName TierPool | Get-PhysicalDisk | Sort-Object DeviceId)
$members[0], $members[1] | Set-PhysicalDisk -MediaType SSD
$members[2], $members[3] | Set-PhysicalDisk -MediaType HDD
Step "pool made; media types: $((Get-StoragePool -FriendlyName TierPool | Get-PhysicalDisk | ForEach-Object { $_.MediaType }) -join ',')"
New-StorageTier -StoragePoolFriendlyName TierPool -FriendlyName Perf -MediaType SSD -ResiliencySettingName Mirror | Out-Null
New-StorageTier -StoragePoolFriendlyName TierPool -FriendlyName Cap -MediaType HDD -ResiliencySettingName Mirror | Out-Null
New-Volume -StoragePoolFriendlyName TierPool -FriendlyName Tiered -FileSystem ReFS -StorageTierFriendlyNames Perf, Cap `
    -StorageTierSizes 1GB, 4GB -DriveLetter T -AllocationUnitSize 4096 | Out-Null
Step "tiered ReFS volume T: made; $(TierInfo T)"

$r = [ordered]@{ windows = (Get-CimInstance Win32_OperatingSystem).Caption; build = [Environment]::OSVersion.Version.ToString() }
Enable-ReFSDedup -Volume "T:" -Type DedupAndCompress | Out-Null
Step "dedup + compression enabled"
New-Item -ItemType Directory "T:\text" | Out-Null
$line = New-Object Text.StringBuilder
for ($n = 1; $n -le 6; $n++) {        # 6 x 256 MiB of compressible text
    $fs = [IO.File]::Create("T:\text\part-$n.txt")
    $sb = New-Object Text.StringBuilder (16MB + 64)
    for ($block = 0; $block -lt 16; $block++) {
        [void]$sb.Clear()
        for ($i = 0; $sb.Length -lt 16MB; $i++) { [void]$sb.AppendFormat("part {0} block {1} line {2:D9} of the compressible text`r`n", $n, $block, $i) }
        $b = [Text.Encoding]::ASCII.GetBytes($sb.ToString(0, 16MB)); $fs.Write($b, 0, $b.Length)
    }
    $fs.Close()
    Write-VolumeCache -DriveLetter T
    Step "wrote part $n; $(TierInfo T)"
}
Start-Sleep 60
Step "after a minute: $(TierInfo T)"
$t0 = Get-Date
Start-ReFSDedupJob -Volume "T:" -FullRun -MinimumLastModifiedTimeHours 0 -CompressionFormat LZ4 -CompressionChunkSize 65536 | Out-Null
Step "job started"
$deadline = (Get-Date).AddMinutes(12)
do { Start-Sleep 15; $s = Get-ReFSDedupStatus -Volume "T:" } while ($s.Running -and (Get-Date) -lt $deadline)
Step "job finished (running=$($s.Running)): compressed=$($s.VolumeTotalCompressedClusters) compressible=$($s.VolumeTotalAllocatedCompressibleClusters) savings=$($s.TotalSavings)"
$r.status = $s | Select-Object * -ExcludeProperty CimClass, CimInstanceProperties, CimSystemProperties
$r.job_result = Get-WinEvent -LogName "Microsoft-Windows-ReFsDedupSvc/Operational" -MaxEvents 20 |
    Where-Object { $_.Id -eq 4 -and $_.TimeCreated -gt $t0 } | Select-Object -First 1 -ExpandProperty Message
$r.refsutil = (refsutil compression T: /q 2>&1 | Out-String).Trim()
$r.tiers = TierInfo T
$r | ConvertTo-Json -Depth 6 | Set-Content -Path "$Dir\results.json" -Encoding utf8
Step "PROBEDONE"
