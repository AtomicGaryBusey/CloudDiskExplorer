# Build T:\fixtures\timecheck.vhd: a small NTFS volume made by Windows itself, for `cdexp check-times`
# (tests/test_timecheck.py). Windows writes the $I30 indexes, the $UsnJrnl change journal and the
# $LogFile transaction log that the checks compare against; ntfs-3g writes neither journal.
# Runs as SYSTEM via `az vm run-command invoke` on a VM with a data volume T:.
#
# The direct MFT write that SetMace performs is applied afterwards, outside Windows, by
# tests/test_timecheck.py (it patches target.txt and target2.txt in the MFT and nothing else).
$ErrorActionPreference = "Stop"
$dir = "T:\fixtures"
$vhd = "$dir\timecheck.vhd"
New-Item -ItemType Directory -Force $dir | Out-Null
if (Test-Path $vhd) {
    "select vdisk file=$vhd`r`ndetach vdisk" | Set-Content "$env:TEMP\dp0.txt"
    diskpart /s "$env:TEMP\dp0.txt" | Out-Null
    Remove-Item $vhd
}
@"
create vdisk file=$vhd maximum=24 type=fixed
select vdisk file=$vhd
attach vdisk
convert mbr
create partition primary
format fs=ntfs quick label=TIMECHECK
assign letter=Q
"@ | Set-Content "$env:TEMP\dp1.txt"
diskpart /s "$env:TEMP\dp1.txt" | Out-Null
Start-Sleep -Seconds 3
fsutil usn createjournal m=4194304 a=1048576 Q: | Out-Null

function Utc($text) { [datetime]::SpecifyKind([datetime]::Parse($text), [System.DateTimeKind]::Utc) }

# The files that will be tampered with directly in the MFT later.
Set-Content Q:\target2.txt "target two"
Set-Content Q:\target.txt "target one"
# Enough entries that the root's $I30 index needs index buffers (INDEX_ALLOCATION), not only INDEX_ROOT.
New-Item -ItemType Directory Q:\many | Out-Null
1..300 | ForEach-Object { Set-Content "Q:\many\file$_.txt" "file $_" }
Set-Content Q:\normal.txt "ordinary"
# Times changed through the API: NTFS updates $I30, writes a BASIC_INFO_CHANGE journal record and logs it.
Set-Content Q:\api-stomped.txt "api"
(Get-Item Q:\api-stomped.txt).CreationTimeUtc = Utc "2015-06-01T10:00:00Z"
(Get-Item Q:\api-stomped.txt).LastWriteTimeUtc = Utc "2015-06-01T10:00:00Z"
# File-name tunneling: a new file that takes a deleted file's name within 15 s inherits its creation time.
Set-Content Q:\tunnel.txt "old"
(Get-Item Q:\tunnel.txt).CreationTimeUtc = Utc "2016-03-01T08:00:00Z"
Start-Sleep -Seconds 2
Remove-Item Q:\tunnel.txt
Set-Content Q:\tunnel.txt "new"
# The last logged change to target.txt is a write of its $SI times (so $LogFile can vouch for them).
Start-Sleep -Seconds 2
(Get-Item Q:\target.txt).LastWriteTimeUtc = Utc "2020-01-02T03:04:05.1234567Z"

$manifest = [ordered]@{}
foreach ($f in Get-ChildItem Q:\ -File) {
    $manifest[$f.Name] = [ordered]@{ created = $f.CreationTimeUtc.ToString("o"); modified = $f.LastWriteTimeUtc.ToString("o") }
}
$manifest | ConvertTo-Json | Set-Content "$dir\timecheck.json"
Write-VolumeCache Q
"select vdisk file=$vhd`r`ndetach vdisk" | Set-Content "$env:TEMP\dp2.txt"
diskpart /s "$env:TEMP\dp2.txt" | Out-Null
Write-VolumeCache T
Get-Content "$dir\timecheck.json"
"vhd bytes: $((Get-Item $vhd).Length)"
