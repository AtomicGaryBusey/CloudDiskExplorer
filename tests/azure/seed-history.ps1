# Build T:\fixtures\history.vhd: an NTFS volume made by Windows, with a small USN change journal and two
# Volume Shadow Copies taken between bursts of file activity, for `cdexp check-times --history`
# (tests/test_history.py). By the end, the live journal and $LogFile have wrapped past the first files;
# the shadow copies still hold the older journal and log, and the older MFT.
# Runs as SYSTEM via `az vm run-command invoke` on a Windows Server VM with a data volume T:.
#
# The direct MFT write that SetMace performs is applied afterwards, outside Windows, by the test.
$ErrorActionPreference = "Stop"
$dir = "T:\fixtures"
$vhd = "$dir\history.vhd"
$sizeMB = 800
New-Item -ItemType Directory -Force $dir | Out-Null
if (Test-Path $vhd) {
    "select vdisk file=$vhd`r`ndetach vdisk" | Set-Content "$env:TEMP\h0.txt"
    diskpart /s "$env:TEMP\h0.txt" | Out-Null
    Remove-Item $vhd
}
"create vdisk file=$vhd maximum=$sizeMB type=fixed" | Set-Content "$env:TEMP\h1.txt"
diskpart /s "$env:TEMP\h1.txt" | Out-Null
# A new fixed VHD isn't zeroed, and `fsutil file setzerodata` didn't zero it either: write zeros, so that
# unused space (including the unwritten part of the shadow storage) compresses to nothing. The VHD footer
# after the data area is left alone.
$stream = [IO.File]::Open($vhd, "Open", "ReadWrite")
$zeros = New-Object byte[] (1MB)
for ($i = 0; $i -lt $sizeMB; $i++) { $stream.Write($zeros, 0, $zeros.Length) }
$stream.Close()
@"
select vdisk file=$vhd
attach vdisk
convert mbr
create partition primary
format fs=ntfs quick label=HISTORY
assign letter=Q
"@ | Set-Content "$env:TEMP\h2.txt"
diskpart /s "$env:TEMP\h2.txt" | Out-Null
Start-Sleep -Seconds 3
# A small journal (2 MiB) so that the churn below makes it drop its oldest records.
fsutil usn createjournal m=2097152 a=524288 Q: | Out-Null
vssadmin add shadowstorage /for=Q: /on=Q: /maxsize=400MB | Out-Null

function Utc($text) { [datetime]::SpecifyKind([datetime]::Parse($text), [System.DateTimeKind]::Utc) }
function Churn($name, $count) {
    New-Item -ItemType Directory "Q:\$name" | Out-Null
    1..$count | ForEach-Object { Set-Content "Q:\$name\f$_.txt" "churn $_"; Rename-Item "Q:\$name\f$_.txt" "g$_.txt" }
    Remove-Item -Recurse -Force "Q:\$name"
}

# Phase 0: the files that exist before the first shadow copy.
Set-Content Q:\early.txt "created before shadow copy 1"
Set-Content Q:\api.txt "its creation time will be changed through the API"
Set-Content Q:\keep.txt "never touched again"
Start-Sleep -Seconds 2
vssadmin create shadow /for=Q: | Out-Null

# Phase 1: activity between the shadow copies, and a legitimate API time change.
Start-Sleep -Seconds 2
Set-Content Q:\mid.txt "created between the shadow copies"
(Get-Item Q:\api.txt).CreationTimeUtc = Utc "2014-02-03T04:05:06Z"
Churn "churn1" 2500
vssadmin create shadow /for=Q: | Out-Null

# Phase 2: more activity: enough for the live journal and log to drop the early files, little enough that
# the live journal still overlaps shadow copy 2's (with 2,500 operations here, the journals had a gap).
Start-Sleep -Seconds 2
Set-Content Q:\late.txt "created after shadow copy 2"
Churn "churn2" 1200

$manifest = [ordered]@{}
foreach ($f in Get-ChildItem Q:\ -File) {
    $manifest[$f.Name] = [ordered]@{ created = $f.CreationTimeUtc.ToString("o"); modified = $f.LastWriteTimeUtc.ToString("o") }
}
$manifest["shadows"] = @(Get-CimInstance Win32_ShadowCopy | Where-Object { $_.VolumeName -eq (Get-Volume -DriveLetter Q).Path } |
    ForEach-Object { $_.InstallDate.ToUniversalTime().ToString("o") })
$manifest["journal"] = (fsutil usn queryjournal Q: | Out-String)
$manifest | ConvertTo-Json | Set-Content "$dir\history.json"
Write-VolumeCache Q
"select vdisk file=$vhd`r`ndetach vdisk" | Set-Content "$env:TEMP\h3.txt"
diskpart /s "$env:TEMP\h3.txt" | Out-Null
Write-VolumeCache T
Get-Content "$dir\history.json"
