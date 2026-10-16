# A ReFS volume formatted on one Windows, mounted again, then upgraded by a newer one (tests/fixtures/refs-upgrade/).
#
#   -Stage 2019  on Windows Server 2019, with an empty data disk: makes F:\exp\up.vhd (dynamic, 2 GiB), formats it
#                ReFS (3.4), writes a file, detaches it, copies it to stage0-formatted.vhd; waits 150 s, attaches it
#                again, writes a second file, detaches it, copies it to stage1-remounted.vhd.
#   -Stage 2025  on Windows Server 2025, with the same data disk moved over: attaches up.vhd once (Windows upgrades
#                the volume to 3.14 on this mount), writes a third file, detaches it, copies it to
#                stage2-upgraded.vhd, and hashes the three copies.
#
# Each stage writes F:\exp\log-STAGE.json: the UTC time of every step, `fsutil fsinfo refsinfo`, and on 2025 the
# ReFS events (event 138: the 2025 driver could not apply the 3.4 volume's redo log and mounted without it).
# Run with `az vm run-command invoke --scripts @seed-refs-upgrade.ps1 --parameters Stage=2019` (a few minutes),
# then copy F:\exp out of a snapshot of the data disk with `cdexp azure open --snapshot` and `cdexp cp`.
# The fixtures were made on 2026-10-16 with these steps run as two ad-hoc scripts; on 2025 Windows gave the VHD
# drive letter G:, not the one the first script expected, so that stage was finished by hand (hence Letter()).
param([Parameter(Mandatory)][ValidateSet('2019', '2025')][string]$Stage)
$ErrorActionPreference = 'Stop'
function Now { (Get-Date).ToUniversalTime().ToString('o') }
function Letter($path) {   # the drive letter Windows gave the attached VHD's ReFS volume (not always the one asked for)
    $n = (Get-DiskImage -ImagePath $path | Get-Disk).Number
    $p = Get-Partition -DiskNumber $n | Where-Object Type -eq 'Basic' | Select-Object -First 1
    if (-not $p.DriveLetter) { Set-Partition -DiskNumber $n -PartitionNumber $p.PartitionNumber -NewDriveLetter R }
    Start-Sleep -Seconds 3
    return [string](Get-Partition -DiskNumber $n -PartitionNumber $p.PartitionNumber).DriveLetter
}
$log = [ordered]@{ windows = (Get-CimInstance Win32_OperatingSystem).Version }
$vhd = 'F:\exp\up.vhd'
if ($Stage -eq '2019') {
    $d = Get-Disk | Where-Object PartitionStyle -eq 'RAW' | Select-Object -First 1
    Initialize-Disk -Number $d.Number -PartitionStyle GPT
    New-Partition -DiskNumber $d.Number -UseMaximumSize -DriveLetter F | Out-Null
    Format-Volume -DriveLetter F -FileSystem NTFS -Confirm:$false | Out-Null
    New-Item -ItemType Directory F:\exp | Out-Null
    "create vdisk file=$vhd maximum=2048 type=expandable" | Set-Content F:\exp\mk.txt -Encoding ascii
    diskpart /s F:\exp\mk.txt | Out-Null
    $n = (Mount-DiskImage -ImagePath $vhd -Access ReadWrite -PassThru | Get-Disk).Number
    Initialize-Disk -Number $n -PartitionStyle GPT
    New-Partition -DiskNumber $n -UseMaximumSize -DriveLetter R | Out-Null
    $log.format_start = Now
    Format-Volume -DriveLetter R -FileSystem ReFS -NewFileSystemLabel UPTEST -Confirm:$false | Out-Null
    $log.format_end = Now
    $log.refsinfo_2019_format = (fsutil fsinfo refsinfo R: | Out-String)
    Set-Content R:\a-2019-first.txt "written on 2019 right after formatting"
    $log.dismount1 = Now
    Dismount-DiskImage -ImagePath $vhd | Out-Null
    Copy-Item $vhd F:\exp\stage0-formatted.vhd
    Start-Sleep -Seconds 150
    $log.mount2 = Now
    Mount-DiskImage -ImagePath $vhd -Access ReadWrite | Out-Null
    $r = Letter $vhd
    $log.refsinfo_2019_remount = (fsutil fsinfo refsinfo "${r}:" | Out-String)
    Set-Content "${r}:\b-2019-remount.txt" "written on 2019 after a remount"
    $log.dismount2 = Now
    Dismount-DiskImage -ImagePath $vhd | Out-Null
    Copy-Item $vhd F:\exp\stage1-remounted.vhd
} else {
    $d = Get-Disk | Where-Object { $_.Size -gt 15GB -and $_.Size -lt 17GB } | Select-Object -First 1
    if ($d.IsOffline) { Set-Disk -Number $d.Number -IsOffline $false }
    if ($d.IsReadOnly) { Set-Disk -Number $d.Number -IsReadOnly $false }
    $p = Get-Partition -DiskNumber $d.Number | Where-Object Type -eq 'Basic' | Select-Object -First 1
    if ($p.DriveLetter -ne 'F') { Set-Partition -DiskNumber $d.Number -PartitionNumber $p.PartitionNumber -NewDriveLetter F }
    $log.mount3 = Now
    Mount-DiskImage -ImagePath $vhd -Access ReadWrite | Out-Null
    $r = Letter $vhd
    $log.events = @(Get-WinEvent -LogName System -MaxEvents 200 | Where-Object ProviderName -eq 'Microsoft-Windows-ReFS' |
        ForEach-Object { "$($_.TimeCreated.ToUniversalTime().ToString('o')) $($_.Id) $($_.Message)" })
    $log.refsinfo_2025_mount = (fsutil fsinfo refsinfo "${r}:" | Out-String)
    Set-Content "${r}:\c-2025.txt" "written on 2025"
    $log.files = @(Get-ChildItem "${r}:\" | Select-Object -ExpandProperty Name)
    $log.dismount3 = Now
    Dismount-DiskImage -ImagePath $vhd | Out-Null
    Copy-Item $vhd F:\exp\stage2-upgraded.vhd
    $log.hashes = @{}
    foreach ($f in 'stage0-formatted.vhd', 'stage1-remounted.vhd', 'stage2-upgraded.vhd') {
        $log.hashes[$f] = (Get-FileHash "F:\exp\$f" -Algorithm SHA256).Hash
    }
}
$log | ConvertTo-Json | Set-Content "F:\exp\log-$Stage.json"
Get-Content "F:\exp\log-$Stage.json"
