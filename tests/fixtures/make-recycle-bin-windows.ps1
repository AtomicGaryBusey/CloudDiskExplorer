# Makes the version 2 $I files of tests/fixtures/recycle-bin-v2/: Windows 11 sends a file, a folder and a file with a
# long non-ASCII path to the Recycle Bin of an NTFS volume (the shell's own delete-to-bin, as Explorer does). Three
# phases (prlctl exec): -Phase setup as SYSTEM (mounting needs it), -Phase delete as the logged-in user (--current-user:
# run as SYSTEM, the shell deletes for good instead of recycling), -Phase finish as SYSTEM. The VHD's bin folder is
# named for that user's SID, so only the $I files (path, size, time; no SID) are kept as fixtures. Times are printed
# so the test can check the $I deletion times against them.
param([string]$Phase = 'setup')
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName Microsoft.VisualBasic
New-Item -ItemType Directory -Force C:\cdexp-scratch | Out-Null
$out = '\\Mac\Home\AzureVhdExplorer\.cache\vm'
$vhd = "C:\cdexp-scratch\winrecycle.vhd"
if ($Phase -eq 'delete') {
    $d = (Get-Content "$out\winrecycle-drive.txt") + ':\'
    $deep = "$d\Données privées\un dossier au nom assez long pour dépasser la largeur fixe\encore plus profond"
    Add-Type -AssemblyName Microsoft.VisualBasic
    $fs = [Microsoft.VisualBasic.FileIO.FileSystem]
    $ui = [Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs
    $bin = [Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin
    "report.txt " + (Get-Date).ToUniversalTime().ToString('o')
    $fs::DeleteFile("$d\report.txt", $ui, $bin)
    "Old project " + (Get-Date).ToUniversalTime().ToString('o')
    $fs::DeleteDirectory("$d\Old project", $ui, $bin)
    "resume " + (Get-Date).ToUniversalTime().ToString('o')
    $fs::DeleteFile("$deep\résumé final.txt", $ui, $bin)
    exit
}
if ($Phase -eq 'finish') {
    Write-VolumeCache -DriveLetter ((Get-Content "$out\winrecycle-drive.txt").Trim())
    Dismount-VHD -Path $vhd
    Copy-Item $vhd "$out\winrecycle.vhd" -Force
    "done"
    exit
}
if (Test-Path $vhd) { Remove-Item $vhd }
New-VHD -Path $vhd -SizeBytes 32MB -Fixed | Out-Null
$disk = Mount-VHD -Path $vhd -Passthru | Get-Disk
Initialize-Disk -Number $disk.Number -PartitionStyle MBR
$part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
Format-Volume -Partition $part -FileSystem NTFS -NewFileSystemLabel "WINRECYCLE" -Confirm:$false | Out-Null
$d = "$($part.DriveLetter):\"
Set-Content -Path "$d\report.txt" -Value 'quarterly report' -NoNewline
New-Item -ItemType Directory "$d\Old project" | Out-Null
Set-Content -Path "$d\Old project\plan.txt" -Value 'the plan' -NoNewline
$deep = "$d\Données privées\un dossier au nom assez long pour dépasser la largeur fixe\encore plus profond"
New-Item -ItemType Directory $deep | Out-Null
Set-Content -Path "$deep\résumé final.txt" -Value 'résumé' -NoNewline -Encoding UTF8
Write-VolumeCache -DriveLetter $part.DriveLetter
Set-Content -Path "$out\winrecycle-drive.txt" -Value $part.DriveLetter -NoNewline
"set up on $($part.DriveLetter):"
