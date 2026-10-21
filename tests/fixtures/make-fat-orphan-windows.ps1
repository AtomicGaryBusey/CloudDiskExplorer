# Makes winorph.vhd of tests/fixtures/fat-deleted-windows.tar.xz: Windows 11 deletes "Parent folder\Child folder" and
# the files in them, then creates empty files in the root; Windows reuses the parent's cluster afterwards, so the
# child directory is named by no directory any more (an orphan for cdexp fat-orphans). Run as make-fat-deleted-windows.ps1.
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force C:\cdexp-scratch | Out-Null
$out = '\\Mac\Home\AzureVhdExplorer\.cache\vm'
$vhd = "C:\cdexp-scratch\winorph.vhd"
if (Test-Path $vhd) { Remove-Item $vhd }
New-VHD -Path $vhd -SizeBytes 32MB -Fixed | Out-Null
$disk = Mount-VHD -Path $vhd -Passthru | Get-Disk
Initialize-Disk -Number $disk.Number -PartitionStyle MBR
$part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
Format-Volume -Partition $part -FileSystem FAT -NewFileSystemLabel "WINORPH" -Confirm:$false | Out-Null
$d = "$($part.DriveLetter):\"
New-Item -ItemType Directory "$d\Parent folder\Child folder" | Out-Null
Set-Content -Path "$d\Parent folder\p.txt" -Value 'parent file' -NoNewline
Set-Content -Path "$d\Parent folder\Child folder\secret notes.txt" -Value 'child secret' -NoNewline
Write-VolumeCache -DriveLetter $part.DriveLetter
Remove-Item -Recurse "$d\Parent folder"
Write-VolumeCache -DriveLetter $part.DriveLetter
1..8 | ForEach-Object { New-Item -ItemType File "$d\an empty file with a long name $_" | Out-Null }
Write-VolumeCache -DriveLetter $part.DriveLetter
Dismount-VHD -Path $vhd
Copy-Item $vhd "$out\winorph.vhd" -Force
"done"
