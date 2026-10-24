# Makes tests/fixtures/fat-orphan-long-windows.vhd.xz's winorph-long.vhd: as make-fat-orphan-windows.ps1, but the
# deleted "Child folder" holds 20 empty files with long names and one with contents, written last, so its entries fill
# four 512-byte clusters, which Windows allocates one after another as the folder grows (no file data between them).
# Windows 11 deletes "Parent folder" with everything in it and then creates files in the root, so the child directory
# is named by no directory any more (an orphan, past its first cluster). Run as SYSTEM in the Windows 11 VM:
#   prlctl exec ... powershell -NoProfile -ExecutionPolicy Bypass -File \\Mac\Home\AzureVhdExplorer\tests\fixtures\make-fat-orphan-long-windows.ps1
# then xz the .vhd it leaves in .cache/vm.
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force C:\cdexp-scratch | Out-Null
$out = '\\Mac\Home\AzureVhdExplorer\.cache\vm'
$vhd = "C:\cdexp-scratch\winorph-long.vhd"
if (Test-Path $vhd) { Remove-Item $vhd }
New-VHD -Path $vhd -SizeBytes 32MB -Fixed | Out-Null
$disk = Mount-VHD -Path $vhd -Passthru | Get-Disk
Initialize-Disk -Number $disk.Number -PartitionStyle MBR
$part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
Format-Volume -Partition $part -FileSystem FAT -NewFileSystemLabel "WINORPH2" -Confirm:$false | Out-Null
$d = "$($part.DriveLetter):\"
New-Item -ItemType Directory "$d\Parent folder\Child folder" | Out-Null
Set-Content -Path "$d\Parent folder\p.txt" -Value 'parent file' -NoNewline
1..20 | ForEach-Object { New-Item -ItemType File ("$d\Parent folder\Child folder\a long file name number {0:D2}.txt" -f $_) | Out-Null }
Set-Content -Path "$d\Parent folder\Child folder\the last one, with contents.txt" -Value 'the last secret' -NoNewline
Write-VolumeCache -DriveLetter $part.DriveLetter
Remove-Item -Recurse "$d\Parent folder"
Write-VolumeCache -DriveLetter $part.DriveLetter
1..8 | ForEach-Object { New-Item -ItemType File "$d\an empty file with a long name $_" | Out-Null }
Write-VolumeCache -DriveLetter $part.DriveLetter
Dismount-VHD -Path $vhd
Copy-Item $vhd "$out\winorph-long.vhd" -Force
Remove-Item $vhd
"done"
