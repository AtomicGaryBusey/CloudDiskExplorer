# Makes moves-before.vhd and moves-after.vhd of tests/fixtures/ntfs-moves-windows.tar.xz: an NTFS volume Windows 11
# formatted, imaged before and after Windows itself moved a directory, renamed a file, copied a file elsewhere and
# deleted the original, and deleted a file (tests/test_diff_options.py). Run as an administrator in a Windows 11 VM
# with Hyper-V's PowerShell module and the Mac's home shared as \\Mac\Home.
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force C:\cdexp-scratch | Out-Null
$out = '\\Mac\Home\AzureVhdExplorer\.cache\vm'
$vhd = "C:\cdexp-scratch\moves.vhd"
if (Test-Path $vhd) { Remove-Item $vhd }
New-VHD -Path $vhd -SizeBytes 64MB -Fixed | Out-Null
$disk = Mount-VHD -Path $vhd -Passthru | Get-Disk
Initialize-Disk -Number $disk.Number -PartitionStyle MBR
$part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
Format-Volume -Partition $part -FileSystem NTFS -NewFileSystemLabel "MOVES" -Confirm:$false | Out-Null
$d = "$($part.DriveLetter):\"
New-Item -ItemType Directory "$d\docs\sub" | Out-Null
Set-Content "$d\docs\report.doc" -Value ('report ' * 100) -NoNewline
Set-Content "$d\docs\sub\notes.txt" -Value 'notes' -NoNewline
Set-Content "$d\old name.txt" -Value 'renamed later' -NoNewline
Set-Content "$d\copyme.bin" -Value ('copy then delete ' * 50) -NoNewline
Set-Content "$d\doomed.txt" -Value 'deleted later' -NoNewline
Write-VolumeCache -DriveLetter $part.DriveLetter
Dismount-VHD -Path $vhd
Copy-Item $vhd "$out\moves-before.vhd" -Force
$disk = Mount-VHD -Path $vhd -Passthru | Get-Disk
$part = Get-Partition -DiskNumber $disk.Number | Where-Object DriveLetter
$d = "$($part.DriveLetter):\"
Move-Item "$d\docs" "$d\archive"
Rename-Item "$d\old name.txt" "new name.txt"
New-Item -ItemType Directory "$d\elsewhere" | Out-Null
Copy-Item "$d\copyme.bin" "$d\elsewhere\copyme.bin"
Remove-Item "$d\copyme.bin"
Remove-Item "$d\doomed.txt"
Write-VolumeCache -DriveLetter $part.DriveLetter
Dismount-VHD -Path $vhd
Copy-Item $vhd "$out\moves-after.vhd" -Force
"done"
