# Makes tests/fixtures/refs-3.14-truncated-delete.vhdx.xz on a Windows 11 test VM (as SYSTEM; Hyper-V's VHD cmdlets
# and Dev Drive): a 60 GiB dynamic VHDX, formatted ReFS 3.14 as a Dev Drive, holding keep.txt, and big.bin (1 MiB)
# and small.txt (100 bytes, kept in its record), written, flushed, then deleted. Then, on the Mac:
#   xz -9 -c refs3-delete.vhdx > tests/fixtures/refs-3.14-truncated-delete.vhdx.xz
$ErrorActionPreference = 'Stop'
$vhd = 'C:\cdexp-scratch\refs3-delete.vhdx'
if (Test-Path $vhd) { Dismount-VHD $vhd -ErrorAction SilentlyContinue; Remove-Item $vhd }
New-VHD -Path $vhd -SizeBytes 60GB -Dynamic | Out-Null
$disk = Mount-VHD -Path $vhd -Passthru | Get-Disk
Initialize-Disk -Number $disk.Number -PartitionStyle GPT
$part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
Format-Volume -DriveLetter $part.DriveLetter -DevDrive -NewFileSystemLabel CDEXPDEL -Confirm:$false | Out-Null
$d = "$($part.DriveLetter):"
"refsinfo:"; fsutil fsinfo refsinfo $d | Select-String 'Version|Cluster|Bytes Per'
$big = [Text.Encoding]::ASCII.GetBytes(('BIGFILE-REFS3-DELETED-' * 50000).Substring(0, 1048576))
[IO.File]::WriteAllBytes("$d\big.bin", $big)
[IO.File]::WriteAllBytes("$d\small.txt", [Text.Encoding]::ASCII.GetBytes(('SMALLFILE-REFS3-' * 7).Substring(0, 100)))
[IO.File]::WriteAllBytes("$d\keep.txt", [Text.Encoding]::ASCII.GetBytes('kept file'))
Write-VolumeCache -DriveLetter $part.DriveLetter
Start-Sleep 5
Remove-Item "$d\big.bin", "$d\small.txt"
Write-VolumeCache -DriveLetter $part.DriveLetter
Start-Sleep 5
Dismount-VHD $vhd
Copy-Item $vhd \\Mac\Home\AzureVhdExplorer\.cache\vm\refs3-delete.vhdx -Force
"done: " + (Get-Item $vhd).Length
