# Makes windel-FAT32-before.vhd, windel-FAT32.vhd and windel-FAT.vhd of tests/fixtures/fat-deleted-windows.tar.xz:
# FAT32 and FAT16 volumes on which Windows 11 itself deleted files (long and 8.3 names, a 40 MB filler so a file starts
# beyond cluster 65535, a directory with files), flushed before deleting; the FAT32 image is also kept as it was
# before the deletions. Run in a Windows 11 VM with Hyper-V's PowerShell module, as an administrator, with the Mac's
# home shared as \\Mac\Home; then tar -cJf the four .vhd files (see tests/test_fatdeleted.py).
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force C:\cdexp-scratch | Out-Null
$out = '\\Mac\Home\AzureVhdExplorer\.cache\vm'
foreach ($kind in 'FAT32', 'FAT') {
  $vhd = "C:\cdexp-scratch\windel-$kind.vhd"
  if (Test-Path $vhd) { Remove-Item $vhd }
  New-VHD -Path $vhd -SizeBytes 64MB -Fixed | Out-Null
  $disk = Mount-VHD -Path $vhd -Passthru | Get-Disk
  Initialize-Disk -Number $disk.Number -PartitionStyle MBR
  $part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
  Format-Volume -Partition $part -FileSystem $kind -NewFileSystemLabel "WINDEL" -Confirm:$false | Out-Null
  $d = "$($part.DriveLetter):\"
  Set-Content -Path "$d\keep.txt" -Value 'keep me' -NoNewline
  if ($kind -eq 'FAT32') {   # a filler, so the next file starts beyond cluster 65535 (512-byte clusters)
    $f = [IO.File]::Create("$d\filler.bin"); $f.SetLength(40MB); $f.Close()
  }
  [IO.File]::WriteAllBytes("$d\A long deleted name.txt", [Text.Encoding]::ASCII.GetBytes(('deleted contents ' * 1000)))
  Set-Content -Path "$d\SHORT.TXT" -Value 'short' -NoNewline
  Set-Content -Path "$d\lower.txt" -Value 'lower' -NoNewline
  New-Item -ItemType Directory "$d\Gone dir" | Out-Null
  Set-Content -Path "$d\Gone dir\inner file.txt" -Value 'inside' -NoNewline
  Set-Content -Path "$d\Gone dir\B.TXT" -Value 'x' -NoNewline
  Write-VolumeCache -DriveLetter $part.DriveLetter
  Dismount-VHD -Path $vhd
  Copy-Item $vhd "$out\windel-$kind-before.vhd" -Force
  $disk = Mount-VHD -Path $vhd -Passthru | Get-Disk
  $part = Get-Partition -DiskNumber $disk.Number | Where-Object DriveLetter
  $d = "$($part.DriveLetter):\"
  Remove-Item "$d\A long deleted name.txt", "$d\SHORT.TXT", "$d\lower.txt"
  Remove-Item -Recurse "$d\Gone dir"
  if ($kind -eq 'FAT32') { Remove-Item "$d\filler.bin" }
  Dismount-VHD -Path $vhd
  Copy-Item $vhd "$out\windel-$kind.vhd" -Force
  "done $kind"
}
