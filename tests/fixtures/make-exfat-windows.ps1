# Makes tests/fixtures/exfat-windows.vhd.gz (gzip it on the Mac): a 16 MiB fixed VHD, MBR, one exFAT volume Windows
# 11 formatted (Format-Volume) and wrote, for check-volume to report clean: folders three deep, a non-ASCII name, an
# empty file, files deleted, and a fragmented file (two files grown in turns, one deleted: a FAT chain, not NoFatChain).
# Run in a Windows VM with Hyper-V's module (New-VHD), as an administrator:
#   powershell -ExecutionPolicy Bypass -File make-exfat-windows.ps1
# It leaves the VHD in C:\cdexp-scratch and copies it to \\Mac\Home\AzureVhdExplorer\.cache\vm (a Parallels guest).
$ErrorActionPreference = 'Stop'
$work = 'C:\cdexp-scratch'
New-Item -ItemType Directory -Force $work | Out-Null
$vhd = Join-Path $work 'win-exfat.vhd'
if (Test-Path $vhd) { Dismount-VHD $vhd -ErrorAction SilentlyContinue; Remove-Item $vhd }
New-VHD -Path $vhd -SizeBytes 16MB -Fixed | Out-Null
$disk = Mount-VHD -Path $vhd -Passthru | Get-Disk
Initialize-Disk -Number $disk.Number -PartitionStyle MBR
$part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
Format-Volume -Partition $part -FileSystem exFAT -NewFileSystemLabel 'WINEX' -Confirm:$false | Out-Null
$root = "$($part.DriveLetter):\"
New-Item -ItemType Directory -Force (Join-Path $root 'docs\deep\er') | Out-Null
$rng = New-Object byte[] 300000; (New-Object System.Random 42).NextBytes($rng)
[IO.File]::WriteAllBytes((Join-Path $root 'docs\big.bin'), $rng)
[IO.File]::WriteAllText((Join-Path $root 'docs\deep\er\text.txt'), ('windows exfat line' + "`r`n") * 10000)
[IO.File]::WriteAllText((Join-Path $root ('na' + [char]0x00EF + 've caf' + [char]0x00E9 + '.txt')), 'hi')
New-Item -ItemType File (Join-Path $root 'empty.txt') | Out-Null
1..40 | ForEach-Object { [IO.File]::WriteAllText((Join-Path $root "docs\f$_.txt"), "$_") }
Get-ChildItem (Join-Path $root 'docs') -Filter 'f1*.txt' | Remove-Item
# a fragmented file: grow two files in turns so their clusters interleave (a FAT chain, not NoFatChain)
$a = [IO.File]::Open((Join-Path $root 'docs\frag-a.bin'), 'Create'); $b = [IO.File]::Open((Join-Path $root 'docs\frag-b.bin'), 'Create')
$chunk = New-Object byte[] 65536
for ($i = 0; $i -lt 8; $i++) { $a.Write($chunk, 0, $chunk.Length); $a.Flush($true); $b.Write($chunk, 0, $chunk.Length); $b.Flush($true) }
$a.Close(); $b.Close()
Remove-Item (Join-Path $root 'docs\frag-b.bin')
Write-VolumeCache -DriveLetter $part.DriveLetter
Dismount-VHD -Path $vhd
Copy-Item $vhd '\\Mac\Home\AzureVhdExplorer\.cache\vm\win-exfat.vhd' -Force
(Get-FileHash $vhd -Algorithm SHA256).Hash
