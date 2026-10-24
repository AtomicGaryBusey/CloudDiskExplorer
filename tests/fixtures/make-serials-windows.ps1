# Build tests/fixtures/serials-windows.vhd.gz and serials-windows.json (tests/test_volmeta.py): a fixed VHD that
# Windows (11, build 26200, diskpart) partitioned and formatted NTFS, FAT32 and exFAT, with what Windows itself says
# each serial is (vol; fsutil fsinfo ntfsinfo for NTFS's 64-bit serial). Run in a Windows guest as an administrator;
# it writes to \\Mac\Home\AzureVhdExplorer\.cache\vm\serial-out (change $o for another place). Then gzip -9 the VHD.
# Make serials.vhd (three partitions: NTFS, FAT32, exFAT), record what Windows says each serial is, copy it out.
$ErrorActionPreference = 'Stop'
$w = 'C:\cdexp-scratch\serials'
if (Test-Path $w) { Remove-Item -Recurse -Force $w }
New-Item -ItemType Directory $w | Out-Null
$vhd = "$w\serials.vhd"
@"
create vdisk file=$vhd maximum=192 type=fixed
select vdisk file=$vhd
attach vdisk
convert mbr
create partition primary size=32
format fs=ntfs quick label=SERNTFS
assign letter=R
create partition primary size=64
format fs=fat32 quick label=SERFAT
assign letter=S
create partition primary
format fs=exfat quick label=SEREXFAT
assign letter=T
"@ | Set-Content -Encoding ASCII "$w\make.txt"
diskpart /s "$w\make.txt" | Out-File "$w\diskpart.log"
$out = @()
foreach ($l in 'R','S','T') { $out += "== $l"; $out += (cmd /c "vol ${l}:") }
$out += '== fsutil R'; $out += (fsutil fsinfo ntfsinfo R:)
$out += '== fsutil volumeinfo'; foreach ($l in 'R','S','T') { $out += (fsutil fsinfo volumeinfo "${l}:") }
@"
select vdisk file=$vhd
detach vdisk
"@ | Set-Content -Encoding ASCII "$w\detach.txt"
diskpart /s "$w\detach.txt" | Out-File "$w\detach.log"
$o = '\\Mac\Home\AzureVhdExplorer\.cache\vm\serial-out'
$out | Set-Content -Encoding UTF8 "$o\serials.txt"
Copy-Item $vhd "$o\serials.vhd" -Force
(Get-FileHash $vhd -Algorithm SHA256).Hash | Set-Content "$o\serials.vhd.sha256"
