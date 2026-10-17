# Build W:\logfile.vhd: a 128 MiB NTFS volume (label LOGTEST) made by Windows, with eleven file operations on
# /log spaced 1.5 s apart, for the $LogFile listing (tests/test_logfile.py). The operations are few and the
# volume is new, so all of them are still in its $LogFile. Each step's UTC time is printed after the step;
# tests/fixtures/ntfs-logfile.json holds those times.
# Runs as SYSTEM via `az vm run-command invoke` on a Windows Server VM with a data volume W:.
#
# The committed fixture came from the VM step scripts (prepare, create the VHD, the operations, detach); this
# file joins them. The VHD-creation step was reconstructed from the image (fixed VHD, GPT, one NTFS partition).
$ErrorActionPreference = "Stop"
$vhd = "W:\logfile.vhd"
$sizeMB = 128
if (Test-Path $vhd) {
    "select vdisk file=$vhd`r`ndetach vdisk" | Set-Content "$env:TEMP\l0.txt"
    diskpart /s "$env:TEMP\l0.txt" | Out-Null
    Remove-Item $vhd
}
"create vdisk file=$vhd maximum=$sizeMB type=fixed" | Set-Content "$env:TEMP\l1.txt"
diskpart /s "$env:TEMP\l1.txt" | Out-Null
# A new fixed VHD isn't zeroed: write zeros so that unused space compresses to nothing. The VHD footer after
# the data area is left alone.
$stream = [IO.File]::Open($vhd, "Open", "ReadWrite")
$zeros = New-Object byte[] (1MB)
for ($i = 0; $i -lt $sizeMB; $i++) { $stream.Write($zeros, 0, $zeros.Length) }
$stream.Close()
@"
select vdisk file=$vhd
attach vdisk
convert gpt
create partition primary
format fs=ntfs quick label=LOGTEST
assign letter=G
"@ | Set-Content "$env:TEMP\l2.txt"
diskpart /s "$env:TEMP\l2.txt" | Out-Null
Start-Sleep -Seconds 3

function Step($what) { '{0} {1}' -f (Get-Date).ToUniversalTime().ToString('o'), $what; Start-Sleep -Milliseconds 1500 }
New-Item -ItemType Directory G:\log | Out-Null; Step 'mkdir /log'
[IO.File]::WriteAllText('G:\log\alpha.txt', 'first'); Step 'create /log/alpha.txt (5 bytes, resident)'
[IO.File]::AppendAllText('G:\log\alpha.txt', ' second'); Step 'append to /log/alpha.txt (12 bytes)'
Rename-Item G:\log\alpha.txt beta.txt; Step 'rename /log/alpha.txt -> /log/beta.txt'
New-Item -ItemType Directory G:\log\sub | Out-Null; Step 'mkdir /log/sub'
Move-Item G:\log\beta.txt G:\log\sub\beta.txt; Step 'move /log/beta.txt -> /log/sub/beta.txt'
[IO.File]::WriteAllText('G:\log\gamma.txt', 'short-lived'); Step 'create /log/gamma.txt'
Remove-Item G:\log\gamma.txt; Step 'delete /log/gamma.txt'
$b = New-Object byte[] 65536; for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = $i % 256 }
[IO.File]::WriteAllBytes('G:\log\delta.bin', $b); Step 'create /log/delta.bin (64 KiB, non-resident)'
(Get-Item G:\log\sub\beta.txt).Attributes = 'Hidden'; Step 'set hidden on /log/sub/beta.txt'
Remove-Item G:\log\delta.bin; Step 'delete /log/delta.bin'

"select vdisk file=$vhd`r`ndetach vdisk" | Set-Content "$env:TEMP\l3.txt"
diskpart /s "$env:TEMP\l3.txt" | Out-Null
Write-VolumeCache W
Get-ChildItem $vhd | ForEach-Object { '{0} {1}' -f $_.Name, $_.Length }
