# The folder FTK Imager 8.3.0.27 imaged for tests/fixtures/ad1-sets.tar.xz (tests/test_ad1.py): run in the Windows
# guest, then make the four images by hand in FTK Imager (File > Create Disk Image > Contents of a Folder >
# C:\cdexp-scratch\ad1src, fragment size 1500): small (compression 6), small-nocomp (0), small-pw (AD Encryption,
# password cdexp-test-only), small-cert (AD Encryption, certificate ad1-test.pem from make-ad1-cert.ps1).
# The folder FTK Imager images for the AD1 fixtures: known contents, the same each time it is made.
$ErrorActionPreference = 'Stop'
$s = 'C:\cdexp-scratch\ad1src'
if (Test-Path $s) { Remove-Item -Recurse -Force $s }
New-Item -ItemType Directory "$s\sub\deeper" | Out-Null
[IO.File]::WriteAllText("$s\hello.txt", "hello, AD1`r`n")
[IO.File]::WriteAllText("$s\sub\nested.txt", "nested file`r`n")
[IO.File]::WriteAllBytes("$s\sub\deeper\empty.dat", [byte[]]@())
[IO.File]::WriteAllText("$s\caf$([char]0xE9) $([char]0x2615).txt", "unicode name`r`n")
$r = New-Object Random 44
$b = New-Object byte[] (100KB + 7); $r.NextBytes($b)
[IO.File]::WriteAllBytes("$s\random.bin", $b)
Set-Content -Path "$s\hello.txt" -Stream 'extra' -Value 'an alternate data stream'
Get-ChildItem -Recurse $s | ForEach-Object { if (-not $_.PSIsContainer) { "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash)  $($_.FullName.Substring($s.Length + 1))" } } |
  Set-Content -Encoding UTF8 '\\Mac\Home\AzureVhdExplorer\.cache\vm\ad1-out\source-small-sha256.txt'
