# FTK Imager 3.1.1's command line on a small raw disk (ntfs-meta): E01, SMART, and E01 with AD encryption by
# password and to the test certificate (make-ad1-cert.ps1). Results to \\Mac\Home\...\.cache\vm\ftk311.
$ErrorActionPreference = 'Continue'
$ftk = 'C:\Users\aharmon\Downloads\FTKImager.3.1.1_win32\ftkimager\ftkimager.exe'
$w = 'C:\cdexp-scratch\ftk311'
if (Test-Path $w) { Remove-Item -Recurse -Force $w }
New-Item -ItemType Directory $w | Out-Null
Copy-Item '\\Mac\Home\AzureVhdExplorer\.cache\vm\ftk311\src.img' "$w\src.img"
$log = @()
function F { param([string[]]$a) $script:log += "> ftkimager $($a -join ' ')"; $script:log += (& $ftk @a 2>&1 | Out-String) }
F "$w\src.img", "$w\plain", '--e01', '--quiet'
F "$w\src.img", "$w\smart", '--s01', '--quiet'
F "$w\src.img", "$w\encpw", '--e01', '--outpass', 'cdexp-test-only', '--quiet'
F "$w\src.img", "$w\enccert", '--e01', '--outcert', 'C:\cdexp-scratch\ad1-test.pem', '--quiet'
$o = '\\Mac\Home\AzureVhdExplorer\.cache\vm\ftk311'
$log | Set-Content -Encoding UTF8 "$o\log.txt"
Get-ChildItem $w -Exclude src.img | Copy-Item -Destination $o -Force
