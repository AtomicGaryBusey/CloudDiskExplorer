# Build tests/fixtures/vdi-chain.tar.xz and vdi-chain.json (tests/test_vdi.py) with VirtualBox's VBoxManage (7.2.22
# on Windows 11 ARM64): base.vdi from a raw disk whose every 512-byte sector holds its own number, child.vdi on it
# and grandchild.vdi on that (each written into with mediumio formatfat), each flattened by VirtualBox to raw for
# the expected SHA-256s. Run in a Windows guest; writes to \\Mac\Home\AzureVhdExplorer\.cache\vm\vdi-out. Then:
# tar -cJf vdi-chain.tar.xz base.vdi child.vdi grandchild.vdi
# VDI differencing fixtures with VirtualBox 7.2's VBoxManage: base.vdi (from a raw disk whose every 512-byte sector
# holds its own number), child.vdi on it and grandchild.vdi on that, each written into with mediumio formatfat, and
# each level flattened to raw by VirtualBox (clonemedium --format RAW). Copied to \\Mac\Home\...\.cache\vm\vdi-out.
$ErrorActionPreference = 'Stop'
$vbm = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$w = 'C:\cdexp-scratch\vdi'
if (Test-Path $w) { Remove-Item -Recurse -Force $w }
New-Item -ItemType Directory $w | Out-Null
$size = 16MB
$buf = New-Object byte[] $size
for ($s = 0; $s -lt $size / 512; $s++) {
  $b = [BitConverter]::GetBytes([uint64]$s)
  for ($k = 0; $k -lt 512; $k += 8) { [Array]::Copy($b, 0, $buf, $s * 512 + $k, 8) }
}
[IO.File]::WriteAllBytes("$w\base.img", $buf)
$ErrorActionPreference = 'Continue'     # VBoxManage writes its progress to stderr
$log = @()
function V { param([string[]]$a) $script:log += "> VBoxManage $($a -join ' ')"; $script:log += (& $vbm @a 2>&1 | Out-String) }
V convertfromraw, "$w\base.img", "$w\base.vdi", '--format', 'VDI'
V createmedium, disk, '--filename', "$w\child.vdi", '--diffparent', "$w\base.vdi", '--format', 'VDI'
V mediumio, '--disk', "$w\child.vdi", formatfat
V createmedium, disk, '--filename', "$w\grandchild.vdi", '--diffparent', "$w\child.vdi", '--format', 'VDI'
V mediumio, '--disk', "$w\grandchild.vdi", formatfat, '--quick'
foreach ($n in 'base','child','grandchild') {
  V clonemedium, "$w\$n.vdi", "$w\$n-flat.img", '--format', 'RAW'
  V showmediuminfo, "$w\$n.vdi"
}
foreach ($n in 'grandchild','child','base') { V closemedium, disk, "$w\$n.vdi" }
foreach ($n in 'base-flat','child-flat','grandchild-flat') { V closemedium, disk, "$w\$n.img" }
$o = '\\Mac\Home\AzureVhdExplorer\.cache\vm\vdi-out'
$log | Set-Content -Encoding UTF8 "$o\log.txt"
foreach ($f in 'base.img','base.vdi','child.vdi','grandchild.vdi','base-flat.img','child-flat.img','grandchild-flat.img') {
  Copy-Item "$w\$f" "$o\$f" -Force
  "$((Get-FileHash "$w\$f" -Algorithm SHA256).Hash)  $f" | Add-Content "$o\sha256.txt"
}
