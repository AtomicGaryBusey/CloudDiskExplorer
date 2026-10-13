# Seed a Google Cloud Windows VM with known files for the Cloud Disk Explorer reader test (docs/design/gcp.md).
# Runs as the windows-startup-script-ps1 (SYSTEM). On the first boot it writes C:\cdexp-test. On every boot
# it publishes a manifest of SHA-256 hashes, as Windows computes them, as the guest attribute cdexp/manifest
# and on the serial console (between markers), waits two minutes so it can be read, flushes the volume and
# shuts down, so the disk is snapshotted in a clean state.
$ErrorActionPreference = "Stop"
$root = "C:\cdexp-test"
if (-not (Test-Path "$root\done")) {
New-Item -ItemType Directory -Force -Path $root, "$root\sub\deeper" | Out-Null

Set-Content -Path "$root\plain.txt" -Value "Cloud Disk Explorer test file`r`n" -Encoding ascii -NoNewline
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] (5MB + 123); $rng.GetBytes($bytes)
[IO.File]::WriteAllBytes("$root\random.bin", $bytes)
# Windows PowerShell 5.1 reads a script without a byte-order mark as Windows-1252, which turned a literal
# name into mojibake on the first run (2026-10-12): build it from code points so this file stays ASCII.
$uname = -join ([char[]](0xFC, 0x6E, 0xEF, 0x63, 0xF8, 0x64, 0xE9, 0x2D, 0x540D, 0x524D))  # u-umlaut n i-diaeresis c o-slash d e-acute - and two CJK characters
[IO.File]::WriteAllText("$root\$uname.txt", "unicode name`n", [Text.Encoding]::UTF8)
Set-Content -Path "$root\with-ads.txt" -Value "main stream" -Encoding ascii -NoNewline
Set-Content -Path "$root\with-ads.txt" -Stream "hidden" -Value "the alternate stream" -Encoding ascii -NoNewline
$text = ("compressible line " * 20 + "`r`n") * 4000
[IO.File]::WriteAllText("$root\compressed.txt", $text)
compact.exe /c "$root\compressed.txt" | Out-Null
$deep = New-Object byte[] 70000; $rng.GetBytes($deep)
[IO.File]::WriteAllBytes("$root\sub\deeper\nested.bin", $deep)
New-Item -ItemType HardLink -Path "$root\sub\hardlink.bin" -Target "$root\sub\deeper\nested.bin" | Out-Null
Set-Content -Path "$root\deleted-later.txt" -Value "this file is deleted" -Encoding ascii -NoNewline
Remove-Item "$root\deleted-later.txt"
New-Item -ItemType File -Path "$root\done" | Out-Null
}

$entries = @()
foreach ($f in Get-ChildItem -Path $root -Recurse -File | Where-Object { $_.Name -ne "done" }) {
    $rel = $f.FullName.Substring(2).Replace("\", "/")
    $entries += [ordered]@{ path = $rel; sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $f.FullName).Hash.ToLower(); size = $f.Length }
}
$ads = Get-Content -Path "$root\with-ads.txt" -Stream "hidden" -Raw
$adsHash = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::ASCII.GetBytes($ads))).Replace("-", "").ToLower()
$manifest = [ordered]@{
    files = $entries
    ads = [ordered]@{ path = "/cdexp-test/with-ads.txt"; stream = "hidden"; sha256 = $adsHash }
    deleted = "/cdexp-test/deleted-later.txt"
    compressed = (Get-Item "$root\compressed.txt").Attributes.ToString()
    os = (Get-CimInstance Win32_OperatingSystem).Caption + " " + [Environment]::OSVersion.Version.ToString()
}
Write-VolumeCache -DriveLetter C
$json = $manifest | ConvertTo-Json -Depth 4 -Compress
# The serial console (COM1) is where the manifest is read back from; startup-script output is mirrored there too.
$port = New-Object System.IO.Ports.SerialPort "COM1", 115200
try { $port.Open(); $port.WriteLine("CDEXP-MANIFEST-BEGIN $json CDEXP-MANIFEST-END"); $port.Close() } catch { }
Write-Output "CDEXP-MANIFEST-BEGIN $json CDEXP-MANIFEST-END"
try {
    Invoke-RestMethod -Method Put -Headers @{ "Metadata-Flavor" = "Google" } -Body $json -ContentType "text/plain" `
        -Uri "http://metadata.google.internal/computeMetadata/v1/instance/guest-attributes/cdexp/manifest" | Out-Null
} catch { Write-Output "guest attribute not written: $_" }
Start-Sleep -Seconds 120
Write-VolumeCache -DriveLetter C
Stop-Computer -Force
