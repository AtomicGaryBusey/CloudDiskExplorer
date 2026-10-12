# Seed known artifacts on a Windows test VM (runs as SYSTEM via `az vm run-command invoke`).
# cdexp integration tests compare extracted files against C:\EvidenceTest\SHA256SUMS.txt.
$ErrorActionPreference = "Stop"
$T = "C:\EvidenceTest"
New-Item -ItemType Directory -Force -Path "$T\sub\deeper" | Out-Null
Set-Content -Path "$T\known.txt" -Value "azvhd known content" -NoNewline
$bytes = New-Object byte[] (50MB); (New-Object Random 42).NextBytes($bytes)
[IO.File]::WriteAllBytes("$T\random-50M.bin", $bytes)
Set-Content -Path "$T\invoice.pdf" -Value "%PDF-1.4 fake" -NoNewline
Set-Content -Path "$T\invoice.pdf" -Stream "Zone.Identifier" -Value "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=http://198.51.100.7/invoice.pdf"
Set-Content -Path "$T\ünïcødé-名前.txt" -Value "unicode name" -NoNewline
Set-Content -Path "$T\sub\deeper\nested.txt" -Value "nested" -NoNewline
Set-Content -Path "$T\deleted.txt" -Value "deleted content" -NoNewline
Remove-Item "$T\deleted.txt"
New-Item -ItemType HardLink -Path "$T\hardlink-to-known.txt" -Target "$T\known.txt" | Out-Null
Get-ChildItem -Path $T -Recurse -File | Where-Object Name -ne "SHA256SUMS.txt" |
    ForEach-Object { "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.FullName.Substring($T.Length + 1) } |
    Set-Content -Path "$T\SHA256SUMS.txt" -Encoding UTF8
schtasks /Create /TN "AzvhdTestPersistence" /TR "C:\Windows\System32\cmd.exe /c exit" /SC DAILY /RU SYSTEM /F | Out-Null
"seeded"
